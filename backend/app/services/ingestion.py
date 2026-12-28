"""Repository ingestion: GitHub clone and local path handling."""
import base64
import logging
import os
import shutil
import tempfile
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlparse

from git import Repo

from app.services.database import clones_dir
from app.services.git_info import Checkout, read_checkout

log = logging.getLogger(__name__)


class IngestionError(ValueError):
    """The source cannot be scanned. The message is safe to show to the caller."""


def is_remote(source: str) -> bool:
    return "://" in source


def _hosts(value: str) -> set[str]:
    return {h.strip().lower() for h in value.split(",") if h.strip()}


def normalize_repo_url(url: str) -> str:
    """Return a clean https clone URL, or raise if the URL is not allowed."""
    from app.core.config import settings

    try:
        parsed = urlparse(url.strip())
        host, port = (parsed.hostname or "").lower(), parsed.port
    except ValueError:
        raise IngestionError("The repository URL is not valid.") from None
    if parsed.scheme != "https":
        raise IngestionError("Repository URLs must start with https://.")
    if parsed.username is not None or parsed.password is not None:
        raise IngestionError("Remove the user name or token from the URL and use the token field instead.")
    netloc = f"{host}:{port}" if port else host
    if netloc not in _hosts(settings.allowed_git_hosts):
        raise IngestionError(f"Cloning from '{netloc}' is not allowed. Add it to ALLOWED_GIT_HOSTS to allow it.")
    path = parsed.path.rstrip("/")
    if not path:
        raise IngestionError("The repository URL has no repository path.")
    return f"https://{netloc}{path if path.endswith('.git') else path + '.git'}"


def _clone_env(clone_url: str, pat: str | None) -> dict[str, str]:
    """Environment for git: no prompts, and the token only for its own host.

    The token goes in a header scoped to one host instead of in the URL, so it
    does not appear in git's output, the process list or the clone's config.
    """
    from app.core.config import settings

    env = {
        "GIT_TERMINAL_PROMPT": "0",
        # Give up when less than 1 KB/s arrives for five minutes, instead of hanging.
        "GIT_HTTP_LOW_SPEED_LIMIT": "1000",
        "GIT_HTTP_LOW_SPEED_TIME": "300",
    }
    netloc = urlparse(clone_url).netloc
    if pat and netloc in _hosts(settings.github_token_hosts):
        credentials = base64.b64encode(f"x-access-token:{pat}".encode()).decode()
        index = int(os.environ.get("GIT_CONFIG_COUNT") or 0)
        env |= {
            "GIT_CONFIG_COUNT": str(index + 1),
            f"GIT_CONFIG_KEY_{index}": f"http.https://{netloc}/.extraHeader",
            f"GIT_CONFIG_VALUE_{index}": f"Authorization: Basic {credentials}",
        }
    return env


def project_key(source: str) -> str:
    """Names the project that a source belongs to: the address of a repository, or a folder."""
    if is_remote(source):
        return normalize_repo_url(source).removesuffix(".git").lower()
    return str(Path(source).resolve())


def clone_repo(url: str, pat: str | None = None) -> str:
    clone_url = normalize_repo_url(url)
    temp_dir = tempfile.mkdtemp(prefix="clarix_", dir=clones_dir())
    try:
        Repo.clone_from(clone_url, temp_dir, depth=1, single_branch=True, env=_clone_env(clone_url, pat))
        return temp_dir
    except Exception as e:
        shutil.rmtree(temp_dir, ignore_errors=True)
        log.warning("Clone failed: %s, status %s", type(e).__name__, getattr(e, "status", None))
        raise IngestionError(
            "The repository could not be cloned. Check the URL, and for a private repository check the token."
        ) from None


def cleanup_clone(path: str | None):
    if path and os.path.exists(path):
        shutil.rmtree(path, ignore_errors=True)


def validate_local_path(path: str) -> str:
    resolved = Path(path).resolve()
    # Enforce allowlist first, so that a refused caller cannot probe which paths exist.
    from app.core.config import settings
    if settings.allowed_local_paths:
        allowed = [Path(p.strip()).resolve() for p in settings.allowed_local_paths.split(",") if p.strip()]
        if not any(resolved == base or resolved.is_relative_to(base) for base in allowed):
            raise IngestionError(f"Path '{resolved}' is outside the configured allowed directories.")
    if not resolved.exists():
        raise IngestionError(f"Path does not exist: {resolved}")
    if not resolved.is_dir():
        raise IngestionError(f"Path is not a directory: {resolved}")
    return str(resolved)


class RepoIngestor:
    # Class-level type annotations so mypy doesn't infer the attribute types
    # from the first (None-typed) assignment in __init__.
    github_pat: str | None
    temp_clone_path: str | None
    source_type: str | None
    repo_name: str | None
    checkout: Checkout

    def __init__(self, github_pat: str | None = None):
        self.github_pat = github_pat
        self.temp_clone_path = None
        self.source_type = None
        self.repo_name = None
        self.checkout = Checkout()

    def ingest(self, source: str) -> tuple:
        if is_remote(source):
            self.source_type = "github"
            self.repo_name = urlparse(source.strip()).path.strip("/").removesuffix(".git") or "unknown_repo"
            self.temp_clone_path = clone_repo(source, self.github_pat)
            repo_path = self.temp_clone_path
            self.checkout = replace(read_checkout(Path(repo_path)), uncommitted=False)  # nobody works in a clone
        else:
            self.source_type = "local"
            repo_path = validate_local_path(source)
            self.repo_name = Path(repo_path).name
            self.checkout = read_checkout(Path(repo_path))
        return repo_path, self.source_type, self.repo_name

    def cleanup(self):
        if self.temp_clone_path:
            cleanup_clone(self.temp_clone_path)
            self.temp_clone_path = None
