"""Reads what git knows about a folder: its commit, branch, files and address.

A checkout is untrusted, and git runs programs that its settings name, such as
filters and hooks. Nothing here needs them, so they are turned off.
"""
import re
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from app.services.processes import ProcessError, execute, find_program

_SAFE_ENV = {"GIT_ALLOW_PROTOCOL": "none", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}


def in_checkout(root: Path) -> bool:
    return any((folder / ".git").exists() for folder in (root, *root.parents))


def run_git(root: Path, *args: str, settings: Sequence[tuple[str, str]] = ()) -> tuple[int, bytes]:
    """Run one git command that only reads. Returns its exit code and output. Raises ProcessError."""
    git = find_program("git")
    if not git:
        raise ProcessError("git is not installed")
    # Passed through the environment, because a name in a checkout's settings can contain any character.
    env = dict(_SAFE_ENV, GIT_CONFIG_COUNT=str(len(settings)))
    for n, (key, value) in enumerate(settings):
        env |= {f"GIT_CONFIG_KEY_{n}": key, f"GIT_CONFIG_VALUE_{n}": value}
    with tempfile.TemporaryDirectory(prefix="clarix_git_", ignore_cleanup_errors=True) as work:
        out = Path(work) / "output"
        try:
            code = execute(
                # In Docker the mounted folder belongs to another user, which git refuses by default.
                [git, "--no-optional-locks", "-c", "safe.directory=*", "-c", "core.fsmonitor=false",
                 "-c", "core.hooksPath=/dev/null", "-C", str(root), *args],
                Path(work), 120, None, output=out, extra_env=env,
            )
        except OSError as e:
            raise ProcessError(f"it could not be started ({type(e).__name__})") from None
        return code, out.read_bytes()


@dataclass(frozen=True)
class Checkout:
    """The state of a local folder. Everything is empty when it is not in a git checkout."""
    commit: str | None = None
    branch: str | None = None
    uncommitted: bool = False  # the folder holds changes that are not in the commit
    remote: str | None = None  # see remote_key; only for the top folder of a checkout

    def metadata(self) -> dict[str, str | bool]:
        """For the report."""
        if not self.commit:
            return {}
        return {"commit": self.commit, "uncommitted_changes": self.uncommitted, **({"branch": self.branch} if self.branch else {})}


def remote_key(url: str) -> str | None:
    """One name for a repository, however its address is written: https://host/owner/name.

    Leaves out user names and tokens. None for an address that is not on a server.
    """
    url = url.strip()
    if "://" in url:
        try:
            parts = urlsplit(url)
            host, port = parts.hostname or "", parts.port
        except ValueError:
            return None
        if parts.scheme not in ("https", "http", "ssh", "git"):
            return None
        path = parts.path
        if port and parts.scheme in ("https", "http"):
            host = f"{host}:{port}"
    else:
        # git@host:owner/name. One letter before the colon is a Windows drive.
        match = re.fullmatch(r"(?:[^/@:]+@)?([^/:@]{2,}):(?!//)(.+)", url)
        if not match:
            return None
        host, path = match.groups()
    path = path.strip("/").removesuffix(".git").rstrip("/")
    return f"https://{host}/{path}".lower() if host and path else None


def _text(root: Path, *args: str) -> str | None:
    code, output = run_git(root, *args)
    return output.decode("utf-8", errors="replace").strip() or None if code == 0 else None


def _has_changes(root: Path) -> bool:
    # A checkout can name a program that git runs on each file it compares.
    _, names = run_git(root, "config", "-z", "--name-only", "--get-regexp", r"^filter\..*\.(clean|process|required)$")
    off = [(name, "false" if name.endswith(".required") else "")
           for name in names.decode("utf-8", errors="surrogateescape").split("\0") if name]
    code, output = run_git(root, "status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=all",
                           "--", ".", settings=off)
    return code == 0 and bool(output.strip())


def read_checkout(root: Path) -> Checkout:
    """What git says about a folder. Anything that git cannot tell is left out."""
    if not in_checkout(root):
        return Checkout()
    try:
        remote = None
        # Paths in a report start at the scanned folder, so a folder inside a checkout is a project of its own.
        if _text(root, "rev-parse", "--is-inside-work-tree") == "true" and _text(root, "rev-parse", "--show-prefix") is None:
            remote = remote_key(_text(root, "config", "--get", "remote.origin.url") or "")
        return Checkout(
            commit=_text(root, "rev-parse", "--verify", "--quiet", "HEAD"),
            branch=_text(root, "symbolic-ref", "--short", "--quiet", "HEAD"),
            uncommitted=_has_changes(root), remote=remote,
        )
    except ProcessError:
        return Checkout()
