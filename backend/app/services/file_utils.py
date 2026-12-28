"""File system utilities."""
import os
import tempfile
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pathspec

from app.services.processes import ProcessError, execute, find_program

CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rs", ".cpp", ".c", ".h",
    ".cs", ".rb", ".php", ".swift", ".kt", ".scala", ".r", ".m", ".mm", ".sql",
    ".sh", ".bash", ".ps1", ".yaml", ".yml", ".json", ".xml", ".tf", ".dockerfile",
    ".md", ".rst", ".ini", ".cfg", ".toml"
}
# Reports from before this list existed did not cover these.
ADDED_EXTENSIONS = {
    ".html", ".htm", ".jinja", ".jinja2", ".j2", ".vue", ".svelte", ".ejs", ".hbs", ".psm1", ".psd1",
    ".mjs", ".cjs", ".mts", ".cts", ".cc", ".cxx", ".hpp",
}
CODE_EXTENSIONS |= ADDED_EXTENSIONS

# Source code that Clarix has no rules for and does not send to the AI. The report names it.
_UNREAD_SOURCE = {
    ".asp", ".aspx", ".bat", ".cmd", ".clj", ".cshtml", ".dart", ".erb", ".erl", ".ex", ".exs", ".fs", ".groovy", ".hs",
    ".ipynb", ".jl", ".jsp", ".kts", ".liquid", ".lua", ".mustache", ".pl", ".pm", ".pug", ".razor", ".sol", ".twig",
    ".vb", ".vbs", ".zsh",
}
# Not programs, so they are not worth a look in hidden folders, where tools keep their settings.
_DATA_EXTENSIONS = {".yaml", ".yml", ".json", ".xml", ".md", ".rst", ".ini", ".cfg", ".toml"}

LANGUAGE_MAP = {
    ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript", ".jsx": "React JSX",
    ".tsx": "React TSX", ".java": "Java", ".go": "Go", ".rs": "Rust",
    ".cpp": "C++", ".c": "C", ".h": "C/C++ Header", ".cs": "C#",
    ".rb": "Ruby", ".php": "PHP", ".swift": "Swift", ".kt": "Kotlin",
    ".scala": "Scala", ".r": "R", ".sql": "SQL", ".sh": "Shell",
    ".bash": "Bash", ".ps1": "PowerShell", ".yaml": "YAML", ".yml": "YAML",
    ".json": "JSON", ".xml": "XML", ".tf": "Terraform", ".dockerfile": "Dockerfile",
    ".md": "Markdown", ".rst": "reStructuredText", ".ini": "INI", ".cfg": "Config",
    ".toml": "TOML", ".html": "HTML", ".htm": "HTML", ".jinja": "Jinja", ".jinja2": "Jinja", ".j2": "Jinja",
    ".vue": "Vue", ".svelte": "Svelte", ".ejs": "EJS", ".hbs": "Handlebars",
    ".psm1": "PowerShell", ".psd1": "PowerShell", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".mts": "TypeScript", ".cts": "TypeScript", ".cc": "C++", ".cxx": "C++", ".hpp": "C++"
}

# Dependencies, caches and editor settings.
_DEPENDENCY_DIRS = {
    "node_modules", "venv", ".venv", "__pycache__", ".git", ".vscode", ".idea",
    "htmlcov", ".tox", ".pytest_cache", ".mypy_cache"
}
# Usually results of a build or copies of other projects. The report names one that holds source code that git tracks.
_OUTPUT_DIRS = {"env", "dist", "build", "target", "vendor", "coverage"}
SKIP_DIRS = _DEPENDENCY_DIRS | _OUTPUT_DIRS

EXCLUDED_REASON = "Excluded by the person who ran the scan"


def load_gitignore_specs(repo_path: str) -> pathspec.PathSpec | None:
    gitignore_path = Path(repo_path) / ".gitignore"
    if gitignore_path.exists():
        with open(gitignore_path, encoding="utf-8", errors="ignore") as f:
            lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
            return pathspec.PathSpec.from_lines("gitwildmatch", lines)
    return None


def is_code_file(file_path: Path) -> bool:
    if file_path.name.lower() == "dockerfile":
        return True
    return file_path.suffix.lower() in CODE_EXTENSIONS


def detect_language(file_path: Path) -> str:
    name = file_path.name.lower()
    if name == "dockerfile":
        return "Dockerfile"
    return LANGUAGE_MAP.get(file_path.suffix.lower(), "Unknown")


def _skips(name: str) -> bool:
    return name in SKIP_DIRS or name.endswith(".egg-info")


def _is_program(path: Path) -> bool:
    return is_code_file(path) and path.suffix.lower() not in _DATA_EXTENSIONS


def tracked_files(root: Path) -> set[str] | None:
    """The files under `root` that git tracks, or None when it is not in a git checkout. Raises ProcessError.

    The checkout is untrusted, and git runs programs that its settings name.
    Listing files needs none of them, so they are turned off.
    """
    if not any((folder / ".git").exists() for folder in (root, *root.parents)):
        return None
    git = find_program("git")
    if not git:
        raise ProcessError("git is not installed")
    with tempfile.TemporaryDirectory(prefix="clarix_git_", ignore_cleanup_errors=True) as work:
        out = Path(work) / "files"
        try:
            code = execute(
                # In Docker the mounted folder belongs to another user, which git refuses by default.
                [git, "-c", "safe.directory=*", "-c", "core.fsmonitor=false", "-C", str(root), "ls-files", "--cached", "-z"],
                Path(work), 120, None, output=out,
                extra_env={"GIT_ALLOW_PROTOCOL": "none", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
            )
        except OSError as e:
            raise ProcessError(f"it could not be started ({type(e).__name__})") from None
        if code:
            raise ProcessError(f"exit code {code}")
        return {os.fsdecode(name) for name in out.read_bytes().split(b"\0") if name}


class Selection:
    """Which files of a repository get scanned. The rules and the external scanners share it."""

    def __init__(self, root: Path):
        self.root = root
        self._gitignore = load_gitignore_specs(str(root))
        self.git_error = ""
        try:
            self.tracked = tracked_files(root) or set()
        except ProcessError as e:
            self.tracked, self.git_error = set(), str(e)

    def ignores(self, relative: str) -> bool:
        """True when .gitignore names the file. One that git tracks anyway is part of the project."""
        return bool(self._gitignore and relative not in self.tracked and self._gitignore.match_file(relative))

    def hidden_programs(self) -> set[str]:
        """Programs in hidden folders, or with a hidden name, that git tracks."""
        return {
            f for f in self.tracked
            if any(part.startswith(".") for part in f.split("/")) and _is_program(Path(f))
        }

    def left_out_source(self) -> list[tuple[str, str]]:
        """Skipped folders that hold source code that git tracks, as (folder, reason)."""
        count: Counter[str] = Counter()
        for name in self.tracked:
            folders = name.split("/")[:-1]
            depth = next((i for i, folder in enumerate(folders) if _skips(folder)), None)
            if depth is None:
                # A submodule is one entry, without its files.
                if name.split("/")[-1] in _OUTPUT_DIRS and (self.root / name).is_dir():
                    count[f"{name}/"] += 1
                continue
            path = self.root / name
            if folders[depth] in _OUTPUT_DIRS and (is_code_file(path) or path.is_dir()) and path.exists():
                count["/".join(folders[: depth + 1]) + "/"] += 1
        return [
            (folder, f"{n:,} source file{'' if n == 1 else 's'} that git tracks, in a folder that Clarix skips")
            for folder, n in sorted(count.items())
        ]


@dataclass
class Discovery:
    """What a walk of the repository found, including what it left out."""

    files: list[tuple[Path, str, int]] = field(default_factory=list)
    # Source files that should have been scanned but will not be: (path, reason).
    not_scanned: list[tuple[str, str]] = field(default_factory=list)
    # Folders and file types with source code that is not read: (name, reason).
    source_left_out: list[tuple[str, str]] = field(default_factory=list)
    # Left out by design.
    excluded_directories: list[str] = field(default_factory=list)
    hidden_files: int = 0
    gitignored_files: int = 0
    unsupported_files: int = 0


def discover_files(repo_path: str, max_file_size_kb: int, max_files: int | None = None,
                   include_hidden: bool = False, exclude: Sequence[str] = ()) -> Discovery:
    """Walk the repository and list every source file, recording what is left out.

    Links that lead outside the repository are never followed: a scanned
    repository is untrusted and must not be able to pull in other files.

    Files that git tracks are part of the project, so .gitignore does not leave
    them out, and neither does a hidden name when they hold a program.

    `exclude` takes .gitignore-style patterns. Matching source files are listed
    as not scanned, so the report shows what the person chose to leave out.
    """
    root_path = Path(repo_path).resolve()
    selection = Selection(root_path)
    hidden_programs = selection.hidden_programs()
    hidden_folders = {parent.as_posix() for f in hidden_programs for parent in Path(f).parents}
    unread_types: Counter[str] = Counter()
    excluded = pathspec.PathSpec.from_lines("gitwildmatch", exclude)
    found = Discovery()
    for root, dirs, filenames in os.walk(root_path):
        base = Path(root)
        kept = []
        for d in sorted(dirs):
            folder = (base / d).relative_to(root_path).as_posix()
            if _skips(d) or (not include_hidden and d.startswith(".") and folder not in hidden_folders):
                if d != ".git":
                    found.excluded_directories.append(folder)
            else:
                kept.append(d)
        dirs[:] = kept
        for filename in sorted(filenames):
            file_path = base / filename
            rel_path = file_path.relative_to(root_path)
            rel_str = rel_path.as_posix()
            if selection.ignores(rel_str):
                found.gitignored_files += 1
                continue
            if not include_hidden and "/." in f"/{rel_str}" and rel_str not in hidden_programs:
                found.hidden_files += 1
                continue
            if not is_code_file(file_path):
                found.unsupported_files += 1
                if file_path.suffix.lower() in _UNREAD_SOURCE and not excluded.match_file(rel_str):
                    unread_types[file_path.suffix.lower()] += 1
                continue
            if excluded.match_file(rel_str):
                found.not_scanned.append((rel_str, EXCLUDED_REASON))
                continue
            try:
                if not file_path.resolve(strict=True).is_relative_to(root_path):
                    found.not_scanned.append((rel_str, "Link to a file outside the repository"))
                    continue
                if not file_path.is_file():
                    found.not_scanned.append((rel_str, "Not a regular file"))
                    continue
                size = file_path.stat().st_size
            except (OSError, RuntimeError):
                found.not_scanned.append((rel_str, "File could not be read"))
                continue
            if size > max_file_size_kb * 1024:
                found.not_scanned.append((rel_str, f"Larger than the {max_file_size_kb} KB limit"))
                continue
            if max_files is not None and len(found.files) >= max_files:
                found.not_scanned.append((rel_str, f"Over the {max_files}-file limit"))
                continue
            found.files.append((rel_path, detect_language(file_path), size))
    found.source_left_out = selection.left_out_source() + [
        (f"*{suffix}", f"{n:,} file{'' if n == 1 else 's'} of a type that Clarix does not read")
        for suffix, n in sorted(unread_types.items())
    ]
    if selection.git_error and (found.gitignored_files or found.excluded_directories):
        found.source_left_out.append((
            ".git", f"git could not list the files that it tracks ({selection.git_error}), so some of them may be missing here"))
    return found


def no_files_message(discovery: Discovery) -> str:
    if not discovery.not_scanned:
        return "No analyzable code files found."
    path, reason = discovery.not_scanned[0]
    return f"None of the {len(discovery.not_scanned)} source files could be scanned. First: {path} ({reason})."


def read_file_content(file_path: Path) -> str | None:
    """Return the whole file as text, or None if it cannot be read."""
    try:
        data = file_path.read_bytes()
    except OSError:
        return None
    # PowerShell and other Windows tools often write UTF-16.
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    return data.decode(encoding, errors="ignore")


def count_lines(content: str) -> int:
    return len(content.splitlines())


def estimate_tokens(text: str) -> int:
    import math
    return math.ceil(len(text) / 4)
