"""File system utilities."""
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pathspec

CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rs", ".cpp", ".c", ".h",
    ".cs", ".rb", ".php", ".swift", ".kt", ".scala", ".r", ".m", ".mm", ".sql",
    ".sh", ".bash", ".ps1", ".yaml", ".yml", ".json", ".xml", ".tf", ".dockerfile",
    ".md", ".rst", ".ini", ".cfg", ".toml"
}

LANGUAGE_MAP = {
    ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript", ".jsx": "React JSX",
    ".tsx": "React TSX", ".java": "Java", ".go": "Go", ".rs": "Rust",
    ".cpp": "C++", ".c": "C", ".h": "C/C++ Header", ".cs": "C#",
    ".rb": "Ruby", ".php": "PHP", ".swift": "Swift", ".kt": "Kotlin",
    ".scala": "Scala", ".r": "R", ".sql": "SQL", ".sh": "Shell",
    ".bash": "Bash", ".ps1": "PowerShell", ".yaml": "YAML", ".yml": "YAML",
    ".json": "JSON", ".xml": "XML", ".tf": "Terraform", ".dockerfile": "Dockerfile",
    ".md": "Markdown", ".rst": "reStructuredText", ".ini": "INI", ".cfg": "Config",
    ".toml": "TOML"
}

SKIP_DIRS = {
    "node_modules", "venv", ".venv", "env", "__pycache__", "dist", "build",
    ".git", ".github", ".vscode", ".idea", "target", "vendor", "coverage",
    "htmlcov", ".tox", ".pytest_cache", ".mypy_cache"
}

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


@dataclass
class Discovery:
    """What a walk of the repository found, including what it left out."""

    files: list[tuple[Path, str, int]] = field(default_factory=list)
    # Source files that should have been scanned but will not be: (path, reason).
    not_scanned: list[tuple[str, str]] = field(default_factory=list)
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

    `exclude` takes .gitignore-style patterns. Matching source files are listed
    as not scanned, so the report shows what the person chose to leave out.
    """
    root_path = Path(repo_path).resolve()
    gitignore = load_gitignore_specs(str(root_path))
    excluded = pathspec.PathSpec.from_lines("gitwildmatch", exclude)
    found = Discovery()
    for root, dirs, filenames in os.walk(root_path):
        base = Path(root)
        kept = []
        for d in sorted(dirs):
            if d in SKIP_DIRS or d.endswith(".egg-info") or (not include_hidden and d.startswith(".")):
                if d != ".git":
                    found.excluded_directories.append((base / d).relative_to(root_path).as_posix())
            else:
                kept.append(d)
        dirs[:] = kept
        for filename in sorted(filenames):
            file_path = base / filename
            rel_path = file_path.relative_to(root_path)
            rel_str = rel_path.as_posix()
            if gitignore and gitignore.match_file(rel_str):
                found.gitignored_files += 1
                continue
            if not include_hidden and filename.startswith("."):
                found.hidden_files += 1
                continue
            if not is_code_file(file_path):
                found.unsupported_files += 1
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
