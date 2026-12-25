"""A small JSON file that people change through Clarix, such as their own rules."""
import json
import os
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.core.config import settings


class StoreError(Exception):
    """The file cannot be read. The message is safe to show."""


def in_data_dir(name: str) -> Path:
    """A path in the data folder. Does not create the folder, so that a scan can run on a read-only disk."""
    return Path(settings.data_dir).expanduser() / name


class JsonStore:
    def __init__(self, path: Callable[[], Path]):
        self._path = path
        self._cached: tuple[object, dict[str, Any]] | None = None
        self.lock = threading.RLock()  # hold it from reading to writing

    def read(self) -> dict[str, Any]:
        """The content, or an empty dict when there is no file. Do not change it in place."""
        path = self._path()
        with self.lock:
            try:
                stat = path.stat()
                version = (path, stat.st_mtime_ns, stat.st_size)
                if self._cached and self._cached[0] == version:
                    return self._cached[1]
                data = json.loads(path.read_text(encoding="utf-8"))
            except FileNotFoundError:
                return {}
            except (OSError, ValueError) as e:
                # Going on without it would quietly change what a scan reports.
                raise StoreError(f"{path.name} in the Clarix data folder cannot be read. Repair or delete it.") from e
            if not isinstance(data, dict):
                raise StoreError(f"{path.name} in the Clarix data folder is damaged. Repair or delete it.")
            self._cached = (version, data)
            return data

    def write(self, data: dict[str, Any]) -> None:
        """Replace the file in one step, so that a crash cannot leave half of it."""
        path = self._path()
        with self.lock:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=path.name)
            try:
                with os.fdopen(handle, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2, ensure_ascii=False)
                os.replace(temporary, path)
            except BaseException:
                os.unlink(temporary)
                raise
            self._cached = None
