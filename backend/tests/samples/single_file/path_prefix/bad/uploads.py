"""Files that customers upload. Each customer has a folder, named after the customer number."""
import hashlib
import os
import re
from pathlib import Path

ROOT = Path(os.environ.get("UPLOADS", "/srv/uploads")).resolve()
MAX_SIZE = 20 * 1024 * 1024
TYPES = {".pdf", ".png", ".jpg", ".txt"}


class UploadError(Exception):
    """The message is safe to show."""


def folder_of(customer_number):
    """Customer numbers are whole numbers without leading zeros, such as 17."""
    if not re.fullmatch(r"[1-9][0-9]*", customer_number):
        raise UploadError("There is no such customer.")
    return ROOT / customer_number


def save_upload(customer_number, name, data):
    if len(data) > MAX_SIZE:
        raise UploadError("The file is too large.")
    suffix = Path(name).suffix.lower()
    if suffix not in TYPES:
        raise UploadError("Files of this type are not accepted.")
    folder = folder_of(customer_number)
    folder.mkdir(parents=True, exist_ok=True)
    stored = folder / f"{hashlib.sha256(data).hexdigest()}{suffix}"
    if not stored.exists():
        part = stored.with_suffix(".part")
        part.write_bytes(data)
        part.replace(stored)
    return stored.name


def list_uploads(customer_number):
    folder = folder_of(customer_number)
    if not folder.is_dir():
        return []
    return sorted(p.name for p in folder.iterdir() if p.suffix in TYPES)


def open_upload(customer_number, name):
    """`name` comes from the address of the page, and can have folders in it for older uploads."""
    folder = folder_of(customer_number)
    path = (folder / name).resolve()
    if not str(path).startswith(str(folder)):
        raise UploadError("There is no such file.")
    if not path.is_file():
        raise UploadError("There is no such file.")
    return path.open("rb")


def used_space(customer_number):
    folder = folder_of(customer_number)
    return sum(p.stat().st_size for p in folder.rglob("*") if p.is_file()) if folder.is_dir() else 0
