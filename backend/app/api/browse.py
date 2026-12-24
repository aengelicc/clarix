"""Native folder picker endpoint (macOS via osascript)."""
import subprocess
import sys

from fastapi import APIRouter, HTTPException, Request

from app.core.auth import is_local_request

router = APIRouter()


def _run_macos_browse() -> dict:
    # Local bind avoids mypy's strict-mode narrowing of `sys.platform` as a
    # constant — keeps the `if raise` path reachable to the type checker.
    platform: str = sys.platform
    if platform != "darwin":
        raise HTTPException(status_code=400, detail="Folder browser only supported on macOS")
    result = subprocess.run(
        ["osascript", "-e",
         'tell app "Finder" to set f to choose folder\nreturn POSIX path of f'],
        capture_output=True, text=True, timeout=120,
    )
    if result.returncode != 0:
        raise HTTPException(status_code=204, detail="No folder selected")
    return {"path": result.stdout.strip()}


@router.post("/browse-folder")
def browse_folder(request: Request) -> dict:
    if not is_local_request(request):
        raise HTTPException(status_code=403, detail="Folder browser is only accessible from localhost")
    return _run_macos_browse()
