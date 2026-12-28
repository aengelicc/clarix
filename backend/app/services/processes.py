"""Starts other programs, such as scanners, without giving them Clarix's keys."""
import contextlib
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path


class ProcessError(Exception):
    """The program did not finish. The message is safe to show."""


class Cancelled(Exception):
    pass


_KEPT_VARIABLES = {
    "PATH", "HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "APPDATA",
    "LOCALAPPDATA", "PROGRAMDATA", "PATHEXT", "COMSPEC", "LANG", "LC_ALL", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY",
}


def find_program(name: str) -> str | None:
    """Like shutil.which, but never looks in the current folder.

    On Windows shutil.which starts there, and that folder can be the untrusted
    repository, which could contain its own gitleaks.exe.
    """
    endings = os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if sys.platform == "win32" else [""]
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        if not os.path.isabs(folder):
            continue
        for ending in endings:
            path = os.path.join(folder, name + ending)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                return path
    return None


def _environment(command: list[str]) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() in _KEPT_VARIABLES}
    # njsscan looks for semgrep on PATH, and pipx or uv put it next to njsscan's real location.
    env["PATH"] = os.pathsep.join([str(Path(command[0]).resolve().parent), env.get("PATH", "")])
    return env | {"PYTHONUTF8": "1", "NO_COLOR": "1", "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}


def _kill(process: subprocess.Popen) -> None:
    """Stop the program and everything it started."""
    if sys.platform == "win32":
        taskkill = os.path.join(os.environ["SYSTEMROOT"], "System32", "taskkill.exe")
        subprocess.run([taskkill, "/F", "/T", "/PID", str(process.pid)], capture_output=True, check=False)
    else:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
    process.wait()


def execute(command: list[str], work: Path, timeout: float, cancel: threading.Event | None,
            output: Path | None = None, extra_env: dict[str, str] | None = None) -> int:
    """Run a program in an empty folder and return its exit code.

    What it prints goes to `work`/log.txt, or its normal output to `output`.
    """
    empty = work / "empty"
    empty.mkdir(exist_ok=True)
    with open(work / "log.txt", "wb") as log, open(output or os.devnull, "wb") as out:
        process = subprocess.Popen(
            command, cwd=empty, env=_environment(command) | (extra_env or {}), stdin=subprocess.DEVNULL, stdout=out if output else log, stderr=log,
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout
        try:
            while True:
                try:
                    return process.wait(timeout=0.2)
                except subprocess.TimeoutExpired:
                    if cancel and cancel.is_set():
                        raise Cancelled from None
                    if time.monotonic() > deadline:
                        raise ProcessError(f"stopped after {timeout:.0f} seconds") from None
        finally:
            if process.poll() is None:
                _kill(process)


