"""Look for newer editions of frameworks, newer rules and newer scanners.

It only looks. Nothing is downloaded or changed, so the results of a scan never
change unless a person updates Clarix or a scanner. It reads three kinds of
public pages:

- the page or register where a publisher lists its editions (`watch` in the
  files in app/data/frameworks). Not every publisher has one a program can read.
- changes.json of the newest Clarix, to say what an update brings.
- the package lists that the scanners are published in.

Whatever cannot be read is reported as not checked, never as up to date.
"""
import hashlib
import json
import logging
import os
import re
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from app.core.config import settings
from app.services.external_scanners import SCANNERS, Scanner, installed_version
from app.services.frameworks import CURRENT, Framework
from app.services.json_store import JsonStore, StoreError, in_data_dir

log = logging.getLogger(__name__)

_DATA = Path(__file__).parent.parent / "data"
_NEWEST_CLARIX = "https://raw.githubusercontent.com/aengelicc/clarix/main/backend/app/data/changes.json"
_PACKAGES: dict[str, tuple[str, Callable[[Any], str]]] = {
    "pypi": ("https://pypi.org/pypi/{}/json", lambda d: d["info"]["version"]),
    "npm": ("https://registry.npmjs.org/{}/latest", lambda d: d["version"]),
    "github": ("https://api.github.com/repos/{}/releases/latest", lambda d: d["tag_name"]),
}
_TIMEOUT = 10  # seconds
_MOST_BYTES = 20_000_000
_EVERY = timedelta(days=1)


class Change(BaseModel):
    version: str  # the day, and .2 and so on for more on one day
    text: str


class Changes(BaseModel):
    """changes.json: what the rules and frameworks of a version of Clarix are."""

    version: str
    digest: str
    frameworks: dict[str, str]  # edition by family
    changes: list[Change]


# "newer": there is something newer. "current": there is not. "unknown": it could not be checked.
State = Literal["newer", "current", "unknown"]


class Checked(BaseModel):
    id: str
    name: str
    state: State
    text: str
    source: str = ""


class ScannerVersion(Checked):
    installed: str | None = None
    tested: str = ""
    latest: str = ""


class RulesVersion(Checked):
    changes: list[Change] = Field(default_factory=list)  # that an update brings


class UpdateReport(BaseModel):
    at: datetime
    rules: RulesVersion
    frameworks: list[Checked]
    scanners: list[ScannerVersion]

    def newer(self) -> list[Checked]:
        return [c for c in (self.rules, *self.frameworks, *self.scanners) if c.state == "newer"]


class NotRead(Exception):
    """The message says why, for people."""


def digest() -> str:
    """Of the rules and frameworks, so that a test notices a change without a new version."""
    files = sorted([_DATA / "rules.json", *(_DATA / "frameworks").glob("*.json")])
    text = "".join(f.name + f.read_text(encoding="utf-8") for f in files)  # the same with any line endings
    return hashlib.sha256(text.encode()).hexdigest()


@cache
def installed() -> Changes:
    return Changes.model_validate_json((_DATA / "changes.json").read_text(encoding="utf-8"))


# --- reading -----------------------------------------------------------------------


def _read(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "clarix", "Accept": "*/*"})
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:  # nosec B310 - only the fixed https addresses above
            return response.read(_MOST_BYTES).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raise NotRead(f"the site answered with error {e.code}") from None
    except (OSError, ValueError, EOFError) as e:
        log.info("Update check: %s: %s", url.split("?")[0], e)
        raise NotRead("the site could not be reached") from None
    except Exception as e:  # http.client has errors of its own
        log.info("Update check: %s: %r", url.split("?")[0], e)
        raise NotRead("the answer of the site could not be read") from None


def _order(version: str) -> tuple[int, ...]:
    parts = [int(n) for n in re.findall(r"\d+", version)]
    while parts and not parts[-1]:  # 4.0 is 4
        parts.pop()
    return tuple(parts)


# --- frameworks and rules ----------------------------------------------------------


def _newest_clarix(read: Callable[[str], str]) -> Changes:
    try:
        return Changes.model_validate_json(read(_NEWEST_CLARIX))
    except ValidationError:
        raise NotRead("its list of changes could not be read") from None


def _rules(newest: Changes | NotRead) -> RulesVersion:
    ours = installed()
    result = RulesVersion(id="rules", name="Rules and framework files", state="current", source=_NEWEST_CLARIX,
                          text=f"You have the newest ones ({ours.version}).")
    if isinstance(newest, NotRead):
        result.state, result.text = "unknown", f"You have version {ours.version}. Could not check for a newer one: {newest}."
    elif _order(newest.version) > _order(ours.version):
        result.state = "newer"
        result.text = f"You have version {ours.version}, and {newest.version} is available. Update Clarix to use it."
        result.changes = [c for c in newest.changes if _order(c.version) > _order(ours.version)]
    return result


def _published(framework: Framework, read: Callable[[str], str]) -> tuple[State, str]:
    """What the publisher says."""
    page = read(framework.watch["url"].replace("{checked}", framework.checked))
    if pattern := framework.watch.get("pattern"):
        editions = re.findall(pattern, re.sub(r"<[^>]*>", "", page), re.IGNORECASE)
        if not editions:
            raise NotRead("the publisher's page no longer names an edition where it did")
        newest = max(editions, key=_order)
        if _order(newest) > _order(framework.edition):
            return "newer", newest
        if _order(newest) < _order(framework.edition):
            raise NotRead("the publisher's page does not name the edition that Clarix uses")
        return "current", ""
    try:
        data = json.loads(page)
        documents = [f"{d['title']} ({d['type']}, {d['publication_date']})"
                     for d in (data["results"] if data["count"] else []) if d["publication_date"] > framework.checked]
    except (ValueError, KeyError, TypeError):
        raise NotRead("the answer of the register could not be read") from None
    return ("newer", "; ".join(documents)) if documents else ("current", "")


def _framework(framework: Framework, newest: Changes | NotRead, read: Callable[[str], str]) -> Checked:
    result = Checked(id=framework.id, name=framework.name, state="unknown", text="", source=framework.source)
    theirs = newest.frameworks.get(framework.family, "") if isinstance(newest, Changes) else ""
    if _order(theirs) > _order(framework.edition):
        result.state, result.text = "newer", f"Edition {theirs} is in the newest Clarix. Update Clarix to use it."
        return result
    by_hand = f"A person last compared it with the publisher on {framework.checked}."
    if not framework.watch:
        result.text = f"The publisher has no list that Clarix can read. {by_hand}"
        return result
    try:
        result.state, found = _published(framework, read)
    except NotRead as e:
        result.text = f"Could not check: {e}. {by_hand}"
        return result
    if result.state == "current":
        result.text = "The publisher lists nothing newer."
    elif framework.watch.get("pattern"):
        result.text = (f"The publisher lists edition {found}, and Clarix has no checks for it yet. Scans go on with "
                       f"{framework.edition}. A new edition needs its controls, and often new checks, added to Clarix.")
    else:
        result.text = f"New documents about it since {framework.checked}, which may change it: {found}. Clarix does not know them yet."
    return result


# --- scanners ----------------------------------------------------------------------


def osv_data_age() -> int | None:
    """The days since the offline vulnerability data was last downloaded, or None when there is none."""
    caches = {"win32": os.environ.get("LOCALAPPDATA") or "~/AppData/Local", "darwin": "~/Library/Caches"}
    folder = os.environ.get("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY") or caches.get(sys.platform) or os.environ.get("XDG_CACHE_HOME") or "~/.cache"
    try:
        times = [f.stat().st_mtime for f in Path(folder).expanduser().glob("osv-*/*/all.zip")]
    except OSError:
        return None
    return (datetime.now(UTC) - datetime.fromtimestamp(min(times), UTC)).days if times else None


def _scanner(scanner: Scanner, read: Callable[[str], str]) -> ScannerVersion:
    result = ScannerVersion(id=scanner.id, name=scanner.name, state="unknown", text="",
                            installed=installed_version(scanner), tested=scanner.tested)
    kind, _, package = scanner.latest.partition(":")
    address, version_in = _PACKAGES[kind]
    result.source = address.format(package)
    problem = ""
    try:
        result.latest = str(version_in(json.loads(read(result.source)))).removeprefix("v")
    except NotRead as e:
        problem = str(e)
    except (ValueError, KeyError, TypeError):
        problem = "the answer of the site could not be read"
    if result.installed is None:
        result.text = f"Not installed. Install it with: {scanner.install_command()}"
    elif problem:
        result.text = f"Could not check for a newer version: {problem}."
    elif not result.installed:
        result.text = "It does not say which version it is."
    elif _order(result.latest) > _order(result.installed):
        result.state = "newer"
        result.text = ("In Docker it comes with Clarix, so a newer Clarix image brings it." if os.environ.get("CLARIX_IN_DOCKER") else "Update it the way you installed it.")
        if _order(result.latest) > _order(result.tested):
            result.text += f" Clarix is tested with {result.tested}."
    else:
        result.state, result.text = "current", "You have the newest version."
    if scanner.id == "osv-scanner" and settings.osv_offline:
        age = osv_data_age()
        result.text += (" No offline vulnerability data is downloaded yet." if age is None else
                        f" The oldest offline vulnerability data was downloaded {age} {'day' if age == 1 else 'days'} ago.")
    return result


# --- the check ---------------------------------------------------------------------

_saved = JsonStore(lambda: in_data_dir("updates.json"))
_checking = threading.Lock()


def check(read: Callable[[str], str] | None = None) -> UpdateReport:
    """Look now, and keep the answer."""
    read = cache(read or _read)  # two frameworks share a page
    with ThreadPoolExecutor(max_workers=8) as pool:
        scanners = [pool.submit(_scanner, s, read) for s in SCANNERS if s.latest]
        newest: Changes | NotRead
        try:
            newest = _newest_clarix(read)
        except NotRead as e:
            newest = e
        frameworks = [pool.submit(_framework, f, newest, read) for f in CURRENT.values()]
        report = UpdateReport(at=datetime.now(UTC), rules=_rules(newest), frameworks=[f.result() for f in frameworks],
                              scanners=[s.result() for s in scanners])
    try:
        _saved.write({"version": installed().version, "report": report.model_dump(mode="json")})
    except OSError as e:
        log.warning("The result of the update check could not be saved: %s", e)
    return report


def last() -> UpdateReport | None:
    """The answer of the last check, unless Clarix or a scanner that it names was updated since."""
    try:
        saved = _saved.read()
        report = UpdateReport(**saved["report"]) if saved.get("version") == installed().version else None
    except (StoreError, ValidationError, KeyError, TypeError):
        return None  # it is only a copy, and the next check replaces it
    return None if report and _scanner_changed(report) else report


def _scanner_changed(report: UpdateReport) -> bool:
    """Whether a scanner that was old or missing is not any more. Asks only those, because some take seconds to answer."""
    before = {s.id: s.installed for s in report.scanners if s.state == "newer" or s.installed is None}
    scanners = [s for s in SCANNERS if s.id in before]
    with ThreadPoolExecutor(max_workers=8) as pool:
        return any(version != before[s.id] for s, version in zip(scanners, pool.map(installed_version, scanners), strict=True))


def daily() -> UpdateReport | None:
    """The last answer, after looking again when it is more than a day old and the person allows it."""
    with _checking:
        report = last()
        if not settings.update_check or report and datetime.now(UTC) - report.at < _EVERY:
            return report
        return check()


def note() -> str:
    """One line for a scan, from the last check. It does not look, so a scan needs no network."""
    report = last()
    if not report or not (names := [c.name for c in report.newer()]):
        return ""
    return f"On {date.fromtimestamp(report.at.timestamp())} there was something newer for: {', '.join(names)}. See `clarix frameworks --check` and `clarix scanners --check`."
