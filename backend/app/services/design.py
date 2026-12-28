"""Puts the findings of `architecture.py` into words: what is wrong, why it matters, and how to change it step by step."""
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from app.core.models import Design, Place, Severity

_MAX_NAMED = 8


@dataclass
class Description:
    severity: Severity
    description: str
    recommendation: str
    design: Design
    places: list[Place] = field(default_factory=list)


def _and(items: Sequence[str], limit: int = _MAX_NAMED) -> str:
    shown = list(items[:limit])
    if len(items) > limit:
        return f"{', '.join(shown)} and {len(items) - limit} more"
    return " and ".join(filter(None, [", ".join(shown[:-1]), shown[-1]]))


def _wrong_way(f: dict[str, Any]) -> Description:
    imports, part = f["imports"], f["part"]
    others = list(dict.fromkeys(i["part"] for i in imports))
    usual = {i["part"]: i["usual"] for i in imports}
    names = list(dict.fromkeys(n for i in imports for n in i["names"]))
    what = _and(names) if names else f"what this file uses from {_and(others)}"
    reason = f["reason"] or {}
    return Description(
        Severity.LOW,
        f"This file is in {part} and imports {_and([i['file'] for i in imports])}. Usually the direction is the other way: "
        + _and([f"{o} imports from {part} {n} times" for o, n in usual.items()]) + ".",
        f"Move {what} into {part}, or into a place that depends on neither side, and let both sides import it from there. "
        f"If this file is really about {_and(others)}, move the file there instead.",
        Design(
            title=f"{part} depends on {_and(others)}",
            why=f"Code in {part} cannot be changed, tested or reused without {_and(others)}, and each such import makes the next one easier.",
            effort="small" if len(imports) <= 3 else "medium",
            steps=[
                f"Decide whether {what} should be in {part}, or whether this file should be in {_and(others)}.",
                f"Move {names[0] if names else 'one of them'} first, and leave an import in the old place so that nothing breaks.",
                "Change the code that uses it to import from the new place, then remove the import from the old one.",
                *(["Do the same for the rest."] if len(names) > 1 else []),
            ],
            intended=reason.get("text", ""), intended_in=reason.get("file", ""),
        ),
        [Place(file=f["file"], line=i["line"]) for i in imports[1:]] + [Place(file=i["file"]) for i in imports],
    )


def _part_circle(f: dict[str, Any]) -> Description:
    parts, steps, weakest = f["parts"], f["steps"], f["weakest"]
    low, high = weakest["from"], weakest["to"]
    count = next(s["imports"] for s in steps if s["from"] == low and s["to"] == high)
    way = _and([f"{s['from']} imports from {s['to']} {s['imports']} times" for s in steps])
    whole = f"{len(parts)} parts depend on each other in a circle: {_and(parts, 20)}. The shortest way round: " if len(parts) > 2 else ""
    return Description(
        Severity.MEDIUM if count >= 8 else Severity.LOW,
        f"{whole}{way}." if whole else f"These two parts depend on each other: {way}.",
        f"Decide which part is the lower one. The {count} imports from {low} to {high} are the cheapest to remove, so start there: "
        f"move what they need into {low} or into a part that depends on neither, or let {high} pass it in when it calls {low}.",
        Design(
            title=f"{_and(parts, 4)} depend on each other in a circle",
            why="None of these parts can be understood, tested or released alone, and a change in one can break any of the others.",
            effort="large" if len(parts) > 3 or count > 10 else "medium",
            steps=[
                f"List what {low} takes from {high}, in {_and(weakest['files'])}.",
                f"Move data types, constants and helpers that both use into a part that imports neither {low} nor {high}.",
                f"Where {low} calls {high} to get something done, pass the function or object in from {high} instead of importing it.",
                f"When no import from {low} to {high} is left, scan again. Then take the next circle, if there is one.",
            ],
        ),
        [Place(file=file) for file in weakest["files"][1:]],
    )


def _hub(f: dict[str, Any]) -> Description:
    return Description(
        Severity.LOW,
        f"{f['used_by']} files import this one, and it imports {f['uses']} others itself, in {f['lines']:,} lines. "
        "A change in any of those can reach most of the application through it.",
        "Split it by the groups of files that use it, so that each one depends only on what it needs. "
        "If it only passes things on, let the files import from the source.",
        Design(
            title=f"Almost everything goes through {f['file']}",
            why="Such a file is changed for many unrelated reasons. That slows down every change, and causes conflicts and import circles.",
            effort="large" if f["lines"] >= 1000 else "medium",
            steps=[
                "Group what is in this file by who uses it.",
                "Move the group with the fewest imports into a file of its own, and import it here so that existing code keeps working.",
                "Change the code that uses that group to import the new file, and remove the import here.",
                "Repeat until the rest has one purpose.",
            ],
        ),
    )


def _skipped_layer(f: dict[str, Any]) -> Description:
    names = [p["name"] for p in f["places"]]
    many = len(names) > 1
    return Description(
        Severity.LOW,
        f"{_and(names)} {'query' if many else 'queries'} the database in the web layer. {f['through']} other routes and views leave that to files "
        f"such as {f['example']}.",
        "Move the query into a function next to the other queries for the same data, and call that function here.",
        Design(
            title=f"Routes in {f['file']} skip a layer",
            why="Rules that the lower layer applies to every query, such as who may see a record or what counts as deleted, are easy to miss here.",
            effort="small" if len(names) <= 3 else "medium",
            steps=[
                "Look for an existing function that already does this query.",
                "If there is none, move the query as it is into the lower layer, and call it from the route.",
                "Compare it with the other queries for the same data. Add the conditions that they have and this one lacks.",
            ],
        ),
        [Place(file=f["file"], line=p["line"]) for p in f["places"][1:]],
    )


def _settings(f: dict[str, Any]) -> Description:
    return Description(
        Severity.LOW,
        f"This file holds the settings, but {f['files']} other files read environment variables themselves.",
        "Read every variable here, with its type and default, and let the other files import the setting.",
        Design(
            title=f"Settings are read in {f['files']} files besides {f['file']}",
            why="Nobody can see which settings the application has. A missing or misspelled one shows only when that code runs, "
                "and defaults can differ from file to file.",
            effort="small" if f["files"] <= 8 else "medium",
            steps=[
                "List the variables that the other files read, and check whether one of them has several defaults.",
                "Add them to this file one by one, and let the application stop at the start when a required one is missing.",
                "Replace the direct reads with the setting. Code that must run before the settings are loaded can stay as it is.",
            ],
        ),
        [Place(**p) for p in f["places"]],
    )


_DESCRIBE = {
    "wrong-way-dependency": _wrong_way, "part-circle": _part_circle, "hub-file": _hub, "skipped-layer": _skipped_layer,
    "scattered-settings": _settings,
}


def describe(finding: dict[str, Any]) -> Description:
    return _DESCRIBE[finding["rule"]](finding)
