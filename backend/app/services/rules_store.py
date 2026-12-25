"""The rules: the built-in ones that ship with Clarix, and the person's own changes.

Built-in rules are read from the installed package and never written there, so
an upgrade brings new rules without losing changes. Changes and custom rules
are kept in the data folder.
"""
import json
import logging
import uuid
from functools import lru_cache
from pathlib import Path

import regex

from app.core.models import SecurityRule, SecurityRuleCreate, SecurityRuleUpdate
from app.services.json_store import JsonStore, in_data_dir

log = logging.getLogger(__name__)

_BUILTIN_FILE = Path(__file__).parent.parent / "data" / "rules.json"

# {"changed": {built-in rule id: {field: value}}, "custom": [rule, ...]}
_changes = JsonStore(lambda: in_data_dir("rules.json"))


@lru_cache(maxsize=1)
def _builtin() -> dict[str, SecurityRule]:
    return {r["id"]: SecurityRule(**r) for r in json.loads(_BUILTIN_FILE.read_text(encoding="utf-8"))}


def _load() -> list[SecurityRule]:
    changes = _changes.read()
    changed = changes.get("changed", {})
    return [
        *(rule.model_copy(update=SecurityRuleUpdate(**changed[id_]).model_dump(exclude_none=True))
          if id_ in changed else rule for id_, rule in _builtin().items()),
        *(SecurityRule(**r) for r in changes.get("custom", [])),
    ]


def _save(rules: list[SecurityRule]) -> None:
    changed = {}
    for rule in rules:
        if rule.builtin:
            shipped = _builtin()[rule.id].model_dump(mode="json")
            patch = {k: v for k, v in rule.model_dump(mode="json").items() if v != shipped[k]}
            if patch:
                changed[rule.id] = patch
    _changes.write({"changed": changed, "custom": [r.model_dump(mode="json") for r in rules if not r.builtin]})


def get_all_rules() -> list[SecurityRule]:
    return _load()


def get_active_rules(scanner: str | None = None) -> list[SecurityRule]:
    return [r for r in _load() if r.enabled and scanner in (None, r.scanner)]


# Inputs that tend to trigger catastrophic backtracking. This rejects obvious
# mistakes early; the per-search timeout in scanner_common is what bounds a
# rule that gets past it.
_PROBES = tuple(c * n + "!" for c in ("a", "b", "x", "0", " ", "ab", "a ", "=") for n in (30, 5000))


def _validate_pattern(pattern: str) -> None:
    try:
        compiled = regex.compile(pattern)
    except regex.error as exc:
        raise ValueError(f"Invalid regex: {exc}") from exc
    try:
        for probe in _PROBES:
            compiled.search(probe, timeout=0.5)
    except TimeoutError:
        raise ValueError("Pattern rejected: timed out on test input (potential ReDoS)") from None


def add_rule(create: SecurityRuleCreate) -> SecurityRule:
    _validate_pattern(create.pattern)
    rule = SecurityRule(id=str(uuid.uuid4()), builtin=False, **create.model_dump())
    with _changes.lock:
        _save([*_load(), rule])
    log.info("Rule %s added", rule.id)
    return rule


def _find(rules: list[SecurityRule], rule_id: str) -> SecurityRule:
    for rule in rules:
        if rule.id == rule_id:
            return rule
    raise KeyError(rule_id)


def update_rule(rule_id: str, update: SecurityRuleUpdate) -> SecurityRule:
    if update.pattern is not None:
        _validate_pattern(update.pattern)
    with _changes.lock:
        rules = _load()
        updated = _find(rules, rule_id).model_copy(update=update.model_dump(exclude_none=True))
        _save([updated if r.id == rule_id else r for r in rules])
    log.info("Rule %s changed: %s", rule_id, ", ".join(sorted(update.model_fields_set)))
    return updated


def delete_rule(rule_id: str) -> None:
    with _changes.lock:
        rules = _load()
        if _find(rules, rule_id).builtin:
            raise ValueError(f"Built-in rule '{rule_id}' cannot be deleted; use update to disable it.")
        _save([r for r in rules if r.id != rule_id])
    log.info("Rule %s deleted", rule_id)


def bulk_update_enabled(enabled: bool) -> list[SecurityRule]:
    with _changes.lock:
        updated = [r.model_copy(update={"enabled": enabled}) for r in _load()]
        _save(updated)
    log.info("All rules turned %s", "on" if enabled else "off")
    return updated
