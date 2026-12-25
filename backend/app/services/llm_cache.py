"""AI replies kept on disk, so the same question is never paid for twice.

Why: a large scan can take hours and cost real money. Each reply is saved as
soon as it arrives. When a scan is resumed after a restart, a cancel or a
failure, files that already have a reply are not sent again. Repeated scans of
unchanged files benefit in the same way.

Storage: the `ai_replies` table (see `database.py`). Replies expire after
`llm_cache_ttl_seconds`, and the oldest go first above `llm_cache_max_entries`.

Cache key: SHA-256 hash of `(PROMPT_VERSION, provider, model, max_tokens,
system_prompt, user_prompt)`. The full prompts are hashed, so changed code or
a changed prompt template is a miss. `PROMPT_VERSION` is a manual way to
ignore every older reply.
"""
from __future__ import annotations

import hashlib
import logging
import sqlite3
import threading
import time

from app.services import database

log = logging.getLogger(__name__)

# Bump this whenever the system prompts in `llm.py` change in a way that
# would change the LLM's output for the same input. Bumping forces a clean
# miss on the next call; the old entries age out via TTL.
PROMPT_VERSION = "v1"

_lock = threading.Lock()  # guards _stats
_stats = {"hits": 0, "misses": 0, "stores": 0, "evictions": 0}


def _make_key(provider: str, model: str, system_prompt: str, user_prompt: str, max_tokens: int) -> str:
    """Hash the cache inputs. Order-sensitive; do not reorder fields."""
    h = hashlib.sha256()
    h.update(PROMPT_VERSION.encode("utf-8"))
    h.update(b"\0")
    h.update(provider.encode("utf-8"))
    h.update(b"\0")
    h.update(model.encode("utf-8"))
    h.update(b"\0")
    h.update(str(max_tokens).encode("utf-8"))
    h.update(b"\0")
    h.update(system_prompt.encode("utf-8"))
    h.update(b"\0")
    h.update(user_prompt.encode("utf-8"))
    return h.hexdigest()


def _is_enabled() -> bool:
    # Lazy import to avoid a hard dependency on Settings at import time
    # (useful when this module is imported in unit tests before app boot).
    from app.core.config import settings

    return bool(settings.llm_cache_enabled)


def _ttl_seconds() -> int:
    from app.core.config import settings

    return int(settings.llm_cache_ttl_seconds)


def _max_entries() -> int:
    from app.core.config import settings

    return int(settings.llm_cache_max_entries)


def get(
    provider: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    max_tokens: int,
) -> str | None:
    """Return a cached response_text for these args, or None on miss / disabled / expired."""
    if not _is_enabled():
        return None
    key = _make_key(provider, model, system_prompt, user_prompt, max_tokens)
    with database.connect() as db:
        row = db.execute(
            "SELECT reply FROM ai_replies WHERE key = ? AND expires_at >= ?", (key, time.time()),
        ).fetchone()
    with _lock:
        _stats["hits" if row else "misses"] += 1
    return row["reply"] if row else None


def set(
    provider: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    max_tokens: int,
    response_text: str,
) -> None:
    """Store response_text under these args. No-op if cache is disabled."""
    if not _is_enabled():
        return
    key = _make_key(provider, model, system_prompt, user_prompt, max_tokens)
    now = time.time()
    try:
        with database.connect() as db:
            db.execute(
                "INSERT OR REPLACE INTO ai_replies (key, expires_at, reply) VALUES (?, ?, ?)",
                (key, now + _ttl_seconds(), response_text),
            )
            evicted = db.execute("DELETE FROM ai_replies WHERE expires_at < ?", (now,)).rowcount
            evicted += db.execute(
                "DELETE FROM ai_replies WHERE key IN "
                "(SELECT key FROM ai_replies ORDER BY expires_at DESC, rowid DESC LIMIT -1 OFFSET ?)",
                (_max_entries(),),
            ).rowcount
    except (OSError, sqlite3.Error) as e:
        # A full disk must not throw away a reply that has been paid for.
        log.warning("AI reply not saved: %s", type(e).__name__)
        return
    with _lock:
        _stats["stores"] += 1
        _stats["evictions"] += evicted


def clear() -> None:
    """Drop every entry. Useful for tests."""
    with database.connect() as db:
        db.execute("DELETE FROM ai_replies")


def size() -> int:
    with database.connect() as db:
        return db.execute("SELECT COUNT(*) FROM ai_replies").fetchone()[0]


def stats() -> dict:
    with _lock:
        return dict(_stats)


def reset_stats() -> None:
    with _lock:
        for k in _stats:
            _stats[k] = 0
