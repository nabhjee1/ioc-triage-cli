from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any


class TTLCache:
    """Simple JSON-backed cache with time-to-live (TTL) expiration."""

    def __init__(self, path: str | Path = ".cache.json", ttl_seconds: int = 86400) -> None:
        self.path = Path(path)
        self.ttl_seconds = ttl_seconds
        self._data: dict[str, dict[str, Any]] = self._load()

    def _load(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists():
            return {}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except (OSError, json.JSONDecodeError):
            # Start fresh if the cache file is corrupted or unreadable
            return {}

    def _save(self) -> None:
        self.path.write_text(json.dumps(self._data, indent=2), encoding="utf-8")

    def get(self, key: str) -> Any | None:
        entry = self._data.get(key)
        if not entry:
            return None
        cached_at = entry.get("cached_at", 0)
        if time.time() - cached_at > self.ttl_seconds:
            return None
        return entry.get("value")

    def set(self, key: str, value: Any) -> None:
        self._data[key] = {
            "cached_at": time.time(),
            "value": value,
        }
        self._save()

# __init__(path, ttl_seconds) (Setup & Load)
# path: Where the cache lives on disk (.cache.json, which is in .gitignore so you don't commit API responses).
# ttl_seconds: How long an entry stays "fresh" before expiring (86400 = 24 hours).
# self._data: Loads existing entries into memory once when the CLI starts so lookups are fast.
# _load() (Safe Read from Disk)
# If .cache.json doesn't exist yet, returns {}.
# Parses JSON and checks isinstance(raw, dict).
# If the file is missing, unreadable, or corrupted JSON, catches (OSError, json.JSONDecodeError) and returns {} instead of crashing your triage run.
# _save() (Persist Back to Disk)
# Writes self._data to .cache.json with indent=2 and encoding="utf-8" so it's human-readable if you ever inspect it.
# get(key) (Lookup with Expiration)
# Looks up key (for example, vt:ip:185.220.101.4).
# Checks time.time() - cached_at > self.ttl_seconds.
# If it's too old, returns None so the enricher fetches a fresh result.
# Otherwise, returns the cached value without spending API quota.
# set(key, value) (Store & Timestamp)
# Saves {"cached_at": time.time(), "value": value} under key and immediately calls _save().