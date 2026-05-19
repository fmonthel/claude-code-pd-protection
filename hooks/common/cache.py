"""L1: per-process LRU cache for inventory lookups within a single hook invocation."""
from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Entry:
    env: str        # "production" | "non_production" | "unknown"
    source: str
    raw: dict
    fetched_at: float
    soft_expires_at: float
    hard_expires_at: float


class LRU:
    def __init__(self, maxsize: int = 1024) -> None:
        self._max = maxsize
        self._data: "OrderedDict[tuple[str, str], Entry]" = OrderedDict()

    def get(self, key: tuple[str, str]) -> Optional[Entry]:
        e = self._data.get(key)
        if e is None:
            return None
        if time.time() >= e.hard_expires_at:
            self._data.pop(key, None)
            return None
        self._data.move_to_end(key)
        return e

    def put(self, key: tuple[str, str], entry: Entry) -> None:
        self._data[key] = entry
        self._data.move_to_end(key)
        while len(self._data) > self._max:
            self._data.popitem(last=False)

    def __len__(self) -> int:
        return len(self._data)
