"""When each identity was last seen by the proxy. Flagsmith keeps only created_date, so retention needs this."""
from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path


class SeenStore:
    def __init__(self, path: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        self._db.execute("create table if not exists seen (env_key text, identifier text, last_seen real, "
                         "primary key (env_key, identifier))")
        self._db.commit()
        self._pending: dict[tuple[str, str], float] = {}
        self._last_flush = time.time()

    def touch(self, env_key: str, identifier: str) -> None:
        with self._lock:
            self._pending[(env_key, identifier)] = time.time()
            if len(self._pending) > 200 or time.time() - self._last_flush > 2:
                self._flush()

    def _flush(self) -> None:
        if self._pending:
            self._db.executemany(
                "insert into seen values (?,?,?) on conflict(env_key, identifier) do update set last_seen=excluded.last_seen",
                [(e, i, t) for (e, i), t in self._pending.items()])
            self._db.commit()
            self._pending.clear()
        self._last_flush = time.time()

    def last_seen(self, env_key: str) -> dict[str, float]:
        with self._lock:
            self._flush()
            return dict(self._db.execute("select identifier, last_seen from seen where env_key=?", (env_key,)))

    def forget(self, env_key: str, identifier: str) -> None:
        with self._lock:
            self._flush()
            self._db.execute("delete from seen where env_key=? and identifier=?", (env_key, identifier))
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._flush()
            self._db.close()
