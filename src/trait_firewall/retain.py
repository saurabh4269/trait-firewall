"""Delete identities nobody has seen for a while.

Flagsmith keeps only an identity's created_date. The firewall records last_seen for every identity it
forwards, so retention can use real activity. Identities the firewall never saw fall back to created_date
(read from Postgres with --db), or are left alone.
"""
from __future__ import annotations

import datetime as dt
import time
from dataclasses import dataclass

from .flagsmith import Flagsmith
from .store import SeenStore


@dataclass
class RetainRow:
    environment: str
    total: int
    expired: int
    unknown: int
    deleted: int = 0


def retain(fs: Flagsmith, days: int, store_path: str | None, dsn: str | None = None, apply: bool = False,
           now: float | None = None) -> list[RetainRow]:
    now = now or time.time()
    cutoff = now - days * 86400
    store = SeenStore(store_path) if store_path else None
    created: dict[tuple[str, str], float] = {}
    if dsn:
        import psycopg
        with psycopg.connect(dsn) as conn:
            conn.execute("set transaction read only")
            for key, ident, cd in conn.execute(
                    "select e.api_key, i.identifier, i.created_date from environments_identity i "
                    "join environments_environment e on e.id = i.environment_id"):
                created[(key, ident)] = cd.timestamp()
    rows: list[RetainRow] = []
    for p in fs.projects():
        for env in fs.environments(p["id"]):
            key = env["api_key"]
            seen = store.last_seen(key) if store else {}
            row = RetainRow(f"{p['name']} / {env['name']}", 0, 0, 0)
            to_delete = []
            for ident in fs.identities(key):
                row.total += 1
                ts = seen.get(ident["identifier"]) or created.get((key, ident["identifier"]))
                if ts is None:
                    row.unknown += 1
                elif ts < cutoff:
                    row.expired += 1
                    to_delete.append(ident)
            if apply:
                for ident in to_delete:
                    fs.delete_identity(key, ident["id"])
                    if store:
                        store.forget(key, ident["identifier"])
                    row.deleted += 1
            rows.append(row)
    if store:
        store.close()
    return rows


def fmt_age(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d")
