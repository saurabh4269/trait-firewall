"""Find personal data stored in a Flagsmith instance.

API mode reads what the Admin API shows: identity identifiers, traits and segment rules.
DB mode (self-hosted only) reads Flagsmith's Postgres directly, read-only, and also finds the places
the API does not show: the audit log, segment rule history, experiment events, raw flag evaluations
and cohort memberships.
"""
from __future__ import annotations

import datetime as dt
import json
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

from . import detect
from .flagsmith import Flagsmith, iter_conditions, trait_value

LOCATIONS = {
    "identifier": ("Identity identifiers", "environments_identity.identifier"),
    "trait": ("Identity traits", "environments_trait"),
    "segment": ("Segment rules", "segments_condition.value"),
    "segment_history": ("Segment rule history", "segments_historicalcondition.value"),
    "event_identifier": ("Experiment events: identifier", "experimentation_sdkexperimentationevent.identifier"),
    "event_traits": ("Experiment events: traits", "experimentation_sdkexperimentationevent.traits"),
    "event_metadata": ("Experiment events: metadata", "experimentation_sdkexperimentationevent.metadata"),
    "audit": ("Audit log", "audit_auditlog.log"),
    "evaluation": ("Raw flag evaluations", "app_analytics_featureevaluationraw.identity_identifier"),
    "cohort": ("Cohort memberships", "cohorts_cohortmembership.identifier"),
}
HIDDEN_IN_UI = {"segment_history", "event_identifier", "event_traits", "event_metadata", "audit", "evaluation", "cohort"}

SUGGEST = {
    "email": "derive email_domain (original as transient)",
    "phone": "derive phone_country, or drop",
    "name": "drop, or hash if a rule needs exact matches",
    "birth_date": "derive age_band",
    "address": "drop, or keep only city as transient",
    "ip": "derive ip_prefix, or drop",
    "national_id": "drop (never needed for targeting)",
    "card": "drop (never needed for targeting)",
    "location": "transient",
}


@dataclass
class Finding:
    location: str
    environment: str
    key: str
    kind: str
    source: str
    count: int = 0
    people: set[str] = field(default_factory=set)
    samples: list[str] = field(default_factory=list)

    def add(self, sample: str, person: str | None) -> None:
        self.count += 1
        if person:
            self.people.add(person)
        m = detect.mask(sample)
        if len(self.samples) < 3 and m not in self.samples:
            self.samples.append(m)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["people"] = len(self.people)
        d["location_label"], d["table"] = LOCATIONS[self.location]
        d["hidden_in_ui"] = self.location in HIDDEN_IN_UI
        fits = self.source == "key" or detect.key_kind(self.key) == self.kind
        d["suggestion"] = ((SUGGEST.get(self.kind, "transient") if fits else "transient (free text with personal data inside)")
                           if self.location == "trait" else "")
        if self.location == "identifier":
            d["suggestion"] = "identifier: hash_if_pii"
        return d


@dataclass
class ScanResult:
    target: str
    mode: str
    started: str
    findings: dict[tuple, Finding] = field(default_factory=dict)
    totals: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    environments: list[str] = field(default_factory=list)
    people: set[str] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)
    trait_keys: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(lambda: defaultdict(int)))

    def hit(self, location: str, env: str, key: str, h: detect.Hit, person: str | None) -> None:
        k = (location, env, key, h.kind, h.source)
        f = self.findings.get(k)
        if f is None:
            f = self.findings[k] = Finding(location, env, key, h.kind, h.source)
        f.add(h.match, person)
        if person:
            self.people.add(f"{env}:{person}")

    def to_dict(self) -> dict:
        rows = sorted((f.to_dict() for f in self.findings.values()),
                      key=lambda d: (list(LOCATIONS).index(d["location"]), -d["count"]))
        by_loc: dict[str, int] = defaultdict(int)
        for r in rows:
            by_loc[r["location"]] += r["count"]
        return {
            "target": self.target, "mode": self.mode, "started": self.started,
            "finished": _now(), "environments": self.environments,
            "totals": dict(self.totals), "people_affected": len(self.people),
            "values_found": sum(r["count"] for r in rows),
            "hidden_values": sum(r["count"] for r in rows if r["hidden_in_ui"]),
            "by_location": [{"location": k, "label": LOCATIONS[k][0], "count": v,
                             "hidden_in_ui": k in HIDDEN_IN_UI} for k, v in by_loc.items()],
            "findings": rows, "notes": self.notes,
            "stored_trait_keys": {k: dict(v) for k, v in self.trait_keys.items()},
        }


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def _scan_text(res: ScanResult, location: str, env: str, key: str, value: Any, person: str | None) -> None:
    for h in detect.value_hits(value):
        res.hit(location, env, key, h, person)


def _scan_trait(res: ScanResult, location: str, env: str, key: str, value: Any, person: str | None) -> None:
    for h in detect.classify(key, value):
        res.hit(location, env, key, h, person)


# ---------------------------------------------------------------- API mode
def scan_api(fs: Flagsmith, project_ids: Iterable[int] | None = None, max_identities: int = 5000) -> ScanResult:
    res = ScanResult(target=fs.url, mode="api", started=_now())
    projects = fs.projects()
    if project_ids:
        projects = [p for p in projects if p["id"] in set(project_ids)]
    for p in projects:
        for c, path in _segment_conditions(fs, p["id"]):
            res.totals["segment_conditions"] += 1
            seg = f"segment {c['_segment']}"
            for v in str(c.get("value") or "").split(","):
                _scan_text(res, "segment", p["name"], f"{seg}: {c.get('property')}", v.strip(), None)
        for env in fs.environments(p["id"]):
            ename = f"{p['name']} / {env['name']}"
            res.environments.append(ename)
            n = 0
            for ident in fs.identities(env["api_key"]):
                n += 1
                if n > max_identities:
                    res.notes.append(f"{ename}: stopped after {max_identities} identities (use --db for full scans)")
                    break
                res.totals["identities"] += 1
                identifier = ident["identifier"]
                _scan_text(res, "identifier", ename, "identifier", identifier, identifier)
                for t in fs.traits(env["api_key"], ident["id"]):
                    res.totals["traits"] += 1
                    res.trait_keys[ename][t["trait_key"]] += 1
                    _scan_trait(res, "trait", ename, t["trait_key"], trait_value(t), identifier)
    res.notes.append("API mode cannot see the audit log, rule history, experiment events or raw evaluations. "
                     "Self-hosted? Add --db for a full scan.")
    return res


def _segment_conditions(fs: Flagsmith, project_id: int):
    for s in fs.segments(project_id):
        for c, path in iter_conditions(s.get("rules") or []):
            yield {**c, "_segment": s["name"]}, path


# ---------------------------------------------------------------- DB mode
def scan_db(dsn: str, max_rows: int = 200_000) -> ScanResult:
    import psycopg

    res = ScanResult(target=_safe_dsn(dsn), mode="db", started=_now())
    with psycopg.connect(dsn, autocommit=False) as conn:
        conn.execute("set transaction read only")
        cur = conn.cursor()
        envs = {r[0]: (r[1], r[2]) for r in cur.execute(
            "select e.id, p.name || ' / ' || e.name, e.api_key from environments_environment e "
            "join projects_project p on p.id = e.project_id where e.deleted_at is null")}
        env_by_key = {k: n for (n, k) in envs.values()}
        res.environments = sorted(n for n, _ in envs.values())
        projects = dict(cur.execute("select id, name from projects_project"))

        for env_id, ident_id, identifier in cur.execute(
                "select environment_id, id, identifier from environments_identity limit %s", (max_rows,)):
            res.totals["identities"] += 1
            _scan_text(res, "identifier", envs.get(env_id, ("?",))[0], "identifier", identifier, identifier)

        for env_id, identifier, key, vtype, s, i, f, b in cur.execute(
                "select i.environment_id, i.identifier, t.trait_key, t.value_type, t.string_value, t.integer_value, "
                "t.float_value, t.boolean_value from environments_trait t join environments_identity i "
                "on i.id = t.identity_id limit %s", (max_rows,)):
            res.totals["traits"] += 1
            res.trait_keys[envs.get(env_id, ("?",))[0]][key] += 1
            v = {"int": i, "float": f, "bool": b}.get(vtype, s)
            _scan_trait(res, "trait", envs.get(env_id, ("?",))[0], key, v, identifier)

        seg_sql = (
            "with recursive r(id, segment_id) as (select id, segment_id from segments_segmentrule where segment_id is not null "
            "union all select c.id, r.segment_id from segments_segmentrule c join r on c.rule_id = r.id) "
            "select s.project_id, s.name, c.property, c.value from {table} c join r on r.id = c.rule_id "
            "join segments_segment s on s.id = r.segment_id where s.version_of_id is null or s.version_of_id = s.id")
        for loc, table in (("segment", "segments_condition"), ("segment_history", "segments_historicalcondition")):
            for pid, sname, prop, value in cur.execute(seg_sql.format(table=table)):
                res.totals[f"{loc}_conditions"] += 1
                for v in str(value or "").split(","):
                    _scan_text(res, loc, projects.get(pid, "?"), f"segment {sname}: {prop}", v.strip(), None)

        for env_key, identifier, traits, metadata in cur.execute(
                "select environment_key, identifier, traits, metadata from experimentation_sdkexperimentationevent "
                "order by id desc limit %s", (max_rows,)):
            res.totals["experiment_events"] += 1
            ename = env_by_key.get(env_key, env_key[:6] + "…")
            _scan_text(res, "event_identifier", ename, "identifier", identifier, identifier)
            for k, v in _json_items(traits):
                _scan_trait(res, "event_traits", ename, k, v, identifier)
            for k, v in _json_items(metadata):
                _scan_text(res, "event_metadata", ename, k, v, identifier)

        for env_id, pid, log in cur.execute(
                "select environment_id, project_id, log from audit_auditlog order by id desc limit %s", (max_rows,)):
            res.totals["audit_entries"] += 1
            where = envs.get(env_id, (projects.get(pid, "organisation"),))[0]
            _scan_text(res, "audit", where, "log", log, None)

        for env_id, identifier in _maybe(cur, "select environment_id, identity_identifier from "
                                               "app_analytics_featureevaluationraw where identity_identifier is not null "
                                               "limit %s", (max_rows,)):
            res.totals["raw_evaluations"] += 1
            _scan_text(res, "evaluation", envs.get(env_id, ("?",))[0], "identity_identifier", identifier, identifier)

        for (identifier,) in _maybe(cur, "select identifier from cohorts_cohortmembership limit %s", (max_rows,)):
            res.totals["cohort_memberships"] += 1
            _scan_text(res, "cohort", "cohorts", "identifier", identifier, identifier)
        conn.rollback()
    return res


def _maybe(cur, sql: str, params: tuple) -> list:
    """Some tables exist only in newer Flagsmith versions."""
    try:
        cur.execute("savepoint tfw")
        rows = cur.execute(sql, params).fetchall()
        cur.execute("release savepoint tfw")
        return rows
    except Exception:
        cur.execute("rollback to savepoint tfw")
        return []


def _json_items(text: str | None) -> list[tuple[str, Any]]:
    if not text:
        return []
    try:
        data = json.loads(text)
    except ValueError:
        return [("value", text)]
    out: list[tuple[str, Any]] = []

    def walk(prefix: str, v: Any) -> None:
        if isinstance(v, dict):
            for k, x in v.items():
                walk(f"{prefix}.{k}" if prefix else str(k), x)
        elif isinstance(v, list):
            for x in v:
                walk(prefix, x)
        else:
            out.append((prefix or "value", v))

    walk("", data)
    return out


def _safe_dsn(dsn: str) -> str:
    """postgresql://user:pass@host/db -> postgresql://user@host/db"""
    if "@" in dsn and "://" in dsn:
        scheme, rest = dsn.split("://", 1)
        creds, host = rest.rsplit("@", 1)
        return f"{scheme}://{creds.split(':')[0]}@{host}"
    return dsn
