"""Apply the policy to data that is already in Flagsmith.

The firewall protects new writes. `migrate` cleans what was stored before it existed:
- identities: re-key to the hashed identifier, store only policy-approved traits, copy identity overrides,
  delete the old identity (Admin API + SDK API, works on any Flagsmith);
- history (--db, self-hosted only): experiment events, raw evaluations and cohort rows get the same treatment;
  audit log text and segment rule history have personal data replaced.
Nothing changes without --apply.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

import httpx

from . import detect
from .flagsmith import Flagsmith, trait_value
from .policy import Policy


@dataclass
class MigrateReport:
    identities_checked: int = 0
    identities_rekeyed: int = 0
    identities_cleaned: int = 0
    traits_removed: int = 0
    overrides_copied: int = 0
    history: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    mapping: dict[str, str] = field(default_factory=dict, repr=False)   # old -> new identifier (in memory only)


def migrate(policy: Policy, fs: Flagsmith, dsn: str | None = None, apply: bool = False) -> MigrateReport:
    rep = MigrateReport()
    sdk = httpx.Client(base_url=fs.url, timeout=30)
    for p in fs.projects():
        for env in fs.environments(p["id"]):
            key = env["api_key"]
            for ident in list(fs.identities(key)):
                rep.identities_checked += 1
                old_id = ident["identifier"]
                traits = fs.traits(key, ident["id"])
                sent = [{"trait_key": t["trait_key"], "trait_value": trait_value(t)} for t in traits]
                new_traits, actions = policy.apply_traits(sent)
                stored = [t for t in new_traits if not t.get("transient")]
                new_id, id_act = policy.identifier_out(old_id)
                if not actions and not id_act:
                    continue
                if new_id != old_id:
                    rep.identities_rekeyed += 1
                    rep.mapping[old_id] = new_id
                else:
                    rep.identities_cleaned += 1
                stored_keys = {t["trait_key"] for t in stored}
                remove = [t for t in traits if t["trait_key"] not in stored_keys or
                          any(a.key == t["trait_key"] and a.action in ("hash", "derive") for a in actions)]
                rep.traits_removed += len(remove)
                if not apply:
                    continue
                try:
                    h = {"X-Environment-Key": key}
                    if new_id != old_id:
                        r = sdk.post("/api/v1/identities/", headers=h, json={"identifier": new_id, "traits": stored})
                        r.raise_for_status()
                        new = next(i for i in fs.identities(key, q=new_id) if i["identifier"] == new_id)
                        for fsv in fs.pages(f"/api/v1/environments/{key}/identities/{ident['id']}/featurestates/"):
                            body = {"feature": fsv["feature"], "enabled": fsv["enabled"]}
                            if fsv.get("feature_state_value") is not None:
                                body["feature_state_value"] = fsv["feature_state_value"]
                            rr = fs.http.post(f"/api/v1/environments/{key}/identities/{new['id']}/featurestates/", json=body)
                            if rr.status_code < 400:
                                rep.overrides_copied += 1
                        fs.delete_identity(key, ident["id"])
                    else:
                        for t in remove:
                            fs.delete(f"/api/v1/environments/{key}/identities/{ident['id']}/traits/{t['id']}/")
                        if stored:
                            sdk.post("/api/v1/identities/", headers=h, json={"identifier": old_id, "traits": stored})
                except Exception as e:  # keep going; report at the end
                    rep.errors.append(f"identity {ident['id']} in {env['name']}: {type(e).__name__}: {str(e)[:120]}")
    if dsn:
        rep.history = _history(policy, dsn, rep.mapping, apply)
    return rep


def _history(policy: Policy, dsn: str, mapping: dict[str, str], apply: bool) -> dict[str, int]:
    import psycopg

    counts: dict[str, int] = {}

    def ident(x: str | None) -> str | None:
        if not x:
            return x
        return mapping.get(x) or policy.identifier_out(x)[0]

    with psycopg.connect(dsn) as conn:
        cur = conn.cursor()
        # experiment events
        n = 0
        rows = cur.execute("select id, identifier, traits, metadata from experimentation_sdkexperimentationevent").fetchall()
        for rid, identifier, traits, metadata in rows:
            new_id = ident(identifier)
            t2 = traits
            if traits:
                try:
                    td, acts = policy.apply_trait_dict(json.loads(traits))
                    t2 = json.dumps(td) if acts else traits
                except ValueError:
                    pass
            m2 = metadata
            if metadata and policy.scrub_event_metadata:
                try:
                    md, kinds = policy.scrub(json.loads(metadata))
                    m2 = json.dumps(md) if kinds else metadata
                except ValueError:
                    pass
            if (new_id, t2, m2) != (identifier, traits, metadata):
                n += 1
                if apply:
                    cur.execute("update experimentation_sdkexperimentationevent set identifier=%s, traits=%s, metadata=%s "
                                "where id=%s", (new_id, t2, m2, rid))
        counts["experiment events rewritten"] = n

        for table, col, label in (("app_analytics_featureevaluationraw", "identity_identifier", "raw evaluations re-keyed"),
                                  ("cohorts_cohortmembership", "identifier", "cohort rows re-keyed")):
            n = 0
            try:
                cur.execute("savepoint s")
                for rid, val in cur.execute(f"select id, {col} from {table} where {col} is not null").fetchall():
                    new = ident(val)
                    if new != val:
                        n += 1
                        if apply:
                            cur.execute(f"update {table} set {col}=%s where id=%s", (new, rid))
                cur.execute("release savepoint s")
            except Exception:
                cur.execute("rollback to savepoint s")
            counts[label] = n

        # audit log: replace personal data in the text, keep the entry
        n = 0
        for rid, log in cur.execute("select id, log from audit_auditlog").fetchall():
            new = log
            for h in detect.value_hits(log):
                new = new.replace(h.match, mapping.get(h.match) or (policy.hash(h.match) if policy.secret else f"[{h.kind}]"))
            if new != log:
                n += 1
                if apply:
                    cur.execute("update audit_auditlog set log=%s where id=%s", (new, rid))
        counts["audit entries redacted"] = n

        # segment rule history: personal data in old versions of rules
        n = 0
        for rid, value in cur.execute("select history_id, value from segments_historicalcondition where value is not null").fetchall():
            parts = [v.strip() for v in value.split(",")]
            if any(detect.value_hits(v) for v in parts):
                new = ",".join(policy.hash(v) if detect.value_hits(v) and policy.secret else v for v in parts)
                n += 1
                if apply:
                    cur.execute("update segments_historicalcondition set value=%s where history_id=%s", (new, rid))
        counts["rule history values redacted"] = n
        if apply:
            conn.commit()
        else:
            conn.rollback()
    return counts
