"""Erase one person from Flagsmith and write a receipt.

Steps, for every environment of every project the token can see:
1. Find the identity under the raw identifier and under its hashed form (if the firewall hashed it).
2. Delete it through the Admin API. Flagsmith removes its traits and identity overrides with it.
3. With --db (self-hosted only): remove the rows the API cannot reach (experiment events, raw evaluations,
   cohort memberships) and redact the identifier inside audit log text, keeping the entry itself.

Nothing changes without --apply. The receipt never contains the identifier, only its fingerprint.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import uuid
from dataclasses import asdict, dataclass, field

from . import __version__
from .flagsmith import Flagsmith
from .policy import Policy


@dataclass
class Step:
    location: str
    where: str
    found: int
    action: str
    done: bool = False
    note: str = ""


@dataclass
class Receipt:
    request_id: str
    subject_fingerprint: str
    applied: bool
    started: str
    finished: str = ""
    target: str = ""
    tool: str = f"trait-firewall {__version__}"
    steps: list[Step] = field(default_factory=list)
    signature: str = ""

    def body(self) -> dict:
        d = asdict(self)
        d.pop("signature")
        return d

    def sign(self, key: bytes) -> None:
        self.signature = "hmac-sha256:" + hmac.new(key, _canon(self.body()), hashlib.sha256).hexdigest()


def _canon(d: dict) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()


def verify_receipt(data: dict, key: bytes) -> bool:
    sig = data.get("signature", "")
    body = {k: v for k, v in data.items() if k != "signature"}
    want = "hmac-sha256:" + hmac.new(key, _canon(body), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, want)


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def fingerprint(identifier: str, key: bytes) -> str:
    return "fp_" + hmac.new(key, b"subject:" + identifier.encode(), hashlib.sha256).hexdigest()[:16]


def erase(identifier: str, policy: Policy, fs: Flagsmith, apply: bool = False, dsn: str | None = None,
          receipt_key: bytes | None = None) -> Receipt:
    key = receipt_key or policy.secret or os.environ.get("TFW_RECEIPT_KEY", "").encode()
    if not key:
        raise SystemExit("set TFW_SECRET (or TFW_RECEIPT_KEY) so the receipt can be signed")
    forms = {identifier}
    if policy.secret:
        forms.add(policy.hash(identifier))
    r = Receipt(request_id=str(uuid.uuid4()), subject_fingerprint=fingerprint(identifier, key), applied=apply,
                started=_now(), target=fs.url)

    for p in fs.projects():
        for env in fs.environments(p["id"]):
            where = f"{p['name']} / {env['name']}"
            matches = []
            for form in forms:
                matches += [i for i in fs.identities(env["api_key"], q=form) if i["identifier"] == form]
            n_traits = sum(len(fs.traits(env["api_key"], i["id"])) for i in matches)
            step = Step("identity + traits + overrides", where, len(matches),
                        "delete via Admin API" if matches else "none",
                        note=f"{n_traits} traits" if matches else "")
            if apply and matches:
                codes = [fs.delete_identity(env["api_key"], i["id"]) for i in matches]
                step.done = all(c in (200, 202, 204, 404) for c in codes)
            r.steps.append(step)

    if dsn:
        r.steps += _erase_db(forms, dsn, apply)
    else:
        r.steps.append(Step("audit log, experiment events, raw evaluations", "database", 0, "not checked",
                            note="self-hosted? pass --db to reach the rows the API cannot see"))
    r.finished = _now()
    r.sign(key)
    return r


def _erase_db(forms: set[str], dsn: str, apply: bool) -> list[Step]:
    import psycopg

    steps: list[Step] = []
    ids = list(forms)
    plain = [f for f in ids if not f.startswith("h_")]
    with psycopg.connect(dsn) as conn:
        cur = conn.cursor()

        def count_and(table: str, where: str, params: list, label: str, delete_sql: str | None = None) -> None:
            try:
                cur.execute("savepoint s")
                n = cur.execute(f"select count(*) from {table} where {where}", params).fetchone()[0]
                step = Step(label, table, n, "delete rows" if n else "none")
                if apply and n:
                    cur.execute(delete_sql or f"delete from {table} where {where}", params)
                    step.done = True
                cur.execute("release savepoint s")
            except Exception as e:  # table missing in this Flagsmith version
                cur.execute("rollback to savepoint s")
                step = Step(label, table, 0, "skipped", note=type(e).__name__)
            steps.append(step)

        count_and("experimentation_sdkexperimentationevent", "identifier = any(%s)", [ids], "experiment events")
        count_and("app_analytics_featureevaluationraw", "identity_identifier = any(%s)", [ids], "raw flag evaluations")
        count_and("cohorts_cohortmembership", "identifier = any(%s)", [ids], "cohort memberships")

        # Audit log: keep the entry (it records who changed what), remove the person from its text.
        like = [f"%{f}%" for f in ids]
        try:
            n = cur.execute("select count(*) from audit_auditlog where log like any(%s)", [like]).fetchone()[0]
            step = Step("audit log text", "audit_auditlog", n, "redact identifier, keep entry" if n else "none")
            if apply and n:
                for f in ids:
                    cur.execute("update audit_auditlog set log = replace(log, %s, %s) where log like %s",
                                [f, "[erased]", f"%{f}%"])
                step.done = True
            steps.append(step)
        except Exception as e:
            conn.rollback()
            steps.append(Step("audit log text", "audit_auditlog", 0, "skipped", note=type(e).__name__))

        # Segment rules that name the person: report only. Editing targeting is a human decision.
        n = 0
        for f in plain:
            n += cur.execute("select count(*) from segments_condition where deleted_at is null and value like %s",
                             [f"%{f}%"]).fetchone()[0]
        steps.append(Step("segment rules naming this person", "segments_condition", n,
                          "edit the segment by hand" if n else "none",
                          note="not changed automatically: it changes who sees what" if n else ""))
        if apply:
            conn.commit()
        else:
            conn.rollback()
    return steps
