"""Before you turn the firewall on: will the policy break any segment?

A segment rule reads a trait. If the policy drops, hashes or derives that trait, the rule changes meaning:
- remote evaluation (traits sent with the request) still works when the original goes along as transient;
- stored evaluation (flags fetched later with no traits) does not, because Flagsmith no longer has the value.
`check` lists every such rule and, where it can, proposes an exact rewrite on what *is* stored.
`check --fix --apply` writes those rewrites to Flagsmith (after you have read them).
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field

from . import detect
from .flagsmith import Flagsmith, iter_conditions
from .policy import Policy, age_band, phone_country

NUMERIC_OPS = {"GREATER_THAN", "GREATER_THAN_INCLUSIVE", "LESS_THAN", "LESS_THAN_INCLUSIVE"}
BANDS = [("under_18", 0, 17), ("18_19", 18, 19), ("20_29", 20, 29), ("30_39", 30, 39), ("40_49", 40, 49),
         ("50_59", 50, 59), ("60_69", 60, 69), ("70_79", 70, 79), ("80_plus", 80, 200)]


@dataclass
class Issue:
    level: str          # "breaks", "pii", "changes"
    segment: str
    rule: str
    message: str
    suggestion: str = ""
    fix: dict | None = None             # {"property", "operator", "value"} replacing the condition
    condition_id: int | None = None
    segment_id: int | None = None
    project_id: int | None = None
    needs_identities: list[str] = field(default_factory=list)   # hashed identifiers the fix assumes exist


def check(policy: Policy, fs: Flagsmith, project_ids: list[int] | None = None) -> list[Issue]:
    issues: list[Issue] = []
    projects = fs.projects()
    if project_ids:
        projects = [p for p in projects if p["id"] in set(project_ids)]
    for p in projects:
        for s in fs.segments(p["id"]):
            for c, _ in iter_conditions(s.get("rules") or []):
                for i in check_condition(policy, s["name"], c):
                    i.segment_id, i.project_id, i.condition_id = s["id"], p["id"], c.get("id")
                    issues.append(i)
    return issues


def _shown(prop: str, op: str, value: str) -> str:
    parts = [v.strip() for v in value.split(",")]
    kinds = [h.kind for v in parts for h in detect.value_hits(v)[:1]]
    if len(parts) > 1 and kinds:
        return f"{prop} {op} [{len(parts)} values: {len(kinds)} {kinds[0]}{'s' if len(kinds) > 1 else ''}]"
    if kinds:
        return f"{prop} {op} {detect.mask(value)}"
    return f"{prop} {op} {value}".strip()


def check_condition(policy: Policy, segment: str, c: dict) -> list[Issue]:
    out: list[Issue] = []
    prop, op, value = c.get("property") or "", c.get("operator") or "", str(c.get("value") or "")
    shown = _shown(prop, op, value)
    parts = [v.strip() for v in value.split(",") if v.strip()]
    pii_parts = [v for v in parts if detect.value_hits(v)]

    if op == "PERCENTAGE_SPLIT":
        if policy.identifier != "keep":
            out.append(Issue("changes", segment, shown,
                             "identifiers that look like personal data are hashed, so those users land in new buckets once",
                             "expected; the split stays stable after the switch"))
        return out

    rule_obj, reason, _ = (policy.rule_for(prop, _sample_for(prop)) if prop and not prop.startswith("$.")
                           else (None, "default", None))

    # Personal data written into the rule itself.
    if pii_parts:
        fix, needs = None, []
        if (op in ("IN", "EQUAL") and policy.secret and policy.identifier != "keep"
                and all(detect.value_hits(v) for v in parts)):
            hashed = [policy.hash(v) for v in parts]
            fix = {"property": "$.identity.identifier", "operator": op, "value": ",".join(hashed)}
            needs = hashed
            sug = (f"rewrite to: $.identity.identifier {op} [{len(hashed)} hashed identifiers]. "
                   "Same people, if they sign in with these emails; --apply checks each one exists")
        else:
            sug = "match on a coarse trait instead (for example email_domain), or give these people a trait like cohort=beta"
        out.append(Issue("pii", segment, shown,
                         f"the rule itself stores {len(pii_parts)} {detect.value_hits(pii_parts[0])[0].kind} value(s)",
                         sug, fix=fix, needs_identities=needs))
        return out

    if rule_obj is None or rule_obj.action == "keep" or reason == "default":
        return out
    act = rule_obj.action
    if act == "drop":
        out.append(Issue("breaks", segment, shown, f"`{prop}` is dropped, so this rule never matches",
                         "remove the rule or change the policy for this trait"))
    elif act == "transient":
        out.append(Issue("changes", segment, shown,
                         f"`{prop}` is transient: the rule matches only when the app sends `{prop}` with the request",
                         "fine for apps that send traits on every identify"))
    elif act == "hash":
        if op in ("EQUAL", "NOT_EQUAL", "IN") and policy.secret:
            new = ",".join(policy.hash(v) for v in parts)
            out.append(Issue("changes", segment, shown, f"`{prop}` is stored as an HMAC",
                             f"rewrite to: {prop} {op} <hash>", fix={"property": prop, "operator": op, "value": new}))
        elif op in ("IS_SET", "IS_NOT_SET"):
            pass
        else:
            out.append(Issue("breaks", segment, shown, f"`{prop}` is stored as an HMAC; only exact matches work",
                             "use EQUAL/IN, or derive a coarse trait instead"))
    elif act == "derive":
        fix, note = _derive_fix(op, value, rule_obj.into or "", rule_obj.using or "")
        orig = "sent as transient" if rule_obj.original == "transient" else "dropped"
        sug = (f"rewrite to: {fix['property']} {fix['operator']} {fix['value']}" if fix else f"rewrite on `{rule_obj.into}`") + note
        out.append(Issue("changes", segment, shown,
                         f"`{prop}` is stored as `{rule_obj.into}`; the original is {orig}, so stored evaluation needs a rewrite",
                         sug, fix=fix))
    return out


def _sample_for(prop: str) -> object:
    return {"email": "a@b.co", "phone": "+910000000000"}.get(detect.key_kind(prop) or "", "x")


def _derive_fix(op: str, value: str, into: str, using: str) -> tuple[dict | None, str]:
    v = value.strip()
    if using == "email_domain":
        if op in ("CONTAINS", "EQUAL") and "@" in v and v.split("@")[-1]:
            return {"property": into, "operator": "EQUAL", "value": v.split("@")[-1].lower()}, ""
        if op == "CONTAINS":
            return {"property": into, "operator": "CONTAINS", "value": v.lstrip("@").lower()}, ""
    if using == "age_band" and op in NUMERIC_OPS:
        try:
            n = float(v)
        except ValueError:
            return None, ""
        if op.startswith("GREATER"):
            edge = int(n) if op.endswith("INCLUSIVE") else int(n) + 1
            keep = [b for b, lo, hi in BANDS if lo >= edge]
            exact = any(lo == edge for _, lo, _ in BANDS)
        else:
            edge = int(n) if op.endswith("INCLUSIVE") else int(n) - 1
            keep = [b for b, lo, hi in BANDS if hi <= edge]
            exact = any(hi == edge for _, _, hi in BANDS)
        fix = {"property": into, "operator": "IN", "value": ",".join(keep)}
        return (fix, "") if exact else (None, f" (age {int(n)} is not a band edge, so no exact rewrite: "
                                              f"closest is {into} IN {','.join(keep)})")
    if using == "phone_country" and op in ("CONTAINS", "REGEX") and v.startswith("+"):
        cc = phone_country(v + "0000000000")
        if cc:
            return {"property": into, "operator": "EQUAL", "value": cc}, ""
    return None, ""


def apply_fixes(fs: Flagsmith, issues: list[Issue], apply: bool) -> list[str]:
    """Rewrite segment conditions. Returns one line per change (done or planned)."""
    lines: list[str] = []
    by_segment: dict[tuple[int, int], list[Issue]] = {}
    for i in issues:
        if i.fix and i.segment_id and i.condition_id:
            by_segment.setdefault((i.project_id, i.segment_id), []).append(i)
    known: set[str] | None = None
    for (pid, sid), items in by_segment.items():
        seg = fs.segment(pid, sid)
        rules = copy.deepcopy(seg.get("rules") or [])
        changed = 0
        for i in items:
            if i.needs_identities:
                if known is None:
                    known = _all_identifiers(fs)
                missing = [h for h in i.needs_identities if h not in known]
                if missing:
                    lines.append(f"skip  '{i.segment}': {len(missing)} of {len(i.needs_identities)} hashed identifiers "
                                 "are not in Flagsmith yet (send traffic through the firewall first)")
                    continue
            for c, _ in iter_conditions(rules):
                if c.get("id") == i.condition_id:
                    c.update(i.fix)
                    changed += 1
                    lines.append(f"{'done' if apply else 'plan'}  '{i.segment}': {i.rule}  ->  "
                                 f"{i.fix['property']} {i.fix['operator']} "
                                 f"{('[' + str(i.fix['value'].count(',') + 1) + ' hashed values]') if len(i.fix['value']) > 60 else i.fix['value']}")
        if changed and apply:
            r = fs.http.put(f"/api/v1/projects/{pid}/segments/{sid}/",
                            json={"name": seg["name"], "project": pid, "description": seg.get("description"),
                                  "rules": rules})
            if r.status_code >= 400:
                lines.append(f"ERROR '{seg['name']}': {r.status_code} {r.text[:200]}")
    return lines


def _all_identifiers(fs: Flagsmith) -> set[str]:
    out: set[str] = set()
    for p in fs.projects():
        for e in fs.environments(p["id"]):
            out.update(i["identifier"] for i in fs.identities(e["api_key"]))
    return out
