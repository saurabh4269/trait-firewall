"""Put scan results where Flagsmith users already look: Feature Health in the Flagsmith dashboard.

A feature is marked UNHEALTHY in an environment when one of its segment overrides there either
- reads a trait that holds personal data in that environment (from the scan), or
- has personal data written into the rule itself (`email IN a@x,b@y`).
Every other feature with segment overrides is marked HEALTHY, so a fixed feature turns green again.
Uses Flagsmith's Webhook health provider, which open source Flagsmith includes.
"""
from __future__ import annotations

from collections import defaultdict

import httpx

from . import detect
from .flagsmith import Flagsmith, iter_conditions


def provider_url(fs: Flagsmith, project_id: int) -> str:
    for p in fs.pages(f"/api/v1/projects/{project_id}/feature-health/providers/"):
        if p.get("name") == "Webhook" and p.get("webhook_url"):
            return p["webhook_url"]
    r = fs.http.post(f"/api/v1/projects/{project_id}/feature-health/providers/", json={"name": "Webhook"})
    r.raise_for_status()
    return r.json()["webhook_url"]


def report_health(fs: Flagsmith, scan: dict, report_url: str | None = None, policy=None) -> list[dict]:
    """Returns one row per (feature, environment) with the status sent."""
    # trait keys with personal data, per environment label "Project / Env"
    pii_keys: dict[str, dict[str, int]] = defaultdict(dict)
    for f in scan["findings"]:
        if f["location"] == "trait":
            pii_keys[f["environment"]][f["key"]] = pii_keys[f["environment"]].get(f["key"], 0) + f["people"]
    stored_keys: dict[str, dict[str, int]] = defaultdict(dict)   # trait key -> identities holding it, per environment
    for env_label, keys in scan.get("stored_trait_keys", {}).items():
        stored_keys[env_label] = dict(keys)
    out: list[dict] = []
    for p in fs.projects():
        url = None
        segments = {s["id"]: s for s in fs.segments(p["id"])}
        features = list(fs.pages(f"/api/v1/projects/{p['id']}/features/"))
        for env in fs.environments(p["id"]):
            label = f"{p['name']} / {env['name']}"
            for feat in features:
                fsegs = list(fs.pages("/api/v1/features/feature-segments/", environment=env["id"], feature=feat["id"]))
                if not fsegs:
                    continue
                problems: list[str] = []
                for fseg in fsegs:
                    seg = segments.get(fseg["segment"])
                    if not seg:
                        continue
                    for c, _ in iter_conditions(seg.get("rules") or []):
                        prop, value = c.get("property") or "", str(c.get("value") or "")
                        if prop in pii_keys.get(label, {}):
                            n = pii_keys[label][prop]
                            problems.append(f"Segment '{seg['name']}' reads trait '{prop}'. Flagsmith stores it as "
                                            f"personal data for {n} people in {env['name']}.")
                        elif policy is not None and prop in policy.traits and policy.traits[prop].action != "keep" \
                                and prop in stored_keys.get(label, {}):
                            r = policy.traits[prop]
                            how = f"derive {r.into}" if r.action == "derive" else r.action
                            problems.append(f"Segment '{seg['name']}' reads trait '{prop}', stored as sent for "
                                            f"{stored_keys[label][prop]} identities in {env['name']}. The policy says: {how}.")
                        hits = [h for v in value.split(",") for h in detect.value_hits(v.strip())[:1]]
                        if hits:
                            problems.append(f"Segment '{seg['name']}' has {len(hits)} {hits[0].kind} value(s) written "
                                            f"into its rule ('{prop}').")
                if url is None:
                    url = provider_url(fs, p["id"])
                event: dict = {"feature": feat["name"], "environment": env["name"],
                               "status": "unhealthy" if problems else "healthy"}
                if problems:
                    blocks = [{"title": "Trait Firewall", "text": t} for t in dict.fromkeys(problems)]
                    blocks.append({"title": "Fix", "text": "Run `tfw check --fix` for the exact rewrite, then "
                                                           "`tfw migrate` to clean the stored data."})
                    event["reason"] = {"text_blocks": blocks}
                    # this Flagsmith version requires url_blocks, even when empty
                    event["reason"]["url_blocks"] = [{"title": "Scan report" if report_url else "Trait Firewall live view",
                                                      "url": report_url or "http://localhost:8080/_tfw"}]
                r = httpx.post(url, json=event, timeout=15)
                out.append({"feature": feat["name"], "environment": label, "status": event["status"],
                            "problems": len(problems), "http": r.status_code})
    return out
