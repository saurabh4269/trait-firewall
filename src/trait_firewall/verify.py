"""Prove the firewall does not change who sees what.

1. Before any change, record a baseline: Flagsmith's answer for each test user with raw traits,
   as a transient identity (nothing is stored).      tfw verify --save-baseline baseline.json
2. After the firewall, migrate and segment rewrites, compare:   tfw verify --baseline baseline.json
     remote = the firewall's answer with the same raw traits (apps that send traits on every identify)
     stored = the firewall's answer later with no traits sent (Flagsmith uses only what it stored)
Differences on features driven by a percentage split are reported as expected: hashing an identifier
moves that user to a new bucket once.
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import httpx


@dataclass
class VerifyResult:
    users: int = 0
    remote_same: int = 0
    stored_same: int = 0
    remote_diff: Counter = field(default_factory=Counter)
    stored_diff: Counter = field(default_factory=Counter)
    split_features: set[str] = field(default_factory=set)

    def same_ignoring_splits(self, which: str) -> int:
        return getattr(self, f"_{which}_same_ns", 0)

    def to_dict(self) -> dict:
        return {"users": self.users, "remote_same": self.remote_same, "stored_same": self.stored_same,
                "remote_same_except_splits": getattr(self, "_remote_same_ns", 0),
                "stored_same_except_splits": getattr(self, "_stored_same_ns", 0),
                "remote_diff_by_feature": dict(self.remote_diff), "stored_diff_by_feature": dict(self.stored_diff),
                "percentage_split_features": sorted(self.split_features)}


def _flags(resp: dict) -> dict[str, list]:
    return {f["feature"]["name"]: [f["enabled"], f.get("feature_state_value")] for f in resp.get("flags", [])}


def load_users(path: str) -> list[dict]:
    text = Path(path).read_text()
    if text.lstrip().startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _body(u: dict, transient: bool) -> dict:
    return {"identifier": u["identifier"], "transient": transient,
            "traits": [{"trait_key": k, "trait_value": v} for k, v in (u.get("traits") or {}).items()]}


def record_baseline(users: list[dict], env_key: str, flagsmith_url: str) -> dict:
    h = {"X-Environment-Key": env_key}
    out = {}
    with httpx.Client(base_url=flagsmith_url.rstrip("/"), timeout=15) as c:
        for u in users:
            r = c.post("/api/v1/identities/", headers=h, json=_body(u, True))
            r.raise_for_status()
            out[u["identifier"]] = _flags(r.json())
    return out


def verify(users: list[dict], env_key: str, firewall_url: str, baseline: dict, stored: bool = True,
           split_features: set[str] | None = None) -> VerifyResult:
    h = {"X-Environment-Key": env_key}
    res = VerifyResult(split_features=split_features or set())
    ns = {"remote": 0, "stored": 0}
    with httpx.Client(base_url=firewall_url.rstrip("/"), timeout=15) as c:
        for u in users:
            want = baseline.get(u["identifier"])
            if want is None:
                continue
            res.users += 1
            got = _flags(c.post("/api/v1/identities/", headers=h, json=_body(u, True)).json())
            _compare("remote", want, got, res, ns)
            if stored:
                c.post("/api/v1/identities/", headers=h, json=_body(u, False)).raise_for_status()
                later = _flags(c.get("/api/v1/identities/", headers=h, params={"identifier": u["identifier"]}).json())
                _compare("stored", want, later, res, ns)
    res._remote_same_ns, res._stored_same_ns = ns["remote"], ns["stored"]  # type: ignore[attr-defined]
    return res


def _compare(which: str, want: dict, got: dict, res: VerifyResult, ns: dict) -> None:
    diff = {k for k in want.keys() | got.keys() if want.get(k) != got.get(k)}
    if diff:
        getattr(res, f"{which}_diff").update(diff)
    else:
        setattr(res, f"{which}_same", getattr(res, f"{which}_same") + 1)
    if not (diff - res.split_features):
        ns[which] += 1


def percentage_split_features(fs, env_key: str) -> set[str]:
    """Features whose segment overrides in this environment use a percentage split."""
    env = fs.get(f"/api/v1/environments/{env_key}/")
    split_segments = set()
    for p in fs.projects():
        if p["id"] != env.get("project"):
            continue
        for s in fs.segments(p["id"]):
            from .flagsmith import iter_conditions
            if any(c.get("operator") == "PERCENTAGE_SPLIT" for c, _ in iter_conditions(s.get("rules") or [])):
                split_segments.add(s["id"])
        names = {f["id"]: f["name"] for f in fs.pages(f"/api/v1/projects/{p['id']}/features/")}
        out = set()
        for fid, name in names.items():
            for fseg in fs.pages("/api/v1/features/feature-segments/", environment=env["id"], feature=fid):
                if fseg["segment"] in split_segments:
                    out.add(name)
        return out
    return set()
