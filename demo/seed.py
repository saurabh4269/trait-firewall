"""Set up a demo Flagsmith project and fill it with SIMULATED users, the way a real app leaks data.

Everything here is fake: names, phones and emails come from Faker with a fixed seed.
The project mirrors how our family-video app "Memories" used Flagsmith (shot coach, elder mode,
a Hindi segment for elders, a beta list), because that is where we first stored a grandmother's
name and phone number as traits without thinking about it.

  uv run python demo/seed.py setup      # admin user, project, environments, flags, segments
  uv run python demo/seed.py users      # write demo/users.jsonl (simulated)
  uv run python demo/seed.py traffic --via http://localhost:8000   # identify + events (no firewall)
"""
from __future__ import annotations

import json
import random
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).parent
STATE = ROOT / ".demo-state.json"
URL = "http://localhost:8000"
ADMIN = {"email": "admin@example.com", "password": "Firewall-demo-2026!"}


def state() -> dict:
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save(s: dict) -> None:
    STATE.write_text(json.dumps(s, indent=2))


def admin(url: str = URL) -> httpx.Client:
    c = httpx.Client(base_url=url, timeout=30)
    r = c.post("/api/v1/auth/login/", json=ADMIN)
    if r.status_code != 200:
        c.post("/api/v1/auth/users/", json={**ADMIN, "re_password": ADMIN["password"],
                                            "first_name": "Demo", "last_name": "Admin"}).raise_for_status()
        r = c.post("/api/v1/auth/login/", json=ADMIN)
    r.raise_for_status()
    c.headers["Authorization"] = f"Token {r.json()['key']}"
    return c


def ok(r: httpx.Response) -> dict:
    if r.status_code >= 400:
        raise SystemExit(f"{r.request.method} {r.request.url} -> {r.status_code}: {r.text[:300]}")
    return r.json() if r.content else {}


def items(x) -> list:
    return x if isinstance(x, list) else x.get("results", [])


def setup(url: str = URL) -> None:
    c = admin(url)
    s = state()
    orgs = items(ok(c.get("/api/v1/organisations/")))
    org = orgs[0] if orgs else ok(c.post("/api/v1/organisations/", json={"name": "Demo"}))
    projects = [p for p in items(ok(c.get("/api/v1/projects/"))) if p["name"] == "Memories"]
    proj = projects[0] if projects else ok(c.post("/api/v1/projects/", json={"name": "Memories", "organisation": org["id"]}))
    envs = {e["name"]: e for e in items(ok(c.get("/api/v1/environments/", params={"project": proj["id"]})))}
    for name in ("Development", "Production"):
        if name not in envs:
            envs[name] = ok(c.post("/api/v1/environments/", json={"name": name, "project": proj["id"]}))
    env = envs["Production"]
    key = env["api_key"]
    if not items(ok(c.get(f"/api/v1/environments/{key}/warehouse-connections/"))):
        ok(c.post(f"/api/v1/environments/{key}/warehouse-connections/",
                  json={"warehouse_type": "postgres", "config": {"source": "flagsmith_database"}}))

    feats = {f["name"]: f for f in items(ok(c.get(f"/api/v1/projects/{proj['id']}/features/", params={"page_size": 100})))}
    want = {
        "shot_coach": (False, '{"max_cards": 3}'),
        "elder_mode": (False, '{"font_scale": 1.0}'),
        "hindi_voice": (False, ""),
        "staff_tools": (False, ""),
        "new_reel_editor": (False, ""),
    }
    for name, (on, val) in want.items():
        if name not in feats:
            feats[name] = ok(c.post(f"/api/v1/projects/{proj['id']}/features/",
                                    json={"name": name, "default_enabled": on, "initial_value": val}))

    segs = {x["name"]: x for x in items(ok(c.get(f"/api/v1/projects/{proj['id']}/segments/")))}

    def seg(name: str, conds: list[dict], match: str = "ALL") -> dict:
        if name in segs:
            return segs[name]
        body = {"name": name, "project": proj["id"],
                "rules": [{"type": "ALL", "rules": [{"type": match, "conditions": conds, "rules": []}], "conditions": []}]}
        segs[name] = ok(c.post(f"/api/v1/projects/{proj['id']}/segments/", json=body))
        return segs[name]

    users = load_users()
    beta = ",".join(u["traits"]["email"] for u in users[:3])
    plan = [
        ("elders_hindi", [{"property": "age", "operator": "GREATER_THAN_INCLUSIVE", "value": "60"},
                          {"property": "language", "operator": "EQUAL", "value": "hi-IN"}], "ALL",
         [("elder_mode", '{"font_scale": 1.4, "voice_prompts": true}'), ("hindi_voice", None)]),
        ("beta_families", [{"property": "email", "operator": "IN", "value": beta}], "ALL", [("shot_coach", None)]),
        ("memories_team", [{"property": "email", "operator": "CONTAINS", "value": "@memories.family"}], "ALL",
         [("staff_tools", None)]),
        ("editor_rollout_30", [{"property": "$.identity.key", "operator": "PERCENTAGE_SPLIT", "value": "30"}], "ALL",
         [("new_reel_editor", None)]),
    ]
    for prio, (name, conds, match, overrides) in enumerate(plan):
        sg = seg(name, conds, match)
        for fname, value in overrides:
            f = feats[fname]
            fs_list = ok(c.get("/api/v1/features/feature-segments/",
                               params={"environment": env["id"], "feature": f["id"]}))
            if any(x["segment"] == sg["id"] for x in items(fs_list)):
                continue
            fseg = ok(c.post("/api/v1/features/feature-segments/",
                             json={"feature": f["id"], "segment": sg["id"], "environment": env["id"]}))
            body = {"feature": f["id"], "environment": env["id"], "feature_segment": fseg["id"], "enabled": True}
            if value is not None:
                body["feature_state_value"] = {"type": "unicode", "string_value": value}
            ok(c.post("/api/v1/features/featurestates/", json=body))

    platform_key = setup_platform(c)
    set_env_lines({"TFW_CONTROL_KEY": platform_key, "FOF_KEY": platform_key})
    s.update({"platform_key": platform_key})
    s.update({"url": url, "project_id": proj["id"], "env_key": key, "env_id": env["id"],
              "dev_key": envs["Development"]["api_key"], "token": c.headers["Authorization"].split()[1]})
    save(s)
    print(f"project {proj['id']} ready. Production key {key[:6]}…  (state in {STATE.name})")


def setup_platform(c: httpx.Client) -> str:
    """A second organisation (the free plan allows one project per organisation) with the flags that
    control our own tooling:
      feature_health   read by the Flagsmith dashboard itself ("Flagsmith on Flagsmith") to show Feature Health
      firewall_enforce Trait Firewall: off = monitor only, on = rewrite requests
      firewall_policy  Trait Firewall: the policy, as remote config (edit it in the dashboard, with version history)
    """
    import yaml
    orgs = {o["name"]: o for o in items(ok(c.get("/api/v1/organisations/")))}
    org = orgs.get("Platform") or ok(c.post("/api/v1/organisations/", json={"name": "Platform"}))
    projs = [p for p in items(ok(c.get("/api/v1/projects/"))) if p["name"] == "Platform"]
    proj = projs[0] if projs else ok(c.post("/api/v1/projects/", json={"name": "Platform", "organisation": org["id"]}))
    envs = {e["name"]: e for e in items(ok(c.get("/api/v1/environments/", params={"project": proj["id"]})))}
    env = envs.get("Production") or ok(c.post("/api/v1/environments/", json={"name": "Production", "project": proj["id"]}))
    feats = {f["name"] for f in items(ok(c.get(f"/api/v1/projects/{proj['id']}/features/")))}
    policy = yaml.safe_load((ROOT.parent / "traits.policy.yaml").read_text())
    want = [("feature_health", True, ""), ("firewall_enforce", False, ""),
            ("firewall_policy", True, json.dumps(policy, indent=2))]
    for name, on, val in want:
        if name not in feats:
            ok(c.post(f"/api/v1/projects/{proj['id']}/features/",
                      json={"name": name, "default_enabled": on, "initial_value": val,
                            "description": {"feature_health": "Shows Feature Health in this dashboard (Flagsmith on Flagsmith)",
                                            "firewall_enforce": "Trait Firewall: off = monitor only, on = rewrite requests",
                                            "firewall_policy": "Trait Firewall policy (JSON). The firewall reloads it within seconds."}[name]}))
    return env["api_key"]


def set_env_lines(values: dict[str, str]) -> None:
    p = ROOT.parent / ".env"
    lines = p.read_text().splitlines() if p.exists() else []
    for k, v in values.items():
        lines = [l for l in lines if not l.startswith(k + "=")] + [f"{k}={v}"]
    p.write_text("\n".join(lines) + "\n")


def make_users(n: int = 120) -> list[dict]:
    from faker import Faker
    fake = Faker("en_IN")
    Faker.seed(2026)
    rnd = random.Random(2026)
    users = []
    for i in range(n):
        first, last = fake.first_name(), fake.last_name()
        domain = "memories.family" if i % 25 == 7 else rnd.choice(["gmail.com", "yahoo.co.in", "outlook.com", "rediffmail.com"])
        email = f"{first.lower()}.{last.lower()}{rnd.randint(1, 99)}@{domain}"
        age = rnd.choice([rnd.randint(8, 17), rnd.randint(22, 45), rnd.randint(46, 59), rnd.randint(60, 84)])
        phone = f"+91 {rnd.choice('6789')}{rnd.randint(1000, 9999)} {rnd.randint(10000, 99999)}"
        traits = {"email": email, "name": f"{first} {last}", "phone": phone, "age": age,
                  "language": rnd.choice(["hi-IN", "hi-IN", "en-IN", "ta-IN", "bn-IN"]),
                  "city": fake.city(), "role": "elder" if age >= 60 else ("kid" if age < 18 else "parent")}
        if i % 10 == 3:
            traits["contact_note"] = f"WhatsApp me on {phone}"
        users.append({"identifier": email, "traits": traits, "simulated": True})
    return users


def load_users() -> list[dict]:
    p = ROOT / "users.jsonl"
    if not p.exists():
        p.write_text("\n".join(json.dumps(u) for u in make_users()) + "\n")
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]


def traffic(via: str, count: int | None = None, delay: float = 0.0, events: bool = True, skip: int = 0) -> None:
    s = state()
    h = {"X-Environment-Key": s["env_key"]}
    users = load_users()[skip:]
    users = users[:count] if count else users
    rnd = random.Random(7)
    with httpx.Client(base_url=via, timeout=15) as c:
        for u in users:
            body = {"identifier": u["identifier"],
                    "traits": [{"trait_key": k, "trait_value": v} for k, v in u["traits"].items()]}
            r = c.post("/api/v1/identities/", headers=h, json=body)
            r.raise_for_status()
            if events:
                now = int(time.time() * 1000)
                evs = [{"event": "reel_shared", "identifier": u["identifier"], "timestamp": now,
                        "feature_name": "new_reel_editor", "traits": {"email": u["traits"]["email"], "age": u["traits"]["age"]},
                        "metadata": {"shared_to": rnd.choice(["whatsapp", "instagram"]),
                                     "note": f"sent to {u['traits']['phone']}" if rnd.random() < 0.3 else "ok"}}]
                c.post("/api/v1/events", headers=h, json={"events": evs})
            if delay:
                time.sleep(delay)
    print(f"sent {len(users)} identities via {via}")


def override(identifier: str) -> None:
    """A support engineer turns a flag on for one user. Flagsmith writes the identifier into the audit log."""
    s = state()
    c = admin(s["url"])
    ident = items(ok(c.get(f"/api/v1/environments/{s['env_key']}/identities/", params={"q": identifier})))[0]
    feats = {f["name"]: f for f in items(ok(c.get(f"/api/v1/projects/{s['project_id']}/features/")))}
    ok(c.post(f"/api/v1/environments/{s['env_key']}/identities/{ident['id']}/featurestates/",
              json={"feature": feats["new_reel_editor"]["id"], "enabled": True}))
    print(f"override set for identity {ident['id']}")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "help"
    if cmd == "setup":
        load_users()
        setup(sys.argv[2] if len(sys.argv) > 2 else URL)
    elif cmd == "users":
        load_users()
        print("demo/users.jsonl ready (simulated)")
    elif cmd == "traffic":
        args = sys.argv[2:]
        via = args[args.index("--via") + 1] if "--via" in args else URL
        n = int(args[args.index("--count") + 1]) if "--count" in args else None
        d = float(args[args.index("--delay") + 1]) if "--delay" in args else 0.0
        k = int(args[args.index("--skip") + 1]) if "--skip" in args else 0
        traffic(via, n, d, events="--no-events" not in args, skip=k)
    elif cmd == "override":
        override(sys.argv[2])
    else:
        print(__doc__)
