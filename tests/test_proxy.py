"""The proxy against a fake Flagsmith that records what it receives."""
import json

import httpx
import pytest
from starlette.testclient import TestClient

from trait_firewall.policy import Policy
from trait_firewall.proxy import create_app

from .test_policy import POLICY

KEY = {"X-Environment-Key": "env123"}


@pytest.fixture
def setup(tmp_path):
    seen = []

    def upstream(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        seen.append({"method": request.method, "path": request.url.path, "query": dict(request.url.params),
                     "body": body, "headers": dict(request.headers)})
        return httpx.Response(200, json={"ok": True, "flags": []})

    pol = Policy.from_dict(POLICY, secret="test-secret")
    app = create_app(pol, "http://flagsmith", str(tmp_path / "seen.sqlite"), transport=httpx.MockTransport(upstream))
    with TestClient(app) as c:
        yield c, seen, pol


def test_identify_is_rewritten(setup):
    c, seen, pol = setup
    c.post("/api/v1/identities/", headers=KEY, json={"identifier": "nani@example.com", "traits": [
        {"trait_key": "email", "trait_value": "nani@example.com"},
        {"trait_key": "name", "trait_value": "Kamla"},
        {"trait_key": "language", "trait_value": "hi-IN"}]})
    sent = seen[-1]["body"]
    assert sent["identifier"] == pol.hash("nani@example.com")
    stored = {t["trait_key"]: t["trait_value"] for t in sent["traits"] if not t.get("transient")}
    assert stored == {"email_domain": "example.com", "language": "hi-IN"}
    assert "Kamla" not in json.dumps(sent)
    assert seen[-1]["headers"]["x-environment-key"] == "env123"


def test_get_identity_query_is_hashed(setup):
    c, seen, pol = setup
    c.get("/api/v1/identities/", headers=KEY, params={"identifier": "nani@example.com"})
    assert seen[-1]["query"]["identifier"] == pol.hash("nani@example.com")


def test_traits_bulk_and_single(setup):
    c, seen, pol = setup
    c.put("/api/v1/traits/bulk/", headers=KEY, json=[
        {"identity": {"identifier": "a@b.co"}, "trait_key": "name", "trait_value": "X"},
        {"identity": {"identifier": "a@b.co"}, "trait_key": "plan", "trait_value": "pro"}])
    assert seen[-1]["body"] == [{"identity": {"identifier": pol.hash("a@b.co")}, "trait_key": "plan", "trait_value": "pro"}]
    n = len(seen)
    r = c.post("/api/v1/traits/", headers=KEY, json={"identity": {"identifier": "u1"}, "trait_key": "name", "trait_value": "X"})
    assert r.status_code == 200 and len(seen) == n          # dropped trait: never forwarded


def test_events_are_scrubbed(setup):
    c, seen, pol = setup
    c.post("/api/v1/events", headers=KEY, json={"events": [{"event": "reel_shared", "identifier": "a@b.co", "timestamp": 1,
                                                           "traits": {"email": "a@b.co"}, "metadata": {"note": "to +91 98450 12345"}}]})
    ev = seen[-1]["body"]["events"][0]
    assert ev["identifier"] == pol.hash("a@b.co") and ev["traits"] == {"email_domain": "b.co"}
    assert ev["metadata"] == {"note": "to [phone]"}


def test_deprecated_trait_endpoint(setup):
    c, seen, pol = setup
    c.post("/api/v1/identities/a@b.co/traits/email", headers=KEY, json={"trait_value": "a@b.co"})
    assert seen[-1]["path"] == f"/api/v1/identities/{pol.hash('a@b.co')}/traits/email_domain"
    assert seen[-1]["body"] == {"trait_value": "b.co"}


def test_admin_api_passes_untouched(setup):
    c, seen, _ = setup
    c.post("/api/v1/projects/1/segments/", headers={"Authorization": "Token t"}, json={"name": "a@b.co"})
    assert seen[-1]["body"] == {"name": "a@b.co"}


def test_stats_never_hold_values(setup):
    c, _, _ = setup
    c.post("/api/v1/identities/", headers=KEY, json={"identifier": "nani@example.com",
                                                    "traits": [{"trait_key": "phone", "trait_value": "+91 98450 12345"}]})
    text = c.get("/_tfw/api/stats").text
    assert "nani" not in text and "98450" not in text
    assert c.get("/_tfw").status_code == 200


def test_flagsmith_controls_the_firewall(tmp_path):
    """firewall_enforce off = monitor (forward the original, report what would change); policy comes from a flag."""
    import time as _t
    state = {"enforce": False}
    seen = []
    policy_json = json.dumps({"version": 1, "identifier": "keep", "traits": {"phone": "drop"}})

    def upstream(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/flags/" and request.headers.get("x-environment-key") == "control":
            return httpx.Response(200, json=[
                {"feature": {"name": "firewall_enforce"}, "enabled": state["enforce"], "feature_state_value": None},
                {"feature": {"name": "firewall_policy"}, "enabled": True, "feature_state_value": policy_json}])
        seen.append(json.loads(request.content) if request.content else None)
        return httpx.Response(200, json={"flags": []})

    app = create_app(Policy.from_dict(POLICY, secret="s"), "http://flagsmith", None,
                     transport=httpx.MockTransport(upstream), control_key="control")
    body = {"identifier": "u1", "traits": [{"trait_key": "phone", "trait_value": "+91 98450 12345"}]}
    with TestClient(app) as c:
        for _ in range(40):
            if c.get("/_tfw/api/stats").json()["policy"]["source"].startswith("Flagsmith"):
                break
            _t.sleep(0.05)
        stats = c.get("/_tfw/api/stats").json()
        assert stats["mode"] == "monitor" and stats["policy"]["rules"] == {"phone": {"action": "drop", "into": None}}
        c.post("/api/v1/identities/", headers=KEY, json=body)
        assert seen[-1] == body                                  # monitor: original goes through
        assert c.get("/_tfw/api/stats").json()["would"] == 1
        state["enforce"] = True
        for _ in range(80):
            if c.get("/_tfw/api/stats").json()["mode"] == "enforce":
                break
            _t.sleep(0.05)
        c.post("/api/v1/identities/", headers=KEY, json=body)
        assert seen[-1] == {"identifier": "u1", "traits": []}    # enforce: phone dropped
