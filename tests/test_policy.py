import pytest

from trait_firewall import detect
from trait_firewall.check import check_condition
from trait_firewall.erase import Receipt, Step, verify_receipt
from trait_firewall.policy import Policy, PolicyError, age_band, derive, phone_country

POLICY = {
    "version": 1,
    "identifier": "hash_if_pii",
    "traits": {
        "email": {"action": "derive", "using": "email_domain", "into": "email_domain"},
        "phone": {"action": "derive", "into": "phone_country"},
        "age": {"action": "derive", "using": "age_band", "into": "age_band"},
        "name": "drop",
        "city": "transient",
        "user_ref": "hash",
    },
}


@pytest.fixture
def pol():
    return Policy.from_dict(POLICY, secret="test-secret")


# ---------- detect ----------
@pytest.mark.parametrize("value,kind", [
    ("nani@example.com", "email"),
    ("+91 98450 12345", "phone"),
    ("9845012345", "phone"),
    ("ABCPE1234F", "national_id"),          # PAN shape
    ("4111 1111 1111 1111", "card"),        # Luhn-valid test card
    ("203.0.113.9", "ip"),
])
def test_value_hits(value, kind):
    assert kind in {h.kind for h in detect.value_hits(value)}


@pytest.mark.parametrize("value", ["hi-IN", "beta", "12345", True, 71, 3.5, "v2.1.0", "2026-11-25", "127.0.0.1"])
def test_no_false_positives(value):
    assert detect.value_hits(value) == []


def test_aadhaar_needs_valid_checksum():
    assert detect.verhoeff_ok("234123412346")
    assert not detect.verhoeff_ok("234123412345")
    assert any(h.kind == "national_id" for h in detect.value_hits("2341 2341 2346"))
    assert not any(h.kind == "national_id" for h in detect.value_hits("2341 2341 2345"))


def test_key_hint():
    hits = detect.classify("first_name", "Kamla")
    assert hits and hits[0].kind == "name" and hits[0].source == "key"
    assert detect.classify("language", "hi-IN") == []


def test_mask_hides_value():
    assert "nani" not in detect.mask("nani@example.com")
    assert "45012" not in detect.mask("+91 98450 12345")


# ---------- derive ----------
def test_derivations():
    assert derive("email_domain", "Nani@Example.COM") == "example.com"
    assert phone_country("+91 98450 12345") == "IN"
    assert phone_country("+44 7700 900123") == "GB"
    assert phone_country("9845012345") == "IN"
    assert age_band(71) == "70_79" and age_band(12) == "under_18" and age_band(85) == "80_plus"
    assert derive("ip_prefix", "203.0.113.9") == "203.0.113.0/24"


# ---------- policy ----------
def test_apply_traits(pol):
    out, acts = pol.apply_traits([
        {"trait_key": "email", "trait_value": "nani@example.com"},
        {"trait_key": "phone", "trait_value": "+91 98450 12345"},
        {"trait_key": "age", "trait_value": 71},
        {"trait_key": "name", "trait_value": "Kamla Devi"},
        {"trait_key": "city", "trait_value": "Jaipur"},
        {"trait_key": "language", "trait_value": "hi-IN"},
        {"trait_key": "contact", "trait_value": "call me on +91 99887 76655"},   # not in policy: detected
    ])
    stored = {t["trait_key"]: t["trait_value"] for t in out if not t.get("transient")}
    transient = {t["trait_key"] for t in out if t.get("transient")}
    assert stored == {"email_domain": "example.com", "phone_country": "IN", "age_band": "70_79", "language": "hi-IN"}
    assert transient == {"email", "phone", "age", "city", "contact"}
    assert "name" not in stored and "name" not in transient
    assert {a.key: a.action for a in acts}["contact"] == "transient"
    assert {a.key: a.reason for a in acts}["contact"] == "detected"


def test_identifier_hash_if_pii(pol):
    h, a = pol.identifier_out("nani@example.com")
    assert h.startswith("h_") and len(h) == 22 and a.kind == "email"
    assert pol.identifier_out(h) == (h, None)                 # idempotent
    assert pol.identifier_out("user-8f3a") == ("user-8f3a", None)
    assert pol.identifier_out("nani@example.com")[0] == h     # stable


def test_app_transient_is_respected(pol):
    out, _ = pol.apply_traits([{"trait_key": "email", "trait_value": "a@b.co", "transient": True}])
    assert out == [{"trait_key": "email", "trait_value": "a@b.co", "transient": True}]


def test_delete_trait_passes(pol):
    out, acts = pol.apply_traits([{"trait_key": "name", "trait_value": None}])
    assert out == [{"trait_key": "name", "trait_value": None}] and acts == []


def test_event_traits_and_metadata(pol):
    traits, _ = pol.apply_trait_dict({"email": "a@b.co", "plan": "pro"})
    assert traits == {"email_domain": "b.co", "plan": "pro"}
    meta, kinds = pol.scrub({"note": "reach me at a@b.co", "n": 3})
    assert meta == {"note": "reach me at [email]", "n": 3} and kinds == ["email"]


def test_hash_needs_secret():
    p = Policy.from_dict(POLICY, secret=None)
    with pytest.raises(PolicyError):
        p.hash("x")


def test_bad_policy():
    with pytest.raises(PolicyError):
        Policy.from_dict({"traits": {"email": {"action": "encrypt"}}})


# ---------- check ----------
def test_check_flags_dropped_and_rewrites(pol):
    issues = check_condition(pol, "elders", {"property": "age", "operator": "GREATER_THAN_INCLUSIVE", "value": "60"})
    assert issues[0].level == "changes" and "age_band IN 60_69,70_79,80_plus" in issues[0].suggestion
    issues = check_condition(pol, "vip", {"property": "name", "operator": "EQUAL", "value": "Kamla"})
    assert issues[0].level == "breaks"
    issues = check_condition(pol, "staff", {"property": "email", "operator": "CONTAINS", "value": "@memories.family"})
    assert issues[-1].fix == {"property": "email_domain", "operator": "EQUAL", "value": "memories.family"}
    issues = check_condition(pol, "beta", {"property": "email", "operator": "IN", "value": "a@b.co,c@d.co"})
    assert issues[0].level == "pii" and issues[0].fix["property"] == "$.identity.identifier"
    assert issues[0].fix["value"] == f"{pol.hash('a@b.co')},{pol.hash('c@d.co')}"
    assert "a@b.co" not in issues[0].rule
    issues = check_condition(pol, "teens", {"property": "age", "operator": "LESS_THAN", "value": "15"})
    assert issues[0].fix is None and "not a band edge" in issues[0].suggestion


# ---------- receipt ----------
def test_receipt_signature():
    r = Receipt("req", "fp_x", True, "t0", "t1", steps=[Step("identity", "env", 1, "delete", True)])
    r.sign(b"k")
    data = {**r.body(), "signature": r.signature}
    assert verify_receipt(data, b"k")
    data["steps"][0]["found"] = 0
    assert not verify_receipt(data, b"k")
