"""Find personal data in trait keys and values.

Two kinds of signal:
- value: the value itself matches a pattern with a checksum or strict shape (email, phone, Aadhaar, PAN, card, IP).
- key: the trait key name says what it holds (name, dob, address). Weaker, so we report it as "likely".
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# International (+CC ...) or Indian mobile (10 digits starting 6-9), spaces and dashes allowed.
PHONE_INTL = re.compile(r"\+\d{1,3}[\s\-]?(?:\d[\s\-]?){6,13}\d")
PHONE_IN = re.compile(r"(?<![\d])(?:0)?[6-9]\d{4}[\s\-]?\d{5}(?![\d])")
AADHAAR = re.compile(r"(?<![\d])[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}(?![\d])")
PAN = re.compile(r"(?<![A-Z])[A-Z]{3}[PCHABGJLFT][A-Z]\d{4}[A-Z](?![A-Z])")
CARD = re.compile(r"(?<![\d])(?:\d[ \-]?){12,18}\d(?![\d])")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")

# key name -> kind. Matched on the normalised key (lowercase, no separators).
KEY_HINTS: dict[str, str] = {
    "email": "email", "emailaddress": "email", "mail": "email",
    "phone": "phone", "phonenumber": "phone", "mobile": "phone", "msisdn": "phone", "whatsapp": "phone",
    "name": "name", "fullname": "name", "firstname": "name", "lastname": "name", "surname": "name",
    "displayname": "name",
    "dob": "birth_date", "dateofbirth": "birth_date", "birthday": "birth_date", "birthdate": "birth_date",
    "address": "address", "street": "address", "streetaddress": "address", "pincode": "address",
    "zipcode": "address", "postcode": "address", "zip": "address",
    "ip": "ip", "ipaddress": "ip",
    "aadhaar": "national_id", "aadhar": "national_id", "pan": "national_id", "ssn": "national_id",
    "passport": "national_id",
    "lat": "location", "lng": "location", "latitude": "location", "longitude": "location",
    "gps": "location",
}

# Verhoeff tables for the Aadhaar checksum.
_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
      [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
      [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
      [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
      [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
      [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff_ok(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


@dataclass(frozen=True)
class Hit:
    kind: str          # email, phone, name, ...
    source: str        # "value" or "key"
    match: str = ""    # the matched text (never printed raw; see mask())


def norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def key_kind(key: str) -> str | None:
    k = norm_key(key)
    if k in KEY_HINTS:
        return KEY_HINTS[k]
    for suffix in ("email", "phone", "mobile", "name", "address", "dob"):
        if k.endswith(suffix) and len(k) > len(suffix):
            return KEY_HINTS.get(suffix, suffix)
    return None


def value_hits(value: object) -> list[Hit]:
    """Pattern hits inside one value. Booleans and numbers other than long digit runs are ignored."""
    if value is None or isinstance(value, bool):
        return []
    if isinstance(value, float):
        return []
    s = str(value)
    if not s or len(s) > 4000:
        return []
    hits: list[Hit] = []
    for m in EMAIL.finditer(s):
        hits.append(Hit("email", "value", m.group()))
    taken = "".join(h.match for h in hits)
    for m in AADHAAR.finditer(s):
        d = re.sub(r"\D", "", m.group())
        if len(d) == 12 and verhoeff_ok(d):
            hits.append(Hit("national_id", "value", m.group()))
    for m in PAN.finditer(s):
        hits.append(Hit("national_id", "value", m.group()))
    for m in CARD.finditer(s):
        d = re.sub(r"\D", "", m.group())
        if 13 <= len(d) <= 19 and luhn_ok(d) and not any(h.kind == "national_id" and re.sub(r"\D", "", h.match) == d for h in hits):
            hits.append(Hit("card", "value", m.group()))
    if not any(h.kind in ("card", "national_id") for h in hits):
        for rx in (PHONE_INTL, PHONE_IN):
            for m in rx.finditer(s):
                if m.group() not in taken:
                    hits.append(Hit("phone", "value", m.group()))
                    break
            if any(h.kind == "phone" for h in hits):
                break
    for m in IPV4.finditer(s):
        try:
            ip = ipaddress.ip_address(m.group())
        except ValueError:
            continue
        if not (ip.is_loopback or ip.is_unspecified):
            hits.append(Hit("ip", "value", m.group()))
    return hits


def classify(key: str, value: object) -> list[Hit]:
    """All hits for one trait. Value hits first, then a key hint if no value hit of the same kind."""
    hits = value_hits(value)
    kk = key_kind(key)
    if kk and not any(h.kind == kk for h in hits) and value not in (None, "", False):
        hits.append(Hit(kk, "key", str(value)))
    return hits


def mask(s: str) -> str:
    """Show the shape, never the value: 'nani@example.com' -> 'n***@e******.com'."""
    s = str(s)
    if "@" in s:
        user, _, dom = s.partition("@")
        base, dot, tld = dom.rpartition(".")
        return f"{user[:1]}***@{base[:1]}{'*' * max(len(base) - 1, 2)}{dot}{tld}"
    digits = re.sub(r"\D", "", s)
    if len(digits) >= 6 and len(digits) >= len(s) * 0.6:
        return f"{s[:3]}{'•' * max(len(s) - 5, 3)}{s[-2:]}"
    if len(s) <= 2:
        return "•" * len(s)
    return f"{s[:1]}{'•' * min(len(s) - 1, 8)}"
