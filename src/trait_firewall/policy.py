"""The trait policy: what may be stored in Flagsmith, and in what form.

Actions for one trait:
  keep       store as sent
  transient  send to Flagsmith for this evaluation only; Flagsmith does not store it (native `transient: true`)
  drop       remove before it reaches Flagsmith
  hash       store an HMAC of the value (stable, so EQUAL rules on the hash still work)
  derive     store a coarse trait instead (email -> email_domain, age -> age_band, ...).
             The original goes along as transient (default) so rules on it still work in that request.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import detect

ACTIONS = {"keep", "transient", "drop", "hash", "derive"}
DERIVATIONS = {"email_domain", "phone_country", "age_band", "birth_year", "ip_prefix"}
ID_ACTIONS = {"keep", "hash", "hash_if_pii"}

# Calling codes we map to ISO country. Unknown codes stay as "+NN".
CALLING_CODES = {"1": "US", "7": "RU", "20": "EG", "27": "ZA", "31": "NL", "33": "FR", "34": "ES", "39": "IT",
                 "44": "GB", "49": "DE", "55": "BR", "60": "MY", "61": "AU", "62": "ID", "63": "PH", "65": "SG",
                 "66": "TH", "81": "JP", "82": "KR", "84": "VN", "86": "CN", "90": "TR", "91": "IN", "92": "PK",
                 "94": "LK", "880": "BD", "971": "AE", "966": "SA", "977": "NP", "234": "NG", "254": "KE"}


class PolicyError(ValueError):
    pass


@dataclass
class Rule:
    action: str
    into: str | None = None        # derive: name of the new trait
    using: str | None = None       # derive: which derivation
    original: str = "transient"    # derive: what happens to the original (transient | drop)


@dataclass
class Action:
    """One decision, for the live log and the counters. Never holds the value."""
    key: str
    action: str
    kind: str | None = None
    into: str | None = None
    reason: str = "policy"         # policy | detected | default


@dataclass
class Policy:
    identifier: str = "hash_if_pii"
    traits: dict[str, Rule] = field(default_factory=dict)
    default: str = "keep"
    on_detect: str = "transient"
    scrub_event_metadata: bool = True
    secret: bytes | None = None
    source: str = "<defaults>"

    # ---------- loading ----------
    @classmethod
    def load(cls, path: str | Path | None, secret: str | None = None) -> "Policy":
        if path is None:
            return cls(secret=_secret(secret, "TFW_SECRET"))
        raw = yaml.safe_load(Path(path).read_text()) or {}
        return cls.from_dict(raw, secret=secret, source=str(path))

    @classmethod
    def from_dict(cls, raw: dict, secret: str | None = None, source: str = "<dict>") -> "Policy":
        if raw.get("version", 1) != 1:
            raise PolicyError("only policy version 1 is supported")
        ident = raw.get("identifier", "hash_if_pii")
        if isinstance(ident, dict):
            ident = ident.get("action", "hash_if_pii")
        if ident not in ID_ACTIONS:
            raise PolicyError(f"identifier action must be one of {sorted(ID_ACTIONS)}, got {ident!r}")
        rules: dict[str, Rule] = {}
        for key, spec in (raw.get("traits") or {}).items():
            if isinstance(spec, str):
                spec = {"action": spec}
            act = spec.get("action")
            if act not in ACTIONS:
                raise PolicyError(f"trait {key!r}: action must be one of {sorted(ACTIONS)}, got {act!r}")
            r = Rule(action=act, into=spec.get("into"), using=spec.get("using"),
                     original=spec.get("original", "transient"))
            if act == "derive":
                r.using = r.using or _guess_derivation(key, r.into)
                if r.using not in DERIVATIONS:
                    raise PolicyError(f"trait {key!r}: derive needs `using` in {sorted(DERIVATIONS)}")
                r.into = r.into or r.using
                if r.original not in ("transient", "drop"):
                    raise PolicyError(f"trait {key!r}: original must be transient or drop")
            rules[key] = r
        default = raw.get("default", "keep")
        on_detect = raw.get("on_detect", "transient")
        for name, v in (("default", default), ("on_detect", on_detect)):
            if v not in ("keep", "transient", "drop", "hash"):
                raise PolicyError(f"{name} must be keep, transient, drop or hash")
        env_name = raw.get("secret_env", "TFW_SECRET")
        p = cls(identifier=ident, traits=rules, default=default, on_detect=on_detect,
                scrub_event_metadata=bool((raw.get("events") or {}).get("scrub_metadata", True)),
                secret=_secret(secret, env_name), source=source)
        return p

    def needs_secret(self) -> bool:
        return (self.identifier != "keep" or self.default == "hash" or self.on_detect == "hash"
                or any(r.action == "hash" for r in self.traits.values()))

    # ---------- primitives ----------
    def hash(self, value: object) -> str:
        if not self.secret:
            raise PolicyError("this policy hashes values but no secret is set (TFW_SECRET)")
        mac = hmac.new(self.secret, str(value).encode(), hashlib.sha256).digest()
        return "h_" + base64.b32encode(mac).decode().lower().rstrip("=")[:20]

    def identifier_out(self, identifier: str | None) -> tuple[str | None, Action | None]:
        if not identifier:
            return identifier, None
        if self.identifier == "keep":
            return identifier, None
        if identifier.startswith("h_") and len(identifier) == 22:
            return identifier, None   # already hashed (idempotent)
        if self.identifier == "hash_if_pii":
            hits = detect.value_hits(identifier)
            if not hits:
                return identifier, None
            return self.hash(identifier), Action("$identifier", "hash", hits[0].kind, reason="detected")
        return self.hash(identifier), Action("$identifier", "hash", reason="policy")

    def rule_for(self, key: str, value: object) -> tuple[Rule, str, str | None]:
        """(rule, reason, kind) for one trait."""
        if key in self.traits:
            hits = detect.classify(key, value)
            return self.traits[key], "policy", hits[0].kind if hits else None
        hits = detect.classify(key, value)
        if hits:
            return Rule(self.on_detect), "detected", hits[0].kind
        return Rule(self.default), "default", None

    # ---------- traits as the SDK sends them ----------
    def apply_traits(self, traits: list[dict]) -> tuple[list[dict], list[Action]]:
        out: list[dict] = []
        actions: list[Action] = []
        for t in traits or []:
            if not isinstance(t, dict) or "trait_key" not in t:
                out.append(t)
                continue
            key, value = t["trait_key"], t.get("trait_value")
            if value is None:          # a delete request: always allowed through
                out.append(t)
                continue
            rule, reason, kind = self.rule_for(key, value)
            if t.get("transient") and rule.action != "drop":
                out.append(t)          # the app already asked Flagsmith not to store it
                continue
            new, act = self._apply_one(key, value, rule)
            out.extend(new)
            if act != "keep":
                actions.append(Action(key, act, kind, rule.into if act == "derive" else None, reason))
        return out, actions

    def _apply_one(self, key: str, value: object, rule: Rule) -> tuple[list[dict], str]:
        a = rule.action
        if a == "keep":
            return [{"trait_key": key, "trait_value": value}], "keep"
        if a == "transient":
            return [{"trait_key": key, "trait_value": value, "transient": True}], "transient"
        if a == "drop":
            return [], "drop"
        if a == "hash":
            return [{"trait_key": key, "trait_value": self.hash(value)}], "hash"
        # derive
        res: list[dict] = []
        derived = derive(rule.using or "", value)
        if derived is not None:
            res.append({"trait_key": rule.into, "trait_value": derived})
        if rule.original == "transient":
            res.append({"trait_key": key, "trait_value": value, "transient": True})
        return res, "derive"

    # ---------- dict-shaped traits (experiment events) ----------
    def apply_trait_dict(self, traits: dict[str, Any] | None) -> tuple[dict | None, list[Action]]:
        if not traits:
            return traits, []
        lst = [{"trait_key": k, "trait_value": v} for k, v in traits.items()]
        new, actions = self.apply_traits(lst)
        # events store whatever they get, so "transient" means "do not keep" here
        return {t["trait_key"]: t["trait_value"] for t in new if not t.get("transient")}, actions

    def scrub(self, value: Any) -> tuple[Any, list[str]]:
        """Replace personal data found anywhere inside a JSON value."""
        kinds: list[str] = []

        def walk(v: Any) -> Any:
            if isinstance(v, dict):
                return {k: walk(x) for k, x in v.items()}
            if isinstance(v, list):
                return [walk(x) for x in v]
            if isinstance(v, str):
                s = v
                for h in detect.value_hits(v):
                    kinds.append(h.kind)
                    s = s.replace(h.match, f"[{h.kind}]")
                return s
            return v

        return walk(value), kinds


def _secret(explicit: str | None, env_name: str) -> bytes | None:
    s = explicit or os.environ.get(env_name)
    return s.encode() if s else None


def _guess_derivation(key: str, into: str | None) -> str | None:
    if into in DERIVATIONS:
        return into
    kind = detect.key_kind(key)
    return {"email": "email_domain", "phone": "phone_country", "birth_date": "birth_year",
            "ip": "ip_prefix"}.get(kind or "", "age_band" if "age" in key.lower() else None)


# ---------- derivations ----------
def derive(using: str, value: object) -> object | None:
    try:
        if using == "email_domain":
            m = detect.EMAIL.search(str(value))
            return m.group().split("@", 1)[1].lower() if m else None
        if using == "phone_country":
            return phone_country(str(value))
        if using == "age_band":
            return age_band(value)
        if using == "birth_year":
            d = _date(value)
            return d.year if d else None
        if using == "ip_prefix":
            ip = ipaddress.ip_address(str(value).strip())
            net = ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False)
            return str(net)
    except (ValueError, TypeError):
        return None
    return None


def phone_country(s: str) -> str | None:
    d = re.sub(r"[^\d+]", "", s)
    if d.startswith("+"):
        digits = d[1:]
        for n in (3, 2, 1):
            if digits[:n] in CALLING_CODES:
                return CALLING_CODES[digits[:n]]
        return "+" + digits[:2]
    if re.fullmatch(r"0?[6-9]\d{9}", d):
        return "IN"
    return None


def age_band(value: object) -> str | None:
    age: int | None = None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        age = int(value)
    else:
        s = str(value).strip()
        if s.isdigit():
            age = int(s)
        else:
            d = _date(s)
            if d:
                today = dt.date.today()
                age = today.year - d.year - ((today.month, today.day) < (d.month, d.day))
    if age is None or age < 0 or age > 130:
        return None
    if age < 18:
        return "under_18"
    if age >= 80:
        return "80_plus"
    lo = age // 10 * 10
    return f"{lo}_{lo + 9}"


def _date(value: object) -> dt.date | None:
    s = str(value).strip()[:10]
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y", "%Y/%m/%d"):
        try:
            return dt.datetime.strptime(s, fmt).date()
        except ValueError:
            continue
    return None
