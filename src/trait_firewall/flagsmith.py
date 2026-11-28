"""A small client for the Flagsmith Admin API (self-hosted or SaaS)."""
from __future__ import annotations

import os
from typing import Any, Iterator

import httpx


class Flagsmith:
    def __init__(self, url: str | None = None, token: str | None = None) -> None:
        self.url = (url or os.environ.get("TFW_FLAGSMITH_URL") or "http://localhost:8000").rstrip("/")
        token = token or os.environ.get("TFW_FLAGSMITH_TOKEN") or os.environ.get("FLAGSMITH_API_KEY")
        if not token:
            raise SystemExit("set TFW_FLAGSMITH_TOKEN to an Admin API key or user token")
        # Organisation API keys use "Api-Key", user tokens use "Token". Accept both forms.
        auth = token if token.split(" ")[0] in ("Token", "Api-Key") else (
            f"Api-Key {token}" if "." in token else f"Token {token}")
        self.http = httpx.Client(base_url=self.url, headers={"Authorization": auth}, timeout=30.0)

    def get(self, path: str, **params: Any) -> Any:
        r = self.http.get(path, params=params or None)
        r.raise_for_status()
        return r.json()

    def pages(self, path: str, **params: Any) -> Iterator[dict]:
        params.setdefault("page_size", 100)
        page = 1
        while True:
            data = self.get(path, page=page, **params)
            if isinstance(data, list):
                yield from data
                return
            yield from data.get("results", [])
            if not data.get("next"):
                return
            page += 1

    def delete(self, path: str) -> int:
        r = self.http.delete(path)
        if r.status_code not in (200, 202, 204, 404):
            r.raise_for_status()
        return r.status_code

    # ---------- shapes we use ----------
    def projects(self) -> list[dict]:
        return list(self.pages("/api/v1/projects/"))

    def environments(self, project_id: int) -> list[dict]:
        return list(self.pages("/api/v1/environments/", project=project_id))

    def identities(self, env_key: str, q: str | None = None) -> Iterator[dict]:
        params = {"q": q} if q else {}
        return self.pages(f"/api/v1/environments/{env_key}/identities/", **params)

    def traits(self, env_key: str, identity_id: int) -> list[dict]:
        return list(self.pages(f"/api/v1/environments/{env_key}/identities/{identity_id}/traits/"))

    def delete_identity(self, env_key: str, identity_id: int) -> int:
        return self.delete(f"/api/v1/environments/{env_key}/identities/{identity_id}/")

    def segments(self, project_id: int) -> list[dict]:
        return list(self.pages(f"/api/v1/projects/{project_id}/segments/"))

    def segment(self, project_id: int, segment_id: int) -> dict:
        return self.get(f"/api/v1/projects/{project_id}/segments/{segment_id}/")

    def version(self) -> str:
        try:
            r = self.http.get("/version")
            return r.json().get("ci_commit_sha") or r.json().get("image_tag") or "unknown"
        except Exception:
            return "unknown"


def trait_value(t: dict) -> Any:
    vt = t.get("value_type")
    if vt == "int":
        return t.get("integer_value")
    if vt == "float":
        return t.get("float_value")
    if vt == "bool":
        return t.get("boolean_value")
    return t.get("string_value") if t.get("string_value") is not None else t.get("trait_value")


def iter_conditions(rules: list[dict], path: str = "") -> Iterator[tuple[dict, str]]:
    for i, r in enumerate(rules or []):
        p = f"{path}/{r.get('type', 'rule')}[{i}]"
        for c in r.get("conditions") or []:
            yield c, p
        yield from iter_conditions(r.get("rules") or [], p)
