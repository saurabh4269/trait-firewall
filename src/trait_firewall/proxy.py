"""The firewall: a reverse proxy in front of self-hosted Flagsmith's SDK API.

Point your SDK's api_url at this proxy instead of Flagsmith. Requests that carry identity data
(identify, traits, experiment events) are rewritten with the policy before they reach Flagsmith.
Everything else passes through unchanged. The proxy never logs or stores a trait value.
"""
from __future__ import annotations

import json
import os
import re
import time
from collections import Counter, deque
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import quote, unquote

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from .policy import Action, Policy
from .store import SeenStore

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "host", "content-length", "content-encoding"}
DEPRECATED_TRAIT = re.compile(r"^/api/v1/identities/(?P<identifier>[^/]+)/traits/(?P<key>[^/]+)/?$")


class Stats:
    def __init__(self) -> None:
        self.started = time.time()
        self.requests = 0
        self.rewritten = 0
        self.by_action: Counter[str] = Counter()
        self.by_key: Counter[tuple[str, str]] = Counter()
        self.recent: deque[dict] = deque(maxlen=60)
        self.identities: set[str] = set()

    def record(self, path: str, actions: list[Action], identifier_out: str | None) -> None:
        if identifier_out:
            self.identities.add(identifier_out)
        if not actions:
            return
        self.rewritten += 1
        for a in actions:
            self.by_action[a.action] += 1
            self.by_key[(a.key, a.action)] += 1
        self.recent.appendleft({
            "t": time.time(), "path": path,
            # the stored identifier is safe to show: it is either not personal data or already hashed
            "identity": identifier_out,
            "actions": [{"key": a.key, "action": a.action, "kind": a.kind, "into": a.into, "reason": a.reason}
                        for a in actions],
        })

    def snapshot(self) -> dict:
        return {
            "uptime_s": round(time.time() - self.started),
            "requests": self.requests,
            "rewritten": self.rewritten,
            "identities": len(self.identities),
            "by_action": dict(self.by_action),
            "by_key": [{"key": k, "action": a, "count": c} for (k, a), c in self.by_key.most_common(20)],
            "recent": list(self.recent)[:25],
        }


def create_app(policy: Policy, upstream: str, store_path: str | None = None,
               transport: httpx.AsyncBaseTransport | None = None) -> Starlette:
    if policy.needs_secret() and not policy.secret:
        raise SystemExit("policy hashes values but TFW_SECRET is not set; refusing to start")
    upstream = upstream.rstrip("/")
    stats = Stats()
    store = SeenStore(store_path) if store_path else None
    client: dict[str, httpx.AsyncClient] = {}

    @asynccontextmanager
    async def lifespan(app):
        client["c"] = httpx.AsyncClient(base_url=upstream, timeout=15.0, transport=transport)
        yield
        await client["c"].aclose()
        if store:
            store.close()

    def seen(env_key: str | None, identifier: str | None) -> None:
        if store and env_key and identifier:
            store.touch(env_key, identifier)

    async def forward(request: Request, path: str, body: bytes | None, query: str | None = None) -> Response:
        headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP}
        url = path + (f"?{query}" if query else "")
        r = await client["c"].request(request.method, url, headers=headers,
                                      content=body if body is not None else await request.body())
        out_headers = {k: v for k, v in r.headers.items() if k.lower() not in HOP}
        return Response(r.content, status_code=r.status_code, headers=out_headers)

    async def handle(request: Request) -> Response:
        stats.requests += 1
        path = request.url.path
        env_key = request.headers.get("x-environment-key")
        if not env_key or not path.startswith("/api/v1/"):
            return await forward(request, path, None, request.url.query)

        norm = path.rstrip("/")
        raw = await request.body()
        data: Any = None
        if raw:
            try:
                data = json.loads(raw)
            except ValueError:
                return await forward(request, path, raw, request.url.query)

        actions: list[Action] = []
        ident_out: str | None = None
        query = request.url.query

        if norm == "/api/v1/identities":
            if request.method == "GET":
                params = dict(request.query_params)
                if params.get("identifier"):
                    ident_out, a = policy.identifier_out(params["identifier"])
                    if a:
                        actions.append(a)
                    params["identifier"] = ident_out
                    query = "&".join(f"{quote(k)}={quote(str(v))}" for k, v in params.items())
            elif isinstance(data, dict):
                ident_out, a = policy.identifier_out(data.get("identifier"))
                if a:
                    actions.append(a)
                data["identifier"] = ident_out
                data["traits"], acts = policy.apply_traits(data.get("traits") or [])
                actions += acts
            if not (isinstance(data, dict) and data.get("transient")) and request.query_params.get("transient") not in ("true", "1"):
                seen(env_key, ident_out)

        elif norm == "/api/v1/traits" and isinstance(data, dict):
            key = data.get("trait_key")
            data, acts, ident_out = _trait_obj(policy, data)
            actions += acts
            seen(env_key, ident_out)
            if data is None:   # nothing may be stored
                stats.record(norm, actions, ident_out)
                return JSONResponse({"trait_key": key, "trait_value": None}, status_code=200)

        elif norm == "/api/v1/traits/bulk" and isinstance(data, list):
            new = []
            for item in data:
                item2, acts, ident_out = _trait_obj(policy, item)
                actions += acts
                seen(env_key, ident_out)
                if item2 is not None:
                    new.append(item2)
            data = new
            if not data:
                stats.record(norm, actions, ident_out)
                return JSONResponse([], status_code=200)

        elif norm == "/api/v1/traits/increment-value" and isinstance(data, dict):
            ident_out, a = policy.identifier_out(data.get("identifier"))
            if a:
                actions.append(a)
            data["identifier"] = ident_out
            seen(env_key, ident_out)

        elif norm == "/api/v1/events" and isinstance(data, dict):
            for ev in data.get("events") or []:
                if not isinstance(ev, dict):
                    continue
                if ev.get("identifier"):
                    ev["identifier"], a = policy.identifier_out(ev["identifier"])
                    if a:
                        actions.append(a)
                    ident_out = ev["identifier"]
                if isinstance(ev.get("traits"), dict):
                    ev["traits"], acts = policy.apply_trait_dict(ev["traits"])
                    actions += acts
                if policy.scrub_event_metadata and ev.get("metadata") is not None:
                    ev["metadata"], kinds = policy.scrub(ev["metadata"])
                    actions += [Action("$metadata", "scrub", k, reason="detected") for k in kinds]

        elif (m := DEPRECATED_TRAIT.match(path)) and isinstance(data, dict):
            identifier = unquote(m["identifier"])
            ident_out, a = policy.identifier_out(identifier)
            if a:
                actions.append(a)
            new, acts = policy.apply_traits([{"trait_key": unquote(m["key"]), "trait_value": data.get("trait_value")}])
            actions += acts
            stored = [t for t in new if not t.get("transient")]
            if not stored:   # nothing may be stored: answer like Flagsmith would without storing
                stats.record(path, actions, ident_out)
                return JSONResponse({"trait_key": unquote(m["key"]), "trait_value": None}, status_code=200)
            t = stored[0]
            path = f"/api/v1/identities/{quote(str(ident_out), safe='')}/traits/{quote(t['trait_key'], safe='')}"
            data = {"trait_value": t["trait_value"]}
            seen(env_key, ident_out)

        stats.record(norm, actions, ident_out)
        body = json.dumps(data).encode() if data is not None else raw
        return await forward(request, path, body, query)

    async def live(request: Request) -> Response:
        from .report import live_html
        return HTMLResponse(live_html())

    async def api_stats(request: Request) -> Response:
        snap = stats.snapshot()
        snap["policy"] = {"source": policy.source, "identifier": policy.identifier,
                          "default": policy.default, "on_detect": policy.on_detect,
                          "rules": {k: {"action": r.action, "into": r.into} for k, r in policy.traits.items()}}
        snap["upstream"] = upstream
        return JSONResponse(snap)

    async def health(request: Request) -> Response:
        return JSONResponse({"ok": True})

    routes = [
        Route("/_tfw", live), Route("/_tfw/", live),
        Route("/_tfw/api/stats", api_stats),
        Route("/_tfw/health", health),
        Route("/{path:path}", handle, methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]),
    ]
    return Starlette(routes=routes, lifespan=lifespan)


def _trait_obj(policy: Policy, item: dict) -> tuple[dict | None, list[Action], str | None]:
    """{identity: {identifier}, trait_key, trait_value} as used by /traits/ and /traits/bulk/."""
    actions: list[Action] = []
    ident = item.get("identity") or {}
    ident_out, a = policy.identifier_out(ident.get("identifier"))
    if a:
        actions.append(a)
    if ident:
        item["identity"] = {**ident, "identifier": ident_out}
    new, acts = policy.apply_traits([{"trait_key": item.get("trait_key"), "trait_value": item.get("trait_value"),
                                      "transient": item.get("transient", False)}])
    actions += acts
    stored = [t for t in new if not t.get("transient")]
    if not stored:
        return None, actions, ident_out
    # one input trait can become one stored trait (keep/hash/derive); the transient original is not useful here
    t = stored[0]
    item = {**item, "trait_key": t["trait_key"], "trait_value": t["trait_value"]}
    item.pop("transient", None)
    return item, actions, ident_out


def main() -> None:  # pragma: no cover - used by the container
    import uvicorn
    policy = Policy.load(os.environ.get("TFW_POLICY") or None)
    app = create_app(policy, os.environ.get("TFW_UPSTREAM", "http://localhost:8000"),
                     os.environ.get("TFW_STORE", "/data/tfw-seen.sqlite"))
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("TFW_PORT", "8080")))
