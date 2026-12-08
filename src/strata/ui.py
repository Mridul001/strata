"""Graph explorer UI: `strata ui` serves a local web page for browsing the knowledge graph.

What it shows
  * the whole graph (or, when it is too big to draw, an overview of categories and the edges between them)
  * the part of the graph that answers a question (footprint, blast radius, who owns, access, explain, path)
  * details of any node or edge: properties per source, evidence, confidence and what the edge type means

Security (the page exposes the whole infrastructure map, so it gets the same care as the MCP server)
  * binds to a loopback address only; reach a remote instance with `kubectl port-forward` or an SSH tunnel
  * Host header must match the bound address (blocks DNS rebinding); cross-site Origins are rejected
  * GET only; the store is opened read-only; a strict Content-Security-Policy forbids inline and remote scripts
  * graph values are attacker-writable data: the page renders them with textContent / canvas text only
"""

from __future__ import annotations

import ipaddress
import json
from importlib import resources
from typing import Any
from urllib.parse import urlsplit

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .query import TRUST_NOTICE, QueryEngine
from .schema import HUB_RELS, RELS, category

MAX_GRAPH_NODES = 1500        # above this the whole-graph view switches to the category overview
MAX_SUBGRAPH_NODES = 400      # cap for a question's highlighted subgraph
MAX_NEIGHBORS = 150

# Questions the UI may run, mapped to QueryEngine methods and their positional arguments.
TOOLS: dict[str, tuple[str, tuple[str, ...]]] = {
    "service_footprint": ("service_footprint", ("service",)),
    "explain_membership": ("explain", ("service", "target")),
    "blast_radius": ("blast_radius", ("ref",)),
    "who_owns": ("who_owns", ("ref",)),
    "service_access": ("service_access", ("service",)),
    "find_path": ("find_path", ("source", "target")),
    "neighbors": ("neighbors", ("ref",)),
    "get_entity": ("get_entity", ("ref",)),
    "unlinked_resources": ("unlinked_resources", ()),
    "findings": ("findings", ()),
}

IMPACT_TEXT = {
    "forward": "If the source fails, the target may be affected.",
    "reverse": "If the target fails, the source may be affected.",
    "none": "No failure coupling: this edge records a fact (management, permission, provenance), not a dependency.",
}

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _Guard:
    """Pure-ASGI gate: GET/HEAD only, Host allowlist, same-origin only, hardening headers."""

    def __init__(self, app, allowed_hosts: set[str]):
        self.app = app
        self.allowed_hosts = allowed_hosts

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        host = headers.get("host", "")
        origin = headers.get("origin")
        if scope["method"] not in ("GET", "HEAD"):
            return await _plain(send, 405, "method not allowed")
        if host not in self.allowed_hosts:
            return await _plain(send, 421, "unknown host")
        if origin and urlsplit(origin).netloc not in self.allowed_hosts:
            return await _plain(send, 403, "cross-origin request rejected")

        async def send_hardened(message):
            if message["type"] == "http.response.start":
                h = list(message.get("headers") or [])
                h += [(b"content-security-policy", CSP.encode()), (b"x-content-type-options", b"nosniff"),
                      (b"x-frame-options", b"DENY"), (b"referrer-policy", b"no-referrer"),
                      (b"cache-control", b"no-store")]
                message = {**message, "headers": h}
            await send(message)
        return await self.app(scope, receive, send_hardened)


async def _plain(send, status: int, text: str) -> None:
    body = text.encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"text/plain; charset=utf-8"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


class GraphApi:
    """Read-only graph views over the store (direct SQL for whole-graph scans, the engine for questions)."""

    def __init__(self, engine: QueryEngine):
        self.engine = engine
        self.store = engine.store

    def _q(self, sql: str, params: tuple | list = ()) -> list[Any]:
        with self.store._lock:
            return self.store.db.execute(sql, params).fetchall()

    def _all_nodes(self) -> dict[str, dict[str, Any]]:
        owners: dict[str, list[str]] = {}
        for r in self._q("SELECT key, owner FROM observations ORDER BY key, owner"):
            owners.setdefault(r["key"], []).append(r["owner"])
        out = {}
        for r in self._q("SELECT key, kind, name FROM nodes"):
            out[r["key"]] = {"key": r["key"], "kind": r["kind"], "name": r["name"], "category": category(r["kind"]),
                             "observed": r["key"] in owners, "owners": owners.get(r["key"], [])}
        return out

    def _all_edges(self) -> list[dict[str, Any]]:
        rows = self._q("SELECT src, rel, dst, group_concat(owner, ',') AS owners FROM edges GROUP BY src, rel, dst")
        return [{"src": r["src"], "rel": r["rel"], "dst": r["dst"], "owners": sorted(r["owners"].split(","))} for r in rows]

    # ------------------------------------------------------------------ views

    def graph(self, *, category_: str | None = None, owner: str | None = None, kind: str | None = None,
              hubs: bool = False, limit: int = MAX_GRAPH_NODES) -> dict[str, Any]:
        nodes = self._all_nodes()
        edges = [e for e in self._all_edges() if hubs or e["rel"] not in HUB_RELS]
        total = {"nodes": len(nodes), "edges": len(edges)}
        sel = {k for k, n in nodes.items()
               if (not category_ or n["category"] == category_) and (not kind or n["kind"] == kind)
               and (not owner or owner in n["owners"])}
        if owner:  # also show what this owner's edges point at (often stubs such as ip:/dns: keys)
            sel |= {x for e in edges if owner in e["owners"] for x in (e["src"], e["dst"])}
        filtered = bool(category_ or owner or kind)
        if len(sel) > limit:
            return self._overview(nodes, edges, sel, total, filtered)
        es = [e for e in edges if e["src"] in sel and e["dst"] in sel]
        return {"mode": "graph", "nodes": [nodes[k] for k in sorted(sel)], "edges": es, "total": total,
                "filtered": filtered, "_trust": TRUST_NOTICE}

    def _overview(self, nodes, edges, sel, total, filtered) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for k in sel:
            counts[nodes[k]["category"]] = counts.get(nodes[k]["category"], 0) + 1
        links: dict[tuple[str, str], dict[str, Any]] = {}
        for e in edges:
            if e["src"] in sel and e["dst"] in sel:
                a, b = nodes[e["src"]]["category"], nodes[e["dst"]]["category"]
                if a != b:
                    lk = links.setdefault((a, b), {"count": 0, "rels": {}})
                    lk["count"] += 1
                    lk["rels"][e["rel"]] = lk["rels"].get(e["rel"], 0) + 1
        return {"mode": "overview", "filtered": filtered, "total": total,
                "nodes": [{"key": f"category:{c}", "kind": "category", "name": c, "category": c, "count": n,
                           "observed": True, "owners": []} for c, n in sorted(counts.items())],
                "edges": [{"src": f"category:{a}", "rel": max(v["rels"], key=v["rels"].get), "dst": f"category:{b}",
                           "count": v["count"], "rels": v["rels"], "owners": []} for (a, b), v in sorted(links.items())],
                "hint": "Too many nodes to draw at once. Click a category, or filter by owner or kind.",
                "_trust": TRUST_NOTICE}

    def node(self, key: str) -> dict[str, Any]:
        keys = [key] if self.store.get_node(key) else self.engine.resolve(key)
        n = self.store.get_node(keys[0]) if keys else None
        if not n:
            return {"error": f"no entity matches {key!r}", "_trust": TRUST_NOTICE}

        def brief(k):
            m = self.store.get_node(k)
            return {"key": k, "kind": m.kind if m else "?", "name": m.name if m else k}

        def rows(direction):
            out = []
            for e in self.store.edges(n.key, direction, limit=200):
                other = e.dst if direction == "out" else e.src
                out.append({"direction": direction, "rel": e.rel, "owner": e.owner, "props": e.props,
                            "other": brief(other), "meaning": RELS[e.rel].description if e.rel in RELS else ""})
            return out
        return {"entity": n.as_dict(), "category": category(n.kind), "props_by_owner": n.props_by_owner,
                "edges": rows("out") + rows("in"), "_trust": TRUST_NOTICE}

    def edge(self, src: str, rel: str, dst: str) -> dict[str, Any]:
        rows = self._q("SELECT owner, props FROM edges WHERE src=? AND rel=? AND dst=? ORDER BY owner", (src, rel, dst))
        if not rows:
            return {"error": "no such edge", "_trust": TRUST_NOTICE}
        r = RELS.get(rel)
        s, d = self.store.get_node(src), self.store.get_node(dst)
        return {"src": {"key": src, "kind": s.kind if s else "?", "name": s.name if s else src},
                "rel": rel, "dst": {"key": dst, "kind": d.kind if d else "?", "name": d.name if d else dst},
                "meaning": r.description if r else "", "impact": r.impact if r else "none",
                "impact_text": IMPACT_TEXT.get(r.impact if r else "none", ""), "hub": bool(r and r.hub),
                "asserted_by": [{"owner": x["owner"], "props": json.loads(x["props"])} for x in rows],
                "_trust": TRUST_NOTICE}

    def neighbors(self, key: str, hubs: bool = False, limit: int = MAX_NEIGHBORS) -> dict[str, Any]:
        n = self.store.get_node(key)
        if not n:
            return {"error": "no such node", "_trust": TRUST_NOTICE}
        es = [e for d in ("out", "in") for e in self.store.edges(key, d, limit=limit)
              if hubs or e.rel not in HUB_RELS]
        keys = {key} | {e.src for e in es} | {e.dst for e in es}
        return self._subgraph(keys, extra_edges=[(e.src, e.rel, e.dst) for e in es], hubs=hubs)

    def ask(self, tool: str, args: list[str]) -> dict[str, Any]:
        if tool not in TOOLS:
            return {"error": f"unknown question {tool!r}", "valid": sorted(TOOLS), "_trust": TRUST_NOTICE}
        method, names = TOOLS[tool]
        if len(args) != len(names) or any(not a.strip() for a in args):
            return {"error": f"{tool} needs: {', '.join(names) or 'no arguments'}", "_trust": TRUST_NOTICE}
        result = getattr(self.engine, method)(*[a.strip() for a in args])
        keys, path = self._extract(result)
        sub = self._subgraph(keys, extra_edges=path, hubs=False, ordered=True)
        sub["path"] = [{"src": s, "rel": r, "dst": d} for s, r, d in path]
        return {"tool": tool, "args": args, "result": result, "subgraph": sub, "_trust": TRUST_NOTICE}

    # ------------------------------------------------------------------ helpers

    def _extract(self, result: Any) -> tuple[list[str], list[tuple[str, str, str]]]:
        """Node keys (in order of appearance) and path edges mentioned anywhere in a query result."""
        known = {r["key"] for r in self._q("SELECT key FROM nodes")}
        keys: list[str] = []
        seen: set[str] = set()
        path: list[tuple[str, str, str]] = []

        def walk(x):
            if isinstance(x, dict):
                if {"from", "rel", "to"} <= x.keys() and isinstance(x["from"], str) and isinstance(x["to"], str):
                    path.append((x["from"], x["rel"], x["to"]))
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)
            elif isinstance(x, str) and x in known and x not in seen:
                seen.add(x)
                keys.append(x)
        walk(result)
        for s, _, d in path:
            for k in (s, d):
                if k in known and k not in seen:
                    seen.add(k)
                    keys.append(k)
        return keys, path

    def _subgraph(self, keys, *, extra_edges=(), hubs: bool = False, ordered: bool = False) -> dict[str, Any]:
        keys = list(keys) if ordered else sorted(keys)
        must = {k for s, _, d in extra_edges for k in (s, d)}
        chosen = [k for k in keys if k in must] + [k for k in keys if k not in must]
        truncated = len(chosen) > MAX_SUBGRAPH_NODES
        sel = set(chosen[:MAX_SUBGRAPH_NODES])
        nodes = {k: v for k, v in self._all_nodes().items() if k in sel}
        edges: dict[tuple[str, str, str], dict[str, Any]] = {}
        sel_list = sorted(sel)
        for i in range(0, len(sel_list), 400):
            chunk = sel_list[i:i + 400]
            marks = ",".join("?" * len(chunk))
            for r in self._q(f"SELECT src, rel, dst, group_concat(owner, ',') AS owners FROM edges "
                             f"WHERE src IN ({marks}) GROUP BY src, rel, dst", chunk):
                if r["dst"] in sel and (hubs or r["rel"] not in HUB_RELS):
                    edges[(r["src"], r["rel"], r["dst"])] = {"src": r["src"], "rel": r["rel"], "dst": r["dst"],
                                                             "owners": sorted(r["owners"].split(","))}
        for s, r, d in extra_edges:  # path edges are always shown, even hub ones
            if s in sel and d in sel and (s, r, d) not in edges:
                edges[(s, r, d)] = {"src": s, "rel": r, "dst": d, "owners": []}
        return {"mode": "graph", "nodes": [nodes[k] for k in chosen[:MAX_SUBGRAPH_NODES] if k in nodes],
                "edges": list(edges.values()), "truncated": truncated, "_trust": TRUST_NOTICE}

    def schema(self) -> dict[str, Any]:
        present = {r["rel"]: r["n"] for r in self._q("SELECT rel, COUNT(*) AS n FROM edges GROUP BY rel")}
        owners = [r["owner"] for r in self._q("SELECT owner FROM owners ORDER BY owner")]
        kinds = {r["kind"]: r["n"] for r in self._q("SELECT kind, COUNT(*) AS n FROM nodes GROUP BY kind")}
        return {"relationships": [{"rel": r.name, "description": r.description, "impact": r.impact,
                                   "impact_text": IMPACT_TEXT[r.impact], "hub": r.hub, "count": present.get(r.name, 0)}
                                  for r in RELS.values()],
                "owners": owners, "kinds": dict(sorted(kinds.items())), "tools": {k: list(v[1]) for k, v in TOOLS.items()}}


def _static(name: str) -> bytes:
    return resources.files("strata").joinpath("ui_static", name).read_bytes()


def build_ui_app(engine: QueryEngine, *, host: str = "127.0.0.1", port: int = 8080,
                 extra_allowed_hosts: list[str] | None = None):
    if not _is_loopback(host):
        raise RuntimeError("strata ui binds to loopback only; reach a remote instance with "
                           "`kubectl port-forward` or an SSH tunnel")
    api = GraphApi(engine)
    files = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
             "/app.css": ("app.css", "text/css; charset=utf-8")}

    def static(request: Request) -> Response:
        name, ctype = files[request.url.path]
        return Response(_static(name), media_type=ctype)

    def j(obj: Any) -> JSONResponse:
        return JSONResponse(obj)

    def flag(request: Request, name: str) -> bool:
        return request.query_params.get(name, "") in ("1", "true", "yes")

    routes = [Route(p, static) for p in files] + [
        Route("/api/graph", lambda r: j(api.graph(category_=r.query_params.get("category") or None,
                                                  owner=r.query_params.get("owner") or None,
                                                  kind=r.query_params.get("kind") or None, hubs=flag(r, "hubs")))),
        Route("/api/node", lambda r: j(api.node(r.query_params.get("key", "")))),
        Route("/api/edge", lambda r: j(api.edge(r.query_params.get("src", ""), r.query_params.get("rel", ""),
                                                r.query_params.get("dst", "")))),
        Route("/api/neighbors", lambda r: j(api.neighbors(r.query_params.get("key", ""), hubs=flag(r, "hubs")))),
        Route("/api/ask", lambda r: j(api.ask(r.query_params.get("tool", ""), r.query_params.getlist("arg")))),
        Route("/api/search", lambda r: j(engine.search(r.query_params.get("q", ""), limit=20))),
        Route("/api/schema", lambda r: j(api.schema())),
        Route("/api/health", lambda r: j(engine.health())),
    ]
    allowed = {f"{host}:{port}", f"127.0.0.1:{port}", f"localhost:{port}"} | set(extra_allowed_hosts or [])
    return _Guard(Starlette(routes=routes), allowed)


def serve_ui(engine: QueryEngine, *, host: str = "127.0.0.1", port: int = 8080, **kw) -> None:
    import uvicorn
    app = build_ui_app(engine, host=host, port=port, **kw)
    print(f"Strata graph explorer: http://{host}:{port}/", flush=True)
    uvicorn.run(app, host=host, port=port, log_level="warning", server_header=False)
