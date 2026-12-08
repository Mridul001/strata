"""Read-only MCP server exposing typed infrastructure queries (PRD §7.6, §9).

Security posture
  * Typed tools only by default; raw Cypher (`graph_query`) is opt-in, guarded, and needs a
    separately configured read-only executor.
  * The store is opened read-only (sqlite `mode=ro`).
  * stdio: inherits the caller's trust (local agent use).
  * HTTP: binds 127.0.0.1 by default, requires a bearer token (constant-time compare), enables
    DNS-rebinding protection (Host/Origin allowlists), serves no CORS headers. Refuses to start
    without a token unless --allow-no-auth on a loopback address.
  * Every result carries a `_trust` notice; result size is capped.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
from typing import Any, Callable

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations

from .cypher_guard import CypherRejected, guard
from .query import TRUST_NOTICE, QueryEngine

MAX_RESULT_BYTES = 256 * 1024
RO = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)

INSTRUCTIONS = (
    "Strata: the infrastructure plane of the knowledge graph. Canonical services (service:<name>) are the "
    "centre; Kubernetes, GCP, Terraform and catalog facts hang off them. Start with service_footprint, "
    "blast_radius, who_owns or service_access. Use search to find keys. " + TRUST_NOTICE
)


def _cap(result: dict[str, Any]) -> dict[str, Any]:
    raw = json.dumps(result, default=str)
    if len(raw) <= MAX_RESULT_BYTES:
        return result
    return {"error": "result too large", "bytes": len(raw), "hint": "narrow the query (lower limit/max_depth)",
            "_trust": TRUST_NOTICE}


def _view(result: dict[str, Any], tool: str, *args: str) -> dict[str, Any]:
    """Add a link that opens this answer in the graph explorer, when STRATA_UI_URL is set
    (e.g. http://127.0.0.1:8080 for a local `strata ui`, or the port-forwarded address)."""
    base = os.environ.get("STRATA_UI_URL")
    if base and isinstance(result, dict) and "error" not in result:
        from urllib.parse import urlencode
        result["_view"] = base.rstrip("/") + "/#" + urlencode([("q", tool)] + [("arg", a) for a in args])
    return result


def build_server(engine: QueryEngine, *, graph_executor: Callable[[str], list[dict[str, Any]]] | None = None) -> MCPServer:
    server = MCPServer(name="strata", instructions=INSTRUCTIONS)

    @server.tool(annotations=RO)
    def get_entity(ref: str) -> dict[str, Any]:
        """Look up one infrastructure entity by key, service name, DNS name, IP, GCE/Cloud SQL name, GSA email or text."""
        return _cap(engine.get_entity(ref))

    @server.tool(annotations=RO)
    def search(text: str, kind: str | None = None, limit: int = 25) -> dict[str, Any]:
        """Substring search over entity keys and names, optionally filtered by kind (e.g. k8s.Deployment, gcp.sqladmin.Instance)."""
        return _cap(engine.search(text, kind, limit))

    @server.tool(annotations=RO)
    def neighbors(ref: str, direction: str = "both", rels: list[str] | None = None, limit: int = 100) -> dict[str, Any]:
        """Direct relationships of an entity. direction: out|in|both. rels: optional relationship filter."""
        return _cap(_view(engine.neighbors(ref, direction, rels, limit), "neighbors", ref))

    @server.tool(annotations=RO)
    def find_path(source: str, target: str, max_depth: int = 8) -> dict[str, Any]:
        """Shortest explainable path between two entities (structural hub edges such as IN_NAMESPACE are skipped)."""
        return _cap(_view(engine.find_path(source, target, max_depth), "find_path", source, target))

    @server.tool(annotations=RO)
    def service_footprint(service: str, max_depth: int = 10) -> dict[str, Any]:
        """Everything a canonical service runs on, uses, reads and is exposed through, grouped by category."""
        return _cap(_view(engine.service_footprint(service, max_depth), "service_footprint", service))

    @server.tool(annotations=RO)
    def explain_membership(service: str, target: str) -> dict[str, Any]:
        """Why an entity belongs to a service's footprint: the relationship path from the service."""
        return _cap(_view(engine.explain(service, target), "explain_membership", service, target))

    @server.tool(annotations=RO)
    def blast_radius(ref: str, max_depth: int = 12) -> dict[str, Any]:
        """What may degrade if this entity fails (node, VM, database, topic, ...): impacted services, teams and paths."""
        return _cap(_view(engine.blast_radius(ref, max_depth), "blast_radius", ref))

    @server.tool(annotations=RO)
    def who_owns(ref: str) -> dict[str, Any]:
        """Which canonical service(s) and team(s) own an entity, IP or hostname, with the evidence path."""
        return _cap(_view(engine.who_owns(ref), "who_owns", ref))

    @server.tool(annotations=RO)
    def service_access(service: str) -> dict[str, Any]:
        """Effective cloud and cluster permissions of a service: Workload Identity, impersonable GSAs, IAM roles, RBAC."""
        return _cap(_view(engine.service_access(service), "service_access", service))

    @server.tool(annotations=RO)
    def unlinked_resources(limit: int = 200) -> dict[str, Any]:
        """Workloads and cloud resources that no canonical service claims, plus catalog link issues."""
        return _cap(engine.unlinked_resources(limit))

    @server.tool(annotations=RO)
    def findings(severity: str | None = None, limit: int = 200) -> dict[str, Any]:
        """Security and hygiene findings (public access, broken Workload Identity, over-privileged node SAs, ...)."""
        return _cap(engine.findings(severity, limit))

    @server.tool(annotations=RO)
    def infra_health() -> dict[str, Any]:
        """Freshness and coverage per source, graph size and finding counts."""
        return _cap(engine.health())

    @server.tool(annotations=RO)
    def infra_schema() -> dict[str, Any]:
        """Key formats, entity kinds and relationship types present in the graph."""
        return _cap(engine.schema())

    if graph_executor is not None:
        @server.tool(annotations=RO)
        def graph_query(cypher: str) -> dict[str, Any]:
            """Read-only Cypher against the Memgraph projection (single MATCH/RETURN query; LIMIT enforced)."""
            try:
                g = guard(cypher)
            except CypherRejected as exc:
                return {"error": f"rejected: {exc}", "_trust": TRUST_NOTICE}
            return _cap({"rows": graph_executor(g.text), "query": g.text, "_trust": TRUST_NOTICE})

    return server


# ---------------------------------------------------------------------------------- HTTP


class BearerAuth:
    """Pure-ASGI bearer-token gate (keeps lifespan + streaming intact)."""

    def __init__(self, app, token: str | None):
        self.app = app
        self.token = token.encode() if token else None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or self.token is None:
            return await self.app(scope, receive, send)
        headers = dict(scope.get("headers") or [])
        auth = headers.get(b"authorization", b"")
        ok = auth[:7].lower() == b"bearer " and hmac.compare_digest(auth[7:].strip(), self.token)
        if not ok:
            body = b'{"error":"unauthorized"}'
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer"),
                                    (b"content-length", str(len(body)).encode())]})
            await send({"type": "http.response.body", "body": body})
            return
        return await self.app(scope, receive, send)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def build_http_app(server: MCPServer, *, host: str = "127.0.0.1", port: int = 8765, token: str | None = None,
                   allow_no_auth: bool = False, extra_allowed_hosts: list[str] | None = None,
                   allowed_origins: list[str] | None = None):
    token = token if token is not None else os.environ.get("STRATA_MCP_TOKEN")
    if not token:
        if not (allow_no_auth and _is_loopback(host)):
            raise RuntimeError("refusing to serve HTTP without STRATA_MCP_TOKEN "
                               "(use --allow-no-auth only on a loopback address)")
    elif len(token) < 16:
        raise RuntimeError("STRATA_MCP_TOKEN must be at least 16 characters")
    hosts = [f"{host}:{port}", f"127.0.0.1:{port}", f"localhost:{port}"] + list(extra_allowed_hosts or [])
    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts,
                                         allowed_origins=list(allowed_origins or []))
    app = server.streamable_http_app(streamable_http_path="/mcp", json_response=True, stateless_http=True,
                                     transport_security=security, host=host)
    return BearerAuth(app, token or None)


def serve_http(server: MCPServer, *, host: str = "127.0.0.1", port: int = 8765, **kw) -> None:
    import uvicorn
    app = build_http_app(server, host=host, port=port, **kw)
    uvicorn.run(app, host=host, port=port, log_level="warning", server_header=False)
