"""MCP server: tools over in-process, streamable-HTTP (auth + DNS-rebinding protection) and stdio."""

from __future__ import annotations

import socket
import sys
import threading
import time

import anyio
import pytest

from strata.mcp_server import build_http_app, build_server

TOKEN = "s3cret-token-for-tests-0001"
EXPECTED_TOOLS = {"get_entity", "search", "neighbors", "find_path", "service_footprint", "explain_membership",
                  "blast_radius", "who_owns", "service_access", "unlinked_resources", "findings", "infra_health",
                  "infra_schema"}


def _data(result):
    assert not result.is_error, result.content
    return result.structured_content.get("result", result.structured_content) \
        if "result" in (result.structured_content or {}) and len(result.structured_content) == 1 else result.structured_content


def test_inprocess_tools(engine):
    from mcp import Client

    async def run():
        async with Client(build_server(engine)) as c:
            tools = {t.name: t for t in (await c.list_tools()).tools}
            assert set(tools) == EXPECTED_TOOLS  # no raw Cypher unless explicitly enabled
            assert all(t.annotations and t.annotations.read_only_hint for t in tools.values())
            fp = _data(await c.call_tool("service_footprint", {"service": "checkout"}))
            assert fp["service"]["key"] == "service:checkout" and fp["_trust"]
            br = _data(await c.call_tool("blast_radius", {"ref": "checkout-db"}))
            assert [s["service"]["key"] for s in br["impacted_services"]] == ["service:checkout"]
            wo = _data(await c.call_tool("who_owns", {"ref": "34.120.50.10"}))
            assert wo["owners"][0]["service"]["key"] == "service:checkout"
    anyio.run(run)


def test_graph_query_tool_is_guarded(engine):
    from mcp import Client
    seen = []

    async def run():
        async with Client(build_server(engine, graph_executor=lambda q: seen.append(q) or [{"ok": 1}])) as c:
            assert "graph_query" in {t.name for t in (await c.list_tools()).tools}
            bad = _data(await c.call_tool("graph_query", {"cypher": "MATCH (n) DETACH DELETE n"}))
            assert bad["error"].startswith("rejected")
            good = _data(await c.call_tool("graph_query", {"cypher": "MATCH (n:InfraNode) RETURN n.key"}))
            assert good["rows"] == [{"ok": 1}]
    anyio.run(run)
    assert seen == ["MATCH (n:InfraNode) RETURN n.key LIMIT 500"]


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def http_server(engine):
    import uvicorn
    port = _free_port()
    app = build_http_app(build_server(engine), host="127.0.0.1", port=port, token=TOKEN)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}/mcp"
    server.should_exit = True
    t.join(5)


def test_http_requires_bearer_token(http_server):
    import httpx2 as httpx
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
    hdr = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    assert httpx.post(http_server, json=init, headers=hdr).status_code == 401
    assert httpx.post(http_server, json=init, headers={**hdr, "Authorization": "Bearer wrong"}).status_code == 401
    ok = {**hdr, "Authorization": f"Bearer {TOKEN}"}
    # DNS-rebinding protection: foreign Origin / Host rejected even with a valid token
    assert httpx.post(http_server, json=init, headers={**ok, "Origin": "http://evil.example"}).status_code == 403
    assert httpx.post(http_server, json=init, headers={**ok, "Host": "evil.example"}).status_code == 421
    r = httpx.post(http_server, json=init, headers=ok)
    assert r.status_code == 200
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}


def test_http_mcp_client_roundtrip(http_server):
    import httpx2 as httpx
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    async def run():
        hc = httpx.AsyncClient(headers={"Authorization": f"Bearer {TOKEN}"})
        async with Client(streamable_http_client(http_server, http_client=hc)) as c:
            assert {t.name for t in (await c.list_tools()).tools} == EXPECTED_TOOLS
            h = _data(await c.call_tool("infra_health", {}))
            assert h["ready"] is True
    anyio.run(run)


def test_http_refuses_unsafe_configs(engine):
    srv = build_server(engine)
    with pytest.raises(RuntimeError):
        build_http_app(srv, host="127.0.0.1", token="")  # no token
    with pytest.raises(RuntimeError):
        build_http_app(srv, host="0.0.0.0", token="", allow_no_auth=True)  # no-auth only on loopback
    with pytest.raises(RuntimeError):
        build_http_app(srv, token="short")
    assert build_http_app(srv, host="127.0.0.1", token="", allow_no_auth=True)


def test_stdio_subprocess(estate_db):
    from mcp import Client, StdioServerParameters

    async def run():
        params = StdioServerParameters(command=sys.executable,
                                       args=["-m", "strata", "serve", "--store", str(estate_db), "--transport", "stdio"])
        async with Client(params) as c:
            r = _data(await c.call_tool("who_owns", {"ref": "10.20.1.11"}))
            assert r["owners"][0]["service"]["key"] == "service:checkout"
    anyio.run(run)
