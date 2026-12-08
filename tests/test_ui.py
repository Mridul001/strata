"""Graph explorer UI: API shapes, question subgraphs, security gates, XSS-safe rendering, no secrets."""

from __future__ import annotations

import json
import re
import shutil
from importlib import resources

import pytest
from starlette.testclient import TestClient

from strata.query import QueryEngine
from strata.schema import HUB_RELS
from strata.store import Store
from strata.ui import GraphApi, build_ui_app

from conftest import PLANTED_SECRETS

BASE = "http://127.0.0.1:8080"


@pytest.fixture(scope="module")
def client(engine):
    return TestClient(build_ui_app(engine, port=8080), base_url=BASE)


def test_whole_graph_hides_hub_edges_by_default(client):
    g = client.get("/api/graph").json()
    assert g["mode"] == "graph" and g["total"]["nodes"] == len(g["nodes"]) == 133
    assert g["edges"] and not any(e["rel"] in HUB_RELS for e in g["edges"])
    with_hubs = client.get("/api/graph", params={"hubs": 1}).json()
    assert any(e["rel"] in HUB_RELS for e in with_hubs["edges"]) and len(with_hubs["edges"]) > len(g["edges"])
    keys = {n["key"] for n in g["nodes"]}
    assert all(e["src"] in keys and e["dst"] in keys for e in g["edges"])


def test_big_graph_switches_to_category_overview(engine):
    ov = GraphApi(engine).graph(limit=20)
    assert ov["mode"] == "overview" and ov["hint"]
    assert sum(n["count"] for n in ov["nodes"]) == 133
    assert all(n["key"].startswith("category:") for n in ov["nodes"]) and ov["edges"]
    runtime = GraphApi(engine).graph(category_="runtime")
    assert runtime["mode"] == "graph" and {n["category"] for n in runtime["nodes"]} == {"runtime"}


def test_owner_filter(client):
    g = client.get("/api/graph", params={"owner": "tf:infra-prod"}).json()
    assert any("tf:infra-prod" in n["owners"] for n in g["nodes"])
    assert not any("k8s:prod-eu" in n["owners"] and "tf:infra-prod" not in n["owners"] and n["observed"]
                   and not any(e["dst"] == n["key"] or e["src"] == n["key"] for e in g["edges"]) for n in g["nodes"])


def test_node_and_edge_details_explain_meaning(client):
    n = client.get("/api/node", params={"key": "checkout-db"}).json()
    assert n["entity"]["kind"] == "gcp.sqladmin.Instance" and n["category"] == "data"
    rels = {(e["direction"], e["rel"]) for e in n["edges"]}
    assert ("in", "CONNECTS_TO") in rels and ("in", "MANAGES") in rels and all(e["meaning"] for e in n["edges"])
    tf = next(e for e in n["edges"] if e["rel"] == "MANAGES")
    e = client.get("/api/edge", params={"src": tf["other"]["key"], "rel": "MANAGES", "dst": n["entity"]["key"]}).json()
    assert e["impact"] == "none" and "No failure coupling" in e["impact_text"]
    assert e["asserted_by"][0]["owner"] == "tf:infra-prod"
    assert client.get("/api/edge", params={"src": "a", "rel": "OWNS", "dst": "b"}).json()["error"]


def test_neighbors_expand(client):
    d = client.get("/api/neighbors", params={"key": "service:checkout"}).json()
    keys = {n["key"] for n in d["nodes"]}
    assert "service:checkout" in keys and any(k.endswith("Deployment/checkout/checkout-api") for k in keys)


def test_question_returns_its_subgraph_and_path(client):
    r = client.get("/api/ask", params=[("tool", "blast_radius"), ("arg", "gke-prod-pool-a-1")]).json()
    keys = {n["key"] for n in r["subgraph"]["nodes"]}
    assert {"service:checkout", "service:payments"} <= keys
    assert {"RUNS_ON", "IS_INSTANCE", "RUNS_AS"} <= {p["rel"] for p in r["subgraph"]["path"]}
    shown = {(e["src"], e["rel"], e["dst"]) for e in r["subgraph"]["edges"]}
    assert all((p["src"], p["rel"], p["dst"]) in shown for p in r["subgraph"]["path"])
    ex = client.get("/api/ask", params=[("tool", "explain_membership"), ("arg", "checkout"), ("arg", "checkout-db")]).json()
    assert [p["rel"] for p in ex["subgraph"]["path"]] == ["RUNS_AS", "OWNS", "OWNS", "HAS_CONTAINER", "CONNECTS_TO"]
    assert client.get("/api/ask", params={"tool": "drop_everything"}).json()["error"].startswith("unknown question")
    assert "needs" in client.get("/api/ask", params={"tool": "blast_radius"}).json()["error"]


def test_security_gates(client, engine):
    assert client.get("/api/graph", headers={"host": "evil.example"}).status_code == 421  # DNS rebinding
    assert client.get("/api/graph", headers={"origin": "http://evil.example"}).status_code == 403
    assert client.post("/api/graph").status_code == 405
    r = client.get("/")
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp
    assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    with pytest.raises(RuntimeError):
        build_ui_app(engine, host="0.0.0.0")


def test_page_never_renders_graph_values_as_html():
    root = resources.files("strata").joinpath("ui_static")
    js = root.joinpath("app.js").read_text(encoding="utf-8")
    html = root.joinpath("index.html").read_text(encoding="utf-8")
    assert "innerHTML" not in js and "outerHTML" not in js and "insertAdjacentHTML" not in js
    assert "eval(" not in js and "new Function" not in js
    assert re.findall(r"<script(?![^>]*\bsrc=)", html) == []  # no inline script (the CSP would block it anyway)
    assert "http://" not in js and "https://" not in js  # no remote resources


def test_hostile_names_are_returned_as_data(tmp_path, estate_db):
    db = tmp_path / "x.db"
    shutil.copy(estate_db, db)
    st = Store(str(db))
    evil = '<img src=x onerror=alert(1)>'
    st.db.execute("UPDATE nodes SET name=? WHERE key='service:checkout'", (evil,))
    st.close()
    c = TestClient(build_ui_app(QueryEngine(Store(str(db), readonly=True)), port=8080), base_url=BASE)
    r = c.get("/api/node", params={"key": "service:checkout"})
    assert r.headers["content-type"].startswith("application/json")
    assert r.json()["entity"]["name"] == evil and r.json()["_trust"]


def test_no_planted_secret_reaches_the_ui(client, engine):
    blobs = [client.get("/api/graph", params={"hubs": 1}).text, client.get("/api/schema").text]
    for n in GraphApi(engine)._all_nodes():
        blobs.append(json.dumps(GraphApi(engine).node(n)))
    blob = "\n".join(blobs)
    assert not [s for s in PLANTED_SECRETS if s in blob]


def test_mcp_answers_link_to_the_explorer(engine, monkeypatch):
    import anyio
    from mcp import Client
    from strata.mcp_server import build_server
    monkeypatch.setenv("STRATA_UI_URL", "http://127.0.0.1:8080/")

    async def run():
        async with Client(build_server(engine)) as c:
            r = await c.call_tool("blast_radius", {"ref": "checkout-db"})
            return r.structured_content
    sc = anyio.run(run)
    data = sc.get("result", sc)
    assert data["_view"] == "http://127.0.0.1:8080/#q=blast_radius&arg=checkout-db"
