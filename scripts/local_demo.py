"""End-to-end local run of Strata on the synthetic estate. No GCP, no cluster, no Memgraph, no network.

Exercises every layer the way production uses it and prints a pass/fail checklist:

  1. ingest     catalog + GKE + Cloud Asset Inventory/DNS + Terraform fixtures -> SQLite store
  2. reconcile  re-ingest is a no-op; re-syncing a changed cluster leaves every other owner byte-identical
  3. query      footprint, blast radius, ownership, access, unlinked resources, findings, paths
  4. project    the Memgraph projection as Cypher statements (dry-run JSONL sink)
  5. serve      MCP over in-process, stdio subprocess and HTTP (bearer token, loopback)
  6. audit      none of the 12 secrets planted in the fixtures appear in the store, plan or any output

Run:  .venv\\Scripts\\python scripts\\local_demo.py   (writes to .demo\\)
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import sys
import threading
import time
from pathlib import Path

import logging

import anyio
import yaml

for _name in ("httpx", "httpx2", "mcp", "uvicorn"):
    logging.getLogger(_name).setLevel(logging.WARNING)

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

from conftest import PLANTED_SECRETS  # noqa: E402  (single source of truth for the planted secrets)
from strata.mcp_server import build_http_app, build_server  # noqa: E402
from strata.pipeline import load_config, run_pipeline  # noqa: E402
from strata.projector import JsonlSink, ProjectorOptions, project  # noqa: E402
from strata.query import QueryEngine  # noqa: E402
from strata.store import Store  # noqa: E402

ESTATE = ROOT / "tests" / "fixtures" / "estate"
OUT = ROOT / ".demo"
TOKEN = "local-demo-token-0123456789"

results: list[tuple[str, bool, str]] = []
transcript: list[str] = []  # everything shown or served, for the secrets audit


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, bool(ok), detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))


def show(obj) -> str:
    s = json.dumps(obj, default=str)
    transcript.append(s)
    return s


def section(title: str) -> None:
    print(f"\n== {title}")


def by_owner(store) -> dict[str, tuple]:
    """Each owner's exact contribution: its props on every node plus its edges."""
    snap = store.snapshot()
    out: dict[str, tuple[dict, list]] = {}
    for key, n in snap["nodes"].items():
        for owner, props in n["props"].items():
            out.setdefault(owner, ({}, []))[0][key] = props
    for e in snap["edges"]:
        out.setdefault(e[3], ({}, []))[1].append(e)
    return out


def names(items, key="name"):
    return sorted({i[key] for i in items})


def main() -> int:
    OUT.mkdir(exist_ok=True)
    db = OUT / "demo.db"
    for p in OUT.glob("demo.db*"):
        p.unlink()
    cfg = load_config(str(ESTATE / "strata.yaml"))

    # 1 ------------------------------------------------------------------ ingest
    section("1. Ingest the synthetic estate (fixtures stand in for the GKE, CAI, DNS and GCS APIs)")
    store = Store(str(db))
    t0 = time.perf_counter()
    rep = run_pipeline(cfg, store).as_dict()
    ms = (time.perf_counter() - t0) * 1000
    for s in rep["sources"]:
        r = s["result"] or {}
        print(f"    {s['owner']:<24} nodes+{r.get('observations_upserted', 0):<4} edges+{r.get('edges_added', 0)}")
    check("all sources ingested", rep["ok"], f"{ms:.0f} ms")

    # 2 --------------------------------------------------------------- reconcile
    section("2. Reconciliation: idempotent and owner-scoped")
    again = run_pipeline(cfg, store).as_dict()
    changed = sum((s["result"] or {}).get(k, 0) for s in again["sources"]
                  for k in ("observations_upserted", "observations_removed", "edges_added", "edges_removed"))
    check("second ingest changes nothing", changed == 0, f"{changed} changes")
    # Re-sync prod-eu with changed data (its HPA was deleted) and prove every other owner's content is untouched.
    v2 = OUT / "estate-v2"
    shutil.rmtree(v2, ignore_errors=True)
    shutil.copytree(ESTATE, v2)
    k8s = v2 / "k8s" / "prod-eu.yaml"
    docs = [d for d in yaml.safe_load_all(k8s.read_text(encoding="utf-8")) if d]
    k8s.write_text(yaml.safe_dump_all([d for d in docs if d.get("kind") != "HorizontalPodAutoscaler"]), encoding="utf-8")
    before = by_owner(store)
    only = run_pipeline(load_config(str(v2 / "strata.yaml")), store, only=["k8s:prod-eu"]).as_dict()
    after = by_owner(store)
    k8s_res = next(s["result"] for s in only["sources"] if s["owner"] == "k8s:prod-eu")
    others = sorted(o for o in before if not o.startswith(("k8s:prod-eu", "derive", "link")))
    check("re-sync of changed cluster removes only what disappeared",
          k8s_res["observations_removed"] == 1 and before["k8s:prod-eu"] != after["k8s:prod-eu"],
          f"k8s:prod-eu -{k8s_res['observations_removed']} node, -{k8s_res['edges_removed']} edges")
    check("every other owner's nodes, props and edges are byte-identical",
          all(before[o] == after.get(o) for o in others), ", ".join(others))
    run_pipeline(cfg, store)  # restore the original estate for the queries below
    shutil.rmtree(v2, ignore_errors=True)
    store.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    store.close()

    # 3 ------------------------------------------------------------------- query
    section("3. Typed queries (read-only store, the same engine the MCP server uses)")
    eng = QueryEngine(Store(str(db), readonly=True))
    h = eng.health()
    print(f"    graph: {h['nodes']} nodes, {h['edges']} edges, {len(h['owners'])} owners, ready={h['ready']}")

    fp = eng.service_footprint("checkout")
    show(fp)
    print("    footprint(checkout):", ", ".join(f"{k}={v}" for k, v in fp["counts"].items()))
    data = names(fp["footprint"]["data"])
    check("checkout footprint reaches its database, cache, topic and bucket",
          {"checkout-db", "checkout-cache", "orders", "acme-checkout-receipts"} <= set(data), ", ".join(data))

    br = eng.blast_radius("gke-prod-pool-a-1")
    show(br)
    svcs = [s["service"]["name"] for s in br["impacted_services"]]
    check("node VM failure hits checkout and payments", sorted(svcs) == ["checkout", "payments"],
          f"teams: {names(br['impacted_teams'])}")
    br2 = eng.blast_radius("checkout-db")
    show(br2)
    check("database failure hits only checkout", [s["service"]["name"] for s in br2["impacted_services"]] == ["checkout"])

    for ref, want in (("10.20.1.11", "checkout"), ("checkout.acme.dev", "checkout"), ("34.120.50.10", "checkout")):
        wo = eng.who_owns(ref)
        show(wo)
        got = [o["service"]["name"] for o in wo["owners"]]
        check(f"who_owns {ref}", got == [want], f"-> {got}, shared={wo['shared']}")

    acc = eng.service_access("checkout")
    show(acc)
    roles = sorted({r for i in acc["identities"] for b in i["gcp"] for r in b["roles"]})
    warn = [w for i in acc["identities"] for w in i["warnings"]] + \
           [r for n in acc["node_service_accounts"] for r in n["roles"]]
    check("service_access shows Workload Identity roles", bool(roles), ", ".join(roles))
    check("service_access flags node SA with roles/editor", any("roles/editor" in json.dumps(w) for w in warn))

    un = eng.unlinked_resources()
    show(un)
    check("unlinked resources found", sum(un["counts"].values()) > 0, json.dumps(un["counts"]))
    fi = eng.findings()
    show(fi)
    print("    findings:", "; ".join(f"{f['severity']}:{f['kind']}" for f in fi["findings"]))
    check("cross-source findings reported", fi["count"] > 0, f"{fi['count']} findings")
    ex = eng.explain("checkout", "checkout-db")
    show(ex)
    chain = [ex["path"][0]["from"].split("/")[-1]] + [f"{p['rel']}:{p['to'].split('/')[-1]}" for p in ex["path"]]
    check("explain: why checkout-db is in checkout's footprint",
          [p["rel"] for p in ex["path"]][0] == "RUNS_AS" and ex["path"][-1]["rel"] == "CONNECTS_TO"
          and ex["relation"] == "depends_on", " -> ".join(chain))

    # 4 ----------------------------------------------------------------- project
    section("4. Memgraph projection (dry run: Cypher statements written to a file)")
    plan = OUT / "plan.jsonl"
    sink = JsonlSink(str(plan))
    try:
        prep = project(eng.store, sink, ProjectorOptions()).as_dict()
    finally:
        sink.close()
    stmts = [json.loads(line) for line in plan.read_text(encoding="utf-8").splitlines() if line.strip()]
    print(f"    {len(stmts)} statements -> {plan.relative_to(ROOT)}  summary: {json.dumps(prep)[:160]}")
    cy = [s["statement"] for s in stmts]
    deletes = [q for q in cy if "DELETE" in q.upper()]
    check("every DELETE is anchored on :InfraNode (rest of the graph untouched)",
          bool(deletes) and all(":InfraNode" in q for q in deletes), f"{len(deletes)} run-scoped cleanup statements")
    check("no unanchored wipe", not any("MATCH (N) DETACH DELETE N" in q.upper().replace("  ", " ") for q in cy))
    check("Services are matched, never created", not any("CREATE (" in q.upper() and ":SERVICE" in q.upper() for q in cy)
          and not any("MERGE (S:SERVICE" in q.upper().replace(" ", "") for q in cy))

    # 5 ------------------------------------------------------------------- serve
    section("5. MCP server (what agents talk to)")
    from mcp import Client, StdioServerParameters
    from mcp.client.streamable_http import streamable_http_client

    def data(r):
        sc = r.structured_content or {}
        return sc["result"] if list(sc) == ["result"] else sc

    async def inproc():
        async with Client(build_server(eng)) as c:
            tools = (await c.list_tools()).tools
            r = data(await c.call_tool("blast_radius", {"ref": "checkout-db"}))
            show(r)
            return tools, r
    tools, r = anyio.run(inproc)
    check("13 read-only tools, no raw Cypher by default",
          len(tools) == 13 and all(t.annotations.read_only_hint for t in tools) and "graph_query" not in {t.name for t in tools})

    async def stdio():
        params = StdioServerParameters(command=sys.executable,
                                       args=["-m", "strata", "serve", "--store", str(db), "--transport", "stdio"],
                                       env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
        async with Client(params) as c:
            r = data(await c.call_tool("who_owns", {"ref": "10.20.1.11"}))
            show(r)
            return r
    r = anyio.run(stdio)
    check("stdio subprocess (how Claude Code / Desktop launch it)", r["owners"][0]["service"]["name"] == "checkout")

    import httpx2 as httpx
    import uvicorn
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    server = uvicorn.Server(uvicorn.Config(build_http_app(build_server(eng), host="127.0.0.1", port=port, token=TOKEN),
                                           host="127.0.0.1", port=port, log_level="error"))
    th = threading.Thread(target=server.run, daemon=True); th.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline or not th.is_alive():
            raise RuntimeError(f"MCP HTTP server did not start on 127.0.0.1:{port}")
        time.sleep(0.05)
    url = f"http://127.0.0.1:{port}/mcp"
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "demo", "version": "1"}}}
    hdr = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    codes = (httpx.post(url, json=init, headers=hdr).status_code,
             httpx.post(url, json=init, headers={**hdr, "Authorization": f"Bearer {TOKEN}", "Origin": "http://evil.example"}).status_code)
    check("HTTP: no token -> 401, foreign Origin -> 403", codes == (401, 403), f"{codes}")

    async def http():
        hc = httpx.AsyncClient(headers={"Authorization": f"Bearer {TOKEN}"})
        async with Client(streamable_http_client(url, http_client=hc)) as c:
            r = data(await c.call_tool("service_footprint", {"service": "payments"}))
            show(r)
            return r
    r = anyio.run(http)
    check("HTTP with token: footprint(payments)", r["service"]["name"] == "payments")
    server.should_exit = True
    th.join(5)

    # 5b ------------------------------------------------------------------ auto mode, through the real CLI
    section("5b. Auto mode: give the scope, Strata finds clusters, DNS and services")
    import subprocess

    def cli(*args: str) -> str:
        p = subprocess.run([sys.executable, "-m", "strata", *args], capture_output=True, text=True, cwd=ROOT,
                           env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
        transcript.append(p.stdout)
        if p.returncode not in (0,):
            print(p.stderr[-2000:])
        return p.stdout

    auto_db = OUT / "auto.db"
    for f in OUT.glob("auto.db*"):
        f.unlink()
    rep_a = json.loads(cli("ingest", "-c", str(ESTATE / "strata-auto.yaml"), "--store", str(auto_db)))
    found = rep_a["discovery"][0]["clusters"]
    check("auto: discovered the GKE cluster and DNS project from the scope alone",
          found == {"prod-eu": "acme-prod/europe-west1/prod-eu"} and rep_a["discovery"][0]["dns_projects"] == ["acme-prod"],
          json.dumps(found))
    sa, sm = Store(str(auto_db), readonly=True), Store(str(db), readonly=True)
    same = by_owner(sa).get("k8s:prod-eu") == by_owner(sm).get("k8s:prod-eu") and \
        by_owner(sa).get("gcp:projects/acme-prod") == by_owner(sm).get("gcp:projects/acme-prod")
    check("auto: cluster and cloud facts identical to manual mode", same)
    inferred = sorted(n.name for n in sa.find_nodes(kind="Service", observed_only=True))
    check("auto: services inferred from labels, each marked inferred",
          inferred == ["billing", "checkout", "legacy-report", "payments-ledger", "payments-svc"] and
          all(n.props.get("inferred") for n in sa.find_nodes(kind="Service", observed_only=True)), ", ".join(inferred))
    br_a = QueryEngine(sa).blast_radius("gke-prod-pool-a-1")
    check("auto: blast radius works on inferred services",
          sorted(s["service"]["name"] for s in br_a["impacted_services"]) == ["checkout", "payments-svc"])
    sa.close()
    sm.close()
    suggested = cli("catalog", "suggest", "--store", str(auto_db))
    check("auto -> manual bridge: catalog suggest exports the guesses for review",
          suggested.startswith("# Services Strata inferred") and "legacy-report" in suggested)
    frozen = OUT / "frozen-strata.yaml"
    if frozen.exists():
        frozen.unlink()
    out = json.loads(cli("discover", "-c", str(ESTATE / "strata-auto.yaml"), "--write", str(frozen)))
    check("auto -> manual bridge: discover --write freezes what was found into a manual config",
          out["ok"] and "prod-eu" in frozen.read_text())

    # 6 ------------------------------------------------------------------- audit
    section("6. Secrets audit")
    eng.store.close()
    blobs = {"store": b"".join(p.read_bytes() for p in OUT.glob("demo.db*")), "plan": plan.read_bytes(),
             "auto-store": b"".join(p.read_bytes() for p in OUT.glob("auto.db*")),
             "outputs": "\n".join(transcript).encode()}
    leaks = [(where, sec) for where, blob in blobs.items() for sec in PLANTED_SECRETS if sec.encode() in blob]
    check(f"none of {len(PLANTED_SECRETS)} planted secrets in store, plan or tool output", not leaks, str(leaks) if leaks else "")

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed" + (f"; FAILED: {failed}" if failed else ""))
    (OUT / "report.json").write_text(json.dumps([{"check": n, "ok": ok, "detail": d} for n, ok, d in results], indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
