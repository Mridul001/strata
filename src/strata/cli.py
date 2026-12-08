"""strata CLI: ingest | query | serve | project | health | schema."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time

from .query import QueryEngine
from .store import Store

QUERY_TOOLS = {
    "get_entity": ("ref",), "search": ("text",), "neighbors": ("ref",), "find_path": ("src", "dst"),
    "service_footprint": ("service",), "explain": ("service", "target"), "blast_radius": ("ref",),
    "who_owns": ("ref",), "service_access": ("service",), "unlinked_resources": (), "findings": (),
    "health": (), "schema": (),
}


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, sort_keys=False, default=str))


def parse_interval(text: str) -> float:
    """'900', '90s', '15m', '1h' -> seconds (minimum 30 s, so a typo cannot hammer the sources)."""
    t = text.strip().lower()
    mult = {"s": 1, "m": 60, "h": 3600}.get(t[-1:], None)
    value = float(t[:-1] if mult else t) * (mult or 1)
    if value < 30:
        raise SystemExit(f"--every {text}: the minimum interval is 30s")
    return value


def run_ingest_loop(run_once, every: float, *, max_runs: int | None = None, sleep=None, stop=None) -> int:
    """Run `run_once()` every `every` seconds until stopped. A failing run is logged and retried next
    interval; the loop itself never dies on a source error. Returns the last run's exit code."""
    import threading
    stop = stop or threading.Event()
    sleep = sleep or stop.wait
    code, runs = 0, 0
    while not stop.is_set():
        started = time.monotonic()
        try:
            code = run_once()
        except Exception as exc:  # e.g. config unreadable or store locked: keep serving the last good data
            logging.getLogger("strata.cli").error("ingest run failed: %s: %s", type(exc).__name__, exc)
            code = 2
        runs += 1
        if max_runs is not None and runs >= max_runs:
            break
        sleep(max(0.0, every - (time.monotonic() - started)))
    return code


def cmd_ingest(a) -> int:
    from .pipeline import load_config, run_pipeline
    cfg = load_config(a.config)
    path = a.store or cfg.get("store") and os.path.join(cfg["_base"], cfg["store"]) or "strata.db"

    def once() -> int:
        store = Store(path)
        try:
            rep = run_pipeline(load_config(a.config) if a.every else cfg, store, only=a.only)
            store.db.execute("PRAGMA wal_checkpoint(PASSIVE)")
        finally:
            store.close()
        _print(rep.as_dict() if not a.every else {"at": time.strftime("%Y-%m-%dT%H:%M:%S"), **_summary(rep)})
        return 0 if rep.ok else 2

    if not a.every:
        return once()
    import signal
    import threading
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, lambda *_: stop.set())
        except (ValueError, OSError):  # not in the main thread / unsupported on this platform
            pass
    return run_ingest_loop(once, parse_interval(a.every), max_runs=a.max_runs, stop=stop)


def _summary(rep) -> dict:
    return {"ok": rep.ok, "sources": {s.owner: ("ok" if s.ok else s.error) for s in rep.sources}}


def _engine(a) -> QueryEngine:
    if not os.path.exists(a.store):
        raise SystemExit(f"store {a.store} not found; run `strata ingest` first")
    return QueryEngine(Store(a.store, readonly=True))


def cmd_query(a) -> int:
    eng = _engine(a)
    if a.tool not in QUERY_TOOLS:
        raise SystemExit(f"unknown tool {a.tool}; choose from {', '.join(QUERY_TOOLS)}")
    args = list(a.args)
    kwargs = {}
    for extra in a.opt or []:
        k, _, v = extra.partition("=")
        kwargs[k] = json.loads(v) if v[:1] in "[{0123456789" or v in ("true", "false", "null") else v
    _print(getattr(eng, a.tool)(*args, **kwargs))
    return 0


def cmd_serve(a) -> int:
    from .mcp_server import build_server, serve_http
    eng = _engine(a)
    server = build_server(eng)
    if a.transport == "stdio":
        asyncio.run(server.run_stdio_async())
    else:
        serve_http(server, host=a.host, port=a.port, allow_no_auth=a.allow_no_auth,
                   extra_allowed_hosts=a.allowed_host, allowed_origins=a.allowed_origin)
    return 0


def cmd_ui(a) -> int:
    from .ui import serve_ui
    serve_ui(_engine(a), host=a.host, port=a.port, extra_allowed_hosts=a.allowed_host)
    return 0


def cmd_project(a) -> int:
    from .projector import BoltSink, JsonlSink, ProjectorOptions, project
    eng = _engine(a)
    opts = ProjectorOptions(service_label=a.service_label, service_key_prop=a.service_key_prop,
                            create_missing_services=a.create_missing_services)
    if a.jsonl:
        sink = JsonlSink(a.jsonl)
    else:
        sink = BoltSink(a.uri, os.environ.get("STRATA_MEMGRAPH_USER"), os.environ.get("STRATA_MEMGRAPH_PASSWORD"))
    try:
        rep = project(eng.store, sink, opts)
    finally:
        sink.close()
    _print(rep.as_dict())
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="strata", description="Infrastructure plane for a service knowledge graph")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("ingest", help="run all configured sources, derive and link")
    s.add_argument("-c", "--config", required=True)
    s.add_argument("--store")
    s.add_argument("--only", nargs="*", help="owners (prefixes) to ingest, e.g. k8s:prod-eu gcp:")
    s.add_argument("--every", help="keep running: re-ingest on this interval, e.g. 15m (minimum 30s)")
    s.add_argument("--max-runs", type=int, help=argparse.SUPPRESS)  # for tests
    s.set_defaults(fn=cmd_ingest)

    s = sub.add_parser("query", help="run a typed query, e.g. `strata query service_footprint checkout`")
    s.add_argument("tool")
    s.add_argument("args", nargs="*")
    s.add_argument("-o", "--opt", action="append", help="keyword option k=v (JSON values allowed)")
    s.add_argument("--store", default="strata.db")
    s.set_defaults(fn=cmd_query)

    for name, tool in (("health", "health"), ("schema", "schema")):
        s = sub.add_parser(name)
        s.add_argument("--store", default="strata.db")
        s.set_defaults(fn=cmd_query, tool=tool, args=[], opt=None)

    s = sub.add_parser("serve", help="MCP server (stdio or streamable HTTP)")
    s.add_argument("--store", default="strata.db")
    s.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--allow-no-auth", action="store_true")
    s.add_argument("--allowed-host", action="append", default=[])
    s.add_argument("--allowed-origin", action="append", default=[])
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("ui", help="graph explorer in your browser (loopback only)")
    s.add_argument("--store", default="strata.db")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--allowed-host", action="append", default=[], help="extra Host header to accept, e.g. localhost:9000")
    s.set_defaults(fn=cmd_ui)

    s = sub.add_parser("project", help="project the store into Memgraph (the knowledge graph's infra plane)")
    s.add_argument("--store", default="strata.db")
    s.add_argument("--uri", default="bolt://127.0.0.1:7687")
    s.add_argument("--jsonl", help="write Cypher statements to a file instead of Memgraph (dry run)")
    s.add_argument("--service-label", default="Service")
    s.add_argument("--service-key-prop", default="name")
    s.add_argument("--create-missing-services", action="store_true")
    s.set_defaults(fn=cmd_project)

    a = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO if a.verbose else logging.WARNING, stream=sys.stderr,
                        format="%(levelname)s %(name)s: %(message)s")
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
