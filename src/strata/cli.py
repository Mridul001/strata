"""strata CLI: ingest | discover | catalog | query | serve | ui | project | health | schema."""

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


def _config(a, *, in_loop: bool = False) -> dict:
    """-c FILE (manual or auto, as the file says) or --scope ... (auto mode, no file at all).

    The first load fails fast (exit). Inside the --every loop a bad edit raises an ordinary error instead, so the
    loop logs it, keeps serving the last good data and retries next interval rather than crash-looping the pod."""
    from .config import ConfigError, auto_config, load_config
    if in_loop:
        try:
            return _config(a)
        except SystemExit as exc:
            raise RuntimeError(str(exc)) from None
    try:
        if getattr(a, "scope", None):
            if a.config:
                raise SystemExit("give either -c/--config or --scope, not both (put scopes in the file's discovery block)")
            extra = {"services": a.services} if getattr(a, "services", None) else {}
            return auto_config(a.scope, **extra)
        if not a.config:
            raise SystemExit("give -c strata.yaml (manual or auto mode) or --scope projects/<id> (auto mode)")
        return load_config(a.config)
    except ConfigError as exc:
        raise SystemExit(str(exc)) from None


def cmd_ingest(a) -> int:
    from .pipeline import run_pipeline
    cfg = _config(a)
    path = a.store or cfg.get("store") and os.path.join(cfg.get("_base", "."), cfg["store"]) or "strata.db"

    def once() -> int:
        store = Store(path)
        try:
            rep = run_pipeline(_config(a, in_loop=True) if a.every else cfg, store, only=a.only)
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


def cmd_discover(a) -> int:
    """Show what auto mode would read; --write freezes it into a manual-mode config."""
    from .pipeline import _discover_all
    cfg = _config(a)
    if (cfg.get("mode") or "manual") != "auto":
        raise SystemExit("discover needs auto mode: use --scope, or a config with `mode: auto`")
    results = _discover_all(cfg, None, None)
    out = {"ok": all(r.ok for r in results), "scopes": [
        {**r.summary(), "issues": [dict(zip(("kind", "subject", "message", "severity"), i)) for i in r.issues]}
        for r in results]}
    if a.write:
        import yaml
        manual = {"store": "strata.db", "catalog": "services.yaml",
                  "kubernetes": [{"cluster": c.label, "gke": {"project": c.project, "location": c.location, "name": c.name},
                                  "live": {"context": f"gke_{c.project}_{c.location}_{c.name}",
                                           "exclude_resources": ["events", "leases"]}}
                                 for r in results for c in r.clusters],
                  "gcp": [{"scope": r.scope, "live": {"dns_projects": r.dns_projects}} for r in results]}
        header = ("# Manual-mode config written by `strata discover`. Review it, then run\n"
                  "#   gcloud container clusters get-credentials <name> --location <location> --project <project>\n"
                  "# for each cluster so the kubeconfig contexts below exist. Edit freely: this file is yours now.\n")
        if os.path.exists(a.write) and not a.force:
            raise SystemExit(f"{a.write} exists; pass --force to overwrite")
        with open(a.write, "w", encoding="utf-8") as f:
            f.write(header + yaml.safe_dump(manual, sort_keys=False))
        out["written"] = a.write
    _print(out)
    return 0 if out["ok"] else 2


def cmd_catalog_suggest(a) -> int:
    """Export the services auto mode inferred as a catalog file to review and adopt."""
    import yaml
    from .infer import suggest_catalog
    eng = _engine(a)
    doc = suggest_catalog(eng.store)
    text = ("# Services Strata inferred from labels and workload names. These are guesses:\n"
            "#  * merge entries that are one service (add the other names to `aliases`), delete noise,\n"
            "#  * add `team`, `tier`, `repos`, then use this file as `catalog:` (manual mode or suggest mode).\n"
            "# `inferred_from` and `confidence` are ignored when the file is loaded as a catalog.\n"
            + yaml.safe_dump(doc, sort_keys=False, allow_unicode=False))
    if a.output:
        if os.path.exists(a.output) and not a.force:
            raise SystemExit(f"{a.output} exists; pass --force to overwrite")
        with open(a.output, "w", encoding="utf-8") as f:
            f.write(text)
        _print({"written": a.output, "services": len(doc["services"])})
    else:
        sys.stdout.write(text)
    return 0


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
                            create_missing_services=a.create_missing_services,
                            include_inferred_services=a.include_inferred_services)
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
    s.add_argument("-c", "--config", help="strata.yaml (manual mode, or auto mode with `mode: auto`)")
    s.add_argument("--scope", action="append", help="auto mode without a file: GCP scope to discover, repeatable "
                                                     "(projects/<id>, folders/<n>, organizations/<n>)")
    s.add_argument("--services", choices=["auto", "suggest", "off"], help="with --scope: service inference mode")
    s.add_argument("--store")
    s.add_argument("--only", nargs="*", help="owners (prefixes) to ingest, e.g. k8s:prod-eu gcp:")
    s.add_argument("--every", help="keep running: re-ingest on this interval, e.g. 15m (minimum 30s)")
    s.add_argument("--max-runs", type=int, help=argparse.SUPPRESS)  # for tests
    s.set_defaults(fn=cmd_ingest)

    s = sub.add_parser("discover", help="auto mode dry run: list the clusters and DNS zones Strata would read")
    s.add_argument("-c", "--config")
    s.add_argument("--scope", action="append")
    s.add_argument("--write", help="also write a manual-mode config with what was found")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_discover)

    s = sub.add_parser("catalog", help="service catalog helpers")
    csub = s.add_subparsers(dest="catalog_cmd", required=True)
    c = csub.add_parser("suggest", help="export inferred services as a catalog file to review")
    c.add_argument("--store", default="strata.db")
    c.add_argument("-o", "--output")
    c.add_argument("--force", action="store_true")
    c.set_defaults(fn=cmd_catalog_suggest)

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
    s.add_argument("--include-inferred-services", action="store_true",
                   help="also project services auto mode guessed from labels (off by default)")
    s.set_defaults(fn=cmd_project)

    a = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO if a.verbose else logging.WARNING, stream=sys.stderr,
                        format="%(levelname)s %(name)s: %(message)s")
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
