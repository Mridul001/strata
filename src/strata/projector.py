"""Project the Strata store into Memgraph as the knowledge graph's infrastructure plane (PRD §7.7).

Safety properties (tested in tests/test_projector.py):
  * Strata only ever writes nodes labelled :InfraNode and edges stamped with `strata_run`.
  * Canonical service nodes (`service:<name>`) are attached to the knowledge graph's existing
    (:Service {name}) nodes. By default they are MATCHed, never created, and never deleted or
    modified. Edges to services that do not exist in the knowledge graph are skipped and reported.
  * Cleanup after a run deletes only :InfraNode nodes and strata-stamped edges from older runs.
    There is no unscoped `MATCH (n) DETACH DELETE n` anywhere.
  * Every value is a query parameter. Labels, relationship types and property names that must
    be spliced into Cypher are validated against strict identifier rules / the relation catalogue.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable, Protocol

from .schema import RELS, category
from .store import Store

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
INFRA_LABEL = "InfraNode"


def _ident(value: str, what: str) -> str:
    if not _IDENT.match(value or ""):
        raise ValueError(f"invalid {what}: {value!r}")
    return value


class Sink(Protocol):
    def run(self, statement: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]: ...


class CapturingSink:
    """Records statements; optionally answers the 'which services exist' lookup for tests."""

    def __init__(self, existing_services: Iterable[str] | None = None):
        self.statements: list[tuple[str, dict[str, Any]]] = []
        self.existing_services = set(existing_services) if existing_services is not None else None

    def run(self, statement: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        self.statements.append((statement, params or {}))
        if "RETURN s." in statement and "AS name" in statement and self.existing_services is not None:
            names = (params or {}).get("names", [])
            return [{"name": n} for n in names if n in self.existing_services]
        return []


class JsonlSink:
    """Dry run: writes statements to a file. Unless `existing_services` is given, every canonical
    service is assumed to exist in the knowledge graph (no live lookup is possible)."""

    def __init__(self, path: str, existing_services: Iterable[str] | None = None):
        self.f = open(path, "w", encoding="utf-8")
        self.existing_services = set(existing_services) if existing_services is not None else None

    def run(self, statement: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        self.f.write(json.dumps({"statement": statement, "params": params or {}}, sort_keys=True) + "\n")
        if "RETURN s." in statement and "AS name" in statement:
            names = (params or {}).get("names", [])
            return [{"name": n} for n in names if self.existing_services is None or n in self.existing_services]
        return []

    def close(self) -> None:
        self.f.close()


class BoltSink:
    """Memgraph over Bolt via the neo4j driver. Use a Memgraph role limited to the InfraNode plane."""

    def __init__(self, uri: str, user: str | None = None, password: str | None = None, database: str | None = None):
        from neo4j import GraphDatabase  # imported lazily: optional at runtime
        self.driver = GraphDatabase.driver(uri, auth=(user or "", password or ""))
        self.database = database

    def run(self, statement: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        kwargs = {"database": self.database} if self.database else {}
        with self.driver.session(**kwargs) as s:
            return [r.data() for r in s.run(statement, params or {})]

    def close(self) -> None:
        self.driver.close()


@dataclass
class ProjectorOptions:
    service_label: str = "Service"
    service_key_prop: str = "name"
    create_missing_services: bool = False  # the knowledge graph's registry owns Service nodes
    # services auto mode guessed from labels are never written to the shared graph unless asked: label values
    # are attacker-writable, and a guessed name could attach infrastructure to an unrelated real service
    include_inferred_services: bool = False
    batch_size: int = 1000
    run_id: str | None = None


@dataclass
class ProjectionReport:
    run_id: str
    nodes: int = 0
    edges: int = 0
    service_edges: int = 0
    skipped_edges_missing_service: int = 0
    missing_services: list[str] = field(default_factory=list)
    inferred_services_skipped: list[str] = field(default_factory=list)
    statements: int = 0
    seconds: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


def index_statements(opts: ProjectorOptions) -> list[str]:
    return [f"CREATE INDEX ON :{INFRA_LABEL}(key);", f"CREATE INDEX ON :{INFRA_LABEL}(kind);",
            f"CREATE INDEX ON :{INFRA_LABEL}(strata_run);"]


def _chunks(rows: list[Any], n: int) -> Iterable[list[Any]]:
    for i in range(0, len(rows), n):
        yield rows[i:i + n]


def _is_service(key: str) -> bool:
    return key.startswith("service:")


def project(store: Store, sink: Sink, opts: ProjectorOptions | None = None, *, ensure_indexes: bool = True) -> ProjectionReport:
    o = opts or ProjectorOptions()
    svc_label = _ident(o.service_label, "service label")
    svc_prop = _ident(o.service_key_prop, "service key property")
    run = o.run_id or f"{int(time.time())}-{uuid.uuid4().hex[:8]}"
    rep = ProjectionReport(run_id=run)
    t0 = time.monotonic()

    def exec_(stmt: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        rep.statements += 1
        return sink.run(stmt, params)

    if ensure_indexes:
        for s in index_statements(o):
            try:
                exec_(s)
            except Exception:  # index already exists
                pass

    # ---- services: resolve which canonical services exist in the knowledge graph
    services = {}
    infra_rows = []
    from .linker import is_inferred_only
    for n in store.iter_nodes():
        if _is_service(n.key):
            if is_inferred_only(n) and not o.include_inferred_services:
                rep.inferred_services_skipped.append(n.name)
                services[n.key] = None  # edges to it are skipped below
                continue
            services[n.key] = n.name
            continue
        if is_inferred_only(n) and not o.include_inferred_services:
            continue  # e.g. a team guessed from a label
        infra_rows.append({"key": n.key, "kind": n.kind, "name": n.name, "category": category(n.kind),
                           "observed": n.observed, "owners": sorted(n.owners),
                           "props_json": json.dumps(n.props, sort_keys=True, default=str)})
    names = sorted({v for v in services.values() if v})
    if o.create_missing_services:
        for chunk in _chunks(names, o.batch_size):
            exec_(f"UNWIND $names AS name MERGE (s:{svc_label} {{{svc_prop}: name}})", {"names": chunk})
        existing = set(names)
    else:
        existing = set()
        for chunk in _chunks(names, o.batch_size):
            rows = exec_(f"MATCH (s:{svc_label}) WHERE s.{svc_prop} IN $names RETURN s.{svc_prop} AS name",
                         {"names": chunk})
            existing |= {r["name"] for r in rows}
    rep.missing_services = sorted(set(names) - existing)

    # ---- infra nodes
    for chunk in _chunks(infra_rows, o.batch_size):
        exec_(f"UNWIND $rows AS r MERGE (n:{INFRA_LABEL} {{key: r.key}}) "
              "SET n.kind = r.kind, n.name = r.name, n.category = r.category, n.observed = r.observed, "
              "n.owners = r.owners, n.props_json = r.props_json, n.strata_run = $run",
              {"rows": chunk, "run": run})
        rep.nodes += len(chunk)

    # ---- edges grouped by (rel, endpoint types)
    groups: dict[tuple[str, bool, bool], list[dict[str, Any]]] = {}
    for e in store.iter_edges():
        if e.rel not in RELS:
            continue
        ss, ds = _is_service(e.src), _is_service(e.dst)
        if (ss and services.get(e.src) not in existing) or (ds and services.get(e.dst) not in existing):
            rep.skipped_edges_missing_service += 1
            continue
        groups.setdefault((e.rel, ss, ds), []).append({
            "src": services[e.src] if ss else e.src, "dst": services[e.dst] if ds else e.dst,
            "owner": e.owner, "props_json": json.dumps(e.props, sort_keys=True, default=str),
            "confidence": e.props.get("confidence")})
    for (rel, ss, ds), rows in sorted(groups.items()):
        rel = _ident(rel, "relationship type")
        a = f"(a:{svc_label} {{{svc_prop}: r.src}})" if ss else f"(a:{INFRA_LABEL} {{key: r.src}})"
        b = f"(b:{svc_label} {{{svc_prop}: r.dst}})" if ds else f"(b:{INFRA_LABEL} {{key: r.dst}})"
        stmt = (f"UNWIND $rows AS r MATCH {a} MATCH {b} MERGE (a)-[e:{rel} {{owner: r.owner}}]->(b) "
                "SET e.props_json = r.props_json, e.confidence = r.confidence, e.strata_run = $run")
        for chunk in _chunks(rows, o.batch_size):
            exec_(stmt, {"rows": chunk, "run": run})
            rep.edges += len(chunk)
            if ss or ds:
                rep.service_edges += len(chunk)

    # ---- scoped cleanup of previous runs (edges first, then infra nodes). Every Strata edge has at
    #      least one :InfraNode endpoint, so anchoring on the label uses its index and can never touch
    #      an edge between two non-Strata nodes, even one that happens to carry a `strata_run` property.
    exec_(f"MATCH (:{INFRA_LABEL})-[e]->() WHERE e.strata_run IS NOT NULL AND e.strata_run <> $run DELETE e", {"run": run})
    exec_(f"MATCH ()-[e]->(:{INFRA_LABEL}) WHERE e.strata_run IS NOT NULL AND e.strata_run <> $run DELETE e", {"run": run})
    exec_(f"MATCH (n:{INFRA_LABEL}) WHERE n.strata_run <> $run DETACH DELETE n", {"run": run})
    rep.seconds = round(time.monotonic() - t0, 3)
    return rep
