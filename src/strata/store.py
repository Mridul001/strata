"""SQLite system of record with owner-scoped reconciliation (PRD §7.4, ADR D2).

Invariants
  I1  Every observation and edge belongs to exactly one owner.
  I2  reconcile(owner, batch) deletes only rows of *that* owner.
  I3  A node exists while it is observed by any owner OR referenced by any edge.
      Unobserved-but-referenced nodes are stubs; unreferenced stubs are collected.
  I4  Reconciliation is one transaction; a failing source never half-applies.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

from .model import Batch
from .schema import RELS
from .urn import display_name, kind_of

_SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS nodes (
  key TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  first_seen REAL NOT NULL,
  updated REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS nodes_kind ON nodes(kind);
CREATE INDEX IF NOT EXISTS nodes_name ON nodes(name COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS observations (
  key TEXT NOT NULL,
  owner TEXT NOT NULL,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  props TEXT NOT NULL,
  hash TEXT NOT NULL,
  observed REAL NOT NULL,
  PRIMARY KEY (key, owner)
);
CREATE INDEX IF NOT EXISTS obs_owner ON observations(owner);
CREATE TABLE IF NOT EXISTS edges (
  src TEXT NOT NULL,
  rel TEXT NOT NULL,
  dst TEXT NOT NULL,
  owner TEXT NOT NULL,
  props TEXT NOT NULL,
  PRIMARY KEY (src, rel, dst, owner)
);
CREATE INDEX IF NOT EXISTS edges_dst ON edges(dst, rel);
CREATE INDEX IF NOT EXISTS edges_owner ON edges(owner);
CREATE TABLE IF NOT EXISTS owners (
  owner TEXT PRIMARY KEY,
  last_attempt REAL,
  last_success REAL,
  last_error TEXT,
  nodes INTEGER DEFAULT 0,
  edges INTEGER DEFAULT 0,
  meta TEXT
);
CREATE TABLE IF NOT EXISTS issues (
  owner TEXT NOT NULL,
  kind TEXT NOT NULL,
  subject TEXT NOT NULL,
  message TEXT NOT NULL,
  severity TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS issues_owner ON issues(owner);
"""

# Owners whose output is derived from other owners; their props rank last when merging.
DERIVED_OWNER_PREFIXES = ("derive", "link", "infer")


@dataclass
class ReconcileResult:
    owner: str
    observations_upserted: int = 0
    observations_unchanged: int = 0
    observations_removed: int = 0
    edges_added: int = 0
    edges_updated: int = 0
    edges_removed: int = 0
    stubs_collected: int = 0
    dropped: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return dict(vars(self))


@dataclass
class StoredNode:
    key: str
    kind: str
    name: str
    observed: bool
    owners: list[str]
    props_by_owner: dict[str, dict[str, Any]]

    @property
    def props(self) -> dict[str, Any]:
        merged: dict[str, Any] = {}
        # derived owners first so that primary sources win
        for owner in sorted(self.props_by_owner, key=lambda o: (not o.startswith(DERIVED_OWNER_PREFIXES), o)):
            merged.update(self.props_by_owner[owner])
        return merged

    def as_dict(self, include_props: bool = True) -> dict[str, Any]:
        d: dict[str, Any] = {"key": self.key, "kind": self.kind, "name": self.name, "observed": self.observed,
                             "owners": self.owners}
        if include_props:
            d["props"] = self.props
        return d


@dataclass
class StoredEdge:
    src: str
    rel: str
    dst: str
    owner: str
    props: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {"src": self.src, "rel": self.rel, "dst": self.dst, "owner": self.owner, "props": self.props}


def _hash(props_json: str, kind: str) -> str:
    return hashlib.sha256((kind + "\x00" + props_json).encode()).hexdigest()[:24]


def _dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


class Store:
    def __init__(self, path: str = ":memory:", *, readonly: bool = False):
        self.path = path
        self.readonly = readonly
        self._lock = threading.RLock()
        if readonly:
            # serving path (MCP): the query plane can never write the system of record
            uri = Path(path).resolve().as_uri() + "?mode=ro"
            self.db = sqlite3.connect(uri, uri=True, check_same_thread=False, isolation_level=None)
        else:
            self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        if not readonly:
            self.db.executescript(_SCHEMA)

    def close(self) -> None:
        self.db.close()

    # ------------------------------------------------------------------ writes

    def reconcile(self, batch: Batch) -> ReconcileResult:
        res = ReconcileResult(batch.owner)
        owner = batch.owner
        now = time.time()
        edges = []
        for e in batch.edges.values():
            if e.rel not in RELS:
                res.dropped.append(f"unknown rel {e.rel}: {e.src} -> {e.dst}")
                continue
            edges.append(e)
        with self._lock:
            cur = self.db.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                # 1. node rows for observed nodes and every edge endpoint (stubs)
                for n in batch.nodes.values():
                    cur.execute(
                        "INSERT OR IGNORE INTO nodes(key, kind, name, first_seen, updated) VALUES (?,?,?,?,?)",
                        (n.key, n.kind, n.name, now, now),
                    )
                endpoint_keys = {e.src for e in edges} | {e.dst for e in edges}
                for k in endpoint_keys - set(batch.nodes):
                    cur.execute(
                        "INSERT OR IGNORE INTO nodes(key, kind, name, first_seen, updated) VALUES (?,?,?,?,?)",
                        (k, kind_of(k), display_name(k), now, now),
                    )
                # 2. observations
                cur.execute("CREATE TEMP TABLE IF NOT EXISTS _keys(key TEXT PRIMARY KEY)")
                cur.execute("DELETE FROM _keys")
                observed = [n for n in batch.nodes.values() if not n.ref]
                cur.executemany("INSERT OR IGNORE INTO _keys(key) VALUES (?)", [(n.key,) for n in observed])
                removed_keys = [r[0] for r in cur.execute(
                    "SELECT key FROM observations WHERE owner=? AND key NOT IN (SELECT key FROM _keys)", (owner,))]
                cur.execute("DELETE FROM observations WHERE owner=? AND key NOT IN (SELECT key FROM _keys)", (owner,))
                res.observations_removed = cur.rowcount
                existing = {r["key"]: r["hash"] for r in cur.execute(
                    "SELECT key, hash FROM observations WHERE owner=?", (owner,))}
                for n in observed:
                    pj = _dumps(n.props)
                    h = _hash(pj, n.kind + "\x00" + n.name)
                    if existing.get(n.key) == h:
                        res.observations_unchanged += 1
                        continue
                    cur.execute(
                        "INSERT INTO observations(key, owner, kind, name, props, hash, observed) VALUES (?,?,?,?,?,?,?) "
                        "ON CONFLICT(key, owner) DO UPDATE SET kind=excluded.kind, name=excluded.name, props=excluded.props, "
                        "hash=excluded.hash, observed=excluded.observed",
                        (n.key, owner, n.kind, n.name, pj, h, now),
                    )
                    res.observations_upserted += 1
                # 3. edges
                cur.execute("CREATE TEMP TABLE IF NOT EXISTS _edges(src TEXT, rel TEXT, dst TEXT, PRIMARY KEY(src, rel, dst))")
                cur.execute("DELETE FROM _edges")
                cur.executemany("INSERT OR IGNORE INTO _edges VALUES (?,?,?)", [(e.src, e.rel, e.dst) for e in edges])
                cur.execute(
                    "DELETE FROM edges WHERE owner=? AND NOT EXISTS "
                    "(SELECT 1 FROM _edges t WHERE t.src=edges.src AND t.rel=edges.rel AND t.dst=edges.dst)",
                    (owner,),
                )
                res.edges_removed = cur.rowcount
                old_edges = {(r["src"], r["rel"], r["dst"]): r["props"] for r in cur.execute(
                    "SELECT src, rel, dst, props FROM edges WHERE owner=?", (owner,))}
                for e in edges:
                    pj = _dumps(e.props)
                    k = (e.src, e.rel, e.dst)
                    if k in old_edges:
                        if old_edges[k] != pj:
                            cur.execute("UPDATE edges SET props=? WHERE src=? AND rel=? AND dst=? AND owner=?",
                                        (pj, e.src, e.rel, e.dst, owner))
                            res.edges_updated += 1
                        continue
                    cur.execute("INSERT INTO edges(src, rel, dst, owner, props) VALUES (?,?,?,?,?)",
                                (e.src, e.rel, e.dst, owner, pj))
                    res.edges_added += 1
                # 4. node kind/name = deterministic winner among observations (primary sources before
                #    derived owners, then owner name) so the result is independent of ingest order;
                #    nodes nobody observes any more fall back to key-inferred kind/name.
                order = "ORDER BY (o.owner LIKE 'derive%' OR o.owner LIKE 'link%'), o.owner LIMIT 1"
                cur.execute(
                    f"UPDATE nodes SET kind=(SELECT o.kind FROM observations o WHERE o.key=nodes.key {order}), "
                    f"name=(SELECT o.name FROM observations o WHERE o.key=nodes.key {order}), updated=? "
                    "WHERE key IN (SELECT key FROM _keys) AND EXISTS (SELECT 1 FROM observations o WHERE o.key=nodes.key)",
                    (now,),
                )
                for k in removed_keys:
                    row = cur.execute(
                        f"SELECT o.kind, o.name FROM observations o WHERE o.key=? {order}", (k,)).fetchone()
                    kind, name = (row[0], row[1]) if row else (kind_of(k), display_name(k))
                    cur.execute("UPDATE nodes SET kind=?, name=?, updated=? WHERE key=?", (kind, name, now, k))
                # 5. collect unreferenced stubs
                cur.execute(
                    "DELETE FROM nodes WHERE NOT EXISTS (SELECT 1 FROM observations o WHERE o.key=nodes.key) "
                    "AND NOT EXISTS (SELECT 1 FROM edges e WHERE e.src=nodes.key) "
                    "AND NOT EXISTS (SELECT 1 FROM edges e WHERE e.dst=nodes.key)"
                )
                res.stubs_collected = cur.rowcount
                # 6. issues + owner bookkeeping
                cur.execute("DELETE FROM issues WHERE owner=?", (owner,))
                cur.executemany(
                    "INSERT INTO issues(owner, kind, subject, message, severity) VALUES (?,?,?,?,?)",
                    [(owner, i.kind, i.subject, i.message, i.severity) for i in batch.issues],
                )
                n_nodes = cur.execute("SELECT COUNT(*) FROM observations WHERE owner=?", (owner,)).fetchone()[0]
                n_edges = cur.execute("SELECT COUNT(*) FROM edges WHERE owner=?", (owner,)).fetchone()[0]
                cur.execute(
                    "INSERT INTO owners(owner, last_attempt, last_success, last_error, nodes, edges, meta) "
                    "VALUES (?,?,?,NULL,?,?,?) ON CONFLICT(owner) DO UPDATE SET last_attempt=excluded.last_attempt, "
                    "last_success=excluded.last_success, last_error=NULL, nodes=excluded.nodes, edges=excluded.edges, "
                    "meta=excluded.meta",
                    (owner, now, now, n_nodes, n_edges, _dumps(batch.meta)),
                )
                cur.execute("COMMIT")
            except BaseException:
                cur.execute("ROLLBACK")
                raise
        return res

    def record_failure(self, owner: str, error: str) -> None:
        """A failed sync keeps the owner's last good state (never deletes) and marks it stale."""
        with self._lock:
            self.db.execute(
                "INSERT INTO owners(owner, last_attempt, last_error) VALUES (?,?,?) "
                "ON CONFLICT(owner) DO UPDATE SET last_attempt=excluded.last_attempt, last_error=excluded.last_error",
                (owner, time.time(), error[:2000]),
            )

    def remove_owner(self, owner: str) -> ReconcileResult:
        """Explicitly decommission a source: equivalent to reconciling an empty batch."""
        res = self.reconcile(Batch(owner=owner))
        with self._lock:
            self.db.execute("DELETE FROM owners WHERE owner=?", (owner,))
        return res

    # ------------------------------------------------------------------ reads

    def get_node(self, key: str) -> StoredNode | None:
        with self._lock:
            row = self.db.execute("SELECT key, kind, name FROM nodes WHERE key=?", (key,)).fetchone()
            if not row:
                return None
            obs = self.db.execute("SELECT owner, props FROM observations WHERE key=? ORDER BY owner", (key,)).fetchall()
        props = {o["owner"]: json.loads(o["props"]) for o in obs}
        return StoredNode(row["key"], row["kind"], row["name"], bool(obs), sorted(props), props)

    def get_nodes(self, keys: Iterable[str]) -> dict[str, StoredNode]:
        out: dict[str, StoredNode] = {}
        for k in keys:
            n = self.get_node(k)
            if n:
                out[k] = n
        return out

    def edges(self, key: str, direction: str = "out", rels: Iterable[str] | None = None,
              limit: int | None = None) -> list[StoredEdge]:
        col = "src" if direction == "out" else "dst"
        sql = f"SELECT src, rel, dst, owner, props FROM edges WHERE {col}=?"
        params: list[Any] = [key]
        rels = list(rels) if rels else None
        if rels:
            sql += f" AND rel IN ({','.join('?' * len(rels))})"
            params += rels
        sql += " ORDER BY rel, src, dst, owner"
        if limit:
            sql += " LIMIT ?"
            params.append(limit)
        with self._lock:
            rows = self.db.execute(sql, params).fetchall()
        return [StoredEdge(r["src"], r["rel"], r["dst"], r["owner"], json.loads(r["props"])) for r in rows]

    def find_nodes(self, *, kind: str | None = None, kinds: Iterable[str] | None = None, text: str | None = None,
                   observed_only: bool = False, limit: int = 100) -> list[StoredNode]:
        sql = "SELECT key FROM nodes WHERE 1=1"
        params: list[Any] = []
        if kind:
            sql += " AND kind=?"
            params.append(kind)
        kinds = list(kinds) if kinds else None
        if kinds:
            sql += f" AND kind IN ({','.join('?' * len(kinds))})"
            params += kinds
        if text:
            sql += " AND (key LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\')"
            esc = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            params += [esc, esc]
        if observed_only:
            sql += " AND EXISTS (SELECT 1 FROM observations o WHERE o.key=nodes.key)"
        sql += " ORDER BY key LIMIT ?"
        params.append(limit)
        with self._lock:
            keys = [r["key"] for r in self.db.execute(sql, params)]
        return [n for n in (self.get_node(k) for k in keys) if n]

    def iter_nodes(self) -> Iterator[StoredNode]:
        with self._lock:
            keys = [r["key"] for r in self.db.execute("SELECT key FROM nodes ORDER BY key")]
        for k in keys:
            n = self.get_node(k)
            if n:
                yield n

    def iter_edges(self, owner: str | None = None) -> Iterator[StoredEdge]:
        sql = "SELECT src, rel, dst, owner, props FROM edges"
        params: tuple = ()
        if owner:
            sql += " WHERE owner=?"
            params = (owner,)
        with self._lock:
            rows = self.db.execute(sql + " ORDER BY src, rel, dst, owner", params).fetchall()
        for r in rows:
            yield StoredEdge(r["src"], r["rel"], r["dst"], r["owner"], json.loads(r["props"]))

    def owners(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.db.execute("SELECT * FROM owners ORDER BY owner").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["meta"] = json.loads(d["meta"]) if d.get("meta") else {}
            out.append(d)
        return out

    def issues(self, kind: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT owner, kind, subject, message, severity FROM issues"
        params: tuple = ()
        if kind:
            sql += " WHERE kind=?"
            params = (kind,)
        with self._lock:
            return [dict(r) for r in self.db.execute(sql + " ORDER BY severity DESC, kind, subject", params)]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            n = self.db.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
            stubs = self.db.execute(
                "SELECT COUNT(*) FROM nodes WHERE NOT EXISTS (SELECT 1 FROM observations o WHERE o.key=nodes.key)"
            ).fetchone()[0]
            e = self.db.execute("SELECT COUNT(*) FROM edges").fetchone()[0]
            kinds = {r[0]: r[1] for r in self.db.execute("SELECT kind, COUNT(*) FROM nodes GROUP BY kind ORDER BY 2 DESC")}
            rels = {r[0]: r[1] for r in self.db.execute("SELECT rel, COUNT(*) FROM edges GROUP BY rel ORDER BY 2 DESC")}
        return {"nodes": n, "stubs": stubs, "edges": e, "kinds": kinds, "rels": rels}

    def snapshot(self) -> dict[str, Any]:
        """Canonical, order-independent dump (used by commutativity tests)."""
        nodes = {}
        for n in self.iter_nodes():
            nodes[n.key] = {"kind": n.kind, "name": n.name, "props": n.props_by_owner}
        edges = sorted((e.src, e.rel, e.dst, e.owner, _dumps(e.props)) for e in self.iter_edges())
        return {"nodes": nodes, "edges": edges}
