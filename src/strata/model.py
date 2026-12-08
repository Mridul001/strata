"""The fact envelope: what every connector emits (PRD §7.1).

A Batch is the *complete current truth* for one owner (source + scope). The store
reconciles it: anything that owner reported before but not now is removed, and
nothing owned by anyone else is touched.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .urn import display_name, kind_of


@dataclass
class Node:
    key: str
    kind: str
    name: str
    props: dict[str, Any] = field(default_factory=dict)
    # True when only *referenced* (b.node(key) with no kind/name/props): the owner asserts the
    # key exists as an edge endpoint but did not observe the entity itself -> stored as a stub.
    ref: bool = False


@dataclass
class Edge:
    src: str
    rel: str
    dst: str
    props: dict[str, Any] = field(default_factory=dict)


@dataclass
class Issue:
    kind: str  # e.g. unknown-service, ambiguous-link, wi-annotation-without-binding, public-access
    subject: str  # node key
    message: str
    severity: str = "warning"  # info | warning | high


def _merge_props(into: dict[str, Any], new: dict[str, Any]) -> None:
    for k, v in new.items():
        if k in into and isinstance(into[k], list) and isinstance(v, list):
            for item in v:
                if item not in into[k]:
                    into[k].append(item)
        elif k in into and isinstance(into[k], dict) and isinstance(v, dict):
            _merge_props(into[k], v)
        elif k == "confidence" and k in into:
            into[k] = max(into[k], v)
        else:
            into[k] = v


@dataclass
class Batch:
    owner: str
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: dict[tuple[str, str, str], Edge] = field(default_factory=dict)
    issues: list[Issue] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)  # e.g. coverage info for health

    def node(self, key: str | None, kind: str | None = None, name: str | None = None,
             props: dict[str, Any] | None = None) -> str | None:
        if not key:
            return None
        n = self.nodes.get(key)
        is_ref = kind is None and name is None and not props
        if n is None:
            self.nodes[key] = Node(key, kind or kind_of(key), name or display_name(key), dict(props or {}), is_ref)
        else:
            if not is_ref:
                n.ref = False
            if kind:
                n.kind = kind
            if name:
                n.name = name
            if props:
                _merge_props(n.props, props)
        return key

    def edge(self, src: str | None, rel: str, dst: str | None, props: dict[str, Any] | None = None) -> None:
        if not src or not dst or src == dst:
            return
        k = (src, rel, dst)
        e = self.edges.get(k)
        if e is None:
            self.edges[k] = Edge(src, rel, dst, dict(props or {}))
        elif props:
            _merge_props(e.props, props)

    def issue(self, kind: str, subject: str, message: str, severity: str = "warning") -> None:
        self.issues.append(Issue(kind, subject, message, severity))

    def to_envelope(self) -> dict[str, Any]:
        """Language-neutral JSON form (docs/fact-envelope.schema.json)."""
        return {
            "owner": self.owner,
            "nodes": [{"key": n.key, "kind": n.kind, "name": n.name, "props": n.props} for n in self.nodes.values()
                      if not n.ref],
            "refs": sorted(n.key for n in self.nodes.values() if n.ref),
            "edges": [{"src": e.src, "rel": e.rel, "dst": e.dst, "props": e.props} for e in self.edges.values()],
            "issues": [vars(i) for i in self.issues],
        }

    @classmethod
    def from_envelope(cls, env: dict[str, Any]) -> "Batch":
        b = cls(owner=env["owner"])
        for n in env.get("nodes", []):
            b.node(n["key"], n.get("kind") or kind_of(n["key"]), n.get("name"), n.get("props") or {})
        for k in env.get("refs", []):
            b.node(k)
        for e in env.get("edges", []):
            b.edge(e["src"], e["rel"], e["dst"], e.get("props") or {})
        for i in env.get("issues", []):
            b.issue(i["kind"], i["subject"], i["message"], i.get("severity", "warning"))
        return b
