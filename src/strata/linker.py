"""Canonical service linker (owner = "link"), PRD §7.5.

Produces evidence-scored edges from the canonical Service nodes to what implements them:
  (Service)-[:RUNS_AS {confidence, evidence}]->(top-level K8s workload)
  (Service)-[:USES {confidence, evidence}]->(GCP resource)
and issues for catalog hygiene (unknown services, ambiguous matches).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import urn
from .model import Batch
from .schema import WORKLOAD_KINDS
from .store import Store

OWNER = "link"

TOP_LEVEL_WORKLOADS = {"k8s.Deployment", "k8s.StatefulSet", "k8s.DaemonSet", "k8s.CronJob", "k8s.Job",
                       "k8s.Rollout@argoproj.io", "k8s.ReplicaSet", "k8s.Pod"}


@dataclass
class LinkerOptions:
    # labels whose value *is* a service name; an unknown value is reported as an issue
    strict_label_keys: list[str] = field(default_factory=lambda: ["acme.dev/service", "service"])
    # labels that often carry the service name; no issue when they don't match
    heuristic_label_keys: list[str] = field(default_factory=lambda: ["app.kubernetes.io/name", "app", "k8s-app"])
    annotation_keys: list[str] = field(default_factory=lambda: ["acme.dev/service"])
    gcp_label_keys: list[str] = field(default_factory=lambda: ["service", "app"])
    ignore_namespaces: list[str] = field(default_factory=lambda: ["kube-system", "kube-public", "kube-node-lease",
                                                                   "gke-managed-system", "gmp-system", "gke-gmp-system"])


INFERRED_OWNER = "infer"  # services Strata guessed in auto mode (see infer.py)


def is_inferred_only(node) -> bool:
    """A service no catalog asserts: Strata inferred it from labels. Never treated as canonical."""
    return bool(node.owners) and set(node.owners) <= {INFERRED_OWNER}


def _alias_index(store: Store) -> dict[str, str]:
    """Catalog services and their aliases. Inferred services are excluded: infer.py links those itself."""
    idx: dict[str, str] = {}
    for s in store.find_nodes(kind="Service", observed_only=True, limit=100000):
        if is_inferred_only(s):
            continue
        idx.setdefault(urn.norm_name(s.name), s.key)
        for a in s.props.get("aliases", []) or []:
            idx.setdefault(urn.norm_name(a), s.key)
    return idx


def top_level_workloads(store: Store, o: LinkerOptions):
    """Yield (node, labels) for workloads not owned by another workload, outside ignored namespaces."""
    for node in store.find_nodes(kinds=TOP_LEVEL_WORKLOADS, observed_only=True, limit=1_000_000):
        if node.props.get("namespace") in o.ignore_namespaces:
            continue
        # only top-level: not owned by another workload (ReplicaSet under Deployment, Job under CronJob, Pod under RS...)
        owners = store.edges(node.key, "in", ["OWNS"])
        if any(store.get_node(e.src) and store.get_node(e.src).kind in WORKLOAD_KINDS for e in owners):
            continue
        if node.kind == "k8s.Pod" and owners:
            continue
        p = node.props
        yield node, {**(p.get("templateLabels") or {}), **(p.get("labels") or {})}


def workload_signals(store: Store, node, labels: dict, o: LinkerOptions) -> list[tuple[str, str, float, str]]:
    """Every name signal on a workload, strongest first: (source, value, confidence, evidence).

    source is one of annotation / strict / heuristic / argocd."""
    p = node.props
    out: list[tuple[str, str, float, str]] = []
    for k in o.annotation_keys:
        v = (p.get("annotations") or {}).get(k)
        if v:
            out.append(("annotation", str(v), 1.0, f"annotation {k}={v}"))
    for k in o.strict_label_keys:
        v = labels.get(k)
        if v:
            out.append(("strict", str(v), 0.95, f"label {k}={v}"))
    for k in o.heuristic_label_keys:
        v = labels.get(k)
        if v:
            out.append(("heuristic", str(v), 0.9, f"label {k}={v}"))
    for e in store.edges(node.key, "in", ["DEPLOYS"]):
        app = store.get_node(e.src)
        if app and app.kind == "k8s.Application@argoproj.io":
            out.append(("argocd", app.name, 0.7, f"argocd application {app.name}"))
    return out


def image_index(store: Store) -> dict[str, set[str]]:
    image_to_service: dict[str, set[str]] = {}
    for s in store.find_nodes(kind="Service", observed_only=True, limit=100000):
        if is_inferred_only(s):
            continue
        for e in store.edges(s.key, "out", ["BUILDS"]):
            image_to_service.setdefault(e.dst[len("image:"):], set()).add(s.key)
    return image_to_service


def workload_candidates(store: Store, node, labels: dict, o: LinkerOptions, aliases: dict[str, str],
                        image_to_service: dict[str, set[str]], issues: Batch | None = None) -> dict[str, tuple[float, list[str]]]:
    """Catalog services a workload belongs to, with confidence and evidence."""
    candidates: dict[str, tuple[float, list[str]]] = {}

    def add(svc: str | None, conf: float, ev: str) -> None:
        if not svc:
            return
        c, evs = candidates.get(svc, (0.0, []))
        candidates[svc] = (max(c, conf), evs + [ev])

    for source, value, conf, ev in workload_signals(store, node, labels, o):
        svc = aliases.get(urn.norm_name(value))
        add(svc, conf, ev)
        if not svc and issues is not None and aliases and source in ("annotation", "strict"):
            issues.issue("unknown-service", node.key, f"{ev} names no catalog service")
    for img in node.props.get("images") or []:
        for svc in image_to_service.get(img, ()):
            add(svc, 0.85, f"image {img}")
    return candidates


def link(store: Store, opts: LinkerOptions | None = None) -> Batch:
    o = opts or LinkerOptions()
    b = Batch(owner=OWNER)
    aliases = _alias_index(store)
    image_to_service = image_index(store)

    def resolve(value: str | None) -> str | None:
        return aliases.get(urn.norm_name(value)) if value else None

    # --- K8s workloads -------------------------------------------------------------------
    for node, labels in top_level_workloads(store, o):
        candidates = workload_candidates(store, node, labels, o, aliases, image_to_service, b)
        if len(candidates) > 1:
            b.issue("ambiguous-link", node.key, f"matches several services: {sorted(candidates)}")
        for svc, (conf, evs) in candidates.items():
            b.edge(svc, "RUNS_AS", node.key, {"confidence": conf, "evidence": sorted(set(evs))})

    # --- GCP resources by label --------------------------------------------------------------
    for node in store.find_nodes(text="gcp:", observed_only=True, limit=1_000_000):
        if not node.key.startswith("gcp:"):
            continue
        labels = node.props.get("labels") or {}
        if not isinstance(labels, dict):
            continue
        if labels.get("goog-k8s-cluster-name") or labels.get("goog-gke-node"):
            continue  # GKE nodes belong to the cluster, not to one service
        for k in o.gcp_label_keys:
            v = labels.get(k)
            if not v:
                continue
            svc = resolve(v)
            if svc:
                b.edge(svc, "USES", node.key, {"confidence": 0.9, "evidence": [f"gcp label {k}={v}"]})
            elif aliases and (k in o.strict_label_keys or k == "service"):
                b.issue("unknown-service", node.key, f"gcp label {k}={v} names no catalog service")
    return b
