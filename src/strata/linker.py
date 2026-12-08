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


def _alias_index(store: Store) -> dict[str, str]:
    idx: dict[str, str] = {}
    for s in store.find_nodes(kind="Service", observed_only=True, limit=100000):
        idx.setdefault(urn.norm_name(s.name), s.key)
        for a in s.props.get("aliases", []) or []:
            idx.setdefault(urn.norm_name(a), s.key)
    return idx


def link(store: Store, opts: LinkerOptions | None = None) -> Batch:
    o = opts or LinkerOptions()
    b = Batch(owner=OWNER)
    aliases = _alias_index(store)
    image_to_service: dict[str, set[str]] = {}
    for s in store.find_nodes(kind="Service", observed_only=True, limit=100000):
        for e in store.edges(s.key, "out", ["BUILDS"]):
            image_to_service.setdefault(e.dst[len("image:"):], set()).add(s.key)

    def resolve(value: str | None) -> str | None:
        return aliases.get(urn.norm_name(value)) if value else None

    # --- K8s workloads -------------------------------------------------------------------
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
        labels = {**(p.get("templateLabels") or {}), **(p.get("labels") or {})}
        candidates: dict[str, tuple[float, list[str]]] = {}

        def add(svc: str | None, conf: float, ev: str) -> None:
            if not svc:
                return
            c, evs = candidates.get(svc, (0.0, []))
            candidates[svc] = (max(c, conf), evs + [ev])

        for k in o.annotation_keys:
            v = (p.get("annotations") or {}).get(k)
            if v:
                svc = resolve(v)
                add(svc, 1.0, f"annotation {k}={v}")
                if not svc:
                    b.issue("unknown-service", node.key, f"annotation {k}={v} names no catalog service")
        for k in o.strict_label_keys:
            v = labels.get(k)
            if v:
                svc = resolve(v)
                add(svc, 0.95, f"label {k}={v}")
                if not svc:
                    b.issue("unknown-service", node.key, f"label {k}={v} names no catalog service")
        for k in o.heuristic_label_keys:
            v = labels.get(k)
            if v:
                add(resolve(v), 0.9, f"label {k}={v}")
        for img in p.get("images") or []:
            for svc in image_to_service.get(img, ()):
                add(svc, 0.85, f"image {img}")
        for e in store.edges(node.key, "in", ["DEPLOYS"]):
            app = store.get_node(e.src)
            if app and app.kind == "k8s.Application@argoproj.io":
                add(resolve(app.name), 0.7, f"argocd application {app.name}")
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
            elif k in o.strict_label_keys or k == "service":
                b.issue("unknown-service", node.key, f"gcp label {k}={v} names no catalog service")
    return b
