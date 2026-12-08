"""Auto mode: infer services when there is no catalog, or only for what the catalog does not cover.

A guessed service is never presented as fact:
  * every inferred Service node carries `inferred: true`, a confidence and the evidence it came from;
  * the owner is `infer`, ranked below the catalog, and the projector never writes inferred services into
    the shared graph unless asked;
  * in `suggest` mode (a catalog exists) only workloads that resolve to no catalog service are considered,
    so a label can never hijack or shadow a real service;
  * names are attacker-writable (anyone who can create a Deployment sets its labels), so values are
    normalised, length-checked and refused if they look like secrets.

Signals, strongest first (the same ones the linker uses): annotation, strict label, app.kubernetes.io/name,
app, k8s-app, Argo CD Application name, then the workload's own name (low confidence). Bare Jobs and Pods
are skipped: migrations and Helm hooks with random suffixes would otherwise become "services".
"""

from __future__ import annotations

import fnmatch
import re
from collections import Counter
from dataclasses import dataclass, field

from . import urn
from .linker import (INFERRED_OWNER, LinkerOptions, _alias_index, image_index, top_level_workloads,
                     workload_candidates, workload_signals)
from .model import Batch
from .redact import scrub
from .store import Store

NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$")
SKIP_KINDS = {"k8s.Job", "k8s.Pod"}
CONFIDENCE = {"annotation": 0.9, "strict": 0.85, "heuristic": 0.75, "argocd": 0.6, "gcp": 0.6, "workload-name": 0.4}
# images that run beside many services (proxies, agents, meshes); they identify none of them
SIDECAR_IMAGE = re.compile(r"(cloud-sql-proxy|cloudsql-proxy|alloydb-auth-proxy|istio/proxy|envoy|linkerd|"
                           r"opentelemetry|otel|fluent-?bit|fluentd|datadog|vault|consul|oauth2-proxy|"
                           r"pgbouncer|nginx-exporter|-exporter$|busybox|alpine$)", re.I)
# namespaces of shared platform tooling: their workloads are infrastructure, not services (they stay in the
# graph and show up in unlinked_resources). Glob patterns; discovery.platform_namespaces replaces this list.
PLATFORM_NAMESPACES = ["kube-*", "gke-*", "gmp-*", "argocd", "argo-*", "cert-manager", "ingress-nginx", "istio-*",
                       "asm-*", "linkerd*", "gatekeeper-system", "kyverno", "monitoring", "observability", "logging",
                       "prometheus*", "grafana", "external-dns", "external-secrets", "velero", "flux-system", "keda",
                       "config-management-*", "cnrm-system", "anthos-*", "datadog", "elastic-system",
                       "opentelemetry*", "tigera-*", "calico-*", "vault", "crossplane-system"]
MAX_EVIDENCE = 12
MAX_ALIASES = 25


@dataclass
class _Svc:
    name: str
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)
    workloads: list[str] = field(default_factory=list)
    aliases: set[str] = field(default_factory=set)
    clusters: set[str] = field(default_factory=set)
    namespaces: set[str] = field(default_factory=set)
    images: Counter = field(default_factory=Counter)
    teams: Counter = field(default_factory=Counter)
    sources: Counter = field(default_factory=Counter)


def clean_name(value: object) -> str | None:
    """A safe service name, or None. Rejects anything a scrubber would alter (secret-looking values)."""
    if not isinstance(value, str):
        return None
    v = urn.norm_name(value)
    if not NAME_RE.match(v) or scrub(v) != v:
        return None
    return v


def infer(store: Store, opts: LinkerOptions | None = None, *, mode: str = "auto",
          team_label_keys: list[str] | None = None, platform_namespaces: list[str] | None = None) -> Batch:
    o = opts or LinkerOptions()
    b = Batch(owner=INFERRED_OWNER, meta={"mode": mode})
    team_keys = team_label_keys if team_label_keys is not None else ["team", "owner"]
    platform = PLATFORM_NAMESPACES if platform_namespaces is None else list(platform_namespaces)
    # a catalog always wins: with one, inference only fills its gaps whatever the mode says, so a guessed
    # service can never shadow, rename or add props to a real one
    catalog = _alias_index(store)
    images_catalog = image_index(store) if catalog else {}
    if catalog:
        b.meta["mode"] = "suggest"
    svcs: dict[str, _Svc] = {}
    links: list[tuple[str, str, float, str]] = []  # service, workload key, confidence, evidence

    for node, labels in top_level_workloads(store, o):
        if node.kind in SKIP_KINDS:
            continue
        ns = str(node.props.get("namespace") or "")
        if ns and any(fnmatch.fnmatchcase(ns, pat) for pat in platform):
            continue
        if catalog and workload_candidates(store, node, labels, o, catalog, images_catalog):
            continue  # the catalog already explains this workload
        chosen: tuple[str, str, str] | None = None
        rejected: list[str] = []
        for source, value, _conf, ev in workload_signals(store, node, labels, o):
            nm = clean_name(value)
            if nm:
                chosen = (nm, source, ev)
                break
            rejected.append(ev)
        if chosen is None:
            nm = clean_name(node.name)
            if nm:
                chosen = (nm, "workload-name", f"workload name {node.kind.split('.', 1)[1]} {node.name}")
        for ev in rejected:
            b.issue("inferred-name-rejected", node.key, f"{ev[:120]} is not usable as a service name", "low")
        if chosen is None:
            continue
        nm, source, ev = chosen
        s = svcs.setdefault(nm, _Svc(nm))
        conf = CONFIDENCE[source]
        s.confidence = max(s.confidence, conf)
        s.sources[source] += 1
        if len(s.evidence) < MAX_EVIDENCE and ev not in s.evidence:
            s.evidence.append(ev)
        s.workloads.append(node.key)
        if urn.norm_name(node.name) != nm:
            s.aliases.add(urn.norm_name(node.name))
        if node.key.startswith("k8s:"):
            s.clusters.add(node.key[4:].split("/", 1)[0])
        if node.props.get("namespace"):
            s.namespaces.add(str(node.props["namespace"]))
        for img in node.props.get("images") or []:
            s.images[img] += 1
        for k in team_keys:
            t = clean_name(labels.get(k))
            if t:
                s.teams[t] += 1
                break
        links.append((nm, node.key, conf, ev))

    # GCP resources labelled with a service name: attach to an inferred service, or infer one
    for node in store.find_nodes(text="gcp:", observed_only=True, limit=1_000_000):
        if not node.key.startswith("gcp:"):
            continue
        lab = node.props.get("labels") or {}
        if not isinstance(lab, dict) or lab.get("goog-k8s-cluster-name") or lab.get("goog-gke-node"):
            continue
        for k in o.gcp_label_keys:
            nm = clean_name(lab.get(k))
            if not nm:
                continue
            if catalog and catalog.get(nm):
                break  # the catalog's linker attaches it
            s = svcs.setdefault(nm, _Svc(nm))
            s.confidence = max(s.confidence, CONFIDENCE["gcp"])
            s.sources["gcp"] += 1
            ev = f"gcp label {k}={nm}"
            if len(s.evidence) < MAX_EVIDENCE and ev not in s.evidence:
                s.evidence.append(ev)
            b.edge(urn.service_key(nm), "USES", node.key, {"confidence": CONFIDENCE["gcp"], "evidence": [ev],
                                                           "inferred": True})
            break

    for nm, s in sorted(svcs.items()):
        sk = urn.service_key(nm)
        if catalog and sk in catalog.values():
            continue  # never assert a catalog service, even with different spelling
        props = {"inferred": True, "confidence": round(s.confidence, 2), "evidence": s.evidence,
                 "aliases": sorted(s.aliases)[:MAX_ALIASES], "workloads": len(s.workloads),
                 "clusters": sorted(s.clusters), "namespaces": sorted(s.namespaces)[:MAX_ALIASES],
                 "signals": dict(s.sources), "lifecycle": "inferred"}
        b.node(sk, "Service", nm, props)
        if s.teams:
            team, n = s.teams.most_common(1)[0]
            b.node(urn.team_key(team), "Team", team, {"inferred": True})
            b.edge(urn.team_key(team), "RESPONSIBLE_FOR", sk, {"inferred": True, "evidence": [f"label on {n} workload(s)"]})
            if len(s.teams) > 1:
                b.issue("inferred-team-conflict", sk, f"workloads name several teams: {sorted(s.teams)}", "low")
        if len(s.clusters) > 1 or len(s.namespaces) > 1:
            b.issue("inferred-service-spread", sk,
                    f"'{nm}' was inferred in {len(s.clusters)} cluster(s) and {len(s.namespaces)} namespace(s); "
                    "check that these are really one service", "low")
    for nm, wk, conf, ev in links:
        if catalog and urn.service_key(nm) in catalog.values():
            continue
        b.edge(urn.service_key(nm), "RUNS_AS", wk, {"confidence": conf, "evidence": [ev], "inferred": True})
    b.meta["services"] = len([n for n in b.nodes.values() if n.kind == "Service"])
    return b


def suggest_catalog(store: Store) -> dict:
    """The inferred services as a catalog document the owner can review, merge and adopt (manual mode)."""
    services, teams = [], set()
    inferred = [n for n in store.find_nodes(kind="Service", observed_only=True, limit=100000)
                if INFERRED_OWNER in n.owners and set(n.owners) <= {INFERRED_OWNER}]
    # images shared by several inferred services (sidecars such as proxies) identify none of them
    use: dict[str, set[str]] = {}
    for n in inferred:
        for e in store.edges(n.key, "out", ["RUNS_AS"]):
            w = store.get_node(e.dst)
            for img in (w.props.get("images") if w else None) or []:
                use.setdefault(img, set()).add(n.key)
    for n in sorted(inferred, key=lambda x: x.name):
        p = n.props
        entry: dict = {"name": n.name}
        if p.get("aliases"):
            entry["aliases"] = list(p["aliases"])
        team = next((e.src for e in store.edges(n.key, "in", ["RESPONSIBLE_FOR"])), None)
        if team:
            entry["team"] = team.split(":", 1)[1]
            teams.add(entry["team"])
        # labels already re-link label-named services; images are only needed when the workload name was all
        # there was, and then only images unique to this service and not a known sidecar
        imgs = [] if not (p.get("signals") or {}).get("workload-name") else sorted(
            {img for e in store.edges(n.key, "out", ["RUNS_AS"])
             for img in ((store.get_node(e.dst).props.get("images") if store.get_node(e.dst) else None) or [])
             if use.get(img) == {n.key} and not SIDECAR_IMAGE.search(img)})
        if imgs:
            entry["images"] = imgs
        entry["inferred_from"] = list(p.get("evidence") or [])
        entry["confidence"] = p.get("confidence")
        services.append(entry)
    return {"teams": [{"name": t} for t in sorted(teams)], "services": services}
