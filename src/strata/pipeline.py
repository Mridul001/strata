"""Ingest pipeline: [discover] -> sources -> owner-scoped reconcile -> [infer] -> derive -> link.

Each source is isolated: a failing source records `last_error` on its owner and keeps its
previous facts (they are not wiped), while every other source proceeds.

Two modes (config.py): manual runs exactly the sources listed; auto first lists the GKE clusters and DNS
zones inside each GCP scope, adds them as sources (manual entries win), and infers services when no
catalog covers them. Auto-discovered owners are retired only when a *successful* discovery no longer
finds them, never after a failed listing and never during a partial (`only`) run.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import derive as derive_mod
from . import discovery as disc
from . import infer as infer_mod
from . import linker as linker_mod
from .config import ConfigError, load_config, mode as cfg_mode, service_mode, validate_config  # noqa: F401
from .connectors.catalog import load_catalog, map_catalog
from .connectors.gcp.mapper import GcpMapper, GcpOptions
from .connectors.gcp.source import FixtureGcpSource, LiveGcpSource
from .connectors.kubernetes.mapper import DEFAULT_ANNOTATION_ALLOWLIST, DEFAULT_REFERENCE_DOMAINS, KubeMapper, KubeOptions
from .connectors.kubernetes.source import FixtureKubeSource, LiveKubeSource
from .connectors.terraform import TerraformOptions, load_state, map_state
from .model import Batch
from .store import Store

log = logging.getLogger("strata.pipeline")


@dataclass
class SourceResult:
    owner: str
    ok: bool
    error: str | None = None
    result: dict[str, Any] | None = None


@dataclass
class PipelineReport:
    mode: str = "manual"
    sources: list[SourceResult] = field(default_factory=list)
    discovery: list[dict[str, Any]] = field(default_factory=list)
    retired: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(s.ok for s in self.sources) and all(d["ok"] for d in self.discovery)

    def as_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"ok": self.ok, "mode": self.mode, "sources": [s.__dict__ for s in self.sources]}
        if self.discovery:
            d["discovery"] = self.discovery
        if self.retired:
            d["retired"] = self.retired
        return d


def _p(cfg: dict[str, Any], value: str | None) -> str | None:
    if not value:
        return value
    p = Path(os.path.expandvars(os.path.expanduser(value)))
    return str(p if p.is_absolute() else Path(cfg.get("_base", ".")) / p)


def _kube_options(k: dict[str, Any], lo: dict[str, Any]) -> KubeOptions:
    gke = k.get("gke") or {}
    return KubeOptions(
        cluster=k["cluster"], gke_project=gke.get("project"), gke_location=gke.get("location"),
        gke_name=gke.get("name"), workload_pool=k.get("workload_pool") or (f"{gke['project']}.svc.id.goog" if gke.get("project") else None),
        reference_domains=list(DEFAULT_REFERENCE_DOMAINS) + list(k.get("reference_domains") or []),
        # the linker's annotation keys must be stored to be usable
        annotation_allowlist=list(DEFAULT_ANNOTATION_ALLOWLIST) + list(k.get("annotation_allowlist") or [])
        + list(lo.get("annotation_keys") or ["acme.dev/service"]),
        argocd_namespace=k.get("argocd_namespace", "argocd"), exclude_kinds=list(k.get("exclude_kinds") or []))


def _kube_jobs(cfg: dict[str, Any]) -> list[tuple[str, Callable[[], Batch]]]:
    jobs = []
    lo = cfg.get("linker") or {}
    for k in cfg.get("kubernetes") or []:
        opts = _kube_options(k, lo)

        def job(k=k, opts=opts) -> Batch:
            if k.get("fixture"):
                inv = FixtureKubeSource(_p(cfg, k["fixture"]), server=k.get("server")).load()
            else:
                live = k.get("live") or {}
                inv = LiveKubeSource(context=live.get("context"), kubeconfig=_p(cfg, live.get("kubeconfig")),
                                     in_cluster=bool(live.get("in_cluster")), page_size=int(live.get("page_size", 500)),
                                     include_groups=live.get("include_groups"),
                                     exclude_resources=live.get("exclude_resources")).load()
            return KubeMapper(opts).map(inv.objects, server=inv.server, coverage=inv.coverage)
        jobs.append((opts.owner, job))
    return jobs


def _gcp_jobs(cfg: dict[str, Any], entries: list[dict[str, Any]] | None = None,
              credentials: Any = None) -> list[tuple[str, Callable[[], Batch]]]:
    jobs = []
    for g in (cfg.get("gcp") or []) if entries is None else entries:
        opts = GcpOptions(scope=g["scope"], owner_suffix=g.get("name"))

        def job(g=g, opts=opts) -> Batch:
            fx = g.get("fixture")
            if fx:
                inv = FixtureGcpSource(_p(cfg, fx["assets"]), _p(cfg, fx.get("dns"))).load()
            else:
                live = g.get("live") or {}
                inv = LiveGcpSource(scope=g["scope"], asset_types=live.get("asset_types"),
                                    dns_projects=live.get("dns_projects"), api_endpoint=live.get("api_endpoint"),
                                    credentials=credentials).load()
            return GcpMapper(opts).map(inv.assets, inv.dns_records, inv.coverage)
        jobs.append((opts.owner, job))
    return jobs


def _tf_jobs(cfg: dict[str, Any]) -> list[tuple[str, Callable[[], Batch]]]:
    jobs = []
    for t in cfg.get("terraform") or []:
        opts = TerraformOptions(workspace=t["workspace"], repo=t.get("repo"))
        jobs.append((opts.owner, lambda t=t, opts=opts: map_state(load_state(_p(cfg, t["state"])), opts)))
    return jobs


def _linker_opts(cfg: dict[str, Any]) -> linker_mod.LinkerOptions:
    o = linker_mod.LinkerOptions()
    for k, v in (cfg.get("linker") or {}).items():
        if hasattr(o, k):
            setattr(o, k, list(v))
    return o


# ------------------------------------------------------------------ auto mode

def _manual_cluster_ids(cfg: dict[str, Any]) -> tuple[set[str], list[str]]:
    ids, unmatched = set(), []
    for k in cfg.get("kubernetes") or []:
        g = k.get("gke") or {}
        if g.get("project") and g.get("location") and g.get("name"):
            ids.add(f"{g['project']}/{g['location']}/{g['name']}")
        else:
            unmatched.append(k["cluster"])
    return ids, unmatched


def _discover_all(cfg: dict[str, Any], credentials: Any, lister: Callable[[str], list] | None) -> list[disc.DiscoveryResult]:
    d = cfg["discovery"]
    snap = (d.get("snapshot") or {}).get("gcp") or {}

    def list_scope(scope: str) -> list[dict[str, Any]]:
        if scope in snap:
            assets = FixtureGcpSource(_p(cfg, snap[scope]["assets"])).load().assets
            return [a for a in assets if a.get("assetType") in disc.DISCOVERY_TYPES]
        if lister is not None:
            return lister(scope)
        return disc.list_discovery_assets(scope, api_endpoint=d.get("api_endpoint"), credentials=credentials)

    manual_ids, unmatched = _manual_cluster_ids(cfg)
    taken = {k["cluster"] for k in cfg.get("kubernetes") or []}
    results = []
    for scope in d["scopes"]:
        r = disc.discover(scope, d, lister=list_scope, taken_labels=taken, manual_ids=manual_ids)
        taken |= {c.label for c in r.clusters}
        for label in unmatched:
            r.issues.append(("manual-cluster-unmatched", f"k8s:{label}",
                             f"manual cluster '{label}' has no gke{{project, location, name}}; Strata cannot tell "
                             "whether a discovered cluster is the same one, so it may be read twice", "medium"))
        unmatched = []  # report once
        results.append(r)
    return results


def _auto_jobs(cfg: dict[str, Any], results: list[disc.DiscoveryResult], credentials: Any,
               kube_client_factory: Callable[..., Any] | None) -> list[tuple[str, Callable[[], Batch], dict[str, Any]]]:
    d = cfg["discovery"]
    lo = cfg.get("linker") or {}
    snap = d.get("snapshot") or {}
    snap_gcp, snap_clusters = snap.get("gcp") or {}, snap.get("clusters") or {}
    kube_common = {k: v for k, v in (d.get("kube") or {}).items()
                   if k in ("reference_domains", "annotation_allowlist", "argocd_namespace", "exclude_kinds")}
    kube_live = d.get("kube") or {}
    endpoint = d.get("endpoint") or "public"
    factory = kube_client_factory or (lambda spec, ep, creds: disc.GkeClient(spec, ep, creds))
    manual_scopes = {g["scope"] for g in cfg.get("gcp") or []}
    out: list[tuple[str, Callable[[], Batch], dict[str, Any]]] = []
    for r in results:
        if r.scope not in manual_scopes:
            entry = ({"scope": r.scope, "fixture": snap_gcp[r.scope]} if r.scope in snap_gcp else
                     {"scope": r.scope, "live": {"dns_projects": r.dns_projects, "api_endpoint": d.get("api_endpoint")}})
            for owner, job in _gcp_jobs(cfg, [entry], credentials):
                out.append((owner, job, {"origin": "auto", "scope": r.scope}))
        for spec in r.clusters:
            k = {"cluster": spec.label, "gke": {"project": spec.project, "location": spec.location, "name": spec.name},
                 "workload_pool": spec.workload_pool, **kube_common}
            opts = _kube_options(k, lo)

            def job(spec=spec, opts=opts, scope=r.scope) -> Batch:
                host = spec.endpoints[endpoint]
                server = host if host.startswith("https://") else f"https://{host}"
                path = snap_clusters.get(spec.label) or snap_clusters.get(spec.name)
                if path:
                    inv = FixtureKubeSource(_p(cfg, path), server=server).load()
                elif scope in snap_gcp:
                    raise ConfigError(f"snapshot mode: no file in discovery.snapshot.clusters for '{spec.label}'")
                else:
                    with factory(spec, endpoint, credentials) as api:
                        inv = LiveKubeSource(api_client=api, page_size=int(kube_live.get("page_size", 500)),
                                             include_groups=kube_live.get("include_groups"),
                                             exclude_resources=kube_live.get("exclude_resources")).load()
                return KubeMapper(opts).map(inv.objects, server=inv.server, coverage=inv.coverage)
            out.append((opts.owner, job, {"origin": "auto", "scope": r.scope, "cluster_id": spec.id}))
    return out


_KEEP_SKIPPED = ("status ", "no ")  # not running / no usable endpoint: keep the last good facts


SOURCE_OWNER_PREFIXES = ("k8s:", "gcp:", "tf:")


def _retire(store: Store, cfg: dict[str, Any], planned: set[str], results: list[disc.DiscoveryResult]) -> list[str]:
    """Make the store match the config after a full run (never called for `only` runs).

    * a source the config no longer lists (manual entry removed, mode switched) is removed;
    * an auto-discovered cluster is removed only when a *successful* discovery of its scope no longer finds it,
      or finds it excluded; a failed listing changes nothing, and a cluster that is merely not running or not
      reachable keeps its last good facts.
    """
    auto = cfg_mode(cfg) == "auto"
    by_scope = {r.scope: r for r in results}
    retired = []
    for row in store.owners():
        owner, meta = row["owner"], row.get("meta") or {}
        if owner in planned:
            continue
        if owner.startswith("discover:"):
            if auto and owner[len("discover:"):] in by_scope:
                continue
        elif meta.get("origin") == "auto":
            r = by_scope.get(meta.get("scope"))
            if auto and r is not None:
                if not r.ok:
                    continue  # discovery failed: we know nothing, so change nothing
                cid = meta.get("cluster_id")
                if cid and cid in r.present and r.skipped.get(cid, "").startswith(_KEEP_SKIPPED):
                    continue
        elif not (owner == "catalog" or owner.startswith(SOURCE_OWNER_PREFIXES)):
            continue  # derive / link / infer are handled by their own steps
        store.remove_owner(owner)
        retired.append(owner)
        log.info("retired %s: the configuration no longer includes it", owner)
    return retired


def _run_job(store: Store, rep: PipelineReport, owner: str, job: Callable[[], Batch],
             meta: dict[str, Any] | None = None) -> None:
    try:
        batch = job()
        if meta:
            batch.meta.update(meta)
        res = store.reconcile(batch)
        rep.sources.append(SourceResult(owner, True, result=res.as_dict()))
        log.info("ingested %s: %s", owner, res.as_dict())
    except Exception as exc:  # isolate the failure; keep last good facts
        msg = f"{type(exc).__name__}: {exc}"[:500]
        store.record_failure(owner, msg)
        rep.sources.append(SourceResult(owner, False, error=msg))
        log.warning("source %s failed: %s", owner, msg)


def run_pipeline(cfg: dict[str, Any], store: Store, only: list[str] | None = None, *, credentials: Any = None,
                 discovery_lister: Callable[[str], list] | None = None,
                 kube_client_factory: Callable[..., Any] | None = None) -> PipelineReport:
    validate_config(cfg)
    m = cfg_mode(cfg)
    rep = PipelineReport(mode=m)
    jobs: list[tuple[str, Callable[[], Batch], dict[str, Any] | None]] = []
    if cfg.get("catalog"):
        jobs.append(("catalog", lambda: map_catalog(load_catalog(_p(cfg, cfg["catalog"]))), None))
    jobs += [(o, j, None) for o, j in _kube_jobs(cfg) + _gcp_jobs(cfg, credentials=credentials)]
    results: list[disc.DiscoveryResult] = []
    if m == "auto":
        results = _discover_all(cfg, credentials, discovery_lister)
        for r in results:
            owner = f"discover:{r.scope}"
            if r.ok:
                b = Batch(owner=owner, meta=r.summary())
                for kind, subject, msg, sev in r.issues:
                    b.issue(kind, subject, msg, sev)
                store.reconcile(b)
            else:
                store.record_failure(owner, r.error or "discovery failed")
            rep.discovery.append(r.summary())
        jobs += _auto_jobs(cfg, results, credentials, kube_client_factory)
    jobs += [(o, j, None) for o, j in _tf_jobs(cfg)]
    planned = {o for o, _, _ in jobs}
    for owner, job, meta in jobs:
        if only and not any(owner == o or owner.startswith(o) for o in only):
            continue
        _run_job(store, rep, owner, job, meta)
    if not only:
        rep.retired = _retire(store, cfg, planned, results)

    smode = service_mode(cfg)
    lopts = _linker_opts(cfg)
    steps: list[tuple[str, Callable[[], Batch]]] = []
    if smode != "off":
        d = cfg.get("discovery") or {}
        steps.append((linker_mod.INFERRED_OWNER, lambda: infer_mod.infer(store, lopts, mode=smode,
                                                                          team_label_keys=d.get("team_label_keys"),
                                                                          platform_namespaces=d.get("platform_namespaces"))))
    elif not only and any(o["owner"] == linker_mod.INFERRED_OWNER for o in store.owners()):
        store.remove_owner(linker_mod.INFERRED_OWNER)
        rep.retired.append(linker_mod.INFERRED_OWNER)
    steps += [("derive", lambda: derive_mod.derive(store)),
              # independent of derive output (reads catalog + primary sources only)
              ("link", lambda: linker_mod.link(store, lopts))]
    for owner, fn in steps:
        try:
            res = store.reconcile(fn())
            rep.sources.append(SourceResult(owner, True, result=res.as_dict()))
        except Exception as exc:
            msg = f"{type(exc).__name__}: {exc}"[:500]
            store.record_failure(owner, msg)
            rep.sources.append(SourceResult(owner, False, error=msg))
    return rep
