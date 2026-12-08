"""Ingest pipeline: sources -> owner-scoped reconcile -> derive -> link.

Each source is isolated: a failing source records `last_error` on its owner and keeps its
previous facts (they are not wiped), while every other source proceeds.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from . import derive as derive_mod
from . import linker as linker_mod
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
    sources: list[SourceResult] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(s.ok for s in self.sources)

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "sources": [s.__dict__ for s in self.sources]}


def load_config(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    cfg["_base"] = str(Path(path).resolve().parent)
    return cfg


def _p(cfg: dict[str, Any], value: str | None) -> str | None:
    if not value:
        return value
    p = Path(os.path.expandvars(os.path.expanduser(value)))
    return str(p if p.is_absolute() else Path(cfg.get("_base", ".")) / p)


def _kube_jobs(cfg: dict[str, Any]) -> list[tuple[str, Callable[[], Batch]]]:
    jobs = []
    lo = cfg.get("linker") or {}
    for k in cfg.get("kubernetes") or []:
        gke = k.get("gke") or {}
        opts = KubeOptions(
            cluster=k["cluster"], gke_project=gke.get("project"), gke_location=gke.get("location"),
            gke_name=gke.get("name"), workload_pool=k.get("workload_pool") or (f"{gke['project']}.svc.id.goog" if gke.get("project") else None),
            reference_domains=list(DEFAULT_REFERENCE_DOMAINS) + list(k.get("reference_domains") or []),
            # the linker's annotation keys must be stored to be usable
            annotation_allowlist=list(DEFAULT_ANNOTATION_ALLOWLIST) + list(k.get("annotation_allowlist") or [])
            + list(lo.get("annotation_keys") or ["acme.dev/service"]),
            argocd_namespace=k.get("argocd_namespace", "argocd"), exclude_kinds=list(k.get("exclude_kinds") or []))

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


def _gcp_jobs(cfg: dict[str, Any]) -> list[tuple[str, Callable[[], Batch]]]:
    jobs = []
    for g in cfg.get("gcp") or []:
        opts = GcpOptions(scope=g["scope"], owner_suffix=g.get("name"))

        def job(g=g, opts=opts) -> Batch:
            fx = g.get("fixture")
            if fx:
                inv = FixtureGcpSource(_p(cfg, fx["assets"]), _p(cfg, fx.get("dns"))).load()
            else:
                live = g.get("live") or {}
                inv = LiveGcpSource(scope=g["scope"], asset_types=live.get("asset_types"),
                                    dns_projects=live.get("dns_projects"), api_endpoint=live.get("api_endpoint")).load()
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


def run_pipeline(cfg: dict[str, Any], store: Store, only: list[str] | None = None) -> PipelineReport:
    rep = PipelineReport()
    jobs: list[tuple[str, Callable[[], Batch]]] = []
    if cfg.get("catalog"):
        jobs.append(("catalog", lambda: map_catalog(load_catalog(_p(cfg, cfg["catalog"])))))
    jobs += _kube_jobs(cfg) + _gcp_jobs(cfg) + _tf_jobs(cfg)
    for owner, job in jobs:
        if only and not any(owner == o or owner.startswith(o) for o in only):
            continue
        try:
            batch = job()
            res = store.reconcile(batch)
            rep.sources.append(SourceResult(owner, True, result=res.as_dict()))
            log.info("ingested %s: %s", owner, res.as_dict())
        except Exception as exc:  # isolate the failure; keep last good facts
            msg = f"{type(exc).__name__}: {exc}"[:500]
            store.record_failure(owner, msg)
            rep.sources.append(SourceResult(owner, False, error=msg))
            log.warning("source %s failed: %s", owner, msg)
    for owner, fn in (("derive", lambda: derive_mod.derive(store)),
                      # independent of derive output (reads catalog + primary sources only)
                      ("link", lambda: linker_mod.link(store, _linker_opts(cfg)))):
        try:
            res = store.reconcile(fn())
            rep.sources.append(SourceResult(owner, True, result=res.as_dict()))
        except Exception as exc:
            msg = f"{type(exc).__name__}: {exc}"[:500]
            store.record_failure(owner, msg)
            rep.sources.append(SourceResult(owner, False, error=msg))
    return rep
