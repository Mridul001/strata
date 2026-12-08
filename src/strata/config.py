"""Configuration loading and validation for both modes.

manual (default) - the owner lists every cluster, GCP scope and Terraform workspace.
auto             - the owner gives GCP scopes; Strata finds the GKE clusters and DNS zones inside them and,
                   without a catalog, infers services from labels. Manual entries still apply and win.

Validation exists because a typo (`kubernetis:`, `exclude_resource:`) used to be silently ignored,
which in a security-sensitive tool means "you think it's configured, and it isn't".
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

MODES = ("manual", "auto")
SERVICE_MODES = ("auto", "suggest", "off")
ENDPOINTS = ("public", "private", "dns")

# a cluster label becomes part of every key (k8s:<label>/..., ...@<label>) and of the owner name
LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,98}[a-z0-9])?$")
SCOPE_RE = re.compile(r"^(projects/([a-z][a-z0-9-]{4,28}[a-z0-9]|\d+)|folders/\d+|organizations/\d+)$")

_KUBE_COMMON = {"reference_domains", "annotation_allowlist", "argocd_namespace", "exclude_kinds"}
_KUBE_LIVE = {"context", "kubeconfig", "in_cluster", "page_size", "include_groups", "exclude_resources"}

SCHEMA: dict[str, Any] = {
    "_top": {"store", "catalog", "kubernetes", "gcp", "terraform", "linker", "mode", "discovery", "_base"},
    "kubernetes": {"cluster", "gke", "workload_pool", "fixture", "server", "live"} | _KUBE_COMMON,
    "kubernetes.gke": {"project", "location", "name"},
    "kubernetes.live": _KUBE_LIVE,
    "gcp": {"scope", "name", "fixture", "live"},
    "gcp.fixture": {"assets", "dns"},
    "gcp.live": {"asset_types", "dns_projects", "api_endpoint"},
    "terraform": {"workspace", "state", "repo"},
    "linker": {"strict_label_keys", "heuristic_label_keys", "annotation_keys", "gcp_label_keys", "ignore_namespaces"},
    "discovery": {"scopes", "clusters", "dns", "services", "endpoint", "include_clusters", "exclude_clusters",
                  "cluster_labels", "kube", "team_label_keys", "platform_namespaces", "api_endpoint", "snapshot"},
    "discovery.kube": {"page_size", "include_groups", "exclude_resources"} | _KUBE_COMMON,
    "discovery.snapshot": {"gcp", "clusters"},
}


class ConfigError(ValueError):
    pass


def load_config(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    if not isinstance(cfg, dict):
        raise ConfigError(f"{path}: the top level must be a mapping")
    cfg["_base"] = str(Path(path).resolve().parent)
    validate_config(cfg)
    return cfg


def auto_config(scopes: list[str], **discovery: Any) -> dict[str, Any]:
    """The whole configuration for `strata ingest --scope ...`: no file needed."""
    cfg = {"mode": "auto", "discovery": {"scopes": list(scopes), **discovery}}
    validate_config(cfg)
    return cfg


def mode(cfg: dict[str, Any]) -> str:
    return cfg.get("mode") or "manual"


def service_mode(cfg: dict[str, Any]) -> str:
    """auto: infer every service; suggest: infer only what the catalog does not cover; off: never."""
    if mode(cfg) != "auto":
        return "off"
    d = cfg.get("discovery") or {}
    return d.get("services") or ("suggest" if cfg.get("catalog") else "auto")


def _keys(obj: Any, allowed: set[str], where: str, errors: list[str]) -> None:
    if not isinstance(obj, dict):
        errors.append(f"{where}: expected a mapping, got {type(obj).__name__}")
        return
    for k in obj:
        if k not in allowed:
            hint = _closest(k, allowed)
            errors.append(f"{where}: unknown key '{k}'" + (f" (did you mean '{hint}'?)" if hint else ""))


def _closest(word: str, options: set[str]) -> str | None:
    import difflib
    m = difflib.get_close_matches(word, sorted(options), n=1, cutoff=0.75)
    return m[0] if m else None


def _list(obj: Any, where: str, errors: list[str]) -> list:
    if obj is None:
        return []
    if not isinstance(obj, list):
        errors.append(f"{where}: expected a list")
        return []
    return obj


def validate_config(cfg: dict[str, Any]) -> None:
    """Raise ConfigError listing every problem at once."""
    e: list[str] = []
    _keys(cfg, SCHEMA["_top"], "config", e)
    m = cfg.get("mode") or "manual"
    if m not in MODES:
        e.append(f"mode: must be one of {list(MODES)}, got {m!r}")

    labels: set[str] = set()
    for i, k in enumerate(_list(cfg.get("kubernetes"), "kubernetes", e)):
        w = f"kubernetes[{i}]"
        _keys(k, SCHEMA["kubernetes"], w, e)
        if not isinstance(k, dict):
            continue
        c = k.get("cluster")
        if not isinstance(c, str) or not LABEL_RE.match(c):
            e.append(f"{w}.cluster: required; lowercase letters, digits, '.', '-', '_' (no '/' or '@'), got {c!r}")
        elif c in labels:
            e.append(f"{w}.cluster: '{c}' is listed twice")
        else:
            labels.add(c)
        if k.get("gke") is not None:
            _keys(k["gke"], SCHEMA["kubernetes.gke"], f"{w}.gke", e)
        if k.get("live") is not None:
            _keys(k["live"], SCHEMA["kubernetes.live"], f"{w}.live", e)
        if k.get("fixture") and k.get("live"):
            e.append(f"{w}: give either fixture or live, not both")

    for i, g in enumerate(_list(cfg.get("gcp"), "gcp", e)):
        w = f"gcp[{i}]"
        _keys(g, SCHEMA["gcp"], w, e)
        if not isinstance(g, dict):
            continue
        if not isinstance(g.get("scope"), str) or not SCOPE_RE.match(g["scope"]):
            e.append(f"{w}.scope: required; projects/<id>, folders/<number> or organizations/<number>, got {g.get('scope')!r}")
        if g.get("fixture") is not None:
            _keys(g["fixture"], SCHEMA["gcp.fixture"], f"{w}.fixture", e)
        if g.get("live") is not None:
            _keys(g["live"], SCHEMA["gcp.live"], f"{w}.live", e)

    for i, t in enumerate(_list(cfg.get("terraform"), "terraform", e)):
        _keys(t, SCHEMA["terraform"], f"terraform[{i}]", e)
        if isinstance(t, dict) and not (t.get("workspace") and t.get("state")):
            e.append(f"terraform[{i}]: workspace and state are required")

    if cfg.get("linker") is not None:
        _keys(cfg["linker"], SCHEMA["linker"], "linker", e)

    d = cfg.get("discovery")
    if m == "manual" and d is not None:
        e.append("discovery: only used in auto mode; add `mode: auto` or remove the discovery block")
    if m == "auto":
        if not isinstance(d, dict):
            e.append("discovery: required in auto mode, with at least `scopes`")
        else:
            _keys(d, SCHEMA["discovery"], "discovery", e)
            scopes = _list(d.get("scopes"), "discovery.scopes", e)
            if not scopes:
                e.append("discovery.scopes: give at least one GCP scope, e.g. projects/my-project or folders/123")
            for s in scopes:
                if not isinstance(s, str) or not SCOPE_RE.match(s):
                    e.append(f"discovery.scopes: {s!r} is not projects/<id>, folders/<number> or organizations/<number>")
            if len(set(map(str, scopes))) != len(scopes):
                e.append("discovery.scopes: a scope is listed twice")
            for flag in ("clusters", "dns"):
                if d.get(flag) is not None and not isinstance(d[flag], bool):
                    e.append(f"discovery.{flag}: true or false")
            if d.get("services") is not None and d["services"] not in SERVICE_MODES:
                e.append(f"discovery.services: one of {list(SERVICE_MODES)}")
            if d.get("endpoint") is not None and d["endpoint"] not in ENDPOINTS:
                e.append(f"discovery.endpoint: one of {list(ENDPOINTS)}")
            for key in ("include_clusters", "exclude_clusters"):
                for pat in _list(d.get(key), f"discovery.{key}", e):
                    try:
                        re.compile(str(pat))
                    except re.error as exc:
                        e.append(f"discovery.{key}: bad regular expression {pat!r}: {exc}")
            pins = d.get("cluster_labels") or {}
            if not isinstance(pins, dict):
                e.append("discovery.cluster_labels: a mapping of <project>/<location>/<name> to label")
            else:
                for cid, lab in pins.items():
                    if str(cid).count("/") != 2:
                        e.append(f"discovery.cluster_labels: key {cid!r} must be <project>/<location>/<name>")
                    if not isinstance(lab, str) or not LABEL_RE.match(lab):
                        e.append(f"discovery.cluster_labels: label {lab!r} is not a valid cluster label")
                if len(set(pins.values())) != len(pins):
                    e.append("discovery.cluster_labels: two clusters are pinned to the same label")
            if d.get("kube") is not None:
                _keys(d["kube"], SCHEMA["discovery.kube"], "discovery.kube", e)
            if d.get("snapshot") is not None:
                _keys(d["snapshot"], SCHEMA["discovery.snapshot"], "discovery.snapshot", e)
                for scope, fx in ((d["snapshot"] or {}).get("gcp") or {}).items():
                    _keys(fx, SCHEMA["gcp.fixture"], f"discovery.snapshot.gcp[{scope}]", e)
                    if scope not in scopes:
                        e.append(f"discovery.snapshot.gcp: {scope!r} is not one of discovery.scopes")
    placeholders = sorted(set(re.findall(r"CHANGE_ME\w*", yaml.safe_dump({k: v for k, v in cfg.items() if k != "_base"}))))
    if placeholders:
        e.insert(0, f"replace the placeholder(s) {', '.join(placeholders)} with your real values")
    if e:
        raise ConfigError("invalid configuration:\n  - " + "\n  - ".join(e))
