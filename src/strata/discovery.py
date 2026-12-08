"""Auto mode: find the GKE clusters and Cloud DNS zones inside GCP scopes, and connect to clusters
without a kubeconfig.

Discovery is a cheap, separate Cloud Asset Inventory listing restricted to two asset types, so it does not
depend on what the GCP mapper chooses to store (the mapper drops the cluster CA certificate, on purpose).

Connecting to a discovered cluster uses the same three things `gcloud container clusters get-credentials`
puts in a kubeconfig: the control-plane address and CA certificate (both in the CAI asset) and a Google
access token from Application Default Credentials / Workload Identity. No exec plugin is needed.
"""

from __future__ import annotations

import base64
import logging
import os
import re
import tempfile
from dataclasses import dataclass, field
from typing import Any, Callable

from .config import LABEL_RE

log = logging.getLogger("strata.discovery")

CLUSTER_TYPE = "container.googleapis.com/Cluster"
ZONE_TYPE = "dns.googleapis.com/ManagedZone"
DISCOVERY_TYPES = [CLUSTER_TYPE, ZONE_TYPE]

# clusters in these states have no usable control plane; anything else (RUNNING, RECONCILING during an
# upgrade, DEGRADED, ERROR, unspecified) is attempted and a failure is recorded on its owner
SKIP_STATUSES = {"PROVISIONING", "STOPPING"}

_CLUSTER_NAME = re.compile(r"^//container\.googleapis\.com/projects/([^/]+)/(?:locations|zones)/([^/]+)/clusters/([^/]+)$")
_ZONE_NAME = re.compile(r"^//dns\.googleapis\.com/projects/([^/]+)/managedZones/[^/]+$")
GKE_SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]


@dataclass
class ClusterSpec:
    project: str
    location: str
    name: str
    status: str
    endpoints: dict[str, str]  # public / private / dns -> host
    ca_b64: str | None
    workload_pool: str | None
    label: str = ""

    @property
    def id(self) -> str:
        return f"{self.project}/{self.location}/{self.name}"


@dataclass
class DiscoveryResult:
    scope: str
    ok: bool
    error: str | None = None
    clusters: list[ClusterSpec] = field(default_factory=list)   # usable, labelled
    present: set[str] = field(default_factory=set)              # every cluster id seen, usable or not
    skipped: dict[str, str] = field(default_factory=dict)       # cluster id -> reason
    dns_projects: list[str] = field(default_factory=list)
    issues: list[tuple[str, str, str, str]] = field(default_factory=list)  # kind, subject, message, severity

    def summary(self) -> dict[str, Any]:
        return {"scope": self.scope, "ok": self.ok, "error": self.error,
                "clusters": {c.label: c.id for c in self.clusters}, "skipped": self.skipped,
                "dns_projects": self.dns_projects}


def _endpoints(d: dict[str, Any]) -> dict[str, str]:
    pcc = d.get("privateClusterConfig") or {}
    cpe = d.get("controlPlaneEndpointsConfig") or {}
    ip = cpe.get("ipEndpointsConfig") or {}
    out: dict[str, str] = {}
    public = ip.get("publicEndpoint") or pcc.get("publicEndpoint")
    if not public and not pcc.get("enablePrivateEndpoint") and d.get("endpoint"):
        public = d["endpoint"]
    private = ip.get("privateEndpoint") or pcc.get("privateEndpoint")
    if not private and pcc.get("enablePrivateEndpoint") and d.get("endpoint"):
        private = d["endpoint"]
    dns = (cpe.get("dnsEndpointConfig") or {}).get("endpoint")
    for k, v in (("public", public), ("private", private), ("dns", dns)):
        if v:
            out[k] = str(v)
    return out


def parse_assets(assets: list[dict[str, Any]], scope: str, d: dict[str, Any],
                 taken_labels: set[str] | None = None, manual_ids: set[str] | None = None) -> DiscoveryResult:
    """Pure function: CAI assets -> labelled cluster specs, DNS projects and issues."""
    res = DiscoveryResult(scope, True)
    endpoint = d.get("endpoint") or "public"
    include = [re.compile(p) for p in d.get("include_clusters") or []]
    exclude = [re.compile(p) for p in d.get("exclude_clusters") or []]
    pins: dict[str, str] = dict(d.get("cluster_labels") or {})
    taken = set(taken_labels or ())
    manual_ids = set(manual_ids or ())

    dns_projects: set[str] = set()
    specs: list[ClusterSpec] = []
    for a in assets:
        name = a.get("name") or ""
        t = a.get("assetType")
        if t == ZONE_TYPE:
            m = _ZONE_NAME.match(name)
            if m:
                dns_projects.add(m.group(1))
            continue
        if t != CLUSTER_TYPE:
            continue
        m = _CLUSTER_NAME.match(name)
        if not m:
            res.issues.append(("discovery-unparsed", name[:200] or "?", "cluster asset name not understood", "low"))
            continue
        data = (a.get("resource") or {}).get("data") or {}
        spec = ClusterSpec(project=m.group(1), location=m.group(2), name=m.group(3),
                           status=str(data.get("status") or "STATUS_UNSPECIFIED"),
                           endpoints=_endpoints(data),
                           ca_b64=(data.get("masterAuth") or {}).get("clusterCaCertificate"),
                           workload_pool=(data.get("workloadIdentityConfig") or {}).get("workloadPool"))
        res.present.add(spec.id)
        if spec.id in manual_ids:
            res.skipped[spec.id] = "listed in kubernetes: (manual entry wins)"
            continue
        if include and not any(p.search(spec.id) for p in include):
            res.skipped[spec.id] = "not matched by include_clusters"
            continue
        if any(p.search(spec.id) for p in exclude):
            res.skipped[spec.id] = "matched by exclude_clusters"
            continue
        if spec.status in SKIP_STATUSES:
            res.skipped[spec.id] = f"status {spec.status}"
            continue
        if endpoint not in spec.endpoints:
            res.skipped[spec.id] = f"no {endpoint} control-plane endpoint (has: {sorted(spec.endpoints) or 'none'})"
            res.issues.append(("cluster-unreachable", spec.id,
                               f"cluster has no {endpoint} endpoint; set discovery.endpoint to one of "
                               f"{sorted(spec.endpoints) or '[]'} or list it manually", "medium"))
            continue
        specs.append(spec)

    # labels: pinned, else the plain cluster name (so auto and manual share owners); a collision qualifies
    # every colliding cluster and asks the owner to pin, because a silent rename would orphan facts
    by_name: dict[str, list[ClusterSpec]] = {}
    for s in specs:
        if s.id in pins:
            s.label = pins[s.id]
        else:
            by_name.setdefault(s.name, []).append(s)
    pinned = {s.label for s in specs if s.label}
    for nm, group in by_name.items():
        if len(group) == 1 and nm not in taken and nm not in pinned and LABEL_RE.match(nm):
            group[0].label = nm
            continue
        for s in group:
            s.label = f"{s.project}.{s.location}.{s.name}"
            res.issues.append(("cluster-label-collision", s.id,
                               f"cluster name '{nm}' is not unique; labelled '{s.label}'. Pin a short label in "
                               f"discovery.cluster_labels so it never changes", "high"))
    for s in specs:
        if s.label in taken:
            res.skipped[s.id] = f"label '{s.label}' is already used by a manual cluster entry"
            res.issues.append(("cluster-label-collision", s.id, res.skipped[s.id], "high"))
            continue
        taken.add(s.label)
        res.clusters.append(s)
    res.dns_projects = sorted(dns_projects)
    return res


# ------------------------------------------------------------------ connecting without a kubeconfig

class _TokenSource:
    def __init__(self, credentials: Any = None):
        self.credentials = credentials

    def token(self) -> str:
        from google.auth.transport.requests import Request

        if self.credentials is None:
            import google.auth
            self.credentials, _ = google.auth.default(scopes=GKE_SCOPES)
        if not getattr(self.credentials, "valid", False) or not getattr(self.credentials, "token", None):
            self.credentials.refresh(Request())
        return str(self.credentials.token)


class GkeClient:
    """A kubernetes ApiClient for one discovered cluster; use as a context manager (removes the CA file)."""

    def __init__(self, spec: ClusterSpec, endpoint: str = "public", credentials: Any = None):
        self.spec = spec
        self.endpoint = endpoint
        self.tokens = _TokenSource(credentials)
        self._ca_path: str | None = None
        self.api: Any = None

    def __enter__(self) -> Any:
        from kubernetes import client

        host = self.spec.endpoints[self.endpoint]
        c = client.Configuration()
        c.host = host if host.startswith("https://") else f"https://{host}"
        if self.endpoint != "dns" and self.spec.ca_b64:
            # the DNS endpoint presents a publicly trusted certificate; IP endpoints use the cluster CA
            fd, self._ca_path = tempfile.mkstemp(prefix="strata-ca-", suffix=".crt")
            with os.fdopen(fd, "wb") as f:
                f.write(base64.b64decode(self.spec.ca_b64))
            c.ssl_ca_cert = self._ca_path
        c.verify_ssl = True
        tok = self.tokens.token()
        c.api_key = {"authorization": tok, "BearerToken": tok}
        c.api_key_prefix = {"authorization": "Bearer", "BearerToken": "Bearer"}

        def refresh(conf: Any) -> None:  # tokens last ~1 h; a big cluster can take longer than that
            t = self.tokens.token()
            conf.api_key = {"authorization": t, "BearerToken": t}

        c.refresh_api_key_hook = refresh
        self.api = client.ApiClient(c)
        return self.api

    def __exit__(self, *exc: Any) -> None:
        try:
            if self.api is not None:
                self.api.close()
        finally:
            if self._ca_path and os.path.exists(self._ca_path):
                os.remove(self._ca_path)


# ------------------------------------------------------------------ running discovery

def list_discovery_assets(scope: str, *, api_endpoint: str | None = None, credentials: Any = None) -> list[dict[str, Any]]:
    from google.cloud import asset_v1

    from .connectors.gcp.source import LiveGcpSource

    src = LiveGcpSource(scope=scope, asset_types=DISCOVERY_TYPES, api_endpoint=api_endpoint, credentials=credentials)
    return src._list(src._asset_client(), asset_v1.ContentType.RESOURCE)


def discover(scope: str, d: dict[str, Any], *, lister: Callable[[str], list[dict[str, Any]]],
             taken_labels: set[str], manual_ids: set[str]) -> DiscoveryResult:
    try:
        assets = lister(scope)
    except Exception as exc:  # discovery failing must never retire or wipe anything
        msg = f"{type(exc).__name__}: {exc}"[:500]
        log.warning("discovery failed for %s: %s", scope, msg)
        return DiscoveryResult(scope, False, msg)
    if not d.get("clusters", True):
        assets = [a for a in assets if a.get("assetType") != CLUSTER_TYPE]
    res = parse_assets(assets, scope, d, taken_labels, manual_ids)
    if not d.get("dns", True):
        res.dns_projects = []
    return res
