"""GCP inventory -> facts.

Generic: every CAI asset type becomes a node (`gcp.<service>.<Type>`) with labels/location/state,
an IN_PROJECT edge, and its IAM policy bindings as HAS_ROLE edges.
Specific handlers add topology for compute, GCLB, GKE, Cloud SQL, Memorystore, Pub/Sub, IAM and DNS.

Identity rendezvous (PRD §7.3):
  * GSAs are keyed by email so KSA annotations, node pools, VM SAs and IAM members meet.
  * `serviceAccount:<pool>[ns/ksa]` and `principal://.../subject/ns/<ns>/sa/<ksa>` become the
    Workload Identity principal `gcp:wi/<pool>/<ns>/<ksa>` that the K8s connector also emits.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from ... import urn
from ...model import Batch
from ...redact import pick, scrub

_COMMON = {"labels": "labels", "location": "location", "zone": "zone", "region": "region",
           "status": "status", "state": "state", "createTime": "creationTimestamp"}

_TYPE_PROPS: dict[str, dict[str, str]] = {
    "compute.googleapis.com/Instance": {"machineType": "machineType", "id": "id", "canIpForward": "canIpForward"},
    "compute.googleapis.com/Disk": {"sizeGb": "sizeGb", "type": "type"},
    "compute.googleapis.com/Firewall": {"direction": "direction", "sourceRanges": "sourceRanges",
                                        "targetTags": "targetTags", "targetServiceAccounts": "targetServiceAccounts",
                                        "allowed": "allowed", "denied": "denied", "priority": "priority"},
    "compute.googleapis.com/ForwardingRule": {"IPAddress": "IPAddress", "portRange": "portRange",
                                              "loadBalancingScheme": "loadBalancingScheme"},
    "compute.googleapis.com/GlobalForwardingRule": {"IPAddress": "IPAddress", "portRange": "portRange",
                                                    "loadBalancingScheme": "loadBalancingScheme"},
    "compute.googleapis.com/BackendService": {"protocol": "protocol", "loadBalancingScheme": "loadBalancingScheme"},
    "container.googleapis.com/Cluster": {"endpoint": "endpoint", "currentMasterVersion": "currentMasterVersion",
                                         "workloadPool": "workloadIdentityConfig.workloadPool",
                                         "autopilot": "autopilot.enabled", "releaseChannel": "releaseChannel.channel",
                                         "privateCluster": "privateClusterConfig.enablePrivateNodes"},
    "sqladmin.googleapis.com/Instance": {"databaseVersion": "databaseVersion", "connectionName": "connectionName",
                                         "tier": "settings.tier", "availabilityType": "settings.availabilityType",
                                         "backupEnabled": "settings.backupConfiguration.enabled"},
    "redis.googleapis.com/Instance": {"tier": "tier", "memorySizeGb": "memorySizeGb", "redisVersion": "redisVersion",
                                      "host": "host", "port": "port"},
    "pubsub.googleapis.com/Topic": {"retention": "messageRetentionDuration"},
    "pubsub.googleapis.com/Subscription": {"ackDeadlineSeconds": "ackDeadlineSeconds"},
    "storage.googleapis.com/Bucket": {"storageClass": "storageClass", "versioning": "versioning.enabled",
                                      "uniformAccess": "iamConfiguration.uniformBucketLevelAccess.enabled",
                                      "publicAccessPrevention": "iamConfiguration.publicAccessPrevention"},
    "iam.googleapis.com/ServiceAccount": {"email": "email", "displayName": "displayName", "disabled": "disabled",
                                          "uniqueId": "uniqueId"},
    "dns.googleapis.com/ManagedZone": {"dnsName": "dnsName", "visibility": "visibility"},
    "cloudresourcemanager.googleapis.com/Project": {"projectId": "projectId", "projectNumber": "projectNumber",
                                                    "lifecycleState": "lifecycleState"},
}

_WI_MEMBER = re.compile(r"^serviceAccount:(?P<pool>[a-z0-9.-]+\.svc\.id\.goog)\[(?P<ns>[^/\]]+)/(?P<ksa>[^\]]+)\]$")
_WI_PRINCIPAL = re.compile(
    r"^principal://iam\.googleapis\.com/projects/[^/]+/locations/global/workloadIdentityPools/(?P<pool>[^/]+)"
    r"/subject/ns/(?P<ns>[^/]+)/sa/(?P<ksa>[^/]+)$")
_WI_PRINCIPAL_SET = re.compile(
    r"^principalSet://iam\.googleapis\.com/projects/[^/]+/locations/global/workloadIdentityPools/(?P<pool>[^/]+)"
    r"/namespace/(?P<ns>[^/]+)$")
_IMPERSONATION_ROLES = {"roles/iam.workloadIdentityUser", "roles/iam.serviceAccountTokenCreator",
                        "roles/iam.serviceAccountUser"}
_PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}


def kind_for_asset_type(asset_type: str) -> str:
    svc, _, typ = asset_type.partition("/")
    return f"gcp.{svc.split('.')[0]}.{typ}"


def _last(url: str | None) -> str | None:
    return url.rstrip("/").rsplit("/", 1)[-1] if url else None


@dataclass
class GcpOptions:
    scope: str  # e.g. projects/acme-prod or organizations/123
    owner_suffix: str | None = None

    @property
    def owner(self) -> str:
        return f"gcp:{self.owner_suffix or self.scope}"


class GcpMapper:
    def __init__(self, opts: GcpOptions):
        self.o = opts

    def map(self, assets: list[dict[str, Any]], dns_records: list[dict[str, Any]] | None = None,
            coverage: dict[str, str] | None = None) -> Batch:
        b = Batch(owner=self.o.owner, meta={"coverage": coverage or {}, "scope": self.o.scope})
        # SA asset name -> email, so IAM policies attached to SAs resolve to the email key
        self.sa_names: dict[str, str] = {}
        for a in assets:
            if a.get("assetType") == "iam.googleapis.com/ServiceAccount":
                email = ((a.get("resource") or {}).get("data") or {}).get("email")
                if email:
                    self.sa_names[urn.gcp_key(a["name"])] = urn.gcp_sa_key(email)
        for a in assets:
            if not a.get("name") or not a.get("assetType"):
                continue
            key = self.asset_key(a)
            data = (a.get("resource") or {}).get("data") or {}
            if data or a.get("resource"):
                self._node(b, a, key, data)
                handler = getattr(self, "_h_" + a["assetType"].replace(".googleapis.com/", "_").replace(".", "_"), None)
                if handler:
                    handler(b, key, data)
            if a.get("iamPolicy"):
                self._iam(b, key, a["iamPolicy"])
        for r in dns_records or []:
            self._record(b, r)
        return b

    def asset_key(self, a: dict[str, Any]) -> str:
        k = urn.gcp_key(a["name"])
        if a.get("assetType") == "iam.googleapis.com/ServiceAccount":
            email = ((a.get("resource") or {}).get("data") or {}).get("email")
            if email:
                return urn.gcp_sa_key(email)
        return self.sa_names.get(k, k)

    def _node(self, b: Batch, a: dict, key: str, data: dict) -> None:
        props = pick(data, _COMMON)
        for f in ("zone", "region"):
            if f in props and isinstance(props[f], str):
                props[f] = _last(props[f])
        props.update(pick(data, _TYPE_PROPS.get(a["assetType"], {})))
        props["assetType"] = a["assetType"]
        props["caiName"] = a["name"]
        loc = (a.get("resource") or {}).get("location")
        if loc and "location" not in props:
            props["location"] = loc
        name = data.get("name") or data.get("email") or _last(a["name"])
        if a["assetType"] == "cloudresourcemanager.googleapis.com/Project":
            name = data.get("projectId") or name
        b.node(key, kind_for_asset_type(a["assetType"]), str(name).rsplit("/", 1)[-1], props)
        parent = (a.get("resource") or {}).get("parent")
        if parent and "cloudresourcemanager.googleapis.com/projects/" in parent:
            b.edge(key, "IN_PROJECT", urn.gcp_key(parent))
        zone = data.get("zone")
        if isinstance(zone, str) and zone:
            b.edge(key, "IN_ZONE", b.node(urn.gcp_zone_key(zone)))

    # -- compute -----------------------------------------------------------------

    def _net(self, b: Batch, key: str, network: str | None, subnet: str | None) -> None:
        nk, sk = urn.gcp_compute_key(network), urn.gcp_compute_key(subnet)
        if nk:
            b.edge(key, "IN_NETWORK", b.node(nk))
        if sk:
            b.edge(key, "IN_SUBNET", b.node(sk))

    def _ip(self, b: Batch, key: str, addr: str | None, **props: Any) -> None:
        ik = urn.ip_key(addr or "")
        if ik:
            b.edge(key, "HAS_IP", b.node(ik), props or None)

    def _h_compute_Instance(self, b: Batch, key: str, d: dict) -> None:
        for nic in d.get("networkInterfaces") or []:
            self._net(b, key, nic.get("network"), nic.get("subnetwork"))
            self._ip(b, key, nic.get("networkIP"), type="internal")
            for ac in nic.get("accessConfigs") or []:
                self._ip(b, key, ac.get("natIP"), type="external")
        for sa in d.get("serviceAccounts") or []:
            if sa.get("email"):
                b.edge(key, "RUNS_AS_SA", b.node(urn.gcp_sa_key(sa["email"])), {"scopes": sa.get("scopes") or []})
        for disk in d.get("disks") or []:
            dk = urn.gcp_compute_key(disk.get("source"))
            if dk:
                b.edge(key, "USES_DISK", b.node(dk), {"boot": bool(disk.get("boot"))})

    def _h_compute_Disk(self, b: Batch, key: str, d: dict) -> None:
        for user in d.get("users") or []:
            ik = urn.gcp_compute_key(user)
            if ik:
                b.edge(b.node(ik), "USES_DISK", key)

    def _h_compute_Subnetwork(self, b: Batch, key: str, d: dict) -> None:
        self._net(b, key, d.get("network"), None)

    def _h_compute_Firewall(self, b: Batch, key: str, d: dict) -> None:
        self._net(b, key, d.get("network"), None)

    def _h_compute_Address(self, b: Batch, key: str, d: dict) -> None:
        self._ip(b, key, d.get("address"))

    _h_compute_GlobalAddress = _h_compute_Address

    def _h_compute_ForwardingRule(self, b: Batch, key: str, d: dict) -> None:
        self._ip(b, key, d.get("IPAddress"))
        for f in ("target", "backendService"):
            tk = urn.gcp_compute_key(d.get(f))
            if tk:
                b.edge(key, "ROUTES_TO", b.node(tk))
        self._net(b, key, d.get("network"), d.get("subnetwork"))

    _h_compute_GlobalForwardingRule = _h_compute_ForwardingRule

    def _h_compute_TargetHttpProxy(self, b: Batch, key: str, d: dict) -> None:
        uk = urn.gcp_compute_key(d.get("urlMap"))
        if uk:
            b.edge(key, "ROUTES_TO", b.node(uk))
        for f in ("service",):
            sk = urn.gcp_compute_key(d.get(f))
            if sk:
                b.edge(key, "ROUTES_TO", b.node(sk))

    _h_compute_TargetHttpsProxy = _h_compute_TargetHttpProxy
    _h_compute_TargetTcpProxy = _h_compute_TargetHttpProxy
    _h_compute_TargetSslProxy = _h_compute_TargetHttpProxy
    _h_compute_TargetGrpcProxy = _h_compute_TargetHttpProxy

    def _h_compute_UrlMap(self, b: Batch, key: str, d: dict) -> None:
        services: dict[str, set[str]] = {}

        def add(link: str | None, host: str | None = None) -> None:
            sk = urn.gcp_compute_key(link)
            if sk:
                services.setdefault(sk, set())
                if host:
                    services[sk].add(host)

        add(d.get("defaultService"))
        matchers = {pm.get("name"): pm for pm in d.get("pathMatchers") or []}
        for hr in d.get("hostRules") or []:
            pm = matchers.get(hr.get("pathMatcher")) or {}
            for host in hr.get("hosts") or []:
                dk = urn.dns_key(host)
                if dk:
                    b.edge(key, "ROUTES_HOST", b.node(dk))
                add(pm.get("defaultService"), host)
                for pr in pm.get("pathRules") or []:
                    add(pr.get("service"), host)
        for sk, hosts in services.items():
            b.edge(key, "ROUTES_TO", b.node(sk), {"hosts": sorted(hosts)} if hosts else None)

    _h_compute_RegionUrlMap = _h_compute_UrlMap

    def _h_compute_BackendService(self, b: Batch, key: str, d: dict) -> None:
        for be in d.get("backends") or []:
            gk = urn.gcp_compute_key(be.get("group"))
            if gk:
                b.edge(key, "TARGETS", b.node(gk))

    _h_compute_RegionBackendService = _h_compute_BackendService

    def _h_compute_NetworkEndpointGroup(self, b: Batch, key: str, d: dict) -> None:
        self._net(b, key, d.get("network"), d.get("subnetwork"))

    # -- GKE / data services ------------------------------------------------------

    def _h_container_Cluster(self, b: Batch, key: str, d: dict) -> None:
        self._net(b, key, urn_net(d.get("network"), d), urn_subnet(d.get("subnetwork"), d))
        ep = d.get("endpoint")
        if ep:
            t = urn.ip_key(ep) or urn.dns_key(ep)
            if t:
                b.edge(key, "SERVED_AT", b.node(t))
        for np in d.get("nodePools") or []:
            sa = ((np.get("config") or {}).get("serviceAccount"))
            if sa and sa != "default":
                b.edge(key, "RUNS_AS_SA", b.node(urn.gcp_sa_key(sa)), {"nodePools": [np.get("name")]})

    def _h_sqladmin_Instance(self, b: Batch, key: str, d: dict) -> None:
        for ip in d.get("ipAddresses") or []:
            self._ip(b, key, ip.get("ipAddress"), type=ip.get("type"))
        if d.get("dnsName"):
            dk = urn.dns_key(d["dnsName"])
            if dk:
                b.edge(key, "HAS_DNS", b.node(dk))
        pn = ((d.get("settings") or {}).get("ipConfiguration") or {}).get("privateNetwork")
        nk = urn.gcp_compute_key(pn)
        if nk:
            b.edge(key, "IN_NETWORK", b.node(nk))

    def _h_redis_Instance(self, b: Batch, key: str, d: dict) -> None:
        self._ip(b, key, d.get("host"))
        nk = urn.gcp_compute_key(d.get("authorizedNetwork"))
        if nk:
            b.edge(key, "IN_NETWORK", b.node(nk))

    def _h_pubsub_Subscription(self, b: Batch, key: str, d: dict) -> None:
        if d.get("topic"):
            b.edge(key, "SUBSCRIBES", b.node(urn.pubsub_key(d["topic"])))
        push = (d.get("pushConfig") or {}).get("pushEndpoint")
        if push:
            host = push.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
            dk = urn.dns_key(host)
            if dk:
                b.edge(key, "CONNECTS_TO", b.node(dk), {"via": ["push-endpoint"]})

    # -- IAM -------------------------------------------------------------------------

    def principal_key(self, member: str) -> tuple[str | None, bool]:
        """Return (key, is_workload_identity)."""
        m = _WI_MEMBER.match(member)
        if m:
            return urn.wi_key(m["pool"], m["ns"], m["ksa"]), True
        m = _WI_PRINCIPAL.match(member)
        if m:
            return urn.wi_key(m["pool"], m["ns"], m["ksa"]), True
        m = _WI_PRINCIPAL_SET.match(member)
        if m:
            return f"gcp:wi/{m['pool'].lower()}/{m['ns']}/*", True
        if member in _PUBLIC_MEMBERS:
            return urn.gcp_principal_key("public", member), False
        if ":" in member:
            typ, ident = member.split(":", 1)
            if typ == "serviceAccount":
                return urn.gcp_sa_key(ident), False
            if typ in ("user", "group", "domain"):
                return urn.gcp_principal_key(typ, ident), False
            if typ.startswith("deleted"):
                return None, False
        if member.startswith(("principal://", "principalSet://")):
            return urn.gcp_principal_key("federated", member), False
        return None, False

    def _iam(self, b: Batch, resource_key: str, policy: dict) -> None:
        roles_by_member: dict[str, set[str]] = {}
        for binding in policy.get("bindings") or []:
            role = binding.get("role")
            for member in binding.get("members") or []:
                roles_by_member.setdefault(member, set()).add(role)
                if member in _PUBLIC_MEMBERS:
                    b.issue("public-access", resource_key, f"{role} granted to {member}", "high")
        is_sa = resource_key.startswith("gcp:iam/sa/")
        for member, roles in roles_by_member.items():
            pk, is_wi = self.principal_key(member)
            if not pk:
                continue
            if is_wi and pk.endswith("/*"):
                pool, ns = pk[len("gcp:wi/"):-2].rsplit("/", 1)
                b.node(pk, "gcp.iam.WorkloadIdentitySet", f"{ns}/*", {"pool": pool, "namespace": ns})
            else:
                b.node(pk)
            if is_sa and roles & _IMPERSONATION_ROLES:
                b.node(resource_key)
                b.edge(pk, "CAN_IMPERSONATE", resource_key, {"roles": sorted(roles & _IMPERSONATION_ROLES)})
            other = roles - _IMPERSONATION_ROLES if is_sa else roles
            if other:
                b.node(resource_key)
                b.edge(pk, "HAS_ROLE", resource_key, {"roles": sorted(other)})

    # -- DNS ---------------------------------------------------------------------------

    def _record(self, b: Batch, r: dict) -> None:
        if not (r.get("project") and r.get("zone") and r.get("name") and r.get("type")):
            return
        rk = urn.dns_record_key(r["project"], r["zone"], r["name"], r["type"])
        zk = f"gcp:dns.googleapis.com/projects/{r['project']}/managedZones/{r['zone']}"
        b.node(rk, "gcp.dns.ResourceRecordSet", f"{urn.norm_dns(r['name']) or r['name']} {r['type']}",
               {"type": r["type"], "ttl": r.get("ttl"), "rrdatas": scrub(r.get("rrdatas") or [])})
        b.node(zk)
        b.edge(zk, "CONTAINS", rk)
        dk = urn.dns_key(r["name"])
        if dk:
            b.edge(rk, "DEFINES", b.node(dk))
        for data in r.get("rrdatas") or []:
            if r["type"] in ("A", "AAAA"):
                t = urn.ip_key(data)
            elif r["type"] in ("CNAME", "ALIAS"):
                t = urn.dns_key(data)
            else:
                t = None
            if t:
                b.edge(rk, "POINTS_TO", b.node(t))


def urn_net(network: str | None, d: dict) -> str | None:
    """GKE reports network/subnetwork as bare names; expand with the cluster's project."""
    if not network:
        return None
    if "/" in network:
        return network
    proj = _cluster_project(d)
    return f"projects/{proj}/global/networks/{network}" if proj else None


def urn_subnet(subnet: str | None, d: dict) -> str | None:
    if not subnet:
        return None
    if "/" in subnet:
        return subnet
    proj = _cluster_project(d)
    loc = d.get("location") or ""
    region = loc if loc.count("-") == 1 else loc.rsplit("-", 1)[0]
    return f"projects/{proj}/regions/{region}/subnetworks/{subnet}" if proj and region else None


def _cluster_project(d: dict) -> str | None:
    sl = d.get("selfLink") or ""
    m = re.search(r"/projects/([^/]+)/", sl)
    return m.group(1) if m else None
