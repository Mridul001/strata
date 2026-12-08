"""Natural keys (URNs) and normalisers.

Every connector MUST build keys through this module. Joins across systems happen
when two sources emit the same key (a "rendezvous" node), so normalisation has to
be identical everywhere. See PRD §7.2 / §7.3.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

# ---------------------------------------------------------------------------
# DNS / IP
# ---------------------------------------------------------------------------

_DNS_LABEL = re.compile(r"^(\*|[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)$")


def norm_dns(name: str | None) -> str | None:
    """Lowercase, strip trailing dot; return None if not a plausible DNS name."""
    if not name or not isinstance(name, str):
        return None
    n = name.strip().lower().rstrip(".")
    if not n or len(n) > 253 or "." not in n:
        return None
    if n.startswith("dualstack."):  # AWS-style alias prefix; harmless to strip
        n = n[len("dualstack."):]
    labels = n.split(".")
    if not all(_DNS_LABEL.match(lbl) for lbl in labels):
        return None
    if all(lbl.isdigit() for lbl in labels):  # looks like an IP
        return None
    return n


def dns_key(name: str) -> str | None:
    n = norm_dns(name)
    return f"dns:{n}" if n else None


def norm_ip(addr: str | None) -> str | None:
    if not addr or not isinstance(addr, str):
        return None
    try:
        return str(ipaddress.ip_address(addr.strip()))
    except ValueError:
        return None


def ip_key(addr: str) -> str | None:
    ip = norm_ip(addr)
    return f"ip:{ip}" if ip else None


# ---------------------------------------------------------------------------
# Code plane: images and repos
# ---------------------------------------------------------------------------


def norm_image(ref: str | None) -> str | None:
    """`registry/path[:tag][@digest]` -> `registry/path` (docker.io defaults applied)."""
    if not ref or not isinstance(ref, str):
        return None
    r = ref.strip()
    if "@" in r:
        r = r.split("@", 1)[0]
    # strip tag: last ':' after the last '/'
    slash = r.rfind("/")
    colon = r.rfind(":")
    if colon > slash:
        r = r[:colon]
    if not r:
        return None
    parts = r.split("/")
    first = parts[0]
    if len(parts) == 1 or not ("." in first or ":" in first or first == "localhost"):
        # docker hub
        if len(parts) == 1:
            parts = ["docker.io", "library", parts[0]]
        else:
            parts = ["docker.io", *parts]
    return "/".join(p.lower() for p in parts)


def image_key(ref: str) -> str | None:
    n = norm_image(ref)
    return f"image:{n}" if n else None


def norm_repo(url: str | None) -> str | None:
    """https/ssh/scp-style git URLs -> host/org/name."""
    if not url or not isinstance(url, str):
        return None
    u = url.strip()
    m = re.match(r"^[\w.-]+@([\w.-]+):(.+)$", u)  # git@github.com:org/repo.git
    if m:
        host, path = m.group(1), m.group(2)
    else:
        if "://" not in u:
            u = "https://" + u
        sp = urlsplit(u)
        host, path = sp.hostname or "", sp.path
    path = path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    if not host or not path:
        return None
    return f"{host.lower()}/{path.lower()}"


def repo_key(url: str) -> str | None:
    n = norm_repo(url)
    return f"repo:{n}" if n else None


# ---------------------------------------------------------------------------
# Catalog
# ---------------------------------------------------------------------------


def norm_name(name: str) -> str:
    return name.strip().lower()


def service_key(name: str) -> str:
    return f"service:{norm_name(name)}"


def team_key(name: str) -> str:
    return f"team:{norm_name(name)}"


# ---------------------------------------------------------------------------
# Kubernetes
# ---------------------------------------------------------------------------

WELL_KNOWN_GROUPS = {
    "core", "apps", "batch", "networking.k8s.io", "discovery.k8s.io", "storage.k8s.io",
    "rbac.authorization.k8s.io", "policy", "autoscaling", "gateway.networking.k8s.io",
    "helm", "strata",
}


def group_of(api_version: str | None) -> str:
    if not api_version or "/" not in api_version:
        return "core"
    return api_version.split("/", 1)[0]


def k8s_cluster_key(cluster: str) -> str:
    return f"k8s:{cluster}"


def k8s_key(cluster: str, group: str, kind: str, namespace: str | None, name: str) -> str:
    return f"k8s:{cluster}/{group or 'core'}/{kind}/{namespace or '_'}/{name}"


def k8s_kind(group: str, kind: str) -> str:
    g = group or "core"
    return f"k8s.{kind}" if g in WELL_KNOWN_GROUPS else f"k8s.{kind}@{g}"


def container_key(cluster: str, namespace: str, pod: str, container: str) -> str:
    return k8s_key(cluster, "core", "Container", namespace, f"{pod}/{container}")


def parse_k8s_key(key: str) -> dict | None:
    if not key.startswith("k8s:"):
        return None
    body = key[4:]
    parts = body.split("/", 4)
    if len(parts) == 1:
        return {"cluster": parts[0], "kind": "Cluster", "group": "core", "namespace": None, "name": parts[0]}
    if len(parts) < 5:
        return None
    cluster, group, kind, ns, name = parts
    return {"cluster": cluster, "group": group, "kind": kind, "namespace": None if ns == "_" else ns, "name": name}


# ---------------------------------------------------------------------------
# GCP
# ---------------------------------------------------------------------------

# CAI full-resource-name hosts that differ from the asset-type service. Unverified
# variants are canonicalised so CAI, Terraform and K8s references all meet.
_GCP_HOST_ALIASES = {"cloudsql.googleapis.com": "sqladmin.googleapis.com"}

_COMPUTE_SELF_LINK = re.compile(r"^https?://(?:www|compute)\.googleapis\.com/compute/(?:v1|beta|alpha)/(.+)$")


def gcp_key(full_name: str) -> str:
    """CAI full resource name (`//svc.googleapis.com/path`) -> `gcp:svc.googleapis.com/path`."""
    n = full_name.strip()
    if n.startswith("gcp:"):
        n = n[4:]
    n = n.lstrip("/")
    host, _, path = n.partition("/")
    host = _GCP_HOST_ALIASES.get(host, host)
    if host == "container.googleapis.com":
        # zonal clusters are sometimes reported as projects/p/zones/z/clusters/c
        path = re.sub(r"^projects/([^/]+)/zones/([^/]+)/clusters/", r"projects/\1/locations/\2/clusters/", path)
    return f"gcp:{host}/{path}"


def gcp_compute_key(self_link_or_path: str | None) -> str | None:
    """Compute selfLink (https://www.googleapis.com/compute/v1/projects/...) or relative path."""
    if not self_link_or_path:
        return None
    s = self_link_or_path.strip()
    m = _COMPUTE_SELF_LINK.match(s)
    path = m.group(1) if m else s.lstrip("/")
    if not path.startswith("projects/"):
        return None
    return f"gcp:compute.googleapis.com/{path}"


def gce_instance_key_from_provider_id(provider_id: str | None) -> str | None:
    """GKE node `spec.providerID` = `gce://<project>/<zone>/<instance>`."""
    if not provider_id or not provider_id.startswith("gce://"):
        return None
    parts = provider_id[len("gce://"):].split("/")
    if len(parts) != 3 or not all(parts):
        return None
    project, zone, name = parts
    return f"gcp:compute.googleapis.com/projects/{project}/zones/{zone}/instances/{name}"


def gcp_sa_key(email: str) -> str:
    return f"gcp:iam/sa/{email.strip().lower()}"


def wi_key(pool: str, namespace: str, ksa: str) -> str:
    """Workload Identity principal: identity sameness across all clusters sharing a pool."""
    return f"gcp:wi/{pool.strip().lower()}/{namespace}/{ksa}"


def gcp_principal_key(kind: str, ident: str) -> str:
    return f"gcp:principal/{kind}/{ident.strip().lower()}"


def gcp_zone_key(zone: str) -> str:
    return f"gcp:zone/{zone.rsplit('/', 1)[-1]}"


_SQL_CONN = re.compile(r"^(?P<project>[a-z][a-z0-9-]{4,28}[a-z0-9]):(?P<region>[a-z]+-[a-z]+\d+):(?P<instance>[a-z][a-z0-9-]{0,97})$")


def parse_sql_connection_name(s: str) -> tuple[str, str, str] | None:
    m = _SQL_CONN.match(s.strip())
    if not m:
        return None
    return m.group("project"), m.group("region"), m.group("instance")


def cloudsql_key(project: str, instance: str) -> str:
    return f"gcp:sqladmin.googleapis.com/projects/{project}/instances/{instance}"


def pubsub_key(path: str) -> str:
    """`projects/p/topics/t` or `projects/p/subscriptions/s`."""
    return f"gcp:pubsub.googleapis.com/{path.strip().strip('/')}"


def bucket_key(bucket: str) -> str:
    return f"gcp:storage.googleapis.com/{bucket.strip().lower()}"


def dns_record_key(project: str, zone: str, name: str, rtype: str) -> str:
    n = norm_dns(name) or name.strip().lower().rstrip(".")
    return f"gcp:dns.googleapis.com/projects/{project}/managedZones/{zone}/rrsets/{n}/{rtype.upper()}"


CLUSTER_LOCAL_DNS_SUFFIX = ".svc.cluster.local"


def is_cluster_local_dns(key: str) -> bool:
    return key.startswith("dns:") and key.endswith(CLUSTER_LOCAL_DNS_SUFFIX)


def cluster_scoped(key: str, cluster: str) -> str:
    """In-cluster DNS names (`svc.ns.svc.cluster.local`) and Service ClusterIPs are unique only within
    one cluster. Scoping them keeps prod-eu's `payments` from merging with prod-us's `payments` when every
    cluster shares one graph. The prefix (dns:/ip:) is kept so kind inference still works."""
    return f"{key}@{cluster}"


def gke_cluster_key(project: str, location: str, name: str) -> str:
    return f"gcp:container.googleapis.com/projects/{project}/locations/{location}/clusters/{name}"


# ---------------------------------------------------------------------------
# Terraform
# ---------------------------------------------------------------------------


def tf_workspace_key(workspace: str) -> str:
    return f"tf:{workspace}"


def tf_key(workspace: str, address: str) -> str:
    return f"tf:{workspace}/{address}"


# ---------------------------------------------------------------------------
# Kind inference (for stub nodes)
# ---------------------------------------------------------------------------

_GCP_COLLECTION_KINDS = {
    ("compute.googleapis.com", "instances"): "gcp.compute.Instance",
    ("compute.googleapis.com", "disks"): "gcp.compute.Disk",
    ("compute.googleapis.com", "networks"): "gcp.compute.Network",
    ("compute.googleapis.com", "subnetworks"): "gcp.compute.Subnetwork",
    ("compute.googleapis.com", "firewalls"): "gcp.compute.Firewall",
    ("compute.googleapis.com", "addresses"): "gcp.compute.Address",
    ("compute.googleapis.com", "forwardingRules"): "gcp.compute.ForwardingRule",
    ("compute.googleapis.com", "targetHttpProxies"): "gcp.compute.TargetHttpProxy",
    ("compute.googleapis.com", "targetHttpsProxies"): "gcp.compute.TargetHttpsProxy",
    ("compute.googleapis.com", "urlMaps"): "gcp.compute.UrlMap",
    ("compute.googleapis.com", "backendServices"): "gcp.compute.BackendService",
    ("compute.googleapis.com", "networkEndpointGroups"): "gcp.compute.NetworkEndpointGroup",
    ("compute.googleapis.com", "instanceGroups"): "gcp.compute.InstanceGroup",
    ("container.googleapis.com", "clusters"): "gcp.container.Cluster",
    ("container.googleapis.com", "nodePools"): "gcp.container.NodePool",
    ("sqladmin.googleapis.com", "instances"): "gcp.sqladmin.Instance",
    ("redis.googleapis.com", "instances"): "gcp.redis.Instance",
    ("pubsub.googleapis.com", "topics"): "gcp.pubsub.Topic",
    ("pubsub.googleapis.com", "subscriptions"): "gcp.pubsub.Subscription",
    ("dns.googleapis.com", "managedZones"): "gcp.dns.ManagedZone",
    ("dns.googleapis.com", "rrsets"): "gcp.dns.ResourceRecordSet",
    ("cloudresourcemanager.googleapis.com", "projects"): "gcp.cloudresourcemanager.Project",
    ("artifactregistry.googleapis.com", "repositories"): "gcp.artifactregistry.Repository",
}


def _singular(word: str) -> str:
    if word.endswith("ies"):
        return word[:-3] + "y"
    if word.endswith("sses"):
        return word[:-2]
    if word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    return word


def kind_of(key: str) -> str:
    """Infer the kind of a node from its key (used for stubs)."""
    if key.startswith("k8s:"):
        p = parse_k8s_key(key)
        if not p:
            return "k8s.Unknown"
        if p["kind"] == "Cluster" and "/" not in key[4:]:
            return "k8s.Cluster"
        return k8s_kind(p["group"], p["kind"])
    prefix_kinds = {
        "dns:": "DnsName", "ip:": "IpAddress", "image:": "ContainerImage", "repo:": "Repo",
        "service:": "Service", "team:": "Team", "gcp:iam/sa/": "gcp.iam.ServiceAccount",
        "gcp:wi/": "gcp.iam.WorkloadIdentity", "gcp:zone/": "gcp.Zone",
        "gcp:principal/": "gcp.iam.Principal",
    }
    for prefix, kind in prefix_kinds.items():
        if key.startswith(prefix):
            if kind == "gcp.iam.WorkloadIdentity" and key.endswith("/*"):
                return "gcp.iam.WorkloadIdentitySet"
            return kind
    if key.startswith("tf:"):
        body = key[3:]
        if "/" not in body:
            return "tf.Workspace"
        addr = body.split("/", 1)[1]
        segs = _tf_address_segments(addr)
        if segs and segs[-1].startswith("module."):
            return "tf.Module"
        if any(s.startswith("data.") for s in segs[-1:]):
            return "tf.DataSource"
        return "tf.Resource"
    if key.startswith("gcp:"):
        host, _, path = key[4:].partition("/")
        segs = path.split("/")
        # collection = second-to-last segment
        if len(segs) >= 2:
            coll = segs[-2]
            if (host, coll) in _GCP_COLLECTION_KINDS:
                return _GCP_COLLECTION_KINDS[(host, coll)]
            svc = host.split(".")[0]
            sing = _singular(coll)
            return f"gcp.{svc}.{sing[:1].upper()}{sing[1:]}"
        if host == "storage.googleapis.com":
            return "gcp.storage.Bucket"
        return f"gcp.{host.split('.')[0]}.Resource"
    return "Unknown"


def _tf_address_segments(addr: str) -> list[str]:
    """Split a Terraform address into module/resource segments, respecting index brackets."""
    segs: list[str] = []
    buf = ""
    depth = 0
    tokens = re.split(r"(\.|\[|\])", addr)
    # rebuild into dotted segments where `module.x[..]` / `type.name[..]` are single segments
    parts: list[str] = []
    for t in tokens:
        if t == "[":
            depth += 1
        elif t == "]":
            depth -= 1
        if t == "." and depth == 0:
            parts.append(buf)
            buf = ""
        else:
            buf += t
    if buf:
        parts.append(buf)
    i = 0
    while i < len(parts):
        if parts[i] in ("module", "data") and i + 1 < len(parts):
            if parts[i] == "data" and i + 2 < len(parts):
                segs.append(f"data.{parts[i + 1]}.{parts[i + 2]}")
                i += 3
                continue
            segs.append(f"{parts[i]}.{parts[i + 1]}")
            i += 2
        elif i + 1 < len(parts):
            segs.append(f"{parts[i]}.{parts[i + 1]}")
            i += 2
        else:
            segs.append(parts[i])
            i += 1
    return segs


def display_name(key: str) -> str:
    """Human-readable name derived from a key (used for stubs)."""
    if key.startswith("k8s:"):
        p = parse_k8s_key(key)
        return p["name"] if p else key
    for prefix in ("dns:", "ip:", "image:", "repo:", "service:", "team:", "gcp:iam/sa/", "gcp:zone/"):
        if key.startswith(prefix):
            return key[len(prefix):]
    if key.startswith("tf:"):
        return key.split("/", 1)[-1]
    return key.rsplit("/", 1)[-1]
