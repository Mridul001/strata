"""Relationship catalogue and kind categories.

`impact` encodes failure propagation for blast-radius analysis:
  forward : if src fails, dst is impacted   (e.g. Ingress -ROUTES_HOST-> dns name)
  reverse : if dst fails, src is impacted   (e.g. Pod -RUNS_ON-> Node)
  none    : no availability coupling        (e.g. Terraform MANAGES, RBAC GRANTS)
`hub` relations point at high fan-in context nodes (namespace, network, zone...) and
are skipped by footprint / path traversals.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rel:
    name: str
    impact: str  # forward | reverse | none
    description: str
    hub: bool = False


_RELS = [
    # structure / context
    Rel("IN_CLUSTER", "reverse", "K8s Namespace or cluster-scoped object -> K8s cluster", hub=True),
    Rel("IN_NAMESPACE", "reverse", "Namespaced K8s object -> Namespace", hub=True),
    Rel("IN_PROJECT", "reverse", "GCP resource -> project", hub=True),
    Rel("IN_NETWORK", "reverse", "Resource -> VPC network", hub=True),
    Rel("IN_SUBNET", "reverse", "Resource -> subnetwork", hub=True),
    Rel("IN_ZONE", "reverse", "Zonal resource or K8s node -> zone", hub=True),
    Rel("CONTAINS", "forward", "DNS zone -> record; Terraform workspace/module -> module/resource"),
    # catalog / code
    Rel("RESPONSIBLE_FOR", "none", "Team -> Service"),
    Rel("RUNS_AS", "reverse", "Service -> top-level workload (linker, with evidence)"),
    Rel("USES", "reverse", "Service -> cloud resource (linker, label evidence)"),
    Rel("DEFINED_IN", "none", "Service / Terraform workspace -> repo"),
    Rel("BUILDS", "none", "Service -> container image repository"),
    Rel("SOURCES_FROM", "none", "Argo CD Application -> repo"),
    Rel("DEPLOYS", "none", "Argo CD Application / Helm release -> K8s object"),
    # kubernetes workload
    Rel("OWNS", "reverse", "K8s ownerReference: owner -> owned (child failure degrades owner)"),
    Rel("RUNS_ON", "reverse", "Pod -> K8s Node"),
    Rel("HAS_CONTAINER", "reverse", "Pod -> Container"),
    Rel("USES_IMAGE", "reverse", "Container -> image"),
    Rel("USES_SA", "reverse", "Pod -> ServiceAccount"),
    Rel("MOUNTS", "reverse", "Pod -> ConfigMap / Secret (volume)"),
    Rel("READS_CONFIG", "reverse", "Pod -> ConfigMap (env / envFrom)"),
    Rel("READS_SECRET", "reverse", "Pod / Ingress -> Secret (env / envFrom / TLS)"),
    Rel("CLAIMS", "reverse", "Pod -> PersistentVolumeClaim"),
    Rel("BOUND_TO", "reverse", "PVC -> PV"),
    Rel("USES_CLASS", "reverse", "PVC / PV -> StorageClass"),
    Rel("BACKED_BY", "reverse", "PV -> GCE persistent disk"),
    Rel("SCALES", "none", "HPA -> workload"),
    Rel("PROTECTS", "none", "PodDisruptionBudget -> Pod"),
    Rel("APPLIES_TO", "none", "NetworkPolicy -> Pod"),
    # kubernetes networking
    Rel("SELECTS", "reverse", "K8s Service -> Pod (selector)"),
    Rel("HAS_ENDPOINTS", "reverse", "K8s Service -> EndpointSlice"),
    Rel("TARGETS", "reverse", "EndpointSlice -> Pod; BackendService -> NEG / instance group"),
    Rel("ROUTES_TO", "reverse", "Ingress/HTTPRoute -> Service; LB chain forwarding rule -> proxy -> url map -> backend"),
    Rel("ROUTES_HOST", "forward", "Ingress / HTTPRoute / Gateway / UrlMap -> served DNS name"),
    Rel("ATTACHES_TO", "reverse", "HTTPRoute -> Gateway"),
    Rel("EXPOSED_VIA", "forward", "K8s Service / Ingress / Gateway -> external IP or hostname"),
    Rel("REALIZED_BY", "forward", "GKE Ingress -> the GCLB components the controller created"),
    Rel("USES_NEG", "forward", "K8s Service -> GCE network endpoint group (container-native LB)"),
    Rel("HAS_IP", "forward", "Pod / Node / Service / VM / forwarding rule / Cloud SQL -> IP"),
    Rel("HAS_DNS", "forward", "K8s Service / Cloud SQL / Memorystore -> DNS name"),
    Rel("SERVED_AT", "forward", "K8s cluster / GKE cluster -> API endpoint IP or name"),
    Rel("POINTS_TO", "reverse", "DNS record -> IP or DNS name it resolves to"),
    Rel("DEFINES", "forward", "DNS record -> DNS name"),
    # config-derived dependencies
    Rel("CONNECTS_TO", "reverse", "Container -> dependency found in env / args (DNS, IP, Cloud SQL, topic, bucket)"),
    Rel("CONFIG_REFERS_TO", "reverse", "ConfigMap -> dependency found in its data"),
    # identity & access
    Rel("BINDS", "none", "RoleBinding / ClusterRoleBinding -> subject"),
    Rel("GRANTS", "none", "RoleBinding / ClusterRoleBinding -> Role / ClusterRole"),
    Rel("ANNOTATED_GSA", "none", "KSA -> GSA named in iam.gke.io/gcp-service-account (intent only)"),
    Rel("HAS_IDENTITY", "reverse", "KSA -> Workload Identity principal"),
    Rel("MEMBER_OF", "none", "Workload Identity principal -> principal set"),
    Rel("CAN_IMPERSONATE", "reverse", "Principal -> GSA it may act as (workloadIdentityUser, tokenCreator)"),
    Rel("HAS_ROLE", "none", "Principal -> resource, props.roles = granted IAM roles"),
    Rel("RUNS_AS_SA", "reverse", "GCE instance / GKE node pool -> GSA"),
    # gcp topology
    Rel("IS_INSTANCE", "reverse", "K8s Node -> GCE instance"),
    Rel("HOSTS", "forward", "GKE cluster -> K8s cluster"),
    Rel("USES_DISK", "reverse", "GCE instance -> disk"),
    Rel("SUBSCRIBES", "reverse", "Pub/Sub subscription -> topic"),
    # terraform
    Rel("MANAGES", "none", "Terraform resource -> cloud resource"),
    Rel("REFERENCES", "none", "Terraform data source -> cloud resource"),
    Rel("DEPENDS_ON", "none", "Terraform resource -> Terraform resource"),
]

RELS: dict[str, Rel] = {r.name: r for r in _RELS}
HUB_RELS = frozenset(r.name for r in _RELS if r.hub)


def is_valid_rel(name: str) -> bool:
    return name in RELS


# --- categories --------------------------------------------------------------

_EXACT = {
    "Service": "catalog", "Team": "catalog",
    "Repo": "code", "ContainerImage": "code",
    "DnsName": "network", "IpAddress": "network",
    "k8s.Cluster": "runtime", "k8s.Node": "runtime", "k8s.Namespace": "runtime",
    "k8s.Pod": "runtime", "k8s.Container": "runtime", "k8s.Deployment": "runtime",
    "k8s.StatefulSet": "runtime", "k8s.DaemonSet": "runtime", "k8s.ReplicaSet": "runtime",
    "k8s.Job": "runtime", "k8s.CronJob": "runtime", "k8s.HorizontalPodAutoscaler": "runtime",
    "k8s.PodDisruptionBudget": "runtime",
    "k8s.Service": "network", "k8s.Ingress": "network", "k8s.EndpointSlice": "network",
    "k8s.NetworkPolicy": "network", "k8s.Gateway": "network", "k8s.HTTPRoute": "network",
    "k8s.GRPCRoute": "network", "k8s.IngressClass": "network", "k8s.GatewayClass": "network",
    "k8s.ConfigMap": "config", "k8s.Secret": "config",
    "k8s.PersistentVolumeClaim": "data", "k8s.PersistentVolume": "data", "k8s.StorageClass": "data",
    "k8s.ServiceAccount": "identity", "k8s.Role": "identity", "k8s.ClusterRole": "identity",
    "k8s.RoleBinding": "identity", "k8s.ClusterRoleBinding": "identity",
    "k8s.User": "identity", "k8s.Group": "identity",
    "k8s.HelmRelease": "delivery", "k8s.Application@argoproj.io": "delivery",
    "gcp.Zone": "cloud",
    "gcp.sqladmin.Instance": "data", "gcp.redis.Instance": "data", "gcp.pubsub.Topic": "data",
    "gcp.pubsub.Subscription": "data", "gcp.storage.Bucket": "data", "gcp.compute.Disk": "data",
    "gcp.compute.Instance": "runtime", "gcp.container.Cluster": "runtime", "gcp.container.NodePool": "runtime",
}


def category(kind: str) -> str:
    if kind in _EXACT:
        return _EXACT[kind]
    if kind.startswith("tf."):
        return "iac"
    if kind.startswith("gcp.iam."):
        return "identity"
    if kind.startswith(("gcp.compute.", "gcp.dns.")):
        return "network"
    if kind.startswith("gcp."):
        return "cloud"
    if kind.startswith("k8s."):
        return "k8s-custom" if "@" in kind else "runtime"
    return "other"


WORKLOAD_KINDS = frozenset({
    "k8s.Deployment", "k8s.StatefulSet", "k8s.DaemonSet", "k8s.CronJob", "k8s.Job", "k8s.ReplicaSet",
    "k8s.Pod", "k8s.Rollout@argoproj.io",
})

# GCP kinds that should normally belong to some service (for unlinked reports)
OWNABLE_GCP_KINDS = frozenset({
    "gcp.compute.Instance", "gcp.sqladmin.Instance", "gcp.redis.Instance", "gcp.pubsub.Topic",
    "gcp.pubsub.Subscription", "gcp.storage.Bucket", "gcp.compute.ForwardingRule",
})
