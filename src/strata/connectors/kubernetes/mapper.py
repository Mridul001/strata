"""Kubernetes objects -> facts.

Design notes
  * Every kind (built-in or CRD) gets a node, namespace/cluster edges, ownerReference edges
    and Helm / Argo CD provenance. Kind-specific handlers add the semantic edges.
  * Relationship derivation reads the *raw* object (annotations, env, args, ConfigMap data);
    only allowlisted fields are *stored* (redact.pick). Secret objects arrive metadata-only
    from the live source and their `data` is never read here either.
  * GKE specifics: providerID -> GCE instance, NEG status -> network endpoint groups, GKE
    Ingress annotations -> GCLB components, Workload Identity (annotation + identity pool),
    cloud-sql-proxy args -> Cloud SQL instance.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterable

from ... import urn
from ...model import Batch
from ...redact import extract_refs, pick, pick_annotations, scrub

DEFAULT_ANNOTATION_ALLOWLIST = [
    "iam.gke.io/gcp-service-account",
    "meta.helm.sh/release-name",
    "meta.helm.sh/release-namespace",
    "argocd.argoproj.io/tracking-id",
]

DEFAULT_REFERENCE_DOMAINS = [".svc.cluster.local", ".internal"]

CLUSTER_SCOPED_KINDS = {
    "Namespace", "Node", "PersistentVolume", "StorageClass", "ClusterRole", "ClusterRoleBinding",
    "CustomResourceDefinition", "IngressClass", "GatewayClass", "PriorityClass", "APIService",
    "MutatingWebhookConfiguration", "ValidatingWebhookConfiguration", "CSIDriver", "CSINode",
    "VolumeAttachment", "RuntimeClass",
}

# Never ingested: high churn, secret-adjacent or not topology.
SKIP_KINDS = {"Event", "Lease", "Endpoints", "ComponentStatus", "TokenReview", "SubjectAccessReview",
              "SelfSubjectAccessReview", "LocalSubjectAccessReview", "SelfSubjectRulesReview", "Binding",
              "ControllerRevision"}

_COMMON = {
    "uid": "metadata.uid",
    "labels": "metadata.labels",
    "created": "metadata.creationTimestamp",
}

_KIND_PROPS: dict[str, dict[str, str]] = {
    "Pod": {"phase": "status.phase", "node": "spec.nodeName", "serviceAccount": "spec.serviceAccountName",
            "podIP": "status.podIP", "qosClass": "status.qosClass", "startTime": "status.startTime",
            "hostNetwork": "spec.hostNetwork", "priorityClass": "spec.priorityClassName"},
    "Deployment": {"replicas": "spec.replicas", "readyReplicas": "status.readyReplicas",
                   "availableReplicas": "status.availableReplicas", "strategy": "spec.strategy.type",
                   "selector": "spec.selector.matchLabels"},
    "StatefulSet": {"replicas": "spec.replicas", "readyReplicas": "status.readyReplicas",
                    "serviceName": "spec.serviceName", "selector": "spec.selector.matchLabels"},
    "DaemonSet": {"desired": "status.desiredNumberScheduled", "ready": "status.numberReady",
                  "selector": "spec.selector.matchLabels"},
    "ReplicaSet": {"replicas": "spec.replicas", "readyReplicas": "status.readyReplicas"},
    "Job": {"completions": "spec.completions", "succeeded": "status.succeeded", "failed": "status.failed"},
    "CronJob": {"schedule": "spec.schedule", "suspend": "spec.suspend", "lastSchedule": "status.lastScheduleTime"},
    "Service": {"type": "spec.type", "clusterIP": "spec.clusterIP", "ports": "spec.ports",
                "selector": "spec.selector", "externalName": "spec.externalName"},
    "Ingress": {"ingressClassName": "spec.ingressClassName", "hosts": "spec.rules[].host"},
    "Node": {"providerID": "spec.providerID", "kubeletVersion": "status.nodeInfo.kubeletVersion",
             "osImage": "status.nodeInfo.osImage", "containerRuntime": "status.nodeInfo.containerRuntimeVersion",
             "capacity": "status.capacity", "allocatable": "status.allocatable",
             "unschedulable": "spec.unschedulable", "taints": "spec.taints"},
    "PersistentVolumeClaim": {"storageClass": "spec.storageClassName", "volumeName": "spec.volumeName",
                              "accessModes": "spec.accessModes", "request": "spec.resources.requests.storage",
                              "phase": "status.phase"},
    "PersistentVolume": {"storageClass": "spec.storageClassName", "capacity": "spec.capacity.storage",
                         "csiDriver": "spec.csi.driver", "volumeHandle": "spec.csi.volumeHandle",
                         "reclaimPolicy": "spec.persistentVolumeReclaimPolicy", "phase": "status.phase"},
    "StorageClass": {"provisioner": "provisioner", "reclaimPolicy": "reclaimPolicy",
                     "volumeBindingMode": "volumeBindingMode"},
    "HorizontalPodAutoscaler": {"minReplicas": "spec.minReplicas", "maxReplicas": "spec.maxReplicas",
                                "currentReplicas": "status.currentReplicas", "target": "spec.scaleTargetRef"},
    "PodDisruptionBudget": {"minAvailable": "spec.minAvailable", "maxUnavailable": "spec.maxUnavailable"},
    "NetworkPolicy": {"policyTypes": "spec.policyTypes", "podSelector": "spec.podSelector"},
    "Role": {"rules": "rules"},
    "ClusterRole": {"rules": "rules"},
    "RoleBinding": {"roleRef": "roleRef", "subjects": "subjects"},
    "ClusterRoleBinding": {"roleRef": "roleRef", "subjects": "subjects"},
    "ServiceAccount": {"automountToken": "automountServiceAccountToken"},
    "Secret": {"type": "type"},
    "Gateway": {"gatewayClassName": "spec.gatewayClassName", "listeners": "spec.listeners"},
    "HTTPRoute": {"hostnames": "spec.hostnames"},
    "GRPCRoute": {"hostnames": "spec.hostnames"},
    "Application": {"repoURL": "spec.source.repoURL", "path": "spec.source.path",
                    "targetRevision": "spec.source.targetRevision", "destination": "spec.destination",
                    "syncStatus": "status.sync.status", "health": "status.health.status"},
}

_CONTAINER_PROPS = {"image": "image", "ports": "ports", "resources": "resources"}

_WORKLOAD_TEMPLATE = {
    "Deployment": "spec.template", "StatefulSet": "spec.template", "DaemonSet": "spec.template",
    "ReplicaSet": "spec.template", "Job": "spec.template", "CronJob": "spec.jobTemplate.spec.template",
}

_GKE_INGRESS_ANNOTATIONS = {
    "ingress.kubernetes.io/forwarding-rule": "forwardingRules",
    "ingress.kubernetes.io/https-forwarding-rule": "forwardingRules",
    "ingress.kubernetes.io/target-proxy": "targetHttpProxies",
    "ingress.kubernetes.io/https-target-proxy": "targetHttpsProxies",
    "ingress.kubernetes.io/url-map": "urlMaps",
}


@dataclass
class KubeOptions:
    cluster: str
    gke_project: str | None = None
    gke_location: str | None = None
    gke_name: str | None = None
    workload_pool: str | None = None
    reference_domains: list[str] = field(default_factory=lambda: list(DEFAULT_REFERENCE_DOMAINS))
    annotation_allowlist: list[str] = field(default_factory=lambda: list(DEFAULT_ANNOTATION_ALLOWLIST))
    argocd_namespace: str = "argocd"
    exclude_kinds: list[str] = field(default_factory=list)

    @property
    def owner(self) -> str:
        return f"k8s:{self.cluster}"

    @property
    def gke_key(self) -> str | None:
        if self.gke_project and self.gke_location:
            return urn.gke_cluster_key(self.gke_project, self.gke_location, self.gke_name or self.cluster)
        return None


def label_selector_matches(selector: dict[str, Any] | None, labels: dict[str, str] | None,
                           *, plain: bool = False) -> bool:
    """`plain`: Service-style map selector. Otherwise LabelSelector (matchLabels/matchExpressions).
    An empty LabelSelector matches everything; an empty plain selector matches nothing."""
    labels = labels or {}
    if plain:
        if not selector:
            return False
        return all(labels.get(k) == v for k, v in selector.items())
    if selector is None:
        return False
    for k, v in (selector.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    for expr in selector.get("matchExpressions") or []:
        key, op, values = expr.get("key"), expr.get("operator"), expr.get("values") or []
        if op == "In" and labels.get(key) not in values:
            return False
        if op == "NotIn" and key in labels and labels[key] in values:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
    return True


class KubeMapper:
    def __init__(self, opts: KubeOptions):
        self.o = opts
        self.c = opts.cluster

    # ---------------------------------------------------------------- helpers

    def key(self, obj_or_group: Any, kind: str | None = None, ns: str | None = None, name: str | None = None) -> str:
        if isinstance(obj_or_group, dict):
            obj = obj_or_group
            md = obj.get("metadata") or {}
            g = urn.group_of(obj.get("apiVersion"))
            k = obj.get("kind")
            namespace = None if k in CLUSTER_SCOPED_KINDS else md.get("namespace")
            return urn.k8s_key(self.c, g, k, namespace, md.get("name"))
        namespace = None if kind in CLUSTER_SCOPED_KINDS else ns
        return urn.k8s_key(self.c, obj_or_group or "core", kind, namespace, name)

    def _local(self, key: str) -> str:
        """Scope cluster-local rendezvous keys (in-cluster DNS names, Service ClusterIPs) to this cluster."""
        if urn.is_cluster_local_dns(key) or key in self.cluster_ips:
            return urn.cluster_scoped(key, self.c)
        return key

    def _refs_edges(self, b: Batch, src: str, value: str, rel: str, via: str, ns: str | None = None) -> None:
        for ref in extract_refs(value, domains=self.o.reference_domains, namespaces=self.namespaces,
                                local_namespace=ns):
            key = self._local(ref.key)
            b.node(key)
            b.edge(src, rel, key, {"via": [via]})

    # ---------------------------------------------------------------- main

    def map(self, objects: Iterable[dict[str, Any]], *, server: str | None = None,
            coverage: dict[str, Any] | None = None) -> Batch:
        b = Batch(owner=self.o.owner, meta={"coverage": coverage or {}, "cluster": self.c})
        objs = [o for o in objects if isinstance(o, dict) and o.get("kind") and (o.get("metadata") or {}).get("name")]
        objs = [o for o in objs if o["kind"] not in SKIP_KINDS and o["kind"] not in self.o.exclude_kinds]
        self.namespaces = {o["metadata"]["name"] for o in objs if o["kind"] == "Namespace"}
        self.pods_by_ns: dict[str, list[dict]] = {}
        self.cluster_ips: set[str] = set()
        for o in objs:
            if o["kind"] == "Pod":
                self.pods_by_ns.setdefault(o["metadata"].get("namespace", ""), []).append(o)
            elif o["kind"] == "Service":
                spec = o.get("spec") or {}
                for ip in spec.get("clusterIPs") or [spec.get("clusterIP")]:
                    ik = urn.ip_key(ip) if ip and ip != "None" else None
                    if ik:
                        self.cluster_ips.add(ik)

        ck = urn.k8s_cluster_key(self.c)
        cprops: dict[str, Any] = {}
        if server:
            cprops["server"] = server
        if self.o.gke_key:
            cprops["gke"] = self.o.gke_key
        b.node(ck, "k8s.Cluster", self.c, cprops)
        if server:
            host = server.split("://", 1)[-1].split("/", 1)[0].rsplit(":", 1)[0].strip("[]")
            target = urn.ip_key(host) or urn.dns_key(host)
            if target:
                b.node(target)
                b.edge(ck, "SERVED_AT", target)
        if self.o.gke_key:
            b.node(self.o.gke_key)
            b.edge(self.o.gke_key, "HOSTS", ck)

        for o in objs:
            self._generic(b, o, ck)
            handler = getattr(self, f"_h_{o['kind']}", None)
            if handler:
                handler(b, o)
        return b

    def _generic(self, b: Batch, o: dict, ck: str) -> None:
        md = o.get("metadata") or {}
        kind = o["kind"]
        group = urn.group_of(o.get("apiVersion"))
        k = self.key(o)
        props = pick(o, _COMMON)
        props["apiVersion"] = o.get("apiVersion")
        if md.get("namespace") and kind not in CLUSTER_SCOPED_KINDS:
            props["namespace"] = md["namespace"]
        ann = pick_annotations(md.get("annotations"), self.o.annotation_allowlist)
        if ann:
            props["annotations"] = ann
        props.update(pick(o, _KIND_PROPS.get(kind, {})))
        if "@" in urn.k8s_kind(group, kind) or kind not in _KIND_PROPS:
            conds = (o.get("status") or {}).get("conditions")
            if isinstance(conds, list):
                props["conditions"] = [scrub({c: x.get(c) for c in ("type", "status", "reason") if c in x})
                                       for x in conds if isinstance(x, dict)]
        if kind in _WORKLOAD_TEMPLATE:
            from ...redact import get_path
            tmpl = get_path(o, _WORKLOAD_TEMPLATE[kind]) or {}
            spec = tmpl.get("spec") or {}
            imgs = sorted({urn.norm_image(c.get("image")) for c in (spec.get("containers") or []) + (spec.get("initContainers") or [])
                           if urn.norm_image(c.get("image"))})
            if imgs:
                props["images"] = imgs
            tl = (tmpl.get("metadata") or {}).get("labels")
            if tl:
                props["templateLabels"] = scrub(tl)
        b.node(k, urn.k8s_kind(group, kind), md["name"], props)

        if kind == "Namespace" or kind in CLUSTER_SCOPED_KINDS or not md.get("namespace"):
            b.edge(k, "IN_CLUSTER", ck)
        else:
            nsk = urn.k8s_key(self.c, "core", "Namespace", None, md["namespace"])
            b.edge(k, "IN_NAMESPACE", nsk)

        for ref in md.get("ownerReferences") or []:
            okind, oname = ref.get("kind"), ref.get("name")
            if not okind or not oname:
                continue
            ok = self.key(urn.group_of(ref.get("apiVersion")), okind, md.get("namespace"), oname)
            b.edge(ok, "OWNS", k, {"controller": bool(ref.get("controller"))})

        labels = md.get("labels") or {}
        annotations = md.get("annotations") or {}
        if labels.get("app.kubernetes.io/managed-by") == "Helm" and annotations.get("meta.helm.sh/release-name"):
            rel_ns = annotations.get("meta.helm.sh/release-namespace") or md.get("namespace") or "default"
            hk = urn.k8s_key(self.c, "helm", "HelmRelease", rel_ns, annotations["meta.helm.sh/release-name"])
            hprops = {"namespace": rel_ns}
            if labels.get("helm.sh/chart"):
                hprops["chart"] = labels["helm.sh/chart"]
            b.node(hk, "k8s.HelmRelease", annotations["meta.helm.sh/release-name"], hprops)
            b.edge(hk, "DEPLOYS", k)
        app = None
        tid = annotations.get("argocd.argoproj.io/tracking-id")
        if tid and ":" in tid:
            app = tid.split(":", 1)[0]
        elif labels.get("argocd.argoproj.io/instance"):
            app = labels["argocd.argoproj.io/instance"]
        if app:
            app_ns = self.o.argocd_namespace
            if "_" in app:  # apps-in-any-namespace form: <namespace>_<app>
                app_ns, app = app.split("_", 1)
            b.edge(urn.k8s_key(self.c, "argoproj.io", "Application", app_ns, app), "DEPLOYS", k)

    # ---------------------------------------------------------------- workloads

    def _h_Pod(self, b: Batch, o: dict) -> None:
        md, spec, status = o["metadata"], o.get("spec") or {}, o.get("status") or {}
        ns, name = md.get("namespace"), md["name"]
        pk = self.key(o)
        if spec.get("nodeName"):
            b.edge(pk, "RUNS_ON", self.key("core", "Node", None, spec["nodeName"]))
        b.edge(pk, "USES_SA", self.key("core", "ServiceAccount", ns, spec.get("serviceAccountName") or "default"))
        if not spec.get("hostNetwork"):
            ips = [x.get("ip") for x in status.get("podIPs") or []] or [status.get("podIP")]
            for ip in ips:
                ik = urn.ip_key(ip) if ip else None
                if ik:
                    b.node(ik)
                    b.edge(pk, "HAS_IP", ik)
        for v in spec.get("volumes") or []:
            if (v.get("configMap") or {}).get("name"):
                b.edge(pk, "MOUNTS", self.key("core", "ConfigMap", ns, v["configMap"]["name"]))
            if (v.get("secret") or {}).get("secretName"):
                b.edge(pk, "MOUNTS", self.key("core", "Secret", ns, v["secret"]["secretName"]))
            if (v.get("persistentVolumeClaim") or {}).get("claimName"):
                b.edge(pk, "CLAIMS", self.key("core", "PersistentVolumeClaim", ns, v["persistentVolumeClaim"]["claimName"]))
            for src in (v.get("projected") or {}).get("sources") or []:
                if (src.get("configMap") or {}).get("name"):
                    b.edge(pk, "MOUNTS", self.key("core", "ConfigMap", ns, src["configMap"]["name"]))
                if (src.get("secret") or {}).get("name"):
                    b.edge(pk, "MOUNTS", self.key("core", "Secret", ns, src["secret"]["name"]))
        statuses = {s.get("name"): s for s in (status.get("containerStatuses") or []) + (status.get("initContainerStatuses") or [])}
        for group, init in (("containers", False), ("initContainers", True), ("ephemeralContainers", False)):
            for c in spec.get(group) or []:
                self._container(b, pk, ns, name, c, statuses.get(c.get("name")) or {}, init, group == "ephemeralContainers")

    def _container(self, b: Batch, pk: str, ns: str, pod: str, c: dict, st: dict, init: bool, ephemeral: bool) -> None:
        cname = c.get("name") or "unnamed"
        ck = urn.container_key(self.c, ns, pod, cname)
        props = pick(c, _CONTAINER_PROPS)
        props.update({"init": init, "ephemeral": ephemeral, "pod": pod, "namespace": ns})
        if st:
            props.update(pick(st, {"ready": "ready", "restartCount": "restartCount", "imageID": "imageID"}))
            state = st.get("state") or {}
            if state:
                s_name = next(iter(state))
                props["state"] = s_name
                reason = (state.get(s_name) or {}).get("reason")
                if reason:
                    props["stateReason"] = scrub(reason)
        b.node(ck, "k8s.Container", f"{pod}/{cname}", props)
        b.edge(pk, "HAS_CONTAINER", ck)
        ik = urn.image_key(c.get("image") or "")
        if ik:
            img = c.get("image", "")
            tag = img.split("@", 1)[0].rsplit(":", 1)[-1] if ":" in img.split("@", 1)[0].rsplit("/", 1)[-1] else None
            b.node(ik)
            b.edge(ck, "USES_IMAGE", ik, {"tag": tag} if tag else {})
        for env in c.get("env") or []:
            ename = env.get("name") or "?"
            if isinstance(env.get("value"), str):
                # value is read in-process for references only; never stored
                self._refs_edges(b, ck, env["value"], "CONNECTS_TO", f"env:{ename}", ns)
            vf = env.get("valueFrom") or {}
            if (vf.get("configMapKeyRef") or {}).get("name"):
                b.edge(pk, "READS_CONFIG", self.key("core", "ConfigMap", ns, vf["configMapKeyRef"]["name"]),
                       {"keys": [vf["configMapKeyRef"].get("key")]})
            if (vf.get("secretKeyRef") or {}).get("name"):
                b.edge(pk, "READS_SECRET", self.key("core", "Secret", ns, vf["secretKeyRef"]["name"]),
                       {"keys": [vf["secretKeyRef"].get("key")]})
        for ef in c.get("envFrom") or []:
            if (ef.get("configMapRef") or {}).get("name"):
                b.edge(pk, "READS_CONFIG", self.key("core", "ConfigMap", ns, ef["configMapRef"]["name"]))
            if (ef.get("secretRef") or {}).get("name"):
                b.edge(pk, "READS_SECRET", self.key("core", "Secret", ns, ef["secretRef"]["name"]))
        argv = [str(x) for x in (c.get("command") or []) + (c.get("args") or [])]
        if argv:
            via = "cloud-sql-proxy" if "cloud-sql" in (c.get("image") or "") or "cloudsql" in (c.get("image") or "") else "args"
            self._refs_edges(b, ck, " ".join(argv), "CONNECTS_TO", via, ns)

    # ---------------------------------------------------------------- networking

    def _h_Service(self, b: Batch, o: dict) -> None:
        md, spec = o["metadata"], o.get("spec") or {}
        ns, sk = md.get("namespace"), self.key(o)
        sel = spec.get("selector")
        if sel:
            for p in self.pods_by_ns.get(ns, []):
                if label_selector_matches(sel, p["metadata"].get("labels"), plain=True):
                    b.edge(sk, "SELECTS", self.key(p))
        for ip in (spec.get("clusterIPs") or [spec.get("clusterIP")]):
            ik = urn.ip_key(ip) if ip and ip != "None" else None
            if ik:
                ik = self._local(ik)
                b.node(ik)
                b.edge(sk, "HAS_IP", ik, {"virtual": True})
        dk = self._local(urn.dns_key(f"{md['name']}.{ns}.svc.cluster.local"))
        b.node(dk)
        b.edge(sk, "HAS_DNS", dk)
        if spec.get("externalName"):
            ek = urn.dns_key(spec["externalName"])
            ek = self._local(ek) if ek else ek
            if ek:
                b.node(ek)
                b.edge(sk, "POINTS_TO", ek)
        self._lb_status(b, sk, o)
        neg = (md.get("annotations") or {}).get("cloud.google.com/neg-status")
        if neg and self.o.gke_project:
            try:
                data = json.loads(neg)
                for port, neg_name in (data.get("network_endpoint_groups") or {}).items():
                    for zone in data.get("zones") or []:
                        nk = f"gcp:compute.googleapis.com/projects/{self.o.gke_project}/zones/{zone}/networkEndpointGroups/{neg_name}"
                        b.node(nk)
                        b.edge(sk, "USES_NEG", nk, {"ports": [str(port)]})
            except (ValueError, AttributeError):
                b.issue("bad-annotation", sk, "unparseable cloud.google.com/neg-status", "info")

    def _lb_status(self, b: Batch, src: str, o: dict) -> None:
        for ing in ((o.get("status") or {}).get("loadBalancer") or {}).get("ingress") or []:
            for target in (urn.ip_key(ing.get("ip") or ""), urn.dns_key(ing.get("hostname") or "")):
                if target:
                    b.node(target)
                    b.edge(src, "EXPOSED_VIA", target)

    def _h_EndpointSlice(self, b: Batch, o: dict) -> None:
        md = o["metadata"]
        ns, ek = md.get("namespace"), self.key(o)
        svc = (md.get("labels") or {}).get("kubernetes.io/service-name")
        if svc:
            b.edge(self.key("core", "Service", ns, svc), "HAS_ENDPOINTS", ek)
        for ep in o.get("endpoints") or []:
            ref = ep.get("targetRef") or {}
            if ref.get("kind") == "Pod" and ref.get("name"):
                b.edge(ek, "TARGETS", self.key("core", "Pod", ref.get("namespace") or ns, ref["name"]),
                       {"addresses": ep.get("addresses") or [],
                        "ready": (ep.get("conditions") or {}).get("ready")})

    def _h_Ingress(self, b: Batch, o: dict) -> None:
        md, spec = o["metadata"], o.get("spec") or {}
        ns, ik = md.get("namespace"), self.key(o)

        def backend(bk: dict, host: str | None, path: str | None) -> None:
            svc = (bk or {}).get("service") or {}
            if svc.get("name"):
                port = (svc.get("port") or {}).get("number") or (svc.get("port") or {}).get("name")
                props = {"routes": [{"host": host, "path": path, "port": port}]}
                b.edge(ik, "ROUTES_TO", self.key("core", "Service", ns, svc["name"]), props)

        if spec.get("defaultBackend"):
            backend(spec["defaultBackend"], None, None)
        for rule in spec.get("rules") or []:
            host = rule.get("host")
            if host:
                dk = urn.dns_key(host)
                if dk:
                    b.node(dk)
                    b.edge(ik, "ROUTES_HOST", dk)
            for p in (rule.get("http") or {}).get("paths") or []:
                backend(p.get("backend"), host, p.get("path"))
        for tls in spec.get("tls") or []:
            if tls.get("secretName"):
                b.edge(ik, "READS_SECRET", self.key("core", "Secret", ns, tls["secretName"]), {"keys": ["tls"]})
        self._lb_status(b, ik, o)
        ann = md.get("annotations") or {}
        if self.o.gke_project:
            internal = (spec.get("ingressClassName") or ann.get("kubernetes.io/ingress.class")) == "gce-internal"
            region = (self.o.gke_location or "").rsplit("-", 1)[0] if self.o.gke_location and self.o.gke_location.count("-") == 2 else self.o.gke_location
            scope = f"regions/{region}" if internal and region else "global"
            for a, coll in _GKE_INGRESS_ANNOTATIONS.items():
                if ann.get(a):
                    gk = f"gcp:compute.googleapis.com/projects/{self.o.gke_project}/{scope}/{coll}/{ann[a]}"
                    b.node(gk)
                    b.edge(ik, "REALIZED_BY", gk, {"annotation": a})
            if ann.get("ingress.kubernetes.io/backends"):
                try:
                    for be in json.loads(ann["ingress.kubernetes.io/backends"]):
                        gk = f"gcp:compute.googleapis.com/projects/{self.o.gke_project}/{scope}/backendServices/{be}"
                        b.node(gk)
                        b.edge(ik, "REALIZED_BY", gk, {"annotation": "ingress.kubernetes.io/backends"})
                except (ValueError, TypeError):
                    b.issue("bad-annotation", ik, "unparseable ingress.kubernetes.io/backends", "info")

    def _h_Gateway(self, b: Batch, o: dict) -> None:
        gk = self.key(o)
        for lst in (o.get("spec") or {}).get("listeners") or []:
            dk = urn.dns_key(lst.get("hostname") or "")
            if dk:
                b.node(dk)
                b.edge(gk, "ROUTES_HOST", dk)
        for addr in (o.get("status") or {}).get("addresses") or []:
            t = urn.ip_key(addr.get("value") or "") or urn.dns_key(addr.get("value") or "")
            if t:
                b.node(t)
                b.edge(gk, "EXPOSED_VIA", t)

    def _route(self, b: Batch, o: dict) -> None:
        md, spec = o["metadata"], o.get("spec") or {}
        ns, rk = md.get("namespace"), self.key(o)
        for pr in spec.get("parentRefs") or []:
            if (pr.get("kind") or "Gateway") == "Gateway":
                b.edge(rk, "ATTACHES_TO", self.key("gateway.networking.k8s.io", "Gateway", pr.get("namespace") or ns, pr["name"]))
        for h in spec.get("hostnames") or []:
            dk = urn.dns_key(h)
            if dk:
                b.node(dk)
                b.edge(rk, "ROUTES_HOST", dk)
        for rule in spec.get("rules") or []:
            for br in rule.get("backendRefs") or []:
                if (br.get("kind") or "Service") == "Service" and br.get("name"):
                    b.edge(rk, "ROUTES_TO", self.key("core", "Service", br.get("namespace") or ns, br["name"]),
                           {"routes": [{"port": br.get("port")}]})

    _h_HTTPRoute = _route
    _h_GRPCRoute = _route
    _h_TLSRoute = _route
    _h_TCPRoute = _route

    def _selector_edges(self, b: Batch, src: str, ns: str, selector: dict | None, rel: str) -> None:
        for p in self.pods_by_ns.get(ns, []):
            if label_selector_matches(selector, p["metadata"].get("labels")):
                b.edge(src, rel, self.key(p))

    def _h_NetworkPolicy(self, b: Batch, o: dict) -> None:
        self._selector_edges(b, self.key(o), o["metadata"].get("namespace"), (o.get("spec") or {}).get("podSelector") or {}, "APPLIES_TO")

    def _h_PodDisruptionBudget(self, b: Batch, o: dict) -> None:
        sel = (o.get("spec") or {}).get("selector")
        if sel is not None:
            self._selector_edges(b, self.key(o), o["metadata"].get("namespace"), sel, "PROTECTS")

    def _h_HorizontalPodAutoscaler(self, b: Batch, o: dict) -> None:
        ref = (o.get("spec") or {}).get("scaleTargetRef") or {}
        if ref.get("kind") and ref.get("name"):
            b.edge(self.key(o), "SCALES", self.key(urn.group_of(ref.get("apiVersion")), ref["kind"], o["metadata"].get("namespace"), ref["name"]))

    # ---------------------------------------------------------------- storage

    def _h_PersistentVolumeClaim(self, b: Batch, o: dict) -> None:
        spec, k = o.get("spec") or {}, self.key(o)
        if spec.get("volumeName"):
            b.edge(k, "BOUND_TO", self.key("core", "PersistentVolume", None, spec["volumeName"]))
        if spec.get("storageClassName"):
            b.edge(k, "USES_CLASS", self.key("storage.k8s.io", "StorageClass", None, spec["storageClassName"]))

    def _h_PersistentVolume(self, b: Batch, o: dict) -> None:
        spec, k = o.get("spec") or {}, self.key(o)
        if spec.get("storageClassName"):
            b.edge(k, "USES_CLASS", self.key("storage.k8s.io", "StorageClass", None, spec["storageClassName"]))
        csi = spec.get("csi") or {}
        disk_key = None
        if csi.get("driver") == "pd.csi.storage.gke.io" and str(csi.get("volumeHandle", "")).startswith("projects/"):
            disk_key = f"gcp:compute.googleapis.com/{csi['volumeHandle']}"
        elif (spec.get("gcePersistentDisk") or {}).get("pdName") and self.o.gke_project:
            zone = ((o["metadata"].get("labels") or {}).get("topology.kubernetes.io/zone")
                    or (o["metadata"].get("labels") or {}).get("failure-domain.beta.kubernetes.io/zone"))
            if zone:
                disk_key = f"gcp:compute.googleapis.com/projects/{self.o.gke_project}/zones/{zone}/disks/{spec['gcePersistentDisk']['pdName']}"
        if disk_key:
            b.node(disk_key)
            b.edge(k, "BACKED_BY", disk_key)

    # ---------------------------------------------------------------- nodes & identity

    def _h_Node(self, b: Batch, o: dict) -> None:
        k, spec, md = self.key(o), o.get("spec") or {}, o["metadata"]
        inst = urn.gce_instance_key_from_provider_id(spec.get("providerID"))
        if inst:
            b.node(inst)
            b.edge(k, "IS_INSTANCE", inst)
        for a in (o.get("status") or {}).get("addresses") or []:
            if a.get("type") in ("InternalIP", "ExternalIP"):
                ik = urn.ip_key(a.get("address") or "")
                if ik:
                    b.node(ik)
                    b.edge(k, "HAS_IP", ik, {"type": a["type"]})
        zone = (md.get("labels") or {}).get("topology.kubernetes.io/zone")
        if zone:
            zk = urn.gcp_zone_key(zone)
            b.node(zk)
            b.edge(k, "IN_ZONE", zk)

    def _h_ServiceAccount(self, b: Batch, o: dict) -> None:
        md, k = o["metadata"], self.key(o)
        gsa = (md.get("annotations") or {}).get("iam.gke.io/gcp-service-account")
        if gsa:
            gk = urn.gcp_sa_key(gsa)
            b.node(gk)
            b.edge(k, "ANNOTATED_GSA", gk)
        if self.o.workload_pool:
            wk = urn.wi_key(self.o.workload_pool, md.get("namespace"), md["name"])
            b.node(wk, "gcp.iam.WorkloadIdentity", f"{md.get('namespace')}/{md['name']}",
                   {"pool": self.o.workload_pool, "namespace": md.get("namespace"), "ksa": md["name"]})
            b.edge(k, "HAS_IDENTITY", wk)

    def _binding(self, b: Batch, o: dict) -> None:
        md, k = o["metadata"], self.key(o)
        ref = o.get("roleRef") or {}
        if ref.get("kind") and ref.get("name"):
            b.edge(k, "GRANTS", self.key("rbac.authorization.k8s.io", ref["kind"], md.get("namespace"), ref["name"]))
        for s in o.get("subjects") or []:
            if s.get("kind") == "ServiceAccount":
                b.edge(k, "BINDS", self.key("core", "ServiceAccount", s.get("namespace") or md.get("namespace"), s["name"]))
            elif s.get("kind") in ("User", "Group") and s.get("name"):
                sk = urn.k8s_key(self.c, "rbac.authorization.k8s.io", s["kind"], None, s["name"])
                b.node(sk, f"k8s.{s['kind']}", s["name"])
                b.edge(k, "BINDS", sk)

    _h_RoleBinding = _binding
    _h_ClusterRoleBinding = _binding

    # ---------------------------------------------------------------- config & delivery

    def _h_ConfigMap(self, b: Batch, o: dict) -> None:
        k = self.key(o)
        data = o.get("data") or {}
        if data:
            b.node(k, props={"keys": sorted(data)})
        for dk, value in data.items():
            if isinstance(value, str):
                self._refs_edges(b, k, value, "CONFIG_REFERS_TO", f"key:{dk}", o["metadata"].get("namespace"))

    def _h_Application(self, b: Batch, o: dict) -> None:
        if urn.group_of(o.get("apiVersion")) != "argoproj.io":
            return
        k, spec = self.key(o), o.get("spec") or {}
        sources = ([spec["source"]] if spec.get("source") else []) + (spec.get("sources") or [])
        for s in sources:
            rk = urn.repo_key(s.get("repoURL") or "")
            if rk:
                b.node(rk)
                b.edge(k, "SOURCES_FROM", rk, {"paths": [s.get("path") or s.get("chart") or ""]})
