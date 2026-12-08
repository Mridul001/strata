"""Connector mapping: the edges each source contributes, and the cross-source joins they enable."""

from strata import urn
from strata.connectors.catalog import map_catalog
from strata.connectors.gcp.mapper import GcpMapper, GcpOptions
from strata.connectors.kubernetes.mapper import KubeMapper, KubeOptions, label_selector_matches
from strata.connectors.terraform import TerraformOptions, map_state, safe_attributes

C = "prod-eu"
K = lambda g, kind, ns, name: urn.k8s_key(C, g, kind, ns, name)  # noqa: E731
POD = K("core", "Pod", "checkout", "checkout-api-6d5f7c-abcde")
CTR = urn.container_key(C, "checkout", "checkout-api-6d5f7c-abcde", "checkout-api")
PROXY = urn.container_key(C, "checkout", "checkout-api-6d5f7c-abcde", "cloud-sql-proxy")
SQL = "gcp:sqladmin.googleapis.com/projects/acme-prod/instances/checkout-db"
INSTANCE_A1 = "gcp:compute.googleapis.com/projects/acme-prod/zones/europe-west1-b/instances/gke-prod-pool-a-1"


def has(store, src, rel, dst):
    return any(e.dst == dst for e in store.edges(src, "out", [rel]))


# ------------------------------------------------------------------ kubernetes

def test_workload_chain_and_runtime(estate_store):
    s = estate_store
    assert has(s, K("apps", "Deployment", "checkout", "checkout-api"), "OWNS", K("apps", "ReplicaSet", "checkout", "checkout-api-6d5f7c"))
    assert has(s, K("apps", "ReplicaSet", "checkout", "checkout-api-6d5f7c"), "OWNS", POD)
    assert has(s, POD, "RUNS_ON", K("core", "Node", None, "gke-prod-pool-a-1"))
    assert has(s, POD, "HAS_IP", "ip:10.20.1.11")
    assert has(s, POD, "USES_SA", K("core", "ServiceAccount", "checkout", "checkout-api"))
    assert has(s, CTR, "USES_IMAGE", "image:europe-docker.pkg.dev/acme-prod/apps/checkout-api")
    assert s.edges(CTR, "out", ["USES_IMAGE"])[0].props == {"tag": "1.4.2"}


def test_references_extracted_from_env_args_and_configmaps(estate_store):
    s = estate_store
    assert has(s, CTR, "CONNECTS_TO", "gcp:pubsub.googleapis.com/projects/acme-prod/topics/orders")
    assert has(s, CTR, "CONNECTS_TO", "gcp:storage.googleapis.com/acme-checkout-receipts")
    assert has(s, CTR, "CONNECTS_TO", "dns:payments.payments.svc.cluster.local@prod-eu")  # cluster-scoped
    via = {e.dst: e.props["via"] for e in s.edges(PROXY, "out", ["CONNECTS_TO"])}
    assert via[SQL] == ["cloud-sql-proxy"]
    cm = K("core", "ConfigMap", "checkout", "checkout-config")
    refs = {e.dst: e.props["via"] for e in s.edges(cm, "out", ["CONFIG_REFERS_TO"])}
    assert refs["ip:10.40.0.5"] == ["key:REDIS_ADDR"]
    assert refs["ip:10.60.0.3"] == ["key:DATABASE_URL"]
    assert s.get_node(cm).props["keys"] == ["DATABASE_URL", "FEATURE_FLAGS", "PAYMENTS_HOST", "REDIS_ADDR"]
    assert has(s, POD, "READS_SECRET", K("core", "Secret", "checkout", "checkout-db"))
    assert has(s, POD, "READS_CONFIG", cm) and has(s, POD, "MOUNTS", cm)


def test_service_ingress_and_gke_load_balancer(estate_store):
    s = estate_store
    svc = K("core", "Service", "checkout", "checkout-api")
    ing = K("networking.k8s.io", "Ingress", "checkout", "checkout")
    assert has(s, svc, "SELECTS", POD)
    assert has(s, svc, "HAS_DNS", "dns:checkout-api.checkout.svc.cluster.local@prod-eu")
    assert has(s, svc, "HAS_IP", "ip:10.30.0.21@prod-eu")  # ClusterIP is cluster-local too
    negs = {e.dst for e in s.edges(svc, "out", ["USES_NEG"])}
    assert negs == {f"gcp:compute.googleapis.com/projects/acme-prod/zones/europe-west1-{z}/networkEndpointGroups/"
                    "k8s1-7d1a2b3c-checkout-checkout-api-8080-5e6f7a8b" for z in "bc"}
    assert all(s.get_node(n).observed for n in negs)  # joined with CAI
    assert has(s, ing, "ROUTES_TO", svc) and has(s, ing, "ROUTES_HOST", "dns:checkout.acme.dev")
    assert has(s, ing, "EXPOSED_VIA", "ip:34.120.50.10")
    realized = {e.dst for e in s.edges(ing, "out", ["REALIZED_BY"])}
    assert len(realized) == 4 and all(s.get_node(k).observed for k in realized)
    slice_ = K("discovery.k8s.io", "EndpointSlice", "checkout", "checkout-api-x7k2p")
    assert has(s, svc, "HAS_ENDPOINTS", slice_) and has(s, slice_, "TARGETS", POD)


def test_policy_scaling_and_crds(estate_store):
    s = estate_store
    assert has(s, K("autoscaling", "HorizontalPodAutoscaler", "checkout", "checkout-api"), "SCALES",
               K("apps", "Deployment", "checkout", "checkout-api"))
    assert has(s, K("policy", "PodDisruptionBudget", "checkout", "checkout-api"), "PROTECTS", POD)
    assert has(s, K("networking.k8s.io", "NetworkPolicy", "checkout", "checkout-allow-ingress"), "APPLIES_TO", POD)
    cert = s.get_node(K("cert-manager.io", "Certificate", "checkout", "checkout-tls"))
    assert cert.kind == "k8s.Certificate@cert-manager.io"
    assert cert.props["conditions"] == [{"type": "Ready", "status": "True", "reason": "Ready"}]


def test_gateway_api_storage_and_rbac(estate_store):
    s = estate_store
    route = K("gateway.networking.k8s.io", "HTTPRoute", "payments", "payments")
    assert has(s, route, "ATTACHES_TO", K("gateway.networking.k8s.io", "Gateway", "payments", "internal-gw"))
    assert has(s, route, "ROUTES_TO", K("core", "Service", "payments", "payments"))
    assert has(s, route, "ROUTES_HOST", "dns:pay.internal.acme.dev")
    pv = K("core", "PersistentVolume", None, "pvc-1234")
    assert has(s, K("core", "PersistentVolumeClaim", "payments", "data-payments-ledger-0"), "BOUND_TO", pv)
    disk = "gcp:compute.googleapis.com/projects/acme-prod/zones/europe-west1-c/disks/pvc-1234"
    assert has(s, pv, "BACKED_BY", disk) and s.get_node(disk).observed
    rb = K("rbac.authorization.k8s.io", "RoleBinding", "payments", "payments-secret-reader")
    assert has(s, rb, "GRANTS", K("rbac.authorization.k8s.io", "Role", "payments", "secret-reader"))
    assert has(s, rb, "BINDS", K("core", "ServiceAccount", "payments", "payments"))
    crb = K("rbac.authorization.k8s.io", "ClusterRoleBinding", None, "gke-admins")
    assert has(s, crb, "BINDS", K("rbac.authorization.k8s.io", "Group", None, "gke-admins@acme.dev"))


def test_delivery_provenance(estate_store):
    s = estate_store
    app = K("argoproj.io", "Application", "argocd", "checkout")
    assert has(s, app, "DEPLOYS", K("apps", "Deployment", "checkout", "checkout-api"))
    assert has(s, app, "SOURCES_FROM", "repo:github.com/acme/checkout-deploy")


def test_node_is_gce_instance_and_skipped_kinds(estate_store):
    s = estate_store
    node = K("core", "Node", None, "gke-prod-pool-a-1")
    assert has(s, node, "IS_INSTANCE", INSTANCE_A1) and s.get_node(INSTANCE_A1).observed
    assert has(s, node, "IN_ZONE", "gcp:zone/europe-west1-b")
    assert not s.find_nodes(kind="k8s.Event")


def test_label_selector_semantics():
    sel = {"matchLabels": {"app": "a"}, "matchExpressions": [{"key": "tier", "operator": "In", "values": ["web"]},
                                                              {"key": "canary", "operator": "DoesNotExist"}]}
    assert label_selector_matches(sel, {"app": "a", "tier": "web"})
    assert not label_selector_matches(sel, {"app": "a", "tier": "web", "canary": "1"})
    assert not label_selector_matches(sel, {"app": "a", "tier": "db"})
    assert label_selector_matches({"app": "a"}, {"app": "a", "x": "y"}, plain=True)
    assert not label_selector_matches({}, {"app": "a"}, plain=True)  # empty Service selector selects nothing
    assert label_selector_matches({}, {"app": "a"})  # empty podSelector selects everything


def test_workload_identity_without_pool_reports_info():
    objs = [{"apiVersion": "v1", "kind": "ServiceAccount",
             "metadata": {"name": "x", "namespace": "n", "annotations": {"iam.gke.io/gcp-service-account": "a@p.iam.gserviceaccount.com"}}}]
    b = KubeMapper(KubeOptions(cluster="c")).map(objs)
    assert ("k8s:c/core/ServiceAccount/n/x", "ANNOTATED_GSA", "gcp:iam/sa/a@p.iam.gserviceaccount.com") in b.edges
    assert not any(r == "HAS_IDENTITY" for _, r, _ in b.edges)


# ------------------------------------------------------------------ gcp

def test_gcp_service_accounts_rekeyed_by_email_and_wi_bindings(estate_store):
    s = estate_store
    gsa = "gcp:iam/sa/checkout@acme-prod.iam.gserviceaccount.com"
    assert s.get_node(gsa).kind == "gcp.iam.ServiceAccount"
    assert not s.find_nodes(text="111111111111111111111")
    wi = "gcp:wi/acme-prod.svc.id.goog/checkout/checkout-api"
    assert has(s, wi, "CAN_IMPERSONATE", gsa)
    assert has(s, K("core", "ServiceAccount", "checkout", "checkout-api"), "HAS_IDENTITY", wi)
    # direct principal:// binding resolves to the same WI identity the K8s side emits
    assert has(s, "gcp:wi/acme-prod.svc.id.goog/payments/payments", "HAS_ROLE",
               "gcp:pubsub.googleapis.com/projects/acme-prod/subscriptions/payments-orders")


def test_gcp_lb_chain_and_data_services(estate_store):
    s = estate_store
    fr = "gcp:compute.googleapis.com/projects/acme-prod/global/forwardingRules/k8s2-fr-7d1a2b3c-checkout-checkout-x1y2z3"
    um = "gcp:compute.googleapis.com/projects/acme-prod/global/urlMaps/k8s2-um-7d1a2b3c-checkout-checkout-x1y2z3"
    be = "gcp:compute.googleapis.com/projects/acme-prod/global/backendServices/k8s1-7d1a2b3c-checkout-checkout-api-8080-5e6f7a8b"
    assert has(s, fr, "HAS_IP", "ip:34.120.50.10")
    assert has(s, um, "ROUTES_HOST", "dns:checkout.acme.dev")
    assert [e.props for e in s.edges(um, "out", ["ROUTES_TO"])] == [{"hosts": ["checkout.acme.dev"]}]
    assert len(s.edges(be, "out", ["TARGETS"])) == 2
    assert has(s, SQL, "HAS_IP", "ip:10.60.0.3")
    assert has(s, "gcp:redis.googleapis.com/projects/acme-prod/locations/europe-west1/instances/checkout-cache", "HAS_IP", "ip:10.40.0.5")
    assert has(s, "gcp:pubsub.googleapis.com/projects/acme-prod/subscriptions/payments-orders", "SUBSCRIBES",
               "gcp:pubsub.googleapis.com/projects/acme-prod/topics/orders")
    gke = urn.gke_cluster_key("acme-prod", "europe-west1", "prod-eu")
    assert has(s, gke, "HOSTS", "k8s:prod-eu") and has(s, gke, "SERVED_AT", "ip:34.76.10.10")
    assert has(s, gke, "IN_NETWORK", "gcp:compute.googleapis.com/projects/acme-prod/global/networks/acme-vpc")


def test_dns_records(estate_store):
    s = estate_store
    rr = urn.dns_record_key("acme-prod", "acme-dev", "checkout.acme.dev.", "A")
    assert has(s, rr, "DEFINES", "dns:checkout.acme.dev") and has(s, rr, "POINTS_TO", "ip:34.120.50.10")
    cname = urn.dns_record_key("acme-prod", "acme-dev", "legacy.acme.dev.", "CNAME")
    assert has(s, cname, "POINTS_TO", "dns:legacy-lb.acme.dev")


def test_public_access_and_principal_kinds():
    assets = [{"name": "//storage.googleapis.com/b", "assetType": "storage.googleapis.com/Bucket",
               "resource": {"data": {"name": "b"}},
               "iamPolicy": {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allAuthenticatedUsers", "deleted:user:x@y.com?uid=1",
                                                                                          "principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p.svc.id.goog/namespace/ns1"]}]}}]
    b = GcpMapper(GcpOptions("projects/p")).map(assets)
    assert [i.kind for i in b.issues] == ["public-access"]
    assert b.nodes["gcp:wi/p.svc.id.goog/ns1/*"].kind == "gcp.iam.WorkloadIdentitySet"
    assert not any("deleted" in k for k in b.nodes)


# ------------------------------------------------------------------ terraform

def test_terraform_manages_join_cai_keys(estate_store):
    s = estate_store
    r = "tf:infra-prod/module.checkout_db.google_sql_database_instance.this"
    assert has(s, r, "MANAGES", SQL)
    assert has(s, 'tf:infra-prod/module.iam.google_service_account.sa["checkout"]', "MANAGES",
               "gcp:iam/sa/checkout@acme-prod.iam.gserviceaccount.com")
    assert has(s, "tf:infra-prod/module.gke.google_container_cluster.prod", "MANAGES",
               urn.gke_cluster_key("acme-prod", "europe-west1", "prod-eu"))
    assert has(s, "tf:infra-prod/google_pubsub_topic.orders", "MANAGES", "gcp:pubsub.googleapis.com/projects/acme-prod/topics/orders")
    assert has(s, "tf:infra-prod/module.checkout_db.google_sql_user.app", "DEPENDS_ON", r)
    assert has(s, "tf:infra-prod/module.checkout_db", "CONTAINS", r)
    assert has(s, "tf:infra-prod", "DEFINED_IN", "repo:github.com/acme/infra")
    assert all(s.get_node(e.dst).observed for e in s.edges("tf:infra-prod/module.network.google_compute_network.vpc", "out", ["MANAGES"]))


def test_terraform_attribute_safety():
    attrs = {"name": "db", "password": "p", "root_password": "r", "labels": {"a": "b"}, "self_link": "x",
             "connection_name": "p:r:i", "private_key": "k", "secret_thing": "s", "random_attr": "z"}
    safe = safe_attributes(attrs, [[{"type": "get_attr", "value": "labels"}]])
    assert safe == {"name": "db", "self_link": "x", "connection_name": "p:r:i"}


def test_terraform_rejects_unknown_state_version():
    import pytest
    with pytest.raises(ValueError):
        map_state({"version": 3, "resources": []}, TerraformOptions("ws"))


# ------------------------------------------------------------------ catalog & linker

def test_catalog_alias_conflicts_are_reported():
    b = map_catalog({"services": [{"name": "a", "aliases": ["x"]}, {"name": "b", "aliases": ["X"]}]})
    assert [i.kind for i in b.issues] == ["catalog-alias-conflict"]


def test_linker_links_with_evidence(estate_store):
    links = {e.dst: e.props for e in estate_store.edges("service:checkout", "out", ["RUNS_AS"])}
    dep = K("apps", "Deployment", "checkout", "checkout-api")
    assert set(links) == {dep}
    assert links[dep]["confidence"] == 0.9
    ev = " ".join(links[dep]["evidence"])
    assert "image europe-docker.pkg.dev/acme-prod/apps/checkout-api" in ev and "argocd application checkout" in ev
    pay = {e.dst for e in estate_store.edges("service:payments", "out", ["RUNS_AS"])}
    assert pay == {K("apps", "Deployment", "payments", "payments"), K("apps", "StatefulSet", "payments", "payments-ledger")}
    assert has(estate_store, "service:checkout", "USES",
               "gcp:redis.googleapis.com/projects/acme-prod/locations/europe-west1/instances/checkout-cache")
    # GKE node VMs are never linked to a service even if labelled
    assert not estate_store.edges(INSTANCE_A1, "in", ["USES"])


def test_linker_reports_unknown_and_ambiguous(estate_store):
    kinds = {(i["kind"], i["subject"]) for i in estate_store.issues()}
    assert ("unknown-service", K("apps", "Deployment", "platform", "orphan-worker")) in kinds
    assert ("unknown-service", "gcp:compute.googleapis.com/projects/acme-prod/zones/europe-west1-b/instances/legacy-billing-vm") in kinds
    assert not any(k == "ambiguous-link" for k, _ in kinds)


def test_linker_ambiguity():
    from strata.linker import link
    from strata.store import Store
    st = Store()
    st.reconcile(map_catalog({"services": [{"name": "a"}, {"name": "b", "images": ["reg/x/img"]}]}))
    st.reconcile(KubeMapper(KubeOptions(cluster="c")).map([
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "d", "namespace": "n", "labels": {"app": "a"}},
         "spec": {"template": {"spec": {"containers": [{"name": "c", "image": "reg/x/img:1"}]}}}}]))
    b = link(st)
    assert {e[0] for e in b.edges} == {"service:a", "service:b"}
    assert [i.kind for i in b.issues] == ["ambiguous-link"]
