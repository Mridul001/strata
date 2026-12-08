"""PRD north-star acceptance queries NS1-NS7 against the synthetic estate."""

from strata import urn
from strata.query import QueryEngine

SQL = "gcp:sqladmin.googleapis.com/projects/acme-prod/instances/checkout-db"
INSTANCE_A1 = "gcp:compute.googleapis.com/projects/acme-prod/zones/europe-west1-b/instances/gke-prod-pool-a-1"
REDIS = "gcp:redis.googleapis.com/projects/acme-prod/locations/europe-west1/instances/checkout-cache"
TOPIC = "gcp:pubsub.googleapis.com/projects/acme-prod/topics/orders"


def keys(group):
    return {i["key"] for i in group}


def test_ns1_service_footprint(engine: QueryEngine):
    fp = engine.service_footprint("checkout")
    assert not fp.get("truncated") and fp["_trust"]
    f = fp["footprint"]
    every = {i["key"]: i for g in f.values() for i in g}
    # runtime chain, delivery, identity, network edge, GCLB, data dependencies, IaC
    for k in ["k8s:prod-eu/apps/Deployment/checkout/checkout-api", "k8s:prod-eu/core/Pod/checkout/checkout-api-6d5f7c-abcde",
              INSTANCE_A1, "k8s:prod-eu/argoproj.io/Application/argocd/checkout", "repo:github.com/acme/checkout-deploy",
              "gcp:iam/sa/checkout@acme-prod.iam.gserviceaccount.com", "dns:checkout.acme.dev",
              "gcp:compute.googleapis.com/projects/acme-prod/global/forwardingRules/k8s2-fr-7d1a2b3c-checkout-checkout-x1y2z3",
              SQL, REDIS, TOPIC, "gcp:storage.googleapis.com/acme-checkout-receipts",
              "tf:infra-prod/module.checkout_db.google_sql_database_instance.this", "team:commerce"]:
        assert k in every, k
    assert every[SQL]["relation"] == "depends_on"
    assert "relation" not in every["k8s:prod-eu/apps/Deployment/checkout/checkout-api"]
    # another team's service is a dependency leaf, never expanded into its footprint
    assert every["k8s:prod-eu/core/Service/payments/payments"]["relation"] == "depends_on"
    assert "k8s:prod-eu/apps/Deployment/payments/payments" not in every
    assert "service:payments" not in every
    # shared node VM is included but not expanded (its node SA / boot disk are not "checkout's")
    assert "gcp:compute.googleapis.com/projects/acme-prod/zones/europe-west1-b/disks/gke-prod-pool-a-1" not in every
    assert set(fp["counts"]) >= {"runtime", "network", "data", "identity", "iac", "delivery", "config"}


def test_ns1_explain_membership(engine):
    ex = engine.explain("checkout", "checkout-db")
    assert ex["relation"] == "depends_on"
    rels = [s["rel"] for s in ex["path"]]
    assert rels[0] == "RUNS_AS" and rels[-1] == "CONNECTS_TO"


def test_ns2_blast_radius_of_node_vm(engine):
    br = engine.blast_radius("gke-prod-pool-a-1")
    assert br["origin"]["key"] == INSTANCE_A1
    assert {s["service"]["key"] for s in br["impacted_services"]} == {"service:checkout", "service:payments"}
    assert {t["key"] for t in br["impacted_teams"]} == {"team:commerce", "team:payments-team"}
    path = next(s["path"] for s in br["impacted_services"] if s["service"]["key"] == "service:checkout")
    assert [p["rel"] for p in path] == ["IS_INSTANCE", "RUNS_ON", "OWNS", "OWNS", "RUNS_AS"]


def test_ns2_blast_radius_of_other_zone_vm_is_scoped(engine):
    br = engine.blast_radius("gcp:compute.googleapis.com/projects/acme-prod/zones/europe-west1-c/instances/gke-prod-pool-a-2")
    assert {s["service"]["key"] for s in br["impacted_services"]} == {"service:checkout", "service:payments"}
    impacted = {i["key"] for g in br["impacted"].values() for i in g}
    assert "k8s:prod-eu/core/Pod/payments/payments-ledger-0" in impacted
    assert "k8s:prod-eu/core/Pod/payments/payments-7f8c9d-klmno" not in impacted  # runs on a-1


def test_ns3_blast_radius_of_database(engine):
    br = engine.blast_radius("acme-prod:europe-west1:checkout-db")  # connection-name resolution
    assert br["origin"]["key"] == SQL
    assert [s["service"]["key"] for s in br["impacted_services"]] == ["service:checkout"]


def test_ns3_blast_radius_of_topic_hits_producer_and_consumer(engine):
    br = engine.blast_radius(TOPIC)
    assert {s["service"]["key"] for s in br["impacted_services"]} == {"service:checkout", "service:payments"}


def test_ns4_who_owns(engine):
    for ref in ("10.20.1.11", "checkout.acme.dev", "34.120.50.10", "10.40.0.5", "checkout-cache"):
        w = engine.who_owns(ref)
        assert [o["service"]["key"] for o in w["owners"]] == ["service:checkout"], ref
        assert w["owners"][0]["teams"][0]["key"] == "team:commerce"
        assert w["owners"][0]["path"], ref
    shared = engine.who_owns("gke-prod-pool-a-1")
    assert shared["shared"] and len(shared["owners"]) == 2
    nobody = engine.who_owns("legacy-billing-vm")
    assert nobody["owners"] == [] and nobody["note"]


def test_ns5_service_access(engine):
    acc = engine.service_access("checkout")
    ident = acc["identities"][0]
    assert ident["ksa"]["key"] == "k8s:prod-eu/core/ServiceAccount/checkout/checkout-api"
    got = {(g["resource"]["key"], tuple(g["roles"]), g["via"]) for g in ident["gcp"]}
    assert ("gcp:cloudresourcemanager.googleapis.com/projects/123456789012", ("roles/cloudsql.client",), "impersonation") in got
    assert (TOPIC, ("roles/pubsub.publisher",), "impersonation") in got
    assert not ident["warnings"]
    # node SA fallback surfaced (and it is over-privileged)
    assert acc["node_service_accounts"][0]["roles"] == ["roles/editor"]
    pay = engine.service_access("payments")["identities"][0]
    assert pay["gcp"][0]["via"] == "workload-identity-direct"
    assert pay["k8s_rbac"][0]["role"]["key"].endswith("/Role/payments/secret-reader")


def test_ns5_broken_workload_identity_is_flagged(estate_copy):
    """Remove the workloadIdentityUser binding: annotation without binding -> high finding + access warning."""
    import yaml
    from strata.pipeline import load_config, run_pipeline
    from strata.store import Store
    p = estate_copy / "gcp" / "assets.yaml"
    doc = yaml.safe_load(p.read_text())
    for a in doc["assets"]:
        if a["name"].endswith("/111111111111111111111"):
            a.pop("iamPolicy")
    p.write_text(yaml.safe_dump(doc))
    st = Store()
    run_pipeline(load_config(str(estate_copy / "strata.yaml")), st)
    assert any(i["kind"] == "wi-annotation-without-binding" and i["severity"] == "high" for i in st.issues())
    ident = QueryEngine(st).service_access("checkout")["identities"][0]
    assert ident["gcp"] == [] and "not impersonable" in ident["warnings"][0]


def test_ns6_terraform_manages(engine):
    path = engine.find_path("tf:infra-prod/module.checkout_db.google_sql_database_instance.this", "checkout-db")
    assert path["hops"] == 1 and path["path"][0]["rel"] == "MANAGES"
    ent = engine.get_entity(SQL)
    assert ent["edges"]["<-[MANAGES]-"] == 1
    assert set(ent["entity"]["owners"]) == {"gcp:projects/acme-prod"}


def test_ns7_unlinked_resources(engine):
    u = engine.unlinked_resources()
    assert keys(u["workloads"]) == {"k8s:prod-eu/apps/Deployment/platform/orphan-worker",
                                    "k8s:prod-eu/batch/CronJob/platform/legacy-report"}
    assert keys(u["gcp_resources"]) == {
        "gcp:compute.googleapis.com/projects/acme-prod/zones/europe-west1-b/instances/legacy-billing-vm",
        "gcp:storage.googleapis.com/acme-public-assets"}
    assert {i["kind"] for i in u["link_issues"]} == {"unknown-service"}


def test_findings_and_health(engine):
    f = {(i["kind"], i["severity"]) for i in engine.findings()["findings"]}
    assert ("public-access", "high") in f and ("node-sa-overprivileged", "high") in f
    h = engine.health()
    assert h["ready"] and {o["owner"] for o in h["owners"]} >= {"catalog", "k8s:prod-eu", "gcp:projects/acme-prod", "tf:infra-prod"}
    assert h["issues"]["unknown-service"] == 2


def test_resolution_and_search(engine):
    assert engine.resolve("checkout@acme-prod.iam.gserviceaccount.com") == ["gcp:iam/sa/checkout@acme-prod.iam.gserviceaccount.com"]
    assert engine.resolve("//cloudsql.googleapis.com/projects/acme-prod/instances/checkout-db") == [SQL]
    assert engine.resolve("checkout-api")  # alias / name
    assert engine._service_key("payments-svc") == "service:payments"  # alias -> canonical
    r = engine.search("checkout-api", kind="k8s.Deployment")
    assert [x["key"] for x in r["results"]] == ["k8s:prod-eu/apps/Deployment/checkout/checkout-api"]
    assert engine.get_entity("does-not-exist")["error"]


def test_neighbors_validates_relationships(engine):
    assert "valid" in engine.neighbors("checkout", rels=["NOPE"])
    n = engine.neighbors("service:checkout", direction="out", rels=["RUNS_AS"])
    assert [x["node"]["key"] for x in n["neighbors"]] == ["k8s:prod-eu/apps/Deployment/checkout/checkout-api"]


def test_find_path_skips_hub_edges(engine):
    p = engine.find_path("service:checkout", "service:payments")
    assert p["path"] and not any(s["rel"] in ("IN_NAMESPACE", "IN_CLUSTER", "IN_PROJECT", "IN_ZONE") for s in p["path"])


def test_budgets_truncate_instead_of_hanging(estate_store):
    tiny = QueryEngine(estate_store, max_nodes=5)
    fp = tiny.service_footprint("checkout")
    assert fp["truncated"] is True


def test_schema(engine):
    s = engine.schema()
    assert "RUNS_AS" in s["relationships"] and s["relationships"]["RUNS_AS"]["impact"] == "reverse"
    assert s["kinds"]["k8s.Pod"] == 4


# ------------------------------------------------------------------ many clusters, one graph

def _two_cluster_store(estate_copy):
    """prod-us: a second GKE cluster with the *same* namespaces, Service names and ClusterIPs as
    prod-eu (the collision case), but its own nodes, pod range, load balancer and disks."""
    import yaml
    from strata.pipeline import load_config, run_pipeline
    from strata.store import Store
    src = (estate_copy / "k8s" / "prod-eu.yaml").read_text()
    for a, b in [("gke-prod-pool-a-", "gke-produs-pool-a-"), ("10.20.", "10.21."), ("34.120.50.10", "34.120.60.10"),
                 ("7d1a2b3c", "9e8f7a6b"), ("10.50.0.9", "10.51.0.9"), ("pvc-1234", "pvc-5678"),
                 ("10.10.0.", "10.11.0.")]:
        src = src.replace(a, b)
    (estate_copy / "k8s" / "prod-us.yaml").write_text(src)
    cfg_path = estate_copy / "strata.yaml"
    cfg = yaml.safe_load(cfg_path.read_text())
    cfg["kubernetes"].append({"cluster": "prod-us", "fixture": "k8s/prod-us.yaml", "server": "https://34.76.20.20",
                              "gke": {"project": "acme-prod", "location": "us-central1", "name": "prod-us"}})
    cfg_path.write_text(yaml.safe_dump(cfg))
    st = Store()
    assert run_pipeline(load_config(str(cfg_path)), st).ok
    return st


def test_many_clusters_share_one_graph_without_crosstalk(estate_copy):
    st = _two_cluster_store(estate_copy)
    q = QueryEngine(st)
    # cluster-local names and ClusterIPs stay distinct per cluster
    assert st.get_node("dns:payments.payments.svc.cluster.local@prod-eu")
    assert st.get_node("dns:payments.payments.svc.cluster.local@prod-us")
    assert st.get_node("dns:payments.payments.svc.cluster.local") is None
    assert st.get_node("ip:10.30.0.31@prod-eu") and st.get_node("ip:10.30.0.31@prod-us")
    assert q.resolve("payments.payments.svc.cluster.local") == ["dns:payments.payments.svc.cluster.local@prod-eu",
                                                                 "dns:payments.payments.svc.cluster.local@prod-us"]
    # blast radius of one cluster's payments Service never reaches the other cluster
    for here, there in (("prod-us", "prod-eu"), ("prod-eu", "prod-us")):
        br = q.blast_radius(f"k8s:{here}/core/Service/payments/payments")
        impacted = {i["key"] for g in br["impacted"].values() for i in g}
        assert any(k.startswith(f"k8s:{here}/core/Container/checkout/") for k in impacted)
        assert not any(k.startswith(f"k8s:{there}/") for k in impacted), here
    # both clusters' workloads attach to the one canonical service; identities shared via the WI pool
    runs = {e.dst for e in st.edges("service:checkout", "out", ["RUNS_AS"])}
    assert runs == {f"k8s:{c}/apps/Deployment/checkout/checkout-api" for c in ("prod-eu", "prod-us")}
    wi = "gcp:wi/acme-prod.svc.id.goog/checkout/checkout-api"
    assert {e.src for e in st.edges(wi, "in", ["HAS_IDENTITY"])} == {
        f"k8s:{c}/core/ServiceAccount/checkout/checkout-api" for c in ("prod-eu", "prod-us")}
    # each cluster is its own owner: dropping prod-us leaves prod-eu untouched
    from strata.model import Batch
    eu_before = list(st.iter_edges("k8s:prod-eu"))
    st.reconcile(Batch(owner="k8s:prod-us"))
    assert list(st.iter_edges("k8s:prod-eu")) == eu_before
    assert not st.find_nodes(text="k8s:prod-us/", observed_only=True)
