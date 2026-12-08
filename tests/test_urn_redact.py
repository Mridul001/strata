from strata import urn
from strata.redact import extract_refs, pick, pick_annotations, scrub


# ------------------------------------------------------------------ keys

def test_dns_and_ip_normalisation():
    assert urn.dns_key("Checkout.ACME.dev.") == "dns:checkout.acme.dev"
    assert urn.dns_key("dualstack.lb-1.example.com") == "dns:lb-1.example.com"
    assert urn.ip_key("10.0.0.1") == "ip:10.0.0.1"
    assert urn.ip_key("not-an-ip") is None


def test_image_normalisation_strips_tag_and_digest():
    assert urn.image_key("nginx:1.25") == "image:docker.io/library/nginx"
    assert urn.image_key("europe-docker.pkg.dev/p/r/app:1.2@sha256:" + "a" * 64) == "image:europe-docker.pkg.dev/p/r/app"
    assert urn.image_key("localhost:5000/team/app:3") == "image:localhost:5000/team/app"


def test_repo_forms_converge():
    keys = {urn.repo_key(u) for u in ("https://github.com/acme/infra.git", "git@github.com:acme/infra.git",
                                       "ssh://git@github.com/acme/infra", "https://github.com/acme/infra/")}
    assert keys == {"repo:github.com/acme/infra"}


def test_gcp_keys_rendezvous():
    # CAI cloudsql host alias, cloud-sql-proxy connection name and Terraform all meet
    assert urn.gcp_key("//cloudsql.googleapis.com/projects/p1/instances/db") == urn.cloudsql_key("p1", "db")
    p, _, inst = urn.parse_sql_connection_name("acme-prod:europe-west1:checkout-db")
    assert urn.cloudsql_key(p, inst) == "gcp:sqladmin.googleapis.com/projects/acme-prod/instances/checkout-db"
    # GKE providerID == CAI instance name == compute selfLink
    a = urn.gce_instance_key_from_provider_id("gce://acme-prod/europe-west1-b/n1")
    b = urn.gcp_key("//compute.googleapis.com/projects/acme-prod/zones/europe-west1-b/instances/n1")
    c = urn.gcp_compute_key("https://www.googleapis.com/compute/v1/projects/acme-prod/zones/europe-west1-b/instances/n1")
    assert a == b == c
    # zonal GKE cluster name forms converge
    assert urn.gcp_key("//container.googleapis.com/projects/p/zones/z/clusters/c") == urn.gke_cluster_key("p", "z", "c")
    assert urn.gcp_sa_key("Foo@P.iam.gserviceaccount.com") == "gcp:iam/sa/foo@p.iam.gserviceaccount.com"


def test_kind_inference_for_stubs():
    assert urn.kind_of("gcp:compute.googleapis.com/projects/p/zones/z/instances/i") == "gcp.compute.Instance"
    assert urn.kind_of("gcp:sqladmin.googleapis.com/projects/p/instances/i") == "gcp.sqladmin.Instance"
    assert urn.kind_of("gcp:storage.googleapis.com/bucket") == "gcp.storage.Bucket"
    assert urn.kind_of("gcp:wi/pool/ns/*") == "gcp.iam.WorkloadIdentitySet"
    assert urn.kind_of("k8s:c/apps/Deployment/ns/d") == "k8s.Deployment"
    assert urn.kind_of("k8s:c/cert-manager.io/Certificate/ns/x") == "k8s.Certificate@cert-manager.io"
    assert urn.kind_of('tf:ws/module.a["x"].google_thing.this[0]') == "tf.Resource"
    assert urn.kind_of("tf:ws/module.a") == "tf.Module"
    assert urn.kind_of("tf:ws/data.google_project.p") == "tf.DataSource"


def test_parse_k8s_key_roundtrip():
    k = urn.k8s_key("prod", "apps", "Deployment", "checkout", "api")
    assert urn.parse_k8s_key(k) == {"cluster": "prod", "group": "apps", "kind": "Deployment",
                                    "namespace": "checkout", "name": "api"}
    # names with slashes (containers) survive
    assert urn.parse_k8s_key(urn.container_key("prod", "ns", "pod", "c"))["name"] == "pod/c"


# ------------------------------------------------------------------ redaction

def test_scrub_removes_common_secret_shapes():
    s = scrub({
        "a": "token " + "sk_" + "live_51HxFAKEFAKEFAKEFAKEFAKE00" + " here",  # split so the repo holds no Stripe-shaped literal
        "b": ["Bearer ya29.a0AfH6SMBxxxxxxxxxxxxxxxxxxxxxx"],
        "c": "postgres://app:hunter2secret@db:5432/x",
        "d": "password=letmein123",
        "e": "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----",
        "f": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "g": "AIzaSyA-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAK",
        "ok": "plain-value",
    })
    blob = repr(s)
    for leaked in ("sk_live_51Hx", "ya29.a0AfH6", "hunter2secret", "letmein123", "MIIE", "eyJhbGciOiJIUzI1NiJ9.eyJ",
                   "AIzaSyA-FAKE"):
        assert leaked not in blob, leaked
    assert s["ok"] == "plain-value"


def test_pick_is_an_allowlist():
    obj = {"metadata": {"name": "x", "labels": {"a": "b"}, "annotations": {"secret": "s"}}, "data": {"k": "v"}}
    assert pick(obj, {"name": "metadata.name", "labels": "metadata.labels"}) == {"name": "x", "labels": {"a": "b"}}
    assert pick_annotations({"keep.io/a": "1", "keep.io/b": "2", "drop": "3"}, ["keep.io/*"]) == {"keep.io/a": "1", "keep.io/b": "2"}


def test_extract_refs_finds_rendezvous_keys_without_values():
    keys = {r.key for r in extract_refs(
        "projects/acme-prod/topics/orders gs://acme-bucket/path acme-prod:europe-west1:checkout-db "
        "http://payments.payments.svc.cluster.local:8080/v1 redis 10.40.0.5:6379 0.0.0.0 127.0.0.1",
        domains=[".svc.cluster.local"], namespaces={"payments"})}
    assert "gcp:pubsub.googleapis.com/projects/acme-prod/topics/orders" in keys
    assert "gcp:storage.googleapis.com/acme-bucket" in keys
    assert "gcp:sqladmin.googleapis.com/projects/acme-prod/instances/checkout-db" in keys
    assert "dns:payments.payments.svc.cluster.local" in keys
    assert "ip:10.40.0.5" in keys
    assert "ip:0.0.0.0" not in keys and "ip:127.0.0.1" not in keys


def test_extract_refs_short_service_forms():
    v = "http://payments.payments:8080 http://redis:6379/0 tcp://foo.unknownns:80"
    keys = {r.key for r in extract_refs(v, domains=[".svc.cluster.local"], namespaces={"payments"},
                                        local_namespace="checkout")}
    assert "dns:payments.payments.svc.cluster.local" in keys       # svc.ns with a known namespace
    assert "dns:redis.checkout.svc.cluster.local" in keys          # single label = same-namespace Service
    # a 2-label URL host is indistinguishable from a real domain (stripe.com): kept as-is, not invented
    assert "dns:foo.unknownns" in keys and not any("unknownns.svc" in k for k in keys)
    # without the origin namespace a bare host is ambiguous and ignored
    assert not any("redis" in r.key for r in extract_refs("http://redis:6379", domains=[]))
