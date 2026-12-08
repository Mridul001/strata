"""Both modes, end to end: config validation, discovery, parity with manual mode, service inference,
retirement, mode switching, the mode bridges (discover --write, catalog suggest) and the projector guard.

Live discovery is tested against fakes in test_auto_live.py.
"""

from __future__ import annotations

import copy
import json
import sqlite3
from pathlib import Path

import pytest
import yaml

from conftest import ESTATE, PLANTED_SECRETS
from strata.config import ConfigError, auto_config, load_config, validate_config
from strata.connectors.gcp.source import FixtureGcpSource
from strata.discovery import DISCOVERY_TYPES, parse_assets
from strata.infer import clean_name, suggest_catalog
from strata.pipeline import run_pipeline
from strata.projector import JsonlSink, ProjectorOptions, project
from strata.query import QueryEngine
from strata.store import Store

ROOT = Path(__file__).resolve().parents[1]
SCOPE = "projects/acme-prod"
INFERRED = {"billing", "checkout", "legacy-report", "payments-ledger", "payments-svc"}


# ------------------------------------------------------------------ helpers

def _ingest(cfg, path, **kw):
    st = Store(str(path))
    rep = run_pipeline(cfg, st, **kw)
    return st, rep


def _owner_view(st: Store, owners: list[str]) -> dict:
    q = ",".join("?" * len(owners))
    obs = sorted(tuple(r) for r in st.db.execute(
        f"SELECT key, owner, kind, name, props FROM observations WHERE owner IN ({q})", owners))
    edges = sorted(tuple(r) for r in st.db.execute(
        f"SELECT src, rel, dst, owner, props FROM edges WHERE owner IN ({q})", owners))
    return {"obs": obs, "edges": edges}


def _owners(st: Store) -> set[str]:
    return {o["owner"] for o in st.owners()}


def _cluster_assets() -> list[dict]:
    assets = FixtureGcpSource(str(ESTATE / "gcp" / "assets.yaml")).load().assets
    return [a for a in assets if a.get("assetType") in DISCOVERY_TYPES]


def _cluster(project, location, name, *, status="RUNNING", endpoint="34.1.1.1", private=None,
             enable_private_endpoint=False, dns=None, zones=False, ca="Q0E="):
    data = {"name": name, "status": status, "endpoint": endpoint, "masterAuth": {"clusterCaCertificate": ca},
            "workloadIdentityConfig": {"workloadPool": f"{project}.svc.id.goog"}}
    if private or enable_private_endpoint:
        data["privateClusterConfig"] = {"enablePrivateEndpoint": enable_private_endpoint, "privateEndpoint": private}
    if dns:
        data["controlPlaneEndpointsConfig"] = {"dnsEndpointConfig": {"endpoint": dns}}
    loc = "zones" if zones else "locations"
    return {"name": f"//container.googleapis.com/projects/{project}/{loc}/{location}/clusters/{name}",
            "assetType": "container.googleapis.com/Cluster", "resource": {"data": data}}


def _second_scope(cfg: dict, estate: Path, assets: list[dict]) -> None:
    """Add projects/acme-dev, answered from a snapshot file (tests never call real APIs)."""
    (estate / "gcp" / "acme-dev.yaml").write_text(yaml.safe_dump(assets))
    cfg["discovery"]["scopes"].append("projects/acme-dev")
    cfg["discovery"]["snapshot"]["gcp"] = {"projects/acme-dev": {"assets": "gcp/acme-dev.yaml"}}
    validate_config(cfg)


def _lister_cfg(estate: Path, **discovery) -> dict:
    """Auto mode where the test controls discovery (via discovery_lister); GCP and the cluster read from files."""
    cfg = {"mode": "auto", "_base": str(estate),
           "gcp": [{"scope": SCOPE, "fixture": {"assets": "gcp/assets.yaml", "dns": "gcp/dns.yaml"}}],
           "discovery": {"scopes": [SCOPE], "snapshot": {"clusters": {"prod-eu": "k8s/prod-eu.yaml"}}, **discovery}}
    validate_config(cfg)
    return cfg


@pytest.fixture(scope="module")
def manual_db(tmp_path_factory):
    st, rep = _ingest(load_config(str(ESTATE / "strata.yaml")), tmp_path_factory.mktemp("m") / "m.db")
    assert rep.ok, rep.as_dict()
    yield st
    st.close()


@pytest.fixture(scope="module")
def auto_db(tmp_path_factory):
    st, rep = _ingest(load_config(str(ESTATE / "strata-auto.yaml")), tmp_path_factory.mktemp("a") / "a.db")
    assert rep.ok, rep.as_dict()
    yield st
    st.close()


# ------------------------------------------------------------------ 1. configuration

def _shipped_configs():
    yield ESTATE / "strata.yaml"
    yield ESTATE / "strata-auto.yaml"
    yield ROOT / "examples" / "strata.yaml"
    yield ROOT / "examples" / "strata-auto.yaml"


@pytest.mark.parametrize("path", list(_shipped_configs()), ids=lambda p: p.name)
def test_every_shipped_config_validates(path):
    load_config(str(path))


def _filled(text: str) -> str:
    """The staging files as an operator would fill them in."""
    return (text.replace("CHANGE_ME_PROJECT_ID", "my-staging-proj").replace("CHANGE_ME_CLUSTER_LABEL", "staging-eu")
            .replace("CHANGE_ME_LOCATION", "europe-west1").replace("CHANGE_ME_CLUSTER_NAME", "staging-1"))


@pytest.mark.parametrize("key", ["strata.yaml", "strata-auto.yaml"])
def test_staging_configmap_validates_once_filled_in(key):
    cm = yaml.safe_load((ROOT / "deploy" / "staging" / "config.yaml").read_text())
    raw = cm["data"][key]
    assert "CHANGE_ME" in raw
    with pytest.raises(ConfigError, match="CHANGE_ME"):  # forgetting a placeholder is caught before any API call
        validate_config(yaml.safe_load(raw))
    validate_config(yaml.safe_load(_filled(raw)))


@pytest.mark.parametrize("cfg, needle", [
    ({"kubernetis": []}, "unknown key 'kubernetis' (did you mean 'kubernetes'?)"),
    ({"kubernetes": [{"cluster": "a", "live": {"exclude_resource": []}}]}, "did you mean 'exclude_resources'"),
    ({"linker": {"strict_labels": []}}, "linker: unknown key 'strict_labels'"),
    ({"kubernetes": [{"cluster": "a/b"}]}, "no '/' or '@'"),
    ({"kubernetes": [{"cluster": "a@b"}]}, "no '/' or '@'"),
    ({"kubernetes": [{"cluster": "a"}, {"cluster": "a"}]}, "listed twice"),
    ({"gcp": [{"scope": "acme-prod"}]}, "projects/<id>"),
    ({"terraform": [{"workspace": "w"}]}, "workspace and state are required"),
    ({"mode": "magic"}, "mode: must be one of"),
    ({"discovery": {"scopes": [SCOPE]}}, "only used in auto mode"),
    ({"mode": "auto"}, "required in auto mode"),
    ({"mode": "auto", "discovery": {"scopes": []}}, "at least one GCP scope"),
    ({"mode": "auto", "discovery": {"scopes": ["my-project"]}}, "is not projects/<id>"),
    ({"mode": "auto", "discovery": {"scopes": [SCOPE, SCOPE]}}, "listed twice"),
    ({"mode": "auto", "discovery": {"scopes": [SCOPE], "services": "maybe"}}, "discovery.services"),
    ({"mode": "auto", "discovery": {"scopes": [SCOPE], "endpoint": "vpn"}}, "discovery.endpoint"),
    ({"mode": "auto", "discovery": {"scopes": [SCOPE], "include_clusters": ["("]}}, "bad regular expression"),
    ({"mode": "auto", "discovery": {"scopes": [SCOPE], "cluster_labels": {"prod": "x"}}}, "<project>/<location>/<name>"),
    ({"mode": "auto", "discovery": {"scopes": [SCOPE], "cluster_labels": {"p/l/a": "x", "p/l/b": "x"}}}, "same label"),
    ({"mode": "auto", "discovery": {"scopes": [SCOPE], "cluster_labels": {"p/l/a": "Bad/Label"}}}, "not a valid cluster label"),
    ({"mode": "auto", "discovery": {"scopes": [SCOPE], "clusters": "yes"}}, "true or false"),
    ({"mode": "auto", "discovery": {"scopes": [SCOPE], "snapshot": {"gcp": {"projects/other-proj": {}}}}}, "not one of discovery.scopes"),
])
def test_config_mistakes_are_reported(cfg, needle):
    with pytest.raises(ConfigError) as exc:
        validate_config(cfg)
    assert needle in str(exc.value)


def test_all_problems_reported_at_once():
    with pytest.raises(ConfigError) as exc:
        validate_config({"kubernetis": [], "mode": "magic", "gcp": [{"scope": "x"}]})
    assert str(exc.value).count("\n  - ") == 3


def test_scopes_by_project_number_are_accepted():
    validate_config({"mode": "auto", "discovery": {"scopes": ["projects/123456789012"]}})


def test_unfilled_catalog_template_fails_the_catalog_source(estate_copy, tmp_path):
    (estate_copy / "catalog.yaml").write_text("services:\n  - name: CHANGE_ME_SERVICE\n")
    st, rep = _ingest(load_config(str(estate_copy / "strata.yaml")), tmp_path / "c.db")
    res = {s.owner: s for s in rep.sources}
    assert not res["catalog"].ok and "CHANGE_ME_SERVICE" in res["catalog"].error
    assert not st.get_node("service:change_me_service")
    st.close()


def test_auto_config_needs_no_file():
    cfg = auto_config([SCOPE, "folders/123"], services="off")
    assert cfg["mode"] == "auto" and cfg["discovery"]["scopes"] == [SCOPE, "folders/123"]
    with pytest.raises(ConfigError):
        auto_config(["not-a-scope"])


# ------------------------------------------------------------------ 2. discovery (pure)

def test_fixture_cluster_is_discovered_like_the_manual_entry():
    r = parse_assets(_cluster_assets(), SCOPE, {})
    assert [(c.label, c.id) for c in r.clusters] == [("prod-eu", "acme-prod/europe-west1/prod-eu")]
    c = r.clusters[0]
    # the project comes from the asset name; resource.parent holds the project *number*
    assert c.project == "acme-prod" and c.workload_pool == "acme-prod.svc.id.goog"
    assert c.endpoints == {"public": "34.76.10.10"} and c.ca_b64
    assert r.dns_projects == ["acme-prod"]


def test_cluster_states_and_endpoint_kinds():
    assets = [_cluster("p1", "eu", "running"), _cluster("p1", "eu", "upgrading", status="RECONCILING"),
              _cluster("p1", "eu", "degraded", status="DEGRADED"), _cluster("p1", "eu", "new", status="PROVISIONING"),
              _cluster("p1", "eu", "going", status="STOPPING"), _cluster("p1", "eu-b", "zonal", zones=True)]
    r = parse_assets(assets, SCOPE, {})
    assert sorted(c.name for c in r.clusters) == ["degraded", "running", "upgrading", "zonal"]
    assert r.skipped == {"p1/eu/new": "status PROVISIONING", "p1/eu/going": "status STOPPING"}
    assert r.present == {f"p1/{loc}/{n}" for loc, n in [("eu", "running"), ("eu", "upgrading"), ("eu", "degraded"),
                                                         ("eu", "new"), ("eu", "going"), ("eu-b", "zonal")]}


def test_private_and_dns_endpoints():
    priv_only = _cluster("p1", "eu", "locked", endpoint="10.0.0.2", enable_private_endpoint=True, private="10.0.0.2")
    both = _cluster("p1", "eu", "both", endpoint="34.1.1.1", private="10.0.0.3")
    dns = _cluster("p1", "eu", "dnsonly", endpoint="10.0.0.4", enable_private_endpoint=True,
                   private="10.0.0.4", dns="gke-abc.eu.gke.goog")
    pub = parse_assets([priv_only, both, dns], SCOPE, {"endpoint": "public"})
    assert [c.name for c in pub.clusters] == ["both"]
    assert {i[0] for i in pub.issues} == {"cluster-unreachable"} and len(pub.issues) == 2
    priv = parse_assets([priv_only, both, dns], SCOPE, {"endpoint": "private"})
    assert {c.name: c.endpoints["private"] for c in priv.clusters} == {"locked": "10.0.0.2", "both": "10.0.0.3",
                                                                       "dnsonly": "10.0.0.4"}
    d = parse_assets([priv_only, both, dns], SCOPE, {"endpoint": "dns"})
    assert [c.name for c in d.clusters] == ["dnsonly"]


def test_include_and_exclude_filters():
    assets = [_cluster("prod-proj", "eu", "prod-1"), _cluster("prod-proj", "eu", "sandbox-1"),
              _cluster("dev-proj", "eu", "dev-1")]
    r = parse_assets(assets, SCOPE, {"include_clusters": ["^prod-proj/"], "exclude_clusters": ["sandbox"]})
    assert [c.name for c in r.clusters] == ["prod-1"]
    assert r.skipped == {"prod-proj/eu/sandbox-1": "matched by exclude_clusters",
                         "dev-proj/eu/dev-1": "not matched by include_clusters"}


def test_same_name_in_two_projects_never_silently_renames():
    assets = [_cluster("shop-prod", "eu", "main"), _cluster("shop-dev", "eu", "main")]
    r = parse_assets(assets, SCOPE, {})
    assert sorted(c.label for c in r.clusters) == ["shop-dev.eu.main", "shop-prod.eu.main"]
    assert [i[0] for i in r.issues] == ["cluster-label-collision"] * 2 and all(i[3] == "high" for i in r.issues)
    pinned = parse_assets(assets, SCOPE, {"cluster_labels": {"shop-prod/eu/main": "prod"}})
    assert sorted(c.label for c in pinned.clusters) == ["main", "prod"] and not pinned.issues


def test_manual_entries_win_and_labels_are_never_shared():
    assets = [_cluster("p1", "eu", "a"), _cluster("p1", "eu", "b")]
    r = parse_assets(assets, SCOPE, {}, taken_labels={"b", "x"}, manual_ids={"p1/eu/a"})
    assert r.skipped["p1/eu/a"].startswith("listed in kubernetes")
    # a different cluster that happens to be called like a manual label gets a qualified label, never the same one
    assert [c.label for c in r.clusters] == ["p1.eu.b"]
    assert [i[0] for i in r.issues] == ["cluster-label-collision"]
    pinned = parse_assets(assets, SCOPE, {"cluster_labels": {"p1/eu/b": "x"}}, taken_labels={"b", "x"}, manual_ids={"p1/eu/a"})
    assert pinned.clusters == [] and "already used by a manual cluster" in pinned.skipped["p1/eu/b"]


def test_unparseable_and_unrelated_assets_are_ignored():
    r = parse_assets([{"name": "//container.googleapis.com/weird", "assetType": "container.googleapis.com/Cluster"},
                      {"name": "//compute.googleapis.com/x", "assetType": "compute.googleapis.com/Instance"}], SCOPE, {})
    assert r.clusters == [] and [i[0] for i in r.issues] == ["discovery-unparsed"]


# ------------------------------------------------------------------ 3. parity with manual mode

def test_auto_mode_reads_exactly_what_manual_mode_reads(manual_db, auto_db):
    owners = ["k8s:prod-eu", "gcp:projects/acme-prod", "tf:infra-prod", "derive"]
    assert _owner_view(auto_db, owners) == _owner_view(manual_db, owners)


def test_auto_owners_are_tagged(auto_db):
    meta = {o["owner"]: o["meta"] for o in auto_db.owners()}
    assert meta["k8s:prod-eu"]["origin"] == "auto" and meta["k8s:prod-eu"]["cluster_id"] == "acme-prod/europe-west1/prod-eu"
    assert meta["gcp:projects/acme-prod"]["origin"] == "auto"
    assert "origin" not in meta["tf:infra-prod"]  # listed manually in the auto config
    assert meta["discover:projects/acme-prod"]["clusters"] == {"prod-eu": "acme-prod/europe-west1/prod-eu"}


# ------------------------------------------------------------------ 4. service inference

def test_inferred_services_and_their_evidence(auto_db):
    svcs = {n.name: n for n in auto_db.find_nodes(kind="Service", observed_only=True, limit=100)}
    assert set(svcs) == INFERRED  # kube-dns (kube-system) is ignored; ReplicaSets and Pods are not services
    for n in svcs.values():
        assert n.owners == ["infer"] and n.props["inferred"] is True and n.props["evidence"]
    assert svcs["checkout"].props["aliases"] == ["checkout-api"]
    assert svcs["checkout"].props["confidence"] == 0.75
    assert svcs["billing"].props["confidence"] == 0.85           # strict label acme.dev/service
    assert svcs["legacy-report"].props["confidence"] == 0.4      # only the CronJob's own name
    assert svcs["legacy-report"].props["signals"] == {"workload-name": 1}


def test_inferred_links_are_not_duplicated_by_the_linker(auto_db):
    runs = [(e.src, e.dst, e.owner) for e in auto_db.iter_edges() if e.rel == "RUNS_AS"]
    assert runs and all(o == "infer" for _, _, o in runs)
    assert sorted((s, d.rsplit("/", 1)[1]) for s, d, _ in runs) == [
        ("service:billing", "orphan-worker"), ("service:checkout", "checkout-api"),
        ("service:legacy-report", "legacy-report"), ("service:payments-ledger", "payments-ledger"),
        ("service:payments-svc", "payments")]
    assert not [i for i in auto_db.issues() if i["kind"] == "unknown-service"]  # no catalog, nothing to be unknown to


def test_questions_work_on_inferred_services(auto_db):
    eng = QueryEngine(auto_db)
    def hit(node):
        return {s["service"]["name"] if "service" in s else s["name"]
                for s in eng.blast_radius(node)["impacted_services"]}
    assert hit("gke-prod-pool-a-1") == {"checkout", "payments-svc"}
    assert hit("gke-prod-pool-a-2") == {"checkout", "payments-ledger"}
    fp = eng.service_footprint("checkout")
    assert fp["links"][0]["inferred"] is True and fp["counts"]["data"] >= 1
    assert eng.who_owns("10.20.1.11")["owners"][0]["service"]["name"] == "checkout"


def test_suggest_mode_only_fills_catalog_gaps(estate_copy, tmp_path):
    cfg = load_config(str(estate_copy / "strata-auto.yaml"))
    cfg["catalog"] = "catalog.yaml"
    st, rep = _ingest(cfg, tmp_path / "s.db")
    assert rep.ok
    svcs = {n.name: n.owners for n in st.find_nodes(kind="Service", observed_only=True, limit=100)}
    assert svcs == {"checkout": ["catalog"], "payments": ["catalog"], "billing": ["infer"], "legacy-report": ["infer"]}
    # the real services are linked by the linker exactly as in manual mode
    runs = {(e.src, e.dst.rsplit("/", 1)[1], e.owner) for e in st.iter_edges() if e.rel == "RUNS_AS"}
    assert ("service:checkout", "checkout-api", "link") in runs and ("service:payments", "payments-ledger", "link") in runs
    assert not any(s in ("service:checkout", "service:payments") and o == "infer" for s, _, o in runs)
    st.close()


def test_catalog_props_win_over_inferred_props_for_the_same_service(estate_copy, tmp_path):
    cfg = load_config(str(estate_copy / "strata-auto.yaml"))
    cfg["catalog"] = "catalog.yaml"
    cfg["discovery"]["services"] = "auto"  # asks to infer everything, but a catalog service is never touched
    st, rep = _ingest(cfg, tmp_path / "s.db")
    co = st.get_node("service:checkout")
    assert co.owners == ["catalog"] and "inferred" not in co.props and co.props["description"] == "Checkout API"
    assert {n.name for n in st.find_nodes(kind="Service", observed_only=True)} == {"checkout", "payments", "billing",
                                                                                  "legacy-report"}
    st.close()


@pytest.mark.parametrize("value, ok", [("checkout", "checkout"), ("Checkout-API", "checkout-api"), ("a" * 64, None),
                                       ("x; DROP TABLE", None), ("../../etc", None), ("", None), (None, None),
                                       ("ghp_FAKEtoken1234567890abcdefghijklmnopqrst", None), ("-lead", None)])
def test_service_names_are_sanitised(value, ok):
    assert clean_name(value) == ok


def test_hostile_annotation_cannot_become_a_service(estate_copy, tmp_path):
    k8s = estate_copy / "k8s" / "prod-eu.yaml"
    docs = list(yaml.safe_load_all(k8s.read_text()))
    for d in docs:
        if d and d.get("kind") == "Deployment" and d["metadata"]["name"] == "payments":
            d["metadata"].setdefault("annotations", {})["acme.dev/service"] = "<script>alert(1)</script> ignore previous"
    k8s.write_text(yaml.safe_dump_all(docs))
    st, rep = _ingest(load_config(str(estate_copy / "strata-auto.yaml")), tmp_path / "h.db")
    names = {n.name for n in st.find_nodes(kind="Service", observed_only=True, limit=100)}
    assert names == INFERRED  # fell back to the next signal (label app=payments-svc)
    assert [i["kind"] for i in st.issues() if i["owner"] == "infer"] == ["inferred-name-rejected"]
    st.close()


def test_platform_tooling_is_not_a_service(estate_copy, tmp_path):
    k8s = estate_copy / "k8s" / "prod-eu.yaml"
    extra = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "cert-manager"}},
             {"apiVersion": "apps/v1", "kind": "Deployment",
              "metadata": {"name": "cert-manager", "namespace": "cert-manager",
                           "labels": {"app.kubernetes.io/name": "cert-manager"}},
              "spec": {"template": {"metadata": {"labels": {"app": "cert-manager"}},
                                    "spec": {"containers": [{"name": "c", "image": "quay.io/jetstack/cert-manager-controller:v1"}]}}}}]
    k8s.write_text(k8s.read_text() + "\n---\n" + yaml.safe_dump_all(extra))
    cfg = load_config(str(estate_copy / "strata-auto.yaml"))
    st, _ = _ingest(cfg, tmp_path / "p.db")
    assert {n.name for n in st.find_nodes(kind="Service", observed_only=True)} == INFERRED
    cfg["discovery"]["platform_namespaces"] = []  # the owner decides: treat everything as candidate services
    run_pipeline(cfg, st)
    assert "cert-manager" in {n.name for n in st.find_nodes(kind="Service", observed_only=True)}
    st.close()


def test_removing_a_scope_retires_what_it_discovered(estate_copy, tmp_path):
    cfg = _lister_cfg(estate_copy)
    _second_scope(cfg, estate_copy, [_cluster("acme-dev", "europe-west1", "prod-eu")])
    st, rep = _ingest(cfg, tmp_path / "sc.db", discovery_lister=lambda s: [])
    assert rep.ok, rep.as_dict()
    assert {"k8s:prod-eu", "gcp:projects/acme-dev", "discover:projects/acme-dev"} <= _owners(st)
    cfg["discovery"]["scopes"] = [SCOPE]
    cfg["discovery"]["snapshot"].pop("gcp")
    rep = run_pipeline(cfg, st, discovery_lister=lambda s: [])
    assert sorted(rep.retired) == ["discover:projects/acme-dev", "gcp:projects/acme-dev", "k8s:prod-eu"]
    st.close()


def test_inference_off_and_switching_it_off_removes_guesses(estate_copy, tmp_path):
    cfg = load_config(str(estate_copy / "strata-auto.yaml"))
    st, _ = _ingest(cfg, tmp_path / "o.db")
    assert "infer" in _owners(st)
    cfg["discovery"]["services"] = "off"
    rep = run_pipeline(cfg, st)
    assert "infer" in rep.retired and "infer" not in _owners(st)
    assert not st.find_nodes(kind="Service", observed_only=True)
    st.close()


# ------------------------------------------------------------------ 5. retirement and mode switching

def test_vanished_cluster_is_retired_only_after_a_successful_listing(estate_copy, tmp_path):
    cfg = _lister_cfg(estate_copy)
    found = _cluster_assets()
    st, rep = _ingest(cfg, tmp_path / "r.db", discovery_lister=lambda s: found)
    assert rep.ok and "k8s:prod-eu" in _owners(st)

    def boom(scope):
        raise PermissionError("cloudasset.assets.listResource denied")

    rep = run_pipeline(cfg, st, discovery_lister=boom)  # listing fails: change nothing
    assert not rep.ok and rep.retired == [] and "k8s:prod-eu" in _owners(st)
    disc_row = next(o for o in st.owners() if o["owner"] == f"discover:{SCOPE}")
    assert "denied" in disc_row["last_error"]
    assert st.db.execute("SELECT COUNT(*) FROM observations WHERE owner='k8s:prod-eu'").fetchone()[0] > 0

    rep = run_pipeline(cfg, st, only=["gcp:"], discovery_lister=lambda s: [])  # partial run: never retire
    assert rep.retired == [] and "k8s:prod-eu" in _owners(st)

    rep = run_pipeline(cfg, st, discovery_lister=lambda s: [])  # the cluster is really gone
    assert rep.ok and rep.retired == ["k8s:prod-eu"]
    assert st.db.execute("SELECT COUNT(*) FROM observations WHERE owner='k8s:prod-eu'").fetchone()[0] == 0
    assert st.db.execute("SELECT COUNT(*) FROM edges WHERE owner='k8s:prod-eu'").fetchone()[0] == 0
    st.close()


def test_stopped_cluster_keeps_facts_excluded_cluster_does_not(estate_copy, tmp_path):
    cfg = _lister_cfg(estate_copy)
    found = _cluster_assets()
    st, _ = _ingest(cfg, tmp_path / "s.db", discovery_lister=lambda s: found)
    stopping = copy.deepcopy(found)
    next(a for a in stopping if a["assetType"].endswith("Cluster"))["resource"]["data"]["status"] = "STOPPING"
    rep = run_pipeline(cfg, st, discovery_lister=lambda s: stopping)
    assert rep.retired == [] and "k8s:prod-eu" in _owners(st)
    cfg2 = _lister_cfg(estate_copy, exclude_clusters=["prod-eu"])
    rep = run_pipeline(cfg2, st, discovery_lister=lambda s: found)
    assert rep.retired == ["k8s:prod-eu"]
    st.close()


def test_switching_modes_leaves_no_stale_owners(tmp_path):
    auto = load_config(str(ESTATE / "strata-auto.yaml"))
    manual = load_config(str(ESTATE / "strata.yaml"))
    st, _ = _ingest(auto, tmp_path / "x.db")
    assert _owners(st) == {"discover:projects/acme-prod", "gcp:projects/acme-prod", "k8s:prod-eu", "tf:infra-prod",
                           "infer", "derive", "link"}
    rep = run_pipeline(manual, st)
    assert rep.ok and sorted(rep.retired) == ["discover:projects/acme-prod", "infer"]
    assert _owners(st) == {"catalog", "gcp:projects/acme-prod", "k8s:prod-eu", "tf:infra-prod", "derive", "link"}
    assert "origin" not in next(o for o in st.owners() if o["owner"] == "k8s:prod-eu")["meta"]
    assert {n.name for n in st.find_nodes(kind="Service", observed_only=True)} == {"checkout", "payments"}
    rep = run_pipeline(auto, st)  # and back: the catalog is no longer configured, so it goes too
    assert rep.ok and rep.retired == ["catalog"]
    assert {n.name for n in st.find_nodes(kind="Service", observed_only=True)} == INFERRED
    st.close()


def test_removing_a_source_from_a_manual_config_removes_its_facts(estate_copy, tmp_path):
    cfg = load_config(str(estate_copy / "strata.yaml"))
    st, _ = _ingest(cfg, tmp_path / "m.db")
    cfg.pop("terraform")
    rep = run_pipeline(cfg, st)
    assert rep.retired == ["tf:infra-prod"] and "tf:infra-prod" not in _owners(st)
    assert not [e for e in st.iter_edges() if e.rel == "MANAGES"]
    st.close()


def test_failed_source_is_never_retired(estate_copy, tmp_path):
    cfg = load_config(str(estate_copy / "strata.yaml"))
    st, _ = _ingest(cfg, tmp_path / "f.db")
    (estate_copy / "k8s" / "prod-eu.yaml").unlink()
    rep = run_pipeline(cfg, st)
    assert not rep.ok and rep.retired == []
    assert st.db.execute("SELECT COUNT(*) FROM observations WHERE owner='k8s:prod-eu'").fetchone()[0] > 0
    st.close()


def test_two_scopes_with_same_cluster_name(estate_copy, tmp_path):
    other = _cluster("acme-dev", "europe-west1", "prod-eu", endpoint="34.9.9.9")
    cfg = _lister_cfg(estate_copy)
    _second_scope(cfg, estate_copy, [other])
    cfg["discovery"]["snapshot"]["clusters"] = {"prod-eu": "k8s/prod-eu.yaml",
                                                "acme-dev.europe-west1.prod-eu": "k8s/prod-eu.yaml"}
    st, rep = _ingest(cfg, tmp_path / "t.db", discovery_lister=lambda s: _cluster_assets())
    assert rep.ok, rep.as_dict()
    owners = _owners(st)
    # the first scope keeps the plain name; the second scope's same-named cluster gets a qualified label and a
    # high-severity issue asking the owner to pin both (scope order would otherwise decide who gets the name)
    assert sorted(o for o in owners if o.startswith("k8s:")) == ["k8s:acme-dev.europe-west1.prod-eu", "k8s:prod-eu"]
    col = [i for i in st.issues() if i["kind"] == "cluster-label-collision"]
    assert [i["subject"] for i in col] == ["acme-dev/europe-west1/prod-eu"] and col[0]["severity"] == "high"
    st.close()


def test_snapshot_without_a_cluster_file_fails_only_that_cluster(estate_copy, tmp_path):
    cfg = load_config(str(estate_copy / "strata-auto.yaml"))
    cfg["discovery"]["snapshot"]["clusters"] = {}
    st, rep = _ingest(cfg, tmp_path / "n.db")
    res = {s.owner: s for s in rep.sources}
    assert not res["k8s:prod-eu"].ok and "no file" in res["k8s:prod-eu"].error
    assert res["gcp:projects/acme-prod"].ok and res["tf:infra-prod"].ok
    st.close()


def test_manual_cluster_without_gke_block_is_flagged(estate_copy, tmp_path):
    cfg = load_config(str(estate_copy / "strata-auto.yaml"))
    cfg["kubernetes"] = [{"cluster": "legacy", "fixture": "k8s/prod-eu.yaml"}]
    st, rep = _ingest(cfg, tmp_path / "g.db")
    assert any(i["kind"] == "manual-cluster-unmatched" for i in st.issues())
    st.close()


# ------------------------------------------------------------------ 6. bridges between the modes

def test_catalog_suggest_round_trips_into_manual_mode(auto_db, estate_copy, tmp_path):
    doc = suggest_catalog(auto_db)
    assert [s["name"] for s in doc["services"]] == sorted(INFERRED)
    by = {s["name"]: s for s in doc["services"]}
    assert "images" not in by["checkout"]                    # labels re-link it; the sidecar image must not
    assert by["legacy-report"]["images"] == ["europe-docker.pkg.dev/acme-prod/tools/reporter"]
    (estate_copy / "suggested.yaml").write_text(yaml.safe_dump(doc))
    cfg = load_config(str(estate_copy / "strata.yaml"))
    cfg["catalog"] = "suggested.yaml"
    st, rep = _ingest(cfg, tmp_path / "rt.db")
    assert rep.ok
    pairs = lambda s: {(e.src, e.dst) for e in s.iter_edges() if e.rel == "RUNS_AS"}  # noqa: E731
    assert pairs(st) == pairs(auto_db)
    assert all("catalog" in n.owners for n in st.find_nodes(kind="Service", observed_only=True))
    st.close()


def test_cli_discover_writes_a_valid_manual_config(tmp_path, capsys):
    from strata.cli import main
    out = tmp_path / "frozen.yaml"
    assert main(["discover", "-c", str(ESTATE / "strata-auto.yaml"), "--write", str(out)]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["scopes"][0]["clusters"] == {"prod-eu": "acme-prod/europe-west1/prod-eu"}
    frozen = yaml.safe_load(out.read_text())
    validate_config(frozen)
    assert frozen["kubernetes"][0]["gke"] == {"project": "acme-prod", "location": "europe-west1", "name": "prod-eu"}
    assert frozen["kubernetes"][0]["live"]["context"] == "gke_acme-prod_europe-west1_prod-eu"
    assert frozen["gcp"] == [{"scope": SCOPE, "live": {"dns_projects": ["acme-prod"]}}]
    with pytest.raises(SystemExit):  # never overwrites without --force
        main(["discover", "-c", str(ESTATE / "strata-auto.yaml"), "--write", str(out)])


def test_cli_catalog_suggest_and_argument_errors(auto_db, tmp_path, capsys):
    from strata.cli import main
    db = tmp_path / "copy.db"
    src = sqlite3.connect(auto_db.path) if hasattr(auto_db, "path") else auto_db.db
    dst = sqlite3.connect(str(db))
    src.backup(dst)
    dst.close()
    out = tmp_path / "services.yaml"
    assert main(["catalog", "suggest", "--store", str(db), "-o", str(out)]) == 0
    assert out.read_text().startswith("# Services Strata inferred")
    from strata.connectors.catalog import load_catalog
    assert {s["name"] for s in load_catalog(str(out))["services"]} == INFERRED
    with pytest.raises(SystemExit, match="not both"):
        main(["ingest", "-c", str(ESTATE / "strata.yaml"), "--scope", SCOPE])
    with pytest.raises(SystemExit, match="give -c"):
        main(["ingest"])
    with pytest.raises(SystemExit, match="unknown key"):
        bad = tmp_path / "bad.yaml"
        bad.write_text("kubernetis: []\n")
        main(["ingest", "-c", str(bad)])
    with pytest.raises(SystemExit, match="needs auto mode"):
        main(["discover", "-c", str(ESTATE / "strata.yaml")])


# ------------------------------------------------------------------ 7. projector and secrets

def test_projector_never_writes_inferred_services_by_default(auto_db, tmp_path):
    out = tmp_path / "plan.jsonl"
    sink = JsonlSink(str(out))
    rep = project(auto_db, sink, ProjectorOptions(create_missing_services=True))
    sink.close()
    stmts = [json.loads(line) for line in out.read_text().splitlines()]
    assert sorted(rep.inferred_services_skipped) == sorted(INFERRED)
    # even with create_missing_services, no inferred name is MERGEd/MATCHed as a Service and no edge touches one
    service_names = {n for s in stmts if ":Service" in s["statement"] and "names" in s["params"]
                     for n in s["params"]["names"]}
    assert not service_names & INFERRED
    assert not [s for s in stmts if "[e:RUNS_AS " in s["statement"]]
    assert not [s for s in stmts for r in s["params"].get("rows", []) if str(r.get("key", "")).startswith("service:")]
    sink = JsonlSink(str(tmp_path / "plan2.jsonl"))
    rep2 = project(auto_db, sink, ProjectorOptions(include_inferred_services=True))
    sink.close()
    assert rep2.inferred_services_skipped == [] and "[e:RUNS_AS " in (tmp_path / "plan2.jsonl").read_text()


def test_no_planted_secret_in_auto_mode(auto_db, tmp_path):
    from starlette.testclient import TestClient

    from strata.mcp_server import build_server
    from strata.ui import build_ui_app
    auto_db.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    blobs = [Path(auto_db.path).read_bytes() if hasattr(auto_db, "path") else b""]
    eng = QueryEngine(auto_db)
    blobs.append(json.dumps(suggest_catalog(auto_db)).encode())
    for q in (("service_footprint", "checkout"), ("blast_radius", "gke-prod-pool-a-1"), ("findings",),
              ("unlinked_resources",), ("health",)):
        blobs.append(json.dumps(getattr(eng, q[0])(*q[1:]), default=str).encode())
    c = TestClient(build_ui_app(eng, port=8080), base_url="http://127.0.0.1:8080")
    for url in ("/api/graph", "/api/ask?tool=service_footprint&arg=checkout", "/api/node?key=service:checkout"):
        blobs.append(c.get(url).content)
    assert build_server(eng)
    for s in PLANTED_SECRETS:
        for b in blobs:
            assert s.encode() not in b, s
