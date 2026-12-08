"""Owner-scoped reconciliation invariants (PRD §7.4, NS8)."""

import itertools
import random

import pytest

from strata.model import Batch
from strata.pipeline import load_config, run_pipeline
from strata.store import Store


def batch(owner, nodes=(), edges=(), issues=()):
    b = Batch(owner=owner)
    for n in nodes:
        b.node(*n) if isinstance(n, tuple) else b.node(n, "T", n)
    for e in edges:
        b.edge(*e)
    for i in issues:
        b.issue(*i)
    return b


def test_reconcile_replaces_only_own_rows():
    st = Store()
    st.reconcile(batch("a", ["n1", "n2"], [("n1", "USES", "n2")]))
    st.reconcile(batch("b", ["n3"], [("n3", "USES", "n1")]))
    # owner a drops n2 and its edge; b's edge to n1 survives
    st.reconcile(batch("a", ["n1"]))
    assert st.get_node("n2") is None
    assert [e.src for e in st.edges("n1", "in")] == ["n3"]
    assert st.get_node("n3").owners == ["b"]


def test_referenced_unobserved_nodes_are_stubs_and_get_collected():
    st = Store()
    b = Batch(owner="a")
    b.node("x", "T", "x")
    b.node("ip:10.0.0.1")  # reference only
    b.edge("x", "HAS_IP", "ip:10.0.0.1")
    st.reconcile(b)
    stub = st.get_node("ip:10.0.0.1")
    assert stub and not stub.observed and stub.kind == "IpAddress"
    st.reconcile(batch("a", ["x"]))
    assert st.get_node("ip:10.0.0.1") is None  # unreferenced stub collected


def test_shared_node_survives_one_owner_leaving_and_kind_falls_back():
    st = Store()
    st.reconcile(batch("k8s:c", [("gcp:iam/sa/a@p.iam.gserviceaccount.com", "custom.Kind", "a")]))
    st.reconcile(batch("gcp:p", [("gcp:iam/sa/a@p.iam.gserviceaccount.com", "gcp.iam.ServiceAccount", "a@p")]))
    n = st.get_node("gcp:iam/sa/a@p.iam.gserviceaccount.com")
    assert n.owners == ["gcp:p", "k8s:c"]
    assert n.kind == "gcp.iam.ServiceAccount"  # deterministic winner: owner name order
    st.reconcile(batch("gcp:p"))
    n = st.get_node("gcp:iam/sa/a@p.iam.gserviceaccount.com")
    assert n.owners == ["k8s:c"] and n.kind == "custom.Kind"
    st.reconcile(batch("k8s:c"))
    assert st.get_node("gcp:iam/sa/a@p.iam.gserviceaccount.com") is None


def test_derived_owners_never_win_kind():
    st = Store()
    st.reconcile(batch("derive", [("k", "derived.Kind", "d")]))
    st.reconcile(batch("zzz-primary", [("k", "primary.Kind", "p")]))
    assert st.get_node("k").kind == "primary.Kind"


def test_unknown_relationships_are_dropped_and_reported():
    st = Store()
    res = st.reconcile(batch("a", ["x", "y"], [("x", "MADE_UP", "y")]))
    assert res.dropped and not st.edges("x")


def test_failed_reconcile_rolls_back(monkeypatch):
    st = Store()
    st.reconcile(batch("a", ["x", "y"], [("x", "USES", "y")]))
    before = st.snapshot()
    bad = batch("a", ["z"])
    bad.issues.append(object())  # breaks issue insertion mid-transaction
    with pytest.raises(Exception):
        st.reconcile(bad)
    assert st.snapshot() == before


def test_record_failure_keeps_last_good_state():
    st = Store()
    st.reconcile(batch("a", ["x"]))
    st.record_failure("a", "boom")
    assert st.get_node("x") is not None
    o = {r["owner"]: r for r in st.owners()}["a"]
    assert o["last_error"] == "boom" and o["last_success"]


def test_unchanged_batches_are_noops():
    st = Store()
    st.reconcile(batch("a", ["x", "y"], [("x", "USES", "y")]))
    res = st.reconcile(batch("a", ["x", "y"], [("x", "USES", "y")]))
    assert res.observations_unchanged == 2 and res.observations_upserted == 0
    assert res.edges_added == res.edges_removed == res.edges_updated == 0


def test_envelope_roundtrip_preserves_refs():
    b = Batch(owner="a")
    b.node("x", "T", "x", {"p": 1})
    b.node("ip:1.2.3.4")
    b.edge("x", "HAS_IP", "ip:1.2.3.4")
    b2 = Batch.from_envelope(b.to_envelope())
    assert b2.nodes["ip:1.2.3.4"].ref and not b2.nodes["x"].ref
    assert b2.to_envelope() == b.to_envelope()


# ------------------------------------------------------------------ NS8 on the real estate

def _estate_batches(cfg):
    """Re-run the pipeline's source jobs to get each owner's Batch."""
    from strata import pipeline
    from strata.connectors.catalog import load_catalog, map_catalog
    jobs = [("catalog", lambda: map_catalog(load_catalog(pipeline._p(cfg, cfg["catalog"]))))]
    jobs += pipeline._kube_jobs(cfg) + pipeline._gcp_jobs(cfg) + pipeline._tf_jobs(cfg)
    return [job() for _, job in jobs]


def _finish(st, cfg):
    from strata import derive, linker, pipeline
    st.reconcile(derive.derive(st))
    st.reconcile(linker.link(st, pipeline._linker_opts(cfg)))
    return st.snapshot()


def test_ns8_ingest_order_is_irrelevant(estate_cfg):
    batches = _estate_batches(estate_cfg)
    snaps = []
    for perm in itertools.permutations(range(len(batches))):  # all 120 orders
        st = Store()
        for i in perm:
            st.reconcile(batches[i])
        snaps.append(_finish(st, estate_cfg))
    assert all(s == snaps[0] for s in snaps)


def test_ns8_one_owner_resync_does_not_disturb_others(estate_cfg):
    batches = _estate_batches(estate_cfg)
    st = Store()
    for b in batches:
        st.reconcile(b)
    base = _finish(st, estate_cfg)
    other_edges = {o: list(st.iter_edges(o)) for o in ("catalog", "gcp:projects/acme-prod", "tf:infra-prod")}
    # k8s owner disappears entirely, then comes back
    st.reconcile(Batch(owner="k8s:prod-eu"))
    assert not list(st.iter_edges("k8s:prod-eu"))
    for o, edges in other_edges.items():
        assert list(st.iter_edges(o)) == edges, o
    st.reconcile(next(b for b in batches if b.owner == "k8s:prod-eu"))
    assert _finish(st, estate_cfg) == base


def test_ns8_rerunning_full_pipeline_is_idempotent(estate_cfg):
    st = Store()
    run_pipeline(estate_cfg, st)
    a = st.snapshot()
    rep = run_pipeline(estate_cfg, st)
    assert st.snapshot() == a
    assert all((s.result or {}).get("edges_added", 0) == 0 for s in rep.sources)


def test_failing_source_is_isolated(estate_copy):
    cfg = load_config(str(estate_copy / "strata.yaml"))
    st = Store()
    assert run_pipeline(cfg, st).ok
    before_k8s = list(st.iter_edges("k8s:prod-eu"))
    (estate_copy / "terraform" / "infra-prod.tfstate").write_text('{"version": 3, "resources": []}')
    rep = run_pipeline(cfg, st)
    assert not rep.ok
    failed = [s for s in rep.sources if not s.ok]
    assert [s.owner for s in failed] == ["tf:infra-prod"]
    # last good Terraform facts are kept, marked stale; other sources unaffected
    assert list(st.iter_edges("tf:infra-prod"))
    assert list(st.iter_edges("k8s:prod-eu")) == before_k8s
    assert {o["owner"]: o for o in st.owners()}["tf:infra-prod"]["last_error"]


def test_every_connector_envelope_matches_the_published_schema(estate_cfg):
    import json
    from pathlib import Path

    import jsonschema
    schema = json.loads((Path(__file__).parents[1] / "docs" / "fact-envelope.schema.json").read_text())
    for b in _estate_batches(estate_cfg):
        jsonschema.validate(b.to_envelope(), schema)
