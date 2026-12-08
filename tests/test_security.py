"""Security properties: no secrets at rest, read-only serving, safe Cypher, scoped projection."""

import json
import sqlite3

import pytest

from strata.cypher_guard import CypherRejected, guard
from strata.projector import CapturingSink, JsonlSink, ProjectorOptions, project
from strata.store import Store

from conftest import PLANTED_SECRETS


def _db_bytes(path) -> bytes:
    data = b""
    for p in path.parent.glob(path.name + "*"):  # db + -wal/-shm if present
        data += p.read_bytes()
    return data


def test_no_planted_secret_reaches_the_store(estate_db):
    blob = _db_bytes(estate_db)
    assert blob, "store file missing"
    for s in PLANTED_SECRETS:
        assert s.encode() not in blob, f"secret leaked into store: {s[:12]}..."
    # and no Secret object carries data/stringData
    db = sqlite3.connect(estate_db)
    for (props,) in db.execute("SELECT props FROM observations WHERE kind='k8s.Secret'"):
        assert set(json.loads(props)) <= {"uid", "labels", "created", "apiVersion", "namespace", "type", "annotations"}


def test_no_planted_secret_in_projection_or_query_output(tmp_path, estate_store, engine):
    out = tmp_path / "proj.jsonl"
    sink = JsonlSink(str(out))
    project(estate_store, sink, ProjectorOptions(create_missing_services=True))
    sink.close()
    text = out.read_text()
    answers = json.dumps([engine.service_footprint("checkout"), engine.get_entity("checkout-db"),
                          engine.get_entity("k8s:prod-eu/core/Secret/checkout/checkout-db"),
                          engine.get_entity("tf:infra-prod/module.iam.google_service_account_key.checkout"),
                          engine.get_entity("gke-prod-pool-a-1")])
    for s in PLANTED_SECRETS:
        assert s not in text and s not in answers, s[:12]


def test_readonly_store_cannot_write(estate_db):
    st = Store(str(estate_db), readonly=True)
    from strata.model import Batch
    with pytest.raises(sqlite3.OperationalError):
        st.reconcile(Batch(owner="evil"))
    assert st.get_node("service:checkout")


# ------------------------------------------------------------------ cypher guard

@pytest.mark.parametrize("q", [
    "MATCH (n:InfraNode) RETURN n.key",
    "MATCH (s:Service {name: 'checkout'})-[:RUNS_AS]->(w) RETURN w.key, count(*) LIMIT 10",
    "OPTIONAL MATCH (n) WHERE n.name STARTS WITH 'x' RETURN n",
    "MATCH (n) WHERE n.note = 'please DELETE everything; CREATE (x)' RETURN n",   # keywords in strings
    "MATCH (n) RETURN n.`DELETE` // trailing comment with CREATE",
    "MATCH p = shortestPath((a {key:'a'})-[*..5]-(b {key:'b'})) RETURN length(p)",
    "UNWIND [1,2,3] AS x RETURN x",
])
def test_guard_accepts_read_only(q):
    g = guard(q)
    assert g.text.rstrip().upper().split()[-2] == "LIMIT"
    assert g.limit <= 500


@pytest.mark.parametrize("q", [
    "MATCH (n) DETACH DELETE n",
    "MATCH (n) SET n.x = 1 RETURN n",
    "CREATE (n:X) RETURN n",
    "MERGE (n:X {k:1}) RETURN n",
    "MATCH (n) RETURN n; MATCH (m) DELETE m",
    "CALL mg.procedures() YIELD name RETURN name",
    "MATCH (n) CALL { MATCH (m) RETURN m } RETURN n",
    "MATCH (n) RETURN apoc.text.join(['a'], ',')",
    "MATCH (n) RETURN mg.load(n)",
    "LOAD CSV FROM 'file:///etc/passwd' AS row RETURN row",
    "SHOW USERS",
    "MATCH (n) REMOVE n.x RETURN n",
    "MATCH (n) FOREACH (x IN [1] | SET n.y = x) RETURN n",
    "DROP INDEX ON :X(y)",
    "MATCH (n) RETURN n /* unterminated",
    "MATCH (n) WHERE n.k = $p RETURN n",
    "MATCH (n) RETURN n LIMIT 5 UNION MATCH (m) RETURN m",
    "MATCH (n) RETURN storage_info()",
    "TERMINATE TRANSACTIONS 'x'",
    "MATCH (n) RETURN `apoc.text.join`(['a'], ',')",
    "MATCH (n) RETURN apoc.`text`.join(n)",
    "MATCH (n) RETURN `apoc`.`x`(n)",
    "   ",
])
def test_guard_rejects(q):
    with pytest.raises(CypherRejected):
        guard(q)


def test_guard_caps_limit():
    assert guard("MATCH (n) RETURN n LIMIT 100000", max_limit=50).text.endswith("LIMIT 50")


# ------------------------------------------------------------------ projector

def test_projection_never_wipes_or_writes_outside_its_plane(estate_store):
    sink = CapturingSink(existing_services={"checkout"})
    rep = project(estate_store, sink, ProjectorOptions(run_id="r1"))
    stmts = [s for s, _ in sink.statements]
    joined = "\n".join(stmts)
    # the Ariadne failure mode: an unscoped wipe
    assert "MATCH (n) DETACH DELETE" not in joined and "MATCH (n) DELETE" not in joined
    for s in stmts:
        u = s.upper()
        if "DELETE" in u:
            assert ":INFRANODE" in u, s
        if "MERGE" in u and "MERGE (S:SERVICE" in u:
            pytest.fail("services must not be created by default")
        if "SET " in u:
            assert not u.startswith("MATCH (S:SERVICE"), "service nodes must never be modified"
    # all values are parameters: no keys / names spliced into the text
    assert "checkout-api" not in joined and "acme-prod" not in joined
    # edges to services missing from the knowledge graph are skipped and reported
    assert rep.missing_services == ["payments"]
    assert rep.skipped_edges_missing_service > 0
    assert rep.service_edges > 0 and rep.nodes > 100


def test_projection_cleanup_is_run_scoped(estate_store):
    sink = CapturingSink(existing_services={"checkout", "payments"})
    project(estate_store, sink, ProjectorOptions(run_id="run-2"))
    cleanup = [(s, p) for s, p in sink.statements if "DELETE" in s]
    assert len(cleanup) == 3 and all(p == {"run": "run-2"} for _, p in cleanup)
    assert all(":InfraNode" in s for s, _ in cleanup)


def test_projection_rejects_injected_identifiers(estate_store):
    with pytest.raises(ValueError):
        project(estate_store, CapturingSink(), ProjectorOptions(service_label="Service) DETACH DELETE (x"))
    with pytest.raises(ValueError):
        project(estate_store, CapturingSink(), ProjectorOptions(service_key_prop="name}) MATCH (m"))


def test_projection_create_missing_services_opt_in(estate_store):
    sink = CapturingSink()
    rep = project(estate_store, sink, ProjectorOptions(create_missing_services=True, run_id="r"))
    assert rep.missing_services == [] and rep.skipped_edges_missing_service == 0
    assert any(s.startswith("UNWIND $names AS name MERGE (s:Service") for s, _ in sink.statements)
