import json

from strata.cli import main

from conftest import ESTATE


def test_cli_ingest_query_project(tmp_path, capsys):
    db = tmp_path / "s.db"
    assert main(["ingest", "-c", str(ESTATE / "strata.yaml"), "--store", str(db)]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["ok"] and len(rep["sources"]) == 6

    assert main(["query", "who_owns", "checkout.acme.dev", "--store", str(db)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["owners"][0]["service"]["key"] == "service:checkout"

    assert main(["query", "service_footprint", "payments", "-o", "max_depth=3", "--store", str(db)]) == 0
    assert json.loads(capsys.readouterr().out)["service"]["key"] == "service:payments"

    assert main(["health", "--store", str(db)]) == 0
    assert json.loads(capsys.readouterr().out)["ready"] is True

    jsonl = tmp_path / "p.jsonl"
    assert main(["project", "--store", str(db), "--jsonl", str(jsonl), "--create-missing-services"]) == 0
    assert json.loads(capsys.readouterr().out)["nodes"] > 100
    assert jsonl.read_text().count("\n") > 10


def test_cli_only_filter(tmp_path, capsys):
    db = tmp_path / "s.db"
    assert main(["ingest", "-c", str(ESTATE / "strata.yaml"), "--store", str(db), "--only", "catalog", "gcp:"]) == 0
    owners = [s["owner"] for s in json.loads(capsys.readouterr().out)["sources"]]
    assert owners == ["catalog", "gcp:projects/acme-prod", "derive", "link"]


def test_ingest_every_loops_survives_failures_and_stops():
    import threading
    from strata.cli import parse_interval, run_ingest_loop
    assert parse_interval("15m") == 900 and parse_interval("1h") == 3600 and parse_interval("45") == 45
    import pytest
    with pytest.raises(SystemExit):
        parse_interval("5s")
    calls, slept = [], []

    def once():
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError("transient")
        return 0
    assert run_ingest_loop(once, 60, max_runs=3, sleep=slept.append) == 0
    assert len(calls) == 3 and len(slept) == 2 and all(0 <= s <= 60 for s in slept)
    stop = threading.Event(); stop.set()
    assert run_ingest_loop(once, 60, stop=stop) == 0 and len(calls) == 3  # stopped before running


def test_cli_ingest_every_runs_real_pipeline(tmp_path, capsys):
    db = tmp_path / "s.db"
    assert main(["ingest", "-c", str(ESTATE / "strata.yaml"), "--store", str(db), "--every", "30s", "--max-runs", "1"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["sources"]["k8s:prod-eu"] == "ok"
