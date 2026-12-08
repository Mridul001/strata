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
