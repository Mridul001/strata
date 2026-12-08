"""Loading JSON / YAML / NDJSON documents from files or directories (fixture & snapshot mode)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

import yaml

_EXTS = {".json", ".yaml", ".yml", ".ndjson", ".jsonl", ".tfstate"}


def iter_files(path: str | Path) -> Iterator[Path]:
    p = Path(path)
    if not p.exists():
        # a missing input must fail the source (keeping its last good facts), never read as "no objects",
        # which would reconcile the source to empty and wipe it
        raise FileNotFoundError(f"input not found: {p}")
    if p.is_file():
        yield p
        return
    for f in sorted(p.rglob("*")):
        if f.is_file() and f.suffix.lower() in _EXTS:
            yield f


def load_documents(path: str | Path) -> Iterator[Any]:
    """Yield every top-level document in a file or directory tree."""
    for f in iter_files(path):
        text = f.read_text(encoding="utf-8")
        suffix = f.suffix.lower()
        if suffix in (".ndjson", ".jsonl"):
            for line in text.splitlines():
                line = line.strip()
                if line:
                    yield json.loads(line)
        elif suffix in (".json", ".tfstate"):
            yield json.loads(text)
        else:
            for doc in yaml.safe_load_all(text):
                if doc is not None:
                    yield doc


def flatten_k8s_lists(docs: Iterator[Any]) -> Iterator[dict[str, Any]]:
    """Expand `kind: List` / `*List` documents (kubectl -o json/yaml output) into objects."""
    for d in docs:
        if isinstance(d, list):
            yield from flatten_k8s_lists(iter(d))
        elif isinstance(d, dict):
            if isinstance(d.get("items"), list) and str(d.get("kind", "")).endswith("List"):
                list_kind = str(d.get("kind"))
                item_kind = list_kind[:-4] if list_kind != "List" else None
                for item in d["items"]:
                    if item_kind and "kind" not in item:
                        item = {**item, "kind": item_kind, "apiVersion": d.get("apiVersion", "v1")}
                    yield item
            elif "kind" in d and "metadata" in d:
                yield d
