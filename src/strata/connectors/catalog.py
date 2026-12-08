"""Canonical service catalog connector (the centre of the knowledge graph).

Input (YAML or JSON):
    teams:    [{name, slack?, email?}]
    services: [{name, aliases?, team?, tier?, description?, repos?, images?}]

Strata only mirrors the catalog; the knowledge graph's registry stays authoritative. The
projector attaches the infra plane to the knowledge graph's existing (:Service {name}) nodes.
"""

from __future__ import annotations

from typing import Any

from .. import urn
from ..model import Batch
from ..redact import scrub
from .files import load_documents


def load_catalog(path: str) -> dict[str, Any]:
    teams: list[dict] = []
    services: list[dict] = []
    for doc in load_documents(path):
        if isinstance(doc, dict):
            teams += doc.get("teams") or []
            services += doc.get("services") or []
    left = sorted({str(x.get("name")) for x in teams + services
                   if isinstance(x, dict) and "CHANGE_ME" in str(x.get("name") or "")})
    if left:  # an unfilled template must fail the source, not create a service called change_me_service
        raise ValueError(f"catalog {path}: replace the placeholder name(s) {', '.join(left)}")
    return {"teams": teams, "services": services}


def map_catalog(catalog: dict[str, Any], owner: str = "catalog") -> Batch:
    b = Batch(owner=owner)
    seen_alias: dict[str, str] = {}
    for t in catalog.get("teams", []):
        if not t.get("name"):
            continue
        b.node(urn.team_key(t["name"]), "Team", t["name"],
               scrub({k: t[k] for k in ("slack", "email", "description") if t.get(k)}))
    for s in catalog.get("services", []):
        name = s.get("name")
        if not name:
            b.issue("catalog-invalid", "catalog", f"service without name: {s!r}"[:200])
            continue
        sk = urn.service_key(name)
        aliases = sorted({urn.norm_name(a) for a in (s.get("aliases") or [])} - {urn.norm_name(name)})
        for a in [urn.norm_name(name), *aliases]:
            if a in seen_alias and seen_alias[a] != sk:
                b.issue("catalog-alias-conflict", sk, f"alias '{a}' also used by {seen_alias[a]}", "high")
            seen_alias.setdefault(a, sk)
        props = {"aliases": aliases}
        for k in ("tier", "description", "lifecycle"):
            if s.get(k) is not None:
                props[k] = scrub(s[k])
        b.node(sk, "Service", urn.norm_name(name), props)
        if s.get("team"):
            tk = urn.team_key(s["team"])
            b.node(tk, "Team", s["team"])
            b.edge(tk, "RESPONSIBLE_FOR", sk)
        for r in s.get("repos") or []:
            rk = urn.repo_key(r)
            if rk:
                b.edge(sk, "DEFINED_IN", rk)
        for i in s.get("images") or []:
            ik = urn.image_key(i)
            if ik:
                b.edge(sk, "BUILDS", ik)
    return b
