"""Where GCP inventory comes from.

FixtureGcpSource - a `gcloud asset export`/`list` style JSON/NDJSON file (+ optional DNS records file).
LiveGcpSource    - Cloud Asset Inventory `ListAssets` (RESOURCE and IAM_POLICY content types) over the
                   official client, plus Cloud DNS `rrsets` (CAI does not carry record data).
                   Required roles: roles/cloudasset.viewer (+ roles/dns.reader). Read-only.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable

from ..files import load_documents

log = logging.getLogger(__name__)


@dataclass
class GcpInventory:
    assets: list[dict[str, Any]]  # CAI Asset JSON (camelCase): name, assetType, resource.data, iamPolicy
    dns_records: list[dict[str, Any]] = field(default_factory=list)  # {project, zone, name, type, ttl, rrdatas}
    coverage: dict[str, str] = field(default_factory=dict)


def _flatten(docs) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for d in docs:
        if isinstance(d, list):
            out += [x for x in d if isinstance(x, dict)]
        elif isinstance(d, dict):
            if isinstance(d.get("assets"), list):
                out += d["assets"]
            elif isinstance(d.get("records"), list):
                out += d["records"]
            else:
                out.append(d)
    return out


class FixtureGcpSource:
    def __init__(self, assets_path: str, dns_path: str | None = None):
        self.assets_path = assets_path
        self.dns_path = dns_path

    def load(self) -> GcpInventory:
        assets = _flatten(load_documents(self.assets_path))
        dns = _flatten(load_documents(self.dns_path)) if self.dns_path else []
        return GcpInventory(assets, dns, {"fixture": "ok"})


def merge_assets(resources: list[dict[str, Any]], policies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """CAI returns RESOURCE and IAM_POLICY separately; join them by asset name."""
    by_name: dict[str, dict[str, Any]] = {}
    for a in resources:
        by_name[a["name"]] = dict(a)
    for p in policies:
        if p.get("iamPolicy"):
            by_name.setdefault(p["name"], {"name": p["name"], "assetType": p.get("assetType")})["iamPolicy"] = p["iamPolicy"]
    return list(by_name.values())


class LiveGcpSource:
    def __init__(self, *, scope: str, asset_types: list[str] | None = None, dns_projects: list[str] | None = None,
                 page_size: int = 1000, api_endpoint: str | None = None, credentials: Any = None,
                 dns_base_url: str = "https://dns.googleapis.com/dns/v1", session_factory: Callable[[], Any] | None = None):
        self.scope = scope  # organizations/N | folders/N | projects/ID
        self.asset_types = asset_types or []
        self.dns_projects = dns_projects or []
        self.page_size = page_size
        self.api_endpoint = api_endpoint
        self.credentials = credentials
        self.dns_base_url = dns_base_url.rstrip("/")
        self.session_factory = session_factory

    def _asset_client(self) -> Any:
        from google.cloud import asset_v1

        opts = {"api_endpoint": self.api_endpoint} if self.api_endpoint else None
        return asset_v1.AssetServiceClient(credentials=self.credentials, transport="rest", client_options=opts)

    def _list(self, client: Any, content_type: Any) -> list[dict[str, Any]]:
        from google.protobuf.json_format import MessageToDict

        req = {"parent": self.scope, "content_type": content_type, "page_size": self.page_size,
               "asset_types": self.asset_types}
        return [MessageToDict(type(a).pb(a)) for a in client.list_assets(request=req)]

    def _session(self) -> Any:
        if self.session_factory:
            return self.session_factory()
        import google.auth
        from google.auth.transport.requests import AuthorizedSession

        creds = self.credentials
        if creds is None:
            creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform.read-only"])
        return AuthorizedSession(creds)

    def _paged(self, session: Any, url: str, field_name: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        token = None
        while True:
            params = {"pageToken": token} if token else {}
            r = session.get(url, params=params, timeout=30)
            r.raise_for_status()
            body = r.json()
            out += body.get(field_name) or []
            token = body.get("nextPageToken")
            if not token:
                return out

    def load_dns(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        if not self.dns_projects:
            return records
        s = self._session()
        for project in self.dns_projects:
            for z in self._paged(s, f"{self.dns_base_url}/projects/{project}/managedZones", "managedZones"):
                for rr in self._paged(s, f"{self.dns_base_url}/projects/{project}/managedZones/{z['name']}/rrsets", "rrsets"):
                    records.append({"project": project, "zone": z["name"], "name": rr.get("name"),
                                    "type": rr.get("type"), "ttl": rr.get("ttl"), "rrdatas": rr.get("rrdatas") or []})
        return records

    def load(self) -> GcpInventory:
        from google.cloud import asset_v1

        client = self._asset_client()
        cov: dict[str, str] = {}
        resources = self._list(client, asset_v1.ContentType.RESOURCE)
        cov["cai:RESOURCE"] = "ok"
        try:
            policies = self._list(client, asset_v1.ContentType.IAM_POLICY)
            cov["cai:IAM_POLICY"] = "ok"
        except Exception as e:  # missing permission should degrade, not fail
            log.warning("IAM policy listing failed: %s", e)
            policies = []
            cov["cai:IAM_POLICY"] = f"error:{type(e).__name__}"
        try:
            dns = self.load_dns()
            if self.dns_projects:
                cov["dns:rrsets"] = "ok"
        except Exception as e:
            log.warning("DNS listing failed: %s", e)
            dns = []
            cov["dns:rrsets"] = f"error:{type(e).__name__}"
        return GcpInventory(merge_assets(resources, policies), dns, cov)
