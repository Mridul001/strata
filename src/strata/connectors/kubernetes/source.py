"""Where Kubernetes objects come from.

FixtureKubeSource - `kubectl get ... -o json|yaml` dumps on disk (offline / snapshot mode).
LiveKubeSource    - the API server, via the official `kubernetes` client for auth (kubeconfig,
                    in-cluster, GKE exec plugin), with our own discovery + paginated LIST so that:
                      * every served resource incl. CRDs is covered (discovery-driven),
                      * Secrets are fetched as PartialObjectMetadataList - their data never leaves
                        the API server,
                      * RBAC denials degrade coverage instead of failing the sync.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any

from ..files import flatten_k8s_lists, load_documents
from .mapper import SKIP_KINDS

log = logging.getLogger(__name__)

METADATA_ONLY_ACCEPT = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json"
DEFAULT_METADATA_ONLY = ("secrets",)
SKIP_GROUPS = ("metrics.k8s.io", "events.k8s.io", "coordination.k8s.io", "authentication.k8s.io",
               "authorization.k8s.io")


@dataclass
class KubeInventory:
    objects: list[dict[str, Any]]
    server: str | None = None
    coverage: dict[str, str] = field(default_factory=dict)  # "group/version/resource" -> ok|forbidden|error:...


class FixtureKubeSource:
    def __init__(self, path: str, server: str | None = None):
        self.path = path
        self.server = server

    def load(self) -> KubeInventory:
        objs = list(flatten_k8s_lists(load_documents(self.path)))
        return KubeInventory(objs, self.server, {"fixture": "ok"})


class KubeApiError(Exception):
    def __init__(self, status: int, path: str, body: str = ""):
        super().__init__(f"HTTP {status} for {path}")
        self.status = status
        self.path = path
        self.body = body[:500]


class LiveKubeSource:
    def __init__(self, *, context: str | None = None, kubeconfig: str | None = None, in_cluster: bool = False,
                 namespace: str | None = None, page_size: int = 500, timeout: float = 30.0,
                 metadata_only: tuple[str, ...] = DEFAULT_METADATA_ONLY, include_groups: list[str] | None = None,
                 exclude_resources: list[str] | None = None, api_client: Any = None):
        self.context = context
        self.kubeconfig = kubeconfig
        self.in_cluster = in_cluster
        self.namespace = namespace
        self.page_size = page_size
        self.timeout = timeout
        self.metadata_only = set(metadata_only)
        self.include_groups = include_groups
        self.exclude_resources = set(exclude_resources or [])
        self._api = api_client

    # -- client -----------------------------------------------------------------

    def _client(self) -> Any:
        if self._api is not None:
            return self._api
        from kubernetes import client, config  # lazy: fixture mode needs no k8s deps

        if self.in_cluster:
            config.load_incluster_config()
            self._api = client.ApiClient()
        else:
            self._api = config.new_client_from_config(config_file=self.kubeconfig, context=self.context)
        return self._api

    def _get(self, path: str, query: list[tuple[str, Any]] | None = None, accept: str = "application/json") -> dict:
        api = self._client()
        method, url, headers, _body, _post = api.param_serialize(
            "GET", path, query_params=query or [], header_params={"Accept": accept}, auth_settings=["BearerToken"]
        )
        try:
            resp = api.call_api(method, url, header_params=headers, _request_timeout=self.timeout)
            resp.read()
        except Exception as exc:  # urllib3 / ApiException
            status = getattr(exc, "status", None)
            if status:
                raise KubeApiError(int(status), path, str(getattr(exc, "body", ""))) from exc
            raise
        status = getattr(resp, "status", 200)
        data = resp.data
        if status >= 400:
            raise KubeApiError(status, path, data.decode("utf-8", "replace") if isinstance(data, bytes) else str(data))
        return json.loads(data)

    # -- discovery --------------------------------------------------------------

    def discover(self) -> list[dict[str, Any]]:
        """Return [{group, version, resource, kind, namespaced, path_prefix}] for listable resources."""
        out: list[dict[str, Any]] = []
        gvs: list[tuple[str, str, str]] = []  # (group, version, prefix)
        for v in self._get("/api").get("versions", []):
            gvs.append(("core", v, f"/api/{v}"))
        for g in self._get("/apis").get("groups", []):
            name = g.get("name")
            if name in SKIP_GROUPS or (self.include_groups and name not in self.include_groups):
                continue
            pv = (g.get("preferredVersion") or {}).get("groupVersion") or (g.get("versions") or [{}])[0].get("groupVersion")
            if pv:
                gvs.append((name, pv.split("/", 1)[1], f"/apis/{pv}"))
        for group, version, prefix in gvs:
            try:
                rl = self._get(prefix)
            except KubeApiError as e:
                log.warning("discovery failed for %s: %s", prefix, e)
                continue
            for r in rl.get("resources", []):
                if "/" in r.get("name", "") or "list" not in (r.get("verbs") or []):
                    continue
                if r.get("kind") in SKIP_KINDS or r["name"] in self.exclude_resources:
                    continue
                out.append({"group": group, "version": version, "resource": r["name"], "kind": r["kind"],
                            "namespaced": bool(r.get("namespaced")), "prefix": prefix})
        return out

    # -- list -------------------------------------------------------------------

    def _list(self, res: dict[str, Any]) -> list[dict[str, Any]]:
        if self.namespace and res["namespaced"]:
            path = f"{res['prefix']}/namespaces/{self.namespace}/{res['resource']}"
        else:
            path = f"{res['prefix']}/{res['resource']}"
        metadata_only = res["resource"] in self.metadata_only and res["group"] == "core"
        accept = METADATA_ONLY_ACCEPT if metadata_only else "application/json"
        api_version = res["version"] if res["group"] == "core" else f"{res['group']}/{res['version']}"
        items: list[dict[str, Any]] = []
        cont: str | None = None
        while True:
            q: list[tuple[str, Any]] = [("limit", self.page_size)]
            if cont:
                q.append(("continue", cont))
            page = self._get(path, q, accept)
            for it in page.get("items") or []:
                if metadata_only:
                    it = {"metadata": it.get("metadata") or {}, "type": it.get("type")}
                it["kind"] = res["kind"]  # list items from the API omit kind/apiVersion
                it["apiVersion"] = api_version
                items.append(it)
            cont = (page.get("metadata") or {}).get("continue")
            if not cont:
                break
        return items

    def load(self) -> KubeInventory:
        api = self._client()
        server = getattr(getattr(api, "configuration", None), "host", None)
        inv = KubeInventory([], server)
        for res in self.discover():
            gvr = f"{res['group']}/{res['version']}/{res['resource']}"
            try:
                inv.objects.extend(self._list(res))
                inv.coverage[gvr] = "ok"
            except KubeApiError as e:
                inv.coverage[gvr] = "forbidden" if e.status == 403 else f"error:{e.status}"
                log.warning("list %s failed: %s", gvr, e)
        return inv
