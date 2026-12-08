"""Live connectors against local fake servers (no cloud access needed).

These verify the wire behaviour we rely on: discovery, pagination, auth header, metadata-only
Secret listing, RBAC denial -> degraded coverage, CAI REST paging and DNS paging. They do NOT
prove compatibility with a real GKE API server / CAI (see docs/STATUS.md).
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from strata.connectors.gcp.mapper import GcpMapper, GcpOptions
from strata.connectors.gcp.source import LiveGcpSource
from strata.connectors.kubernetes.mapper import KubeMapper, KubeOptions
from strata.connectors.kubernetes.source import METADATA_ONLY_ACCEPT, LiveKubeSource

TOKEN = "test-token-0123456789"


class _Server:
    def __init__(self, handler_cls):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.httpd.requests = []
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    @property
    def requests(self):
        return self.httpd.requests


def _send(h, status, body):
    raw = json.dumps(body).encode()
    h.send_response(status)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(raw)))
    h.end_headers()
    h.wfile.write(raw)


# ------------------------------------------------------------------ fake kube-apiserver

PODS = [{"metadata": {"name": f"p{i}", "namespace": "default", "labels": {"app": "web"}},
         "spec": {"nodeName": "n1", "containers": [{"name": "c", "image": "nginx:1",
                                                    "env": [{"name": "TOKEN", "value": "STRIPE-FAKE-LIVE-KEY-51HxFAKEFAKE00"}]}]},
         "status": {"podIP": f"10.0.0.{i}"}} for i in range(1, 6)]


class KubeHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        self.server.requests.append({"path": u.path, "query": q, "accept": self.headers.get("Accept"),
                                     "auth": self.headers.get("Authorization")})
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return _send(self, 401, {"kind": "Status", "code": 401})
        routes = {
            "/api": {"versions": ["v1"]},
            "/apis": {"groups": [
                {"name": "apps", "preferredVersion": {"groupVersion": "apps/v1"}},
                {"name": "cert-manager.io", "preferredVersion": {"groupVersion": "cert-manager.io/v1"}},
                {"name": "rbac.authorization.k8s.io", "preferredVersion": {"groupVersion": "rbac.authorization.k8s.io/v1"}},
                {"name": "metrics.k8s.io", "preferredVersion": {"groupVersion": "metrics.k8s.io/v1beta1"}},
            ]},
            "/api/v1": {"resources": [
                {"name": "pods", "kind": "Pod", "namespaced": True, "verbs": ["get", "list", "watch"]},
                {"name": "pods/log", "kind": "Pod", "namespaced": True, "verbs": ["get"]},
                {"name": "secrets", "kind": "Secret", "namespaced": True, "verbs": ["list"]},
                {"name": "events", "kind": "Event", "namespaced": True, "verbs": ["list"]},
                {"name": "bindings", "kind": "Binding", "namespaced": True, "verbs": ["create"]},
            ]},
            "/apis/apps/v1": {"resources": [{"name": "deployments", "kind": "Deployment", "namespaced": True, "verbs": ["list"]}]},
            "/apis/cert-manager.io/v1": {"resources": [{"name": "certificates", "kind": "Certificate", "namespaced": True, "verbs": ["list"]}]},
            "/apis/rbac.authorization.k8s.io/v1": {"resources": [{"name": "clusterroles", "kind": "ClusterRole", "namespaced": False, "verbs": ["list"]}]},
            "/apis/apps/v1/deployments": {"items": [{"metadata": {"name": "web", "namespace": "default"},
                                                     "spec": {"template": {"metadata": {"labels": {"app": "web"}}, "spec": {"containers": [{"name": "c", "image": "nginx:1"}]}}}}]},
            "/apis/cert-manager.io/v1/certificates": {"items": [{"metadata": {"name": "tls", "namespace": "default"},
                                                                 "status": {"conditions": [{"type": "Ready", "status": "True"}]}}]},
        }
        if u.path == "/apis/rbac.authorization.k8s.io/v1/clusterroles":
            return _send(self, 403, {"kind": "Status", "code": 403, "reason": "Forbidden"})
        if u.path == "/api/v1/events":
            return _send(self, 500, {"never": "listed"})
        if u.path == "/api/v1/pods":
            limit = int(q["limit"][0])
            start = int(q.get("continue", ["0"])[0])
            page = PODS[start:start + limit]
            nxt = start + limit
            return _send(self, 200, {"items": page, "metadata": {"continue": str(nxt) if nxt < len(PODS) else ""}})
        if u.path == "/api/v1/secrets":
            item = {"metadata": {"name": "db", "namespace": "default"}, "type": "Opaque"}
            if "PartialObjectMetadataList" not in (self.headers.get("Accept") or ""):
                item["data"] = {"password": "U3VwZXJTZWNyZXREYlBhc3N3b3JkIQ=="}
            return _send(self, 200, {"kind": "PartialObjectMetadataList", "items": [item]})
        if u.path in routes:
            return _send(self, 200, routes[u.path])
        return _send(self, 404, {"kind": "Status", "code": 404})


def _kubeconfig(tmp_path, server):
    cfg = {"apiVersion": "v1", "kind": "Config", "current-context": "test",
           "clusters": [{"name": "test", "cluster": {"server": server}}],
           "users": [{"name": "u", "user": {"token": TOKEN}}],
           "contexts": [{"name": "test", "context": {"cluster": "test", "user": "u"}}]}
    p = tmp_path / "kubeconfig"
    p.write_text(json.dumps(cfg))
    return str(p)


def test_live_kube_discovery_pagination_and_coverage(tmp_path):
    with _Server(KubeHandler) as srv:
        src = LiveKubeSource(kubeconfig=_kubeconfig(tmp_path, srv.url), context="test", page_size=2)
        inv = src.load()
        reqs = srv.requests
    kinds = sorted(o["kind"] for o in inv.objects)
    assert kinds == ["Certificate", "Deployment"] + ["Pod"] * 5 + ["Secret"]
    # pagination: 5 pods with limit=2 -> 3 pages
    pod_pages = [r for r in reqs if r["path"] == "/api/v1/pods"]
    assert len(pod_pages) == 3 and pod_pages[0]["query"]["limit"] == ["2"]
    # every request authenticated
    assert all(r["auth"] == f"Bearer {TOKEN}" for r in reqs)
    # skipped: subresources, non-listable, skipped kinds/groups
    paths = {r["path"] for r in reqs}
    assert "/api/v1/events" not in paths and "/apis/metrics.k8s.io/v1beta1" not in paths
    # RBAC denial degrades coverage instead of failing
    assert inv.coverage["rbac.authorization.k8s.io/v1/clusterroles"] == "forbidden"
    assert inv.coverage["core/v1/pods"] == "ok"
    # list items get kind + apiVersion
    cert = next(o for o in inv.objects if o["kind"] == "Certificate")
    assert cert["apiVersion"] == "cert-manager.io/v1"
    assert inv.server == srv.url


def test_live_kube_secrets_are_metadata_only(tmp_path):
    with _Server(KubeHandler) as srv:
        inv = LiveKubeSource(kubeconfig=_kubeconfig(tmp_path, srv.url), context="test").load()
        sec_req = next(r for r in srv.requests if r["path"] == "/api/v1/secrets")
    assert sec_req["accept"] == METADATA_ONLY_ACCEPT
    secret = next(o for o in inv.objects if o["kind"] == "Secret")
    assert "data" not in secret and secret["metadata"]["name"] == "db"
    batch = KubeMapper(KubeOptions(cluster="t")).map(inv.objects, server=inv.server, coverage=inv.coverage)
    assert "STRIPE-FAKE-LIVE-KEY" not in json.dumps(batch.to_envelope())
    assert batch.meta["coverage"]["rbac.authorization.k8s.io/v1/clusterroles"] == "forbidden"


def test_live_kube_bad_token_raises(tmp_path):
    cfg = json.loads(open(_kubeconfig(tmp_path, "http://x")).read())
    with _Server(KubeHandler) as srv:
        cfg["clusters"][0]["cluster"]["server"] = srv.url
        cfg["users"][0]["user"]["token"] = "wrong"
        p = tmp_path / "bad"
        p.write_text(json.dumps(cfg))
        with pytest.raises(Exception):
            LiveKubeSource(kubeconfig=str(p), context="test").load()


# ------------------------------------------------------------------ fake Cloud Asset Inventory (REST)

CAI_RESOURCES = [
    {"name": f"//storage.googleapis.com/bucket-{i}", "assetType": "storage.googleapis.com/Bucket",
     "resource": {"version": "v1", "data": {"name": f"bucket-{i}"}, "parent": "//cloudresourcemanager.googleapis.com/projects/42"}}
    for i in range(5)
]
CAI_POLICIES = [{"name": "//storage.googleapis.com/bucket-0", "assetType": "storage.googleapis.com/Bucket",
                 "iamPolicy": {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}}]


class CaiHandler(BaseHTTPRequestHandler):
    deny_iam = False

    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        self.server.requests.append({"path": u.path, "query": q})
        if not u.path.startswith("/v1/projects/acme-prod/assets"):
            return _send(self, 404, {"error": {"code": 404, "message": "nf"}})
        from google.cloud import asset_v1
        ct = (q.get("contentType") or [""])[0]  # the REST transport sends enums as ints ($alt=json;enum-encoding=int)
        if ct in ("IAM_POLICY", str(int(asset_v1.ContentType.IAM_POLICY))):
            if type(self).deny_iam:
                return _send(self, 403, {"error": {"code": 403, "message": "denied", "status": "PERMISSION_DENIED"}})
            return _send(self, 200, {"assets": CAI_POLICIES})
        size = int((q.get("pageSize") or ["1000"])[0])
        start = int((q.get("pageToken") or ["0"])[0] or 0)
        page = CAI_RESOURCES[start:start + size]
        body = {"assets": page}
        if start + size < len(CAI_RESOURCES):
            body["nextPageToken"] = str(start + size)
        return _send(self, 200, body)


def _cai(srv, **kw):
    from google.auth.credentials import AnonymousCredentials
    return LiveGcpSource(scope="projects/acme-prod", page_size=2, api_endpoint=srv.url,
                         credentials=AnonymousCredentials(), **kw)


def test_live_cai_paging_and_policy_merge():
    CaiHandler.deny_iam = False
    with _Server(CaiHandler) as srv:
        inv = _cai(srv).load()
        reqs = srv.requests
    assert sorted(a["name"] for a in inv.assets) == sorted(a["name"] for a in CAI_RESOURCES)
    assert sum(1 for r in reqs if r["query"].get("contentType", [""])[0] in ("RESOURCE", "1")) == 3  # 5 items / page 2
    b0 = next(a for a in inv.assets if a["name"].endswith("bucket-0"))
    assert b0["iamPolicy"]["bindings"][0]["members"] == ["allUsers"]
    assert b0["resource"]["data"] == {"name": "bucket-0"}
    assert inv.coverage == {"cai:RESOURCE": "ok", "cai:IAM_POLICY": "ok"}
    batch = GcpMapper(GcpOptions("projects/acme-prod")).map(inv.assets, inv.dns_records, inv.coverage)
    assert [i.kind for i in batch.issues] == ["public-access"]


def test_live_cai_iam_denied_degrades():
    CaiHandler.deny_iam = True
    try:
        with _Server(CaiHandler) as srv:
            inv = _cai(srv).load()
    finally:
        CaiHandler.deny_iam = False
    assert len(inv.assets) == 5
    assert inv.coverage["cai:IAM_POLICY"].startswith("error:")


class _Resp:
    def __init__(self, body):
        self.body = body

    def raise_for_status(self):
        pass

    def json(self):
        return self.body


class FakeDnsSession:
    def __init__(self):
        self.calls = []

    def get(self, url, params=None, timeout=None):
        self.calls.append((url, dict(params or {})))
        tok = (params or {}).get("pageToken")
        if url.endswith("/managedZones"):
            return _Resp({"managedZones": [{"name": "z1"}]})
        if not tok:
            return _Resp({"rrsets": [{"name": "a.acme.dev.", "type": "A", "ttl": 60, "rrdatas": ["1.2.3.4"]}], "nextPageToken": "t2"})
        return _Resp({"rrsets": [{"name": "b.acme.dev.", "type": "CNAME", "rrdatas": ["a.acme.dev."]}]})


def test_live_dns_paging():
    s = FakeDnsSession()
    src = LiveGcpSource(scope="projects/acme-prod", dns_projects=["acme-prod"], session_factory=lambda: s)
    recs = src.load_dns()
    assert [r["name"] for r in recs] == ["a.acme.dev.", "b.acme.dev."]
    assert recs[0]["project"] == "acme-prod" and recs[0]["zone"] == "z1"
    assert s.calls[-1][1] == {"pageToken": "t2"}
