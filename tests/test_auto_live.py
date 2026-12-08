"""Auto mode over the wire, against fakes: a fake Cloud Asset Inventory reports a GKE cluster whose control
plane is a fake kube-apiserver served over real TLS with its own CA. Strata must discover the cluster, trust
exactly that CA, authenticate with a Google access token, and never leak the token or keep the CA file.

What this does NOT prove: that a real GKE control plane accepts the token (it does for gcloud, which sends the
same kind of token), or the exact shape of every real CAI cluster asset. See docs/STATUS.md.
"""

from __future__ import annotations

import base64
import datetime as dt
import glob
import ipaddress
import json
import os
import ssl
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from google.auth.credentials import Credentials

from strata.discovery import ClusterSpec, GkeClient
from strata.pipeline import run_pipeline
from strata.store import Store
from test_live_sources import TOKEN, KubeHandler, _send

SCOPE = "projects/acme-prod"


# ------------------------------------------------------------------ certificates

def _ca(name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                         content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA256()))
    return key, cert


def _leaf(ca_key, ca_cert):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kube-apiserver")]))
            .issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return key, cert


def _pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    ca_key, ca = _ca("cluster-ca")
    _, other_ca = _ca("some-other-ca")
    key, leaf = _leaf(ca_key, ca)
    (d / "tls.crt").write_bytes(_pem(leaf))
    (d / "tls.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    return {"dir": d, "ca_b64": base64.b64encode(_pem(ca)).decode(), "other_b64": base64.b64encode(_pem(other_ca)).decode()}


class _Srv:
    def __init__(self, handler, tls_dir=None):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.httpd.requests = []
        if tls_dir:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(tls_dir / "tls.crt"), str(tls_dir / "tls.key"))
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.t = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.t.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()

    @property
    def hostport(self):
        return f"127.0.0.1:{self.httpd.server_address[1]}"


# ------------------------------------------------------------------ fake CAI

def _cai_handler(assets):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            self.server.requests.append({"path": u.path, "query": q})
            if not u.path.startswith("/v1/projects/acme-prod/assets"):
                return _send(self, 404, {"error": {"code": 404, "message": "nf"}})
            from google.cloud import asset_v1
            ct = (q.get("contentType") or [""])[0]
            if ct in ("IAM_POLICY", str(int(asset_v1.ContentType.IAM_POLICY))):
                return _send(self, 200, {"assets": []})
            types = q.get("assetTypes") or []
            return _send(self, 200, {"assets": [a for a in assets if not types or a["assetType"] in types]})
    return H


def _cluster_asset(hostport, ca_b64):
    return {"name": "//container.googleapis.com/projects/acme-prod/locations/europe-west1/clusters/live-1",
            "assetType": "container.googleapis.com/Cluster",
            "resource": {"data": {"name": "live-1", "status": "RUNNING", "endpoint": hostport,
                                  "masterAuth": {"clusterCaCertificate": ca_b64},
                                  "workloadIdentityConfig": {"workloadPool": "acme-prod.svc.id.goog"}}}}


class FakeCreds(Credentials):
    """Stands in for ADC / Workload Identity: hands out TOKEN after a refresh."""

    def __init__(self, valid=False):
        super().__init__()
        self.refreshes = 0
        self.token = TOKEN if valid else None

    def refresh(self, request):
        self.refreshes += 1
        self.token = TOKEN


def _ca_files() -> set[str]:
    return set(glob.glob(os.path.join(tempfile.gettempdir(), "strata-ca-*")))


def _cfg(tmp_path, cai, **discovery):
    return {"mode": "auto", "_base": str(tmp_path),
            "discovery": {"scopes": [SCOPE], "api_endpoint": f"http://{cai.hostport}", "dns": False, **discovery}}


# ------------------------------------------------------------------ tests

def test_auto_mode_discovers_and_reads_a_cluster_over_tls(pki, tmp_path):
    before = _ca_files()
    with _Srv(KubeHandler, pki["dir"]) as kube:
        asset = _cluster_asset(kube.hostport, pki["ca_b64"])
        with _Srv(_cai_handler([asset])) as cai:
            creds = FakeCreds()
            st = Store(str(tmp_path / "live.db"))
            rep = run_pipeline(_cfg(tmp_path, cai), st, credentials=creds)
            kube_reqs, cai_reqs = list(kube.httpd.requests), list(cai.httpd.requests)
    res = {s.owner: s for s in rep.sources}
    assert rep.ok, rep.as_dict()
    assert res["k8s:live-1"].ok and res["gcp:projects/acme-prod"].ok
    # discovery asked CAI for the two discovery types only
    disc = [r for r in cai_reqs if r["query"].get("assetTypes")]
    assert disc and set(disc[0]["query"]["assetTypes"]) == {"container.googleapis.com/Cluster", "dns.googleapis.com/ManagedZone"}
    # every apiserver call carried the Google token as a bearer token
    assert kube_reqs and all(r["auth"] == f"Bearer {TOKEN}" for r in kube_reqs)
    assert creds.refreshes >= 1
    pods = st.find_nodes(kind="k8s.Pod", observed_only=True, limit=50)
    assert len(pods) == 5 and all(p.key.startswith("k8s:live-1/") for p in pods)
    cov = next(o for o in st.owners() if o["owner"] == "k8s:live-1")["meta"]["coverage"]
    assert cov["rbac.authorization.k8s.io/v1/clusterroles"] == "forbidden"
    # the k8s node links to the GKE cluster asset; the inferred service 'web' comes from label app=web
    assert st.get_node("service:web") and st.get_node("service:web").props["inferred"] is True
    assert _ca_files() == before  # the CA file was removed
    st.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    st.close()
    raw = (tmp_path / "live.db").read_bytes()
    assert TOKEN.encode() not in raw and pki["ca_b64"].encode() not in raw


def test_wrong_ca_is_refused_and_nothing_leaks(pki, tmp_path):
    before = _ca_files()
    with _Srv(KubeHandler, pki["dir"]) as kube:
        asset = _cluster_asset(kube.hostport, pki["other_b64"])  # CAI reports a CA that did not sign the server
        with _Srv(_cai_handler([asset])) as cai:
            st = Store(str(tmp_path / "bad.db"))
            rep = run_pipeline(_cfg(tmp_path, cai), st, credentials=FakeCreds())
            kube_reqs = list(kube.httpd.requests)
    res = {s.owner: s for s in rep.sources}
    assert not res["k8s:live-1"].ok and "SSL" in res["k8s:live-1"].error.upper()
    assert res["gcp:projects/acme-prod"].ok  # one bad cluster never stops the rest
    assert kube_reqs == []  # the TLS handshake failed before any request (and before the token was sent)
    row = next(o for o in st.owners() if o["owner"] == "k8s:live-1")
    assert TOKEN not in (row["last_error"] or "") and TOKEN not in json.dumps(rep.as_dict())
    assert _ca_files() == before
    st.close()


def test_unreachable_cluster_fails_alone(pki, tmp_path):
    asset = _cluster_asset("127.0.0.1:1", pki["ca_b64"])  # nothing listens on port 1
    with _Srv(_cai_handler([asset])) as cai:
        st = Store(str(tmp_path / "down.db"))
        rep = run_pipeline(_cfg(tmp_path, cai), st, credentials=FakeCreds())
    res = {s.owner: s for s in rep.sources}
    assert not res["k8s:live-1"].ok and res["gcp:projects/acme-prod"].ok and not rep.ok
    st.close()


def test_discovery_permission_denied_is_reported_not_fatal(tmp_path):
    class Deny(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.server.requests.append(self.path)
            _send(self, 403, {"error": {"code": 403, "message": "denied", "status": "PERMISSION_DENIED"}})

    with _Srv(Deny) as cai:
        st = Store(str(tmp_path / "deny.db"))
        rep = run_pipeline(_cfg(tmp_path, cai), st, credentials=FakeCreds())
    assert not rep.ok and rep.discovery[0]["ok"] is False and "denied" in rep.discovery[0]["error"].lower()
    assert next(o for o in st.owners() if o["owner"] == f"discover:{SCOPE}")["last_error"]
    st.close()


def test_dns_endpoint_uses_public_trust_and_ip_endpoints_use_the_cluster_ca(pki):
    spec = ClusterSpec("p", "eu", "c", "RUNNING", {"dns": "gke-abc.eu.gke.goog", "public": "34.1.1.1"},
                       pki["ca_b64"], None, "c")
    with GkeClient(spec, "dns", FakeCreds(valid=True)) as api:
        assert api.configuration.host == "https://gke-abc.eu.gke.goog" and not api.configuration.ssl_ca_cert
        assert api.configuration.verify_ssl is True
    with GkeClient(spec, "public", FakeCreds(valid=True)) as api:
        path = api.configuration.ssl_ca_cert
        assert api.configuration.host == "https://34.1.1.1" and os.path.exists(path)
    assert not os.path.exists(path)


def test_token_is_refreshed_when_it_expires(pki):
    with _Srv(KubeHandler, pki["dir"]) as kube:
        spec = ClusterSpec("acme-prod", "eu", "c", "RUNNING", {"public": kube.hostport}, pki["ca_b64"], None, "c")
        creds = FakeCreds(valid=True)
        with GkeClient(spec, "public", creds) as api:
            from strata.connectors.kubernetes.source import LiveKubeSource
            src = LiveKubeSource(api_client=api)
            src._get("/api")
            creds.token = None  # expired mid-run
            src._get("/api")
        assert creds.refreshes == 1
        assert all(r["auth"] == f"Bearer {TOKEN}" for r in kube.httpd.requests)
