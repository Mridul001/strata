from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from strata.pipeline import load_config, run_pipeline
from strata.query import QueryEngine
from strata.store import Store

ESTATE = Path(__file__).parent / "fixtures" / "estate"

# Secrets planted in the fixture estate. None of them may ever be stored, projected or served.
PLANTED_SECRETS = [
    "STRIPE-FAKE-LIVE-KEY-51HxFAKEFAKE00",             # env literal + last-applied annotation
    "ghp_FAKEtoken1234567890abcdefghijklmnopqrst",     # container arg
    "U3VwZXJTZWNyZXREYlBhc3N3b3JkIQ==",               # Secret.data
    "PlainSecretValueThatMustNeverLeak",               # Secret.stringData
    "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tRkFLRQ==",   # TLS key
    "ConfigMapPassw0rd",                               # password inside a ConfigMap URL
    "ya29.FAKEaccessTokenThatMustNotLeak123456",       # GCE startup-script metadata
    "TfRootPassw0rd!", "TfUserPassw0rd!", "OutputRootPassw0rd!",  # Terraform sensitive attrs/outputs
    "FAKECLIENTKEYMATERIAL",                           # GKE master_auth in TF state
    "ewogICJ0eXBlIjogInNlcnZpY2VfYWNjb3VudCIs",       # SA private key in TF state
]


@pytest.fixture(scope="session")
def estate_cfg():
    return load_config(str(ESTATE / "strata.yaml"))


@pytest.fixture(scope="session")
def estate_db(tmp_path_factory, estate_cfg):
    """The full estate ingested into an on-disk store (path)."""
    path = tmp_path_factory.mktemp("estate") / "strata.db"
    st = Store(str(path))
    rep = run_pipeline(estate_cfg, st)
    assert rep.ok, rep.as_dict()
    st.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    st.close()
    return path


@pytest.fixture(scope="session")
def estate_store(estate_db):
    return Store(str(estate_db), readonly=True)


@pytest.fixture(scope="session")
def engine(estate_store):
    return QueryEngine(estate_store)


@pytest.fixture
def estate_copy(tmp_path):
    """A writable copy of the estate directory (to mutate fixtures per test)."""
    dst = tmp_path / "estate"
    shutil.copytree(ESTATE, dst)
    return dst


@pytest.fixture(scope="session", autouse=True)
def _no_network():
    """Every test is offline: any attempt to reach a non-loopback address fails the test loudly
    (fake servers on 127.0.0.1 are fine). Guards against a code path quietly calling a real cloud API.
    Session-scoped and autouse, so it is in place before the session and module fixtures that ingest."""
    import socket

    def local(host) -> bool:
        return isinstance(host, str) and (host in ("localhost", "::1") or host.startswith("127."))

    real_connect, real_gai = socket.socket.connect, socket.getaddrinfo

    def connect(self, addr):
        if isinstance(addr, tuple) and not local(addr[0]):
            raise OSError(f"test tried to reach the network: {addr!r}")
        return real_connect(self, addr)

    def getaddrinfo(host, *a, **kw):
        if not local(host if isinstance(host, str) else str(host)):
            raise OSError(f"test tried to resolve {host!r}")
        return real_gai(host, *a, **kw)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(socket.socket, "connect", connect)
        mp.setattr(socket, "getaddrinfo", getaddrinfo)
        yield
