"""Terraform state (format v4) -> facts.

Terraform state contains plaintext secrets (DB passwords, SA private keys...). We therefore:
  * store only an attribute ALLOWLIST (never the full attribute map),
  * drop every attribute path listed in `sensitive_attributes`,
  * drop any attribute whose name looks secret even if allowlisted,
  * scrub every stored string.

Edges: workspace -CONTAINS-> module -CONTAINS-> resource, resource -DEPENDS_ON-> resource,
managed resource -MANAGES-> GCP key (rendezvous with CAI), data source -REFERENCES-> GCP key,
workspace -DEFINED_IN-> repo (code plane).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from .. import urn
from ..model import Batch
from ..redact import scrub
from .files import load_documents

_ATTR_ALLOWLIST = {"id", "name", "project", "location", "region", "zone", "self_link", "labels", "machine_type",
                   "database_version", "tier", "email", "dns_name", "type", "network", "subnetwork", "topic",
                   "connection_name", "bucket", "managed_zone", "account_id", "display_name", "fqdn"}
_SECRETY = re.compile(r"(?i)(password|passwd|secret|private_key|token|credential|key_material|certificate_pem|"
                      r"client_key|auth_string|kubeconfig|master_auth)")

_ID_PATH_HOSTS = {
    "google_container_cluster": "container.googleapis.com",
    "google_container_node_pool": "container.googleapis.com",
    "google_redis_instance": "redis.googleapis.com",
    "google_pubsub_topic": "pubsub.googleapis.com",
    "google_pubsub_subscription": "pubsub.googleapis.com",
    "google_artifact_registry_repository": "artifactregistry.googleapis.com",
    "google_dns_managed_zone": "dns.googleapis.com",
}


def gcp_key_for(rtype: str, a: dict[str, Any]) -> str | None:
    """Map a google-provider resource to the same key the CAI connector produces."""
    if rtype.startswith("google_compute_") and a.get("self_link"):
        return urn.gcp_compute_key(a["self_link"])
    if rtype in _ID_PATH_HOSTS and str(a.get("id", "")).startswith("projects/"):
        return f"gcp:{_ID_PATH_HOSTS[rtype]}/{a['id']}"
    if rtype == "google_sql_database_instance" and a.get("name") and a.get("project"):
        return urn.cloudsql_key(a["project"], a["name"])
    if rtype == "google_storage_bucket" and a.get("name"):
        return urn.bucket_key(a["name"])
    if rtype == "google_service_account" and a.get("email"):
        return urn.gcp_sa_key(a["email"])
    if rtype == "google_dns_record_set" and a.get("project") and a.get("managed_zone") and a.get("name") and a.get("type"):
        return urn.dns_record_key(a["project"], a["managed_zone"], a["name"], a["type"])
    return None


def _sensitive_top_level(sensitive: list[Any]) -> set[str]:
    """`sensitive_attributes` is a list of paths: [[{"type":"get_attr","value":"password"}, ...], ...]
    (newer Terraform may use a flat list of strings). We drop the top-level attribute of each path."""
    out: set[str] = set()
    for path in sensitive or []:
        if isinstance(path, list) and path and isinstance(path[0], dict):
            if path[0].get("value"):
                out.add(str(path[0]["value"]))
        elif isinstance(path, str):
            out.add(path.split(".", 1)[0])
    return out


def safe_attributes(attrs: dict[str, Any], sensitive: list[Any]) -> dict[str, Any]:
    drop = _sensitive_top_level(sensitive)
    out = {}
    for k, v in (attrs or {}).items():
        if k not in _ATTR_ALLOWLIST or k in drop or _SECRETY.search(k):
            continue
        if v is None or v == "" or v == {} or v == []:
            continue
        out[k] = scrub(v)
    return out


def _index_suffix(index_key: Any) -> str:
    if index_key is None:
        return ""
    if isinstance(index_key, int):
        return f"[{index_key}]"
    return f'[{json.dumps(str(index_key))}]'


@dataclass
class TerraformOptions:
    workspace: str
    repo: str | None = None

    @property
    def owner(self) -> str:
        return f"tf:{self.workspace}"


def load_state(path: str) -> dict[str, Any]:
    for doc in load_documents(path):
        if isinstance(doc, dict) and "resources" in doc:
            return doc
    raise ValueError(f"no Terraform state found at {path}")


def map_state(state: dict[str, Any], opts: TerraformOptions) -> Batch:
    if int(state.get("version", 4)) != 4:
        raise ValueError(f"unsupported Terraform state version {state.get('version')}")
    b = Batch(owner=opts.owner, meta={"terraform_version": state.get("terraform_version"), "serial": state.get("serial")})
    ws = urn.tf_workspace_key(opts.workspace)
    b.node(ws, "tf.Workspace", opts.workspace, {"terraformVersion": state.get("terraform_version"),
                                                "serial": state.get("serial")})
    if opts.repo:
        rk = urn.repo_key(opts.repo)
        if rk:
            b.edge(ws, "DEFINED_IN", b.node(rk))

    base_to_keys: dict[str, list[str]] = {}
    pending_deps: list[tuple[str, str]] = []

    for res in state.get("resources") or []:
        mode, rtype, rname = res.get("mode", "managed"), res.get("type"), res.get("name")
        if not rtype or not rname:
            continue
        module = res.get("module") or ""
        parent = ws
        if module:
            # module.a.module.b["x"] -> chain of module nodes
            parts = re.findall(r'module\.[^.\[]+(?:\[[^\]]*\])?', module)
            acc = ""
            for p in parts:
                acc = f"{acc}.{p}" if acc else p
                mk = urn.tf_key(opts.workspace, acc)
                b.node(mk, "tf.Module", acc)
                b.edge(parent, "CONTAINS", mk)
                parent = mk
        base = (f"{module}." if module else "") + ("data." if mode == "data" else "") + f"{rtype}.{rname}"
        for inst in res.get("instances") or []:
            addr = base + _index_suffix(inst.get("index_key"))
            k = urn.tf_key(opts.workspace, addr)
            attrs = inst.get("attributes") or {}
            props = {"address": addr, "type": rtype, "mode": mode, "provider": res.get("provider"),
                     "attributes": safe_attributes(attrs, inst.get("sensitive_attributes") or [])}
            if inst.get("index_key") is not None:
                props["index_key"] = inst["index_key"]
            b.node(k, "tf.DataSource" if mode == "data" else "tf.Resource", addr, props)
            b.edge(parent, "CONTAINS", k)
            base_to_keys.setdefault(base, []).append(k)
            target = gcp_key_for(rtype, attrs)
            if target:
                b.node(target)
                b.edge(k, "REFERENCES" if mode == "data" else "MANAGES", target)
            for dep in inst.get("dependencies") or []:
                pending_deps.append((k, dep))

    for k, dep in pending_deps:
        for dk in base_to_keys.get(dep, []):
            b.edge(k, "DEPENDS_ON", dk)
        if dep not in base_to_keys:
            b.issue("tf-dangling-dependency", k, f"dependency {dep} not found in state", "info")
    return b
