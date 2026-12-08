"""Privacy controls (PRD §8).

Three tools:
  * `pick`          - allowlist projection: only named paths survive into the store.
  * `scrub`         - defence in depth: secret-looking substrings in any *stored* string are masked.
  * `extract_refs`  - read a raw value (env var, ConfigMap entry, CLI arg) in-process and return only
                      the *references* it contains (hostnames, IPs, Cloud SQL connection names, Pub/Sub
                      paths, gs:// buckets). The raw value itself is never stored.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from . import urn

REDACTED = "[REDACTED]"

_SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),  # JWT
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),  # Google API key
    re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}\b"),  # Google OAuth access token
    re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,}\b"),  # Stripe-style
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),  # GitHub
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),  # Slack
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),  # AWS
    re.compile(r"(?i)\b(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|credentials?)\s*[=:]\s*\S+"),
    re.compile(r"(?i)(://[^/\s:@]+:)[^@/\s]+@"),  # user:password@ in URLs
]


def scrub(value: Any) -> Any:
    """Recursively mask secret-looking substrings in strings."""
    if isinstance(value, str):
        out = value
        for pat in _SECRET_PATTERNS:
            if pat.pattern.startswith("(?i)(://"):
                out = pat.sub(lambda m: m.group(1) + REDACTED + "@", out)
            else:
                out = pat.sub(REDACTED, out)
        return out
    if isinstance(value, dict):
        return {k: scrub(v) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub(v) for v in value]
    return value


def get_path(obj: Any, path: str) -> Any:
    """Dotted path with `[]` list iteration: `spec.containers[].name`."""
    cur: list[Any] = [obj]
    for part in path.split("."):
        is_list = part.endswith("[]")
        key = part[:-2] if is_list else part
        nxt: list[Any] = []
        for c in cur:
            if isinstance(c, dict) and key in c:
                v = c[key]
                if is_list:
                    if isinstance(v, list):
                        nxt.extend(v)
                else:
                    nxt.append(v)
        cur = nxt
        if not cur:
            return None
    if "[]" in path:
        return cur
    return cur[0] if cur else None


def pick(obj: dict[str, Any], paths: dict[str, str]) -> dict[str, Any]:
    """Project `obj` to `{out_name: value_at(path)}`, dropping missing values, scrubbing strings."""
    out: dict[str, Any] = {}
    for name, path in paths.items():
        v = get_path(obj, path)
        if v is None or v == [] or v == {}:
            continue
        out[name] = scrub(v)
    return out


def pick_annotations(annotations: dict[str, str] | None, allowlist: list[str]) -> dict[str, str]:
    """Annotations are dropped unless their key is allowlisted (exact or `prefix/*`)."""
    if not annotations:
        return {}
    out = {}
    for k, v in annotations.items():
        for pat in allowlist:
            if k == pat or (pat.endswith("*") and k.startswith(pat[:-1])):
                out[k] = scrub(v)
                break
    return out


# ---------------------------------------------------------------------------
# Reference extraction
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Ref:
    kind: str  # dns | ip | cloudsql | pubsub | gcs
    key: str
    detail: str = ""


_URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"<>]+")
_GCS = re.compile(r"\bgs://([a-z0-9][a-z0-9._-]{1,220}[a-z0-9])")
_PUBSUB = re.compile(r"\bprojects/([a-z][a-z0-9-]{4,28}[a-z0-9])/(topics|subscriptions)/([A-Za-z][A-Za-z0-9._~%+-]{2,254})")
_IP = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])")
_HOST = re.compile(r"(?<![\w.-])([a-zA-Z0-9][a-zA-Z0-9-]*(?:\.[a-zA-Z0-9-]+)+)(?::\d+)?(?![\w-])")
_SQL_TOKEN = re.compile(r"([a-z][a-z0-9-]{4,28}[a-z0-9]:[a-z]+-[a-z]+\d+:[a-z][a-z0-9-]{0,97})")

_IGNORED_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255"}


def _host_allowed(host: str, domains: list[str], namespaces: set[str]) -> str | None:
    h = urn.norm_dns(host)
    if not h:
        return None
    labels = h.split(".")
    # in-cluster service names: svc.ns / svc.ns.svc / svc.ns.svc.cluster.local
    if namespaces and len(labels) >= 2 and labels[1] in namespaces:
        if len(labels) == 2 or (len(labels) == 3 and labels[2] == "svc"):
            return f"{labels[0]}.{labels[1]}.svc.cluster.local"
        if h.endswith(".svc.cluster.local") and len(labels) == 5:
            return h
    for d in domains:
        d = d.lower().lstrip("*")
        if h.endswith(d) or h == d.lstrip("."):
            return h
    return None


def extract_refs(value: str, *, domains: list[str], namespaces: set[str] | None = None,
                 urls_any_host: bool = True, local_namespace: str | None = None) -> set[Ref]:
    """Return references contained in a raw config value. Never returns the value itself.

    `local_namespace`: namespace of the object the value came from; a single-label URL host
    (`http://redis:6379`) is a Service in that namespace. Without it such hosts are ignored."""
    refs: set[Ref] = set()
    if not value or not isinstance(value, str) or len(value) > 20000:
        return refs
    ns = namespaces or set()
    for m in _GCS.finditer(value):
        refs.add(Ref("gcs", urn.bucket_key(m.group(1))))
    for m in _PUBSUB.finditer(value):
        refs.add(Ref("pubsub", urn.pubsub_key(f"projects/{m.group(1)}/{m.group(2)}/{m.group(3)}")))
    for m in _SQL_TOKEN.finditer(value):
        parsed = urn.parse_sql_connection_name(m.group(1))
        if parsed:
            refs.add(Ref("cloudsql", urn.cloudsql_key(parsed[0], parsed[2])))
    hosts_seen: set[str] = set()
    for m in _URL.finditer(value):
        try:
            sp = urlsplit(m.group(0))
            host = sp.hostname
        except ValueError:
            continue
        if not host or sp.scheme == "gs":
            continue
        ip = urn.norm_ip(host)
        if ip:
            if ip not in _IGNORED_IPS:
                refs.add(Ref("ip", f"ip:{ip}"))
            continue
        if "." not in host:
            if local_namespace and re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", host.lower()):
                h = f"{host.lower()}.{local_namespace}.svc.cluster.local"
                hosts_seen.add(h)
                refs.add(Ref("dns", f"dns:{h}"))
            continue
        allowed = _host_allowed(host, domains, ns)
        if allowed or (urls_any_host and urn.norm_dns(host)):
            h = allowed or urn.norm_dns(host)
            hosts_seen.add(h)
            refs.add(Ref("dns", f"dns:{h}"))
    for m in _IP.finditer(value):
        ip = urn.norm_ip(m.group(1))
        if ip and ip not in _IGNORED_IPS:
            refs.add(Ref("ip", f"ip:{ip}"))
    for m in _HOST.finditer(value):
        host = m.group(1)
        if _PUBSUB.search(host):
            continue
        allowed = _host_allowed(host, domains, ns)
        if allowed and allowed not in hosts_seen:
            refs.add(Ref("dns", f"dns:{allowed}"))
    return refs
