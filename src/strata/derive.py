"""Cross-source derivation rules (owner = "derive").

Most cross-system joins need no code (rendezvous keys, PRD §7.3). The deriver handles the
remaining cases that need to look at the merged graph, and emits security findings that are
only visible once several sources are combined. It recomputes everything each run, so its
output is idempotent and self-healing.
"""

from __future__ import annotations

from .model import Batch
from .store import Store

OWNER = "derive"


def derive(store: Store) -> Batch:
    b = Batch(owner=OWNER)

    # R1: GKE cluster -HOSTS-> K8s cluster when both are SERVED_AT the same endpoint
    #     (covers K8s sources configured without an explicit gke_cluster).
    k8s_clusters = store.find_nodes(kind="k8s.Cluster", limit=10000)
    for kc in k8s_clusters:
        # ignore our own previous output, otherwise the rule would flap between runs
        if any(e.owner != OWNER for e in store.edges(kc.key, "in", ["HOSTS"])):
            continue
        for ep in store.edges(kc.key, "out", ["SERVED_AT"]):
            for other in store.edges(ep.dst, "in", ["SERVED_AT"]):
                if other.src != kc.key and other.src.startswith("gcp:container.googleapis.com/"):
                    b.edge(other.src, "HOSTS", kc.key, {"evidence": [f"shared endpoint {ep.dst}"]})

    # R2: Workload Identity principal sets: KSA identities in that namespace are members.
    for ws in store.find_nodes(kind="gcp.iam.WorkloadIdentitySet", limit=10000):
        prefix = ws.key[:-1]  # "gcp:wi/<pool>/<ns>/"
        for wi in store.find_nodes(kind="gcp.iam.WorkloadIdentity", text=prefix, limit=10000):
            if wi.key.startswith(prefix):
                b.edge(wi.key, "MEMBER_OF", ws.key)

    # R3: KSA annotated with a GSA but no IAM binding lets it impersonate -> broken WI (finding).
    #     Binding exists without annotation -> informational.
    for ksa in store.find_nodes(kind="k8s.ServiceAccount", limit=100000):
        annotated = {e.dst for e in store.edges(ksa.key, "out", ["ANNOTATED_GSA"])}
        identities = [e.dst for e in store.edges(ksa.key, "out", ["HAS_IDENTITY"])]
        impersonable: set[str] = set()
        for wi in identities:
            impersonable |= {e.dst for e in store.edges(wi, "out", ["CAN_IMPERSONATE"])}
        for gsa in annotated - impersonable:
            if identities:
                b.issue("wi-annotation-without-binding", ksa.key,
                        f"KSA is annotated to use {gsa} but no roles/iam.workloadIdentityUser binding grants it", "high")
            else:
                b.issue("wi-pool-unknown", ksa.key,
                        f"KSA is annotated to use {gsa}; set the cluster workload_pool to verify the binding", "info")
        for gsa in impersonable - annotated:
            b.issue("wi-binding-without-annotation", ksa.key,
                    f"KSA may impersonate {gsa} but is not annotated to use it", "info")

    # R4: GKE node service accounts with primitive roles (editor/owner) - every pod without WI inherits them.
    for cluster in store.find_nodes(kind="gcp.container.Cluster", limit=10000):
        for e in store.edges(cluster.key, "out", ["RUNS_AS_SA"]):
            for role_edge in store.edges(e.dst, "out", ["HAS_ROLE"]):
                broad = [r for r in role_edge.props.get("roles", []) if r in ("roles/editor", "roles/owner")]
                if broad:
                    b.issue("node-sa-overprivileged", e.dst,
                            f"node service account of {cluster.name} holds {', '.join(broad)} on {role_edge.dst}", "high")
    return b
