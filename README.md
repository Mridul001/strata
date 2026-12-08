# Strata: the infrastructure plane of a service knowledge graph

Strata builds the infrastructure plane of a knowledge graph around its **canonical services**.
It joins GKE/Kubernetes, Google Cloud (Cloud Asset Inventory + Cloud DNS), Terraform state and the
service catalog into one graph. It answers the questions on-call engineers and agents actually ask:

| Question | Tool |
|---|---|
| What does `checkout` run on, use, read, and how is it exposed? | `service_footprint`, `explain_membership` |
| This node VM / database / topic is failing: which services and teams are hit? | `blast_radius` |
| Whose is `10.20.1.11` / `checkout.acme.dev` / this bucket? | `who_owns` |
| What can `checkout` actually do in GCP and in the cluster? | `service_access` |
| What runs in prod that no service claims? | `unlinked_resources` |
| Public buckets, broken Workload Identity, over-privileged node SAs? | `findings` |

```
 catalog ─┐                         ┌─ MCP server (stdio / HTTP+token, read-only) ── agents
 GKE ─────┤  connectors → fact      │
 CAI+DNS ─┤  envelopes  → SQLite ───┼─ CLI queries
 TF state ┘  (per owner)  (system   │
             derive + link  of      └─ projector ── Memgraph (:InfraNode + existing :Service)
                            record)
```

Design in one paragraph: every source emits a **batch of facts it owns** (`k8s:prod-eu`, `gcp:projects/acme-prod`,
`tf:infra-prod`, ...). The store reconciles each owner independently, so re-syncing one cluster never touches another
source and ingest order never matters. Entities use **natural keys** (`gcp:iam/sa/<email>`, `ip:<addr>`, `dns:<fqdn>`,
`gcp:sqladmin.googleapis.com/projects/p/instances/db`, ...), so systems join through shared **rendezvous nodes** with no
pairwise glue code. A GKE node's `providerID` is the CAI instance; a cloud-sql-proxy argument is the Cloud SQL instance;
a Workload Identity binding is the KSA's identity. A linker attaches workloads and cloud resources to canonical
services with evidence and confidence. See [docs/PRD.md](docs/PRD.md) and [docs/adr/0001-key-decisions.md](docs/adr/0001-key-decisions.md).

## Quick start (synthetic estate, no cloud access)

```powershell
python -m venv .venv; .venv\Scripts\pip install -e ".[dev]"
.venv\Scripts\strata ingest -c tests\fixtures\estate\strata.yaml --store demo.db
.venv\Scripts\strata query service_footprint checkout --store demo.db
.venv\Scripts\strata query blast_radius gke-prod-pool-a-1 --store demo.db
.venv\Scripts\strata query who_owns checkout.acme.dev --store demo.db
.venv\Scripts\strata serve --store demo.db                      # MCP over stdio
.venv\Scripts\python -m pytest -q                               # 114 tests, no network
.venv\Scripts\python scripts\local_demo.py                      # end-to-end run, 23 checks
```

How it works, with diagrams and a component map: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Real estate

1. Grant read-only access: a K8s ClusterRole with `get`/`list` on all resources (Secrets are requested
   metadata-only, so their data never leaves the API server); on GCP, `roles/cloudasset.viewer` and `roles/dns.reader`.
2. Export the knowledge graph's service registry as `services.yaml` (format: [tests/fixtures/estate/catalog.yaml](tests/fixtures/estate/catalog.yaml)).
3. Adapt [examples/strata.yaml](examples/strata.yaml), then run `strata ingest -c strata.yaml` on a schedule.
4. Attach to the knowledge graph: `strata project --uri bolt://memgraph:7687` (credentials from `STRATA_MEMGRAPH_USER` /
   `STRATA_MEMGRAPH_PASSWORD`). Strata writes only `:InfraNode` nodes and run-stamped edges, and attaches to your existing
   `(:Service {name})` nodes without creating or modifying them. Dry run first: `--jsonl plan.jsonl`.
5. Serve agents: `strata serve --store strata.db` (stdio), or
   `STRATA_MCP_TOKEN=... strata serve --transport http` (127.0.0.1, bearer token required).

**One graph for everything.** All clusters, projects and workspaces share one store and one Memgraph alongside the code and service planes. Each cluster is its own owner, and cluster-local names (`*.svc.cluster.local`, ClusterIPs) are keyed per cluster, so identical namespaces in prod-eu and prod-us never merge.

## Security model (summary)

- Read-only credentials everywhere. No secret values at rest: Secrets are listed metadata-only; env/ConfigMap/arg values
  are parsed in memory for *references* only; Terraform attributes are allowlisted and `sensitive_attributes` dropped;
  every stored string is scrubbed. CI plants 12 secrets in the fixtures and asserts none reach the store, the projection or tool output.
- The query plane opens the store read-only. MCP tools are typed and read-only; raw Cypher is off by default and guarded.
- HTTP transport: loopback bind, bearer token (constant-time), Host/Origin validation, no CORS, result-size caps.
- Tool results carry a `_trust` notice: labels and names are attacker-writable data, never instructions.

## Why Python

Strata is I/O-bound: it pages through cloud and Kubernetes APIs and runs bounded graph traversals over a few hundred
thousand rows. Language speed is not the bottleneck there. Python gives first-party, maintained SDKs for every source
(`kubernetes`, `google-cloud-asset`, `google-auth`), the official MCP SDK, and the same language as the team and
CNCF Cartography (a future import source). Rust would buy speed we do not need and cost SDK coverage we do. The fact
envelope is language-neutral ([docs/fact-envelope.schema.json](docs/fact-envelope.schema.json)), so a hot connector can
be rewritten in Go or Rust later without touching the rest.

Status, including what is verified only against fakes: [docs/STATUS.md](docs/STATUS.md).
