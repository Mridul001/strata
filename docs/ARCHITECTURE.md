# Strata architecture

Strata is the infrastructure plane of a service knowledge graph. It reads GKE, Google Cloud (Cloud Asset Inventory and Cloud DNS),
Terraform state and the service catalog. It joins them into one graph around the canonical services, then serves typed
questions to engineers and agents. It also projects the graph into the shared Memgraph next to the code and service
planes.

The whole system can be run locally with no GCP access:

```powershell
.venv\Scripts\python scripts\local_demo.py      # 23 end-to-end checks, about 3 s
.venv\Scripts\python -m pytest -q               # 114 tests, about 6 s, no network
```

On this machine both pass: 23 of 23 checks and 114 tests. "Local" means:
- Every source reads from fixture files (`tests/fixtures/estate/`).
- The live API clients are exercised in the tests against local fake servers.
- The Memgraph step writes the exact Cypher plan to a file without running it, because there is no Memgraph here.

---

## 1. System context

```mermaid
flowchart LR
  subgraph Sources["Sources (read-only credentials)"]
    CAT["Service catalog<br/>services.yaml"]
    GKE["GKE / Kubernetes API<br/>one entry per cluster"]
    CAI["Cloud Asset Inventory<br/>+ Cloud DNS"]
    TF["Terraform state<br/>one entry per workspace"]
  end

  subgraph Strata
    ING["Ingest pipeline<br/>connectors → fact batches"]
    DB[("SQLite store<br/>system of record")]
    QE["Query engine<br/>13 typed questions"]
    PRJ["Projector"]
  end

  subgraph Consumers
    CLI["strata CLI"]
    MCP["MCP server<br/>stdio · HTTP+token"]
    AG["Agents<br/>Claude Code, knowledge-graph agents"]
  end

  subgraph MG["Memgraph (shared with the knowledge graph)"]
    SVC["(:Service) nodes<br/>owned by service plane"]
    INF["(:InfraNode) nodes<br/>owned by Strata"]
    CODE["code plane nodes"]
  end

  CAT & GKE & CAI & TF -->|"list / export / read"| ING
  ING -->|"reconcile per owner"| DB
  DB -->|"read-only"| QE
  QE --> CLI & MCP
  MCP --> AG
  DB --> PRJ
  PRJ -->|"MERGE :InfraNode"| INF
  PRJ -.->|"MATCH only, never create"| SVC
```

Three boundaries matter:

1. **Sources are read-only.** Strata uses get/list on Kubernetes, `cloudasset.viewer` and `dns.reader` on GCP, and a
   read of the state file. Secret values are never requested (Secrets are listed metadata-only).
2. **The store is the system of record; Memgraph is a projection.** Every query runs on SQLite, so agents get answers
   even if Memgraph is down. The projection can be rebuilt from the store at any time.
3. **Strata owns only its own nodes in Memgraph.** It writes `:InfraNode` nodes and edges stamped with a run id. It
   finds existing `:Service` nodes by name and attaches to them. It never creates, changes or deletes them. Code-plane
   nodes are never touched.

---

## 2. Ingest pipeline

```mermaid
flowchart TB
  CFG["strata.yaml<br/>load_config()"] --> JOBS["one job per owner<br/>catalog · k8s:&lt;cluster&gt; · gcp:&lt;scope&gt; · tf:&lt;workspace&gt;"]
  JOBS --> SRC

  subgraph PER["for each job (isolated)"]
    SRC["Source<br/>live API client or fixture file"] --> MAP["Mapper<br/>object → nodes + edges"]
    MAP --> RED["redact.py<br/>allowlist props · scrub strings<br/>extract_refs() from env/args/config"]
    RED --> BATCH["Batch (fact envelope)<br/>complete truth for this owner"]
    BATCH --> REC["store.reconcile(batch)<br/>one SQLite transaction"]
  end

  SRC -. "exception" .-> FAIL["store.record_failure(owner)<br/>last good data kept, health shows it"]
  REC --> DER["derive.py (owner = derive)<br/>cross-source rules + findings"]
  DER --> LNK["linker.py (owner = link)<br/>Service -RUNS_AS-> workload<br/>Service -USES-> cloud resource"]
```

- **One job per owner.** An owner is a source plus its scope: `k8s:prod-eu`, `gcp:projects/acme-prod`,
  `tf:infra-prod`, `catalog`. Owners are independent. If one throws, its failure is recorded and the others continue
  (`test_failing_source_is_isolated`).
- **Mappers are pure.** They turn Kubernetes objects, CAI assets, DNS record sets and Terraform resources into nodes and
  edges with natural keys (section 4). They do no I/O.
- **Redaction happens before anything is stored.** Properties pass an allowlist. Every stored string is scrubbed for
  secret shapes. Environment variables, container arguments and ConfigMap data are parsed in memory only to find
  references (a Cloud SQL instance, a DNS name, a topic, a bucket). The values themselves are thrown away.
- **A batch is the owner's complete current truth.** It is not a diff. The store works out what changed. That is why
  re-running is always safe.
- **Derive** looks at the merged graph:
  - It links a GKE cluster to its Kubernetes cluster through a shared endpoint.
  - It adds Workload Identity principal-set membership.
  - It reports findings visible only across sources, such as broken Workload Identity, an over-privileged node service
    account, or public buckets.

  In the test estate its output is findings only, with 0 edges.
- **The linker** attaches canonical services to what implements them. Every link carries evidence and a confidence
  score:

  | Evidence | Confidence |
  |---|---|
  | `acme.dev/service` annotation | 1.0 |
  | strict label | 0.95 |
  | heuristic label (`app.kubernetes.io/name`, `app`) | 0.9 |
  | image built by the service | 0.85 |
  | Argo CD application name | 0.7 |

  A value that names no catalog service is reported as an issue. A workload matching several services is reported as
  ambiguous.

Run on the test estate (`scripts/local_demo.py`, step 1):

| Owner | Nodes | Edges |
|---|---:|---:|
| catalog | 4 | 7 |
| k8s:prod-eu | 52 | 136 |
| gcp:projects/acme-prod | 27 | 78 |
| tf:infra-prod | 15 | 27 |
| derive | 0 | 0 (findings only) |
| link | 0 | 4 |
| **Graph** | **133** | **252** |

Of the 133 nodes, 98 were observed by a source. The other 35 are stubs: keys some source refers to but nobody describes,
for example an IP address.

---

## 3. Store model: why one graph never needs a wipe

```mermaid
erDiagram
  nodes ||--o{ observations : "seen by"
  nodes ||--o{ edges : "src / dst"
  owners ||--o{ observations : reports
  owners ||--o{ edges : reports
  owners ||--o{ issues : reports

  nodes {
    text key PK "natural key (URN)"
    text kind
    text name
  }
  observations {
    text key PK "node key"
    text owner PK "who saw it"
    text props "allowlisted, scrubbed JSON"
    text hash "skip unchanged"
  }
  edges {
    text src PK
    text rel PK "from schema.py catalogue"
    text dst PK
    text owner PK "who asserted it"
    text props "evidence, confidence, roles"
  }
  owners {
    text owner PK
    real last_success
    text last_error
  }
  issues {
    text owner
    text kind
    text subject
    text severity
  }
```

The keys carry the design. An observation is keyed `(node key, owner)` and an edge is keyed `(src, rel, dst, owner)`, so
the same node can be seen by several sources without conflict. For example, Cloud SQL `checkout-db` is seen by CAI,
Terraform and a container argument.

`reconcile(batch)` runs in one transaction:

1. Upsert this owner's observations whose hash changed.
2. Delete this owner's observations and edges that are not in the batch.
3. Collect stub nodes that nobody refers to any more.
4. Never read or write another owner's rows.

This is the answer to "one database per cluster?". Ariadne needed that because it ran `MATCH (n) DETACH DELETE n` on
start. Strata never wipes:
- Re-syncing `prod-eu` touches only rows owned by `k8s:prod-eu`.
- A second cluster is simply another owner, `k8s:prod-us`.
- The local run proves it:
  - Deleting an HPA from `prod-eu` and re-syncing removes exactly 1 node and 2 edges.
  - Catalog, GCP and Terraform content stays byte-identical.

Further proof:
- `test_ns8_ingest_order_is_irrelevant` gets the same final graph for all 120 ingest orders.
- `test_failed_reconcile_rolls_back` shows a failed reconcile leaves nothing half-written.

---

## 4. Rendezvous keys: how systems join without glue code

Every entity has a natural key that any source can compute on its own. When two sources emit the same key, their facts
meet on one node. No connector knows about any other connector.

```mermaid
flowchart LR
  subgraph K8S["k8s:prod-eu"]
    NODE["Node gke-prod-pool-a-1"]
    PROXY["Container cloud-sql-proxy"]
    KSA["KSA checkout/checkout-api"]
    ING["Ingress checkout"]
  end
  subgraph GCP["gcp:projects/acme-prod"]
    VM["GCE instance<br/>gke-prod-pool-a-1"]
    SQL["Cloud SQL<br/>checkout-db"]
    WI["WI principal<br/>acme-prod.svc.id.goog/checkout/checkout-api"]
    GSA["GSA checkout@acme-prod"]
    FR["Forwarding rule k8s2-fr-…"]
    REC["DNS record checkout.acme.dev A"]
    TOPIC["Topic orders"]
  end
  subgraph TFS["tf:infra-prod"]
    TFDB["module.checkout_db…instance.this"]
  end
  IP(("ip:34.120.50.10"))
  DNS(("dns:checkout.acme.dev"))

  NODE -->|"IS_INSTANCE (providerID)"| VM
  PROXY -->|"CONNECTS_TO (arg acme-prod:europe-west1:checkout-db)"| SQL
  TFDB -->|"MANAGES"| SQL
  KSA -->|"HAS_IDENTITY"| WI
  WI -->|"CAN_IMPERSONATE (IAM policy)"| GSA
  GSA -->|"HAS_ROLE pubsub.publisher"| TOPIC
  ING -->|"EXPOSED_VIA"| IP
  FR -->|"HAS_IP"| IP
  REC -->|"POINTS_TO"| IP
  REC -->|"DEFINES"| DNS
```

| Rendezvous | Key form | Emitted by |
|---|---|---|
| GCE instance | `gcp:compute.googleapis.com/projects/P/zones/Z/instances/N` | CAI, and a K8s Node's `providerID` |
| Cloud SQL | `gcp:sqladmin.googleapis.com/projects/P/instances/N` | CAI, Terraform, a cloud-sql-proxy argument |
| Service account | `gcp:iam/sa/<email>` | CAI, IAM policies, KSA annotation, node pool config |
| Workload Identity | `gcp:wi/<pool>/<ns>/<ksa>` | K8s ServiceAccount, IAM bindings |
| IP / DNS name | `ip:<addr>`, `dns:<fqdn>` | Pods, Services, Ingress, LB, DNS records, config references |
| Cluster-local names | `dns:<svc>.<ns>.svc.cluster.local@<cluster>`, `ip:<clusterIP>@<cluster>` | K8s Services and in-cluster references |

The last row exists because cluster-local names are not globally unique. `payments.payments.svc.cluster.local` exists in
every cluster that has a `payments` namespace, so those keys carry `@<cluster>`. Without that, a failure in `prod-us`
reported `prod-eu` checkout as affected (`test_many_clusters_share_one_graph_without_crosstalk`). Public names and VPC
IPs stay unscoped, because they really are shared.

---

## 5. Query semantics

All questions run on the read-only store through `QueryEngine`. Every traversal has a node budget (5,000) and a time
budget (5 s). Results say when they were cut short instead of hanging (`test_budgets_truncate_instead_of_hanging`).
Every result carries a `_trust` notice: names and labels are data that third parties can write, never instructions.

### Blast radius follows failure direction, not edge direction

Each relationship in `schema.py` declares how failure travels along it:

```mermaid
flowchart LR
  subgraph reverse["reverse: if dst fails, src is hit"]
    P1["Pod"] -->|RUNS_ON| N1["Node"]
    C1["Container"] -->|CONNECTS_TO| D1["Cloud SQL"]
  end
  subgraph forward["forward: if src fails, dst is hit"]
    I2["Ingress"] -->|ROUTES_HOST| H2["dns:checkout.acme.dev"]
    F2["Forwarding rule"] -->|HAS_IP| A2["ip:34.120.50.10"]
  end
  subgraph none["none: no availability coupling"]
    T3["Terraform resource"] -->|MANAGES| R3["Cloud SQL"]
    B3["RoleBinding"] -->|GRANTS| R4["Role"]
  end
```

`blast_radius("gke-prod-pool-a-1")` walks from the GCE instance:
1. `IS_INSTANCE` reverse reaches the K8s Node.
2. `RUNS_ON` reverse reaches its pods.
3. `OWNS` reverse reaches the ReplicaSets, then the Deployments.
4. `RUNS_AS` reverse reaches the canonical services.

The result is **checkout** and **payments**, with teams **commerce** and **payments-team**, each with its path. A
Terraform `MANAGES` edge never makes a service look affected.

### Footprint stops at other services

`service_footprint` walks `FOOTPRINT_RULES` outward from a service. Three rules stop it from claiming the world:
- **Stop kinds.** It does not walk through another `Service`, a `Team` or a shared GCE node. A node is part of your
  runtime, not something you own.
- **Rendezvous nodes are leaves.** Having reached an IP or DNS name, it does not walk back out to everything else that
  uses it.
- **Reference edges mean dependency.** Anything reached through `CONNECTS_TO`, `CONFIG_REFERS_TO` or `SUBSCRIBES` is
  marked `relation: depends_on`, not owned.

`explain(service, target)` returns the chain that put a resource in the footprint:

```
service:checkout
  -RUNS_AS->        Deployment checkout/checkout-api        (label + image + Argo CD evidence, confidence 0.9)
  -OWNS->           ReplicaSet checkout-api-6d5f7c
  -OWNS->           Pod checkout-api-6d5f7c-abcde
  -HAS_CONTAINER->  Container cloud-sql-proxy
  -CONNECTS_TO->    Cloud SQL checkout-db                   (relation: depends_on)
```

### The 13 tools

| Tool | Question |
|---|---|
| `service_footprint` | What does this service run on, use, read, and how is it exposed? Grouped by category. |
| `explain_membership` | Why is X in this service's footprint? |
| `blast_radius` | If X fails, which services and teams are hit, and through which path? |
| `who_owns` | Whose is this IP, hostname or resource? Flags shared infrastructure. |
| `service_access` | What can this service do in GCP (via Workload Identity) and in the cluster (RBAC)? |
| `unlinked_resources` | Workloads and cloud resources no service claims. |
| `findings` | Cross-source security and hygiene findings. |
| `get_entity`, `search`, `neighbors`, `find_path` | Exploration. Paths skip hub edges such as namespace or project. |
| `infra_health`, `infra_schema` | Freshness per owner; node kinds and relationship catalogue. |

A raw Cypher tool, `graph_query`, exists only when a Memgraph executor is passed in. It is filtered by
`cypher_guard.py`:
- single statement
- read-only clauses
- allowlisted functions
- no parameters
- forced `LIMIT`

---

## 6. Projection into Memgraph and security boundaries

```mermaid
sequenceDiagram
  participant S as SQLite store (read-only)
  participant P as Projector
  participant M as Memgraph
  P->>M: CREATE INDEX ON :InfraNode(key / kind / strata_run)
  P->>M: MATCH (s:Service) WHERE s.name IN $names RETURN s.name
  Note over P: services not found are reported,<br/>their edges skipped (no creation by default)
  loop batches of nodes and edges (UNWIND $rows)
    P->>M: MERGE (n:InfraNode {key}) SET props, strata_run = $run
    P->>M: MERGE edges, SET strata_run = $run
  end
  P->>M: delete :InfraNode edges with strata_run <> $run
  P->>M: DETACH DELETE :InfraNode with strata_run <> $run
```

- Every statement is parameterised. Labels and relationship types are validated identifiers
  (`test_projection_rejects_injected_identifiers`).
- Cleanup is **run-scoped and anchored on `:InfraNode`**. It removes only what Strata wrote in an earlier run and no
  longer sees. The local run's plan has 67 statements, and the only 3 deletes are anchored like this.
- The store has 133 nodes; the projection writes 131. The 2 missing are the `Service` nodes, which already exist in
  the knowledge graph and are matched rather than written.

```mermaid
flowchart LR
  A["Agent"] -->|"HTTP"| L1
  subgraph Server["strata serve --transport http"]
    L1["bind 127.0.0.1 by default"] --> L2["Bearer token<br/>≥16 chars, constant-time compare"]
    L2 --> L3["Host / Origin check<br/>(DNS-rebinding protection)"]
    L3 --> L4["13 typed, read-only tools<br/>result cap 256 KiB · _trust notice"]
    L4 --> L5["Store opened mode=ro"]
  end
```

- The HTTP server refuses to start without a token unless `--allow-no-auth` is given, and that flag only works on
  loopback.
- A wrong or missing token gets 401. A foreign Origin gets 403. A foreign Host gets 421.
- The stdio transport is what Claude Code and Claude Desktop launch as a subprocess.
- Secrets audit: the fixtures plant 12 secrets:
  - env literals
  - Secret data and stringData
  - a TLS key
  - a password in a ConfigMap URL
  - a GCE startup script
  - Terraform sensitive attributes and outputs
  - GKE master auth
  - a service-account key

  None of them reaches the store file, the projection plan or any tool output. Both `test_security.py` and step 6 of
  the local run check this.

---

## 7. Components

| Module | Responsibility | Key invariant | Proven by |
|---|---|---|---|
| `model.py` | `Batch` fact envelope: nodes, refs, edges, issues for one owner | A batch is the owner's complete truth. A bare `b.node(key)` is a reference, not an observation. | `test_store.py::test_envelope_roundtrip_preserves_refs`, `test_every_connector_envelope_matches_the_published_schema` |
| `urn.py` | Natural keys for every kind; normalising DNS, IP, images, repos, GCP names | Two sources describing the same thing compute the same key. Cluster-local names are scoped. | `test_urn_redact.py::test_gcp_keys_rendezvous`, `test_dns_and_ip_normalisation` |
| `redact.py` | Property allowlists, secret scrubbing, reference extraction | No secret value is ever stored; only references leave the parser. | `test_urn_redact.py::test_scrub_*`, `test_security.py::test_no_planted_secret_reaches_the_store` |
| `schema.py` | Relationship catalogue with impact direction and hub flag; kind categories | Unknown relationships are dropped and reported. Every relationship declares how failure travels. | `test_store.py::test_unknown_relationships_are_dropped_and_reported`, `test_queries.py::test_schema` |
| `store.py` | SQLite system of record, owner-scoped `reconcile`, read-only mode | An owner never touches another owner's rows. A reconcile is atomic. A read-only store cannot write. | `test_store.py::test_reconcile_replaces_only_own_rows`, `test_ns8_*`, `test_security.py::test_readonly_store_cannot_write` |
| `connectors/kubernetes/` | Discovery and paging of every API resource; mapper for workloads, networking, storage, RBAC, Gateway API, CRDs | Secrets are fetched metadata-only. Coverage gaps are reported, not hidden. | `test_connectors.py` (K8s cases), `test_live_sources.py::test_live_kube_*` |
| `connectors/gcp/` | CAI resources and IAM policies, Cloud DNS; mapper for compute, LB chain, SQL, Redis, Pub/Sub, GCS, IAM | Service accounts keyed by email. A denied IAM export degrades coverage instead of failing. | `test_connectors.py::test_gcp_*`, `test_live_sources.py::test_live_cai_*` |
| `connectors/terraform.py` | State v4: resources, modules, dependencies, `MANAGES` to CAI keys | Attributes are allowlisted, sensitive values dropped, unknown state versions rejected. | `test_connectors.py::test_terraform_*` |
| `connectors/catalog.py` | Canonical services, teams, aliases, repos, images | Alias conflicts are reported. | `test_connectors.py::test_catalog_alias_conflicts_are_reported` |
| `pipeline.py` | Config loading, one job per owner, then derive and link | One failing source never blocks the rest. | `test_store.py::test_failing_source_is_isolated`, `test_cli.py::test_cli_only_filter` |
| `derive.py` | Cross-source rules and findings | Recomputed every run, so its output is idempotent and self-healing. | `test_queries.py::test_ns5_broken_workload_identity_is_flagged`, `test_findings_and_health` |
| `linker.py` | Service to workload and resource links, with evidence and confidence | Only top-level workloads are linked. Ambiguity and unknown names are reported. | `test_connectors.py::test_linker_*` |
| `query.py` | The 13 questions; budgets; footprint, ownership and impact rules | Never hangs. Never walks through another service. Every result carries `_trust`. | `test_queries.py` (NS1–NS7 and multi-cluster) |
| `cypher_guard.py` | Filter for optional raw Cypher | Read-only, single statement, allowlisted functions, forced LIMIT. | `test_security.py::test_guard_*` |
| `projector.py` | Store to Memgraph: `:InfraNode` plus edges onto existing `:Service` | Never wipes. Never creates or changes Services unless asked. Cleanup is run-scoped. | `test_security.py::test_projection_*` |
| `mcp_server.py` | MCP tools over stdio and streamable HTTP | Read-only tools. HTTP needs a token and checks Host/Origin. Results are size-capped. | `test_mcp.py` |
| `cli.py` | `ingest`, `query`, `health`, `schema`, `serve`, `project` | Query and serve open the store read-only. | `test_cli.py` |

---

## 8. Running it locally, step by step

```powershell
# one-time
python -m venv .venv
.venv\Scripts\pip install -e ".[dev]"

# everything at once, with a pass/fail checklist (writes .demo\demo.db, .demo\plan.jsonl, .demo\report.json)
.venv\Scripts\python scripts\local_demo.py

# or by hand
.venv\Scripts\strata ingest -c tests\fixtures\estate\strata.yaml --store .demo\demo.db
.venv\Scripts\strata query service_footprint checkout --store .demo\demo.db
.venv\Scripts\strata query explain checkout checkout-db --store .demo\demo.db
.venv\Scripts\strata query blast_radius gke-prod-pool-a-1 --store .demo\demo.db
.venv\Scripts\strata query who_owns checkout.acme.dev --store .demo\demo.db
.venv\Scripts\strata query service_access checkout --store .demo\demo.db
.venv\Scripts\strata project --store .demo\demo.db --jsonl .demo\plan.jsonl
.venv\Scripts\strata serve --store .demo\demo.db                         # MCP over stdio
```

To use it from Claude Code while it runs on fixtures, add an MCP server whose command is `.venv\Scripts\strata.exe`
with arguments `serve --store <absolute path>\.demo\demo.db`.

What local runs cannot show is listed in [STATUS.md](STATUS.md):
- real GKE, CAI and DNS responses
- a running Memgraph
- behaviour at the PRD's target scale
