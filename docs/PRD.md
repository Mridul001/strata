# PRD: Strata, the infrastructure plane for a service knowledge graph

| | |
|---|---|
| Status | v0.1 implemented (see section 14, "Delivery status") |
| Author | Platform / AI Infra |
| Date | 2026-12-08 |
| Stack | Python 3.11+, SQLite (system of record), Memgraph (knowledge-graph read model), MCP |
| Cloud | GCP (GKE, Cloud Asset Inventory) |

---

## 1. Context

The company knowledge graph is the target. Its centre is the **canonical service registry**, where one node per service name is the join key for everything else. Planes of knowledge hang off it:

- **Code plane**: repos, modules, symbols, build artifacts.
- **Service plane**: service-to-service dependencies, APIs, call graphs.
- **Infrastructure plane** (this PRD): where and how each service *actually runs*. That covers GKE workloads, pods, nodes, VMs, load balancers, DNS, databases, queues, buckets, the identities and permissions it runs with, and the Terraform that manages all of it.

Today an engineer or agent answering "what breaks if this Cloud SQL instance fails over?" or "who owns 10.12.4.7?" has to join `kubectl`, `gcloud`, the Cloud Console, Terraform state and tribal knowledge by hand. LLM agents do the same thing badly: they dump JSON into context and improvise joins.

## 2. Problem statement

We need a **continuously updated, cross-system infrastructure graph** that:
1. connects Kubernetes, GCP and IaC objects to each other with explicit, typed edges;
2. **anchors** every runtime object to a canonical service, with evidence for each link;
3. lives **in the same Memgraph as the other planes** without endangering them;
4. is safe to expose to AI agents, both in what data leaves the system and in what the agents can do with it.

## 3. Goals and non-goals

**Goals**
- G1. A single graph spanning **GKE/Kubernetes** (all kinds including CRDs), **all GCP assets** (via Cloud Asset Inventory), **IAM**, **Terraform**, **Argo CD/Helm**, and the **service catalog**.
- G2. Correct **cross-system joins** without hand-written glue for each pair of systems (section 7.3, "rendezvous nodes").
- G3. **Service-centric answers**: footprint, blast radius, ownership and access for any service or infra object, each with explainable paths.
- G4. **Multi-source safety**: each source owns its facts. A failed or removed source can never delete another source's data, and a shared Memgraph is never wiped.
- G5. **Agent-ready MCP surface**: typed tools by default, optional guarded read-only Cypher, budgets, and marking of untrusted data.
- G6. **Secure by default**: allowlist redaction, no secret payloads ever fetched or stored, least-privilege credentials.

**Non-goals (v1)**
- Real-time streaming. v1 runs a periodic full sync per source; informer and feed-based increments are phase 2.
- Metrics, traces and logs. Those belong to the service plane or observability. We store only topology.
- Changing infrastructure. Strata is strictly read-only against every source.
- AWS and Azure. The connector contract allows them, but they are out of scope.

## 4. Users and jobs to be done

| User | Job |
|---|---|
| SRE / on-call | "This node, zone or Cloud SQL instance is degraded: which services and teams are affected?" |
| Security | "Which GCP permissions can service X exercise, and through which identity chain?" "Is any KSA annotated for Workload Identity without the IAM binding?" |
| Platform | "Which workloads run with no owning service?" "Which Terraform module manages this load balancer?" |
| Service owner | "Show me everything my service runs on, end to end." |
| AI agents (knowledge graph) | Answer all of the above with tool calls instead of guesses. |

## 5. North-star queries (acceptance criteria)

Each of these is an automated end-to-end test against the fixture estate (`tests/fixtures`).

| ID | Question | Expected path (abridged) |
|---|---|---|
| NS1 | **Service footprint** of `checkout` | Service → repo, image → Deployment → ReplicaSet → Pods → K8s Node → GCE Instance; Pods ← K8s Service ← Ingress → `checkout.acme.dev` ← Cloud DNS record; Ingress → forwarding rule / IP; Pod → KSA → Workload Identity → GSA → IAM roles; container → Cloud SQL (via the proxy args), Pub/Sub topic (via env); Cloud SQL ← Terraform resource ← module ← workspace → infra repo |
| NS2 | **Blast radius** of GCE instance `gke-prod-pool-a-1` | → K8s Node → pods on it → workloads → **services checkout, payments** |
| NS3 | **Blast radius** of Cloud SQL `checkout-db` | → containers connecting to it → pods → Deployment → **service checkout** |
| NS4 | **Who owns** `10.20.1.11`, `checkout.acme.dev`, and a forwarding-rule IP | Resolves to entity → nearest service(s) → team |
| NS5 | **Service access** for `checkout` | KSA → (WI binding) → GSA → roles on resources; K8s RBAC bindings; node-SA fallback warning |
| NS6 | **Which Terraform manages** the Cloud SQL instance | resource ← `module.checkout_db.google_sql_database_instance.this` ← workspace → repo |
| NS7 | **Unlinked resources** | Workloads and GCP resources with no service, plus unknown service labels |
| NS8 | **Isolation and commutativity** | Removing a source's object leaves other sources' facts intact. Ingest order A→B equals B→A. |

## 6. Prior art and build vs. buy

| Project | What it does well | Why it is not enough on its own |
|---|---|---|
| **Ariadne** (k8s-ariadne-rs, Rust, MIT) | Excellent Kubernetes topology model (derived Host and Endpoint nodes), schema-validated Cypher, freshness health, MCP-first | K8s only. One cluster per process. **Wipes the whole database** on start. No auth. App-level read-only guard with a denylist fallback. No cloud, IaC or service anchoring. |
| **Cartography** (CNCF sandbox, Python, Neo4j) | Very broad: 70+ modules, GCP, K8s RBAC/Gateway/PV, EKS/GKE→cluster mapping | Built for security inventory, not service-anchored. Neo4j-only. Batch jobs. No agent tool surface. No config-derived dependencies (env/ConfigMap → Cloud SQL / Pub/Sub). K8s ConfigMap, EndpointSlice and HPA are not in its schema TOC (checked 2026-12). |
| **CloudQuery / Steampipe** | SQL over cloud APIs | Tables, not a graph. Joins are on the user. |
| **Backstage catalog** | Ownership metadata | Declarative intent, not observed runtime state. |

**Decision.** Build the **core** ourselves, because no existing tool provides these four things:
1. Service-anchored linking with evidence.
2. Owner-scoped multi-source reconciliation into a shared Memgraph.
3. Cross-system rendezvous joins, including config-derived dependencies.
4. An agent-safe MCP surface.

Adopt ideas from Ariadne, with credit: derived topology nodes, health and freshness, compact schema for LLMs, structured repairable query errors.

**Phase 2:** add a `cartography` import connector instead of re-implementing its long tail of SaaS modules.

## 7. Architecture

```text
 Sources (read-only)                 Strata core                              Consumers
 ───────────────────                 ───────────                              ─────────
 Service catalog (YAML/JSON) ─┐
 GKE / any K8s API ───────────┤  connectors → Facts (envelope §7.1)
   (discovery + CRDs,         │        │
    metadata-only Secrets)    │        ▼
 Cloud Asset Inventory ───────┤  Reconciler (per owner, transactional)  ──►  SQLite (system of record)
   (resources + IAM policies) │        │                                         │
 Cloud DNS rrsets ────────────┤        ▼                                         ├─► Query engine ─► MCP server (stdio / HTTP+auth)
 Terraform state (v4) ────────┘  Deriver (cross-source rules, owner=derive)      │      footprint · blast_radius · who_owns ·
                                 Linker  (canonical service, owner=link)         │      access · path · neighbors · search · health
                                                                                  └─► Projector ─► Memgraph (knowledge graph)
                                                                                         MERGE :InfraNode, attach to (:Service),
                                                                                         delete only strata-owned stale items
```

### 7.1 The fact envelope (language-neutral contract)

Every connector, in any language, emits batches of:
```json
{"owner": "k8s:prod-eu",
 "nodes": [{"key": "k8s:prod-eu/apps/Deployment/checkout/checkout-api", "kind": "k8s.Deployment",
            "name": "checkout-api", "props": {"replicas": 3, "labels": {"app.kubernetes.io/name": "checkout"}}}],
 "edges": [{"src": "...Deployment/checkout/checkout-api", "rel": "OWNS",
            "dst": "...ReplicaSet/checkout/checkout-api-7d9f", "props": {}}]}
```
A batch is the **complete current truth for that owner**. The reconciler computes the diff. The JSON schema is in `docs/fact-envelope.schema.json`, so connectors in Go, Rust or anything else can feed Strata.

### 7.2 Identity: natural keys (URNs)

Keys are **globally unique, deterministic, human-readable**. UIDs are never keys, because objects get recreated. UIDs are kept as props.

| Domain | Key format | Example |
|---|---|---|
| K8s object | `k8s:<cluster>/<group>/<Kind>/<ns or _>/<name>` | `k8s:prod-eu/apps/Deployment/checkout/checkout-api` |
| K8s container (derived) | `k8s:<cluster>/core/Container/<ns>/<pod>/<container>` | |
| K8s cluster | `k8s:<cluster>` | |
| GCP asset | `gcp:` + CAI full resource name without `//` | `gcp:compute.googleapis.com/projects/acme-prod/zones/europe-west1-b/instances/gke-prod-pool-a-1` |
| GCP service account | `gcp:iam/sa/<email>` | keyed by email, so annotations, node pools and IAM members all meet |
| Workload Identity principal | `gcp:wi/<pool>/<ns>/<ksa>` | `gcp:wi/acme-prod.svc.id.goog/checkout/checkout-api` |
| DNS name | `dns:<lowercase fqdn, no trailing dot>` | `dns:checkout.acme.dev` |
| IP address | `ip:<addr>` | `ip:10.20.1.11` |
| Cluster-local name / IP | `dns:<svc>.<ns>.svc.cluster.local@<cluster>`, `ip:<clusterIP>@<cluster>` | unique only inside one cluster, so scoped: identical namespaces in two clusters never merge. A bare name resolves to every cluster's copy. |
| Container image | `image:<registry>/<path>` (no tag or digest) | `image:europe-docker.pkg.dev/acme-prod/apps/checkout` |
| Repo | `repo:<host>/<org>/<name>` | `repo:github.com/acme/checkout` |
| Service / Team | `service:<name>` / `team:<name>` | |
| Terraform | `tf:<workspace>` / `tf:<workspace>/<address>` | `tf:infra-prod/module.checkout_db.google_sql_database_instance.this` |

### 7.3 Cross-system joins through rendezvous nodes

Instead of N×M "stitch A to B" code, sources emit edges to **shared natural-key nodes**. Where those meet, the systems are joined, whatever order they were ingested in:

| Rendezvous | Emitted by |
|---|---|
| `dns:` | Ingress/HTTPRoute hosts, Service LB hostnames, Cloud DNS records, Cloud SQL/Redis hostnames, hostnames found in env/ConfigMaps |
| `ip:` | Pod IPs, Node IPs, Service LB IPs, forwarding rules, static addresses, Cloud SQL/Memorystore IPs, DNS A records, GCE NICs |
| `gcp:compute…/instances/…` | K8s Node `providerID` (`gce://p/z/name`), CAI instance |
| `gcp:iam/sa/<email>` | KSA annotation `iam.gke.io/gcp-service-account`, node-pool SA, GCE instance SA, IAM members |
| `gcp:wi/…` | KSA (given the cluster's workload pool), IAM members `serviceAccount:<pool>[ns/ksa]` and `principal://…/subject/ns/<ns>/sa/<ksa>` |
| `gcp:sqladmin…/instances/…` | CAI, Terraform, **cloud-sql-proxy container args** (`project:region:instance`) |
| `gcp:pubsub…/topics/…`, `gcp:storage…/<bucket>` | CAI, Terraform, env/ConfigMap values (`projects/p/topics/t`, `gs://bucket`) |
| `image:` | Containers, catalog `images` |
| `repo:` | Catalog, Argo CD `Application.spec.source.repoURL`, Terraform workspace config |

A reference to an entity that has not been observed (yet) creates a **stub** node (`observed=false`). It becomes real when its owning source reports it, and stubs nobody references are garbage-collected.

### 7.4 Ownership and reconciliation (fixes the wipe problem)

- Storage tables: `nodes(key, kind, name)`, `observations(key, owner, props)`, `edges(src, rel, dst, owner, props)`, `owners(...)`, `issues(...)`.
- A node may be **observed by several owners**. For example, Terraform and CAI both see a Cloud SQL instance, and each observation is kept separately. Merged props are shown with per-owner provenance.
- `reconcile(owner, batch)` runs in **one transaction**. It upserts what is present and deletes **only that owner's** observations and edges that are absent, then garbage-collects orphaned stubs.
- If a source fails, its last good state stays in place and is marked stale in health. The source's data is not deleted.
- The **Deriver** (`owner=derive`) and **Linker** (`owner=link`) recompute their whole output on every run and reconcile it as a batch, so they are idempotent and self-healing.

### 7.5 Canonical service linking (the centre point)

Evidence-scored rules produce `(Service)-[:RUNS_AS]->(workload)` and `(Service)-[:USES]->(cloud resource)`:

| Rule | Confidence |
|---|---|
| Allowlisted annotation (e.g. `acme.dev/service`) | 1.0 |
| K8s label in priority order (`app.kubernetes.io/name`, `app`, configurable) matching a name or alias | 0.9 |
| Container image ∈ catalog `images` | 0.85 |
| GCP resource label (`service`, `app`, configurable) | 0.9 |
| Argo CD Application name matching a service | 0.7 |

- Only top-level workloads are linked (those whose owner is not another workload).
- An ambiguous match produces edges for every candidate plus an `issue`.
- Label values that are not in the catalog produce `unknown-service` issues. Those issues feed catalog hygiene.

### 7.6 Query engine and MCP tools

Typed tools, available by default (all annotated read-only):
- `service_footprint`, `explain_membership`, `blast_radius`, `who_owns`, `service_access`
- `find_path`, `neighbors`, `get_entity`, `search`
- `unlinked_resources`, `findings`, `infra_health`, `infra_schema`

**Blast radius** uses per-relation **impact semantics** from the schema: `forward`, `reverse` or `none`, meaning whether a failure flows src→dst or dst→src. Footprint and ownership use direction-aware traversal rules that skip hub relations (`IN_NAMESPACE`, `IN_CLUSTER`, `IN_NETWORK`…).

**Footprint semantics.** Shared infrastructure (GCE node VMs, canonical Services, Teams) is included but never expanded. A node reached *through* a rendezvous (IP / DNS name) is a leaf: a ConfigMap pointing at `10.40.0.5` pulls in the Redis instance that holds that IP, not Redis's whole neighbourhood, and a call to `payments.payments.svc.cluster.local` shows payments' K8s Service as a dependency without swallowing the payments footprint. Anything reached across a reference edge (`CONNECTS_TO`, `CONFIG_REFERS_TO`, `SUBSCRIBES`) is marked `relation: depends_on` rather than part of the service.

Optional `graph_query` (read-only Cypher against Memgraph) is **off by default** and, in v0.1, only available to embedders through `build_server(graph_executor=...)` (not wired into the CLI). A query must pass the Cypher guard (section 8); the executor must use a read-only Memgraph role and a server-side timeout.

### 7.7 Memgraph projection (knowledge-graph integration)

- `MERGE (:InfraNode {key})` with `kind`, `name`, flattened props and `strata_run`.
- Each Service node is **matched** as `(:Service {name})`, using a configurable label and key, so the infra plane attaches to the **existing canonical node**. The knowledge graph's registry owns Service nodes: by default the projector never creates them, and edges to services missing from the knowledge graph are skipped and reported (`--create-missing-services` opts in).
- Edges are `MERGE`d with `strata_run`. Cleanup deletes only `:InfraNode` nodes and edges carrying a `strata_run` property with an older run ID, anchored on an `:InfraNode` endpoint (indexed, and it can never reach an edge between two non-Strata nodes).
- The projector **never** deletes a Service node or touches unlabelled data. Relationship types are validated against the schema before they are interpolated into Cypher. All values are parameters.
- One Memgraph serves **all clusters and planes**. (Ariadne needed one Memgraph per cluster, kept separate from the knowledge graph.)

## 8. Security and privacy

| Threat | Control |
|---|---|
| Secret leakage from sources | Secrets are listed **metadata-only** (`PartialObjectMetadataList`), so their data never leaves the API server. ConfigMap/env values are read in-process only to **extract references** (hostnames, IPs, Cloud SQL connection names, topic paths, `gs://` buckets) and are never stored. Container args are never stored; they are parsed in-process for the same references (e.g. the cloud-sql-proxy connection name). Terraform attributes use a **per-type allowlist**, and anything in `sensitive_attributes` is always dropped. A secret-pattern scrubber runs on every stored string (PEM keys, JWTs, Google API keys, `password=`). |
| Over-broad credentials | K8s: a ClusterRole with `list` only, and Secrets metadata only. GCP: `roles/cloudasset.viewer` + `roles/dns.reader`. No write permissions anywhere. |
| Wiping or corrupting other planes in Memgraph | Projector scoping (section 7.7). Statement-level tests assert every delete is `:InfraNode`-anchored and run-scoped, Service nodes are never created/modified by default, and labels/keys cannot be injected. A test against a real Memgraph is pending (STATUS.md). |
| Agent abuse (prompt-injected agent) | Typed tools by default. Optional Cypher only through the guard: an **allowlist** of clause keywords, a denylist of every write/admin keyword (including Memgraph's `TERMINATE`, `STORAGE MODE`, `DUMP`, `REPLICA`…), a **function-name allowlist** (blocks MAGE/procedure calls), no `CALL`, a single statement, a forced `LIMIT`. The server-side timeout and read-only role belong to the executor (not shipped in v0.1). |
| Prompt injection through infra data | Tool results carry a `_trust` notice. Labels and names are data. The knowledge graph must tag provenance before persisting anything derived from them. |
| Network exposure of the MCP server | stdio by default. HTTP binds `127.0.0.1`, **requires a bearer token** (constant-time comparison) and validates Origin/Host (DNS rebinding). No CORS. Body size cap. |
| Resource exhaustion | Per-query node and time budgets (results say `truncated`), depth caps, result-size cap (256 KiB) on every tool. |

## 9. Non-functional requirements

- Scale target for v1: 5 clusters × 20k K8s objects, 100k GCP assets. A full sync of one source in under 60s, and a typed query p95 under 300 ms on SQLite.
- Deterministic output for the same inputs, independent of ingest order (NS8).
- No source credential is ever written to the store or to logs.
- Zero-network test suite. Live-API code paths are exercised against local fake servers.

## 10. Rollout

| Phase | Scope |
|---|---|
| **v0.1 (this delivery)** | Core, the 4 connectors (catalog, K8s, CAI, Terraform) + Cloud DNS, derive/link, typed queries, MCP, Cypher guard, Memgraph projector, fixture estate, tests |
| v0.2 | Run against a real staging GKE cluster and project. Load-test. Projector against a real Memgraph. Snapshot export. |
| v0.3 | Incremental K8s watches, CAI real-time feeds (Pub/Sub). An Argo CD API connector. |
| v0.4 | Cartography import connector. Service-plane join (trace-derived edges onto `dns:` / `service:` rendezvous). |

## 11. Success metrics

- ≥ 90% of production workloads linked to a canonical service with confidence ≥ 0.85 within 2 weeks of rollout. Unlinked count trending down.
- On-call: the "affected services" answer for an infra incident takes < 1 minute, compared with today's manual process.
- Agent eval: ≥ 85% exact-answer rate on the NS question set across 3 frontier models.
- Zero secret-pattern hits in store audits (an automated scrubber audit runs in CI).

## 12. Risks

| Risk | Mitigation |
|---|---|
| Label hygiene is poor, so linking fails | Unlinked/unknown-service reports. Annotation and image rules. A catalog alias table. |
| CAI coverage or latency gaps | Direct API fallbacks per type (DNS rrsets already). Health surfaces stale owners. |
| Graph size and churn (pods, events) | Pods are kept and events skipped in v1. High-churn kinds can be excluded per config. Projection can exclude kinds. |
| Schema drift in K8s or GCP APIs | Generic ingestion for unknown kinds and asset types. Specific rules are additive. |

## 13. Open questions

1. The knowledge graph's Service node label and key property. The defaults are `Service` and `name`, and both are configurable.
2. Does an org-level CAI viewer grant exist, or project by project?
3. The canonical service label key used at Acme (`app.kubernetes.io/name` vs `service`).
4. Is Memgraph auth enabled in the knowledge graph? The projector supports a username and password.

## 14. Delivery status

See `docs/STATUS.md`, which records what was tested against fixtures or fakes and what was not run against real systems.
