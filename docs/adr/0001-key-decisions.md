# ADR 0001: Key technical decisions

Date: 2026-12-08. Status: Accepted.

## D1. Language: Python, not Rust

**Context.** Ariadne, the main prior art, is written in Rust. We need to decide which language Strata is built in.

**Decision.** Python 3.11+.

**Why.**
- The bottleneck is the breadth of integrations (GKE, Cloud Asset Inventory, IAM, DNS, Terraform, Argo, the catalog) and how fast the schema can evolve. CPU is not the bottleneck.
  - A full sync is dominated by API latency and pagination.
  - Graph traversal happens inside SQLite or Memgraph, not in our process.
- Google's first-class SDKs are Python (`google-cloud-asset`, `google-auth`). So are Kubernetes' official client (`kubernetes`, which already handles GKE exec auth) and MCP's official SDK (`mcp`).
- The knowledge-graph team already works in Python, so the people who maintain the system can be the people who own it.
- Rust's real advantages are memory use when caching every object of a 100k-object cluster, and a single static binary. Neither is a v1 requirement. The fact envelope (PRD section 7.1) is language-neutral, so a hot connector can be rewritten in Go or Rust later without touching the core.

**Consequences.**
- Startup and processing are slower than they would be in Rust. That is acceptable at the v1 scale target (PRD section 9).
- Typing discipline comes from dataclasses, type hints and tests.

## D2. SQLite is the system of record. Memgraph is a projection.

**Context.** The knowledge graph runs on Memgraph, and Memgraph Community holds one database per instance. Strata has to keep per-owner bookkeeping: which source observed which fact.

**Decision.** Strata keeps its own SQLite database with owner-scoped observations and edges. A projector publishes the merged graph into Memgraph under `:InfraNode` and attaches it to the knowledge graph's `(:Service)` nodes.

**Why.**
- Per-owner reconciliation is relational bookkeeping: set differences per owner, done in transactions.
- Keeping the reconciliation logic in one place, independent of the database, makes it testable without Docker.
- The projector touches only data that Strata created, and it is fully rebuildable from SQLite.
- This removes Ariadne's one-database-per-cluster constraint.

**Consequences.**
- There are two copies of the data. SQLite is small: one file of tens to hundreds of MB.
- Projection lag equals the sync interval.

## D3. Joins happen at natural-key rendezvous nodes, not through pairwise stitching code

**Decision.** Every connector emits edges to shared keys: `dns:`, `ip:`, `gcp:...`, `image:`, `repo:`. References to entities that have not been observed become stubs.

**Why.**
- The result is the same whatever order sources are ingested in, so ingestion is commutative.
- Adding a new source creates joins with every existing source automatically.

**Consequences.**
- Key normalisation must be identical in every connector. All normalisation lives in `strata/urn.py`.
