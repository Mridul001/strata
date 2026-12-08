# Strata v0.1: delivery status

What exists, what is verified, and against what. "Verified" here means an automated test in
`tests/` passes (the full suite runs in seconds with zero network).

## Behaviour changes for existing manual-mode configs (auto-mode release)

1. **A source removed from the config is removed from the store** on the next full run. Before, its facts stayed
   forever. `--only` runs never remove anything. Two configs sharing one store would now remove each other's
   sources: use one store per config.
2. **The config is validated.** Unknown or misspelt keys, leftover `CHANGE_ME` placeholders and badly formed scopes or
   cluster labels stop the run with a list of problems. Before, they were silently ignored. Inside the `--every`
   loop, a bad edit is logged and the loop keeps the last good data.
3. **A missing input file fails its source and keeps its last good facts.** Before, it was read as "no objects"
   and wiped the source.

## Verified against the synthetic estate (fixtures)

The estate (`tests/fixtures/estate/`) is one GKE cluster (`prod-eu`), one GCP project
(`acme-prod`), one Terraform workspace and a two-service catalog, with deliberate gaps (an
unlinked CronJob, an unknown-service label, a public bucket, an over-privileged node SA) and
12 planted secrets. One test clones it into a second cluster (`prod-us`) with identical namespaces,
Service names and ClusterIPs.

| Area | Status |
|---|---|
| NS1 service footprint (+ `explain_membership`) | verified (`test_queries.py`) |
| NS2 blast radius of a GKE node VM → both services, both teams, explainable path | verified |
| NS3 blast radius of Cloud SQL (by connection name) and of a Pub/Sub topic | verified |
| NS4 who owns a pod IP, hostname, GCLB IP, Redis IP; shared node VM flagged as shared | verified |
| NS5 effective access: WI → impersonated GSA → IAM roles; direct `principal://` binding; RBAC; node-SA fallback; broken WI flagged | verified |
| NS6 Terraform resource `MANAGES` the CAI resource (same key) | verified |
| NS7 unlinked workloads / cloud resources, unknown-service issues | verified |
| NS8 ingest-order independence (all 120 permutations of the 5 source batches), owner isolation, idempotent re-run, failing source isolated with last-good facts kept | verified (`test_store.py`) |
| No planted secret in the store file, the Memgraph projection or tool output | verified (`test_security.py`) |
| **Many clusters, one graph**: two clusters with identical Service names/ClusterIPs stay distinct (in-cluster DNS names and ClusterIPs are cluster-scoped keys); blast radius never crosses clusters; both attach to one canonical service; dropping one cluster leaves the other untouched. A mutation check confirmed the test fails without scoping. | verified (`test_queries.py`) |
| Cypher guard: 7 read queries accepted, 23 write/admin/procedure/injection forms rejected (incl. backtick-quoted function names) | verified |
| Projector: no unscoped deletes, run-scoped cleanup, Service nodes matched not created, identifier injection rejected | verified at statement level |
| MCP: in-process tools; streamable HTTP with bearer auth (401), DNS-rebinding protection (403 Origin / 421 Host), no CORS; stdio subprocess | verified (`test_mcp.py`) |
| CLI: ingest → query → health → project (dry-run JSONL); `ingest --every` loop survives a failed run and stops on signal | verified (`test_cli.py`) |
| Graph explorer (`strata ui`): whole graph with hub edges hidden, category overview above 1500 nodes, owner filter, node/edge details, neighbours, question → subgraph with the explaining path; loopback only, Host 421 / Origin 403 / non-GET 405, strict CSP, no `innerHTML`/`eval`/inline script in the static files, no planted secret in any response | verified (`test_ui.py`); clicked through by hand in a browser on the fixture estate |
| End-to-end local run (`scripts/local_demo.py`): ingest, idempotent re-run, re-sync of a changed cluster leaves every other owner byte-identical, 13 queries, dry-run projection, MCP over in-process/stdio/HTTP, auto mode through the real CLI (discover, ingest, catalog suggest, discover --write), secrets audit | 29/29 checks pass |
| **Auto mode, parity**: on the fixture estate, auto mode produces byte-identical cluster, cloud, Terraform and derived facts to manual mode | verified (`test_auto_mode.py`) |
| Auto mode, discovery: project from the asset name (not the parent number), zonal and regional names, RUNNING/RECONCILING/DEGRADED read, PROVISIONING/STOPPING skipped, public/private/DNS endpoints, include/exclude filters, manual entries win, same-name clusters qualified with a high-severity finding, pinned labels | verified |
| Auto mode, retirement: a vanished cluster is removed only after a successful listing; failed listing, `--only` runs, stopped clusters and failed sources keep their facts; removing a scope or a manual source removes its facts; switching manual ↔ auto leaves no stale owners | verified |
| Service inference: label/annotation/Argo CD/workload-name signals; bare Jobs/Pods and platform namespaces skipped; hostile or secret-looking names refused; a catalog service is never changed; suggest mode fills only catalog gaps; inferred services never projected unless asked; `catalog suggest` round-trips into manual mode with identical links | verified |
| Config validation: unknown keys (with "did you mean"), leftover `CHANGE_ME`, bad scopes, labels with `/` or `@`, every shipped config and the staging ConfigMap (once filled in) | verified |
| A missing input file fails its source instead of wiping it (fixed in this release; it used to read as "no objects") | verified |
| Tests are offline by construction: a guard fails any test that tries to reach a non-loopback address | enforced (`conftest.py`) |

## Verified only against local fakes

| Code path | Fake | What it proves / does not prove |
|---|---|---|
| `LiveKubeSource` | HTTP fake apiserver + real `kubernetes` client and kubeconfig | discovery, pagination (`limit`/`continue`), bearer header, CRD listing, Secrets requested as `PartialObjectMetadataList`, 403 → `forbidden` coverage. Does **not** prove behaviour against a real GKE control plane (exec auth plugin, aggregated APIs, very large lists). |
| `LiveGcpSource` (CAI) | HTTP fake CAI REST endpoint + real `google-cloud-asset` client | REST paging, RESOURCE/IAM_POLICY merge, IAM denial degrades coverage. Found and handled: the REST transport sends enums as ints (`$alt=json;enum-encoding=int`). Does **not** prove the exact JSON shape of every real asset type. |
| Cloud DNS | fake session | `managedZones` / `rrsets` paging only. |
| Auto mode, live | fake CAI + fake kube-apiserver over **real TLS with its own CA** | discovery request (two asset types), CA trust (a wrong CA is refused before any request, so the token is never sent), Google token as bearer, token refresh mid-run, CA temp file removed, no token in errors or the store, unreachable cluster and denied discovery isolated. Does **not** prove a real GKE control plane accepts the token. |

## Not run against real systems (do this in v0.2 before relying on it)

1. **A real GKE cluster.** Run `strata ingest` with a `live:` kubernetes block using a read-only
   ClusterRole: `get`/`list` on the explicit resource list in `deploy/staging/rbac.yaml`, which leaves out Secrets
   (a role that may list Secrets can read their values; the connector records them as `forbidden` coverage).
2. **Real Cloud Asset Inventory.** Assumptions to confirm against real exports:
   - Cloud SQL CAI names use `//cloudsql.googleapis.com/...` while the asset type is
     `sqladmin.googleapis.com/Instance`; both are canonicalised to `sqladmin` in keys.
   - GKE cluster names may appear as `.../zones/<z>/clusters/` or `.../locations/<l>/clusters/`; both are canonicalised to `locations`.
   - ManagedZone CAI names use the project **id**, matching the DNS API (records are keyed by project id).
   - CAI does not export DNS record sets (the live source reads them from the DNS API).
   - `gce-internal` Ingress components are regional (`regions/<r>/...`).
3. **A real Memgraph.** The projector's Cypher is generated and tested as text; it has not been
   executed against Memgraph (no Docker on the build machine). Check: index DDL, `MERGE` on
   relationship property `{owner: ...}`, and cleanup performance on a large graph.
4. **The container image and staging manifests** (`Dockerfile`, `deploy/staging/`) parse-check but have not been
   built or applied (no Docker or kubectl on the build machine). Expect small fixes on the first deploy; see
   [RUNBOOK.md](RUNBOOK.md) section 6.
5. **Scale.** The PRD targets (5 × 20k K8s objects, 100k assets, query p95 < 300 ms) are not load-tested.

## Known limitations (v0.1)

- Terraform state is read from a local file; reading `gs://` backends directly is not implemented
  (copy the state with `gsutil cp` using a read-only identity, or add a GCS loader).
- Full re-sync each run (no K8s watches / CAI feeds yet; v0.3).
- `graph_query` has no executor wired into the CLI; embedders pass one to `build_server`.
- The linker's annotation keys are added to the K8s annotation allowlist by the pipeline; if you use
  the mapper directly, add them yourself or annotation-based links will not fire.
- Pod IPs are treated as VPC-global (true for VPC-native GKE, where pod ranges don't overlap). Clusters with
  overlapping pod CIDRs (routes-based or non-GKE) would need pod IPs scoped like ClusterIPs.
- Two-label URL hosts (`foo.bar`) are kept as DNS names: they cannot be told apart from real domains
  without a TLD list. Single-label hosts resolve to the object's own namespace.
