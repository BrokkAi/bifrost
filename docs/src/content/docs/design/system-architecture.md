---
title: System Architecture
description: Follow a Bifrost request from an editor or agent through the runtime, analyzers, semantic engines, and store.
---

Editors, agents, CLI clients, and library callers use the same analysis runtime.
Transport stays at the outer edge; orchestration, language knowledge, semantic
engines, and durable storage sit behind it.

![Bifrost is layered from clients and protocol adapters through one runtime into query, policy, flow, and analysis engines backed by language front ends and a SQLite store.](../../../assets/design-system-overview.svg)

## Layer map

### Client and protocol layer

The CLI, Rust library, Python client, MCP server, and LSP server are entry
points. MCP is optimized for tool calls from agents; LSP is optimized for
editor navigation. Shared analysis services decide whether a graph edge is
proven and whether an empty result is complete.

The protocol-neutral runtime owns the shared code-intelligence operations and
their serializable extension boundary. Protocol hosts map requests,
cancellation, and errors onto that runtime. Canonical result data is produced
below the transport boundary, so equivalent operations have the same semantics
whether they arrive over JSON-RPC or MCP.

### Query and policy layer

Rune Query Language (RQL) is the single authoring syntax for the
canonical typed `CodeQuery` model. The RQL compiler produces a `CodeQuery`.
Canonical JSON is generated from a decoded `CodeQuery` and remains its stable machine-facing serialization: MCP clients can supply fields
inline, and `query_file` accepts saved `.rql` queries. Both paths reach the same
typed logical and physical planner. Rust embedders can also construct the model
directly. See
[Query Representations](/code-querying/#query-representations) for the detailed
trade-offs and execution surfaces.

Policies add versioned authoring, endpoint selection, finding construction,
completion rules, and report formats. A structural endpoint match selects a
source or sink. The dataflow executor establishes whether a path connects them.

### Flow layer

The flow crate owns language-neutral value-flow, taint, typestate, type-flow,
and reusable-summary clients. They reuse one bounded interprocedural
call/return engine while retaining separate domains and result contracts. A
taint class, typestate state, and inferred receiver class remain distinct types.

### Analysis layer

`brokk-bifrost-analysis` is the shared engine. It coordinates workspace
snapshots through the multi-analyzer and owns shared algorithms, structural
indexes, usage analysis, semantic lowering, CFG/ICFG construction, and the
bridge code that needs parsing.

Above it, each language family's analysis crate holds its adapter and support:
`brokk-bifrost-python-analysis`, `brokk-bifrost-rust-analysis`,
`brokk-bifrost-go-analysis`, `brokk-bifrost-cpp-analysis`,
`brokk-bifrost-csharp-analysis`, `brokk-bifrost-php-analysis`,
`brokk-bifrost-ruby-analysis`, `brokk-bifrost-js-ts-analysis` for JavaScript and
TypeScript, and `brokk-bifrost-jvm-analysis` for Java, Kotlin, and Scala. The
multi-analyzer routes each file through these adapters while presenting shared
capabilities to callers. `brokk-bifrost-tools` links all nine families into the
complete language table and provides the shared product tools.

### Core and language-knowledge layer

`brokk-bifrost-core` contains the shared domain model: project files,
languages, code units, structured names and identities, cancellation, compact
IDs, canonical hashing, and cache-database foundations. The language-knowledge
crates depend only on core among Bifrost crates: `brokk-bifrost-jvm`,
`brokk-bifrost-go`, `brokk-bifrost-rust`, `brokk-bifrost-cpp`,
`brokk-bifrost-python`, `brokk-bifrost-csharp`, `brokk-bifrost-php`,
`brokk-bifrost-ruby`, and `brokk-bifrost-js-ts`. They hold syntax helpers,
language rules, and vocabulary without depending on the analysis engine.

`brokk-bifrost-semantic` builds on core and language knowledge. It owns semantic
models and the vocabulary used by lowering; algorithms that need the engine
remain in `brokk-bifrost-analysis`.

Language rules stay in language crates because Java overload applicability,
Rust module routing, C++ macro-aware identity, and Ruby autoload visibility use
different semantics. Typed interfaces let them produce common evidence shapes.
The adapter and resolver boundary is defined in the
[front-end chapter](../identity-and-language-frontends/#shared-syntax-language-specific-semantics).

### Storage layer

`brokk-bifrost-store` owns the SQLite analyzer store and name resolution,
including their per-language modules. It depends on semantic, core, and the
language-knowledge crates and sits below the analysis engine. It persists
content-addressed, queryable facts and projects them through workspace-generation
views. It also stores the
complete acyclic class-set dimension of reusable procedure summaries as
normalized rows with exact dependency and read evidence. A serialized writer
and bounded reader pool allow writes and snapshot reads to proceed concurrently.
Other complete immutable derived values remain in memory within explicit byte
budgets. The storage chapter's
[analysis storage layers](../storage-and-cache/#analysis-storage-layers) define
the boundary between those durable, projected, and cached representations.

## Request lifecycle

A typical request follows this sequence:

1. The host binds the request to a workspace generation and cancellation
   token.
2. The query layer validates the operation, limits, and requested capability.
3. The analyzer selects durable facts and current source content by exact
   identity.
4. If the request needs deeper semantics, language adapters materialize
   immutable per-file semantic artifacts and a bounded interprocedural view.
5. A structural executor, usage resolver, or flow client computes evidence
   under the request budget.
6. The runtime canonicalizes results together with execution status, proof,
   completeness, diagnostics, and provenance.
7. The protocol adapter maps that result to its wire format and preserves its
   uncertainty and analysis boundaries.

The workspace generation associates each result with the exact source snapshot
used to compute it. The
[revisioned workspace projections](../storage-and-cache/#revisioned-workspace-projections)
section describes the read-side isolation mechanics.

## Tree-rooted source identity

An immutable Git tree is the project source identity: an object database
together with a `TreeOid`. Checkout paths do not name that identity.
`LogicalRepoId` comes from a canonical remote URL, the Git common directory,
or an explicit id. `TreeLogicalRoot` is one synthetic absolute root per
repository, so two trees share that spelling. A cached `open_tree_view`
publishes under `WorkspaceId::for_session()` so independently opened trees
have separate heads. Dropping the last session head lease clears those heads
and leaves revision rows for lease-aware collection. Cached diff endpoints
built by `build_revision_image_with_cancellation` use a root-derived workspace
ID and retain a separate projection lease.

`TreeScope` is `Whole` or `Subset` of root-relative paths.
`RevisionImageProject::from_tree` builds the project from that scope inside
the object database. It does not export a checkout. `HostExternalContext` is
the only route to host documents the tree does not hold. Live captures default
to `HostWorkspaceFallback::Allow` for untracked `.bifrost/*` documents.
Callers that select `TreeOnly` read workspace configuration from the tree
and retain the host root for toolchain and dependency discovery. MCP scoped
revision requests permit fallback to the checkout for missing configuration.

`OverlayProject` and checkout export of a tree (`export_complete_tree`) are
retired. Saved bytes enter
through `SavedDiskCapture` and `SyntheticTreeBuilder`, which write the changed
ancestor trees into an isolated object database. Capture reuses clean index
object ids and hashes files Git still reports dirty. The mutable
`FilesystemProject` remains the live checkout project until Phase 2b.

A session can now retain a `SavedDiskCaptureCache` across saves (#17022).
That path reuses certified dirty-file content. The M6 stateless measurements
predate its landing.

### Pinned and paired views

`PinnedTreeView` freezes one `WorkspaceAnalyzer` generation. `TreeViewAuthority`
names the project, membership, configuration, host-external context, selected
`(workspace, language, generation, revision)` snapshots, and their projection
incarnations. The view keeps `<db>.leases/` revision pins, and any session
head lease and projection lease, for as long as that answer must stay readable.

`pin_current_view` shares only content-keyed products with a live analyzer.
On a live project it retains source bytes the object database cannot reproduce
and then refuses live-disk source reads. `open_tree_view` is the concurrent
entry. It uses the caller's operation token and allocates a session projection
when a shared cache is supplied. Without a cache it builds in an ephemeral store.
Tree-backed callers must pass `Some(project.blob_identities())` to the opener.
When branching, pass the head project’s blob inventory.
`open_tree_view_from_base` copies a reusable base projection with
`seed_workspace` and then closes only changed inputs, including languages the
base did not have. A different store, or a different `HostExternalContext`,
builds the head cold. `PairedTreeViews` retains base and head together.
`paired_reconcile_input` requires both views to share one store and returns
changed placements, configuration inputs and publication stamps for future
paired reconciliation. The seeded opener runs `build_filtered` directly.

### Resident selected roots

`sources` builds a separate scoped analyzer and holds the session publication
lock across that construction and its membership fence, the same lock
`update_paths` and the watcher take.

`selected_roots` does not. Admission checks the prepared generation, verifies
the roots against that generation, and pins it under a read of the session.
The read is dropped before evaluation. Concurrent publication can proceed
while the policies run. The pin is the authority, the revision leases, the
detached relational snapshots, and any dirty source bytes evaluation must not
re-read from disk. Omitting the field evaluates the whole resident workspace.
An empty list selects no positive roots. Eligible policies stay on that
resident analyzer and report `selected-roots`; a policy that needs the whole
workspace reports workspace scope. In mixed policies, ordinary file-anchored
findings are still filtered by their primary path. Whole-program and file-set
findings retain workspace scope even with an empty selection. The field cannot
be combined with `sources`,
`diff_base`, or `diff_scoped`, and these runs do not publish whole-domain
policy units.

### Operation cancellation

A shared analyzer cache stores no cancellation token. Each
`open_tree_view` or revision-image build attaches its caller's
`&CancellationToken` to the operation's store context for build-lock,
fan-out and delegate waits. A pin checks its caller's token and passes it to
dirty-source capture. Revision-lease acquisition and projection-incarnation
capture during that pin have no token parameter. Cancelling one operation leaves another
view of the same cache running. Branch opening checks cancellation before
queueing the seed. The seed writer checks the same token on entry and uses
a SQLite progress handler to interrupt an in-flight copy.
A policy deadline is a child token: it stops that policy, and the batch
deadline and explicit cancellation still reach it.

### Phase 2b boundary

Phase 2a is this library surface: `(object database, tree id)` projects,
`TreeScope`, saved-disk and synthetic builders, session-scoped pinned and
paired views, per-operation cancellation, and resident `selected_roots` that
does not hold the publication lock. `FilesystemProject` stays the mutable
checkout until Phase 2b. The MCP host can bind one workspace or serve multiple
named workspace services on one connection with repeated `--workspace NAME=PATH`
arguments. Phase 2b also covers the planned `bifrost serve` and Mjolnir LSP
consumers. Callers that
need concurrent trees open pinned views themselves and keep each view's leases
beside the analyzer that answers from it.

## Representation lifetimes

| Representation | Typical lifetime | Why |
| --- | --- | --- |
| Parsed declarations and structural rows | Across processes and compatible worktrees | They are the reusable, queryable, content-addressed output of upfront workspace indexing. |
| File semantic artifact | Across requests while its full validity key matches | It is immutable but more expensive and memory-heavy than structural rows. |
| Bounded ICFG snapshot | One solve or retained result | Its dense IDs and expanded contexts are run-local. |
| Complete procedure summary | Across compatible solves within a bounded repository | Its stable semantic identity can replace re-analysis, but only for inputs covered by its validity key. |
| Finding/report | One exact policy, snapshot, and configuration identity | Presentation must refer to the evidence actually solved. |

*Upfront indexing* stops after publishing source-derived declarations and
structural relations. File semantic artifacts, bounded ICFGs, and solver state
are materialized on demand.
[Storage and Cache Strategy](../storage-and-cache/#content-addressed-relational-facts)
shows how those indexed facts are published and reused.

## Dependency boundaries

Dependencies point downward only. From the bottom up, the crate layers are:

- core and the language-knowledge crates hold shared types, syntax, language
  rules, and vocabulary;
- semantic holds semantic models and lowering vocabulary;
- store holds the SQLite analyzer store and name resolution;
- analysis holds the shared engine and parsing-dependent bridges;
- the nine language-family analysis crates hold adapters and support;
- tools links every language into the complete table and exposes product tools;
- flow depends on the semantic-provider contracts from analysis;
- RQL and policy build typed user-facing operations above analysis and flow;
- runtime composes the protocol-neutral product surface; and
- MCP and LSP remain hosts at the outer edge.

The layering keeps ownership explicit. A type belongs in core only if it needs
no analyzer, store, grammar, or language module.

## Local-first service boundary

The shipped service model is local: analysis runs against a client-approved
workspace root and reads local source. Saved working-tree bytes and immutable
Git trees are the source the analyzer reads. Unsaved editor buffers are not a
project identity. Source custody stays within the local trust
boundary. A remote multi-tenant service would require additional decisions
about authentication, resource isolation, cancellation, cache tenancy, and
version negotiation. That deployment model remains a research topic; the
current architecture assumes a local service boundary.

## Cross-cutting invariants

Every subsystem is expected to preserve the same invariants:

- exact identity is structured and source- or resolver-backed, and a tree
  project's durable source identity is its object database and tree id;
- source coordinates support identity claims; durable identity requires the
  structured subject behind those coordinates;
- partial positive evidence remains usable; absence claims require
  complete coverage;
- cancellation and budget exhaustion are terminal properties of that request;
- cache publication requires complete, current inputs;
- run-local dense IDs never escape as durable identities.

The [Evidence and Result Contract](../evidence-and-results/) shows how these
invariants appear at the client boundary.

## Policy coordinator: diff-base unit reuse

The policy coordinator evaluates the requested policies against a workspace
and, for `--diff-base`, a base revision. It applies the diff join, suppressions,
inline comment directives, scope, the baseline, and reporting after
evaluation, in that order of precedence, so a finding carries the most
specific decision that accepted it. Inline directives are read from the
analyzer's comment facts only in files that hold an unclaimed finding, so
their cost follows the findings and the directive prefix is a report-time
input that no cached product depends on. Reuse must produce the same canonical
report and exit status as a fresh full evaluation. Execution timings, reuse
measurements, and work counters describe the run and are excluded from that
comparison; finding identities, ordering, evidence, diagnostics, completeness,
and obligations are included.

### Repeated assertion subjects

Within one serial policy batch, assertion policies with identical subject
queries can share a complete whole-workspace subject selection. Compatibility
requires the full canonical query, including captures, branch order and
execution controls, identical query limits, and the same immutable analyzer
and pinned semantic-model context. This boundary always has an unrestricted
AST selection. Each policy builds its own selected AST-id set and correlated
row-family session afterward; those products are not shared across policies.

The batch retains only selections with multiple consumers and bounds their
combined rows, evidence records and dependency keys by a retention weight.
Incomplete, diagnostic-bearing, cancelled or unattributed selections are not
reusable. Each consumer retains its original logical work charges and checks
cancellation independently. Captured dependency reads are replayed into the
active ledgers without transferring a producer's ledger to another policy.
The cache ends with the batch and does not change transactional diff-unit
publication, policy ordering, or the canonical report.

### Seed units and dependencies

A seed unit restricts a query's initial file enumeration to one file. It does
not restrict subsequent caller, import, dispatch, or other cross-file lookups.
The recorded inputs of the execution determine whether the unit remains valid.
The coordinator enumerates the current seeds on every run, so a newly matching
file enters evaluation even when an earlier unit returned no rows.

Only exhaustive, diagnostic-free units with complete dependency evidence may
replace full execution. The coordinator checks cumulative budgets after
merging. A failed proof widens the query to full execution.

For a resident `selected_roots` request, widening preserves the authored
evaluation domain. The coordinator projects file-anchored findings onto the
requested paths for the report. Dependencies outside those paths can still
affect a finding or cause incomplete evaluation. A run can skip evaluation
only when generation-bound evidence proves that no selected file can host any
possible primary language of its file-anchored findings. An unknown or
incomplete proof falls back to evaluation. File-set findings retain workspace
scope. The proof and skipped result are request-local; reusable policy units
retain their full evaluation results.

### Set composition within seed files

A full set expression visits branches in authored order. An eligible seed
partition executes that same expression within each file, preserving the
representative of a repeated key and its evidence. The first value
for a repeated key is retained, and later provenance traces are appended up to
the sixteen-trace bound with a truncation indication. These per-key semantics
are observable in policy evidence and relational assertions.

Across files, result order is not a contract. Seed enumeration is deterministic
for fresh and incremental execution. An except with a union minuend may be
partitioned only when every intermediate key, the set-difference key and the unit merge key
identify the producing file; then two files cannot choose different first
writers for the same key. A reached cumulative cap widens to full execution.
An intersect anywhere in a newly admitted union-minuend except tree, including
a subtrahend, stays whole: a complete empty operand can skip later work in one
seed even though the whole execution evaluates it.

Sliceable union trees therefore retain each leaf branch's contribution in each
file unit until the global merge. Each row carries its authored branch path in
both its public and detailed provenance. The merge orders contributions by
branch path, then seed-file order, then the leaf execution's row order. Only
then does it deduplicate keys. Item and detailed evidence move together.

The invariant is: for every row key, the merged value is the first value in
the full branch-major execution, and its provenance is the same bounded prefix
of that execution's trace sequence, with the same truncation indication. This
is the choice the implementation makes today; another reasonable choice of
representative value and bounded provenance prefix is acceptable (owner
decision 2026-10-30) as long as it is chosen deterministically (the run-to-run
contract in AGENTS.md), the provenance is truthful and bounded, the
truncation indication is carried, and incremental and full evaluation of the
same code agree.
Ordered union concatenation is associative, as is retaining a bounded prefix
while propagating truncation. Flattening nested unions without intervening
steps preserves this invariant, including when branches enumerate overlapping
files or only one branch's results change in an edited file.

The eligibility check requires union-only Set nodes with no pipeline suffix on
those nodes, supported leaf plans, and a common seed-file comparator. A suffix
after a Set would consume already-deduplicated rows and needs a separate proof;
intersection and difference are not distributive over arbitrary seed files.
These shapes remain Whole. Registration-dependent typestate, value-flow,
taint, and witness steps, and decorator-binding projections, also remain
Whole. Unions containing `absent_member` are also excluded: that operation
merges caller-root evidence into the value itself, which cannot be reproduced
by retaining a first value and appending provenance. Selector compilation that
consumes live selected-site lists retains its
existing whole-union path until it can use the same global composition.

### Budgets are part of the proof

Full union execution divides remaining scan and pipeline budgets among its
branches and may retry a starved branch. Exhaustive file units alone do not
prove that a full union would avoid starvation.

For a sliced union, cumulative scan and pipeline work must stay below the
smallest branch share implied by the union tree. The bound uses the maximum
product of sibling counts along a root-to-leaf path. This conservative test
proves that the full execution cannot enter a fair-share retry. Semantic lanes
are shared without this division and retain their ordinary cumulative checks.
Reaching a bound requires full execution, preserving its completion and
diagnostics rather than guessing which prefix it would return.
