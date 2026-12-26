---
title: Storage and Cache Strategy
description: How Bifrost persists source facts, projects live workspaces, reuses complete derived values, and invalidates them safely.
---

Bifrost reuses a stored answer only while its source, language semantics, and
configuration still match the request. Durable facts, workspace membership,
derived in-memory values, and generated semantic-model objects use different
identity and retention rules.

![Source content is published as complete relational facts, workspace revisions select the live projection, and bounded readers build complete derived values. Semantic-pack objects remain in a separate catalog.](../../../assets/design-storage-cache.svg)

## Design goals

Storage must support reuse across processes and compatible Git worktrees while
keeping stale or incomplete state out of current answers. Indexed relational
queries avoid reopening every file, and explicit budgets constrain memory and
concurrent work under interactive workloads.

The design separates *identity*, *liveness*, and *retention*. A row can remain
on disk after the live workspace stops selecting it. An evicted derived value
can be rebuilt from its durable inputs. Garbage collection may lag invalidation
while selection rules keep the old state out of current answers.

## Analysis storage layers

| Layer | Identity | Lifetime | Role |
| --- | --- | --- | --- |
| Content facts | Content or Git blob identity, language storage key, and analysis generation | Across revisions, processes, and compatible worktrees | Queryable declarations, ranges, imports, hierarchy inputs, and other source-derived facts |
| Workspace projection | Bound workspace, revision, relative path, and selected language generation | One immutable view of a workspace | Maps live paths to content and prevents facts from another revision or worktree leaking into a request |
| Derived values | Full semantic and dependency key for the value being computed | Memory-resident by default; selected exact-evidence summaries can survive across processes | Semantic artifacts, graph projections, evidence indexes, and reusable procedure summaries |

### Content-addressed relational facts

The persistent analyzer store is SQLite. Its rows are normalized, queryable
relations: declarations and their structured names, source ranges, signatures,
imports, containment, supertypes, and other inputs used by higher layers.

For Git-tracked source, the blob object ID supplies content identity. The same
bytes can reuse parsed facts at another path, revision, or linked worktree.
Language and dialect also enter that identity: TypeScript and TSX, JavaScript
and JSX, or C and C++, can produce different facts from byte-identical input.

A parse or extraction job prepares its complete fact set, then publishes that
set with a completion marker in one transaction. Cancellation, timeout, parser
failure, and interrupted writers leave an unusable candidate. Readers select
only committed facts marked complete in the active analysis generation.

For Rust, the lowered semantic IR and each procedure's partial flows are
content facts as well, but they are persisted on demand (#16114). A cold parse
writes canonical source facts and the resolution bundle only; navigation,
symbol, usage, and LSP reads never lower or publish semantic IR. The first
semantic consumer of a language (policy evaluation, `explain_policy`, a flow
query, or a semantic `query_code` step) ensures IR for every analyzed file it
evaluates before opening its read snapshot. A build-phase publisher lowers the
missing blobs outside the cross-process build lock and commits each bounded
batch under a publication head and a semantic producer epoch. A blob without a
current canonical publication is reparsed by the startup reconcile, and until a
current semantic publication exists the artifact can still be lowered on demand
from the selected source in memory without writing rows. A later resolution
producer upgrade replaces only its derived products, preserving healthy
canonical source facts and their publication identity; the shared blob payload
cost keeps any already-persisted IR bytes through that replacement. An IR
producer upgrade moves the active epoch, so older heads stop validating and
cache collection reclaims their rows and payload charges. The byte-capped
semantic artifact cache holds complete artifacts of both kinds: decoded from
rows or lowered on demand. If an actual source decoder detects corruption, it
withdraws only the exact publication it read. A concurrent newer repair survives
that withdrawal, and ordinary synchronization repairs missing or withdrawn
source. The
[Dataflow Engine](../dataflow-engine/#composed-taint-over-stored-partial-flows)
chapter describes what the rows contain and how taint queries compose them.

### Revisioned workspace projections

The store also needs a path mapping for the files in a workspace. An immutable
workspace revision maps workspace-relative paths to content identities and
records workspace-specific structures such as package mounts and path-to-symbol
anchors.

Each read connection selects the revision it serves. Its live views join that
selection with the active per-language generation and complete content facts.
This projection is the main isolation boundary:

- an old row may remain physically present but is invisible to the live view;
- two worktrees can share blob facts while retaining different path mappings;
- a request observes one selected projection instead of a mixture of revisions;
  and
- replacing a path-to-content mapping does not require rewriting global facts
  for content that is still reusable elsewhere.

Source files and retained configuration inputs share this revision selection.
Their roles remain explicit: only source inputs own declaration and package
projection rows. Cargo manifests and Cargo configuration files
(`.cargo/config.toml`) retain their exact bytes independently of parsed source
facts, so an older revision remains interpretable after reopening the cache.
Changing either advances the workspace revision without replacing unchanged
source publications. Cargo acquisition also observes ancestor and Cargo-home
configuration and contained includes. It records one immutable
`bifrost.acquired-cargo-config.v2` input set in the existing dependency-evidence
tables, outside selected dependency declarations. That set contains typed
per-manifest facts, completeness, logical input identities and references to
selected local configuration snapshots; it does not retain external TOML or
home paths. Parsed configuration documents remain request-local.

Rust standard-root certificates describe a build as configured by recorded
inputs, with Cargo invoked at the workspace root or a member-package directory.
Other invocation directories, member configurations excluded by the selection's
ignore rules, and uncaptured command-line configuration or environment overrides
are outside this certificate. Root configuration is also point-read when ignored;
ancestor and Cargo-home settings cause a gap when they cannot be modeled.

Cargo interpretation, including cfg, source replacement, build targets and
stdlib build mode, consumes this acquired input set. Its digest binds derived
dependency evidence and crate reconciliation. External input receipts are
revalidated at admission, including an otherwise empty incremental update;
changed inputs withdraw reconciliation and feature projections even when the
repository revision is unchanged. Relative Cargo-home settings bind the process
working directory as well; only its hash enters the durable acquired record. Incomplete acquisition cannot certify absent
settings. The selected local bytes and acquired input set remain the durable
authorities; parsed manifest and configuration tables are not another source
of truth.

A live source that source admission refuses (a binary file, an overlong
structural line, a budget refusal) is never a selected source row. The revision
records it instead in `workspace_source_refusals`, with its content identity
and the refusal reason. The selected revision therefore accounts for every
listed source: selected, refused with a reason, or missing. A consumer that
compares the revision with the disk listing, such as the Go tool context's
input observation, treats a recorded refusal as an explained exclusion and
still validates its bytes. Full builds and incremental updates classify a
source the same way, and editing a refused file advances the revision.

A language whose capture opts in (Python today) likewise records a
configuration path it could neither read nor prove absent, such as a manifest
that is a symbolic link leaving the workspace, a directory named like a
manifest, or a path the selected view could not classify. The revision stores
it in `workspace_unavailable_configuration_inputs` with a short cause, never an
operating-system message. Readers treat the path as unavailable rather than
absent, so only the files that path would govern report unknown placement while
unrelated files keep their answers. A language that does not opt in captures and
stores nothing there.

Scoped sessions share the repository's content facts but select their files
through a unique session projection. They never reconcile their partial file
listing under the live workspace's identity. The projection remains available
while any analyzer context uses it and is deleted when the last owner drops;
the content facts remain reusable by later scoped or whole-workspace builds.
Scoped builds use the same cache-location resolution and build lock as normal
persisted builds, including both cache-directory overrides.

Ordinary tree-backed branching also gets its own workspace projection. The
branch operation calls `seed_workspace` to copy the selected source revisions
and their selected inputs, including overlays, into a fresh session workspace.
It requires a shared host external context, validates source completeness and
producer epochs, and refuses to seed when the source is stale, retiring, or
otherwise unsafe to copy. `publish_workspace_heads` first publishes the seeded
heads. The incremental build reads those heads in the destination workspace
and applies the branch's changes as deltas. The source revision stays pinned during the
copy and the returned destination pin protects the seeded revisions through
publication. The branch opener checks cancellation before queueing the seed.
The writer checks the token again and installs a SQLite progress handler during
the copy. Cancellation ends the operation. An ineligible seed falls back to
a cold build.

The published heads are owned by an `Arc<SessionHeadLease>` shared by the
pinned view and its retained owners. When the last owner drops the lease calls
`clear_workspace_heads`; revision rows remain for lease-aware collection. Each
reader's temporary SQL views select the workspace and revision it serves. This
branching path uses one destination workspace owner for its projection; it does
not compose a parent owner and a child owner through two-owner masked SQL views.
Resolver overlay masks remain valid for their narrower selected-mount use.

On the full Bifrost tree at `129d9d5d476e`, two concurrent five-file
Rust branches seeded 44,124 explicitly workspace-owned rows each in 4.00 s
and 7.66 s. The delta builds spent 3,163.71 s and 6,114.90 s inside
`build_filtered`, including lock acquisition. A monotonic timer around the
acquired `AnalyzerCacheBuildLock` measured holds of 3,159.92 s and 2,951.32 s.
The second build waited 3,159.94 s to enter the critical section. These holds
justify separating workspace-local build work from database-wide exclusion.
Any narrower lock must still coordinate the shared writer, publication and GC.
The benchmark measured contention under the existing lock; it did not measure
the speedup of a different locking strategy.

Saved edits enter the tree through `SavedDiskCapture`. A synthetic edit
becomes visible when the caller supplies its bytes or blob to the tree builder.

### Complete, bounded derived values

Per-file semantic artifacts, usage-ranking graphs, structural indexes, resolver
evidence, and bounded graph projections are expensive or request-specific.
These immutable values normally live in byte- or weight-bounded in-memory
caches. Complete acyclic class-set procedure summaries are a narrow durable
exception: the store records their normalized transfer rows, exact child
dependencies, structured dispatch reads, and replay charges under one current
procedure-local head.

Publication requires:

1. the key names every input that can change the value;
2. same-key work is single-flight, so concurrent requests share the same
   expensive construction;
3. only a validated complete value becomes ready for later callers; and
4. failure, cancellation, partial discovery, or budget exhaustion is returned
   to the requesting caller but is never published as a reusable complete
   value.

A finished workspace usage-ranking graph can retain a deterministic partial
declaration inventory when its witness is retained and replayed with the graph.
That graph remains incomplete to its consumers; the cache does not promote its
partial evidence into a complete answer.

Eviction can require a later rebuild. The rebuilt value follows the same
publication contract, so its published meaning remains bound to its key.
For durable class-set summaries, a changed child or dispatch read triggers
demand-scoped revalidation. Changed output recomputes demanded parents, while
equal output only rebinds evidence; incomplete, corrupt, cancelled, or
over-budget reuse falls back to a fresh witness-capable solve.

Rust usage-walk memory distinguishes in-flight work from a settled fixed point
whose evidence remains open. A settled-open entry carries typed gap reasons
and is reusable only in its analyzer generation under an exactly matching,
currently validated live reader binding. A hit replays its read dependencies,
refusal channels and completion before exposing the value. Each alias selects
its own reachable evidence from one shared immutable graph; a closed alias
therefore does not inherit an independent sibling's gap. Closed-only consumers
require a closed projection. Failed, cancelled and unfinished walks retain no
entry, and caller-held values keep their shared allocation charged until their
last holder drops.

#### Required process memory

Independent services in one process can have separate retention allowances. Each
allowance accounts for the same shared required storage when deciding how much
optional data it can keep. Interned names have one process account, preserving
their IDs across workspace changes. Local retained bytes and shared required
bytes are reported separately; summing service totals would count the shared
storage more than once.

A service settles newly grown required storage when it next admits a retained
value or explicitly settles its budget. Required storage can exceed the
allowance. The service then releases optional entries and returns newly
computed values without retaining them; indexing and queries continue.
Caller-held allocations remain accounted until their last holder releases
them. Request working memory and allocator overhead remain separate from the
retained-allocation allowance.

Rust, Go, JS/TS, C#, Python, PHP, Ruby, C++ and JVM delegates charge their
retained state to one analyzer budget. Four content-pure caches can share
backing across views with that budget owner: Rust lexical analysis
(`RustLexicalCaches`), parsed Go trees (`GoTreeCache`), the JVM external
index memo and the C# external declaration indexes (`SharedExternalIndexes`).
Workspace-dependent answers still require the selecting view's authority.

M6 uses **configured 4 GiB (current master default is 1 GiB pending #16293)**.
This default applies to ordinary `AnalyzerConfig`. In hosted-resident mode,
`SearchToolsService` already selects 4 GiB.
Process RSS also includes the libgit2 cache (256 MiB), SQLite temporary and
page caches, request working memory and allocator overhead (#16758).

#### Retained site presentation

Call-site presentation admits its new text, decoded values and demand bookkeeping
against the existing analyzer retention owner before copying. Structural lookup
opens one demanded file window at a time and releases its facts before moving
to the next file. It keeps compact demanded projections rather than a render-pass
map of full facts and every node span. Provider-owned facts keep their existing
accounting while a window holds them; the renderer does not charge that backing
again or memoize facts whose provider admission was refused.

Presentation examines the generation's selected bytes before applying the
source text byte limit. It derives requested values from those bytes or from
coherent held facts, and releases acquired facts at the end of each file window.
Conflicting source identities cause the engine to withhold the unpublished batch
with a snapshot diagnostic. Scalar predicates, provenance references and policy
selectors read native values directly.

Immutable admitted text shares both its bytes and accounting through row
extraction and cloning. Its final owning handle releases the reservation.
The CLI serializes borrowed typed results directly through its final write;
it does not first build another retained site JSON value or display string.
MCP and Python adapter copies remain a separate lifecycle boundary. This
contract does not charge an independent copy by sharing the original's lease.

#### Reads of stored semantic IR publications

A per-file semantic IR publication is the atomic unit that a reader consumes:
one head row and its child rows. A product that reads a publication records
one read for it. The read's question names the workspace-relative path, the
raw storage-language key, the parse variant and the source content identity.
Its answer is one of four states:

- no head;
- a head from a stale epoch;
- a head whose source content does not match;
- a present head, with its active epoch and its row digest.

The row digest covers the sealed head metadata and every child family a
reader consumes, in a fixed table and key order. Identical rows give an
identical digest. Every route that rewrites, repairs, prunes or deletes
publication rows either updates the digest or removes the head, in the same
transaction.

Some states cannot be recorded. These are a head with no row digest (written
before the digest existed), a head that is not complete (building, failed or
cancelled), a decode or store error, and a selection that is unavailable,
drifted or lacks a matching persisted blob selection. Each of them refuses reuse. None of
them is ever recorded as "no head", because that answer would let a later
publication go unnoticed.

The reader samples its selection (path, live content identity, storage
language and parse variant). It reads the head, the epoch and the rows in one
SQLite snapshot for that selection, and samples the selection again before it
serves or records anything. If the selection changed in between, it refuses.

The in-memory artifact cache keys each artifact built from stored rows by the
publication answer it was built from, as well as by its usual artifact key,
even when that read cannot be recorded. A warm lookup under a different answer
therefore misses. An old artifact can never be returned with a new receipt.
Only an artifact lowered from source after a refused read uses the fixed
"refused" provenance. Reusing it records no receipt and marks the product's
reuse as refused again.

Guarded semantic-IR alternatives use separate tables, not additional rows in
the shared base tables. They are published and sealed with the base head, and
deleting that head removes the guarded rows in the same transaction. Blob
garbage collection reclaims them with the rest of the publication.

## Versions, generations, revisions, and epochs

Several version-like values protect different boundaries:

| Mechanism | Changes when | Effect |
| --- | --- | --- |
| Store schema version | The relational layout or migration contract changes | Opens its own versioned store; collection chooses at most one other by most recent use and removes it after two weeks unused; a busy store waits for later collection |
| Language epoch | Grammar, extraction queries, or language-specific persisted semantics change | Rotates that language's active generation so incompatible rows become invisible |
| Workspace revision | The live path-to-content or workspace projection changes | Selects a new immutable live view without invalidating reusable content elsewhere |
| Content identity | The selected source bytes change, including through a synthetic tree edit | Invalidates products that depend on that content |
| Representation version | A derived artifact or graph encoding changes | Prevents an old in-memory representation from satisfying the new contract |

Migration 0574 for Rust frontier reader sets is a breaking, additive O(1)
schema change. It adds shared reader-set, reader-reference, and footprint
tables without rebuilding tables or copying old rows. The v5 producer domain
makes legacy v4 frontier evidence miss fail closed; old reader and footprint
rows remain available for replacement, workspace teardown, and cascading
cleanup. A populated-store upgrade check verifies those rows are preserved and
the new tables begin empty. A fresh store creates the 0125 baseline, then
applies the ordered post-baseline chain including 0574 before use; the checked
in `current-schema.sql` represents the resulting schema.

GC protects referenced reader sets. It first clears the digest of each
unreferenced set so publishers can no longer find it, then drains its footprint
rows in bounded batches and deletes the empty set. A reader cannot reference a
retired set, and an in-use set is not eligible for retirement.

A language epoch is a stable fingerprint of the parser grammar, extraction
queries, and an explicit language-specific semantic salt. Rotation follows a
change to persisted meaning, even when the database columns are unchanged; a
release number by itself is not a rotation trigger.

Workspace content identity combines normalized relative paths and their content
identities, the relevant language epochs and analyzer configuration. Absolute
checkout paths and process-local generation numbers are excluded.
Byte-equivalent checkouts can then match, and each language can rotate
independently. When Bifrost cannot establish the required identity, it rebuilds.

The Phase 2b cache cutover uses content identity for reuse across snapshot
updates while keeping each workspace's selected projection separate. The
identity includes the analyzer configuration fingerprint and the language
epoch as well as the selected source contents. Host-provided configuration
documents are captured or revalidated as inputs, and products that consume
them bind to their contents. Host paths and other location-only details do not
become cache identity. Source freshness is checked at admission and before a
result can be treated as current. A freshness failure leaves the request
incomplete instead of certifying a stale value.

Manual updates bind one enumerated file listing to the request when it opens.
Nested scopes and workers use that same listing even if a later update
publishes another generation; if the update did not provide a valid listing,
the consumer walks the project rather than treating absence as an empty
workspace. Requests with different configuration or workspace selection keep
separate projections even when they share content-addressed facts. Cancellation
or incomplete discovery prevents publication of a reusable complete result.

## Read and build concurrency

SQLite runs in write-ahead logging mode. A bounded pool of read-only
connections can serve committed snapshots while one writer connection publishes
new facts. Inside a process, a writer actor owns that connection and serializes
write jobs; SQLite supplies the corresponding cross-process arbitration.

The complete workspace build adds a per-cache build lock. Linked worktrees often
discover the same missing blobs at the same time; independent parsing and
publication of that identical set would waste CPU and increase writer
contention. Garbage collection takes the same lock because a build publishes
content facts before the workspace projection that retains them. A collector
must observe either side of that complete reconciliation, never the interval
between them.
One elected build reconciles the shared store while the others wait and then
observe its committed work. The elected build may still parallelize parsing
internally before serialized publication.

A waiting process says that it waits. The holder records its process ID, host,
purpose, start time and Bifrost version in a file beside the lock. It keeps an
exclusive lock on a second file, the mark, until it releases the build lock. A
waiter shows the record only when its shared probe of the mark is refused.
Probes from other waiters are shared and never refuse each other, so the record
of a process that exited or crashed is not shown. The waiter writes the holder to stderr
after two seconds and again every minute. It also puts the holder in its
request phase, which MCP progress notifications and budget errors read. The
operating-system lock alone decides who holds the lock. The record is for
display only, and nothing reads it to break or skip a wait.

A normal persisted-build lifecycle is:

1. compute the desired workspace revision and relevant language epochs;
2. acquire the build lock for the exact cache database;
3. recheck the store, because another process may have completed work while
   this process waited;
4. parse only missing or incompatible content;
5. publish each complete fact set through the writer;
6. commit the new workspace projection;
7. let reader connections select that immutable revision.

That serialization is scoped to store reconciliation. Ordinary queries run
independently of an unrelated analysis request, and readers continue seeing the
prior committed snapshot until the new revision becomes available.

## Cache-key discipline

Every reusable value has a dependency-complete key. Depending on its layer, that
key can include:

- workspace content identity and selected store generations;
- the content identity of the selected file, including a captured or synthetic tree blob;
- language, dialect, and adapter semantics version;
- analyzer and resolver configuration;
- semantic-model or dependency fingerprints;
- requested projection, filter, or scope; and
- the representation version of the cached value.

Include an input in the key whenever changing it can change the answer. Exact
content and normalized workspace coordinates usually supply the identity;
timestamps and absolute checkout paths add no discriminating information.
Omitting a semantic dependency risks serving one request's answer to another.

## Semantic-model objects

Generated semantic-model packs have their own sharing and validation rules. They
live in a separate versioned catalog with SQLite metadata and content-addressed
SHA-256 object shards. Production binds the exact input digest, producer
identity and version, semantic schema version, and catalog production version.

The separate catalog has its own lifecycle:

- analyzer databases remain scoped to a repository's source and workspace
  projections;
- default persistent catalogs reuse exact generated productions through a
  separate user-owned machine cache, copying only the requested production;
- workspace models and activation state remain in the repository catalog;
- an explicitly shared semantic-pack root can also reuse an identical generated
  dependency pack across otherwise unrelated repositories;
- pack objects can be staged, validated, and atomically published without
  entering the analyzer writer pipeline; and
- catalog retention and provenance do not become analyzer-row liveness rules.

Activation remains snapshot-bound. Catalog membership establishes availability;
the workspace and request determine applicability. The modeling contract is
described in [Semantic Model Packs](/semantic-model-packs/) and
[Semantic Models and Summaries](../semantic-models/).

JVM composed-search inputs are process-local derived values (#9559). Request
ownership and cross-request retention serve different purposes: a request pins
its selected reader, while the store budget governs retained search inputs.
A request-local mapping to a backing key must not become another owner that
keeps an evicted backing alive. If these inputs are ever persisted, their key
must also include engine build identity; the current in-memory identity alone
is not a durable reuse contract.

## Invalidation and garbage collection

New revisions, epochs, or validity keys immediately stop old state from
matching. Physical deletion follows later, keeping foreground edits independent
of a full database sweep.

Opportunistic garbage collection then reclaims unreachable analyzer rows, stale
language generations, and superseded versioned stores. Reachability is seeded
from repository references, active worktree state, and retained workspace
revisions, including immutable diff snapshots and current working files that
no committed revision represents. Retained revision roots are read inside the
deletion transaction so revisions published during the repository walk remain
protected. Collection is best effort and throttled. Failure to reclaim space
must preserve every live fact set and leave incomplete candidates unpublished.
A session head lease clears its workspace heads when the final owner releases
the pinned view. Collection Stage 0 marks candidate revisions, commits that
mark, rescans live revision leases, and clears the mark for any newly leased
revision before retiring the remainder. Later, Stage 3 drains fully retired,
headless workspace projections in bounded windows once their projection fences are gone. The revision lease protocol
and the mark/rescan ordering prevent a reader that raced collection from losing
the rows it selected.
A collection a workspace build has scheduled belongs to that workspace: it
runs to completion, and closing the workspace waits for it, so no maintenance
write follows a close and a short-lived session still advances the cadence.

Switching workspace roots retires the previous session asynchronously, so
activation does not wait for that session's optional warms. One tracked worker
per service tears down retired sessions in order, joining their owned workers.
Explicit close and service shutdown join that retirement worker as well; moving
teardown off the activation request does not detach its scheduled work.

## Current decisions and trade-offs

| Decision | Benefit | Cost |
| --- | --- | --- |
| Persist normalized facts in SQLite | Indexed, composable queries and transactional publication | Schema and migration discipline are required |
| Share content rows, isolate workspace projections | Cross-worktree reuse without cross-worktree path leakage | Every query must pass through the selected live view |
| Rotate per-language generations from semantic epochs | Immediate logical invalidation with isolated blast radius | Old rows need later physical reclamation |
| Use one writer and serialize whole-store reconciliation | Predictable publication and less duplicate build work | Simultaneous cold starts for one cache do not all build independently |
| Cache finished immutable derived values with their completion evidence | Reuse cannot promote partial work into certainty | Cancelled or bounded work may be recomputed |
| Separate semantic-pack objects from analyzer rows | Independent provenance, sharing, and retention boundaries | Operators must reason about two stores with distinct lifetimes |

## Compositional resolution fragments

**Status: Current for Rust; Direction for other languages.** Name and member
resolution is composed from small immutable pieces. Each file's binding graph
and typed facts are stored under the file's content identity. Each build unit's
context rows, such as a Cargo crate's module tree and exports, are stored under
a digest of their inputs. A query joins those pieces for the selected revision.
An edit replaces only the changed file's pieces and derives again only the
build units it affects. The [Name Resolution Engine](../name-resolution/)
chapter describes the design.

Bifrost does not store a resolved answer for reuse by later requests. Each
query joins the stored pieces again. Storing resolved answers would require
fragment identities that cover language semantics, scope, visibility,
dependency graphs, ambiguity, and negative-result completeness, and an empty
candidate set could be stored only when its search is provably exhaustive.
Languages that have not moved onto the engine recompute at the coarser
complete-value boundaries above; see
[Language status](../name-resolution/#language-status).

[Immutable compositional usage facts](../usage-analysis/#persisted-inputs-and-compositional-usage-facts)
specifies workspace composition; its roadmap entry is
[Compose immutable usage facts](../decisions-and-outlook/#compose-immutable-usage-facts).

## Operational boundary

By default, the persistent cache follows the primary Git repository so linked
worktrees can share compatible content facts. Non-Git or ephemeral
analysis can use a temporary store. Cache-root overrides, filesystem
permissions, relocation, and deletion are operational contracts; see
[Data Boundaries and Local Analysis](/data-boundaries/) for user-facing details.
`FilesystemProject` remains an ingestion path for live directory-backed
workspaces. Retire that ingestion only after `bifrost serve`, `bifrost-service`,
and `mj-lsp` have all cut over to the pinned tree-view path; the existence of
seeded branching does not itself complete those service migrations.
