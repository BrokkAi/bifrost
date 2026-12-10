---
title: Semantic Models and Summaries
description: How Bifrost adds dependency behavior while preserving exact identity, provenance, and completeness.
---

Bifrost inspects available source code directly. Real programs also depend on
standard libraries, frameworks, generated APIs, and binary artifacts whose
bodies may be unavailable. Semantic-model packs add structured declarations and
procedure behavior at that boundary.

[Bifrost-packs](https://github.com/BrokkAi/bifrost-packs) owns open semantic
packs and policy rules, their generation recipes, and their independent release
streams. The engine owns compilation, catalogs, activation, and interpretation.

Model evidence retains its origin. Source-derived proof comes from analysis of
the source itself.

## Model layers

| Layer | Purpose | Typical contents |
| --- | --- | --- |
| Artifact identity | Say exactly which dependency the model applies to | ecosystem coordinates, version/range, digests, language and compatibility profiles |
| Declaration model | Name external types, fields, callables, and signatures | structured owner/member identity, kind, receiver shape, formals, returns |
| Procedure summary | Describe behavior across a procedure boundary | receiver/parameter/return transfers, heap locations, exceptional returns, effects |
| Provenance and coverage | Explain who asserted the model and what it covers | pack, model and summary IDs, origin, completeness, unresolved or conflicting rows |
| Activation | Bind an exact model set to one workspace analysis | selected manifests, source kinds, configuration and active-set digest |

Artifact validity, applicability, declaration binding, and behavioral
completeness are recorded independently.

An exact closed Rust receiver can select one nongeneric inherent declaration
without establishing its external body's effects. When dispatch proves that
selection exact, including a partial arm whose only gap is the unavailable
body, the binding reports the stronger `derived` selector proof. A
declaration-only proof whose runtime dispatch is not exact is reported
separately as `resolver_declaration`. `selector_exact` certifies declaration
selection and formal mapping, while runtime dispatch completeness remains on
the separate dispatch fields. Structured source projections still validate
the selected declaration's return type, and traversal still needs admitted
summaries or native effects. Generic owners whose declaring impl conditions
are unavailable remain refused.


A partial procedure summary may declare positive transfers without claiming to
enumerate all effects. Once exactly bound to a call, those transfers coexist
with the call's ordinary dispatch and unmodeled residual. Their proof comes
from their own evidence; partial coverage leaves unknown effects and prevents
clean absence through the call. A partial sanitizer affects only its declared
transfer edge.

## Host approval of first-party packs

Review-gated packs require either an explicit compatible enable control or host
approval of their exact validated content. The official CLI carries a compact
inventory of a verified first-party release. It contains manifest and shard
identities, not pack payloads; packs must still be installed and applicable to
the workspace. A pack name, publisher label, acquisition receipt or installation
source never grants approval. Byte-identical copies retain their content
membership; changed content requires its own approval. Explicit disable,
compatibility, entitlement and license checks still apply.

A host may replace the compiled inventory with an absolute, nonsymlink file
outside every analyzed root, pinned by process arguments:

```text
--pack-approval-inventory PATH --pack-approval-inventory-sha256 HEX
```

Both arguments are required together. There is no environment, repository
configuration or tool-request equivalent. The engine hashes the opened file
snapshot and refuses invalid authority rather than falling back. A rootless
server checks the outside-root condition when it binds each workspace. The
effective source, inventory digest and approval identity appear in version and
pack-activation diagnostics. Library embeddings without a host context have an
explicit library-none identity and receive no default approval.

The offline `prepare-pack-approval-inventory` command derives metadata from an
archive pinned by SHA-256. It shares release verification of safe extraction,
index and manifest agreement, SHA256SUMS and every shard digest. Runtime launch
loads the resulting compact inventory once and passes one immutable context to
all analyzer factories and query scopes. It does no inventory work per request
or resident fence. A new release or override changes activation-dependent keys,
including empty model sets and no-model reads. Source-only parse, index,
resolution and Rust unit-summary identities remain independent of approval.

A policy that resolves qualified model declarations also records their activation
provenance in its resolved meaning. Its resolved semantic hash therefore follows
the active-set identity even when its authored text is unchanged. Source-only
policy meaning does not acquire this model provenance.

## Exact binding

For CommonJS, an exact external call certifies the wrapper's `require`
identifier with its original function and assumes standard module loading.
Exact means that if the call invokes anything, it invokes the modeled member.
`module.require`, `require.cache`, `Module._load`, `jest.mock`, and loader hooks
are outside that trust boundary, as they are for static imports and imports in
other languages.

Ruby semantic packs using schema 49 can distinguish two methods with the same
owner and name in a summary target: `Owner#name` selects the instance method,
and `Owner::name` selects the singleton method. The last `::` segment is the
member, so `Net::HTTP::get` names singleton `get` on `Net::HTTP`. The older
`Owner.name` spelling remains valid only when one domain is declared; if both
are present the target is ambiguous. Same-domain overloads retain their
existing overload and arity handling. Earlier schemas retain their previous
interpretation of `#` and `::`. Both singleton and instance summaries bind a
receiver. A policy pack that uses the explicit spellings in an `.rqlp`
locator must require the `ruby-member-domain-locators` policy capability.

The model's `is_static` field is a plain Boolean. The Ruby source extractor
sets it for `def self.x` and methods in `class << self`; it does not yet
distinguish `module_function`, `extend self`, `define_singleton_method`, or
`private_class_method`.

A usable procedure summary must bind to a callable identity; display names are
presentation data. Depending on the language, that identity can include an
owner, namespace or module route, declaration kind, receiver presence, the
declared receiver type of an extension method, arity and formal positions,
signature information, and source or dependency artifact identity.

Binding requires:

- a callable identity complete enough to distinguish the intended library
  method from a common name such as `exec`;
- owner and signature context sufficient to select one overload;
- call binding that maps argument zero to a formal parameter before applying
  the summary; and
- dependency-artifact identity within the model's stated validity contract.

If the required identity is absent, ambiguous, conflicting, or only partially
modeled, Bifrost preserves that boundary in the result.

Callable groups are chosen from the complete owner, member name, receiver and
provider context before filtering a call's arguments. A resolver-selected
record chooses its declaration group; every overload in that group contributes
to its family identity. Language rules supply the partition. In Rust, inherent
members and implementations of different traits belong to separate groups.
Instantiations of the same trait declaration share one group, including when
a type argument is unknown. The original arguments remain in the record's
signature, applicability and certification checks. An unknown trait
declaration cannot certify a group, and it keeps a known trait group open
when it could belong to that group. The inherent group remains distinct from
trait implementations. Selection narrows candidates and still requires the
selected group's completeness evidence.

Qualified declaration locators use the same group and certification checks.
Rust can nominate an inherent declaration group when a type-owned locator
actually matches an inherent member. The call site independently proves scope
and applicability, so naming that declaration cannot resolve an uncertain
call. Owner-only multi-record aliases retain an endpoint identity over their
matched declaration subset. Group metadata is a runtime projection of facts
already covered by the pack digest and record identity. It adds neither an
authored field nor an independent composition input; generated declarations
currently use the owner group.

Python runtime class bases and exact imported calls share bounded, structured
lexical import selection. A function-local import is eligible only when it is
one unconditional binding event preceding the reference in the same executing
function. Competing declarations, rebinding, parameters, class-namespace
shadowing and captured-cell uncertainty withhold proof. Dotted namespace
imports must match the consumed receiver segments exactly, including aliases.
Exhaustion or cancellation cannot fall through to a weaker import proof or
publish staged call evidence.

Selection proves an import binding. Workspace class admission separately
checks indexed source, facade bindings and declaration ownership; external
admission requires the exact applicable class identity. External intermediate
attribute owners require complete activated module evidence. A matching module
filename alone does not prove that a from-imported value is that module, so
unsupported value chains remain unknown. External ancestry additionally needs
applicable runtime-base claims and retains their provenance and incomplete
boundaries.

Runtime class-object proof also checks recognized AST mutation hazards for
module bindings. Immediate reads use structural execution order, including
loop back-edges; deferred reads remain conservative across the file. A hazard
in an earlier callable body can withhold proof without evidence that the
callable ran. The current guard does not prove invocation or the target
namespace of its exec call, even when an explicit namespace is supplied.
Source imports check each module and facade as a completed export. Actual
global binding events in a directive's own lexical scope remain file-wide
barriers, including pending declarations, imports and deletes; a read-only
global directive is not a mutation. Unknown or stopped admission cannot fall
through to source, external or builtin proof of the same uncertain binding.
These checks neither interpret arbitrary exec text nor infer replacement
values, and do not establish universal absence of side effects. Ordinary
declaration navigation retains its existing contract.

Runtime ancestry can follow class-object assignment aliases within one module.
An eligible alias has one unconditional binding: a plain, unannotated
assignment to a single identifier directly in module scope. The assignment
must finish before the alias read. Its right-hand side is resolved at the
assignment, so each referenced binding must already be available there. Both
reads independently retain the mutation and freshness checks above. Existing
source, imported-class, builtin and model admission rules still govern the
target.

Alias chains are followed iteratively within the same operation's budget and
cancellation state. Results retain the original base spelling, location and
order while reporting the underlying class identity. Competing bindings,
deletions, ambiguous wildcard imports, later target declarations, cycles and
unsupported assignment or value shapes withhold proof. Local and exported
assignment aliases remain unsupported. This runtime transport does not change
ordinary declaration navigation or establish general value-flow analysis.

Complete, pure-syntax inventories of binding-event names and dynamic-hazard
ranges can be reused by exact prepared-source identity within one query or
resolution operation. Syntax reuse does not replace the actual owner's source
and dependency reads, freshness checks or current stopping checks, even when
different owners have identical source bytes. The caller's budget and
cancellation state cover collection, reuse and each read or export check,
including operations without an outer query. Interrupted inventories are not
shared, and a completed inventory cannot override a current reader's stop. The
inventory retains no resolution or model answers and is discarded with its
query or operation; it is not a persistent cache.

A Python module field that a pack types with `value_type`, such as
`os.environ` declared as `os._Environ`, is the exact receiver class of a member
call made on it, so `os.environ.get(key)` can resolve to a declared `get`
member. The import binder selects the field by identity: a parameter, local or
rebound name that spells the module is not the module, and neither is a
workspace module of the same name. A workspace write to the field
(`os.environ = fake`), or a module object that escapes to an unseen writer,
withholds the declared class, and the call stays typed incomplete instead of
reading clean. Reading the field from the module's own namespace runs no
descriptor, so the declaration also retires that read's descriptor claim; the
member call still needs its own declared member and, under a policy that
requires models, a complete external model.

## Source and model precedence

Workspace source bodies are analyzed directly. An external summary can stand
in for a missing body only after compatibility, declaration binding, and the
requested proof/completeness policy are checked.

Source and model evidence also make different claims:

- source-backed evidence can prove what the analyzed body contains;
- an authored external model remains an authored claim, even when the pack
  declares that claim complete; and
- a generated model remains tied to its producer and exact generation inputs.

Schema 19 gives compiled packs an optional artifact-extraction claim: the
producer kind and an exact single-input SHA-256 or source-set digest. Bifrost's
artifact producers supply it to the compiler in memory; authored pack documents
cannot set it. The manifest and every shard repeat the same claim, and both
semantic digests include it. Catalog rows and hydrated provenance retain it.
Older and curated packs have no extraction authority. Producer names and
activation-source labels alone do not establish authority.

Activation decides which extraction claims keep their authority. An extraction
selected by coordinates alone, such as a JDK toolchain range or a package
version, defers to an active extraction of the exact artifact behind every
evidence row it matched. The exact artifact is what the workspace compiles
against, and two producers' facts for one owner need not agree structurally.
The deferred pack stays active and contributes as curated facts. An evidence row
with no exact extraction keeps the coordinate extraction's authority.

Rust implementation inventories make two independent claims within one artifact
source set: a type's direct implementations of source-set traits, and a trait's
generic implementation rules. Inventory-based absence requires both claims,
no applicable positive concrete implementation, and no potentially applicable
blanket rule under its bounds. An applicable explicit negative implementation
is direct evidence of absence. Unsupported predicates remain explicit unknown
applicability conditions in an exhaustive inventory. Compiler-derived auto
traits, including Send, Sync, Unpin and Sized, have no completeness claim. Consumers must preserve unknown results
when bounds or coverage cannot be proved.

Some reviewed external summaries may close a modeled call boundary under an
explicit policy. That closure applies only to the modeled call boundary.

## Summary identity and reuse

A reusable procedure summary is keyed by the semantic artifact, declaration
locator, schema and semantics versions, context and behavior keys, origin, and
the exact dependency closure it used. Recursive strongly connected components
are validated and published as a unit. A partial component remains visibly
incomplete in any cached form.

Domain-specific summaries extend that carrier identity with their own inputs:

- taint summaries add the taint universe, propagation semantics, event
  matching, and entry facts;
- typestate summaries add the compiled protocol, binding plan, and entry
  states; and
- type-flow and policy-level retained results add their exact request and
  projection identities.

Reuse requires semantic equivalence across every part of that identity.

## Catalog and activation lifecycle

Packs can come from installed, generated, pre-shipped, workspace-produced,
embedded, or explicitly ephemeral sources. Catalog ingestion validates the
pack before activation. The active set has its own digest, so changing one
selected pack changes the analysis identity.

Generated dependency packs use the
[separate semantic-model object catalog](/design/storage-and-cache/).
Its key includes exact inputs and producer identity. A producer change that can
alter generated bytes or meaning must rotate the production-cache version;
otherwise stale output could appear valid even though the generator changed.

Hosts supply or resolve an activation request for semantic packs. The analysis
publication owns the selected models and their activation result together. A
query captures one immutable activation read, and graph providers and nested
queries use that same origin. A deliberately model-free graph carries an
explicit model-free input and reports no activation status. An absent or pending
publication never certifies an empty selection. Captures before publication use
the same owner and publication revision as their pending identity; a different
owner or revision is a different input without publishing a synthetic result.
C++ analyzer query delegation carries the same typed input into nested scopes;
a model-free or pinned caller input is never replaced by a live-owner recapture.

For persisted workspace activation, the Store publishes membership with a
lineage and generation. The catalog records prepared retention by attempt
before the Store transaction, then reconciles the committed token and membership. Reconciliation takes a
catalog immediate transaction, reads one Store snapshot inside it, and writes
that observation before releasing the catalog reservation. The monotonic
generation check also fences publishers that finalize out of order. A fresh read compares one Store snapshot to one
catalog snapshot; disagreement is pending, never a complete selection. A
writable catalog reconciles and retries once; a read-only catalog reports the
selection as not verified. After catalog migration, existing rows have no
mirror token and stay pending until a writable process reconciles them. A Store
that has never published and a catalog with no mirror or membership is a
verified empty state. A previously pinned selection keeps its captured origin.
An activation scope has one live Store. Recovery may replace that Store and
introduce a new lineage; reopening the replaced Store while its replacement is
live is unsupported. When their generations disagree, fresh reads remain
pending, and a missing pack fails verification rather than certifying mixed
membership.

Prepared rows expire after 300 seconds and protect their packs even after that
deadline until a mirror operation prunes them. A Store transaction checks a
60-second start deadline after acquiring its write lock, before changing state.
A mirror prunes only preparations that had expired before its in-transaction
Store observation started, including when the mirrored generation is unchanged. For a transaction
that commits after the observation, its start check happened less than one
transaction duration before the observation, and preparation preceded that
check by less than the start deadline. If the transaction takes less than the
240-second difference between the start deadline and retention TTL, its
preparation cannot have expired at observation.
A transaction lasting longer can still lose its preparation to a concurrent
mirror and GC can collect its pack. The resulting missing pack must fail
verification and is never a complete or mixed answer.

Source selection and acquisition share one producer transaction, including
bootstrap, registration, leases, and setup failures. Invalidation advances the
publication revision and cancels the old producer without waiting for its lock.
The owner commits staged models and their result together only for the current
revision. The producer returns that exact result even if invalidation happens
before its caller receives it; a refused stale producer cannot publish over the
newer generation. MCP retains operational warm state rather than a second copy
of activation diagnostics. Manual sessions start lazily, so an explicit caller
can select its catalog before ambient activation begins. Hosts use
`with_semantic_model_activation` for that selection: its call-bounded, single-use
view exposes the existing producer's activation and acquisition operations.
`analyzer_snapshot` remains a query-ready accessor and may start ambient work.

When a host replaces a workspace generation, it captures the selected analyzer
and owner revision together under its binding read lock. Producer acquisition
uses that captured revision even after waiting for another producer. The
replacement retires the old revision under the binding write lock, without
waiting for the producer or discarding committed reads and incremental inputs.
Every binding replacement or removal goes through the session transition owner,
including close, client unbind/rebind and stale-store recovery. Recovery builds
the fresh store generation before taking the binding write lock, then captures
committed selection intent, retires the outgoing owner and installs the new
session in that critical section. Only the recipe and existing update capability
cross to the fresh owner; publication data, discovery evidence and served reads
do not. The fresh owner starts pending and replays the selection under the same
retention budget. That revision is the sole admission and commit fence. An unrelated edit can
still carry verified models; a detached producer returns typed unavailability.

The publication also owns the selection recipe needed for refresh: catalog
location and object identity, open options, and owned selection inputs. It
contains no open catalog or temporary-directory owner. The same publication owner
retains the existing operational update capability beside the committed recipe;
Progress publishes only a Pending Read; staged data, capability and intent move
together with the first non-cancelled result, including a partial installed stage.
Legacy workspace-model validation runs against the staged runtime outcome before
any success Read is admitted. An operational setup failure commits its selected
intent and capability for repair.
Typed cancellation discards uncommitted staging and restores the exact last admitted
Read, data and quality; only the cancelled caller receives the cancellation result.
A cancelled completion preserves an already admitted installed publication. An
already cancelled request leaves the owner untouched. Retirement and unwinding
release uncommitted capability. Selection intent survives
empty/nonempty workspace transitions and scoped refreshes retain the sibling
ecosystems needed by a later whole replay. Default session refresh
reloads the packs document and recomputes bootstrap evidence and release coverage
together. Caller-provided inputs stay pinned per ecosystem: a subset refresh replaces
only that ecosystem's configuration, discovery limits and supplied evidence. The
whole replay uses those retained inputs for each ecosystem and publishes one
aggregate runtime result. Catalog, host, engine version, activation controls,
runtime limits and persistence remain shared selection bindings. A subset that
changes a shared binding receives a typed refusal naming the committed value and
requiring a full selection. Omitting persistence from a subset retains the existing
store and scope. A full selection can replace shared bindings, except that changing
host authority requires a new workspace owner or manual service constructed with
that host. Explicit replay retains the caller's original store Arc and owned scope,
so refreshed active-set references and in-memory publication move together.
Retirement is terminal for the outgoing activation owner: it bumps the existing
revision, notifies and cancels without waiting for a producer. Previously
published reads remain valid for readers, while new activation or update attempts
on that owner receive a typed refusal. A public workspace update transfers write
responsibility only after a successful build of a distinct successor. Failed
updates retain the old owner and its retry obligations; a same-owner result does
not retire it. MCP builds through that boundary before swapping its session view.

A speculative successor starts unarmed. At successful delivery it receives the
outgoing owner's final committed recipe and capability, plus handles to existing
predecessor activation gates. The committed reuse key, snapshot and last settled
Read belong to one publication Data commit; observable progress is only a view.
Carry never substitutes an in-flight Pending view for that settled Read. A changed
recipe discards speculative publication; an unchanged recipe preserves certified
carried data. Stale-store recovery starts without old publication data.

Each owner's gate contains its producer lease state, closed admission and one
worker slot (Empty, Starting or Running). Claim and registration check closed
under that same mutex. Starting remains visible through spawn and through a
refused registration's join. Close shuts admission, wakes waiters, and drains
Starting and Running, joining handles outside the gate mutex. It excludes a
caller-held producer lease, so closing from an explicit callback cannot wait for
itself. After close returns no slot worker exists or can start; worker-owned
SQLite handles are released. Caller-owned callback, snapshot and read handles
retain their ordinary lifetime. Failed spawning releases its claim.

Quiescent predecessor handles are pruned; busy ancestry survives intermediate
owners that never activate. Before the first irreversible write, including the
active-set read and catalog writes of reconciliation, an armed successor waits
for each predecessor's lease to finish. It holds its own lease, releases the gate
mutex during the condition wait, and holds no publication mutex while waiting.
Cancellation notifies the same gate; a timed wait uses only the caller's actual
deadline. A cancelled barrier leaves its ancestry for the next attempt. The
producer rechecks its captured revision and cancellation before writing. Thus an
admitted predecessor write finishes before its successor writes; a predecessor
retired before admission writes nothing. Arming and retirement also wake an
unarmed successor through its own gate. These states remain in the existing
owner; no counter or epoch is added. A closed or retired explicit callback
returns its typed refusal. Repeated acquisition on a transaction cannot replace
its already selected catalog with another catalog and retain the old recipe.
Requested ecosystem slots retain their configuration and caller evidence even
when discovery is disabled. The captured packs document alone controls discovery
eligibility. A scoped operation replaces the requested slots and their discovery
eligibility while retaining untouched siblings. Immediate activation and whole
replay consume the same captured configuration and aggregate evidence. An empty
scoped prelude still settles removal against the surviving aggregate; it cannot
preserve disabled models merely because there is nothing new to discover. A
whole operation remains whole even when discovery is empty, preserving its
complete publication and reuse proof.
Refresh reopens the selected
catalog and verifies its stat-only object witness and ordinary catalog guards;
a missing, replaced, or unverifiable source yields a typed failure. A new full
selection can choose another catalog; default sessions derive that selection from
the current configuration. Deletion after every connection closes followed by inode reuse can
alias the object witness; pack contents remain independently digest-verified.
The active prepare/install/complete operation owns the verified catalog; its
plan cannot accept a substitute handle. Before bootstrap, registration or
installation the session pins that catalog with its existing update capability,
which keeps ordinary source edits reusable and retains a newly selected
temporary root even if initial activation or refresh fails. Explicit service tokens
consume an owned catalog Arc and pin that same catalog before fallible activation,
including empty workspaces without model row readers. Repair then reopens the
same root. Each independent retention budget
funds its pinned caller registrations, while captures within one budget share
their charge; the catalog's registry holds only weak owner and registration
handles. Terminal setup failures remain terminal semantic-evidence-unavailable
results rather than implying an in-progress activation that will resolve.

Readiness observes the activation Read and current producer revision together
under the publication mutex. A live producer with a Pending Read remains pending
even after the startup warm has settled. Its query waiter releases session and
warm locks and waits only on the publication owner's condition variable.
Publication, retirement, invalidation and producer exit notify that owner.
Cancellation is polled before taking the publication mutex, including activation
reuse, because polling may invoke cancellation subscribers. A deadline reached
through any shared clone invokes the same subscriber notification as explicit
cancellation. Under that mutex the waiter registers its waker
and observes only existing cancellation flags and deadline instants, without
advancing failpoints, recording timeouts or invoking callbacks.
Timeout classification
is recorded after releasing the mutex. Scoped cancellation registrations notify
the same condition variable, including cancellation through either parent chain;
deadlines use the request's one remaining
deadline rather than periodic polling. Warm-only operational waits retain their
separate lifecycle condition variable.


Selecting the open packs can need a network request. An MCP server answers
`initialize` and `tools/list` without waiting for it: it acquires the packs in
the background. The session warm's installed stage never waits on that
acquisition. While it runs, the installed stage publishes an interim state that
names it, and a `query_code` answer carries the pending-acquisition diagnostic,
so the answer reads incomplete rather than pack-free. The expensive stage waits
for the acquisition, registers the selected packs and activates the whole set.
Policy catalog loading waits for the acquisition on first use. One-shot
commands acquire before they run.

Open-pack selection receipts identify releases and verified content, independently
of the cache's absolute location. A new process can use an intact cache copied
to a different `BIFROST_LAUNCHER_CACHE_DIR` while offline. Artifact locations are
derived from that process's cache root and manifest digests. Older receipts may
contain diagnostic paths; readers never open those paths and verify the current
cache's bytes instead. A published selection with a missing required artifact
refuses bootstrap, rather than becoming a successful startup without its models.
An empty offline cache retains the ordinary no-selection behavior.

Startup verifies the release envelope and the assets it consumes. It does not
hash unused distribution assets, so damage to one of those assets can remain
undetected until another operation reads it. Full-bundle verification remains
available separately. Stored shards are checked again when read; a writer's
publication marker alone does not certify their bytes for the current reader.

A release install can reuse a stored pack only when its source and manifest,
shard bytes, extraction accounting, selectors, routing, and published semantic
rows satisfy the current exact install check. The current shard validation
certificate and semantic-row publication marker are separate requirements.
Hydration still reads and hashes stored bytes. Distribution-only index changes,
such as an artifact URL or path, do not change install identity when the new
path selects the same verified content. An identical shard row is retained:
replacing it would cascade-delete its selector, routing, and semantic children.
A mismatched stored row is an integrity error, and missing derived rows are
reconciled in place. Bootstrap holds its owned leases until activation returns;
activation rechecks authority before publication, including after a concurrent
install or a failed intermediate write.

Release bootstrap covers the selected workspace's conservative demand: every
language of each kept ecosystem, explicit release-managed evidence pairs, and
exact eligible generated productions. Unknown or partial discovery uses the
whole release. Enabling conditions filter candidates and do not add coverage.
The published activation pins its coverage and the evidence used to compute it.
A request whose snapshot demands more than that coverage reports `WarmPending`
until a matching activation publishes; coverage does not certify that every
model has been acquired. A refresh starts outside `session.write` and coalesces
to one unfinished warm per session. Query or status settlement starts a
replacement for a superseded warm. Session pointer checks fence operational
warm installation, while the analysis owner's revision fences model and result
publication. Readiness also waits for warm settlement, including lease release
and update-capability construction.

A Rust workspace without a toolchain file, or with the supported plain channel
but no known build target, can request approximate standard-library facts. A
known plain pin first matches target-free packs strictly, retaining exact version
evidence. Target-bound packs require a configured Cargo `build.target` or a full
toolchain name with a known host suffix for exact activation. Approximate fallback
for a known pin is limited to an otherwise matching selector with a missing
target; an explicit target mismatch remains refused. A readable toolchain file
that pins a release other than the pack's (another stable, beta or nightly, or
a floating channel) binds the pack approximately, adds no dependency row and
reports complete discovery; an unreadable file, an unknown host suffix, a legacy
`rust-toolchain` file or a `path` toolchain stays refused. The analyzer's own build target is not toolchain evidence.
Multiple configured targets cannot share exact target-bound activation in one
workspace-wide overlay. A single explicit target is exact when it equals the
known host, or when a census of all indexed Rust units proves there are no host
units. Build scripts, proc macros and unknown unit kinds otherwise require
approximate target-bound activation, with a `MixedCompileContexts` diagnostic.
Target-free packs retain strict version matching. A workspace-wide exact target
row also requires agreement across acquired member invocation contexts. Different
member targets produce `MixedCompileContexts`; unreadable or unclassifiable
configuration produces `BuildModeUnknown`. Rebuilding std through
`unstable.build-std` produces `StdlibRebuilt` and withholds exact target-bound
activation. Established prebuilt mode adds no build-mode condition.

Exact identity reflects the acquired workspace, ancestor and Cargo-home layers,
including canonically contained includes. User build-process overrides remain
unobserved; server environment facts do not establish the caller's build shell.
Shared activation chooses the newest available `bifrost.rust-stdlib`
pack by semantic pack version, retaining engine compatibility, verified
first-party host approval, and workspace review controls. An unapproved
review-required standard-library pack named by an approximate expectation stays
dormant and reports `ReviewRequired`, never `Missing`, while unrequested
language-wide optional packs remain silent. Selection records `approximate` and
its typed approximation reasons (`StdlibReleaseDiffers` for another pinned
release, distinct from `ToolchainVersionUnknown` and exact activation) in
activation provenance, and both activation explanations and policy advisories
name the workspace's pinned release and the selected pack's extraction release.
Activation is complete for an approximate standard-library expectation only
when the requested pack is actually selected; a declared matching expectation
can still satisfy completeness through strict target-free selection. This does
not supply an observed compiler version or artifact digest, or certify a
complete exact dependency boundary. Approximate activation never certifies exact
callable-family completeness or verified generated origin. Declared standard
crate roots (`std`, `core`, `alloc`), selected prelude/derive boundaries, and
bounded raw Cargo declaration aliases keep their boundary identity without
relying on discovery truncation. The existing distributed approximate artifact
hold remains in effect.

A rustdoc document names other documents' items by ID, and an ID with no
declaration mapping projects to Unknown rather than binding by spelling.
Cross-document references among `core`, `alloc` and `std` resolve to declared
targets only when the pack producer has verified that each document is a
member of one toolchain's `rust-docs-json` archive. The producer checks the
archive digest before decompressing it and checks each selected path and
crate. It then writes a typed verified sysroot receipt into the pack's
extraction metadata: per document, the path, toolchain release (exact semver,
with channel checked against it), compiler date, commit, component, target,
archive digest and member. The receipt is part of the pack's content digests
and so of the active model set's identity. The compiler and loader refuse a
receipt in an authored or curated pack. Pin specifications record a typed
origin per document; version-2 pins read as dependency origins, which carry no
sysroot authority. A hierarchy edge whose target still contains an Unknown
component is not emitted, and its owner's implemented-trait inventory stays
open, so the missing edge never proves absence.

The selected stdlib also supplies one assumed Rust toolchain version for enabled
companion packs. This is the unique exact Rust version named by selectors on
its retained shards, not the stdlib pack's authoring version. Ordinary selector
matching checks companions against that version. Selected companions record the
approximation and assumed version in their activation evidence and dependency
advisory. If the stdlib is missing, its selectors name several Rust versions,
use a range, or name no Rust version, no shared assumption is available. Other
toolchain-keyed packs stay inactive with the reason; the stdlib's approximate
activation and advisory are retained. This assumption is request-scoped and
never becomes observed workspace evidence.

Source-set producers retain the exact extraction-input digest as production
identity. That digest does not automatically constrain runtime applicability:
Rust, Python and JDK source-set producers preserve the caller's activation
selectors. Individual dependency artifacts can still require exact digests.

A warm process keeps dependency-discovery evidence across a workspace update only when it can show that discovery would give the same answer. While it runs, discovery records every input it reads:
- project files, by content, explicit absence and candidate membership;
- external files, by a digest of the bytes it read, or their absence;
- environment values.

At an update, each ecosystem's evidence is carried onto the new snapshot only when every recorded input still verifies and the configuration is unchanged.

A change to the workspace's file set is allowed only when no added or removed path is a candidate for that ecosystem's discovery. One predicate per resolver decides that, and the discovery's own enumeration uses the same predicate.

An ecosystem that cannot be verified is rediscovered on its own, without touching the evidence or active models of the ecosystems that were carried. Discovery that reads process output or walks an external cache cannot be verified, nor can discovery that reported a diagnostic.

Incompleteness that the recorded inputs determine is carried with its truncated flag, so the warm answer equals the cold one. An approximate standard library does not make discovery incomplete, so it adds no truncation of its own; the recorded toolchain probes still pin the expectation.

When a language's own reconcile has already run discovery for an update, activation consumes that captured result instead of running discovery again.

The provider identity includes one digest of the evidence that consumers read, the declared modules and the truncated flag of each language. So products built from different evidence never replay against each other.

## JVM catalog search reuse

JVM search warming is optional work after the final activation becomes Ready
(#9559). Readiness certifies the activation, not a latency target or a populated
search cache. Library callers fill on demand. Warming and ordinary requests
must use the same input selection and fill path, so warming cannot establish a
second source of model authority.

Search reuse follows the selected inputs rather than the spelling of a realm
filter. An unfiltered search and a JVM-filtered search may share storage when
they select identical inputs. In a mixed-language activation they may select
different inputs and must remain separate. This sharing does not remove the
asking request's dependency reads: both input derivation and reused results
must retain their read evidence.

### Reusing complete activation within one generation

A repeated request against the same immutable analyzer generation reuses a complete dependency activation instead of running discovery again. Reuse requires the pre-discovery activation key to match, no captured discovery to still be pending publication, every recorded external read to still match, and the retained Ready snapshot to remain the published one. Project membership and project reads are fixed for the generation, so those inputs cannot change. Partial, cancelled and configured Python-runtime activations reactivate. The update carry below is the cross-generation counterpart: it separately proves the new generation's inputs after discovery.

### The published overlay across an update

Every reader gets the selected models from one accessor on the analyzer. It answers one of three states: published, pending, or not selected. A pending answer is typed incompleteness (`semantic_models_pending`) that every query in the request records. Absence of an overlay is never read as "no models apply".

A workspace update starts with no published overlay on the new snapshot. It carries the previous publication over only when the activation key is equal, no changed path touches the workspace model directory, and no workspace-bound Authored anchor is touched. A fallback source locator remains a dependency even when it previously resolved to a model URI or a carried-source zero-range anchor. Related fallback locators are re-resolved against the next workspace and compared with the publication. A changed binding leaves the next snapshot pending, and the existing coalesced background warm publishes its replacement. An update never rebuilds an activation synchronously. Once an update has gone pending, a later unrelated edit does not make the older publication reusable again.

One source-input owner maintains the locator dependencies and the Authored-only anchor view used by queries. Eager inputs keep ordered dependency postings under the overlay's retention charge. Row-backed inputs keep their locator inventory in indexed catalog rows: a changed path selects only related locators through ancestor equality and descendant subtree bounds. Carried-source fallback anchors are compared like other fallbacks, so an unrelated declaration at a carried locator's path preserves the same publication allocation. The final-symbol path-query index remains Authored-only and does not prove carry.

The shared `ChangedPaths` helper owns spelling certification and component-wise containment. Existing workspace bindings retain its exact and conservative case-folded protections: directory events, aliases and symlink-reached paths cannot carry a touched authored location. Unrelated absent paths still carry, and `src2` does not touch `src`. Fallback bindings require exact `ProjectFile` equality, which preserves case and symlink spelling and normalizes only lexical dot components, even on case-insensitive filesystems. Their candidate lookup therefore uses the same bounded binary path indexes for listed, deleted and other reported spellings. Ordinary listed saves do not scan the locator inventory. Request-owned source locators bind only to immutable carried entries, so workspace edits do not rebind them. An incomplete or cancelled binding lookup refuses carry.

The retained publication state is in memory and bounded by the session's retention budget. The catalog stores original locators rather than resolved workspace anchors. The #13500 repair retires persisted derivatives of an old wrongly carried publication once through the workspace ICFG provider pair (class-set roots, field slots, summaries and surfaces) and policy substrate (policy units and evaluations). No binding digest is added to the active-model-set hash.

A source block records whether its text came from the workspace or from a semantic model. Only workspace-origin blocks can make a request refresh workspace files. A model's authored location is not a workspace path, even when its spelling matches one.

## CSMI interoperability

Bifrost can import and export supported
[Code Semantic Model Interchange (CSMI)](http://csmi.brokk.ai/) profiles. CSMI
is the analyzer-neutral interchange specification targeted by the semantic-model
roadmap. Producer-specific generation and consumer-specific interpretation sit
around the neutral pack format. A schema-valid pack can still be semantically
invalid, inapplicable to the current artifact, or unsupported by a consumer
profile.

Import and export are library functions: `import_csmi_pack`,
`import_csmi_pack_for_language`, and `export_csmi_pack`. The only command-line
entry point is `bifrost-semantic-pack csmi-check`, which validates a document
or pack manifest against the bundled schemas and reports per-profile results.
The import and export adapters map these CSMI profiles onto native pack
fields:

| CSMI profile | Native pack field |
| --- | --- |
| `csmi.runtime-values` 0.1 | shard `runtime_values` |
| `csmi.runtime-values` 0.2 | shard `runtime_contracts` |
| `csmi.collection-flow` | shard `collection_flows` |
| `csmi.deferred-yield` | shard `deferred_yields` |
| `csmi.conditional-type-refinement` | shard `conditional_type_refinements` |
| `csmi.c-cpp-resolution`, `csmi.cpp` | pack `cpp_portability` |
| `csmi.python` | pack `python_correspondence` and `interchange` locators |
| `csmi.value-transfer` | summary `transfers[].value_transfer`, type `value_semantics`, member `implicit_operation` |
| `csmi.transfer-partitions` | summary `transfer_partitions` |

`csmi-check` also recognizes the schemas of the JavaScript/TypeScript, Node
compatibility, Rust, Java source identity, JVM binary identity, Java-JVM
mapping, and JVM compatibility profiles. Recognizing a profile's schema does
not mean that the native pack format has a field for it. The
[Semantic Pack Reference](/reference/semantic-packs/) lists the native fields.

Python predicate refinements use the same branch semantics whether they come
from resolved native `TypeIs`/`TypeGuard` annotations or the standard CSMI
conditional-type-refinement profile. `TypeIs` intersects on true and excludes
on false; `TypeGuard` replaces on true and leaves false unchanged. Application
requires an exact callee and argument binding with complete, agreeing evidence.
Structured generic targets survive transport; a target the class domain cannot
interpret remains explicitly uncertain.

The Python declaration adapter currently supports exact runtime artifact keys
with the standard Python identity profile. It retains artifact digests and
structured ownership descriptors through import and export. Distribution import
bindings, stub-to-runtime correspondence, and unsupported declaration shapes
return an unsupported result. Native declarations without portable identity
evidence cannot acquire that identity merely from their display names.

An interoperability test needs the exact artifact emitted by an independent
producer and the analysis difference with that pack disabled and enabled. A
hand-authored approximation cannot establish producer interoperability.

Runtime-values 0.2 adds portable contracts alongside the existing 0.1 exact
artifact profile. Contract content, source target, activation review, binding,
and executable observation retain distinct identities. A target range must be
fully covered by a supported contract; overlap alone stays indeterminate.
Imported policy and review records require independent consumer acceptance.
Neither a portable contract digest nor a declared target verifies runtime bytes.

The portable consumer currently transports and evaluates these claims. Joining
producer-owned observations to Bifrost's executable graph and discovering Node
targets automatically remain unsupported. Catalog activation cannot bypass
that boundary or create an exact runtime load.

The `keyed-read-value` query can select an exact `:property` or `:index`, all
static properties with `:key-kind static-property`, or static indices with
`:key-kind static-index` and optional inclusive `:index-min` / `:index-max`.
These selectors filter existing proven loads. Dynamic keys and missing runtime
or effect evidence remain incomplete.

## Current boundaries

Model coverage varies by pack. Coverage may close one procedure and leave the
surrounding library catalog partial. Dynamic dispatch, reflection, callbacks,
generated interfaces, native boundaries, and framework conventions remain
visible boundaries after an exact call-summary binding.

Automatic dependency discovery and activation is a
[continuing direction](/design/decisions-and-outlook/).
Its workflow keeps these steps independently diagnosable:

1. discover a dependency artifact;
2. acquire candidate packs;
3. validate and establish applicability;
4. activate an exact set;
5. bind declarations and procedure ports;
6. solve with the resulting evidence; and
7. report every boundary that remains.

Authoring and host integration details are in
[Semantic-Model Packs](/semantic-model-packs/). Every pack field, the shipped
packs, and the pack commands are listed in the
[Semantic Pack Reference](/reference/semantic-packs/). [Dataflow Engine](/design/dataflow-engine/)
and [Evidence and Result Contract](/design/evidence-and-results/) describe how model
evidence affects flow results.


### Selected operation input binding

Prospective update keys bind fresh configuration projected into the question's
ecosystem scope; they never substitute outgoing configuration for the next
question. Current-operation keys instead bind every selected input slot,
including discovery-disabled slots and untouched siblings. Both independently
bind actual discovery eligibility, catalog and persistence identities, aggregate
request and recorded graph/discovery inputs. Python runtime-provider requests
verify again rather than relying on retained discovery proof.

A repeated acquisition must use the selected database, generated-cache attachment and exact retained session-registration inputs. Reopening replays the same immutable registration inputs. Only workspace inputs explicitly recomputed by the recipe are excluded from this comparison. Immediate subset acquisition and whole replay consume one recipe aggregate, so retained caller evidence cannot disappear temporarily.

The workspace dependency acquisition route retains one not-attempted outcome per requested ecosystem and its typed runtime refusal. The Python wrapper therefore preserves its result shape. A consuming preparation, installation or completion failure is already settled by the analysis owner: MCP uses that attempt's Read for operational metadata and does not publish a second failure. Setup failures before pipeline admission settle once.

The transaction compares one complete acquisition-intent identity, including its Runtime, Dependencies, Workspace or Legacy recipe kind, catalog open/decode settings and all captured caller inputs. It refuses a raw call after workspace-derived activation in the same transaction and tells the caller to start a new transaction; that new transaction may select any raw catalog. Only private consuming continuations may vary the registration, bootstrap and discovery inputs their captured recipe recomputes.


The catalog read that resolves a selection compares the recipe's retained registration identities and samples the existing catalog cache identity together, under the catalog's rejection, connection and session locks. A registration that arrives between descriptor capture and acquisition is either retained by the selected inputs or refused; it cannot silently enter a served selection and disappear on replay. Only a recipe that recomputes a workspace root may exclude that root's derived registrations. Before the first irreversible publication write, the operation rechecks its catalog identity and refuses a moved read with new-transaction guidance. Reconciliation validates the same retained set before writing activation rows.

Host authority is bound atomically in its existing immutable binding after queued admission and before staging a catalog recipe. A refused host leaves the previous committed Read and selection intact. The full and installed workspace-source entry points carry caller cancellation and deadline into their outer admission wait. Disabling JVM dependency discovery does not disable the request reader for JVM providers selected by explicit activation evidence.


A catalog-read binding refusal remains typed through private runtime and dependency acquisition, including cached republication. Completion first restores the last committed selection, snapshot and Read, discarding the attempted source; it then constructs the call-local public refusal. It must not commit an attempted catalog's replay recipe with a previous catalog's retained snapshot. Dependency refusal carries its actual discovery outcomes to the owner rather than erasing them during internal error propagation.


The explicit legacy service route observes the same settled refusal: its catch derives operational metadata from the attempt Read and the committed owner's capability, without publishing another failure or retaining the refused catalog as the selected capability.


Every transaction recipe binds immutable host authority at its shared source-staging boundary, before bootstrap can fail. The standalone public raw API stages directly on the runtime cache and binds before that direct stage. Per-route validation does not make a second authority decision.


The host binding uses one runtime-cache OnceLock, including empty workspaces.
Internal binding validates the analyzed root outside owner locks and then compares
the captured producer revision and liveness under the publication lock before
setting that slot. A stale validation cannot bind a later owner. The existing
provided `IAnalyzer::bind_host_activation_context` method remains available;
internal activation deliberately bypasses external overrides of that method.

Every non-cancelled resolution outcome checks the selected catalog read fence
before settlement, including incomplete and unavailable resolution. A moved
catalog is a binding refusal, preserving the last committed selection rather
than committing an attempted recipe with the previous snapshot. Empty full and
installed selections check caller cancellation after preparation and again in
the same revision commit that would publish NoModels. Effectful cancellation
polling remains outside owner locks; the commit observes only flags and deadlines.


Each outer acquisition owns one operation-local catalog publication receipt;
inner resolution and publication borrow it. A writable semantic-index repair
performed by that acquisition advances its expected identity, so the repair can
succeed in the same activation. Competing mutations, data-version changes and
retained-registration mismatches still cause a typed binding refusal. Inner
continuations cannot open a replacement receipt that hides an earlier change.

A policy run that explicitly selects catalog B projects B's typed activation
outcome and failure evidence into that run. If B fails, the owner can retain A
for earlier successful readers, but this run cannot use A's models as B's answer.
Taint preparation retains the actual activation Result; only a run without a
workspace chooses the default evaluator.

### Declared Python runtime publication

Declared Python runtime binding is part of a captured selection even when
dependency discovery is disabled. Full and installed activation verify
that binding before treating a selection as empty. The raw acquisition
route first checks caller cancellation and enters the producer gate before
opening its catalog receipt.

Python runtime verification prepares request-local evidence before
publication. An admitted producer checks the retained registration set,
catalog stamp and owner revision, then commits the Python Store revision.
When the selection has a persisted active set, the same Store transaction
also commits its desired model membership. Before that transaction, the catalog
prepares retention for the attempt; afterward it mirrors the returned committed
generation and deletes only that attempt's preparation. If the process stops before the mirror finishes,
reopening can reconcile it from the Store's desired set. A caller that
supplies model persistence for declared Python providers must use the
workspace analyzer's Store. The effective catalog must be writable. Binding
refusal reports each requested ecosystem as unattempted.

The final Python publication holds the owner publication lock, followed by
the catalog rejection and connection locks, the SQLite writer reservation for
a shared catalog, and the session registration lock. It samples the catalog
receipt under that fence and holds the fence through the leaf Store writer
and live Python snapshot compare-and-swap. Private ephemeral catalogs use
the in-process catalog locks. The predecessor barrier and effectful
cancellation checks run before acquiring the publication lock.
The producer publishes a pending Read while the JVM inventory, catalog
mirror and Python summary reconciliation complete outside it. Once the
Store commit begins, the admitted work finishes independently of caller
cancellation. A post-admission failure settles as unavailable and retires
the owner. MCP queries can use the existing stale-generation rebuild from
either phase of failed retirement. The single recovery handoff retains the
selected recipe only when its durable provider matches the rebuilt Store head
and rebinds its persistence to that verified Store. Explicit workspace close
keeps its ordinary closed behavior.

The synthetic `.bifrost/python-runtime-selection.json` configuration row is
owned exclusively by Python runtime selection. Full and incremental workspace
input syncs treat that path as foreign for Python and refuse caller-supplied
writes to it, so a persisted rebuild preserves the row and keeps the workspace
head unchanged unless ordinary source or configuration inputs changed on disk.
Explicit withdrawal (a full activation, a Python-scoped subset, or a scoped
removal that clears a committed provider while Python is not pending) runs
through the same prepared transaction: it closes the synthetic row, records an
empty durable receipt alongside the desired active set, and installs the new
head with no live provider while retaining the empty receipt solely for exact
stale-generation recovery. Untouched subset refreshes continue to carry the
committed provider.
