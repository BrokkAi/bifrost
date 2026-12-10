# Unified cache migrations

`0589-baseline.sql` is the complete cache schema and the compatibility
floor. #15587 M2b established floor 0585; M2c folds four satellites and eight
language manifests, adopts rowid storage for measured large payloads, and
removes audited codec-only CHECKs after #15702 decoder hardening.
Stores below schema 589 are rebuildable derived state: startup does not
import them, and removes their database, SQLite sidecars, and analyzer-build
lock after it proves the store idle. A valid schema-589 store is upgraded.

To change the cache schema, add one numbered SQL file beginning with 0591 and
one corresponding entry to `POST_BASELINE_MIGRATIONS` in `src/cache_db.rs`.
Migration SQL must contain only schema and data changes, terminate statements
with semicolons, and omit transaction control and connection PRAGMAs. All
pending entries run in one transaction. A migration that wants statistics gone for an unchanged
index must write replacement statistics or change the index definition.

After merging the latest `origin/master` into a branch that adds a migration,
including the last merge before marking it ready, run `node
scripts/public/check-migration-landing-order.mjs --base origin/master --head
HEAD`. A run after the pull request lands sees its migration in the base and
proves nothing. Before publishing a batch, merge agents must run the
check through `mm-db run` with mm-db's `base_sha` and the candidate head, and
keep the receipt. On exit 1, renumber the offending migration to the base's
highest version plus one, updating its file, `POST_BASELINE_MIGRATIONS`, and
other references such as `current-schema.sql` when applicable; record the
renumber in the batch notes. On exit 2, do not publish the batch. If an error
is found after landing, never renumber or delete the landed migration; add a
new higher migration that repeats the skipped migration's whole effect safely
on stores that already applied it: its DDL guarded by schema checks or `IF NOT
EXISTS`, and for data it changed, clearing the affected cache rows so they are
rebuilt, never re-applying a transformation. The `verify_upgraded_store`
function in `src/cache_db.rs` checks only that an upgraded store's schema
matches; confirm a data repair separately, for example with an upgrade test
that reads the affected rows.

Regenerate and verify the baseline and forward chain with:

```console
python3 scripts/public/generate-cache-schema.py
python3 scripts/public/generate-cache-schema.py --check
```

Regeneration verifies the SQL artifacts; it does not update Rust's pinned
`CURRENT_SCHEMA_OBJECTS_SHA256`. Move that constant with the migration and
verify `cache_db::tests::current_schema_digest_matches_the_baseline_chain`
as well, so fresh-store and upgrade validation accept the generated schema.

Keep the generator's baseline and current version constants in sync with
`cache_db.rs`. Never edit a released migration and never add a down migration.

In `source_structural_facts`, `roles[2]` stores the argument mode (#9773):
0=plain, 1=spread, 2=ref, 3=out, 4=in. The generated `current-schema.sql`
cannot carry hand-written comments, so the encoding is recorded here.

Migration `0279-semantic-ir-publication-row-digest.sql` adds a nullable digest
of the final sealed publication rows. Legacy heads remain NULL until republished;
the source content digest retains its existing meaning. It also rebuilds both
general read ledgers with a structured stored-IR publication question. Existing
read rows and IDs survive the rebuild. The restricted procedure-surface ledger
is unchanged.
A comment-only edit to the baseline is the one exception (owner decision,
2026-09-29): SQLite keeps CREATE text verbatim, so such an edit moves
`CURRENT_SCHEMA_OBJECTS_SHA256` and nothing else; update the constant in the
same commit.

Migration `0126-policy-evaluation-per-policy.sql` replaces whole-policy-set
diff-base answers with independently qualified policy children. It discards
legacy aggregate evaluation rows because they cannot prove per-policy
completion or provenance, while preserving separately keyed policy units.

Migration `0142-policy-unit-content-identity.sql` records the content identity
of the workspace snapshot whose name-index answers each policy unit read, and of
the base each evaluation analyzed. A unit's name-index reads are verified only
against what moved since that snapshot, so older units, which cannot prove
their snapshot, are discarded with the evaluations that name them.

Migration `0218-policy-unit-snapshots.sql` replaces that single identity with
`policy_unit_snapshots`, one row per snapshot a unit's name-index answers are
attested on. A check that verifies a unit adds its head (and its base, when no
probe names a moved name), so a chain of checks, each based on the previous
head, keeps verifying the unit instead of recomputing it.

Migration `0147-resolved-file-import-edges.sql` adds the durable, indexed
workspace file-import graph and its provenance and route-dependency rows.
Migration `0148-incremental-file-import-edges.sql` adds source identities and
route dependencies used to carry unaffected edges across content generations.
Migration `0149-structured-import-candidate-dependencies.sql` adds indexed
consulted-file/name and missing-module dependencies for precise Rust
resolution invalidation.
Migration `0150-import-ordinal-edge-facts.sql` retains resolved edge facts per
import ordinal while keeping the indexed query-facing adjacency deduplicated.
The candidate dependency indexes now return exact importer/ordinal pairs, and
source rows record whether candidate dependencies are complete so mixed
language workspaces can retain conservative full-rebuild behavior.

Migration `0151-name-granular-import-dependencies.sql` stores normalized Rust
binding-surface rows, indexes candidate and route dependencies by consulted
file and name, and records glob dependencies separately. Body-only edits can
carry dependent import rows forward when the file's binding surface is stable.

Migration `0154-cpp-base-access.sql` persists C++ base access specifiers and
widens the C++ source-facts version checks to admit version 2 after the
upstream 0147-0153 import-graph migrations.

Migration `0155-rust-crate-member-paths.sql` separates a Rust crate member's
semantic identity from the source paths that realize it, preserving distinct
routes when identical source blobs are included from multiple paths.

Migration `0156-target-scoped-rust-gap-candidates.sql` stores Rust reverse-gap
candidate names with name-leading indexes so target completeness reads visit
only gaps and type-alias segments whose structured source can name the target.

Migration `0158-rust-module-self-imports.sql` preserves Rust module self-import
bindings in the derived export and module views.

Migration `0159-rust-generated-attribute-surfaces.sql` records whether a Rust
declaration has an unexpanded derive or attribute surface, allowing crate route
inventory to preserve the producer's structured boundary reason.

The Rust flag-day baseline also includes master's class-object and unmodeled
predicate reasons, guard-only class evidence, and C++ indirect field-binding
evidence. These are part of the single baseline, with no rehearsal migration
chain to retain.

Migration `0143-parse-completeness.sql` marks C and C++ blobs as partial when
the parser recovers an outer declaration from an incomplete parse.

Migration `0144-structural-recovered-regions.sql` stores byte ranges for
recovered declarations and structural regions in incomplete parses.

Migration `0145-native-declared-type-arguments.sql` stores positional type
arguments on declared type syntax so generic receivers can substitute callable
results through their selected owner.

Migration `0146-native-kotlin-jvm-facts.sql` stores shared Kotlin and Scala
source facts and JVM aliases used to project declarations to binary names.

Migration `0157-resolution-unit-summaries.sql` adds the language-neutral
per-unit resolution summary: a header, a revision-interval version table, and
member, dependency, read, export, import and gap child tables. Export rows carry
optional alias dependency and target identity fields for Go type aliases and
later language re-exports; the Go output digest folds their stable target data.

Migration `0160-kotlin-package-reference-choice.sql` stores Kotlin's selected
package-scope choice on package-reference rows.

Migration `0161-shared-package-reference-token.sql` permits one package lookup
token to identify multiple source-reference rows while keeping each reference
and namespace unique.

Migration `0162-generic-formal-positions.sql` stores generic declaration
formals as ordered owner/declaration rows and seals their count with each
resolution fragment. Go is the first producer to populate the language-neutral
family. It also adds shared Slice and Array type-component constructors, first
emitted by Go and available for later producers to adopt.

Migration `0163-kotlin-scala-named-argument-labels.sql` stores positioned
named-argument labels from the Kotlin and Scala producers, keyed to their call
and reference sites.

Migration `0164-php-include-path-kinds.sql` admits folded and dynamic PHP
include/require paths in canonical source import facts.

Migration `0165-semantic-ir-rows.sql` stores the lowered semantic IR of a blob
whose adapter lowers at parse time (Rust first) as rows keyed by blob: the
`semantic_ir_publications` head with its outcome and producer epoch, the
per-language `semantic_ir_producer_epochs`, the blob's interned texts,
declarations and locators, and one child table per IR element (procedures,
values, allocations, memory locations, captures, call sites and their
arguments and target groups, source mappings, statement entries, loop sites,
evidence, gaps, blocks, points, events and their five payload tables, control
edges, guard and switch facts and cases, lifecycle and pointer facts,
incomplete facts, and call receiver type facts). Deleting or republishing the
blob removes the rows through the head's foreign key.

Migration `0166-rust-reason-owner-source-site-index.sql` indexes Rust
declaration authority by its source site so selected gap reasons can resolve
their owning declaration without scanning all declarations in a blob.

Migration `0167-semantic-ir-partial-flows.sql` stores each procedure's partial
flows, computed from its semantic IR rows at parse time: the procedure's ports
(receiver, parameters, returns, capture slots, call receivers, arguments,
results and thrown values, and heap access paths rooted at an input port), the
port-to-port flows, and a per-procedure head with openness and the discharged
gaps. The rows cascade from the blob's publication like the 0164 rows.

Migration `0168-rust-derive-helper-attributes.sql` replaces the serde-only
declaration property with the JSON array of conditional derive-helper attribute
names.

Migration `0169-go-rename-import-declaration-range.sql` indexes the Go import
declaration byte range used to join selected import binders to source imports.

Migration `0170-go-package-unit-key.sql` stores each Go package row's unit key
and indexes it by context, so the reverse qualified-import read seeks the
package an import names instead of computing every package's key. It also
indexes package rows by context and for-test path, so the candidate target read
seeks the test variants of a target. It clears
derived Go contexts, which the producer republishes on demand, because an
added column cannot hold keys for rows that predate it. The column's zero-byte
default only satisfies NOT NULL on the emptied table: a CHECK rejects it, so a
writer that omits the key fails at insert time. The Go context derivation
version moves with it.

Migration `0171-semantic-ir-partial-flow-crossed-calls-and-relation-proof.sql`
records, on each partial flow, the call sites its paths crossed: one set per
distinct path class, as a positional JSONB array of arrays of call-site ids.
It also records, on each partial-flow head, whether every relation of the
procedure's value-flow snapshot is proven complete, the fact the composition
checks before any gap. The defaults only fill rows written under previous rows
versions, which no reader serves.

Migration `0172-root-import-activation-ordinal.sql` adds a nullable
`activation_ordinal` to `resolution_paths`. A positional root import (Scala)
stores the source position at which it takes effect, and the selected import
context consumes one blob's imports in that order. Other producers store NULL.

Migration `0173-rust-unit-summary-rows.sql` is create-only. It adds the Rust-owned
`rust_resolution_unit_summary_*` tables that hold placement, route, macro and typed
facts keyed to the shared per-unit summary rows. It also adds an index for
resolving effective bindings by summary, module, name, and namespace. It moves
no data and changes no shared table.

Migration `0174-jvm-external-owner-inventory.sql` adds durable external
declaration inventories for JVM resolution, recording member and supertype rows
plus completeness for each member namespace.

Migration `0175-contextual-callable-parameter-lists.sql` adds a normalized
contextual flag to callable parameter-list rows. Scala marks implicit and
using lists; the shared applicability mapper skips omitted contextual lists
while aligning explicit argument lists.

Migration `0177-resolution-member-owner-name.sql` stores the logical spelling of
each member-owner row so shared JVM member selection can match synthesized
members without relying on a source CodeUnit's display name.

Migration `0179-generic-formal-defaults.sql` adds owner/position/default-slot
rows and their publication count. Rust impl patterns reuse ordinary written
type-application argument rows, including pointer/reference deltas.

Migration `0182-summary-profile-validity.sql` keys shared unit-summary intervals
by context profile. Go reconciliation can now retain inventory and tool
summaries at the same workspace revision. It invalidates pre-upgrade Go
intervals for normal reconciliation to rebind, preserves other languages'
intervals, and extends Rust's foreign key with its singleton zero profile.

Migration `0183-go-struct-field-tags.sql` publishes byte-exact decoded Go struct
tags beside ordered field names, types and embeddedness. The Go extraction,
context and summary identities rebuild older field inventories. The nullable
column preserves publication format 1 and its matching blob requirement.

Migration `0184-rust-macro-input-cfg.sql` retains each macro input's effective
source cfg predicate, including ordered cfg_if arm guards. Selected contexts
discharge only proven-inactive frontiers; migrated inputs default to unknown
until the Rust source epoch forces a fresh publication.

Migration `0185-static-type-object-transfers.sql` preserves transfer rows and
both indexes while admitting value-transform code 8. StaticTypeObject converts
a runtime operand to the type object of its static type; Java qualified creation
uses that qualifier separately from its enclosing runtime instance.

Migration numbers are increasing, not necessarily contiguous. The generator
permits gaps in its numbered forward files, matching the runtime registry, so
an independently allocated later migration does not invent a placeholder for
another lane. Register each file in `POST_BASELINE_MIGRATIONS` as usual; the
cache schema parity tests compare that registry with the generated snapshot.

Migration `0278-semantic-ir-call-control-coverage.sql` stores scoped call/control coverage separately from full-footprint admission.

Migration `0277-semantic-ir-footprint-coverage.sql` stores normalized callee footprint coverage witnesses. It is numbered above the already-landed 0275 so existing stores apply it during upgrade.

Migration `0275-resolution-site-prefix.sql` records a reference's proved root
prefix on its site row. A local semantic key names the prefix, -1 proves none,
and NULL means the producer has not published prefix evidence. Existing rows
remain NULL until the resolution bundle producer epoch rebuilds their interiors.

Migration `0187-rust-crate-public-module-reachability.sql` records the
canonical target modules exposed by a completed crate topology's fully public,
unambiguous module paths. The composite primary key deduplicates multiple
public aliases and supports exact membership proofs by topology, crate key,
and module path.

Migration `0188-declaration-access-boundaries.sql` stores explicit package and
lexical-template access regions as normalized source declaration rows. The native
bridge view exposes the canonical template owner, while publication manifests
and validation retain the boundary family alongside coarse visibility.

Migration `0193-class-set-owner-storage-identity.sql` separates the semantic
language of class-set rows from the physical dialect of their owner blob. It
preserves parent IDs, children, generation constraints and cascades while
binding the owner through `blobs.id`. Root-result attachment accounting retains
the exact storage key once, without changing semantic output digests.

Migration `0197-rust-expanding-attribute-contexts.sql` adds a positional JSONB
array of start bytes to each Rust source context, recording the attributes that
may expand to code. A NULL array belongs to a row published before this
producer and proves nothing; the Rust source epoch republishes it. An empty
array proves that the context has no expanding attribute.

Migration `0198-jvm-package-private-visibility.sql` rewrites legacy JVM
inventory visibility labels from `package` to the canonical
`package_private` label.

Migration `0210-cpp-namespace-aliases.sql` publishes C++ namespace aliases as
typed per-blob source facts: one row per definition (occurrence, name, target
presence and global marker, enclosing block, guards as a positional JSON
array) plus ordered target and enclosing-namespace path components. It extends
the C++ fact-cost view and the manifest's density checks to the new rows. The
C++ source epoch rotates with it, so blobs published before carry no alias
rows only until they are reparsed.

Migration `0211-procedure-dispatch-site-ordinal.sql` adds `site_ordinal` to the
three tables that persist procedure-dispatch read keys. It names one call among
the procedure's call rows at the same relative interval, which lowering can
produce several of (a Python `finally` body per exit path). Units, summaries
and surfaces that recorded the previous key are discarded and recomputed.

Migration `0213-drop-redundant-reverse-gap-site-index.sql` removes the redundant Rust
reverse-gap site index. The WITHOUT ROWID primary key already serves its
`(blob_id, site)` lookups with the same covering columns.

Migration `0222-field-slot-exact-result-sources.sql` rebuilds the field-slot atom
table while preserving its rows, primary key, foreign key and checks. It admits
exact call and access result sources so complete factory-backed inventories
can be published and replayed instead of failing schema validation.

Migration `0231-policy-evaluation-replay-evidence.sql` records nullable
per-policy and aggregate effective grants and certified source censuses.
The aggregate also records whether its evidence was complete. Legacy rows
remain readable but have no replay evidence.

Migration `0256-directional-channel-components.sql` admits append-only channel
constructor codes 5-7 with one Element component while preserving legacy code 2
as direction-unknown historical evidence. It rebuilds only the component table,
copying existing rows and restoring its original keys, foreign keys and index.

Migration `0260-python-import-module-operands.sql` stores structured import
module operands so Python demand can resolve imports from their selected source
reference.

Migration `0261-python-module-registry-writes.sql` records source observations
of module-registry writes for demand-time authority checks.

Migration `0262-python-source-root-spellings.sql` records lookup spellings for
canonical Python providers without creating new module identities.

Migration `0264-candidate-fq-publication-witness.sql` adds a per-publication
witness and a database lineage nonce for bounded relational candidate memos.
The FQ segment seal prevents edits to completed publications. A future
`blob_meta` rebuild must preserve the witness and sequence.

Migration `0276-configuration-input-presence.sql` distinguishes absent configuration probes from present empty files; legacy empty rows remain unvalidated.

Migration `0283-csharp-compilation-open-reasons.sql` rebuilds populated C#
compilations to admit four registered open reasons while preserving their
columns, rows, constraints, and child foreign keys.

Migration `0285-structural-role-name-inventory.sql` stores role and keyword
columns for exact structural role-name inventory reads in both general ledgers.
Existing read rows and IDs survive the rebuild.

Migration `0286-g3-guarded-pattern-projections.sql` adds bounded, inert Rust
pattern candidate rows and ordered tuple/named field steps to semantic IR
publications. A candidate keeps its Values gap until selected declaration
authority admits it; the store records no admitted value effect.

Migration `0290-semantic-ir-static-type-classes.sql` adds static value classes and ordered declared result classes. Compatible: additive rows and columns, and versioned store filenames exclude mixed-version writers.

Migration `0291-rust-crate-path-probes.sql` adds `rust_crate_path_probes`, the
case-folded paths each Rust crate topology's derivation consulted: module-walk
candidates, naming probes and the target root. A created or deleted path
reaches exactly the crates that probe it. Compatible: it only adds a table that
older readers ignore.

Migration `0292-definition-index-inventory.sql` adds full-membership definition
name indexes and replaces the subsumed declaration and lookup partial indexes.
File projections own anchored names and nullable completeness evidence; legacy
and replacement file versions start unknown until publication supplies evidence.
A file version becomes known only in a transaction that proves its blob complete
and ready; NULL fences legacy rows. Compatible: the new columns are nullable,
NULL reads as unknown, and versioned store filenames exclude mixed-version
writers.

Migration 0292 indexes unknown definition-inventory state only for source file versions; configuration versions retain NULL because that state does not apply to them.

Migration `0299-rust-inventory-name-reads.sql` rebuilds both general read ledgers
to admit the three Rust inventory families as Rust-only Name questions. Compatible:
all existing rows, IDs, indexes and foreign keys are retained; no answer meanings
change, and versioned filenames exclude older writers.

Migration `0299-rust-inventory-name-reads.sql` also admits Rust bound-trait
impl inventory questions. These store the placed declaration as a blob OID,
workspace-relative path and a u32 declaration ID in both scalar interval
columns. The language must be Rust and unrelated question columns must be NULL.

Migration `0299` also admits `rust_traits_implemented_by_inventory` with the
bound inventory placed-declaration shape and `rust_alias_blob_inventory` with
the Rust name inventory shape, in both read ledgers.

Migration `0299` also admits `rust_macro_expansion_inventory` as a strict Rust
Name question in both ledgers. Each requested spelling records its own selected-live,
sorted distinct (blob OID, via) answer in a versioned domain. Publication readiness
is required; unknown placement is included and refusal is unavailable evidence.

Migration `0311-rust-unit-summary-context-lookups.sql` adds crate-name and
module/scope import-route indexes for the summary-backed context readers
(#11173). Compatible: indexes only, with no row or answer changes.
Migration `0314-candidate-macro-semantic-ir.sql` adds isolated candidate-macro
alternative IR and partial-flow rows. Their typed columns mirror the ordinary
semantic IR tables; candidate call IDs name the alternate call table. The
ordinary decoder does not enumerate these relations. Every alternative belongs
to the base semantic-IR publication through cascading foreign keys, including
procedure-owned rows whose parent in turn belongs to that publication. No
existing publication or base row is rewritten.

Migration `0338-cleanup-chains.sql` adds procedure-local immutable cleanup
nodes, ordered action and owner entries, and segment anchors, including candidate
macro mirrors. SQL row IDs are distinct from dense procedure-local arena IDs;
NULL chain references denote the empty sentinel. Node/ordinal uniqueness and
nonnegative ordinals are checked in SQL; publication and hydration validate
complete dense arenas, parent ordering and ancestor stops. Actions reuse the
existing typed-place, destructor-resolution, source/evidence and reason codecs.

The M1 cleanup relations include canonical projections and ordered projection
members in both ordinary and candidate-macro mirrors. Owners retain typed places
and optional complete invalidation targets. Anchors retain four direct-row
ordering offsets and an optional projection. Action incompleteness retains its
own evidence independently of action evidence.

Migration `0369-policy-evaluation-selection-reads.sql` adds
`policy_evaluation_reads`, the membership of the selection-authority reads an
aggregate policy evaluation consumed (#11482). Rows reference the same
`policy_read_keys` interning that policy units use, and cascade with their
evaluation. Compatible: one new table and index, with no existing row rewritten.
Rows written before it carry no reads and are retired by the policy substrate
epoch, which is part of every evaluation key.

Migration `0402-policy-unit-operands.sql` is compatible. It rebuilds
`policy_units` without changing existing unit IDs, keys, JSONB products or
referencing child rows. Only a seedless `operand` partition carries the new
question digest; the uniqueness key includes it and legacy partitions keep its
empty default. The existing Prefix product stores the typed operand output;
output-bound continuation Prefix keys retain final Rows products. Operand keys
require Prefix products, and Prefix products require Prefix or Operand keys.
Versioned store filenames exclude mixed-version writers. Existing policy key bytes
and root-cut bindings are unchanged. The same-root 08e4 master-warm/head-cold
control matches all three ordinary retained products and complete work objects
after preserving legacy inventory charges and ownership rules. No policy
substrate token is needed.

Migration `0404-evaluation-selection-tree-part.sql` records what an aggregate
policy evaluation's selection reads were taken over (#11607). It adds
`policy_evaluations.selection_export_tree` (the tree id of the revision export
the analyzer was built over, NULL for a live worktree),
`policy_evaluation_reads.basis_platform_override` (non-NULL when the read was
recorded with the tree part of a JVM dependency selection) and
`policy_evaluation_read_coordinates`, one row per declared coordinate with its
scope and declaring target, which cascades with its read. Compatible: two
nullable columns and one new table, with no existing row rewritten. Rows
written before it have no view, so they are treated as taken over a live
worktree, and no read carries a tree part.

Migration `0409-cleanup-owner-gap-subject.sql` extends ordinary and candidate gap
rows with subject tag 8 and nullable cleanup segment head/stop natural-key references.
Shared arena validation checks ancestry on hydration.

Migration `0410-candidate-macro-records.sql` (#11251) rebuilds
`candidate_macro_semantic_ir_candidates` as source-anchored candidate records:
`anchor_start`/`anchor_end` (a lookup index inside one blob's artifact; digests,
receipts and read keys never use offsets), `base_call` (the base call the
invocation replaces; an invocation nested in an opaque candidate's operands names
the nearest enclosing base candidate call), `realization` (`call`, `intrinsic` or
`lexical_no_items_introduced`) and `alternate_call`, which is set exactly for
`call` (CHECK). Rows only, no blob. Breaking: old rows hold only an alternate
call and cannot supply an anchor or base call, so the table is rebuilt empty. An
old reader would read intrinsic rows as calls, so compatibility rests on the IR
schema and rows versions that move with this migration: the producer epoch of an
older publication no longer matches, its head is not valid, and the blob is
republished.

Migration `0411-store-publication-lineage.sql` preserves installed allocator
identity while making the nonce nullable for reusable empty templates. Store
constructors mint once before returning publication authority. Versioned imports
from a still-live source mint a distinct destination namespace in their private
staging transaction.
The generator also writes `publication-lineage-nonce-guard.sql`, the identical
nonce guard restored before any imported destination is published.

Migration `0418-python-member-any-writes.sql` is COMPATIBLE: index-only, so older
readers are unaffected and SQLite maintains it for rows an older daemon writes.
It advances the current revision without changing the minimum compatible revision.
0418 is provisional until the final pre-Ready merge.

Migration 0419 replaces seven derived certificate version columns with raw
32-byte lever identities, withdrawing derived rows before changing their types.

Migration `0447-rust-macro-type-candidates.sql` is breaking: older readers do not
enforce selected macro identity and all-element agreement. It stores only
source-local candidate slots and path segments, separately from certified
structural type productions.

The 0447 candidate header also records lexical import interference as a checked
Boolean source fact. Named imports, unclosed globs and attributed imports block
standard-macro fallback certification at the invocation.

Migration `0518-rust-function-shapes.sql` is BREAKING: older readers do not know
that a type slot can carry a written function-family bound (`F: FnMut(A) -> B`,
`impl Fn(A)`, `dyn Fn(A)`), nor that a closure argument publishes identifier
binder slots whose types a contextual signature fills. They would ignore both
and could reuse a binder answer that a newer reader derives from them. It adds
four scalar relations, all foreign keys into `resolution_semantic_catalog`: a
shape header per bounded type (trait head slot, optional result slot with its
written reference layers) and one row per written parameter; and a closure
literal header per closure written as a call argument (complete flag, optional
declared result slot) with member rows for its identifier binders and its
`ReturnValue` slots. A closure is not a declaration: no definition, catalog node
or callable signature exists for it. Its version is 0518.
Migration `0420-rust-drop-inventory-read-keys.sql` adds typed Drop inventory
questions to both general read ledgers. The five scalar columns are present
only for rust_drop_inventory lookups. It also widens both semantic IR gap
CHECKs for ImplicitDropExecution. Existing rows and IDs survive the rebuilds.
The new discharge arm is reader-breaking: older row decoders reject it.
Version-suffixed store files and the transactional user_version check exclude
older readers without raising the oldest importable cache version.

Migration `0421-rust-async-body-execution.sql` widens the semantic IR
vocabularies for deferred-body construction and activation, memory
interference, and the DataDependency discharge code. It rebuilds the affected
IR tables while preserving every retained row and ID. The new tags are
reader-breaking: older row decoders reject them, and the version-suffixed
store files and user_version check fence those readers without raising the
oldest importable cache version.
Migration `0467-clear-jvm-external-inventory.sql` is Compatible: it clears a
derived JVM cache. Step 3d's `jvm-external-projection` token rotates the
projection identity. Publications, members, supertypes and owners are removed
in child-before-parent order, including when the upgrader runs with foreign
keys off. Providers republish on first use. Migration 0425 clears the same
tables, but a store can run 0425, re-project rows under master's identity and
only then upgrade here (#12445). Until #12245 scopes JVM provider ids by
projection identity, those rows would be served under the rotated identity, so
this purge stays. It runs before 0468 creates the inventory generation
triggers, so the deleted rows do not advance the generation.

Migration `0468-summary-lookup-question-shapes.sql` aligns summary lookup questions
with the general policy ledger, including name-only derivations. Compatible:
the constraint is relaxed and existing rows are unchanged. Stores are version
suffixed (`cache_db_file_name_for_version` in `src/cache_db.rs`), and
`newest_importable_store` excludes versions at or above the binary's current
version, so binaries before 0468 never read rows written under it. The rebuild
preserves column order, WITHOUT ROWID, STRICT, the foreign key, and the sole
explicit index; the table has no triggers.

0468 also adds the singleton JVM external inventory generation and row triggers
on owners, members, supertypes and publication certificates. This is additive,
leaves existing rows unchanged, and uses the same version-suffixed writer
isolation described above. Every committed inventory mutation advances the
generation in the same transaction, including writes from other connections.

Migration 0493 is BREAKING: it clears JVM publication and inventory rows, adds
identity-scoped provider keys with a unique semantic SHA/projection identity pair,
and cascades publication deletion through owners, members and supertypes.
An AUTOINCREMENT publication sequence orders retention independently of identity.
The schema user_version fences older readers; durable catalog inputs republish.
Publication state is explicitly uncertified or sealed. Only sealed rows have
certificate digest/counts. Legacy writers create uncertified parents. Certified
activation atomically replaces an uncertified parent and its cascading inventory
with a new sealed publication; it never updates the old parent in place.
Both states share newest-two retention.
The rebuilt owner, member and supertype tables keep 0425's nullable generic-surface
columns (`type_parameters_jsonb`, `type_arguments_jsonb`), and the 0468 generation
triggers are recreated. Scoping provider ids by projection identity means a later
projection-identity rotation needs no purge migration like 0467: the old identity's
rows stay under their own provider ids until retention removes them.

Migration `0500-rust-impl-scopes-and-include-invocations.sql` (#11183) adds the
shared canonical impl-declaration carrier and the include invocation occurrence
bridge. An impl's NULL `enclosing_scope` means its native attachment is unknown,
including macro-replayed impls; it never means the impl has no enclosing scope.
Readers must fail closed on that value. Existing include rows receive NULL
invocation identity and likewise cannot establish a structured invocation.
The Rust resolution bundle lever refreshes the impl bridge; the Rust source
salt refreshes the occurrence-backed include facts. Final number 0500 was assigned
by the native-engine coordinator; validate its landing order after the final
master merge. #13040 adds its
impl owner columns to this carrier in a later migration.

Migration `0534-rust-unit-manifest-bindings.sql` adds discovery-owned manifest
binding intervals for all selected Rust units. Cargo targets bind their exact
manifest file version and detached units bind NULL. The Rust crate derivation
token forces a reconcile to populate the table on upgrade. Each roster
publishes an exact-revision receipt for its derivation identity alongside its
intervals. Same-revision replacements retain their empty intervals and receive
new binding IDs. The history seek skips empty intervals in its partial index
and checks the selected interval's end once. Upgraded stores gain receipts on
their first reconcile, so older
retained revisions without a receipt answer Unpublished. A stale interval
also fails validation against the selected configuration. Older writers can
retire a workspace by deleting its revisions. Receipts and both Cargo and
detached bindings cascade with their revision. Cargo bindings also cascade
with their manifest file version. Child indexes bound both foreign-key probes.

Migration `0543-rust-summary-symbolic-facts.sql` (#11173 M5) is
COMPATIBLE: it adds `declaration_kind` to the Rust summary export rows and `exact_fqn`
and `fqn_ambiguous` to the generated-name rows, and deletes the export rows (derived rows
that rederive under the new derivation token). An older binary keeps its older versioned
cache filename and refuses a newer user_version as DatabaseTooFarAhead if pointed directly
at that store. The 0546 rebuild of the export table keeps `declaration_kind`.

Migration `0544-unit-summary-consumed-reverse.sql` is COMPATIBLE: a covering
lookup index from a consumed unit to the summary IDs that read it, and two
nullable columns (`input_value_kind`, `input_value`) on
`resolution_unit_summary_input_files` recording each declared input file's
value. Rows written earlier hold NULL, which carried reuse treats as a
mismatch. SQLite maintains the index for existing writers; no existing column, stored row, minimum schema
floor or cache-state version changes. The final schema-object SHA still moves,
because schema validation includes indexes. As for every migration, older
binaries keep their older versioned cache filename and explicitly reject a
newer user_version if pointed directly at that store; compatibility does not
mean opening a future-version store with an older binary.

Migration `0545-rust-summary-export-surface.sql` is COMPATIBLE: it adds the projection
(`surface`, `test` or `production`) as a defaulted column of the Rust summary export rows
and as the last column of their two partial unique indexes. The unique key was never a
table constraint, so no table is rebuilt. Older INSERTs take the default, only `test` is
written until #12409, and nothing uses ON CONFLICT on those indexes. The final
schema-object SHA moves. It also adds the index `rust_resolution_unit_summary_exports_module`
(summary, module, namespace, visibility, surface) for the readers of a module's public exports.

Migration `0546-rust-summary-gap-references.sql` (#11187, #11173 Milestone 5) is
BREAKING. It adds `rust_resolution_unit_summary_gap_references`, one row per endpoint
that a gap's evidence names, in one published endpoint tuple (unit key, module path,
kind, namespace, name, origin). A 'local' row is this unit's own location (member
ordinal plus one typed coordinate) and publishes the key; a 'foreign' row names
another unit's endpoint by value with no member, coordinate or allocated id of another
publication. `occurrences` (the number of invocations that share an inventory key) is
stored only on the owner's local row. A macro invoked by path has no head name in the
evidence, so an inventory key may carry the empty name (a target never does). The migration also rebuilds
`rust_resolution_unit_summary_exports` and `rust_resolution_unit_summary_trait_endpoints`
to add the locality CHECKs (a foreign alias or trait endpoint carries no local member
or declaration coordinate); SQLite cannot add a CHECK in place. The export rebuild keeps
the `surface` column that 0545 adds and recreates both unique indexes with the exact
definitions of 0545. Old Rust summary rows
hold gap evidence in the old form and are not translated: every Rust unit summary and
its children are deleted (explicitly, because foreign keys are off), and the Rust unit
summaries are derived again from the unchanged topology and source rows. Other
languages' summaries, source facts and topologies are untouched. The Rust unit-summary
derivation version moves with it (50); the resolution bundle epoch does not, because no
per-file product reads the rebuilt tables. As for every migration, an older
binary keeps its older versioned cache filename and refuses a newer user_version if
pointed directly at that store.

Migration `0548-rust-symbolic-topology-references.sql` (#11187) is BREAKING.
It rebuilds exports, binding alternatives, blockers and the three resolved impl
endpoint families with nullable coordinates and row-local owner/unit keys.
All Rust topologies and summaries are withdrawn explicitly (migration foreign
keys are disabled); source facts and other languages remain intact. Because it
runs after 0531, it first withdraws the derivation-owned package-route evidence
(route reads, source and unit inputs, target claims, unavailable targets, route
versions) and the claimed-path projection, since unit inputs name topologies.
It recreates the two 0532 blob indexes on the tables it rebuilds. The first
slice admits the symbolic columns; locality CHECKs are added when the remaining
producers move to the symbolic form. Summary exports publish named declaration
classes and multiplicity as interface facts, without dependent source reads.
An older binary uses its older versioned store file and refuses user_version 0548
when pointed directly at this store.

Migration `0549-rust-reloadable-frontier-evidence.sql` (#13317) adds typed durable Rust frontier headers, provider identities, reader
keys and footprints. A reader's key parts are SQL-readable JSONB arrays; capture
rows and selected provider IDs are never persisted. Scalar32-byte digests bind
each proof to its exact content and producer. Old stores have no proof rows;
the first compatible derivation seeds them. Corrupt or undecodable proofs fail
the request. Cache admission refusal may keep a complete loaded proof for the
current request while retaining nothing across requests.

Migration `0550-update-to-revision-candidate-isolation.sql` (#15006) is
COMPATIBLE: it adds five tables only: `workspace_revision_high_water`
(never-reused per-generation revision high-water mark, seeded from
`MAX(revision)` in `workspace_revisions` and advanced on open if an older
binary published a higher revision), `pending_candidate_revisions` (explicit
durable crash-recovery records keyed by fence id and OS owner lock, rolled back
on open only when the owner lock is free, never inferred from
`workspace_heads`), and three `ON DELETE CASCADE` backup tables
(`pending_candidate_rust_feature_discoveries`,
`pending_candidate_rust_feature_projections`,
`pending_candidate_rust_feature_projection_packages`) that preserve
per-generation Rust feature rows across candidate rollback. Older binaries
ignore these tables.

Migration `0551-rust-summary-walk-state.sql` (#11173 M6-0) is COMPATIBLE: one
additive child table and its header-update invalidation trigger. It changes no
existing CHECK or column meaning. Missing state is Unknown: a retained or
reopened Rust summary must fully derive instead of claiming broad completeness
with invented false values. Older header writers invalidate only the new child;
they do not change existing rows or answers.

Migration `0552-rust-summary-walk-rows.sql` (#11173 M6-0, compatible) adds Rust
summary walk receipts, per-family digests and typed evidence rows. Existing
summaries keep their rows and have no walk receipt until rederived. Updating a
Rust summary header clears its receipt and evidence. It follows the separate
walk-state migration (0551).

Migration `0554-rust-summary-manifest-set.sql` (#11173 M6-0 PR #2) is
COMPATIBLE: adds `rust_workspace_manifest_versions` and
`rust_snapshot_manifest_set_digests` plus fail-closed `AFTER` invalidation
and selection-epoch triggers. Missing or `never_computed` rows fall back to the
authoritative `workspace_file_versions` / `workspace_input_sources` scan.

Migration `0558-rust-package-route-input-intervals.sql` is breaking
for older writers. It replaces the package witness tables with children of
independent input intervals and creates exact revision publication receipts.
It preserves phase-1 route outputs and selected facts. It clears the
uncertified claim projection and imports no receipts, so reconciliation
rebuilds the witness families and claim projection from selected facts.

A route receipt with `complete=1` certifies coverage for the exact revision
and producer. With `complete=0`, it records a finished partial publication
that a warm reconcile can reuse while coverage readers fail closed.

The active attempt names the workspace, generation, head revision, and
projection incarnation that own topology and summary wave writes. The final
transaction certifies the live topology set, records the completed attempt
on the crate marker, and removes the active row. An interrupted attempt
preserves the previous completed marker and receipt. Its active row excludes
same-revision receipt reuse until replay succeeds. An imported marker starts
without an attempt ID. Candidate rollback also restores the predecessor's
completed attempt when it was usable before the candidate.

Migration `0560-rust-extern-macro-use-scope.sql` (#14875) is COMPATIBLE: adds
nullable `macro_use_scope` and `macro_use_names` (JSONB array) columns to
`source_rust_import_contexts` and exposes them on `source_rust_import_targets`.
Older binaries leave both columns `NULL`, and readers fail closed to `All`
whenever `is_extern_crate = 1` and `macro_use_scope IS NULL`.

Migration `0562-rust-frontier-footprint-digest.sql` (#15125) is COMPATIBLE.
It adds a nullable per-reader footprint digest. Legacy rows keep NULL and
miss reuse until regenerated. Current-producer rows must carry the digest.

Migration `0563-closed-version-reclaim.sql` (#13570) is BREAKING. It adds
`workspace_revisions.retiring` (0 live, 1 marked with the lease rescan pending,
2 retired; readers accept only 0), the `reclaiming` publication state of summary and
topology headers, partial indexes on closed versions and on
`resolution_unit_summary_consumed_units.consumed_summary_id` (the SET NULL referrer
batches of reclamation would otherwise scan that table), and on
`rust_crate_versions.manifest_file_version_id` (closed file-version pruning probes
this NO ACTION referrer by file id alone), and indexes on GC-owned tables
for every otherwise unindexed incoming foreign-key probe (including Rust
summary manifest and JVM source-root/project/gap file references), plus a
retiring=2 root partial index for the shared payload walk and full leading
revision keys on the five interval-anchor guard tables. It rebuilds the two header
tables with `AUTOINCREMENT` so a deleted id is never handed out again. An older
binary does not write revision leases, does not read `retiring`, and its CHECK
constraints reject `reclaiming`. Nothing but the version fence keeps it away: the
store file is named by schema version (`cache_db_file_name_for_version`), the
upgrade copies the older file and leaves it as the older binary wrote it, and a
file whose `user_version` exceeds a binary's own is refused as
`DatabaseTooFarAhead`. The header rebuild stages rows in TEMP tables, drops and
creates the tables under their own names and recreates their selection-epoch
triggers, because a rename would re-parse the trigger bodies of other tables while
the table is missing. The migration runs with foreign keys off, so child rows are
not cascaded away, and its foreign key check proves they still match.

The additional FK-probe indexes in 0563 are individually compatible: they add
access paths without changing rows, keys, constraints, or identity semantics.
The migration as a whole remains breaking for the lease/retirement and header
identity changes described above. The revision incarnation witness and its
no-direct-delete trigger are unchanged; a retired parent retained as an interval
anchor keeps that one scalar identity row while GC reclaims its exact payload.


Migration 0563 also fences selection-owned C# compilation and dependency
sets with `reclaiming` (0 reusable, 1 owned by GC). GC alone sets it in the
same locked transaction as the no-non-retired-selection check. Selection
DELETE/UPDATE triggers no longer delete sets; the shared leaf-first payload
walk drains them before bounded selection/set deletion. Partial unique indexes
apply input identity only to reusable rows; publishers exclude reclaiming rows
and create a fresh same-digest set without waiting. The two reclaiming partial
indexes serve repeated GC root selection. No digest tombstoning is needed:
0563 is already BREAKING, so older binaries open their own versioned file and
refuse this file as DatabaseTooFarAhead; they can never see a reclaiming set.
Scoped overlay and acquired Cargo input records keep their existing owners;
they are not orphan derived evidence. Newest never-selected C# sets retain
the prior reuse policy; superseded ones use the same bounded walk.


Migration 0563's summary/provider selection-epoch triggers skip retired
(`retiring=2`) revisions. Live and pending (`0`/`1`) revisions still receive
epoch invalidation. A closed version spanning retired history therefore does
not recreate thousands of epochs that GC would immediately discard. The closed-version
reclamation walk also requires empty cascade/SET NULL payload in
the same statement; newly eligible intervals wait for a subsequent walk.
Summary/topology root deletion uses the shared payload statement limit and
batch budget. A newest unselected C# set is retained only while its workspace,
language and generation still have revision context; discarded diff images
are eligible for the same bounded set reclamation without extra persisted state.

The workspace_revisions_observable partial index covers only live/pending
revision keys; epoch triggers explicitly seek it so skipping retired rows
does not still scan the retired history per deleted summary child.


All 15 new FK/anchor/origin indexes in 0563 use a value-preserving unary `+` on
the leading column and a `+key IS NOT NULL` partial predicate. GC matches the
expression explicitly; ordinary production reader equalities cannot seek or
scan these GC-only indexes. A plain `key IS NOT NULL` predicate alone is not
isolation: SQLite infers it from reader equalities. The expression does not
cast text workspace IDs or change stored identities. Partial predicates on
nullable raw columns remain explicitly implied by GC SQL. Lifecycle indexes
(closed/reclaiming/retired/observable/reusable) retain their own predicates;
recreated existing reader indexes retain their definitions.

The bounded explicit GC guards and payload walk use expression seeks for
these keys. Blob referrers covered by the ordinary indexes from 0532 use
those indexes for both explicit guards and SQLite FK probes. Guard tests
check both statistics states, full explicit anchor seeks, and reader isolation.

Rust walk occurrences and scopes are reclaimed leaves first, so their parent
checks stay valid. The walk-state and receipt invalidation triggers skip
GC tombstones. The collector drains the retired manifest-set digest before
cleaning selection epochs, and keeps a revision anchor while its manifest
intervals survive.


Both selection-owned set tables use INTEGER PRIMARY KEY AUTOINCREMENT in 0563,
so a collected publication address cannot be automatically reassigned. Staged
existing IDs are retained and seed the allocator's sequence. A captured C#
publication is also fenced by its output digest and current derivation in a
single WAL snapshot; cached handles recheck that fence on every access. Owner
environment reads additionally require the captured set ID, so independently
reused compilation IDs cannot alias another publication. Dependency evidence
reads resolve selection and digest under their existing revision-pinned guard (whose immutable revision
selection prevents GC), and overlay captures keep their own lifetime; their addresses now also
never automatically repeat. Newer reusable C# sets supersede unselected sets
across derivation identities within the same workspace/language/generation,
using the reusable index's domain prefix.


Migration 0563 places each selection-set reclaiming fence immediately after its
integer address. C# output_digest also precedes the diagnostic gaps JSONB, so
point identity/reclamation probes never traverse the payload's overflow pages.
Dependency evidence keeps its fence ahead of the input digest text as well.
These column-order changes are part of the existing BREAKING table rebuild.

The Go context origin dependency uses go_context_publications_gc_origin, an
expression-keyed partial index isolated from ordinary readers. GC must seek
these logical interval references as well as schema-declared foreign keys.


Migration 0563 also makes Go publication addresses AUTOINCREMENT; captured
publication fences check selection, digest, workspace/generation and interval
in the same read transaction before using the origin.

Dependency evidence sets declare ownership_kind explicitly: selection_owned
sets belong to revision-selection GC; separately_owned scoped overlays and
acquired inputs retain their existing owner-driven cleanup until #14538.
The DEFAULT is separately_owned, including existing unselected bound rows:
older/unknown publishers cannot prove selection ownership, and bound digests
cannot distinguish a live scoped set from orphaned disk evidence. Only rows
with a retained selection are backfilled as selection_owned. Production
publishers must declare the kind and never rely on this conservative default.
This ownership default does not change 0563's overall BREAKING classification
for the retirement/reclaiming state and identity changes documented above.

Migration `0564-rust-summary-inventory-decisions.sql` (#14160)
is COMPATIBLE. It adds Rust summary-owned origin decisions, blocker edges,
and independently expected module name coverage. The summary seal is written
with its children. Older Rust summaries get no backfill and carry no seal.
All rows retire with the summary.

Migration `0567-drop-rust-gap-references-endpoint-index.sql` (#15545)
is COMPATIBLE. It drops the secondary endpoint index on Rust summary gap
references. Readers can seek by the primary key, and existing rows are
preserved.

Migration `0568-rust-per-placement-root-routes.sql` (#11173) is **COMPATIBLE**.
It adds immutable Rust placement route products and revision coverage certificates.
A seal can certify zero routes. An absent certificate leaves route coverage unavailable.

Migration `0569-rust-frontier-footprints-pk-order.sql` (#15546) adds an empty
primary-key-ordered footprint table in O(1) startup DDL. The new v4 producer
domain makes legacy v3 evidence miss fail closed. Background cache GC drains
legacy footprint leaves in bounded batches and retains live-owner v3 metadata
headers until replacement or expiry.

Migration `0572-rust-summary-surface-placement-export-impl.sql` is compatible. It adds the
placement, export and impl surface-coordinate tables and the per-family seal.
Historical dense-coordinate rows remain readable at their original publications.

Migration `0574-rust-frontier-reader-sets.sql` (#16342) is **BREAKING**. Its
additive DDL is O(1); the v5 producer domain makes legacy v4 frontiers miss
fail closed once. Legacy `rust_frontier_readers` and
`rust_frontier_footprints_v2` coexist with the new tables and drain through
replacement, workspace teardown, and cascades. A follow-up will drop the
retired v4 tables once v5 settles. GC retires unreferenced v5 reader sets by
clearing their digest, then drains their footprints in bounded batches before
deleting the empty sets; publishers cannot find retired sets.

Migration `0576-consolidate-semantic-ir-jsonb.sql` (#15587 M3b) is COMPATIBLE. It
replaces the 56 ordinary and 57 candidate-macro relational semantic IR tables
with three tables on each side. `semantic_ir_publications` keeps the head and
adds the blob-wide texts, declaration segments and locators as positional
JSONB. `semantic_ir_procedures` has one row per procedure: the procedure
header as columns, and the procedure's fact rows, partial flows and
footprint / call-control coverage as positional JSONB (`body`,
`partial_flows`, `coverage`). `candidate_macro_semantic_ir_publications`,
`candidate_macro_semantic_ir_procedures` and
`candidate_macro_semantic_ir_candidates` hold the guarded candidate-macro
alternates with their own texts, segments and locators; no row or arena is
shared with the ordinary tables, and a candidate procedure keeps its body only.
No SQL statement selects an IR child column, so none of them is relational. The
Rust decoder validates every tag, field and JSONB shape and returns a typed
corruption error, so the per-column enum CHECK constraints are not recreated.
Every stored head is dropped, because the semantic-ir-rows lever moves with it
and every head is stale; blobs re-derive their IR on demand.

Migration `0578-consolidate-js-php-py-rb-source-arenas.sql` (#15587 M3d) is
COMPATIBLE. It replaces the 27 whole-blob child tables of the JS/TS,
PHP, Python and Ruby source families with one `source_<family>_arenas` row per
blob holding the family as positional JSONB arrays, and it drops the four
`*_manifests_validate` triggers and the four accounting views that read those
tables (the views are recreated over the arena). The manifests keep their
expected counts, `logical_rows` and `payload_bytes`; each reader decodes the
arena totally, then re-derives the counts and accounting and compares them with
the manifest. The JavaScript, TypeScript, PHP, Python and Ruby salts in
`epoch.rs` carry `15587-source-arenas-js-php-py-rb`, so rows written under the
old layout belong to a previous generation and are collected as stale.

Migration `0579-consolidate-cpp-source-arenas.sql` (#15587 M3d wave 2b) is
COMPATIBLE. It replaces the 22 whole-blob child tables
of the C++ source family with one `source_cpp_arenas` row per blob holding the
includes, using directives, namespace aliases and per-declaration members,
bases, callable shapes, context and template arguments as positional JSONB
arrays. `source_cpp_declarations` and `source_cpp_declaration_paths` stay
relational because the candidate-name query selects inside them, and
`source_cpp_manifests` is unchanged. The migration drops
`source_cpp_manifests_validate` (with IF EXISTS) and the accounting view
`source_cpp_fact_costs`, which it recreates over the declaration rows, their
paths and the arena. The reader decodes the arena totally, joins it to the
declaration rows by declaration id, then re-derives the manifest counts and
accounting and compares them with the manifest. The C++ salt in `epoch.rs`
carries `15587-source-arenas-cpp`, so rows written under the old layout belong
to a previous generation and are collected as stale.

Migration `0580-consolidate-scala-java-source-arenas.sql` (#15587 M3d Wave 2a) folds 25 whole-blob child tables into Scala and Java JSONB arenas. Writers validate dropped constraints before insertion, and decoders reject corrupt arenas. Guarded DDL permits downgrade replay.
