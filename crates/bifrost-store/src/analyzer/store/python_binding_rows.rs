// Python-only binding rows use the empty parse variant.
//! Retained source inputs for one selected Python blob. All returned collections
//! are read through the store budget; no module or workspace index is retained.
use super::{AnalyzerStore, WorkspaceSnapshotId};
use super::{Result, StoreError};
use crate::CancellationToken;
use brokk_bifrost_core::analyzer::resolution_facts::*;
use rusqlite::OptionalExtension;
use rusqlite::{Connection, Transaction, params};

/// Construct the Python-owned, operation-local module declaration classifier.
pub fn namespace_definition_provider()
-> Box<dyn super::language_support::NamespaceDefinitionClassifier> {
    super::resolution_operation::python_demand::namespace_definition_provider()
}

// Format 2 added typed slots and authored member kinds. Format 3 also requires
// lexical root references, preventing cached reads from bypassing temporal closure.
// Format 5 adds direct alias observations and positioned lookup requests.
// Format 6 also requires member role/base inputs and compiler proxy contexts.
// Format 7 fixes authored parameter/field type owners and positional receiver roles.
// Format 7 also publishes direct assignment Value properties for typed reads.
// The format-7 trial freeze ended with the production switch (#5658).
pub(crate) const NATIVE_SOURCE_FORMAT: i64 = 8;
// Dormant inputs also retain dynamic operations and exact/prefix/Any names.

/// Keep the admitted row's cursor open through all dependent reads. SQLite
/// then holds the same main-database snapshot even outside a stage transaction.
pub(super) fn with_admitted_python_source<T>(
    conn: &Connection,
    blob: i64,
    read: impl FnOnce() -> Result<Option<T>>,
) -> Result<Option<T>> {
    let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
        brokk_bifrost_core::analyzer::model::Language::Python,
    );
    with_python_source_identity(conn, blob, identity, || {
        if !source_is_current(conn, blob)? {
            return Ok(None);
        }
        read()
    })
}

fn with_python_source_identity<T>(
    conn: &Connection,
    blob: i64,
    identity: brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity,
    read: impl FnOnce() -> Result<Option<T>>,
) -> Result<Option<T>> {
    let mut statement = conn.prepare_cached(super::source_facts::ADMITTED_SOURCE_BLOB_SQL)?;
    let mut rows = statement.query(params![
        blob,
        "python",
        identity.facts_version,
        identity.witness.as_ref().map(|witness| witness.as_slice()),
        &[] as &[u8]
    ])?;
    if rows.next()?.is_none() {
        return Ok(None);
    }
    let result = read();
    // Do not let the cursor be exhausted before the dependent reads finish.
    drop(rows);
    result
}

#[derive(Clone, Debug)]
pub(crate) struct BindingScope {
    pub(crate) scope: u32,
    pub(crate) parent: Option<u32>,
    pub(crate) class_body: bool,
}
#[derive(Clone, Debug)]
pub(crate) struct BindingSlot {
    pub(crate) slot: u32,
    pub(crate) scope: u32,
    pub(crate) name: String,
    pub(crate) whole_scope: bool,
}
#[derive(Clone, Debug)]
pub(crate) struct BindingEvent {
    pub(crate) event: u32,
    pub(crate) slot: u32,
    pub(crate) target: u32,
    pub(crate) kind: ResolutionBindingEventKind,
    pub(crate) authored: Option<u32>,
    pub(crate) execution_scope: u32,
    pub(crate) entry_byte: usize,
    pub(crate) commit_byte: usize,
    pub(crate) phase: u32,
    /// The source site of `<reference>` in a direct single-target assignment
    /// `name = <reference>`; none for every other writer.
    pub(crate) source_reference: Option<u32>,
}
#[derive(Clone, Debug)]
pub(crate) struct BindingDirective {
    pub(crate) fact: ResolutionBindingDirectiveFact,
    pub(crate) name: String,
}
#[derive(Debug, Default)]
pub(crate) struct PythonBindingRows {
    pub(crate) scopes: Vec<BindingScope>,
    pub(crate) slots: Vec<BindingSlot>,
    pub(crate) events: Vec<BindingEvent>,
    pub(crate) observations: Vec<ResolutionBindingObservationFact>,
    pub(crate) directives: Vec<BindingDirective>,
    pub(crate) guards: Vec<PythonNativeGuardFact>,
    pub(crate) site_guards: Vec<PythonNativeSiteGuardFact>,
    pub(crate) predicates: Vec<PythonNativePredicateFact>,
    pub(crate) imports: Vec<PythonNativeImportFact>,
    pub(crate) import_positions: Vec<(u32, u32, usize)>,
    pub(crate) loop_regions: Vec<(u32, std::ops::Range<usize>)>,
    module_statements: Vec<(usize, usize)>,
    /// Exact (start, end) byte spans of structural nodes with a literal kind.
    literal_spans: Vec<(usize, usize)>,
    pub(crate) builtin_type_unshadowed: bool,
    /// The identity these rows were loaded under. Absent only for rows read
    /// outside an admitted publication.
    pub(super) content: Option<super::cache_budget::PythonBindingRowsKey>,
    /// Whether a module name can be rebound after a class base read it.
    pub(crate) module_names_may_rebind: bool,
    /// The first gap reason that can hide a name from the builtin namespace.
    pub(crate) builtin_namespace_gap: Option<u32>,
    /// Sites of the routes that leave the module's attribute space open.
    pub(crate) module_open_route_sites: Vec<u32>,
    index: BindingRowIndex,
}

fn is_literal_kind(kind: u8) -> bool {
    use brokk_bifrost_core::analyzer::structural::{code::VocabularyCode, kinds::NormalizedKind};
    matches!(
        NormalizedKind::from_code(kind),
        Some(
            NormalizedKind::StringLiteral
                | NormalizedKind::NumericLiteral
                | NormalizedKind::BooleanLiteral
                | NormalizedKind::NullLiteral
                | NormalizedKind::CollectionLiteral
                | NormalizedKind::TupleLiteral
                | NormalizedKind::ListLiteral
        )
    )
}

/// Positions into the unkeyed lookups of [`PythonBindingRows`], built once per
/// load. Lexical selection runs once for every reference of a blob (module
/// initialization order), so a linear scan per lookup made one large module
/// quadratic (#14593). Each position list keeps the original row order within
/// a key, so a lookup visits rows in the same order as a filter over the rows.
#[derive(Debug, Default)]
struct BindingRowIndex {
    /// `slots` positions ordered by (scope, name, position).
    slots_by_scope_name: Vec<u32>,
    /// `events` positions ordered by (slot, position).
    events_by_slot: Vec<u32>,
    /// `events` positions ordered by event ID.
    events_by_id: Vec<u32>,
    /// `imports` positions with a binding event, ordered by (event, position).
    imports_by_event: Vec<u32>,
    /// (execution scope of the directive's observation, `directives`
    /// position), ordered by (scope, name, position).
    directives_by_scope_name: Vec<(u32, u32)>,
    /// `loop_regions` positions ordered by (execution scope, position).
    loop_regions_by_scope: Vec<u32>,
    /// `import_positions` positions of star imports, ordered by (owning
    /// scope, position).
    star_import_positions_by_scope: Vec<u32>,
    /// Owning scopes, ascending, with a positioned import that has no
    /// retained import metadata.
    scopes_missing_import_metadata: Vec<u32>,
    /// `imports` positions of star imports, in row order.
    star_imports: Vec<u32>,
    root_scope: Option<u32>,
    latest_commit_byte: Option<usize>,
}

fn position(index: usize) -> u32 {
    u32::try_from(index).expect("Python binding row position fits u32")
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// References whose binding the module initialization walk selected on
    /// this thread. A test reads it to see where a cancelled walk stopped.
    pub(crate) static INITIALIZATION_REFERENCES_VISITED: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// Module initialization walks on this thread whose lexical selections a
    /// test forces to stop on budget.
    static FORCED_INITIALIZATION_BUDGET_STOPS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Make the next `walks` module initialization walks on this thread stop
/// every lexical selection on budget, as an exhausted session budget does.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn force_initialization_budget_stops_for_test(walks: usize) {
    FORCED_INITIALIZATION_BUDGET_STOPS.with(|stops| stops.set(walks));
}

/// Whether the walk starting now must stop its selections on budget; uses up
/// one forced walk.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn take_forced_initialization_budget_stop() -> bool {
    FORCED_INITIALIZATION_BUDGET_STOPS.with(|stops| {
        let remaining = stops.get();
        stops.set(remaining.saturating_sub(1));
        remaining > 0
    })
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// Whether lookups on this thread use and keep shared initialization walks.
    static SHARE_INITIALIZATION_WALKS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(true) };
}

/// Make lookups on this thread walk module initialization themselves (false),
/// so a test can measure or cancel the walk itself, or share walks again (true).
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn share_initialization_walks_for_test(share: bool) {
    SHARE_INITIALIZATION_WALKS.with(|shares| shares.set(share));
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn shares_initialization_walks() -> bool {
    SHARE_INITIALIZATION_WALKS.with(std::cell::Cell::get)
}

/// Return and reset this thread's count of references that module
/// initialization walks visited.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_initialization_references_visited_for_test() -> usize {
    INITIALIZATION_REFERENCES_VISITED.with(|visited| visited.replace(0))
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// Rows the lookups below inspected on this thread: binary-search probes
    /// plus the rows a range yields. Tests read it to bound lookup work.
    static LOOKUP_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Edges the module initialization walk added or expanded on this thread.
    pub(crate) static INITIALIZATION_EDGES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Return and reset this thread's count of rows inspected by binding-row
/// lookups.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_lookup_steps_for_test() -> usize {
    LOOKUP_STEPS.with(|steps| steps.replace(0))
}

/// Return and reset this thread's count of module initialization edges.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_initialization_edges_for_test() -> usize {
    INITIALIZATION_EDGES.with(|edges| edges.replace(0))
}

#[cfg(any(test, feature = "test-support"))]
fn count_lookup_steps(steps: usize) {
    LOOKUP_STEPS.with(|counter| counter.set(counter.get() + steps));
}

#[cfg(not(any(test, feature = "test-support")))]
fn count_lookup_steps(_: usize) {}

/// The row whose key equals `key` in rows sorted by strictly ascending key.
fn by_key<T>(rows: &[T], key: u32, key_of: impl Fn(&T) -> u32) -> Option<&T> {
    // Count every row the search compares.
    let key_of = |row: &T| {
        count_lookup_steps(1);
        key_of(row)
    };
    let index = rows.partition_point(|row| key_of(row) < key);
    rows.get(index).filter(|row| key_of(row) == key)
}

/// The positions in `index` whose rows compare equal to the probe, where
/// `compare` orders a position's row against the probe.
fn index_range(index: &[u32], compare: impl Fn(u32) -> std::cmp::Ordering) -> &[u32] {
    // Count every row the search compares, then every row the range yields.
    let compare = |at: u32| {
        count_lookup_steps(1);
        compare(at)
    };
    let start = index.partition_point(|&at| compare(at) == std::cmp::Ordering::Less);
    let end =
        start + index[start..].partition_point(|&at| compare(at) != std::cmp::Ordering::Greater);
    count_lookup_steps(end - start);
    &index[start..end]
}

impl BindingRowIndex {
    /// None when `cancellation` fires between passes; each pass is linear or
    /// a sort over one table of the blob.
    fn new(rows: &PythonBindingRows, cancellation: &CancellationToken) -> Option<Self> {
        let positions = |len: usize| (0..len).map(position).collect::<Vec<_>>();
        let pass = || (!cancellation.is_cancelled()).then_some(());
        let mut slots_by_scope_name = positions(rows.slots.len());
        slots_by_scope_name.sort_by(|&left, &right| {
            let (left_row, right_row) = (&rows.slots[left as usize], &rows.slots[right as usize]);
            (left_row.scope, left_row.name.as_str(), left).cmp(&(
                right_row.scope,
                right_row.name.as_str(),
                right,
            ))
        });
        pass()?;
        let mut events_by_slot = positions(rows.events.len());
        events_by_slot.sort_by_key(|&at| (rows.events[at as usize].slot, at));
        pass()?;
        let mut events_by_id = positions(rows.events.len());
        events_by_id.sort_by_key(|&at| rows.events[at as usize].event);
        pass()?;
        let mut imports_by_event = (0..rows.imports.len())
            .filter(|&at| rows.imports[at].binding_event.is_some())
            .map(position)
            .collect::<Vec<_>>();
        imports_by_event.sort_by_key(|&at| (rows.imports[at as usize].binding_event, at));
        pass()?;
        let import_form = |site: u32| {
            by_key(&rows.imports, site, |import| import.import_site.get()).map(|import| import.form)
        };
        let mut star_import_positions_by_scope = (0..rows.import_positions.len())
            .filter(|&at| {
                import_form(rows.import_positions[at].0) == Some(PythonNativeImportForm::Star)
            })
            .map(position)
            .collect::<Vec<_>>();
        star_import_positions_by_scope
            .sort_by_key(|&at| (rows.import_positions[at as usize].1, at));
        pass()?;
        let mut scopes_missing_import_metadata = rows
            .import_positions
            .iter()
            .filter(|(site, _, _)| import_form(*site).is_none())
            .map(|(_, scope, _)| *scope)
            .collect::<Vec<_>>();
        scopes_missing_import_metadata.sort_unstable();
        scopes_missing_import_metadata.dedup();
        pass()?;
        let mut loop_regions_by_scope = positions(rows.loop_regions.len());
        loop_regions_by_scope.sort_by_key(|&at| (rows.loop_regions[at as usize].0, at));
        pass()?;
        // A directive without a retained observation names no scope.
        let mut directives_by_scope_name = (0..rows.directives.len())
            .filter_map(|at| {
                by_key(
                    &rows.observations,
                    rows.directives[at].fact.reference.get(),
                    |row| row.reference.get(),
                )
                .map(|observation| (observation.execution_scope.get(), position(at)))
            })
            .collect::<Vec<_>>();
        directives_by_scope_name.sort_by(|&(left_scope, left), &(right_scope, right)| {
            (
                left_scope,
                rows.directives[left as usize].name.as_str(),
                left,
            )
                .cmp(&(
                    right_scope,
                    rows.directives[right as usize].name.as_str(),
                    right,
                ))
        });
        let star_imports = (0..rows.imports.len())
            .filter(|&at| rows.imports[at].form == PythonNativeImportForm::Star)
            .map(position)
            .collect();
        let root_scope = rows
            .scopes
            .iter()
            .position(|scope| scope.parent.is_none())
            .map(position);
        let latest_commit_byte = rows.events.iter().map(|event| event.commit_byte).max();
        pass()?;
        Some(Self {
            slots_by_scope_name,
            events_by_slot,
            events_by_id,
            imports_by_event,
            directives_by_scope_name,
            loop_regions_by_scope,
            star_import_positions_by_scope,
            scopes_missing_import_metadata,
            star_imports,
            root_scope,
            latest_commit_byte,
        })
    }

    fn retained(&self, heap: &mut super::cache_budget::RetainedHeap) {
        heap.vec(&self.slots_by_scope_name);
        heap.vec(&self.events_by_slot);
        heap.vec(&self.events_by_id);
        heap.vec(&self.imports_by_event);
        heap.vec(&self.directives_by_scope_name);
        heap.vec(&self.loop_regions_by_scope);
        heap.vec(&self.star_import_positions_by_scope);
        heap.vec(&self.scopes_missing_import_metadata);
        heap.vec(&self.star_imports);
    }
}

impl super::cache_budget::RetainedBytes for PythonBindingRows {
    fn retained_bytes(&self) -> usize {
        let mut heap = super::cache_budget::RetainedHeap::allocated();
        heap.add(std::mem::size_of::<Self>());
        heap.vec(&self.scopes);
        heap.vec(&self.slots);
        heap.vec(&self.events);
        heap.vec(&self.observations);
        heap.vec(&self.directives);
        heap.vec(&self.guards);
        heap.vec(&self.site_guards);
        heap.vec(&self.predicates);
        heap.vec(&self.imports);
        heap.vec(&self.import_positions);
        heap.vec(&self.loop_regions);
        heap.vec(&self.module_statements);
        heap.vec(&self.literal_spans);
        heap.vec(&self.module_open_route_sites);
        if let Some(content) = &self.content {
            heap.add(heap.allocation_bytes(content.producer_epoch.capacity()));
        }
        self.index.retained(&mut heap);
        for slot in &self.slots {
            heap.add(heap.allocation_bytes(slot.name.capacity()));
        }
        for directive in &self.directives {
            heap.add(heap.allocation_bytes(directive.name.capacity()));
        }
        heap.total()
    }
}

const EVENT_KINDS: [ResolutionBindingEventKind; 12] = [
    ResolutionBindingEventKind::Parameter,
    ResolutionBindingEventKind::Assign,
    ResolutionBindingEventKind::Augment,
    ResolutionBindingEventKind::Delete,
    ResolutionBindingEventKind::Annotation,
    ResolutionBindingEventKind::Import,
    ResolutionBindingEventKind::Function,
    ResolutionBindingEventKind::Class,
    ResolutionBindingEventKind::Iteration,
    ResolutionBindingEventKind::With,
    ResolutionBindingEventKind::Exception,
    ResolutionBindingEventKind::Pattern,
];
const GUARD_KINDS: [PythonNativeGuardKind; 10] = [
    PythonNativeGuardKind::IfTrue,
    PythonNativeGuardKind::IfFalse,
    PythonNativeGuardKind::TryBody,
    PythonNativeGuardKind::ExceptArm,
    PythonNativeGuardKind::TryElse,
    PythonNativeGuardKind::Finally,
    PythonNativeGuardKind::LoopBody,
    PythonNativeGuardKind::LoopElse,
    PythonNativeGuardKind::MatchArm,
    PythonNativeGuardKind::UnknownControl,
];
const PREDICATE_KINDS: [PythonNativePredicateKind; 5] = [
    PythonNativePredicateKind::Name,
    PythonNativePredicateKind::Attribute,
    PythonNativePredicateKind::True,
    PythonNativePredicateKind::False,
    PythonNativePredicateKind::Unknown,
];
const IMPORT_FORMS: [PythonNativeImportForm; 3] = [
    PythonNativeImportForm::Module,
    PythonNativeImportForm::From,
    PythonNativeImportForm::Star,
];

const CURATED_SURFACES: [PythonNativeCuratedSurface; 3] = [
    PythonNativeCuratedSurface::Absent,
    PythonNativeCuratedSurface::Listed,
    PythonNativeCuratedSurface::Unreadable,
];
const WILDCARD_POLICIES: [PythonNativeWildcardPolicy; 3] = [
    PythonNativeWildcardPolicy::PublicNames,
    PythonNativeWildcardPolicy::Curated,
    PythonNativeWildcardPolicy::Unknown,
];
const EXPORT_OPERATION_KINDS: [PythonNativeExportOperationKind; 8] = [
    PythonNativeExportOperationKind::ReplaceList,
    PythonNativeExportOperationKind::ReplaceTuple,
    PythonNativeExportOperationKind::AugmentList,
    PythonNativeExportOperationKind::AugmentTuple,
    PythonNativeExportOperationKind::Extend,
    PythonNativeExportOperationKind::Append,
    PythonNativeExportOperationKind::Delete,
    PythonNativeExportOperationKind::Unknown,
];

fn code<T: PartialEq>(variants: &[T], value: &T) -> i64 {
    variants
        .iter()
        .position(|candidate| candidate == value)
        .expect("known source variant") as i64
}
fn variant<T: Copy>(variants: &[T], value: i64) -> rusqlite::Result<T> {
    usize::try_from(value)
        .ok()
        .and_then(|index| variants.get(index))
        .copied()
        .ok_or_else(|| rusqlite::Error::IntegralValueOutOfRange(0, value))
}

fn insert(tx: &Transaction<'_>, sql: &str, values: impl rusqlite::Params) -> Result<()> {
    tx.prepare_cached(sql)?.execute(values)?;
    Ok(())
}

#[doc(hidden)]
pub fn retire(tx: &Transaction<'_>, blob: i64) -> Result<()> {
    // Native member/guard rows refer to resolution coordinates without
    // cascades. Retire their owner before clearing the referenced graph.
    // Observations/directives link to scopes/slots without cascades. Retire
    // those edges before scopes cascade slots and events in this blob.
    for sql in [
        "DELETE FROM python_binding_source WHERE blob_id=?1",
        "DELETE FROM python_import_module_operands WHERE blob_id=?1",
        "DELETE FROM python_package_path_extensions WHERE blob_id=?1",
        "DELETE FROM resolution_binding_observations WHERE blob_id=?1",
        "DELETE FROM resolution_binding_directives WHERE blob_id=?1",
        "DELETE FROM resolution_binding_scopes WHERE blob_id=?1",
    ] {
        tx.prepare_cached(sql)?.execute([blob])?;
    }
    Ok(())
}

#[doc(hidden)]
pub fn publish(
    tx: &Transaction<'_>,
    blob: i64,
    facts: &FileResolutionFacts,
    cancellation: &CancellationToken,
) -> Result<()> {
    if facts.scopes.is_empty() {
        return Ok(());
    }
    assert_eq!(
        facts.binding_events.len(),
        facts.binding_event_timings.len()
    );
    assert_eq!(
        facts.python_export_surfaces.len(),
        1,
        "one Python module surface"
    );
    let surface = facts.python_export_surfaces[0];
    assert_eq!(surface.module_scope.get(), 0);
    assert!(
        facts
            .scopes
            .iter()
            .any(|scope| scope.id == surface.module_scope)
    );
    let identifiers = facts
        .identifiers
        .iter()
        .map(|identifier| (identifier.site, identifier))
        .collect::<crate::hash::HashMap<_, _>>();
    insert(
        tx,
        "INSERT INTO python_binding_source(blob_id,format,export_curated,export_wildcard) VALUES(?1,?2,?3,?4)",
        params![
            blob,
            NATIVE_SOURCE_FORMAT,
            code(&CURATED_SURFACES, &surface.curated),
            code(&WILDCARD_POLICIES, &surface.wildcard_policy)
        ],
    )?;
    let scopes = facts
        .scopes
        .iter()
        .map(|scope| {
            let parent = facts
                .scope_continuations
                .iter()
                .find(|row| row.scope == scope.id)
                .map_or(scope.parent, |row| row.parent);
            (blob, scope.id.get(), parent.map(|scope| scope.get()))
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_binding_scopes VALUES",
        "(?,?,?)",
        &scopes,
        cancellation,
    )? {
        return Err(StoreError::cancelled("Python source publication cancelled"));
    }
    let slots = facts
        .binding_slots
        .iter()
        .map(|slot| {
            let site = facts.sites[slot.declaration.index()];
            let identifier = identifiers[&slot.declaration];
            (
                blob,
                slot.declaration.get(),
                site.scope.get(),
                facts.names[identifier.name.index()].spelling.as_str(),
                slot.lookup == ResolutionBindingLookup::WholeScope,
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_binding_slots VALUES",
        "(?,?,?,?,?)",
        &slots,
        cancellation,
    )? {
        return Err(StoreError::cancelled("Python source publication cancelled"));
    }
    let events = facts
        .binding_events
        .iter()
        .zip(&facts.binding_event_timings)
        .map(|(event, timing)| {
            assert_eq!(event.ordinal, timing.event);
            (
                blob,
                event.ordinal,
                event.slot.get(),
                event.target.get(),
                code(&EVENT_KINDS, &event.kind),
                event.authored_declaration.map(|site| site.get()),
                event.value.map(|slot| slot.get()),
                timing.execution_scope.get(),
                timing.entry_byte as i64,
                timing.commit_byte as i64,
                timing.commit_phase,
                event.source_reference.map(|site| site.get()),
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_binding_events VALUES",
        "(?,?,?,?,?,?,?,?,?,?,?,?)",
        &events,
        cancellation,
    )? {
        return Err(StoreError::cancelled("temporal publication cancelled"));
    }
    let observations = facts
        .binding_observations
        .iter()
        .map(|observation| {
            (
                blob,
                observation.reference.get(),
                observation.execution_scope.get(),
                observation.point_byte as i64,
                observation.kind == ResolutionBindingObservationKind::Deferred,
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_binding_observations VALUES",
        "(?,?,?,?,?)",
        &observations,
        cancellation,
    )? {
        return Err(StoreError::cancelled("temporal publication cancelled"));
    }
    let directives = facts
        .binding_directives
        .iter()
        .map(|directive| {
            let identifier = identifiers[&directive.reference];
            (
                blob,
                directive.reference.get(),
                i64::from(directive.kind == ResolutionBindingDirectiveKind::Nonlocal),
                facts.names[identifier.name.index()].spelling.as_str(),
                directive.target.map(|site| site.get()),
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_binding_directives VALUES",
        "(?,?,?,?,?)",
        &directives,
        cancellation,
    )? {
        return Err(StoreError::cancelled("Python source publication cancelled"));
    }
    let batch = facts
        .python_guards
        .iter()
        .map(|guard| {
            (
                blob,
                guard.id,
                guard.parent,
                guard.site.get(),
                guard.execution_scope.get(),
                code(&GUARD_KINDS, &guard.kind),
                guard.arm_ordinal,
                guard.predicate.map(|site| site.get()),
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_binding_guards VALUES",
        "(?,?,?,?,?,?,?,?)",
        &batch,
        cancellation,
    )? {
        return Err(StoreError::cancelled("Python source publication cancelled"));
    }
    let batch = facts
        .python_site_guards
        .iter()
        .map(|guard| (blob, guard.site.get(), guard.guard))
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_binding_site_guards VALUES",
        "(?,?,?)",
        &batch,
        cancellation,
    )? {
        return Err(StoreError::cancelled("Python source publication cancelled"));
    }
    let batch = facts
        .python_predicates
        .iter()
        .map(|predicate| {
            (
                blob,
                predicate.predicate.get(),
                code(&PREDICATE_KINDS, &predicate.kind),
                predicate.operand.map(|site| site.get()),
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_binding_predicates VALUES",
        "(?,?,?,?)",
        &batch,
        cancellation,
    )? {
        return Err(StoreError::cancelled("Python source publication cancelled"));
    }
    let mut imports = Vec::new();
    for import in &facts.python_imports {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Python source publication cancelled"));
        }
        let routes = facts
            .import_routes
            .iter()
            .filter(|route| route.site == import.import_site)
            .collect::<Vec<_>>();
        assert_eq!(routes.len(), 1, "one Python import route");
        let mut segments = facts
            .import_route_segments
            .iter()
            .filter(|segment| segment.import_site == import.import_site)
            .collect::<Vec<_>>();
        segments.sort_by_key(|segment| segment.ordinal);
        let route = segments
            .iter()
            .enumerate()
            .map(|(ordinal, segment)| {
                assert_eq!(segment.ordinal as usize, ordinal);
                facts.names[segment.name.index()].spelling.as_str()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            route.len(),
            import.module_segment_count as usize
                + usize::from(import.form == PythonNativeImportForm::From)
        );
        if import.form != PythonNativeImportForm::Star {
            let event = facts
                .binding_events
                .iter()
                .find(|event| Some(event.ordinal) == import.binding_event)
                .expect("named import binding event");
            assert_eq!(
                identifiers[&event.slot].name,
                routes[0].bound_name.expect("named import local name")
            );
        }
        imports.push((
            blob,
            import.import_site.get(),
            code(&IMPORT_FORMS, &import.form),
            import.relative_level,
            import.module_segment_count,
            import.binding_event,
            serde_json::to_string(&route).expect("string array serializes"),
        ));
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_binding_imports(blob_id,import_site,form,relative_level,module_segments,binding_event,route) VALUES",
        "(?,?,?,?,?,?,jsonb(?))",
        &imports,
        cancellation,
    )? {
        return Err(StoreError::cancelled("Python source publication cancelled"));
    }
    let mut member_count = 0;
    let mut extensions = Vec::new();
    for (ordinal, extension) in facts.python_package_path_extensions.iter().enumerate() {
        if cancellation.is_cancelled() {
            return Err(super::StoreError::cancelled(
                "Python package extension publication cancelled",
            ));
        }
        assert_eq!(extension.ordinal as usize, ordinal);
        extensions.push((blob, ordinal as i64, extension.directory.as_str()));
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_package_path_extensions(blob_id,ordinal,directory) VALUES",
        "(?,?,?)",
        &extensions,
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "Python package extension publication cancelled",
        ));
    }
    let mut export_operations = Vec::new();
    for (ordinal, operation) in facts.python_export_operations.iter().enumerate() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Python source publication cancelled"));
        }
        assert_eq!(operation.ordinal as usize, ordinal);
        assert_eq!(operation.module_scope.get(), 0);
        let mut members = facts
            .python_export_members
            .iter()
            .filter(|member| member.operation_ordinal == operation.ordinal)
            .collect::<Vec<_>>();
        members.sort_by_key(|member| member.ordinal);
        member_count += members.len();
        // Unreadable literal lists can omit dynamic elements, leaving gaps in
        // member ordinals. Preserve their order, not invented dense positions.
        assert!(
            members
                .windows(2)
                .all(|pair| pair[0].ordinal < pair[1].ordinal)
        );
        let names = members
            .iter()
            .map(|member| facts.names[member.name.index()].spelling.as_str())
            .collect::<Vec<_>>();
        export_operations.push((
            blob,
            operation.ordinal,
            code(&EXPORT_OPERATION_KINDS, &operation.kind),
            operation.readable,
            serde_json::to_string(&names).expect("string array serializes"),
        ));
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_binding_export_operations(blob_id,ordinal,kind,readable,members) VALUES",
        "(?,?,?,?,jsonb(?))",
        &export_operations,
        cancellation,
    )? {
        return Err(StoreError::cancelled("Python source publication cancelled"));
    }
    assert_eq!(
        member_count,
        facts.python_export_members.len(),
        "export members have an operation"
    );
    Ok(())
}

/// Whether a blob holds anything that can rebind a module name a class base
/// reads: an unsupported module-scope route, a module slot written outside
/// module execution, or a closure-cell write. The join orders are pinned
/// because a store without statistics otherwise walks every binding event and
/// every reference site of the blob (#23259).
pub(crate) const MODULE_REBINDING_CANDIDATE_SQL: &str = "SELECT EXISTS(SELECT 1 FROM resolution_gaps gap CROSS JOIN resolution_gap_reasons reason
                       ON reason.blob_id=gap.blob_id AND reason.reason=gap.reason
                       CROSS JOIN resolution_node_catalog scope ON scope.blob_id=gap.blob_id AND scope.local_key=gap.subject
                       WHERE gap.blob_id=?1 AND gap.covers=5 AND gap.lookup=0 AND reason.origin=?2 AND scope.source_scope=0)
                     OR EXISTS(SELECT 1 FROM resolution_binding_slots slot CROSS JOIN resolution_binding_events event
                       ON event.blob_id=slot.blob_id AND event.slot=slot.slot
                       WHERE slot.blob_id=?1 AND slot.scope=0 AND event.execution_scope<>0)
                     OR EXISTS(SELECT 1 FROM resolution_identities name
                       CROSS JOIN resolution_reference_lookup_identities lookup ON lookup.identity_id=name.id AND lookup.blob_id=?1
                       CROSS JOIN resolution_semantic_sites target ON target.blob_id=lookup.blob_id AND target.semantic_key=lookup.semantic_key AND target.semantic_role='reference'
                       CROSS JOIN python_member_sites writes ON writes.blob_id=target.blob_id AND writes.site=target.source_site AND writes.write_receiver IS NOT NULL
                       WHERE name.spelling='cell_contents')";

/// The first route the extraction does not support that can leave a lexical
/// name of the blob open.
pub(crate) const BUILTIN_NAMESPACE_GAP_SQL: &str =
    "SELECT gap.reason FROM resolution_gaps gap CROSS JOIN resolution_gap_reasons reason
     ON reason.blob_id=gap.blob_id AND reason.reason=gap.reason
     WHERE gap.blob_id=?1 AND gap.covers IN (2,5) AND gap.lookup=0 AND reason.origin=?2
     ORDER BY gap.covers,gap.subject,gap.lookup,gap.gap LIMIT 1";

/// See [`MODULE_REBINDING_CANDIDATE_SQL`].
pub(super) fn module_names_may_rebind(conn: &Connection, blob: i64) -> Result<bool> {
    Ok(conn
        .prepare_cached(MODULE_REBINDING_CANDIDATE_SQL)?
        .query_row(params![blob, unsupported_route_origin()], |row| row.get(0))?)
}

/// The stored origin code of a route the Python extraction does not support.
pub(super) fn unsupported_route_origin() -> i64 {
    super::resolution_prepare::resolution_rows::gap_origin_code(
        crate::analyzer::resolution::LoweringGapOrigin::Extracted(
            ResolutionGapKind::UnsupportedRoute,
        ),
    )
}

/// A module operand is addressed by its exact per-blob positioned reference.
pub(crate) const IMPORT_MODULE_OPERAND_SQL: &str =
    "SELECT operand.import_site, operand.prefix_len, imports.module_segments
 FROM main.python_import_module_operands operand
 JOIN main.python_binding_imports imports
   ON imports.blob_id=operand.blob_id AND imports.import_site=operand.import_site
 WHERE operand.blob_id=?1 AND operand.reference_site=?2";

#[doc(hidden)]
pub fn publish_import_module_operands(
    tx: &Transaction<'_>,
    blob: i64,
    facts: &FileResolutionFacts,
    cancellation: &CancellationToken,
) -> Result<()> {
    let operands = facts
        .python_import_module_operands
        .iter()
        .map(|operand| {
            assert!(
                operand.prefix_len >= 1,
                "module operand prefixes are nonempty"
            );
            (
                blob,
                operand.reference_site.get(),
                operand.import_site.get(),
                operand.prefix_len,
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_import_module_operands(blob_id,reference_site,import_site,prefix_len) VALUES",
        "(?,?,?,?)",
        &operands,
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "Python module operand publication cancelled",
        ));
    }
    Ok(())
}

#[doc(hidden)]
pub fn publish_module_registry_writes(
    tx: &Transaction<'_>,
    blob: i64,
    facts: &FileResolutionFacts,
    cancellation: &CancellationToken,
) -> Result<()> {
    let writes = facts
        .python_module_registry_writes
        .iter()
        .map(|write| {
            (
                blob,
                write.registry_reference.get(),
                write.key_reference.get(),
                write.value_reference.map(ResolutionSiteId::get),
                write.top_level,
            )
        })
        .collect::<Vec<_>>();
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO python_module_registry_writes(blob_id,registry_reference,key_reference,value_reference,top_level) VALUES",
        "(?,?,?,?,?)",
        &writes,
        cancellation,
    )? {
        return Err(StoreError::cancelled(
            "Python module registry write publication cancelled",
        ));
    }
    Ok(())
}

/// One row in the selected revision's retained environment inputs.
/// The callback owns this row only; the store retains no workspace collection.
#[doc(hidden)]
#[derive(Debug)]
pub enum EnvironmentSourceRow {
    File {
        path: String,
        oid: String,
        blob: i64,
        curated: PythonNativeCuratedSurface,
        wildcard: PythonNativeWildcardPolicy,
    },
    ModuleSlot {
        path: String,
        slot: u32,
        name: String,
    },
    Import {
        path: String,
        site: u32,
        form: PythonNativeImportForm,
        relative_level: u32,
        module_segments: u32,
        local_name: String,
    },
    ImportSegment {
        path: String,
        site: u32,
        ordinal: u32,
        spelling: String,
    },
    ExportOperation {
        path: String,
        ordinal: u32,
        kind: PythonNativeExportOperationKind,
        readable: bool,
    },
    ExportMember {
        path: String,
        operation: u32,
        /// Dense array position, not the producer's sparse member ordinal.
        position: u32,
        name: String,
    },
}

pub(crate) const ENVIRONMENT_SOURCE_SQL: &str = r#"WITH selected AS MATERIALIZED (
 SELECT f.rel_path,f.blob_oid,b.id AS blob_id,
        CASE WHEN meta.is_complete=1
          AND EXISTS(SELECT 1 FROM source_fact_readiness ready
                     WHERE ready.blob_id=b.id AND ready.available=1)
          AND manifest.publication_state='complete' AND manifest.facts_version=?5
          AND manifest.structural_format_identity IS ?6
          AND b.generation=COALESCE((SELECT generation FROM analysis_epochs WHERE lang=b.lang),0)
          THEN s.format END AS format,
        s.export_curated,s.export_wildcard
 FROM workspace_file_versions f
 LEFT JOIN blobs b ON b.blob_oid=f.blob_oid AND b.lang=f.lang AND b.parse_variant=x''
                  AND b.generation=f.generation
 LEFT JOIN python_binding_source s ON s.blob_id=b.id
 LEFT JOIN blob_meta meta ON meta.blob_id=b.id AND meta.lang=b.lang
 LEFT JOIN source_fact_manifests manifest ON manifest.blob_id=b.id
 WHERE f.workspace_id=?1 AND f.lang='python' AND f.generation=?2
   AND f.input_kind='source' AND f.valid_from<=?3
   AND (f.valid_until IS NULL OR ?3<f.valid_until)
), inputs AS (
 SELECT 0 AS row_kind,rel_path,blob_oid,blob_id,format,
        export_curated AS a,export_wildcard AS b,NULL AS c,NULL AS d,
        NULL AS spelling FROM selected
 UNION ALL
 SELECT 1,s.rel_path,s.blob_oid,s.blob_id,s.format,
        slots.slot,NULL,NULL,NULL,slots.name
 FROM selected s CROSS JOIN resolution_binding_slots slots ON slots.blob_id=s.blob_id
 WHERE s.format=?4 AND slots.scope=0
 UNION ALL
 SELECT 2,s.rel_path,s.blob_oid,s.blob_id,s.format,
        i.import_site,i.form,i.relative_level,i.module_segments,
        CASE WHEN i.form=2 THEN '' ELSE slots.name END
 FROM selected s CROSS JOIN python_binding_imports i ON i.blob_id=s.blob_id
 LEFT JOIN resolution_binding_events e
   ON e.blob_id=i.blob_id AND e.event=i.binding_event
 LEFT JOIN resolution_binding_slots slots
   ON slots.blob_id=e.blob_id AND slots.slot=e.slot
 WHERE s.format=?4
 UNION ALL
 SELECT 3,s.rel_path,s.blob_oid,s.blob_id,s.format,
        i.import_site,CAST(j.key AS INTEGER),NULL,NULL,j.value
 FROM selected s CROSS JOIN python_binding_imports i ON i.blob_id=s.blob_id
 JOIN json_each(i.route) j
 WHERE s.format=?4
 UNION ALL
 SELECT 4,s.rel_path,s.blob_oid,s.blob_id,s.format,
        o.ordinal,o.kind,o.readable,NULL,NULL
 FROM selected s CROSS JOIN python_binding_export_operations o ON o.blob_id=s.blob_id
 WHERE s.format=?4
 UNION ALL
 SELECT 5,s.rel_path,s.blob_oid,s.blob_id,s.format,
        o.ordinal,CAST(j.key AS INTEGER),NULL,NULL,j.value
 FROM selected s CROSS JOIN python_binding_export_operations o ON o.blob_id=s.blob_id
 JOIN json_each(o.members) j
 WHERE s.format=?4
)
SELECT * FROM inputs ORDER BY rel_path,row_kind,a,b"#;

pub(crate) const ENVIRONMENT_SOURCE_CANCELLED: &str = "Python environment source read cancelled";

/// Stream a selected revision once. Missing publication is an error, never an
/// excluded file: omitting it could certify an incomplete environment.
pub(crate) fn read_environment_source_rows(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    cancellation: &CancellationToken,
    consume: impl FnMut(&Connection, EnvironmentSourceRow) -> Result<()>,
) -> Result<()> {
    let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
        brokk_bifrost_core::analyzer::model::Language::Python,
    );
    read_environment_source_rows_with_identity(conn, snapshot, cancellation, identity, consume)
}

fn read_environment_source_rows_with_identity(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    cancellation: &CancellationToken,
    identity: brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity,
    mut consume: impl FnMut(&Connection, EnvironmentSourceRow) -> Result<()>,
) -> Result<()> {
    assert_eq!(snapshot.lang, "python");
    let mut statement = conn.prepare_cached(ENVIRONMENT_SOURCE_SQL)?;
    let mut rows = statement.query(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.get(),
        snapshot.revision,
        NATIVE_SOURCE_FORMAT,
        identity.facts_version,
        identity.witness.as_ref().map(|witness| witness.as_slice())
    ])?;
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(ENVIRONMENT_SOURCE_CANCELLED));
        }
        let path: String = row.get(1)?;
        let value = match row.get::<_, u32>(0)? {
            0 => {
                let oid: String = row.get(2)?;
                let blob: Option<i64> = row.get(3)?;
                let format: Option<i64> = row.get(4)?;
                let Some(blob) = blob.filter(|_| format == Some(NATIVE_SOURCE_FORMAT)) else {
                    return Err(StoreError::missing_required_source_facts(format!(
                        "python_retained_input_unavailable: path={path:?} oid={oid:?} blob={blob:?} format={format:?}"
                    )));
                };
                EnvironmentSourceRow::File {
                    path,
                    oid,
                    blob,
                    curated: variant(&CURATED_SURFACES, row.get(5)?)?,
                    wildcard: variant(&WILDCARD_POLICIES, row.get(6)?)?,
                }
            }
            1 => EnvironmentSourceRow::ModuleSlot {
                path,
                slot: row.get(5)?,
                name: row.get(9)?,
            },
            2 => EnvironmentSourceRow::Import {
                path,
                site: row.get(5)?,
                form: variant(&IMPORT_FORMS, row.get(6)?)?,
                relative_level: row.get(7)?,
                module_segments: row.get(8)?,
                local_name: row.get(9)?,
            },
            3 => EnvironmentSourceRow::ImportSegment {
                path,
                site: row.get(5)?,
                ordinal: row.get(6)?,
                spelling: row.get(9)?,
            },
            4 => EnvironmentSourceRow::ExportOperation {
                path,
                ordinal: row.get(5)?,
                kind: variant(&EXPORT_OPERATION_KINDS, row.get(6)?)?,
                readable: row.get(7)?,
            },
            5 => EnvironmentSourceRow::ExportMember {
                path,
                operation: row.get(5)?,
                position: row.get(6)?,
                name: row.get(9)?,
            },
            _ => unreachable!("environment source query row kind"),
        };
        consume(conn, value)?;
    }
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled(ENVIRONMENT_SOURCE_CANCELLED));
    }
    Ok(())
}

impl AnalyzerStore {
    /// Read retained environment inputs with one SQL statement for this revision.
    #[doc(hidden)]
    pub fn with_python_environment_source_rows(
        &self,
        snapshot: WorkspaceSnapshotId,
        cancellation: CancellationToken,
        consume: impl FnMut(&Connection, EnvironmentSourceRow) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        self.conn.execute(move |conn| {
            read_environment_source_rows(conn, &snapshot, &cancellation, consume)
        })
    }
}

/// The source site of `<reference>` when the declaration at `authored` is the
/// only writer of its name and is the unconditional, direct assignment
/// `name = <reference>`. One statement; no rows are loaded or retained.
pub(crate) fn assignment_alias_source_site(
    conn: &Connection,
    blob: i64,
    authored: u32,
) -> Result<Option<u32>> {
    let assign = EVENT_KINDS
        .iter()
        .position(|kind| *kind == ResolutionBindingEventKind::Assign)
        .expect("assignment is an event kind") as i64;
    Ok(conn
        .prepare_cached(
            "SELECT event.source_reference FROM resolution_binding_events event
             WHERE event.blob_id=?1 AND event.authored=?2 AND event.kind=?3
               AND event.source_reference IS NOT NULL
               AND NOT EXISTS(SELECT 1 FROM resolution_root_imports imported
                              JOIN resolution_binding_slots slot ON slot.blob_id=event.blob_id AND slot.slot=event.slot
                              WHERE imported.blob_id=event.blob_id AND imported.kind='glob'
                                AND imported.root_scope=slot.scope)
               AND NOT EXISTS(SELECT 1 FROM python_member_annotations annotation
                              WHERE annotation.blob_id=event.blob_id
                                AND annotation.owner IN (event.slot,event.target,event.authored))
               AND (SELECT COUNT(*) FROM resolution_binding_events writer
                     WHERE writer.blob_id=event.blob_id AND writer.slot=event.slot)=1
               AND NOT EXISTS(SELECT 1 FROM python_binding_site_guards guard
                               WHERE guard.blob_id=event.blob_id AND guard.site=event.target)",
        )?
        .query_row(rusqlite::params![blob, authored, assign], |row| {
            row.get::<_, u32>(0)
        })
        .optional()?)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static FULL_READS_ON_THREAD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many whole-blob binding-row reads ([`PythonBindingRows::read`]) this
/// thread has made. Thread-local so that tests running in parallel do not see
/// each other's reads.
#[cfg(any(test, feature = "test-support"))]
pub fn full_reads_on_this_thread_for_test() -> usize {
    FULL_READS_ON_THREAD.with(std::cell::Cell::get)
}

impl PythonBindingRows {
    /// Keyed lookups binary-search their rows. `read` loads each keyed table
    /// ORDER BY its primary key, so every keyed vector ascends strictly. This
    /// returns the first table and adjacent key pair that break that order.
    pub(crate) fn key_order_violation(&self) -> Option<(&'static str, u32, u32)> {
        fn descent<T>(
            table: &'static str,
            rows: &[T],
            key_of: impl Fn(&T) -> u32,
        ) -> Option<(&'static str, u32, u32)> {
            rows.windows(2)
                .map(|pair| (key_of(&pair[0]), key_of(&pair[1])))
                .find(|(left, right)| left >= right)
                .map(|(left, right)| (table, left, right))
        }
        descent("scopes", &self.scopes, |row| row.scope)
            .or_else(|| descent("slots", &self.slots, |row| row.slot))
            .or_else(|| {
                descent("observations", &self.observations, |row| {
                    row.reference.get()
                })
            })
            .or_else(|| {
                descent("directives", &self.directives, |row| {
                    row.fact.reference.get()
                })
            })
            .or_else(|| descent("guards", &self.guards, |row| row.id))
            .or_else(|| descent("site_guards", &self.site_guards, |row| row.site.get()))
            .or_else(|| descent("predicates", &self.predicates, |row| row.predicate.get()))
            .or_else(|| descent("imports", &self.imports, |row| row.import_site.get()))
            .or_else(|| descent("import_positions", &self.import_positions, |row| row.0))
    }

    pub(crate) fn scope(&self, scope: u32) -> Option<&BindingScope> {
        by_key(&self.scopes, scope, |row| row.scope)
    }

    /// The first source-root scope, as `scopes.iter().find(no parent)` reads it.
    pub(crate) fn root_scope(&self) -> Option<&BindingScope> {
        self.index.root_scope.map(|at| &self.scopes[at as usize])
    }

    pub(crate) fn slot(&self, slot: u32) -> Option<&BindingSlot> {
        by_key(&self.slots, slot, |row| row.slot)
    }

    /// Slots of `name` in `scope`, in row order.
    pub(crate) fn slots_named<'a>(
        &'a self,
        scope: u32,
        name: &str,
    ) -> impl Iterator<Item = &'a BindingSlot> + use<'a> {
        index_range(&self.index.slots_by_scope_name, |at| {
            let row = &self.slots[at as usize];
            (row.scope, row.name.as_str()).cmp(&(scope, name))
        })
        .iter()
        .map(|&at| &self.slots[at as usize])
    }

    pub(crate) fn slot_named(&self, scope: u32, name: &str) -> Option<&BindingSlot> {
        self.slots_named(scope, name).next()
    }

    /// Events of `slot`, in row order.
    pub(crate) fn slot_events(&self, slot: u32) -> impl Iterator<Item = &BindingEvent> + '_ {
        index_range(&self.index.events_by_slot, |at| {
            self.events[at as usize].slot.cmp(&slot)
        })
        .iter()
        .map(|&at| &self.events[at as usize])
    }

    pub(crate) fn event(&self, event: u32) -> Option<&BindingEvent> {
        index_range(&self.index.events_by_id, |at| {
            self.events[at as usize].event.cmp(&event)
        })
        .first()
        .map(|&at| &self.events[at as usize])
    }

    /// The latest commit point of any event in this blob.
    pub(crate) fn latest_commit_byte(&self) -> Option<usize> {
        self.index.latest_commit_byte
    }

    pub(crate) fn observation(&self, reference: u32) -> Option<&ResolutionBindingObservationFact> {
        by_key(&self.observations, reference, |row| row.reference.get())
    }

    /// The first directive, in row order, that names `name` and whose
    /// observation executes in `scope`.
    pub(crate) fn directive_in(&self, scope: u32, name: &str) -> Option<&BindingDirective> {
        let index = &self.index.directives_by_scope_name;
        let key = |&(directive_scope, at): &(u32, u32)| {
            count_lookup_steps(1);
            (directive_scope, self.directives[at as usize].name.as_str())
        };
        let start = index.partition_point(|entry| key(entry) < (scope, name));
        index
            .get(start)
            .filter(|entry| key(entry) == (scope, name))
            .map(|&(_, at)| &self.directives[at as usize])
    }

    /// The innermost guard of `site`.
    pub(crate) fn site_guard(&self, site: u32) -> Option<u32> {
        by_key(&self.site_guards, site, |row| row.site.get()).map(|row| row.guard)
    }

    pub(crate) fn predicate(&self, predicate: u32) -> Option<&PythonNativePredicateFact> {
        by_key(&self.predicates, predicate, |row| row.predicate.get())
    }

    pub(crate) fn import(&self, site: u32) -> Option<&PythonNativeImportFact> {
        by_key(&self.imports, site, |row| row.import_site.get())
    }

    /// Imports bound by `event`, in row order.
    pub(crate) fn event_imports(
        &self,
        event: u32,
    ) -> impl Iterator<Item = &PythonNativeImportFact> + '_ {
        index_range(&self.index.imports_by_event, |at| {
            self.imports[at as usize].binding_event.cmp(&Some(event))
        })
        .iter()
        .map(|&at| &self.imports[at as usize])
    }

    /// Star imports, in row order.
    pub(crate) fn star_imports(&self) -> impl Iterator<Item = &PythonNativeImportFact> + '_ {
        self.index
            .star_imports
            .iter()
            .map(|&at| &self.imports[at as usize])
    }

    /// `(import site, owning scope, position)` of star imports owned by
    /// `scope`, in row order.
    pub(crate) fn star_import_positions_in(
        &self,
        scope: u32,
    ) -> impl Iterator<Item = &(u32, u32, usize)> + '_ {
        index_range(&self.index.star_import_positions_by_scope, |at| {
            self.import_positions[at as usize].1.cmp(&scope)
        })
        .iter()
        .map(|&at| &self.import_positions[at as usize])
    }

    /// Whether `scope` owns a positioned import with no retained metadata.
    pub(crate) fn scope_misses_import_metadata(&self, scope: u32) -> bool {
        by_key(&self.index.scopes_missing_import_metadata, scope, |&row| {
            row
        })
        .is_some()
    }

    /// Loop spans that execute in `scope`, in row order.
    pub(crate) fn loop_regions_in(
        &self,
        scope: u32,
    ) -> impl Iterator<Item = &std::ops::Range<usize>> + '_ {
        index_range(&self.index.loop_regions_by_scope, |at| {
            self.loop_regions[at as usize].0.cmp(&scope)
        })
        .iter()
        .map(|&at| &self.loop_regions[at as usize].1)
    }

    /// The position row of `site`, if the import is positioned.
    pub(crate) fn import_position(&self, site: u32) -> Option<&(u32, u32, usize)> {
        by_key(&self.import_positions, site, |row| row.0)
    }

    pub(crate) fn is_literal_span(&self, start: usize, end: usize) -> bool {
        self.literal_spans.binary_search(&(start, end)).is_ok()
    }

    pub(crate) fn module_statement_start(&self, point: usize) -> Option<usize> {
        let index = self
            .module_statements
            .partition_point(|(start, _)| *start <= point);
        index.checked_sub(1).and_then(|index| {
            let (start, end) = self.module_statements[index];
            (point < end).then_some(start)
        })
    }

    pub(crate) fn executes_at_import_time(&self, scope: u32) -> bool {
        find_scope_in_chain(
            Some(ResolutionScopeId::new(scope)),
            |id| {
                self.scope(id.get())
                    .expect("retained scope")
                    .parent
                    .map(ResolutionScopeId::new)
            },
            |id| {
                self.scope(id.get())
                    .is_some_and(|row| row.parent.is_none() || !row.class_body)
            },
        )
        .is_some_and(|id| id.get() == 0)
    }
    pub(crate) fn load(
        conn: &Connection,
        cache: &super::cache_budget::StoreCacheBudget,
        blob: i64,
        known_oid: Option<git2::Oid>,
        cancellation: &CancellationToken,
    ) -> Result<Option<brokk_bifrost_core::retention_budget::BudgetedValue<Self>>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        with_admitted_python_source(conn, blob, || {
            Self::load_admitted(conn, cache, blob, known_oid, cancellation)
        })
    }

    fn load_admitted(
        conn: &Connection,
        cache: &super::cache_budget::StoreCacheBudget,
        blob: i64,
        known_oid: Option<git2::Oid>,
        cancellation: &CancellationToken,
    ) -> Result<Option<brokk_bifrost_core::retention_budget::BudgetedValue<Self>>> {
        // Row ids can be reused after deletion. The content and producer, not
        // the row id, determine the validity of these unit-local facts.
        let selected = conn
            .prepare_cached(PYTHON_BINDING_IDENTITY_SQL)?
            .query_row([blob], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, [u8; 32]>(3)?,
                ))
            })
            .optional()?;
        let Some((oid, format, producer_epoch, interior_digest)) = selected else {
            return Ok(None);
        };
        let oid = git2::Oid::from_str(&oid)?;
        if format != NATIVE_SOURCE_FORMAT || known_oid.is_some_and(|known| known != oid) {
            return Ok(None);
        }
        let key = super::cache_budget::PythonBindingRowsKey {
            blob_oid: *oid
                .as_bytes()
                .first_chunk::<20>()
                .expect("SHA-1 content identity"),
            format,
            producer_epoch,
            interior_digest,
        };
        if let Some(rows) = cache.python_binding_rows(&key) {
            return Ok((!cancellation.is_cancelled())
                .then_some(brokk_bifrost_core::retention_budget::BudgetedValue::Retained(rows)));
        }
        let Some(mut result) = Self::read(conn, blob, cancellation)? else {
            return Ok(None);
        };
        result.content = Some(key.clone());
        Ok(Some(cache.insert_python_binding_rows(key, result)))
    }

    /// A single blob's query-local binding inputs, without installing a cache.
    pub(crate) fn read(
        conn: &Connection,
        blob: i64,
        cancellation: &CancellationToken,
    ) -> Result<Option<Self>> {
        #[cfg(any(test, feature = "test-support"))]
        FULL_READS_ON_THREAD.with(|reads| reads.set(reads.get() + 1));
        let mut result = Self::default();
        macro_rules! read {
            ($sql:expr,$field:ident,$convert:expr) => {{
                let mut statement = conn.prepare_cached($sql)?;
                let rows = statement.query_map([blob], $convert)?;
                for row in rows {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    result.$field.push(row?);
                }
            }};
        }
        read!(
            "SELECT scopes.scope,scopes.parent_scope,coalesce(scopes.scope IN (
                SELECT nodes.source_scope FROM resolution_member_scope_properties properties
                JOIN resolution_node_catalog nodes ON nodes.blob_id=properties.blob_id
                    AND nodes.local_key=properties.scope_head_node_key
                WHERE properties.blob_id=?1 AND properties.scope_kind='type_body'),0)
             FROM resolution_binding_scopes scopes WHERE scopes.blob_id=?1 ORDER BY scopes.scope",
            scopes,
            |r| Ok(BindingScope {
                scope: r.get(0)?,
                parent: r.get(1)?,
                class_body: r.get(2)?
            })
        );
        read!(
            "SELECT slot,scope,name,whole_scope FROM resolution_binding_slots WHERE blob_id=?1 ORDER BY slot",
            slots,
            |r| Ok(BindingSlot {
                slot: r.get(0)?,
                scope: r.get(1)?,
                name: r.get(2)?,
                whole_scope: r.get(3)?
            })
        );
        read!(
            "SELECT event,slot,target,kind,authored,execution_scope,entry_byte,commit_byte,phase,source_reference FROM resolution_binding_events WHERE blob_id=?1 ORDER BY commit_byte DESC,phase DESC,event DESC",
            events,
            |r| Ok(BindingEvent {
                event: r.get(0)?,
                slot: r.get(1)?,
                target: r.get(2)?,
                kind: variant(&EVENT_KINDS, r.get(3)?)?,
                authored: r.get(4)?,
                execution_scope: r.get(5)?,
                entry_byte: r.get(6)?,
                commit_byte: r.get(7)?,
                phase: r.get(8)?,
                source_reference: r.get(9)?
            })
        );
        read!(
            "SELECT reference,execution_scope,point_byte,deferred FROM resolution_binding_observations WHERE blob_id=?1 ORDER BY reference",
            observations,
            |r| Ok(ResolutionBindingObservationFact {
                reference: ResolutionSiteId::new(r.get(0)?),
                execution_scope: ResolutionScopeId::new(r.get(1)?),
                point_byte: r.get(2)?,
                kind: if r.get::<_, bool>(3)? {
                    ResolutionBindingObservationKind::Deferred
                } else {
                    ResolutionBindingObservationKind::Immediate
                }
            })
        );
        {
            let mut statement = conn.prepare_cached("SELECT reference,kind,target,name FROM resolution_binding_directives WHERE blob_id=?1 ORDER BY reference")?;
            let mut rows = statement.query([blob])?;
            while let Some(r) = rows.next()? {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let kind = match r.get::<_, i64>(1)? {
                    0 => ResolutionBindingDirectiveKind::Global,
                    1 => ResolutionBindingDirectiveKind::Nonlocal,
                    value => {
                        return Err(StoreError::corrupt(format!(
                            "invalid Python binding directive kind {value}"
                        )));
                    }
                };
                result.directives.push(BindingDirective {
                    fact: ResolutionBindingDirectiveFact {
                        reference: ResolutionSiteId::new(r.get(0)?),
                        kind,
                        target: r.get::<_, Option<u32>>(2)?.map(ResolutionSiteId::new),
                    },
                    name: r.get(3)?,
                });
            }
        }
        read!(
            "SELECT guard,parent,site,execution_scope,kind,arm,predicate FROM python_binding_guards WHERE blob_id=?1 ORDER BY guard",
            guards,
            |r| Ok(PythonNativeGuardFact {
                id: r.get(0)?,
                parent: r.get(1)?,
                site: ResolutionSiteId::new(r.get(2)?),
                execution_scope: ResolutionScopeId::new(r.get(3)?),
                kind: variant(&GUARD_KINDS, r.get(4)?)?,
                arm_ordinal: r.get(5)?,
                predicate: r.get::<_, Option<u32>>(6)?.map(ResolutionSiteId::new)
            })
        );
        read!(
            "SELECT site,guard FROM python_binding_site_guards WHERE blob_id=?1 ORDER BY site",
            site_guards,
            |r| Ok(PythonNativeSiteGuardFact {
                site: ResolutionSiteId::new(r.get(0)?),
                guard: r.get(1)?
            })
        );
        read!(
            "SELECT predicate,kind,operand FROM python_binding_predicates WHERE blob_id=?1 ORDER BY predicate",
            predicates,
            |r| Ok(PythonNativePredicateFact {
                predicate: ResolutionSiteId::new(r.get(0)?),
                kind: variant(&PREDICATE_KINDS, r.get(1)?)?,
                operand: r.get::<_, Option<u32>>(2)?.map(ResolutionSiteId::new)
            })
        );
        read!(
            "SELECT import_site,form,relative_level,module_segments,binding_event FROM python_binding_imports WHERE blob_id=?1 ORDER BY import_site",
            imports,
            |r| Ok(PythonNativeImportFact {
                import_site: ResolutionSiteId::new(r.get(0)?),
                form: variant(&IMPORT_FORMS, r.get(1)?)?,
                relative_level: r.get(2)?,
                module_segment_count: r.get(3)?,
                binding_event: r.get(4)?
            })
        );
        read!(
            "SELECT import_site,root_scope,position FROM resolution_root_imports WHERE blob_id=?1 AND position IS NOT NULL ORDER BY import_site",
            import_positions,
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        );
        // The structured loop node spans include targets, iterable/condition
        // headers and bodies. Guard chains alone cover only the body/else arms.
        {
            use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
            let mut statement = conn.prepare_cached(
                "WITH owners AS MATERIALIZED (
                    SELECT nodes.source_scope,declaration.start_byte,declaration.end_byte
                    FROM resolution_member_scope_properties properties
                    JOIN resolution_node_catalog nodes ON nodes.blob_id=properties.blob_id
                        AND nodes.local_key=properties.scope_head_node_key
                    JOIN resolution_semantic_sites semantic ON semantic.blob_id=properties.blob_id
                        AND semantic.semantic_key=properties.definition_semantic_key
                        AND semantic.semantic_role='definition'
                    JOIN source_native_declaration_bridges bridge ON bridge.blob_id=semantic.blob_id
                        AND bridge.source_site=semantic.source_site
                    JOIN source_declarations declaration ON declaration.blob_id=bridge.blob_id
                        AND declaration.declaration_id=bridge.declaration_id
                    WHERE properties.blob_id=?1
                 )
                 SELECT coalesce((SELECT source_scope FROM owners
                     WHERE start_byte<=node.value->>3 AND end_byte>=node.value->>4
                     ORDER BY end_byte-start_byte LIMIT 1),root.scope),
                     node.value->>3,node.value->>4
                 FROM source_structural_facts facts
                 JOIN resolution_binding_scopes root ON root.blob_id=facts.blob_id
                     AND root.parent_scope IS NULL
                 CROSS JOIN jsonb_each(facts.nodes) node
                 WHERE facts.blob_id=?1 AND node.value->>0 IN (?2,?3)",
            )?;
            let loops = statement.query_map(
                params![
                    blob,
                    NormalizedKind::ForLoop as u8,
                    NormalizedKind::WhileLoop as u8
                ],
                |row| Ok((row.get(0)?, row.get(1)?..row.get(2)?)),
            )?;
            for region in loops {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                result.loop_regions.push(region?);
            }
        }
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        // Content-local structural inputs share the binding-row cache identity and budget.
        {
            use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
            let mut statement = conn.prepare_cached(
                "SELECT node.value->>0,node.value->>3,node.value->>4,node.value->>7
                 FROM source_structural_facts facts CROSS JOIN jsonb_each(facts.nodes) node
                 WHERE facts.blob_id=?1",
            )?;
            let nodes = statement.query_map([blob], |row| {
                Ok((
                    row.get::<_, u8>(0)?,
                    row.get::<_, usize>(1)?,
                    row.get::<_, usize>(2)?,
                    row.get::<_, Option<usize>>(3)?,
                ))
            })?;
            let mut kinds = Vec::new();
            for node in nodes {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let (kind, start, end, parent) = node?;
                if is_literal_kind(kind) {
                    result.literal_spans.push((start, end));
                }
                if parent.is_some_and(|parent| kinds[parent] == NormalizedKind::Module as u8) {
                    result.module_statements.push((start, end));
                }
                kinds.push(kind);
            }
            result.module_statements.sort_unstable();
            result.literal_spans.sort_unstable();
            result.literal_spans.dedup();
        }
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        result.builtin_type_unshadowed = !result.slots.iter().any(|slot| slot.name == "type")
            && !conn
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM resolution_gaps WHERE blob_id=?1 AND covers=5)",
                )?
                .query_row([blob], |row| row.get::<_, bool>(0))?;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        // Each of these reads the whole blob, so they belong to the retained
        // rows and not to each lookup that asks.
        result.module_names_may_rebind = module_names_may_rebind(conn, blob)?;
        result.builtin_namespace_gap = conn
            .prepare_cached(BUILTIN_NAMESPACE_GAP_SQL)?
            .query_row(params![blob, unsupported_route_origin()], |row| row.get(0))
            .optional()?;
        result.module_open_route_sites = conn
            .prepare_cached(
                "SELECT DISTINCT reason.site FROM resolution_gaps gap JOIN resolution_gap_reasons reason ON reason.blob_id=gap.blob_id AND reason.reason=gap.reason WHERE gap.blob_id=?1 AND gap.covers IN (2,5) AND gap.lookup=0 AND reason.origin=?2",
            )?
            .query_map(params![blob, unsupported_route_origin()], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        debug_assert_eq!(
            result.key_order_violation(),
            None,
            "Python binding rows of blob {blob} must load in primary-key order"
        );
        // Sorting the index takes time proportional to the blob; a request
        // cancelled meanwhile must not admit these rows to the shared cache.
        let Some(index) = BindingRowIndex::new(&result, cancellation) else {
            return Ok(None);
        };
        result.index = index;
        Ok(Some(result))
    }
}

pub(super) const PYTHON_BINDING_IDENTITY_SQL: &str = "SELECT blobs.blob_oid,source.format,interior.producer_epoch,interior.interior_digest
 FROM blobs JOIN python_binding_source source ON source.blob_id=blobs.id
 JOIN resolution_fragment_interiors interior ON interior.blob_id=blobs.id
 JOIN resolution_producer_epochs epoch ON epoch.lang='python' AND epoch.producer_epoch=interior.producer_epoch
 WHERE blobs.id=?1 AND blobs.lang='python' AND interior.lang='python' AND interior.publication_state='complete'";

/// Whether this blob's retained native resolution inputs have the current format and epoch.
pub fn source_is_current(conn: &Connection, blob: i64) -> Result<bool> {
    Ok(conn
        .prepare_cached(PYTHON_BINDING_IDENTITY_SQL)?
        .query_row([blob], |row| row.get::<_, i64>(1))
        .optional()?
        == Some(NATIVE_SOURCE_FORMAT))
}

#[cfg(any(test, feature = "test-support"))]
impl AnalyzerStore {
    #[doc(hidden)]
    pub fn python_binding_source_is_current(&self, blob: i64) -> Result<bool> {
        self.conn.execute(move |conn| source_is_current(conn, blob))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl super::python_unit_summaries::PythonEnvironmentPublication {
    /// Inspect the dormant retained source contract after a real publication.
    /// SQL chooses the selected file versions; no workspace index survives this call.
    pub fn render_binding_inputs(&self, revision: i64) -> Result<String> {
        use std::fmt::Write;
        let mut snapshot = self.snapshot.clone();
        snapshot.revision = revision;
        // Selection and translation share the connection lock for the whole read.
        let connection = self
            .store
            .conn
            .lock()
            .expect("local publication connection");
        self.store.select_writer_workspace_snapshots(
            &connection,
            &crate::hash::HashMap::from_iter([("python".to_owned(), snapshot.clone())]),
        )?;
        let profile = self.profile.clone();
        let cache = self.store.cache_budget.clone();
        {
            let conn = &*connection;
            let summary = crate::analyzer::store::python_unit_summaries::selected_binding_summary(
                conn, &snapshot, &profile,
            )?
            .expect("reconciled selected Python environment");
            let mut statement = conn.prepare_cached(
                "SELECT member.rel_path,selected.blob_id
                 FROM resolution_unit_summary_members AS member
                 JOIN temp.selected_unit_member_blobs AS selected
                   ON selected.summary_id=member.summary_id
                  AND selected.member_ordinal=member.member_ordinal
                 WHERE member.summary_id=?1 ORDER BY member.rel_path",
            )?;
            let selected = statement
                .query_map([summary], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut output = String::new();
            for (path, blob) in selected {
                let rows = crate::analyzer::store::python_binding_rows::PythonBindingRows::load(
                    conn,
                    &cache,
                    blob,
                    None,
                    &CancellationToken::default(),
                )?
                .expect("native temporal source format");
                writeln!(output, "{path}").expect("string output");
                for row in &rows.scopes {
                    writeln!(output, "scope {} parent={:?}", row.scope, row.parent).unwrap();
                }
                for row in &rows.slots {
                    writeln!(
                        output,
                        "slot {} scope={} name={} whole={}",
                        row.slot, row.scope, row.name, row.whole_scope
                    )
                    .unwrap();
                }
                for row in &rows.events {
                    writeln!(output,"event {} slot={} target={} kind={:?} authored={:?} execution={} entry={} commit={}:{}",row.event,row.slot,row.target,row.kind,row.authored,row.execution_scope,row.entry_byte,row.commit_byte,row.phase).unwrap();
                }
                for row in &rows.observations {
                    writeln!(
                        output,
                        "observe {} scope={} point={} {:?}",
                        row.reference.get(),
                        row.execution_scope.get(),
                        row.point_byte,
                        row.kind
                    )
                    .unwrap();
                }
                for row in &rows.directives {
                    writeln!(
                        output,
                        "directive {} {:?} target={:?}",
                        row.fact.reference.get(),
                        row.fact.kind,
                        row.fact.target
                    )
                    .unwrap();
                }
                for row in &rows.guards {
                    writeln!(
                        output,
                        "guard {} parent={:?} site={} scope={} {:?} arm={} predicate={:?}",
                        row.id,
                        row.parent,
                        row.site.get(),
                        row.execution_scope.get(),
                        row.kind,
                        row.arm_ordinal,
                        row.predicate
                    )
                    .unwrap();
                }
                for row in &rows.site_guards {
                    writeln!(output, "guarded {} guard={}", row.site.get(), row.guard).unwrap();
                }
                for row in &rows.predicates {
                    writeln!(
                        output,
                        "predicate {} {:?} operand={:?}",
                        row.predicate.get(),
                        row.kind,
                        row.operand
                    )
                    .unwrap();
                }
                for row in &rows.imports {
                    writeln!(
                        output,
                        "import {} {:?} level={} segments={} event={:?}",
                        row.import_site.get(),
                        row.form,
                        row.relative_level,
                        row.module_segment_count,
                        row.binding_event
                    )
                    .unwrap();
                }
                if let Some(slot) = rows.slots.iter().find(|slot| {
                    rows.scopes
                        .iter()
                        .any(|scope| scope.scope == slot.scope && scope.parent.is_none())
                }) {
                    use crate::analyzer::resolution::temporal_binding::SessionBudget;
                    use crate::analyzer::store::resolution_operation::python_lexical;
                    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
                    let cancellation = CancellationToken::default();
                    let boundary = crate::analyzer::resolution::with_bounded_resolution_session(
                        ReceiverAnalysisBudget::default(),
                        &cancellation,
                        |session| {
                            let mode = if matches!(
                                profile.observation,
                                super::python_unit_summaries::PythonSummaryObservation::Typing
                            ) {
                                python_lexical::PythonBindingProfile::Typing
                            } else {
                                python_lexical::PythonBindingProfile::Runtime
                            };
                            let mut state = python_lexical::module_selection(
                                &rows,
                                slot.scope,
                                &slot.name,
                                mode,
                                python_lexical::PythonBindingProofs::default(),
                            );
                            python_lexical::select_lexical(
                                &mut state,
                                &rows,
                                &mut SessionBudget {
                                    session,
                                    cancellation: &cancellation,
                                },
                                &cancellation,
                            )?;
                            Ok(format!("{:?}", state.selection))
                        },
                    )?;
                    writeln!(output, "module boundary {} {boundary:?}", slot.name).unwrap();
                }
            }
            Ok(output)
        }
    }

    /// Native lexical validation only. This entry does not enable a production
    /// consumer. Route/target publication is exercised by the M4-3b source entry.
    pub fn temporal_binding_trace(
        &self,
        revision: i64,
        path: &str,
        point: usize,
        name: &str,
    ) -> Result<String> {
        use crate::analyzer::resolution::temporal_binding::SessionBudget;
        use crate::analyzer::store::resolution_operation::python_lexical;
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
        let mut snapshot = self.snapshot.clone();
        snapshot.revision = revision;
        // Selection and translation share the connection lock for the whole read.
        let connection = self
            .store
            .conn
            .lock()
            .expect("local publication connection");
        self.store.select_writer_workspace_snapshots(
            &connection,
            &crate::hash::HashMap::from_iter([("python".to_owned(), snapshot.clone())]),
        )?;
        let profile = self.profile.clone();
        let path = path.to_owned();
        let name = name.to_owned();
        let typing = matches!(
            self.profile.observation,
            crate::analyzer::store::python_unit_summaries::PythonSummaryObservation::Typing
        );
        let cache = self.store.cache_budget.clone();
        {
            let conn = &*connection;
            let summary = crate::analyzer::store::python_unit_summaries::selected_binding_summary(
                conn, &snapshot, &profile,
            )?
            .expect("reconciled selected Python environment");
            let blob = conn
                .prepare_cached(
                    "SELECT selected.blob_id FROM resolution_unit_summary_members AS member
                 JOIN temp.selected_unit_member_blobs AS selected
                   ON selected.summary_id=member.summary_id
                  AND selected.member_ordinal=member.member_ordinal
                 WHERE member.summary_id=?1 AND member.rel_path=?2",
                )?
                .query_row(rusqlite::params![summary, path], |row| row.get(0))?;
            let cancellation = CancellationToken::default();
            let rows = crate::analyzer::store::python_binding_rows::PythonBindingRows::load(
                conn,
                &cache,
                blob,
                None,
                &cancellation,
            )?
            .expect("native temporal source format");
            let observation = rows
                .observations
                .iter()
                .find(|row| row.point_byte == point)
                .expect("exact retained reference position");
            crate::analyzer::resolution::with_bounded_resolution_session(
                ReceiverAnalysisBudget::default(),
                &cancellation,
                |session| {
                    let profile = if typing {
                        python_lexical::PythonBindingProfile::Typing
                    } else {
                        python_lexical::PythonBindingProfile::Runtime
                    };
                    let mut state = python_lexical::lexical_selection(
                        &rows,
                        observation.reference.get(),
                        &name,
                        profile,
                        python_lexical::PythonBindingProofs::default(),
                    )
                    .expect("lexical observation");
                    let mut budget = SessionBudget {
                        session,
                        cancellation: &cancellation,
                    };
                    python_lexical::select_lexical(&mut state, &rows, &mut budget, &cancellation)?;
                    let definitions = state
                        .selection
                        .selected
                        .iter()
                        .filter_map(|selected| {
                            rows.events
                                .iter()
                                .find(|event| event.event == selected.occurrence)
                        })
                        .map(|event| {
                            format!(
                                "{:?}@{}:{}",
                                event.kind, event.entry_byte, event.commit_byte
                            )
                        })
                        .collect::<Vec<_>>();
                    Ok(format!(
                        "definitions={definitions:?} rank={:?} {:?}",
                        python_lexical::TemporalRank(0),
                        state.selection
                    ))
                },
            )
            .map(|result| format!("{result:?}"))
        }
    }
}

/// Binding rows that the production parser and binding publication produce for
/// one module, read back through `read` from a fresh store. Only the binding
/// tables and the module's loop spans are written, so foreign keys to the
/// resolution bundle's site rows are off in this private store. Loop spans come
/// from the parsed `for`/`while` statements; with no owner rows, `read`
/// assigns every loop to the module scope.
#[cfg(test)]
fn published_test_rows(source: &str) -> PythonBindingRows {
    use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
    let directory = tempfile::tempdir().unwrap();
    let store = AnalyzerStore::open_persistent(&directory.path().join("rows.db")).unwrap();
    let project = brokk_bifrost_core::analyzer::project::TestProject::new(
        directory.path(),
        brokk_bifrost_core::analyzer::Language::Python,
    );
    let file = brokk_bifrost_core::analyzer::ProjectFile::new(directory.path(), "module.py");
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .unwrap();
    let tree = parser.parse(source, None).unwrap();
    let parsed =
        brokk_bifrost_python::declarations::parse_python_file(&project, &file, source, &tree);
    let mut nodes = vec![serde_json::json!([
        NormalizedKind::Module as u8,
        null,
        null,
        0,
        source.len(),
        null,
        null,
        null,
        0
    ])];
    let mut cursor = tree.walk();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let kind = match node.kind() {
            "for_statement" => Some(NormalizedKind::ForLoop),
            "while_statement" => Some(NormalizedKind::WhileLoop),
            _ => None,
        };
        if let Some(kind) = kind {
            nodes.push(serde_json::json!([
                kind as u8,
                null,
                null,
                node.start_byte(),
                node.end_byte(),
                null,
                null,
                0,
                0
            ]));
        }
        stack.extend(node.children(&mut cursor));
    }
    let structural = serde_json::Value::Array(nodes).to_string();
    store
        .conn
        .execute_fixture(move |conn| -> Result<PythonBindingRows> {
            conn.pragma_update(None, "foreign_keys", false)?;
            let cancellation = CancellationToken::default();
            let tx = conn.transaction()?;
            tx.prepare_cached("INSERT INTO blobs(blob_oid,lang) VALUES(?1,'python')")?
                .execute(["b".repeat(40)])?;
            let blob = tx.last_insert_rowid();
            publish(&tx, blob, &parsed.resolution_facts, &cancellation)?;
            // Import positions come from the resolution bundle, which this
            // store does not hold. Position every published import in the
            // module scope, plus one site with no import metadata.
            tx.prepare_cached(
                "INSERT INTO resolution_root_imports(blob_id,import_site,root_scope,anchor,position,kind)
                 SELECT ?1,import_site,root.scope,'lexical',import_site,'named'
                 FROM python_binding_imports
                 JOIN resolution_binding_scopes root ON root.blob_id=?1 AND root.parent_scope IS NULL
                 WHERE python_binding_imports.blob_id=?1
                 UNION ALL
                 SELECT ?1,(SELECT max(import_site)+1 FROM python_binding_imports WHERE blob_id=?1),
                     root.scope,'lexical',0,'named'
                 FROM resolution_binding_scopes root WHERE root.blob_id=?1 AND root.parent_scope IS NULL",
            )?
            .execute([blob])?;
            tx.prepare_cached(
                "INSERT INTO source_structural_facts(blob_id,nodes,roles,occurrence_roles,role_coverage)
                 VALUES(?1,jsonb(?2),jsonb('[]'),jsonb('[]'),jsonb('[]'))",
            )?
            .execute(params![blob, structural])?;
            tx.commit()?;
            Ok(PythonBindingRows::read(conn, blob, &cancellation)?.expect("published rows"))
        })
        .unwrap()
}

#[cfg(test)]
mod lookup_tests {
    use super::*;

    /// Lookups binary-search rows on the assumption that `read` loads each
    /// keyed table in ascending key order. A changed ORDER BY would silently
    /// return wrong rows, so compare every lookup with a scan of real rows.
    #[test]
    fn binding_row_lookups_agree_with_their_rows() {
        let rows = published_test_rows(
            r#"
from os.path import *
import sys
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from collections import OrderedDict
counter = 0
class Box:
    size = 1
    def grow(self, step):
        global counter
        counter += step
        for item in range(step):
            if item:
                self.size = item
            else:
                del item
        return [value for value in range(self.size)]
def outer(flag):
    total = 0
    def inner():
        nonlocal total
        total += 1
        return total
    while flag:
        try:
            flag = inner()
        except ValueError as error:
            flag = error
    return sys, join, counter
"#,
        );
        assert_eq!(rows.key_order_violation(), None);
        for (label, empty) in [
            ("scopes", rows.scopes.is_empty()),
            ("slots", rows.slots.is_empty()),
            ("events", rows.events.is_empty()),
            ("observations", rows.observations.is_empty()),
            ("directives", rows.directives.is_empty()),
            ("guards", rows.guards.is_empty()),
            ("site guards", rows.site_guards.is_empty()),
            ("predicates", rows.predicates.is_empty()),
            ("imports", rows.imports.is_empty()),
            ("loop regions", rows.loop_regions.is_empty()),
            ("star imports", rows.star_imports().next().is_none()),
        ] {
            assert!(!empty, "the fixture must exercise {label}: {rows:#?}");
        }
        let root = rows.root_scope().unwrap().scope;
        assert!(rows.star_import_positions_in(root).next().is_some());
        assert!(rows.scope_misses_import_metadata(root));
        fn same_rows<'a, T: 'a>(
            lookup: impl Iterator<Item = &'a T>,
            scan: impl Iterator<Item = &'a T>,
        ) -> bool {
            lookup
                .map(std::ptr::from_ref)
                .eq(scan.map(std::ptr::from_ref))
        }
        for row in &rows.scopes {
            assert!(std::ptr::eq(rows.scope(row.scope).unwrap(), row));
        }
        assert!(same_rows(
            rows.root_scope().into_iter(),
            rows.scopes
                .iter()
                .find(|row| row.parent.is_none())
                .into_iter()
        ));
        for row in &rows.slots {
            assert!(std::ptr::eq(rows.slot(row.slot).unwrap(), row));
            assert!(same_rows(
                rows.slots_named(row.scope, &row.name),
                rows.slots
                    .iter()
                    .filter(|slot| slot.scope == row.scope && slot.name == row.name)
            ));
            assert!(same_rows(
                rows.slot_events(row.slot),
                rows.events.iter().filter(|event| event.slot == row.slot)
            ));
        }
        for row in &rows.events {
            assert!(std::ptr::eq(rows.event(row.event).unwrap(), row));
            assert!(same_rows(
                rows.event_imports(row.event),
                rows.imports
                    .iter()
                    .filter(|import| import.binding_event == Some(row.event))
            ));
        }
        assert_eq!(
            rows.latest_commit_byte(),
            rows.events.iter().map(|event| event.commit_byte).max()
        );
        for row in &rows.observations {
            assert!(std::ptr::eq(
                rows.observation(row.reference.get()).unwrap(),
                row
            ));
        }
        for row in &rows.directives {
            let scope = rows
                .observation(row.fact.reference.get())
                .unwrap()
                .execution_scope
                .get();
            assert!(same_rows(
                rows.directive_in(scope, &row.name).into_iter(),
                rows.directives
                    .iter()
                    .find(|directive| {
                        directive.name == row.name
                            && rows
                                .observation(directive.fact.reference.get())
                                .is_some_and(|observation| {
                                    observation.execution_scope.get() == scope
                                })
                    })
                    .into_iter()
            ));
        }
        for row in &rows.site_guards {
            assert_eq!(rows.site_guard(row.site.get()), Some(row.guard));
        }
        for row in &rows.predicates {
            assert!(std::ptr::eq(
                rows.predicate(row.predicate.get()).unwrap(),
                row
            ));
        }
        for row in &rows.imports {
            assert!(std::ptr::eq(
                rows.import(row.import_site.get()).unwrap(),
                row
            ));
        }
        assert!(same_rows(
            rows.star_imports(),
            rows.imports
                .iter()
                .filter(|import| import.form == PythonNativeImportForm::Star)
        ));
        for row in &rows.import_positions {
            assert!(std::ptr::eq(rows.import_position(row.0).unwrap(), row));
        }
        for (scope, _) in &rows.loop_regions {
            assert!(same_rows(
                rows.loop_regions_in(*scope),
                rows.loop_regions
                    .iter()
                    .filter(|(execution, _)| execution == scope)
                    .map(|(_, region)| region)
            ));
        }
        for row in &rows.import_positions {
            assert!(same_rows(
                rows.star_import_positions_in(row.1),
                rows.import_positions.iter().filter(|(site, owner, _)| {
                    *owner == row.1
                        && rows.imports.iter().any(|import| {
                            import.import_site.get() == *site
                                && import.form == PythonNativeImportForm::Star
                        })
                })
            ));
            assert_eq!(
                rows.scope_misses_import_metadata(row.1),
                rows.import_positions.iter().any(|(site, owner, _)| {
                    *owner == row.1
                        && !rows
                            .imports
                            .iter()
                            .any(|import| import.import_site.get() == *site)
                })
            );
        }
        // Absent keys find nothing.
        let missing = u32::MAX;
        assert!(rows.scope(missing).is_none() && rows.slot(missing).is_none());
        assert!(rows.event(missing).is_none() && rows.observation(missing).is_none());
        assert!(rows.site_guard(missing).is_none() && rows.import(missing).is_none());
        assert!(rows.slot_events(missing).next().is_none());
        assert!(rows.slots_named(missing, "counter").next().is_none());
    }
}

#[cfg(test)]
mod cache_tests {
    use super::super::cache_budget::{RetainedBytes, StoreCacheBudget};
    use super::*;

    #[test]
    fn invalid_directive_kind_is_corrupt() -> Result<()> {
        let directory = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&directory.path().join("rows.db"))?;
        store.conn.execute_fixture(|conn| -> Result<()> {
            conn.pragma_update(None, "foreign_keys", false)?;
            conn.execute("INSERT INTO resolution_binding_directives(blob_id,reference,kind,name,target) VALUES(42,7,2,'x',NULL)", [])?;
            let error = PythonBindingRows::read(conn, 42, &CancellationToken::default())
                .expect_err("production decoder must reject kind 2");
            assert_eq!(error.kind, brokk_bifrost_core::analyzer::store_error::StoreErrorKind::Corrupt);
            assert!(error.to_string().contains("invalid Python binding directive kind 2"), "{error}");
            Ok(())
        })?;
        Ok(())
    }

    fn complete_test_source(conn: &Connection, blob: i64, nodes: &str) -> Result<()> {
        let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            brokk_bifrost_core::analyzer::model::Language::Python,
        );
        conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) VALUES(?1,'python',0,'',0,0,0,0,0,0,0,0,1)", [blob])?;
        conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,?2,?3,100,0,0,0,0,0,0,1,0,'building')", params![blob, identity.facts_version, identity.witness.as_ref().map(|w| w.as_slice())])?;
        conn.execute("INSERT INTO source_structural_facts(blob_id,nodes,roles,occurrence_roles,role_coverage) VALUES(?1,jsonb(?2),jsonb('[]'),jsonb('[]'),jsonb('[]'))", params![blob, nodes])?;
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1",
            [blob],
        )?;
        conn.execute("INSERT OR IGNORE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','fixture')", [])?;
        conn.execute("INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(?1,'python','python','fixture',zeroblob(32),0,1,0,'complete')", [blob])?;
        Ok(())
    }

    #[test]
    fn direct_python_projection_refuses_a_different_full_witness() -> Result<()> {
        use brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("snapshot.db");
        let conn = Connection::open(&path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL")?;
        conn.execute_batch(
            "CREATE TABLE analysis_epochs(lang TEXT, generation INTEGER);
             CREATE TABLE blobs(id INTEGER, lang TEXT, parse_variant BLOB, generation INTEGER, blob_oid TEXT);
             CREATE TABLE blob_meta(blob_id INTEGER, lang TEXT, is_complete INTEGER);
             CREATE TABLE source_fact_readiness(blob_id INTEGER, available INTEGER);
             CREATE TABLE source_fact_manifests(blob_id INTEGER, publication_state TEXT,
                facts_version INTEGER, structural_format_identity BLOB);
             CREATE TABLE source_structural_facts(blob_id INTEGER, nodes TEXT);
             CREATE TABLE python_member_sites(blob_id INTEGER, site INTEGER, start_byte INTEGER, end_byte INTEGER);
             CREATE TABLE workspace_file_versions(workspace_id TEXT,lang TEXT,generation INTEGER,
                input_kind TEXT,valid_from INTEGER,valid_until INTEGER,rel_path TEXT,blob_oid TEXT);
             CREATE TABLE python_binding_source(blob_id INTEGER,format INTEGER,export_curated INTEGER,export_wildcard INTEGER);
             CREATE TABLE resolution_binding_slots(blob_id INTEGER,slot INTEGER,scope INTEGER,name TEXT);
             CREATE TABLE python_binding_imports(blob_id INTEGER,import_site INTEGER,form INTEGER,
                relative_level INTEGER,module_segments INTEGER,binding_event INTEGER,route TEXT);
             CREATE TABLE resolution_binding_events(blob_id INTEGER,event INTEGER,slot INTEGER);
             CREATE TABLE python_binding_export_operations(blob_id INTEGER,ordinal INTEGER,kind INTEGER,readable INTEGER,members TEXT);
             INSERT INTO analysis_epochs VALUES('python',7);
             INSERT INTO blobs VALUES(42,'python',x'',7,'abc');
             INSERT INTO blob_meta VALUES(42,'python',1);
             INSERT INTO source_fact_readiness VALUES(42,1);
             INSERT INTO python_member_sites VALUES(42,9,3,8);
             INSERT INTO source_structural_facts VALUES(42,'invalid JSON');
             INSERT INTO workspace_file_versions VALUES('workspace','python',7,'source',1,NULL,'a.py','abc');
             INSERT INTO python_binding_source VALUES(42,8,0,0);",
        )?;
        let stored = StructuralFormatIdentity::new(61, Some([1; 32]));
        let other = StructuralFormatIdentity::new(61, Some([2; 32]));
        assert_eq!(stored.facts_version, other.facts_version);
        conn.execute(
            "INSERT INTO source_fact_manifests VALUES(42,'complete',?1,?2)",
            params![
                stored.facts_version,
                stored.witness.as_ref().unwrap().as_slice()
            ],
        )?;
        let read_literal = || -> Result<Option<String>> {
            Ok(conn
                .query_row(
                    super::super::python_member_rows::PATCH_TARGET_LITERAL_SQL,
                    params![42, 9],
                    |row| row.get(0),
                )
                .optional()?)
        };
        assert_eq!(
            with_python_source_identity(&conn, 42, other, read_literal)?,
            None
        );
        assert_eq!(
            super::super::python_member_rows::patch_target_literal(
                &conn,
                42,
                9,
                &CancellationToken::default()
            )?,
            None
        );
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("workspace".into()),
            lang: "python".into(),
            generation: super::super::GenerationId(7),
            revision: 1,
        };
        let error = read_environment_source_rows_with_identity(
            &conn,
            &snapshot,
            &CancellationToken::default(),
            other,
            |_, _| panic!("incompatible source rows must not be emitted"),
        )
        .unwrap_err();
        assert!(error.is_missing_required_source_facts());

        // An admitted, compatible tuple really is decoded; a stale generation
        // or incomplete manifest refuses it before the JSON query executes.
        conn.execute("UPDATE source_structural_facts SET nodes=?1", [
            r#"[[0,null,null,3,8,null,null,null,null,null,null,null,null,null,null,null,"pkg.name"]]"#,
        ])?;
        assert_eq!(
            with_python_source_identity(&conn, 42, stored, read_literal)?.as_deref(),
            Some("pkg.name")
        );
        let writer = Connection::open(&path)?;
        let pinned = with_python_source_identity(&conn, 42, stored, || {
            writer.execute_batch("BEGIN IMMEDIATE")?;
            writer.execute(
                "UPDATE source_fact_manifests SET structural_format_identity=?1",
                [other.witness.as_ref().unwrap().as_slice()],
            )?;
            writer.execute(
                "UPDATE source_structural_facts SET nodes='invalid JSON'",
                [],
            )?;
            writer.execute_batch("COMMIT")?;
            read_literal()
        })?;
        assert_eq!(
            pinned.as_deref(),
            Some("pkg.name"),
            "the dependent read stays on the admitted snapshot"
        );
        assert_eq!(
            with_python_source_identity(&conn, 42, stored, read_literal)?,
            None
        );
        writer.execute(
            "UPDATE source_fact_manifests SET structural_format_identity=?1",
            [stored.witness.as_ref().unwrap().as_slice()],
        )?;
        conn.execute("UPDATE analysis_epochs SET generation=8", [])?;
        assert_eq!(
            with_python_source_identity(&conn, 42, stored, read_literal)?,
            None
        );
        conn.execute("UPDATE analysis_epochs SET generation=7", [])?;
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state='building'",
            [],
        )?;
        assert_eq!(
            with_python_source_identity(&conn, 42, stored, read_literal)?,
            None
        );
        Ok(())
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11183: publication writer lacked summary translation views"
    )]
    fn publication_connection_installs_summary_translation_views() {
        use super::super::python_unit_summaries::{
            PythonEnvironmentPublication, PythonSummaryAuthority, PythonSummaryObservation,
            PythonSummaryProfile,
        };
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("publication.db");
        for _ in 0..2 {
            let publication = PythonEnvironmentPublication::open(
                &database,
                directory.path(),
                "translation-test",
                PythonSummaryProfile {
                    authority: PythonSummaryAuthority::Workspace,
                    observation: PythonSummaryObservation::Runtime,
                    roots: Vec::new(),
                    ordered: false,
                    target_digest: [0; 32],
                    python_version: None,
                },
            )
            .unwrap();
            publication
                .store
                .conn
                .execute(|connection| -> Result<()> {
                    for view in ["selected_unit_member_blobs", "surface_dense"] {
                        let count: i64 = connection.query_row(
                            &format!("SELECT count(*) FROM temp.{view}"),
                            [],
                            |row| row.get(0),
                        )?;
                        assert_eq!(count, 0);
                    }
                    Ok(())
                })
                .unwrap();
        }
    }

    #[test]
    fn format_seven_source_rows_are_missing_and_rederived_on_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("format.db");
        let store = AnalyzerStore::open_persistent(&database).unwrap();
        let cache = store.cache_budget.clone();
        store.conn.execute_fixture(move |conn| -> Result<()> {
            conn.execute("INSERT INTO blobs(blob_oid,lang) VALUES(?1,'python')", ["a".repeat(40)])?;
            let blob = conn.last_insert_rowid();
            complete_test_source(conn, blob, "[]")?;
            conn.execute("INSERT INTO python_binding_source VALUES(?1,?2,0,0)", params![blob, NATIVE_SOURCE_FORMAT])?;
            conn.execute("INSERT INTO resolution_binding_scopes VALUES(?1,0,NULL)", [blob])?;
            let snapshot = WorkspaceSnapshotId {
                workspace_id: super::super::WorkspaceId("e".repeat(64)),
                lang: "python".to_owned(), generation: super::super::GenerationId(0), revision: 1,
            };
            conn.execute("INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'python',0,1)", [snapshot.workspace_id.as_str()])?;
            conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from,valid_until) VALUES(?1,'python',0,'a.py',?2,?3,1,2)", params![snapshot.workspace_id.as_str(), "a".repeat(40), "0".repeat(64)])?;
            let cancellation = CancellationToken::default();
            assert!(PythonBindingRows::load(conn, &cache, blob, None, &cancellation)?.is_some());
            let mut read = false;
            read_environment_source_rows(conn, &snapshot, &cancellation, |_, _| { read = true; Ok(()) })?;
            assert!(read, "current source facts are read before the format downgrade");
            conn.execute("UPDATE python_binding_source SET format=7 WHERE blob_id=?1", [blob])?;
            assert!(PythonBindingRows::load(conn, &cache, blob, None, &cancellation)?.is_none());
            let error = read_environment_source_rows(conn, &snapshot, &cancellation, |_, _| panic!("format-7 source rows must not be read")).unwrap_err();
            assert!(error.is_missing_required_source_facts());
            assert!(error.to_string().contains("a.py"));
            Ok(())
        }).unwrap();
        drop(store);
        let store = AnalyzerStore::open_persistent(&database).unwrap();
        let cache = store.cache_budget.clone();
        let project = brokk_bifrost_core::analyzer::project::TestProject::new(
            directory.path(),
            brokk_bifrost_core::analyzer::Language::Python,
        );
        let file = brokk_bifrost_core::analyzer::ProjectFile::new(directory.path(), "a.py");
        let source = "import external\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let parsed =
            brokk_bifrost_python::declarations::parse_python_file(&project, &file, source, &tree);
        store
            .conn
            .execute_fixture(move |conn| -> Result<()> {
                let blob = conn.query_row(
                    "SELECT id FROM blobs WHERE blob_oid=?1",
                    ["a".repeat(40)],
                    |row| row.get::<_, i64>(0),
                )?;
                let cancellation = CancellationToken::default();
                assert!(
                    PythonBindingRows::load(conn, &cache, blob, None, &cancellation)?.is_none()
                );
                let tx = conn.transaction()?;
                // Replace the stale publication with facts re-derived by the production parser.
                tx.execute(
                    "DELETE FROM resolution_fragment_interiors WHERE blob_id=?1",
                    [blob],
                )?;
                tx.execute(
                    "DELETE FROM resolution_binding_scopes WHERE blob_id=?1",
                    [blob],
                )?;
                tx.execute("DELETE FROM python_binding_source WHERE blob_id=?1", [blob])?;
                let names = crate::analyzer::resolution::PerRequestSharedNames::new();
                let lowered = crate::analyzer::resolution::lower_resolution_facts_for_selection(
                    crate::analyzer::resolution::BindingFragmentId::at_ordinal(0),
                    &names,
                    brokk_bifrost_core::analyzer::Language::Python,
                    &parsed.resolution_facts,
                );
                let super::super::resolution_prepare::ResolutionInteriorPreparation::Prepared(
                    bundle,
                ) = super::super::resolution_prepare::prepare_resolution_bundle_with_unit_keys(
                    &lowered,
                    None,
                    &cancellation,
                )
                else {
                    panic!("uncancelled re-derivation must prepare")
                };
                assert!(super::super::resolution::insert_prepared_bundle_tx(
                    &tx,
                    blob,
                    "python",
                    &bundle,
                    &mut Default::default(),
                    &cancellation
                )?);
                tx.execute(
                    "UPDATE resolution_producer_epochs SET producer_epoch=?1 WHERE lang='python'",
                    [bundle.producer_epoch()],
                )?;
                publish(&tx, blob, &parsed.resolution_facts, &cancellation)?;
                tx.commit()?;
                let rows = PythonBindingRows::load(conn, &cache, blob, None, &cancellation)?
                    .expect("re-derived format-8 answers");
                assert!(
                    rows.events
                        .iter()
                        .any(|event| event.kind == ResolutionBindingEventKind::Import),
                    "the import binding must survive re-derivation"
                );
                let snapshot = WorkspaceSnapshotId {
                    workspace_id: super::super::WorkspaceId("e".repeat(64)),
                    lang: "python".to_owned(),
                    generation: super::super::GenerationId(0),
                    revision: 1,
                };
                let mut read = false;
                read_environment_source_rows(conn, &snapshot, &cancellation, |_, _| {
                    read = true;
                    Ok(())
                })?;
                assert!(read, "reopened source summary reads the new publication");
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn binding_cache_reads_current_identity_and_only_retains_complete_loads() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let cache = store.cache_budget.clone();
        store
            .conn
            .execute_fixture(move |conn| -> Result<()> {
                conn.execute(
                    "INSERT INTO blobs(blob_oid,lang) VALUES(?1,'python')",
                    ["a".repeat(40)],
                )?;
                let blob = conn.last_insert_rowid();
                use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
                let structural = serde_json::json!([
                    [NormalizedKind::Module as u8,null,null,0,100,null,null,null,4],
                    [NormalizedKind::Function as u8,null,null,10,40,null,null,0,3],
                    [NormalizedKind::Call as u8,null,null,20,30,null,null,1,3],
                    [NormalizedKind::Class as u8,null,null,50,80,null,null,0,4]
                ]);
                complete_test_source(conn, blob, &structural.to_string())?;
                let scope = ResolutionScopeId::new(0);
                let site = ResolutionSiteId::new(42);
                let facts = FileResolutionFacts {
                    scopes: vec![ResolutionScopeFact { id: scope, parent: None, owner: None,
                        kind: ResolutionScopeKind::CompilationUnit, inheritance: ResolutionScopeInheritance::Root,
                        start_byte: 0, end_byte: 1 }],
                    names: ["second", "first", "package", "module"].into_iter().enumerate().map(|(id, spelling)| ResolutionNameFact { id: ResolutionNameId::new(id as u32), spelling: spelling.to_owned() }).collect(),
                    python_export_surfaces: vec![PythonNativeExportSurfaceFact { module_scope: scope,
                        curated: PythonNativeCuratedSurface::Unreadable, wildcard_policy: PythonNativeWildcardPolicy::Unknown }],
                    python_export_operations: vec![
                        PythonNativeExportOperationFact { ordinal: 0, site, module_scope: scope, kind: PythonNativeExportOperationKind::ReplaceList, readable: false },
                        PythonNativeExportOperationFact { ordinal: 1, site, module_scope: scope, kind: PythonNativeExportOperationKind::Unknown, readable: false },
                    ],
                    // Dynamic elements in an unreadable list leave ordinal gaps.
                    python_export_members: vec![
                        PythonNativeExportMemberFact { operation_ordinal: 0, ordinal: 3, name: ResolutionNameId::new(1), literal_site: site },
                        PythonNativeExportMemberFact { operation_ordinal: 0, ordinal: 1, name: ResolutionNameId::new(0), literal_site: site },
                    ],
                    python_imports: vec![PythonNativeImportFact { import_site: site, form: PythonNativeImportForm::Star, relative_level: 1, module_segment_count: 2, binding_event: None }],
                    import_routes: vec![ResolutionImportRouteFact { site, root_scope: scope, kind: ResolutionImportRouteKind::Star, bound_name: None }],
                    import_route_segments: vec![
                        ResolutionImportRouteSegmentFact { import_site: site, ordinal: 1, name: ResolutionNameId::new(3) },
                        ResolutionImportRouteSegmentFact { import_site: site, ordinal: 0, name: ResolutionNameId::new(2) },
                    ],
                    ..FileResolutionFacts::default()
                };
                let tx = conn.unchecked_transaction()?;
                publish(&tx, blob, &facts, &CancellationToken::default())?;
                tx.commit()?;
                let snapshot = WorkspaceSnapshotId {
                    workspace_id: super::super::WorkspaceId("e".repeat(64)),
                    lang: "python".to_owned(), generation: super::super::GenerationId(0), revision: 1,
                };
                conn.execute("INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'python',0,1)", [snapshot.workspace_id.as_str()])?;
                for path in ["a.py", "alias.py"] {
                    conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from,valid_until) VALUES(?1,'python',0,?2,?3,?4,1,2)", params![snapshot.workspace_id.as_str(), path, "a".repeat(40), "0".repeat(64)])?;
                }
                let mut decoded = Vec::new();
                read_environment_source_rows(conn, &snapshot, &CancellationToken::default(), |_, row| { decoded.push(format!("{row:?}")); Ok(()) })?;
                assert_eq!(decoded.len(), 16, "two path-sensitive copies, including empty operation and complete route");
                assert!(decoded[0].contains("a.py"));
                assert!(decoded[0].contains("curated: Unreadable, wildcard: Unknown"));
                assert!(decoded[8].contains("alias.py"));
                assert!(decoded[2].contains("ordinal: 0, spelling: \"package\""));
                assert!(decoded[3].contains("ordinal: 1, spelling: \"module\""));
                assert!(decoded[4].contains("kind: ReplaceList, readable: false"));
                assert!(decoded[5].contains("kind: Unknown, readable: false"));
                assert!(decoded[6].contains("position: 0, name: \"second\""));
                assert!(decoded[7].contains("position: 1, name: \"first\""));
                let mut later = snapshot.clone(); later.revision = 2;
                let mut later_rows = 0;
                read_environment_source_rows(conn, &later, &CancellationToken::default(), |_, _| { later_rows += 1; Ok(()) })?;
                assert_eq!(later_rows, 0, "closed membership is not selected");
                let cancelled = CancellationToken::cancel_after_checks_for_test(1);
                let error = read_environment_source_rows(conn, &snapshot, &cancelled, |_, _| Ok(())).unwrap_err().context("reading selected environment");
                assert!(error.is_cancelled(), "{error}");
                assert!(cancelled.is_cancelled());
                for sql in [
                    "UPDATE python_binding_source SET export_curated=3",
                    "UPDATE python_binding_source SET export_wildcard=-1",
                    "UPDATE python_binding_imports SET route=jsonb('{}')",
                    "UPDATE python_binding_export_operations SET members=jsonb('{}')",
                    "UPDATE python_binding_export_operations SET kind=8",
                    "UPDATE python_binding_export_operations SET readable=2",
                ] { assert!(conn.execute(sql, []).is_err(), "accepted {sql}"); }
                let interrupted = CancellationToken::cancel_after_checks_for_test(2);
                assert!(PythonBindingRows::load(conn, &cache, blob, None, &interrupted)?.is_none());
                assert!(
                    interrupted.is_cancelled(),
                    "the row read reached the cancellation checkpoint"
                );
                assert_eq!(cache.weighted_bytes(), 0);
                let cancellation = CancellationToken::default();
                let first =
                    PythonBindingRows::load(conn, &cache, blob, None, &cancellation)?.unwrap();
                assert_eq!(first.scopes[0].scope, 0);
                assert_eq!(first.module_statement_start(22), Some(10));
                assert_eq!(first.module_statement_start(60), Some(50));
                assert_eq!(first.module_statement_start(45), None);
                // python_dataclass_field_class_read pins positive spans for 5 and field(default=5).
                assert!(!first.is_literal_span(20, 30));
                assert!(cache.weighted_bytes() > first.retained_bytes() as u64);
                let again =
                    PythonBindingRows::load(conn, &cache, blob, None, &cancellation)?.unwrap();
                assert!(std::ptr::eq(&*first, &*again));
                conn.execute("UPDATE resolution_producer_epochs SET producer_epoch='rotated' WHERE lang='python'", [])?;
                assert!(PythonBindingRows::load(conn, &cache, blob, None, &cancellation)?.is_none());
                conn.execute("UPDATE resolution_fragment_interiors SET producer_epoch='rotated', interior_digest=randomblob(32) WHERE blob_id=?1", [blob])?;
                conn.execute("INSERT INTO resolution_binding_slots(blob_id,slot,scope,name,whole_scope) VALUES(?1,0,0,'rotated',0)", [blob])?;
                let rotated = PythonBindingRows::load(conn, &cache, blob, None, &cancellation)?.unwrap();
                assert!(!std::ptr::eq(&*first, &*rotated));
                assert!(first.slots.is_empty());
                assert_eq!(rotated.slots[0].name, "rotated");
                conn.execute("UPDATE resolution_binding_slots SET name='replacement' WHERE blob_id=?1 AND slot=0", [blob])?;
                conn.execute("UPDATE resolution_fragment_interiors SET interior_digest=randomblob(32) WHERE blob_id=?1", [blob])?;
                let replaced = PythonBindingRows::load(conn, &cache, blob, None, &cancellation)?.unwrap();
                assert!(!std::ptr::eq(&*rotated, &*replaced));
                assert_eq!(replaced.slots[0].name, "replacement");
                assert_eq!(rotated.slots[0].name, "rotated", "pinned cached rows retain their old contents");
                conn.execute("DELETE FROM resolution_binding_slots WHERE blob_id=?1 AND slot=0", [blob])?;
                conn.execute("UPDATE resolution_producer_epochs SET producer_epoch='fixture' WHERE lang='python'", [])?;
                conn.execute("UPDATE resolution_fragment_interiors SET producer_epoch='fixture', interior_digest=zeroblob(32) WHERE blob_id=?1", [blob])?;
                let hit_cancel = CancellationToken::cancel_after_checks_for_test(2);
                assert!(PythonBindingRows::load(conn, &cache, blob, None, &hit_cancel)?.is_none());
                assert!(hit_cancel.is_cancelled());
                conn.execute(
                    "UPDATE python_binding_source SET format=?1 WHERE blob_id=?2",
                    params![NATIVE_SOURCE_FORMAT + 1, blob],
                )?;
                assert!(
                    PythonBindingRows::load(conn, &cache, blob, None, &cancellation)?.is_none()
                );
                let error = read_environment_source_rows(conn, &snapshot, &cancellation, |_, _| Ok(())).unwrap_err();
                assert!(error.is_missing_required_source_facts());
                assert!(error.to_string().contains("a.py"));
                conn.execute("DELETE FROM blobs WHERE id=?1", [blob])?;
                let error = read_environment_source_rows(conn, &snapshot, &cancellation, |_, _| Ok(())).unwrap_err();
                assert!(error.is_missing_required_source_facts());
                assert!(error.to_string().contains("blob=None"));
                conn.execute(
                    "INSERT INTO blobs(blob_oid,lang) VALUES(?1,'python')",
                    ["b".repeat(40)],
                )?;
                assert_eq!(
                    conn.last_insert_rowid(),
                    blob,
                    "SQLite reused the deleted row id"
                );
                complete_test_source(conn, blob, "[]")?;
                conn.execute(
                    "INSERT INTO python_binding_source VALUES(?1,?2,0,0)",
                    params![blob, NATIVE_SOURCE_FORMAT],
                )?;
                conn.execute(
                    "INSERT INTO resolution_binding_scopes VALUES(?1,7,NULL)",
                    [blob],
                )?;
                let replacement =
                    PythonBindingRows::load(conn, &cache, blob, None, &cancellation)?.unwrap();
                assert_eq!(replacement.scopes[0].scope, 7);
                assert!(!std::ptr::eq(&*first, &*replacement));
                let tiny = StoreCacheBudget::new(&brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1));
                let uncached =
                    PythonBindingRows::load(conn, &tiny, blob, None, &cancellation)?.unwrap();
                let reread =
                    PythonBindingRows::load(conn, &tiny, blob, None, &cancellation)?.unwrap();
                assert_eq!(uncached.scopes[0].scope, reread.scopes[0].scope);
                assert!(!std::ptr::eq(&*uncached, &*reread));
                assert_eq!(tiny.weighted_bytes(), 0);
                Ok(())
            })
            .unwrap();
    }
}
