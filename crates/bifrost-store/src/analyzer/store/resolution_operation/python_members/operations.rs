//! Source applicability only. Shared access/prefix cursors own all waits.
use super::*;
use crate::analyzer::resolution::QueryObligation;
use crate::analyzer::store::StoreError;
use crate::hash::{HashMap, HashSet};
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

/// What only this reader can move under a mutation scan: the summary and
/// profile it was asked about, its scope and staged rows, and its own TEMP
/// schema, unowned-write and rollback witnesses. Any difference means the
/// scan's inputs changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in crate::analyzer::store) struct MutationAuthority {
    summary: i64,
    profile: super::super::python_lexical::PythonBindingProfile,
    scope: [u8; 32],
    stages: (u64, u64),
    temp_schema_version: i64,
    unowned_changes: u64,
    rolled_back: bool,
}

/// The main database as this reader last saw it. Every commit by another
/// connection moves it, whatever that commit wrote, so a difference is a
/// question for the selection's revalidation and never an answer by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MainPublication {
    data_version: i64,
    schema_version: i64,
}

impl MutationAuthority {
    fn current(
        selection: &crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<
            '_,
        >,
        summary: i64,
        profile: super::super::python_lexical::PythonBindingProfile,
    ) -> Result<(Self, MainPublication)> {
        let stamp = selection.read_change_stamp()?;
        Ok((
            Self {
                summary,
                profile,
                scope: selection.scope_identity(),
                stages: selection.staged_read_epoch(),
                temp_schema_version: stamp.temp_schema_version,
                unowned_changes: stamp.unowned_changes,
                rolled_back: stamp.rolled_back,
            },
            MainPublication {
                data_version: stamp.main_data_version,
                schema_version: stamp.main_schema_version,
            },
        ))
    }

    /// Fail closed unless the scan's inputs are still the captured ones.
    ///
    /// #14715: policies evaluated in one process share the store, and each
    /// publishes lazily through the writer. The operation's stamp memo hides
    /// those commits from interior reads only until the next boundary that
    /// clears it: the lazy TEMP schema of a cold reader's first typed read,
    /// a derivation read, a stage pause. A scan that outlives one boundary
    /// then sees `main.data_version` move over unchanged inputs. Selected
    /// main facts are content addressed and the mounts live in TEMP: the
    /// commit says nothing about them. The exact finish revalidation does, as
    /// it does for a reader binding, and `main` then remembers the state it
    /// proved so the next read costs no SQL.
    fn validate(
        &self,
        selection: &crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<
            '_,
        >,
        main: &std::cell::Cell<MainPublication>,
        cancellation: &CancellationToken,
        stale: &'static str,
    ) -> Result<()> {
        use crate::analyzer::store::resolution_selection::SelectedResolutionRevalidationOutcome;
        let (current, current_main) = Self::current(selection, self.summary, self.profile)?;
        if current != *self {
            return Err(StoreError::stale_resolution(format!(
                "{stale}: captured {self:?}, current {current:?}"
            )));
        }
        if current_main == main.get() {
            return Ok(());
        }
        match selection.revalidate(cancellation)? {
            SelectedResolutionRevalidationOutcome::Current => {
                // Revalidation read a stamp at least as new as `current_main`.
                // Recording the older one is sound: an equal later read proves
                // no commit since, and a newer one revalidates again.
                main.set(current_main);
                Ok(())
            }
            SelectedResolutionRevalidationOutcome::Stale(reason) => {
                Err(StoreError::stale_resolution(format!("{stale}: {reason:?}")))
            }
            SelectedResolutionRevalidationOutcome::Cancelled => {
                Err(StoreError::cancelled("Python mutation read cancelled"))
            }
        }
    }
}

/// A derived reverse header may outlive the scan's stack frame. Its consumer
/// must still validate the same selected operation before using that header.
#[derive(Clone, Debug)]
pub(in crate::analyzer::store::resolution_operation) struct PythonMutationReadGuard {
    authority: MutationAuthority,
    main: std::cell::Cell<MainPublication>,
    quality: MutationQuality,
    operation: std::sync::Weak<crate::analyzer::resolution::SelectedDemandState>,
}

impl PythonMutationReadGuard {
    pub(in crate::analyzer::store::resolution_operation) fn validate_current_use(
        &self,
        ready: &ReadySelectedResolution<'_, '_>,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        const STALE: &str = "Python mutation header belongs to stale selected inputs";
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "Python mutation header read cancelled",
            ));
        }
        certify_mutation_read(
            ready
                .read_reuse
                .ok_or_else(|| super::super::missing_read_reuse_authority("Python mutation"))?,
            self.quality,
        );
        if !std::sync::Weak::ptr_eq(
            &self.operation,
            &std::sync::Arc::downgrade(&ready.operation_demand_state),
        ) {
            return Err(StoreError::stale_resolution(STALE));
        }
        self.authority
            .validate(&ready.inventory, &self.main, cancellation, STALE)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MutationQuality {
    Completed,
    Stopped(crate::analyzer::resolution::temporal_binding::Stop),
}

/// #9751: a completed scan depends on the mutation rows of every selected
/// Python mount and on the summary's cross-file import-provider selection, so
/// it is certified by the whole Python scope. No narrower key covers that
/// cohort yet. A stopped scan's budget outcome is not certified by content at
/// all and refuses reuse, as #9575 requires.
fn certify_mutation_read(
    read_reuse: &dyn brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal,
    quality: MutationQuality,
) {
    match quality {
        MutationQuality::Completed => {
            read_reuse.record_language_scope_read(brokk_bifrost_core::analyzer::Language::Python)
        }
        MutationQuality::Stopped(_) => read_reuse.refuse_read_reuse(),
    }
}

// A cached scan skips SQLite's callback. Replay at least one statement so an
// unscoped capture records the unattributed refusal, as in read_through_point_share.
// Observer statement counts can differ from the cold scan's conditional reads.
#[expect(
    clippy::disallowed_methods,
    reason = "obtain the selected reader attribution tag without SQL"
)]
fn replay_mutation_statement(
    selection: &crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'_>,
    sql: &str,
) {
    let connection =
        brokk_bifrost_core::cache_db::sql_profile::connection_tag(selection.connection())
            .unwrap_or(brokk_bifrost_core::attribution::ConnectionTag::NONE);
    brokk_bifrost_core::attribution::statement_started(sql, connection);
}

/// The two structural mutation inventories a query reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum MutationScan {
    All,
    /// Only the writes whose names can affect a class's parents.
    Parent,
}

impl MutationScan {
    fn sql(self) -> &'static str {
        match self {
            Self::All => ALL_STRUCTURAL_MUTATIONS_SQL,
            Self::Parent => PARENT_STRUCTURAL_MUTATIONS_SQL,
        }
    }
}

struct MutationConstruction {
    rows: std::sync::Arc<[StructuralMutation]>,
    quality: MutationQuality,
    /// What the writes on unknown receivers leave open. Only
    /// [`MutationScan::All`] reads them.
    obligation: Option<QueryObligation>,
    _retained: Option<brokk_bifrost_core::retention_budget::BudgetedValue<MutationMemoEntry>>,
}

/// One completed scan. [`PythonMutationQuery::may_reuse`] says who may read it.
pub(in crate::analyzer::store) struct MutationMemoEntry {
    inventory: u64,
    /// The main database the filling operation last revalidated the entry at.
    main: std::sync::Mutex<MainPublication>,
    witness: Option<crate::analyzer::store::resolution_selection::RetainedReadWitness>,
    rows: std::sync::Arc<[StructuralMutation]>,
    obligation: Option<QueryObligation>,
    recorded_steps: usize,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for MutationMemoEntry {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.rows.len() * std::mem::size_of::<StructuralMutation>()
            + self
                .rows
                .iter()
                .map(|row| {
                    (row.containers.capacity() + row.names.capacity())
                        * std::mem::size_of::<String>()
                        + row.classes.capacity() * std::mem::size_of::<SemanticId>()
                        + row
                            .containers
                            .iter()
                            .chain(&row.names)
                            .map(String::capacity)
                            .sum::<usize>()
                })
                .sum::<usize>()
            + self.obligation.as_ref().map_or(0, |o| {
                o.kind.capacity() + o.subject.capacity() + o.detail.capacity()
            })
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for MutationScan {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for MutationAuthority {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

type MutationMemoKey = (MutationAuthority, MutationScan);
type HeldMutationScan = brokk_bifrost_core::retention_budget::Retained<MutationMemoEntry>;

/// A pooled reader outlives many summaries and publications, so what it keeps
/// is bounded by count as well as by the budget.
const MUTATION_MEMO_ENTRIES: usize = 64;

/// Completed mutation scans. The retained selection, which owns the reader's
/// TEMP mounts and moves with it from operation to operation, keeps those a
/// later operation can read. The operation's inventory keeps the others.
#[derive(Default)]
pub(in crate::analyzer::store) struct PythonMutationMemo(
    std::cell::OnceCell<
        brokk_bifrost_core::retention_budget::BudgetRegion<MutationMemoKey, MutationMemoEntry>,
    >,
);
impl Drop for PythonMutationMemo {
    fn drop(&mut self) {
        if let Some(region) = self.0.get() {
            region.invalidate_all();
        }
    }
}
impl PythonMutationMemo {
    fn get(&self, key: &MutationMemoKey) -> Option<HeldMutationScan> {
        self.0.get()?.get(key)
    }
    fn insert(
        &self,
        key: MutationMemoKey,
        entry: MutationMemoEntry,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> brokk_bifrost_core::retention_budget::BudgetedValue<MutationMemoEntry> {
        self.0
            .get_or_init(|| {
                budget.region(
                    "store.python-mutation-inventories",
                    Some(MUTATION_MEMO_ENTRIES),
                )
            })
            .insert(key, entry)
    }
    fn invalidate(&self, key: &MutationMemoKey) {
        if let Some(region) = self.0.get() {
            region.invalidate(key);
        }
    }
}

struct MutationOutcome {
    authority: MutationAuthority,
    rows: std::sync::Arc<[StructuralMutation]>,
    _retained: Option<brokk_bifrost_core::retention_budget::BudgetedValue<MutationMemoEntry>>,
    quality: MutationQuality,
    spaces: HashMap<Option<SemanticId>, Vec<usize>>,
    obligation: Option<QueryObligation>,
}

#[derive(Clone)]
struct MutationWitness {
    owner: std::rc::Weak<()>,
    authority: MutationAuthority,
}

/// One operation's mutation evidence. Raw rows and their derived views are
/// inseparable. Only completed scans are kept past the query, on the retained
/// selection; every query certifies, replays and validates what it reuses.
#[doc(hidden)]
pub struct PythonMutationQuery<'query, 'store> {
    selection:
        &'query crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<
            'store,
        >,
    store: &'store crate::analyzer::store::AnalyzerStore,
    read_reuse: &'query dyn brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal,
    session: &'query ResolutionSession,
    cancellation: &'query CancellationToken,
    authority: MutationAuthority,
    main: std::cell::Cell<MainPublication>,
    // Weak witnesses on delayed derived rows keep this allocation identity
    // distinct even after the original operation is dropped.
    owner: std::rc::Rc<()>,
    operation: std::sync::Weak<crate::analyzer::resolution::SelectedDemandState>,
    outcome: std::cell::RefCell<Option<MutationOutcome>>,
    parent_outcome: std::cell::RefCell<Option<MutationConstruction>>,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static PYTHON_MUTATION_QUERIES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
pub fn take_python_mutation_query_count_for_test() -> usize {
    PYTHON_MUTATION_QUERIES.with(|count| count.replace(0))
}

impl<'query, 'store> PythonMutationQuery<'query, 'store> {
    /// The store's content-keyed cache budget, for per-blob reads that this
    /// query's callers repeat (for example Python binding rows).
    /// The operation's selected inventory; the same one the language hook is given.
    pub(in crate::analyzer::store) fn selection(
        &self,
    ) -> &'query crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<
        'store,
    > {
        self.selection
    }

    pub(in crate::analyzer::store) fn cache_budget(
        &self,
    ) -> &'store crate::analyzer::store::cache_budget::StoreCacheBudget {
        &self.store.cache_budget
    }

    pub(in crate::analyzer::store::resolution_operation) fn new(
        ready: &'query ReadySelectedResolution<'store, '_>,
        summary: i64,
        profile: super::super::python_lexical::PythonBindingProfile,
        session: &'query ResolutionSession,
        cancellation: &'query CancellationToken,
    ) -> Result<Self> {
        #[cfg(any(test, feature = "test-support"))]
        PYTHON_MUTATION_QUERIES.with(|count| count.set(count.get() + 1));
        let selection = &*ready.inventory;
        let (authority, main) = MutationAuthority::current(selection, summary, profile)?;
        Ok(Self {
            selection,
            store: ready.store,
            read_reuse: ready
                .read_reuse
                .ok_or_else(|| super::super::missing_read_reuse_authority("Python mutation"))?,
            session,
            cancellation,
            authority,
            main: std::cell::Cell::new(main),
            owner: std::rc::Rc::new(()),
            operation: std::sync::Arc::downgrade(&ready.operation_demand_state),
            outcome: std::cell::RefCell::new(None),
            parent_outcome: std::cell::RefCell::new(None),
        })
    }

    /// Whether this operation still answers under its selected authority.
    /// Reading the authority is not consuming mutation evidence, so this does
    /// not certify the whole Python scope.
    fn validate_current_authority(&self) -> Result<()> {
        if self.cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Python mutation read cancelled"));
        }
        self.authority.validate(
            self.selection,
            &self.main,
            self.cancellation,
            "Python mutation inputs changed during the operation",
        )
    }

    pub(crate) fn validate_current_use(&self) -> Result<()> {
        self.validate_current_authority()?;
        self.read_reuse
            .record_language_scope_read(brokk_bifrost_core::analyzer::Language::Python);
        Ok(())
    }

    pub(in crate::analyzer::store::resolution_operation) fn derived_read_guard(
        &self,
    ) -> Result<PythonMutationReadGuard> {
        let quality = self.with_outcome(|outcome| Ok(outcome.quality))?;
        Ok(PythonMutationReadGuard {
            authority: self.authority,
            main: self.main.clone(),
            quality,
            operation: self.operation.clone(),
        })
    }

    fn witness(&self) -> MutationWitness {
        MutationWitness {
            owner: std::rc::Rc::downgrade(&self.owner),
            authority: self.authority,
        }
    }

    fn validate_witness(&self, witness: &MutationWitness) -> Result<()> {
        self.validate_current_use()?;
        if witness.authority != self.authority
            || !std::rc::Weak::ptr_eq(&witness.owner, &std::rc::Rc::downgrade(&self.owner))
        {
            return Err(StoreError::stale_resolution(
                "Python mutation evidence belongs to another operation",
            ));
        }
        Ok(())
    }

    fn memos(&self) -> [&'query PythonMutationMemo; 2] {
        [
            &self.selection.retained().python_mutation_memo,
            &self.selection.python_operation_mutations,
        ]
    }

    /// The completed scan this query may read in place of its own.
    fn reusable(&self, key: &MutationMemoKey) -> Result<Option<HeldMutationScan>> {
        for memo in self.memos() {
            if let Some(entry) = memo.get(key) {
                if self.may_reuse(key.1, &entry)? {
                    return Ok(Some(entry));
                }
                memo.invalidate(key);
            }
        }
        Ok(None)
    }

    /// Whether this query may read a scan the reader already holds.
    ///
    /// The operation that scanned every write revalidates its own scan, so an
    /// unrelated commit to main does not cost it another one (#14715). That
    /// check compares mount fingerprints, which do not see a summary repaired
    /// in place under its own id. Every other reuse therefore needs the exact
    /// publication the scan read: a commit is a miss, not a question.
    fn may_reuse(&self, scan: MutationScan, entry: &MutationMemoEntry) -> Result<bool> {
        if scan != MutationScan::All
            || entry.inventory != self.selection.selected_read_request_identity()
        {
            return Ok(entry.witness.is_some()
                && entry.witness == self.selection.retained_read_witness()?);
        }
        let main = std::cell::Cell::new(*entry.main.lock().expect("mutation memo poisoned"));
        self.authority.validate(
            self.selection,
            &main,
            self.cancellation,
            "Python mutation memo belongs to stale selected inputs",
        )?;
        *entry.main.lock().expect("mutation memo poisoned") = main.get();
        Ok(true)
    }

    /// Read one inventory from the retained selection or by its scan. A reuse
    /// takes the scan's own steps; a session that cannot afford them scans, so
    /// it stops exactly where the scan stops.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: selected mutation inventory"
    )]
    fn scan(&self, scan: MutationScan) -> Result<MutationConstruction> {
        let key = (self.authority, scan);
        let held = self.reusable(&key)?;
        if let Some(entry) = &held {
            let steps = entry.recorded_steps;
            if steps == 0
                || (!self.session.is_stopped() && steps < self.session.scope_lookahead_limit())
            {
                if self.session.scope_steps_in_bulk(steps) {
                    replay_mutation_statement(self.selection, scan.sql());
                    return Ok(MutationConstruction {
                        rows: entry.rows.clone(),
                        quality: MutationQuality::Completed,
                        obligation: entry.obligation.clone(),
                        _retained: Some(
                            brokk_bifrost_core::retention_budget::BudgetedValue::Retained(
                                entry.clone(),
                            ),
                        ),
                    });
                }
                if self.cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("Python mutation read cancelled"));
                }
            }
        }
        // Taken before the scan: `data_version` never returns to a value it
        // left, so a commit during the scan makes the entry a miss.
        let witness = self.selection.retained_read_witness()?;
        let steps_before = self.session.scope_step_calls();
        let (mut rows, mut quality, class_writes) = read_structural_mutations(
            self.selection,
            self.authority.summary,
            self.authority.profile,
            self.session,
            self.cancellation,
            scan.sql(),
            |blob| {
                crate::analyzer::store::python_binding_rows::PythonBindingRows::load(
                    self.selection.connection(),
                    &self.store.cache_budget,
                    blob,
                    None,
                    self.cancellation,
                )
            },
        )?;
        // The parent scan already lets no class name narrow a write, and it does
        // not read the writes that a decorator proof depends on.
        if scan == MutationScan::All {
            quality = self.open_replaced_class_receivers(&mut rows, &class_writes, quality)?;
        }
        let rows = std::sync::Arc::<[StructuralMutation]>::from(rows);
        self.validate_current_authority()?;
        let obligation = match scan {
            MutationScan::All => dynamic_receiver_query_obligation(&rows),
            MutationScan::Parent => None,
        };
        // A scan without a witness serves only its own operation, and only
        // when it read every write (see `may_reuse`).
        let [retained_memo, operation_memo] = self.memos();
        let memo = match (&witness, scan) {
            (Some(_), _) => Some(retained_memo),
            (None, MutationScan::All) => Some(operation_memo),
            (None, MutationScan::Parent) => None,
        };
        let mut retained = None;
        if let Some(memo) = memo
            && held.is_none()
            && quality == MutationQuality::Completed
            && !self.cancellation.is_cancelled()
            && !self.session.is_stopped()
        {
            let entry = MutationMemoEntry {
                inventory: self.selection.selected_read_request_identity(),
                main: std::sync::Mutex::new(self.main.get()),
                witness,
                rows: rows.clone(),
                obligation: obligation.clone(),
                recorded_steps: self.session.scope_step_calls() - steps_before,
            };
            retained = Some(memo.insert(key, entry, self.store.retention_budget()));
            // Admission weighs the inventory and settles the owner budget,
            // which can outlast the deadline; an inventory admitted after
            // cancellation is not left for reuse.
            if self.cancellation.is_cancelled() {
                memo.invalidate(&key);
            }
        }
        Ok(MutationConstruction {
            rows,
            quality,
            obligation,
            _retained: retained,
        })
    }

    /// Opens every write whose receiver name was bound to a class that has a
    /// decorator not proven to keep it. The decorators run before the name is
    /// bound, so such a write may reach any object (#22787). A class statement
    /// with a creation input, such as a metaclass or a base that may carry one,
    /// can bind the name to another object as well (#22986).
    ///
    /// A decorator proof holds only while no write replaces the decorator's
    /// import, so opening one write can defeat another class's proof. The writes
    /// start closed and open until every remaining proof holds. That is sound: a
    /// write through a class runs after the class's decorators, so the first
    /// replaced import cannot need a class that the replacement decorated.
    ///
    /// Every loop here takes a session step before each unit of its work.
    fn open_replaced_class_receivers(
        &self,
        rows: &mut [StructuralMutation],
        class_writes: &ClassWrites,
        quality: MutationQuality,
    ) -> Result<MutationQuality> {
        let mut step = || !self.cancellation.is_cancelled() && self.session.scope_step();
        let completed = quality == MutationQuality::Completed
            && self
                .decorated_classes(class_writes, &mut step)?
                .is_some_and(|classes| {
                    Self::open_writes_of_replaced_classes(rows, &classes, &mut step)
                });
        if self.cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Python mutation read cancelled"));
        }
        if completed {
            return Ok(quality);
        }
        // The only stop exit. The session refuses every further step, so this
        // takes none: it reads nothing and marks the writes already in memory.
        for &row in class_writes.values().flatten() {
            rows[row].open_receiver = true;
        }
        Ok(match quality {
            MutationQuality::Completed => MutationQuality::Stopped(
                crate::analyzer::resolution::temporal_binding::Stop::Budget,
            ),
            stopped => stopped,
        })
    }

    /// The written classes that have decorators or creation inputs. A class
    /// with creation inputs has no proof. `None` when `step` refused or a proof
    /// stopped. Its reads belong to the scan, which the whole Python scope
    /// certifies.
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: selected mutation inventory"
    )]
    fn decorated_classes<'a>(
        &self,
        class_writes: &'a ClassWrites,
        step: &mut impl FnMut() -> bool,
    ) -> Result<Option<Vec<DecoratedClass<'a>>>> {
        use crate::analyzer::store::python_member_rows::{
            PLAIN_CLASS_CREATION_SQL, class_decorator_expressions, class_decorator_proofs,
        };
        let mut classes = Vec::new();
        for (&(ordinal, class_site), writes) in class_writes {
            if !step() {
                return Ok(None);
            }
            let mount = self
                .selection
                .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
            // A metaclass, including one inherited through any base, can
            // return another object from `__new__`; no metaclass is admitted.
            let plain = self
                .selection
                .connection()
                .prepare_cached(PLAIN_CLASS_CREATION_SQL)?
                .query_row(rusqlite::params![mount.blob_id(), class_site], |row| {
                    row.get::<_, bool>(0)
                })?;
            if !plain {
                classes.push(DecoratedClass {
                    kept_by: None,
                    writes,
                });
                continue;
            }
            let decorators =
                class_decorator_expressions(self.selection, mount.blob_id(), class_site)?;
            if decorators.is_empty() {
                continue;
            }
            let proofs = class_decorator_proofs(
                self.selection,
                self.cache_budget(),
                self.authority.summary,
                mount.blob_id(),
                mount.blob_oid(),
                mount.persisted_relative_path(),
                &decorators,
                self.session,
                self.cancellation,
            )?;
            if !self.session.observe_cancellation() {
                return Ok(None);
            }
            let kept_by = proofs.and_then(|proofs| {
                proofs
                    .into_iter()
                    .map(|proof| proof.import.filter(|_| proof.keeps_class))
                    .collect()
            });
            classes.push(DecoratedClass { kept_by, writes });
        }
        Ok(Some(classes))
    }

    /// Opens the writes of each class that its decorators may replace: those not
    /// proven to keep it, and those whose import some write may replace. A write
    /// that this opens may replace further imports.
    ///
    /// The imports are indexed by the cells that [`Self::may_replace_import`]
    /// compares, and a matching write takes the cell out, so the work follows
    /// the writes and never pairs every class with every write.
    ///
    /// Returns false, with the writes undecided, when `step` refused.
    fn open_writes_of_replaced_classes(
        rows: &mut [StructuralMutation],
        classes: &[DecoratedClass<'_>],
        step: &mut impl FnMut() -> bool,
    ) -> bool {
        let mut by_container = HashMap::<&str, ClassesByName<'_>>::default();
        let mut by_name = ClassesByName::new();
        // A provider __class__ swap affects every member of that provider.
        // Builtins writes can identify the module without a container.
        let mut by_provider = HashMap::<&str, Vec<usize>>::default();
        let mut builtins = ClassesByName::new();
        let mut closed = Vec::new();
        let mut replaced = Vec::new();
        for (class, DecoratedClass { kept_by, writes }) in classes.iter().enumerate() {
            if !step() {
                return false;
            }
            closed.push(*writes);
            let Some(imports) = kept_by else {
                replaced.push(class);
                continue;
            };
            for import in imports {
                if !step() {
                    return false;
                }
                by_provider.entry(&import.provider).or_default().push(class);
                if import.module == "builtins" {
                    builtins.entry(&import.member).or_default().push(class);
                }
                for (container, name) in [
                    (&import.importer, &import.bound),
                    (&import.provider, &import.member),
                ] {
                    let cells = by_container.entry(container).or_default();
                    cells.entry(name).or_default().push(class);
                    by_name.entry(name).or_default().push(class);
                }
            }
        }
        let mut next = 0;
        let mut opened = Vec::new();
        loop {
            for class in replaced.drain(..) {
                for &row in std::mem::take(&mut closed[class]) {
                    if !step() {
                        return false;
                    }
                    if !rows[row].open_receiver {
                        rows[row].open_receiver = true;
                        opened.push(row);
                    }
                }
            }
            // `by_name` holds every cell, so once it is empty every class is open.
            if by_name.is_empty() {
                return true;
            }
            let row = match opened.pop() {
                Some(row) => row,
                None if next < rows.len() => {
                    next += 1;
                    next - 1
                }
                None => return true,
            };
            if !step() {
                return false;
            }
            let write = &rows[row];
            let any_object = Self::may_write_any_object(write);
            let swaps_class = write.replaces_instance_class();
            // A new import hook or an unbounded module class swap can
            // replace every import. Drain each affected index only once.
            let replaces_all = (write.builtins || any_object) && write.matches_name("__import__")
                || (any_object && swaps_class);
            let mut take_all = |cells: &mut ClassesByName<'_>| {
                for class in std::mem::take(cells).into_values().flatten() {
                    if !step() {
                        return false;
                    }
                    replaced.push(class);
                }
                true
            };
            if replaces_all {
                if !take_all(&mut by_name) {
                    return false;
                }
            } else if any_object {
                if !take_matching_classes(write, &mut by_name, &mut replaced, step) {
                    return false;
                }
            } else {
                if write.builtins && !builtins.is_empty() {
                    let completed = if swaps_class {
                        take_all(&mut builtins)
                    } else {
                        take_matching_classes(write, &mut builtins, &mut replaced, step)
                    };
                    if !completed {
                        return false;
                    }
                }
                for container in &write.containers {
                    if !step() {
                        return false;
                    }
                    if swaps_class && let Some(classes) = by_provider.remove(container.as_str()) {
                        for class in classes {
                            if !step() {
                                return false;
                            }
                            replaced.push(class);
                        }
                    }
                    if let Some(cells) = by_container.get_mut(container.as_str())
                        && !take_matching_classes(write, cells, &mut replaced, step)
                    {
                        return false;
                    }
                }
            }
        }
    }

    fn ensure_outcome(&self) -> Result<()> {
        self.validate_current_authority()?;
        if self.outcome.borrow().is_none() {
            let construction = self.scan(MutationScan::All)?;
            assert!(
                construction.quality == MutationQuality::Completed
                    || construction.obligation.is_some(),
                "a stopped mutation receiver must retain its open obligation"
            );
            *self.outcome.borrow_mut() = Some(MutationOutcome {
                authority: self.authority,
                rows: construction.rows,
                _retained: construction._retained,
                quality: construction.quality,
                spaces: HashMap::default(),
                obligation: construction.obligation,
            });
        } else {
            replay_mutation_statement(self.selection, ALL_STRUCTURAL_MUTATIONS_SQL);
        }
        Ok(())
    }

    fn with_outcome<T>(
        &self,
        consume: impl FnOnce(&mut MutationOutcome) -> Result<T>,
    ) -> Result<T> {
        self.validate_current_use()?;
        self.ensure_outcome()?;
        let answer = {
            let mut outcome = self.outcome.borrow_mut();
            let outcome = outcome.as_mut().expect("mutation outcome constructed");
            debug_assert_eq!(outcome.authority, self.authority);
            debug_assert!(
                outcome.quality == MutationQuality::Completed || outcome.obligation.is_some()
            );
            certify_mutation_read(self.read_reuse, outcome.quality);
            consume(outcome)
        };
        self.validate_current_use()?;
        answer
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn operations_for_owners(
        &self,
        spelling: &str,
        owners: &[SemanticId],
    ) -> Result<Vec<OperationRow>> {
        self.with_outcome(|outcome| {
    let inventory = &outcome.rows;
    // Per-owner indices select spaces from the request's full inventory.
    let mut indices = Vec::new();
    for owner in owners {
        let space = Some(*owner);
        let cached = outcome.spaces.get(&space).cloned();
        let selected = if let Some(cached) = cached {
            cached
        } else {
            let mut containers = Vec::new();
            if let Some(ordinal) = owner.ordinal() {
                let selected_mount = super::super::SelectedMountTable::new(self.selection)
                    .mount_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
                let mount = self.selection
                    .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
                if super::super::python_demand::module_declaration_site(
                    self.selection.connection(),
                    mount.blob_id(),
                )?
                .is_some_and(|site| {
                    crate::analyzer::resolution::mounted_site_semantic(
                        selected_mount.fragment(),
                        site,
                    ) == *owner
                }) {
                    containers=self.selection.connection().prepare_cached(
                        "SELECT provider.container_path FROM python_unit_summary_providers provider
                         JOIN resolution_unit_summary_members member ON member.summary_id=provider.summary_id AND member.member_ordinal=provider.member_ordinal
 JOIN temp.selected_unit_member_mounts member_selected ON member_selected.summary_id=member.summary_id AND member_selected.member_ordinal=member.member_ordinal
                         WHERE provider.summary_id=?1 AND member_selected.blob_id=?2 AND provider.state IN ('selected','alternative')")?
                        .query_map(rusqlite::params![self.authority.summary,mount.blob_id()],|row|row.get::<_,String>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                }
            }
            let selected = inventory
                .iter()
                .enumerate()
                .filter(|(_, mutation)| {
                    mutation.classes.contains(owner)
                        || mutation
                            .containers
                            .iter()
                            .any(|container| containers.contains(container))
                })
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            outcome.spaces.insert(space, selected.clone());
            selected
        };
        indices.extend(selected);
    }
    indices.sort_unstable();
    indices.dedup();
    let operations = indices
        .into_iter()
        .map(|index| &inventory[index])
        .filter(|mutation| {
            mutation.matches_name(spelling)
                || mutation.replaces_instance_dict()
                || mutation.replaces_instance_class()
                || mutation.mutates_class_getattribute()
        })
        .map(|mutation| mutation.operation(owners, self.witness()))
        .collect::<Vec<_>>();
    Ok(operations)
        })
    }

    pub(in crate::analyzer::store::resolution_operation) fn parent_write_opens(
        &self,
    ) -> Result<(bool, bool)> {
        Ok(self.parent_write_opens_completed()?.unwrap_or((true, true)))
    }

    pub(in crate::analyzer::store::resolution_operation) fn parent_write_opens_completed(
        &self,
    ) -> Result<Option<(bool, bool)>> {
        self.validate_current_authority()?;
        if self.parent_outcome.borrow().is_none() {
            let construction = self.scan(MutationScan::Parent)?;
            *self.parent_outcome.borrow_mut() = Some(construction);
        } else {
            replay_mutation_statement(self.selection, PARENT_STRUCTURAL_MUTATIONS_SQL);
        }
        let outcome = self.parent_outcome.borrow();
        let outcome = outcome
            .as_ref()
            .expect("parent mutation outcome constructed");
        if outcome.quality != MutationQuality::Completed {
            self.read_reuse.refuse_read_reuse();
            return Ok(None);
        }
        let answer = {
            let mut bases_open = false;
            let mut entries_open = false;
            let mut assumed = 0;
            for row in outcome.rows.iter() {
                let literal = row.parent_write_kind().expect("parent candidate");
                let known = row.known_parent_receiver();
                if !literal && !known {
                    assumed += 1;
                    continue;
                }
                if row.matches_name(PARENT_ATTRIBUTE_NAMES[1]) {
                    entries_open = true;
                }
                // A class __dict__ is a read-only mappingproxy, so mapping
                // writes cannot replace __bases__.
                if matches!(row.form, 3 | 4) || !row.matches_name(PARENT_ATTRIBUTE_NAMES[0]) {
                    continue;
                }
                // A resolved class binding may have been replaced by a
                // decorator, so it cannot narrow the affected projections.
                bases_open = true;
            }
            tracing::debug!(
                assumed,
                "Python hierarchy assumed non-literal parent writes do not rewrite parents"
            );
            (bases_open, entries_open)
        };
        self.validate_current_authority()?;
        self.read_reuse.record_python_parent_write_opens(answer);
        self.validate_current_authority()?;
        Ok(Some(answer))
    }

    pub(crate) fn dynamic_receiver_obligation(&self) -> Result<Option<QueryObligation>> {
        self.with_outcome(|outcome| Ok(outcome.obligation.clone()))
    }

    /// Whether a retained write from any file can change what reading this name
    /// from the `builtins` module returns. That module has no container for
    /// `can_write`. A new `__class__` can intercept every read, and a write
    /// whose receiver is unknown might reach the module too.
    pub(in crate::analyzer::store::resolution_operation) fn builtin_written(
        &self,
        name: &str,
    ) -> Result<bool> {
        self.with_outcome(|outcome| {
            Ok(outcome.rows.iter().any(|row| {
                (row.builtins || row.open_receiver)
                    && (row.matches_name(name) || row.replaces_instance_class())
            }))
        })
    }

    /// Whether a retained write from any file can replace the module cell.
    pub(crate) fn module_cell_written(&self, container: &str, name: &str) -> Result<bool> {
        self.with_outcome(|outcome| {
            Ok(outcome
                .rows
                .iter()
                .any(|row| row.can_write(container, name)))
        })
    }

    pub(crate) fn class_member_may_be_mutated(
        &self,
        owners: &[SemanticId],
        name: &str,
    ) -> Result<bool> {
        self.with_outcome(|outcome| {
            Ok(outcome.rows.iter().any(|row| {
                owners
                    .iter()
                    .any(|owner| row.could_write_class_member(*owner, name))
            }))
        })
    }

    /// Whether a recorded write may replace the class entry `name` that a read
    /// finds. `owners` is the receiver's whole resolution order, and `runtime`
    /// says that the receiver is an instance. A write of a computed name through
    /// an unknown receiver is not counted: the query obligation reports it (#7362).
    pub(crate) fn class_entry_may_be_replaced(
        &self,
        owners: &[SemanticId],
        name: &str,
        runtime: bool,
    ) -> Result<bool> {
        self.with_outcome(|outcome| {
            Ok(outcome.quality != MutationQuality::Completed
                || outcome.rows.iter().any(|row| {
                    let named = row.matches_name(name);
                    let lookup = runtime
                        && (row.replaces_instance_dict()
                            || row.replaces_instance_class()
                            || row.mutates_class_getattribute());
                    let owned = (runtime || !row.instance_receiver)
                        && owners.iter().any(|owner| row.classes.contains(owner));
                    (owned && (named || lookup))
                        || (row.open_receiver && row.name_kind != 2 && named)
                }))
        })
    }

    fn class_objects_may_be_mutated(&self, owners: &[SemanticId]) -> Result<bool> {
        self.with_outcome(|outcome| {
            Ok(outcome
                .rows
                .iter()
                .any(|row| row.could_write_class_objects(owners)))
        })
    }

    pub(crate) fn preserves_import(
        &self,
        importer: &str,
        bound: &str,
        provider: &str,
        module: &str,
        member: &str,
    ) -> Result<bool> {
        self.with_outcome(|outcome| {
            Ok(!outcome.rows.iter().any(|mutation| {
                Self::may_replace_import(mutation, importer, bound, provider, module, member)
            }))
        })
    }

    fn may_replace_import(
        mutation: &StructuralMutation,
        importer: &str,
        bound: &str,
        provider: &str,
        module: &str,
        member: &str,
    ) -> bool {
        // External providers share an empty container. Only the module
        // spelling distinguishes a builtins member from other imports.
        let any_object = Self::may_write_any_object(mutation);
        let builtin_provider = module == "builtins" && mutation.builtins;
        mutation.can_write(importer, bound)
            || mutation.can_write(provider, member)
            || (any_object && (mutation.matches_name(bound) || mutation.matches_name(member)))
            || (builtin_provider && mutation.matches_name(member))
            || (mutation.replaces_instance_class()
                && (any_object
                    || builtin_provider
                    || mutation.containers.iter().any(|c| c == provider)))
            || ((mutation.builtins || any_object) && mutation.matches_name("__import__"))
    }

    fn may_write_any_object(mutation: &StructuralMutation) -> bool {
        mutation.open_receiver
            || (mutation.containers.is_empty() && mutation.classes.is_empty() && !mutation.builtins)
    }

    pub(in crate::analyzer::store) fn implicit_inputs_provider<'use_query>(
        &'use_query self,
        identities: &'use_query crate::analyzer::resolution::SelectedContextIdentities,
        declared_version: Option<(u16, u16)>,
    ) -> PythonImplicitInputProvider<'use_query, 'query, 'store> {
        PythonImplicitInputProvider {
            mutations: self,
            identities,
            declared_version,
        }
    }
}

pub(in crate::analyzer::store) struct PythonImplicitInputProvider<'use_query, 'query, 'store> {
    mutations: &'use_query PythonMutationQuery<'query, 'store>,
    identities: &'use_query crate::analyzer::resolution::SelectedContextIdentities,
    declared_version: Option<(u16, u16)>,
}

impl crate::analyzer::store::resolution_typed::SelectedImplicitInputProvider
    for PythonImplicitInputProvider<'_, '_, '_>
{
    fn environment(&self) -> i64 {
        self.mutations.authority.summary
    }

    fn declared_version(&self) -> Option<(u16, u16)> {
        self.declared_version
    }

    fn validate_current_use(
        &self,
        language: crate::analyzer::Language,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("implicit input read cancelled"));
        }
        if language == crate::analyzer::Language::Python {
            self.mutations.validate_current_authority()?;
        }
        Ok(())
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn workspace_module_may_shadow(
        &self,
        name: &str,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        self.validate_current_use(Language::Python, cancellation)?;
        self.mutations.validate_current_use()?;
        // _Py_subscript_generic obtains typing._GenericAlias through normal
        // import, despite using the interpreter's cached Generic object.
        self.mutations.selection.connection().prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM python_unit_summary_providers
             WHERE summary_id=?1 AND module_name=?2 AND state IN ('selected','alternative','open'))"
        )?.query_row(rusqlite::params![self.environment(), name], |row| row.get(0))
            .map_err(Into::into)
    }

    fn implicit_generic_factory_preserved(
        &self,
        factory: Option<SemanticId>,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        self.validate_current_use(Language::Python, cancellation)?;
        // CPython imports the factory by name; its implementation also reads
        // Generic and Protocol from typing globals. Reuse mutation authority
        // for both module bindings and the factory class object.
        for name in ["_GenericAlias", "Generic", "Protocol"] {
            if !self
                .mutations
                .preserves_import("typing", name, "typing", "typing", name)?
            {
                return Ok(false);
            }
        }
        Ok(!self
            .mutations
            .class_objects_may_be_mutated(&factory.into_iter().collect::<Vec<_>>())?)
    }

    fn read_inputs(
        &self,
        language: crate::analyzer::Language,
        owner: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<crate::analyzer::resolution::ImplicitBaseInputs>> {
        let Some(support) = crate::analyzer::store::store_language_support(language) else {
            return Ok(None);
        };
        support.selected_implicit_base_inputs(
            self.mutations.selection,
            self.identities,
            self.environment(),
            self.declared_version,
            owner,
            cancellation,
            self.mutations,
        )
    }
}

pub(in crate::analyzer::store::resolution_operation) struct OperationRow {
    witness: MutationWitness,
    mount: u32,
    instance_receiver: bool,
    decorated_receiver: bool,
    site: u32,
    pub(super) form: u8,
    pub(super) replaces_dict: bool,
    pub(super) replaces_class: bool,
    pub(super) receiver: Option<SemanticId>,
    owners: std::rc::Rc<[SemanticId]>,
}
impl OperationRow {
    fn validate(&self, rules: &PythonRules<'_, '_, '_>) -> Result<()> {
        rules.mutations.validate_witness(&self.witness)
    }
    // These are work seeds only. The fallible proof consumers validate the
    // operation witness before interpreting a dependency as authority.
    pub fn universe_prerequisites(&self) -> impl Iterator<Item = SemanticId> {
        self.receiver.into_iter()
    }
}

fn fixed_owner(ready: &ReadySelectedResolution<'_, '_>, owner: SemanticId) -> bool {
    if owner.shared_name_id().is_none() {
        return false;
    }
    brokk_bifrost_python::intrinsics::BUILTINS
        .iter()
        .any(|entry| {
            brokk_bifrost_python::intrinsics::has_fixed_value_class_surface(entry.qualified_name)
                && builtin(ready, entry.name) == Some(owner)
        })
}

/// All rows die with the member/root request. No solved-owner index is built.
pub(in crate::analyzer::store::resolution_operation) fn source_rows(
    rules: &super::super::python_demand::PythonRules<'_, '_, '_>,
    spelling: &str,
    owners: &[SemanticId],
) -> Result<Read<Vec<OperationRow>>> {
    let operations = rules.mutations.operations_for_owners(spelling, owners)?;
    rules.observations.borrow_mut().push(format!(
        "dynamic structural name={spelling:?} rows={} owners={owners:?}",
        operations.len()
    ));
    Ok(Read::ready(operations))
}

pub(in crate::analyzer::store::resolution_operation) fn instance_replacement_reason(
    row: &OperationRow,
    reference: SemanticId,
) -> ResolutionIncompleteReason {
    ResolutionIncompleteReason::UnsupportedSemantic(row.receiver.unwrap_or(reference))
}

/// Collect proven instance `__class__` replacements across every non-fixed
/// owner of a runtime `super()` lookup, independent of which owners declare
/// the requested member spelling.
pub(in crate::analyzer::store::resolution_operation) fn super_class_replacements(
    rules: &super::super::python_demand::PythonRules<'_, '_, '_>,
    reference: SemanticId,
    query_obligations: &std::cell::RefCell<
        crate::analyzer::resolution::query_obligations::NodeQueryObligations,
    >,
    spelling: &str,
    owners: &[SemanticId],
) -> Result<Read<Vec<(OperationRow, ResolutionCompletion)>>> {
    let owners: Vec<SemanticId> = owners
        .iter()
        .copied()
        .filter(|owner| !fixed_owner(rules.ready, *owner))
        .collect();
    if owners.is_empty() {
        return Ok(Read::ready(Vec::new()));
    }
    rules.record_dynamic_receiver_scope(reference, query_obligations)?;
    let rows = rules.mutations.operations_for_owners(spelling, &owners)?;
    let mut replacements = Vec::new();
    for row in rows {
        if !rules.session.scope_step() || rules.cancellation.is_cancelled() {
            return Ok(Read::Cancelled(ResolutionCompletion::Complete));
        }
        if !row.replaces_class {
            continue;
        }
        if let OperationProof::Instance(effect) = prove(rules, &row, &[])? {
            replacements.push((row, effect));
        }
    }
    Ok(Read::ready(replacements))
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(super) fn lookup_spelling(rules: &PythonRules<'_, '_, '_>, name: SemanticId) -> Result<String> {
    let identity = name
        .shared_name_id()
        .and_then(|id| rules.ready.shared_names().to_persisted(id))
        .expect("selected member name is persisted");
    Ok(rules
        .ready
        .inventory
        .connection()
        .prepare_cached("SELECT spelling FROM resolution_identities WHERE id=?1")?
        .query_row([identity.get()], |row| row.get(0))?)
}

/// Only mutations of this owner and the requested spelling affect this read.
/// The shared MRO cursor applies this at every visited ancestor.
pub(super) fn attribute_rows(
    half: &PythonMemberContext<'_, '_, '_>,
    owner: SemanticId,
    spelling: &str,
) -> Result<Read<Vec<OperationRow>>> {
    if fixed_owner(half.rules.ready, owner) {
        return Ok(Read::ready(Vec::new()));
    }
    half.rules
        .record_dynamic_receiver_scope(half.reference, half.query_obligations)?;
    source_rows(half.rules, spelling, &[owner])
}

pub(super) fn owner_rows(
    half: &PythonMemberContext<'_, '_, '_>,
    spelling: &str,
    owner: SemanticId,
) -> Result<Read<Vec<OperationRow>>> {
    if fixed_owner(half.rules.ready, owner) {
        return Ok(Read::ready(Vec::new()));
    }
    half.rules
        .record_dynamic_receiver_scope(half.reference, half.query_obligations)?;
    source_rows(half.rules, spelling, &[owner])
}

pub(in crate::analyzer::store::resolution_operation) fn universe_rows(
    rules: &super::super::python_demand::PythonRules<'_, '_, '_>,
    reference: SemanticId,
    spelling: &str,
) -> Result<Read<Vec<OperationRow>>> {
    rules.mutations.with_outcome(|outcome| {
        let inventory = &outcome.rows;
        outcome.spaces.entry(None).or_insert_with(|| {
            inventory
                .iter()
                .enumerate()
                .filter(|(_, mutation)| mutation.builtins)
                .map(|(index, _)| index)
                .collect()
        });
        let spaces = &outcome.spaces;
        let operations = spaces[&None]
            .iter()
            .map(|index| &inventory[*index])
            .filter(|mutation| mutation.matches_name(spelling))
            .map(|mutation| mutation.operation(&[], rules.mutations.witness()))
            .collect::<Vec<_>>();
        rules.observations.borrow_mut().push(format!(
            "universe structural name={spelling:?} operations={}",
            operations.len()
        ));
        let _ = reference;
        Ok(Read::ready(operations))
    })
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(super) fn late_inventory(
    half: &PythonMemberContext<'_, '_, '_>,
    context: &MemberAccessContext<'_>,
    owners: &[SemanticId],
    name: SemanticId,
) -> Result<Read<Vec<PythonMemberRow>>> {
    let owners = owners
        .iter()
        .copied()
        .filter(|owner| !fixed_owner(half.rules.ready, *owner))
        .collect::<Vec<_>>();
    if owners.is_empty() {
        return Ok(Read::ready(Vec::new()));
    }
    let identity = name
        .shared_name_id()
        .and_then(|id| half.rules.ready.shared_names().to_persisted(id));
    let spelling: String = if let Some(identity) = identity {
        half.rules
            .ready
            .inventory
            .connection()
            .prepare_cached("SELECT spelling FROM resolution_identities WHERE id=?1")?
            .query_row([identity.get()], |row| row.get(0))?
    } else if let Some(spelling) = half
        .rules
        .probe_spellings
        .borrow()
        .iter()
        .find_map(|(lookup, spelling)| (*lookup == name).then(|| spelling.clone()))
    {
        spelling
    } else {
        return Ok(Read::Ready {
            value: Vec::new(),
            completion: ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(context.reference),
            ]),
        });
    };
    // source_rows reads selected text-keyed operations and structural Any names.
    Ok(match source_rows(half.rules, &spelling, &owners)? {
        Read::Ready { value, completion } => Read::Ready {
            value: value.into_iter().map(PythonMemberRow::Operation).collect(),
            completion,
        },
        Read::Cancelled(completion) => Read::Cancelled(completion),
        Read::Unavailable { reason, completion } => Read::Unavailable { reason, completion },
    })
}

pub(in crate::analyzer::store::resolution_operation) enum OperationProof {
    Reference(DemandReferenceKey),
    Instance(ResolutionCompletion),
    Possible {
        class_object: bool,
        completion: ResolutionCompletion,
    },
}

/// The possible values of the receiver reference's projected frontiers, and
/// whether every frontier is complete.
fn receiver_values(
    selected: &FactResolutionAnswer,
    receiver: SemanticId,
) -> (Vec<ResolutionSlotValue>, bool) {
    let mut values = Vec::new();
    let mut complete = true;
    for projection in selected
        .projections()
        .iter()
        .filter(|projection| projection.reference() == receiver)
    {
        for frontier in selected
            .projected_frontiers()
            .iter()
            .filter(|frontier| frontier.slot() == projection.output_slot())
        {
            complete &= frontier.completion() == &ResolutionCompletion::Complete;
            values.extend(frontier.possible_values().iter().copied());
        }
    }
    (values, complete)
}

/// A selected declaration or a complete TypeObject frontier proves a class
/// object. Runtime(C) never proves a write to C's class dictionary.
pub(in crate::analyzer::store::resolution_operation) fn prove(
    rules: &super::super::python_demand::PythonRules<'_, '_, '_>,
    row: &OperationRow,
    answers: &[(DemandReferenceKey, &FactResolutionAnswer)],
) -> Result<OperationProof> {
    row.validate(rules)?;
    if !matches!(row.form, 0..=7) {
        return Err(StoreError::corrupt(format!(
            "invalid Python member operation form {}",
            row.form
        )));
    }
    if row.instance_receiver {
        return Ok(OperationProof::Instance(ResolutionCompletion::Complete));
    }
    let answer = |reference| {
        answers
            .iter()
            .find(|(key, _)| key.reference == reference)
            .map(|(_, answer)| *answer)
    };
    // A decorated method's first parameter is an instance only when its
    // typed receiver proves one. The write is then an instance write; any
    // other answer keeps the possible class-object write (#22038).
    if row.decorated_receiver
        && let Some(receiver) = row.receiver
    {
        let Some(selected) = answer(receiver) else {
            return Ok(OperationProof::Reference(DemandReferenceKey::caller(
                receiver,
            )));
        };
        let (values, complete) = receiver_values(selected, receiver);
        if selected.completion() == &ResolutionCompletion::Complete
            && complete
            && !values.is_empty()
            && values
                .iter()
                .all(|value| matches!(value, ResolutionSlotValue::Runtime { .. }))
        {
            return Ok(OperationProof::Instance(ResolutionCompletion::Complete));
        }
    }
    Ok(OperationProof::Possible {
        class_object: true,
        completion: ResolutionCompletion::Complete,
    })
}

pub(super) fn replies(
    input: AccessRowInput<'_>,
) -> Vec<(DemandReferenceKey, &FactResolutionAnswer)> {
    match input {
        AccessRowInput::Start => Vec::new(),
        AccessRowInput::Replies(replies) => replies
            .iter()
            .filter_map(|reply| match reply {
                AccessPrerequisiteReply::Reference { key, answer } => Some((*key, answer.as_ref())),
                _ => None,
            })
            .collect(),
    }
}

pub(super) fn classify(
    half: &PythonMemberContext<'_, '_, '_>,
    context: &MemberAccessContext<'_>,
    row: &OperationRow,
    input: AccessRowInput<'_>,
) -> Result<AccessRowPoll> {
    row.validate(half.rules)?;
    // An instance dictionary cannot replace a class-object attribute. Runtime
    // reads retain the possible shadow unless their receiver is proved disjoint.
    if row.instance_receiver
        && !half.member_values.is_empty()
        && half
            .member_values
            .iter()
            .all(|value| matches!(value, ResolutionSlotValue::TypeObject(_, _)))
    {
        return Ok(AccessRowPoll::Observed(ResolutionCompletion::Complete));
    }
    let completion = match prove(half.rules, row, &replies(input))? {
        OperationProof::Reference(key) => return Ok(AccessRowPoll::Reference(key)),
        OperationProof::Instance(_)
            if half.super_cursor.is_some()
                && (!row.replaces_class
                    || half
                        .member_values
                        .iter()
                        .all(|value| matches!(value, ResolutionSlotValue::TypeObject(_, _)))) =>
        {
            return Ok(AccessRowPoll::Observed(ResolutionCompletion::Complete));
        }
        OperationProof::Instance(completion) | OperationProof::Possible { completion, .. } => {
            completion.combine(&ResolutionCompletion::incomplete([
                instance_replacement_reason(row, context.reference),
            ]))
        }
    };
    for owner in row.owners.iter() {
        half.member_observations
            .borrow_mut()
            .push(HierarchyProviderObservation {
                provider: HierarchyProviderKey::source(
                    *owner,
                    context.lookup,
                    context.namespace,
                    HierarchyProviderAuthority::Context {
                        mount: row.mount,
                        version: crate::analyzer::store::python_binding_rows::NATIVE_SOURCE_FORMAT,
                        order: row.site,
                        blob: None,
                    },
                    HierarchyProviderOperand::CandidateInventory,
                    half.reference,
                    context.step as u32,
                ),
                visit: HierarchyProviderVisit::Observed,
                completion: completion.clone(),
                inventory_complete: Some(false),
            });
    }
    receipt(half.rules, row, false)?;
    Ok(AccessRowPoll::Observed(completion))
}

pub(super) fn observe_access(
    half: &PythonMemberContext<'_, '_, '_>,
    context: &MemberAccessContext<'_>,
    row: &OperationRow,
    owner: SemanticId,
    target: SemanticId,
    completion: &ResolutionCompletion,
) -> Result<()> {
    row.validate(half.rules)?;
    half.member_observations
        .borrow_mut()
        .push(HierarchyProviderObservation {
            provider: HierarchyProviderKey::source(
                owner,
                context.lookup,
                context.namespace,
                HierarchyProviderAuthority::Context {
                    mount: row.mount,
                    version: crate::analyzer::store::python_binding_rows::NATIVE_SOURCE_FORMAT,
                    order: row.site,
                    blob: None,
                },
                HierarchyProviderOperand::Access { target },
                context.reference,
                context.step as u32,
            ),
            visit: HierarchyProviderVisit::Observed,
            completion: completion.combine(&ResolutionCompletion::incomplete([
                instance_replacement_reason(row, context.reference),
            ])),
            inventory_complete: None,
        });
    Ok(())
}

pub(in crate::analyzer::store::resolution_operation) fn receipt(
    rules: &super::super::python_demand::PythonRules<'_, '_, '_>,
    row: &OperationRow,
    confirmed: bool,
) -> Result<()> {
    row.validate(rules)?;
    rules.observations.borrow_mut().push(format!("dynamic operation mount={} site={} receiver={:?} possible-replacement=true class-object-confirmed={confirmed} target-retained=true",row.mount,row.site,row.receiver));
    Ok(())
}

/// One query's retained reflective writes. Binding selection, rather than typed
/// evaluation, identifies imports and direct assignment aliases of module objects.
/// Nothing in this inventory survives the request.
#[derive(Clone, Debug)]
pub(in crate::analyzer::store) struct StructuralMutation {
    pub containers: Vec<String>,
    classes: Vec<SemanticId>,
    builtins: bool,
    open_receiver: bool,
    instance_receiver: bool,
    /// Every receiver alias is a first parameter of a decorated method (or a
    /// plain instance method): whether it is an instance is decided by the
    /// typed receiver, never by the decorator's spelling (#22038).
    decorated_receiver: bool,
    mount: u32,
    site: u32,
    form: u8,
    pub receiver_kind: &'static str,
    receiver: Option<SemanticId>,
    names: Vec<String>,
    name_kind: u8,
}
// Assigning __class__ changes an object's type or a class's metaclass; it
// does not change any class's bases or MRO.
const PARENT_ATTRIBUTE_NAMES: [&str; 2] = ["__bases__", "__mro_entries__"];

impl StructuralMutation {
    fn known_parent_receiver(&self) -> bool {
        // A custom decorator can turn a method into a staticmethod; its first
        // parameter is then not necessarily a receiver of the declaring class.
        !self.open_receiver
            && !self.classes.is_empty()
            && !matches!(self.receiver_kind, "method_receiver" | "class_receiver")
    }

    fn parent_write_kind(&self) -> Option<bool> {
        // Getattr is read-only. Mapping writes can affect __mro_entries__
        // on a base object but cannot replace a class's __bases__.
        if !matches!(self.form, 1..=7) {
            return None;
        }
        let names = if matches!(self.form, 3 | 4) {
            &PARENT_ATTRIBUTE_NAMES[1..]
        } else {
            &PARENT_ATTRIBUTE_NAMES[..]
        };
        match self.name_kind {
            0 => self
                .names
                .iter()
                .any(|name| names.contains(&name.as_str()))
                .then_some(true),
            1 => self
                .names
                .iter()
                .any(|prefix| names.iter().any(|name| name.starts_with(prefix)))
                .then_some(false),
            2 => Some(false),
            _ => None,
        }
    }
    pub(in crate::analyzer::store::resolution_operation) fn could_write_class_member(
        &self,
        owner: SemanticId,
        name: &str,
    ) -> bool {
        self.matches_name(name) && self.could_write_class_objects(&[owner])
    }

    fn could_write_class_objects(&self, owners: &[SemanticId]) -> bool {
        self.open_receiver || owners.iter().any(|owner| self.classes.contains(owner))
    }

    fn operation(&self, owners: &[SemanticId], witness: MutationWitness) -> OperationRow {
        OperationRow {
            witness,
            mount: self.mount,
            site: self.site,
            form: self.form,
            replaces_dict: self.replaces_instance_dict(),
            replaces_class: self.replaces_instance_class(),
            instance_receiver: self.instance_receiver,
            decorated_receiver: self.decorated_receiver,
            receiver: self.receiver,
            owners: std::rc::Rc::from(owners),
        }
    }

    pub fn can_write(&self, container: &str, name: &str) -> bool {
        self.containers
            .iter()
            .any(|candidate| candidate == container)
            && self.matches_name(name)
    }
    pub(in crate::analyzer::store::resolution_operation) fn matches_name(
        &self,
        name: &str,
    ) -> bool {
        self.name_kind == 2
            || self.names.iter().any(|candidate| {
                if self.name_kind == 1 {
                    name.starts_with(candidate)
                } else {
                    name == candidate
                }
            })
    }
    fn replaces_instance_dict(&self) -> bool {
        !matches!(self.form, 3 | 4) && self.matches_name("__dict__")
    }
    fn replaces_instance_class(&self) -> bool {
        !matches!(self.form, 3 | 4) && self.matches_name("__class__")
    }
    fn mutates_class_getattribute(&self) -> bool {
        !self.instance_receiver
            && !matches!(self.form, 3 | 4)
            && self.matches_name("__getattribute__")
    }
}

// Alternatives join by openness, independent of the alias worklist order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum StructuralReceiverKind {
    MethodReceiver,
    ClassReceiver,
    Parameter,
    Attribute,
    UnresolvedName,
}

fn instance_only_receiver(
    kind: Option<StructuralReceiverKind>,
    non_instance: bool,
    open: bool,
    has_receiver: bool,
) -> bool {
    !non_instance && !open && has_receiver && kind == Some(StructuralReceiverKind::MethodReceiver)
}

/// How the first parameter of one method row receives its receiver.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ParameterReceiverRole {
    /// An ordinary instance method: its first parameter is the instance.
    Instance,
    /// A property-like or unmodelled decorated method: the decorator's
    /// spelling proves nothing, so only the typed receiver can say.
    Decorated,
    /// Any other receiver: a classmethod candidate or a descriptor hook.
    ClassLike,
}

impl ParameterReceiverRole {
    fn of(kind: i64) -> Self {
        use crate::analyzer::store::python_member_rows::member_role_code;
        use brokk_bifrost_core::analyzer::resolution_facts::PythonNativeMemberRole as Role;
        if kind == member_role_code(Role::OrdinaryFunction) {
            Self::Instance
        } else if kind == member_role_code(Role::PropertyCandidate)
            || kind == member_role_code(Role::Unknown)
        {
            Self::Decorated
        } else {
            Self::ClassLike
        }
    }
}

/// Folds one parameter's owners into a receiver alias walk. A decorated owner
/// keeps the class-receiver kind but does not by itself make the receiver
/// non-instance: the typed receiver decides.
fn note_parameter_receiver(
    owners: Vec<(SemanticId, ParameterReceiverRole)>,
    open_receiver: &mut bool,
    non_instance_receiver: &mut bool,
    decorated_parameter: &mut bool,
    receiver_kind: &mut Option<StructuralReceiverKind>,
    classes: &mut Vec<SemanticId>,
) {
    *open_receiver |= owners.is_empty();
    *non_instance_receiver |= owners.is_empty()
        || owners
            .iter()
            .any(|(_, role)| *role == ParameterReceiverRole::ClassLike);
    *decorated_parameter |= owners
        .iter()
        .any(|(_, role)| *role == ParameterReceiverRole::Decorated);
    *receiver_kind = (*receiver_kind).max(Some(if owners.is_empty() {
        StructuralReceiverKind::Parameter
    } else if owners
        .iter()
        .all(|(_, role)| *role == ParameterReceiverRole::Instance)
    {
        StructuralReceiverKind::MethodReceiver
    } else {
        StructuralReceiverKind::ClassReceiver
    }));
    classes.extend(owners.into_iter().map(|(owner, _)| owner));
}

impl StructuralReceiverKind {
    fn label(self) -> &'static str {
        match self {
            Self::MethodReceiver => "method_receiver",
            Self::ClassReceiver => "class_receiver",
            Self::Parameter => "parameter",
            Self::Attribute => "attribute",
            Self::UnresolvedName => "unresolved_name",
        }
    }
}

/// The writes, as indexes of the scan's rows, whose receiver name was bound to
/// each class statement, by its mount and site.
type ClassWrites = std::collections::BTreeMap<(u32, u32), Vec<usize>>;

struct DecoratedClass<'a> {
    /// The imports that keep the declared class while no write replaces them,
    /// or `None` when some decorator is not proven to keep it.
    kept_by: Option<Vec<crate::analyzer::store::python_member_rows::PythonImportCandidate>>,
    writes: &'a [usize],
}

/// Classes, as indexes, by an attribute name that their decorators read.
type ClassesByName<'a> = std::collections::BTreeMap<&'a str, Vec<usize>>;

/// Moves the classes of every name that `write` matches out of `cells`: the
/// reverse of [`StructuralMutation::matches_name`]. False when `step` refused.
fn take_matching_classes(
    write: &StructuralMutation,
    cells: &mut ClassesByName<'_>,
    taken: &mut Vec<usize>,
    step: &mut impl FnMut() -> bool,
) -> bool {
    let names = write
        .names
        .iter()
        .map(|name| (name.as_str(), write.name_kind == 1));
    // A computed name matches as the empty prefix does.
    let computed = (write.name_kind == 2).then_some(("", true));
    for (name, prefix) in names.chain(computed) {
        if !step() {
            return false;
        }
        while let Some(cell) = cells
            .range::<str, _>((std::ops::Bound::Included(name), std::ops::Bound::Unbounded))
            .next()
            .map(|(&cell, _)| cell)
            .filter(|&cell| cell == name || (prefix && cell.starts_with(name)))
        {
            for class in cells.remove(cell).unwrap_or_default() {
                if !step() {
                    return false;
                }
                taken.push(class);
            }
        }
    }
    true
}

// Both authored references and imported module cells use the same bounded
// binding-row walk. A module cell must select its reaching bindings too: an
// old class declaration alone does not identify a subsequently rebound import.
#[derive(Clone, PartialEq, Eq, Hash)]
enum StructuralAlias {
    Reference(i64, u32, u32),
    ModuleCell(i64, u32, String),
}

#[cfg(test)]
fn structural_mutations(
    selection: &crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'_>,
    summary: i64,
    profile: super::super::python_lexical::PythonBindingProfile,
    session: &ResolutionSession,
    cancellation: &CancellationToken,
    load_binding_rows: impl FnMut(
        i64,
    ) -> Result<
        Option<
            brokk_bifrost_core::retention_budget::BudgetedValue<
                crate::analyzer::store::python_binding_rows::PythonBindingRows,
            >,
        >,
    >,
) -> Result<std::rc::Rc<[StructuralMutation]>> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("module mutation scan cancelled"));
    }
    // #9575: no result reuse without a receipt covering every selected read.
    let (rows, _, _) = read_structural_mutations(
        selection,
        summary,
        profile,
        session,
        cancellation,
        ALL_STRUCTURAL_MUTATIONS_SQL,
        load_binding_rows,
    )?;
    Ok(rows.into())
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn read_structural_mutations(
    selection: &crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'_>,
    summary: i64,
    profile: super::super::python_lexical::PythonBindingProfile,
    session: &ResolutionSession,
    cancellation: &CancellationToken,
    sql: &str,
    mut load_binding_rows: impl FnMut(
        i64,
    ) -> Result<
        Option<
            brokk_bifrost_core::retention_budget::BudgetedValue<
                crate::analyzer::store::python_binding_rows::PythonBindingRows,
            >,
        >,
    >,
) -> Result<(Vec<StructuralMutation>, MutationQuality, ClassWrites)> {
    use super::super::python_lexical::{self, PythonBindingProofs};
    use crate::analyzer::resolution::temporal_binding::SessionBudget;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionBindingEventKind;
    crate::analyzer::store::resolution::with_resolution_read_progress_handler(
        selection.connection(),
        cancellation,
        |connection| {
            let mut statement = connection.prepare_cached(sql)?;
            let parameters = rusqlite::params![
                summary,
                crate::analyzer::store::python_binding_rows::NATIVE_SOURCE_FORMAT
            ];
            let rows = statement
                .query_map(parameters, |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<u32>>(1)?,
                        row.get::<_, Option<u32>>(2)?,
                        row.get::<_, u8>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, u32>(5)?,
                        row.get::<_, u32>(6)?,
                        row.get::<_, u8>(7)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut result = Vec::new();
            let mut class_writes = ClassWrites::new();
            let mut quality = MutationQuality::Completed;
            // Full results of binding-row reads are held for this scan only.
            let mut bindings = HashMap::default();
            let mut parameter_owners = HashMap::default();
            // The selected mounts and summary stay fixed for this mutation scan.
            let mut selected_import_containers =
                crate::analyzer::store::selected_read_memo::RequestReadCache::<
                    (i64, i64, u32, u32),
                    Vec<String>,
                >::default();
            let mut parameter_classes =
                |blob: i64,
                 mount: u32,
                 parameter: u32|
                 -> Result<Vec<(SemanticId, ParameterReceiverRole)>> {
                    let key = (blob, mount, parameter);
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        parameter_owners.entry(key)
                    {
                        // kind=2 is StaticMethodCandidate: its first argument is not self/cls.
                        let owners=connection.prepare_cached(
                        "SELECT owner.semantic_key,role.kind FROM python_member_member_roles role
                         JOIN resolution_semantic_sites owner ON owner.blob_id=role.blob_id AND owner.source_site=role.owner AND owner.semantic_role='definition'
                         WHERE role.blob_id=?1 AND role.receiver_parameter=?2 AND role.kind<>2")?
                        .query_map(rusqlite::params![blob,parameter],|row|Ok((SemanticId::local(mount,row.get(0)?),ParameterReceiverRole::of(row.get::<_,i64>(1)?))))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                        entry.insert(owners);
                    }
                    Ok(parameter_owners[&key].clone())
                };

            for (blob, receiver, slot, name_kind, names, mount, site, form) in rows {
                if !matches!(form, 0..=7) {
                    return Err(StoreError::corrupt(format!(
                        "invalid Python structural mutation form {form}"
                    )));
                }
                if cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("module mutation scan cancelled"));
                }
                let mut containers = Vec::new();
                let mut classes = Vec::new();
                let mut builtins = false;
                let mut open_receiver = false;
                let mut non_instance_receiver = false;
                let mut decorated_parameter = false;
                let mut receiver_kind = None;
                if let Some(receiver) = receiver {
                    let mut pending = vec![StructuralAlias::Reference(blob, mount, receiver)];
                    let mut visited = HashSet::default();
                    while let Some(alias) = pending.pop() {
                        // Bound alias traversal independently of the evaluator's round budget.
                        if visited.len() >= 64 || !visited.insert(alias.clone()) {
                            receiver_kind =
                                receiver_kind.max(Some(StructuralReceiverKind::UnresolvedName));
                            open_receiver = true;
                            continue;
                        }
                        let (blob, mount, reference, cell) = match alias {
                            StructuralAlias::Reference(blob, mount, reference) => {
                                (blob, mount, Some(reference), None)
                            }
                            StructuralAlias::ModuleCell(blob, mount, name) => {
                                (blob, mount, None, Some(name))
                            }
                        };
                        let lookup = if let Some(name) = &cell {
                            Some((name.clone(), false))
                        } else {
                            connection.prepare_cached("SELECT name.spelling, EXISTS(SELECT 1 FROM resolution_qualified_routes q
                      WHERE q.blob_id=site.blob_id AND q.reference=site.semantic_key)
                     FROM resolution_semantic_sites site
                     JOIN resolution_reference_lookup_identities lookup ON lookup.blob_id=site.blob_id AND lookup.semantic_key=site.semantic_key
                     JOIN resolution_identities name ON name.id=lookup.identity_id
                     WHERE site.blob_id=?1 AND site.source_site=?2 AND site.semantic_role='reference'")?.query_row(
                    rusqlite::params![blob, reference], |row| Ok((row.get::<_,String>(0)?,row.get::<_,bool>(1)?))
                ).optional()?
                        };
                        let Some((name, qualified)) = lookup else {
                            receiver_kind =
                                receiver_kind.max(Some(StructuralReceiverKind::UnresolvedName));
                            open_receiver = true;
                            continue;
                        };
                        if qualified {
                            receiver_kind =
                                receiver_kind.max(Some(StructuralReceiverKind::Attribute));
                            open_receiver = true;
                            continue;
                        }
                        if let std::collections::hash_map::Entry::Vacant(entry) =
                            bindings.entry(blob)
                        {
                            let Some(rows) = load_binding_rows(blob)? else {
                                return Err(if cancellation.is_cancelled() {
                                    StoreError::cancelled("module mutation binding read cancelled")
                                } else {
                                    StoreError::missing_required_source_facts(format!(
                                        "module mutation binding source unavailable for blob {blob}"
                                    ))
                                });
                            };
                            entry.insert(rows);
                        }
                        let rows = &bindings[&blob];
                        let proofs = PythonBindingProofs {
                            conditional_imports: rows
                                .imports
                                .iter()
                                .map(|import| import.import_site.get())
                                .collect(),
                            ..Default::default()
                        };
                        if let Some(parameter) = reference
                            .and_then(|reference| {
                                python_lexical::fixed_parameter(rows, reference, &name, &proofs)
                            })
                            .and_then(|event| event.authored)
                        {
                            let owners = parameter_classes(blob, mount, parameter)?;
                            note_parameter_receiver(
                                owners,
                                &mut open_receiver,
                                &mut non_instance_receiver,
                                &mut decorated_parameter,
                                &mut receiver_kind,
                                &mut classes,
                            );
                            continue;
                        }
                        let mut state = if let Some(reference) = reference {
                            let Some(state) = python_lexical::lexical_selection(
                                rows, reference, &name, profile, proofs,
                            ) else {
                                receiver_kind =
                                    receiver_kind.max(Some(StructuralReceiverKind::UnresolvedName));
                                open_receiver = true;
                                continue;
                            };
                            state
                        } else {
                            let scope = rows
                                .scopes
                                .iter()
                                .find(|scope| scope.parent.is_none())
                                .expect("module root")
                                .scope;
                            python_lexical::module_selection(rows, scope, &name, profile, proofs)
                        };
                        let mut budget = SessionBudget {
                            session,
                            cancellation,
                        };
                        if cell.is_some() {
                            let scope = rows
                                .scopes
                                .iter()
                                .find(|scope| scope.parent.is_none())
                                .expect("module root")
                                .scope;
                            python_lexical::lexical_tier(&mut state, rows, scope, &mut budget);
                        } else {
                            python_lexical::select_lexical(
                                &mut state,
                                rows,
                                &mut budget,
                                cancellation,
                            )?;
                        }
                        if let Some(stop) = state.selection.stopped {
                            quality = MutationQuality::Stopped(stop);
                            receiver_kind =
                                receiver_kind.max(Some(StructuralReceiverKind::UnresolvedName));
                            open_receiver = true;
                            continue;
                        }
                        non_instance_receiver |= !state.selection.residual.is_empty()
                            || !state.selection.unbound.is_empty();
                        if state.selection.selected.is_empty() {
                            non_instance_receiver = true;
                            if name == "__builtins__" {
                                builtins = true;
                            } else {
                                receiver_kind =
                                    receiver_kind.max(Some(StructuralReceiverKind::UnresolvedName));
                                open_receiver = true;
                            }
                        }
                        if state.selection.open {
                            receiver_kind =
                                receiver_kind.max(Some(StructuralReceiverKind::UnresolvedName));
                            open_receiver = true;
                        }
                        for selected in &state.selection.selected {
                            let Some(event) = rows
                                .events
                                .iter()
                                .find(|event| event.event == selected.occurrence)
                            else {
                                receiver_kind =
                                    receiver_kind.max(Some(StructuralReceiverKind::UnresolvedName));
                                open_receiver = true;
                                continue;
                            };
                            match event.kind {
                        ResolutionBindingEventKind::Import => {
                            non_instance_receiver = true;
                            for import in rows.imports.iter().filter(|import| import.binding_event == Some(event.event)) {
                                let key = (summary, blob, import.import_site.get(), mount);
                                let selected = if let Some(cached) = selected_import_containers.get(&key) {
                                    cached.clone()
                                } else {
                                    // Bind one authored import before visiting providers. Otherwise the
                                    // planner can multiply every provider by every import in the summary.
                                    let selected = connection.prepare_cached(
                                    PYTHON_STRUCTURAL_IMPORT_CONTAINERS_SQL
                                    )?.query_map(rusqlite::params![summary,blob,import.import_site.get(),mount], |row| row.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
                                    selected_import_containers.insert(key, selected.clone());
                                    selected
                                };
                                let has_containers = !selected.is_empty();
                                containers.extend(selected);
                                let imported_builtins = connection.prepare_cached(PYTHON_STRUCTURAL_IMPORTED_BUILTINS_SQL)?.query_row(
                                    rusqlite::params![summary,blob,import.import_site.get(),mount], |row|row.get::<_,bool>(0))?;
                                let cells=connection.prepare_cached(
                                    PYTHON_STRUCTURAL_IMPORTED_CELLS_SQL)?
                                    .query_map(rusqlite::params![summary,blob,import.import_site.get(),mount],|row|Ok(StructuralAlias::ModuleCell(row.get(0)?,row.get(1)?,row.get(2)?)))?
                                    .collect::<rusqlite::Result<Vec<_>>>()?;
                                if !has_containers && !imported_builtins && cells.is_empty() {
                                    receiver_kind = receiver_kind.max(Some(StructuralReceiverKind::UnresolvedName));
                                    open_receiver = true;
                                }
                                builtins |= imported_builtins;
                                pending.extend(cells);
                            }
                        }
                        ResolutionBindingEventKind::Assign => {
                            if let Some(source) = connection.prepare_cached("SELECT source_reference FROM resolution_binding_events WHERE blob_id=?1 AND event=?2")?.query_row(
                                rusqlite::params![blob,event.event], |row| row.get::<_,Option<u32>>(0)
                            )? { pending.push(StructuralAlias::Reference(blob,mount,source)); }
                            else {
                                receiver_kind = receiver_kind.max(Some(StructuralReceiverKind::UnresolvedName));
                                open_receiver = true;
                            }
                        }
                        ResolutionBindingEventKind::Class => {
                            non_instance_receiver = true;
                            if let Some(authored)=event.authored
                                && let Some(key)=connection.prepare_cached("SELECT semantic_key FROM resolution_semantic_sites WHERE blob_id=?1 AND source_site=?2 AND semantic_role='definition'")?.query_row(
                                    rusqlite::params![blob,authored],|row|row.get::<_,u32>(0)).optional()? {
                                classes.push(SemanticId::local(mount,key));
                                class_writes.entry((mount,authored)).or_default().push(result.len());
                            } else {
                                receiver_kind = receiver_kind.max(Some(StructuralReceiverKind::UnresolvedName));
                                open_receiver = true;
                            }
                        }
                        ResolutionBindingEventKind::Parameter => {
                            let owners = if let Some(authored) = event.authored {
                                parameter_classes(blob, mount, authored)?
                            } else {
                                Vec::new()
                            };
                            note_parameter_receiver(
                                owners,
                                &mut open_receiver,
                                &mut non_instance_receiver,
                                &mut decorated_parameter,
                                &mut receiver_kind,
                                &mut classes,
                            );
                        },
                        _ => {
                            receiver_kind = receiver_kind.max(Some(StructuralReceiverKind::UnresolvedName));
                            open_receiver = true;
                        }
                    }
                        }
                    }
                }
                if (1..=7).contains(&form) && receiver.is_none() {
                    // An authored write with no selected receiver cannot be
                    // proved disjoint from a queried class. This includes
                    // computed patch paths, which have no receiver slot.
                    open_receiver = true;
                }
                containers.sort();
                containers.dedup();
                result.push(StructuralMutation {
                    containers,
                    classes,
                    builtins,
                    open_receiver,
                    instance_receiver: instance_only_receiver(receiver_kind, non_instance_receiver, open_receiver, receiver.is_some()),
                    decorated_receiver: decorated_parameter
                        && !non_instance_receiver
                        && !open_receiver
                        && receiver.is_some(),
                    mount,
                    site,
                    form,
                    receiver: receiver.map(|reference| connection.prepare_cached("SELECT semantic_key FROM resolution_semantic_sites WHERE blob_id=?1 AND source_site=?2 AND semantic_role='reference'")?.query_row( rusqlite::params![blob,reference], |row| row.get::<_,u32>(0))).transpose()?.map(|key| SemanticId::local(mount,key)),
                    receiver_kind: receiver_kind.map(StructuralReceiverKind::label).unwrap_or(
                        if receiver.is_some() {
                            "unresolved_name"
                        } else if slot.is_some() {
                            "expression"
                        } else {
                            "missing"
                        },
                    ),
                    names: serde_json::from_str(&names).map_err(|error| {
                        StoreError::corrupt(format!("invalid mutation names: {error}"))
                    })?,
                    name_kind,
                });
            }
            Ok((result, quality, class_writes))
        },
    )
}

pub(in crate::analyzer::store::resolution_operation) fn dynamic_receiver_query_obligation(
    mutations: &[StructuralMutation],
) -> Option<crate::analyzer::resolution::QueryObligation> {
    let mut count = 0;
    let mut kinds = std::collections::BTreeSet::new();
    for mutation in mutations.iter().filter(|mutation| {
        (mutation.containers.is_empty() && mutation.classes.is_empty() && !mutation.builtins)
            || mutation.open_receiver
            || matches!(mutation.receiver_kind, "method_receiver" | "class_receiver")
    }) {
        count += 1;
        kinds.insert(mutation.receiver_kind);
    }
    (count != 0).then(|| {
        crate::analyzer::resolution::QueryObligation::new(
            "python_dynamic_receiver_mutation_open",
            format!("operations={count}"),
            format!("receiver_kinds={kinds:?}"),
        )
    })
}

pub(in crate::analyzer::store::resolution_operation) fn dynamic_receiver_obligation(
    mutations: &[StructuralMutation],
) -> Option<String> {
    dynamic_receiver_query_obligation(mutations).map(|obligation| obligation.to_string())
}

pub(in crate::analyzer::store) const PYTHON_STRUCTURAL_IMPORT_CONTAINERS_SQL: &str = "WITH selected_import AS MATERIALIZED (
                                     SELECT imported.summary_id, imported.target_container, imported.module_name, imported.requested_name,
                                            authored.blob_id, authored.import_site, authored.form AS authored_form, selector.source_name
                                     FROM python_binding_imports authored
                                     CROSS JOIN resolution_import_selectors selector ON selector.blob_id=authored.blob_id AND selector.site=authored.import_site
                                     CROSS JOIN temp.selected_unit_member_mounts member_selected ON member_selected.summary_id=?1 AND member_selected.blob_id=authored.blob_id
                                     CROSS JOIN temp.surface_dense imported_site ON imported_site.blob_id=member_selected.blob_id AND imported_site.id_space=1 AND imported_site.dense_id=authored.import_site
                                     CROSS JOIN python_unit_summary_imports imported ON imported.summary_id=member_selected.summary_id AND imported.member_ordinal=member_selected.member_ordinal AND imported.import_surface_ordinal=imported_site.surface_ordinal
                                     WHERE authored.blob_id=?2 AND authored.import_site=?3
                                       AND (NOT EXISTS(SELECT 1 FROM python_unit_summary_roots root WHERE root.summary_id=?1 AND root.authority='workspace') OR member_selected.rel_path=(SELECT persisted_relative_path FROM temp.selected_resolution_mounts WHERE mount_ordinal=?4))
                                     )
                                     SELECT DISTINCT provider.container_path FROM selected_import imported
                                     CROSS JOIN python_unit_summary_providers provider ON provider.summary_id=imported.summary_id AND provider.state IN ('selected','alternative')
                                     WHERE (NOT EXISTS(SELECT 1 FROM python_unit_summary_roots root WHERE root.summary_id=?1 AND root.authority='workspace')
                                      OR provider.root_slot=(SELECT root_slot FROM python_unit_summary_providers target WHERE target.summary_id=imported.summary_id AND target.container_path=imported.target_container)) AND (
                                      (imported.authored_form=0 AND (provider.module_name=CASE WHEN EXISTS(SELECT 1 FROM resolution_root_import_segments prefix WHERE prefix.blob_id=imported.blob_id AND prefix.import_site=imported.import_site) THEN imported.module_name ELSE imported.source_name END
                                        OR EXISTS(SELECT 1 FROM python_unit_summary_spellings spelling JOIN python_unit_summary_spellings full_spelling ON full_spelling.summary_id=spelling.summary_id AND full_spelling.source_root=spelling.source_root
                                          WHERE spelling.summary_id=imported.summary_id AND spelling.target_container=provider.container_path AND spelling.admitted AND full_spelling.admitted AND full_spelling.module_name=imported.module_name AND full_spelling.target_container=imported.target_container
                                          AND spelling.module_name=CASE WHEN EXISTS(SELECT 1 FROM resolution_root_import_segments prefix WHERE prefix.blob_id=imported.blob_id AND prefix.import_site=imported.import_site) THEN imported.module_name ELSE imported.source_name END
                                          AND NOT EXISTS(SELECT 1 FROM python_unit_summary_providers exact WHERE exact.summary_id=provider.summary_id AND exact.root_slot=provider.root_slot AND exact.module_name=spelling.module_name AND exact.state IN ('selected','alternative')))))
                                      OR (imported.authored_form=1 AND (provider.module_name=imported.module_name || '.' || imported.requested_name
                                        OR EXISTS(SELECT 1 FROM python_unit_summary_spellings spelling JOIN python_unit_summary_spellings full_spelling ON full_spelling.summary_id=spelling.summary_id AND full_spelling.source_root=spelling.source_root
                                          WHERE spelling.summary_id=imported.summary_id AND spelling.target_container=provider.container_path AND spelling.module_name=imported.module_name || '.' || imported.requested_name AND spelling.admitted
                                            AND full_spelling.module_name=imported.module_name AND full_spelling.target_container=imported.target_container AND full_spelling.admitted))))";

pub(in crate::analyzer::store) const PYTHON_STRUCTURAL_IMPORTED_BUILTINS_SQL: &str = "WITH selected_import AS MATERIALIZED (
                                     SELECT imported.module_name, imported.form
                                     FROM temp.selected_unit_member_mounts member_selected
                                     CROSS JOIN temp.surface_dense imported_site ON imported_site.blob_id=member_selected.blob_id AND imported_site.id_space=1 AND imported_site.dense_id=?3
                                     CROSS JOIN python_unit_summary_imports imported ON imported.summary_id=member_selected.summary_id AND imported.member_ordinal=member_selected.member_ordinal AND imported.import_surface_ordinal=imported_site.surface_ordinal
                                     WHERE member_selected.summary_id=?1 AND member_selected.blob_id=?2
                                       AND (NOT EXISTS(SELECT 1 FROM python_unit_summary_roots root WHERE root.summary_id=?1 AND root.authority='workspace') OR member_selected.rel_path=(SELECT persisted_relative_path FROM temp.selected_resolution_mounts WHERE mount_ordinal=?4))
                                     ) SELECT EXISTS(SELECT 1 FROM selected_import WHERE module_name='builtins' AND form='module')";

pub(in crate::analyzer::store) const PYTHON_STRUCTURAL_IMPORTED_CELLS_SQL: &str = "WITH selected_import AS MATERIALIZED (
                                     SELECT imported.summary_id, imported.target_container, imported.requested_name
                                     FROM temp.selected_unit_member_mounts importer_selected
                                     CROSS JOIN temp.surface_dense imported_site ON imported_site.blob_id=importer_selected.blob_id AND imported_site.id_space=1 AND imported_site.dense_id=?3
                                     CROSS JOIN python_unit_summary_imports imported ON imported.summary_id=importer_selected.summary_id AND imported.member_ordinal=importer_selected.member_ordinal AND imported.import_surface_ordinal=imported_site.surface_ordinal
                                     WHERE importer_selected.summary_id=?1 AND importer_selected.blob_id=?2
                                       AND (NOT EXISTS(SELECT 1 FROM python_unit_summary_roots root WHERE root.summary_id=?1 AND root.authority='workspace') OR importer_selected.rel_path=(SELECT persisted_relative_path FROM temp.selected_resolution_mounts WHERE mount_ordinal=?4)) AND imported.form='from'
                                     )
                                     SELECT DISTINCT mounted.blob_id,mounted.mount_ordinal,imported.requested_name
                                     FROM selected_import imported
                                     CROSS JOIN python_unit_summary_providers provider ON provider.summary_id=imported.summary_id AND provider.container_path=imported.target_container AND provider.state IN ('selected','alternative')
                                     CROSS JOIN resolution_unit_summary_members member ON member.summary_id=provider.summary_id AND member.member_ordinal=provider.member_ordinal
                                     CROSS JOIN temp.selected_unit_member_mounts member_selected ON member_selected.summary_id=member.summary_id AND member_selected.member_ordinal=member.member_ordinal
                                     CROSS JOIN temp.selected_resolution_mounts mounted ON mounted.blob_id=member_selected.blob_id AND mounted.persisted_relative_path=member.rel_path";

// Keep both arms anchored to summary members before translating their blobs.
// Otherwise SQLite can start with every blob in the selected generation.
const ALL_STRUCTURAL_MUTATIONS_SQL: &str = "SELECT mounts.blob_id,op.receiver_reference,op.receiver_slot,op.name_kind,
                (SELECT json_group_array(spelling) FROM python_member_operation_names WHERE operation=op.id),
                mounts.mount_ordinal,op.site,op.form
         FROM resolution_unit_summary_members member
         CROSS JOIN temp.selected_unit_member_paths selected_member
          ON member.summary_id=?1 AND selected_member.summary_id=member.summary_id
         AND selected_member.member_ordinal=member.member_ordinal
         CROSS JOIN temp.selected_resolution_mounts mounts
          ON selected_member.mount_blob_id=mounts.blob_id
         AND member.rel_path=mounts.persisted_relative_path
         CROSS JOIN python_binding_source source ON source.blob_id=mounts.blob_id AND source.format=?2
         CROSS JOIN python_member_operations op ON op.blob_id=mounts.blob_id AND op.effect IN (1,2)
         WHERE mounts.storage_language='python'
         UNION
         SELECT DISTINCT mounts.blob_id,coalesce(receiver.source_site,incoming_receiver.source_site),writes.write_receiver,0,json_array(name.spelling),mounts.mount_ordinal,writes.site,7
         FROM resolution_unit_summary_members member
         CROSS JOIN temp.selected_unit_member_paths selected_member
          ON member.summary_id=?1 AND selected_member.summary_id=member.summary_id
         AND selected_member.member_ordinal=member.member_ordinal
         CROSS JOIN temp.selected_resolution_mounts mounts
          ON selected_member.mount_blob_id=mounts.blob_id
         AND member.rel_path=mounts.persisted_relative_path
         CROSS JOIN python_binding_source source ON source.blob_id=mounts.blob_id AND source.format=?2
         CROSS JOIN python_member_sites writes INDEXED BY python_member_sites_write_receiver ON writes.blob_id=mounts.blob_id
          AND writes.write_receiver IS NOT NULL
         CROSS JOIN resolution_semantic_sites target ON target.blob_id=writes.blob_id AND target.source_site=writes.site AND target.semantic_role='reference'
         CROSS JOIN resolution_reference_lookup_identities lookup ON lookup.blob_id=target.blob_id AND lookup.semantic_key=target.semantic_key
         CROSS JOIN resolution_identities name ON name.id=lookup.identity_id
         CROSS JOIN resolution_qualified_routes qualified ON qualified.blob_id=target.blob_id AND qualified.reference=target.semantic_key
         LEFT JOIN resolution_binding_projections projection ON projection.blob_id=qualified.blob_id AND projection.output_slot=qualified.qualifier_slot AND projection.kind<>2
         LEFT JOIN resolution_semantic_sites receiver ON receiver.blob_id=projection.blob_id AND receiver.semantic_key=projection.reference AND receiver.semantic_role='reference'
         LEFT JOIN resolution_type_transfers transfer ON transfer.blob_id=qualified.blob_id AND transfer.target_slot=qualified.qualifier_slot AND transfer.kind=11 AND transfer.value_transform=0
         LEFT JOIN resolution_binding_projections incoming ON incoming.blob_id=transfer.blob_id AND incoming.output_slot=transfer.source_slot AND incoming.kind<>2
         LEFT JOIN resolution_semantic_sites incoming_receiver ON incoming_receiver.blob_id=incoming.blob_id AND incoming_receiver.semantic_key=incoming.reference AND incoming_receiver.semantic_role='reference'
         WHERE mounts.storage_language='python'
           AND NOT EXISTS (SELECT 1 FROM python_member_operations del WHERE del.blob_id=writes.blob_id AND del.site=writes.site AND del.form=2)
         ORDER BY 6,7,8";

// The hierarchy reads only writes whose names can affect its parents.
const PARENT_STRUCTURAL_MUTATIONS_SQL: &str = "SELECT mounts.blob_id,op.receiver_reference,op.receiver_slot,op.name_kind,
                (SELECT json_group_array(spelling) FROM python_member_operation_names WHERE operation=op.id),
                mounts.mount_ordinal,op.site,op.form
         FROM resolution_unit_summary_members member
         CROSS JOIN temp.selected_unit_member_paths selected_member
          ON member.summary_id=?1 AND selected_member.summary_id=member.summary_id
         AND selected_member.member_ordinal=member.member_ordinal
         CROSS JOIN temp.selected_resolution_mounts mounts
          ON selected_member.mount_blob_id=mounts.blob_id
         AND member.rel_path=mounts.persisted_relative_path
         CROSS JOIN python_binding_source source ON source.blob_id=mounts.blob_id AND source.format=?2
         CROSS JOIN python_member_operations op INDEXED BY python_member_operations_inventory ON op.blob_id=mounts.blob_id AND op.effect IN (1,2)
         WHERE mounts.storage_language='python' AND (op.form NOT BETWEEN 0 AND 7 OR (op.form IN (1,2,3,4,5,6,7)
          AND (op.name_kind=2 OR EXISTS (SELECT 1 FROM python_member_operation_names n
            WHERE n.operation=op.id AND (
              (op.name_kind=0 AND (n.spelling='__mro_entries__' OR (op.form NOT IN (3,4) AND n.spelling='__bases__'))) OR
              (op.name_kind=1 AND (substr('__mro_entries__',1,length(n.spelling))=n.spelling OR
                 (op.form NOT IN (3,4) AND substr('__bases__',1,length(n.spelling))=n.spelling))))))))
         UNION
         SELECT DISTINCT mounts.blob_id,coalesce(receiver.source_site,incoming_receiver.source_site),writes.write_receiver,0,json_array(name.spelling),mounts.mount_ordinal,writes.site,7
         FROM resolution_unit_summary_members member
         CROSS JOIN temp.selected_unit_member_paths selected_member
          ON member.summary_id=?1 AND selected_member.summary_id=member.summary_id
         AND selected_member.member_ordinal=member.member_ordinal
         CROSS JOIN temp.selected_resolution_mounts mounts
          ON selected_member.mount_blob_id=mounts.blob_id
         AND member.rel_path=mounts.persisted_relative_path
         CROSS JOIN python_binding_source source ON source.blob_id=mounts.blob_id AND source.format=?2
         CROSS JOIN python_member_sites writes INDEXED BY python_member_sites_write_receiver ON writes.blob_id=mounts.blob_id
          AND writes.write_receiver IS NOT NULL
         CROSS JOIN resolution_semantic_sites target ON target.blob_id=writes.blob_id AND target.source_site=writes.site AND target.semantic_role='reference'
         CROSS JOIN resolution_reference_lookup_identities lookup ON lookup.blob_id=target.blob_id AND lookup.semantic_key=target.semantic_key
         CROSS JOIN resolution_identities name ON name.id=lookup.identity_id
         CROSS JOIN resolution_qualified_routes qualified ON qualified.blob_id=target.blob_id AND qualified.reference=target.semantic_key
         LEFT JOIN resolution_binding_projections projection ON projection.blob_id=qualified.blob_id AND projection.output_slot=qualified.qualifier_slot AND projection.kind<>2
         LEFT JOIN resolution_semantic_sites receiver ON receiver.blob_id=projection.blob_id AND receiver.semantic_key=projection.reference AND receiver.semantic_role='reference'
         LEFT JOIN resolution_type_transfers transfer ON transfer.blob_id=qualified.blob_id AND transfer.target_slot=qualified.qualifier_slot AND transfer.kind=11 AND transfer.value_transform=0
         LEFT JOIN resolution_binding_projections incoming ON incoming.blob_id=transfer.blob_id AND incoming.output_slot=transfer.source_slot AND incoming.kind<>2
         LEFT JOIN resolution_semantic_sites incoming_receiver ON incoming_receiver.blob_id=incoming.blob_id AND incoming_receiver.semantic_key=incoming.reference AND incoming_receiver.semantic_role='reference'
         WHERE mounts.storage_language='python'
           AND NOT EXISTS (SELECT 1 FROM python_member_operations del WHERE del.blob_id=writes.blob_id AND del.site=writes.site AND del.form=2) AND name.spelling IN ('__bases__','__mro_entries__')
         ORDER BY 6,7,8";

#[cfg(test)]
mod tests {
    #[test]
    fn mixed_class_and_self_remains_an_open_non_instance_mutation() {
        let make = |kind, non_instance| StructuralMutation {
            containers: Vec::new(),
            classes: vec![SemanticId::local(0, 1)],
            builtins: false,
            open_receiver: false,
            instance_receiver: instance_only_receiver(kind, non_instance, false, true),
            decorated_receiver: false,
            mount: 0,
            site: 1,
            form: 1,
            receiver_kind: kind
                .map(StructuralReceiverKind::label)
                .unwrap_or("unresolved_name"),
            receiver: None,
            names: vec!["plain".into()],
            name_kind: 0,
        };
        let class = make(None, true);
        assert!(!class.instance_receiver);
        assert!(dynamic_receiver_obligation(&[class]).is_none());
        let mixed = make(Some(StructuralReceiverKind::MethodReceiver), true);
        assert!(!mixed.instance_receiver);
        assert!(dynamic_receiver_obligation(&[mixed]).is_some());
        let instance = make(Some(StructuralReceiverKind::MethodReceiver), false);
        assert!(instance.instance_receiver);
        assert!(dynamic_receiver_obligation(&[instance]).is_some());
        let cls = make(Some(StructuralReceiverKind::ClassReceiver), true);
        assert!(!cls.instance_receiver);
        assert!(dynamic_receiver_obligation(&[cls]).is_some());
    }
    /// The published write's receiver is the class at site 103. Decorate it with
    /// the expression at site 102, which names a class and so proves nothing.
    fn decorated_write_fixture() -> (
        AnalyzerStore,
        crate::analyzer::store::WorkspaceId,
        crate::analyzer::store::WorkspaceSnapshots,
    ) {
        let fixture = published_mutation_fixture();
        fixture.0.conn.execute_fixture(|connection| {
            let blob: i64 = connection
                .query_row("SELECT id FROM blobs WHERE lang='python'", [], |row| row.get(0))
                .unwrap();
            connection.execute("INSERT INTO python_member_sites(blob_id,site,scope,start_byte,end_byte) VALUES(?1,102,100,0,1)", [blob]).unwrap();
            connection.execute("INSERT INTO python_member_type_slots(blob_id,slot,site) VALUES(?1,105,102)", [blob]).unwrap();
            connection.execute("INSERT INTO python_member_decorators(blob_id,declaration,ordinal,expression_site,value_slot,role) VALUES(?1,103,0,102,105,0)", [blob]).unwrap();
            connection.execute("INSERT INTO python_unit_summary_roots(summary_id,root_slot,root_path,authority,ordered,observation,target_digest) VALUES(9575,0,'','workspace',1,'runtime',?1)", [[0_u8;32].as_slice()]).unwrap();
        });
        fixture
    }

    #[test]
    #[hardwon("#22787: a decorated class's write reached only the declared class")]
    fn decorated_class_write_is_open_when_cold_held_or_stopped() {
        type Fixture = (
            AnalyzerStore,
            crate::analyzer::store::WorkspaceId,
            crate::analyzer::store::WorkspaceSnapshots,
        );
        let read = |(store, workspace, snapshots): &Fixture, budget| {
            with_operation(store, workspace, snapshots, |ready| {
                let cancellation = CancellationToken::new();
                let session = ResolutionSession::bounded_with_total_work(
                    ReceiverAnalysisBudget::default(),
                    budget,
                    Some(&cancellation),
                );
                let query = PythonMutationQuery::new(
                    ready,
                    9575,
                    PythonBindingProfile::Runtime,
                    &session,
                    &cancellation,
                )
                .unwrap();
                let obligation = query.dynamic_receiver_obligation().unwrap();
                let outcome = query.outcome.borrow();
                let outcome = outcome.as_ref().unwrap();
                let held = held_scan(ready, &(query.authority, MutationScan::All)).is_some();
                assert_eq!(outcome.rows.len(), 1);
                assert_eq!(outcome.rows[0].classes.len(), 1, "the class stays a target");
                assert_eq!(outcome.rows[0].open_receiver, obligation.is_some());
                (
                    outcome.quality == MutationQuality::Completed,
                    held,
                    outcome.rows.clone(),
                    session.scope_step_calls(),
                )
            })
        };
        let undecorated = published_mutation_fixture();
        let (completed, _, rows, plain_steps) = read(&undecorated, AMPLE);
        assert!(completed && !rows[0].open_receiver);
        // The last step is for the class, before its decorators are read.
        let (completed, held, rows, _) = read(&published_mutation_fixture(), plain_steps - 1);
        assert!(!completed && !held && rows[0].open_receiver);

        let decorated = decorated_write_fixture();
        // The steps of an undecorated class fit, so the stop is in the proof.
        let (completed, held, rows, _) = read(&decorated, plain_steps);
        assert!(!completed && !held && rows[0].open_receiver);
        let (completed, held, cold, steps) = read(&decorated, AMPLE);
        assert!(completed && held && cold[0].open_receiver);
        assert!(steps > plain_steps, "the proof charges the scan's session");
        let (completed, held, again, replayed) = read(&decorated, AMPLE);
        assert!(completed && held);
        assert!(std::sync::Arc::ptr_eq(&cold, &again));
        assert_eq!(steps, replayed);
        let (completed, _, rows, _) = read(&decorated, steps - 1);
        assert!(!completed && rows[0].open_receiver, "a replay stops too");
    }

    /// A write through `containers` or a class; with neither, any object.
    fn write(
        containers: &[&str],
        class: bool,
        name_kind: u8,
        names: &[&str],
    ) -> StructuralMutation {
        StructuralMutation {
            containers: containers
                .iter()
                .map(|&container| container.into())
                .collect(),
            classes: class.then(|| SemanticId::local(0, 1)).into_iter().collect(),
            builtins: false,
            open_receiver: false,
            instance_receiver: false,
            decorated_receiver: false,
            mount: 0,
            site: 1,
            form: 1,
            receiver_kind: "unresolved_name",
            receiver: None,
            names: names.iter().map(|&name| name.into()).collect(),
            name_kind,
        }
    }

    fn import(
        importer: &str,
        bound: &str,
        provider: &str,
        module: &str,
        member: &str,
    ) -> PythonImportCandidate {
        PythonImportCandidate {
            module: module.into(),
            member: member.into(),
            importer: importer.into(),
            bound: bound.into(),
            provider: provider.into(),
        }
    }

    /// One proven class per import, each with one closed write, and `others`
    /// writes that can replace none of the imports. Returns the steps taken.
    fn unrelated_steps(classes: usize, others: usize) -> usize {
        let mut rows = (0..classes)
            .map(|_| write(&[], true, 0, &["method"]))
            .collect::<Vec<_>>();
        for other in 0..others {
            rows.push(match other % 4 {
                // The decorator's spelling, in a module that is not involved.
                0 => write(&["elsewhere"], false, 0, &["dataclass"]),
                1 => write(&["dataclasses"], false, 1, &["datab"]),
                2 => write(&["dataclasses"], false, 0, &["field"]),
                _ => write(&[], true, 2, &[]),
            });
        }
        let writes = (0..classes).collect::<Vec<_>>();
        let classes = writes
            .iter()
            .map(|class| {
                let importer = format!("importer{class}");
                DecoratedClass {
                    kept_by: Some(vec![import(
                        &importer,
                        "dataclass",
                        "dataclasses",
                        "dataclasses",
                        "dataclass",
                    )]),
                    writes: std::slice::from_ref(class),
                }
            })
            .collect::<Vec<_>>();
        let mut steps = 0;
        assert!(PythonMutationQuery::open_writes_of_replaced_classes(
            &mut rows,
            &classes,
            &mut || {
                steps += 1;
                true
            }
        ));
        assert!(rows.iter().all(|row| !row.open_receiver));
        steps
    }

    #[test]
    #[hardwon("#22787: checking the decorator proofs paired every class with every write")]
    fn unrelated_writes_do_not_multiply_the_decorator_checks() {
        // Every import and every write counts, even a write that names no cell.
        let steps = unrelated_steps(50, 400);
        assert!((500..=1200).contains(&steps), "{steps}");
        assert_eq!(2 * steps, unrelated_steps(100, 800));
    }

    mod replaced_import_properties {
        use super::*;
        use proptest::prelude::*;

        const CONTAINERS: [&str; 3] = ["m", "n", ""];
        const NAMES: [&str; 7] = ["a", "ab", "abc", "b", "ba", "__class__", "__import__"];
        const PATTERNS: [&str; 8] = ["", "a", "ab", "abc", "b", "c", "__class__", "__import__"];

        fn rows() -> impl Strategy<Value = Vec<StructuralMutation>> {
            let row = (
                proptest::sample::subsequence(CONTAINERS.to_vec(), 0..=2),
                0..16_u8,
                0..3_u8,
                proptest::sample::subsequence(PATTERNS.to_vec(), 0..=2),
            )
                .prop_map(|(containers, flags, name_kind, names)| {
                    let mut row = write(&containers, flags & 1 != 0, name_kind, &names);
                    row.form = if flags & 8 == 0 { 1 } else { 3 };
                    row.builtins = flags & 4 != 0;
                    row.open_receiver = flags & 2 != 0;
                    row
                });
            proptest::collection::vec(row, 1..8)
        }

        type Class = (Option<Vec<PythonImportCandidate>>, Vec<usize>);

        fn classes() -> impl Strategy<Value = Vec<Class>> {
            let import = (
                proptest::sample::select(vec!["m", "n"]),
                proptest::sample::select(NAMES.to_vec()),
                proptest::sample::select(CONTAINERS.to_vec()),
                proptest::sample::select(vec!["builtins", "dataclasses"]),
                proptest::sample::select(NAMES.to_vec()),
            )
                .prop_map(|(importer, bound, provider, module, member)| {
                    import(importer, bound, provider, module, member)
                });
            let class = (
                proptest::option::weighted(0.8, proptest::collection::vec(import, 1..3)),
                proptest::collection::vec(0..8_usize, 1..4),
            );
            proptest::collection::vec(class, 0..5)
        }

        proptest! {
            /// The index must open exactly the writes that repeated use of
            /// `may_replace_import` opens.
            #[test]
            #[hardwon("#22989: a builtins write, module __class__ swap or __import__ replacement left an import proven")]
            fn the_index_agrees_with_may_replace_import(
                rows in rows(),
                mut classes in classes(),
            ) {
                for (_, writes) in &mut classes {
                    writes.iter_mut().for_each(|row| *row %= rows.len());
                }
                let mut expected = rows.clone();
                loop {
                    let replaced = classes
                        .iter()
                        .filter(|(imports, _)| imports.as_ref().is_none_or(|imports| {
                            imports.iter().any(|import| {
                                expected.iter().any(|row| PythonMutationQuery::may_replace_import(
                                    row, &import.importer, &import.bound, &import.provider, &import.module, &import.member,
                                ))
                            })
                        }))
                        .flat_map(|(_, writes)| writes)
                        .filter(|&&row| !expected[row].open_receiver)
                        .copied()
                        .collect::<Vec<_>>();
                    if replaced.is_empty() {
                        break;
                    }
                    replaced.into_iter().for_each(|row| expected[row].open_receiver = true);
                }
                let (kept_by, writes): (Vec<_>, Vec<_>) = classes.into_iter().unzip();
                let classes = kept_by
                    .into_iter()
                    .zip(&writes)
                    .map(|(kept_by, writes)| DecoratedClass { kept_by, writes })
                    .collect::<Vec<_>>();
                let run = |budget: usize| {
                    let (mut actual, mut taken) = (rows.clone(), 0);
                    let completed = PythonMutationQuery::open_writes_of_replaced_classes(
                        &mut actual, &classes, &mut || { taken += 1; taken <= budget },
                    );
                    (completed, actual, taken)
                };
                let (completed, actual, steps) = run(usize::MAX);
                prop_assert!(completed);
                let open = |rows: &[StructuralMutation]| {
                    rows.iter().map(|row| row.open_receiver).collect::<Vec<_>>()
                };
                prop_assert_eq!(open(&actual), open(&expected));
                // Any smaller budget must be reported, wherever it runs out.
                for budget in 0..steps {
                    prop_assert!(!run(budget).0, "{} of {}", budget, steps);
                }
            }
        }
    }

    #[test]
    fn structural_receiver_transfer_codes_match_encoding() {
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ALL_RESOLUTION_TYPE_TRANSFER_KINDS, ResolutionTypeTransferKind,
        };
        assert_eq!(
            ALL_RESOLUTION_TYPE_TRANSFER_KINDS
                .iter()
                .position(|kind| *kind == ResolutionTypeTransferKind::Receiver),
            Some(11)
        );
        assert_eq!(
            crate::analyzer::store::resolution_prepare::typed_rows::value_transform_code(
                crate::analyzer::resolution::TypeTransferValueTransform::Preserve
            ),
            0
        );
    }
    use super::super::super::python_lexical::PythonBindingProfile;
    use super::*;
    use crate::analyzer::store::AnalyzerStore;
    use crate::analyzer::store::python_member_rows::PythonImportCandidate;
    use crate::analyzer::store::resolution_selection::{
        SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
        tests::qualifier_completion_gap_fixture_with_source,
    };
    use brokk_bifrost_core::analyzer::Language;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
    use brokk_bifrost_test_macros::hardwon;

    #[derive(Default)]
    // Fields: refusals plus scope reads, scope reads alone, refusals alone.
    struct MutationServices(
        std::sync::atomic::AtomicUsize,
        std::sync::atomic::AtomicUsize,
        std::sync::atomic::AtomicUsize,
    );

    impl brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal for MutationServices {
        fn refuse_read_reuse(&self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        fn record_language_scope_read(&self, language: Language) {
            assert_eq!(language, Language::Python);
            self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    impl super::super::super::SelectedAnalyzerServices for MutationServices {
        fn selected_read_recorder(
            &self,
        ) -> Option<crate::analyzer::store::selected_read::SelectedReadRecorder<'_>> {
            None
        }
        fn record_selected_dependency(
            &self,
            _dependency: &crate::analyzer::store::selected_read::SelectedDependency,
        ) -> crate::analyzer::store::Result<()> {
            brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal::refuse_read_reuse(
                self,
            );
            Ok(())
        }
        fn declarations_named(
            &self,
            _: &crate::analyzer::ProjectFile,
            _: &str,
        ) -> Vec<crate::analyzer::CodeUnit> {
            Vec::new()
        }
        fn verified_declaration(
            &self,
            _: &crate::analyzer::CodeUnit,
        ) -> Option<crate::analyzer::CodeUnit> {
            None
        }
        fn external_inventory_providers(
            &self,
            _: &crate::analyzer::store::active_models::ResolvedActiveSemanticModels,
        ) -> std::result::Result<
            Vec<String>,
            brokk_bifrost_resolution::operation::services::ExternalInventoryStop,
        > {
            Ok(Vec::new())
        }
        fn active_models(
            &self,
        ) -> Option<
            std::sync::Arc<crate::analyzer::store::active_models::ResolvedActiveSemanticModels>,
        > {
            None
        }
        fn model_authority(
            &self,
        ) -> Option<
            std::sync::Arc<dyn super::super::super::services::SelectedModelAuthority + Send + Sync>,
        > {
            None
        }
    }

    fn query<'query, 'store>(
        selection: &'query crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'store>,
        store: &'store AnalyzerStore,
        read_reuse: Option<
            &'query dyn brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal,
        >,
        session: &'query ResolutionSession,
        cancellation: &'query CancellationToken,
    ) -> Result<PythonMutationQuery<'query, 'store>> {
        let (authority, main) =
            MutationAuthority::current(selection, 9575, PythonBindingProfile::Runtime).unwrap();
        Ok(PythonMutationQuery {
            selection,
            store,
            read_reuse: read_reuse.ok_or_else(|| {
                super::super::super::missing_read_reuse_authority("Python mutation")
            })?,
            session,
            cancellation,
            authority,
            main: std::cell::Cell::new(main),
            owner: std::rc::Rc::new(()),
            operation: std::sync::Weak::new(),
            outcome: std::cell::RefCell::new(None),
            parent_outcome: std::cell::RefCell::new(None),
        })
    }

    fn parent_row(query: &PythonMutationQuery<'_, '_>) -> StructuralMutation {
        query.parent_outcome.borrow().as_ref().unwrap().rows[0].clone()
    }

    fn set_parent_row(query: &PythonMutationQuery<'_, '_>, row: StructuralMutation) {
        let mut outcome = query.parent_outcome.borrow_mut();
        outcome.as_mut().unwrap().rows = [row].into();
    }

    /// One selected Python blob with a published mutation (`setattr`-form
    /// operation 9575 naming `before`) and the environment summary 9575 that
    /// owns it.
    fn published_mutation_fixture() -> (
        AnalyzerStore,
        crate::analyzer::store::WorkspaceId,
        crate::analyzer::store::WorkspaceSnapshots,
    ) {
        published_mutation_fixture_with_source(true)
    }

    fn published_mutation_fixture_with_source(
        python_source: bool,
    ) -> (
        AnalyzerStore,
        crate::analyzer::store::WorkspaceId,
        crate::analyzer::store::WorkspaceSnapshots,
    ) {
        published_mutation_fixture_with_store(
            python_source,
            AnalyzerStore::open_ephemeral().unwrap(),
        )
    }

    fn published_mutation_fixture_with_store(
        python_source: bool,
        store: AnalyzerStore,
    ) -> (
        AnalyzerStore,
        crate::analyzer::store::WorkspaceId,
        crate::analyzer::store::WorkspaceSnapshots,
    ) {
        let (store, workspace, snapshots) =
            qualifier_completion_gap_fixture_with_source(store, Language::Python, python_source);
        // Publish normalized mutation and summary rows on the selected Python
        // blob. A receiver-free write is open, but its exact name is known.
        store.conn.execute_fixture(|connection| {
            let tx = connection.transaction().unwrap();
            let blob: i64 = tx
                .query_row("SELECT id FROM blobs WHERE lang='python'", [], |row| row.get(0))
                .unwrap();
            tx.execute(
                "INSERT INTO python_binding_source(blob_id,format,export_curated,export_wildcard) VALUES(?1,?2,0,0)",
                rusqlite::params![blob, crate::analyzer::store::python_binding_rows::NATIVE_SOURCE_FORMAT],
            ).unwrap();
            tx.execute("INSERT INTO resolution_binding_scopes(blob_id,scope,parent_scope) VALUES(?1,100,NULL)", [blob]).unwrap();
            for site in [100, 101, 103] {
                tx.execute("INSERT INTO python_member_sites(blob_id,site,scope,start_byte,end_byte) VALUES(?1,?2,100,0,1)", rusqlite::params![blob,site]).unwrap();
            }
            // The receiver names a plain class: no metaclass, keyword or base.
            tx.execute("INSERT INTO python_member_classes(blob_id,class,metaclass,bases_complete) VALUES(?1,103,NULL,1)", [blob]).unwrap();
            for (site, role) in [(102, 0), (103, 1), (104, 1)] {
                tx.execute("INSERT INTO resolution_sites(blob_id,site,role,namespace) VALUES(?1,?2,?3,0)", rusqlite::params![blob,site,role]).unwrap();
            }
            tx.execute("INSERT INTO resolution_semantic_sites(blob_id,source_site,namespace,semantic_role,semantic_key) VALUES(?1,102,'value','reference',102)", [blob]).unwrap();
            tx.execute("INSERT INTO resolution_semantic_sites(blob_id,source_site,namespace,semantic_role,semantic_key) VALUES(?1,103,'value','definition',103)", [blob]).unwrap();
            tx.execute("INSERT INTO resolution_identities(identity_digest,semantic_language,namespace,spelling) VALUES(?1,0,0,'receiver')", [[9_u8;32].as_slice()]).unwrap();
            let identity = tx.last_insert_rowid();
            tx.execute("INSERT INTO resolution_reference_lookup_identities(blob_id,semantic_key,identity_id) VALUES(?1,102,?2)", rusqlite::params![blob,identity]).unwrap();
            tx.execute("INSERT INTO resolution_binding_slots(blob_id,slot,scope,name,whole_scope) VALUES(?1,104,100,'receiver',0)", [blob]).unwrap();
            tx.execute("INSERT INTO resolution_binding_events(blob_id,event,slot,target,kind,authored,execution_scope,entry_byte,commit_byte,phase) VALUES(?1,1,104,103,7,103,100,0,0,0)", [blob]).unwrap();
            tx.execute("INSERT INTO resolution_binding_observations(blob_id,reference,execution_scope,point_byte,deferred) VALUES(?1,102,100,1,0)", [blob]).unwrap();
            tx.execute("INSERT INTO python_member_operations(id,blob_id,site,name_site,form,effect,name_kind,receiver_reference) VALUES(9575,?1,100,101,1,1,0,102)", [blob]).unwrap();
            tx.execute("INSERT INTO python_member_operation_names(operation,ordinal,spelling) VALUES(9575,0,'before')", []).unwrap();
            tx.execute(
                "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,member_count,output_digest,publication_state) VALUES(9575,'python','python_environment',?1,?2,'9575-test',x'0101010101010101010101010101010101010101010101010101010101010101',1,1,?3,'complete')",
                rusqlite::params![[3_u8;32].as_slice(),[4_u8;32].as_slice(),[5_u8;32].as_slice()],
            ).unwrap();
            tx.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(9575,0,?1,'fixture.python','source')", [blob]).unwrap();
            tx.commit().unwrap();
        });
        (store, workspace, snapshots)
    }

    #[test]
    #[hardwon("#12614: a dynamic name on a known class can mutate __mro_entries__")]
    fn dynamic_class_member_name_opens_object_base_hook() {
        use super::super::super::{
            SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
        };
        for (kind, spelling, bases, entries) in [
            (2, "unused", true, true),
            (1, "__mro_", false, true),
            (1, "__bases", true, false),
        ] {
            let (store, workspace, snapshots) = published_mutation_fixture();
            store.conn.execute_fixture(move |connection| {
                connection
                    .execute(
                        "UPDATE python_member_operations SET name_kind=?1 WHERE id=9575",
                        [kind],
                    )
                    .unwrap();
                if kind == 2 {
                    connection.execute("DELETE FROM python_member_operation_names WHERE operation=9575", []).unwrap();
                } else {
                    connection.execute("UPDATE python_member_operation_names SET spelling=?1 WHERE operation=9575", [spelling]).unwrap();
                }
            });
            let root = tempfile::tempdir().unwrap();
            let project = crate::analyzer::project::TestProject::new(root.path(), Language::Python);
            let cancellation = CancellationToken::new();
            let services = MutationServices::default();
            let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
            let SelectedResolutionOperationOpenOutcome::Ready(selected) = store
                .open_selected_resolution_operation(
                    SelectedResolutionOperationInput::new(
                        &project,
                        &workspace,
                        &snapshots,
                        &languages,
                        &[],
                    )
                    .with_read_reuse(&services),
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("selected Python operation")
            };
            let session = ResolutionSession::unbounded();
            let mutations = PythonMutationQuery::new(
                &selected.ready,
                9575,
                PythonBindingProfile::Runtime,
                &session,
                &cancellation,
            )
            .unwrap();
            assert!(mutations.dynamic_receiver_obligation().unwrap().is_none());
            assert_eq!(mutations.parent_write_opens().unwrap(), (bases, entries));
            for role in ["method_receiver", "class_receiver"] {
                let mut row = parent_row(&mutations);
                row.receiver_kind = role;
                set_parent_row(&mutations, row);
                assert_eq!(
                    mutations.parent_write_opens().unwrap(),
                    (false, false),
                    "{role}"
                );
            }
            for role in ["method_receiver", "class_receiver"] {
                let mut row = parent_row(&mutations);
                row.receiver_kind = role;
                row.name_kind = 0;
                row.names = vec!["__bases__".to_owned()];
                set_parent_row(&mutations, row);
                assert_eq!(
                    mutations.parent_write_opens().unwrap(),
                    (true, false),
                    "{role}"
                );
            }
            for form in [3, 4] {
                let mut row = parent_row(&mutations);
                row.form = form;
                row.receiver_kind = "unresolved_name";
                row.open_receiver = false;
                row.name_kind = 0;
                row.names = vec!["__mro_entries__".to_owned()];
                set_parent_row(&mutations, row);
                assert_eq!(
                    mutations.parent_write_opens().unwrap(),
                    (false, true),
                    "form {form}"
                );
                let mut row = parent_row(&mutations);
                row.names = vec!["__bases__".to_owned()];
                assert_eq!(row.parent_write_kind(), None, "form {form}");
                row.name_kind = 2;
                row.names.clear();
                set_parent_row(&mutations, row);
                assert_eq!(
                    mutations.parent_write_opens().unwrap(),
                    (false, true),
                    "known form {form}"
                );
                let mut row = parent_row(&mutations);
                row.open_receiver = true;
                set_parent_row(&mutations, row);
                assert_eq!(
                    mutations.parent_write_opens().unwrap(),
                    (false, false),
                    "open form {form}"
                );
            }
        }
    }

    #[test]
    fn python_mutation_missing_source_is_not_cancellation() {
        let (store, workspace, snapshots) = published_mutation_fixture_with_source(false);
        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture must open its selected inventory");
        };
        let session = ResolutionSession::unbounded();
        let services = MutationServices::default();
        let mutations =
            query(&selection, &store, Some(&services), &session, &cancellation).unwrap();
        let error = mutations.dynamic_receiver_obligation().unwrap_err();
        assert!(error.is_missing_required_source_facts(), "{error}");
        assert!(!error.is_cancelled());
    }

    #[test]
    #[hardwon(
        "#15587: a persisted Python member operation form outside its vocabulary was read as an ordinary write"
    )]
    fn corrupt_member_operation_form_fails_closed_while_the_check_constraint_exists() {
        use super::super::super::{
            SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
        };
        let (store, workspace, snapshots) = published_mutation_fixture();
        store.conn.execute_fixture(|connection| {
            connection
                .execute_batch("PRAGMA ignore_check_constraints=ON")
                .unwrap();
            connection
                .execute("UPDATE python_member_operations SET form=99", [])
                .unwrap();
            connection
                .execute_batch("PRAGMA ignore_check_constraints=OFF")
                .unwrap();
        });
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Python);
        let cancellation = CancellationToken::new();
        let services = MutationServices::default();
        let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
        let SelectedResolutionOperationOpenOutcome::Ready(selected) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_read_reuse(&services),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("published Python fixture must open a selected operation");
        };
        let session = ResolutionSession::unbounded();
        let mutations = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &session,
            &cancellation,
        )
        .unwrap();
        let error = mutations
            .dynamic_receiver_obligation()
            .expect_err("a corrupt operation form must fail the structural mutation read");
        assert!(error.is_corrupt(), "{error:?}");
        assert!(error.to_string().contains("form 99"), "{error}");
        let error = mutations
            .parent_write_opens()
            .expect_err("the narrowed read must reject corrupt forms too");
        assert!(error.is_corrupt(), "{error:?}");
        assert!(error.to_string().contains("form 99"), "{error}");
    }

    #[test]
    #[hardwon("#19347: owner budget refusal must rescan mutation inventories")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: test reads the selected SQL trace connection directly"
    )]
    fn mutation_memo_refusal_rescans_same_rows() {
        use super::super::super::{
            SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
        };
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1);
        let store =
            AnalyzerStore::open_ephemeral_with_config(&Default::default(), &budget).unwrap();
        let (store, workspace, snapshots) = published_mutation_fixture_with_store(true, store);
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Python);
        let cancellation = CancellationToken::new();
        let services = MutationServices::default();
        let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
        let SelectedResolutionOperationOpenOutcome::Ready(selected) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_read_reuse(&services),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("selected Python operation")
        };
        let first_session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
        let first = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &first_session,
            &cancellation,
        )
        .unwrap();
        first.dynamic_receiver_obligation().unwrap();
        let rows = first.outcome.borrow().as_ref().unwrap().rows.clone();
        assert!(!rows.is_empty());
        assert!(held_scan(&selected.ready, &(first.authority, MutationScan::All)).is_none());
        let second_session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
        let second = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &second_session,
            &cancellation,
        )
        .unwrap();
        super::super::super::selected_sql_trace::begin_production_selected_sql_trace_on_connection(
            selected.ready.inventory.connection(),
        );
        second.dynamic_receiver_obligation().unwrap();
        let trace = super::super::super::selected_sql_trace::finish_production_selected_sql_trace_on_connection(selected.ready.inventory.connection());
        assert!(trace.statement_count() > 0, "refusal must rescan");
        let other = second.outcome.borrow();
        let other_rows = &other.as_ref().unwrap().rows;
        assert!(!std::sync::Arc::ptr_eq(&rows, other_rows));
        assert_eq!(format!("{rows:?}"), format!("{other_rows:?}"));
    }

    #[derive(Default)]
    struct MutationAttribution(std::sync::Mutex<Vec<String>>);
    impl brokk_bifrost_core::attribution::AttributionFrame for MutationAttribution {
        fn mark_unattributed(
            &self,
            sql: &str,
            _: Option<&'static str>,
            _: brokk_bifrost_core::attribution::ConnectionTag,
        ) {
            self.0.lock().unwrap().push(sql.to_owned());
        }
    }

    #[expect(clippy::disallowed_methods, reason = "test traces the selected reader")]
    fn mutation_reuse_attribution(parent: bool, memo: bool) {
        use super::super::super::{
            SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
        };
        use brokk_bifrost_core::attribution::{CoverageClass, enter_frame, enter_scope};
        let (store, workspace, snapshots) = published_mutation_fixture();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Python);
        let cancellation = CancellationToken::new();
        let services = MutationServices::default();
        let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
        let SelectedResolutionOperationOpenOutcome::Ready(selected) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_read_reuse(&services),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("selected Python operation")
        };
        let session = ResolutionSession::unbounded();
        let first = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &session,
            &cancellation,
        )
        .unwrap();
        let second = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &session,
            &cancellation,
        )
        .unwrap();
        let read = |q: &PythonMutationQuery<'_, '_>| {
            if parent {
                q.parent_write_opens_completed().unwrap();
            } else {
                q.dynamic_receiver_obligation().unwrap();
            }
        };
        let sql = if parent {
            PARENT_STRUCTURAL_MUTATIONS_SQL
        } else {
            ALL_STRUCTURAL_MUTATIONS_SQL
        };
        let cold_query = query(
            &selected.ready.inventory,
            &store,
            Some(&services),
            &session,
            &cancellation,
        )
        .unwrap();
        let cold = std::sync::Arc::new(MutationAttribution::default());
        {
            let _frame = enter_frame(cold.clone());
            read(&cold_query);
        }
        assert!(
            cold.0.lock().unwrap().iter().any(|s| s == sql),
            "cold scan must execute the outer statement"
        );
        // Fill the query outside the capture whose reuse is under test.
        read(&first);
        let reused = if memo { &second } else { &first };
        if memo {
            let scan = if parent {
                MutationScan::Parent
            } else {
                MutationScan::All
            };
            assert!(held_scan(&selected.ready, &(first.authority, scan)).is_some());
        }
        let hit = std::sync::Arc::new(MutationAttribution::default());
        {
            let _frame = enter_frame(hit.clone());
            read(reused);
        }
        assert!(
            hit.0.lock().unwrap().iter().any(|s| s == sql),
            "cached read must refuse unattributed capture with the outer SQL"
        );
        let scoped_memo = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &session,
            &cancellation,
        )
        .unwrap();
        let scoped_read = if memo { &scoped_memo } else { reused };
        let _scope = enter_scope("python_mutation_test", CoverageClass::DeclaredInputs);
        super::super::super::selected_sql_trace::begin_production_selected_sql_trace_on_connection(
            selected.ready.inventory.connection(),
        );
        read(scoped_read);
        let trace = super::super::super::selected_sql_trace::finish_production_selected_sql_trace_on_connection(selected.ready.inventory.connection());
        // A parent memo hit rechecks the publication stamp even within the
        // same operation. It must execute exactly these checks and no scan.
        if parent && memo {
            assert_eq!(
                trace.statements,
                [
                    "PRAGMA main.data_version",
                    crate::analyzer::store::MAIN_SCHEMA_VERSION_SQL,
                    crate::analyzer::store::TEMP_SCHEMA_VERSION_SQL,
                ]
            );
        } else {
            assert_eq!(trace.statement_count(), 0, "{:?}", trace.statements);
        }
    }

    #[test]
    #[hardwon("#19602: operation mutation memo omitted unattributed refusal")]
    fn mutation_memo_hit_attribution() {
        mutation_reuse_attribution(false, true);
    }

    #[test]
    fn mutation_parent_memo_hit_attribution() {
        mutation_reuse_attribution(true, true);
    }

    #[test]
    #[hardwon("#19617: cached structural mutation outcome omitted unattributed refusal")]
    fn mutation_cached_outcome_attribution() {
        mutation_reuse_attribution(false, false);
    }

    #[test]
    #[hardwon("#19617: cached parent-write outcome omitted unattributed refusal")]
    fn mutation_cached_parent_attribution() {
        mutation_reuse_attribution(true, false);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: test reads the selected SQL trace connection directly"
    )]
    fn request_mutation_memo_replays_work_and_keeps_witnesses_private() {
        use super::super::super::{
            SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
        };
        let (store, workspace, snapshots) = published_mutation_fixture();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Python);
        let cancellation = CancellationToken::new();
        let services = MutationServices::default();
        let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
        let SelectedResolutionOperationOpenOutcome::Ready(selected) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_read_reuse(&services),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("selected Python operation")
        };
        let stopped = ResolutionSession::bounded_with_total_work(
            ReceiverAnalysisBudget::default(),
            0,
            Some(&cancellation),
        );
        let stopped_query = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &stopped,
            &cancellation,
        )
        .unwrap();
        assert!(
            stopped_query
                .dynamic_receiver_obligation()
                .unwrap()
                .is_some()
        );
        assert!(
            held_scan(
                &selected.ready,
                &(stopped_query.authority, MutationScan::All)
            )
            .is_none()
        );
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let cancelled_query = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &stopped,
            &cancelled,
        )
        .unwrap();
        assert!(
            cancelled_query
                .dynamic_receiver_obligation()
                .unwrap_err()
                .is_cancelled()
        );
        assert!(
            held_scan(
                &selected.ready,
                &(cancelled_query.authority, MutationScan::All)
            )
            .is_none()
        );
        let first_session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
        let first = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &first_session,
            &cancellation,
        )
        .unwrap();
        let scope_before = services.1.load(std::sync::atomic::Ordering::Relaxed);
        first.dynamic_receiver_obligation().unwrap();
        let scope_after_first = services.1.load(std::sync::atomic::Ordering::Relaxed);
        assert!(scope_after_first > scope_before);
        let steps = first_session.scope_step_calls();
        assert!(steps > 0);
        let first_rows = first.outcome.borrow().as_ref().unwrap().rows.clone();
        let second_session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
        let second = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &second_session,
            &cancellation,
        )
        .unwrap();
        super::super::super::selected_sql_trace::begin_production_selected_sql_trace_on_connection(
            selected.ready.inventory.connection(),
        );
        second.dynamic_receiver_obligation().unwrap();
        let hit_sql = super::super::super::selected_sql_trace::finish_production_selected_sql_trace_on_connection(
            selected.ready.inventory.connection(),
        );
        assert_eq!(
            hit_sql.statement_count(),
            0,
            "memo hit issued SQL: {:?}",
            hit_sql.statements
        );
        assert!(services.1.load(std::sync::atomic::Ordering::Relaxed) > scope_after_first);
        assert!(std::sync::Arc::ptr_eq(
            &first_rows,
            &second.outcome.borrow().as_ref().unwrap().rows
        ));
        assert_eq!(second_session.finish(()).work().scope_nodes, steps);
        assert!(
            second
                .validate_witness(&first.witness())
                .unwrap_err()
                .is_stale_resolution()
        );
        let short = ResolutionSession::bounded_with_total_work(
            ReceiverAnalysisBudget::default(),
            steps - 1,
            Some(&cancellation),
        );
        let third = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &short,
            &cancellation,
        )
        .unwrap();
        let refusals_before = services.2.load(std::sync::atomic::Ordering::Relaxed);
        assert!(third.dynamic_receiver_obligation().unwrap().is_some());
        assert!(matches!(
            third.outcome.borrow().as_ref().unwrap().quality,
            MutationQuality::Stopped(_)
        ));
        assert_eq!(
            services.2.load(std::sync::atomic::Ordering::Relaxed) - refusals_before,
            1,
            "a stopped mutation scan must refuse read reuse exactly once"
        );
        selected
            .ready
            .inventory
            .with_owned_temp_write(|connection| {
                connection
                    .execute_batch("CREATE TEMP TABLE python_mutation_memo_test(x INTEGER)")?;
                Ok(())
            })
            .unwrap();
        let changed_session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
        let changed = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &changed_session,
            &cancellation,
        )
        .unwrap();
        changed.dynamic_receiver_obligation().unwrap();
        assert!(!std::sync::Arc::ptr_eq(
            &first_rows,
            &changed.outcome.borrow().as_ref().unwrap().rows
        ));
        assert!(changed_session.scope_step_calls() > 0);
    }

    /// One selected operation of `store`. Dropping it returns the reader, so
    /// the next operation of the same selection opens on it.
    fn with_operation<T>(
        store: &AnalyzerStore,
        workspace: &crate::analyzer::store::WorkspaceId,
        snapshots: &crate::analyzer::store::WorkspaceSnapshots,
        body: impl FnOnce(&ReadySelectedResolution<'_, '_>) -> T,
    ) -> T {
        use super::super::super::{
            SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
        };
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Python);
        let cancellation = CancellationToken::new();
        let services = MutationServices::default();
        let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
        let SelectedResolutionOperationOpenOutcome::Ready(selected) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    workspace,
                    snapshots,
                    &languages,
                    &[],
                )
                .with_read_reuse(&services),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("selected Python operation")
        };
        body(&selected.ready)
    }

    /// The scan this reader holds under `key`, for this operation or any other.
    fn held_scan(
        ready: &ReadySelectedResolution<'_, '_>,
        key: &MutationMemoKey,
    ) -> Option<HeldMutationScan> {
        let inventory = &ready.inventory;
        let retained = &inventory.retained().python_mutation_memo;
        retained
            .get(key)
            .or_else(|| inventory.python_operation_mutations.get(key))
    }

    /// One inventory read by a fresh query: its rows and its scope steps.
    /// `None` rows are a stopped scan.
    fn read_inventory(
        ready: &ReadySelectedResolution<'_, '_>,
        scan: MutationScan,
        budget: usize,
    ) -> (Option<std::sync::Arc<[StructuralMutation]>>, usize) {
        let cancellation = CancellationToken::new();
        let session = ResolutionSession::bounded_with_total_work(
            ReceiverAnalysisBudget::default(),
            budget,
            Some(&cancellation),
        );
        let query = PythonMutationQuery::new(
            ready,
            9575,
            PythonBindingProfile::Runtime,
            &session,
            &cancellation,
        )
        .unwrap();
        let (rows, quality) = match scan {
            MutationScan::All => {
                query.dynamic_receiver_obligation().unwrap();
                let outcome = query.outcome.borrow();
                let outcome = outcome.as_ref().unwrap();
                (outcome.rows.clone(), outcome.quality)
            }
            MutationScan::Parent => {
                query.parent_write_opens_completed().unwrap();
                let outcome = query.parent_outcome.borrow();
                let outcome = outcome.as_ref().unwrap();
                (outcome.rows.clone(), outcome.quality)
            }
        };
        let steps = session.scope_step_calls();
        (
            (quality == MutationQuality::Completed).then_some(rows),
            steps,
        )
    }

    const AMPLE: usize = 10_000;

    /// A published write that both inventories read.
    fn parent_write_fixture() -> (
        AnalyzerStore,
        crate::analyzer::store::WorkspaceId,
        crate::analyzer::store::WorkspaceSnapshots,
    ) {
        let fixture = published_mutation_fixture();
        rename_write(&fixture.0, "__bases__");
        fixture
    }

    /// Repair the published write in place, as a summary repair does: the
    /// selection's mounts and summary keep their identities.
    fn rename_write(store: &AnalyzerStore, name: &'static str) {
        store.conn.execute_fixture(move |connection| {
            connection
                .execute(
                    "UPDATE python_member_operation_names SET spelling=?1 WHERE operation=9575",
                    [name],
                )
                .unwrap();
        });
    }

    const SCANS: [MutationScan; 2] = [MutationScan::All, MutationScan::Parent];

    /// Fill both inventories in one operation, then read them in a second one
    /// on the same reader. Returns, per inventory, the two reads' rows.
    fn read_across_operations(
        fixture: &(
            AnalyzerStore,
            crate::analyzer::store::WorkspaceId,
            crate::analyzer::store::WorkspaceSnapshots,
        ),
        end_first: impl FnOnce(&ReadySelectedResolution<'_, '_>),
        between: impl FnOnce(&AnalyzerStore),
        begin_second: impl FnOnce(&ReadySelectedResolution<'_, '_>),
    ) -> [[std::sync::Arc<[StructuralMutation]>; 2]; 2] {
        let (store, workspace, snapshots) = fixture;
        let first = with_operation(store, workspace, snapshots, |ready| {
            let rows = SCANS.map(|scan| read_inventory(ready, scan, AMPLE).0.unwrap());
            end_first(ready);
            rows
        });
        between(store);
        let second = with_operation(store, workspace, snapshots, |ready| {
            // Without the first operation's entries a rescan would prove
            // nothing about when they may be read.
            let (authority, _) =
                MutationAuthority::current(&ready.inventory, 9575, PythonBindingProfile::Runtime)
                    .unwrap();
            for (scan, rows) in SCANS.into_iter().zip(&first) {
                let entry = ready
                    .inventory
                    .retained()
                    .python_mutation_memo
                    .get(&(authority, scan))
                    .expect("the second operation opens on the first one's reader");
                assert!(std::sync::Arc::ptr_eq(&entry.rows, rows));
            }
            begin_second(ready);
            SCANS.map(|scan| read_inventory(ready, scan, AMPLE).0.unwrap())
        });
        let [all, parent] = first;
        let [second_all, second_parent] = second;
        [[all, second_all], [parent, second_parent]]
    }

    fn assert_rescanned(reads: &[[std::sync::Arc<[StructuralMutation]>; 2]; 2], change: &str) {
        for [first, second] in reads {
            assert!(!std::sync::Arc::ptr_eq(first, second), "{change}");
            assert_eq!(format!("{first:?}"), format!("{second:?}"), "{change}");
        }
    }

    fn write_temp(ready: &ReadySelectedResolution<'_, '_>, sql: &str) {
        ready
            .inventory
            .with_owned_temp_write(|connection| {
                connection.execute_batch(sql)?;
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn a_later_operation_replays_a_completed_scan_and_its_exact_work() {
        let fixture = parent_write_fixture();
        let reads = read_across_operations(&fixture, |_| {}, |_| {}, |_| {});
        for [first, second] in &reads {
            assert!(!first.is_empty());
            assert!(std::sync::Arc::ptr_eq(first, second));
        }
        let (store, workspace, snapshots) = &fixture;
        for scan in SCANS {
            let steps = with_operation(store, workspace, snapshots, |ready| {
                let memo = &ready.inventory.retained().python_mutation_memo;
                memo.0.get().unwrap().invalidate_all();
                read_inventory(ready, scan, AMPLE).1
            });
            assert!(steps > 0);
            with_operation(store, workspace, snapshots, |ready| {
                assert_eq!(read_inventory(ready, scan, AMPLE).1, steps, "{scan:?}");
                let short = read_inventory(ready, scan, steps - 1);
                assert!(short.0.is_none(), "{scan:?}: one step short must stop");
            });
        }
    }

    #[test]
    fn a_later_operation_keeps_what_a_replayed_scan_left_open() {
        let (store, workspace, snapshots) = published_mutation_fixture();
        // The write's receiver no longer resolves.
        store.conn.execute_fixture(|connection| {
            let removed = connection
                .execute("DELETE FROM resolution_reference_lookup_identities", [])
                .unwrap();
            assert_eq!(removed, 1);
        });
        let [(first_rows, first), (second_rows, second)] = [(); 2].map(|()| {
            with_operation(&store, &workspace, &snapshots, |ready| {
                let cancellation = CancellationToken::new();
                let session = ResolutionSession::unbounded();
                let query = PythonMutationQuery::new(
                    ready,
                    9575,
                    PythonBindingProfile::Runtime,
                    &session,
                    &cancellation,
                )
                .unwrap();
                let obligation = query.dynamic_receiver_obligation().unwrap();
                let rows = query.outcome.borrow().as_ref().unwrap().rows.clone();
                (rows, obligation)
            })
        });
        assert!(std::sync::Arc::ptr_eq(&first_rows, &second_rows));
        assert_eq!(first, dynamic_receiver_query_obligation(&first_rows));
        assert!(first.is_some());
        assert_eq!(first, second);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn a_later_operation_rescans_after_any_input_change() {
        let fixture = parent_write_fixture();
        // Create the probe before opening the reader. Main DDL restages
        // the selection, but this test needs a data-only commit.
        fixture.0.advance_data_version_for_test();
        let reads = read_across_operations(
            &fixture,
            |_| {},
            AnalyzerStore::advance_data_version_for_test,
            |_| {},
        );
        assert_rescanned(&reads, "a commit to main");

        let reads = read_across_operations(
            &parent_write_fixture(),
            |_| {},
            |store| rename_write(store, "__mro_entries__"),
            |_| {},
        );
        for [before, after] in reads {
            assert_eq!(before[0].names, ["__bases__"]);
            assert_eq!(after[0].names, ["__mro_entries__"], "an in-place repair");
        }

        // The definitions are what they were, so only the TEMP schema version
        // tells that a guard could have been away meanwhile.
        let reads = read_across_operations(
            &parent_write_fixture(),
            |ready| {
                // Unaccounted TEMP DDL discards the selection itself. Model
                // owned DDL, which preserves the selection and its scan memo.
                let version = || {
                    ready
                        .inventory
                        .connection()
                        .query_row(crate::analyzer::store::TEMP_SCHEMA_VERSION_SQL, [], |row| {
                            row.get::<_, i64>(0)
                        })
                        .unwrap()
                };
                let before = version();
                write_temp(ready, "CREATE TEMP TABLE probe(x); DROP TABLE temp.probe");
                let delta = version() - before;
                assert!(delta > 0);
                ready.inventory.account_committed_schema_changes(delta);
            },
            |_| {},
            |_| {},
        );
        assert_rescanned(&reads, "a TEMP schema change after the scan");

        for sql in [
            "CREATE TEMP TABLE probe(x)",
            "CREATE TEMP TABLE python_member_operations AS
             SELECT * FROM main.python_member_operations;
             CREATE INDEX temp.python_member_operations_inventory
             ON python_member_operations(blob_id,name_kind,effect,site)",
        ] {
            let reads = read_across_operations(
                &parent_write_fixture(),
                |_| {},
                |_| {},
                |ready| write_temp(ready, sql),
            );
            assert_rescanned(&reads, sql);
        }
    }

    #[test]
    fn a_parent_inventory_is_not_reused_over_an_in_place_repair() {
        let (store, workspace, snapshots) = parent_write_fixture();
        with_operation(&store, &workspace, &snapshots, |ready| {
            let read = || {
                read_inventory(ready, MutationScan::Parent, AMPLE)
                    .0
                    .unwrap()
            };
            let before = read();
            assert!(std::sync::Arc::ptr_eq(&before, &read()));
            rename_write(&store, "__mro_entries__");
            assert_eq!(read()[0].names, ["__mro_entries__"]);
        });
    }

    /// The operation reuses its own scan of every write, and leaves nothing on
    /// the reader, where no later operation could read it.
    fn assert_scans_stay_in_the_operation(ready: &ReadySelectedResolution<'_, '_>) {
        let read = |scan| read_inventory(ready, scan, AMPLE).0.unwrap();
        let [all, parent] = SCANS.map(read);
        assert!(!all.is_empty());
        assert!(std::sync::Arc::ptr_eq(&all, &read(MutationScan::All)));
        let again = read(MutationScan::Parent);
        assert!(!std::sync::Arc::ptr_eq(&parent, &again));
        assert_eq!(format!("{parent:?}"), format!("{again:?}"));
        let (authority, _) =
            MutationAuthority::current(&ready.inventory, 9575, PythonBindingProfile::Runtime)
                .unwrap();
        for scan in SCANS {
            let retained = &ready.inventory.retained().python_mutation_memo;
            assert!(retained.get(&(authority, scan)).is_none(), "{scan:?}");
        }
    }

    #[test]
    fn an_operation_that_staged_rows_shares_no_scan() {
        let staged = |ready: &ReadySelectedResolution<'_, '_>| write_temp(ready, "");
        let reads = read_across_operations(&parent_write_fixture(), |_| {}, |_| {}, staged);
        assert_rescanned(&reads, "staged before the read");

        let (store, workspace, snapshots) = parent_write_fixture();
        for _ in 0..2 {
            with_operation(&store, &workspace, &snapshots, |ready| {
                staged(ready);
                assert_scans_stay_in_the_operation(ready);
            });
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: test checks that the selected reader can write main"
    )]
    fn a_reader_that_can_write_main_shares_no_scan() {
        let (store, workspace, snapshots) = parent_write_fixture();
        // The pool hands this writable connection to both operations.
        drop(
            store
                .read_conn_with_acquisition(
                    &store.active_readers,
                    brokk_bifrost_core::cache_db::open_unified_connection,
                    || store.active_readers.acquire(),
                )
                .unwrap(),
        );
        for _ in 0..2 {
            with_operation(&store, &workspace, &snapshots, |ready| {
                let main = ready.inventory.connection().is_readonly(rusqlite::MAIN_DB);
                assert!(!main.unwrap());
                assert_scans_stay_in_the_operation(ready);
            });
        }
    }

    /// `RetainedReadWitness` covers TEMP rows only through the mount table's
    /// guards. A scan that read another TEMP table would need more.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: test reads the selected SQL trace connection directly"
    )]
    fn mutation_scans_read_no_temp_table_but_the_guarded_mounts() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        let (store, workspace, snapshots) = parent_write_fixture();
        with_operation(&store, &workspace, &snapshots, |ready| {
            let connection = ready.inventory.connection();
            let temp_tables = connection
                .prepare("SELECT name FROM temp.sqlite_schema WHERE type='table'")
                .unwrap()
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<HashSet<_>>>()
                .unwrap();
            let read = std::sync::Arc::new(std::sync::Mutex::new(HashSet::default()));
            let seen = read.clone();
            connection
                .authorizer(Some(move |context: AuthContext<'_>| {
                    if let AuthAction::Read {
                        table_name,
                        column_name,
                    } = context.action
                        && context.database_name == Some("temp")
                    {
                        seen.lock().unwrap().insert((
                            table_name.to_owned(),
                            column_name.to_owned(),
                            context.accessor.map(str::to_owned),
                        ));
                    }
                    Authorization::Allow
                }))
                .unwrap();
            for scan in SCANS {
                assert!(!read_inventory(ready, scan, AMPLE).0.unwrap().is_empty());
            }
            connection
                .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
                .unwrap();
            let read = read.lock().unwrap();
            // SQLite authorizes every column in a view definition, even
            // unused ones. The Go placement subquery in the member paths
            // view's covered column mentions overlay masks. Prove that the
            // scans do not request that column or use the Go view elsewhere.
            let mut tables = HashSet::default();
            for (table, column, accessor) in read.iter() {
                match table.as_str() {
                    "selected_unit_member_paths" => assert_ne!(column, "covered", "{read:?}"),
                    "selected_go_transient_placements" => {
                        assert_eq!(
                            accessor.as_deref(),
                            Some("selected_unit_member_paths"),
                            "{read:?}"
                        );
                    }
                    "selected_resolution_overlay_masks" => {
                        assert_eq!(
                            accessor.as_deref(),
                            Some("selected_go_transient_placements"),
                            "{read:?}"
                        );
                    }
                    _ if temp_tables.contains(table) => {
                        tables.insert(table.as_str());
                    }
                    _ => {}
                }
            }
            assert_eq!(
                tables,
                ["selected_resolution_mounts"]
                    .into_iter()
                    .collect::<HashSet<_>>(),
                "{read:?}"
            );
        });
    }

    #[test]
    #[hardwon(
        "#14715: another policy's publication failed Python mutation reads with StaleResolution"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn python_mutation_reads_survive_unrelated_main_publications() {
        use super::super::super::{
            SelectedResolutionOperationInput, SelectedResolutionOperationOpenOutcome,
        };
        let (store, workspace, snapshots) = published_mutation_fixture();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Python);
        let cancellation = CancellationToken::new();
        let services = MutationServices::default();
        let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
        let SelectedResolutionOperationOpenOutcome::Ready(selected) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                )
                .with_read_reuse(&services),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("published Python fixture must open a selected operation");
        };
        let inventory = &selected.ready.inventory;
        let session = ResolutionSession::unbounded();
        let mutations = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &session,
            &cancellation,
        )
        .unwrap();
        assert!(mutations.dynamic_receiver_obligation().unwrap().is_none());
        let class = mutations.outcome.borrow().as_ref().unwrap().rows[0].classes[0];
        let rows = mutations.operations_for_owners("before", &[class]).unwrap();
        assert_eq!(rows.len(), 1);
        let guard = mutations.derived_read_guard().unwrap();
        let still_answers = |step: &str| {
            assert_eq!(
                mutations
                    .operations_for_owners("before", &[class])
                    .unwrap_or_else(|error| panic!("{step}: {error:?}"))
                    .len(),
                1,
                "{step}"
            );
            mutations
                .validate_witness(&rows[0].witness)
                .unwrap_or_else(|error| panic!("{step}: {error:?}"));
            guard
                .validate_current_use(&selected.ready, &cancellation)
                .unwrap_or_else(|error| panic!("{step}: {error:?}"));
        };

        // Another policy's writer commits, as lazy publication does, without
        // touching a selected row. The operation's stamp memo hides the commit
        // from interior reads.
        store.advance_data_version_for_test();
        drop(
            inventory
                .derivation_read()
                .unwrap()
                .expect("reader available"),
        );
        let reuse_session = ResolutionSession::unbounded();
        let reuse = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &reuse_session,
            &cancellation,
        )
        .unwrap();
        let old_main = held_scan(&selected.ready, &(reuse.authority, MutationScan::All))
            .unwrap()
            .main
            .lock()
            .unwrap()
            .to_owned();
        reuse.dynamic_receiver_obligation().unwrap();
        assert!(std::sync::Arc::ptr_eq(
            &mutations.outcome.borrow().as_ref().unwrap().rows,
            &reuse.outcome.borrow().as_ref().unwrap().rows
        ));
        let new_main = held_scan(&selected.ready, &(reuse.authority, MutationScan::All))
            .unwrap()
            .main
            .lock()
            .unwrap()
            .to_owned();
        assert_ne!(old_main, new_main);
        still_answers("memoized stamp");

        // The reader's first typed read creates its lazy TEMP schema, which
        // clears the memo: the next mutation read sees the commit. This is the
        // order a cold policy process lost.
        let generic_formals_exist = || -> bool {
            inventory
                .connection()
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema
                     WHERE name='selected_resolution_stage_generic_formals')",
                    [],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert!(!generic_formals_exist(), "the boundary must still be ahead");
        inventory
            .ensure_generic_formals_schema(inventory.connection())
            .unwrap();
        assert!(generic_formals_exist());
        still_answers("after the lazy TEMP schema");

        // A nested derivation demand is a boundary too: its read clears the
        // memo, and the reader's first statement inside the snapshot sees a
        // commit that landed before it.
        store.advance_data_version_for_test();
        let lease = inventory
            .derivation_read()
            .unwrap()
            .expect("no crate stage holds this reader");
        still_answers("inside the derivation read");

        // The demand ends, and a second commit lands before the next read.
        store.advance_data_version_for_test();
        drop(lease);
        still_answers("after the derivation read");

        // Fill for the current TEMP authority before changing main, so the
        // fresh query below must validate the entry's older publication.
        let before_stale_session = ResolutionSession::unbounded();
        let before_stale = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &before_stale_session,
            &cancellation,
        )
        .unwrap();
        before_stale.dynamic_receiver_obligation().unwrap();
        assert!(
            held_scan(
                &selected.ready,
                &(before_stale.authority, MutationScan::All)
            )
            .is_some()
        );

        // A commit that does change a selected input still fails closed, for
        // the scan, its rows and the derived header alike.
        store.conn.execute(|conn| {
            assert_eq!(
                conn.execute(
                    "UPDATE resolution_producer_epochs SET producer_epoch='14715-other'
                     WHERE lang='python'",
                    [],
                )
                .unwrap(),
                1
            );
        });
        drop(
            inventory
                .derivation_read()
                .unwrap()
                .expect("no crate stage holds this reader"),
        );
        let stale_session = ResolutionSession::unbounded();
        let stale = PythonMutationQuery::new(
            &selected.ready,
            9575,
            PythonBindingProfile::Runtime,
            &stale_session,
            &cancellation,
        )
        .unwrap();
        assert!(
            stale
                .dynamic_receiver_obligation()
                .is_err_and(|error| error.is_stale_resolution())
        );
        assert!(
            mutations
                .operations_for_owners("before", &[class])
                .is_err_and(|error| error.is_stale_resolution())
        );
        assert!(
            mutations
                .validate_witness(&rows[0].witness)
                .is_err_and(|error| error.is_stale_resolution())
        );
        assert!(
            guard
                .validate_current_use(&selected.ready, &cancellation)
                .is_err_and(|error| error.is_stale_resolution())
        );
    }

    #[test]
    #[hardwon("#9575: Python mutation reads reused results without dependency evidence")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn python_import_mutation_reads_recheck_selected_context() {
        let (store, workspace, snapshots) = published_mutation_fixture();

        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("python", Language::Python)];
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("published Python fixture must open a selected inventory");
        };
        let session = ResolutionSession::unbounded();
        let read = |session: &ResolutionSession, cancellation: &CancellationToken| {
            structural_mutations(
                &selection,
                9575,
                PythonBindingProfile::Runtime,
                session,
                cancellation,
                |blob| {
                    crate::analyzer::store::python_binding_rows::PythonBindingRows::load(
                        selection.connection(),
                        &store.cache_budget,
                        blob,
                        None,
                        cancellation,
                    )
                },
            )
        };
        let limited = ResolutionSession::bounded_with_total_work(
            ReceiverAnalysisBudget::default(),
            0,
            Some(&cancellation),
        );
        let blob = selection.connection().query_row(
            "SELECT blob_id FROM temp.selected_resolution_mounts WHERE storage_language='python'",
            [], |row| row.get(0),
        ).unwrap();
        let binding_rows = crate::analyzer::store::python_binding_rows::PythonBindingRows::load(
            selection.connection(),
            &store.cache_budget,
            blob,
            None,
            &cancellation,
        )
        .unwrap()
        .unwrap();
        let mut lexical = super::super::super::python_lexical::lexical_selection(
            &binding_rows,
            102,
            "receiver",
            PythonBindingProfile::Runtime,
            super::super::super::python_lexical::PythonBindingProofs::default(),
        )
        .expect("published receiver observation must select a lexical state");
        let mut budget = crate::analyzer::resolution::temporal_binding::SessionBudget {
            session: &limited,
            cancellation: &cancellation,
        };
        super::super::super::python_lexical::select_lexical(
            &mut lexical,
            &binding_rows,
            &mut budget,
            &cancellation,
        )
        .unwrap();
        assert!(
            lexical.selection.stopped.is_some(),
            "a zero work allowance must stop the real lexical receiver path"
        );
        let stopped = read(&limited, &cancellation).unwrap();
        assert_eq!(stopped.len(), 1);
        assert!(stopped[0].open_receiver);
        let cold = read(&session, &cancellation).unwrap();
        assert!(!cold[0].open_receiver);
        assert_eq!(cold.len(), 1, "the read must start with a real mutation");
        assert!(cold[0].matches_name("before"));
        assert!(cold[0].could_write_class_member(cold[0].classes[0], "before"));
        let repeated = read(&session, &cancellation).unwrap();
        assert_eq!(format!("{cold:?}"), format!("{repeated:?}"));
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(read(&session, &cancelled).unwrap_err().is_cancelled());

        // An unavailable source publication is incomplete, not cancellation
        // or proof that a reflective mutation cannot reach an import.
        let missing = structural_mutations(
            &selection,
            9575,
            PythonBindingProfile::Runtime,
            &session,
            &cancellation,
            |_| Ok(None),
        )
        .unwrap_err();
        assert!(missing.is_missing_required_source_facts(), "{missing}");
        assert!(!missing.is_cancelled());
        let interrupted = CancellationToken::new();
        let error = structural_mutations(
            &selection,
            9575,
            PythonBindingProfile::Runtime,
            &session,
            &interrupted,
            |_| {
                interrupted.cancel();
                Ok(None)
            },
        )
        .unwrap_err();
        assert!(error.is_cancelled(), "{error}");

        // Exercise the same owner-index path as PythonRules, with real SQL
        // and lexical work. Repeated derived reads must not spend a second
        // full scan or select indices from a different raw result.
        let services = MutationServices::default();
        let bounded =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
        let work_before = bounded.finish(()).work().scope_nodes;
        let cohort = query(&selection, &store, Some(&services), &bounded, &cancellation).unwrap();
        assert!(cohort.dynamic_receiver_obligation().unwrap().is_none());
        let class = cohort.outcome.borrow().as_ref().unwrap().rows[0].classes[0];
        let mount = super::super::super::SelectedMountTable::new(&selection)
            .mount_by_ordinal(SelectedResolutionMountOrdinal::new(
                class.ordinal().unwrap(),
            ))
            .unwrap();
        let other = crate::analyzer::resolution::mounted_site_semantic(
            mount.fragment(),
            ResolutionSiteId::new(104),
        );
        let work_filled = bounded.finish(()).work().scope_nodes;
        assert!(
            work_filled > work_before,
            "cold cohort must walk the actual receiver binding"
        );
        let refusal_before = services.0.load(std::sync::atomic::Ordering::Relaxed);
        let rows = cohort.operations_for_owners("before", &[class]).unwrap();
        assert_eq!(rows.len(), 1);
        let old_witness = rows[0].witness.clone();
        assert!(
            cohort
                .operations_for_owners("before", &[other])
                .unwrap()
                .is_empty()
        );
        assert!(
            cohort
                .class_member_may_be_mutated(&[class], "before")
                .unwrap()
        );
        assert!(cohort.dynamic_receiver_obligation().unwrap().is_none());
        assert_eq!(
            cohort
                .operations_for_owners("before", &[class])
                .unwrap()
                .len(),
            1
        );
        assert_eq!(bounded.finish(()).work().scope_nodes, work_filled);
        assert!(
            services.0.load(std::sync::atomic::Ordering::Relaxed) > refusal_before,
            "derived cache hits must refuse retained reuse too"
        );
        let stopped_cohort =
            query(&selection, &store, Some(&services), &limited, &cancellation).unwrap();
        assert!(
            stopped_cohort
                .dynamic_receiver_obligation()
                .unwrap()
                .is_some()
        );
        assert!(matches!(
            stopped_cohort.outcome.borrow().as_ref().unwrap().quality,
            MutationQuality::Stopped(_)
        ));
        assert!(
            stopped_cohort
                .operations_for_owners("before", &[class])
                .unwrap()
                .is_empty()
        );
        assert!(
            stopped_cohort
                .dynamic_receiver_obligation()
                .unwrap()
                .is_some()
        );
        let fresh_cohort =
            query(&selection, &store, Some(&services), &session, &cancellation).unwrap();
        assert_eq!(
            fresh_cohort
                .operations_for_owners("before", &[class])
                .unwrap()
                .len(),
            1
        );
        assert!(
            fresh_cohort
                .dynamic_receiver_obligation()
                .unwrap()
                .is_none()
        );
        assert!(
            fresh_cohort
                .validate_witness(&old_witness)
                .unwrap_err()
                .is_stale_resolution()
        );
        let missing_services = query(&selection, &store, None, &session, &cancellation);
        assert!(
            missing_services.is_err(),
            "missing capability must refuse construction"
        );
        let filled_cancel = CancellationToken::new();
        let filled = query(
            &selection,
            &store,
            Some(&services),
            &session,
            &filled_cancel,
        )
        .unwrap();
        assert!(filled.dynamic_receiver_obligation().unwrap().is_none());
        filled_cancel.cancel();
        assert!(
            filled
                .dynamic_receiver_obligation()
                .unwrap_err()
                .is_cancelled()
        );

        // The reader uses SQLite's relation lookup. An owned TEMP write may
        // change that relation; the next read must see the owned TEMP write.
        let before_write = selection.staged_read_epoch();
        selection.with_owned_temp_write(|connection| {
            connection.execute_batch("CREATE TEMP TABLE python_member_operation_names(operation INTEGER,ordinal INTEGER,spelling TEXT); INSERT INTO temp.python_member_operation_names VALUES(9575,0,'after');")?;
            Ok(())
        }).unwrap();
        assert_ne!(selection.staged_read_epoch(), before_write);
        assert!(
            cohort
                .dynamic_receiver_obligation()
                .unwrap_err()
                .is_stale_resolution()
        );
        assert!(
            cohort
                .validate_witness(&old_witness)
                .unwrap_err()
                .is_stale_resolution()
        );
        let changed_cohort =
            query(&selection, &store, Some(&services), &session, &cancellation).unwrap();
        assert!(
            changed_cohort
                .operations_for_owners("before", &[class])
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            changed_cohort
                .operations_for_owners("after", &[class])
                .unwrap()
                .len(),
            1
        );
        assert!(
            changed_cohort
                .dynamic_receiver_obligation()
                .unwrap()
                .is_none()
        );
        let changed = read(&session, &cancellation).unwrap();
        assert_eq!(changed.len(), 1);
        assert!(!changed[0].matches_name("before"));
        assert!(changed[0].matches_name("after"));
        assert!(!changed[0].could_write_class_member(cold[0].classes[0], "before"));
        assert!(changed[0].could_write_class_member(cold[0].classes[0], "after"));

        selection
            .with_owned_temp_write(|connection| {
                connection.execute(
                    "UPDATE temp.python_member_operation_names SET spelling='retry'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(read(&session, &cancelled).unwrap_err().is_cancelled());
        let retried = read(&session, &cancellation).unwrap();
        assert_eq!(retried.len(), 1);
        assert!(retried[0].matches_name("retry"));

        selection
            .with_owned_temp_write(|connection| {
                connection.execute_batch("DROP TABLE temp.python_member_operation_names")?;
                Ok(())
            })
            .unwrap();
        drop((stopped, repeated, changed, retried, read));
        drop((
            cohort,
            stopped_cohort,
            fresh_cohort,
            missing_services,
            filled,
            changed_cohort,
        ));
        drop(selection);
        let SelectedResolutionMountInventoryOutcome::Ready(next) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &languages,
                &[],
                &cancellation,
            )
            .unwrap()
        else {
            panic!("the next request must reopen the published fixture");
        };
        let fresh = structural_mutations(
            &next,
            9575,
            PythonBindingProfile::Runtime,
            &session,
            &cancellation,
            |blob| {
                crate::analyzer::store::python_binding_rows::PythonBindingRows::load(
                    next.connection(),
                    &store.cache_budget,
                    blob,
                    None,
                    &cancellation,
                )
            },
        )
        .unwrap();
        let same = structural_mutations(
            &next,
            9575,
            PythonBindingProfile::Runtime,
            &session,
            &cancellation,
            |blob| {
                crate::analyzer::store::python_binding_rows::PythonBindingRows::load(
                    next.connection(),
                    &store.cache_budget,
                    blob,
                    None,
                    &cancellation,
                )
            },
        )
        .unwrap();
        assert_eq!(format!("{cold:?}"), format!("{fresh:?}"));
        assert_eq!(format!("{same:?}"), format!("{fresh:?}"));
        drop(cold);
        assert!(
            structural_mutations(
                &next,
                -1,
                PythonBindingProfile::Runtime,
                &session,
                &cancelled,
                |_| panic!("empty mutation relation needs no binding-row load"),
            )
            .unwrap_err()
            .is_cancelled()
        );
    }
}
