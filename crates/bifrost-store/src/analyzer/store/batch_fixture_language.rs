//! Test-only generic language for the shared unit-summary batch driver.
//!
//! This fixture exists to exercise the shared summary driver with direct and
//! nonlocal reads, absent and unavailable peers, same-wave movement, mixed
//! cyclic and acyclic waves, refusals, cancellation and outside input changes.
//! It implements [`UnitSummaryLanguage`] only; the shared batch driver and its
//! opt-in batch trait are added in P5a-Step-1 without changing this fixture's
//! data model:
//!
//! - `stage` writes the writer-local scheduler TEMP rows. It stays a writer
//!   setup step in the batch driver.
//! - `inputs` returns owned values from the immutable scenario. In the batch
//!   driver the writer runs it per window to extract the worker input.
//! - `derive` reads only its owned `UnitInputs`, the immutable scenario and
//!   the shared summary rows through `ForeignReader`. It never reads TEMP, so
//!   it can run on a worker connection with a snapshot foreign reader.
//!
//! The fixture is never registered in production. It is compiled under
//! `cfg(any(test, feature = "test-support"))` and its language string is one of
//! the shared driver's existing spellings.
//!
//! # Scenario
//!
//! [`width_invariance_scenario`] is the multi-process workload: mixed waves,
//! a stable self-loop, a two-unit cycle, same-wave nonlocal reads, an absent
//! key, a refused unit, and an oscillating unit whose 4-round chain withdraws.
//! Revisions change two inputs to exercise outside invalidation between passes.
//!
//! # Answers
//!
//! Every unit publishes one `fixture_answer` gap whose detail records the
//! canonical answer (`surface`, `degraded`, `interface`). The persisted
//! summary identity additionally covers the shared input reads and the consumed
//! set, so the canonical snapshot in [`CanonicalUnit`] is the width-invariance
//! oracle.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::CancellationToken;
use crate::analyzer::canonical_hash::{CanonicalHasher, lower_hex_string};

use super::unit_summaries::{
    BatchSummaryLanguage, ConsumedDependency, ForeignReader, PreparedWorkerInput, ReadKind,
    SnapshotForeignReader, UnitDependency, UnitInputs, UnitOutputs, UnitRead, UnitSummaryLanguage,
};
use super::{AnalyzerStore, GenerationId, Result, StoreError, WorkspaceId, WorkspaceSnapshotId};

/// A live summary id and interface digest, or none.
type LiveAnswer = Option<(i64, Vec<u8>)>;

/// Generous fixed bound so a regression in convergent fixtures trips an
/// assertion instead of running forever.
const MAX_FIXTURE_UNITS: usize = 64;

/// How a nonlocal read is expected to resolve in the workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FixtureReadKind {
    /// A peer that settles during the same pass.
    Successful,
    /// A key that is not staged in any pass.
    Absent,
    /// A staged peer that may not have settled when this unit is derived.
    Unavailable,
}

impl FixtureReadKind {
    fn read_kind(self) -> ReadKind {
        match self {
            Self::Successful => ReadKind::Endpoint,
            Self::Absent => ReadKind::Absence,
            Self::Unavailable => ReadKind::ClosureBindings,
        }
    }
}

/// One nonlocal read (no ordering edge) of another unit or an absent key.
#[derive(Clone, Copy, Debug)]
pub struct FixtureRead {
    pub kind: FixtureReadKind,
    /// Staged target unit id; ignored for [`FixtureReadKind::Absent`].
    pub target_unit: i64,
    /// Key observed as absent for [`FixtureReadKind::Absent`].
    pub absent_key: [u8; 32],
}

/// One unit of the fixture scenario.
#[derive(Clone, Debug)]
pub struct FixtureUnit {
    pub key: [u8; 32],
    pub label: &'static str,
    /// Own input used by revision 1.
    pub input: u8,
    /// Own input used by revision 2 and later; `None` keeps `input`.
    pub next_input: Option<u8>,
    /// The unit's declared published surface value.
    pub surface: u8,
    /// Surface used by revision 2 and later; `None` keeps `surface`.
    pub next_surface: Option<u8>,
    /// Keep the interface stable even when the unit's input changes.
    pub interface_ignores_input: bool,
    /// Ordering edges and direct dependencies (unit ids, 1-based).
    pub dependencies: Vec<i64>,
    /// Nonlocal reads with no ordering edge.
    pub reads: Vec<FixtureRead>,
    /// Derivation refuses with `missing_required_source_facts`.
    pub refuse: bool,
    /// Refuse from revision 2 onward.
    pub next_refuse: bool,
    /// A nonlocal read of the unit's own key whose interface flips every
    /// attempt, so the four-round fixpoint limit withdraws the chain.
    pub oscillates: bool,
    /// The unit is an SCC member: its published surface must not fold the
    /// dependency digests back into its own interface, or the cycle would
    /// never converge. Dependency availability still feeds the answer.
    pub cycles: bool,
}

impl FixtureUnit {
    fn input_for(&self, revision_epoch: u8) -> u8 {
        if revision_epoch >= 1 {
            self.next_input.unwrap_or(self.input)
        } else {
            self.input
        }
    }

    fn refuse_for(&self, revision_epoch: u8) -> bool {
        self.refuse || (revision_epoch >= 1 && self.next_refuse)
    }

    fn surface_for(&self, revision_epoch: u8) -> u8 {
        if revision_epoch >= 1 {
            self.next_surface.unwrap_or(self.surface)
        } else {
            self.surface
        }
    }
}

/// A complete fixture scenario. Unit ids are the 1-based positions.
#[derive(Clone, Debug)]
pub struct FixtureScenario {
    units: Vec<FixtureUnit>,
}

impl FixtureScenario {
    pub fn new(units: Vec<FixtureUnit>) -> Self {
        assert!(
            !units.is_empty(),
            "a fixture scenario stages at least one unit"
        );
        assert!(
            units.len() <= MAX_FIXTURE_UNITS,
            "fixture scenarios stay small"
        );
        for (index, unit) in units.iter().enumerate() {
            let unit_id = index as i64 + 1;
            assert!(
                unit.dependencies
                    .iter()
                    .all(|dependency| (1..=units.len() as i64).contains(dependency)),
                "fixture unit {unit_id} names an out-of-range dependency: {:?}",
                unit.dependencies
            );
            assert!(
                unit.reads.iter().all(|read| {
                    read.kind == FixtureReadKind::Absent
                        || (1..=units.len() as i64).contains(&read.target_unit)
                }),
                "fixture unit {unit_id} names an out-of-range read target: {:?}",
                unit.reads
            );
            assert!(
                !unit.oscillates || unit.dependencies.is_empty(),
                "an oscillating fixture unit reads itself nonlocally, without an edge"
            );
        }
        Self { units }
    }

    pub fn units(&self) -> &[FixtureUnit] {
        &self.units
    }

    fn unit(&self, unit_id: i64) -> &FixtureUnit {
        &self.units[unit_id as usize - 1]
    }

    fn key(&self, unit_id: i64) -> [u8; 32] {
        self.unit(unit_id).key
    }

    fn unit_key_for_read(&self, read: &FixtureRead) -> [u8; 32] {
        match read.kind {
            FixtureReadKind::Absent => read.absent_key,
            FixtureReadKind::Successful | FixtureReadKind::Unavailable => {
                self.key(read.target_unit)
            }
        }
    }
}

/// The canonical logical answer of one fixture unit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureAnswer {
    pub surface: u8,
    pub degraded: bool,
    pub interface: [u8; 32],
}

/// The two foreign readers the fixture's answer computation shares: the
/// serial writer reader and the batch pre-wave snapshot reader.
pub trait FixtureForeignReader {
    fn consume(&mut self, unit_key: [u8; 32], kind: ReadKind) -> Result<Option<i64>>;
}

impl FixtureForeignReader for ForeignReader<'_> {
    fn consume(&mut self, unit_key: [u8; 32], kind: ReadKind) -> Result<Option<i64>> {
        ForeignReader::consume(self, unit_key, kind)
    }
}

impl FixtureForeignReader for SnapshotForeignReader<'_> {
    fn consume(&mut self, unit_key: [u8; 32], kind: ReadKind) -> Result<Option<i64>> {
        SnapshotForeignReader::consume(self, unit_key, kind)
    }
}

/// Test-only outside-invalidation hooks. They run on the writer today and in
/// the worker in the batch driver, so they may only mutate in-memory fixture
/// state. A test can use [`FixtureHooksContext::overrides`] to change a later
/// unit's input and observe the refreshed input in that unit's `inputs`.
pub trait FixtureHooks: Send + Sync {
    /// Runs on a worker before the unit derives. A test can delay an earlier
    /// unit here so later units finish first.
    fn before_worker_derive(&self, _unit_id: i64, _context: &FixtureHooksContext) {}

    /// Runs on the writer after a unit's worker input was extracted and before
    /// the window's workers start. Mutating that unit's override here makes
    /// the worker's lookup digest stale, exercising Rule 1.
    fn after_worker_extraction(&self, _unit_id: i64, _context: &FixtureHooksContext) {}

    fn after_unit_derived(
        &self,
        _unit_id: i64,
        _answer: &FixtureAnswer,
        _context: &FixtureHooksContext,
    ) {
    }
}

/// In-memory inputs a hook may change. Unit inputs are read per unit, so a
/// later unit observes an override; a unit already derived does not, which is
/// the outside-invalidation state the batch commit revalidation must reject.
#[derive(Default)]
pub struct FixtureHooksContext {
    pub overrides: Arc<Mutex<HashMap<i64, u8>>>,
    /// Refuse this unit's second derivation, so a stale retry exercises the
    /// unit-local refusal path.
    pub refuse_on_retry: Mutex<Option<i64>>,
}

/// No hooks. The multi-process workload uses this.
pub struct NoFixtureHooks;

impl FixtureHooks for NoFixtureHooks {}

/// The test-only generic batch fixture language.
pub struct FixtureLanguage {
    scenario: Arc<FixtureScenario>,
    /// Revision epoch: 0 is the first pass, 1 the outside-change pass.
    revision_epoch: u8,
    cancellation: CancellationToken,
    /// Cancel when this unit's derivation runs, after any earlier units in
    /// `ORDER_SQL` order committed.
    cancel_on_unit: Option<i64>,
    /// Fail this unit's derivation with SQLITE_BUSY.
    busy_unit: Option<i64>,
    /// Insert this unit's edges as consumed-only (orders = 0), so the unit can
    /// run in the same wave as a direct dependency.
    orders_zero_unit: Option<i64>,
    /// Certify unchanged units in `stage_unchanged` when their open summary
    /// matches the current input.
    certify_unchanged: bool,
    /// Prove this unit reusable before extraction, to exercise the reuse
    /// commit path even when no real candidate matches.
    force_reuse_unit: Option<i64>,
    /// Extraction calls, for the warm retained-path assertion.
    extractions: Arc<std::sync::atomic::AtomicUsize>,
    /// A bounded resource each derived output holds until its commit drops it.
    output_permits: Option<Arc<PermitPool>>,
    /// The window cap this language reports.
    window_cap: Option<usize>,
    /// Fixpoint rounds this language allows instead of the driver's default.
    rounds: Option<i64>,
    /// Refuse exactly this derivation attempt (1-based) of the unit.
    refuse_attempt: Option<(i64, u32)>,
    /// This unit's answer ignores everything it reads: its output is the same
    /// whatever its peers do, so recovering it moves no output.
    stable_unit: Option<i64>,
    /// Fail this unit's batch derivation with a cancelled error.
    cancel_error_unit: Option<i64>,
    /// Refuse this unit's second extraction, as a unit whose inputs fail to
    /// assemble in a fixpoint turn.
    refuse_extraction_on_retry: Option<i64>,
    /// Replaces `dependency_live_summary` for a key; `None` hides the unit
    /// from direct-dependency reads, as Rust's attached-topology rule can.
    dependency_live: Mutex<HashMap<[u8; 32], LiveAnswer>>,
    /// The request-scoped budget memory and token each worker reader carried.
    product_contexts: Mutex<
        Vec<(
            Arc<super::rust_unit_summaries::staged::StagedMemory>,
            CancellationToken,
        )>,
    >,
    hooks: Arc<dyn FixtureHooks>,
    hook_context: FixtureHooksContext,
    /// Answers by unit key from `derive`, consumed by `write_language_rows`.
    staged: Mutex<BTreeMap<[u8; 32], FixtureAnswer>>,
    /// Interface by summary id for `publication_digests`.
    interfaces: Mutex<HashMap<i64, [u8; 32]>>,
    /// Derivations attempted per unit, to distinguish a stale retry.
    derive_attempts: Mutex<HashMap<i64, u32>>,
    /// Extractions attempted per unit, including a stale-retry extraction.
    extraction_attempts: Mutex<HashMap<i64, u32>>,
}

impl FixtureLanguage {
    pub fn new(
        scenario: Arc<FixtureScenario>,
        revision_epoch: u8,
        cancellation: CancellationToken,
        hooks: Arc<dyn FixtureHooks>,
    ) -> Self {
        Self {
            scenario,
            revision_epoch,
            cancellation,
            cancel_on_unit: None,
            busy_unit: None,
            orders_zero_unit: None,
            certify_unchanged: false,
            force_reuse_unit: None,
            extractions: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            output_permits: None,
            window_cap: None,
            rounds: None,
            refuse_extraction_on_retry: None,
            cancel_error_unit: None,
            refuse_attempt: None,
            stable_unit: None,
            dependency_live: Mutex::new(HashMap::new()),
            product_contexts: Mutex::new(Vec::new()),
            hooks,
            hook_context: FixtureHooksContext::default(),
            staged: Mutex::new(BTreeMap::new()),
            interfaces: Mutex::new(HashMap::new()),
            derive_attempts: Mutex::new(HashMap::new()),
            extraction_attempts: Mutex::new(HashMap::new()),
        }
    }

    /// Every derived output holds one permit of `pool` until it commits.
    pub fn with_output_permits(mut self, pool: Arc<PermitPool>) -> Self {
        self.output_permits = Some(pool);
        self
    }

    /// Fail `unit_id`'s batch derivation with a cancelled error, as a language
    /// that observes the request token does.
    pub fn with_cancel_error_on_unit(mut self, unit_id: i64) -> Self {
        self.cancel_error_unit = Some(unit_id);
        self
    }

    /// Refuse `unit_id`'s `attempt`-th batch derivation only.
    pub fn with_refusal_on_attempt(mut self, unit_id: i64, attempt: u32) -> Self {
        self.refuse_attempt = Some((unit_id, attempt));
        self
    }

    /// Make `unit_id`'s answer independent of what it reads.
    pub fn with_stable_answer(mut self, unit_id: i64) -> Self {
        self.stable_unit = Some(unit_id);
        self
    }

    /// Allow `rounds` fixpoint rounds.
    pub fn with_fixpoint_rounds(mut self, rounds: i64) -> Self {
        self.rounds = Some(rounds);
        self
    }

    /// Refuse `unit_id`'s second extraction with missing source facts.
    pub fn with_extraction_refusal_on_retry(mut self, unit_id: i64) -> Self {
        self.refuse_extraction_on_retry = Some(unit_id);
        self
    }

    /// Report this window cap to the driver.
    pub fn with_window_cap(mut self, cap: usize) -> Self {
        self.window_cap = Some(cap);
        self
    }

    /// Answer direct-dependency reads of `unit_key` with `answer` instead of
    /// the shared live-summary predicate.
    pub fn with_dependency_live(self, unit_key: [u8; 32], answer: Option<(i64, Vec<u8>)>) -> Self {
        self.dependency_live
            .lock()
            .expect("fixture dependency lock")
            .insert(unit_key, answer);
        self
    }

    /// The request-scoped budget memory and cancellation each worker reader
    /// carried, in derivation order.
    #[cfg(test)]
    pub(super) fn product_contexts(
        &self,
    ) -> Vec<(
        Arc<super::rust_unit_summaries::staged::StagedMemory>,
        CancellationToken,
    )> {
        self.product_contexts
            .lock()
            .expect("fixture product context lock")
            .clone()
    }

    pub fn with_force_reuse_unit(mut self, unit_id: i64) -> Self {
        self.force_reuse_unit = Some(unit_id);
        self
    }

    /// The extraction counter this language reports, so a test can read it
    /// after handing the language to the batch entry.
    pub fn extractions_handle(&self) -> Arc<std::sync::atomic::AtomicUsize> {
        Arc::clone(&self.extractions)
    }

    pub fn with_orders_zero_unit(mut self, unit_id: i64) -> Self {
        self.orders_zero_unit = Some(unit_id);
        self
    }

    pub fn with_unchanged_certification(mut self) -> Self {
        self.certify_unchanged = true;
        self
    }

    pub fn extraction_count(&self) -> usize {
        self.extractions.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn extraction_counter(&self) -> Arc<std::sync::atomic::AtomicUsize> {
        Arc::clone(&self.extractions)
    }

    /// Fail this unit's derivation with SQLITE_BUSY.
    pub fn with_busy_unit(mut self, unit_id: i64) -> Self {
        self.busy_unit = Some(unit_id);
        self
    }

    /// Cancel the pass when this unit's derivation runs.
    pub fn with_cancel_on_unit(mut self, unit_id: i64) -> Self {
        self.cancel_on_unit = Some(unit_id);
        self
    }

    /// The overrides handle a test hook may mutate.
    pub fn hook_context(&self) -> &FixtureHooksContext {
        &self.hook_context
    }

    pub fn with_hooks(mut self, hooks: Arc<dyn FixtureHooks>) -> Self {
        self.hooks = hooks;
        self
    }

    fn input_for(&self, unit_id: i64) -> u8 {
        if let Some(overridden) = self
            .hook_context
            .overrides
            .lock()
            .expect("fixture override lock")
            .get(&unit_id)
        {
            return *overridden;
        }
        self.scenario.unit(unit_id).input_for(self.revision_epoch)
    }

    fn answer_for<R: FixtureForeignReader>(
        &self,
        conn: &Connection,
        unit: &UnitInputs,
        dependencies: &[ConsumedDependency],
        reader: &mut R,
    ) -> Result<FixtureAnswer> {
        let spec = self.scenario.unit(unit.unit_id);
        // Hash the input byte the writer captured in this unit's `UnitInputs`,
        // never the live override map: a hook that changes the map after
        // capture must leave the read evidence and the answer consistent, so a
        // batch commit can detect that the worker's input went stale.
        let input = unit
            .reads
            .iter()
            .find(|read| read.kind == "configuration")
            .map(|read| read.digest[0])
            .expect("the fixture always records its configuration input");
        let mut surface = spec.surface_for(self.revision_epoch);
        let interface_input_storage = [input];
        let interface_input: &[u8] = if spec.interface_ignores_input {
            &[]
        } else {
            &interface_input_storage
        };
        let mut degraded = false;
        for dependency in dependencies {
            if dependency.boundary != "workspace" {
                continue;
            }
            if dependency.available {
                if !spec.cycles {
                    surface ^= dependency.consumed_interface_digest[0].rotate_left(1);
                }
            } else {
                degraded = true;
            }
        }
        for read in &spec.reads {
            let key = self.scenario.unit_key_for_read(read);
            let consumed = reader.consume(key, read.kind.read_kind())?;
            match consumed {
                Some(summary_id) => {
                    let interface = interface_of(conn, summary_id)?;
                    surface ^= interface[0].rotate_left(2);
                }
                None => degraded = true,
            }
        }
        let interface = if spec.oscillates {
            let own = unit.unit_key;
            let previous = reader.consume(own, ReadKind::ClosureBindings)?;
            let previous_interface = match previous {
                Some(summary_id) => Some(interface_of(conn, summary_id)?),
                None => None,
            };
            surface ^= match previous_interface {
                Some(previous) => previous[0] ^ 0x5a,
                None => {
                    degraded = true;
                    0x5a
                }
            };
            match previous_interface {
                Some(previous) => {
                    let mut next = previous;
                    next[0] ^= 0xff;
                    next[31] ^= 0xff;
                    next
                }
                None => {
                    let mut hash = CanonicalHasher::new(b"bifrost-p5a-fixture-oscillation:v1");
                    hash.field("unit", &unit.unit_key);
                    hash.field("input", interface_input);
                    hash.field("surface", &[surface]);
                    hash.finish()
                }
            }
        } else {
            let mut hash = CanonicalHasher::new(b"bifrost-p5a-fixture-interface:v1");
            hash.field("unit", &unit.unit_key);
            hash.field("input", interface_input);
            hash.field("surface", &[surface]);
            hash.field("degraded", &[u8::from(degraded)]);
            for dependency in dependencies {
                if dependency.boundary == "workspace" {
                    hash.field("dependency-available", &[u8::from(dependency.available)]);
                }
            }
            hash.finish()
        };
        if self.stable_unit == Some(unit.unit_id) {
            let mut hash = CanonicalHasher::new(b"bifrost-p5a-fixture-stable:v1");
            hash.field("unit", &unit.unit_key);
            return Ok(FixtureAnswer {
                surface: spec.surface_for(self.revision_epoch),
                degraded: false,
                interface: hash.finish(),
            });
        }
        Ok(FixtureAnswer {
            surface,
            degraded,
            interface,
        })
    }
}

fn interface_of(conn: &Connection, summary_id: i64) -> Result<[u8; 32]> {
    let interface: Option<Vec<u8>> = conn.query_row(
        "SELECT interface_digest FROM resolution_unit_summaries WHERE summary_id = ?1",
        [summary_id],
        |row| row.get(0),
    )?;
    let bytes: Vec<u8> = interface.ok_or_else(|| {
        StoreError::corrupt(format!("fixture summary {summary_id} has no interface"))
    })?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        StoreError::corrupt(format!("fixture interface is {} bytes", bytes.len()))
    })
}

impl UnitSummaryLanguage for FixtureLanguage {
    fn lang(&self) -> &'static str {
        // An existing shared-driver spelling keeps the generic fixture outside
        // the production language registry; derivation_identity is fixture
        // specific, so it can never collide with a real Rust summary.
        "rust"
    }

    fn unit_kind(&self) -> &'static str {
        "rust_crate"
    }

    fn derivation_identity(&self) -> [u8; 32] {
        [0xf1; 32]
    }

    fn uses_rust_feature_roster(&self) -> bool {
        false
    }

    fn fixpoint_rounds(&self) -> i64 {
        self.rounds
            .unwrap_or(super::unit_summaries::FIXPOINT_ROUNDS)
    }

    fn dependency_live_summary(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        producer_epoch: &str,
        unit_key: &[u8; 32],
    ) -> Result<Option<(i64, Vec<u8>)>> {
        if let Some(answer) = self
            .dependency_live
            .lock()
            .expect("fixture dependency lock")
            .get(unit_key)
        {
            return Ok(answer.clone());
        }
        self.live_summary(conn, snapshot, producer_epoch, unit_key)
    }

    fn stage_schedule_keys(&self, conn: &Connection) -> Result<()> {
        conn.prepare_cached(
            "INSERT INTO temp.unit_schedule_keys(unit_id, unit_key)
             SELECT candidates.unit_id, candidates.unit_key
             FROM temp.unit_summary_candidates AS candidates
             JOIN temp.unit_schedule_units AS scheduled ON scheduled.unit_id = candidates.unit_id",
        )?
        .execute([])?;
        Ok(())
    }

    fn stage(&self, conn: &Connection, _snapshot: &WorkspaceSnapshotId) -> Result<()> {
        for (index, unit) in self.scenario.units().iter().enumerate() {
            let unit_id = index as i64 + 1;
            conn.execute(
                "INSERT INTO temp.unit_summary_work(unit_id) VALUES(?1)",
                [unit_id],
            )?;
            conn.execute(
                "INSERT OR IGNORE INTO temp.unit_summary_candidates(unit_id, unit_key, summary_id)
                 VALUES(?1, ?2, NULL)",
                params![unit_id, unit.key.as_slice()],
            )?;
            let orders = i64::from(self.orders_zero_unit != Some(unit_id));
            for dependency in &unit.dependencies {
                conn.execute(
                    "INSERT INTO temp.unit_summary_edges(unit_id, dependency_unit_id, orders)
                     VALUES(?1, ?2, ?3)",
                    params![unit_id, *dependency, orders],
                )?;
            }
        }
        Ok(())
    }

    fn stage_unchanged(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        epoch: &str,
    ) -> Result<usize> {
        if !self.certify_unchanged {
            return Ok(0);
        }
        let mut certifiable = Vec::new();
        for unit in self.scenario.units() {
            let expected_input = self.input_for(
                self.scenario
                    .units()
                    .iter()
                    .position(|candidate| candidate.key == unit.key)
                    .expect("a scenario unit has a position") as i64
                    + 1,
            );
            certifiable.push((unit.key, expected_input));
        }
        let mut certified = 0;
        for (unit_id, key) in conn
            .prepare_cached(
                "SELECT unit_id, unit_key FROM temp.unit_summary_candidates ORDER BY unit_id",
            )?
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        {
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| StoreError::corrupt("fixture candidate key width"))?;
            let Some((_, input)) = certifiable.iter().find(|(candidate, _)| *candidate == key)
            else {
                continue;
            };
            let summary: Option<i64> = conn
                .prepare_cached(
                    "SELECT versions.summary_id
                     FROM resolution_unit_summary_versions AS versions
                     JOIN resolution_unit_summaries AS summaries
                       ON summaries.summary_id = versions.summary_id
                     JOIN resolution_unit_summary_reads AS reads
                       ON reads.summary_id = versions.summary_id
                     WHERE versions.workspace_id = ?1 AND versions.lang = 'rust'
                       AND versions.generation = ?2 AND versions.unit_key = ?3
                       AND versions.profile_digest = zeroblob(32)
                       AND versions.valid_until IS NULL
                       AND summaries.producer_epoch = ?4
                       AND summaries.derivation_identity = ?5
                       AND summaries.publication_state = 'complete'
                       AND reads.kind = 'configuration' AND reads.digest = ?6",
                )?
                .query_row(
                    params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.get(),
                        key.as_slice(),
                        epoch,
                        self.derivation_identity().as_slice(),
                        [*input; 32].as_slice()
                    ],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(summary_id) = summary {
                conn.execute(
                    "UPDATE temp.unit_summary_candidates SET summary_id = ?2 WHERE unit_id = ?1",
                    params![unit_id, summary_id],
                )?;
                certified += 1;
            }
        }
        Ok(certified)
    }

    fn inputs(
        &self,
        _conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        unit_id: i64,
    ) -> Result<UnitInputs> {
        let spec = self.scenario.unit(unit_id);
        let mut dependencies = Vec::with_capacity(spec.dependencies.len());
        for dependency in &spec.dependencies {
            dependencies.push(UnitDependency {
                unit_key: self.scenario.key(*dependency),
                unit_id: Some(*dependency),
                label: format!(
                    "fixture unit {dependency} ({})",
                    self.scenario.unit(*dependency).label
                ),
                boundary: "workspace",
                provenance: None,
                external_digest: None,
            });
        }
        let mut hash = CanonicalHasher::new(b"bifrost-p5a-fixture-input-key:v1");
        hash.field("unit", &spec.key);
        Ok(UnitInputs {
            unit_id,
            unit_key: spec.key,
            label: format!("fixture unit {unit_id} ({})", spec.label),
            members: Vec::new(),
            input_files: Vec::new(),
            reads: vec![UnitRead {
                kind: "configuration",
                key_digest: hash.finish(),
                digest: [self.input_for(unit_id); 32],
            }],
            dependencies,
            dependency_names: Vec::new(),
            containers: Vec::new(),
            placements: Vec::new(),
        })
    }

    fn derive(
        &self,
        conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        unit: &UnitInputs,
        dependencies: &[ConsumedDependency],
        _producer_epoch: &str,
        reader: &mut ForeignReader<'_>,
    ) -> Result<UnitOutputs> {
        if self.cancel_on_unit == Some(unit.unit_id) {
            self.cancellation.cancel();
        }
        let spec = self.scenario.unit(unit.unit_id);
        let attempt = {
            let mut attempts = self.derive_attempts.lock().expect("fixture attempts lock");
            let attempt = attempts.entry(unit.unit_id).or_insert(0);
            *attempt += 1;
            *attempt
        };
        let refuse_on_retry = self
            .hook_context
            .refuse_on_retry
            .lock()
            .expect("fixture refusal lock")
            .is_some_and(|unit_id| unit_id == unit.unit_id);
        let extracted_again = self
            .extraction_attempts
            .lock()
            .expect("fixture extraction attempts lock")
            .get(&unit.unit_id)
            .is_some_and(|attempt| *attempt > 1);
        if spec.refuse_for(self.revision_epoch)
            || (refuse_on_retry && (attempt > 1 || extracted_again))
        {
            return Err(StoreError::missing_required_source_facts(format!(
                "p5a-fixture-refusal: {}",
                unit.label
            )));
        }
        let answer = self.answer_for(conn, unit, dependencies, reader)?;
        self.staged
            .lock()
            .expect("fixture staged lock")
            .insert(unit.unit_key, answer.clone());
        self.hooks
            .after_unit_derived(unit.unit_id, &answer, &self.hook_context);
        Ok(fixture_outputs(spec, &answer))
    }

    fn write_language_rows(
        &self,
        conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        unit: &UnitInputs,
        _dependencies: &[ConsumedDependency],
        summary_id: i64,
        _outputs: &UnitOutputs,
        _reader: &mut ForeignReader<'_>,
    ) -> Result<usize> {
        let answer = self
            .staged
            .lock()
            .expect("fixture staged lock")
            .get(&unit.unit_key)
            .cloned()
            .ok_or_else(|| {
                StoreError::corrupt(format!("{}: no staged fixture answer", unit.label))
            })?;
        self.interfaces
            .lock()
            .expect("fixture interface lock")
            .insert(summary_id, answer.interface);
        // The shared summary-intact predicate requires the Rust walk state
        // and context row that a real Rust writer seals with every
        // publication. This fixture declares itself a Rust crate, so it must
        // satisfy the same contract or a warm pass can never reuse a summary.
        super::unit_summaries::write_graph_fixture_rust_context(conn, summary_id)
    }

    fn publication_digests(
        &self,
        _conn: &Connection,
        summary_id: i64,
        hash: CanonicalHasher,
        _budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
    ) -> Result<brokk_bifrost_store_api::unit_summaries::PublicationDigests> {
        let interface = *self
            .interfaces
            .lock()
            .expect("fixture interface lock")
            .get(&summary_id)
            .expect("write_language_rows records the fixture interface first");
        let output = super::unit_summaries::finish_output_digest(hash, None);
        Ok(brokk_bifrost_store_api::unit_summaries::PublicationDigests { output, interface })
    }

    fn write_language_version(
        &self,
        conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        _unit: &UnitInputs,
        summary_id: i64,
    ) -> Result<usize> {
        // The shared validity predicate requires walk state and a context row
        // for Rust summaries; these graph-only fixture units have an empty,
        // uncapped target walk. `write_language_rows` seals the context row.
        Ok(conn.execute(
            "INSERT OR REPLACE INTO rust_resolution_unit_summary_walk_state VALUES(?1,0,0,0)",
            [summary_id],
        )?)
    }
}

fn fixture_outputs(spec: &FixtureUnit, answer: &FixtureAnswer) -> UnitOutputs {
    UnitOutputs {
        exports: Vec::new(),
        imports: Vec::new(),
        gaps: vec![super::unit_summaries::UnitGap {
            kind: "fixture_answer",
            subject: spec.label.to_owned(),
            detail: serde_json::to_string(answer).expect("fixture answer serializes"),
        }],
        complete: !answer.degraded,
        rust_attestation: None,
        public_surface_digest: Some(answer.interface),
        derived_rows: None,
    }
}

impl BatchSummaryLanguage for FixtureLanguage {
    type WorkerInput = ();
    type WorkerEnv<'env> = ();
    type PassContext = ();
    type TurnPayload = ();
    type CommitTail = ();
    type AttestedToken = ();

    fn max_window_units(&self) -> Option<usize> {
        self.window_cap
    }

    fn extract_worker_input(
        &self,
        _context: &Self::PassContext,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        _producer_epoch: &str,
        _view: &super::unit_summaries::PreWaveView,
        allow_reuse: bool,
        unit_id: i64,
    ) -> Result<PreparedWorkerInput<()>> {
        self.extractions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        {
            let mut attempts = self
                .extraction_attempts
                .lock()
                .expect("fixture extraction attempts lock");
            let attempt = attempts.entry(unit_id).or_insert(0);
            *attempt += 1;
            if self.refuse_extraction_on_retry == Some(unit_id) && *attempt > 1 {
                return Err(StoreError::missing_required_source_facts(format!(
                    "fixture unit {unit_id}: extraction refused"
                )));
            }
        }
        let unit = self.inputs(conn, snapshot, unit_id)?;
        if allow_reuse && self.force_reuse_unit == Some(unit_id) {
            return Ok(PreparedWorkerInput {
                unit,
                member_inputs: Vec::new(),
                reusable: Some([0xaa; 32]),
                charge: None,
                topology_reads: None,
                topology_selections: None,
                input: (),
            });
        }
        self.hooks
            .after_worker_extraction(unit_id, &self.hook_context);
        Ok(PreparedWorkerInput {
            unit,
            member_inputs: Vec::new(),
            reusable: None,
            charge: None,
            topology_reads: None,
            topology_selections: None,
            input: (),
        })
    }

    fn derive_batch(
        &self,
        input: &PreparedWorkerInput<()>,
        reader: &mut SnapshotForeignReader<'_>,
    ) -> Result<(UnitOutputs, Self::TurnPayload)> {
        let unit = &input.unit;
        if self.cancel_on_unit == Some(unit.unit_id) {
            self.cancellation.cancel();
        }
        if self.cancel_error_unit == Some(unit.unit_id) {
            return Err(StoreError::cancelled("fixture derivation cancelled"));
        }
        if self.busy_unit == Some(unit.unit_id) {
            let mut error = StoreError::new("injected SQLITE_BUSY");
            error.kind = brokk_bifrost_core::analyzer::store_error::StoreErrorKind::Busy;
            return Err(error);
        }
        self.hooks
            .before_worker_derive(unit.unit_id, &self.hook_context);
        let spec = self.scenario.unit(unit.unit_id);
        let attempt = {
            let mut attempts = self.derive_attempts.lock().expect("fixture attempts lock");
            let attempt = attempts.entry(unit.unit_id).or_insert(0);
            *attempt += 1;
            *attempt
        };
        if self.refuse_attempt == Some((unit.unit_id, attempt)) {
            return Err(StoreError::missing_required_source_facts(format!(
                "{}: fixture refusal of attempt {attempt}",
                unit.label
            )));
        }
        let refuse_on_retry = self
            .hook_context
            .refuse_on_retry
            .lock()
            .expect("fixture refusal lock")
            .is_some_and(|unit_id| unit_id == unit.unit_id);
        let extracted_again = self
            .extraction_attempts
            .lock()
            .expect("fixture extraction attempts lock")
            .get(&unit.unit_id)
            .is_some_and(|attempt| *attempt > 1);
        if spec.refuse_for(self.revision_epoch)
            || (refuse_on_retry && (attempt > 1 || extracted_again))
        {
            return Err(StoreError::missing_required_source_facts(format!(
                "{}: fixture refusal",
                unit.label
            )));
        }
        if let Some((budget, token)) = reader.product_context() {
            self.product_contexts
                .lock()
                .expect("fixture product context lock")
                .push((Arc::clone(&budget.rust_staged_memory), token.clone()));
        }
        let dependencies = reader.dependencies(unit);
        let answer = self.answer_for(reader.conn(), unit, &dependencies, reader)?;
        self.staged
            .lock()
            .expect("fixture staged lock")
            .insert(unit.unit_key, answer.clone());
        self.hooks
            .after_unit_derived(unit.unit_id, &answer, &self.hook_context);
        let mut outputs = fixture_outputs(spec, &answer);
        if let Some(pool) = &self.output_permits {
            let permit = pool
                .acquire(std::time::Duration::from_millis(400))
                .ok_or_else(|| {
                    StoreError::new(format!("{}: fixture output permits exhausted", unit.label))
                })?;
            outputs.derived_rows = Some(super::unit_summaries::UnitDerivedRows::new(permit));
        }
        Ok((outputs, ()))
    }
}

/// A bounded pool of output permits. A worker takes one before it returns its
/// output and the output's commit drops it, so a window larger than the pool
/// starves: the extra workers wait for permits only a commit can free.
pub struct PermitPool {
    capacity: usize,
    available: Mutex<usize>,
    freed: std::sync::Condvar,
    timeouts: std::sync::atomic::AtomicUsize,
}

impl PermitPool {
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity,
            available: Mutex::new(capacity),
            freed: std::sync::Condvar::new(),
            timeouts: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn available(&self) -> usize {
        *self.available.lock().expect("permit pool lock")
    }

    /// Acquisitions that gave up waiting.
    pub fn timeouts(&self) -> usize {
        self.timeouts.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn acquire(self: &Arc<Self>, timeout: std::time::Duration) -> Option<OutputPermit> {
        let deadline = std::time::Instant::now() + timeout;
        let mut available = self.available.lock().expect("permit pool lock");
        while *available == 0 {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                self.timeouts
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return None;
            }
            available = self
                .freed
                .wait_timeout(available, remaining)
                .expect("permit pool lock")
                .0;
        }
        *available -= 1;
        Some(OutputPermit(Arc::clone(self)))
    }
}

/// One held permit of a [`PermitPool`], returned on drop.
pub struct OutputPermit(Arc<PermitPool>);

impl Drop for OutputPermit {
    fn drop(&mut self) {
        *self.0.available.lock().expect("permit pool lock") += 1;
        self.0.freed.notify_one();
    }
}

/// Settling-outcome scenario: producer unit 1 (PRODUCER_KEY) precedes consumer
/// unit 2 (CONSUMER_KEY) in ORDER_SQL; the consumer reads the producer as a
/// dynamic, unscheduled nonlocal read. `producer_refused` keeps the producer
/// unsettled; the consumer's input selects one of its historical summaries.
pub const SETTLING_PRODUCER_KEY: [u8; 32] = [0x71; 32];
pub const SETTLING_CONSUMER_KEY: [u8; 32] = [0x72; 32];

pub fn settling_scenario(producer_refused: bool, consumer_input: u8) -> Arc<FixtureScenario> {
    Arc::new(FixtureScenario::new(vec![
        FixtureUnit {
            key: SETTLING_PRODUCER_KEY,
            label: "settling-producer",
            input: 1,
            next_input: None,
            surface: 1,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: Vec::new(),
            refuse: producer_refused,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: SETTLING_CONSUMER_KEY,
            label: "settling-consumer",
            input: consumer_input,
            next_input: None,
            surface: 2,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: Vec::new(),
            reads: vec![FixtureRead {
                kind: FixtureReadKind::Unavailable,
                target_unit: 1,
                absent_key: [0; 32],
            }],
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
    ]))
}

/// Delays one early unit on its worker and records completion order. Parallel
/// legs must still commit in ORDER_SQL order; the canonical workload equality
/// checks that, while the child asserts real out-of-order completion.
#[derive(Default)]
pub struct DelayAndRecordHook {
    /// Wait in this unit's worker until `signal` is set.
    pub wait_unit: Option<i64>,
    /// Set `signal` when this unit finishes.
    pub signal_unit: i64,
    pub signal: Arc<std::sync::atomic::AtomicBool>,
    pub completions: Arc<Mutex<Vec<i64>>>,
}

impl FixtureHooks for DelayAndRecordHook {
    fn before_worker_derive(&self, unit_id: i64, _context: &FixtureHooksContext) {
        if self.wait_unit == Some(unit_id)
            && brokk_bifrost_core::analyzer::config::default_parallelism() > 1
        {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
            while !self.signal.load(std::sync::atomic::Ordering::Acquire)
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }

    fn after_unit_derived(
        &self,
        unit_id: i64,
        _answer: &FixtureAnswer,
        _context: &FixtureHooksContext,
    ) {
        self.completions
            .lock()
            .expect("completion lock")
            .push(unit_id);
        if unit_id == self.signal_unit {
            self.signal
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }
}

/// Cancellation scenario: acyclic units 1 and 2 commit first, then the
/// two-unit cycle is visited in ORDER_SQL order and unit 3 cancels the pass.
/// The committed prefix is therefore width-independent. Unit 5 never runs in
/// the cancelled pass; the recovery pass at revision 2 completes it.
pub fn cancellation_scenario() -> Arc<FixtureScenario> {
    let key = |seed: u8| [seed; 32];
    let unit = |label: &'static str, input: u8, surface: u8, dependencies: Vec<i64>| {
        let cycles = !dependencies.is_empty();
        FixtureUnit {
            key: key(surface.wrapping_add(0x60)),
            label,
            input,
            next_input: None,
            surface,
            next_surface: None,
            interface_ignores_input: false,
            dependencies,
            reads: Vec::new(),
            refuse: false,
            next_refuse: false,
            oscillates: false,
            cycles,
        }
    };
    Arc::new(FixtureScenario::new(vec![
        unit("cancel-1", 1, 1, vec![]),
        unit("cancel-2", 2, 2, vec![]),
        unit("cancel-cycle-left", 3, 3, vec![4]),
        unit("cancel-cycle-right", 4, 4, vec![3]),
        unit("cancel-5", 5, 5, vec![]),
    ]))
}

/// The canonical multi-process width-invariance scenario.
///
/// Wave 0 mixes the two-unit cycle (units 4 and 5), the stable self-loop
/// (unit 3), and acyclic units. Units 1 and 8 read unit 10 nonlocally in the
/// same wave; units 2 and 9 read absent/refused keys. Unit 12 oscillates
/// through its own nonlocal read and drags units 13, 14, 15 and 16 past the
/// four-round limit in every width.
pub fn width_invariance_scenario() -> Arc<FixtureScenario> {
    let key = |seed: u8| [seed; 32];
    let unit = |label: &'static str,
                input: u8,
                next_input: Option<u8>,
                surface: u8,
                dependencies: Vec<i64>,
                reads: Vec<FixtureRead>| FixtureUnit {
        key: key(surface.wrapping_add(0x40)),
        label,
        input,
        next_input,
        surface,
        next_surface: None,
        interface_ignores_input: false,
        dependencies,
        reads,
        refuse: false,
        next_refuse: false,
        oscillates: false,
        cycles: false,
    };
    Arc::new(FixtureScenario::new(vec![
        unit(
            "same-wave-consumer",
            1,
            None,
            1,
            vec![],
            vec![FixtureRead {
                kind: FixtureReadKind::Unavailable,
                target_unit: 10,
                absent_key: key(0xa1),
            }],
        ),
        unit(
            "absent-reader",
            2,
            None,
            2,
            vec![],
            vec![FixtureRead {
                kind: FixtureReadKind::Absent,
                target_unit: 0,
                absent_key: key(0xa2),
            }],
        ),
        FixtureUnit {
            cycles: true,
            ..unit("stable-self-loop", 3, None, 3, vec![3], vec![])
        },
        FixtureUnit {
            cycles: true,
            ..unit("cycle-left", 4, None, 4, vec![5], vec![])
        },
        FixtureUnit {
            cycles: true,
            ..unit("cycle-right", 5, None, 5, vec![4], vec![])
        },
        unit("acyclic-base", 6, Some(7), 6, vec![], vec![]),
        unit("wave-one-consumer", 7, None, 7, vec![6], vec![]),
        unit(
            "same-wave-unavailable",
            8,
            None,
            8,
            vec![],
            vec![FixtureRead {
                kind: FixtureReadKind::Successful,
                target_unit: 10,
                absent_key: key(0xa8),
            }],
        ),
        unit(
            "refused-consumer",
            9,
            None,
            9,
            vec![],
            vec![FixtureRead {
                kind: FixtureReadKind::Successful,
                target_unit: 11,
                absent_key: key(0xa9),
            }],
        ),
        unit("same-wave-producer", 10, Some(11), 10, vec![], vec![]),
        FixtureUnit {
            key: key(0x4b),
            label: "refused",
            input: 11,
            next_input: None,
            surface: 11,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: vec![],
            reads: vec![],
            refuse: true,
            next_refuse: false,
            oscillates: false,
            cycles: false,
        },
        FixtureUnit {
            key: key(0x4c),
            label: "oscillating",
            input: 12,
            next_input: None,
            surface: 12,
            next_surface: None,
            interface_ignores_input: false,
            dependencies: vec![],
            reads: vec![],
            refuse: false,
            next_refuse: false,
            oscillates: true,
            cycles: true,
        },
        unit("oscillation-consumer", 13, None, 13, vec![12], vec![]),
        unit("oscillation-tail", 14, None, 14, vec![13], vec![]),
        unit("oscillation-tail2", 15, None, 15, vec![14], vec![]),
        unit(
            "reader-of-oscillation",
            16,
            None,
            16,
            vec![],
            vec![FixtureRead {
                kind: FixtureReadKind::Unavailable,
                target_unit: 12,
                absent_key: key(0xb0),
            }],
        ),
    ]))
}

/// The labels expected to remain live after both revisions.
pub const WIDTH_LIVE_UNITS: &[&str] = &[
    "same-wave-consumer",
    "absent-reader",
    "stable-self-loop",
    "cycle-left",
    "cycle-right",
    "acyclic-base",
    "wave-one-consumer",
    "same-wave-unavailable",
    "refused-consumer",
    "same-wave-producer",
];

/// The labels the four-round limit withdraws.
pub const WIDTH_WITHDRAWN_UNITS: &[&str] = &[
    "oscillating",
    "oscillation-consumer",
    "oscillation-tail",
    "oscillation-tail2",
    "reader-of-oscillation",
];

/// Deterministic per-reconciliation semantic report used by the width oracle.
/// Timing and statement counters are deliberately absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalFailure {
    pub label: String,
    /// Stable registered cause class (`refused` or `fixpoint_exhausted`), not
    /// free diagnostic evidence.
    pub cause: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalReport {
    pub units: usize,
    pub derived: usize,
    pub cancelled: bool,
    pub fixpoint_unsettled: usize,
    pub fixpoint_rounds: usize,
    pub rederived: usize,
    pub failures: Vec<CanonicalFailure>,
    /// Canonical sorted unit-key sets, so widths compare the whole net effect
    /// of each reconciliation, not only the final rows.
    pub added: Vec<String>,
    pub closed: Vec<String>,
    pub output_changed: Vec<String>,
}

impl CanonicalReport {
    pub fn of(report: &super::unit_summaries::UnitSummaryReconciliation) -> Self {
        let mut failures: Vec<CanonicalFailure> = report
            .failed
            .iter()
            .map(|(label, _error)| {
                let cause = report
                    .failed_causes
                    .iter()
                    .find(|(cause_label, _)| cause_label == label)
                    .map(|(_, cause)| match cause {
                        super::unit_summaries::UnitSummaryFailureCause::MissingRequiredSourceFacts => {
                            "refused".to_owned()
                        }
                        super::unit_summaries::UnitSummaryFailureCause::FixpointExhausted => {
                            "fixpoint_exhausted".to_owned()
                        }
                        super::unit_summaries::UnitSummaryFailureCause::Other(kind) => {
                            format!("unexpected:{kind:?}")
                        }
                    })
                    .unwrap_or_else(|| "unexpected:unrecorded".to_owned());
                CanonicalFailure {
                    label: label.clone(),
                    cause,
                }
            })
            .collect();
        failures
            .sort_by(|left, right| (&left.label, &left.cause).cmp(&(&right.label, &right.cause)));
        let keys = |rows: &[(String, [u8; 32])]| {
            let mut keys: Vec<String> = rows.iter().map(|(_, key)| lower_hex_string(key)).collect();
            keys.sort_unstable();
            keys
        };
        Self {
            units: report.units,
            derived: report.derived,
            cancelled: report.cancelled,
            fixpoint_unsettled: report.fixpoint_unsettled,
            fixpoint_rounds: report.fixpoint_rounds,
            rederived: report.rederived,
            failures,
            added: keys(&report.added),
            closed: keys(&report.closed),
            output_changed: keys(&report.output_changed),
        }
    }
}

/// One live summary's canonical content. No surrogate id appears here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalSummary {
    pub summary_id: i64,
    pub valid_from: i64,
    pub publication_state: String,
    pub complete: bool,
    pub lookup_digest: String,
    pub output_digest: String,
    pub interface_digest: String,
    pub summary_digest: String,
    pub producer_epoch: String,
    pub derivation_identity: String,
    pub member_count: i64,
    pub export_count: i64,
    pub import_count: i64,
    pub consumed_count: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalConsumed {
    pub unit_key: String,
    pub interface_digest: String,
    pub read_kinds: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalDependency {
    pub unit_key: String,
    pub interface_digest: String,
    pub boundary: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalVersion {
    pub valid_from: i64,
    pub valid_until: Option<i64>,
    pub summary_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalUnit {
    pub label: String,
    pub unit_key: String,
    /// The deterministic ORDER_SQL commit order must give the same summary id
    /// for the same unit at every width.
    pub live_summary_id: Option<i64>,
    /// The complete version history at this revision.
    pub versions: Vec<CanonicalVersion>,
    pub live: Option<CanonicalSummary>,
    pub answer: Option<FixtureAnswer>,
    pub consumed: Vec<CanonicalConsumed>,
    pub dependencies: Vec<CanonicalDependency>,
    /// The scenario marks this unit as refusing derivation; it never publishes.
    pub refused: bool,
}

/// Canonical oracle for one fixture pass set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalSettling {
    /// Cold pass: producer refused, consumer fresh.
    pub fresh: Box<CanonicalWorkload>,
    /// Producer recovers; consumer's worker output is unchanged but its
    /// Unavailable(P) witness is stale once P is live.
    pub recovered: Box<CanonicalWorkload>,
    /// Consumer moves away and then reverts to its first input while P settles.
    pub rebounded: Box<CanonicalWorkload>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalCancellation {
    /// Persisted state after the cancelled pass: the committed prefix.
    pub cancelled: Box<CanonicalWorkload>,
    /// Persisted state after a later, non-cancelled pass.
    pub recovered: Box<CanonicalWorkload>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalWorkload {
    pub reports: Vec<CanonicalReport>,
    /// Cancelled pass and recovery, compared across widths.
    pub cancellation: Option<Box<CanonicalCancellation>>,
    /// Fresh / recovered / rebound settling outcomes, compared across widths.
    pub settling: Option<Box<CanonicalSettling>>,
    /// Live summary state after revision one, captured before the outside
    /// input change advances the workspace.
    pub revision_one_units: Vec<CanonicalUnit>,
    /// Live summary state after the last revision.
    pub units: Vec<CanonicalUnit>,
}

impl CanonicalWorkload {
    pub fn unit(&self, label: &str) -> &CanonicalUnit {
        self.units
            .iter()
            .find(|unit| unit.label == label)
            .unwrap_or_else(|| panic!("no canonical fixture unit {label}"))
    }

    pub fn live_labels(&self) -> Vec<&str> {
        self.units
            .iter()
            .filter(|unit| unit.live.is_some())
            .map(|unit| unit.label.as_str())
            .collect()
    }

    pub fn withdrawn_labels(&self) -> Vec<&str> {
        self.units
            .iter()
            .filter(|unit| unit.live.is_none() && !unit.refused)
            .map(|unit| unit.label.as_str())
            .collect()
    }
}

/// Prepare a fixture workspace revision and the producer epoch the shared
/// driver requires. The projection incarnation is captured by the production
/// reconcile entry point.
pub fn prepare_fixture_workspace(store: &AnalyzerStore, snapshot: &WorkspaceSnapshotId) {
    ensure_fixture_revision(store, snapshot);
    let snapshot = snapshot.clone();
    store.conn.execute(move |conn| {
        conn.execute(
            "INSERT OR IGNORE INTO resolution_producer_epochs(lang, producer_epoch)
                 VALUES(?1, 'p5a-fixture')",
            [snapshot.lang.as_str()],
        )
        .unwrap();
    });
}

/// Open revisions up to `snapshot.revision` for a fixture workspace. This is
/// the same projection setup the existing in-crate summary fixtures use; it is
/// repeated here because that helper is `cfg(test)`-only and the multi-process
/// test runs a `test-support` build.
fn ensure_fixture_revision(store: &AnalyzerStore, snapshot: &WorkspaceSnapshotId) {
    let snapshot = snapshot.clone();
    store.conn.execute(move |conn| {
        let tx = conn.transaction().unwrap();
        let mut head: Option<i64> = tx
            .query_row(
                "SELECT revision FROM workspace_heads
                 WHERE workspace_id=?1 AND lang=?2 AND generation=?3",
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.lang,
                    snapshot.generation.get()
                ],
                |row| row.get(0),
            )
            .optional()
            .unwrap();
        while head.unwrap_or(0) < snapshot.revision {
            head = Some(
                super::workspace_inputs::open_workspace_revision(
                    &tx,
                    &snapshot.workspace_id,
                    &snapshot.lang,
                    snapshot.generation,
                    head,
                )
                .unwrap(),
            );
        }
        tx.commit().unwrap();
    });
}

pub fn fixture_snapshot(revision: i64) -> WorkspaceSnapshotId {
    assert!(revision > 0, "fixture revisions are positive");
    WorkspaceSnapshotId {
        workspace_id: WorkspaceId("a".repeat(64)),
        lang: "rust".into(),
        generation: GenerationId::from_persisted(0),
        revision,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Read the canonical live summary content of every scenario unit.
pub fn canonical_workload(
    store: &AnalyzerStore,
    scenario: &FixtureScenario,
    snapshot: &WorkspaceSnapshotId,
    reports: Vec<CanonicalReport>,
) -> CanonicalWorkload {
    let units = store.conn.execute({
        let snapshot = snapshot.clone();
        let scenario = scenario.clone();
        move |conn| {
            scenario
                .units()
                .iter()
                .map(|unit| canonical_unit(conn, &snapshot, unit))
                .collect::<Result<Vec<_>>>()
                .unwrap()
        }
    });
    CanonicalWorkload {
        reports,
        cancellation: None,
        settling: None,
        revision_one_units: Vec::new(),
        units,
    }
}

fn canonical_unit(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    unit: &FixtureUnit,
) -> Result<CanonicalUnit> {
    struct LiveRow {
        valid_from: i64,
        summary_id: i64,
        publication_state: String,
        complete: bool,
        lookup_digest: Vec<u8>,
        output_digest: Vec<u8>,
        interface_digest: Vec<u8>,
        summary_digest: Vec<u8>,
        producer_epoch: String,
        derivation_identity: Vec<u8>,
        member_count: i64,
        export_count: i64,
        import_count: i64,
        consumed_count: i64,
    }
    let live: Option<LiveRow> = conn
        .query_row(
            "SELECT versions.valid_from, summaries.summary_id, summaries.publication_state,
                    summaries.complete, summaries.lookup_digest, summaries.output_digest,
                    summaries.interface_digest, summaries.summary_digest,
                    summaries.producer_epoch, summaries.derivation_identity,
                    summaries.member_count, summaries.export_count, summaries.import_count,
                    summaries.consumed_count
             FROM resolution_unit_summary_versions AS versions
             JOIN resolution_unit_summaries AS summaries
               ON summaries.summary_id = versions.summary_id
             WHERE versions.workspace_id = ?1 AND versions.lang = ?2
               AND versions.generation = ?3 AND versions.unit_key = ?4
               AND versions.profile_digest = zeroblob(32) AND versions.valid_until IS NULL",
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.get(),
                unit.key.as_slice()
            ],
            |row| {
                Ok(LiveRow {
                    valid_from: row.get(0)?,
                    summary_id: row.get(1)?,
                    publication_state: row.get(2)?,
                    complete: row.get(3)?,
                    lookup_digest: row.get(4)?,
                    output_digest: row.get(5)?,
                    interface_digest: row.get(6)?,
                    summary_digest: row.get(7)?,
                    producer_epoch: row.get(8)?,
                    derivation_identity: row.get(9)?,
                    member_count: row.get(10)?,
                    export_count: row.get(11)?,
                    import_count: row.get(12)?,
                    consumed_count: row.get(13)?,
                })
            },
        )
        .optional()?;
    let live_summary_id = live.as_ref().map(|row| row.summary_id);
    let mut version_statement = conn.prepare(
        "SELECT versions.valid_from, versions.valid_until, summaries.summary_digest
         FROM resolution_unit_summary_versions AS versions
         JOIN resolution_unit_summaries AS summaries
           ON summaries.summary_id = versions.summary_id
         WHERE versions.workspace_id = ?1 AND versions.lang = ?2
           AND versions.generation = ?3 AND versions.unit_key = ?4
           AND versions.profile_digest = zeroblob(32)
         ORDER BY versions.valid_from, versions.valid_until, summaries.summary_digest",
    )?;
    let versions = version_statement
        .query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.lang,
                snapshot.generation.get(),
                unit.key.as_slice()
            ],
            |row| {
                Ok(CanonicalVersion {
                    valid_from: row.get(0)?,
                    valid_until: row.get(1)?,
                    summary_digest: hex(&row.get::<_, Vec<u8>>(2)?),
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let (live, answer, consumed, dependencies) = match live {
        Some(row) => {
            let complete = row.complete;
            let answer: Option<FixtureAnswer> = conn
                .query_row(
                    "SELECT json(detail) FROM resolution_unit_summary_gaps
                     WHERE summary_id = ?1 AND gap_kind = 'fixture_answer'",
                    [row.summary_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
                .map(|detail| serde_json::from_str(&detail).expect("fixture answer JSON"));
            let mut consumed_statement = conn.prepare(
                "SELECT consumed_unit_key, consumed_interface_digest,
                        read_reexport_hop, read_module_hop, read_endpoint, read_absence,
                        read_closure_bindings, read_trait_endpoint
                 FROM resolution_unit_summary_consumed_units
                 WHERE summary_id = ?1 ORDER BY consumed_unit_key",
            )?;
            let consumed = consumed_statement
                .query_map([row.summary_id], |row| {
                    let key: Vec<u8> = row.get(0)?;
                    let digest: Vec<u8> = row.get(1)?;
                    let mut kinds = Vec::new();
                    for (ordinal, name) in [
                        "reexport_hop",
                        "module_hop",
                        "endpoint",
                        "absence",
                        "closure_bindings",
                        "trait_endpoint",
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        if row.get::<_, bool>(2 + ordinal)? {
                            kinds.push(name.to_owned());
                        }
                    }
                    Ok(CanonicalConsumed {
                        unit_key: hex(&key),
                        interface_digest: hex(&digest),
                        read_kinds: kinds,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut dependency_statement = conn.prepare(
                "SELECT dependency_unit_key, consumed_interface_digest, boundary
                 FROM resolution_unit_summary_dependencies
                 WHERE summary_id = ?1 ORDER BY dependency_ordinal",
            )?;
            let dependencies = dependency_statement
                .query_map([row.summary_id], |row| {
                    Ok(CanonicalDependency {
                        unit_key: hex(&row.get::<_, Vec<u8>>(0)?),
                        interface_digest: hex(&row.get::<_, Vec<u8>>(1)?),
                        boundary: row.get(2)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            (
                Some(CanonicalSummary {
                    summary_id: row.summary_id,
                    valid_from: row.valid_from,
                    publication_state: row.publication_state,
                    complete,
                    lookup_digest: hex(&row.lookup_digest),
                    output_digest: hex(&row.output_digest),
                    interface_digest: hex(&row.interface_digest),
                    summary_digest: hex(&row.summary_digest),
                    producer_epoch: row.producer_epoch,
                    derivation_identity: hex(&row.derivation_identity),
                    member_count: row.member_count,
                    export_count: row.export_count,
                    import_count: row.import_count,
                    consumed_count: row.consumed_count,
                }),
                answer,
                consumed,
                dependencies,
            )
        }
        None => (None, None, Vec::new(), Vec::new()),
    };
    Ok(CanonicalUnit {
        label: unit.label.to_owned(),
        unit_key: hex(&unit.key),
        live_summary_id,
        versions,
        live,
        answer,
        consumed,
        dependencies,
        refused: unit.refuse,
    })
}

/// Run the two-revision width-invariance workload against `store` and return
/// its canonical oracle. This is the single workload the multi-process test
/// runs in each child, at one process width.
/// The observable settling contract: the consumer was re-derived after its
/// producer settled and its final summary consumes P's settled interface.
fn assert_settling_contract(
    workload: &CanonicalWorkload,
    report: &super::unit_summaries::UnitSummaryReconciliation,
) {
    let producer = workload.unit("settling-producer");
    let consumer = workload.unit("settling-consumer");
    assert!(
        report.fixpoint_rounds >= 1 || report.rederived >= 1,
        "consumer re-derived after the producer settled: {report:?}"
    );
    let producer_interface = producer
        .live
        .as_ref()
        .map(|live| live.interface_digest.clone());
    if let Some(producer_interface) = producer_interface {
        let consumed = consumer
            .consumed
            .iter()
            .find(|row| row.unit_key == producer.unit_key)
            .expect("consumer records the producer read");
        assert_eq!(
            consumed.interface_digest, producer_interface,
            "consumer consumes the producer's settled interface"
        );
    } else {
        assert!(consumer.live.is_some(), "consumer settles");
    }
}

pub fn run_width_invariance_workload(
    store: &AnalyzerStore,
) -> Result<(CanonicalWorkload, Vec<i64>)> {
    let scenario = width_invariance_scenario();
    let completions = Arc::new(Mutex::new(Vec::new()));
    let make_hook = || {
        Arc::new(DelayAndRecordHook {
            wait_unit: Some(1),
            signal_unit: 2,
            signal: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            completions: Arc::clone(&completions),
        }) as Arc<dyn FixtureHooks>
    };
    let revision_one = fixture_snapshot(1);
    prepare_fixture_workspace(store, &revision_one);
    let first = store.reconcile_unit_summaries_batch(
        &revision_one,
        FixtureLanguage::new(
            Arc::clone(&scenario),
            0,
            CancellationToken::default(),
            make_hook(),
        ),
        &CancellationToken::default(),
    )?;
    assert!(
        first.derived > 0,
        "the production reconcile path must derive units: {first:?}"
    );
    assert!(first.units >= scenario.units().len(), "{first:?}");
    let revision_one_units = canonical_workload(store, &scenario, &revision_one, Vec::new()).units;

    let revision_two = fixture_snapshot(2);
    prepare_fixture_workspace(store, &revision_two);
    let second = store.reconcile_unit_summaries_batch(
        &revision_two,
        FixtureLanguage::new(
            Arc::clone(&scenario),
            1,
            CancellationToken::default(),
            make_hook(),
        ),
        &CancellationToken::default(),
    )?;
    assert!(!second.cancelled, "{second:?}");
    assert!(
        second
            .output_changed
            .iter()
            .any(|(_, key)| *key == scenario.units()[5].key),
        "the outside input change to acyclic-base must move its output: {second:?}"
    );
    assert!(
        second
            .output_changed
            .iter()
            .any(|(_, key)| *key == scenario.units()[9].key),
        "the outside input change to same-wave-producer must move its output: {second:?}"
    );
    let mut workload = canonical_workload(
        store,
        &scenario,
        &revision_two,
        vec![CanonicalReport::of(&first), CanonicalReport::of(&second)],
    );
    let base_interface = workload
        .unit("acyclic-base")
        .live
        .as_ref()
        .expect("acyclic-base is live")
        .interface_digest
        .clone();
    let wave_one = workload.unit("wave-one-consumer");
    let consumed_base = wave_one
        .dependencies
        .iter()
        .find(|row| row.unit_key == workload.unit("acyclic-base").unit_key)
        .expect("wave-one-consumer records its direct dependency");
    assert_eq!(
        consumed_base.interface_digest, base_interface,
        "wave-one-consumer consumes the revision-two interface"
    );
    workload.revision_one_units = revision_one_units;

    // Cancelled pass and recovery run in every width leg, in a separate
    // workspace so the main revision sequence is untouched.
    let cancel_scenario = cancellation_scenario();
    let cancel_one = WorkspaceSnapshotId {
        workspace_id: WorkspaceId("c".repeat(64)),
        ..fixture_snapshot(1)
    };
    prepare_fixture_workspace(store, &cancel_one);
    let cancel_token = CancellationToken::default();
    let cancelled_report = store.reconcile_unit_summaries_batch(
        &cancel_one,
        FixtureLanguage::new(
            Arc::clone(&cancel_scenario),
            0,
            cancel_token.clone(),
            Arc::new(NoFixtureHooks),
        )
        .with_cancel_on_unit(3),
        &cancel_token,
    )?;
    assert!(cancelled_report.cancelled, "{cancelled_report:?}");
    let cancelled = canonical_workload(
        store,
        &cancel_scenario,
        &cancel_one,
        vec![CanonicalReport::of(&cancelled_report)],
    );
    let cancel_two = WorkspaceSnapshotId {
        workspace_id: WorkspaceId("c".repeat(64)),
        ..fixture_snapshot(2)
    };
    prepare_fixture_workspace(store, &cancel_two);
    let recovery_token = CancellationToken::default();
    let recovered_report = store.reconcile_unit_summaries_batch(
        &cancel_two,
        FixtureLanguage::new(
            Arc::clone(&cancel_scenario),
            1,
            recovery_token.clone(),
            Arc::new(NoFixtureHooks),
        ),
        &recovery_token,
    )?;
    assert!(!recovered_report.cancelled, "{recovered_report:?}");
    let mut recovered = canonical_workload(
        store,
        &cancel_scenario,
        &cancel_two,
        vec![CanonicalReport::of(&recovered_report)],
    );
    recovered.reports = vec![
        CanonicalReport::of(&cancelled_report),
        CanonicalReport::of(&recovered_report),
    ];
    workload.cancellation = Some(Box::new(CanonicalCancellation {
        cancelled: Box::new(cancelled),
        recovered: Box::new(recovered),
    }));

    // Settling outcomes in separate workspaces, on every width leg.
    let run_settling = |workspace: char, passes: &[(bool, u8)]| -> Result<CanonicalWorkload> {
        let mut last: Option<(
            CanonicalWorkload,
            super::unit_summaries::UnitSummaryReconciliation,
        )> = None;
        for (index, (refused, consumer_input)) in passes.iter().enumerate() {
            let scenario = settling_scenario(*refused, *consumer_input);
            let snapshot = WorkspaceSnapshotId {
                workspace_id: WorkspaceId(format!("{workspace}0").repeat(32)),
                ..fixture_snapshot(index as i64 + 1)
            };
            prepare_fixture_workspace(store, &snapshot);
            let report = store.reconcile_unit_summaries_batch(
                &snapshot,
                FixtureLanguage::new(
                    Arc::clone(&scenario),
                    0,
                    CancellationToken::default(),
                    Arc::new(NoFixtureHooks),
                ),
                &CancellationToken::default(),
            )?;
            let canonical = canonical_workload(
                store,
                &scenario,
                &snapshot,
                vec![CanonicalReport::of(&report)],
            );
            last = Some((canonical, report));
        }
        let (canonical, report) = last.expect("a settling workspace runs at least one pass");
        assert_settling_contract(&canonical, &report);
        Ok(canonical)
    };
    let settling_fresh = run_settling('d', &[(false, 2)])?;
    let settling_recovered = run_settling('e', &[(true, 2), (false, 2)])?;
    let settling_rebounded = run_settling('f', &[(true, 2), (true, 3), (false, 2)])?;
    workload.settling = Some(Box::new(CanonicalSettling {
        fresh: Box::new(settling_fresh),
        recovered: Box::new(settling_recovered),
        rebounded: Box::new(settling_rebounded),
    }));
    let completion_order = completions.lock().expect("completion lock").clone();
    Ok((workload, completion_order))
}
