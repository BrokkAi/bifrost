use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::*;
use brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen;
use brokk_bifrost_store_api::declaration_candidates::SemanticPackActivationSourceKind;
pub use brokk_bifrost_store_api::model_catalog::*;
use serde::{Deserialize, Serialize};
use std::{fmt, hash::Hash, sync::Arc};
#[derive(Clone)]
pub struct RequestRowReader {
    /// Analysis-owned extension, retained only by this request reader entry.
    pub derivation_extension: Arc<std::sync::OnceLock<Arc<dyn std::any::Any + Send + Sync>>>,
    /// Request-owned providers whose inventory was certified in this request.
    pub certified_providers: std::collections::HashSet<String>,
    /// Positive-only providers published without an exhaustion certificate.
    pub uncertified_providers: std::collections::HashSet<String>,
    pub inventory_generation: Option<i64>,
    /// Verified own publications after certification, shared only by clones
    /// of this OuterRequest's ReaderDerivationMemo entry.
    pub inventory_clock: Option<JvmInventoryReadClock>,
    pub reader: Arc<dyn CatalogRowReader + Send + Sync>,
    pub binding: ReaderBinding,
}

/// The owner of a request's JVM-family catalog rows (#9559). It never creates a request.
pub trait RequestRowReaderSource: std::fmt::Debug + Send + Sync {
    /// Publish activated external providers before readiness. Sources without
    /// external projections have nothing to publish.
    fn publish_activation(
        &self,
        activation: &crate::active_models::ResolvedActiveSemanticModels,
        cancellation: &CancellationToken,
    ) -> Result<(), CatalogError> {
        self.publish_activation_with_diagnostics(
            activation,
            &activation.activation_report().publication_diagnostics,
            cancellation,
        )
    }

    /// A retained activation can be published by a different snapshot. Give
    /// that attempt its own diagnostic sink, independent of the model backing.
    fn publish_activation_with_diagnostics(
        &self,
        _activation: &crate::active_models::ResolvedActiveSemanticModels,
        _diagnostics: &crate::active_models::PublicationDiagnostics,
        _cancellation: &CancellationToken,
    ) -> Result<(), CatalogError> {
        Ok(())
    }

    fn identity(&self) -> Option<[u8; 32]> {
        None
    }
    /// Whether this source hands back the activation reader itself, so the
    /// activation owner also owns the request-owned shards.
    fn reads_through_activation(&self) -> bool {
        false
    }
    fn jvm_reader(
        &self,
        activation: &crate::active_models::ResolvedActiveSemanticModels,
    ) -> Result<RequestRowReader, FamilyOpen>;
}

#[derive(Debug)]
pub struct RefusingRowReaderSource {
    pub reason: FamilyOpen,
}

impl RequestRowReaderSource for RefusingRowReaderSource {
    fn identity(&self) -> Option<[u8; 32]> {
        Some(
            brokk_bifrost_core::analyzer::canonical_hash::hash_domain_bytes(
                b"jvm-refusing-row-source-v1",
                self.reason.reason.as_bytes(),
            ),
        )
    }
    fn jvm_reader(
        &self,
        _activation: &crate::active_models::ResolvedActiveSemanticModels,
    ) -> Result<RequestRowReader, FamilyOpen> {
        brokk_bifrost_core::profiling::note_with(|| {
            format!("jvm_request_owner open reason={}", self.reason.reason)
        });
        Err(self.reason)
    }
}

/// One raw result owns its record and shares only the selected shard metadata.
#[derive(Debug, Clone)]
pub struct CatalogRawRecord<T> {
    pub record: Arc<T>,
    pub shard: Arc<super::active_models::ActiveSemanticModelShardMetadata>,
}

/// A published active set has no per-question recovery from lost storage.
/// Never turn a failed read into a pack-blind empty semantic answer. An open
/// JVM-family part is not lost storage: it is returned so the caller can carry
/// it in its typed result.
pub fn semantic_catalog_question<T, E: Into<CatalogError>>(
    statement: &str,
    key: impl fmt::Debug,
    answer: Result<T, E>,
) -> Result<T, FamilyOpen> {
    match answer.map_err(Into::into) {
        Ok(answer) => Ok(answer),
        Err(CatalogError::FamilyOpen(open)) => Err(open),
        Err(CatalogError::Cancelled) => Err(FamilyOpen::jvm_cancelled()),
        Err(error) => panic!("active semantic question {statement}, key {key:?}: {error:?}"),
    }
}

/// Bounded questions are limited by their bindings, and their callers observe
/// cancellation between questions, so a bounded question itself never stops.
static UNCANCELLED_QUESTION: std::sync::LazyLock<CancellationToken> =
    std::sync::LazyLock::new(CancellationToken::new);

/// Decoding shared by every catalog row reader, so the activation and a
/// request's pinned reader answer one statement identically.
pub trait CatalogRowReaderStoreExt: CatalogRowReader {
    fn payload_family_presence(
        &self,
        identity: super::active_models::CatalogShardRowIdentity,
        family: brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::rows::SemanticPayloadFamily,
    ) -> Result<bool, CatalogError> {
        let source = match identity.database {
            super::active_models::CatalogShardDatabase::Durable => "durable",
            super::active_models::CatalogShardDatabase::Session => "session",
        };
        let rows = self.owned_rows(
            statements::PAYLOAD_FAMILY_PRESENCE,
            brokk_bifrost_store_api::catalog_params! { ":source_db": source, ":shard_key": identity.shard_key,
            ":family": family.as_str() },
            &UNCANCELLED_QUESTION,
        )?;
        rows.iter()
            .next()
            .ok_or(CatalogRowError::QueryReturnedNoRows)
            .and_then(|row| row.get(0))
            .map_err(|error| {
                CatalogError::from(self.row_error("read semantic payload family presence", error))
            })
    }
    /// Decode the result of one named product statement. Nothing is retained
    /// across questions. Source database is part of every physical row identity.
    fn raw_records<T: serde::de::DeserializeOwned + super::active_models::ActivatedFact>(
        &self,
        statement: &str,
        bindings: &[(&str, CatalogParam<'_>)],
        shards: &[Arc<super::active_models::ActiveSemanticModelShard>],
    ) -> Result<Vec<CatalogRawRecord<T>>, CatalogError> {
        self.raw_rows(statement, bindings, shards, |row| {
            Ok((
                row.get::<_, String>("record_json")?,
                row.column_index("record_json")
                    .expect("record column exists"),
            ))
        })?
        .into_iter()
        .map(|row| {
            let fact = super::active_models::ActivatedSemanticModelRecord::<T>::decode_json(
                &row.record.0,
                &row.shard,
            )
            .map_err(|error| {
                self.row_error(
                    "read raw semantic record",
                    CatalogRowError::conversion(
                        row.record.1,
                        "record_json",
                        CatalogValueType::Text,
                        Box::new(error),
                    ),
                )
            })?;
            Ok(CatalogRawRecord {
                record: fact,
                shard: row.shard,
            })
        })
        .collect()
    }

    /// Column-only questions (relations, names and payload projections) use the
    /// same active-set/metadata join without inventing persisted JSON records.
    fn raw_rows<T>(
        &self,
        statement: &str,
        bindings: &[(&str, CatalogParam<'_>)],
        shards: &[Arc<super::active_models::ActiveSemanticModelShard>],
        decode: impl Fn(&OwnedCatalogRow<'_>) -> Result<T, CatalogRowError>,
    ) -> Result<Vec<CatalogRawRecord<T>>, CatalogError> {
        use super::active_models::CatalogShardDatabase;
        self.owned_rows(statement, bindings, &UNCANCELLED_QUESTION)?
            .iter()
            .map(|row| {
                let source: String = row.get("source_db")?;
                let shard_key: i64 = row.get("shard_key")?;
                let database = match source.as_str() {
                    "durable" => CatalogShardDatabase::Durable,
                    "session" => CatalogShardDatabase::Session,
                    _ => unreachable!("active view has a validated source database"),
                };
                let shard = shards
                    .iter()
                    .find(|shard| {
                        shard.row_store.is_some_and(|identity| {
                            identity.database == database && identity.shard_key == shard_key
                        })
                    })
                    .expect("active row belongs to selected shard metadata");
                Ok(CatalogRawRecord {
                    record: Arc::new(decode(&row)?),
                    shard: Arc::clone(&shard.metadata),
                })
            })
            .map(|record: Result<_, CatalogRowError>| {
                record.map_err(|error| {
                    CatalogError::from(self.row_error("read raw semantic record", error))
                })
            })
            .collect()
    }

    /// Follow same-shard callees with indexed ID questions. Missing IDs remain
    /// absent, and the visited set terminates cycles without loading the shard.
    fn procedure_summary_family<'a>(
        &self,
        shard: &Arc<super::active_models::ActiveSemanticModelShard>,
        roots: impl IntoIterator<Item = &'a str>,
    ) -> Result<
        Arc<
            [Arc<
                brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledProcedureSummary,
            >],
        >,
        CatalogError,
    > {
        use super::active_models::CatalogShardDatabase;
        use brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledSummaryEffect;
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
        let identity = shard
            .row_store
            .expect("row-backed shard has a catalog identity");
        let source = match identity.database {
            CatalogShardDatabase::Durable => "durable",
            CatalogShardDatabase::Session => "session",
        };
        let mut pending = roots.into_iter().map(str::to_owned).collect::<Vec<_>>();
        let mut visited = std::collections::HashSet::new();
        let mut result = Vec::new();
        while let Some(id) = pending.pop() {
            if !visited.insert(id.clone()) {
                continue;
            }
            let records = self.raw_records::<brokk_bifrost_semantic_model::analyzer::semantic_model::CompiledProcedureSummary>(
                statements::SUMMARY_BY_ID,
                brokk_bifrost_store_api::catalog_params! { ":source_db": source, ":shard_key": identity.shard_key, ":id": id },
                std::slice::from_ref(shard),
            )?;
            for record in records {
                for effect in &record.record.effects {
                    match effect {
                        CompiledSummaryEffect::Call { callee, .. } => pending.push(callee.clone()),
                        CompiledSummaryEffect::AmbiguousCall { candidates, .. } => {
                            pending.extend(candidates.iter().cloned())
                        }
                        _ => {}
                    }
                }
                result.push(record.record);
            }
        }
        result.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(result.into())
    }

    /// The first pair is only a fast comparison. The schema does not prove
    /// first (model_id, id) uniqueness across shards: the full-sequence tie-break
    /// is required and must not be removed as redundant.
    fn procedure_summary_shard_order(
        &self,
        selected: &Arc<super::active_models::ActiveSemanticModelShard>,
        shards: &[Arc<super::active_models::ActiveSemanticModelShard>],
    ) -> Result<usize, CatalogError> {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
        let selected_first = self.summary_order_keys(selected, statements::SUMMARY_SHARD_FIRST)?;
        let mut selected_sequence = None;
        let mut rank = 0;
        for shard in shards.iter().filter(|shard| {
            shard.descriptor.payload_kind
                == brokk_bifrost_semantic_model::analyzer::semantic_model::PayloadKind::ProcedureSummaries
        }) {
            let order = shard.manifest.language.cmp(&selected.manifest.language);
            let order = if order.is_eq() {
                let first = self.summary_order_keys(shard, statements::SUMMARY_SHARD_FIRST)?;
                let order = first.cmp(&selected_first);
                if order.is_eq() {
                    let full = match &selected_sequence {
                        Some(full) => full,
                        None => selected_sequence.insert(
                            self.summary_order_keys(selected, statements::SUMMARY_SHARD_SEQUENCE)?,
                        ),
                    };
                    self.summary_order_keys(shard, statements::SUMMARY_SHARD_SEQUENCE)?
                        .cmp(full)
                } else {
                    order
                }
            } else {
                order
            };
            rank += usize::from(order.is_lt());
        }
        Ok(rank)
    }

    fn summary_order_keys(
        &self,
        shard: &Arc<super::active_models::ActiveSemanticModelShard>,
        statement: &str,
    ) -> Result<Vec<(String, String)>, CatalogError> {
        use super::active_models::CatalogShardDatabase;
        let identity = shard.row_store.expect("summary shard has catalog identity");
        let source = match identity.database {
            CatalogShardDatabase::Durable => "durable",
            CatalogShardDatabase::Session => "session",
        };
        self.owned_rows(
            statement,
            brokk_bifrost_store_api::catalog_params! { ":source_db": source, ":shard_key": identity.shard_key },
            &UNCANCELLED_QUESTION,
        )?
        .iter()
        .map(|row| {
            row.get("model_id")
                .and_then(|model_id| Ok((model_id, row.get("record_id")?)))
                .map_err(|error| {
                    CatalogError::from(self.row_error("read summary shard order", error))
                })
        })
        .collect()
    }

    /// Exact payload presence, including present-empty payloads, from the marker.
    fn callable_values_presence(
        &self,
        identity: super::active_models::CatalogShardRowIdentity,
    ) -> Result<bool, CatalogError> {
        self.payload_family_presence(identity,
            brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::rows::SemanticPayloadFamily::CallableValues)
    }
}

impl<T: CatalogRowReader + ?Sized> CatalogRowReaderStoreExt for T {}

/// A request clock can advance only across a contiguous prefix of its own writes.
/// An older source binding remains covered by that prefix; a source clock from
/// before the prefix instead exposes an earlier, unaccounted-for change.
#[derive(Clone, Copy, Debug)]
pub struct JvmInventoryRequestClock {
    captured: i64,
    generation: i64,
}

impl JvmInventoryRequestClock {
    pub fn captured(generation: i64) -> Self {
        Self {
            captured: generation,
            generation,
        }
    }

    pub fn generation(self) -> i64 {
        self.generation
    }
    pub fn captured_generation(self) -> i64 {
        self.captured
    }

    pub fn after_own_publications(mut self, generation: i64) -> Self {
        assert!(
            generation >= self.generation,
            "the JVM inventory clock is monotonic"
        );
        self.generation = generation;
        self
    }

    pub fn with_source_generation(self, source: Option<i64>) -> Self {
        match source {
            Some(generation) if generation < self.captured => Self::captured(generation),
            // Only the owned writer prefix can advance a captured clock. A newer
            // independent binding must not hide a foreign inventory mutation.
            _ => self,
        }
    }
}

/// Opaque handle to a store-owned JVM inventory publication clock.
///
/// Only `brokk-bifrost-store` can construct an instance (via the sealed
/// `JvmInventoryReadClockMinter` capability delivered to the store's
/// private link-time receiver), preserving compile-time enforcement that
/// `RequestRowReader::inventory_clock` always carries a genuine store clock.
#[derive(Clone)]
pub struct JvmInventoryReadClock {
    inner: Arc<dyn std::any::Any + Send + Sync>,
    snapshot: fn(&(dyn std::any::Any + Send + Sync)) -> JvmInventoryRequestClock,
    confinement: Option<Arc<JvmReaderConfinement>>,
}

impl JvmInventoryReadClock {
    pub fn snapshot(&self) -> JvmInventoryRequestClock {
        (self.snapshot)(&*self.inner)
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

// Erase the static store interface without replacing the Arc allocation that
// identifies it. Each binder creates one owner containing a Weak<T>; a cache
// key retains that weak control block, so a dropped allocation cannot be
// confused with another allocation that later reuses its address.
trait ConfinementStoreIdentity: Send + Sync {
    fn as_any(&self) -> &dyn std::any::Any;
    fn same(&self, other: &dyn ConfinementStoreIdentity) -> bool;
    fn address(&self) -> usize;
    fn is_alive(&self) -> bool;
    fn retained_bytes(&self) -> usize;
}
struct WeakConfinementStore<T: ?Sized + Send + Sync + 'static>(std::sync::Weak<T>);
impl<T: ?Sized + Send + Sync + 'static> ConfinementStoreIdentity for WeakConfinementStore<T> {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn same(&self, other: &dyn ConfinementStoreIdentity) -> bool {
        other
            .as_any()
            .downcast_ref::<Self>()
            .is_some_and(|other| std::sync::Weak::ptr_eq(&self.0, &other.0))
    }
    fn address(&self) -> usize {
        self.0.as_ptr() as *const () as usize
    }
    fn is_alive(&self) -> bool {
        self.0.upgrade().is_some()
    }
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>()
    }
}

// An opaque witness is bound to the exact request reader and clock by the
// verified JVM binder. The weak store identity remains allocated while a cache
// key exists, preventing address reuse from identifying a later store.
struct JvmReaderConfinement {
    reader: std::sync::Weak<dyn CatalogRowReader + Send + Sync>,
    clock: std::sync::Weak<dyn std::any::Any + Send + Sync>,
    store: Arc<dyn ConfinementStoreIdentity>,
    binding: ReaderBinding,
    certified_providers: std::collections::HashSet<String>,
    generation: i64,
    durable_snapshot: Option<[u8; 32]>,
    replayable: bool,
    revalidate: Arc<dyn Fn() -> Option<i64> + Send + Sync>,
}

/// In-memory identity for a verified immutable JVM reader selection.
#[derive(Clone)]
pub struct JvmConfinementKey {
    reader: std::sync::Weak<dyn CatalogRowReader + Send + Sync>,
    store: Arc<dyn ConfinementStoreIdentity>,
    binding: ReaderBinding,
    provider: String,
    durable_snapshot: Option<[u8; 32]>,
    replayable: bool,
    captured: i64,
    current: i64,
}
impl brokk_bifrost_core::retention_budget::RetainedBytes for JvmConfinementKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.provider.capacity())
            .saturating_add(self.store.retained_bytes())
    }
}
impl PartialEq for JvmConfinementKey {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Weak::ptr_eq(&self.reader, &other.reader)
            && self.store.same(other.store.as_ref())
            && self.binding == other.binding
            && self.provider == other.provider
            && self.durable_snapshot == other.durable_snapshot
            && self.replayable == other.replayable
            && self.captured == other.captured
            && self.current == other.current
    }
}
impl JvmConfinementKey {
    /// Whether the sealed selection may back a cross-request cache entry.
    pub fn permits_cross_request_reuse(&self) -> bool {
        self.replayable
    }

    /// Compare independently authenticated readers only for a caller-proven
    /// all-durable ordered view. Session/decoded shards require exact identity.
    pub fn equivalent_durable_snapshot(&self, other: &Self) -> bool {
        self.replayable
            && other.replayable
            && self.durable_snapshot.is_some()
            && self.durable_snapshot == other.durable_snapshot
            && self.store.same(other.store.as_ref())
            && self.store.is_alive()
            && self.binding == other.binding
            && self.provider == other.provider
            && self.captured == other.captured
            && self.current == other.current
    }
}
impl Eq for JvmConfinementKey {}
impl std::hash::Hash for JvmConfinementKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        (self.reader.as_ptr() as *const () as usize).hash(state);
        self.store.address().hash(state);
        self.binding.hash(state);
        self.provider.hash(state);
        self.durable_snapshot.hash(state);
        self.replayable.hash(state);
        self.captured.hash(state);
        self.current.hash(state);
    }
}
impl std::fmt::Debug for JvmConfinementKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JvmConfinementKey")
            .field("binding", &self.binding)
            .field("provider", &self.provider)
            .field("captured", &self.captured)
            .field("current", &self.current)
            .finish_non_exhaustive()
    }
}
impl RequestRowReader {
    /// Recheck the sealed reader/clock/provider association and live store
    /// certificate before an exact-pin proof or permitted cross-request reuse.
    pub fn confinement_key(&self, provider: &str) -> Option<JvmConfinementKey> {
        let clock = self.inventory_clock.as_ref()?;
        let witness = clock.confinement.as_ref()?;
        let reader = witness.reader.upgrade()?;
        let bound_clock = witness.clock.upgrade()?;
        if !Arc::ptr_eq(&reader, &self.reader)
            || !Arc::ptr_eq(&bound_clock, &clock.inner)
            || witness.binding != self.binding
            || self.inventory_generation != Some(witness.generation)
            || witness.certified_providers != self.certified_providers
            || !self.certified_providers.contains(provider)
            || !witness.store.is_alive()
        {
            return None;
        }
        let snapshot = clock.snapshot();
        if snapshot.captured_generation() != witness.generation
            || snapshot.generation() != witness.generation
            || (witness.revalidate)()? != witness.generation
        {
            return None;
        }
        Some(JvmConfinementKey {
            reader: witness.reader.clone(),
            store: witness.store.clone(),
            binding: self.binding,
            provider: provider.to_owned(),
            durable_snapshot: witness.durable_snapshot,
            replayable: witness.replayable,
            captured: snapshot.captured_generation(),
            current: snapshot.generation(),
        })
    }
}

/// Capability delivered only to the verified JVM request binder.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct JvmReaderConfinementMinter {
    _private: (),
}
impl JvmReaderConfinementMinter {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)] // Each value binds an independent witness property.
    pub fn bind<T: ?Sized + Send + Sync + 'static>(
        &self,
        mut clock: JvmInventoryReadClock,
        reader: &Arc<dyn CatalogRowReader + Send + Sync>,
        binding: ReaderBinding,
        certified_providers: std::collections::HashSet<String>,
        generation: i64,
        store: &Arc<T>,
        durable_snapshot: Option<[u8; 32]>,
        replayable: bool,
        revalidate: Arc<dyn Fn() -> Option<i64> + Send + Sync>,
    ) -> JvmInventoryReadClock {
        clock.confinement = Some(Arc::new(JvmReaderConfinement {
            reader: Arc::downgrade(reader),
            clock: Arc::downgrade(&clock.inner),
            store: Arc::new(WeakConfinementStore(Arc::downgrade(store))),
            binding,
            certified_providers,
            generation,
            durable_snapshot,
            replayable,
            revalidate,
        }));
        clock
    }
}
/// `#[inline]` keeps the reference to the receiver out of this crate's object
/// code: rustc emits an inlinable function only in the crates that call it,
/// and only `brokk-bifrost-jvm-analysis`, which defines the receiver, does. A
/// non-inline body lands in an object file that other code in this crate pulls
/// in, and MSVC then fails every binary that links this crate without the JVM
/// analyzer (LNK2019), where ELF and Mach-O linkers drop the unused reference.
#[doc(hidden)]
#[inline]
pub fn deliver_jvm_reader_confinement_minter() {
    unsafe extern "Rust" {
        safe fn __brokk_bifrost_jvm_receive_reader_confinement_minter_v1(
            minter: JvmReaderConfinementMinter,
        );
    }
    __brokk_bifrost_jvm_receive_reader_confinement_minter_v1(JvmReaderConfinementMinter {
        _private: (),
    });
}

#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct JvmInventoryReadClockMinter {
    _private: (),
}

impl JvmInventoryReadClockMinter {
    pub fn wrap<T: Send + Sync + 'static>(
        &self,
        clock: Arc<T>,
        snapshot: fn(&(dyn std::any::Any + Send + Sync)) -> JvmInventoryRequestClock,
    ) -> JvmInventoryReadClock {
        JvmInventoryReadClock {
            inner: clock,
            snapshot,
            confinement: None,
        }
    }

    pub fn unwrap<T: Send + Sync + 'static>(
        &self,
        handle: &JvmInventoryReadClock,
    ) -> Option<Arc<T>> {
        Arc::downcast::<T>(Arc::clone(&handle.inner)).ok()
    }
}

/// `#[inline]` for the reason given on
/// [`deliver_jvm_reader_confinement_minter`]: only `brokk-bifrost-store`, which
/// defines the receiver, calls this.
#[doc(hidden)]
#[inline]
pub fn deliver_jvm_inventory_clock_minter_to_store() {
    unsafe extern "Rust" {
        safe fn __brokk_bifrost_store_receive_jvm_inventory_clock_minter_v1(
            minter: JvmInventoryReadClockMinter,
        );
    }
    __brokk_bifrost_store_receive_jvm_inventory_clock_minter_v1(JvmInventoryReadClockMinter {
        _private: (),
    });
}

pub trait ActivationCatalogReader: CatalogRowReader + Send + Sync {
    fn reopen_with_shard_keys(
        &self,
        shards: &[super::active_models::CatalogShardRowIdentity],
    ) -> Result<Arc<dyn ActivationCatalogReader>, CatalogError>;
    fn query_callable_values(
        &self,
        query: &CatalogCallableValuesQuery<'_>,
        limits: CatalogCallableValuesQueryLimits,
        cancellation: &CancellationToken,
    ) -> Result<CatalogCallableValuesQueryResult, CatalogError>;
    fn read_go_source(
        &self,
        request: &CatalogGoSourceRequest<'_>,
        limits: CatalogGoSourceReadLimits,
        cancellation: &CancellationToken,
    ) -> Result<Option<CatalogExactGoSourceSet>, CatalogError>;
}
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn __brokk_bifrost_store_jvm_external_projection_identity_v1() -> [u8; 32];
}
#[cfg(test)]
fn __brokk_bifrost_store_jvm_external_projection_identity_v1() -> [u8; 32] {
    [0; 32]
}
pub fn jvm_external_provider_id(semantic_sha256: &str) -> String {
    use brokk_bifrost_core::analyzer::canonical_hash::{CanonicalHasher, lower_hex_string};
    let mut digest = CanonicalHasher::new(b"jvm-external-provider:v1");
    digest.field("semantic_sha256", semantic_sha256.as_bytes());
    digest.field(
        "projection_identity",
        &__brokk_bifrost_store_jvm_external_projection_identity_v1(),
    );
    lower_hex_string(&digest.finish())
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogPackSourceKind {
    Installed,
    Generated,
    PreShipped,
    WorkspaceProduced,
    Embedded,
    EphemeralWorkspace,
}

impl CatalogPackSourceKind {
    pub const fn shard_database(self) -> super::active_models::CatalogShardDatabase {
        use super::active_models::CatalogShardDatabase;
        match self {
            Self::Embedded | Self::EphemeralWorkspace => CatalogShardDatabase::Session,
            _ => CatalogShardDatabase::Durable,
        }
    }

    pub fn as_str(self) -> &'static str {
        SemanticPackActivationSourceKind::from(self).as_str()
    }

    pub const fn precedence(self) -> u8 {
        match self {
            Self::Embedded => 0,
            Self::PreShipped => 1,
            Self::Installed => 2,
            Self::Generated => 3,
            Self::WorkspaceProduced => 4,
            Self::EphemeralWorkspace => 5,
        }
    }

    pub fn parse(value: &str) -> Result<Self, CatalogError> {
        SemanticPackActivationSourceKind::parse(value)
            .map(Self::from)
            .map_err(|_| CatalogError::Integrity(format!("unknown catalog source kind {value:?}")))
    }
}

impl fmt::Debug for dyn ActivationCatalogReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActivationCatalogReader")
            .finish_non_exhaustive()
    }
}
impl From<SessionPackSourceKind> for CatalogPackSourceKind {
    fn from(value: SessionPackSourceKind) -> Self {
        match value {
            SessionPackSourceKind::Embedded => Self::Embedded,
            SessionPackSourceKind::EphemeralWorkspace => Self::EphemeralWorkspace,
        }
    }
}

impl From<SemanticPackActivationSourceKind> for CatalogPackSourceKind {
    fn from(value: SemanticPackActivationSourceKind) -> Self {
        match value {
            SemanticPackActivationSourceKind::Installed => Self::Installed,
            SemanticPackActivationSourceKind::Generated => Self::Generated,
            SemanticPackActivationSourceKind::PreShipped => Self::PreShipped,
            SemanticPackActivationSourceKind::WorkspaceProduced => Self::WorkspaceProduced,
            SemanticPackActivationSourceKind::Embedded => Self::Embedded,
            SemanticPackActivationSourceKind::EphemeralWorkspace => Self::EphemeralWorkspace,
        }
    }
}

impl From<CatalogPackSourceKind> for SemanticPackActivationSourceKind {
    fn from(value: CatalogPackSourceKind) -> Self {
        match value {
            CatalogPackSourceKind::Installed => Self::Installed,
            CatalogPackSourceKind::Generated => Self::Generated,
            CatalogPackSourceKind::PreShipped => Self::PreShipped,
            CatalogPackSourceKind::WorkspaceProduced => Self::WorkspaceProduced,
            CatalogPackSourceKind::Embedded => Self::Embedded,
            CatalogPackSourceKind::EphemeralWorkspace => Self::EphemeralWorkspace,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurablePackSourceKind {
    Installed,
    Generated,
    PreShipped,
    WorkspaceProduced,
}

impl DurablePackSourceKind {
    pub fn as_str(self) -> &'static str {
        CatalogPackSourceKind::from(self).as_str()
    }

    pub fn parse(value: &str) -> Result<Self, CatalogError> {
        parse_semantic_pack_activation_source_kind(value)
            .and_then(durable_activation_kind)
            .ok_or_else(|| {
                CatalogError::Integrity(format!("unknown catalog source kind {value:?}"))
            })
    }
}

impl From<DurablePackSourceKind> for CatalogPackSourceKind {
    fn from(value: DurablePackSourceKind) -> Self {
        match value {
            DurablePackSourceKind::Installed => Self::Installed,
            DurablePackSourceKind::Generated => Self::Generated,
            DurablePackSourceKind::PreShipped => Self::PreShipped,
            DurablePackSourceKind::WorkspaceProduced => Self::WorkspaceProduced,
        }
    }
}

pub fn durable_activation_kind(
    kind: SemanticPackActivationSourceKind,
) -> Option<DurablePackSourceKind> {
    match kind {
        SemanticPackActivationSourceKind::Installed => Some(DurablePackSourceKind::Installed),
        SemanticPackActivationSourceKind::Generated => Some(DurablePackSourceKind::Generated),
        SemanticPackActivationSourceKind::PreShipped => Some(DurablePackSourceKind::PreShipped),
        SemanticPackActivationSourceKind::WorkspaceProduced => {
            Some(DurablePackSourceKind::WorkspaceProduced)
        }
        SemanticPackActivationSourceKind::Embedded
        | SemanticPackActivationSourceKind::EphemeralWorkspace => None,
    }
}

pub fn parse_semantic_pack_activation_source_kind(
    value: &str,
) -> Option<SemanticPackActivationSourceKind> {
    SemanticPackActivationSourceKind::parse(value).ok()
}

pub fn activation_catalog_kind(kind: SemanticPackActivationSourceKind) -> CatalogPackSourceKind {
    kind.into()
}

#[cfg(test)]
mod confinement_tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    // Deliberately lacks an Any supertrait, like AnalyzerStoreApi.
    trait TestStore: Send + Sync {}
    impl TestStore for () {}

    struct Reader;
    impl CatalogRowReader for Reader {
        fn row_error(&self, operation: &'static str, error: CatalogRowError) -> CatalogReadError {
            CatalogReadError::Row { operation, error }
        }
        fn owned_rows(
            &self,
            _: &str,
            _: &[(&str, CatalogParam<'_>)],
            _: &CancellationToken,
        ) -> Result<OwnedCatalogRows, CatalogReadError> {
            Err(CatalogReadError::Cancelled)
        }
    }

    fn bound<T: ?Sized + Send + Sync + 'static>(
        store: &Arc<T>,
        generation: Arc<AtomicI64>,
        durable_snapshot: Option<[u8; 32]>,
    ) -> RequestRowReader {
        let reader: Arc<dyn CatalogRowReader + Send + Sync> = Arc::new(Reader);
        let providers = std::collections::HashSet::from(["provider".to_owned()]);
        let binding = ReaderBinding([7; 32]);
        let raw =
            JvmInventoryReadClockMinter { _private: () }.wrap(Arc::clone(&generation), |value| {
                JvmInventoryRequestClock::captured(7).after_own_publications(
                    value
                        .downcast_ref::<AtomicI64>()
                        .unwrap()
                        .load(Ordering::SeqCst),
                )
            });
        let weak = Arc::downgrade(&generation);
        let clock = JvmReaderConfinementMinter { _private: () }.bind(
            raw,
            &reader,
            binding,
            providers.clone(),
            7,
            store,
            durable_snapshot,
            true,
            Arc::new(move || Some(weak.upgrade()?.load(Ordering::SeqCst))),
        );
        RequestRowReader {
            derivation_extension: Default::default(),
            certified_providers: providers,
            uncertified_providers: Default::default(),
            inventory_generation: Some(7),
            inventory_clock: Some(clock),
            reader,
            binding,
        }
    }

    #[test]
    fn witness_binds_reader_clock_fields_store_and_generation() {
        let store: Arc<dyn TestStore> = Arc::new(());
        let generation = Arc::new(AtomicI64::new(7));
        let first = bound(&store, Arc::clone(&generation), Some([1; 32]));
        let second = bound(&store, Arc::clone(&generation), Some([1; 32]));
        let first_identity = &first
            .inventory_clock
            .as_ref()
            .unwrap()
            .confinement
            .as_ref()
            .unwrap()
            .store;
        let second_identity = &second
            .inventory_clock
            .as_ref()
            .unwrap()
            .confinement
            .as_ref()
            .unwrap()
            .store;
        assert!(!Arc::ptr_eq(first_identity, second_identity));
        assert!(first_identity.same(second_identity.as_ref()));
        assert_eq!(first_identity.address(), second_identity.address());
        let key = first.confinement_key("provider").unwrap();
        assert_eq!(key, first.clone().confinement_key("provider").unwrap());
        assert_ne!(key, second.confinement_key("provider").unwrap());
        assert!(key.equivalent_durable_snapshot(&second.confinement_key("provider").unwrap()));
        let changed = bound(&store, Arc::clone(&generation), Some([2; 32]));
        assert!(!key.equivalent_durable_snapshot(&changed.confinement_key("provider").unwrap()));
        let unknown = bound(&store, Arc::clone(&generation), None);
        assert!(!key.equivalent_durable_snapshot(&unknown.confinement_key("provider").unwrap()));
        assert!(first.confinement_key("other").is_none());
        let mut forged = first.clone();
        forged.reader = Arc::clone(&second.reader);
        assert!(forged.confinement_key("provider").is_none());
        let mut forged = first.clone();
        forged.inventory_clock = second.inventory_clock.clone();
        assert!(forged.confinement_key("provider").is_none());
        let mut forged = first.clone();
        forged.binding = ReaderBinding([8; 32]);
        assert!(forged.confinement_key("provider").is_none());
        let mut forged = first.clone();
        forged.inventory_generation = Some(8);
        assert!(forged.confinement_key("provider").is_none());
        let mut forged = first.clone();
        forged.certified_providers.insert("extra".into());
        assert!(forged.confinement_key("provider").is_none());
        let other_store: Arc<dyn TestStore> = Arc::new(());
        let other = bound(&other_store, Arc::clone(&generation), Some([1; 32]));
        let other_identity = &other
            .inventory_clock
            .as_ref()
            .unwrap()
            .confinement
            .as_ref()
            .unwrap()
            .store;
        assert!(!first_identity.same(other_identity.as_ref()));
        assert!(!key.equivalent_durable_snapshot(&other.confinement_key("provider").unwrap()));
        generation.store(8, Ordering::SeqCst);
        assert!(first.confinement_key("provider").is_none());
        generation.store(7, Ordering::SeqCst);
        assert!(first.confinement_key("provider").is_some());
        drop(store);
        assert!(!first_identity.is_alive());
        assert!(first.confinement_key("provider").is_none());
    }
}
