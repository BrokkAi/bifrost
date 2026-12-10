use std::sync::{Arc, Weak};

use brokk_bifrost_core::retention_budget::RetainedBytes;

use super::{ActiveSemanticModelShard, FamilyOpen, MemberFact, ResolvedActiveSemanticModels};
use crate::model_catalog::ActivationCatalogReader;
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_semantic_model::analyzer::semantic_model::model::MemberKind;
use brokk_bifrost_store_api::catalog_params as named_params;

/// Only live flights occupy slots. No coordinator lock is held during I/O.
#[derive(Default)]
pub(super) struct ProviderFlights {
    active: std::sync::Mutex<std::collections::HashSet<String>>,
    changed: std::sync::Condvar,
    #[cfg(any(test, feature = "test-support"))]
    waiting: std::sync::atomic::AtomicUsize,
}

pub(super) struct ProviderFlight<'a> {
    flights: &'a ProviderFlights,
    provider: &'a str,
}

impl ProviderFlights {
    pub(super) fn acquire<'a>(
        &'a self,
        provider: &'a str,
        cancellation: &CancellationToken,
    ) -> Result<ProviderFlight<'a>, FamilyOpen> {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        loop {
            if cancellation.is_cancelled() {
                return Err(FamilyOpen::jvm_cancelled());
            }
            if !active.contains(provider) {
                active.insert(provider.to_owned());
                return Ok(ProviderFlight {
                    flights: self,
                    provider,
                });
            }
            #[cfg(any(test, feature = "test-support"))]
            self.waiting
                .fetch_add(1, std::sync::atomic::Ordering::Release);
            let (next, _) = self
                .changed
                .wait_timeout(active, std::time::Duration::from_millis(10))
                .unwrap_or_else(|error| error.into_inner());
            #[cfg(any(test, feature = "test-support"))]
            self.waiting
                .fetch_sub(1, std::sync::atomic::Ordering::Release);
            active = next;
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn waiting(&self) -> usize {
        self.waiting.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl Drop for ProviderFlight<'_> {
    fn drop(&mut self) {
        let mut active = self
            .flights
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        active.remove(self.provider);
        if active.is_empty() {
            active.shrink_to_fit();
        }
        self.flights.changed.notify_all();
    }
}

/// Activation-local identity and provider ID. The cache is never persisted.
pub type ConstructorIndexKey = (u64, String);

pub(super) fn durable_shard(decoded: bool, database: Option<super::CatalogShardDatabase>) -> bool {
    !decoded && database == Some(super::CatalogShardDatabase::Durable)
}

/// One complete provider scan. Missing owners mean no constructors only after
/// every selected shard was read successfully.
pub struct ConstructorIndex {
    pub(super) shards: Vec<Weak<ActiveSemanticModelShard>>,
    pub(super) reader: Option<Weak<dyn ActivationCatalogReader>>,
    pub(super) owners: std::collections::HashMap<String, (usize, bool)>,
    owner_bytes: usize,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) posting_count: usize,
    pub(super) witness: Option<crate::model_catalog::JvmConfinementKey>,
    pub(super) request_reader:
        Option<Weak<dyn crate::model_catalog::CatalogRowReader + Send + Sync>>,
}

impl ConstructorIndex {
    pub(super) fn matches(
        &self,
        shards: &[Arc<ActiveSemanticModelShard>],
        reader: Option<&Arc<dyn ActivationCatalogReader>>,
    ) -> bool {
        self.shards.len() == shards.len()
            && self
                .shards
                .iter()
                .zip(shards)
                .all(|(old, current)| old.upgrade().is_some_and(|old| Arc::ptr_eq(&old, current)))
            && match (&self.reader, reader) {
                (None, None) => true,
                (Some(old), Some(current)) => {
                    old.upgrade().is_some_and(|old| Arc::ptr_eq(&old, current))
                }
                _ => false,
            }
    }

    pub(super) fn observe(
        &mut self,
        owner: &str,
        shard: usize,
        guarded: bool,
    ) -> Result<(), FamilyOpen> {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.posting_count += 1;
        }
        let new_owner = !self.owners.contains_key(owner);
        if owner.len() > 1024
            || new_owner
                && (self.owners.len() >= 65_536
                    || self.owner_bytes.saturating_add(owner.len()) > 16 * 1024 * 1024)
        {
            return Err(FamilyOpen::jvm("constructor index limit exceeded"));
        }
        if new_owner {
            self.owner_bytes += owner.len();
        }
        let value = self
            .owners
            .entry(owner.to_owned())
            .or_insert((shard, false));
        value.1 |= guarded || value.0 != shard;
        Ok(())
    }
}

impl RetainedBytes for ConstructorIndex {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(
                self.shards.capacity() * std::mem::size_of::<Weak<ActiveSemanticModelShard>>(),
            )
            // Allow for hash-table control bytes and allocation rounding.
            .saturating_add(
                self.owners.capacity() * (std::mem::size_of::<(String, (usize, bool))>() + 16),
            )
            .saturating_add(
                self.owners
                    .keys()
                    .map(|owner| owner.capacity() + 16)
                    .sum::<usize>(),
            )
            .saturating_add(
                self.witness
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of_val(&self.witness)),
            )
    }
}

pub(super) fn read_provider(
    active: &ResolvedActiveSemanticModels,
    selected: &[(usize, &Arc<ActiveSemanticModelShard>)],
    cancellation: &CancellationToken,
    witness: Option<crate::model_catalog::JvmConfinementKey>,
    expected_binding: Option<crate::model_catalog::ReaderBinding>,
    request_reader: Option<&Arc<dyn crate::model_catalog::CatalogRowReader + Send + Sync>>,
) -> Result<ConstructorIndex, FamilyOpen> {
    const LIMIT: usize = 131_072;
    let mut result = ConstructorIndex {
        shards: active.shards.iter().map(Arc::downgrade).collect(),
        reader: active.source_reader.as_ref().map(Arc::downgrade),
        owners: Default::default(),
        owner_bytes: 0,
        #[cfg(any(test, feature = "test-support"))]
        posting_count: 0,
        witness,
        request_reader: request_reader.map(Arc::downgrade),
    };
    let mut seen = 0usize;
    {
        let mut inspect = |member: &MemberFact, index| -> Result<(), FamilyOpen> {
            if cancellation.is_cancelled() {
                return Err(FamilyOpen::jvm_cancelled());
            }
            if member.member_kind == MemberKind::Constructor {
                seen += 1;
                if seen > LIMIT {
                    return Err(FamilyOpen::jvm("constructor index limit exceeded"));
                }
                result.observe(&member.owner, index, member.guard.is_some())?;
            }
            Ok(())
        };
        let decoded_indexes: std::collections::HashSet<_> = selected
            .iter()
            .filter_map(|(index, shard)| shard.decoded.is_some().then_some(*index))
            .collect();
        for (index, shard) in selected {
            if cancellation.is_cancelled() {
                return Err(FamilyOpen::jvm_cancelled());
            }
            if let Some(decoded) = &shard.decoded
                && let Some((types, members, _)) = decoded.payload().declaration_facts()
            {
                for member in members {
                    inspect(member, *index)?;
                }
                for fact in types {
                    if cancellation.is_cancelled() {
                        return Err(FamilyOpen::jvm_cancelled());
                    }
                    for member in fact
                        .jvm_inventory
                        .iter()
                        .flat_map(|i| &i.additional_members)
                    {
                        inspect(member, *index)?;
                    }
                }
            }
        }
        for ((index, _), members) in active.private_members.iter() {
            if cancellation.is_cancelled() {
                return Err(FamilyOpen::jvm_cancelled());
            }
            if decoded_indexes.contains(index) {
                for member in members {
                    inspect(member, *index)?;
                }
            }
        }
        for ((index, _), fact) in active.original_hierarchy_owners.iter() {
            if cancellation.is_cancelled() {
                return Err(FamilyOpen::jvm_cancelled());
            }
            // Visible originals duplicate the projected type's inventory,
            // whose additional members are unchanged by hierarchy redaction.
            // Hidden owners have no public type, so only their original is
            // authoritative here.
            if decoded_indexes.contains(index) && fact.jvm_hierarchy_only.is_some() {
                for member in fact
                    .jvm_inventory
                    .iter()
                    .flat_map(|i| &i.additional_members)
                {
                    inspect(member, *index)?;
                }
            }
        }
    }
    if selected.iter().all(|(_, shard)| shard.decoded.is_some()) {
        return Ok(result);
    }
    let owners = active.question_row_owners(Some("jvm"));
    if let Some(binding) = expected_binding {
        if let Some(open) = owners.jvm_open {
            return Err(open);
        }
        if owners.jvm_binding != Some(binding) {
            return Err(FamilyOpen::jvm("constructor reader binding changed"));
        }
        let request_reader =
            request_reader.ok_or_else(|| FamilyOpen::jvm("constructor reader unavailable"))?;
        for (_, shard) in selected {
            if shard.decoded.is_none()
                && shard.request_owned()
                && !owners.readers.iter().enumerate().any(|(index, reader)| {
                    owners.owns(index, shard) && Arc::ptr_eq(reader, request_reader)
                })
            {
                return Err(FamilyOpen::jvm("constructor reader snapshot changed"));
            }
        }
    }
    for (_, shard) in selected {
        if shard.decoded.is_none() && !(0..owners.readers.len()).any(|i| owners.owns(i, shard)) {
            return Err(FamilyOpen::jvm("constructor shard reader is unavailable"));
        }
    }
    for (reader_index, reader) in owners.readers.iter().enumerate() {
        let mut coordinates = Vec::new();
        let mut allowed = std::collections::HashSet::new();
        for (index, shard) in selected {
            if shard.decoded.is_none() && owners.owns(reader_index, shard) {
                allowed.insert(*index);
                let identity = shard
                    .row_store
                    .ok_or_else(|| FamilyOpen::jvm("constructor shard has no row identity"))?;
                let source = match identity.database {
                    super::CatalogShardDatabase::Durable => "durable",
                    super::CatalogShardDatabase::Session => "session",
                };
                coordinates.push(serde_json::json!({"source_db": source, "shard_key": identity.shard_key, "idx": index}));
            }
        }
        if coordinates.is_empty() {
            continue;
        }
        let coordinates = serde_json::to_string(&coordinates).expect("coordinates serialize");
        let cap = i64::try_from(LIMIT.saturating_sub(seen)).unwrap_or(i64::MAX);
        let probe_cap = cap.saturating_add(1);
        // Group the bounded posting prefix by owner before transport. The
        // group counts preserve every constructor; min/max shard and any
        // guard retain the confinement proof. Byte-prefix collisions are
        // possible only for oversized IDs, which the stats sentinel rejects.
        let rows = reader.owned_rows(r#"WITH selected AS MATERIALIZED (
                SELECT json_extract(value,'$.source_db') source_db, CAST(json_extract(value,'$.shard_key') AS INTEGER) shard_key,
                       CAST(json_extract(value,'$.idx') AS INTEGER) idx FROM json_each(:shards)
            ), candidates AS NOT MATERIALIZED (
                SELECT s.idx,m.record_json member_json FROM selected s JOIN active_catalog_declaration_members m USING(source_db,shard_key)
                UNION ALL SELECT s.idx,x.value FROM selected s JOIN active_catalog_declaration_types t USING(source_db,shard_key), json_each(t.record_json,'$.jvm_inventory.additional_members') x
                UNION ALL SELECT s.idx,x.value FROM selected s JOIN active_jvm_hierarchy_payloads p USING(source_db,shard_key), json_each(p.record_json,'$.__jvm_hierarchy_payload.members') x
                UNION ALL SELECT s.idx,x.value FROM selected s JOIN active_jvm_hierarchy_payloads p USING(source_db,shard_key), json_each(p.record_json,'$.__jvm_hierarchy_payload.type.jvm_inventory.additional_members') x
                  WHERE json_type(p.record_json,'$.__jvm_hierarchy_payload.type.jvm_hierarchy_only')='object'
            ), limited AS NOT MATERIALIZED (
                SELECT idx,substr(CAST(json_extract(member_json,'$.owner') AS BLOB),1,1025) AS owner_key,
                    length(CAST(json_extract(member_json,'$.owner') AS BLOB)) AS owner_bytes,
                    COALESCE(json_type(member_json,'$.guard'),'null')<>'null' AS guarded
                FROM candidates WHERE json_extract(member_json,'$.member_kind')='constructor'
                LIMIT :probe_cap
            ), grouped AS MATERIALIZED (
                SELECT owner_key, max(owner_bytes) AS owner_bytes, count(*) AS constructor_posting_count,
                    min(idx) AS first_idx, max(idx) AS last_idx, max(guarded) AS guarded
                FROM limited GROUP BY owner_key
            ), stats AS MATERIALIZED (
                SELECT coalesce(sum(constructor_posting_count),0) AS n, count(*) AS owners,
                    coalesce(sum(owner_bytes),0) AS bytes, coalesce(max(owner_bytes),0) AS max_bytes
                FROM grouped
            ) SELECT CAST(owner_key AS TEXT) AS owner, owner_bytes, constructor_posting_count,
                first_idx,last_idx,guarded FROM grouped CROSS JOIN stats
                WHERE stats.n<=:cap AND stats.owners<=65536 AND stats.bytes<=16777216 AND stats.max_bytes<=1024
              UNION ALL SELECT '',0,0,-1,-1,0 FROM stats
                WHERE stats.n>:cap OR stats.owners>65536 OR stats.bytes>16777216 OR stats.max_bytes>1024"#,
              named_params! { ":shards": coordinates, ":cap": cap, ":probe_cap": probe_cap }, cancellation)
            .map_err(|error| match super::CatalogError::from(error) {
                super::CatalogError::FamilyOpen(open) => open,
                super::CatalogError::Cancelled => FamilyOpen::jvm_cancelled(),
                _ => FamilyOpen::jvm("constructor index read failed"),
            })?;
        for row in rows.iter() {
            if cancellation.is_cancelled() {
                return Err(FamilyOpen::jvm_cancelled());
            }
            let first: i64 = row
                .get("first_idx")
                .map_err(|_| FamilyOpen::jvm("invalid constructor shard"))?;
            if first < 0 {
                return Err(FamilyOpen::jvm("constructor index limit exceeded"));
            }
            let last: usize = row
                .get("last_idx")
                .map_err(|_| FamilyOpen::jvm("invalid constructor shard"))?;
            let index =
                usize::try_from(first).map_err(|_| FamilyOpen::jvm("invalid constructor shard"))?;
            let count: usize = row
                .get("constructor_posting_count")
                .map_err(|_| FamilyOpen::jvm("invalid constructor count"))?;
            seen = seen
                .checked_add(count)
                .ok_or_else(|| FamilyOpen::jvm("constructor index limit exceeded"))?;
            if count == 0 || seen > LIMIT {
                return Err(FamilyOpen::jvm("constructor index limit exceeded"));
            }
            let owner: String = row
                .get("owner")
                .map_err(|_| FamilyOpen::jvm("invalid constructor owner"))?;
            let bytes: usize = row
                .get("owner_bytes")
                .map_err(|_| FamilyOpen::jvm("invalid constructor owner"))?;
            let guarded: bool = row
                .get("guarded")
                .map_err(|_| FamilyOpen::jvm("invalid constructor guard"))?;
            if bytes != owner.len() || !allowed.contains(&index) || !allowed.contains(&last) {
                return Err(FamilyOpen::jvm("invalid constructor row scope"));
            }
            result.observe(&owner, index, guarded || index != last)?;
            #[cfg(any(test, feature = "test-support"))]
            {
                result.posting_count += count - 1;
            }
        }
    }
    if cancellation.is_cancelled() {
        return Err(FamilyOpen::jvm_cancelled());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait_until_waiting(flights: &ProviderFlights) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while flights.waiting() == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "waiter failed to enter flight"
            );
            std::thread::yield_now();
        }
    }

    #[test]
    fn provider_flights_are_independent_and_retry_after_unwind() {
        let flights = ProviderFlights::default();
        let token = CancellationToken::new();
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let first = flights.acquire("first", &token).unwrap();
            let second = flights.acquire("second", &token).unwrap();
            scope.spawn(|| {
                let _permit = flights.acquire("first", &token).unwrap();
                sent.send(()).unwrap();
            });
            wait_until_waiting(&flights);
            assert!(received.try_recv().is_err());
            drop(first);
            received
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            drop(second);
        });
        assert!(flights.active.lock().unwrap().is_empty());
        std::thread::scope(|scope| {
            let leader = flights.acquire("first", &token).unwrap();
            let waiter = scope.spawn(|| flights.acquire("first", &token).is_ok());
            wait_until_waiting(&flights);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _permit = leader;
                panic!("simulated builder failure");
            }));
            assert!(result.is_err());
            assert!(waiter.join().unwrap());
        });
        assert!(flights.active.lock().unwrap().is_empty());
    }

    #[test]
    fn cancelled_waiter_does_not_cancel_leader_or_other_waiters() {
        let flights = ProviderFlights::default();
        let leader_token = CancellationToken::new();
        let cancelled = CancellationToken::new();
        std::thread::scope(|scope| {
            let leader = flights.acquire("provider", &leader_token).unwrap();
            let waiter = scope.spawn(|| flights.acquire("provider", &cancelled).is_err());
            wait_until_waiting(&flights);
            cancelled.cancel();
            assert!(waiter.join().unwrap());
            assert!(!leader_token.is_cancelled());
            drop(leader);
            assert!(flights.acquire("provider", &leader_token).is_ok());
        });
        assert!(flights.active.lock().unwrap().is_empty());
    }

    fn empty() -> ConstructorIndex {
        ConstructorIndex {
            shards: Vec::new(),
            reader: None,
            owners: Default::default(),
            owner_bytes: 0,
            posting_count: 0,
            witness: None,
            request_reader: None,
        }
    }

    #[test]
    fn constructor_index_bounds_owner_count_and_bytes() {
        let mut index = empty();
        assert!(index.observe(&"x".repeat(1025), 0, false).is_err());
        for i in 0..65_536 {
            index.observe(&format!("owner.{i}"), 0, false).unwrap();
        }
        assert!(index.observe("one.more", 0, false).is_err());
        // Existing entries remain usable at the count bound.
        index.observe("owner.0", 0, true).unwrap();

        let mut index = empty();
        for i in 0..16_384 {
            let prefix = format!("{i:05}");
            let name = format!("{prefix}{}", "x".repeat(1024 - prefix.len()));
            index.observe(&name, 0, false).unwrap();
        }
        assert!(index.observe("over-byte-limit", 0, false).is_err());
    }

    #[test]
    fn cross_reader_equivalence_requires_every_shard_to_be_row_backed_durable() {
        use super::super::CatalogShardDatabase::{Durable, Session};
        assert!(durable_shard(false, Some(Durable)));
        assert!(!durable_shard(false, Some(Session)));
        assert!(!durable_shard(true, Some(Durable)));
        assert!(!durable_shard(false, None));
        assert!(
            ![(false, Some(Durable)), (false, Some(Session))]
                .into_iter()
                .all(|(decoded, db)| durable_shard(decoded, db))
        );
        assert!(
            ![(false, Some(Durable)), (true, Some(Durable))]
                .into_iter()
                .all(|(decoded, db)| durable_shard(decoded, db))
        );
    }
}
