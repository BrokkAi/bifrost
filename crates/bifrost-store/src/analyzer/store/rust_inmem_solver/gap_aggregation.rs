//! Deterministic publication of gap evidence from the native worker.

use super::arena::ArenaBudget;
use crate::analyzer::store::{Result, StoreError};
use brokk_bifrost_core::retention_budget::{AllocationCharge, RetentionBudget};
use rusqlite::types::Value as SqlValue;
use serde_json::{Value, json};
use sha2::Sha256;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(in crate::analyzer::store) type BlobIdentity = (String, String, Vec<u8>);

#[derive(Clone)]
struct Span {
    start: usize,
    end: usize,
    identity: usize,
}
#[derive(Clone)]
struct Evidence {
    bytes: Box<str>,
    spans: Box<[Span]>,
    inventory_extra: bool,
}
type GroupKey = (String, Option<String>);
struct Group {
    rows: Vec<Evidence>,
}

// One lease can cover allocations from several groups. Keep it through the
// greatest group key it covers, then release it as ordered publication drains.
struct ChargeBlock {
    charge: AllocationCharge,
    used: usize,
    capacity: usize,
    last: GroupKey,
}
struct GroupCharges {
    owner: RetentionBudget,
    current: Option<ChargeBlock>,
    sealed: BTreeMap<GroupKey, Vec<AllocationCharge>>,
    metadata: ArenaBudget,
}
impl GroupCharges {
    fn new(owner: &RetentionBudget) -> Self {
        Self {
            owner: owner.clone(),
            current: None,
            sealed: BTreeMap::new(),
            metadata: ArenaBudget::new(owner),
        }
    }
    fn seal(&mut self) {
        if let Some(block) = self.current.take() {
            self.sealed
                .entry(block.last)
                .or_default()
                .push(block.charge);
        }
    }
    fn ensure(&mut self, key: &GroupKey, bytes: usize) {
        if bytes == 0 {
            return;
        }
        if self
            .current
            .as_ref()
            .is_none_or(|block| block.capacity.saturating_sub(block.used) < bytes)
        {
            self.seal();
            self.metadata.ensure(
                key.0
                    .len()
                    .saturating_add(key.1.as_ref().map_or(0, String::len))
                    .saturating_add(128),
            );
            let capacity = super::arena::CHARGE_CHUNK_BYTES.max(bytes);
            self.current = Some(ChargeBlock {
                charge: AllocationCharge::acquire_required(&self.owner, capacity),
                used: 0,
                capacity,
                last: key.clone(),
            });
        }
        let block = self.current.as_mut().expect("allocated gap charge block");
        block.used = block.used.saturating_add(bytes);
        if &block.last < key {
            let old_bytes = block
                .last
                .0
                .len()
                .saturating_add(block.last.1.as_ref().map_or(0, String::len));
            let new_bytes = key
                .0
                .len()
                .saturating_add(key.1.as_ref().map_or(0, String::len));
            self.metadata.ensure(new_bytes.saturating_sub(old_bytes));
            block.last = key.clone();
        }
    }
    fn finish(mut self) -> (BTreeMap<GroupKey, Vec<AllocationCharge>>, ArenaBudget) {
        self.seal();
        (self.sealed, self.metadata)
    }
}

pub(in crate::analyzer::store) type GapLevel =
    (String, Option<String>, Option<String>, Option<String>);
pub(in crate::analyzer::store) struct GroupedGaps {
    groups: BTreeMap<GroupKey, Group>,
    pub levels: BTreeSet<GapLevel>,
    identities: Vec<Box<[u8]>>,
    leases: BTreeMap<GroupKey, Vec<AllocationCharge>>,
    owner: RetentionBudget,
    _lease_metadata: ArenaBudget,
    _budget: ArenaBudget,
    cancellation: crate::CancellationToken,
}

// Iterate the normalized serialization without retaining a second copy. Only
// the integer blob fields differ from the original canonical serialization.
struct Pieces<'a> {
    row: &'a Evidence,
    identities: &'a [Box<[u8]>],
    pos: usize,
    index: usize,
    replacement: bool,
}
impl<'a> Pieces<'a> {
    fn next(&mut self) -> Option<&'a [u8]> {
        loop {
            if let Some(span) = self.row.spans.get(self.index) {
                if !self.replacement {
                    self.replacement = true;
                    let piece = &self.row.bytes.as_bytes()[self.pos..span.start];
                    if !piece.is_empty() {
                        return Some(piece);
                    }
                }
                self.replacement = false;
                self.pos = span.end;
                self.index += 1;
                let piece = &self.identities[span.identity];
                if !piece.is_empty() {
                    return Some(piece);
                }
            } else if self.pos < self.row.bytes.len() {
                let piece = &self.row.bytes.as_bytes()[self.pos..];
                self.pos = self.row.bytes.len();
                return Some(piece);
            } else {
                return None;
            }
        }
    }
}
fn compare(a: &Evidence, b: &Evidence, identities: &[Box<[u8]>]) -> Ordering {
    let mut a = Pieces {
        row: a,
        identities,
        pos: 0,
        index: 0,
        replacement: false,
    };
    let mut b = Pieces {
        row: b,
        identities,
        pos: 0,
        index: 0,
        replacement: false,
    };
    let mut left = a.next();
    let mut right = b.next();
    loop {
        match (left, right) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(l), Some(r)) => {
                let n = l.len().min(r.len());
                let order = l[..n].cmp(&r[..n]);
                if order != Ordering::Equal {
                    return order;
                }
                left = if n == l.len() {
                    a.next()
                } else {
                    Some(&l[n..])
                };
                right = if n == r.len() {
                    b.next()
                } else {
                    Some(&r[n..])
                };
            }
        }
    }
}

impl GroupedGaps {
    pub fn spool(
        self,
        spool: &crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows,
        digest: &mut Sha256,
    ) -> Result<()> {
        let optional = |text: &Option<String>| {
            text.as_ref()
                .map_or(SqlValue::Null, |value| SqlValue::Text(value.clone()))
        };
        let mut leases = self.leases;
        // The spool charges a row after pulling it from the iterator. Keep
        // the current output charged across that handoff.
        let mut output_charge = None;
        spool.append(
            "gaps",
            self.groups.into_iter().map(|(key, group)| {
                drop(output_charge.take());
                super::check_cancellation(&self.cancellation, "Rust gap grouping cancelled")?;
                let bytes = group
                    .rows
                    .iter()
                    .map(|row| row.bytes.len().saturating_add(1))
                    .sum::<usize>();
                let copies = if group.rows.iter().any(|row| row.inventory_extra) {
                    2
                } else {
                    1
                };
                // The stable sort in render_group may allocate merge scratch of
                // up to one Evidence per row while the rows are still live.
                let sort_scratch = group
                    .rows
                    .len()
                    .saturating_mul(std::mem::size_of::<Evidence>());
                let mut current_group = ArenaBudget::new(&self.owner);
                current_group.ensure(
                    bytes
                        .saturating_mul(copies)
                        .saturating_add(sort_scratch)
                        .saturating_add(64),
                );
                let (detail, inventory_detail) = render_group(group.rows, &self.identities);
                output_charge = Some(current_group);
                drop(leases.remove(&key));
                let (kind, subject) = key;
                crate::analyzer::store::rust_crates::derivation::assert_gap_subject_level(
                    &kind, &detail,
                );
                Ok(vec![
                    SqlValue::Text(kind),
                    subject.map_or(SqlValue::Null, SqlValue::Text),
                    SqlValue::Text(detail),
                    inventory_detail.map_or(SqlValue::Null, SqlValue::Text),
                ])
            }),
        )?;
        drop(output_charge);
        const FAMILY: &str = "surface_gap_levels";
        spool.declare(
            FAMILY,
            &["gap_kind", "subject", "subject_level", "namespace"],
        );
        spool.append(
            FAMILY,
            self.levels.iter().map(|(kind, subject, level, namespace)| {
                Ok(vec![
                    SqlValue::Text(kind.clone()),
                    optional(subject),
                    optional(level),
                    optional(namespace),
                ])
            }),
        )?;
        crate::analyzer::store::rust_crates::derivation::binding_authority::hash_surface_family(
            digest,
            spool,
            "gap-levels",
            FAMILY,
        )?;
        spool.drop_family(FAMILY)
    }
}
fn render_group(mut evidence: Vec<Evidence>, identities: &[Box<[u8]>]) -> (String, Option<String>) {
    evidence.sort_by(|a, b| compare(a, b, identities));
    let has_extra = evidence.iter().any(|row| row.inventory_extra);
    let render = |all: bool| {
        let capacity = evidence
            .iter()
            .filter(|row| all || !row.inventory_extra)
            .map(|row| row.bytes.len().saturating_add(1))
            .sum::<usize>()
            .saturating_add(16);
        let mut out = String::with_capacity(capacity);
        out.push_str("{\"evidence\":[");
        let mut first = true;
        for row in &evidence {
            if all || !row.inventory_extra {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push_str(&row.bytes);
            }
        }
        out.push_str("]}");
        out
    };
    let published = render(false);
    let inventory = has_extra.then(|| render(true));
    (published, inventory)
}

pub(in crate::analyzer::store) struct GapAggregator {
    groups: BTreeMap<GroupKey, Group>,
    levels: BTreeSet<GapLevel>,
    identities: Vec<Box<[u8]>>,
    identity_ids: HashMap<i64, usize>,
    charges: GroupCharges,
    owner: RetentionBudget,
    budget: ArenaBudget,
    cancellation: crate::CancellationToken,
}
impl GapAggregator {
    pub fn new(owner: &RetentionBudget, cancellation: &crate::CancellationToken) -> Self {
        Self {
            groups: BTreeMap::new(),
            levels: BTreeSet::new(),
            identities: Vec::new(),
            identity_ids: HashMap::new(),
            charges: GroupCharges::new(owner),
            owner: owner.clone(),
            budget: ArenaBudget::new(owner),
            cancellation: cancellation.clone(),
        }
    }
    pub fn push(
        &mut self,
        kind: &str,
        subject: Option<&str>,
        detail: Option<&str>,
        inventory_extra: bool,
        blob_identity: &impl Fn(i64) -> Option<BlobIdentity>,
    ) -> Result<()> {
        super::check_cancellation(&self.cancellation, "Rust gap grouping cancelled")?;
        let detail_text = detail.unwrap_or("null");
        let mut temporary = ArenaBudget::new(&self.owner);
        temporary.ensure(
            detail_text
                .len()
                .saturating_mul(24)
                .saturating_add(kind.len().saturating_mul(4))
                .saturating_add(subject.map_or(0, |s| s.len().saturating_mul(4)))
                .saturating_add(1024),
        );
        let parsed: Value = serde_json::from_str(detail_text)
            .map_err(|error| StoreError::corrupt(format!("invalid Rust gap detail: {error}")))?;
        if matches!(kind, "open_export_inventory" | "unknown_activation")
            && (parsed.get("binder_scope").is_none_or(Value::is_null)
                || (parsed.get("member_blob").and_then(Value::as_i64) == Some(0)
                    && parsed.get("binder_scope").and_then(Value::as_i64) == Some(0)))
        {
            let text = |name| parsed.get(name).and_then(Value::as_str).map(str::to_owned);
            let level = (
                kind.to_owned(),
                subject.map(str::to_owned),
                text("subject_level"),
                text("namespace"),
            );
            if !self.levels.contains(&level) {
                self.budget.ensure(
                    level
                        .0
                        .len()
                        .saturating_add(level.1.as_ref().map_or(0, String::len))
                        .saturating_add(level.2.as_ref().map_or(0, String::len))
                        .saturating_add(level.3.as_ref().map_or(0, String::len))
                        .saturating_add(256),
                );
                self.levels.insert(level);
            }
        }
        let mut bytes = Vec::new();
        let mut spans = Vec::new();
        self.encode(&parsed, &mut bytes, &mut spans, blob_identity, &mut 0)?;
        let text = String::from_utf8(bytes).expect("serde JSON is UTF-8");
        let key = (kind.to_owned(), subject.map(str::to_owned));
        if !self.groups.contains_key(&key) {
            self.charges.ensure(
                &key,
                kind.len()
                    .saturating_add(subject.map_or(0, str::len))
                    .saturating_add(128),
            );
            self.groups.insert(key.clone(), Group { rows: Vec::new() });
        }
        self.charges.ensure(
            &key,
            text.len()
                .saturating_add(spans.len().saturating_mul(std::mem::size_of::<Span>())),
        );
        let group = self.groups.get_mut(&key).expect("inserted gap group");
        if group.rows.len() == group.rows.capacity() {
            let before = group.rows.capacity();
            let target = before.saturating_mul(2).max(4);
            self.charges.ensure(
                &key,
                (target - before).saturating_mul(std::mem::size_of::<Evidence>()),
            );
            group.rows.reserve_exact(target - group.rows.len());
            let actual = group.rows.capacity();
            if actual > target {
                self.charges.ensure(
                    &key,
                    (actual - target).saturating_mul(std::mem::size_of::<Evidence>()),
                );
            }
        }
        group.rows.push(Evidence {
            bytes: text.into_boxed_str(),
            spans: spans.into_boxed_slice(),
            inventory_extra,
        });
        Ok(())
    }
    // serde_json rejects documents deeper than its bounded decode limit, so
    // recursive serialization here is bounded by that same limit.
    fn encode(
        &mut self,
        v: &Value,
        out: &mut Vec<u8>,
        spans: &mut Vec<Span>,
        blob_identity: &dyn Fn(i64) -> Option<BlobIdentity>,
        visited: &mut usize,
    ) -> Result<()> {
        *visited += 1;
        if visited.is_multiple_of(1024) {
            super::check_cancellation(&self.cancellation, "Rust gap normalization cancelled")?;
        }
        match v {
            Value::Object(fields) => {
                out.push(b'{');
                for (index, (name, value)) in fields.iter().enumerate() {
                    if index != 0 {
                        out.push(b',');
                    }
                    serde_json::to_writer(&mut *out, name)
                        .map_err(|e| StoreError::corrupt(format!("cannot render Rust gap: {e}")))?;
                    out.push(b':');
                    if matches!(name.as_str(), "member_blob" | "blob")
                        && let Some(id) = value.as_i64()
                    {
                        let start = out.len();
                        serde_json::to_writer(&mut *out, value).map_err(|e| {
                            StoreError::corrupt(format!("cannot render Rust gap: {e}"))
                        })?;
                        let end = out.len();
                        let identity = if let Some(&index) = self.identity_ids.get(&id) {
                            index
                        } else {
                            let replacement =
                                if let Some((oid, language, variant)) = blob_identity(id) {
                                    let hex: String =
                                        variant.iter().map(|byte| format!("{byte:02x}")).collect();
                                    json!(["content", oid, language, hex])
                                } else {
                                    json!(["unavailable_blob", id])
                                };
                            let encoded = serde_json::to_vec(&replacement).map_err(|e| {
                                StoreError::corrupt(format!("cannot order Rust gap: {e}"))
                            })?;
                            self.budget.ensure(encoded.len().saturating_add(128));
                            let index = self.identities.len();
                            self.identities.push(encoded.into_boxed_slice());
                            self.identity_ids.insert(id, index);
                            index
                        };
                        spans.push(Span {
                            start,
                            end,
                            identity,
                        });
                    } else {
                        self.encode(value, out, spans, blob_identity, visited)?;
                    }
                }
                out.push(b'}');
            }
            Value::Array(items) => {
                out.push(b'[');
                for (index, value) in items.iter().enumerate() {
                    if index != 0 {
                        out.push(b',');
                    }
                    self.encode(value, out, spans, blob_identity, visited)?;
                }
                out.push(b']');
            }
            _ => serde_json::to_writer(out, v)
                .map_err(|e| StoreError::corrupt(format!("cannot render Rust gap: {e}")))?,
        }
        Ok(())
    }
    pub fn finish(self) -> Result<GroupedGaps> {
        let (leases, lease_metadata) = self.charges.finish();
        Ok(GroupedGaps {
            groups: self.groups,
            levels: self.levels,
            identities: self.identities,
            leases,
            owner: self.owner,
            _lease_metadata: lease_metadata,
            _budget: self.budget,
            cancellation: self.cancellation,
        })
    }
}

#[cfg(test)]
fn normalize_blob_ids(
    value: &mut Value,
    blob_identity: &impl Fn(i64) -> Option<BlobIdentity>,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    // JSON decoding has a bounded depth; the normalization itself is iterative.
    let mut pending = vec![value];
    let mut visited = 0usize;
    while let Some(value) = pending.pop() {
        if visited.is_multiple_of(1024) {
            super::check_cancellation(cancellation, "Rust gap normalization cancelled")?;
        }
        visited += 1;
        match value {
            Value::Array(items) => pending.extend(items.iter_mut()),
            Value::Object(fields) => {
                for (name, value) in fields {
                    visited += 1;
                    if visited.is_multiple_of(1024) {
                        super::check_cancellation(
                            cancellation,
                            "Rust gap normalization cancelled",
                        )?;
                    }
                    if matches!(name.as_str(), "member_blob" | "blob")
                        && let Some(id) = value.as_i64()
                    {
                        *value = if let Some((oid, language, variant)) = blob_identity(id) {
                            let hex: String =
                                variant.iter().map(|byte| format!("{byte:02x}")).collect();
                            json!(["content", oid, language, hex])
                        } else {
                            json!(["unavailable_blob", id])
                        };
                    } else {
                        pending.push(value);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;
    use std::collections::HashMap;

    fn render_group_for_test(groups: &GroupedGaps) -> (String, Option<String>) {
        render_group(
            groups.groups.values().next().unwrap().rows.clone(),
            &groups.identities,
        )
    }

    #[test]
    fn shared_gap_charge_waits_for_last_covered_group() {
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let baseline = owner.occupied_bytes();
        let key = |name: &str| (name.to_owned(), None);
        let mut charges = GroupCharges::new(&owner);
        charges.ensure(&key("a"), 2048);
        charges.ensure(&key("z"), 1024);
        charges.ensure(&key("b"), 3000);
        charges.ensure(&key("c"), 2000);
        let (mut leases, metadata) = charges.finish();
        assert!(!leases.contains_key(&key("a")));
        let before = owner.occupied_bytes();
        drop(leases.remove(&key("b")));
        assert_eq!(owner.occupied_bytes(), before - 4096);
        drop(leases.remove(&key("c")));
        assert_eq!(owner.occupied_bytes(), before - 8192);
        drop(leases.remove(&key("z")));
        drop(metadata);
        assert_eq!(owner.occupied_bytes(), baseline);
    }

    #[test]
    fn streamed_group_matches_previous_rendering_bytes() {
        let owner = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
        let cancellation = crate::CancellationToken::default();
        let identities = |id| {
            if id == 6 {
                None
            } else {
                Some((format!("oid{}", id % 3), "rust".into(), vec![0, 255]))
            }
        };
        let mut groups = GapAggregator::new(&owner, &cancellation);
        let mut old = Vec::new();
        let mut details = Vec::new();
        for i in 0..500 {
            details.push((json!({
                "subject_level": "binding",
                "reason": if i % 2 == 0 { "OpenBoundary" } else { "CyclicExpansion" },
                "member_blob": i % 7,
                "inventory": { "nested": [i % 3, "quoted\"text", null, {"blob": i % 7}], "blob": ["literal", {"blob": i % 7}] },
                "import_paths": ["src/a.rs", "src/b.rs"],
            }), i % 5 == 0));
        }
        details.extend(details[..20].to_vec());
        for (detail, extra) in details {
            let mut normalized = detail.clone();
            normalize_blob_ids(&mut normalized, &identities, &cancellation).unwrap();
            old.push((
                serde_json::to_vec(&normalized).unwrap(),
                detail.clone(),
                extra,
            ));
            groups
                .push(
                    "open_export_inventory",
                    Some("crate::Thing"),
                    Some(&detail.to_string()),
                    extra,
                    &identities,
                )
                .unwrap();
        }
        old.sort_by(|a, b| a.0.cmp(&b.0));
        let mut published = Vec::new();
        let mut inventory = Vec::new();
        for (_, detail, extra) in old {
            inventory.push(detail.clone());
            if !extra {
                published.push(detail);
            }
        }
        let expected = (
            serde_json::to_string(&json!({"evidence": published})).unwrap(),
            Some(serde_json::to_string(&json!({"evidence": inventory})).unwrap()),
        );
        let grouped = groups.finish().unwrap();
        assert_eq!(render_group_for_test(&grouped), expected);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15764: gap evidence followed insertion order rather than blob content order"
    )]
    fn grouped_evidence_uses_blob_identity_and_preserves_inventory_occurrences() {
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let before = owner.occupied_bytes();
        let build = |first, second, reverse| {
            let identities = HashMap::from([
                (first, ("z".to_owned(), "rust".to_owned(), vec![1])),
                (second, ("a".to_owned(), "rust".to_owned(), vec![1])),
            ]);
            let mut groups = GapAggregator::new(&owner, &crate::CancellationToken::default());
            let mut inputs = [
                (first, "last", false),
                (second, "first", false),
                (second, "extra", true),
            ];
            if reverse {
                inputs.reverse();
            }
            for (id, reason, extra) in inputs {
                let detail =
                    json!({"subject_level":"binding", "nested":{"blob":id}, "reason":reason})
                        .to_string();
                groups
                    .push(
                        "open_export_inventory",
                        Some("crate::Item"),
                        Some(&detail),
                        extra,
                        &|id| identities.get(&id).cloned(),
                    )
                    .unwrap();
            }
            groups.finish().unwrap()
        };
        let first = build(10, 20, false);
        let second = build(700, 3, true);
        assert!(owner.occupied_bytes() > before);
        let reasons = |detail: &str| {
            let value: Value = serde_json::from_str(detail).unwrap();
            value["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["reason"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let (first_detail, first_inventory) = render_group_for_test(&first);
        let (second_detail, _) = render_group_for_test(&second);
        assert_eq!(reasons(&first_detail), ["first", "last"]);
        assert_eq!(reasons(&first_detail), reasons(&second_detail));
        assert_eq!(
            reasons(first_inventory.as_deref().unwrap()),
            ["extra", "first", "last"]
        );
        assert_eq!(first.levels.len(), 1);
        {
            let dir = tempfile::tempdir().unwrap();
            let budget = crate::analyzer::store::cache_budget::StoreCacheBudget::new(&owner);
            let spool =
                crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::create_in(
                    dir.path(),
                    &budget,
                    &crate::CancellationToken::default(),
                )
                .unwrap();
            first.spool(&spool, &mut Sha256::new()).unwrap();
            assert_eq!(spool.family_rows("gaps"), 1);
        }
        drop(second);
        assert_eq!(owner.occupied_bytes(), before);
    }
}
