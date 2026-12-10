//! The parity relation between two derivations of the same Rust crate unit
//! (#15039 S1).
//!
//! Two attempts are equal when their logical rows are equal as multisets, in
//! every compared relation, after allocation-dependent values are translated
//! to natural keys and JSON documents are normalized. The pattern is the one
//! of #15548: compare what the rows mean, not how ids were allocated.
//!
//! Translations, by registered kind (`id_registry`):
//! - a blob id becomes the blob's content identity (`blob_oid`, language and
//!   parse variant), so a re-published blob with a new row id still compares
//!   equal;
//! - a `Surrogate` (a gap rowid, a blocker row ordinal) becomes the natural
//!   key of the row it points at;
//! - a JSON column is parsed, its object keys sorted, and its registered blob
//!   leaves translated like a blob column;
//! - a dense blob-local id (declaration, site, occurrence, import ordinal,
//!   scope) is compared as it is. Two attempts over the same persisted facts
//!   allocate the same dense ids; a later slice that renumbers ids passes its
//!   remap in here.
//!
//! Not compared: frontier evidence (`foreign_reads`, `foreign_content`),
//! topology and summary identities. They depend on the attempt history, not
//! only on its inputs, and are validated by their own digests; the surface
//! digest of the staged export is compared.
use std::collections::{BTreeMap, HashMap};
use std::fmt;

use rusqlite::Connection;
use rusqlite::types::Value;

use super::id_registry::{IdKind, id_kind, json_column, map_integer_leaves};
use super::{IdSpace, Surrogate};
use crate::analyzer::store::Result;

/// A cell after translation. Real numbers compare by bit pattern.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cell {
    Null,
    Int(i64),
    Real(u64),
    Text(String),
    Blob(Vec<u8>),
}

impl From<Value> for Cell {
    fn from(value: Value) -> Self {
        match value {
            Value::Null => Cell::Null,
            Value::Integer(value) => Cell::Int(value),
            Value::Real(value) => Cell::Real(value.to_bits()),
            Value::Text(value) => Cell::Text(value),
            Value::Blob(value) => Cell::Blob(value),
        }
    }
}

impl fmt::Display for Cell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cell::Null => f.write_str("NULL"),
            Cell::Int(value) => write!(f, "{value}"),
            Cell::Real(bits) => write!(f, "{}", f64::from_bits(*bits)),
            Cell::Text(value) => write!(f, "{value:?}"),
            Cell::Blob(value) => {
                f.write_str("x'")?;
                for byte in value {
                    write!(f, "{byte:02x}")?;
                }
                f.write_str("'")
            }
        }
    }
}

pub type Row = Vec<Cell>;

/// One relation's rows in capture order. Equality ignores the order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogicalRelation {
    pub name: String,
    pub columns: Vec<String>,
    pub rows: Vec<Row>,
}

impl LogicalRelation {
    pub fn new(name: &str, columns: Vec<String>, rows: Vec<Row>) -> Self {
        Self {
            name: name.to_owned(),
            columns,
            rows,
        }
    }
}

/// The surplus rows of one relation: rows one side has more often than the
/// other, with the surplus multiplicity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelationDiff {
    pub relation: String,
    pub columns: Vec<String>,
    pub only_in_candidate: Vec<(Row, usize)>,
    pub only_in_fresh: Vec<(Row, usize)>,
}

impl fmt::Display for RelationDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "relation {} ({})",
            self.relation,
            self.columns.join(", ")
        )?;
        for (sign, rows) in [
            ("candidate only", &self.only_in_candidate),
            ("fresh only", &self.only_in_fresh),
        ] {
            for (row, count) in rows {
                let cells: Vec<String> = row.iter().map(Cell::to_string).collect();
                writeln!(f, "  {sign} x{count}: {}", cells.join(" | "))?;
            }
        }
        Ok(())
    }
}

/// The surplus rows of one relation, consuming both sides: no row is cloned
/// except as part of a difference, and the rows that agree are dropped.
pub fn diff_rows(
    relation: &str,
    columns: Vec<String>,
    candidate: Vec<Row>,
    fresh: Vec<Row>,
) -> Option<RelationDiff> {
    diff_rows_cancellable(
        relation,
        columns,
        candidate,
        fresh,
        &crate::CancellationToken::default(),
    )
    .expect("the local cancellation token is never cancelled")
}

/// Compare one materialized relation, stopping promptly if the request cancels.
pub(in crate::analyzer::store) fn diff_rows_cancellable(
    relation: &str,
    columns: Vec<String>,
    candidate: Vec<Row>,
    fresh: Vec<Row>,
    cancellation: &crate::CancellationToken,
) -> Result<Option<RelationDiff>> {
    let poll = |index: usize| -> Result<()> {
        if index.is_multiple_of(256) && cancellation.is_cancelled() {
            return Err(crate::analyzer::store::StoreError::cancelled(
                "Rust derivation verification diff cancelled",
            ));
        }
        Ok(())
    };
    let count = |rows: Vec<Row>| -> Result<BTreeMap<Row, usize>> {
        let mut counts = BTreeMap::new();
        for (index, row) in rows.into_iter().enumerate() {
            poll(index)?;
            *counts.entry(row).or_insert(0usize) += 1;
        }
        Ok(counts)
    };
    // Poll before empty inputs and once more before returning so cancellation
    // cannot turn a fully scanned empty relation into a published result.
    poll(0)?;
    let (left, mut right) = (count(candidate)?, count(fresh)?);
    let (mut only_in_candidate, mut only_in_fresh) = (Vec::new(), Vec::new());
    for (index, (row, n)) in left.into_iter().enumerate() {
        poll(index)?;
        match right.remove(&row) {
            Some(m) if m == n => {}
            Some(m) if n > m => only_in_candidate.push((row, n - m)),
            Some(m) => only_in_fresh.push((row, m - n)),
            None => only_in_candidate.push((row, n)),
        }
    }
    for (index, row) in right.into_iter().enumerate() {
        poll(index)?;
        only_in_fresh.push(row);
    }
    poll(0)?;
    Ok(
        (!only_in_candidate.is_empty() || !only_in_fresh.is_empty()).then(|| RelationDiff {
            relation: relation.to_owned(),
            columns,
            only_in_candidate,
            only_in_fresh,
        }),
    )
}

/// The relations whose rows differ, complete: every surplus row is listed.
/// A relation that exists on one side only differs by all of its rows.
pub fn diff(candidate: Vec<LogicalRelation>, fresh: Vec<LogicalRelation>) -> Vec<RelationDiff> {
    let by_name = |side: Vec<LogicalRelation>| -> BTreeMap<String, LogicalRelation> {
        side.into_iter()
            .map(|relation| (relation.name.clone(), relation))
            .collect()
    };
    let (mut candidate, mut fresh) = (by_name(candidate), by_name(fresh));
    let names: std::collections::BTreeSet<String> =
        candidate.keys().chain(fresh.keys()).cloned().collect();
    let mut diffs = Vec::new();
    for name in names {
        let (left, right) = (candidate.remove(&name), fresh.remove(&name));
        match (left, right) {
            (Some(left), Some(right)) if left.columns != right.columns => {
                let header =
                    |columns: &[String]| columns.iter().map(|c| Cell::Text(c.clone())).collect();
                diffs.push(RelationDiff {
                    relation: name,
                    only_in_candidate: vec![(header(&left.columns), 1)],
                    only_in_fresh: vec![(header(&right.columns), 1)],
                    columns: left.columns,
                });
            }
            (Some(left), Some(right)) => {
                diffs.extend(diff_rows(&name, left.columns, left.rows, right.rows));
            }
            (Some(only), None) => {
                diffs.extend(diff_rows(&name, only.columns, only.rows, Vec::new()));
            }
            (None, Some(only)) => {
                diffs.extend(diff_rows(&name, only.columns, Vec::new(), only.rows));
            }
            (None, None) => unreachable!("a name comes from one of the sides"),
        }
    }
    diffs
}

/// Blob id to content identity, read from `main.blobs` once per id.
pub struct BlobNames<'c> {
    conn: &'c Connection,
    names: HashMap<i64, String>,
}

impl<'c> BlobNames<'c> {
    pub fn new(conn: &'c Connection) -> Self {
        Self {
            conn,
            names: HashMap::new(),
        }
    }

    /// Drop cached names between streaming rows so verification does not retain
    /// every blob identity for the lifetime of an attempt.
    pub fn clear(&mut self) {
        self.names.clear();
    }

    /// The content identity of a blob id, or `None` for an id with no row.
    pub fn name(&mut self, id: i64) -> Result<Option<&str>> {
        if !self.names.contains_key(&id) {
            let name: Option<String> = self
                .conn
                .prepare_cached(
                    "SELECT lang || ':' || blob_oid || ':' || hex(parse_variant)
                     FROM main.blobs WHERE id = ?1",
                )?
                .query_row([id], |row| row.get(0))
                .map(Some)
                .or_else(|error| match error {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    error => Err(error),
                })?;
            let Some(name) = name else { return Ok(None) };
            self.names.insert(id, name);
        }
        Ok(self.names.get(&id).map(String::as_str))
    }
}

fn translate_int(kind: IdKind, value: i64, blobs: &mut BlobNames<'_>) -> Result<Cell> {
    let blob = match kind {
        IdKind::Space(IdSpace::Blob) => true,
        IdKind::SpaceOrSentinel(IdSpace::Blob, sentinels) => !sentinels.contains(&value),
        _ => false,
    };
    if blob && let Some(name) = blobs.name(value)? {
        return Ok(Cell::Text(format!("blob {name}")));
    }
    Ok(Cell::Int(value))
}

/// One cell of `relation.column`. A surrogate is kept as read: the relation
/// that carries one is rewritten by `resolve_references` after it is read.
pub fn translate_cell(
    relation: &str,
    column: &str,
    value: Value,
    blobs: &mut BlobNames<'_>,
) -> Result<Cell> {
    let kind = id_kind(relation, column);
    match (kind, value) {
        // A surrogate is read as it is and rewritten by `resolve_references`.
        (IdKind::Surrogate(_), value) => Ok(value.into()),
        (kind, Value::Integer(value)) => translate_int(kind, value, blobs),
        (_, Value::Text(text)) if json_column(relation, column).is_some() => {
            Ok(Cell::Text(normalize_json(relation, column, &text, blobs)?))
        }
        (_, value) => Ok(value.into()),
    }
}

/// A JSON document with sorted object keys and translated blob leaves, as
/// compact text. A text that is not JSON is kept as it is: the registry names
/// the JSON columns, and a producer that wrote invalid JSON there is itself a
/// difference worth comparing.
pub fn normalize_json(
    relation: &str,
    column: &str,
    text: &str,
    blobs: &mut BlobNames<'_>,
) -> Result<String> {
    let Ok(mut document) = serde_json::from_str::<serde_json::Value>(text) else {
        return Ok(text.to_owned());
    };
    let kinds = json_column(relation, column);
    let mut failure = None;
    map_integer_leaves(&mut document, &mut |key, id| match translate_int(
        kinds?.leaf(key)?,
        id,
        blobs,
    ) {
        Ok(Cell::Text(name)) => Some(serde_json::Value::String(name)),
        Ok(_) => None,
        Err(error) => {
            failure.get_or_insert(error);
            None
        }
    });
    if let Some(error) = failure {
        return Err(error);
    }
    Ok(canonical_json(&document))
}

/// Compact JSON with object keys sorted, independent of the map type the
/// build selects. Iterative: the depth of a document is data.
fn canonical_json(document: &serde_json::Value) -> String {
    enum Work<'a> {
        Text(&'static str),
        Key(&'a str),
        Value(&'a serde_json::Value),
    }
    let mut out = String::new();
    let mut stack = vec![Work::Value(document)];
    while let Some(work) = stack.pop() {
        match work {
            Work::Text(text) => out.push_str(text),
            Work::Key(key) => {
                out.push_str(&serde_json::Value::String(key.to_owned()).to_string());
                out.push(':');
            }
            Work::Value(serde_json::Value::Object(map)) => {
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                out.push('{');
                stack.push(Work::Text("}"));
                for (index, (key, value)) in entries.into_iter().enumerate().rev() {
                    stack.push(Work::Value(value));
                    stack.push(Work::Key(key));
                    if index > 0 {
                        stack.push(Work::Text(","));
                    }
                }
            }
            Work::Value(serde_json::Value::Array(items)) => {
                out.push('[');
                stack.push(Work::Text("]"));
                for (index, item) in items.iter().enumerate().rev() {
                    stack.push(Work::Value(item));
                    if index > 0 {
                        stack.push(Work::Text(","));
                    }
                }
            }
            Work::Value(other) => out.push_str(&other.to_string()),
        }
    }
    out
}

/// The natural keys of the rows that surrogates point at: a gap rowid is the
/// (kind, subject, module, normalized detail, equal ordinal) of its inventory decision, a blocker
/// row ordinal is the blocker row at that position of the capture. Built from
/// the two relations that hold them, before the relations that point at them
/// are read.
#[derive(Default)]
pub struct References {
    gaps: HashMap<Cell, Cell>,
    blockers: Vec<Cell>,
    retained: usize,
}

impl References {
    /// An inventory decision row, as read (its gap id still the raw rowid).
    pub fn note_decision(&mut self, columns: &[String], row: &[Cell]) {
        let at = |name: &str| {
            columns
                .iter()
                .position(|column| column == name)
                .unwrap_or_else(|| panic!("binding_inventory_decisions has no column {name}"))
        };
        let natural = [
            "gap_kind",
            "subject",
            "module_path",
            "detail",
            "equal_ordinal",
        ]
        .map(|name| row[at(name)].to_string())
        .join("|");
        let key = Cell::Text(format!("gap {natural}"));
        self.retained += std::mem::size_of::<Cell>() * 2 + natural.len();
        self.gaps.insert(row[at("gap_id")].clone(), key);
    }

    /// A blocker row, in capture order.
    pub fn note_blocker(&mut self, row: &[Cell]) {
        let natural = row
            .iter()
            .map(Cell::to_string)
            .collect::<Vec<_>>()
            .join("|");
        self.retained += std::mem::size_of::<Cell>() + natural.len();
        self.blockers.push(Cell::Text(format!("blocker {natural}")));
    }

    /// The bytes held, for charging to a budget.
    pub fn retained_bytes(&self) -> usize {
        self.retained
    }

    /// The cell with a surrogate replaced by its natural key.
    pub fn resolve(&self, relation: &str, column: &str, cell: Cell) -> Cell {
        match id_kind(relation, column) {
            IdKind::Surrogate(Surrogate::GapRowid) => self
                .gaps
                .get(&cell)
                .cloned()
                .unwrap_or_else(|| Cell::Text(format!("gap without a decision {cell}"))),
            IdKind::Surrogate(Surrogate::BlockerRank) => match &cell {
                Cell::Int(rank) => usize::try_from(*rank)
                    .ok()
                    .and_then(|rank| self.blockers.get(rank).cloned())
                    .unwrap_or_else(|| Cell::Text(format!("blocker out of range {rank}"))),
                _ => cell,
            },
            IdKind::Surrogate(other) => {
                unreachable!("{relation}.{column}: no resolution for {other:?}")
            }
            _ => cell,
        }
    }

    /// The references held by materialized relations.
    pub fn of(relations: &[LogicalRelation]) -> Self {
        let mut references = Self::default();
        for relation in relations {
            match relation.name.as_str() {
                "binding_inventory_decisions" => {
                    for row in &relation.rows {
                        references.note_decision(&relation.columns, row);
                    }
                }
                "binding_blockers" => {
                    for row in &relation.rows {
                        references.note_blocker(row);
                    }
                }
                _ => {}
            }
        }
        references
    }
}

/// Rewrite the surrogate columns of materialized relations into natural keys.
pub fn resolve_references(relations: &mut [LogicalRelation]) {
    let references = References::of(relations);
    for relation in relations.iter_mut() {
        for (at, name) in relation.columns.iter().enumerate() {
            if matches!(id_kind(&relation.name, name), IdKind::Surrogate(_)) {
                for row in &mut relation.rows {
                    let cell = std::mem::replace(&mut row[at], Cell::Null);
                    row[at] = references.resolve(&relation.name, name, cell);
                }
            }
        }
    }
}

/// An order-independent digest of a relation's rows: the number of rows and the
/// 256-bit wrapping sum of each row's SHA-256. Two relations with the same rows
/// in any order, with the same multiplicities, have the same digest; a
/// difference changes it except by a collision of SHA-256 sums.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MultisetDigest {
    pub rows: u64,
    sum: [u64; 4],
}

impl MultisetDigest {
    pub fn add(&mut self, row: &[Cell]) {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update((row.len() as u64).to_le_bytes());
        for cell in row {
            match cell {
                Cell::Null => hasher.update([0]),
                Cell::Int(value) => {
                    hasher.update([1]);
                    hasher.update(value.to_le_bytes());
                }
                Cell::Real(bits) => {
                    hasher.update([2]);
                    hasher.update(bits.to_le_bytes());
                }
                Cell::Text(text) => {
                    hasher.update([3]);
                    hasher.update((text.len() as u64).to_le_bytes());
                    hasher.update(text.as_bytes());
                }
                Cell::Blob(bytes) => {
                    hasher.update([4]);
                    hasher.update((bytes.len() as u64).to_le_bytes());
                    hasher.update(bytes);
                }
            }
        }
        let digest: [u8; 32] = hasher.finalize().into();
        let mut carry = false;
        for (limb, chunk) in self.sum.iter_mut().zip(digest.as_chunks::<8>().0.iter()) {
            let (sum, first) = limb.overflowing_add(u64::from_le_bytes(*chunk));
            let (sum, second) = sum.overflowing_add(u64::from(carry));
            *limb = sum;
            carry = first || second;
        }
        self.rows += 1;
    }
}
