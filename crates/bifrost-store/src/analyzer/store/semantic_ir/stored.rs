//! The stored shape of one blob's lowered semantic IR (#15587 M3b).
//!
//! The encoder produces one vector of positional cells per logical table (see
//! `encode.rs` and the `tables!` list in `mod.rs`). The store keeps those rows
//! as positional JSONB instead of as one SQL table per logical table:
//!
//! * `Identity` tables (texts, declaration segments, locators) are blob-wide
//!   arenas, one JSONB array of rows each, on the publication row.
//! * `Header` is the procedure table itself. Its columns stay relational on
//!   the procedure row, so a single-procedure read can see every procedure
//!   header without decoding any body.
//! * `Body`, `PartialFlows` and `Coverage` tables are grouped per procedure.
//!   Each place is one JSONB array on the procedure row with one entry per
//!   table of that place, in `Table::ALL` order; an entry is an array of rows
//!   and a row is the positional array of its cells without the leading
//!   `procedure` cell. The sealed digest hashes the stored bytes, and the
//!   writer sorts every table's rows by its primary key first, so equal
//!   inputs store equal bytes.
//!
//! JSON columns of the logical rows (id arrays, selector tokens) are embedded
//! as JSON values, and the one blob cell (a 32-byte digest) is lowercase hex.
//! A body with certificates has one additional final array of nonempty rows:
//! `[0, call, slot, allocation, builtin]` for append,
//! `[1, call, slot, len, allocation, builtin]` for pop, and
//! `[2, location, index, allocation]` for indexed writes. Call records precede
//! write records; each group is ordered by strictly increasing occurrence ID.
//! An ordinary body has no extension, retaining the baseline JSONB shape.
//!
//! Nothing here is read by SQL: every column is decoded by Rust, and a row
//! that does not decode is corruption reported as a typed error.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::LazyLock;

use brokk_bifrost_core::cancellation::{
    CancellationToken, is_cancelled_at_checkpoint, optional_is_cancelled,
};
use rusqlite::types::Value;
use serde_json::Value as Json;

use super::encode::EncodedRows;
use super::{StoreError, Table};
use crate::analyzer::store::Result;
use crate::hash::{HashMap, HashSet};

/// Where a logical table's rows are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// A blob-wide JSONB arena on the publication row.
    Identity,
    /// The relational columns of the procedure row.
    Header,
    /// `body` of the procedure row.
    Body,
    /// `partial_flows` of the procedure row.
    PartialFlows,
    /// `coverage` of the procedure row.
    Coverage,
}

impl Place {
    /// The places stored as one JSONB array per procedure, in column order.
    pub(super) const PER_PROCEDURE: [Place; 3] =
        [Place::Body, Place::PartialFlows, Place::Coverage];

    fn slot(self) -> usize {
        Self::PER_PROCEDURE
            .iter()
            .position(|place| *place == self)
            .expect("a per-procedure place")
    }
}

impl Table {
    pub(super) const fn place(self) -> Place {
        match self {
            Table::Texts | Table::DeclarationSegments | Table::Locators => Place::Identity,
            Table::Procedures => Place::Header,
            Table::PartialPorts | Table::PartialFlows | Table::PartialFlowHeads => {
                Place::PartialFlows
            }
            Table::FootprintCoverage
            | Table::FootprintCoverageClasses
            | Table::FootprintCallTargetObligations
            | Table::CallControlCoverage
            | Table::CallControlClasses
            | Table::CallControlObligations => Place::Coverage,
            _ => Place::Body,
        }
    }

    /// Tables of a per-procedure place, in stored order.
    pub(super) fn of_place(place: Place) -> Vec<Table> {
        Table::ALL
            .iter()
            .copied()
            .filter(|table| table.place() == place)
            .collect()
    }

    /// Cells a stored row of this table has: the logical columns, without the
    /// leading `procedure` of a per-procedure table, plus the columns the
    /// writer joins in (see [`JOINED_OBLIGATION_COLUMNS`]).
    pub(super) fn stored_width(self) -> usize {
        let columns = self.spec().columns.len();
        match self.place() {
            Place::Identity | Place::Header => columns,
            _ => {
                let joined = match self {
                    Table::FootprintCallTargetObligations => JOINED_OBLIGATION_COLUMNS,
                    Table::CallControlObligations => JOINED_OBLIGATION_COLUMNS + 1,
                    _ => 0,
                };
                columns - 1 + joined
            }
        }
    }
}

/// An obligation row stores, after its own columns, the facts the reader
/// used to join in from the gap and call-site tables: the gap's impact bits,
/// subject tag and first subject operand. A call-control obligation also
/// stores whether its call site exists (1) or not (0). The readers admit a
/// callee's coverage from the coverage place alone, never decoding a body.
pub(super) const JOINED_OBLIGATION_COLUMNS: usize = 3;

/// One procedure as stored: the header cells (the logical `Procedures` row,
/// `procedure` first) and the JSONB texts of its places.
#[derive(Debug, PartialEq)]
pub(super) struct StoredProcedure {
    pub(super) header: Vec<Value>,
    pub(super) body: String,
    pub(super) partial_flows: Option<String>,
    pub(super) coverage: Option<String>,
    pub(super) go_predeclared_builtins: Option<String>,
}

/// One side (ordinary or candidate-macro) of a blob's stored IR.
#[derive(Debug, PartialEq)]
pub(super) struct StoredIr {
    pub(super) texts: String,
    pub(super) declaration_segments: String,
    pub(super) locators: String,
    pub(super) procedures: Vec<StoredProcedure>,
}

/// Count JSON values without materializing the encoded document again.
/// `json_tree` counts object values, not their property-name tokens.
pub(super) fn json_node_count(text: &str) -> std::result::Result<usize, serde_json::Error> {
    use serde::Deserializer;
    use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};

    struct Count<'a>(&'a mut usize);
    impl<'de> DeserializeSeed<'de> for Count<'_> {
        type Value = ();
        fn deserialize<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> std::result::Result<(), D::Error> {
            *self.0 = self
                .0
                .checked_add(1)
                .ok_or_else(|| serde::de::Error::custom("JSON node count overflow"))?;
            deserializer.deserialize_any(self)
        }
    }
    impl<'de> Visitor<'de> for Count<'_> {
        type Value = ();
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("one JSON value")
        }
        fn visit_bool<E: serde::de::Error>(self, _: bool) -> std::result::Result<(), E> {
            Ok(())
        }
        fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<(), E> {
            Ok(())
        }
        fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<(), E> {
            Ok(())
        }
        fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<(), E> {
            Ok(())
        }
        fn visit_str<E: serde::de::Error>(self, _: &str) -> std::result::Result<(), E> {
            Ok(())
        }
        fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<(), E> {
            Ok(())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<(), A::Error> {
            while seq.next_element_seed(Count(&mut *self.0))?.is_some() {}
            Ok(())
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<(), A::Error> {
            while map.next_key::<IgnoredAny>()?.is_some() {
                map.next_value_seed(Count(&mut *self.0))?;
            }
            Ok(())
        }
    }
    let mut count = 0;
    let mut deserializer = serde_json::Deserializer::from_str(text);
    Count(&mut count).deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(count)
}

pub(super) fn identity_rows(
    rows: &EncodedRows,
    table: Table,
) -> std::slice::ChunksExact<'_, Value> {
    rows.cells(table).chunks_exact(table.spec().columns.len())
}

impl Default for StoredIr {
    /// No procedures and empty arenas: what a head without rows stores.
    fn default() -> Self {
        Self {
            texts: "[]".to_owned(),
            declaration_segments: "[]".to_owned(),
            locators: "[]".to_owned(),
            procedures: Vec::new(),
        }
    }
}

impl StoredIr {
    pub(super) fn row_count(&self) -> usize {
        self.procedures.len()
    }

    /// The bytes of the JSONB texts and the header integers.
    pub(super) fn payload_bytes(&self) -> usize {
        self.texts.len()
            + self.declaration_segments.len()
            + self.locators.len()
            + self
                .procedures
                .iter()
                .map(|procedure| {
                    4 * procedure.header.len()
                        + procedure.body.len()
                        + procedure.partial_flows.as_ref().map_or(0, String::len)
                        + procedure.coverage.as_ref().map_or(0, String::len)
                        + procedure
                            .go_predeclared_builtins
                            .as_ref()
                            .map_or(0, String::len)
                })
                .sum::<usize>()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.procedures.is_empty()
    }
}

fn integer(cell: &Value) -> i64 {
    match cell {
        Value::Integer(value) => *value,
        other => unreachable!("a key cell is an integer, not {other:?}"),
    }
}

// Embedded object keys historically passed through serde_json's sorted map.
// Keep that canonical order without building Value trees. Ordinary id arrays
// use the encoder's compact text directly.
struct Canonical(String);
impl<'de> serde::Deserialize<'de> for Canonical {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Canonical;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Canonical, E> {
                Ok(Canonical("null".into()))
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> std::result::Result<Canonical, E> {
                Ok(Canonical(v.to_string()))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Canonical, E> {
                Ok(Canonical(v.to_string()))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Canonical, E> {
                Ok(Canonical(v.to_string()))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Canonical, E> {
                Ok(Canonical(serde_json::to_string(&v).expect("a JSON number")))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Canonical, E> {
                Ok(Canonical(serde_json::to_string(v).expect("a string")))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Canonical, A::Error> {
                let mut out = String::from("[");
                let mut first = true;
                while let Some(Canonical(value)) = seq.next_element()? {
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    out.push_str(&value);
                }
                out.push(']');
                Ok(Canonical(out))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Canonical, A::Error> {
                let mut fields = BTreeMap::<String, Canonical>::new();
                while let Some((key, value)) = map.next_entry()? {
                    fields.insert(key, value);
                }
                let mut out = String::from("{");
                for (index, (key, Canonical(value))) in fields.into_iter().enumerate() {
                    if index != 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(&key).expect("a key"));
                    out.push(':');
                    out.push_str(&value);
                }
                out.push('}');
                Ok(Canonical(out))
            }
        }
        d.deserialize_any(Visitor)
    }
}

fn write_cell(out: &mut String, table: Table, column: usize, cell: &Value) {
    match cell {
        Value::Null => out.push_str("null"),
        Value::Integer(value) => write!(out, "{value}").expect("String formatting cannot fail"),
        Value::Real(value) => unreachable!("semantic IR rows hold no reals, found {value}"),
        Value::Text(text) => {
            let spec = table.spec();
            if spec.jsonb.contains(&spec.columns[column]) {
                // encode.rs produces compact canonical JSON for these columns.
                if text.contains('{') {
                    use serde::Deserialize as _;
                    let mut d = serde_json::Deserializer::from_str(text);
                    let canonical =
                        Canonical::deserialize(&mut d).expect("the encoder writes valid JSON");
                    d.end().expect("one JSON value");
                    out.push_str(&canonical.0);
                } else {
                    out.push_str(text);
                }
            } else if !text
                .bytes()
                .any(|byte| byte < 0x20 || byte == b'"' || byte == b'\\')
            {
                out.push('"');
                out.push_str(text);
                out.push('"');
            } else {
                // The serializer uses the same escaping as Value::String's display.
                out.push_str(&serde_json::to_string(text).expect("a string serializes"));
            }
        }
        Value::Blob(bytes) => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.push('"');
            for &byte in bytes {
                out.push(HEX[usize::from(byte >> 4)] as char);
                out.push(HEX[usize::from(byte & 15)] as char);
            }
            out.push('"');
        }
    }
}

/// The columns, as indexes into the logical row, that order a table's rows.
fn compute_key_columns(table: Table) -> Vec<usize> {
    let spec = table.spec();
    spec.order_by
        .split(", ")
        .map(|column| {
            spec.columns
                .iter()
                .position(|candidate| *candidate == column)
                .expect("an ordering column is a column")
        })
        .collect()
}

/// A table's logical rows ordered by primary key.
fn ordered_rows_cancellable<'a>(
    rows: &'a EncodedRows,
    table: Table,
    cancellation: Option<&CancellationToken>,
) -> Option<Vec<&'a [Value]>> {
    let width = table.spec().columns.len();
    static KEYS: LazyLock<Vec<Vec<usize>>> = LazyLock::new(|| {
        Table::ALL
            .iter()
            .copied()
            .map(compute_key_columns)
            .collect()
    });
    let key = &KEYS[Table::ALL
        .iter()
        .position(|candidate| *candidate == table)
        .unwrap()];
    let mut ordered = Vec::with_capacity(rows.cells(table).len() / width);
    for (index, row) in rows.cells(table).chunks_exact(width).enumerate() {
        if is_cancelled_at_checkpoint(cancellation, index) {
            return None;
        }
        ordered.push(row);
    }
    let compare = |left: &&[Value], right: &&[Value]| {
        key.iter()
            .map(|&column| integer(&left[column]).cmp(&integer(&right[column])))
            .find(|ordering| ordering.is_ne())
            .unwrap_or(std::cmp::Ordering::Equal)
    };
    let mut sorted = true;
    for (index, pair) in ordered.windows(2).enumerate() {
        if is_cancelled_at_checkpoint(cancellation, index) {
            return None;
        }
        if compare(&pair[0], &pair[1]).is_gt() {
            sorted = false;
            break;
        }
    }
    if !sorted {
        ordered.sort_by(compare);
    }
    if optional_is_cancelled(cancellation) {
        return None;
    }
    Some(ordered)
}

/// One logical row as a positional JSON array. `skip` leading cells are not
/// stored.
fn write_row(out: &mut String, table: Table, row: &[Value], skip: usize, joins: Option<&Joins>) {
    out.push('[');
    for (column, cell) in row.iter().enumerate().skip(skip) {
        if column != skip {
            out.push(',');
        }
        write_cell(out, table, column, cell);
    }
    if let Some(joins) = joins {
        let (procedure, call_site, gap) = (integer(&row[0]), integer(&row[1]), integer(&row[2]));
        let cells = joins
            .gaps
            .get(&(procedure, gap))
            .expect("an obligation names a gap of its procedure");
        for cell in cells {
            out.push(',');
            write_cell(out, Table::Gaps, 0, cell);
        }
        if table == Table::CallControlObligations {
            out.push(',');
            out.push(if joins.calls.contains(&(procedure, call_site)) {
                '1'
            } else {
                '0'
            });
        }
    }
    out.push(']');
}

/// What the writer joins onto an obligation row, from the same procedure's
/// gap and call-site rows.
#[derive(Default)]
struct Joins {
    /// (procedure, gap) to (impacts, subject, subject_a).
    gaps: HashMap<(i64, i64), [Value; 3]>,
    /// (procedure, call site) of every call site.
    calls: HashSet<(i64, i64)>,
}

impl Joins {
    fn new_cancellable(
        rows: &EncodedRows,
        cancellation: Option<&CancellationToken>,
    ) -> Option<Self> {
        let gap_spec = Table::Gaps.spec();
        let column = |name: &str| {
            gap_spec
                .columns
                .iter()
                .position(|candidate| *candidate == name)
                .expect("the gap table has the column")
        };
        let (impacts, subject, subject_a) =
            (column("impacts"), column("subject"), column("subject_a"));
        let gap_rows = rows.cells(Table::Gaps).chunks_exact(gap_spec.columns.len());
        let gap_column = column("gap");
        let mut gaps = HashMap::with_capacity_and_hasher(gap_rows.len(), Default::default());
        for (index, row) in gap_rows.enumerate() {
            if is_cancelled_at_checkpoint(cancellation, index) {
                return None;
            }
            gaps.insert(
                (integer(&row[0]), integer(&row[gap_column])),
                [
                    row[impacts].clone(),
                    row[subject].clone(),
                    row[subject_a].clone(),
                ],
            );
        }
        let call_width = Table::CallSites.spec().columns.len();
        let call_rows = rows.cells(Table::CallSites).chunks_exact(call_width);
        let mut calls = HashSet::with_capacity_and_hasher(call_rows.len(), Default::default());
        for (index, row) in call_rows.enumerate() {
            if is_cancelled_at_checkpoint(cancellation, index) {
                return None;
            }
            calls.insert((integer(&row[0]), integer(&row[1])));
        }
        if optional_is_cancelled(cancellation) {
            return None;
        }
        Some(Self { gaps, calls })
    }
}

/// The JSON text of every procedure's rows of one place. Group by header
/// position, so sparse candidate IDs do not require a sparse allocation.
fn place_json(rows: &EncodedRows, place: Place, joins: &Joins) -> BTreeMap<u32, String> {
    place_json_cancellable(rows, place, joins, None).expect("uncancelled place serialization")
}

fn place_json_cancellable(
    rows: &EncodedRows,
    place: Place,
    joins: &Joins,
    cancellation: Option<&CancellationToken>,
) -> Option<BTreeMap<u32, String>> {
    let tables = Table::of_place(place);
    let headers = ordered_rows_cancellable(rows, Table::Procedures, cancellation)?;
    let mut ids = Vec::with_capacity(headers.len());
    for (index, row) in headers.iter().enumerate() {
        if is_cancelled_at_checkpoint(cancellation, index) {
            return None;
        }
        ids.push(integer(&row[0]));
    }
    let mut grouped = Vec::with_capacity(ids.len());
    for index in 0..ids.len() {
        if is_cancelled_at_checkpoint(cancellation, index) {
            return None;
        }
        grouped.push(vec![Vec::new(); tables.len()]);
    }
    for (slot, &table) in tables.iter().enumerate() {
        if optional_is_cancelled(cancellation) {
            return None;
        }
        for (row_index, row) in ordered_rows_cancellable(rows, table, cancellation)?
            .into_iter()
            .enumerate()
        {
            if is_cancelled_at_checkpoint(cancellation, row_index) {
                return None;
            }
            let id = integer(&row[0]);
            let index = usize::try_from(id)
                .ok()
                .filter(|&index| ids.get(index) == Some(&id))
                .unwrap_or_else(|| {
                    ids.binary_search(&id)
                        .expect("a row names an existing procedure")
                });
            grouped[index][slot].push(row);
        }
    }
    let mut result = BTreeMap::new();
    for (procedure_index, (slots, id)) in grouped.into_iter().zip(ids).enumerate() {
        if is_cancelled_at_checkpoint(cancellation, procedure_index) {
            return None;
        }
        if slots.iter().all(Vec::is_empty) {
            continue;
        }
        let mut out = String::new();
        out.push('[');
        for (slot, (rows, &table)) in slots.iter().zip(&tables).enumerate() {
            if optional_is_cancelled(cancellation) {
                return None;
            }
            if slot != 0 {
                out.push(',');
            }
            out.push('[');
            for (index, row) in rows.iter().enumerate() {
                if is_cancelled_at_checkpoint(cancellation, index) {
                    return None;
                }
                if index != 0 {
                    out.push(',');
                }
                let joined = matches!(
                    table,
                    Table::FootprintCallTargetObligations | Table::CallControlObligations
                )
                .then_some(joins);
                write_row(&mut out, table, row, 1, joined);
            }
            out.push(']');
        }
        out.push(']');
        result.insert(u32::try_from(id).expect("a procedure id fits u32"), out);
    }
    if optional_is_cancelled(cancellation) {
        return None;
    }
    Some(result)
}

fn empty_place_json(place: Place) -> String {
    let mut out = String::from("[");
    for (index, _) in Table::of_place(place).iter().enumerate() {
        if index != 0 {
            out.push(',');
        }
        out.push_str("[]");
    }
    out.push(']');
    out
}

fn identity_json_cancellable(
    rows: &EncodedRows,
    table: Table,
    cancellation: Option<&CancellationToken>,
) -> Option<String> {
    let mut out = String::from("[");
    for (index, row) in ordered_rows_cancellable(rows, table, cancellation)?
        .into_iter()
        .enumerate()
    {
        if is_cancelled_at_checkpoint(cancellation, index) {
            return None;
        }
        if index != 0 {
            out.push(',');
        }
        write_row(&mut out, table, row, 0, None);
    }
    out.push(']');
    if optional_is_cancelled(cancellation) {
        return None;
    }
    Some(out)
}

/// Base places compacted while their joined gap and call rows are available.
pub(super) struct CompactedBase {
    bodies: BTreeMap<u32, String>,
    coverage: BTreeMap<u32, String>,
}

/// Serialize the base places once, then release their expanded cell vectors.
pub(super) fn compact_base(
    rows: &mut EncodedRows,
    cancellation: &CancellationToken,
) -> Option<CompactedBase> {
    let cancellation = Some(cancellation);
    let joins = Joins::new_cancellable(rows, cancellation)?;
    let bodies = place_json_cancellable(rows, Place::Body, &joins, cancellation)?;
    let coverage = place_json_cancellable(rows, Place::Coverage, &joins, cancellation)?;
    if optional_is_cancelled(cancellation) {
        return None;
    }
    drop(joins);
    for &table in Table::ALL {
        if matches!(table.place(), Place::Body | Place::Coverage) {
            rows.release(table);
        }
    }
    Some(CompactedBase { bodies, coverage })
}

/// Group a blob's logical rows into the stored shape. `places` names the
/// per-procedure places the side keeps: the ordinary side keeps all of them;
/// a candidate-macro alternate keeps its body only, because its partial flows
/// are solved by the query that selects it and its coverage is never read.
pub(super) fn store(rows: &EncodedRows, places: &[Place]) -> StoredIr {
    store_cancellable(rows, places, None).expect("uncancelled storage")
}

pub(super) fn store_cancellable(
    rows: &EncodedRows,
    places: &[Place],
    cancellation: Option<&CancellationToken>,
) -> Option<StoredIr> {
    let joins = if places.contains(&Place::Coverage) {
        Joins::new_cancellable(rows, cancellation)?
    } else {
        Joins::default()
    };
    let mut by_place: [BTreeMap<u32, String>; 3] = Default::default();
    for &place in places {
        if optional_is_cancelled(cancellation) {
            return None;
        }
        by_place[place.slot()] = place_json_cancellable(rows, place, &joins, cancellation)?;
    }
    assemble_cancellable(rows, by_place, cancellation)
}

/// Complete staged base places with the newly emitted partial-flow rows.
pub(super) fn store_compacted(rows: &EncodedRows, base: CompactedBase) -> StoredIr {
    assert!(
        Table::ALL.iter().all(|table| {
            !matches!(table.place(), Place::Body | Place::Coverage) || rows.cells(*table).is_empty()
        }),
        "base rows must already be compacted"
    );
    // Partial-flow rows do not have joined obligation columns.
    let flows = place_json(rows, Place::PartialFlows, &Joins::default());
    assemble(rows, [base.bodies, flows, base.coverage])
}

fn assemble(rows: &EncodedRows, by_place: [BTreeMap<u32, String>; 3]) -> StoredIr {
    assemble_cancellable(rows, by_place, None).expect("uncancelled storage assembly")
}

fn assemble_cancellable(
    rows: &EncodedRows,
    by_place: [BTreeMap<u32, String>; 3],
    cancellation: Option<&CancellationToken>,
) -> Option<StoredIr> {
    let [mut bodies, mut partial_flows, mut coverage] = by_place;
    let mut procedures = Vec::new();
    for (index, header) in ordered_rows_cancellable(rows, Table::Procedures, cancellation)?
        .into_iter()
        .enumerate()
    {
        if is_cancelled_at_checkpoint(cancellation, index) {
            return None;
        }
        let procedure = u32::try_from(integer(&header[0])).expect("a procedure id fits u32");
        let mut body = bodies
            .remove(&procedure)
            .unwrap_or_else(|| empty_place_json(Place::Body));
        if let Some(certificates) = rows.certificates.get(&procedure) {
            assert!(validate_certificates(certificates).is_ok());
            assert_eq!(body.pop(), Some(']'));
            body.push(',');
            body.push_str(
                &serde_json::to_string(certificates).expect("certificate rows serialize"),
            );
            body.push(']');
        }
        procedures.push(StoredProcedure {
            header: header.to_vec(),
            body,
            partial_flows: partial_flows.remove(&procedure),
            coverage: coverage.remove(&procedure),
            go_predeclared_builtins: rows.go_builtins.get(&procedure).cloned(),
        });
    }
    assert!(
        bodies.is_empty() && partial_flows.is_empty() && coverage.is_empty(),
        "rows name procedures without a header: {:?} {:?} {:?}",
        bodies.keys().collect::<Vec<_>>(),
        partial_flows.keys().collect::<Vec<_>>(),
        coverage.keys().collect::<Vec<_>>()
    );
    Some(StoredIr {
        texts: identity_json_cancellable(rows, Table::Texts, cancellation)?,
        declaration_segments: identity_json_cancellable(
            rows,
            Table::DeclarationSegments,
            cancellation,
        )?,
        locators: identity_json_cancellable(rows, Table::Locators, cancellation)?,
        procedures,
    })
}

/// Validate the canonical sparse representation before references are resolved.
fn validate_certificates(rows: &[Vec<u32>]) -> std::result::Result<(), &'static str> {
    if rows.is_empty() {
        return Err("empty certificate extension");
    }
    let mut previous: Option<(u8, u32)> = None;
    for row in rows {
        let key = match row.as_slice() {
            [0, call, _, _, _] | [1, call, _, _, _, _] => (0, *call),
            [2, location, _, _] => (1, *location),
            _ => return Err("invalid certificate tag or row width"),
        };
        if previous.is_some_and(|old| old >= key) {
            return Err("certificate rows must be uniquely ordered by occurrence");
        }
        previous = Some(key);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// A primitive cell never allocates a JSON value tree. Only embedded arrays
/// and objects (logical JSON columns) retain their nested representation.
#[derive(Debug, Clone)]
pub(super) enum Cell {
    Null,
    #[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
    Bool(bool),
    Int(i64),
    Uint(u64),
    #[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
    Float(f64),
    Str(String),
    Nested(Json),
}

impl Cell {
    pub(super) fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Uint(n) => i64::try_from(*n).ok(),
            _ => None,
        }
    }
    pub(super) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(n) => Some(*n),
            Self::Int(n) => u64::try_from(*n).ok(),
            _ => None,
        }
    }
    pub(super) fn as_array(&self) -> Option<&Vec<Json>> {
        match self {
            Self::Nested(json) => json.as_array(),
            _ => None,
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn to_json(&self) -> Json {
        match self {
            Self::Null => Json::Null,
            Self::Bool(v) => Json::from(*v),
            Self::Int(v) => Json::from(*v),
            Self::Uint(v) => Json::from(*v),
            Self::Float(v) => Json::from(*v),
            Self::Str(v) => Json::from(v.clone()),
            Self::Nested(v) => v.clone(),
        }
    }
}

impl<'de> serde::Deserialize<'de> for Cell {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Cell;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON cell")
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Cell, E> {
                Ok(Cell::Null)
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> std::result::Result<Cell, E> {
                Ok(Cell::Bool(v))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Cell, E> {
                Ok(Cell::Int(v))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Cell, E> {
                Ok(Cell::Uint(v))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Cell, E> {
                Ok(Cell::Float(v))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Cell, E> {
                Ok(Cell::Str(v.to_owned()))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> std::result::Result<Cell, E> {
                Ok(Cell::Str(v))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                seq: A,
            ) -> std::result::Result<Cell, A::Error> {
                serde::Deserialize::deserialize(serde::de::value::SeqAccessDeserializer::new(seq))
                    .map(Cell::Nested)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> std::result::Result<Cell, A::Error> {
                serde::Deserialize::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(Cell::Nested)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// One stored row: the cells after the leading `procedure` of a
/// per-procedure table, or all cells of an identity or header table.
#[derive(Debug, Clone, Copy)]
pub(super) struct RowRef<'a> {
    /// The procedure the row belongs to, for a per-procedure table. It is the
    /// logical first column, which the stored cells omit.
    pub(super) procedure: Option<&'a Cell>,
    pub(super) cells: &'a [Cell],
}

impl<'a> RowRef<'a> {
    /// The cell of a logical column; `None` past the end of the row.
    pub(super) fn cell(&self, column: usize) -> Option<&'a Cell> {
        match self.procedure {
            Some(procedure) if column == 0 => Some(procedure),
            Some(_) => self.cells.get(column - 1),
            None => self.cells.get(column),
        }
    }
}

/// One procedure's stored places, parsed.
#[derive(Debug)]
pub(super) struct ProcedureImage {
    pub(super) procedure: u32,
    pub(super) go_predeclared_builtins: Option<String>,
    procedure_cell: Cell,
    /// The header row as stored: `procedure` first. Empty when the reader did
    /// not load headers.
    pub(super) header: Option<[Cell; 16]>,
    places: [Option<Vec<Vec<Cell>>>; 3],
    /// Parsed only when the optional body extension is present.
    pub(super) certificates: Vec<Vec<u32>>,
}

/// A blob's stored procedures, parsed for decoding. The blob-wide arenas are
/// never slabbed: [`stream_rows`] hands their rows to the decoder one by one.
#[derive(Debug, Default)]
pub(super) struct BlobImage {
    pub(super) procedures: Vec<ProcedureImage>,
}

/// Stream rows into a flat slab, validating each row's exact width before
/// accepting it. No per-row vector or primitive JSON value is constructed.
struct RowsSeed<'a> {
    table: Table,
    cells: &'a mut Vec<Cell>,
}
impl<'de> serde::de::DeserializeSeed<'de> for RowsSeed<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> std::result::Result<(), D::Error> {
        struct RowsVisitor<'a>(RowsSeed<'a>);
        impl<'de> serde::de::Visitor<'de> for RowsVisitor<'_> {
            type Value = ();
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an array of rows")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<(), A::Error> {
                while seq
                    .next_element_seed(RowSeed {
                        table: self.0.table,
                        cells: self.0.cells,
                    })?
                    .is_some()
                {}
                Ok(())
            }
        }
        d.deserialize_seq(RowsVisitor(self))
    }
}
struct RowSeed<'a> {
    table: Table,
    cells: &'a mut Vec<Cell>,
}
impl<'de> serde::de::DeserializeSeed<'de> for RowSeed<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> std::result::Result<(), D::Error> {
        struct RowVisitor<'a>(RowSeed<'a>);
        impl<'de> serde::de::Visitor<'de> for RowVisitor<'_> {
            type Value = ();
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(
                    f,
                    "{} cells of {}",
                    self.0.table.stored_width(),
                    self.0.table.spec().name
                )
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<(), A::Error> {
                let start = self.0.cells.len();
                while let Some(cell) = seq.next_element::<Cell>()? {
                    self.0.cells.push(cell);
                }
                let count = self.0.cells.len() - start;
                if count != self.0.table.stored_width() {
                    return Err(serde::de::Error::custom(format!(
                        "row has {count} cells, expected {} of {}",
                        self.0.table.stored_width(),
                        self.0.table.spec().name
                    )));
                }
                Ok(())
            }
        }
        d.deserialize_seq(RowVisitor(self))
    }
}
/// A blob-wide arena as stored: the texts of `json(column)` of the
/// publication row.
pub(super) struct IdentityJson {
    pub(super) texts: String,
    pub(super) segments: String,
    pub(super) locators: String,
}

impl IdentityJson {
    /// A blob without a publication row has empty arenas.
    pub(super) fn empty() -> Self {
        Self {
            texts: "[]".to_owned(),
            segments: "[]".to_owned(),
            locators: "[]".to_owned(),
        }
    }
}

/// Stream the rows of `text` through one reused row buffer, validating each
/// row's exact width before `each` sees it. No slab of all rows and no
/// per-row vector is built; `each` may take a cell out of the buffer.
pub(super) fn stream_rows(
    text: &str,
    what: &str,
    table: Table,
    mut each: impl FnMut(&mut [Cell]) -> Result<()>,
) -> Result<()> {
    use serde::de::DeserializeSeed as _;
    struct RowsStream<'a, F> {
        table: Table,
        row: &'a mut Vec<Cell>,
        each: &'a mut F,
        failure: &'a mut Option<StoreError>,
    }
    impl<'de, F: FnMut(&mut [Cell]) -> Result<()>> serde::de::DeserializeSeed<'de>
        for RowsStream<'_, F>
    {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(
            self,
            d: D,
        ) -> std::result::Result<(), D::Error> {
            d.deserialize_seq(self)
        }
    }
    impl<'de, F: FnMut(&mut [Cell]) -> Result<()>> serde::de::Visitor<'de> for RowsStream<'_, F> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an array of rows")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<(), A::Error> {
            let Self {
                table,
                row,
                each,
                failure,
            } = self;
            while seq
                .next_element_seed(OneRow {
                    table,
                    row,
                    each,
                    failure,
                })?
                .is_some()
            {}
            Ok(())
        }
    }
    struct OneRow<'a, F> {
        table: Table,
        row: &'a mut Vec<Cell>,
        each: &'a mut F,
        failure: &'a mut Option<StoreError>,
    }
    impl<'de, F: FnMut(&mut [Cell]) -> Result<()>> serde::de::DeserializeSeed<'de> for OneRow<'_, F> {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(
            self,
            d: D,
        ) -> std::result::Result<(), D::Error> {
            d.deserialize_seq(self)
        }
    }
    impl<'de, F: FnMut(&mut [Cell]) -> Result<()>> serde::de::Visitor<'de> for OneRow<'_, F> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "{} cells of {}",
                self.table.stored_width(),
                self.table.spec().name
            )
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<(), A::Error> {
            self.row.clear();
            while let Some(cell) = seq.next_element::<Cell>()? {
                self.row.push(cell);
            }
            if self.row.len() != self.table.stored_width() {
                return Err(serde::de::Error::custom(format!(
                    "row has {} cells, expected {} of {}",
                    self.row.len(),
                    self.table.stored_width(),
                    self.table.spec().name
                )));
            }
            if let Err(error) = (self.each)(self.row) {
                *self.failure = Some(error);
                return Err(serde::de::Error::custom("a row did not decode"));
            }
            Ok(())
        }
    }
    let mut row = Vec::with_capacity(table.stored_width());
    let mut failure = None;
    let mut d = serde_json::Deserializer::from_str(text);
    let parsed = RowsStream {
        table,
        row: &mut row,
        each: &mut each,
        failure: &mut failure,
    }
    .deserialize(&mut d)
    .and_then(|()| d.end());
    if let Some(error) = failure {
        return Err(error);
    }
    parsed.map_err(|error| StoreError::corrupt(format!("{what}: {error}")))
}

impl BlobImage {
    /// The rows of `table`, in stored order: every procedure's, or only
    /// `selected`'s. The header table always yields every loaded header.
    pub(super) fn rows(
        &self,
        table: Table,
        selected: Option<u32>,
    ) -> Box<dyn Iterator<Item = RowRef<'_>> + '_> {
        match table.place() {
            Place::Identity => unreachable!("identity rows are streamed, not slabbed"),
            Place::Header => Box::new(
                self.procedures
                    .iter()
                    .filter(|procedure| procedure.header.is_some())
                    .map(|procedure| RowRef {
                        procedure: None,
                        cells: procedure.header.as_ref().expect("a loaded header"),
                    }),
            ),
            place => {
                let slot = Table::of_place(place)
                    .iter()
                    .position(|candidate| *candidate == table)
                    .expect("the table is of its place");
                Box::new(
                    self.procedures
                        .iter()
                        .filter(move |procedure| {
                            selected.is_none_or(|id| id == procedure.procedure)
                        })
                        .filter_map(move |procedure| {
                            procedure.places[place.slot()]
                                .as_ref()
                                .map(|tables| (&procedure.procedure_cell, &tables[slot]))
                        })
                        .flat_map(move |(procedure, rows)| {
                            rows.chunks_exact(table.stored_width())
                                .map(move |row| RowRef {
                                    procedure: Some(procedure),
                                    cells: row,
                                })
                        }),
                )
            }
        }
    }
}

impl ProcedureImage {
    /// A procedure whose header columns were read; places are parsed with
    /// [`ProcedureImage::with_place`].
    pub(super) fn with_row(row: &rusqlite::Row<'_>) -> Result<Self> {
        let mut header = std::array::from_fn(|_| Cell::Null);
        for (column, cell) in header.iter_mut().enumerate() {
            *cell = row
                .get::<_, Option<i64>>(column)?
                .map_or(Cell::Null, Cell::Int);
        }
        let procedure = header[0]
            .as_u64()
            .and_then(|id| u32::try_from(id).ok())
            .ok_or_else(|| StoreError::corrupt("a semantic IR procedure header has no id"))?;
        Ok(Self {
            procedure,
            go_predeclared_builtins: None,
            procedure_cell: Cell::Uint(u64::from(procedure)),
            header: Some(header),
            places: Default::default(),
            certificates: Vec::new(),
        })
    }

    pub(super) fn new(procedure: u32) -> Self {
        Self {
            procedure,
            go_predeclared_builtins: None,
            procedure_cell: Cell::Uint(u64::from(procedure)),
            header: None,
            places: Default::default(),
            certificates: Vec::new(),
        }
    }

    /// Parse and attach one place's JSONB text, checking its shape.
    pub(super) fn with_place(mut self, place: Place, text: &str) -> Result<Self> {
        let what = format!("semantic IR procedure {} {place:?}", self.procedure);
        use serde::de::DeserializeSeed as _;
        struct PlacesSeed {
            tables: Vec<Table>,
            allow_certificates: bool,
        }
        impl<'de> serde::de::DeserializeSeed<'de> for PlacesSeed {
            type Value = (Vec<Vec<Cell>>, Vec<Vec<u32>>);
            fn deserialize<D: serde::Deserializer<'de>>(
                self,
                d: D,
            ) -> std::result::Result<Self::Value, D::Error> {
                struct Visitor(PlacesSeed);
                impl<'de> serde::de::Visitor<'de> for Visitor {
                    type Value = (Vec<Vec<Cell>>, Vec<Vec<u32>>);
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("an array of tables")
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> std::result::Result<Self::Value, A::Error> {
                        let mut tables = Vec::with_capacity(self.0.tables.len());
                        for table in self.0.tables {
                            let mut cells = Vec::new();
                            if seq
                                .next_element_seed(RowsSeed {
                                    table,
                                    cells: &mut cells,
                                })?
                                .is_none()
                            {
                                return Err(serde::de::Error::custom("missing table"));
                            }
                            if matches!(
                                table,
                                Table::FootprintCoverage
                                    | Table::CallControlCoverage
                                    | Table::PartialFlowHeads
                            ) && cells.len() > table.stored_width()
                            {
                                return Err(serde::de::Error::custom("duplicate singleton header"));
                            }
                            tables.push(cells);
                        }
                        let certificates = if self.0.allow_certificates {
                            match seq.next_element::<Vec<Vec<u32>>>()? {
                                Some(certificates) => {
                                    validate_certificates(&certificates)
                                        .map_err(serde::de::Error::custom)?;
                                    certificates
                                }
                                // The ordinary body ends here; do not probe the
                                // exhausted sequence a second time.
                                None => return Ok((tables, Vec::new())),
                            }
                        } else {
                            Vec::new()
                        };
                        if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                            return Err(serde::de::Error::custom("extra table"));
                        }
                        Ok((tables, certificates))
                    }
                }
                d.deserialize_seq(Visitor(self))
            }
        }
        let mut d = serde_json::Deserializer::from_str(text);
        let parsed = PlacesSeed {
            tables: Table::of_place(place),
            allow_certificates: place == Place::Body,
        }
        .deserialize(&mut d)
        .map_err(|error| StoreError::corrupt(format!("{what}: {error}")))?;
        d.end()
            .map_err(|error| StoreError::corrupt(format!("{what}: {error}")))?;
        self.places[place.slot()] = Some(parsed.0);
        if place == Place::Body {
            self.certificates = parsed.1;
        }
        Ok(self)
    }
}

/// A stored 32-byte digest.
pub(super) fn parse_digest(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut digest = [0_u8; 32];
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        digest[index] = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(digest)
}
