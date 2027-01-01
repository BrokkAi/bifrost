//! C++ class-template facts, persisted as one positional JSONB arena per blob
//! in `unit_cpp_class_template_arenas(blob_id, payload_jsonb)`.
//!
//! The payload is an array of three arrays, so no key name repeats:
//!
//! ```text
//! [headers, expressions, terms]
//! header     = [unit_key, primary_name, primary_fq_name, parameters, alias]
//! parameter  = [name, kind, variadic, default_present]        (ordinal = index)
//! alias      = null | [global, arguments_present, [component, ...]]
//! expression = [expression_id, unit_key, role, owner_ordinal, text, root_term_id]
//! term       = [term_id, expression_id, parent_term_id|null, ordinal, kind, text|null, atom_kind|null]
//! ```
//!
//! Headers are strictly ascending by `unit_key`; expression and term ids equal
//! their array index. Terms stay a flat parent-linked list instead of a nested
//! document, so reading never recurses and never meets a JSON depth limit.
//!
//! The arena replaced five relational tables whose CHECKs and foreign keys
//! enforced these shapes; [`decode`] now enforces every one of them and fails
//! closed with `StoreError::corrupt`. A blob with no class template has no row.

use brokk_bifrost_core::analyzer::CodeUnit;
use brokk_bifrost_core::analyzer::model::{
    CppTemplateAliasTargetMetadata, CppTemplateExpression, CppTemplateMetadata,
    CppTemplateParameterKind, CppTemplateParameterMetadata, CppTemplateTerm,
};
use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::CancellationToken;
use crate::analyzer::store::{
    Result, StoreError, UnitRow, chunk_params, chunk_placeholders, usize_to_i64,
};
use crate::hash::{HashMap, HashSet};

/// Expression roles as the arena's expression rows store them.
const ROLE_PARAMETER_DEFAULT: i64 = 0;
const ROLE_SPECIALIZATION_ARGUMENT: i64 = 1;
const ROLE_ALIAS_ARGUMENT: i64 = 2;

/// One blob's arena. Tuple structs serialize as JSON arrays and deserialize
/// only from arrays of exactly their arity, so a missing or extra element is a
/// decode error.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Arena(Vec<Header>, Vec<Expression>, Vec<Term>);

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Header(i64, String, String, Vec<Parameter>, Option<Alias>);

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Parameter(String, i64, bool, bool);

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Alias(bool, bool, Vec<String>);

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Expression(i64, i64, i64, i64, String, i64);

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Term(
    i64,
    i64,
    Option<i64>,
    i64,
    i64,
    Option<String>,
    Option<String>,
);

#[derive(Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct PreparedCppTemplates {
    arena: Arena,
}

#[derive(Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct TemplateTermRow {
    #[doc(hidden)]
    pub id: i64,
    #[doc(hidden)]
    pub expression: i64,
    #[doc(hidden)]
    pub parent: Option<i64>,
    #[doc(hidden)]
    pub ordinal: usize,
    #[doc(hidden)]
    pub kind: i64,
    #[doc(hidden)]
    pub text: Option<String>,
    #[doc(hidden)]
    pub atom_kind: Option<String>,
}

#[doc(hidden)]
pub fn flatten_template_expression(
    expression_id: i64,
    first_term_id: i64,
    expression: &CppTemplateExpression,
) -> Result<(i64, Vec<TemplateTermRow>)> {
    let mut rows = Vec::new();
    let mut stack = vec![(&expression.term, None, 0usize)];
    while let Some((term, parent, ordinal)) = stack.pop() {
        let id =
            first_term_id
                .checked_add(i64::try_from(rows.len()).map_err(|_| {
                    StoreError::new("C++ template term count exceeds SQLite INTEGER")
                })?)
                .ok_or_else(|| StoreError::new("C++ template term id overflow"))?;
        let (kind, text, atom_kind, children) = match term {
            CppTemplateTerm::Parameter(name) => (0, Some(name.clone()), None, None),
            CppTemplateTerm::Atom { kind, text } => {
                (1, Some(text.clone()), Some(kind.clone()), None)
            }
            CppTemplateTerm::Node { kind, children } => {
                (2, None, Some(kind.clone()), Some(children.as_slice()))
            }
        };
        rows.push(TemplateTermRow {
            id,
            expression: expression_id,
            parent,
            ordinal,
            kind,
            text,
            atom_kind,
        });
        if let Some(children) = children {
            for (ordinal, child) in children.iter().enumerate().rev() {
                stack.push((child, Some(id), ordinal));
            }
        }
    }
    Ok((first_term_id, rows))
}

#[doc(hidden)]
pub fn build_template_term(rows: Vec<TemplateTermRow>, root_term: i64) -> Result<CppTemplateTerm> {
    let expression = rows
        .first()
        .ok_or_else(|| StoreError::new("C++ template expression has no terms"))?
        .expression;
    let mut by_id: HashMap<i64, usize> = HashMap::default();
    let mut children: HashMap<i64, Vec<(usize, i64)>> = HashMap::default();
    let mut roots = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        if row.expression != expression {
            return Err(StoreError::new(
                "C++ template term belongs to a different expression",
            ));
        }
        if by_id.insert(row.id, index).is_some() {
            return Err(StoreError::new("duplicate C++ template term id"));
        }
        if let Some(parent) = row.parent {
            if parent >= row.id || !by_id.contains_key(&parent) {
                return Err(StoreError::new("C++ template term parent is not earlier"));
            }
            children
                .entry(parent)
                .or_default()
                .push((row.ordinal, row.id));
        } else {
            roots.push(row.id);
        }
    }
    if roots.len() != 1 || roots[0] != root_term {
        return Err(StoreError::new(
            "C++ template expression must have one root term",
        ));
    }
    let root_index = *by_id
        .get(&root_term)
        .ok_or_else(|| StoreError::new("missing C++ template root"))?;
    if rows[root_index].ordinal != 0 {
        return Err(StoreError::new(
            "C++ template expression root ordinal must be zero",
        ));
    }
    for values in children.values_mut() {
        values.sort_unstable_by_key(|(ordinal, _)| *ordinal);
        for (ordinal, (actual, _)) in values.iter().enumerate() {
            if *actual != ordinal {
                return Err(StoreError::new("non-dense C++ template child ordinals"));
            }
        }
    }
    let mut built: Vec<Option<CppTemplateTerm>> = (0..rows.len()).map(|_| None).collect();
    for index in (0..rows.len()).rev() {
        let row = &rows[index];
        let child_ids = children.remove(&row.id).unwrap_or_default();
        let mut row_children = Vec::with_capacity(child_ids.len());
        for (_, child_id) in child_ids {
            let child_index = *by_id
                .get(&child_id)
                .ok_or_else(|| StoreError::new("missing C++ template child"))?;
            row_children.push(
                built[child_index]
                    .take()
                    .ok_or_else(|| StoreError::new("C++ template child is not built"))?,
            );
        }
        let term = match row.kind {
            0 => {
                if row.text.is_none() || row.atom_kind.is_some() || !row_children.is_empty() {
                    return Err(StoreError::new("invalid C++ template parameter row"));
                }
                CppTemplateTerm::Parameter(row.text.clone().expect("checked above"))
            }
            1 => {
                if row.text.is_none() || row.atom_kind.is_none() || !row_children.is_empty() {
                    return Err(StoreError::new("invalid C++ template atom row"));
                }
                CppTemplateTerm::Atom {
                    kind: row.atom_kind.clone().expect("checked above"),
                    text: row.text.clone().expect("checked above"),
                }
            }
            2 => {
                if row.text.is_some() || row.atom_kind.is_none() {
                    return Err(StoreError::new("invalid C++ template node row"));
                }
                CppTemplateTerm::Node {
                    kind: row.atom_kind.clone().expect("checked above"),
                    children: row_children,
                }
            }
            value => {
                return Err(StoreError::new(format!(
                    "invalid C++ template term kind {value}"
                )));
            }
        };
        built[index] = Some(term);
    }
    if !children.is_empty() {
        return Err(StoreError::new("orphan C++ template child rows"));
    }
    built[root_index]
        .take()
        .ok_or_else(|| StoreError::new("C++ template root is not built"))
}

impl PreparedCppTemplates {
    #[doc(hidden)]
    pub fn prepare(
        metadata: &HashMap<CodeUnit, CppTemplateMetadata>,
        unit_keys: &HashMap<CodeUnit, i64>,
    ) -> Result<Self> {
        Self::prepare_keyed(
            metadata
                .iter()
                .map(|(unit, value)| {
                    (
                        *unit_keys.get(unit).unwrap_or_else(|| {
                            panic!("C++ class-template metadata owner is not persisted: {unit:?}")
                        }),
                        value,
                    )
                })
                .collect(),
        )
    }

    fn prepare_keyed(mut keyed: Vec<(i64, &CppTemplateMetadata)>) -> Result<Self> {
        keyed.sort_unstable_by_key(|(key, _)| *key);
        let mut arena = Arena::default();
        for (unit_key, metadata) in keyed {
            let mut parameters = Vec::with_capacity(metadata.parameters.len());
            for (ordinal, parameter) in metadata.parameters.iter().enumerate() {
                parameters.push(Parameter(
                    parameter.name.clone(),
                    match parameter.kind {
                        CppTemplateParameterKind::Type => 0,
                        CppTemplateParameterKind::Value => 1,
                        CppTemplateParameterKind::Template => 2,
                    },
                    parameter.variadic,
                    parameter.default.is_some(),
                ));
                if let Some(expression) = &parameter.default {
                    arena.push_expression(unit_key, ROLE_PARAMETER_DEFAULT, ordinal, expression)?;
                }
            }
            for (ordinal, expression) in metadata.specialization_arguments.iter().enumerate() {
                arena.push_expression(
                    unit_key,
                    ROLE_SPECIALIZATION_ARGUMENT,
                    ordinal,
                    expression,
                )?;
            }
            let alias = match &metadata.alias_target {
                Some(alias) => {
                    for (ordinal, expression) in alias.arguments.iter().flatten().enumerate() {
                        arena.push_expression(
                            unit_key,
                            ROLE_ALIAS_ARGUMENT,
                            ordinal,
                            expression,
                        )?;
                    }
                    Some(Alias(
                        alias.global,
                        alias.arguments.is_some(),
                        alias.components.clone(),
                    ))
                }
                None => None,
            };
            arena.0.push(Header(
                unit_key,
                metadata.primary_name.clone(),
                metadata.primary_fq_name.clone(),
                parameters,
                alias,
            ));
        }
        Ok(Self { arena })
    }

    /// The stored JSON text. `jsonb()` turns it into the column's value.
    fn payload(&self) -> Result<String> {
        serde_json::to_string(&self.arena)
            .map_err(|error| StoreError::new(format!("C++ class-template arena encode: {error}")))
    }

    /// Whether a blob owns an arena row, and so a `fact_kind = 1` manifest row.
    /// The manifest's `row_count` is this value: the arena is one row.
    #[doc(hidden)]
    pub fn header_count(&self) -> usize {
        self.logical_rows()
    }

    #[doc(hidden)]
    pub fn logical_rows(&self) -> usize {
        usize::from(!self.arena.0.is_empty())
    }

    /// The arena's JSON text length, the preparation-time estimate of the
    /// stored `length(payload_jsonb)`: SQLite's JSONB size is known only after
    /// it encodes the row, and tracks the compact text size closely.
    #[doc(hidden)]
    pub fn payload_bytes(&self) -> usize {
        if self.arena.0.is_empty() {
            return 0;
        }
        self.payload()
            .expect("a prepared C++ class-template arena always encodes")
            .len()
    }

    pub(super) fn insert(
        &self,
        tx: &Transaction<'_>,
        blob_id: i64,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        if self.arena.0.is_empty() {
            return Ok(());
        }
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("C++ template publication cancelled"));
        }
        let payload = self.payload()?;
        // Nothing reaches the database that the reader would reject.
        let decoded = decode(&payload)?;
        assert_eq!(
            decoded.len(),
            self.arena.0.len(),
            "a prepared C++ class-template arena decodes to one template per header"
        );
        tx.prepare_cached(
            "INSERT INTO unit_cpp_class_template_arenas(blob_id, payload_jsonb)
             VALUES(?1, jsonb(?2))",
        )?
        .execute(params![blob_id, payload])?;
        Ok(())
    }
}

impl Arena {
    fn push_expression(
        &mut self,
        unit_key: i64,
        role: i64,
        owner_ordinal: usize,
        expression: &CppTemplateExpression,
    ) -> Result<()> {
        let id = usize_to_i64(self.1.len())?;
        let first_term = usize_to_i64(self.2.len())?;
        let (root_term, terms) = flatten_template_expression(id, first_term, expression)?;
        for row in terms {
            self.2.push(Term(
                row.id,
                row.expression,
                row.parent,
                usize_to_i64(row.ordinal)?,
                row.kind,
                row.text,
                row.atom_kind,
            ));
        }
        self.1.push(Expression(
            id,
            unit_key,
            role,
            usize_to_i64(owner_ordinal)?,
            expression.text.clone(),
            root_term,
        ));
        Ok(())
    }
}

fn corrupt(detail: impl std::fmt::Display) -> StoreError {
    StoreError::corrupt(format!("C++ class-template arena: {detail}"))
}

/// Decodes one arena and enforces everything the retired relational schema
/// enforced: non-empty payload, ascending unique units, dense ids and ordinals,
/// enum codes, the alias nullability and count rules, term parent/root/shape
/// rules, and that every expression and term has its owner.
fn decode(payload: &str) -> Result<HashMap<i64, CppTemplateMetadata>> {
    let Arena(headers, expressions, terms) =
        serde_json::from_str::<Arena>(payload).map_err(corrupt)?;
    if headers.is_empty() {
        return Err(corrupt("payload has no templates"));
    }
    let mut unit_keys: HashSet<i64> = HashSet::default();
    let mut previous_unit = None;
    for header in &headers {
        if previous_unit.is_some_and(|previous| previous >= header.0) {
            return Err(corrupt(format!(
                "unit keys are not strictly ascending at {}",
                header.0
            )));
        }
        previous_unit = Some(header.0);
        unit_keys.insert(header.0);
    }

    let mut terms_by_expression: HashMap<i64, Vec<TemplateTermRow>> = HashMap::default();
    for (index, Term(id, expression, parent, ordinal, kind, text, atom_kind)) in
        terms.into_iter().enumerate()
    {
        if id != usize_to_i64(index)? {
            return Err(corrupt(format!("term id {id} is not its index {index}")));
        }
        if expression < 0 {
            return Err(corrupt(format!("term {id} has negative expression id")));
        }
        let ordinal = usize::try_from(ordinal)
            .map_err(|_| corrupt(format!("term {id} has negative ordinal {ordinal}")))?;
        if parent.is_none() && ordinal != 0 {
            return Err(corrupt(format!("root term {id} has ordinal {ordinal}")));
        }
        if parent.is_some_and(|parent| parent < 0 || parent >= id) {
            return Err(corrupt(format!(
                "term {id} parent {parent:?} is not earlier"
            )));
        }
        terms_by_expression
            .entry(expression)
            .or_default()
            .push(TemplateTermRow {
                id,
                expression,
                parent,
                ordinal,
                kind,
                text,
                atom_kind,
            });
    }

    let mut by_unit_role: HashMap<(i64, i64), Vec<(usize, CppTemplateExpression)>> =
        HashMap::default();
    for (index, Expression(id, unit_key, role, owner, text, root)) in
        expressions.into_iter().enumerate()
    {
        if id != usize_to_i64(index)? {
            return Err(corrupt(format!(
                "expression id {id} is not its index {index}"
            )));
        }
        if !(ROLE_PARAMETER_DEFAULT..=ROLE_ALIAS_ARGUMENT).contains(&role) {
            return Err(corrupt(format!("expression {id} has role {role}")));
        }
        let owner = usize::try_from(owner).map_err(|_| {
            corrupt(format!(
                "expression {id} has negative owner ordinal {owner}"
            ))
        })?;
        if !unit_keys.contains(&unit_key) {
            return Err(corrupt(format!(
                "expression {id} names unknown unit {unit_key}"
            )));
        }
        if root < 0 {
            return Err(corrupt(format!("expression {id} has negative root term")));
        }
        let rows = terms_by_expression
            .remove(&id)
            .ok_or_else(|| corrupt(format!("expression {id} has no terms")))?;
        let term = build_template_term(rows, root).map_err(corrupt)?;
        by_unit_role
            .entry((unit_key, role))
            .or_default()
            .push((owner, CppTemplateExpression { text, term }));
    }
    if !terms_by_expression.is_empty() {
        let mut orphans: Vec<_> = terms_by_expression.keys().copied().collect();
        orphans.sort_unstable();
        return Err(corrupt(format!(
            "terms name missing expressions {orphans:?}"
        )));
    }
    for ((unit_key, role), values) in &mut by_unit_role {
        values.sort_unstable_by_key(|(ordinal, _)| *ordinal);
        if *role == ROLE_PARAMETER_DEFAULT {
            // A default's owner ordinal is its parameter's ordinal, and only
            // some parameters carry a default, so this set is sparse by
            // construction. Strict increase is the whole invariant here; the
            // parameter walk below pairs each default with the parameter that
            // declared `default_present`.
            if values.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
                return Err(corrupt(format!(
                    "unit {unit_key} repeats a parameter default ordinal"
                )));
            }
        } else if values
            .iter()
            .enumerate()
            .any(|(expected, (actual, _))| expected != *actual)
        {
            return Err(corrupt(format!(
                "unit {unit_key} role {role} expression ordinals are not dense"
            )));
        }
    }

    let mut result = HashMap::default();
    for Header(unit_key, primary_name, primary_fq_name, parameters, alias) in headers {
        let mut defaults = by_unit_role
            .remove(&(unit_key, ROLE_PARAMETER_DEFAULT))
            .unwrap_or_default()
            .into_iter()
            .peekable();
        let parameters = parameters
            .into_iter()
            .enumerate()
            .map(|(ordinal, Parameter(name, kind, variadic, default_present))| {
                let default = if defaults
                    .peek()
                    .is_some_and(|(owner, _)| *owner == ordinal)
                {
                    Some(defaults.next().expect("peeked default exists").1)
                } else {
                    None
                };
                if default_present != default.is_some() {
                    return Err(corrupt(format!(
                        "unit {unit_key} parameter {ordinal} default flag disagrees with its expression"
                    )));
                }
                let kind = match kind {
                    0 => CppTemplateParameterKind::Type,
                    1 => CppTemplateParameterKind::Value,
                    2 => CppTemplateParameterKind::Template,
                    value => {
                        return Err(corrupt(format!(
                            "unit {unit_key} parameter {ordinal} has kind {value}"
                        )));
                    }
                };
                Ok(CppTemplateParameterMetadata {
                    name,
                    kind,
                    variadic,
                    default,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if defaults.next().is_some() {
            return Err(corrupt(format!(
                "unit {unit_key} has a default for a missing parameter"
            )));
        }
        let specialization_arguments = by_unit_role
            .remove(&(unit_key, ROLE_SPECIALIZATION_ARGUMENT))
            .unwrap_or_default()
            .into_iter()
            .map(|(_, expression)| expression)
            .collect();
        let alias_arguments = by_unit_role
            .remove(&(unit_key, ROLE_ALIAS_ARGUMENT))
            .unwrap_or_default()
            .into_iter()
            .map(|(_, expression)| expression)
            .collect::<Vec<_>>();
        let alias_target = match alias {
            None if alias_arguments.is_empty() => None,
            None => {
                return Err(corrupt(format!(
                    "unit {unit_key} has alias arguments without an alias"
                )));
            }
            Some(Alias(global, true, components)) => Some(CppTemplateAliasTargetMetadata {
                components,
                global,
                arguments: Some(alias_arguments),
            }),
            Some(Alias(global, false, components)) if alias_arguments.is_empty() => {
                Some(CppTemplateAliasTargetMetadata {
                    components,
                    global,
                    arguments: None,
                })
            }
            Some(Alias(_, false, _)) => {
                return Err(corrupt(format!(
                    "unit {unit_key} alias without arguments has argument expressions"
                )));
            }
        };
        result.insert(
            unit_key,
            CppTemplateMetadata {
                primary_name,
                primary_fq_name,
                parameters,
                specialization_arguments,
                alias_target,
            },
        );
    }
    debug_assert!(
        by_unit_role.is_empty(),
        "every expression names a header unit and a role handled above"
    );
    Ok(result)
}

pub(super) fn read_bulk(
    conn: &Connection,
    key: &super::BlobKey,
    oids: &[String],
) -> Result<HashMap<String, HashMap<i64, CppTemplateMetadata>>> {
    let mut blobs = HashMap::default();
    for chunk in oids.chunks(900) {
        if chunk.is_empty() {
            continue;
        }
        let placeholders = chunk_placeholders(chunk);
        let parameters = chunk_params(key, chunk);
        let mut statement = conn.prepare_cached(&format!(
            "SELECT keys.blob_oid, json(facts.payload_jsonb) FROM blobs AS keys
             JOIN unit_cpp_class_template_arenas AS facts ON facts.blob_id = keys.id
             WHERE keys.lang = ? AND keys.parse_variant = ? AND keys.blob_oid IN ({placeholders})"
        ))?;
        let mut rows = statement.query(rusqlite::params_from_iter(parameters.iter()))?;
        while let Some(row) = rows.next()? {
            let oid: String = row.get(0)?;
            let payload: String = row.get(1)?;
            blobs.insert(oid, decode(&payload)?);
        }
    }
    Ok(blobs)
}

pub(super) fn map_for_file(
    rows: Option<&HashMap<i64, CppTemplateMetadata>>,
    by_key: &HashMap<i64, UnitRow>,
) -> Result<HashMap<CodeUnit, CppTemplateMetadata>> {
    rows.into_iter()
        .flatten()
        .map(|(key, metadata)| {
            let unit = by_key
                .get(key)
                .ok_or_else(|| StoreError::new("C++ class-template metadata names missing unit"))?
                .unit
                .clone();
            Ok((unit, metadata.clone()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn parameter_row(expression: i64, ordinal: usize) -> TemplateTermRow {
        TemplateTermRow {
            id: 0,
            expression,
            parent: None,
            ordinal,
            kind: 0,
            text: Some("T".into()),
            atom_kind: None,
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#23322: C++ template insertion returned untyped StoreError on cancellation, so is_cancelled() was false"
    )]
    fn typed_cancellation_cpp_template() {
        let metadata = complex_metadata();
        let prepared =
            PreparedCppTemplates::prepare_keyed(metadata.iter().map(|(k, m)| (*k, m)).collect())
                .unwrap();
        let cancellation = crate::CancellationToken::new();
        cancellation.cancel();
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        let tx = conn.transaction().unwrap();
        let err = prepared.insert(&tx, 1, &cancellation).unwrap_err();
        assert!(err.is_cancelled(), "{err:?}");
    }

    #[test]
    fn hydration_rejects_cross_expression_rows() {
        let mut rows = vec![parameter_row(1, 0)];
        rows.push(TemplateTermRow {
            id: 1,
            expression: 2,
            parent: Some(0),
            ordinal: 0,
            kind: 0,
            text: Some("U".into()),
            atom_kind: None,
        });
        assert!(build_template_term(rows, 0).is_err());
    }

    #[test]
    fn hydration_rejects_child_attached_to_leaf() {
        let mut rows = vec![parameter_row(1, 0)];
        rows.push(TemplateTermRow {
            id: 1,
            expression: 1,
            parent: Some(0),
            ordinal: 0,
            kind: 0,
            text: Some("U".into()),
            atom_kind: None,
        });
        assert!(build_template_term(rows, 0).is_err());
    }

    fn expression(text: &str, term: CppTemplateTerm) -> CppTemplateExpression {
        CppTemplateExpression {
            text: text.into(),
            term,
        }
    }

    fn atom(kind: &str, text: &str) -> CppTemplateTerm {
        CppTemplateTerm::Atom {
            kind: kind.into(),
            text: text.into(),
        }
    }

    fn wrapped() -> CppTemplateExpression {
        expression(
            "Wrap<T, 4>",
            CppTemplateTerm::Node {
                kind: "template_type".into(),
                children: vec![
                    CppTemplateTerm::Parameter("T".into()),
                    atom("number_literal", "4"),
                    CppTemplateTerm::Node {
                        kind: "empty_pack".into(),
                        children: Vec::new(),
                    },
                ],
            },
        )
    }

    #[test]
    fn expression_round_trip_is_iterative_and_lossless() {
        let expression = wrapped();
        let (root, rows) = flatten_template_expression(7, 11, &expression).unwrap();
        assert_eq!(build_template_term(rows, root).unwrap(), expression.term);
    }

    fn complex_metadata() -> Vec<(i64, CppTemplateMetadata)> {
        // Defaults on parameters 0 and 2 only: the default set is sparse.
        let primary = CppTemplateMetadata {
            primary_name: "Box".into(),
            primary_fq_name: "ns::Box".into(),
            parameters: vec![
                CppTemplateParameterMetadata {
                    name: "T".into(),
                    kind: CppTemplateParameterKind::Type,
                    variadic: false,
                    default: Some(expression("int", atom("primitive_type", "int"))),
                },
                CppTemplateParameterMetadata {
                    name: "N".into(),
                    kind: CppTemplateParameterKind::Value,
                    variadic: false,
                    default: None,
                },
                CppTemplateParameterMetadata {
                    name: "Rest".into(),
                    kind: CppTemplateParameterKind::Template,
                    variadic: true,
                    default: Some(wrapped()),
                },
            ],
            specialization_arguments: Vec::new(),
            alias_target: None,
        };
        let specialization = CppTemplateMetadata {
            primary_name: "Box".into(),
            primary_fq_name: "ns::Box\"quoted\"\\\u{1}\u{e9}\u{1f600}".into(),
            parameters: Vec::new(),
            specialization_arguments: vec![
                wrapped(),
                expression("int", atom("primitive_type", "int")),
            ],
            alias_target: Some(CppTemplateAliasTargetMetadata {
                components: vec!["ns".into(), "Other".into()],
                global: true,
                arguments: Some(vec![wrapped()]),
            }),
        };
        let alias_without_arguments = CppTemplateMetadata {
            primary_name: "Alias".into(),
            primary_fq_name: "ns::Alias".into(),
            parameters: Vec::new(),
            specialization_arguments: Vec::new(),
            alias_target: Some(CppTemplateAliasTargetMetadata {
                components: vec!["Plain".into()],
                global: false,
                arguments: None,
            }),
        };
        let alias_with_empty_arguments = CppTemplateMetadata {
            primary_name: "Empty".into(),
            primary_fq_name: "ns::Empty".into(),
            parameters: Vec::new(),
            specialization_arguments: Vec::new(),
            alias_target: Some(CppTemplateAliasTargetMetadata {
                components: Vec::new(),
                global: false,
                arguments: Some(Vec::new()),
            }),
        };
        vec![
            (40, specialization),
            (3, primary),
            (900, alias_without_arguments),
            (901, alias_with_empty_arguments),
        ]
    }

    #[test]
    fn arena_round_trips_every_template_shape_through_jsonb() {
        let metadata = complex_metadata();
        let prepared =
            PreparedCppTemplates::prepare_keyed(metadata.iter().map(|(k, m)| (*k, m)).collect())
                .unwrap();
        assert_eq!(prepared.header_count(), 1);
        assert_eq!(prepared.logical_rows(), 1);
        let payload = prepared.payload().unwrap();
        assert_eq!(prepared.payload_bytes(), payload.len());

        // The stored form is what SQLite hands back for json(jsonb(text)).
        let conn = Connection::open_in_memory().unwrap();
        let stored: String = conn
            .query_row("SELECT json(jsonb(?1))", [&payload], |row| row.get(0))
            .unwrap();
        assert_eq!(stored, payload);

        let decoded = decode(&stored).unwrap();
        assert_eq!(decoded.len(), metadata.len());
        for (key, expected) in &metadata {
            assert_eq!(decoded.get(key), Some(expected), "unit {key}");
        }
        // Preparation order does not matter: headers are sorted by unit key.
        let mut reversed = metadata.iter().map(|(k, m)| (*k, m)).collect::<Vec<_>>();
        reversed.reverse();
        assert_eq!(
            PreparedCppTemplates::prepare_keyed(reversed).unwrap(),
            prepared
        );
    }

    #[test]
    fn no_templates_prepare_no_row() {
        let prepared = PreparedCppTemplates::prepare_keyed(Vec::new()).unwrap();
        assert_eq!(prepared.header_count(), 0);
        assert_eq!(prepared.logical_rows(), 0);
        assert_eq!(prepared.payload_bytes(), 0);
    }

    /// One template with a defaulted and a plain parameter, a specialization
    /// argument and an alias with arguments, each expression one atom.
    fn valid() -> Value {
        json!([
            [[
                3,
                "Box",
                "ns::Box",
                [["T", 0, false, true], ["N", 1, false, false]],
                [true, true, ["A"]]
            ]],
            [
                [0, 3, 0, 0, "int", 0],
                [1, 3, 1, 0, "T", 1],
                [2, 3, 2, 0, "x", 2]
            ],
            [
                [0, 0, null, 0, 1, "int", "type_identifier"],
                [1, 1, null, 0, 0, "T", null],
                [2, 2, null, 0, 1, "x", "identifier"]
            ]
        ])
    }

    #[test]
    fn the_fixture_arena_decodes() {
        let decoded = decode(&valid().to_string()).unwrap();
        let template = &decoded[&3];
        assert_eq!(template.parameters.len(), 2);
        assert!(template.parameters[0].default.is_some());
        assert_eq!(template.specialization_arguments.len(), 1);
        assert_eq!(
            template
                .alias_target
                .as_ref()
                .unwrap()
                .arguments
                .as_ref()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn the_reader_rejects_every_arena_the_retired_schema_rejected() {
        type CorruptArena = Box<dyn Fn(&mut Value)>;
        let cases: Vec<(&str, CorruptArena)> = vec![
            ("no headers", Box::new(|v: &mut Value| v[0] = json!([]))),
            (
                "extra top-level element",
                Box::new(|v: &mut Value| v.as_array_mut().unwrap().push(json!([]))),
            ),
            (
                "missing top-level element",
                Box::new(|v: &mut Value| *v = json!([v[0].clone(), v[1].clone()])),
            ),
            (
                "duplicate unit key",
                Box::new(|v: &mut Value| {
                    let header = v[0][0].clone();
                    v[0].as_array_mut().unwrap().push(header);
                }),
            ),
            (
                "descending unit keys",
                Box::new(|v: &mut Value| {
                    let mut header = v[0][0].clone();
                    header[0] = json!(2);
                    v[0].as_array_mut().unwrap().push(header);
                }),
            ),
            (
                "parameter kind 3",
                Box::new(|v: &mut Value| v[0][0][3][1][1] = json!(3)),
            ),
            (
                "parameter kind -1",
                Box::new(|v: &mut Value| v[0][0][3][1][1] = json!(-1)),
            ),
            (
                "variadic as integer",
                Box::new(|v: &mut Value| v[0][0][3][1][2] = json!(1)),
            ),
            (
                "default flag without expression",
                Box::new(|v: &mut Value| v[0][0][3][1][3] = json!(true)),
            ),
            (
                "expression without default flag",
                Box::new(|v: &mut Value| v[0][0][3][0][3] = json!(false)),
            ),
            (
                "default for missing parameter",
                Box::new(|v: &mut Value| {
                    v[0][0][3][0][3] = json!(false);
                    v[1][0][3] = json!(5);
                }),
            ),
            (
                "expression role 3",
                Box::new(|v: &mut Value| v[1][0][2] = json!(3)),
            ),
            (
                "expression role -1",
                Box::new(|v: &mut Value| v[1][0][2] = json!(-1)),
            ),
            (
                "expression unknown unit",
                Box::new(|v: &mut Value| v[1][1][1] = json!(4)),
            ),
            (
                "expression id not index",
                Box::new(|v: &mut Value| v[1][1][0] = json!(5)),
            ),
            (
                "negative owner ordinal",
                Box::new(|v: &mut Value| v[1][1][3] = json!(-1)),
            ),
            (
                "non-dense specialization ordinal",
                Box::new(|v: &mut Value| v[1][1][3] = json!(1)),
            ),
            (
                "negative root term",
                Box::new(|v: &mut Value| v[1][0][5] = json!(-1)),
            ),
            (
                "root names another expression's term",
                Box::new(|v: &mut Value| v[1][0][5] = json!(1)),
            ),
            (
                "root names missing term",
                Box::new(|v: &mut Value| v[1][0][5] = json!(9)),
            ),
            (
                "expression without terms",
                Box::new(|v: &mut Value| v[2].as_array_mut().unwrap().truncate(2)),
            ),
            (
                "terms without expression",
                Box::new(|v: &mut Value| {
                    v[2].as_array_mut()
                        .unwrap()
                        .push(json!([3, 9, null, 0, 1, "y", "identifier"]));
                }),
            ),
            (
                "term id not index",
                Box::new(|v: &mut Value| v[2][1][0] = json!(7)),
            ),
            (
                "term parent is itself",
                Box::new(|v: &mut Value| v[2][1][2] = json!(1)),
            ),
            (
                "term parent is later",
                Box::new(|v: &mut Value| v[2][0][2] = json!(2)),
            ),
            (
                "negative term parent",
                Box::new(|v: &mut Value| v[2][1][2] = json!(-1)),
            ),
            (
                "root term with ordinal",
                Box::new(|v: &mut Value| v[2][0][3] = json!(1)),
            ),
            (
                "negative term ordinal",
                Box::new(|v: &mut Value| v[2][0][3] = json!(-1)),
            ),
            (
                "term kind 3",
                Box::new(|v: &mut Value| v[2][0][4] = json!(3)),
            ),
            (
                "atom without kind",
                Box::new(|v: &mut Value| v[2][0][6] = json!(null)),
            ),
            (
                "atom without text",
                Box::new(|v: &mut Value| v[2][0][5] = json!(null)),
            ),
            (
                "parameter term with atom kind",
                Box::new(|v: &mut Value| v[2][1][6] = json!("x")),
            ),
            (
                "parameter term without text",
                Box::new(|v: &mut Value| v[2][1][5] = json!(null)),
            ),
            (
                "node term with text",
                Box::new(|v: &mut Value| {
                    v[2][0][4] = json!(2);
                    v[2][0][5] = json!("int");
                }),
            ),
            (
                "node term without kind",
                Box::new(|v: &mut Value| {
                    v[2][0][4] = json!(2);
                    v[2][0][5] = json!(null);
                    v[2][0][6] = json!(null);
                }),
            ),
            (
                "second root in one expression",
                Box::new(|v: &mut Value| {
                    v[2].as_array_mut()
                        .unwrap()
                        .push(json!([3, 0, null, 0, 1, "y", "identifier"]));
                }),
            ),
            (
                "child attached to a leaf",
                Box::new(|v: &mut Value| {
                    v[2].as_array_mut()
                        .unwrap()
                        .push(json!([3, 0, 0, 0, 1, "y", "identifier"]));
                }),
            ),
            (
                "duplicate child ordinal",
                Box::new(|v: &mut Value| {
                    v[2][0][4] = json!(2);
                    v[2][0][5] = json!(null);
                    v[2].as_array_mut()
                        .unwrap()
                        .push(json!([3, 0, 0, 0, 1, "y", "identifier"]));
                    v[2].as_array_mut()
                        .unwrap()
                        .push(json!([4, 0, 0, 0, 1, "z", "identifier"]));
                }),
            ),
            (
                "non-dense child ordinals",
                Box::new(|v: &mut Value| {
                    v[2][0][4] = json!(2);
                    v[2][0][5] = json!(null);
                    v[2].as_array_mut()
                        .unwrap()
                        .push(json!([3, 0, 0, 1, 1, "y", "identifier"]));
                }),
            ),
            (
                "alias without arguments has argument expressions",
                Box::new(|v: &mut Value| v[0][0][4][1] = json!(false)),
            ),
            (
                "absent alias has argument expressions",
                Box::new(|v: &mut Value| v[0][0][4] = json!(null)),
            ),
            (
                "alias flag not boolean",
                Box::new(|v: &mut Value| v[0][0][4][0] = json!(1)),
            ),
            (
                "alias with too few elements",
                Box::new(|v: &mut Value| v[0][0][4] = json!([true, true])),
            ),
            (
                "header with too few elements",
                Box::new(|v: &mut Value| v[0][0].as_array_mut().unwrap().truncate(4)),
            ),
            (
                "unit key as float",
                Box::new(|v: &mut Value| v[0][0][0] = json!(3.5)),
            ),
            (
                "unit key as text",
                Box::new(|v: &mut Value| v[0][0][0] = json!("3")),
            ),
        ];
        for (label, edit) in cases {
            let mut value = valid();
            edit(&mut value);
            let error = decode(&value.to_string())
                .expect_err(&format!("{label}: the reader must reject the arena"));
            assert!(error.is_corrupt(), "{label}: {error}");
        }
        for (label, payload) in [
            ("empty text", ""),
            ("empty array", "[]"),
            ("not an array", "{}"),
        ] {
            let error = decode(payload).expect_err(label);
            assert!(error.is_corrupt(), "{label}: {error}");
        }
    }
}
