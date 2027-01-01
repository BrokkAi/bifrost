//! Relational publication of source-owned Go declaration syntax.

use brokk_bifrost_core::analyzer::go_facts::*;
use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;
use rusqlite::{Transaction, params};

use brokk_bifrost_core::cancellation::CancellationToken;

use crate::analyzer::store::source_facts::{
    SourceManifestLanguage, check_cancelled, require_source_manifest_inputs,
};

use crate::analyzer::store::StoreError;

use crate::analyzer::store::Result;

use crate::analyzer::store::source_facts::SourceFactStorage;

use crate::analyzer::store::usize_to_i64;

pub(crate) static SOURCE_STORAGE: SourceFactStorage = SourceFactStorage {
    cost: |source| source.go.as_ref().map(cost),
    insert,
};

pub fn cost(facts: &GoSourceFacts) -> (usize, usize) {
    let mut rows = 1
        + facts.types.len()
        + facts.declarations.len()
        + facts.aliases.len()
        + facts.fields.len()
        + facts.callables.len()
        + facts.embeddings.len()
        + facts.linknames.len();
    let mut bytes = 0usize;
    for directive in &facts.linknames {
        bytes += directive.local_name.len()
            + directive.target.as_ref().map_or(0, String::len)
            + directive.target_name().map_or(0, str::len);
    }
    for fact in &facts.types {
        match &fact.shape {
            GoSourceTypeShape::Named(name) => {
                rows += name.path().len();
                bytes += name.path().iter().map(String::len).sum::<usize>();
            }
            GoSourceTypeShape::Array { length_text, .. } => bytes += length_text.len(),
            GoSourceTypeShape::Generic {
                arguments,
                argument_text,
                ..
            } => {
                rows += arguments.len();
                bytes += argument_text.as_ref().map_or(0, |text| text.len());
            }
            GoSourceTypeShape::Compound { children, .. } => rows += children.len(),
            GoSourceTypeShape::ImplicitArray { text, .. }
            | GoSourceTypeShape::Struct { text }
            | GoSourceTypeShape::Interface { text, .. }
            | GoSourceTypeShape::Opaque { text } => {
                bytes += text.as_ref().map_or(0, |text| text.len());
            }
            _ => {}
        }
    }
    bytes += facts
        .declarations
        .iter()
        .map(|fact| fact.name.len())
        .sum::<usize>();
    bytes += facts
        .aliases
        .iter()
        .map(|fact| fact.name.len())
        .sum::<usize>();
    bytes += facts
        .fields
        .iter()
        .map(|fact| fact.name.len() + fact.tag.as_ref().map_or(0, Vec::len))
        .sum::<usize>();
    for callable in &facts.callables {
        bytes += callable.name.len();
        rows += callable.parameters.as_ref().map_or(0, Vec::len) + callable.results.len();
    }
    (rows, bytes)
}

fn insert(
    tx: &Transaction<'_>,
    blob_id: i64,
    source: &ParsedSourceFacts,
    cancellation: &CancellationToken,
) -> Result<()> {
    let Some(facts) = &source.go else {
        return Ok(());
    };
    // Covers link ranges and the owner kinds the former manifest trigger
    // checked: field owners are structs, callable owners are interfaces, and
    // embedding owners are structs or interfaces.
    if !facts.valid_links(&source.occurrences) {
        return Err(StoreError::corrupt(format!(
            "Go source facts for blob {blob_id} have invalid links or ownership: {facts:?}"
        )));
    }
    if !facts.linknames.is_empty() {
        let mut statement = tx.prepare_cached("INSERT INTO source_go_linknames(blob_id, ordinal, local_name, target, target_name) VALUES(?1, ?2, ?3, ?4, ?5)")?;
        for (ordinal, directive) in facts.linknames.iter().enumerate() {
            check_cancelled(cancellation)?;
            statement.execute(params![
                blob_id,
                ordinal,
                directive.local_name,
                directive.target,
                directive.target_name()
            ])?;
        }
    }
    // The rest of the former manifest trigger holds by construction. Type ids,
    // embedding ordinals, type-name, type-child and parameter ordinals are
    // `enumerate()` indexes over the same Vecs that are inserted below, so they
    // are dense from zero. A Named type has a non-empty path (StructuredTypeName
    // rejects an empty one), so exactly the kind-0 types get name rows; child
    // edges come only from Generic and Compound shapes (kinds 7 to 10);
    // `parameters_present` is `parameters.is_some()` and the parameter rows
    // come from that same Option. Duplicate callable declarations violate the
    // table's primary key. Only the result link is checked at insertion.
    let mut types = tx.prepare_cached(
        "INSERT INTO source_go_types
        (blob_id, type_id, occurrence_id, kind, child1, child2, detail_occurrence_id,
         text, direction, has_named_children) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;
    let mut names = tx.prepare_cached(
        "INSERT INTO source_go_type_names
        (blob_id, type_id, ordinal, name) VALUES(?1, ?2, ?3, ?4)",
    )?;
    let mut edges = tx.prepare_cached(
        "INSERT INTO source_go_type_children
        (blob_id, type_id, ordinal, child_id) VALUES(?1, ?2, ?3, ?4)",
    )?;
    for (index, fact) in facts.types.iter().enumerate() {
        check_cancelled(cancellation)?;
        let mut child1 = None;
        let mut child2 = None;
        let mut occurrence = None;
        let mut text: Option<&str> = None;
        let mut direction = None;
        let mut has_named_children = None;
        let mut children: &[GoSourceTypeId] = &[];
        let mut name_parts: &[String] = &[];
        let kind = match &fact.shape {
            GoSourceTypeShape::Named(name) => {
                assert!(name.path().len() <= 2);
                name_parts = name.path();
                0
            }
            GoSourceTypeShape::Pointer(inner) => {
                child1 = Some(*inner);
                1
            }
            GoSourceTypeShape::Slice(inner) => {
                child1 = Some(*inner);
                2
            }
            GoSourceTypeShape::Array {
                element,
                length,
                length_text,
            } => {
                child1 = Some(*element);
                occurrence = Some(*length);
                text = Some(length_text);
                3
            }
            GoSourceTypeShape::ImplicitArray { element, text: raw } => {
                child1 = Some(*element);
                text = raw.as_deref();
                4
            }
            GoSourceTypeShape::Map { key, value } => {
                child1 = Some(*key);
                child2 = Some(*value);
                5
            }
            GoSourceTypeShape::Channel {
                direction: channel,
                element,
            } => {
                child1 = Some(*element);
                direction = Some(match channel {
                    GoChannelDirection::Both => 0,
                    GoChannelDirection::Receive => 1,
                    GoChannelDirection::Send => 2,
                });
                6
            }
            GoSourceTypeShape::Generic {
                base,
                arguments,
                argument_list,
                argument_text,
            } => {
                child1 = Some(*base);
                children = arguments;
                occurrence = Some(*argument_list);
                text = argument_text.as_deref();
                7
            }
            GoSourceTypeShape::Compound {
                kind,
                children: members,
            } => {
                children = members;
                match kind {
                    GoTypeCompoundKind::Parenthesized => 8,
                    GoTypeCompoundKind::Element => 9,
                    GoTypeCompoundKind::Constraint => 10,
                }
            }
            GoSourceTypeShape::Negated(inner) => {
                child1 = Some(*inner);
                11
            }
            GoSourceTypeShape::Struct { text: raw } => {
                text = raw.as_deref();
                12
            }
            GoSourceTypeShape::Interface {
                text: raw,
                has_named_children: has_children,
            } => {
                text = raw.as_deref();
                has_named_children = Some(*has_children);
                13
            }
            GoSourceTypeShape::Opaque { text: raw } => {
                text = raw.as_deref();
                14
            }
        };
        types.execute(params![
            blob_id,
            usize_to_i64(index)?,
            fact.occurrence.get(),
            kind,
            child1.map(GoSourceTypeId::get),
            child2.map(GoSourceTypeId::get),
            occurrence.map(|id| id.get()),
            text,
            direction,
            has_named_children
        ])?;
        for (ordinal, name) in name_parts.iter().enumerate() {
            names.execute(params![
                blob_id,
                usize_to_i64(index)?,
                usize_to_i64(ordinal)?,
                name
            ])?;
        }
        for (ordinal, child) in children.iter().enumerate() {
            check_cancelled(cancellation)?;
            edges.execute(params![
                blob_id,
                usize_to_i64(index)?,
                usize_to_i64(ordinal)?,
                child.get()
            ])?;
        }
    }
    drop((types, names, edges));
    let mut statement = tx.prepare_cached(
        "INSERT INTO source_go_type_declarations
        (blob_id, declaration_id, name, type_id, file_scope) VALUES(?1, ?2, ?3, ?4, ?5)",
    )?;
    for fact in &facts.declarations {
        check_cancelled(cancellation)?;
        statement.execute(params![
            blob_id,
            fact.declaration.get(),
            fact.name,
            fact.ty.get(),
            fact.file_scope
        ])?;
    }
    drop(statement);
    let mut statement = tx.prepare_cached(
        "INSERT INTO source_go_aliases
        (blob_id, declaration_id, name, target_type_id) VALUES(?1, ?2, ?3, ?4)",
    )?;
    for fact in &facts.aliases {
        check_cancelled(cancellation)?;
        statement.execute(params![
            blob_id,
            fact.declaration.get(),
            fact.name,
            fact.target.map(GoSourceTypeId::get)
        ])?;
    }
    drop(statement);
    let mut statement = tx.prepare_cached("INSERT INTO source_go_fields
        (blob_id, declaration_id, owner_type_id, type_id, name, embedded, tag) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)")?;
    for fact in &facts.fields {
        check_cancelled(cancellation)?;
        statement.execute(params![
            blob_id,
            fact.declaration.get(),
            fact.owner.get(),
            fact.ty.map(GoSourceTypeId::get),
            fact.name,
            fact.embedded,
            fact.tag
        ])?;
    }
    drop(statement);
    let mut statement = tx.prepare_cached(
        "INSERT INTO source_go_callables
        (blob_id, declaration_id, name, owner_type_id, receiver_type_id, is_method,
         parameters_present, result_occurrence_id, body_occurrence_id, file_scope)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?;
    let mut parameters = tx.prepare_cached("INSERT INTO source_go_callable_parameters
        (blob_id, declaration_id, result, ordinal, group_occurrence_id, name_occurrence_id, type_id, variadic)
        VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)")?;
    for fact in &facts.callables {
        check_cancelled(cancellation)?;
        if !fact.results.is_empty() && fact.result.is_none() {
            return Err(StoreError::corrupt(format!(
                "Go source facts for blob {blob_id}: callable {:?} has result parameters \
                 but no result occurrence: {fact:?}",
                fact.declaration
            )));
        }
        statement.execute(params![
            blob_id,
            fact.declaration.get(),
            fact.name,
            fact.owner.map(GoSourceTypeId::get),
            fact.receiver.map(GoSourceTypeId::get),
            fact.is_method,
            fact.parameters.is_some(),
            fact.result.map(|id| id.get()),
            fact.body.map(|id| id.get()),
            fact.file_scope
        ])?;
        for (result, list) in [
            (false, fact.parameters.as_deref().unwrap_or_default()),
            (true, fact.results.as_slice()),
        ] {
            for (ordinal, parameter) in list.iter().enumerate() {
                check_cancelled(cancellation)?;
                parameters.execute(params![
                    blob_id,
                    fact.declaration.get(),
                    result,
                    usize_to_i64(ordinal)?,
                    parameter.group.get(),
                    parameter.name.map(|id| id.get()),
                    parameter.ty.map(GoSourceTypeId::get),
                    parameter.variadic
                ])?;
            }
        }
    }
    drop((statement, parameters));
    let mut statement = tx.prepare_cached(
        "INSERT INTO source_go_embeddings
        (blob_id, ordinal, owner_type_id, occurrence_id, type_id) VALUES(?1, ?2, ?3, ?4, ?5)",
    )?;
    for (ordinal, fact) in facts.embeddings.iter().enumerate() {
        check_cancelled(cancellation)?;
        statement.execute(params![
            blob_id,
            usize_to_i64(ordinal)?,
            fact.owner.get(),
            fact.occurrence.get(),
            fact.ty.get()
        ])?;
    }
    drop(statement);
    let (rows, bytes) = cost(facts);
    let (rows, bytes) = (usize_to_i64(rows)?, usize_to_i64(bytes)?);
    require_source_manifest_inputs(
        tx,
        SourceManifestLanguage::Go,
        blob_id,
        GO_SOURCE_FACTS_VERSION,
        rows,
        bytes,
    )?;
    tx.execute(
        "INSERT INTO source_language_manifests(family,
           blob_id, facts_version, logical_rows, payload_bytes, membership_digest,
           has_build_constraints, build_selection_facts_version
         ) VALUES(2, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            blob_id,
            GO_SOURCE_FACTS_VERSION,
            rows,
            bytes,
            facts.membership_digest.as_ref().map(<[u8; 32]>::as_slice),
            facts.has_build_constraints.unwrap_or(false),
            facts
                .has_build_constraints
                .map_or(0, |_| GO_BUILD_SELECTION_FACTS_VERSION)
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::model::{Range, StructuredTypeName};
    use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;
    use brokk_bifrost_core::analyzer::source_facts::{
        SourceDeclaration, SourceDeclarationId, SourceFactRows, SourceOccurrence,
        SourceOccurrenceId, SourceOccurrenceProvenance,
    };

    fn parsed(go: GoSourceFacts) -> ParsedSourceFacts {
        let occurrence = |start_byte, end_byte| SourceOccurrence {
            range: Range {
                start_byte,
                end_byte,
                start_line: 1,
                end_line: 1,
            },
            provenance: SourceOccurrenceProvenance::PrimaryNode,
        };
        ParsedSourceFacts {
            go: Some(go),
            java: None,
            js_ts: None,
            php: None,
            cpp: None,
            scala: None,
            ruby: None,
            python: None,
            source_bytes: 10,
            occurrences: SourceFactRows::new(
                vec![occurrence(0, 10), occurrence(0, 3), occurrence(4, 5)],
                vec![SourceDeclaration {
                    occurrence: SourceOccurrenceId::new(0),
                    name: Some(SourceOccurrenceId::new(1)),
                }],
            ),
            structural: brokk_bifrost_core::analyzer::structural::facts::StructuralFactRows::new(
                vec![],
                brokk_bifrost_core::compact_graph::CompactRows::from_parts(vec![0], vec![]),
                brokk_bifrost_core::compact_graph::CompactRows::from_parts(vec![0], vec![]),
                vec![],
            ),
            native_site_occurrences: Vec::new(),
            native_declaration_sources: Vec::new(),
            declaration_visibilities: None,
            rust_declaration_properties: Vec::new(),
            rust_modules: None,
            rust_types: Vec::new(),
            rust_items: Default::default(),
            imports: Vec::new(),
            generic_imports: Vec::new(),
            rust_import_contexts: Vec::new(),
        }
    }

    fn facts(fields: Vec<GoFieldFact>, result: Option<SourceOccurrenceId>) -> GoSourceFacts {
        let int = GoSourceTypeFact {
            occurrence: SourceOccurrenceId::new(2),
            shape: GoSourceTypeShape::Named(
                StructuredTypeName::new(vec!["int".to_owned()], Vec::new(), false).unwrap(),
            ),
        };
        GoSourceFacts {
            types: vec![int],
            fields,
            callables: vec![GoCallableFact {
                declaration: SourceDeclarationId::new(0),
                name: "f".to_owned(),
                owner: None,
                receiver: None,
                is_method: false,
                parameters: Some(Vec::new()),
                results: vec![GoCallableParameterFact {
                    group: SourceOccurrenceId::new(2),
                    name: None,
                    ty: Some(GoSourceTypeId::new(0)),
                    variadic: false,
                }],
                result,
                body: None,
                file_scope: false,
            }],
            ..Default::default()
        }
    }

    /// The writer replaced the `source_go_manifests_validate` trigger, so each
    /// invalid publication must fail from Rust and leave no manifest row.
    #[test]
    fn invalid_ownership_or_result_link_fails_before_the_manifest_row() {
        let mut conn = brokk_bifrost_core::cache_db::test_connection_through_migration(i64::MAX);
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        conn.execute(
            "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,?1,'go',1)",
            ["a".repeat(40)],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,go_source_version) VALUES(1,'go',0,'main',0,0,0,0,0,0,0,0,1,?1)",
            [GO_SOURCE_FACTS_VERSION],
        )
        .unwrap();
        let field_on_a_named_type = GoFieldFact {
            declaration: SourceDeclarationId::new(0),
            owner: GoSourceTypeId::new(0),
            ty: None,
            name: "x".to_owned(),
            embedded: false,
            tag: None,
        };
        let cancellation = CancellationToken::new();
        let publish = |conn: &mut rusqlite::Connection, go| {
            let tx = conn.transaction().unwrap();
            insert(&tx, 1, &parsed(go), &cancellation).map(|()| tx.commit().unwrap())
        };
        let manifests = |conn: &rusqlite::Connection| -> i64 {
            conn.query_row(
                "SELECT COUNT(*) FROM source_language_manifests",
                [],
                |row| row.get(0),
            )
            .unwrap()
        };
        for (go, expected) in [
            (
                facts(
                    vec![field_on_a_named_type],
                    Some(SourceOccurrenceId::new(2)),
                ),
                "invalid links or ownership",
            ),
            (
                facts(Vec::new(), None),
                "has result parameters but no result occurrence",
            ),
        ] {
            let error = publish(&mut conn, go).expect_err(expected);
            assert!(error.is_corrupt(), "{error:?}");
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(manifests(&conn), 0);
        }
        // The same publication with a valid link succeeds, so the cases above
        // fail for their stated reason.
        publish(
            &mut conn,
            facts(Vec::new(), Some(SourceOccurrenceId::new(2))),
        )
        .unwrap();
        assert_eq!(manifests(&conn), 1);
    }
}
