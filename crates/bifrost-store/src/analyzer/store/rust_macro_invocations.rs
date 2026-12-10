//! Replayable module invocation reads, independent of summary output cutoffs.
pub use brokk_bifrost_store_api::rust_macro_invocations::{
    RustMacroInvocation, RustMacroInvocationsAnswer,
};

use super::{AnalyzerStore, Result, StoreError, WorkspaceSnapshots};
use crate::analyzer::canonical_hash::CanonicalHasher;
use crate::analyzer::read_ledger::LookupQuestion;
use crate::analyzer::semantic::ids::StableDigest;
use brokk_bifrost_core::cancellation::CancellationToken;
use rusqlite::{Connection, params, types::ValueRef};

/// Decode an inventory evidence item's macro name. A path-written invocation has no head
/// row, so the producer writes a present JSON null for the unavailable empty-name key.
/// An absent field or any other non-string value is malformed and fails closed.
pub(super) fn inventory_macro_name(field: Option<&serde_json::Value>) -> Result<String> {
    match field {
        None => Err(StoreError::corrupt(
            "Rust macro inventory invocation cannot be resolved: missing macro name key",
        )),
        Some(serde_json::Value::Null) => Ok(String::new()),
        Some(serde_json::Value::String(name)) => Ok(name.clone()),
        Some(other) => Err(StoreError::corrupt(format!(
            "Rust macro inventory names its macro with a non-string value: {other}"
        ))),
    }
}

// Read the owner's published inventory key and its sites, rather than rediscovering eligible
// invocations from source ranges. A site is a local reference row: its member and invocation
// occurrence place it, and the anchor comes from the source facts. LEFT JOINs hash missing
// evidence, attachments and anchors as absence independently of summary output cutoffs.
pub(super) const SQL: &str = "SELECT DISTINCT member.rel_path, blob.blob_oid,
 reference.occurrences, reference.coordinate,
 head.macro_name, head.start_byte, head.end_byte, head.provenance,
 property.visibility
 FROM selected_rust_unit_summaries unit
 LEFT JOIN main.rust_resolution_unit_summary_gap_references reference
 ON reference.summary_id=unit.summary_id AND reference.gap_kind='open_export_inventory'
 AND reference.subject=?2 AND reference.ref_role='inventory' AND reference.ref_form='local'
 AND reference.unit_key=unit.unit_key AND reference.module_path=?2
 AND reference.kind='macro_invocation' AND reference.name=?3
 AND reference.namespace='macro' AND reference.origin='invocation'
 AND reference.macro_name=?3 AND reference.reason='UnsupportedMacroGeneratedModule'
 AND reference.replay_covered=0 AND reference.decided=?4
 LEFT JOIN main.resolution_unit_summary_members member
 ON member.summary_id=unit.summary_id AND member.member_ordinal=reference.member_ordinal
 LEFT JOIN temp.selected_unit_member_blobs attachment
 ON attachment.summary_id=member.summary_id AND attachment.member_ordinal=member.member_ordinal
 LEFT JOIN main.blobs blob ON blob.id=attachment.blob_id
 LEFT JOIN source_rust_macro_invocations head
 ON head.blob_id=blob.id AND head.occurrence_id=reference.coordinate
 LEFT JOIN main.resolution_unit_summary_placements placement
 ON placement.summary_id=unit.summary_id AND placement.member_ordinal=member.member_ordinal
 AND placement.container_path=CASE ?2 WHEN 'crate' THEN '' ELSE ?2 END
 AND NOT EXISTS(SELECT 1 FROM temp.selected_rust_unplaced_placements unplaced
 WHERE unplaced.summary_id=placement.summary_id AND unplaced.container_path=placement.container_path
 AND unplaced.member_ordinal=placement.member_ordinal)
 LEFT JOIN temp.surface_dense dense ON dense.blob_id=blob.id AND dense.id_space=7
 AND dense.surface_ordinal=placement.scope_surface_ordinal
 LEFT JOIN source_rust_module_scopes scope
 ON scope.blob_id=blob.id AND scope.ordinal=dense.dense_id
 LEFT JOIN source_rust_declaration_properties property
 ON property.blob_id=scope.blob_id AND property.declaration_id=scope.declaration_id
 WHERE unit.unit_key=?1
 ORDER BY member.rel_path,blob.blob_oid,reference.coordinate,
 head.start_byte,head.end_byte,head.provenance,property.visibility";

pub(super) fn read(
    conn: &Connection,
    question: &LookupQuestion,
) -> Result<RustMacroInvocationsAnswer> {
    let LookupQuestion::RustMacroInvocations {
        unit_key,
        module_path,
        macro_name,
        decided,
    } = question
    else {
        return Err(StoreError::corrupt(
            "invalid Rust macro invocation question",
        ));
    };
    let mut hash = CanonicalHasher::new(b"bifrost-rust-macro-invocations:v3");
    hash.field("unit", unit_key.as_bytes());
    hash.field("module", module_path.as_bytes());
    hash.field("name", macro_name.as_bytes());
    hash.field("decided", &[u8::from(*decided)]);
    // An invocation written with a path has no name in the evidence, so its inventory key
    // carries the empty name and stands for every such invocation of the module. No model
    // can name it, and the key must never discharge anything (#12615 puts the path in the
    // evidence). The question is unavailable without reading a row.
    if macro_name.is_empty() {
        hash.value(b"empty-name-key");
        return Ok(RustMacroInvocationsAnswer {
            digest: StableDigest::from_array(hash.finish()),
            invocations: Vec::new(),
            occurrences: None,
        });
    }
    let mut statement = conn.prepare_cached(SQL)?;
    let mut rows = statement.query(params![
        unit_key.as_bytes().as_slice(),
        module_path.as_ref(),
        macro_name.as_ref(),
        decided
    ])?;
    let mut invocations = Vec::new();
    let mut occurrences: Option<u32> = None;
    let mut missing_anchor = false;
    while let Some(row) = rows.next()? {
        hash.value(b"row");
        for column in 0..9 {
            match row.get_ref(column)? {
                ValueRef::Null => hash.value(b"null"),
                ValueRef::Integer(value) => hash.value(&value.to_be_bytes()),
                ValueRef::Text(value) | ValueRef::Blob(value) => hash.value(value),
                ValueRef::Real(_) => unreachable!("invocation facts contain no real values"),
            }
        }
        // A row without a reference is the selected unit alone: the key is absent.
        let Some(published) = row.get::<_, Option<u32>>(2)? else {
            continue;
        };
        assert!(
            occurrences.is_none_or(|known| known == published),
            "one key has one published count of sites"
        );
        occurrences = Some(published);
        if let Some(name) = row.get::<_, Option<String>>(4)? {
            invocations.push(RustMacroInvocation {
                relative_path: row.get(0)?,
                macro_name: name,
                start_byte: row.get(5)?,
                end_byte: row.get(6)?,
                private_module_route: row
                    .get::<_, Option<String>>(8)?
                    .is_some_and(|v| v != "public"),
            });
        } else {
            missing_anchor = true;
        }
    }
    hash.value(if occurrences.is_some() {
        b"published".as_slice()
    } else {
        b"unavailable".as_slice()
    });
    // Every published site must have its anchor; otherwise the obligation stays unanchored.
    if missing_anchor || occurrences.is_none_or(|count| count as usize != invocations.len()) {
        invocations.clear();
    }
    Ok(RustMacroInvocationsAnswer {
        digest: StableDigest::from_array(hash.finish()),
        invocations,
        occurrences,
    })
}

impl AnalyzerStore {
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_macro_invocations_answer(
        &self,
        snapshots: &WorkspaceSnapshots,
        question: &LookupQuestion,
        cancellation: &CancellationToken,
    ) -> Result<RustMacroInvocationsAnswer> {
        let conn = self.read_conn_for_workspace(snapshots)?;
        super::resolution::with_resolution_read_progress_handler(&conn, cancellation, |conn| {
            read(conn, question)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::resolution_operation::foreign_inventory_question;
    use super::super::resolution_typed::own_inventory_macro_gaps;
    use super::*;
    use crate::analyzer::resolution::SemanticId;
    use serde_json::json;

    /// The persisted tables the own reader joins, with one named invocation (occurrence 8) and
    /// no head row for the path-written one (occurrence 9), which is how the producer stores it.
    fn own_connection() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE source_rust_macro_invocations(
               blob_id, occurrence_id, macro_name, start_byte, end_byte);
             INSERT INTO source_rust_macro_invocations VALUES(1,8,'named',10,20);
             CREATE TABLE source_rust_item_macro_expansions(
               blob_id, invocation_occurrence_id, invocation_start_byte, invocation_end_byte);
             CREATE TABLE source_rust_module_scopes(blob_id, ordinal, declaration_id);
             CREATE TABLE source_rust_module_declarations(blob_id, declaration_id);
             CREATE TABLE source_declarations(blob_id, declaration_id, start_byte, end_byte);
             CREATE TABLE source_rust_declaration_properties(blob_id, declaration_id, visibility);
             CREATE TEMP TABLE selected_resolution_mounts(
               blob_id, storage_language, persisted_relative_path);
             INSERT INTO temp.selected_resolution_mounts VALUES(1,'rust','src/lib.rs');",
        )
        .unwrap();
        conn
    }

    fn evidence(occurrence: u32, macro_field: Option<serde_json::Value>) -> String {
        let mut item = json!({
            "reason": "UnsupportedMacroGeneratedModule",
            "member_blob": 1,
            "invocation_occurrence": occurrence,
        });
        if let Some(value) = macro_field {
            item["macro"] = value;
        }
        json!({"evidence": [item]}).to_string()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15655: a path-written macro invocation has no head row, so its inventory evidence \
         names no macro; the own reader raised an integrity error instead of the empty-name key"
    )]
    fn own_reader_decodes_a_null_macro_name_as_the_unanchored_empty_key() {
        let conn = own_connection();
        let semantic = SemanticId::local(0, 1);
        own_inventory_macro_gaps(&conn, &evidence(9, None), semantic)
            .expect_err("an absent macro name is malformed evidence");
        let macro_field = Some(serde_json::Value::Null);
        let gaps = own_inventory_macro_gaps(&conn, &evidence(9, macro_field), semantic)
            .expect("a null macro name is the documented empty-name key");
        let [gap] = gaps.as_slice() else {
            panic!("one obligation per evidence item: {gaps:?}");
        };
        assert_eq!(gap.macro_name, "");
        assert!(gap.anchor.is_none(), "{gap:?}");
        let gaps =
            own_inventory_macro_gaps(&conn, &evidence(8, Some(json!("named"))), semantic).unwrap();
        let [gap] = gaps.as_slice() else {
            panic!("{gaps:?}");
        };
        assert_eq!(gap.macro_name, "named");
        let anchor = gap.anchor.as_ref().expect("a named invocation is anchored");
        assert_eq!(
            (
                anchor.relative_path.as_str(),
                anchor.start_byte,
                anchor.end_byte
            ),
            ("src/lib.rs", 10, 20)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15655: the foreign decoder required a string macro name, so a path-written invocation \
         owned by another unit failed the whole native batch"
    )]
    fn foreign_reader_decodes_a_null_macro_name_as_the_unavailable_empty_key() {
        let item = |name: serde_json::Value, macro_field: Option<serde_json::Value>| {
            let mut item = json!({
                "reason": "UnsupportedMacroGeneratedModule",
                "kind": "macro_invocation", "namespace": "macro", "origin": "invocation",
                "unit_key": "00".repeat(32), "module_path": "crate",
                "name": name, "decided": false,
            });
            if let Some(value) = macro_field {
                item["macro"] = value;
            }
            item
        };
        let conn = own_connection();
        let mut absent = item(serde_json::Value::Null, Some(serde_json::Value::Null));
        absent.as_object_mut().unwrap().remove("name");
        foreign_inventory_question(&absent, "detail")
            .expect_err("an absent name is malformed evidence");
        let item = item(serde_json::Value::Null, Some(serde_json::Value::Null));
        let (question, macro_name) = foreign_inventory_question(&item, "detail")
            .expect("a null macro name is the documented empty-name key");
        assert_eq!(macro_name, "");
        let answer = read(&conn, &question).unwrap();
        assert!(answer.invocations.is_empty());
        assert_eq!(
            answer.occurrences, None,
            "the empty key is never a count of zero"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15655: the own reader extracted $.macro as text, so a structured value was accepted \
         as the macro name"
    )]
    fn a_non_string_macro_name_fails_closed() {
        let conn = own_connection();
        let semantic = SemanticId::local(0, 1);
        own_inventory_macro_gaps(&conn, &evidence(9, Some(json!(7))), semantic)
            .expect_err("a numeric macro name is malformed evidence");
        own_inventory_macro_gaps(&conn, &evidence(9, Some(json!(["a"]))), semantic)
            .expect_err("a structured macro name is malformed evidence");
        let item = json!({
            "kind": "macro_invocation", "namespace": "macro", "origin": "invocation",
            "unit_key": "00".repeat(32), "module_path": "crate",
            "name": 7, "macro": 7, "decided": false,
        });
        foreign_inventory_question(&item, "detail")
            .expect_err("a numeric macro name is malformed evidence");
    }
}
