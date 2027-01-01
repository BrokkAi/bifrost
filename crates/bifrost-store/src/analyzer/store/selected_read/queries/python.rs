//! Registered Python selected queries.
use super::super::{NonEmpty, SelectedDependency};
use crate::analyzer::Language;
use brokk_bifrost_semantic::analyzer::semantic::derivation::{
    DerivationKindId, DerivationQuestion,
};
use rusqlite::params;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PythonOpenSiteKey {
    pub mount: u32,
    pub start: i64,
    pub end: i64,
    pub member_code: i64,
    pub expected_spelling: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PythonDefinitionKey {
    pub mount: u32,
    pub definition_semantic_key: i64,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PythonMountIdentifierKey {
    pub mount: u32,
    pub identifier: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PythonFieldPropertyKey {
    pub mount: u32,
    pub definition_semantic_key: i64,
    pub target: brokk_bifrost_core::analyzer::model::CodeUnit,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PythonMountAnchorKey {
    pub mount: u32,
    pub file: brokk_bifrost_core::analyzer::model::ProjectFile,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PythonUnitKey {
    pub mount: u32,
    pub unit: i64,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PythonUnitSegmentsKey {
    pub mount: u32,
    pub unit: i64,
    pub count: usize,
    pub bytes: usize,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PythonUnitExactIdentityKey {
    pub mount: u32,
    pub unit: i64,
    pub target: brokk_bifrost_core::analyzer::model::CodeUnit,
    pub prefix_len: usize,
}

pub type PythonUnitScalar = (
    i64,
    i64,
    u8,
    Option<i64>,
    Option<i64>,
    i64,
    i64,
    Option<i64>,
);

pub(crate) const PYTHON_DEFINITION_DECLARATION_RANGE_SQL: &str = "SELECT declaration.start_byte, declaration.end_byte FROM temp.selected_resolution_mounts AS mount CROSS JOIN main.resolution_fragment_interiors AS interior ON interior.blob_id=mount.blob_id AND interior.lang=mount.storage_language AND interior.semantic_language=mount.semantic_language AND interior.producer_epoch=mount.producer_epoch AND interior.interior_digest=mount.interior_digest AND interior.publication_state='complete' CROSS JOIN main.source_fact_manifests AS source ON source.blob_id=interior.blob_id AND source.publication_state='complete' CROSS JOIN main.resolution_semantic_sites AS semantic ON semantic.blob_id=interior.blob_id AND semantic.semantic_role='definition' AND semantic.semantic_key=?2 CROSS JOIN main.source_native_declaration_bridges AS bridge ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site CROSS JOIN main.source_declarations AS declaration ON declaration.blob_id=bridge.blob_id AND declaration.declaration_id=bridge.declaration_id WHERE mount.mount_ordinal=?1 AND declaration.name_occurrence_id IS NOT NULL";
pub(crate) const PYTHON_OPEN_MEMBER_SITE_ROUTES_SQL: &str = "SELECT semantic.semantic_key,site.site_kind,site.unqualified,lookup_name.spelling,route_lookup.spelling,route_source.spelling,EXISTS(SELECT 1 FROM main.python_member_operations op WHERE op.blob_id=site.blob_id AND op.callee_reference=site.site) FROM temp.selected_resolution_mounts mount CROSS JOIN main.resolution_sites site INDEXED BY resolution_sites_reference_range ON site.blob_id=mount.blob_id AND site.start_byte=?2 AND site.end_byte=?3 AND site.role=0 LEFT JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=site.blob_id AND semantic.source_site=site.site AND semantic.semantic_role='reference' LEFT JOIN main.resolution_reference_lookup_identities lookup ON lookup.blob_id=semantic.blob_id AND lookup.semantic_key=semantic.semantic_key LEFT JOIN main.resolution_identities lookup_name ON lookup_name.id=lookup.identity_id LEFT JOIN main.resolution_qualified_routes route ON route.blob_id=semantic.blob_id AND route.reference=semantic.semantic_key LEFT JOIN main.resolution_identities route_lookup ON route_lookup.id=route.lookup LEFT JOIN main.resolution_identities route_source ON route_source.id=route.source_lookup WHERE mount.mount_ordinal=?1";
pub(crate) const PYTHON_CLASS_BODY_FIELD_PROPERTY_SQL: &str = "SELECT prop.member_kind,prop.member_access,prop.member_name,scope.scope_kind FROM temp.selected_resolution_mounts mount CROSS JOIN main.resolution_member_owner_properties prop ON prop.blob_id=mount.blob_id AND prop.definition_semantic_key=?2 LEFT JOIN main.resolution_member_scope_properties scope ON scope.blob_id=prop.blob_id AND scope.definition_semantic_key=prop.owner_definition_semantic_key AND scope.scope_head_node_key=prop.owner_scope_head_node_key WHERE mount.mount_ordinal=?1";
pub(crate) const PYTHON_DEFINITION_MOUNT_INTERIOR_READY_SQL: &str = "SELECT interior.blob_id FROM temp.selected_resolution_mounts mount CROSS JOIN main.resolution_fragment_interiors interior ON interior.blob_id=mount.blob_id AND interior.lang=mount.storage_language AND interior.semantic_language=mount.semantic_language AND interior.producer_epoch=mount.producer_epoch AND interior.interior_digest=mount.interior_digest AND interior.publication_state='complete' CROSS JOIN main.resolution_producer_epochs producer ON producer.lang=interior.lang AND producer.producer_epoch=interior.producer_epoch WHERE mount.mount_ordinal=?1";
pub(crate) const PYTHON_CLAIMED_NAMED_DEFINITION_KEYS_SQL: &str = "SELECT unit.unit_key,direct.definition_semantic_key FROM temp.selected_resolution_mounts mount CROSS JOIN main.code_units unit INDEXED BY idx_code_units_lang_identifier ON unit.lang='python' AND unit.identifier=?2 AND unit.blob_id=mount.blob_id AND unit.in_declarations=1 CROSS JOIN main.resolution_definition_unit_crosswalks direct ON direct.blob_id=unit.blob_id AND direct.unit_key=unit.unit_key WHERE mount.mount_ordinal=?1 LIMIT 4097";
pub(crate) const PYTHON_UNCLAIMED_NAMED_DEFINITION_KEYS_SQL: &str = "SELECT unit.unit_key,semantic.semantic_key FROM temp.selected_resolution_mounts mount CROSS JOIN main.code_units unit INDEXED BY idx_code_units_lang_identifier ON unit.lang='python' AND unit.identifier=?2 AND unit.blob_id=mount.blob_id AND unit.in_declarations=1 CROSS JOIN main.source_declaration_units link ON link.blob_id=unit.blob_id AND link.unit_key=unit.unit_key CROSS JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=link.blob_id AND bridge.declaration_id=link.declaration_id CROSS JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.mount_ordinal=?1 AND NOT EXISTS(SELECT 1 FROM main.resolution_definition_unit_crosswalks crosswalk WHERE crosswalk.blob_id=semantic.blob_id AND crosswalk.definition_semantic_key=semantic.semantic_key) LIMIT 4097";
pub(crate) const PYTHON_CLAIMED_NAMED_DEFINITION_KEYS_EXHAUSTIVE_SQL: &str = "SELECT unit.unit_key,direct.definition_semantic_key FROM temp.selected_resolution_mounts mount CROSS JOIN main.code_units unit INDEXED BY idx_code_units_lang_identifier ON unit.lang='python' AND unit.identifier=?2 AND unit.blob_id=mount.blob_id AND unit.in_declarations=1 CROSS JOIN main.resolution_definition_unit_crosswalks direct ON direct.blob_id=unit.blob_id AND direct.unit_key=unit.unit_key WHERE mount.mount_ordinal=?1";
pub(crate) const PYTHON_UNCLAIMED_NAMED_DEFINITION_KEYS_EXHAUSTIVE_SQL: &str = "SELECT unit.unit_key,semantic.semantic_key FROM temp.selected_resolution_mounts mount CROSS JOIN main.code_units unit INDEXED BY idx_code_units_lang_identifier ON unit.lang='python' AND unit.identifier=?2 AND unit.blob_id=mount.blob_id AND unit.in_declarations=1 CROSS JOIN main.source_declaration_units link ON link.blob_id=unit.blob_id AND link.unit_key=unit.unit_key CROSS JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=link.blob_id AND bridge.declaration_id=link.declaration_id CROSS JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.mount_ordinal=?1 AND NOT EXISTS(SELECT 1 FROM main.resolution_definition_unit_crosswalks crosswalk WHERE crosswalk.blob_id=semantic.blob_id AND crosswalk.definition_semantic_key=semantic.semantic_key)";
pub(crate) const PYTHON_MOUNT_INTERIOR_READY_SQL: &str = "SELECT 1 FROM temp.selected_resolution_mounts mount CROSS JOIN main.resolution_fragment_interiors interior ON interior.blob_id=mount.blob_id AND interior.lang=mount.storage_language AND interior.semantic_language=mount.semantic_language AND interior.producer_epoch=mount.producer_epoch AND interior.interior_digest=mount.interior_digest AND interior.publication_state='complete' CROSS JOIN main.source_fact_manifests source ON source.blob_id=interior.blob_id AND source.publication_state='complete' CROSS JOIN main.blob_meta meta ON meta.blob_id=interior.blob_id AND meta.is_complete=1 CROSS JOIN main.blobs active_blob ON active_blob.id=meta.blob_id LEFT JOIN main.analysis_epochs active_epoch ON active_epoch.lang=active_blob.lang CROSS JOIN main.source_fact_readiness visibility ON visibility.blob_id=meta.blob_id AND visibility.available=1 WHERE mount.mount_ordinal=?1 AND active_blob.generation=COALESCE(active_epoch.generation,0)";
pub(crate) const PYTHON_MOUNT_OWN_MODULE_ANCHOR_SQL: &str = "SELECT mount.file_version_id,anchor.package_name FROM temp.selected_resolution_mounts mount LEFT JOIN main.workspace_file_anchor_rows anchor ON anchor.file_version_id=mount.file_version_id AND anchor.anchor_kind='own_module' AND anchor.anchor_pop=0 WHERE mount.mount_ordinal=?1";
pub(crate) const PYTHON_UNIT_SCALAR_HEADER_SQL: &str = "SELECT unit.kind,unit.synthetic,unit.fq_anchor_kind,unit.fq_anchor_pop,unit.fq_package_tail_segments,unit.fq_segment_count,unit.fq_segment_bytes,CASE WHEN unit.signature IS NULL THEN NULL ELSE length(CAST(unit.signature AS BLOB)) END FROM temp.selected_resolution_mounts mount CROSS JOIN main.code_units unit ON unit.blob_id=mount.blob_id AND unit.unit_key=?2 WHERE mount.mount_ordinal=?1 AND unit.in_declarations=1 AND unit.exact_fqn_tail IS NOT NULL AND unit.fq_segment_count>0";
pub(crate) const PYTHON_UNIT_FQ_SEGMENTS_SQL: &str = "SELECT segments.seg_ordinal,segments.seg_kind,segments.segment FROM temp.selected_resolution_mounts mount CROSS JOIN main.code_unit_fq_segments segments NOT INDEXED ON segments.blob_id=mount.blob_id AND segments.unit_key=?2 WHERE mount.mount_ordinal=?1 ORDER BY segments.seg_ordinal";
pub(crate) const PYTHON_UNIT_EXACT_IDENTITY_SQL: &str = "SELECT unit.signature,segments.seg_ordinal,segments.seg_kind,segments.segment FROM temp.selected_resolution_mounts mount CROSS JOIN main.code_units unit ON unit.blob_id=mount.blob_id AND unit.unit_key=?2 CROSS JOIN main.code_unit_fq_segments segments NOT INDEXED ON segments.blob_id=unit.blob_id AND segments.unit_key=unit.unit_key WHERE mount.mount_ordinal=?1 ORDER BY segments.seg_ordinal";

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PythonAdmittedSpellingsKey {
    pub summary: i64,
    pub path: String,
    pub unit: [u8; 32],
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PythonImportModulesKey {
    pub summary: i64,
    pub unit: [u8; 32],
}

/// Every summary member's resolved import module names. Unplaced relative
/// routes carry an empty module and have their own caller obligation.
pub(crate) const PYTHON_IMPORT_MODULES_SQL: &str = "SELECT DISTINCT member.rel_path,imports.module_name FROM python_unit_summary_imports AS imports CROSS JOIN resolution_unit_summary_members AS member ON member.summary_id=imports.summary_id AND member.member_ordinal=imports.member_ordinal WHERE imports.summary_id=?1 AND imports.module_name<>'' ORDER BY member.rel_path,imports.module_name";

pub(crate) const PYTHON_ADMITTED_SPELLINGS_SQL: &str = "SELECT spelling.module_name FROM resolution_unit_summary_members AS member INDEXED BY resolution_unit_summary_members_path CROSS JOIN resolution_unit_summary_placements AS placement INDEXED BY resolution_unit_summary_placements_member ON placement.summary_id=member.summary_id AND placement.member_ordinal=member.member_ordinal CROSS JOIN python_unit_summary_providers AS provider ON provider.summary_id=placement.summary_id AND provider.container_path=placement.container_path CROSS JOIN python_unit_summary_spellings AS spelling INDEXED BY python_unit_summary_spellings_target ON spelling.summary_id=provider.summary_id AND spelling.target_container=provider.container_path WHERE member.rel_path=?2 AND member.summary_id=?1 AND spelling.admitted=1";

/// The attribute-name argument of a `getattr` call. The answer is the callee's
/// site and reference key, or `None` if no such call names an attribute there.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PythonGetattrNameKey {
    pub mount: u32,
    pub name_site: u32,
}

/// What a `getattr` call calls: the callee's reference key and name, and the
/// references that qualify it, such as `builtins` in `builtins.getattr`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PythonGetattrCalleeRow {
    pub callee: Option<u32>,
    pub spelling: Option<String>,
    pub qualifiers: Vec<u32>,
}

// python_member_rows stores PythonMemberForm::Getattr as form 0. The AST
// qualifier is a receiver transfer from its prefix expression.
pub(crate) const PYTHON_GETATTR_CALLEE_SQL: &str = "SELECT callee.semantic_key,name.spelling,prefix.semantic_key FROM temp.selected_resolution_mounts mount CROSS JOIN main.python_member_operations op INDEXED BY python_member_operations_name_site ON op.blob_id=mount.blob_id AND op.name_site=?2 AND op.form=0 LEFT JOIN main.resolution_semantic_sites callee ON callee.blob_id=op.blob_id AND callee.source_site=op.callee_reference AND callee.semantic_role='reference' LEFT JOIN main.resolution_reference_lookup_identities lookup ON lookup.blob_id=callee.blob_id AND lookup.semantic_key=callee.semantic_key LEFT JOIN main.resolution_identities name ON name.id=lookup.identity_id LEFT JOIN main.resolution_qualified_routes route ON route.blob_id=callee.blob_id AND route.reference=callee.semantic_key LEFT JOIN main.resolution_type_transfers transfer ON transfer.blob_id=route.blob_id AND transfer.target_slot=route.qualifier_slot LEFT JOIN main.resolution_binding_projections projection ON projection.blob_id=route.blob_id AND projection.output_slot IN (route.qualifier_slot,transfer.source_slot) LEFT JOIN main.resolution_semantic_sites prefix ON prefix.blob_id=projection.blob_id AND prefix.semantic_key=projection.reference AND prefix.semantic_role='reference' WHERE mount.mount_ordinal=?1";

selected_queries! {
    selection PythonGetattrCallee {
        params: PythonGetattrNameKey, answer: Option<PythonGetattrCalleeRow>, sql: PYTHON_GETATTR_CALLEE_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &PythonGetattrNameKey| {
            let mut rows = st.query(params![p.mount,p.name_site])?;
            let mut answer: Option<PythonGetattrCalleeRow> = None;
            while let Some(row) = rows.next()? {
                let answer = match &mut answer {
                    Some(answer) => answer,
                    None => answer.insert(PythonGetattrCalleeRow { callee: row.get(0)?, spelling: row.get(1)?, qualifiers: Vec::new() }),
                };
                answer.qualifiers.extend(row.get::<_, Option<u32>>(2)?);
            }
            if let Some(answer) = &mut answer {
                answer.qualifiers.sort_unstable();
                answer.qualifiers.dedup();
            }
            Ok(answer)
        },
        bytes: |row: &Option<PythonGetattrCalleeRow>| std::mem::size_of::<Option<PythonGetattrCalleeRow>>() + row.as_ref().map_or(0, |row| row.spelling.as_ref().map_or(0, String::capacity) + row.qualifiers.capacity() * std::mem::size_of::<u32>()),
        params_bytes: |_: &PythonGetattrNameKey| std::mem::size_of::<PythonGetattrNameKey>(),
        contract: |_: &PythonGetattrNameKey, _: &Option<PythonGetattrCalleeRow>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection PythonUnitExactIdentityMatch {
        params: PythonUnitExactIdentityKey, answer: bool, sql: PYTHON_UNIT_EXACT_IDENTITY_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &PythonUnitExactIdentityKey| {
            use rusqlite::types::ValueRef;
            let mut rows = st.query(params![p.mount,p.unit])?;
            let mut expected = p.target.fq().resolved_segments().skip(p.prefix_len);
            let mut count = 0i64;
            while let Some(row) = rows.next()? {
                let signature = match p.target.signature() { Some(s) => ValueRef::Text(s.as_bytes()), None => ValueRef::Null };
                let Some((text, kind)) = expected.next() else { return Ok(false); };
                if row.get_ref(0)? != signature || row.get_ref(1)? != ValueRef::Integer(count)
                    || row.get_ref(2)? != ValueRef::Text(crate::analyzer::store::segment_kind_sql(kind).as_bytes())
                    || row.get_ref(3)? != ValueRef::Text(text.as_bytes()) { return Ok(false); }
                count += 1;
            }
            Ok(count > 0 && expected.next().is_none())
        },
        bytes: |_: &bool| std::mem::size_of::<bool>(),
        params_bytes: |_: &PythonUnitExactIdentityKey| std::mem::size_of::<PythonUnitExactIdentityKey>(),
        contract: |_: &PythonUnitExactIdentityKey, _: &bool| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection PythonUnitFqSegmentHash {
        params: PythonUnitSegmentsKey, answer: Option<u64>, sql: PYTHON_UNIT_FQ_SEGMENTS_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &PythonUnitSegmentsKey| {
            use std::hash::{Hash, Hasher};
            use rusqlite::types::ValueRef;
            let mut rows = st.query(params![p.mount,p.unit])?;
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            let mut count = 0usize;
            let mut bytes = 0usize;
            while let Some(row) = rows.next()? {
                let (ValueRef::Integer(ordinal), ValueRef::Text(kind), ValueRef::Text(segment)) = (row.get_ref(0)?,row.get_ref(1)?,row.get_ref(2)?) else { return Ok(None); };
                bytes = bytes.saturating_add(kind.len()).saturating_add(segment.len());
                if ordinal != count as i64 || count >= p.count || bytes > p.bytes { return Ok(None); }
                ordinal.hash(&mut hasher); kind.hash(&mut hasher); segment.hash(&mut hasher);
                count += 1;
            }
            if count != p.count || bytes != p.bytes { return Ok(None); }
            Ok(Some(hasher.finish()))
        },
        bytes: |_: &Option<u64>| std::mem::size_of::<Option<u64>>(),
        params_bytes: |_: &PythonUnitSegmentsKey| std::mem::size_of::<PythonUnitSegmentsKey>(),
        contract: |_: &PythonUnitSegmentsKey, _: &Option<u64>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection PythonUnitScalarHeader {
        params: PythonUnitKey, answer: Option<PythonUnitScalar>, sql: PYTHON_UNIT_SCALAR_HEADER_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &PythonUnitKey| {
            use rusqlite::types::ValueRef;
            let mut rows = st.query(params![p.mount,p.unit])?;
            let Some(row) = rows.next()? else { return Ok(None); };
            let anchor = match row.get_ref(2)? { ValueRef::Null => 0, ValueRef::Text(b"own_module") => 1, _ => 2 };
            let value = (row.get(0)?,row.get(1)?,anchor,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?,row.get(7)?);
            Ok(Some(value))
        },
        bytes: |_: &Option<PythonUnitScalar>| std::mem::size_of::<Option<PythonUnitScalar>>(),
        params_bytes: |_: &PythonUnitKey| std::mem::size_of::<PythonUnitKey>(),
        contract: |_: &PythonUnitKey, _: &Option<PythonUnitScalar>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection PythonMountOwnModuleAnchor {
        params: PythonMountAnchorKey, answer: (bool, Option<Vec<String>>), sql: PYTHON_MOUNT_OWN_MODULE_ANCHOR_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &PythonMountAnchorKey| {
            use rusqlite::types::ValueRef;
            let mut rows = st.query(params![p.mount])?;
            let Some(row) = rows.next()? else { return Ok((false, None)); };
            let published = row.get_ref(0)? != ValueRef::Null;
            let name = row.get_ref(1)?;
            if !published || name == ValueRef::Null { return Ok((published, None)); }
            let ValueRef::Text(name) = name else { return Err(crate::analyzer::store::StoreError::corrupt("invalid Python module anchor")); };
            if name.len() > p.file.rel_path().as_os_str().len().saturating_add(1) { return Err(crate::analyzer::store::StoreError::corrupt("oversized Python module anchor")); }
            let name = std::str::from_utf8(name).map_err(|_| crate::analyzer::store::StoreError::corrupt("invalid Python module anchor encoding"))?;
            let components = brokk_bifrost_python::declarations::python_module_components_from_name(&p.file, name).ok_or_else(|| crate::analyzer::store::StoreError::corrupt("published Python module is not a suffix of its mounted path"))?;
            Ok((true, Some(components)))
        },
        bytes: |value: &(bool, Option<Vec<String>>)| value.1.as_ref().map_or(0, |names| names.capacity()*std::mem::size_of::<String>() + names.iter().map(String::capacity).sum::<usize>()),
        params_bytes: |_: &PythonMountAnchorKey| std::mem::size_of::<PythonMountAnchorKey>(),
        contract: |_: &PythonMountAnchorKey, _: &(bool, Option<Vec<String>>)| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection PythonMountInteriorReady {
        params: u32, answer: bool, sql: PYTHON_MOUNT_INTERIOR_READY_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &u32| Ok(st.query(params![p])?.next()?.is_some()),
        bytes: |_: &bool| std::mem::size_of::<bool>(),
        params_bytes: |_: &u32| std::mem::size_of::<u32>(),
        contract: |_: &u32, _: &bool| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection PythonDefinitionMountInteriorReady {
        params: u32, answer: Option<i64>, sql: PYTHON_DEFINITION_MOUNT_INTERIOR_READY_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &u32| {
            let mut rows = st.query(params![p])?;
            match rows.next()? { Some(row) => Ok(Some(row.get(0)?)), None => Ok(None) }
        },
        bytes: |_: &Option<i64>| std::mem::size_of::<Option<i64>>(),
        params_bytes: |_: &u32| std::mem::size_of::<u32>(),
        contract: |_: &u32, _: &Option<i64>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection PythonClaimedNamedDefinitionKeys {
        params: PythonMountIdentifierKey, answer: Option<Vec<(i64, i64)>>, sql: PYTHON_CLAIMED_NAMED_DEFINITION_KEYS_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &PythonMountIdentifierKey| {
            let mut rows = st.query(params![p.mount, p.identifier])?;
            let mut keys = Vec::new();
            while let Some(row) = rows.next()? { if keys.len() == 4096 { return Ok(None); } keys.push((row.get(0)?, row.get(1)?)); }
            Ok(Some(keys))
        },
        bytes: |rows: &Option<Vec<(i64, i64)>>| rows.as_ref().map_or(0, |rows| rows.capacity()*std::mem::size_of::<(i64, i64)>()),
        params_bytes: |p: &PythonMountIdentifierKey| std::mem::size_of::<PythonMountIdentifierKey>() + p.identifier.capacity(),
        contract: |_: &PythonMountIdentifierKey, _: &Option<Vec<(i64, i64)>>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection PythonUnclaimedNamedDefinitionKeys {
        params: PythonMountIdentifierKey, answer: Option<Vec<(i64, i64)>>, sql: PYTHON_UNCLAIMED_NAMED_DEFINITION_KEYS_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &PythonMountIdentifierKey| {
            let mut rows = st.query(params![p.mount, p.identifier])?;
            let mut keys = Vec::new();
            while let Some(row) = rows.next()? { if keys.len() == 4096 { return Ok(None); } keys.push((row.get(0)?, row.get(1)?)); }
            Ok(Some(keys))
        },
        bytes: |rows: &Option<Vec<(i64, i64)>>| rows.as_ref().map_or(0, |rows| rows.capacity()*std::mem::size_of::<(i64, i64)>()),
        params_bytes: |p: &PythonMountIdentifierKey| std::mem::size_of::<PythonMountIdentifierKey>() + p.identifier.capacity(),
        contract: |_: &PythonMountIdentifierKey, _: &Option<Vec<(i64, i64)>>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection PythonClaimedNamedDefinitionKeysExhaustive {
        params: PythonMountIdentifierKey, answer: Vec<(i64, i64)>, sql: PYTHON_CLAIMED_NAMED_DEFINITION_KEYS_EXHAUSTIVE_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &PythonMountIdentifierKey| Ok(st.query_map(params![p.mount, p.identifier], |row| Ok((row.get(0)?, row.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<(i64, i64)>| rows.capacity()*std::mem::size_of::<(i64, i64)>(),
        params_bytes: |p: &PythonMountIdentifierKey| std::mem::size_of::<PythonMountIdentifierKey>() + p.identifier.capacity(),
        contract: |_: &PythonMountIdentifierKey, _: &Vec<(i64, i64)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection PythonUnclaimedNamedDefinitionKeysExhaustive {
        params: PythonMountIdentifierKey, answer: Vec<(i64, i64)>, sql: PYTHON_UNCLAIMED_NAMED_DEFINITION_KEYS_EXHAUSTIVE_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &PythonMountIdentifierKey| Ok(st.query_map(params![p.mount, p.identifier], |row| Ok((row.get(0)?, row.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<(i64, i64)>| rows.capacity()*std::mem::size_of::<(i64, i64)>(),
        params_bytes: |p: &PythonMountIdentifierKey| std::mem::size_of::<PythonMountIdentifierKey>() + p.identifier.capacity(),
        contract: |_: &PythonMountIdentifierKey, _: &Vec<(i64, i64)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection PythonDefinitionDeclarationRange {
        params: PythonDefinitionKey, answer: Option<(usize, usize)>, sql: PYTHON_DEFINITION_DECLARATION_RANGE_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &PythonDefinitionKey| {
            let mut rows = st.query(params![p.mount, p.definition_semantic_key])?;
            let Some(row) = rows.next()? else { return Ok(None); };
            let (start, end) = (row.get::<_, i64>(0)?, row.get::<_, i64>(1)?);
            let (Ok(start), Ok(end)) = (usize::try_from(start), usize::try_from(end)) else { return Ok(None); };
            if start > end || rows.next()?.is_some() { return Ok(None); }
            Ok(Some((start, end)))
        },
        bytes: |_: &Option<(usize, usize)>| std::mem::size_of::<Option<(usize, usize)>>(),
        params_bytes: |_: &PythonDefinitionKey| std::mem::size_of::<PythonDefinitionKey>(),
        contract: |_: &PythonDefinitionKey, _: &Option<(usize, usize)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection PythonOpenMemberSiteRoutes {
        params: PythonOpenSiteKey, answer: bool, sql: PYTHON_OPEN_MEMBER_SITE_ROUTES_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &PythonOpenSiteKey| {
            use rusqlite::types::ValueRef;
            let mut rows = st.query(params![p.mount,p.start,p.end])?;
            let mut semantic = None;
            while let Some(row) = rows.next()? {
                let ValueRef::Integer(key) = row.get_ref(0)? else { return Ok(false); };
                if semantic.is_some_and(|prior| prior != key)
                    || row.get_ref(1)? != ValueRef::Integer(p.member_code)
                    || row.get_ref(2)? != ValueRef::Integer(0)
                    || row.get_ref(3)? != ValueRef::Text(p.expected_spelling.as_bytes())
                    || row.get_ref(4)? != ValueRef::Text(p.expected_spelling.as_bytes())
                    || row.get_ref(5)? != ValueRef::Text(p.expected_spelling.as_bytes())
                    || row.get_ref(6)? != ValueRef::Integer(0)
                { return Ok(false); }
                semantic = Some(key);
            }
            Ok(semantic.is_some())
        },
        bytes: |_: &bool| std::mem::size_of::<bool>(),
        params_bytes: |p: &PythonOpenSiteKey| std::mem::size_of::<PythonOpenSiteKey>() + p.expected_spelling.capacity(),
        contract: |_: &PythonOpenSiteKey, _: &bool| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection PythonClassBodyFieldProperty {
        params: PythonFieldPropertyKey, answer: bool, sql: PYTHON_CLASS_BODY_FIELD_PROPERTY_SQL,
        read: |st: &mut rusqlite::Statement<'_>, p: &PythonFieldPropertyKey| {
            use rusqlite::types::ValueRef;
            let mut rows = st.query(params![p.mount,p.definition_semantic_key])?;
            let Some(row) = rows.next()? else { return Ok(false); };
            let matches = row.get_ref(0)? == ValueRef::Text(b"field")
                && row.get_ref(1)? == ValueRef::Text(b"type")
                && row.get_ref(2)? == ValueRef::Text(p.target.identifier().as_bytes())
                && row.get_ref(3)? == ValueRef::Text(b"type_body");
            Ok(matches && rows.next()?.is_none())
        },
        bytes: |_: &bool| std::mem::size_of::<bool>(),
        params_bytes: |_: &PythonFieldPropertyKey| std::mem::size_of::<PythonFieldPropertyKey>(),
        contract: |_: &PythonFieldPropertyKey, _: &bool| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }



    selection PythonImportModules {
        params: PythonImportModulesKey, answer: Vec<(String, String)>, sql: PYTHON_IMPORT_MODULES_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &PythonImportModulesKey| {
            Ok(statement.query_map(params![key.summary], |row| Ok((row.get(0)?, row.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<(String, String)>| rows.iter().map(|(path, module)| path.len() + module.len()).sum(),
        params_bytes: |_: &PythonImportModulesKey| std::mem::size_of::<PythonImportModulesKey>(),
        contract: |key: &PythonImportModulesKey, _: &Vec<(String, String)>| NonEmpty {
            first: SelectedDependency::Derivation { kind: DerivationKindId("derivation:unit_summary:v1"), question: Box::new(DerivationQuestion { language: Some(Language::Python), subject: Some(key.unit), rel_path: None, name: None }) },
            rest: vec![SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }],
        },
        cache_in_memo: false
    }
    selection PythonAdmittedSpellings {
        params: PythonAdmittedSpellingsKey, answer: Vec<String>, sql: PYTHON_ADMITTED_SPELLINGS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &PythonAdmittedSpellingsKey| {
            let mut rows: Vec<String> = statement.query_map(params![key.summary, key.path], |row| row.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            rows.sort();
            rows.dedup();
            Ok(rows)
        },
        bytes: |rows: &Vec<String>| rows.iter().map(String::len).sum(),
        params_bytes: |key: &PythonAdmittedSpellingsKey| std::mem::size_of::<PythonAdmittedSpellingsKey>() + key.path.len(),
        contract: |key: &PythonAdmittedSpellingsKey, _: &Vec<String>| NonEmpty {
            first: SelectedDependency::Derivation { kind: DerivationKindId("derivation:unit_summary:v1"), question: Box::new(DerivationQuestion { language: Some(Language::Python), subject: Some(key.unit), rel_path: None, name: None }) },
            rest: vec![SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }],
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: admitted spelling lookup seeks selected summary indexes"
    )]
    fn pinned_query_plans_python_admitted_spellings_in_both_statistics_states() {
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        for state in PlannerStatisticsState::BOTH {
            let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().expect("store lock");
            state.install(&conn);
            let query = crate::analyzer::store::planner_statistics::pinned_plans::pinned(
                "python_admitted_spellings",
            );
            let plan = crate::analyzer::store::planner_statistics::pinned_plans::explain_pin(
                &conn, &query,
            );
            for index in [
                "resolution_unit_summary_members_path",
                "resolution_unit_summary_placements_member",
                "python_unit_summary_spellings_target",
            ] {
                assert!(
                    plan.iter()
                        .any(|line| line.contains(index) && line.contains("SEARCH")),
                    "{state:?}: {plan:?}"
                );
            }
            assert!(
                !plan
                    .iter()
                    .any(|line| line.contains("SCAN ") || line.contains("USE TEMP B-TREE")),
                "{state:?}: {plan:?}"
            );
        }
    }
}
