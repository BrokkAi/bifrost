//! Registered jvm selected queries.
use super::super::{NonEmpty, SelectedDependency};
use crate::analyzer::Language;
use crate::analyzer::store::resolution_prepare::resolution_rows::namespace_from_code;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct JvmSourceSetProbe {
    pub context: i64,
    pub file_version: Option<i64>,
    pub path: String,
}

pub const JVM_SOURCE_SET_SQL: &str = r#"
SELECT DISTINCT project_id, role FROM (
SELECT project_id, role FROM main.jvm_selected_source_root_files
WHERE ?2 IS NOT NULL AND context_id=?1 AND source_file_version_id=?2
UNION ALL
SELECT r.project_id, r.role FROM main.jvm_selected_source_files AS f
CROSS JOIN main.jvm_selected_source_root_files AS r
  ON r.context_id=f.context_id AND r.source_file_version_id=f.file_version_id
WHERE ?2 IS NULL AND f.context_id=?1 AND f.rel_path=?3
)
ORDER BY project_id, role
"#;

/// One name-keyed reverse gap probe: the gaps of the selected mounts of one
/// storage language whose lookup identity is `identity`, and the persisted
/// origin codes that probe is allowed to match.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct JvmGapProbe {
    pub storage_language: &'static str,
    pub identity: i64,
    pub origins: Vec<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct JvmGapProbes {
    pub probes: Vec<JvmGapProbe>,
    /// The semantic languages of the probed mounts: what the read depends on.
    pub languages: Vec<Language>,
    /// Every persisted origin code this build can decode. A row carrying any
    /// other code is read back as unreadable rather than filtered out.
    pub known_origins: Vec<i64>,
}

/// One mount's gap row. `reason` and `origin` are absent when the gap's reason
/// row is missing or the mount's bundle is not completely published.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct JvmGapRow {
    pub ordinal: u32,
    pub blob_id: i64,
    pub reason: Option<u32>,
    pub origin: Option<i64>,
}

/// Every selected mount of a probed storage language holds its gaps in
/// `resolution_gaps`; rows differing only in `gap` are distinct primary keys,
/// so gaps of different origins on one key coexist and each keeps its reason.
/// A row is kept when its reason is missing, when its origin is one the probe
/// matches, or when its origin is not a code this build knows. The last two
/// branches are split on purpose: filtering unknown codes out here would turn
/// a corrupt or newer row into a false complete. A mount whose bundle is not
/// completely published reads as an unreadable row. The join order is fixed
/// (probe, mount, gap) so each (mount, key) is one probe of the gap table's
/// primary key; left free, the planner starts from every covers-6 row of the
/// store.
pub const JVM_NAME_KEYED_GAP_SQL: &str = r#"
SELECT mount.mount_ordinal, mount.blob_id, gap.reason, reason.origin
FROM json_each(?1) AS probe
CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.storage_language=probe.value->>0
CROSS JOIN main.resolution_gaps AS gap
  ON gap.blob_id=mount.blob_id AND gap.covers=6 AND gap.subject=-1
 AND gap.lookup=probe.value->>1
LEFT JOIN main.resolution_gap_reasons AS reason
  ON reason.blob_id=gap.blob_id AND reason.reason=gap.reason
WHERE reason.origin IS NULL
   OR reason.origin IN (SELECT value FROM json_each(probe.value->2))
   OR reason.origin NOT IN (SELECT value FROM json_each(?2))
UNION ALL
SELECT mount.mount_ordinal, mount.blob_id, NULL, NULL
FROM temp.selected_resolution_mounts AS mount
WHERE mount.storage_language IN (SELECT value->>0 FROM json_each(?1))
  AND NOT EXISTS(
    SELECT 1 FROM main.resolution_fragment_interiors AS interior
    WHERE interior.blob_id=mount.blob_id AND interior.lang=mount.storage_language
      AND interior.semantic_language=mount.semantic_language
      AND interior.producer_epoch=mount.producer_epoch
      AND interior.interior_digest=mount.interior_digest
      AND interior.publication_state='complete'
  )
"#;

/// The definitions whose bound namespaces are wanted: (mount ordinal, blob-local
/// semantic key) of each member of a target family.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct JvmDefinitionProbes {
    pub definitions: Vec<(u32, u32)>,
    /// The semantic languages of those definitions: what the read depends on.
    pub languages: Vec<Language>,
}

/// One namespace a definition's source declaration binds.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct JvmDefinitionBinding {
    pub ordinal: u32,
    pub semantic_key: u32,
    pub namespace: ResolutionNamespace,
}

/// The namespaces the producer published for each definition: the namespace of
/// its declaration identifier and every additional namespace it binds in. These
/// are the facts forward resolution binds the declared name with, so a name-keyed
/// gap that wants to reach the declaration must be keyed in one of them.
pub const JVM_DEFINITION_NAMESPACES_SQL: &str = r#"
SELECT member.value->>0, member.value->>1, site.namespace, NULL
FROM json_each(?1) AS member
CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=member.value->>0
CROSS JOIN main.resolution_semantic_sites AS semantic
  ON semantic.blob_id=mount.blob_id AND semantic.semantic_key=member.value->>1
 AND semantic.semantic_role='definition'
CROSS JOIN main.resolution_sites AS site
  ON site.blob_id=mount.blob_id AND site.site=semantic.source_site AND site.role=1
UNION ALL
SELECT member.value->>0, member.value->>1, NULL, extra.namespace
FROM json_each(?1) AS member
CROSS JOIN temp.selected_resolution_mounts AS mount
  ON mount.mount_ordinal=member.value->>0
CROSS JOIN main.resolution_additional_definition_namespaces AS extra
  ON extra.blob_id=mount.blob_id AND extra.definition_semantic_key=member.value->>1
"#;

selected_queries! {
    selection JvmSourceSet {
        params: JvmSourceSetProbe, answer: Vec<(i64, String)>,
        sql: JVM_SOURCE_SET_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, params: &JvmSourceSetProbe| {
            let mut rows = statement.query(rusqlite::params![params.context, params.file_version, params.path])?;
            let mut found = Vec::new();
            while let Some(row) = rows.next()? {
                found.push((row.get(0)?, row.get(1)?));
            }
            Ok(found)
        },
        bytes: |answer: &Vec<(i64, String)>| answer.iter().map(|(_, role)| std::mem::size_of::<(i64, String)>() + role.len()).sum(),
        params_bytes: |params: &JvmSourceSetProbe| std::mem::size_of::<JvmSourceSetProbe>() + params.path.len(),
        contract: |_: &JvmSourceSetProbe, _: &Vec<(i64, String)>| NonEmpty::one(SelectedDependency::Scope {
            languages: vec![Language::Java, Language::Kotlin, Language::Scala].into_boxed_slice(),
        })
    }
    selection JvmDefinitionNamespaces {
        params: JvmDefinitionProbes, answer: Vec<JvmDefinitionBinding>,
        sql: JVM_DEFINITION_NAMESPACES_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, params: &JvmDefinitionProbes| {
            let definitions = serde_json::to_string(
                &params
                    .definitions
                    .iter()
                    .map(|(ordinal, key)| serde_json::json!([ordinal, key]))
                    .collect::<Vec<_>>(),
            )
            .expect("definition probes serialize as JSON");
            let mut rows = statement.query([definitions])?;
            let mut bindings = Vec::new();
            while let Some(row) = rows.next()? {
                let namespace = match (row.get::<_, Option<i64>>(2)?, row.get::<_, Option<String>>(3)?) {
                    (Some(code), None) => namespace_from_code(code)?,
                    (None, Some(label)) => ResolutionNamespace::from_label(&label).ok_or_else(|| {
                        super::super::SelectedReadError::corrupt(format!(
                            "a stored definition namespace label is unknown: {label}"
                        ))
                    })?,
                    _ => {
                        return Err(super::super::SelectedReadError::corrupt(
                            "a definition namespace row names no namespace",
                        ));
                    }
                };
                bindings.push(JvmDefinitionBinding {
                    ordinal: row.get(0)?,
                    semantic_key: row.get(1)?,
                    namespace,
                });
            }
            Ok(bindings)
        },
        bytes: |answer: &Vec<JvmDefinitionBinding>| answer.len() * std::mem::size_of::<JvmDefinitionBinding>(),
        params_bytes: |params: &JvmDefinitionProbes| {
            std::mem::size_of::<JvmDefinitionProbes>() + params.definitions.len() * 8
        },
        contract: |params: &JvmDefinitionProbes, _: &Vec<JvmDefinitionBinding>| NonEmpty::one(SelectedDependency::Scope {
            languages: params.languages.clone().into_boxed_slice(),
        })
    }
    selection JvmNameKeyedGaps {
        params: JvmGapProbes, answer: Vec<JvmGapRow>,
        sql: JVM_NAME_KEYED_GAP_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, params: &JvmGapProbes| {
            let probes = serde_json::to_string(
                &params
                    .probes
                    .iter()
                    .map(|probe| serde_json::json!([probe.storage_language, probe.identity, probe.origins]))
                    .collect::<Vec<_>>(),
            )
            .expect("gap probes serialize as JSON");
            let known = serde_json::to_string(&params.known_origins)
                .expect("known gap origins serialize as JSON");
            let mut rows = statement.query([probes, known])?;
            let mut gaps = Vec::new();
            while let Some(row) = rows.next()? {
                gaps.push(JvmGapRow {
                    ordinal: row.get(0)?,
                    blob_id: row.get(1)?,
                    reason: row.get(2)?,
                    origin: row.get(3)?,
                });
            }
            Ok(gaps)
        },
        bytes: |answer: &Vec<JvmGapRow>| answer.len() * std::mem::size_of::<JvmGapRow>(),
        params_bytes: |params: &JvmGapProbes| {
            std::mem::size_of::<JvmGapProbes>()
                + params
                    .probes
                    .iter()
                    .map(|probe| std::mem::size_of::<JvmGapProbe>() + probe.origins.len() * 8)
                    .sum::<usize>()
                + params.known_origins.len() * 8
        },
        contract: |params: &JvmGapProbes, _: &Vec<JvmGapRow>| NonEmpty::one(SelectedDependency::Scope {
            languages: params.languages.clone().into_boxed_slice(),
        })
    }
}
