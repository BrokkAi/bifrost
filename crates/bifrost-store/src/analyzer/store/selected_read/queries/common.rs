//! Recorded path selection and request-local ordinal provenance.
use super::super::RecordedMountOrdinal;
use super::super::{MountContent, NonEmpty, RecordedContent, SelectedDependency};
use crate::analyzer::Language;
use crate::analyzer::store::resolution_selection::{
    SelectedResolutionMountRecord, decode_selected_mount_record,
};
use rusqlite::{OptionalExtension, params};
use std::sync::Arc;

// The selected mount schema deliberately puts identity fields before manifest
// counts, followed by the request-local closure-member existence flag. The
// shared decoder checks the schema's manifest count vector and flag.
pub(crate) const STORAGE_MOUNT_BY_PATH_SQL: &str = "SELECT *,EXISTS(SELECT 1 FROM main.resolution_closure_members member WHERE member.blob_id=temp.selected_resolution_mounts.blob_id) FROM temp.selected_resolution_mounts WHERE storage_language=?1 AND persisted_relative_path=?2";
pub(crate) const MOUNT_BY_ORDINAL_SQL: &str = "SELECT *,EXISTS(SELECT 1 FROM main.resolution_closure_members member WHERE member.blob_id=temp.selected_resolution_mounts.blob_id) FROM temp.selected_resolution_mounts WHERE mount_ordinal=?1";
pub(crate) const MOUNT_CONTENT_BY_ORDINAL_SQL: &str = "SELECT m.blob_id,m.semantic_language,m.persisted_relative_path,m.blob_oid,b.parse_variant FROM temp.selected_resolution_mounts m JOIN main.blobs b ON b.id=m.blob_id WHERE m.mount_ordinal=?1";
pub(crate) const MOUNT_ENUMERATION_SQL: &str = "SELECT *,EXISTS(SELECT 1 FROM main.resolution_closure_members member WHERE member.blob_id=temp.selected_resolution_mounts.blob_id) FROM temp.selected_resolution_mounts WHERE storage_language=?1 ORDER BY mount_ordinal";

#[derive(Clone)]
pub struct ConsumedMount {
    pub(crate) record: Arc<SelectedResolutionMountRecord>,
    variant: brokk_bifrost_core::gitblob::ParseVariant,
}
fn ordinal_provenance(ordinal: &RecordedMountOrdinal) -> &[RecordedMountOrdinal] {
    std::slice::from_ref(ordinal)
}
fn mount_bytes(record: &SelectedResolutionMountRecord) -> usize {
    std::mem::size_of::<SelectedResolutionMountRecord>()
        + record.persisted_relative_path().len()
        + record.storage_language().len()
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MountPath {
    pub language: Language,
    pub path: Box<str>,
}
fn decode_mount(row: &rusqlite::Row<'_>) -> rusqlite::Result<MountContent> {
    let label: String = row.get(1)?;
    let language = Language::from_config_label(&label)
        .ok_or_else(|| rusqlite::Error::InvalidParameterName(label))?;
    let oid: String = row.get(3)?;
    let oid = git2::Oid::from_str(&oid).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(MountContent {
        blob_id: row.get(0)?,
        language,
        path: row.get(2)?,
        oid,
        variant: row.get(4)?,
    })
}
pub(super) fn dependency(mount: &MountContent) -> SelectedDependency {
    SelectedDependency::Path {
        language: mount.language,
        rel_path: mount.path.clone(),
        selected: Some((mount.oid, mount.variant)),
    }
}
selected_queries! {
    selection PathPresence {
        params:MountPath, answer:bool,
        sql:"SELECT CASE WHEN EXISTS(SELECT 1 FROM temp.selected_resolution_languages WHERE semantic_language=?1) THEN EXISTS(SELECT 1 FROM temp.selected_resolution_languages l CROSS JOIN temp.selected_resolution_mounts m ON m.storage_language=l.storage_language AND m.persisted_relative_path=?2 WHERE l.semantic_language=?1) END",
        read:|statement:&mut rusqlite::Statement<'_>,params:&MountPath| statement.query_row(params![params.language.config_label(),params.path.as_ref()],|row|row.get::<_,Option<bool>>(0))?.ok_or_else(||super::super::SelectedReadError::new("membership language is not selected")),
        bytes:|_:&bool|std::mem::size_of::<bool>(),
        params_bytes:|params:&MountPath|std::mem::size_of::<MountPath>()+params.path.len(),
        contract:|params:&MountPath,present:&bool| NonEmpty::one(SelectedDependency::Membership {language:params.language,rel_path:params.path.clone(),selected:*present}),
        route:|read:&super::super::SelectedRead<'_>,params:&MountPath| read.path_present(params.language, &params.path)
    }
    selection MountRecordsForLanguage {
        params:Language, answer:Vec<Arc<SelectedResolutionMountRecord>>,
        sql:MOUNT_ENUMERATION_SQL,
        read:|statement:&mut rusqlite::Statement<'_>,language:&Language| {
            let mut rows=statement.query([language.config_label()])?;
            let mut mounts=Vec::new();
            while let Some(row)=rows.next()? { mounts.push(Arc::new(decode_selected_mount_record(row)?)); }
            Ok(mounts)
        },
        bytes:|answer:&Vec<Arc<SelectedResolutionMountRecord>>| answer.iter().map(|mount|mount_bytes(mount)).sum(),
        params_bytes:|_:&Language|std::mem::size_of::<Language>(),
        contract:|language:&Language,_:&Vec<Arc<SelectedResolutionMountRecord>>| NonEmpty::one(SelectedDependency::Scope {languages:vec![*language].into_boxed_slice()})
    }
    selection MountRecordByRecordedOrdinal {
        params:RecordedMountOrdinal, answer:Arc<SelectedResolutionMountRecord>,
        sql:MOUNT_BY_ORDINAL_SQL,
        read:|statement:&mut rusqlite::Statement<'_>,ordinal:&RecordedMountOrdinal| {
            let mut rows=statement.query([ordinal.ordinal.get()])?;
            let row=rows.next()?.ok_or_else(||super::super::SelectedReadError::new("recorded ordinal has no selected mount"))?;
            Ok(Arc::new(decode_selected_mount_record(row)?))
        },
        bytes:|answer:&Arc<SelectedResolutionMountRecord>|mount_bytes(answer),
        params_bytes:|ordinal:&RecordedMountOrdinal|std::mem::size_of::<RecordedMountOrdinal>()+ordinal.receipt_bytes,
        contract:|ordinal:&RecordedMountOrdinal,_:&Arc<SelectedResolutionMountRecord>|NonEmpty::one(ordinal.dependency.clone()),
        ordinals:ordinal_provenance
    }
    selection ConsumedMountByStoragePath {
        params:MountPath, answer:Option<ConsumedMount>,
        sql:"SELECT m.*,EXISTS(SELECT 1 FROM main.resolution_closure_members member WHERE member.blob_id=m.blob_id),b.parse_variant FROM temp.selected_resolution_mounts m JOIN main.blobs b ON b.id=m.blob_id WHERE m.storage_language=?1 AND m.persisted_relative_path=?2",
        read:|statement:&mut rusqlite::Statement<'_>,params:&MountPath| {
            let mut rows=statement.query(params![params.language.config_label(),params.path.as_ref()])?;
            rows.next()?.map(|row|Ok(ConsumedMount {
                record:Arc::new(decode_selected_mount_record(row)?),
                variant:row.get(row.as_ref().column_count()-1)?,
            })).transpose()
        },
        bytes:|answer:&Option<ConsumedMount>| answer.as_ref().map_or(0,|mount|mount_bytes(&mount.record)),
        params_bytes:|params:&MountPath|std::mem::size_of::<MountPath>()+params.path.len(),
        contract:|params:&MountPath,answer:&Option<ConsumedMount>| match answer {
            Some(mount)=>NonEmpty::one(SelectedDependency::Path {language:mount.record.semantic_language(),rel_path:mount.record.persisted_relative_path().into(),selected:Some((mount.record.blob_oid(),mount.variant))}),
            None=>NonEmpty::one(SelectedDependency::Path {language:params.language,rel_path:params.path.clone(),selected:None}),
        }
    }

    selection MountByPath {
        params:MountPath, answer:Option<MountContent>,
        sql:"SELECT m.blob_id,m.semantic_language,m.persisted_relative_path,m.blob_oid,b.parse_variant FROM temp.selected_resolution_mounts m JOIN main.blobs b ON b.id=m.blob_id WHERE m.semantic_language=?1 AND m.persisted_relative_path=?2",
        read:|statement:&mut rusqlite::Statement<'_>,params:&MountPath| Ok(statement.query_row(params![params.language.config_label(),params.path.as_ref()],decode_mount).optional()?),
        bytes:|answer:&Option<MountContent>| answer.as_ref().map_or(0,|mount|std::mem::size_of::<MountContent>()+mount.path.len()),
        params_bytes:|params:&MountPath|std::mem::size_of::<MountPath>()+params.path.len(),
        contract:|params:&MountPath,answer:&Option<MountContent>| match answer {
            Some(mount)=>NonEmpty::one(dependency(mount)),
            None=>NonEmpty::one(SelectedDependency::Path {language:params.language,rel_path:params.path.clone(),selected:None}),
        },
        selection_stable: true
    }
    selection MountContentByOrdinal {
        params:u32, answer:MountContent,
        sql:MOUNT_CONTENT_BY_ORDINAL_SQL,
        read:|statement:&mut rusqlite::Statement<'_>,ordinal:&u32| Ok(statement.query_row([ordinal],decode_mount)?),
        bytes:|mount:&MountContent|std::mem::size_of::<MountContent>()+mount.path.len(),
        params_bytes:|_:&u32|std::mem::size_of::<u32>(),
        contract:|_:&u32,mount:&MountContent| NonEmpty::one(dependency(mount)),
        selection_stable: true
    }
    content BlobOid {
        params:RecordedContent, answer:String,
        sql:"SELECT blob_oid FROM main.blobs WHERE id=?1",
        read:|statement:&mut rusqlite::Statement<'_>,content:&RecordedContent|Ok(statement.query_row([content.mount.blob_id],|row|row.get(0))?),
        bytes:|answer:&String|answer.capacity(), params_bytes:|content:&RecordedContent|std::mem::size_of::<RecordedContent>()+content.mount.path.len()+content.receipt_bytes, contract:()
    }
    #[cfg(test)]
    selection SelectedViewCount {
        params:(), answer:i64, sql:"SELECT count(blob_id) FROM main.live_code_units",
        read:|statement:&mut rusqlite::Statement<'_>,_:&()|Ok(statement.query_row([],|row|row.get(0))?),
        bytes:|_:&i64|std::mem::size_of::<i64>(),
        params_bytes:|_:&()|0,
        contract:|_:&(),_:&i64|NonEmpty::one(SelectedDependency::Scope {languages:vec![Language::Rust].into_boxed_slice()})
    }

    #[cfg(test)]
    selection SelectedTempViewCount {
        params:(), answer:i64, sql:"SELECT count(blob_id) FROM temp.selected_read_authorizer_view",
        read:|statement:&mut rusqlite::Statement<'_>,_:&()|Ok(statement.query_row([],|row|row.get(0))?),
        bytes:|_:&i64|std::mem::size_of::<i64>(),
        params_bytes:|_:&()|0,
        contract:|_:&(),_:&i64|NonEmpty::one(SelectedDependency::Scope {languages:vec![Language::Rust].into_boxed_slice()})
    }

    #[cfg(test)]
    selection SelectedCteCount {
        params:(), answer:i64, sql:"WITH content AS (SELECT id FROM main.blobs) SELECT count(*) FROM content",
        read:|statement:&mut rusqlite::Statement<'_>,_:&()|Ok(statement.query_row([],|row|row.get(0))?),
        bytes:|_:&i64|std::mem::size_of::<i64>(),
        params_bytes:|_:&()|0,
        contract:|_:&(),_:&i64|NonEmpty::one(SelectedDependency::Scope {languages:vec![Language::Rust].into_boxed_slice()})
    }

    #[cfg(test)]
    selection SelectedRecursiveCount {
        params:(), answer:i64, sql:"WITH RECURSIVE ids(id) AS (SELECT min(id) FROM main.blobs UNION ALL SELECT id+1 FROM ids WHERE id<(SELECT max(id) FROM main.blobs)) SELECT count(*) FROM ids",
        read:|statement:&mut rusqlite::Statement<'_>,_:&()|Ok(statement.query_row([],|row|row.get(0))?),
        bytes:|_:&i64|std::mem::size_of::<i64>(),
        params_bytes:|_:&()|0,
        contract:|_:&(),_:&i64|NonEmpty::one(SelectedDependency::Scope {languages:vec![Language::Rust].into_boxed_slice()})
    }

    #[cfg(test)]
    selection SelectedExists {
        params:(), answer:i64, sql:"SELECT EXISTS(SELECT 1 FROM temp.selected_resolution_mounts)",
        read:|statement:&mut rusqlite::Statement<'_>,_:&()|Ok(statement.query_row([],|row|row.get(0))?),
        bytes:|_:&i64|std::mem::size_of::<i64>(),
        params_bytes:|_:&()|0,
        contract:|_:&(),_:&i64|NonEmpty::one(SelectedDependency::Scope {languages:vec![Language::Rust].into_boxed_slice()})
    }

}
