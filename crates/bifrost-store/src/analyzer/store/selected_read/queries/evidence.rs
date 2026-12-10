//! Selected dependency evidence identity for bound verification.
use super::super::{NonEmpty, SelectedDependency};
use crate::analyzer::Language;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EvidenceSelection {
    pub language: Language,
    pub snapshot: crate::analyzer::store::WorkspaceSnapshotId,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EvidencePaths {
    pub selection: EvidenceSelection,
    pub digest: crate::analyzer::semantic::ids::StableDigest,
}

fn evidence_dependency(
    params: &EvidenceSelection,
    digest: crate::analyzer::semantic::ids::StableDigest,
) -> SelectedDependency {
    use crate::analyzer::read_ledger::{FactSubject, LookupQuestion, WorkspaceFactFamily};
    SelectedDependency::WorkspaceFactDigest {
        question: Box::new(LookupQuestion::WorkspaceFact {
            family: WorkspaceFactFamily::SelectedDependencyEvidence,
            language: params.language,
            subject: FactSubject::Whole,
        }),
        digest,
    }
}

selected_queries! {
    selection SelectedEvidenceLocalPaths {
        params:EvidencePaths, answer:Option<Vec<String>>,
        sql:"SELECT local.build_file, json_extract(local.conditions,'$.present'), local.id, json_extract(local.conditions,'$.path'), json_extract(local.conditions,'$.oid') FROM dependency_evidence_selections selection JOIN dependency_evidence_sets derived ON derived.set_id=selection.set_id AND derived.reclaiming=0 JOIN dependency_evidence_sets acquired ON acquired.workspace_id=selection.workspace_id AND acquired.lang=selection.lang AND acquired.generation=selection.generation AND acquired.reclaiming=0 AND acquired.input_digest=?5 || substr(derived.input_digest,-64) JOIN dependency_file_evidence header ON header.set_id=acquired.set_id AND header.id='header' LEFT JOIN dependency_file_evidence local ON local.set_id=acquired.set_id AND local.id>='local/' AND local.id<'local0' WHERE selection.workspace_id=?1 AND selection.lang=?2 AND selection.generation=?3 AND selection.revision=?4 AND substr(derived.input_digest,1,length(?6))=?6 AND length(derived.input_digest)=length(?6)+129 AND substr(derived.input_digest,length(?6)+65,1)=':' ORDER BY local.id",
        read:|statement:&mut rusqlite::Statement<'_>,params:&EvidencePaths| {
            let snapshot=&params.selection.snapshot;
            let acquired=format!("{}:",brokk_bifrost_core::cache_gc::RUST_ACQUIRED_CARGO_CONFIG_FAMILY);
            let derived=format!("{}:",brokk_bifrost_core::cache_gc::RUST_CARGO_BOUND_EVIDENCE_FAMILY);
            let mut rows=statement.query(rusqlite::params![snapshot.workspace_id.as_str(),snapshot.lang,snapshot.generation.get(),snapshot.revision,acquired,derived])?;
            let mut paths=None;
            while let Some(row)=rows.next()? {
                let values=paths.get_or_insert_with(Vec::new);
                let path:Option<String>=row.get(0)?;
                let id:Option<String>=row.get(2)?;
                if let Some(id)=id {
                    let Some(path)=path else { return Ok(None); };
                    let present:Option<bool>=row.get(1)?;
                    let recorded_path:Option<String>=row.get(3)?;
                    let oid:Option<String>=row.get(4)?;
                    let normalize=|value:&str| {
                        let input=std::path::Path::new(value);
                        if value.is_empty() || input.components().any(|part| !matches!(part,std::path::Component::Normal(_))) { return None; }
                        let key=brokk_bifrost_core::path_utils::workspace_relative_slash_path(input);
                        // A literal backslash on Unix could be a separator on the publishing host.
                        (!key.contains('\\')).then_some(key)
                    };
                    let Some(path)=normalize(&path) else { return Ok(None); };
                    let Some(id_path)=id.strip_prefix("local/").and_then(normalize) else { return Ok(None); };
                    let Some(recorded_path)=recorded_path.as_deref().and_then(normalize) else { return Ok(None); };
                    if present.is_none() || id_path!=path || recorded_path!=path || !oid.as_deref().is_some_and(|oid|git2::Oid::from_str(oid).is_ok()) { return Ok(None); }
                    values.push(path);
                }
            }
            Ok(paths)
        },
        bytes:|answer:&Option<Vec<String>>| answer.as_ref().map_or(0,|paths|paths.iter().map(String::len).sum()),
        params_bytes:|params:&EvidencePaths|std::mem::size_of::<EvidencePaths>()+params.selection.snapshot.workspace_id.as_str().len()+params.selection.snapshot.lang.len(),
        contract:|params:&EvidencePaths,_:&Option<Vec<String>>| NonEmpty::one(evidence_dependency(&params.selection,params.digest)),
        route:|read:&super::super::SelectedRead<'_>,params:&EvidencePaths| read.execute::<SelectedEvidenceLocalPaths>(params,|answer,record_derivations| {
            if answer.is_some() { read.record_dependency(&evidence_dependency(&params.selection,params.digest),record_derivations)?; } else { read.refuse(); }
            Ok(())
        }).map(|(answer,_)|answer)
    }
    selection SelectedDependencyEvidence {
        params:EvidenceSelection, answer:Option<crate::analyzer::semantic::ids::StableDigest>,
        sql:crate::analyzer::store::dependency_file_evidence::SELECTED_SET_SQL,
        read:|statement:&mut rusqlite::Statement<'_>,params:&EvidenceSelection| {
            Ok(crate::analyzer::store::dependency_file_evidence::read_selected_set(statement,&params.snapshot)?
                .map(|(_,identity)|crate::analyzer::store::dependency_file_evidence::evidence_digest(&identity)))
        },
        bytes:|_:&Option<crate::analyzer::semantic::ids::StableDigest>|std::mem::size_of::<Option<crate::analyzer::semantic::ids::StableDigest>>(),
        params_bytes:|params:&EvidenceSelection|std::mem::size_of::<EvidenceSelection>()+params.snapshot.workspace_id.as_str().len()+params.snapshot.lang.len(),
        // The `expect` is safe only because this query has a custom `route`
        // that refuses reuse on a `None` answer before any contract is built.
        // The default recorded-selection route calls `dependencies()` for every
        // answer and would panic here, so keep the custom route.
        contract:|params:&EvidenceSelection,answer:&Option<crate::analyzer::semantic::ids::StableDigest>| NonEmpty::one(evidence_dependency(params,answer.expect("missing evidence has no receipt"))),
        route:|read:&super::super::SelectedRead<'_>,params:&EvidenceSelection| read.execute::<SelectedDependencyEvidence>(params,|answer,record_derivations| {
            if let Some(digest)=answer {
                read.record_dependency(&evidence_dependency(params,*digest),record_derivations)?;
            } else {
                read.refuse();
            }
            Ok(())
        }).map(|(answer,_)|answer)
    }
}
