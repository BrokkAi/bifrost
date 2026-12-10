//! Selected-environment absence reporting. All inventories die with the report.
use super::{
    PythonAnalyzer,
    native_request::{PythonNativeOpen, open_python_native_request},
};
use brokk_bifrost_analysis::analyzer::languages::DeadCodeCoverage;
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::store::{Result, StoreError};
use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeIncompleteReason;
use brokk_bifrost_analysis::analyzer::usages::get_type::{
    TypeLookupRequest, TypeLookupStatus, resolve_type_batch,
};
use brokk_bifrost_analysis::analyzer::{CodeUnit, IAnalyzer, ProjectFile};
use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;
use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::PythonSelectedOperation;
pub(super) fn reason_is_scope(reason: &EdgeIncompleteReason) -> bool {
    matches!(reason, EdgeIncompleteReason::UsageAnalysisFailed { reason_kind, .. }
        if super::query_reason_is_scope(reason_kind))
}

pub(super) fn usage_result(result: FuzzyResult) -> FuzzyResult {
    let FuzzyResult::Incomplete {
        hits_by_overload,
        unproven_by_overload,
        unproven_total_by_overload,
        mut diagnostics,
    } = result
    else {
        return result;
    };
    // Writes do not constitute reads. Scope obligations remain stated once in
    // the report. All reference-attributable losses and limits stay untouched.
    diagnostics.retain(|diagnostic| !super::query_reason_is_scope(&diagnostic.reason_kind));
    if diagnostics.is_empty() {
        FuzzyResult::Success {
            hits_by_overload,
            unproven_by_overload,
            unproven_total_by_overload,
        }
    } else {
        FuzzyResult::Incomplete {
            hits_by_overload,
            unproven_by_overload,
            unproven_total_by_overload,
            diagnostics,
        }
    }
}

pub(super) fn coverage(
    analyzer: &dyn IAnalyzer,
    candidates: &[CodeUnit],
) -> Result<DeadCodeCoverage> {
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer)
        .ok_or_else(|| StoreError::new("selected Python analyzer unavailable"))?;
    let cancellation = CancellationToken::default();
    let request = match open_python_native_request(python, &cancellation)? {
        PythonNativeOpen::Ready(request) => request,
        PythonNativeOpen::Unavailable { kind, message } => {
            return Err(StoreError::new(format!("{kind}: {message}")));
        }
        PythonNativeOpen::Cancelled => {
            return Err(StoreError::new("selected Python coverage cancelled"));
        }
    };
    let Some((obligations, _)) = (&*request.operation as &dyn PythonSelectedOperation<'_>)
        .python_graph_input_evidence(&request.environment, &cancellation)?
    else {
        return Err(StoreError::new(
            "python_environment_unavailable: the selected environment no longer matches the selected files",
        ));
    };
    let components = obligations
        .iter()
        .filter(|label| {
            label.starts_with("python_environment_open:")
                || label.starts_with("python_unknown_placement:")
        })
        .cloned()
        .collect::<Vec<_>>();
    let mut coverage = DeadCodeCoverage {
        note: Some(format!(
            "Python absence and usage counts are relative to the selected environment; open components: {components:?}. Dynamic receiver mutation alone does not constitute a usage."
        )),
        ..Default::default()
    };
    // Unknown names nominate no reverse targets. Ask the retained source
    // inventory directly, including for fields handled by precise reverse.
    // effect=0 is a read; writes/deletes are deliberately not included.
    let reads = (&*request.operation as &dyn PythonSelectedOperation<'_>)
        .inventory()
        .python_unknown_name_reads(request.environment.summary)?;
    for read in reads {
        let (path, start, end, name_kind, prefixes) = (
            read.persisted_relative_path,
            read.start_byte,
            read.end_byte,
            read.name_kind,
            read.names,
        );
        let file = ProjectFile::new(analyzer.project().root(), &path);
        let source = python.indexed_source(&file).ok_or_else(|| {
            StoreError::new(format!("unknown-name read source unavailable: {file}"))
        })?;
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("Python grammar");
        let tree = parser.parse(source.as_str(), None).ok_or_else(|| {
            StoreError::new(format!("unknown-name read parse unavailable: {file}"))
        })?;
        let call = tree.root_node().descendant_for_byte_range(start, end);
        let receiver = call
            .filter(|node| node.kind() == "call")
            .and_then(|call| call.child_by_field_name("arguments"))
            .and_then(|arguments| arguments.named_child(0));
        let types = receiver.map(|receiver| {
            resolve_type_batch(
                analyzer,
                vec![TypeLookupRequest {
                    file: file.clone(),
                    source: Some(std::sync::Arc::new(source.clone())),
                    line: None,
                    column: None,
                    start_byte: Some(receiver.start_byte()),
                    end_byte: Some(receiver.end_byte()),
                }],
            )
            .pop()
            .expect("one receiver lookup")
        });
        // A closed class type excludes module objects in this selected type
        // interpretation. Keep every class member possible: a nominal receiver
        // may have a subtype combining otherwise unrelated owners by multiple
        // inheritance. Unknown receivers exclude neither classes nor modules.
        let owners = types
            .filter(|(_, gap)| gap.is_none())
            .map(|(answer, _)| answer)
            .filter(|answer| answer.status == TypeLookupStatus::Resolved && answer.types.len() == 1)
            .and_then(|answer| {
                let definitions = &answer.types[0].definitions;
                (definitions.len() == 1
                    && definitions[0].is_class()
                    && !definitions[0].is_synthetic())
                .then(|| definitions[0].clone())
            });
        for candidate in candidates {
            if name_kind == 1
                && !prefixes
                    .iter()
                    .any(|prefix| candidate.terminal_name().starts_with(prefix))
            {
                continue;
            }
            let could_reach = owners.as_ref().is_none_or(|_| {
                analyzer
                    .parent_of(candidate)
                    .is_some_and(|owner| owner.is_class())
            });
            if could_reach {
                coverage.vetoes.entry(candidate.declaration_id()).or_insert_with(|| format!(
                    "python_unknown_member_name read at {path}:{start}..{end} can reach this declaration's owner"));
            }
        }
        if coverage.vetoes.len() == candidates.len() {
            break;
        }
    }
    Ok(coverage)
}
