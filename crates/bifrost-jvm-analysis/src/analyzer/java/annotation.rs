//! Query-local annotation type proof.
//!
//! An annotation's type is proved by the tier that decides its written name.
//! A workspace declaration proves itself. A single-type import, or a qualified
//! name whose head is proven not to be a type in scope, fixes the qualified
//! name by the JLS even when no declaration of it is indexed; an artifact or
//! pack declaration of that name adds provenance and must be an annotation
//! type (owner decision, #3734, 2026-10-27).

use crate::analyzer::java::JavaAnalyzer;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::query_token::{QueryScope, QueryToken};

use crate::analyzer::jvm::external::QueryGapRecorder;
use crate::analyzer::jvm::external::{JvmExternalDeclarationSource, JvmExternalTypeKind};

use brokk_bifrost_core::analyzer::model::Range;

use brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_jvm::java::graph::JavaGraphSource;

pub use brokk_bifrost_analysis::analyzer::i_analyzer::{
    JavaAnnotationArtifact, JavaAnnotationTypeResolution, JavaAnnotationTypeRoute,
    JavaAnnotationTypeStatus,
};

/// Resolve the type named by exactly one annotation AST range in this snapshot.
/// This source stage deliberately does not authenticate external artifacts.
pub fn resolve_java_annotation_type(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    annotation_range: &Range,
    cancellation: &CancellationToken,
) -> JavaAnnotationTypeResolution {
    use crate::analyzer::java::annotation::JavaAnnotationTypeStatus as Status;
    if cancellation.is_cancelled() {
        return JavaAnnotationTypeResolution::gap(
            Status::Cancelled,
            "annotation resolution cancelled",
        );
    }
    let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) else {
        return JavaAnnotationTypeResolution::gap(Status::Unsupported, "Java analyzer unavailable");
    };
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let Some(prepared) = java.inner().prepared_syntax(token, file) else {
        return JavaAnnotationTypeResolution::gap(
            Status::Incomplete,
            "annotation source snapshot unavailable",
        );
    };
    if prepared.source() != source {
        return JavaAnnotationTypeResolution::gap(
            Status::Incomplete,
            "annotation source snapshot is stale",
        );
    }
    let root = prepared.tree().root_node();
    let Some(annotation) = root
        .named_descendant_for_byte_range(annotation_range.start_byte, annotation_range.end_byte)
    else {
        return JavaAnnotationTypeResolution::gap(
            Status::Unsupported,
            "annotation AST unavailable",
        );
    };
    if !matches!(annotation.kind(), "annotation" | "marker_annotation")
        || annotation.byte_range() != (annotation_range.start_byte..annotation_range.end_byte)
        || annotation.has_error()
    {
        return JavaAnnotationTypeResolution::gap(
            Status::Unsupported,
            "range does not identify one supported annotation AST",
        );
    }
    let resolution =
        brokk_bifrost_analysis::analyzer::relational_frontier::resolve_relational_frontier(
            analyzer,
            cancellation,
            |frontier| {
                let graph = JavaGraphSource {
                    token,
                    index: analyzer,
                    hierarchy: analyzer.type_hierarchy_provider(),
                    relational_definitions: frontier,
                };
                match brokk_bifrost_jvm::java::graph::annotation_owner_proof(
                    java,
                    &graph,
                    file,
                    source,
                    annotation,
                    &|| !cancellation.is_cancelled(),
                ) {
                    brokk_bifrost_jvm::java::graph::AnnotationOwnerProof::Source {
                        owner,
                        declaration_range,
                    }
                    | brokk_bifrost_jvm::java::graph::AnnotationOwnerProof::ProvenanceOnly {
                        owner,
                        declaration_range,
                    } => JavaAnnotationTypeResolution {
                        status: Status::Resolved,
                        reason: None,
                        route: Some(JavaAnnotationTypeRoute::SourceDeclaration),
                        fq_name: Some(owner.fq_name()),
                        source_declaration: Some(owner),
                        declaration_range: Some(declaration_range),
                        artifact: None,
                    },
                    brokk_bifrost_jvm::java::graph::AnnotationOwnerProof::Route {
                        components,
                        route,
                        single_import,
                    } => external_route_resolution(
                        analyzer,
                        java,
                        token,
                        file,
                        &components,
                        &route,
                        if single_import {
                            JavaAnnotationTypeRoute::SingleTypeImport
                        } else {
                            JavaAnnotationTypeRoute::QualifiedName
                        },
                    ),
                    brokk_bifrost_jvm::java::graph::AnnotationOwnerProof::Gap { kind, reason } => {
                        JavaAnnotationTypeResolution::gap(
                            match kind {
                                brokk_bifrost_jvm::java::graph::AnnotationGapKind::Incomplete => {
                                    Status::Incomplete
                                }
                                brokk_bifrost_jvm::java::graph::AnnotationGapKind::Blocked => {
                                    Status::Blocked
                                }
                                brokk_bifrost_jvm::java::graph::AnnotationGapKind::Ambiguous => {
                                    Status::Ambiguous
                                }
                                brokk_bifrost_jvm::java::graph::AnnotationGapKind::Unsupported => {
                                    Status::Unsupported
                                }
                            },
                            reason,
                        )
                    }
                }
            },
        );
    if cancellation.is_cancelled() {
        return JavaAnnotationTypeResolution::gap(
            Status::Cancelled,
            "annotation resolution cancelled",
        );
    }
    match resolution {
        RelationalFrontierOutcome::Complete(value) => value,
        RelationalFrontierOutcome::Cancelled => {
            JavaAnnotationTypeResolution::gap(Status::Cancelled, "annotation resolution cancelled")
        }
        RelationalFrontierOutcome::Failed(error) => JavaAnnotationTypeResolution::gap(
            Status::Incomplete,
            format!("annotation resolution frontier failed: {error:?}"),
        ),
    }
}

/// Resolve a route no workspace declaration reads to the qualified name it
/// spells, with the external declaration's provenance when one is indexed.
fn external_route_resolution(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    components: &[String],
    route: &[String],
    route_kind: JavaAnnotationTypeRoute,
) -> JavaAnnotationTypeResolution {
    use crate::analyzer::java::annotation::JavaAnnotationTypeStatus as Status;
    let overlay = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
    let head = if route_kind == JavaAnnotationTypeRoute::QualifiedName {
        match java.resolve_type_name_with_external(token, overlay.clone(), file, &components[0]) {
            Ok(head) => head,
            Err(_) => {
                return JavaAnnotationTypeResolution::gap(
                    Status::Incomplete,
                    "external provider not prepared",
                );
            }
        }
    } else {
        None
    };
    if let Some(head) = head {
        return JavaAnnotationTypeResolution::gap(
            Status::Incomplete,
            format!("qualified annotation head is an external type in scope: {head:?}"),
        );
    }
    let external = match java.external_declarations(overlay) {
        Ok(external) => external,
        Err(_) => {
            return JavaAnnotationTypeResolution::gap(
                Status::Incomplete,
                "external provider not prepared",
            );
        }
    };
    let recorder = QueryGapRecorder::new(java);
    let fq_name = route.join(".");
    let declared = external.get(&recorder, &fq_name);
    if declared.is_none() {
        if let Some(owner) =
            (1..route.len()).find_map(|length| external.get(&recorder, &route[..length].join(".")))
        {
            return JavaAnnotationTypeResolution::gap(
                Status::Incomplete,
                format!(
                    "external type {owner:?} owns a prefix of annotation route {fq_name}; its inherited member types are unproven"
                ),
            );
        }
        // Neither the route nor a prefix of it is declared: a final miss.
        external.record_all_gaps(&recorder);
    }
    let artifact = match declared {
        Some(declared) if declared.kind() != JvmExternalTypeKind::Annotation => {
            return JavaAnnotationTypeResolution::gap(
                Status::Unsupported,
                format!("external declaration {declared:?} of {fq_name} is not an annotation type"),
            );
        }
        Some(declared) => Some(match declared.source() {
            JvmExternalDeclarationSource::SourceJar {
                artifact_path,
                source_path,
            } => JavaAnnotationArtifact::SourceJar {
                artifact_path: artifact_path.to_string_lossy().into_owned(),
                source_path: source_path.clone(),
            },
            JvmExternalDeclarationSource::ClassFile {
                artifact_path,
                class_entry,
            } => JavaAnnotationArtifact::ClassFile {
                artifact_path: artifact_path.to_string_lossy().into_owned(),
                class_entry: class_entry.clone(),
            },
            JvmExternalDeclarationSource::SemanticPack {
                pack_id,
                declaration_id,
                ..
            } => JavaAnnotationArtifact::SemanticPack {
                pack_id: pack_id.clone(),
                declaration_id: declaration_id.clone(),
            },
        }),
        None => None,
    };
    JavaAnnotationTypeResolution {
        status: Status::Resolved,
        reason: None,
        route: Some(route_kind),
        fq_name: Some(fq_name),
        source_declaration: None,
        declaration_range: None,
        artifact,
    }
}

#[cfg(test)]
mod unprepared_tests {
    use super::*;
    use crate::analyzer::jvm::external::with_external_data_stop_for_test;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::model::Language;

    #[test]
    fn unprepared_annotation_route_returns_incomplete_without_a_target() {
        let source = "@dep.Flag class App {}";
        let project = InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let java = JavaAnalyzer::new_with_config(project.project_dyn(), Default::default());
        let file = project.file("App.java");
        let range = Range {
            start_byte: 0,
            end_byte: "@dep.Flag".len(),
            start_line: 1,
            end_line: 1,
        };
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&java);
        let result = with_external_data_stop_for_test(|| {
            resolve_java_annotation_type(&java, &file, source, &range, &CancellationToken::new())
        });
        assert_eq!(
            result.status,
            JavaAnnotationTypeStatus::Incomplete,
            "{result:?}"
        );
        assert!(result.fq_name.is_none() && result.artifact.is_none());
        assert!(scope.read_completion().is_err());
    }
}
