//! Diagnostic stability for JVM external-index producers.

use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
use brokk_bifrost_analysis::analyzer::semantic_model::ProducerDiagnostic;

#[derive(Clone, Copy)]
pub(crate) enum CodeClass {
    Gap,
    Artifact,
    Provider,
    Budget,
    Fallback,
}

#[derive(Clone, Copy)]
pub(crate) struct JvmProducerCode {
    pub code: &'static str,
    class: CodeClass,
}

macro_rules! codes {
    ($($name:ident = $code:literal => $class:ident,)+) => {
        $(pub(crate) const $name: JvmProducerCode = JvmProducerCode {
            code: $code,
            class: CodeClass::$class,
        };)+
        fn class_of(code: &str) -> Option<CodeClass> {
            match code {
                $($code => Some($name.class),)+
                _ => {
                    // measure and release keep the fail-closed SemanticEvidenceUnavailable
                    // fallback in classify and refuse class receipt reuse.
                    debug_assert!(false, "unregistered JVM producer diagnostic: {code}");
                    None
                }
            }
        }
    };
}

codes! {
    JVM_MANIFEST_PARTIAL = "jvm.manifest.partial" => Gap,
    JVM_INVENTORY_SEALED = "jvm.inventory.sealed" => Artifact,
    JAVA_ARCHIVE_ENTRY = "java.archive.entry" => Gap,
    JAVA_ARCHIVE_ENTRY_NAME = "java.archive.entry_name" => Gap,
    JAVA_ARCHIVE_ENTRY_READ = "java.archive.entry_read" => Gap,
    JAVA_ARCHIVE_INVALID = "java.archive.invalid" => Artifact,
    JAVA_ARCHIVE_NO_EXTERNAL_DECLARATIONS = "java.archive.no_external_declarations" => Artifact,
    JAVA_CLASS_UNKNOWN_CONSTANT_TAG = "java.class.unknown_constant_tag" => Artifact,
    JAVA_CLASS_INVALID = "java.class.invalid" => Artifact,
    JAVA_CLASS_MULTI_RELEASE_UNSELECTED = "java.class.multi_release_unselected" => Artifact,
    JAVA_CLASS_UNSUPPORTED_FIELD_SIGNATURE = "java.class.unsupported_field_signature" => Gap,
    JAVA_CLASS_UNSUPPORTED_METHOD_NAME = "java.class.unsupported_method_name" => Gap,
    JAVA_CLASS_UNSUPPORTED_METHOD_SIGNATURE = "java.class.unsupported_method_signature" => Gap,
    JAVA_CLASS_UNSUPPORTED_SIGNATURE = "java.class.unsupported_signature" => Gap,
    JAVA_SOURCE_ENCODING = "java.source.encoding" => Gap,
    JAVA_SOURCE_PARSE = "java.source.parse" => Gap,
    JAVA_SOURCE_INDEX_INCOMPLETE = "java.source.index_incomplete" => Gap,
    JAVA_SOURCE_INDEX_UNAVAILABLE = "java.source.index_unavailable" => Fallback,
    JAVA_SOURCE_DIAGNOSTICS_SUPPRESSED = "java.source.diagnostics_suppressed" => Fallback,
    JAVA_SOURCE_UNSUPPORTED_FIELD_TYPE = "java.source.unsupported_field_type" => Gap,
    JAVA_SOURCE_UNSUPPORTED_HIERARCHY_TYPE = "java.source.unsupported_hierarchy_type" => Gap,
    JAVA_SOURCE_UNSUPPORTED_PARAMETER_TYPE = "java.source.unsupported_parameter_type" => Gap,
    JAVA_SOURCE_UNSUPPORTED_RETURN_TYPE = "java.source.unsupported_return_type" => Gap,
    JAVA_SOURCE_BINARY_CONFLICT = "java.source_binary_conflict" => Artifact,
    AUXILIARY_SOURCE_DIAGNOSTICS = "java.source.auxiliary_diagnostics" => Gap,
    SCALA_ARCHIVE_ENTRY = "scala.archive.entry" => Gap,
    SCALA_ARCHIVE_ENTRY_NAME = "scala.archive.entry_name" => Gap,
    SCALA_ARCHIVE_ENTRY_READ = "scala.archive.entry_read" => Gap,
    SCALA_ARCHIVE_INVALID = "scala.archive.invalid" => Artifact,
    SCALA_ARCHIVE_NO_EXTERNAL_DECLARATIONS = "scala.archive.no_external_declarations" => Artifact,
    SCALA_SIGNATURE_REPEATED_PARAMETER_LIST = "scala.signature.repeated_parameter_list" => Gap,
    SCALA_SOURCE_ENCODING = "scala.source.encoding" => Gap,
    SCALA_SOURCE_PARSE = "scala.source.parse" => Gap,
    LIMIT_LOCATOR_PATH = "limit.locator_path" => Gap,
    LIMIT_ARCHIVE_DIRECTORY = "limit.archive_directory" => Gap,
    LIMIT_ARCHIVE_ENTRIES = "limit.archive_entries" => Gap,
    LIMIT_JMOD_ENCLOSING_ANCESTRY = "limit.jmod_enclosing_ancestry" => Gap,
    JVM_SCALA_SOURCES_UNAVAILABLE = "jvm.scala_sources_unavailable" => Gap,
    JVM_SBT_SCALA_VERSION_CONFLICT = "jvm.sbt.scala_version_conflict" => Gap,
    JVM_DEPENDENCY_UNRESOLVED = "jvm.dependency_unresolved" => Artifact,
    JVM_DEPENDENCY_UNAVAILABLE = "jvm.dependency_unavailable" => Provider,
    JVM_DISCOVERY_SUPPRESSED = "jvm.discovery.suppressed" => Provider,
    JVM_INDEX_BUDGET = "jvm.index.runtime_budget" => Budget,
    JVM_INDEX_CAPPED_ENTRIES = "jvm.index.capped_entries" => Artifact,
    LIMIT_ARTIFACT_MEMBERS = "limit.artifact_members" => Artifact,
    KOTLIN_CLASSIFICATION_CAPPED = "kotlin.classification_capped" => Artifact,
    KOTLIN_CLASSIFICATION_MALFORMED = "kotlin.classification_malformed" => Artifact,
    JDK_HOME_UNAVAILABLE = "jdk.home.unavailable" => Artifact,
    JDK_JMOD_MODULE_NAME_MISMATCH = "jdk.jmod.module_name_mismatch" => Artifact,
    JVM_INDEX_UNREAD_ENTRIES = "jvm.index.unread_entries" => Fallback,
    JDK_HOME_INVALID = "jdk.home.invalid" => Fallback,
    KOTLIN_CLASSIFICATION_INCOMPLETE = "kotlin.classification_incomplete" => Fallback,
    LIMIT_DEPENDENCIES = "limit.dependencies" => Fallback,
    LIMIT_RECORDS = "limit.records" => Fallback,
    JDK_JMODS_INVALID = "jdk.jmods.invalid" => Fallback,
    ARTIFACT_KIND = "artifact.kind" => Fallback,
    ARTIFACT_ROLE = "artifact.role" => Fallback,

    // ZIP decoding uses exact in-memory bytes. JMODs can reopen captured files,
    // so only structural JMOD failures with known inputs belong here.
    JAVA_ARCHIVE_ENTRY_PATH = "java.archive.entry_path" => Gap,
    JDK_ARCHIVE_DIRECTORY_ENTRIES = "jdk.archive.directory_entries" => Gap,
    JDK_ARCHIVE_ENTRY = "jdk.archive.entry" => Gap,
    JDK_ARCHIVE_ENTRY_NAME = "jdk.archive.entry_name" => Gap,
    JDK_ARCHIVE_ENTRY_READ = "jdk.archive.entry_read" => Gap,
    JDK_ARCHIVE_INVALID = "jdk.archive.invalid" => Gap,
    JDK_ARCHIVE_PATH = "jdk.archive.path" => Gap,
    JDK_JMOD_CLASS_IDENTITY = "jdk.jmod.class_identity" => Gap,
    JDK_JMOD_CONFLICTING_MEMBER = "jdk.jmod.conflicting_member" => Gap,
    JDK_JMOD_CONFLICTING_TYPE = "jdk.jmod.conflicting_type" => Gap,
    JDK_JMOD_DUPLICATE_CLASS = "jdk.jmod.duplicate_class" => Gap,
    JDK_JMOD_DUPLICATE_DESCRIPTOR = "jdk.jmod.duplicate_descriptor" => Gap,
    JDK_JMOD_DUPLICATE_IDENTITY = "jdk.jmod.duplicate_identity" => Gap,
    JDK_JMOD_DUPLICATE_MEMBER = "jdk.jmod.duplicate_member" => Gap,
    JDK_JMOD_ENTRY_NAME = "jdk.jmod.entry_name" => Gap,
    JDK_JMOD_INVALID_HIERARCHY = "jdk.jmod.invalid_hierarchy" => Gap,
    JDK_JMOD_LOCAL_OR_ANONYMOUS = "jdk.jmod.local_or_anonymous" => Gap,
    JDK_JMOD_PATH = "jdk.jmod.path" => Gap,
    JDK_LAYOUT_AMBIGUOUS = "jdk.layout.ambiguous" => Gap,
    JDK_LAYOUT_FLAT = "jdk.layout.flat" => Gap,
    JDK_LAYOUT_MODULE_PREFIXED = "jdk.layout.module_prefixed" => Gap,
    JDK_MODULE_INFO_BYTES = "jdk.module_info.bytes" => Gap,
    JDK_MODULE_INFO_DUPLICATE = "jdk.module_info.duplicate" => Gap,
    JDK_MODULE_INFO_PARSE = "jdk.module_info.parse" => Gap,
    JDK_MODULE_INFO_READ = "jdk.module_info.read" => Gap,
    JDK_SOURCE_CYCLE_AFFECTED = "jdk.source.cycle_affected" => Gap,
    JDK_SOURCE_ENCODING = "jdk.source.encoding" => Gap,
    JDK_SOURCE_GRAPH_OPEN = "jdk.source.graph_open" => Gap,
    JDK_SOURCE_PARSE = "jdk.source.parse" => Gap,
    JDK_SOURCE_PROTECTED_PROOF_INCONSISTENT = "jdk.source.protected_proof_inconsistent" => Gap,
    KOTLIN_ARCHIVE_ENTRY = "kotlin.archive.entry" => Gap,
    KOTLIN_ARCHIVE_ENTRY_NAME = "kotlin.archive.entry_name" => Gap,
    KOTLIN_ARCHIVE_ENTRY_READ = "kotlin.archive.entry_read" => Gap,
    KOTLIN_ARCHIVE_INVALID = "kotlin.archive.invalid" => Gap,
    KOTLIN_SOURCE_CONTEXT_FUNCTION_TYPE = "kotlin.source.context_function_type" => Gap,
    KOTLIN_SOURCE_ENCODING = "kotlin.source.encoding" => Gap,
    KOTLIN_SOURCE_NAME_LIMIT = "kotlin.source.name_limit" => Gap,
    KOTLIN_SOURCE_PARSE = "kotlin.source.parse" => Gap,
    LIMIT_SOURCE_DECLARATION_INDEX = "limit.source_declaration_index" => Gap,
    LIMIT_SOURCE_HIERARCHY_HEADERS = "limit.source_hierarchy_headers" => Gap,

    // Acquisition, unkeyed limits and ambiguous failures must prevent replay.
    ARTIFACT_CANONICALIZE = "artifact.canonicalize" => Provider,
    ARTIFACT_CAPTURE = "artifact.capture" => Provider,
    ARTIFACT_CHANGED = "artifact.changed" => Provider,
    ARTIFACT_METADATA = "artifact.metadata" => Provider,
    ARTIFACT_NOT_FILE = "artifact.not_file" => Provider,
    ARTIFACT_OPEN = "artifact.open" => Provider,
    ARTIFACT_PATH_ENCODING = "artifact.path_encoding" => Provider,
    ARTIFACT_PATH_ESCAPE = "artifact.path_escape" => Provider,
    ARTIFACT_READ = "artifact.read" => Provider,
    ARTIFACT_SOURCE_FILE = "artifact.source_file" => Provider,
    ARTIFACT_SOURCE_PATH = "artifact.source_path" => Provider,
    ARTIFACT_SOURCE_SET_DUPLICATE = "artifact.source_set_duplicate" => Provider,
    ARTIFACT_SOURCE_SET_EMPTY = "artifact.source_set_empty" => Provider,
    ARTIFACT_SOURCE_SET_REQUIRED = "artifact.source_set_required" => Provider,
    ARTIFACT_SOURCE_SET_ROOT = "artifact.source_set_root" => Provider,
    ARTIFACT_SYMLINK = "artifact.symlink" => Provider,
    DISCOVERY_CANCELLED = "discovery.cancelled" => Provider,
    DISCOVERY_GENERATION_LISTING_UNAVAILABLE = "discovery.generation_listing_unavailable" => Provider,
    JAVA_CLASS_UNRESOLVED_TYPE_PARAMETER = "java.class.unresolved_type_parameter" => Provider,
    JDK_ACTIVATION_MISSING = "jdk.activation.missing" => Provider,
    JDK_ARCHIVE_NO_EXTERNAL_DECLARATIONS = "jdk.archive.no_external_declarations" => Provider,
    JDK_JMOD_DIRECTORY_INCOMPLETE = "jdk.jmod.directory_incomplete" => Provider,
    JDK_JMOD_ENCLOSING_SCOPE_WITHHELD = "jdk.jmod.enclosing_scope_withheld" => Provider,
    JDK_JMOD_ENCLOSING_UNKNOWN = "jdk.jmod.enclosing_unknown" => Provider,
    JDK_JMOD_ENTRY = "jdk.jmod.entry" => Provider,
    JDK_JMOD_ENTRY_READ = "jdk.jmod.entry_read" => Provider,
    JDK_JMOD_INVALID = "jdk.jmod.invalid" => Provider,
    JDK_JMOD_MODULE_INFO = "jdk.jmod.module_info" => Provider,
    JDK_JMOD_NO_EXTERNAL_DECLARATIONS = "jdk.jmod.no_external_declarations" => Provider,
    JDK_JMOD_OPEN = "jdk.jmod.open" => Provider,
    JDK_LAYOUT_MODULE_MARKER = "jdk.layout.module_marker" => Provider,
    KOTLIN_ARCHIVE_NO_EXTERNAL_DECLARATIONS = "kotlin.archive.no_external_declarations" => Provider,
    LIMIT_ARCHIVE_BYTES = "limit.archive_bytes" => Provider,
    LIMIT_ARTIFACT_BYTES = "limit.artifact_bytes" => Provider,
    LIMIT_SIGNATURE_DEPTH = "limit.signature_depth" => Provider,
    LIMIT_SOURCE_FILES = "limit.source_files" => Provider,
    LIMIT_SOURCE_PATH_DEPTH = "limit.source_path_depth" => Provider,
    LIMIT_TOTAL_ARTIFACT_BYTES = "limit.total_artifact_bytes" => Provider,
    SCALA_COLLECTION_FLOW_UNPROVEN = "scala.collection_flow.unproven" => Provider,

    // Preserve the shared artifact mappings.
    ARTIFACT_COUNT = "artifact.count" => Fallback,
    ARTIFACT_CANCELLED = "artifact.cancelled" => Fallback,
}

pub(crate) fn reusable_class_diagnostic(diagnostic: &ProducerDiagnostic) -> bool {
    matches!(
        class_of(&diagnostic.code),
        Some(CodeClass::Gap | CodeClass::Artifact)
    ) && !classify(diagnostic).is_execution_dependent()
}

pub(crate) fn classify(diagnostic: &ProducerDiagnostic) -> QueryReadIncomplete {
    let detail = || {
        brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
            format_args!("{}: {}", diagnostic.code, diagnostic.message),
            // Called only for this module's finite, recognized code vocabulary.
            format_args!(
                "JVM external index diagnostic {}; detail_kind=ProducerDiagnostic",
                diagnostic.code
            ),
            std::iter::once((&diagnostic.code, &diagnostic.message)),
        )
        .into_string()
        .into_boxed_str()
    };
    match class_of(&diagnostic.code) {
        Some(CodeClass::Gap) => QueryReadIncomplete::SemanticEvidenceGap(detail().into()),
        Some(CodeClass::Artifact) => QueryReadIncomplete::ArtifactUnavailable(detail()),
        Some(CodeClass::Budget) => QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                "jvm_index_runtime_budget",
            ),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        },
        Some(CodeClass::Provider) => {
            QueryReadIncomplete::SemanticEvidenceUnavailable(detail().into())
        }
        Some(CodeClass::Fallback) | None => {
            brokk_bifrost_analysis::analyzer::common::external_index_incompleteness(diagnostic)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
    use brokk_bifrost_analysis::analyzer::semantic_model::ProducerDiagnosticSeverity;

    fn diagnostic(code: &str) -> ProducerDiagnostic {
        ProducerDiagnostic {
            severity: ProducerDiagnosticSeverity::Warning,
            code: code.into(),
            location: None,
            source_entry: None,
            declaration: None,
            message: "incomplete evidence".into(),
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21399: unregistered JVM diagnostics silently disabled index reuse"
    )]
    #[cfg_attr(
        debug_assertions,
        should_panic(expected = "unregistered JVM producer diagnostic")
    )]
    fn unknown_producer_code_fails_closed() {
        assert!(matches!(
            classify(&diagnostic("unknown.producer")),
            QueryReadIncomplete::SemanticEvidenceUnavailable(_)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21399: unclassified JVM producer warnings silently prevented memo retention"
    )]
    fn emitted_producer_codes_have_explicit_classes() {
        // Exercise raw spellings independently of the registry constants.
        for code in [
            "java.archive.entry",
            "java.archive.entry_name",
            "java.archive.entry_path",
            "java.archive.entry_read",
            "java.class.unsupported_field_signature",
            "java.class.unsupported_method_name",
            "java.class.unsupported_method_signature",
            "java.class.unsupported_signature",
            "java.source.auxiliary_diagnostics",
            "java.source.encoding",
            "java.source.index_incomplete",
            "java.source.parse",
            "java.source.unsupported_field_type",
            "java.source.unsupported_hierarchy_type",
            "java.source.unsupported_parameter_type",
            "java.source.unsupported_return_type",
            "jdk.archive.directory_entries",
            "jdk.archive.entry",
            "jdk.archive.entry_name",
            "jdk.archive.entry_read",
            "jdk.archive.invalid",
            "jdk.archive.path",
            "jdk.jmod.class_identity",
            "jdk.jmod.conflicting_member",
            "jdk.jmod.conflicting_type",
            "jdk.jmod.duplicate_class",
            "jdk.jmod.duplicate_descriptor",
            "jdk.jmod.duplicate_identity",
            "jdk.jmod.duplicate_member",
            "jdk.jmod.entry_name",
            "jdk.jmod.invalid_hierarchy",
            "jdk.jmod.local_or_anonymous",
            "jdk.jmod.path",
            "jdk.layout.ambiguous",
            "jdk.layout.flat",
            "jdk.layout.module_prefixed",
            "jdk.module_info.bytes",
            "jdk.module_info.duplicate",
            "jdk.module_info.parse",
            "jdk.module_info.read",
            "jdk.source.cycle_affected",
            "jdk.source.encoding",
            "jdk.source.graph_open",
            "jdk.source.parse",
            "jdk.source.protected_proof_inconsistent",
            "jvm.manifest.partial",
            "jvm.sbt.scala_version_conflict",
            "jvm.scala_sources_unavailable",
            "kotlin.archive.entry",
            "kotlin.archive.entry_name",
            "kotlin.archive.entry_read",
            "kotlin.archive.invalid",
            "kotlin.source.context_function_type",
            "kotlin.source.encoding",
            "kotlin.source.name_limit",
            "kotlin.source.parse",
            "limit.archive_directory",
            "limit.archive_entries",
            "limit.jmod_enclosing_ancestry",
            "limit.locator_path",
            "limit.source_declaration_index",
            "limit.source_hierarchy_headers",
            "scala.archive.entry",
            "scala.archive.entry_name",
            "scala.archive.entry_read",
            "scala.signature.repeated_parameter_list",
            "scala.source.encoding",
            "scala.source.parse",
        ] {
            let diagnostic = diagnostic(code);
            assert!(
                matches!(
                    classify(&diagnostic),
                    QueryReadIncomplete::SemanticEvidenceGap(_)
                ),
                "{code}"
            );
            assert!(reusable_class_diagnostic(&diagnostic), "{code}");
        }
        for code in [
            "artifact.canonicalize",
            "artifact.capture",
            "artifact.changed",
            "artifact.metadata",
            "artifact.not_file",
            "artifact.open",
            "artifact.path_encoding",
            "artifact.path_escape",
            "artifact.read",
            "artifact.source_file",
            "artifact.source_path",
            "artifact.source_set_duplicate",
            "artifact.source_set_empty",
            "artifact.source_set_required",
            "artifact.source_set_root",
            "artifact.symlink",
            "discovery.cancelled",
            "discovery.generation_listing_unavailable",
            "java.class.unresolved_type_parameter",
            "java.source.diagnostics_suppressed",
            "java.source.index_unavailable",
            "jdk.activation.missing",
            "jdk.archive.no_external_declarations",
            "jdk.home.invalid",
            "jdk.jmod.directory_incomplete",
            "jdk.jmod.enclosing_scope_withheld",
            "jdk.jmod.enclosing_unknown",
            "jdk.jmod.entry",
            "jdk.jmod.entry_read",
            "jdk.jmod.invalid",
            "jdk.jmod.module_info",
            "jdk.jmod.no_external_declarations",
            "jdk.jmod.open",
            "jdk.jmods.invalid",
            "jdk.layout.module_marker",
            "jvm.dependency_unavailable",
            "jvm.discovery.suppressed",
            "jvm.index.unread_entries",
            "kotlin.archive.no_external_declarations",
            "kotlin.classification_incomplete",
            "limit.archive_bytes",
            "limit.artifact_bytes",
            "limit.dependencies",
            "limit.records",
            "limit.signature_depth",
            "limit.source_files",
            "limit.source_path_depth",
            "limit.total_artifact_bytes",
            "scala.collection_flow.unproven",
        ] {
            let diagnostic = diagnostic(code);
            assert!(
                matches!(
                    classify(&diagnostic),
                    QueryReadIncomplete::SemanticEvidenceUnavailable(_)
                ),
                "{code}"
            );
            assert!(!reusable_class_diagnostic(&diagnostic), "{code}");
        }
        for code in [
            "java.archive.invalid",
            "java.archive.no_external_declarations",
            "java.class.invalid",
            "java.class.multi_release_unselected",
            "java.class.unknown_constant_tag",
            "java.source_binary_conflict",
            "jdk.home.unavailable",
            "jdk.jmod.module_name_mismatch",
            "jvm.dependency_unresolved",
            "jvm.index.capped_entries",
            "jvm.inventory.sealed",
            "kotlin.classification_capped",
            "kotlin.classification_malformed",
            "limit.artifact_members",
            "scala.archive.invalid",
            "scala.archive.no_external_declarations",
        ] {
            let diagnostic = diagnostic(code);
            assert!(
                matches!(
                    classify(&diagnostic),
                    QueryReadIncomplete::ArtifactUnavailable(_)
                ),
                "{code}"
            );
            assert!(reusable_class_diagnostic(&diagnostic), "{code}");
        }
        assert!(matches!(
            classify(&diagnostic("jvm.index.runtime_budget")),
            QueryReadIncomplete::ProofStopped { .. }
        ));
        for code in ["artifact.kind", "artifact.role", "artifact.count"] {
            assert!(
                matches!(
                    classify(&diagnostic(code)),
                    QueryReadIncomplete::ArtifactUnavailable(_)
                ),
                "{code}"
            );
        }
        assert!(matches!(
            classify(&diagnostic("artifact.cancelled")),
            QueryReadIncomplete::Cancelled
        ));
    }

    #[test]
    fn record_cap_cannot_authorize_class_receipt() {
        let diagnostic = ProducerDiagnostic {
            severity: ProducerDiagnosticSeverity::Warning,
            code: LIMIT_RECORDS.code.into(),
            location: None,
            source_entry: None,
            declaration: None,
            message: "record cap reached".into(),
        };
        assert!(classify(&diagnostic).is_execution_dependent());
        assert!(!reusable_class_diagnostic(&diagnostic));
    }

    #[test]
    fn jmod_module_name_mismatch_is_an_artifact_failure() {
        let diagnostic = ProducerDiagnostic {
            severity: ProducerDiagnosticSeverity::Error,
            code: JDK_JMOD_MODULE_NAME_MISMATCH.code.into(),
            location: None,
            source_entry: None,
            declaration: None,
            message: "module descriptor names another module".into(),
        };
        assert!(matches!(
            classify(&diagnostic),
            QueryReadIncomplete::ArtifactUnavailable(_)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12527: external-index diagnostic prose overflowed policy adaptation"
    )]
    fn oversized_external_prose_remains_typed_and_bounded() {
        for code in [
            JAVA_SOURCE_PARSE,
            JVM_DEPENDENCY_UNRESOLVED,
            JVM_DEPENDENCY_UNAVAILABLE,
        ] {
            let fitting = ProducerDiagnostic {
                severity: ProducerDiagnosticSeverity::Warning,
                code: code.code.into(),
                location: None,
                source_entry: None,
                declaration: None,
                message: "fits".into(),
            };
            let gap = classify(&fitting);
            let text: &str = match &gap {
                QueryReadIncomplete::SemanticEvidenceGap(x) => x.as_ref(),
                QueryReadIncomplete::ArtifactUnavailable(x) => x,
                QueryReadIncomplete::SemanticEvidenceUnavailable(x) => x,
                _ => panic!("text producer"),
            };
            assert_eq!(text, format!("{}: fits", code.code));
            let huge = ProducerDiagnostic {
                message: "x".repeat(10_000),
                ..fitting
            };
            let bounded = classify(&huge);
            assert_eq!(
                std::mem::discriminant(&gap),
                std::mem::discriminant(&bounded)
            );
            let text: &str = match &bounded {
                QueryReadIncomplete::SemanticEvidenceGap(x) => x.as_ref(),
                QueryReadIncomplete::ArtifactUnavailable(x) => x,
                QueryReadIncomplete::SemanticEvidenceUnavailable(x) => x,
                _ => panic!("text producer"),
            };
            assert!(text.len() <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES);
            assert!(text.contains("detail_kind=ProducerDiagnostic"));
            assert!(text.ends_with("omitted_items=1"));
        }
    }

    #[test]
    fn acquisition_and_runtime_budget_diagnostics_cannot_replay_as_artifacts() {
        for (code, cause) in [
            (JVM_DISCOVERY_SUPPRESSED, DerivationExecutionCause::Provider),
            (
                JVM_DEPENDENCY_UNAVAILABLE,
                DerivationExecutionCause::Provider,
            ),
            (JVM_INDEX_BUDGET, DerivationExecutionCause::Budget),
        ] {
            let diagnostic = ProducerDiagnostic {
                severity: ProducerDiagnosticSeverity::Warning,
                code: code.code.into(),
                location: None,
                source_entry: None,
                declaration: None,
                message: "incomplete acquisition".into(),
            };
            let reason = classify(&diagnostic);
            assert_eq!(reason.execution_cause(), Some(cause));
            assert!(reason.stable_replay_reason().is_none());
        }
        let fixed = QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                "fixed_limit",
            ),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        };
        assert_eq!(fixed.execution_cause(), None);
        assert_eq!(
            fixed.stable_replay_reason().as_deref(),
            Some("proof\0fixed_limit")
        );
    }
}
