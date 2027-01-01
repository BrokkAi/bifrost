//! JVM realm support shared by the Java, Scala, and Kotlin analyzers.
//!
//! Java, Scala, and Kotlin compile to one classpath, so they share one
//! dependency universe: the same Maven/Gradle artifacts, the same jar-backed
//! declaration index, and the same build-manifest inputs that invalidate it.
//! Everything in this module is language-neutral by construction; per-language
//! behaviour belongs in `crate::analyzer::{java, scala, kotlin}`.

pub(crate) mod authority;
pub(crate) mod build_scripts;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod call_relation_hooks;
pub mod catalog_reader;
pub(crate) mod convention_calls;
pub(crate) mod dead_code_vetoes;
pub(crate) mod dependency_discovery;
pub mod dependency_evidence;
#[doc(hidden)]
pub mod external;
pub(crate) mod field_identity;
mod gradle_sbt_evidence;
pub(crate) mod hierarchy;
pub(crate) mod import_routes;
pub(crate) mod java_artifact;
pub(crate) mod jdk_artifact;
pub(crate) mod jmod_artifact;
pub(crate) mod kotlin_artifact;
mod member_names;
pub(crate) mod name_scopes;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod native_call_relations;
pub(crate) mod native_hierarchy;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod native_outgoing;
#[doc(hidden)]
pub mod native_points;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod native_rename;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod native_usages;
pub(crate) mod peer_types;
pub(crate) mod producer_codes;
pub(crate) mod realm_builder;
pub(crate) mod reflection;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod rename_hooks;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod reverse_hooks;
pub(crate) mod sam;
pub(crate) mod scala_artifact;
pub(crate) mod scala_collection_contracts;
pub(crate) mod scala_owner_inventory;
// M2-core builds this capture seam before discovery is routed through it.
#[allow(dead_code)]
pub(crate) mod selected_inputs;
pub(crate) mod selected_operation;
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod selected_reverse;
pub(crate) mod selection_codec;
pub(crate) mod structural_calls;
pub(crate) mod toolchains_document;
pub(crate) mod topology;
pub(crate) mod verified_selection;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProduction;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::BoundedProducerDiagnostics;

use brokk_bifrost_analysis::analyzer::semantic_model::Completeness;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeFact;

use brokk_bifrost_analysis::analyzer::semantic_model::Visibility;

use brokk_bifrost_core::analyzer::parsed_file::ParsedFile;

use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_jvm::proof::{
    JvmActiveSemanticModel, JvmModelDisposition, JvmRetainedExternalIndex,
};
use brokk_bifrost_resolution::resolution::fact_resolution::call_applicability::IntrinsicCallType;

use crate::analyzer::jvm::external::JvmExternalDeclarationIndex;
use tree_sitter::{Language, Node, Parser, Tree};

pub(crate) fn intrinsic_call_type_converts(
    source: IntrinsicCallType,
    target: IntrinsicCallType,
) -> bool {
    use brokk_bifrost_jvm::java::primitives::{JavaPrimitive, primitive_converts};

    if source == IntrinsicCallType::String || target == IntrinsicCallType::String {
        return source == target;
    }
    let primitive = |ty| match ty {
        IntrinsicCallType::Boolean => JavaPrimitive::Boolean,
        IntrinsicCallType::Byte => JavaPrimitive::Byte,
        IntrinsicCallType::Short => JavaPrimitive::Short,
        IntrinsicCallType::Char => JavaPrimitive::Char,
        IntrinsicCallType::Int => JavaPrimitive::Int,
        IntrinsicCallType::Long => JavaPrimitive::Long,
        IntrinsicCallType::Float => JavaPrimitive::Float,
        IntrinsicCallType::Double => JavaPrimitive::Double,
        IntrinsicCallType::String => unreachable!("String handled above"),
    };
    primitive_converts(primitive(source), primitive(target))
}

pub(crate) use brokk_bifrost_semantic_model::analyzer::semantic_model::java_classfile::take_record as take_artifact_record;

/// Count Java array axes from their structural opening-bracket tokens.
///
/// Dimension annotations are children of the `dimensions` node too, so its
/// child count is not a reliable axis count.
pub(crate) fn java_array_dimension_count(dimensions: Node<'_>) -> usize {
    let count = (0..dimensions.child_count())
        .filter_map(|index| dimensions.child(index))
        .filter(|child| child.kind() == "[")
        .count();
    debug_assert!(
        count > 0,
        "Java dimensions node contains an array dimension"
    );
    count
}

// #10572: unchanged JVM artifacts must regenerate distinct class-finality facts.
// #13800: unchanged source-bearing artifacts must regenerate complete merged packs.
// #17011: source extraction-loss accounting and hidden-ancestor retention change
// class-pack facts for an unchanged jar or source zip.
// #17522: source attachment omits explicit java.lang.Object bound conjuncts so
// source and binary pack bounds agree.
// #12428: archive entries whose decoded length disagrees with the ZIP directory
// are rejected (previously accepted when under the per-entry cap).
// #17669: same-file direct member types now certify nested source hierarchy.
// #19009: member identity folds in declared method type-parameter bounds, so
// bound-only overloads stop sharing one stable id.
// #19561: correctly bounded nested annotations restore valid class declarations.
// 15 and 16 are reserved by #19560 and #20684; 17 (#21028/#20965)
// supports versioned module descriptors; 18 is skipped. #20964 PR A takes 19
// for binary-authoritative Java pairs.
// #21101: paired source-JAR formal names are accepted only when the binary
// member signature proves the same declaration.
// #21134: certify external nested hierarchy names from InnerClasses chains.
// #21138: preserve per-owner completeness through lowering and merges.
// Version 22 is retired: local provisional #21134 and parked #21138 builds used it.
// #21444 (31): source recovery confined to executable bodies no longer marks a
// source archive's declaration inventory incomplete.
// #22041 (35): Java source member identity hashes a certified self-return by its owner's name, as class files do.
// #20708 (36): generated Kotlin dependencies carry scoped extraction receipts.
const JVM_PACK_PRODUCER_VERSION: u32 = 36;

pub(crate) fn jvm_pack_producer_version() -> &'static str {
    static VERSION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "{}+jvm-pack-{JVM_PACK_PRODUCER_VERSION}",
            env!("CARGO_PKG_VERSION")
        )
    });
    VERSION.as_str()
}

pub(crate) fn equivalent_java_type_identity(left: &TypeFact, right: &TypeFact) -> bool {
    left.id == right.id
        && left.name == right.name
        && left.type_kind == right.type_kind
        && left.visibility == right.visibility
        // Source enum false is unknown: constant bodies may implement an
        // inherited abstract method. Binary-to-binary checks remain exact.
        && (left.is_abstract == right.is_abstract
            || (left.type_kind == brokk_bifrost_analysis::analyzer::semantic_model::TypeKind::Enum
                && !left.is_abstract
                && right.is_abstract
                && matches!(&left.locator, brokk_bifrost_analysis::analyzer::semantic_model::Locator::Source { .. })
                && matches!(&right.locator, brokk_bifrost_analysis::analyzer::semantic_model::Locator::Artifact { .. })))
        && left.is_sealed == right.is_sealed
        && (left.is_final.is_none() || right.is_final.is_none() || left.is_final == right.is_final)
        && left.type_parameters == right.type_parameters
}

#[cfg(test)]
pub(crate) fn jdk_artifact_request(
    path: std::path::PathBuf,
    artifact_kind: brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExternalArtifactKind,
    version: &str,
    targets: Vec<String>,
) -> brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProductionRequest {
    use brokk_bifrost_analysis::analyzer::semantic_model::ActivationSelector;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProductionRequest;

    use brokk_bifrost_analysis::analyzer::semantic_model::Compatibility;

    use brokk_bifrost_analysis::analyzer::semantic_model::NameSelector;

    use brokk_bifrost_analysis::analyzer::semantic_model::Provenance;

    use brokk_bifrost_analysis::analyzer::semantic_model::Safety;

    use brokk_bifrost_analysis::analyzer::semantic_model::VersionConstraint;

    ArtifactProductionRequest {
        path,
        artifact_kind,
        pack_id: "jdk-21".to_owned(),
        pack_version: version.to_owned(),
        ecosystem: "jdk".to_owned(),
        compatibility: Compatibility {
            bifrost: None,
            toolchains: vec![VersionConstraint {
                name: "jdk".to_owned(),
                requirement: format!("={version}"),
            }],
        },
        activation: vec![ActivationSelector {
            production_input_digest: None,
            package: None,
            module: None,
            toolchain: Some(NameSelector {
                name: "jdk".to_owned(),
                version: Some(format!("={version}")),
            }),
            targets,
            configurations: Vec::new(),
            artifact_sha256: None,
        }],
        provenance: Provenance {
            rust_artifact_approximation: None,
            source: "OpenJDK".to_owned(),
            revision: Some(format!("jdk-{version}")),
        },
        license: "GPL-2.0-only WITH Classpath-exception-2.0".to_owned(),
        safety: Safety {
            generated_code_only: false,
            review_required: false,
        },
    }
}

// A central-directory header needs at least 46 bytes; the byte budget bounds
// pre-allocation independently of the smaller source extraction limit.
const MAX_SOURCE_ARCHIVE_DIRECTORY_ENTRIES: usize =
    (java_artifact::MAX_CENTRAL_DIRECTORY_BYTES / 46) as usize;

/// Shared bounded source-JAR walk. Both full producers and the offline name
/// generator consume these exact entries; extraction warnings never disappear.
#[allow(clippy::too_many_arguments)]
fn source_archive_entries(
    artifact: &brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExactArtifact,
    extensions: &[&str],
    diagnostic_prefix: &str,
    max_locator_path_bytes: usize,
    limits: &brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProducerLimits,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    diagnostics: &mut BoundedProducerDiagnostics,
    mut record_loss: impl FnMut(Option<(&str, &'static str)>),
) -> Result<Vec<(String, String)>, Box<ArtifactProduction>> {
    use crate::analyzer::jvm::java_artifact::MAX_ARCHIVE_ENTRIES;

    use crate::analyzer::jvm::java_artifact::MAX_SOURCE_ENTRY_BYTES;

    use crate::analyzer::jvm::java_artifact::MAX_TOTAL_ARCHIVE_BYTES;
    use std::io::{Cursor, Read};
    let fallback_invalid_code = format!("{diagnostic_prefix}.archive.invalid");
    let invalid_code = if diagnostic_prefix == "scala" {
        producer_codes::SCALA_ARCHIVE_INVALID.code
    } else {
        fallback_invalid_code.as_str()
    };
    let cancelled = || {
        cancellation.is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
    };
    let status = java_artifact::zip_directory_status_seekable(
        &mut Cursor::new(artifact.bytes()),
        MAX_SOURCE_ARCHIVE_DIRECTORY_ENTRIES,
        java_artifact::MAX_CENTRAL_DIRECTORY_BYTES,
        cancelled,
    );
    if status != java_artifact::ZipDirectoryStatus::Valid {
        let (code, message) = if cancelled() {
            (
                "artifact.cancelled",
                "source archive production was cancelled",
            )
        } else if status == java_artifact::ZipDirectoryStatus::Exceeded {
            (
                "limit.archive_directory",
                "source archive central directory exceeds the structural budget",
            )
        } else {
            (invalid_code, "source archive central directory is invalid")
        };
        let mut failed = brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(code, message, limits);
        failed.artifact_sha256 = Some(artifact.sha256().to_owned());
        return Err(Box::new(failed));
    }
    if !java_artifact::zip_raw_directory_matches_seekable(
        &mut Cursor::new(artifact.bytes()),
        MAX_SOURCE_ARCHIVE_DIRECTORY_ENTRIES,
        java_artifact::MAX_CENTRAL_DIRECTORY_BYTES,
        cancelled,
    ) {
        let (code, message) = if cancelled() {
            (
                "artifact.cancelled",
                "source archive production was cancelled",
            )
        } else {
            (
                invalid_code,
                "source archive raw central directory is malformed",
            )
        };
        let mut failed = brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(code, message, limits);
        failed.artifact_sha256 = Some(artifact.sha256().to_owned());
        return Err(Box::new(failed));
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(artifact.bytes()))
        .map_err(|_| {
            let mut failed = brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(
                invalid_code,
                "artifact is not a readable ZIP/JAR archive",
                limits,
            );
            failed.artifact_sha256 = Some(artifact.sha256().to_owned());
            failed
        })
        .map_err(Box::new)?;
    if !java_artifact::zip_directory_matches_seekable(
        &mut Cursor::new(artifact.bytes()),
        archive.central_directory_start(),
        archive.len(),
        MAX_SOURCE_ARCHIVE_DIRECTORY_ENTRIES,
        java_artifact::MAX_CENTRAL_DIRECTORY_BYTES,
        cancelled,
    ) {
        let (code, message) = if cancelled() {
            (
                "artifact.cancelled",
                "source archive production was cancelled",
            )
        } else {
            (
                invalid_code,
                "source archive central directory does not match retained entries",
            )
        };
        let mut failed = brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(code, message, limits);
        failed.artifact_sha256 = Some(artifact.sha256().to_owned());
        return Err(Box::new(failed));
    }
    let mut entries = Vec::new();
    let mut total_bytes = 0u64;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        record_loss(None);
        diagnostics.warning(
            producer_codes::LIMIT_ARCHIVE_ENTRIES.code,
            None,
            format!("producer inspected at most {MAX_ARCHIVE_ENTRIES} archive entries"),
        );
    }
    for index in 0..archive.len().min(MAX_ARCHIVE_ENTRIES) {
        if cancellation
            .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
        {
            let mut failed = brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(
                "artifact.cancelled",
                "source archive production was cancelled",
                limits,
            );
            failed.artifact_sha256 = Some(artifact.sha256().to_owned());
            return Err(Box::new(failed));
        }
        let Ok(mut entry) = archive.by_index(index) else {
            record_loss(None);
            diagnostics.warning(
                if diagnostic_prefix == "scala" {
                    producer_codes::SCALA_ARCHIVE_ENTRY.code.to_owned()
                } else {
                    format!("{diagnostic_prefix}.archive.entry")
                },
                None,
                format!("could not read archive entry at index {index}"),
            );
            continue;
        };
        let name = match entry.name() {
            Ok(name) => name.into_owned(),
            Err(error) => {
                record_loss(None);
                diagnostics.warning(
                    if diagnostic_prefix == "scala" {
                        producer_codes::SCALA_ARCHIVE_ENTRY_NAME.code.to_owned()
                    } else {
                        format!("{diagnostic_prefix}.archive.entry_name")
                    },
                    None,
                    format!("could not decode archive entry name at index {index}: {error}"),
                );
                continue;
            }
        };
        if !extensions
            .iter()
            .any(|extension| name.ends_with(*extension))
        {
            continue;
        }
        if name.len() > max_locator_path_bytes {
            record_loss(None);
            diagnostics.warning(
                producer_codes::LIMIT_LOCATOR_PATH.code,
                None,
                "source entry path exceeded the locator length limit",
            );
            continue;
        }
        let next_total = total_bytes.saturating_add(entry.size());
        if entry.size() > MAX_SOURCE_ENTRY_BYTES || next_total > MAX_TOTAL_ARCHIVE_BYTES {
            record_loss(None);
            diagnostics.warning(
                "limit.archive_bytes",
                Some(name),
                "archive entry exceeded the bounded source extraction budget",
            );
            continue;
        }
        total_bytes = next_total;
        let mut bytes = Vec::with_capacity(entry.size() as usize);
        if entry
            .by_ref()
            .take(MAX_SOURCE_ENTRY_BYTES + 1)
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() as u64 > MAX_SOURCE_ENTRY_BYTES
        {
            record_loss(
                (bytes.len() as u64 <= MAX_SOURCE_ENTRY_BYTES)
                    .then_some((name.as_str(), "source entry could not be read")),
            );
            diagnostics.warning(
                if diagnostic_prefix == "scala" {
                    producer_codes::SCALA_ARCHIVE_ENTRY_READ.code.to_owned()
                } else {
                    format!("{diagnostic_prefix}.archive.entry_read")
                },
                Some(name),
                "could not read bounded archive entry bytes",
            );
            continue;
        }
        match String::from_utf8(bytes) {
            Ok(source) => entries.push((name, source)),
            Err(_) => {
                record_loss(Some((&name, "source entry is not valid UTF-8")));
                diagnostics.warning(
                    if diagnostic_prefix == "scala" {
                        producer_codes::SCALA_SOURCE_ENCODING.code.to_owned()
                    } else {
                        format!("{diagnostic_prefix}.source.encoding")
                    },
                    Some(name),
                    "source entry is not valid UTF-8",
                );
            }
        }
    }
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

pub(crate) fn parse_source_tree(
    language: Language,
    source: &str,
    language_name: &'static str,
) -> Option<Tree> {
    let mut parser = Parser::new();
    parser.set_language(&language).expect(language_name);
    parser.parse(source, None)
}

pub(crate) fn parent_index(parsed: &ParsedFile) -> HashMap<CodeUnit, CodeUnit> {
    let mut parents = HashMap::default();
    for (parent, children) in &parsed.children {
        for child in children {
            parents.insert(child.clone(), parent.clone());
        }
    }
    parents
}

pub(crate) use brokk_bifrost_semantic_model::analyzer::semantic_model::java_classfile::restrict_visibility;

pub(crate) fn restrict_effective_visibility(
    declared: Visibility,
    enclosing: impl IntoIterator<Item = Option<Visibility>>,
) -> Option<Visibility> {
    let mut visibility = declared;
    for enclosing in enclosing {
        visibility = restrict_visibility(enclosing?, visibility);
    }
    Some(visibility)
}

pub(crate) fn valid_module_name(name: &str) -> bool {
    let mut segment_start = true;
    for character in name.chars() {
        if character == '.' {
            if segment_start {
                return false;
            }
            segment_start = true;
        } else if segment_start {
            if character != '_' && !character.is_ascii_alphabetic() {
                return false;
            }
            segment_start = false;
        } else if character != '_' && !character.is_ascii_alphanumeric() {
            return false;
        }
    }
    !segment_start
}

pub(crate) fn failed_with_diagnostics(
    artifact_sha256: &str,
    diagnostics: BoundedProducerDiagnostics,
) -> ArtifactProduction {
    let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
    ArtifactProduction {
        loss_report: Default::default(),
        artifact_sha256: Some(artifact_sha256.to_owned()),
        pack: None,
        completeness: Completeness::Partial,
        diagnostics,
        suppressed_diagnostics,
    }
}

/// The build inputs every JVM language captures as selected configuration:
/// dependency-discovery build files and the toolchain declaration.
pub(crate) fn is_jvm_configuration_input_path(path: &std::path::Path) -> bool {
    dependency_discovery::is_jvm_dependency_input_path(path)
        || path == std::path::Path::new(toolchains_document::DOCUMENT_PATH)
        || dependency_evidence::is_jvm_runtime_pin(path)
        || path
            .file_name()
            .is_some_and(|name| name == "build.sbt" || name == "build.sbt.lock")
}

pub(crate) fn jvm_configuration_input_max_bytes(rel_path: &std::path::Path) -> Option<usize> {
    if rel_path.components().any(
        |component| matches!(component, std::path::Component::Normal(name) if name == "buildSrc"),
    ) {
        return None;
    }
    if rel_path == std::path::Path::new(toolchains_document::DOCUMENT_PATH) {
        return Some(toolchains_document::MAX_DOCUMENT_BYTES);
    }
    if is_jvm_configuration_input_path(rel_path) {
        return Some(4 * 1024 * 1024);
    }
    None
}

/// Classify a peeked `OnceLock<JvmExternalDeclarationIndex>` cell for the
/// proof-gated diagnostic ladder (#1619).
///
/// All three JVM analyzers hold that cell and all three must read it the same
/// way, so the mapping lives here rather than three times over. `None` is a
/// cell no resolution and no `warm_query_indexes` has filled yet: a diagnostic
/// may not fill it, because building it reads jars.
pub(crate) fn retained_external_index_state(
    retained: Option<&JvmExternalDeclarationIndex>,
) -> JvmRetainedExternalIndex {
    match retained {
        None => JvmRetainedExternalIndex::Unbuilt,
        Some(external) if external.production_diagnostic_count() > 0 => {
            JvmRetainedExternalIndex::Partial
        }
        Some(_) => JvmRetainedExternalIndex::Complete,
    }
}

/// The active dependency model, as [`JvmActiveSemanticModel`] narrows it for
/// `brokk-bifrost-jvm`.
///
/// The overlay is the *dispatching* analyzer's, so this is built at the
/// analysis-side shim where that analyzer is in hand, not inside a language
/// analyzer that only knows its own generation.
pub(crate) struct JvmOverlayModel<'a> {
    analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    overlay: Option<
        std::sync::Arc<
            brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
        >,
    >,
    truncated_discovery: bool,
}

impl<'a> JvmOverlayModel<'a> {
    /// Read the dispatching analyzer's published JVM external surface: the
    /// overlay, and whether the discovery that produced it reached everything
    /// the build declared (#2887).
    ///
    /// Java, Scala and Kotlin compile to one classpath, and the JVM ecosystem
    /// publishes its one discovery evidence under every language it serves, so
    /// the realm's truncation is whatever any of the three keys retained.
    /// Asking all three -- the ecosystem's own language list, not a second
    /// copy of it -- keeps this independent of which keys a publication used.
    pub(crate) fn new(
        analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    ) -> Self {
        let truncated_discovery =
            brokk_bifrost_analysis::analyzer::workspace::DependencyPackEcosystem::Jvm
                .languages()
                .iter()
                .filter_map(|language| analyzer.dependency_discovery_evidence(*language))
                .any(|evidence| evidence.truncated());
        Self {
            analyzer,
            overlay: analyzer.semantic_model_overlay_read().published(),
            truncated_discovery,
        }
    }
}

impl JvmActiveSemanticModel for JvmOverlayModel<'_> {
    fn is_published(&self) -> bool {
        // Publication means a declaration surface, not merely an overlay: a
        // bare JVM workspace activates generator-rule packs (e.g.
        // `bifrost.scala.case-class`) whose overlay declares no API at all,
        // and proving a name absent against that empty surface produced false
        // unrecognized-symbol errors for JDK types (#2678). Java, Scala and
        // Kotlin compile to one classpath, so a declaration surface published
        // for any of the three realms is the shared external surface.
        self.overlay.as_ref().is_some_and(|overlay| {
            ["java", "scala", "kotlin"]
                .iter()
                .any(|language| overlay.publishes_declaration_surface_for(language))
        })
    }

    fn discovery_truncated(&self) -> bool {
        // This rung is reached only after the name missed the model. Positive
        // JDK answers therefore remain independent of dependency content gaps.
        let gaps = match &self.overlay {
            Some(overlay) => overlay.jvm_dependency_gaps(),
            None => self
                .analyzer
                .active_semantic_model_snapshot()
                .map_or_else(|| Ok(Vec::new()), |snapshot| snapshot.jvm_dependency_gaps()),
        };
        match gaps {
            Ok(gaps) => {
                for gap in &gaps {
                    self.analyzer.record_query_incomplete(
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(gap.message().into()),
                    );
                }
                self.truncated_discovery || !gaps.is_empty()
            }
            Err(open) => {
                // An open model read must remain open, but must not erase the
                // terminal preparation outcomes published with this snapshot.
                if let Some(snapshot) = self.analyzer.active_semantic_model_snapshot() {
                    for gap in
                        brokk_bifrost_analysis::analyzer::semantic_model::overlay::dependency_gaps(
                            snapshot.active_models().preparation_failures(),
                            snapshot.active_models(),
                        )
                    {
                        self.analyzer.record_query_incomplete(
                            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(gap.message().into()),
                        );
                    }
                }

                self.analyzer.record_query_incomplete(
                    brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay::open_read_incompleteness(open),
                );
                true
            }
        }
    }

    fn qualified_name_disposition(&self, fqn: &str) -> JvmModelDisposition {
        let Some(overlay) = self.overlay.as_ref() else {
            return JvmModelDisposition::Absent;
        };
        // `symbols_named` posts every symbol under its simple name, its
        // qualified name and each alias, so it answers a bare `Widget` with
        // `com.acme.Widget`. A JVM caller has already walked its own import
        // tiers to produce a *qualified* spelling, and accepting the simple-name
        // posting would let any dependency type that happens to share a short
        // name silence a real error. Only the qualified spellings count: the
        // declared one, and the aliases, which are qualified too.
        let named = overlay.symbols_named(fqn);
        if matches!(
            named.disposition,
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(
                _
            )
        ) {
            return JvmModelDisposition::Open;
        }
        let declarations = named
            .records
            .iter()
            .filter(|symbol| {
                symbol.qualified_name == fqn || symbol.aliases.iter().any(|alias| alias == fqn)
            })
            .count();
        match declarations {
            0 if self.extraction_gap(fqn).is_none()
                && overlay.active_models().is_some_and(|models| {
                    models.shards().iter().any(|shard| {
                        shard.is_jvm_declaration_provider()
                            && shard.request_owned()
                            && !shard.extraction_deferred
                            && shard.completeness() != Completeness::Complete
                    })
                }) =>
            {
                JvmModelDisposition::Open
            }
            0 => JvmModelDisposition::Absent,
            1 => JvmModelDisposition::Unique,
            declarations => JvmModelDisposition::Conflicting { declarations },
        }
    }

    fn extraction_gap(&self, fqn: &str) -> Option<brokk_bifrost_jvm::proof::JvmPackExtractionGap> {
        let gap = self.overlay.as_ref()?.gapped(fqn)?;
        Some(brokk_bifrost_jvm::proof::JvmPackExtractionGap {
            pack_id: gap.pack_id.clone(),
            declaration: gap.declaration.clone(),
        })
    }
}

/// Shared interpretation of a proven JVM receiver-to-owner hierarchy route.
pub(crate) fn native_member_attribution(
    context: &brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::ProjectedNativeMemberContext,
) -> brokk_bifrost_analysis::analyzer::languages::NativeMemberAttribution {
    use brokk_bifrost_core::analyzer::structural::resolution::HierarchyRelation;

    use brokk_bifrost_core::analyzer::structural::resolution::MemberDispatchTier;

    use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;
    let direct = context.owner_path.len() == 1;
    brokk_bifrost_analysis::analyzer::languages::NativeMemberAttribution {
        dispatch_tier: if context.route_kind
            == brokk_bifrost_resolution::resolution::fact_resolution::FactMemberRouteKind::TypeQualified
        {
            MemberDispatchTier::StaticOrCompanion
        } else if direct {
            MemberDispatchTier::InherentOrDirect
        } else {
            MemberDispatchTier::InheritedOrPromoted
        },
        relations: vec![HierarchyRelation::Supertype; context.owner_path.len() - 1],
        precedence_tier: if direct {
            PrecedenceTier::OwnMember
        } else {
            PrecedenceTier::InheritedMember
        },
    }
}

pub(crate) mod dependency_packs {

    use crate::analyzer::jvm::external::jdk_home_for_dependency;
    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationEvidence;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackAdapter;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;

    use brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyResolverBounds;

    use brokk_bifrost_analysis::analyzer::store::StoreError;

    use brokk_bifrost_analysis::analyzer::workspace::DependencyPackEcosystem;

    use brokk_bifrost_analysis::analyzer::workspace::DependencyPackEcosystemOutcome;

    use brokk_bifrost_analysis::analyzer::workspace::build_tool_dependency_resolver_bounds;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_core::analyzer::project::Project;

    use brokk_bifrost_core::analyzer::config::JvmDependencyDiscoveryMode;

    use crate::analyzer::JvmDependencyPackAdapter;

    use crate::analyzer::resolve_jvm_semantic_pack_dependencies;

    use brokk_bifrost_core::hash::HashMap;
    use std::path::{Path, PathBuf};
    pub(crate) struct JvmDependencyResolver;

    impl DependencyResolver for JvmDependencyResolver {
        fn adapter(&self) -> &'static dyn DependencyPackAdapter {
            &JvmDependencyPackAdapter
        }

        fn dependency_inputs(&self) -> &'static [&'static str] {
            super::dependency_discovery::JVM_DEPENDENCY_INPUT_NAMES
        }

        fn bounds(&self, config: &AnalyzerConfig) -> DependencyResolverBounds {
            let discovery = &config.jvm.dependency_discovery;
            let runs_tools = discovery.mode == JvmDependencyDiscoveryMode::OfflineBuildTools;
            build_tool_dependency_resolver_bounds(
                runs_tools.then_some(discovery.timeout),
                Some(
                    brokk_bifrost_analysis::analyzer::store::maven_xml::MAX_BUILD_METADATA_BYTES
                        as u64,
                ),
            )
        }

        fn resolve(
            &self,
            config: &AnalyzerConfig,
            project: &dyn Project,
            digests: &brokk_bifrost_core::content_digest::ContentDigestCache,
            verifications: &brokk_bifrost_core::analyzer::external_selection::ToolchainVerifications,
            limits: &DependencyPackLimits,
            cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        ) -> DependencyDiscoveryOutcome {
            resolve_jvm_semantic_pack_dependencies(
                &config.jvm,
                project,
                digests,
                verifications,
                limits,
                cancellation,
            )
        }
    }

    /// Correlate a configured source toolchain with the exact pack produced from
    /// that home's artifacts. Discovery IDs are run-local join keys; only the
    /// prepared evidence's artifact digest authorizes later call applicability.
    pub(crate) fn prepared_jdk_artifacts_for_source_bindings(
        config: &AnalyzerConfig,
        host_root: Option<&Path>,
        outcomes: &[DependencyPackEcosystemOutcome],
    ) -> Option<HashMap<PathBuf, SemanticModelActivationEvidence>> {
        let jvm = outcomes
            .iter()
            .find(|outcome| outcome.ecosystem == DependencyPackEcosystem::Jvm)?;
        let mut by_home = HashMap::default();
        if let Some(preparation) = &jvm.preparation {
            let prepared = preparation
                .packs
                .iter()
                .map(|pack| (pack.dependency_id.as_str(), &pack.evidence))
                .collect::<HashMap<_, _>>();
            for dependency in &jvm.discovery.dependencies {
                let (Some(home), Some(evidence)) = (
                    jdk_home_for_dependency(dependency),
                    prepared.get(dependency.id.as_str()),
                ) else {
                    continue;
                };
                if !evidence.verified_raw_artifacts.is_empty() {
                    by_home.insert(home.to_path_buf(), (*evidence).clone());
                }
            }
        }
        let mut selected = HashMap::default();
        for binding in &config.jvm.standard_library_discovery.source_toolchains {
            let home = binding.jdk_home();
            let candidate = if home.is_absolute() {
                home.to_path_buf()
            } else if let Some(root) = host_root {
                root.join(home)
            } else {
                continue;
            };
            if let Ok(home) = std::fs::canonicalize(candidate)
                && let Some(evidence) = by_home.get(&home)
            {
                selected.insert(binding.jdk_home().to_path_buf(), evidence.clone());
            }
        }
        Some(selected)
    }

    pub(crate) fn configure_dependency_workspace(
        config: &mut AnalyzerConfig,
        project: &dyn brokk_bifrost_analysis::analyzer::Project,
    ) -> Result<(), StoreError> {
        for binding in crate::analyzer::jvm::toolchains_document::load_source_toolchains(project)
            .map_err(StoreError::new)?
        {
            let bindings = &mut config.jvm.standard_library_discovery.source_toolchains;
            if !bindings.contains(&binding) {
                bindings.push(binding);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod intrinsic_inventory_generator;

#[cfg(test)]
mod manual_listing_tests;

#[cfg(test)]
mod pinned_reader_project_tests;

#[doc(hidden)]
pub mod native_graph;

#[cfg(test)]
mod source_archive_limit_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        AuthoredPayload, Completeness, Provenance,
    };
    use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::{
        ArtifactProducerLimits, ExternalArtifactKind, ExternalArtifactPackProducer, ProductionLoss,
    };
    use std::io::Write;

    #[test]
    fn kotlin_and_scala_extract_source_jar_with_optional_zip64_footer() {
        let root = tempfile::tempdir().unwrap();
        let archive = root.path().join("zip64-sources.jar");
        let mut writer = zip::ZipWriter::new(std::fs::File::create(&archive).unwrap());
        for (name, source) in [
            ("demo/K.kt", "package demo\nclass KotlinInside"),
            ("demo/S.scala", "package demo\nclass ScalaInside"),
        ] {
            writer
                .start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(source.as_bytes()).unwrap();
        }
        writer.finish().unwrap();
        let mut bytes = std::fs::read(&archive).unwrap();
        let eocd = bytes.len() - 22;
        assert_eq!(&bytes[eocd..eocd + 4], b"PK\x05\x06");
        let directory_size = u32::from_le_bytes(bytes[eocd + 12..eocd + 16].try_into().unwrap());
        let directory_offset = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap());
        let tail = bytes.split_off(eocd);
        let mut record = [0u8; 56];
        record[..4].copy_from_slice(b"PK\x06\x06");
        record[4..12].copy_from_slice(&44u64.to_le_bytes());
        record[12..14].copy_from_slice(&45u16.to_le_bytes());
        record[14..16].copy_from_slice(&45u16.to_le_bytes());
        record[24..32].copy_from_slice(&2u64.to_le_bytes());
        record[32..40].copy_from_slice(&2u64.to_le_bytes());
        record[40..48].copy_from_slice(&u64::from(directory_size).to_le_bytes());
        record[48..56].copy_from_slice(&u64::from(directory_offset).to_le_bytes());
        bytes.extend_from_slice(&record);
        let mut locator = [0u8; 20];
        locator[..4].copy_from_slice(b"PK\x06\x07");
        locator[8..16].copy_from_slice(&(eocd as u64).to_le_bytes());
        locator[16..20].copy_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&locator);
        bytes.extend_from_slice(&tail);
        std::fs::write(&archive, &bytes).unwrap();
        let request = |kind, language| {
            brokk_bifrost_analysis::test_support::jvm_source_jar_request(
                archive.clone(),
                kind,
                "test.optional-zip64",
                language,
                "test:library",
                "1.0.0",
                Vec::new(),
                Provenance {
                    rust_artifact_approximation: None,
                    source: "fixture".into(),
                    revision: None,
                },
            )
        };
        let limits = ArtifactProducerLimits::default();
        for (production, expected) in [
            (
                kotlin_artifact::KotlinSourceJarPackProducer.produce_exact_artifact(
                    &request(ExternalArtifactKind::KotlinSourceJar, "kotlin"),
                    &limits,
                ),
                "demo.KotlinInside",
            ),
            (
                scala_artifact::ScalaSourceJarPackProducer.produce_exact_artifact(
                    &request(ExternalArtifactKind::ScalaSourceJar, "scala"),
                    &limits,
                ),
                "demo.ScalaInside",
            ),
        ] {
            let pack = production
                .pack
                .expect("optional ZIP64 source archive is accepted");
            assert!(pack.shards.iter().any(|shard| match &shard.payload {
                AuthoredPayload::DeclarationFacts { types, .. } =>
                    types.iter().any(|ty| ty.name == expected),
                _ => false,
            }));
        }
        // An otherwise well-formed footer that disagrees with the writer's
        // classic directory metadata must fail before declaration selection.
        bytes[eocd + 40] ^= 1;
        std::fs::write(&archive, bytes).unwrap();
        assert!(
            kotlin_artifact::KotlinSourceJarPackProducer
                .produce_exact_artifact(
                    &request(ExternalArtifactKind::KotlinSourceJar, "kotlin"),
                    &limits
                )
                .pack
                .is_none()
        );
        assert!(
            scala_artifact::ScalaSourceJarPackProducer
                .produce_exact_artifact(
                    &request(ExternalArtifactKind::ScalaSourceJar, "scala"),
                    &limits
                )
                .pack
                .is_none()
        );
    }

    #[test]
    fn kotlin_and_scala_accept_verified_directory_beyond_extraction_cap_as_partial() {
        let root = tempfile::tempdir().unwrap();
        let archive = root.path().join("large-sources.jar");
        let mut writer = zip::ZipWriter::new(std::fs::File::create(&archive).unwrap());
        let options = zip::write::SimpleFileOptions::default();
        for (name, source) in [
            ("demo/K.kt", "package demo\nclass KotlinInside"),
            ("demo/S.scala", "package demo\nclass ScalaInside"),
        ] {
            writer.start_file(name, options).unwrap();
            writer.write_all(source.as_bytes()).unwrap();
        }
        // Two source files plus 9,998 unrelated entries fill the inspected
        // prefix; the final source is outside the 10,000-entry cap.
        for index in 0..9_998 {
            writer
                .start_file(format!("other/{index}"), options)
                .unwrap();
        }
        writer.start_file("demo/Outside.kt", options).unwrap();
        writer.write_all(b"package demo\nclass Outside").unwrap();
        writer.finish().unwrap();
        let raw = std::fs::read(&archive).unwrap();
        assert_eq!(
            java_artifact::zip_directory_declared_entries(&raw),
            Some(10_001)
        );
        let mut cursor = std::io::Cursor::new(&raw);
        cursor.set_position(7);
        assert!(java_artifact::zip_raw_directory_matches_seekable(
            &mut cursor,
            MAX_SOURCE_ARCHIVE_DIRECTORY_ENTRIES,
            java_artifact::MAX_CENTRAL_DIRECTORY_BYTES,
            || false,
        ));
        assert_eq!(cursor.position(), 7);
        assert!(!java_artifact::zip_raw_directory_matches_seekable(
            &mut cursor,
            MAX_SOURCE_ARCHIVE_DIRECTORY_ENTRIES,
            java_artifact::MAX_CENTRAL_DIRECTORY_BYTES,
            || true,
        ));
        assert_eq!(cursor.position(), 7);

        let request = |kind, language| {
            brokk_bifrost_analysis::test_support::jvm_source_jar_request(
                archive.clone(),
                kind,
                "test.source-limit",
                language,
                "test:library",
                "1.0.0",
                Vec::new(),
                Provenance {
                    rust_artifact_approximation: None,
                    source: "fixture".into(),
                    revision: None,
                },
            )
        };
        let limits = ArtifactProducerLimits::default();
        let kotlin = kotlin_artifact::KotlinSourceJarPackProducer.produce_exact_artifact(
            &request(ExternalArtifactKind::KotlinSourceJar, "kotlin"),
            &limits,
        );
        let scala = scala_artifact::ScalaSourceJarPackProducer.produce_exact_artifact(
            &request(ExternalArtifactKind::ScalaSourceJar, "scala"),
            &limits,
        );
        for (production, expected) in [(kotlin, "demo.KotlinInside"), (scala, "demo.ScalaInside")] {
            assert_eq!(
                production.completeness,
                Completeness::Partial,
                "{:#?}",
                production.diagnostics
            );
            assert!(
                production
                    .loss_report
                    .losses
                    .contains(&ProductionLoss::Unscoped)
            );
            let pack = production.pack.expect("valid prefix remains available");
            let names = pack
                .shards
                .iter()
                .flat_map(|shard| match &shard.payload {
                    AuthoredPayload::DeclarationFacts { types, .. } => {
                        types.iter().map(|ty| ty.name.as_str()).collect::<Vec<_>>()
                    }
                    _ => Vec::new(),
                })
                .collect::<Vec<_>>();
            assert!(names.contains(&expected), "{names:?}");
            assert!(!names.contains(&"demo.Outside"));
        }

        // A forged end record must not turn an inconsistent directory into a
        // seemingly valid bounded prefix.
        let mut bytes = std::fs::read(&archive).unwrap();
        let end = bytes
            .windows(4)
            .rposition(|window| window == b"PK\x05\x06")
            .unwrap();
        let forged = 10_000u16.to_le_bytes();
        bytes[end + 8..end + 10].copy_from_slice(&forged);
        bytes[end + 10..end + 12].copy_from_slice(&forged);
        let mut cursor = std::io::Cursor::new(&bytes);
        cursor.set_position(7);
        assert!(!java_artifact::zip_raw_directory_matches_seekable(
            &mut cursor,
            MAX_SOURCE_ARCHIVE_DIRECTORY_ENTRIES,
            java_artifact::MAX_CENTRAL_DIRECTORY_BYTES,
            || false,
        ));
        assert_eq!(cursor.position(), 7);
        std::fs::write(&archive, bytes).unwrap();
        let kotlin = kotlin_artifact::KotlinSourceJarPackProducer.produce_exact_artifact(
            &request(ExternalArtifactKind::KotlinSourceJar, "kotlin"),
            &limits,
        );
        let scala = scala_artifact::ScalaSourceJarPackProducer.produce_exact_artifact(
            &request(ExternalArtifactKind::ScalaSourceJar, "scala"),
            &limits,
        );
        assert!(kotlin.pack.is_none());
        assert!(scala.pack.is_none());
    }
}
