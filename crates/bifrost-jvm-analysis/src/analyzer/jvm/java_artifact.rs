use crate::analyzer::jvm::java_array_dimension_count;
use brokk_bifrost_jvm::java::declarations::class_like_body_children_rev;
pub(crate) use brokk_bifrost_semantic_model::analyzer::semantic_model::java_classfile::*;

use brokk_bifrost_core::cancellation::CancellationToken;
#[cfg(test)]
use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExternalArtifactPackProducer;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProducerLimits;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProduction;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProductionRequest;

#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic_model::{AuthoredPayload, Completeness};

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::{
    BoundedProducerDiagnostics, ProductionLoss, ProductionLossReport, VerifiedDeclarationLossKey,
};

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExactArtifact;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExternalArtifactKind;

use brokk_bifrost_analysis::analyzer::semantic_model::HierarchyFact;

use brokk_bifrost_analysis::analyzer::semantic_model::HierarchyKind;

use brokk_bifrost_analysis::analyzer::semantic_model::Locator;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberFact;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberKind;

use brokk_bifrost_analysis::analyzer::semantic_model::Parameter;

use brokk_bifrost_analysis::analyzer::semantic_model::ParameterPassingMode;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProducerDiagnostic;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProducerDiagnosticSeverity;

use brokk_bifrost_analysis::analyzer::semantic_model::Signature;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeFact;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::TypeIdentity;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeKind;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;

use brokk_bifrost_analysis::analyzer::semantic_model::Visibility;

use brokk_bifrost_analysis::analyzer::semantic_model::WildcardVariance;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact_while;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::type_declaration_id;

use brokk_bifrost_core::analyzer::tree_walk::named_children_iter;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_jvm::java::declarations::{
    determine_package_name, explicit_java_source_visibility, java_modifier_keywords, node_text,
    parse_tree,
};
use brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::attributes::Attribute;
use brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::class_file::{
    ClassFile, ClassFlags,
};
use brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::constant_pool::ConstantPool;
#[cfg(test)]
use brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::fields::FieldFlags;
use brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::methods::MethodFlags;
use std::collections::BTreeSet;
use std::io::Cursor;
#[cfg(test)]
use std::io::Read;
#[cfg(test)]
use std::io::{Seek, SeekFrom};
use tree_sitter::Node;
use zip::ZipArchive;

pub(crate) use brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::{
    MAX_ARCHIVE_ENTRIES, MAX_CENTRAL_DIRECTORY_BYTES, MAX_CLASS_ENTRY_BYTES,
    MAX_TOTAL_ARCHIVE_BYTES,
};
pub(crate) const MAX_SOURCE_ENTRY_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct JavaJarPackProducer;

fn binary_declaration_has_loss(declaration: &JavaApiType) -> bool {
    declaration.jvm_inventory.as_ref().is_none_or(|inventory| {
        !inventory.callables_complete
            || !inventory.values_complete
            || !inventory.types_complete
            || !inventory.supertypes_complete
    })
}

/// Remove only hierarchy edges whose structured evidence can expose a hidden
/// owner or whose generic arguments name a hidden declaration. The producer
/// retains its scoped/open loss receipt and all unrelated edges and members.
pub(crate) fn sanitize_source_hierarchy(
    declaration: &mut JavaApiType,
    hidden_names: &HashSet<String>,
    hidden_ids: &HashSet<String>,
) -> (bool, bool) {
    fn arguments_reference_hidden(
        root: &TypeRef,
        names: &HashSet<String>,
        ids: &HashSet<String>,
    ) -> (bool, bool) {
        let mut pending: Vec<&TypeRef> = match root {
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                arguments.iter().collect()
            }
            _ => Vec::new(),
        };
        let mut visited = 0usize;
        while let Some(ty) = pending.pop() {
            visited += 1;
            if visited > 4096 {
                return (true, true);
            }
            match ty {
                TypeRef::Named {
                    name, arguments, ..
                } => {
                    if names.contains(name) {
                        return (true, false);
                    }
                    pending.extend(arguments);
                }
                TypeRef::Declared { id, arguments, .. } => {
                    if ids.contains(id) {
                        return (true, false);
                    }
                    pending.extend(arguments);
                }
                TypeRef::Projection {
                    owner,
                    trait_type,
                    arguments,
                    ..
                } => {
                    pending.push(owner);
                    pending.extend(trait_type.iter().map(Box::as_ref));
                    pending.extend(arguments);
                }
                TypeRef::Array { element }
                | TypeRef::ByRef { element, .. }
                | TypeRef::Pointer { element }
                | TypeRef::Slice { element }
                | TypeRef::FixedArray { element, .. }
                | TypeRef::Channel { element, .. } => pending.push(element),
                TypeRef::Map { key, value } => {
                    pending.push(key);
                    pending.push(value);
                }
                TypeRef::Wildcard { bound, .. } => pending.extend(bound.iter().map(Box::as_ref)),
                TypeRef::Tuple { elements } => pending.extend(elements),
                TypeRef::Function { parameters, result } => {
                    pending.extend(parameters.iter().map(|parameter| &parameter.r#type));
                    pending.extend(result.iter().map(Box::as_ref));
                }
                TypeRef::Unknown | TypeRef::TypeParameter { .. } => {}
            }
        }
        (false, false)
    }
    if hidden_names.is_empty() && hidden_ids.is_empty() {
        return (
            false,
            declaration
                .hierarchy_unknown_edges
                .iter()
                .flatten()
                .any(|evidence| evidence.argument_truncated),
        );
    }
    assert_eq!(
        declaration.hierarchy.len(),
        declaration.hierarchy_unknown_edges.len()
    );
    let mut truncated = false;
    let remove = declaration
        .hierarchy
        .iter()
        .zip(&declaration.hierarchy_unknown_edges)
        .map(|(edge, evidence)| {
            truncated |= evidence
                .as_ref()
                .is_some_and(|evidence| evidence.argument_truncated);
            // Public catalog projection removes this direct hidden edge, while
            // the private closure still needs it for hierarchy traversal.
            if matches!(&edge.target, TypeRef::Declared { id, .. } if hidden_ids.contains(id)) {
                return false;
            }
            let hidden_target = matches!(&edge.target, TypeRef::Named { .. })
                && evidence.as_ref().is_some_and(|evidence| {
                    evidence.unbounded && !hidden_names.is_empty()
                        || evidence
                            .candidates
                            .iter()
                            .any(|name| hidden_names.contains(name))
                });
            let (hidden_argument, argument_truncated) =
                arguments_reference_hidden(&edge.target, hidden_names, hidden_ids);
            let ast_argument_hidden = evidence.as_ref().is_some_and(|evidence| {
                evidence.argument_unbounded && !hidden_names.is_empty()
                    || evidence
                        .argument_candidates
                        .iter()
                        .any(|name| hidden_names.contains(name))
            });
            truncated |= argument_truncated
                || evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.argument_truncated);
            hidden_target || hidden_argument || ast_argument_hidden
        })
        .collect::<Vec<_>>();
    if !remove.iter().any(|remove| *remove) {
        return (false, truncated);
    }
    let mut index = 0;
    declaration.hierarchy.retain(|_| {
        let keep = !remove[index];
        index += 1;
        keep
    });
    let mut index = 0;
    declaration.hierarchy_unknown_edges.retain(|_| {
        let keep = !remove[index];
        index += 1;
        keep
    });
    if let Some(inventory) = &mut declaration.hidden_jvm_inventory {
        if let Some(offset) = inventory.supertypes.len().checked_sub(remove.len()) {
            let mut index = 0;
            inventory.supertypes.retain(|_| {
                let keep = index < offset || !remove[index - offset];
                index += 1;
                keep
            });
        } else {
            inventory.supertypes.clear();
        }
        inventory.supertypes_complete = false;
    }
    declaration.callable_surface_complete = false;
    for member in &mut declaration.members {
        member.callable_family_complete = false;
    }
    (true, truncated)
}

brokk_bifrost_semantic_model::implement_external_artifact_pack_producer!(
    JavaJarPackProducer,
    produce
);

impl JavaJarPackProducer {
    fn produce(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
    ) -> ArtifactProduction {
        self.produce_with_source_loss_stop(request, limits, cancellation, &mut false)
    }

    pub(super) fn produce_with_source_loss_stop(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        source_loss_stopped: &mut bool,
    ) -> ArtifactProduction {
        *source_loss_stopped = false;
        if !matches!(
            request.artifact_kind,
            ExternalArtifactKind::JavaSourceJar | ExternalArtifactKind::JavaClassJar
        ) {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.kind".to_owned(),
                    location: None,
                    declaration: None,
                    message: "Java producer requires a source or class JAR artifact".to_owned(),
                },
                limits,
            );
        }
        let artifact = match read_exact_artifact_while(&request.path, limits, || {
            cancellation.is_some_and(CancellationToken::is_cancelled)
        }) {
            Ok(artifact) => artifact,
            Err(diagnostic) => {
                let mut failed = ArtifactProduction::failed(diagnostic, limits);
                if request.artifact_kind == ExternalArtifactKind::JavaClassJar {
                    failed.loss_report.losses.push(ProductionLoss::Unscoped);
                }
                return failed;
            }
        };
        self.produce_loaded_artifact_with_source_loss_stop(
            request,
            limits,
            cancellation,
            &artifact,
            source_loss_stopped,
        )
        .0
    }

    pub fn produce_loaded_artifact(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
    ) -> ArtifactProduction {
        self.produce_loaded_artifact_with_merge_evidence(request, limits, cancellation, artifact)
            .0
    }

    pub(super) fn produce_loaded_artifact_with_merge_evidence(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
    ) -> (ArtifactProduction, super::external::JvmMergeEvidence) {
        self.produce_loaded_artifact_with_source_loss_stop(
            request,
            limits,
            cancellation,
            artifact,
            &mut false,
        )
    }

    pub(super) fn produce_loaded_artifact_with_source_loss_stop(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
        source_loss_stopped: &mut bool,
    ) -> (ArtifactProduction, super::external::JvmMergeEvidence) {
        *source_loss_stopped = false;
        let mut evidence = super::external::JvmMergeEvidence::default();
        let mut production = self.produce_loaded_artifact_inner(
            request,
            limits,
            cancellation,
            artifact,
            &mut evidence,
            source_loss_stopped,
        );
        if matches!(
            request.artifact_kind,
            ExternalArtifactKind::JavaClassJar | ExternalArtifactKind::JavaSourceJar
        ) && !production.loss_report.exhaustive
            && production.loss_report.losses.is_empty()
        {
            production.loss_report.losses.push(ProductionLoss::Unscoped);
        }
        (production, evidence)
    }

    fn produce_loaded_artifact_inner(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
        merge_evidence: &mut super::external::JvmMergeEvidence,
        source_loss_stopped: &mut bool,
    ) -> ArtifactProduction {
        let jar_name = match artifact.path().file_name().and_then(|name| name.to_str()) {
            Some(name) => name.to_owned(),
            None => {
                return ArtifactProduction::failed(
                    ProducerDiagnostic {
                        severity: ProducerDiagnosticSeverity::Error,
                        source_entry: None,
                        code: "artifact.path_encoding".to_owned(),
                        location: None,
                        declaration: None,
                        message: "artifact filename is not valid UTF-8".to_owned(),
                    },
                    limits,
                );
            }
        };
        let (code, message) = match zip_directory_status(artifact.bytes()) {
            ZipDirectoryStatus::Valid => (None, ""),
            ZipDirectoryStatus::Exceeded => (
                Some(super::producer_codes::LIMIT_ARCHIVE_DIRECTORY.code),
                "JAR central directory exceeds bounded entry or byte limits",
            ),
            ZipDirectoryStatus::Invalid => (
                Some(super::producer_codes::JAVA_ARCHIVE_INVALID.code),
                "artifact is not a readable ZIP/JAR archive",
            ),
        };
        if let Some(code) = code {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: code.to_owned(),
                    location: None,
                    declaration: None,
                    message: message.to_owned(),
                },
                limits,
            );
        }
        let mut archive = match ZipArchive::new(Cursor::new(artifact.bytes())) {
            Ok(archive) => archive,
            Err(_) => {
                return ArtifactProduction::failed(
                    ProducerDiagnostic {
                        severity: ProducerDiagnosticSeverity::Error,
                        source_entry: None,
                        code: super::producer_codes::JAVA_ARCHIVE_INVALID.code.to_owned(),
                        location: None,
                        declaration: None,
                        message: "artifact is not a readable ZIP/JAR archive".to_owned(),
                    },
                    limits,
                );
            }
        };
        if !zip_directory_matches(
            artifact.bytes(),
            archive.central_directory_start(),
            archive.len(),
            MAX_ARCHIVE_ENTRIES,
            MAX_CENTRAL_DIRECTORY_BYTES,
        ) {
            // ZipArchive can collapse duplicate entry names. Its retained list
            // then cannot establish what the archive would select by name.
            let mut failed = ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: super::producer_codes::JAVA_ARCHIVE_INVALID.code.to_owned(),
                    location: None,
                    declaration: None,
                    message: "JAR central directory entry count does not match retained entries"
                        .to_owned(),
                },
                limits,
            );
            failed.loss_report = ProductionLossReport {
                exhaustive: false,
                losses: vec![ProductionLoss::Unscoped],
            };
            return failed;
        }
        let mut diagnostics = BoundedProducerDiagnostics::new(limits);
        let mut enclosing_scopes = EnclosingScopeResolver::default();
        let mut declarations = Vec::new();
        let mut binary_evidence = Vec::new();
        let mut local_evidence = Vec::new();
        let mut binary_inventory_complete = true;
        let mut versioned_selection = VersionedJarSelection::default();
        let mut source_entries = Vec::new();
        let mut source_losses = ProductionLossReport::default();
        let mut source_loss_budget = SourceLossBudget::new(limits.max_records);
        let mut remaining_records = limits.max_records;
        let mut record_limit_hit = false;
        let entry_limit = archive.len().min(MAX_ARCHIVE_ENTRIES);
        if request.artifact_kind == ExternalArtifactKind::JavaClassJar {
            use brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::{
                ClassArchiveEvent, ClassArchiveFailure, ClassArchiveIssue, ClassArchiveLimits,
                visit_open_class_archive,
            };
            let result = visit_open_class_archive(
                &mut archive,
                ClassArchiveLimits {
                    max_entries: MAX_ARCHIVE_ENTRIES,
                    max_directory_bytes: MAX_CENTRAL_DIRECTORY_BYTES,
                    max_entry_bytes: MAX_CLASS_ENTRY_BYTES,
                    max_decoded_bytes: MAX_TOTAL_ARCHIVE_BYTES,
                },
                cancellation,
                |listing, event, mut scope_archive| {
                    match event {
                        ClassArchiveEvent::Listing => {
                            if listing.incomplete {
                                versioned_selection.mark_listing_incomplete();
                            }
                            for name in listing.entries.iter().flatten() {
                                versioned_selection.observe_entry(name);
                            }
                        }
                        ClassArchiveEvent::Candidate { .. } => {
                            return !versioned_selection.is_listing_incomplete();
                        }
                        ClassArchiveEvent::Issue(issue) => {
                            binary_inventory_complete = false;
                            match issue {
                                ClassArchiveIssue::Entry { index } => {
                                    versioned_selection.mark_listing_incomplete();
                                    diagnostics.warning(super::producer_codes::JAVA_ARCHIVE_ENTRY.code, None, format!("could not read archive entry at index {index}"));
                                }
                                ClassArchiveIssue::EntryName { index, message } => {
                                    versioned_selection.mark_listing_incomplete();
                                    diagnostics.warning(super::producer_codes::JAVA_ARCHIVE_ENTRY_NAME.code, None, format!("could not decode archive entry name at index {index}: {message}"));
                                }
                                ClassArchiveIssue::VersionedClass { name } => diagnostics.warning(super::producer_codes::JAVA_CLASS_MULTI_RELEASE_UNSELECTED.code, Some(name), "versioned class selection requires a verified runtime and manifest"),
                                ClassArchiveIssue::SelectionUnknown { name } => diagnostics.warning(super::producer_codes::JAVA_ARCHIVE_ENTRY.code, Some(name), "archive listing cannot establish class selection"),
                                ClassArchiveIssue::EntryLimit { name } => diagnostics.warning("limit.archive_bytes", Some(name), "archive entry exceeded the bounded Java extraction budget"),
                                ClassArchiveIssue::EntryRead { name } => diagnostics.warning(super::producer_codes::JAVA_ARCHIVE_ENTRY_READ.code, Some(name), "could not read bounded archive entry bytes"),
                                ClassArchiveIssue::InvalidClass { name, reason } => {
                                    use brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::{ClassFileError, InvalidClassReason};
                                    let (code, message) = match reason {
                                        InvalidClassReason::Decode(ClassFileError::UnknownConstantTag(tag)) => (super::producer_codes::JAVA_CLASS_UNKNOWN_CONSTANT_TAG.code, format!("unknown constant-pool tag {tag}")),
                                        InvalidClassReason::Decode(error) => (super::producer_codes::JAVA_CLASS_INVALID.code, format!("class decoder failed: {error:?}")),
                                        InvalidClassReason::ModuleFlag => (super::producer_codes::JAVA_CLASS_INVALID.code, "ACC_MODULE on an ordinary class entry".to_owned()),
                                        InvalidClassReason::IdentityMismatch => (super::producer_codes::JAVA_CLASS_INVALID.code, "class entry path does not match its binary identity".to_owned()),
                                    };
                                    diagnostics.warning(code, Some(name), message);
                                },
                            }
                        }
                        ClassArchiveEvent::Class(raw) => {
                            let entry_name = raw.name;
                            let enclosing = class_exact_enclosing_decoded(&raw.class);
                            let is_local = class_is_local_or_anonymous_decoded(&raw.class);
                            if versioned_selection.has_versioned()
                                && !is_local
                                && !versioned_selection.allows_decoded_class(
                                    &entry_name,
                                    &raw.class,
                                    enclosing.as_deref(),
                                )
                            {
                                binary_inventory_complete = false;
                                diagnostics.warning(
                                    super::producer_codes::JAVA_CLASS_MULTI_RELEASE_UNSELECTED.code,
                                    Some(entry_name),
                                    "class or enclosing class selection is not established",
                                );
                                return true;
                            }
                            if enclosing.is_none() && is_local {
                                if !take_record(&mut remaining_records, &mut record_limit_hit) {
                                    binary_inventory_complete = false;
                                    return true;
                                }
                                match binary_hierarchy_evidence_decoded(&raw.class) {
                                    Some(evidence)
                                        if evidence.targets().all(|raw| {
                                            !raw.contains(['.', ';', '[', '\\', '\0'])
                                                && !raw.split('/').any(str::is_empty)
                                        }) =>
                                    {
                                        local_evidence.push(evidence)
                                    }
                                    _ => {
                                        binary_inventory_complete = false;
                                        diagnostics.warning(
                                            super::producer_codes::JAVA_CLASS_INVALID.code,
                                            Some(entry_name),
                                            "local class hierarchy identity is malformed",
                                        );
                                    }
                                }
                                return true;
                            }
                            match class_api_type_decoded(
                                &jar_name,
                                &entry_name,
                                &raw.class,
                                &mut |outer| {
                                    enclosing_scopes.parameters(
                                        outer,
                                        scope_archive
                                            .as_deref_mut()
                                            .expect("class event has archive"),
                                        "",
                                        limits.max_signature_depth,
                                    )
                                },
                                limits.max_signature_depth,
                                &mut remaining_records,
                                &mut record_limit_hit,
                                &mut diagnostics,
                            ) {
                                ClassEntryResult::Declaration(mut declaration) => {
                                    binary_inventory_complete &=
                                        !binary_declaration_has_loss(&declaration);
                                    match (enclosing, binary_hierarchy_evidence_decoded(&raw.class))
                                    {
                                        (Some(enclosing), Some(evidence)) => {
                                            declaration.enclosing = enclosing;
                                            binary_evidence.push(evidence);
                                        }
                                        _ => binary_inventory_complete = false,
                                    }
                                    declarations.push(declaration);
                                }
                                ClassEntryResult::Excluded => {}
                                ClassEntryResult::Skipped => binary_inventory_complete = false,
                                ClassEntryResult::Invalid => {
                                    binary_inventory_complete = false;
                                    diagnostics.warning(
                                        super::producer_codes::JAVA_CLASS_INVALID.code,
                                        Some(entry_name),
                                        "class entry did not contain supported bounded metadata",
                                    );
                                }
                            }
                        }
                    }
                    true
                },
            );
            if let Err(error) = result {
                let (code, message) = match error {
                    ClassArchiveFailure::Cancelled => (
                        "artifact.cancelled",
                        "Java archive production was cancelled",
                    ),
                    ClassArchiveFailure::InvalidArchive => (
                        super::producer_codes::JAVA_ARCHIVE_INVALID.code,
                        "artifact is not a readable ZIP/JAR archive",
                    ),
                    ClassArchiveFailure::DirectoryLimit => (
                        super::producer_codes::LIMIT_ARCHIVE_DIRECTORY.code,
                        "JAR central directory exceeds bounded entry or byte limits",
                    ),
                };
                return ArtifactProduction::failed(
                    ProducerDiagnostic {
                        severity: ProducerDiagnosticSeverity::Error,
                        source_entry: None,
                        code: code.to_owned(),
                        location: None,
                        declaration: None,
                        message: message.to_owned(),
                    },
                    limits,
                );
            }
        } else {
            let mut total_bytes = 0u64;
            if archive.len() > MAX_ARCHIVE_ENTRIES {
                binary_inventory_complete = false;
                diagnostics.warning(
                    super::producer_codes::LIMIT_ARCHIVE_ENTRIES.code,
                    None,
                    format!("producer inspected at most {MAX_ARCHIVE_ENTRIES} archive entries"),
                );
            }
            for index in 0..entry_limit {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return ArtifactProduction::failed(
                        ProducerDiagnostic {
                            severity: ProducerDiagnosticSeverity::Error,
                            source_entry: None,
                            code: "artifact.cancelled".to_owned(),
                            location: None,
                            declaration: None,
                            message: "Java archive production was cancelled".to_owned(),
                        },
                        limits,
                    );
                }
                let Ok(entry) = archive.by_index(index) else {
                    binary_inventory_complete = false;
                    diagnostics.warning(
                        super::producer_codes::JAVA_ARCHIVE_ENTRY.code,
                        None,
                        format!("could not read archive entry at index {index}"),
                    );
                    continue;
                };
                let entry_name = match entry.name() {
                    Ok(name) => name.into_owned(),
                    Err(error) => {
                        binary_inventory_complete = false;
                        diagnostics.warning(
                            super::producer_codes::JAVA_ARCHIVE_ENTRY_NAME.code,
                            None,
                            format!(
                                "could not decode archive entry name at index {index}: {error}"
                            ),
                        );
                        continue;
                    }
                };
                let selected = match request.artifact_kind {
                    ExternalArtifactKind::JavaSourceJar => entry_name.ends_with(".java"),
                    ExternalArtifactKind::JavaClassJar => unreachable!(),
                    ExternalArtifactKind::ScalaSourceJar
                    | ExternalArtifactKind::KotlinSourceJar
                    | ExternalArtifactKind::JdkSourceZip
                    | ExternalArtifactKind::DotNetAssembly
                    | ExternalArtifactKind::NpmPackageManifest
                    | ExternalArtifactKind::TypeScriptDeclarationFile
                    | ExternalArtifactKind::RustdocJson
                    | ExternalArtifactKind::GoSourceSet
                    | ExternalArtifactKind::PythonStub
                    | ExternalArtifactKind::PythonSource
                    | ExternalArtifactKind::RubyGemArchive
                    | ExternalArtifactKind::ComposerPackageSourceSet
                    | ExternalArtifactKind::PhpDeclarationStub
                    | ExternalArtifactKind::CppHeaderSourceSet
                    | ExternalArtifactKind::JdkJmodSet
                    | ExternalArtifactKind::RustdocJsonSet
                    | ExternalArtifactKind::TypeScriptLibrarySet => false,
                };
                if !selected {
                    continue;
                }
                if !brokk_bifrost_semantic_model::analyzer::semantic_model::validate::is_canonical_relative_path(&entry_name) {
                    binary_inventory_complete = false;
                    diagnostics.warning("java.archive.entry_path", Some(entry_name), "Java source entry path is not canonical");
                    continue;
                }
                let size = entry.size();
                let bytes = match brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::read_bounded_archive_entry(
                    entry,
                    size,
                    MAX_SOURCE_ENTRY_BYTES,
                    MAX_TOTAL_ARCHIVE_BYTES,
                    &mut total_bytes,
                ) {
                    Ok(bytes) => bytes,
                    Err(brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::ArchiveEntryFailure::LimitExceeded) => {
                        binary_inventory_complete = false;
                        diagnostics.warning(
                            "limit.archive_bytes",
                            Some(entry_name),
                            "archive entry exceeded the bounded Java extraction budget",
                        );
                        continue;
                    }
                    Err(brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::ArchiveEntryFailure::ReadFailed) => {
                        binary_inventory_complete = false;
                        diagnostics.warning(
                            super::producer_codes::JAVA_ARCHIVE_ENTRY_READ.code,
                            Some(entry_name),
                            "could not read bounded archive entry bytes",
                        );
                        continue;
                    }
                };
                match String::from_utf8(bytes) {
                    Ok(source) => source_entries.push((entry_name, source)),
                    Err(_) => {
                        binary_inventory_complete = false;
                        diagnostics.warning(
                            super::producer_codes::JAVA_SOURCE_ENCODING.code,
                            Some(entry_name),
                            "Java source entry is not valid UTF-8",
                        );
                    }
                }
            }
        }
        enclosing_scopes.report_unread(
            &mut diagnostics,
            None,
            super::producer_codes::JAVA_ARCHIVE_ENTRY_READ.code,
        );
        if request.artifact_kind == ExternalArtifactKind::JavaClassJar
            && enclosing_scopes.has_unread()
        {
            binary_inventory_complete = false;
        }
        if request.artifact_kind == ExternalArtifactKind::JavaSourceJar {
            if !binary_inventory_complete {
                source_loss_budget.record(&mut source_losses, ProductionLoss::Unscoped, 0);
            }
            let mut known_types = HashSet::default();
            // The declaration census serves name lookup, not emitted records.
            // A tiny output budget must still resolve the first retained type
            // against ordinary archive peers. Keep this independent pass
            // bounded even when the caller permits only one output record.
            let mut index_remaining = limits.max_records.max(MAX_ARCHIVE_ENTRIES);
            let mut index_limit_hit = false;
            let mut index_incomplete = false;
            let mut index_unavailable = false;
            for (_, source) in &source_entries {
                let Some(tree) = parse_tree(source) else {
                    index_unavailable = true;
                    continue;
                };
                let body_only_recovery = source_body_recovery(tree.root_node(), cancellation);
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return ArtifactProduction::failed(
                        ProducerDiagnostic {
                            severity: ProducerDiagnosticSeverity::Error,
                            source_entry: None,
                            code: "artifact.cancelled".to_owned(),
                            location: None,
                            declaration: None,
                            message: "Java source production was cancelled".to_owned(),
                        },
                        limits,
                    );
                }
                let Some(index) = source_declaration_index_from_root(
                    tree.root_node(),
                    source,
                    &mut index_remaining,
                    &mut index_limit_hit,
                    body_only_recovery,
                ) else {
                    index_unavailable = true;
                    continue;
                };
                index_incomplete |= index.recovered && !index_limit_hit;
                for name in index.type_names {
                    if !known_types.insert(name) {
                        index_incomplete = true;
                    }
                }
                if index_limit_hit {
                    break;
                }
            }
            if index_unavailable || index_limit_hit || index_incomplete {
                source_loss_budget.record(&mut source_losses, ProductionLoss::Unscoped, 0);
                let (code, message) = if index_unavailable {
                    (
                        super::producer_codes::JAVA_SOURCE_INDEX_UNAVAILABLE.code,
                        "Java source declaration census could not be parsed",
                    )
                } else if index_limit_hit {
                    (
                        super::producer_codes::LIMIT_RECORDS.code,
                        "Java source declaration census reached its record limit",
                    )
                } else {
                    (
                        super::producer_codes::JAVA_SOURCE_INDEX_INCOMPLETE.code,
                        "Java source declaration census is incomplete or ambiguous",
                    )
                };
                diagnostics.warning(code, None, message);
            }
            for (entry_name, source) in source_entries {
                if source_loss_budget.exhausted {
                    break;
                }
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return ArtifactProduction::failed(
                        ProducerDiagnostic {
                            severity: ProducerDiagnosticSeverity::Error,
                            source_entry: None,
                            code: "artifact.cancelled".to_owned(),
                            location: None,
                            declaration: None,
                            message: "Java source production was cancelled".to_owned(),
                        },
                        limits,
                    );
                }
                let mut source_declarations = source_api_types_in_mode_with_budget(
                    &entry_name,
                    &source,
                    &known_types,
                    limits.max_signature_depth,
                    &mut remaining_records,
                    &mut record_limit_hit,
                    &mut diagnostics,
                    false,
                    None,
                    Some(&mut source_losses),
                    SourceEmissionMode::All,
                    None,
                    Some(&mut source_loss_budget),
                    cancellation,
                );
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return ArtifactProduction::failed(
                        ProducerDiagnostic {
                            severity: ProducerDiagnosticSeverity::Error,
                            source_entry: None,
                            code: "artifact.cancelled".to_owned(),
                            location: None,
                            declaration: None,
                            message: "Java source production was cancelled".to_owned(),
                        },
                        limits,
                    );
                }
                // A published sources jar is not the compiler input of its
                // class jar: an annotation processor such as Lombok adds
                // overloads the source never declares. The class jar
                // certifies those families instead. A JDK src.zip is the
                // source the JDK was compiled from, so its claims stand.
                for member in source_declarations
                    .iter_mut()
                    .flat_map(|declaration| declaration.members.iter_mut())
                {
                    member.callable_family_complete = false;
                }
                declarations.extend(source_declarations);
            }
        }
        if record_limit_hit {
            diagnostics.warning(
                "limit.records",
                None,
                format!(
                    "producer stopped after {} declaration records",
                    limits.max_records
                ),
            );
        }
        if binary_inventory_complete && !local_evidence.is_empty() {
            let mut names = HashSet::default();
            for evidence in &binary_evidence {
                binary_inventory_complete &= names.insert(evidence.binary_name());
            }
            for evidence in &local_evidence {
                binary_inventory_complete &= names.insert(evidence.binary_name());
            }
            let local_names: HashSet<_> = local_evidence
                .iter()
                .map(BinaryHierarchyEvidence::binary_name)
                .collect();
            if binary_evidence
                .iter()
                .flat_map(|evidence| evidence.targets())
                .any(|target| local_names.contains(target))
            {
                binary_inventory_complete = false;
            }
        }
        if request.artifact_kind == ExternalArtifactKind::JavaClassJar && binary_inventory_complete
        {
            let mut owners: HashMap<String, Vec<Visibility>> = HashMap::default();
            for declaration in &declarations {
                owners
                    .entry(declaration.name.clone())
                    .or_default()
                    .push(declaration.visibility);
            }
            for declaration in &mut declarations {
                let mut owner = declaration.package_name.clone();
                for part in &declaration.enclosing {
                    if !owner.is_empty() {
                        owner.push('.');
                    }
                    owner.push_str(part);
                    match owners.get(&owner).map(Vec::as_slice) {
                        Some([visibility]) => {
                            declaration.visibility =
                                restrict_visibility(declaration.visibility, *visibility);
                        }
                        _ => binary_inventory_complete = false,
                    }
                }
            }
        } else {
            apply_enclosing_visibility(&mut declarations);
        }
        let binary_evidence = (request.artifact_kind == ExternalArtifactKind::JavaClassJar
            && binary_inventory_complete
            && !record_limit_hit
            && archive.len() <= MAX_ARCHIVE_ENTRIES)
            .then_some(binary_evidence);
        if binary_evidence.is_none() {
            apply_enclosing_visibility(&mut declarations);
            declarations.retain(|declaration| {
                matches!(
                    declaration.visibility,
                    Visibility::Public | Visibility::Protected
                )
            });
        }
        if request.artifact_kind == ExternalArtifactKind::JavaClassJar {
            // Keep base entries that no versioned path can shadow. The whole
            // archive receipt stays open because selection is not established.
            declarations.retain(|declaration| match declaration.locator.as_ref() {
                Locator::Artifact { symbol, .. } => versioned_selection.allows_base(symbol),
                _ => false,
            });
        }
        if !record_limit_hit
            && (request.artifact_kind == ExternalArtifactKind::JavaSourceJar
                && source_losses.losses.is_empty()
                && !source_loss_budget.exhausted
                || request.artifact_kind == ExternalArtifactKind::JavaClassJar
                    && binary_evidence.is_some())
        {
            for declaration in &declarations {
                let id = type_declaration_id(TypeIdentity {
                    ecosystem: "jvm",
                    name: &declaration.name,
                });
                merge_evidence
                    .types
                    .push(super::external::JvmMergeTypeIdentity {
                        record_id: id.clone(),
                        module: None,
                        package: declaration.package_name.clone(),
                        enclosing: declaration.enclosing.clone(),
                        declaration: declaration.name.clone(),
                    });
            }
        }
        let production = finish_production(
            request,
            limits,
            artifact.sha256(),
            super::jvm_pack_producer_version(),
            declarations,
            binary_evidence,
            diagnostics,
            &mut source_losses,
            &mut source_loss_budget,
        );
        *source_loss_stopped = request.artifact_kind == ExternalArtifactKind::JavaSourceJar
            && source_loss_budget.exhausted;
        if request.artifact_kind == ExternalArtifactKind::JavaSourceJar
            && (!production.loss_report.exhaustive || !production.loss_report.losses.is_empty())
        {
            merge_evidence.types.clear();
        }
        production
    }
}

/// A complete archive listing is needed before any base entry can be selected.
#[cfg(test)]
mod versioned_jar_selection_tests {
    use super::{VersionedJarSelection, class_exact_enclosing};

    // A child-to-outer link, optionally with the outer-to-grandparent link.
    fn nested_class_bytes(include_grandparent: bool) -> Vec<u8> {
        fn utf8(pool: &mut Vec<u8>, s: &str) {
            pool.push(1);
            pool.extend_from_slice(&(s.len() as u16).to_be_bytes());
            pool.extend_from_slice(s.as_bytes());
        }
        let mut pool = Vec::new();
        for name in ["p/Child", "p/Outer", "p/Grand", "java/lang/Object"] {
            let index = match name {
                "p/Child" => 1u16,
                "p/Outer" => 3,
                "p/Grand" => 5,
                _ => 7,
            };
            utf8(&mut pool, name);
            pool.push(7);
            pool.extend_from_slice(&index.to_be_bytes());
        }
        utf8(&mut pool, "Child");
        utf8(&mut pool, "Outer");
        utf8(&mut pool, "InnerClasses");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xcafebabeu32.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&52u16.to_be_bytes());
        bytes.extend_from_slice(&12u16.to_be_bytes());
        bytes.extend_from_slice(&pool);
        for value in [0x0021u16, 2, 8, 0, 0, 0, 1, 11] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        let count = if include_grandparent { 2u16 } else { 1 };
        bytes.extend_from_slice(&(2u32 + u32::from(count) * 8).to_be_bytes());
        bytes.extend_from_slice(&count.to_be_bytes());
        for value in [2u16, 4, 9, 1] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        if include_grandparent {
            for value in [4u16, 6, 10, 1] {
                bytes.extend_from_slice(&value.to_be_bytes());
            }
        }
        bytes
    }

    #[test]
    fn listing_fences_only_known_competitors_and_all_unknowns() {
        let mut selection = VersionedJarSelection::default();
        assert!(!selection.observe_entry("fixture/Api.class"));
        assert!(selection.allows_base("fixture/Api.class"));
        assert!(selection.observe_entry("META-INF/versions/17/fixture/Api.class"));
        assert!(selection.has_versioned());
        assert!(!selection.allows_base("fixture/Api.class"));
        assert!(!selection.allows_base("META-INF/versions/17/fixture/Api.class"));
        assert!(selection.allows_base("fixture/Other.class"));
        assert!(selection.observe_entry("META-INF/versions/invalid/fixture/Api.class"));
        assert!(!selection.allows_base("fixture/Other.class"));

        let mut incomplete = VersionedJarSelection::default();
        incomplete.mark_listing_incomplete();
        assert!(!incomplete.allows_base("fixture/Other.class"));
    }

    #[test]
    fn versioned_descriptor_does_not_mask_real_or_malformed_entries() {
        let descriptor = "META-INF/versions/9/module-info.class";
        let mut only_descriptor = VersionedJarSelection::default();
        assert!(!only_descriptor.observe_entry(descriptor));
        assert!(!only_descriptor.has_versioned());
        let mut observed = Vec::new();
        for (entry, base) in [
            (
                "META-INF/versions/9/p/module-info.class",
                "p/module-info.class",
            ),
            (
                "META-INF/versions/9/notmodule-info.class",
                "notmodule-info.class",
            ),
            ("META-INF/versions/9/Foo.class", "Foo.class"),
        ] {
            let mut selection = VersionedJarSelection::default();
            assert!(!selection.observe_entry(descriptor));
            assert!(selection.observe_entry(entry), "{entry}");
            assert!(selection.has_versioned(), "{entry}");
            observed.push((base, selection.allows_base(base)));
            observed.push((
                "fixture/Other.class",
                selection.allows_base("fixture/Other.class"),
            ));
        }
        for entry in [
            "META-INF/versions/8/module-info.class",
            "META-INF/versions/09/module-info.class",
        ] {
            let mut selection = VersionedJarSelection::default();
            assert!(!selection.observe_entry(descriptor));
            assert!(selection.observe_entry(entry), "{entry}");
            assert!(selection.has_versioned(), "{entry}");
            observed.push((entry, selection.allows_base("fixture/Other.class")));
        }
        assert_eq!(
            observed,
            vec![
                ("p/module-info.class", false),
                ("fixture/Other.class", true),
                ("notmodule-info.class", false),
                ("fixture/Other.class", true),
                ("Foo.class", false),
                ("fixture/Other.class", true),
                ("META-INF/versions/8/module-info.class", false),
                ("META-INF/versions/09/module-info.class", false),
            ]
        );
    }

    #[test]
    fn verified_enclosing_chain_fences_direct_transitive_and_missing_owners() {
        let outer = include_bytes!("fixtures/enclosing-signature/enclosing/Outer.class");
        let inner = include_bytes!("fixtures/enclosing-signature/enclosing/Outer$Inner.class");
        let mut selection = VersionedJarSelection::default();
        selection.observe_entry("enclosing/Outer.class");
        selection.observe_entry("enclosing/Outer$Inner.class");
        assert!(selection.allows_class("enclosing/Outer.class", outer));
        assert!(selection.allows_class("enclosing/Outer$Inner.class", inner));
        let mut unrelated = VersionedJarSelection::default();
        unrelated.observe_entry("enclosing/Outer.class");
        unrelated.observe_entry("enclosing/Outer$Inner.class");
        unrelated.observe_entry("META-INF/versions/17/unrelated/Other.class");
        assert!(unrelated.allows_class("enclosing/Outer.class", outer));
        assert!(!unrelated.allows_class("enclosing/Outer$Inner.class", inner));
        selection.observe_entry("META-INF/versions/17/enclosing/Outer.class");
        assert!(!selection.allows_class("enclosing/Outer$Inner.class", inner));

        let nested = nested_class_bytes(true);
        assert_eq!(
            class_exact_enclosing(&nested),
            Some(vec!["Grand".into(), "Outer".into()])
        );
        let mut transitive = VersionedJarSelection::default();
        for entry in ["p/Grand.class", "p/Outer.class", "p/Child.class"] {
            transitive.observe_entry(entry);
        }
        assert!(transitive.allows_class("p/Child.class", &nested));
        transitive.observe_entry("META-INF/versions/17/p/Grand.class");
        assert!(!transitive.allows_class("p/Child.class", &nested));
        let mut missing = VersionedJarSelection::default();
        missing.observe_entry("p/Child.class");
        missing.observe_entry("META-INF/versions/17/unrelated/Other.class");
        assert!(!missing.allows_class("p/Child.class", &nested));
    }

    #[test]
    fn nested_child_cannot_prove_its_outer_is_top_level() {
        // Child's table says Child -> Outer but omits Outer's own enclosing
        // metadata. No `$` heuristic can reveal the omitted Grand -> Outer edge.
        let bytes = nested_class_bytes(false);
        assert!(class_exact_enclosing(&bytes).is_some());
        let mut selection = VersionedJarSelection::default();
        for entry in [
            "p/Child.class",
            "p/Outer.class",
            "p/Grand.class",
            "META-INF/versions/17/p/Grand.class",
        ] {
            selection.observe_entry(entry);
        }
        assert!(!selection.allows_class("p/Child.class", &bytes));
    }
}

#[cfg(test)]
pub(crate) use brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::zip_directory_declared_entries;
pub(crate) use brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::{
    ZipDirectoryStatus, zip_directory_matches, zip_directory_matches_seekable,
    zip_directory_status, zip_directory_status_seekable, zip_directory_status_with_limits,
    zip_raw_directory_matches_seekable,
};

fn source_malformed(
    diagnostics: &mut BoundedProducerDiagnostics,
    loss_report: &mut Option<&mut ProductionLossReport>,
    budget: &mut Option<&mut SourceLossBudget>,
    source_path: &str,
    message: &str,
) {
    diagnostics.warning(
        super::producer_codes::JAVA_SOURCE_PARSE.code,
        Some(source_path.to_owned()),
        message,
    );
    source_open_loss_with_context(loss_report, budget, source_path.len().saturating_mul(2));
}

/// Shared across all retained loss ledgers in one archive extraction attempt.
/// Overflow is itself an unscoped loss; it is recorded once and is outside the
/// event allowance so that even a zero allowance fails closed.
#[derive(Debug, Clone)]
pub(crate) struct SourceVerifiedLossWitness {
    pub(crate) loss_index: usize,
    pub(crate) source_path: String,
    pub(crate) module: String,
    pub(crate) owner_fqn: String,
    pub(crate) owner_id: String,
    pub(crate) method_name: Option<String>,
    pub(crate) expected_key: String,
    /// Structured extraction cause, never inferred from diagnostic wording.
    pub(crate) hierarchy_omission: Option<String>,
}

// The index preserves every declaration occurrence. A name and module are
// useful evidence only when the complete archive has exactly one occurrence.
#[allow(clippy::too_many_arguments)]
fn source_owner_loss(
    report: &mut Option<&mut ProductionLossReport>,
    budget: &mut Option<&mut SourceLossBudget>,
    resolution: &SourceTypeResolution<'_>,
    owner: &str,
    reason: &str,
    limit_or_unknown: bool,
    witnesses: &mut Option<&mut Vec<SourceVerifiedLossWitness>>,
    source_path: &str,
    method_name: Option<&str>,
) {
    let verified = !limit_or_unknown
        && resolution.hierarchy_inventory.is_some_and(|inventory| {
            inventory.names_complete
                && inventory.modules_by_name.get(owner).is_some_and(|entries| {
                    entries.len() == 1 && entries[0].module == inventory.current_module
                })
        });
    if verified {
        let method_name = if witnesses.is_some() {
            method_name
        } else {
            None
        };
        let key =
            method_name.map_or_else(|| owner.to_owned(), |method| format!("{owner}.{method}"));
        let loss = ProductionLoss::VerifiedDeclaration {
            key: VerifiedDeclarationLossKey::new(key.clone()),
            reason: reason.to_owned(),
        };
        let diagnostic_bytes = source_path
            .len()
            .saturating_mul(2)
            .saturating_add(owner.len().saturating_mul(4))
            .saturating_add(4096);
        let witness_bytes = if witnesses.is_some() {
            let inventory = resolution
                .hierarchy_inventory
                .expect("verified owner has inventory");
            std::mem::size_of::<SourceVerifiedLossWitness>()
                .saturating_add(source_path.len())
                .saturating_add(inventory.current_module.len())
                .saturating_add(owner.len())
                .saturating_add(128) // fixed-size hashed owner ID
                .saturating_add(method_name.map_or(0, str::len))
                .saturating_add(key.len())
        } else {
            0
        };
        if let Some(loss_index) = source_record_loss(
            report,
            budget,
            loss,
            witness_bytes.saturating_add(diagnostic_bytes),
        ) && let Some(witnesses) = witnesses.as_deref_mut()
        {
            let inventory = resolution
                .hierarchy_inventory
                .expect("verified owner has inventory");
            witnesses.push(SourceVerifiedLossWitness {
                loss_index,
                source_path: source_path.to_owned(),
                module: inventory.current_module.clone(),
                owner_fqn: owner.to_owned(),
                owner_id: type_declaration_id(TypeIdentity {
                    ecosystem: "jvm",
                    name: owner,
                }),
                method_name: method_name.map(str::to_owned),
                expected_key: key.clone(),
                hierarchy_omission: None,
            });
        }
    } else {
        source_open_loss_with_context(
            report,
            budget,
            source_path
                .len()
                .saturating_mul(2)
                .saturating_add(owner.len().saturating_mul(4)),
        );
    }
}

// A type-ref recursion cannot exceed the depth of its syntax subtree. When
// this bound exceeds the configured depth, a failed extraction might be a
// budget loss and must not be narrowed to a declaration.
fn source_depth_exceeds(node: Node<'_>, max_depth: usize) -> bool {
    let mut pending = vec![(node, 0usize)];
    while let Some((node, depth)) = pending.pop() {
        if depth >= max_depth {
            return true;
        }
        for child in named_children_iter(node) {
            pending.push((child, depth + 1));
        }
    }
    false
}

#[cfg(test)]
pub(crate) fn source_api_types(
    source_path: &str,
    source: &str,
    known_types: &HashSet<String>,
    max_depth: usize,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> Vec<JavaApiType> {
    source_api_types_with_hidden(
        source_path,
        source,
        known_types,
        max_depth,
        remaining_records,
        record_limit_hit,
        diagnostics,
        false,
        None,
        None,
    )
}

#[cfg(test)]
thread_local! {
    static CANCEL_FINAL_SOURCE_ENTRY: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

pub(crate) enum SourceEmissionMode<'a> {
    All,
    HierarchyOnly {
        remaining: &'a mut usize,
        limit_hit: &'a mut bool,
    },
    Selected(&'a HashSet<String>),
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) fn source_api_types_with_hidden(
    source_path: &str,
    source: &str,
    known_types: &HashSet<String>,
    max_depth: usize,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
    include_hidden: bool,
    hierarchy_inventory: Option<&SourceHierarchyInventory<'_>>,
    loss_report: Option<&mut ProductionLossReport>,
) -> Vec<JavaApiType> {
    source_api_types_in_mode(
        source_path,
        source,
        known_types,
        max_depth,
        remaining_records,
        record_limit_hit,
        diagnostics,
        include_hidden,
        hierarchy_inventory,
        loss_report,
        SourceEmissionMode::All,
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) fn source_api_types_in_mode(
    source_path: &str,
    source: &str,
    known_types: &HashSet<String>,
    max_depth: usize,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
    include_hidden: bool,
    hierarchy_inventory: Option<&SourceHierarchyInventory<'_>>,
    loss_report: Option<&mut ProductionLossReport>,
    emission_mode: SourceEmissionMode<'_>,
) -> Vec<JavaApiType> {
    source_api_types_in_mode_with_witnesses(
        source_path,
        source,
        known_types,
        max_depth,
        remaining_records,
        record_limit_hit,
        diagnostics,
        include_hidden,
        hierarchy_inventory,
        loss_report,
        emission_mode,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) fn source_api_types_in_mode_with_witnesses(
    source_path: &str,
    source: &str,
    known_types: &HashSet<String>,
    max_depth: usize,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
    include_hidden: bool,
    hierarchy_inventory: Option<&SourceHierarchyInventory<'_>>,
    loss_report: Option<&mut ProductionLossReport>,
    emission_mode: SourceEmissionMode<'_>,
    witnesses: Option<&mut Vec<SourceVerifiedLossWitness>>,
) -> Vec<JavaApiType> {
    source_api_types_in_mode_with_budget(
        source_path,
        source,
        known_types,
        max_depth,
        remaining_records,
        record_limit_hit,
        diagnostics,
        include_hidden,
        hierarchy_inventory,
        loss_report,
        emission_mode,
        witnesses,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn source_api_types_in_mode_with_budget(
    source_path: &str,
    source: &str,
    known_types: &HashSet<String>,
    max_depth: usize,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
    include_hidden: bool,
    hierarchy_inventory: Option<&SourceHierarchyInventory<'_>>,
    mut loss_report: Option<&mut ProductionLossReport>,
    mut emission_mode: SourceEmissionMode<'_>,
    mut witnesses: Option<&mut Vec<SourceVerifiedLossWitness>>,
    mut budget: Option<&mut SourceLossBudget>,
    cancellation: Option<&CancellationToken>,
) -> Vec<JavaApiType> {
    if source_loss_exhausted(&budget) {
        return Vec::new();
    }
    let Some(tree) = parse_tree(source) else {
        source_open_loss_with_context(
            &mut loss_report,
            &mut budget,
            source_path.len().saturating_mul(2),
        );
        diagnostics.warning(
            super::producer_codes::JAVA_SOURCE_PARSE.code,
            Some(source_path.to_owned()),
            "Java source entry could not be parsed",
        );
        return Vec::new();
    };
    #[cfg(test)]
    CANCEL_FINAL_SOURCE_ENTRY.with(|state| {
        let expected_mode = match emission_mode {
            SourceEmissionMode::All => 1,
            SourceEmissionMode::Selected(_) => 2,
            SourceEmissionMode::HierarchyOnly { .. } => 0,
        };
        if source_path.ends_with("ZLast.java") && expected_mode != 0 && state.get() == expected_mode
        {
            state.set(3);
            cancellation
                .expect("test supplies a cancellation token")
                .cancel();
        }
    });
    let body_only_recovery = source_body_recovery(tree.root_node(), cancellation);
    let cancelled = cancellation.is_some_and(CancellationToken::is_cancelled);
    if cancelled || declaration_has_recovered_syntax(tree.root_node(), body_only_recovery) {
        source_open_loss_with_context(
            &mut loss_report,
            &mut budget,
            source_path.len().saturating_mul(2),
        );
        diagnostics.warning(
            super::producer_codes::JAVA_SOURCE_PARSE.code,
            Some(source_path.to_owned()),
            "Java source entry contains parse errors",
        );
    }
    if cancelled || source_loss_exhausted(&budget) {
        return Vec::new();
    }
    let root = tree.root_node();
    let package_name = determine_package_name(root, source);
    let resolution = SourceTypeResolution::new(
        root,
        source,
        package_name.clone(),
        known_types,
        hierarchy_inventory,
        body_only_recovery,
    );
    let mut result = Vec::new();
    let mut stack = Vec::new();
    for index in (0..root.named_child_count()).rev() {
        if let Some(child) = root.named_child(index)
            && source_type_kind(child.kind()).is_some()
        {
            stack.push((
                child,
                None::<String>,
                Vec::<String>::new(),
                Visibility::Public,
                false,
                Vec::<String>::new(),
            ));
        }
    }
    while let Some((
        node,
        parent_name,
        enclosing,
        parent_visibility,
        parent_is_interface,
        mut enclosing_parameters,
    )) = stack.pop()
    {
        if source_loss_exhausted(&budget) {
            break;
        }
        let Some(name_node) = node.child_by_field_name("name") else {
            source_malformed(
                diagnostics,
                &mut loss_report,
                &mut budget,
                source_path,
                "Java type has no name",
            );
            continue;
        };
        let simple_name = node_text(name_node, source).trim();
        if simple_name.is_empty() {
            source_malformed(
                diagnostics,
                &mut loss_report,
                &mut budget,
                source_path,
                "Java type has an empty name",
            );
            continue;
        }
        let nested_name = parent_name
            .as_deref()
            .map(|parent| format!("{parent}.{simple_name}"))
            .unwrap_or_else(|| simple_name.to_owned());
        let name = if package_name.is_empty() {
            nested_name.clone()
        } else {
            format!("{package_name}.{nested_name}")
        };
        let default_visibility = if parent_is_interface {
            Visibility::Public
        } else {
            Visibility::Package
        };
        let declared_visibility = source_visibility(node, default_visibility);
        let visibility = restrict_visibility(declared_visibility, parent_visibility);
        let type_kind = source_type_kind(node.kind()).expect("stack holds Java types");
        let type_parameters = source_type_parameters(node, source);
        if (declaration_has_recovered_syntax(node, body_only_recovery))
            || !source_type_parameters_complete(node, source)
            || parent_is_interface
            || java_modifier_keywords(node).any(|modifier| modifier == "static")
            || matches!(
                type_kind,
                TypeKind::Interface | TypeKind::Annotation | TypeKind::Enum | TypeKind::Record
            )
        {
            enclosing_parameters.clear();
        }
        enclosing_parameters.retain(|parameter| !type_parameters.contains(parameter));
        let mut scope_parameters = type_parameters.clone();
        scope_parameters.extend(enclosing_parameters.iter().cloned());
        if let Some(body) = node.child_by_field_name("body") {
            for child in class_like_body_children_rev(body) {
                if source_type_kind(child.kind()).is_some() {
                    let mut chain = enclosing.clone();
                    chain.push(simple_name.to_owned());
                    stack.push((
                        child,
                        Some(nested_name.clone()),
                        chain,
                        visibility,
                        matches!(type_kind, TypeKind::Interface | TypeKind::Annotation),
                        if (declaration_has_recovered_syntax(node, body_only_recovery))
                            || !source_type_parameters_complete(node, source)
                        {
                            Vec::new()
                        } else {
                            scope_parameters.clone()
                        },
                    ));
                }
            }
        }
        if matches!(&emission_mode, SourceEmissionMode::Selected(names) if !names.contains(&name)) {
            continue;
        }
        if let SourceEmissionMode::HierarchyOnly {
            remaining,
            limit_hit,
        } = &mut emission_mode
        {
            if **remaining == 0 {
                **limit_hit = true;
                source_open_loss_with_context(
                    &mut loss_report,
                    &mut budget,
                    source_path.len().saturating_mul(2),
                );
                diagnostics.warning(
                    "limit.source_hierarchy_headers",
                    Some(source_path.to_owned()),
                    "source hierarchy header limit reached",
                );
                break;
            }
            **remaining -= 1;
        }
        let modifiers = java_modifier_keywords(node).collect::<Vec<_>>();
        let type_parameters_complete = source_type_parameters_complete(node, source);
        if !type_parameters_complete {
            source_malformed(
                diagnostics,
                &mut loss_report,
                &mut budget,
                source_path,
                "malformed Java type parameters",
            );
        }
        if source_loss_exhausted(&budget) {
            break;
        }
        let type_parameter_bounds = source_type_parameter_bounds(
            node,
            source,
            &resolution,
            &scope_parameters,
            &[],
            max_depth,
        );
        if type_parameter_bounds.is_none() {
            source_owner_loss(
                &mut loss_report,
                &mut budget,
                &resolution,
                &name,
                "unsupported type parameter bound",
                source_bound_limit_or_malformed(node, max_depth)
                    || (declaration_has_recovered_syntax(node, body_only_recovery)),
                &mut witnesses,
                source_path,
                None,
            );
        }
        if source_loss_exhausted(&budget) {
            break;
        }
        let bounds_complete = type_parameter_bounds.is_some();
        let type_parameter_constraints = type_parameter_bounds
            .map(|bounds| bounds.constraints)
            .unwrap_or_default();
        let (
            mut hierarchy,
            mut hierarchy_complete,
            hierarchy_unknown_candidates,
            hierarchy_unknown_unbounded,
            hierarchy_unknown_truncated,
            mut hierarchy_unknown_edges,
        ) = source_hierarchy(
            node,
            source,
            &resolution,
            &scope_parameters,
            max_depth,
            diagnostics,
            source_path,
            &name,
            &mut loss_report,
            &mut witnesses,
            &mut budget,
        );
        if source_loss_exhausted(&budget) {
            break;
        }
        // JLS 8.9 and 9.6: these are direct supertypes by declaration
        // kind, regardless of imports or a same-named local declaration.
        let implicit_supertype = match type_kind {
            TypeKind::Enum => Some((
                HierarchyKind::Extends,
                "java.lang.Enum",
                vec![TypeRef::named(name.clone())],
            )),
            TypeKind::Annotation => Some((
                HierarchyKind::Implements,
                "java.lang.annotation.Annotation",
                Vec::new(),
            )),
            _ => None,
        };
        if let Some((hierarchy_kind, target, arguments)) = implicit_supertype {
            let graph = hierarchy_inventory.and_then(|inventory| inventory.graph);
            let certified_parent = graph.and_then(|graph| graph.certified_implicit_parent(&name));
            let implicit_open = hierarchy_inventory
                .is_some_and(|inventory| inventory.graph_required)
                && certified_parent.is_none();
            if implicit_open {
                source_owner_loss(
                    &mut loss_report,
                    &mut budget,
                    &resolution,
                    &name,
                    "unsupported hierarchy type",
                    false,
                    &mut witnesses,
                    source_path,
                    None,
                );
                hierarchy_complete = false;
            }
            if !implicit_open {
                hierarchy_unknown_edges.insert(0, None);
                hierarchy.insert(
                    0,
                    HierarchyFact {
                        hierarchy_kind,
                        target: if let Some(parent) = certified_parent {
                            TypeRef::Declared {
                                id: type_declaration_id(TypeIdentity {
                                    ecosystem: "jvm",
                                    name: parent,
                                }),
                                arguments,
                                nullable: false,
                            }
                        } else {
                            TypeRef::Named {
                                name: target.to_owned(),
                                arguments,
                                nullable: false,
                            }
                        },
                        declaration_ordinal: None,
                    },
                );
            }
        }
        // JLS 8.9: a constant-specific class body makes the enum sealed;
        // otherwise the enum is final. Its abstract methods determine the
        // abstract flag (javac convention, verified against Temurin 21 JMOD).
        let enum_members = if type_kind == TypeKind::Enum {
            node.child_by_field_name("body")
                .map(class_like_body_children_rev)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let enum_sealed = enum_members.iter().any(|member| {
            member.kind() == "enum_constant" && member.child_by_field_name("body").is_some()
        });
        let enum_abstract = enum_members.iter().any(|member| {
            member.kind() == "method_declaration"
                && java_modifier_keywords(*member).any(|modifier| modifier == "abstract")
        });
        let hierarchy_complete = hierarchy_complete && type_parameters_complete && bounds_complete;
        // A source class without an `extends` clause has Object as its direct
        // superclass. Bind it only when this complete archive uniquely indexes
        // the actual public java.base class; an absent or conflicting root is
        // not evidence of a closed hierarchy.
        let certified_object = hierarchy_inventory.is_some_and(|inventory| {
            inventory.complete
                && inventory
                    .modules_by_name
                    .get("java.lang.Object")
                    .is_some_and(|entries| {
                        matches!(entries.as_slice(), [entry]
                        if entry.module == "java.base"
                            && entry.package == "java.lang"
                            && entry.enclosing.is_empty()
                            && entry.visibility == Visibility::Public
                            && entry.type_kind == TypeKind::Class)
                    })
        });
        let implicit_object_class = type_kind == TypeKind::Class
            && node.kind() == "class_declaration"
            && enclosing.is_empty()
            && !(declaration_has_recovered_syntax(root, body_only_recovery))
            && !(declaration_has_recovered_syntax(node, body_only_recovery))
            && node.child_by_field_name("superclass").is_none();
        let implicit_object_edge =
            implicit_object_class && name != "java.lang.Object" && certified_object;
        let object_root = implicit_object_class
            && name == "java.lang.Object"
            && hierarchy_inventory.is_some_and(|inventory| inventory.current_module == "java.base")
            && certified_object
            && hierarchy.is_empty();
        if include_hidden || matches!(visibility, Visibility::Public | Visibility::Protected) {
            let header_only = matches!(&emission_mode, SourceEmissionMode::HierarchyOnly { .. });
            if !header_only && !take_record(remaining_records, record_limit_hit) {
                source_open_loss_with_context(
                    &mut loss_report,
                    &mut budget,
                    source_path.len().saturating_mul(2),
                );
                break;
            }
            let (mut members, mut callable_families) = if header_only {
                (Vec::new(), CallableFamilyCoverage::default())
            } else {
                source_members(
                    node,
                    source,
                    &resolution,
                    &name,
                    type_kind,
                    declared_visibility,
                    &type_parameters,
                    &enclosing_parameters,
                    max_depth,
                    remaining_records,
                    record_limit_hit,
                    diagnostics,
                    source_path,
                    &mut loss_report,
                    &mut witnesses,
                    &mut budget,
                )
            };
            if source_loss_exhausted(&budget) {
                break;
            }
            if *record_limit_hit {
                source_open_loss_with_context(
                    &mut loss_report,
                    &mut budget,
                    source_path.len().saturating_mul(2),
                );
            }
            // Error recovery can swallow a declaration, and the class-file
            // producer likewise leaves families open for an unresolved
            // hierarchy.
            if (declaration_has_recovered_syntax(root, body_only_recovery)) || !hierarchy_complete {
                callable_families.mark_owner_incomplete();
            }
            callable_families.certify(&mut members, *record_limit_hit);
            // Reconcile the complete direct AST method inventory with the
            // retained records. Unsupported signatures or budget truncation
            // reduce the retained count and cannot silently license absence.
            let callable_surface_complete = !header_only
                && matches!(type_kind, TypeKind::Interface | TypeKind::Class)
                && !(declaration_has_recovered_syntax(root, body_only_recovery))
                && hierarchy_complete
                && !*record_limit_hit
                && node.child_by_field_name("body").is_some_and(|body| {
                    let default_visibility = if type_kind == TypeKind::Interface {
                        Visibility::Public
                    } else {
                        Visibility::Package
                    };
                    let mut declared = 0;
                    let mut has_constructor = false;
                    for child in class_like_body_children_rev(body).into_iter().rev() {
                        has_constructor |= child.kind() == "constructor_declaration";
                        if matches!(
                            child.kind(),
                            "method_declaration" | "constructor_declaration"
                        ) && matches!(
                            source_visibility(child, default_visibility),
                            Visibility::Public | Visibility::Protected
                        ) {
                            declared += 1;
                        }
                    }
                    // The source producer retains the implicit constructor
                    // of an ordinary class at the class's own visibility.
                    if type_kind == TypeKind::Class
                        && !has_constructor
                        && matches!(
                            declared_visibility,
                            Visibility::Public | Visibility::Protected
                        )
                    {
                        declared += 1;
                    }
                    declared
                        == members
                            .iter()
                            .filter(|member| {
                                matches!(
                                    member.member_kind,
                                    MemberKind::Method | MemberKind::Constructor
                                )
                            })
                            .count()
                });
            result.push(JavaApiType {
                enclosing_type_parameters: enclosing_parameters,
                name: name.clone(),
                package_name: package_name.clone(),
                enclosing: enclosing.clone(),
                type_kind,
                visibility,
                declared_visibility,
                hierarchy_unknown_candidates,
                hierarchy_unknown_unbounded,
                hierarchy_unknown_truncated,
                source_hierarchy_complete: !(declaration_has_recovered_syntax(
                    root,
                    body_only_recovery,
                )) && !*record_limit_hit
                    && enclosing.is_empty()
                    && hierarchy_complete
                    && (type_kind == TypeKind::Interface
                        || type_kind == TypeKind::Class
                            && (node.child_by_field_name("superclass").is_some()
                                || implicit_object_edge
                                || object_root)),
                hierarchy_unknown_edges,
                is_abstract: modifiers.contains(&"abstract")
                    || enum_abstract
                    || matches!(type_kind, TypeKind::Interface | TypeKind::Annotation),
                is_final: if (declaration_has_recovered_syntax(node, body_only_recovery))
                    || node.is_error()
                    || node.is_missing()
                {
                    None
                } else {
                    match type_kind {
                        TypeKind::Class => Some(modifiers.contains(&"final")),
                        TypeKind::Record => Some(true),
                        TypeKind::Enum => Some(!enum_sealed),
                        _ => None,
                    }
                },
                is_sealed: modifiers.contains(&"sealed") || enum_sealed,
                callable_surface_complete,
                jvm_inventory: None,
                hidden_jvm_inventory: (include_hidden && hierarchy_inventory.is_some()).then(
                    || {
                        Box::new(
                            brokk_bifrost_analysis::analyzer::semantic_model::JvmOwnerInventory {
                                enclosing_type_parameters: Vec::new(),
                                callables_complete: false,
                                values_complete: false,
                                types_complete: false,
                                supertypes_complete: !(declaration_has_recovered_syntax(
                                    root,
                                    body_only_recovery,
                                )) && !*record_limit_hit
                                    && enclosing.is_empty()
                                    && hierarchy_complete
                                    && (type_kind == TypeKind::Interface
                                        || type_kind == TypeKind::Class
                                            && (node.child_by_field_name("superclass").is_some()
                                                || implicit_object_edge
                                                || object_root)),
                                supertypes: {
                                    let mut supertypes = hierarchy.clone();
                                    if implicit_object_edge {
                                        supertypes.insert(
                                            0,
                                            HierarchyFact {
                                                hierarchy_kind: HierarchyKind::Extends,
                                                target: TypeRef::Declared {
                                                    id: type_declaration_id(TypeIdentity {
                                                        ecosystem: "jvm",
                                                        name: "java.lang.Object",
                                                    }),
                                                    arguments: Vec::new(),
                                                    nullable: false,
                                                },
                                                declaration_ordinal: None,
                                            },
                                        );
                                    }
                                    supertypes
                                },
                                nested_types: Vec::new(),
                                additional_members: Vec::new(),
                            },
                        )
                    },
                ),
                type_parameters,
                type_parameter_constraints,
                hierarchy,
                locator: Box::new(Locator::Source {
                    path: source_path.to_owned(),
                    symbol: Some(name.clone()),
                }),
                members,
            });
        }
    }
    result
}

#[allow(clippy::too_many_arguments)] // Source traversal carries explicit owner, limit, and diagnostic state.
fn source_members(
    owner: Node<'_>,
    source: &str,
    resolution: &SourceTypeResolution<'_>,
    owner_name: &str,
    owner_kind: TypeKind,
    owner_visibility: Visibility,
    owner_parameters: &[String],
    enclosing_parameters: &[String],
    max_depth: usize,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
    source_path: &str,
    loss_report: &mut Option<&mut ProductionLossReport>,
    witnesses: &mut Option<&mut Vec<SourceVerifiedLossWitness>>,
    budget: &mut Option<&mut SourceLossBudget>,
) -> (Vec<JavaApiMember>, CallableFamilyCoverage) {
    let mut callable_families = CallableFamilyCoverage::default();
    let Some(body) = owner.child_by_field_name("body") else {
        source_malformed(
            diagnostics,
            loss_report,
            budget,
            source_path,
            "Java type has no body",
        );
        callable_families.mark_owner_incomplete();
        return (Vec::new(), callable_families);
    };
    let interface_owner = matches!(
        source_type_kind(owner.kind()),
        Some(TypeKind::Interface | TypeKind::Annotation)
    );
    let mut result = Vec::new();
    let mut has_constructor = false;
    // A record's components are the parameters of its canonical constructor
    // and the names of its implicit accessors (JLS 8.10.3). Read them before
    // the body: an explicit compact constructor carries no parameter list of
    // its own, so the components are the parameters it declares. `None` means
    // a component type could not be represented; the diagnostic is already
    // recorded, and no member may claim those parameters.
    let record_components = (owner_kind == TypeKind::Record)
        .then(|| {
            source_parameters(
                owner,
                source,
                resolution,
                owner_parameters,
                &[],
                max_depth,
                diagnostics,
                source_path,
                owner_name,
            )
        })
        .flatten();
    if owner_kind == TypeKind::Record && record_components.is_none() {
        // Neither the canonical constructor nor the implicit accessors,
        // whose names are the components', can be emitted.
        callable_families.mark_owner_incomplete();
        source_open_loss_with_context(loss_report, budget, source_path.len().saturating_mul(2));
    }
    let mut instance_parameters = owner_parameters.to_vec();
    instance_parameters.extend(enclosing_parameters.iter().cloned());
    for node in class_like_body_children_rev(body).into_iter().rev() {
        let is_static = java_modifier_keywords(node).any(|modifier| modifier == "static")
            || (interface_owner
                && matches!(node.kind(), "field_declaration" | "constant_declaration"));
        let owner_parameters = if is_static {
            owner_parameters
        } else {
            &instance_parameters
        };
        if source_loss_exhausted(budget) {
            callable_families.mark_owner_incomplete();
            break;
        }
        match node.kind() {
            "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "annotation_type_element_declaration" => {
                let compact = node.kind() == "compact_constructor_declaration";
                let constructor = compact || node.kind() == "constructor_declaration";
                has_constructor |= constructor;
                let default_visibility = if interface_owner {
                    Visibility::Public
                } else {
                    Visibility::Package
                };
                let visibility = source_visibility(node, default_visibility);
                if !matches!(visibility, Visibility::Public | Visibility::Protected) {
                    continue;
                }
                let Some(name_node) = node.child_by_field_name("name") else {
                    source_malformed(
                        diagnostics,
                        loss_report,
                        budget,
                        source_path,
                        "Java method has no name",
                    );
                    callable_families.mark_owner_incomplete();
                    continue;
                };
                let declared_name = node_text(name_node, source).trim();
                if declared_name.is_empty() {
                    source_malformed(
                        diagnostics,
                        loss_report,
                        budget,
                        source_path,
                        "Java method has an empty name",
                    );
                    callable_families.mark_owner_incomplete();
                    continue;
                }
                let name = if constructor { "<init>" } else { declared_name };
                let verified_family = (node.kind() == "method_declaration"
                    && name_node.kind() == "identifier"
                    && !declaration_has_recovered_syntax(node, resolution.body_only_recovery)
                    && source_parameters_shape_valid(node, source))
                .then_some(name);
                let type_parameters = source_type_parameters(node, source);
                if !source_type_parameters_complete(node, source) {
                    source_malformed(
                        diagnostics,
                        loss_report,
                        budget,
                        source_path,
                        "malformed Java method type parameters",
                    );
                    callable_families.mark_name_incomplete(name);
                    continue;
                }
                let Some(declared_bounds) = source_type_parameter_bounds(
                    node,
                    source,
                    resolution,
                    owner_parameters,
                    &type_parameters,
                    max_depth,
                ) else {
                    source_owner_loss(
                        loss_report,
                        budget,
                        resolution,
                        owner_name,
                        "unsupported method type parameter bound",
                        source_bound_limit_or_malformed(node, max_depth)
                            || declaration_has_recovered_syntax(
                                node,
                                resolution.body_only_recovery,
                            ),
                        witnesses,
                        source_path,
                        verified_family,
                    );
                    callable_families.mark_name_incomplete(name);
                    continue;
                };
                let positional_bounds = declared_bounds.positional;
                debug_assert_eq!(type_parameters.len(), positional_bounds.len());
                let bounds = (!type_parameters.is_empty())
                    .then(|| method_bound_predicates(&type_parameters, positional_bounds.clone()));
                let parameters = if compact {
                    match record_components.clone() {
                        Some(components) => components,
                        None => {
                            callable_families.mark_name_incomplete(name);
                            continue;
                        }
                    }
                } else {
                    let Some(parameters) = source_parameters(
                        node,
                        source,
                        resolution,
                        owner_parameters,
                        &type_parameters,
                        max_depth,
                        diagnostics,
                        source_path,
                        &format!("{owner_name}.{declared_name}"),
                    ) else {
                        source_owner_loss(
                            loss_report,
                            budget,
                            resolution,
                            owner_name,
                            "unsupported parameter type",
                            !source_parameters_shape_valid(node, source)
                                || source_depth_exceeds(
                                    node.child_by_field_name("parameters").unwrap_or(node),
                                    max_depth,
                                ),
                            witnesses,
                            source_path,
                            verified_family,
                        );
                        callable_families.mark_name_incomplete(name);
                        continue;
                    };
                    parameters
                };
                if !constructor && node.child_by_field_name("type").is_none() {
                    source_malformed(
                        diagnostics,
                        loss_report,
                        budget,
                        source_path,
                        "Java method has no return type",
                    );
                    callable_families.mark_name_incomplete(name);
                    continue;
                }
                let mut returns = if constructor {
                    None
                } else {
                    node.child_by_field_name("type").and_then(|r#type| {
                        let mut result = source_type_ref(
                            r#type,
                            source,
                            resolution,
                            owner_parameters,
                            &type_parameters,
                            0,
                            max_depth,
                        )?;
                        if let Some(id) = resolution.certified_self_return(
                            owner,
                            owner_name,
                            r#type,
                            source,
                            owner_parameters,
                            &type_parameters,
                        ) && let TypeRef::Named {
                            arguments,
                            nullable,
                            ..
                        } = &mut result
                        {
                            result = TypeRef::Declared {
                                id,
                                arguments: std::mem::take(arguments),
                                nullable: *nullable,
                            };
                        }
                        Some(result)
                    })
                };
                if !constructor
                    && node.child_by_field_name("type").is_some()
                    && returns.is_none()
                    && node
                        .child_by_field_name("type")
                        .is_none_or(|r#type| r#type.kind() != "void_type")
                {
                    diagnostics.warning_for_declaration(
                        super::producer_codes::JAVA_SOURCE_UNSUPPORTED_RETURN_TYPE.code,
                        Some(source_path.to_owned()),
                        format!("{owner_name}.{declared_name}"),
                        format!("could not represent return type for {owner_name}.{declared_name}"),
                    );
                    source_owner_loss(
                        loss_report,
                        budget,
                        resolution,
                        owner_name,
                        "unsupported return type",
                        node.child_by_field_name("type")
                            .is_none_or(|n| source_depth_exceeds(n, max_depth))
                            || declaration_has_recovered_syntax(
                                node,
                                resolution.body_only_recovery,
                            ),
                        witnesses,
                        source_path,
                        verified_family,
                    );
                    callable_families.mark_name_incomplete(name);
                    continue;
                }
                if let Some(return_type) = &mut returns {
                    let dimensions = node
                        .child_by_field_name("dimensions")
                        .map_or(0, java_array_dimension_count);
                    for _ in 0..dimensions {
                        *return_type = TypeRef::Array {
                            element: Box::new(return_type.clone()),
                        };
                    }
                }
                let modifiers = java_modifier_keywords(node).collect::<Vec<_>>();
                if !take_record(remaining_records, record_limit_hit) {
                    break;
                }
                result.push(JavaApiMember {
                    non_overridable: (!constructor
                        && !modifiers.contains(&"static")
                        && modifiers.contains(&"final"))
                    .then_some(
                        brokk_bifrost_analysis::analyzer::semantic_model::NonOverridableEvidence::JavaFinalMethod,
                    ),
                    name: name.to_owned(),
                    member_kind: if constructor {
                        MemberKind::Constructor
                    } else {
                        MemberKind::Method
                    },
                    visibility,
                    is_static: modifiers.contains(&"static"),
                    is_abstract: modifiers.contains(&"abstract")
                        || interface_owner
                            && !modifiers.contains(&"default")
                            && !modifiers.contains(&"static")
                            && !modifiers.contains(&"private"),
                    is_virtual: !constructor
                        && !modifiers.contains(&"static")
                        && !modifiers.contains(&"final"),
                    callable_family_complete: false,
                    signature: Some(Signature {
                        bounds,
                        type_parameters,
                        parameters,
                        returns,
                    }),
                    type_parameter_bounds: positional_bounds,
                    locator: Locator::Source {
                        path: source_path.to_owned(),
                        symbol: Some(format!("{owner_name}.{declared_name}")),
                    },
                });
            }
            "enum_constant" if owner_kind == TypeKind::Enum => {
                let Some(name_node) = node.child_by_field_name("name") else {
                    source_malformed(
                        diagnostics,
                        loss_report,
                        budget,
                        source_path,
                        "Java enum constant has no name",
                    );
                    continue;
                };
                let name = node_text(name_node, source).trim();
                if name.is_empty() {
                    source_malformed(
                        diagnostics,
                        loss_report,
                        budget,
                        source_path,
                        "Java enum constant has an empty name",
                    );
                    continue;
                }
                if !take_record(remaining_records, record_limit_hit) {
                    break;
                }
                result.push(JavaApiMember {
                    non_overridable: None,
                    name: name.to_owned(),
                    member_kind: MemberKind::Constant,
                    visibility: Visibility::Public,
                    is_static: true,
                    is_abstract: false,
                    is_virtual: false,
                    callable_family_complete: false,
                    signature: Some(Signature {
                        bounds: None,
                        type_parameters: Vec::new(),
                        parameters: Vec::new(),
                        returns: Some(TypeRef::named(owner_name.to_owned())),
                    }),
                    type_parameter_bounds: Vec::new(),
                    locator: Locator::Source {
                        path: source_path.to_owned(),
                        symbol: Some(format!("{owner_name}.{name}")),
                    },
                });
            }
            "field_declaration" | "constant_declaration" => {
                let default_visibility = if interface_owner {
                    Visibility::Public
                } else {
                    Visibility::Package
                };
                let visibility = source_visibility(node, default_visibility);
                if !matches!(visibility, Visibility::Public | Visibility::Protected) {
                    continue;
                }
                let Some(type_node) = node.child_by_field_name("type") else {
                    source_malformed(
                        diagnostics,
                        loss_report,
                        budget,
                        source_path,
                        "Java field has no type",
                    );
                    continue;
                };
                let Some(field_type) = source_type_ref(
                    type_node,
                    source,
                    resolution,
                    owner_parameters,
                    &[],
                    0,
                    max_depth,
                ) else {
                    source_owner_loss(
                        loss_report,
                        budget,
                        resolution,
                        owner_name,
                        "unsupported field type",
                        source_depth_exceeds(type_node, max_depth),
                        witnesses,
                        source_path,
                        None,
                    );
                    diagnostics.warning_for_declaration(
                        super::producer_codes::JAVA_SOURCE_UNSUPPORTED_FIELD_TYPE.code,
                        Some(source_path.to_owned()),
                        owner_name,
                        format!("could not represent field type in {owner_name}"),
                    );
                    continue;
                };
                let modifiers = java_modifier_keywords(node).collect::<Vec<_>>();
                let mut has_declarator = false;
                for declarator in named_children_iter(node) {
                    if source_loss_exhausted(budget) {
                        break;
                    }
                    if declarator.kind() != "variable_declarator" {
                        continue;
                    }
                    has_declarator = true;
                    let Some(name_node) = declarator.child_by_field_name("name") else {
                        source_malformed(
                            diagnostics,
                            loss_report,
                            budget,
                            source_path,
                            "Java field declarator has no name",
                        );
                        continue;
                    };
                    let name = node_text(name_node, source).trim();
                    if name.is_empty() {
                        source_malformed(
                            diagnostics,
                            loss_report,
                            budget,
                            source_path,
                            "Java field declarator has an empty name",
                        );
                        continue;
                    }
                    let mut declared_type = field_type.clone();
                    let trailing_dimensions = declarator
                        .child_by_field_name("dimensions")
                        .map_or(0, java_array_dimension_count);
                    for _ in 0..trailing_dimensions {
                        declared_type = TypeRef::Array {
                            element: Box::new(declared_type),
                        };
                    }
                    if !take_record(remaining_records, record_limit_hit) {
                        break;
                    }
                    result.push(JavaApiMember {
                        non_overridable: None,
                        name: name.to_owned(),
                        member_kind: if node.kind() == "constant_declaration"
                            || modifiers.contains(&"static") && modifiers.contains(&"final")
                        {
                            MemberKind::Constant
                        } else {
                            MemberKind::Field
                        },
                        visibility,
                        is_static: interface_owner || modifiers.contains(&"static"),
                        is_abstract: false,
                        is_virtual: false,
                        callable_family_complete: false,
                        signature: Some(Signature {
                            bounds: None,
                            type_parameters: Vec::new(),
                            parameters: Vec::new(),
                            returns: Some(declared_type),
                        }),
                        type_parameter_bounds: Vec::new(),
                        locator: Locator::Source {
                            path: source_path.to_owned(),
                            symbol: Some(format!("{owner_name}.{name}")),
                        },
                    });
                }
                if !has_declarator {
                    source_malformed(
                        diagnostics,
                        loss_report,
                        budget,
                        source_path,
                        "Java field has no declarator",
                    );
                }
            }
            _ => {}
        }
    }
    if owner_kind == TypeKind::Record {
        // JLS 8.10.3: each implicit record member is declared only when the
        // body does not declare a member with that name and parameter types.
        // An explicit accessor, canonical constructor, `equals`, `hashCode`,
        // or `toString` therefore replaces its implicit counterpart. Emitting
        // both gave two members the same stable id, and the compiler then
        // rejected the whole pack; JDK 25's `java.security.PEMRecord` declares
        // `toString` and made every automatic JDK production fail that way.
        if let Some(components) = record_components {
            if matches!(owner_visibility, Visibility::Public | Visibility::Protected)
                && !declares_member(&result, MemberKind::Constructor, "<init>", &components)
            {
                push_generated_member(
                    &mut result,
                    remaining_records,
                    record_limit_hit,
                    generated_java_member(
                        "<init>",
                        MemberKind::Constructor,
                        owner_visibility,
                        false,
                        components.clone(),
                        None,
                        owner_name,
                        source_path,
                    ),
                );
            }
            for component in components {
                let Some(name) = component.name.clone() else {
                    continue;
                };
                if declares_member(&result, MemberKind::Method, &name, &[]) {
                    continue;
                }
                push_generated_member(
                    &mut result,
                    remaining_records,
                    record_limit_hit,
                    generated_java_member(
                        &name,
                        MemberKind::Method,
                        Visibility::Public,
                        false,
                        Vec::new(),
                        Some(component.r#type),
                        owner_name,
                        source_path,
                    ),
                );
            }
        }
        for (name, parameters, returns) in [
            (
                "equals",
                vec![Parameter {
                    name: Some("other".to_owned()),
                    r#type: TypeRef::named("java.lang.Object".to_owned()),
                    optional: false,
                    variadic: false,
                    role: None,
                    passing_mode: Default::default(),
                }],
                TypeRef::named("boolean".to_owned()),
            ),
            ("hashCode", Vec::new(), TypeRef::named("int".to_owned())),
            (
                "toString",
                Vec::new(),
                TypeRef::named("java.lang.String".to_owned()),
            ),
        ] {
            if declares_member(&result, MemberKind::Method, name, &parameters) {
                continue;
            }
            // javac convention, verified against Temurin 21 JMOD: generated
            // record Object methods are final; explicit methods retain their flags.
            let mut member = generated_java_member(
                name,
                MemberKind::Method,
                Visibility::Public,
                false,
                parameters,
                Some(returns),
                owner_name,
                source_path,
            );
            member.is_virtual = false;
            member.non_overridable = Some(
                brokk_bifrost_analysis::analyzer::semantic_model::NonOverridableEvidence::JavaFinalMethod,
            );
            push_generated_member(&mut result, remaining_records, record_limit_hit, member);
        }
    } else if owner_kind == TypeKind::Enum {
        // JLS 8.9.3 implicitly declares values() and valueOf(String).
        push_generated_member(
            &mut result,
            remaining_records,
            record_limit_hit,
            generated_java_member(
                "values",
                MemberKind::Method,
                Visibility::Public,
                true,
                Vec::new(),
                Some(TypeRef::Array {
                    element: Box::new(TypeRef::named(owner_name.to_owned())),
                }),
                owner_name,
                source_path,
            ),
        );
        push_generated_member(
            &mut result,
            remaining_records,
            record_limit_hit,
            generated_java_member(
                "valueOf",
                MemberKind::Method,
                Visibility::Public,
                true,
                vec![Parameter {
                    name: Some("name".to_owned()),
                    r#type: TypeRef::named("java.lang.String".to_owned()),
                    optional: false,
                    variadic: false,
                    role: None,
                    passing_mode: Default::default(),
                }],
                Some(TypeRef::named(owner_name.to_owned())),
                owner_name,
                source_path,
            ),
        );
    } else if owner_kind == TypeKind::Class
        && !has_constructor
        && matches!(owner_visibility, Visibility::Public | Visibility::Protected)
    {
        push_generated_member(
            &mut result,
            remaining_records,
            record_limit_hit,
            JavaApiMember {
                non_overridable: None,
                name: "<init>".to_owned(),
                member_kind: MemberKind::Constructor,
                visibility: owner_visibility,
                is_static: false,
                is_abstract: false,
                is_virtual: false,
                callable_family_complete: false,
                signature: Some(Signature {
                    bounds: None,
                    type_parameters: Vec::new(),
                    parameters: Vec::new(),
                    returns: None,
                }),
                type_parameter_bounds: Vec::new(),
                locator: Locator::Source {
                    path: source_path.to_owned(),
                    symbol: Some(format!("{owner_name}.<init>")),
                },
            },
        );
    }
    (result, callable_families)
}

#[allow(clippy::too_many_arguments)]
fn generated_java_member(
    name: &str,
    member_kind: MemberKind,
    visibility: Visibility,
    is_static: bool,
    parameters: Vec<Parameter>,
    returns: Option<TypeRef>,
    owner_name: &str,
    source_path: &str,
) -> JavaApiMember {
    JavaApiMember {
        non_overridable: None,
        name: name.to_owned(),
        member_kind,
        visibility,
        is_static,
        is_abstract: false,
        is_virtual: !is_static && member_kind == MemberKind::Method,
        callable_family_complete: false,
        signature: Some(Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters,
            returns,
        }),
        type_parameter_bounds: Vec::new(),
        locator: Locator::Source {
            path: source_path.to_owned(),
            symbol: Some(format!("{owner_name}.{name}")),
        },
    }
}

/// Whether the body already declares a member of this kind, name, and
/// parameter types. Parameter names do not distinguish declarations.
fn declares_member(
    members: &[JavaApiMember],
    member_kind: MemberKind,
    name: &str,
    parameters: &[Parameter],
) -> bool {
    members.iter().any(|member| {
        member.member_kind == member_kind
            && member.name == name
            && member.signature.as_ref().is_some_and(|signature| {
                signature.parameters.len() == parameters.len()
                    && signature
                        .parameters
                        .iter()
                        .zip(parameters)
                        .all(|(declared, expected)| {
                            declared.r#type == expected.r#type
                                && declared.variadic == expected.variadic
                        })
            })
    })
}

fn push_generated_member(
    result: &mut Vec<JavaApiMember>,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    member: JavaApiMember,
) {
    if take_record(remaining_records, record_limit_hit) {
        result.push(member);
    }
}

fn source_parameters_shape_valid(node: Node<'_>, source: &str) -> bool {
    let Some(parameters) = node.child_by_field_name("parameters") else {
        return node.kind() == "annotation_type_element_declaration";
    };
    !parameters.has_error()
        && named_children_iter(parameters).all(|parameter| {
            if matches!(
                parameter.kind(),
                "receiver_parameter" | "line_comment" | "block_comment"
            ) {
                return true;
            }
            if !matches!(parameter.kind(), "formal_parameter" | "spread_parameter") {
                return false;
            }
            let declarator =
                named_children_iter(parameter).find(|child| child.kind() == "variable_declarator");
            let name = parameter
                .child_by_field_name("name")
                .or_else(|| declarator.and_then(|d| d.child_by_field_name("name")));
            let has_type = parameter.child_by_field_name("type").is_some()
                || named_children_iter(parameter).any(|child| is_source_type_node(child.kind()));
            has_type && name.is_some_and(|name| !node_text(name, source).trim().is_empty())
        })
}

#[allow(clippy::too_many_arguments)]
fn source_parameters(
    node: Node<'_>,
    source: &str,
    resolution: &SourceTypeResolution<'_>,
    owner_parameters: &[String],
    member_parameters: &[String],
    max_depth: usize,
    diagnostics: &mut BoundedProducerDiagnostics,
    source_path: &str,
    declaration: &str,
) -> Option<Vec<Parameter>> {
    let Some(parameters) = node.child_by_field_name("parameters") else {
        if node.kind() == "annotation_type_element_declaration" {
            return Some(Vec::new());
        }
        diagnostics.warning(
            super::producer_codes::JAVA_SOURCE_PARSE.code,
            Some(source_path.to_owned()),
            "Java declaration has no parameter list",
        );
        return None;
    };
    let mut result = Vec::new();
    for parameter in named_children_iter(parameters) {
        if matches!(
            parameter.kind(),
            "receiver_parameter" | "line_comment" | "block_comment"
        ) {
            continue;
        }
        if !matches!(parameter.kind(), "formal_parameter" | "spread_parameter") {
            diagnostics.warning(
                super::producer_codes::JAVA_SOURCE_PARSE.code,
                Some(source_path.to_owned()),
                "unsupported Java parameter syntax",
            );
            return None;
        }
        let variable_declarator = (parameter.kind() == "spread_parameter").then(|| {
            (0..parameter.named_child_count())
                .filter_map(|index| parameter.named_child(index))
                .find(|child| child.kind() == "variable_declarator")
        });
        let variable_declarator = variable_declarator.flatten();
        let type_node = parameter.child_by_field_name("type").or_else(|| {
            (0..parameter.named_child_count())
                .filter_map(|index| parameter.named_child(index))
                .find(|child| is_source_type_node(child.kind()))
        });
        let Some(type_node) = type_node else {
            diagnostics.warning(
                super::producer_codes::JAVA_SOURCE_PARSE.code,
                Some(source_path.to_owned()),
                "Java parameter has no type",
            );
            return None;
        };
        let Some(mut r#type) = source_type_ref(
            type_node,
            source,
            resolution,
            owner_parameters,
            member_parameters,
            0,
            max_depth,
        ) else {
            diagnostics.warning_for_declaration(
                super::producer_codes::JAVA_SOURCE_UNSUPPORTED_PARAMETER_TYPE.code,
                Some(source_path.to_owned()),
                declaration,
                "could not represent Java parameter type",
            );
            return None;
        };
        let trailing_dimensions = parameter
            .child_by_field_name("dimensions")
            .map_or(0, java_array_dimension_count)
            + variable_declarator
                .and_then(|declarator| declarator.child_by_field_name("dimensions"))
                .map_or(0, java_array_dimension_count);
        let array_depth = usize::from(parameter.kind() == "spread_parameter") + trailing_dimensions;
        for _ in 0..array_depth {
            r#type = TypeRef::Array {
                element: Box::new(r#type),
            };
        }
        let name = parameter
            .child_by_field_name("name")
            .or_else(|| {
                variable_declarator.and_then(|declarator| declarator.child_by_field_name("name"))
            })
            .map(|name| node_text(name, source).trim().to_owned());
        if name.as_ref().is_none_or(String::is_empty) {
            diagnostics.warning(
                super::producer_codes::JAVA_SOURCE_PARSE.code,
                Some(source_path.to_owned()),
                "Java parameter has no name",
            );
            return None;
        }
        result.push(Parameter {
            name,
            r#type,
            optional: false,
            variadic: parameter.kind() == "spread_parameter",
            role: None,
            passing_mode: ParameterPassingMode::PositionalOnly,
        });
    }
    Some(result)
}

type SourceHierarchyResult = (
    Vec<HierarchyFact>,
    bool,
    Vec<String>,
    bool,
    bool,
    Vec<Option<SourceHierarchyUnknown>>,
);

#[allow(clippy::too_many_arguments)] // Hierarchy extraction carries explicit resolution, limit, diagnostic, and declaration state.
fn source_hierarchy(
    node: Node<'_>,
    source: &str,
    resolution: &SourceTypeResolution<'_>,
    type_parameters: &[String],
    max_depth: usize,
    diagnostics: &mut BoundedProducerDiagnostics,
    source_path: &str,
    declaration: &str,
    loss_report: &mut Option<&mut ProductionLossReport>,
    witnesses: &mut Option<&mut Vec<SourceVerifiedLossWitness>>,
    budget: &mut Option<&mut SourceLossBudget>,
) -> SourceHierarchyResult {
    let mut unknown_edges = Vec::new();
    let mut unknown_truncated = false;
    let mut unknown_candidates = BTreeSet::new();
    let mut unknown_unbounded = false;
    let mut containers = Vec::new();
    for (field, hierarchy_kind) in [
        ("superclass", HierarchyKind::Extends),
        ("interfaces", HierarchyKind::Implements),
    ] {
        if let Some(container) = node.child_by_field_name(field) {
            containers.push((container, hierarchy_kind));
        }
    }
    // `interface A extends B` spells its superinterfaces in an
    // `extends_interfaces` child, which is not one of the fields above: the
    // declaration carries no `superclass` and no `interfaces` field at all.
    // The class-file producer records every interface-table entry as
    // `Implements` because the format does not distinguish an interface's
    // superinterfaces from a class's, and both halves of one dependency's
    // facts are merged, so the source producer matches that representation
    // (#3466).
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "extends_interfaces" {
            containers.push((child, HierarchyKind::Implements));
        }
    }
    let mut result = Vec::new();
    let mut complete = true;
    for (container, hierarchy_kind) in containers {
        if source_loss_exhausted(budget) {
            complete = false;
            break;
        }
        let Some(candidates) = hierarchy_type_nodes(container) else {
            if resolution.hierarchy_inventory.is_some() {
                unknown_unbounded = true;
                unknown_truncated = true;
            }
            source_owner_loss(
                loss_report,
                budget,
                resolution,
                declaration,
                "unsupported hierarchy syntax",
                true,
                witnesses,
                source_path,
                None,
            );
            complete = false;
            diagnostics.warning_for_declaration(
                super::producer_codes::JAVA_SOURCE_UNSUPPORTED_HIERARCHY_TYPE.code,
                Some(source_path.to_owned()),
                declaration,
                "could not enumerate Java hierarchy syntax",
            );
            continue;
        };
        let one_class_superclass = hierarchy_kind == HierarchyKind::Extends
            && node.kind() == "class_declaration"
            && candidates.len() == 1
            && std::iter::successors(node.parent(), |ancestor| ancestor.parent())
                .all(|ancestor| source_type_kind(ancestor.kind()).is_none());
        for candidate in candidates {
            if source_loss_exhausted(budget) {
                complete = false;
                break;
            }
            let certified = resolution.certified_hierarchy_name(
                node,
                candidate,
                source,
                type_parameters,
                max_depth,
            );
            let direct_edge = certified.is_some()
                && (resolution
                    .hierarchy_inventory
                    .is_some_and(|inventory| inventory.graph.is_some())
                    || resolution
                        .direct_hierarchy_base(candidate, source)
                        .is_some());
            let edge_unknown = if resolution.hierarchy_inventory.is_some() {
                let (possible, unbounded, truncated) = if certified.is_none() {
                    resolution.possible_hierarchy_names(node, candidate, source)
                } else {
                    (Vec::new(), false, false)
                };
                let (argument_candidates, argument_unbounded, argument_truncated) = if direct_edge {
                    // Every argument of this newly certified edge has already
                    // been proven by the direct-member/type-parameter rules.
                    (Vec::new(), false, false)
                } else {
                    resolution.possible_hierarchy_argument_names(
                        node,
                        candidate,
                        source,
                        type_parameters,
                    )
                };
                unknown_candidates.extend(possible.iter().cloned());
                unknown_unbounded |= unbounded;
                unknown_truncated |= truncated;
                Some(SourceHierarchyUnknown {
                    candidates: possible,
                    unbounded,
                    argument_candidates,
                    argument_unbounded,
                    argument_truncated,
                })
            } else {
                None
            };
            if let Some(mut target) = source_type_ref_with_certified_base(
                candidate,
                source,
                resolution,
                type_parameters,
                &[],
                0,
                max_depth,
                if resolution
                    .hierarchy_inventory
                    .is_some_and(|inventory| inventory.graph.is_some())
                {
                    certified.as_deref()
                } else {
                    None
                },
            ) {
                if resolution.hierarchy_inventory.is_some() {
                    if let Some(name) = certified {
                        if let TypeRef::Named {
                            arguments,
                            nullable,
                            ..
                        } = &mut target
                        {
                            target = TypeRef::Declared {
                                id: type_declaration_id(TypeIdentity {
                                    ecosystem: "jvm",
                                    name: &name,
                                }),
                                arguments: std::mem::take(arguments),
                                nullable: *nullable,
                            };
                        } else {
                            complete = false;
                        }
                    } else {
                        complete = false;
                    }
                }
                result.push(HierarchyFact {
                    hierarchy_kind,
                    target,
                    declaration_ordinal: None,
                });
                unknown_edges.push(edge_unknown);
            } else {
                if resolution.hierarchy_inventory.is_some()
                    && source_depth_exceeds(candidate, max_depth)
                {
                    unknown_unbounded = true;
                    unknown_truncated = true;
                }
                let prior_witness_count = witnesses.as_deref().map_or(0, Vec::len);
                source_owner_loss(
                    loss_report,
                    budget,
                    resolution,
                    declaration,
                    "unsupported hierarchy type",
                    unknown_truncated || source_depth_exceeds(candidate, max_depth),
                    witnesses,
                    source_path,
                    None,
                );
                let written = node_text(candidate, source);
                if one_class_superclass
                    && candidate.kind() == "type_identifier"
                    && !written.is_empty()
                    && written.len() <= 1024
                    && !resolution.uncertain_imports
                    && !resolution.explicit_imports.contains_key(written)
                    && !resolution.single_static_imports.contains_key(written)
                    && edge_unknown.as_ref().is_some_and(|unknown| {
                        unknown.candidates.is_empty()
                            && !unknown.unbounded
                            && unknown.argument_candidates.is_empty()
                            && !unknown.argument_unbounded
                            && !unknown.argument_truncated
                    })
                    && !unknown_truncated
                    && let Some(witnesses) = witnesses.as_deref_mut()
                    && witnesses.len() == prior_witness_count + 1
                {
                    witnesses
                        .last_mut()
                        .expect("new witness")
                        .hierarchy_omission = Some(written.to_owned());
                }
                complete = false;
                diagnostics.warning_for_declaration(
                    super::producer_codes::JAVA_SOURCE_UNSUPPORTED_HIERARCHY_TYPE.code,
                    Some(source_path.to_owned()),
                    declaration,
                    "could not represent Java hierarchy type",
                );
            }
        }
    }
    (
        result,
        complete,
        unknown_candidates.into_iter().collect(),
        unknown_unbounded,
        unknown_truncated,
        unknown_edges,
    )
}

pub(crate) fn hierarchy_type_nodes(container: Node<'_>) -> Option<Vec<Node<'_>>> {
    let mut result = Vec::new();
    let mut stack = vec![container];
    while let Some(node) = stack.pop() {
        if is_source_type_node(node.kind()) {
            result.push(node);
        } else if matches!(
            node.kind(),
            "superclass" | "super_interfaces" | "extends_interfaces" | "type_list"
        ) {
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
        } else if !matches!(node.kind(), "line_comment" | "block_comment") {
            return None;
        }
    }
    (!result.is_empty()).then_some(result)
}

fn source_reference_is_in_type_header(node: Node<'_>) -> bool {
    std::iter::successors(node.parent(), |ancestor| ancestor.parent())
        .find(|ancestor| source_type_kind(ancestor.kind()).is_some())
        .is_some_and(|owner| {
            !owner.child_by_field_name("body").is_some_and(|body| {
                body.start_byte() <= node.start_byte() && node.end_byte() <= body.end_byte()
            }) && !(owner.kind() == "record_declaration"
                && owner
                    .child_by_field_name("parameters")
                    .is_some_and(|parameters| {
                        parameters.start_byte() <= node.start_byte()
                            && node.end_byte() <= parameters.end_byte()
                    }))
        })
}

// A type variable may select a member of its bound (T.Member), but this
// source census does not retain those bound relationships. In particular a
// method parameter T must not fall through to an enclosing member type T.
fn source_qualified_type_variable(
    node: Node<'_>,
    source: &str,
    resolution: &SourceTypeResolution<'_>,
    owner_parameters: &[String],
    member_parameters: &[String],
    max_depth: usize,
) -> bool {
    if owner_parameters.is_empty() && member_parameters.is_empty() {
        return false;
    }
    let mut first = if node.kind() == "generic_type" {
        match node
            .child_by_field_name("type")
            .or_else(|| node.named_child(0))
        {
            Some(first) => first,
            None => return true,
        }
    } else {
        node
    };
    for _ in 0..max_depth {
        match first.kind() {
            "identifier" | "type_identifier" => {
                let name = node_text(first, source);
                if member_parameters.iter().any(|parameter| parameter == name) {
                    return true;
                }
                return owner_parameters.iter().any(|parameter| parameter == name)
                    && (source_reference_is_in_type_header(node)
                        || resolution
                            .direct_innermost_member(first, source, name)
                            .is_none());
            }
            "scoped_identifier" | "scoped_type_identifier" => {
                let Some(child) = first.named_child(0) else {
                    return true;
                };
                first = child;
            }
            _ => return true,
        }
    }
    true
}

fn source_type_ref(
    node: Node<'_>,
    source: &str,
    resolution: &SourceTypeResolution<'_>,
    owner_parameters: &[String],
    member_parameters: &[String],
    depth: usize,
    max_depth: usize,
) -> Option<TypeRef> {
    source_type_ref_with_certified_base(
        node,
        source,
        resolution,
        owner_parameters,
        member_parameters,
        depth,
        max_depth,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn source_type_ref_with_certified_base(
    node: Node<'_>,
    source: &str,
    resolution: &SourceTypeResolution<'_>,
    owner_parameters: &[String],
    member_parameters: &[String],
    depth: usize,
    max_depth: usize,
    certified_base: Option<&str>,
) -> Option<TypeRef> {
    if depth >= max_depth {
        return None;
    }
    match node.kind() {
        "void_type" => None,
        "array_type" => {
            let element = node
                .child_by_field_name("element")
                .or_else(|| node.child_by_field_name("type"))?;
            let mut r#type = source_type_ref(
                element,
                source,
                resolution,
                owner_parameters,
                member_parameters,
                depth + 1,
                max_depth,
            )?;
            let dimensions = node
                .child_by_field_name("dimensions")
                .map_or(1, java_array_dimension_count);
            for _ in 0..dimensions {
                r#type = TypeRef::Array {
                    element: Box::new(r#type),
                };
            }
            Some(r#type)
        }
        "generic_type" => {
            let base = node
                .child_by_field_name("type")
                .or_else(|| node.named_child(0))?;
            let name = compact_type_name(node_text(base, source));
            if source_qualified_type_variable(
                node,
                source,
                resolution,
                owner_parameters,
                member_parameters,
                max_depth,
            ) {
                return None;
            }
            let arguments = node
                .child_by_field_name("type_arguments")
                .or_else(|| {
                    (0..node.named_child_count())
                        .filter_map(|index| node.named_child(index))
                        .find(|child| child.kind() == "type_arguments")
                })
                .into_iter()
                .flat_map(|arguments| {
                    (0..arguments.named_child_count())
                        .filter_map(move |index| arguments.named_child(index))
                })
                .map(|argument| {
                    source_type_ref(
                        argument,
                        source,
                        resolution,
                        owner_parameters,
                        member_parameters,
                        depth + 1,
                        max_depth,
                    )
                })
                .collect::<Option<Vec<_>>>()?;
            Some(TypeRef::Named {
                name: match certified_base {
                    Some(name) => name.to_owned(),
                    None => resolution.resolve_at(node, source, &name)?,
                },
                arguments,
                nullable: false,
            })
        }
        "annotated_type" => source_type_ref_with_certified_base(
            node.child_by_field_name("type")?,
            source,
            resolution,
            owner_parameters,
            member_parameters,
            depth + 1,
            max_depth,
            certified_base,
        ),
        "wildcard" => {
            let variance = if (0..node.child_count())
                .filter_map(|index| node.child(index))
                .any(|child| child.kind() == "super")
            {
                WildcardVariance::Super
            } else if (0..node.child_count())
                .filter_map(|index| node.child(index))
                .any(|child| child.kind() == "extends")
            {
                WildcardVariance::Extends
            } else {
                WildcardVariance::Any
            };
            let bound = (0..node.named_child_count())
                .filter_map(|index| node.named_child(index))
                .find(|child| is_source_type_node(child.kind()))
                .map(|bound| {
                    source_type_ref(
                        bound,
                        source,
                        resolution,
                        owner_parameters,
                        member_parameters,
                        depth + 1,
                        max_depth,
                    )
                    .map(Box::new)
                });
            let bound = match bound {
                Some(bound) => Some(bound?),
                None => None,
            };
            Some(TypeRef::Wildcard { variance, bound })
        }
        "type_identifier" => {
            if let Some(name) = certified_base {
                return Some(TypeRef::Named {
                    name: name.to_owned(),
                    arguments: Vec::new(),
                    nullable: false,
                });
            }
            let name = compact_type_name(node_text(node, source));
            let member_parameter = member_parameters.iter().any(|parameter| parameter == &name);
            let owner_parameter = owner_parameters.iter().any(|parameter| parameter == &name);
            // An enclosing binder is lower priority than the inner owner's
            // member types (including inherited ones). Only an immediate
            // owner parameter can use the existing local fast path.
            let own_parameter = owner_parameter
                && std::iter::successors(node.parent(), |parent| parent.parent())
                    .find(|ancestor| source_type_kind(ancestor.kind()).is_some())
                    .is_some_and(|owner| source_type_parameters(owner, source).contains(&name));
            let in_type_header = source_reference_is_in_type_header(node);
            if member_parameter || (own_parameter && in_type_header) {
                Some(TypeRef::TypeParameter { name })
            } else if own_parameter {
                if let Some(member) = resolution.direct_innermost_member(node, source, &name) {
                    Some(TypeRef::Named {
                        name: member,
                        arguments: Vec::new(),
                        nullable: false,
                    })
                } else {
                    Some(TypeRef::TypeParameter { name })
                }
            } else if owner_parameter
                && let Some(member) = resolution.direct_innermost_member(node, source, &name)
            {
                Some(TypeRef::Named {
                    name: member,
                    arguments: Vec::new(),
                    nullable: false,
                })
            } else {
                match resolution.graph_source_name(node, source) {
                    // The graph proves precedence and non-static access; the
                    // emitted scope must independently contain the binder.
                    GraphSourceName::Parameter if owner_parameter => {
                        Some(TypeRef::TypeParameter { name })
                    }
                    GraphSourceName::Parameter => None,
                    GraphSourceName::Type(name) => Some(TypeRef::Named {
                        name,
                        arguments: Vec::new(),
                        nullable: false,
                    }),
                    GraphSourceName::Open => None,
                    GraphSourceName::Legacy if owner_parameter => None,
                    GraphSourceName::Legacy => Some(TypeRef::Named {
                        name: resolution.resolve_at_legacy(node, source, &name)?,
                        arguments: Vec::new(),
                        nullable: false,
                    }),
                }
            }
        }
        "integral_type" | "floating_point_type" | "boolean_type" | "primitive_type" => {
            Some(TypeRef::Named {
                name: compact_type_name(node_text(node, source)),
                arguments: Vec::new(),
                nullable: false,
            })
        }
        "scoped_type_identifier" => {
            if let Some(name) = certified_base {
                return Some(TypeRef::Named {
                    name: name.to_owned(),
                    arguments: Vec::new(),
                    nullable: false,
                });
            }
            if source_qualified_type_variable(
                node,
                source,
                resolution,
                owner_parameters,
                member_parameters,
                max_depth,
            ) {
                return None;
            }
            Some(TypeRef::Named {
                name: resolution.resolve_at(
                    node,
                    source,
                    &compact_type_name(node_text(node, source)),
                )?,
                arguments: Vec::new(),
                nullable: false,
            })
        }
        _ if node.named_child_count() == 1 => source_type_ref_with_certified_base(
            node.named_child(0)?,
            source,
            resolution,
            owner_parameters,
            member_parameters,
            depth + 1,
            max_depth,
            certified_base,
        ),
        _ => None,
    }
}

// Bound failures are scoped only when every written bound subtree is
// structurally understood and below the existing conservative depth limit.
// A declaration body is unrelated to decoding its type-parameter bounds.
fn source_bound_limit_or_malformed(node: Node<'_>, max_depth: usize) -> bool {
    let Some(parameters) = node
        .child_by_field_name("type_parameters")
        .or_else(|| named_children_iter(node).find(|child| child.kind() == "type_parameters"))
    else {
        return true;
    };
    if parameters.has_error() || parameters.is_missing() {
        return true;
    }
    let mut bounds = Vec::new();
    for parameter in named_children_iter(parameters) {
        if matches!(parameter.kind(), "line_comment" | "block_comment") {
            continue;
        }
        if parameter.kind() != "type_parameter" || parameter.has_error() {
            return true;
        }
        if parameter
            .child_by_field_name("name")
            .or_else(|| {
                named_children_iter(parameter)
                    .find(|child| matches!(child.kind(), "type_identifier" | "identifier"))
            })
            .is_none()
        {
            return true;
        }
        for bound in named_children_iter(parameter).filter(|child| child.kind() == "type_bound") {
            if bound.has_error() || bound.is_missing() {
                return true;
            }
            let types = named_children_iter(bound)
                .filter(|child| !matches!(child.kind(), "line_comment" | "block_comment"))
                .collect::<Vec<_>>();
            if types.is_empty() {
                return true;
            }
            bounds.extend(types);
        }
    }
    for bound in bounds {
        if !is_source_type_node(bound.kind()) || source_depth_exceeds(bound, max_depth) {
            return true;
        }
        let mut pending = vec![bound];
        while let Some(part) = pending.pop() {
            if part.has_error() || part.is_missing() {
                return true;
            }
            match part.kind() {
                "generic_type" => {
                    if part
                        .child_by_field_name("type_arguments")
                        .or_else(|| {
                            named_children_iter(part).find(|child| child.kind() == "type_arguments")
                        })
                        .is_none()
                    {
                        return true;
                    }
                }
                "wildcard" => {
                    // tree-sitter represents the `super` token as a named
                    // child only here; its bound remains a normal type node.
                    for child in named_children_iter(part) {
                        if child.kind() != "super" {
                            pending.push(child);
                        }
                    }
                    continue;
                }
                "annotation" | "marker_annotation" | "dimensions" | "line_comment"
                | "block_comment" => continue,
                "type_arguments" | "identifier" | "scoped_identifier" => {}
                kind if is_source_type_node(kind) => {}
                _ => return true,
            }
            pending.extend(named_children_iter(part));
        }
    }
    false
}

/// What one declaration's `type_parameters` node declares.
struct SourceTypeParameterBounds {
    /// One entry per declared type parameter, in declaration order, each
    /// holding that parameter's conjuncts in declared order with a sole
    /// implicit or explicit `java.lang.Object` bound dropped. This is the form
    /// the member identity needs (#19009); it stays dense so an unbounded
    /// parameter in the middle of a list keeps its position.
    positional: Vec<Vec<TypeRef>>,
    /// The published constraints, which additionally omit every
    /// `java.lang.Object` conjunct so a source pack and a binary pack of the
    /// same declaration stay comparable (#17522).
    constraints: Vec<brokk_bifrost_analysis::analyzer::semantic_model::TypeParameterConstraint>,
}

// Each type_bound is an intersection of structured type nodes. Never turn a
// partially decoded intersection into an apparently unconstrained parameter.
fn source_type_parameter_bounds(
    node: Node<'_>,
    source: &str,
    resolution: &SourceTypeResolution<'_>,
    owner_parameters: &[String],
    member_parameters: &[String],
    max_depth: usize,
) -> Option<SourceTypeParameterBounds> {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        StructuredTypeExpression, TypeParameterConstraint,
    };
    let Some(parameters) = node
        .child_by_field_name("type_parameters")
        .or_else(|| named_children_iter(node).find(|child| child.kind() == "type_parameters"))
    else {
        return Some(SourceTypeParameterBounds {
            positional: Vec::new(),
            constraints: Vec::new(),
        });
    };
    let mut positional = Vec::new();
    let mut constraints = Vec::new();
    for parameter in
        named_children_iter(parameters).filter(|child| child.kind() == "type_parameter")
    {
        let name = parameter.child_by_field_name("name").or_else(|| {
            named_children_iter(parameter)
                .find(|child| matches!(child.kind(), "type_identifier" | "identifier"))
        })?;
        let mut declared = Vec::new();
        for bound in named_children_iter(parameter).filter(|child| child.kind() == "type_bound") {
            if bound.has_error() || bound.is_missing() {
                return None;
            }
            let mut types = Vec::new();
            for ty in named_children_iter(bound)
                .filter(|child| !matches!(child.kind(), "line_comment" | "block_comment"))
            {
                types.push(source_type_ref(
                    ty,
                    source,
                    resolution,
                    owner_parameters,
                    member_parameters,
                    0,
                    max_depth,
                )?);
            }
            if types.is_empty() {
                return None;
            }
            let retained = types
                .iter()
                .filter(|bound| !is_java_lang_object_bound(bound))
                .cloned()
                .collect::<Vec<_>>();
            if retained.is_empty() {
                continue;
            }
            constraints.push(TypeParameterConstraint {
                parameter: node_text(name, source).trim().to_owned(),
                constraint: StructuredTypeExpression {
                    display: node_text(bound, source).trim().to_owned(),
                    referenced_types: retained,
                },
            });
            declared.extend(types);
        }
        positional.push(drop_sole_object_bound(declared));
    }
    Some(SourceTypeParameterBounds {
        positional,
        constraints,
    })
}

pub(super) fn source_type_parameters_complete(node: Node<'_>, source: &str) -> bool {
    let parameters = node
        .child_by_field_name("type_parameters")
        .or_else(|| named_children_iter(node).find(|child| child.kind() == "type_parameters"));
    parameters.is_none_or(|parameters| {
        named_children_iter(parameters).all(|parameter| {
            matches!(parameter.kind(), "line_comment" | "block_comment")
                || parameter.kind() == "type_parameter"
                    && parameter
                        .child_by_field_name("name")
                        .or_else(|| {
                            named_children_iter(parameter).find(|child| {
                                matches!(child.kind(), "type_identifier" | "identifier")
                            })
                        })
                        .is_some_and(|name| {
                            matches!(name.kind(), "type_identifier" | "identifier")
                                && !node_text(name, source).trim().is_empty()
                        })
        })
    })
}

pub(super) fn source_type_parameters(node: Node<'_>, source: &str) -> Vec<String> {
    let Some(parameters) = node.child_by_field_name("type_parameters").or_else(|| {
        (0..node.named_child_count())
            .filter_map(|index| node.named_child(index))
            .find(|child| child.kind() == "type_parameters")
    }) else {
        return Vec::new();
    };
    (0..parameters.named_child_count())
        .filter_map(|index| parameters.named_child(index))
        .filter(|parameter| parameter.kind() == "type_parameter")
        .filter_map(|parameter| {
            parameter.child_by_field_name("name").or_else(|| {
                named_children_iter(parameter)
                    .find(|child| matches!(child.kind(), "type_identifier" | "identifier"))
            })
        })
        .map(|name| node_text(name, source).trim().to_owned())
        .collect()
}

pub(super) fn source_visibility(node: Node<'_>, default: Visibility) -> Visibility {
    match explicit_java_source_visibility(node) {
        Some(DeclaredVisibility::Public) => Visibility::Public,
        Some(DeclaredVisibility::Protected) => Visibility::Protected,
        Some(DeclaredVisibility::Private) => Visibility::Private,
        _ => default,
    }
}

pub(crate) fn source_type_kind(kind: &str) -> Option<TypeKind> {
    match kind {
        "class_declaration" => Some(TypeKind::Class),
        "interface_declaration" => Some(TypeKind::Interface),
        "enum_declaration" => Some(TypeKind::Enum),
        "annotation_type_declaration" => Some(TypeKind::Annotation),
        "record_declaration" => Some(TypeKind::Record),
        _ => None,
    }
}

fn is_source_type_node(kind: &str) -> bool {
    matches!(
        kind,
        "type_identifier"
            | "scoped_type_identifier"
            | "generic_type"
            | "array_type"
            | "annotated_type"
            | "integral_type"
            | "floating_point_type"
            | "boolean_type"
            | "primitive_type"
            | "wildcard"
    )
}

fn compact_type_name(name: &str) -> String {
    name.chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect()
}

/// Complete archive declaration occurrences, including unexported packages.
/// Multiple occurrences of the same name must remain distinct.
#[derive(Clone)]
pub(crate) struct SourceHierarchyType {
    pub(crate) type_kind: TypeKind,
    pub(crate) is_static: bool,
    pub(crate) module: String,
    pub(crate) package: String,
    pub(crate) enclosing: Vec<String>,
    pub(crate) visibility: Visibility,
}

pub(crate) struct SourceHierarchyInventory<'a> {
    pub(crate) modules_by_name: &'a HashMap<String, Vec<SourceHierarchyType>>,
    /// Package names established by the complete archive source census.
    pub(crate) indexed_packages: &'a HashSet<String>,
    pub(super) graph: Option<&'a super::jdk_artifact::SourceHierarchyGraph<'a>>,
    pub(super) graph_required: bool,
    /// The archive's structured declaration-name census is complete.
    pub(crate) names_complete: bool,
    /// Hierarchy binding has the stronger archive-wide authority it needs.
    pub(crate) complete: bool,
    pub(crate) current_module: String,
}

struct SourceTypeResolution<'a> {
    package_name: String,
    explicit_imports: HashMap<String, String>,
    single_static_imports: HashMap<String, Vec<String>>,
    wildcard_imports: Vec<String>,
    direct_members: HashMap<usize, HashMap<String, usize>>,
    known_types: &'a HashSet<String>,
    hierarchy_inventory: Option<&'a SourceHierarchyInventory<'a>>,
    compilation_unit_types: HashSet<String>,
    uncertain_single_imports: bool,
    uncertain_imports: bool,
    body_only_recovery: bool,
}

impl<'a> SourceTypeResolution<'a> {
    fn new(
        root: Node<'_>,
        source: &str,
        package_name: String,
        known_types: &'a HashSet<String>,
        hierarchy_inventory: Option<&'a SourceHierarchyInventory<'a>>,
        body_only_recovery: bool,
    ) -> Self {
        let mut explicit_imports = HashMap::default();
        let mut single_static_imports = HashMap::<String, Vec<String>>::default();
        let mut wildcard_imports = Vec::new();
        let mut uncertain_imports = false;
        let mut uncertain_single_imports = false;
        for import in named_children_iter(root) {
            if import.kind() != "import_declaration" {
                continue;
            }
            let is_static = (0..import.child_count())
                .filter_map(|index| import.child(index))
                .any(|child| child.kind() == "static");
            let imported_name = (0..import.named_child_count())
                .filter_map(|index| import.named_child(index))
                .find(|child| matches!(child.kind(), "identifier" | "scoped_identifier"));
            let Some(imported_name) = imported_name else {
                continue;
            };
            let qualified = compact_type_name(node_text(imported_name, source));
            let wildcard = (0..import.named_child_count())
                .filter_map(|index| import.named_child(index))
                .any(|child| child.kind() == "asterisk");
            if is_static {
                // Static members may be inherited or may be values. Record
                // the exact import structurally; later proof must establish a
                // unique direct static member type before using it.
                if wildcard {
                    uncertain_imports = true;
                } else if let Some(simple) = terminal_identifier(imported_name, source) {
                    single_static_imports
                        .entry(simple)
                        .or_default()
                        .push(qualified);
                } else {
                    uncertain_imports = true;
                    uncertain_single_imports = true;
                }
                continue;
            }
            if wildcard {
                wildcard_imports.push(qualified);
            } else if let Some(simple) = terminal_identifier(imported_name, source)
                && explicit_imports.insert(simple, qualified).is_some()
            {
                uncertain_imports = true;
                uncertain_single_imports = true;
            }
        }
        let compilation_unit_types = if single_static_imports.is_empty() {
            HashSet::default()
        } else {
            named_children_iter(root)
                .filter(|node| source_type_kind(node.kind()).is_some())
                .filter_map(|node| node.child_by_field_name("name"))
                .map(|name| node_text(name, source).to_owned())
                .collect()
        };
        // Index each declaration's immediate member types once per parsed
        // compilation unit. The start byte identifies a node within this tree.
        let mut direct_members: HashMap<usize, HashMap<String, usize>> = HashMap::default();
        let mut pending = named_children_iter(root)
            .filter(|node| source_type_kind(node.kind()).is_some())
            .collect::<Vec<_>>();
        while let Some(owner) = pending.pop() {
            if let Some(body) = owner.child_by_field_name("body") {
                for child in class_like_body_children_rev(body) {
                    if source_type_kind(child.kind()).is_none() {
                        continue;
                    }
                    if let Some(name) = child.child_by_field_name("name") {
                        *direct_members
                            .entry(owner.start_byte())
                            .or_default()
                            .entry(node_text(name, source).to_owned())
                            .or_default() += 1;
                    }
                    pending.push(child);
                }
            }
        }
        Self {
            package_name,
            explicit_imports,
            single_static_imports,
            wildcard_imports,
            direct_members,
            known_types,
            hierarchy_inventory,
            compilation_unit_types,
            uncertain_single_imports,
            uncertain_imports,
            body_only_recovery,
        }
    }

    // Single-static imports can name inherited members or values. Only a
    // uniquely indexed, accessible direct member whose kind is implicitly
    // static provides type evidence without an inherited-member search.
    fn direct_single_static_type(&self, name: &str) -> Option<String> {
        let inventory = self.hierarchy_inventory?;
        if !inventory.complete || self.uncertain_single_imports {
            return None;
        }
        let imports = self.single_static_imports.get(name)?;
        let qualified = imports.first()?;
        if imports.iter().any(|other| other != qualified)
            || self
                .explicit_imports
                .get(name)
                .is_some_and(|other| other != qualified)
        {
            return None;
        }
        let same_package = if self.package_name.is_empty() {
            name.to_owned()
        } else {
            format!("{}.{name}", self.package_name)
        };
        if qualified != &same_package && self.compilation_unit_types.contains(name) {
            return None;
        }
        let entries = inventory.modules_by_name.get(qualified)?;
        let [entry] = entries.as_slice() else {
            return None;
        };
        if entry.enclosing.is_empty()
            || !entry.is_static
            || entry.module != inventory.current_module
            || entry.visibility != Visibility::Public
        {
            return None;
        }
        // Effective visibility alone is not identity evidence for each owner:
        // require every structured enclosing declaration to be unique, public
        // and from the same archive module.
        let mut prefix = entry.package.clone();
        for segment in &entry.enclosing {
            if !prefix.is_empty() {
                prefix.push('.');
            }
            prefix.push_str(segment);
            let [owner] = inventory.modules_by_name.get(&prefix)?.as_slice() else {
                return None;
            };
            if owner.module != inventory.current_module
                || owner.package != entry.package
                || owner.visibility != Visibility::Public
            {
                return None;
            }
        }
        Some(qualified.clone())
    }

    // A direct member of the innermost containing type hides inherited
    // members of that name. A miss supplies no evidence about inheritance.
    fn direct_innermost_member(&self, node: Node<'_>, source: &str, name: &str) -> Option<String> {
        if name.contains('.') || declaration_has_recovered_syntax(node, self.body_only_recovery) {
            return None;
        }
        let mut current = node.parent();
        let mut scope = None;
        while let Some(ancestor) = current {
            if ancestor.kind() == "object_creation_expression"
                || (matches!(
                    ancestor.kind(),
                    "method_declaration"
                        | "constructor_declaration"
                        | "compact_constructor_declaration"
                ) && ancestor.child_by_field_name("body").is_some_and(|body| {
                    body.start_byte() <= node.start_byte() && node.end_byte() <= body.end_byte()
                }))
            {
                return None;
            }
            if source_type_kind(ancestor.kind()).is_some()
                && (ancestor.child_by_field_name("body").is_some_and(|body| {
                    body.start_byte() <= node.start_byte() && node.end_byte() <= body.end_byte()
                }) || (ancestor.kind() == "record_declaration"
                    && ancestor
                        .child_by_field_name("parameters")
                        .is_some_and(|parameters| {
                            parameters.start_byte() <= node.start_byte()
                                && node.end_byte() <= parameters.end_byte()
                        })))
            {
                scope = Some(ancestor);
                break;
            }
            current = ancestor.parent();
        }
        let scope = scope?;
        // Local and anonymous owners have no archive-level declaration identity.
        let mut owner_names = Vec::new();
        let mut current = Some(scope);
        while let Some(ancestor) = current {
            if matches!(
                ancestor.kind(),
                "method_declaration" | "constructor_declaration" | "object_creation_expression"
            ) {
                return None;
            }
            if source_type_kind(ancestor.kind()).is_some() {
                owner_names.push(node_text(ancestor.child_by_field_name("name")?, source));
            }
            current = ancestor.parent();
        }
        if self
            .direct_members
            .get(&scope.start_byte())
            .and_then(|members| members.get(name))
            != Some(&1)
        {
            return None;
        }
        owner_names.reverse();
        let mut qualified = self.package_name.clone();
        for segment in owner_names.into_iter().chain(std::iter::once(name)) {
            if !qualified.is_empty() {
                qualified.push('.');
            }
            qualified.push_str(segment);
        }
        Some(qualified)
    }

    fn direct_hierarchy_base(&self, candidate: Node<'_>, source: &str) -> Option<String> {
        let base = if candidate.kind() == "generic_type" {
            candidate
                .child_by_field_name("type")
                .or_else(|| candidate.named_child(0))?
        } else {
            candidate
        };
        (base.kind() == "type_identifier")
            .then(|| self.direct_innermost_member(base, source, node_text(base, source)))
            .flatten()
    }

    // Only evidence used by the new direct-member rule can certify its
    // arguments. A legacy name lookup may have skipped an inherited member.
    fn direct_hierarchy_arguments_proven(
        &self,
        candidate: Node<'_>,
        source: &str,
        type_parameters: &[String],
        max_depth: usize,
    ) -> bool {
        if candidate.kind() != "generic_type" {
            return true;
        }
        let Some(arguments) = candidate.child_by_field_name("type_arguments").or_else(|| {
            named_children_iter(candidate).find(|node| node.kind() == "type_arguments")
        }) else {
            return false;
        };
        if !named_children_iter(arguments).any(|node| is_source_type_node(node.kind())) {
            return false;
        }
        const MAX_ARGUMENT_NODES: usize = 4096;
        let mut pending = Vec::new();
        for node in named_children_iter(arguments) {
            if pending.len() == MAX_ARGUMENT_NODES {
                return false;
            }
            pending.push((node, 1usize));
        }
        let mut visited = 0usize;
        while let Some((node, depth)) = pending.pop() {
            visited += 1;
            if visited > MAX_ARGUMENT_NODES
                || depth >= max_depth
                || node.has_error()
                || node.is_missing()
            {
                return false;
            }
            match node.kind() {
                "type_identifier" => {
                    let name = node_text(node, source);
                    if !type_parameters.iter().any(|parameter| parameter == name)
                        && self.direct_innermost_member(node, source, name).is_none()
                    {
                        return false;
                    }
                }
                "generic_type" => {
                    if self.direct_hierarchy_base(node, source).is_none() {
                        return false;
                    }
                    let Some(arguments) =
                        node.child_by_field_name("type_arguments").or_else(|| {
                            named_children_iter(node).find(|child| child.kind() == "type_arguments")
                        })
                    else {
                        return false;
                    };
                    if !named_children_iter(arguments)
                        .any(|child| is_source_type_node(child.kind()))
                    {
                        return false;
                    }
                    for child in named_children_iter(arguments) {
                        if pending.len() == MAX_ARGUMENT_NODES {
                            return false;
                        }
                        pending.push((child, depth + 1));
                    }
                }
                "array_type" | "annotated_type" => {
                    let Some(child) = node
                        .child_by_field_name("element")
                        .or_else(|| node.child_by_field_name("type"))
                        .or_else(|| {
                            named_children_iter(node)
                                .find(|child| is_source_type_node(child.kind()))
                        })
                    else {
                        return false;
                    };
                    pending.push((child, depth + 1));
                }
                "wildcard" => {
                    let bounds = named_children_iter(node)
                        .filter(|child| is_source_type_node(child.kind()))
                        .collect::<Vec<_>>();
                    if bounds.len() > 1 {
                        return false;
                    }
                    pending.extend(bounds.into_iter().map(|child| (child, depth + 1)));
                }
                "integral_type"
                | "floating_point_type"
                | "boolean_type"
                | "primitive_type"
                | "line_comment"
                | "block_comment" => {}
                _ => return false,
            }
        }
        true
    }

    // Apart from direct enclosing members, nested headers need inherited
    // member and accessibility evidence that this inventory does not provide.
    fn certified_hierarchy_name(
        &self,
        declaration: Node<'_>,
        candidate: Node<'_>,
        source: &str,
        type_parameters: &[String],
        max_depth: usize,
    ) -> Option<String> {
        let inventory = self.hierarchy_inventory?;
        if !inventory.complete
            || (declaration_has_recovered_syntax(declaration, self.body_only_recovery))
        {
            return None;
        }
        if let Some(graph) = inventory.graph {
            let owner = self.source_owner_name(declaration, source)?;
            return graph
                .certified_header_target(&owner, candidate.start_byte(), candidate.end_byte())
                .map(str::to_owned);
        }
        let base = if candidate.kind() == "generic_type" {
            candidate
                .child_by_field_name("type")
                .or_else(|| candidate.named_child(0))?
        } else {
            candidate
        };
        if base.kind() == "type_identifier" {
            let written = node_text(base, source);
            if let Some(name) = self.direct_innermost_member(base, source, written) {
                return (!type_parameters.iter().any(|parameter| parameter == written)
                    && self.direct_hierarchy_arguments_proven(
                        candidate,
                        source,
                        type_parameters,
                        max_depth,
                    ))
                .then_some(name);
            }
        }
        let mut ancestor = declaration.parent();
        while let Some(node) = ancestor {
            if source_type_kind(node.kind()).is_some() {
                return None;
            }
            ancestor = node.parent();
        }
        let base = if candidate.kind() == "generic_type" {
            candidate
                .child_by_field_name("type")
                .or_else(|| candidate.named_child(0))?
        } else {
            candidate
        };
        let written = compact_type_name(node_text(base, source));
        if base.kind() == "type_identifier"
            && !type_parameters.iter().any(|p| p == &written)
            && let Some(name) = self.direct_single_static_type(&written)
        {
            return Some(name);
        }
        if self.uncertain_imports
            || base.kind() == "type_identifier" && self.single_static_imports.contains_key(&written)
        {
            return None;
        }
        let name = if base.kind() == "type_identifier" {
            if type_parameters
                .iter()
                .any(|parameter| parameter == &written)
            {
                return None;
            }
            let same_package = if self.package_name.is_empty() {
                written.clone()
            } else {
                format!("{}.{written}", self.package_name)
            };
            if let Some(import) = self.explicit_imports.get(&written) {
                if import != &same_package && inventory.modules_by_name.contains_key(&same_package)
                {
                    return None;
                }
                import.clone()
            } else if inventory.modules_by_name.contains_key(&same_package) {
                same_package
            } else {
                // A type-on-demand import can expose inherited member types,
                // which the declaration-name census alone cannot enumerate.
                if self.wildcard_imports.iter().any(|scope| {
                    !inventory.indexed_packages.contains(scope)
                        || inventory.modules_by_name.contains_key(scope)
                }) {
                    return None;
                }
                // java.lang and ordinary on-demand imports share a lookup
                // tier. Count every indexed occurrence, including ones from
                // modules whose readability we cannot establish.
                let candidates = std::iter::once(format!("java.lang.{written}"))
                    .chain(
                        self.wildcard_imports
                            .iter()
                            .map(|package| format!("{package}.{written}")),
                    )
                    .filter(|name| inventory.modules_by_name.contains_key(name))
                    .collect::<HashSet<_>>();
                if candidates.len() != 1 {
                    return None;
                }
                candidates.into_iter().next()?
            }
        } else if base.kind() == "scoped_type_identifier" {
            // The leftmost AST identifier can denote a type, in which case a
            // dotted spelling does not establish a package-qualified name.
            let mut left = base;
            while left.kind() == "scoped_type_identifier" {
                left = left.named_child(0)?;
            }
            if !matches!(left.kind(), "identifier" | "type_identifier") {
                return None;
            }
            let first = node_text(left, source);
            let local = if self.package_name.is_empty() {
                first.to_owned()
            } else {
                format!("{}.{first}", self.package_name)
            };
            if type_parameters.iter().any(|parameter| parameter == first)
                || self.explicit_imports.contains_key(first)
                || self.single_static_imports.contains_key(first)
                || inventory.modules_by_name.contains_key(&local)
                || self.wildcard_imports.iter().any(|scope| {
                    !inventory.indexed_packages.contains(scope)
                        || inventory.modules_by_name.contains_key(scope)
                        || inventory
                            .modules_by_name
                            .contains_key(&format!("{scope}.{first}"))
                })
                || inventory
                    .modules_by_name
                    .contains_key(&format!("java.lang.{first}"))
            {
                return None;
            }
            written
        } else {
            return None;
        };
        let entries = inventory.modules_by_name.get(&name)?;
        if entries.len() != 1 {
            return None;
        }
        let entry = &entries[0];
        // Every named module reads java.base and java.lang is exported by it.
        // Other cross-module readability and exports are not yet certified.
        if (entry.module != inventory.current_module
            && !(entry.module == "java.base" && entry.package == "java.lang"))
            || !entry.enclosing.is_empty()
        {
            return None;
        }
        if entry.package != self.package_name && entry.visibility != Visibility::Public {
            return None;
        }
        Some(name)
    }

    // Candidate spellings are assembled from identifier AST nodes and the
    // structured import/package scopes. Unknown inherited/static scopes cannot
    // be enumerated from this inventory and remain explicitly unbounded.
    fn possible_hierarchy_names(
        &self,
        declaration: Node<'_>,
        candidate: Node<'_>,
        source: &str,
    ) -> (Vec<String>, bool, bool) {
        let Some(inventory) = self.hierarchy_inventory else {
            return (Vec::new(), true, true);
        };
        if !inventory.complete
            || (declaration_has_recovered_syntax(declaration, self.body_only_recovery))
        {
            return (Vec::new(), true, true);
        }
        if self.uncertain_imports {
            return (Vec::new(), true, false);
        }
        let mut ancestor = declaration.parent();
        while let Some(node) = ancestor {
            if source_type_kind(node.kind()).is_some() {
                return (Vec::new(), true, false);
            }
            ancestor = node.parent();
        }
        fn identifiers(node: Node<'_>, source: &str, parts: &mut Vec<String>) -> bool {
            const MAX_IDENTIFIER_NODES: usize = 256;
            let mut pending = vec![node];
            let mut visited = 0;
            while let Some(node) = pending.pop() {
                visited += 1;
                if visited > MAX_IDENTIFIER_NODES {
                    return false;
                }
                match node.kind() {
                    "identifier" | "type_identifier" => {
                        let name = node_text(node, source).trim();
                        if name.is_empty() {
                            return false;
                        }
                        parts.push(name.to_owned());
                    }
                    "scoped_identifier" | "scoped_type_identifier" => {
                        if node.named_child_count() != 2 {
                            return false;
                        }
                        let Some(right) = node.named_child(1) else {
                            return false;
                        };
                        let Some(left) = node.named_child(0) else {
                            return false;
                        };
                        pending.push(right);
                        pending.push(left);
                    }
                    _ => return false,
                }
            }
            true
        }
        let base = if candidate.kind() == "generic_type" {
            candidate
                .child_by_field_name("type")
                .or_else(|| candidate.named_child(0))
        } else {
            Some(candidate)
        };
        let mut parts = Vec::new();
        if !base.is_some_and(|node| identifiers(node, source, &mut parts)) || parts.is_empty() {
            return (Vec::new(), true, true);
        }
        if self.single_static_imports.contains_key(&parts[0]) {
            return (Vec::new(), true, false);
        }
        if self.wildcard_imports.iter().any(|scope| {
            !inventory.indexed_packages.contains(scope)
                || inventory.modules_by_name.contains_key(scope)
        }) {
            return (Vec::new(), true, false);
        }
        // A qualified name may select an inherited member of an indexed
        // prefix type, even when the written full name is absent from the
        // declaration index. Probe structured prefixes in every applicable
        // scope; no scan of the archive inventory is needed.
        let prefix_unbounded = (1..parts.len()).any(|end| {
            let prefix = parts[..end].join(".");
            let in_package = if self.package_name.is_empty() {
                prefix.clone()
            } else {
                format!("{}.{prefix}", self.package_name)
            };
            inventory.modules_by_name.contains_key(&prefix)
                || inventory.modules_by_name.contains_key(&in_package)
                || inventory
                    .modules_by_name
                    .contains_key(&format!("java.lang.{prefix}"))
                || self.wildcard_imports.iter().any(|scope| {
                    inventory
                        .modules_by_name
                        .contains_key(&format!("{scope}.{prefix}"))
                })
                || self.explicit_imports.get(&parts[0]).is_some_and(|import| {
                    let qualified = if end == 1 {
                        import.clone()
                    } else {
                        format!("{import}.{}", parts[1..end].join("."))
                    };
                    inventory.modules_by_name.contains_key(&qualified)
                })
        });
        let written = parts.join(".");
        let mut names = BTreeSet::new();
        let mut add = |name: String| {
            if inventory.modules_by_name.contains_key(&name) {
                names.insert(name);
            }
        };
        let same_package = if self.package_name.is_empty() {
            written.clone()
        } else {
            format!("{}.{written}", self.package_name)
        };
        if parts.len() == 1 {
            if let Some(import) = self.explicit_imports.get(&parts[0]) {
                add(import.clone());
                add(same_package);
            } else if inventory.modules_by_name.contains_key(&same_package) {
                add(same_package);
            } else {
                add(format!("java.lang.{written}"));
                for prefix in &self.wildcard_imports {
                    add(format!("{prefix}.{written}"));
                }
            }
        } else {
            add(written.clone());
            add(same_package);
            if let Some(import) = self.explicit_imports.get(&parts[0]) {
                add(format!("{import}.{}", parts[1..].join(".")));
            }
            add(format!("java.lang.{written}"));
            for prefix in &self.wildcard_imports {
                add(format!("{prefix}.{written}"));
            }
        }
        (names.into_iter().collect(), prefix_unbounded, false)
    }

    // Enumerate nominal type arguments from the AST, reusing the same scope
    // evidence as hierarchy targets. A qualified argument can denote an
    // inherited member even if its written spelling is not an indexed name.
    fn possible_hierarchy_argument_names(
        &self,
        declaration: Node<'_>,
        candidate: Node<'_>,
        source: &str,
        type_parameters: &[String],
    ) -> (Vec<String>, bool, bool) {
        let mut candidate = candidate;
        let mut wrapper_depth = 0usize;
        while matches!(candidate.kind(), "annotated_type" | "array_type") {
            wrapper_depth += 1;
            if wrapper_depth > 256 {
                return (Vec::new(), true, true);
            }
            let inner = candidate
                .child_by_field_name("type")
                .or_else(|| candidate.child_by_field_name("element"))
                .or_else(|| {
                    named_children_iter(candidate).find(|child| is_source_type_node(child.kind()))
                });
            let Some(inner) = inner else {
                return (Vec::new(), true, true);
            };
            candidate = inner;
        }
        if candidate.kind() != "generic_type" {
            return (Vec::new(), false, false);
        }
        let Some(arguments) = candidate.child_by_field_name("type_arguments").or_else(|| {
            named_children_iter(candidate).find(|child| child.kind() == "type_arguments")
        }) else {
            return (Vec::new(), true, true);
        };
        let mut pending = named_children_iter(arguments).collect::<Vec<_>>();
        let mut names = BTreeSet::new();
        let mut unbounded = false;
        let mut truncated = false;
        let mut visited = 0usize;
        while let Some(node) = pending.pop() {
            visited += 1;
            if visited > 4096 {
                return (names.into_iter().collect(), true, true);
            }
            match node.kind() {
                "type_identifier"
                    if type_parameters
                        .iter()
                        .any(|name| name == node_text(node, source)) => {}
                "type_identifier" | "scoped_type_identifier" | "generic_type" => {
                    let (possible, open, cut) =
                        self.possible_hierarchy_names(declaration, node, source);
                    names.extend(possible);
                    unbounded |= open;
                    truncated |= cut;
                    if node.kind() == "generic_type" {
                        if let Some(args) =
                            node.child_by_field_name("type_arguments").or_else(|| {
                                named_children_iter(node)
                                    .find(|child| child.kind() == "type_arguments")
                            })
                        {
                            pending.extend(named_children_iter(args));
                        } else {
                            unbounded = true;
                            truncated = true;
                        }
                    }
                }
                "array_type" | "annotated_type" | "wildcard" => {
                    pending.extend(
                        named_children_iter(node).filter(|child| is_source_type_node(child.kind())),
                    );
                }
                "integral_type"
                | "floating_point_type"
                | "boolean_type"
                | "primitive_type"
                | "line_comment"
                | "block_comment" => {}
                _ => {
                    unbounded = true;
                    truncated = true;
                }
            }
        }
        (names.into_iter().collect(), unbounded, truncated)
    }

    // The declaring type's simple name is in scope in its body. Other
    // unqualified names can denote inherited member types, so do not certify
    // them without a complete inherited-scope lookup.
    fn certified_self_return(
        &self,
        owner: Node<'_>,
        owner_name: &str,
        r#type: Node<'_>,
        source: &str,
        owner_parameters: &[String],
        method_parameters: &[String],
    ) -> Option<String> {
        let inventory = self.hierarchy_inventory?;
        if !inventory.complete || (declaration_has_recovered_syntax(owner, self.body_only_recovery))
        {
            return None;
        }
        let base = if r#type.kind() == "generic_type" {
            r#type
                .child_by_field_name("type")
                .or_else(|| r#type.named_child(0))?
        } else {
            r#type
        };
        if base.kind() != "type_identifier" {
            return None;
        }
        let name = node_text(base, source);
        if node_text(owner.child_by_field_name("name")?, source) != name
            || owner_parameters
                .iter()
                .chain(method_parameters)
                .any(|p| p == name)
        {
            return None;
        }
        let mut ancestor = owner.parent();
        while let Some(node) = ancestor {
            if source_type_kind(node.kind()).is_some()
                && source_type_parameters(node, source)
                    .iter()
                    .any(|parameter| parameter == name)
            {
                return None;
            }
            ancestor = node.parent();
        }
        let entries = inventory.modules_by_name.get(owner_name)?;
        if entries.len() != 1 || entries[0].module != inventory.current_module {
            return None;
        }
        Some(type_declaration_id(TypeIdentity {
            ecosystem: "jvm",
            name: owner_name,
        }))
    }

    fn resolve_at(&self, node: Node<'_>, source: &str, name: &str) -> Option<String> {
        match self.graph_source_name(node, source) {
            GraphSourceName::Type(name) => Some(name),
            GraphSourceName::Parameter | GraphSourceName::Open => None,
            GraphSourceName::Legacy => self.resolve_at_legacy(node, source, name),
        }
    }

    fn resolve_at_legacy(&self, node: Node<'_>, source: &str, name: &str) -> Option<String> {
        if let Some(member) = self.direct_innermost_member(node, source, name) {
            return Some(member);
        }
        // A member type in the nearest enclosing declaration takes precedence
        // over imported or package types with the same spelling. Keep the
        // lexical owners structured; a qualified spelling is not a substitute
        // for the declaration node that introduces each scope.
        let mut owners = Vec::new();
        let mut ancestor = node.parent();
        while let Some(current) = ancestor {
            if source_type_kind(current.kind()).is_some() {
                let contains = |container: Node<'_>| {
                    container.start_byte() <= node.start_byte()
                        && node.end_byte() <= container.end_byte()
                };
                let in_scope = current.child_by_field_name("body").is_some_and(contains)
                    || current.kind() == "record_declaration"
                        && current
                            .child_by_field_name("parameters")
                            .is_some_and(contains);
                owners.push((
                    node_text(current.child_by_field_name("name")?, source),
                    in_scope,
                ));
            }
            ancestor = current.parent();
        }
        let mut scope_ends = Vec::with_capacity(owners.len());
        let mut candidate = self.package_name.clone();
        for (owner, in_scope) in owners.iter().rev() {
            if !candidate.is_empty() {
                candidate.push('.');
            }
            candidate.push_str(owner);
            if *in_scope {
                scope_ends.push(candidate.len());
            }
        }
        for end in scope_ends.into_iter().rev() {
            candidate.truncate(end);
            candidate.push('.');
            candidate.push_str(name);
            if self.known_types.contains(&candidate) {
                return Some(candidate);
            }
        }
        if name.contains('.') {
            return Some(name.to_owned());
        }
        // In a type header the current class has no inherited member-type
        // scope. Bodies and nested enclosing scopes require a complete
        // inherited-member search and remain unresolved here.
        if self.single_static_imports.contains_key(name) {
            // With a graph, the only route here already proved every nearer
            // lexical and inherited member-type scope absent. A source JAR
            // without a graph has no inventory to certify this import.
            return self
                .hierarchy_inventory
                .filter(|inventory| inventory.graph.is_some())
                .and_then(|_| self.direct_single_static_type(name));
        }
        if let Some(imported) = self.explicit_imports.get(name) {
            return Some(imported.clone());
        }
        let same_package = if self.package_name.is_empty() {
            name.to_owned()
        } else {
            format!("{}.{name}", self.package_name)
        };
        if self.known_types.contains(&same_package) {
            return Some(same_package);
        }
        if let Some(inventory) = self.hierarchy_inventory
            && (!inventory.complete
                || self.wildcard_imports.iter().any(|scope| {
                    !inventory.indexed_packages.contains(scope)
                        || inventory.modules_by_name.contains_key(scope)
                }))
        {
            return None;
        }
        let java_lang = format!("java.lang.{name}");
        let implicit = (self.known_types.contains(&java_lang) || JAVA_LANG_TYPES.contains(&name))
            .then_some(java_lang);
        let candidates: HashSet<_> = implicit
            .into_iter()
            .chain(
                self.wildcard_imports
                    .iter()
                    .map(|package| format!("{package}.{name}"))
                    .filter(|candidate| self.known_types.contains(candidate)),
            )
            .collect();
        (candidates.len() == 1)
            .then(|| candidates.into_iter().next().expect("one candidate exists"))
    }
}

// An open inherited search must never fall through to an import or outer type.
enum GraphSourceName {
    Legacy,
    Type(String),
    Parameter,
    Open,
}

impl SourceTypeResolution<'_> {
    fn source_owner_name(&self, declaration: Node<'_>, source: &str) -> Option<String> {
        let mut segments = Vec::new();
        for node in std::iter::successors(Some(declaration), |node| node.parent()) {
            if matches!(
                node.kind(),
                "method_declaration" | "constructor_declaration" | "object_creation_expression"
            ) {
                return None;
            }
            if source_type_kind(node.kind()).is_some() {
                segments.push(node_text(node.child_by_field_name("name")?, source));
            }
        }
        let mut name = self.package_name.clone();
        for segment in segments.into_iter().rev() {
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(segment);
        }
        Some(name)
    }

    fn graph_source_name(&self, node: Node<'_>, source: &str) -> GraphSourceName {
        let Some(inventory) = self.hierarchy_inventory else {
            return GraphSourceName::Legacy;
        };
        let Some(graph) = inventory.graph else {
            if !inventory.graph_required {
                return GraphSourceName::Legacy;
            }
            let base = if node.kind() == "generic_type" {
                node.child_by_field_name("type")
                    .or_else(|| node.named_child(0))
                    .unwrap_or(node)
            } else {
                node
            };
            if base.kind() == "type_identifier"
                && let Some(name) =
                    self.direct_innermost_member(base, source, node_text(base, source))
            {
                return GraphSourceName::Type(name);
            }
            return GraphSourceName::Open;
        };
        graph.begin_source_lookup();
        let answer = self.graph_source_name_bounded(node, source, graph);
        if graph.end_source_lookup() {
            answer
        } else {
            GraphSourceName::Open
        }
    }

    fn graph_source_name_bounded(
        &self,
        node: Node<'_>,
        source: &str,
        graph: &super::jdk_artifact::SourceHierarchyGraph<'_>,
    ) -> GraphSourceName {
        use super::jdk_artifact::SourceMemberLookup;
        let base = if node.kind() == "generic_type" {
            node.child_by_field_name("type")
                .or_else(|| node.named_child(0))
                .unwrap_or(node)
        } else {
            node
        };
        // A source signature can be much larger than any retained hierarchy
        // form. Admit its actual span before allocating copied name parts.
        let Some(name_scratch) = base
            .end_byte()
            .checked_sub(base.start_byte())
            .and_then(|n| n.checked_mul(2))
        else {
            return GraphSourceName::Open;
        };
        if !graph.reserve_source_lookup_scratch(name_scratch) {
            return GraphSourceName::Open;
        }
        if matches!(base.kind(), "scoped_identifier" | "scoped_type_identifier") {
            let mut pending = vec![base];
            while let Some(part) = pending.pop() {
                if !graph.visit_source_lookup() {
                    return GraphSourceName::Open;
                }
                if part.kind() == "generic_type" {
                    return GraphSourceName::Open;
                }
                pending.extend(named_children_iter(part));
            }
        }
        let Some(parts) =
            brokk_bifrost_jvm::java::graph::return_type::java_type_name_components(base, source)
        else {
            return GraphSourceName::Open;
        };
        let Some(first) = parts.first() else {
            return GraphSourceName::Open;
        };
        let mut owners = Vec::new();
        for ancestor in std::iter::successors(node.parent(), |ancestor| ancestor.parent()) {
            if ancestor.kind() == "object_creation_expression"
                || (matches!(
                    ancestor.kind(),
                    "method_declaration"
                        | "constructor_declaration"
                        | "compact_constructor_declaration"
                ) && ancestor.child_by_field_name("body").is_some_and(|body| {
                    body.start_byte() <= node.start_byte() && node.end_byte() <= body.end_byte()
                }))
            {
                return GraphSourceName::Open;
            }
            if source_type_kind(ancestor.kind()).is_some() {
                owners.push(ancestor);
            }
        }
        let Some(&requesting_node) = owners.first() else {
            return GraphSourceName::Open;
        };
        let Some(owner_name) = self.source_owner_name(requesting_node, source) else {
            return GraphSourceName::Open;
        };
        let requester = match graph.declaration_id(&owner_name) {
            Ok(Some(id)) => id,
            _ => return GraphSourceName::Open,
        };
        let contains = |container: Node<'_>| {
            container.start_byte() <= node.start_byte() && node.end_byte() <= container.end_byte()
        };
        let in_body = requesting_node
            .child_by_field_name("body")
            .is_some_and(contains)
            || requesting_node.kind() == "record_declaration"
                && requesting_node
                    .child_by_field_name("parameters")
                    .is_some_and(contains);
        let _header_context = graph.enter_source_header((!in_body).then_some(requester));
        if !in_body {
            let Some(parameters) = graph.type_parameters(requester) else {
                return GraphSourceName::Open;
            };
            if parameters.iter().any(|p| p == first) {
                return if parts.len() == 1 {
                    GraphSourceName::Parameter
                } else {
                    GraphSourceName::Open
                };
            }
        }
        let mut crossed_static = !in_body && graph.is_static(requester);
        let mut selected = None;
        for owner in owners.into_iter().skip(usize::from(!in_body)) {
            let Some(name) = self.source_owner_name(owner, source) else {
                return GraphSourceName::Open;
            };
            let scope_id = match graph.declaration_id(&name) {
                Ok(Some(id)) => id,
                _ => return GraphSourceName::Open,
            };
            let Some(scope) = graph.lexical_scope(requester, scope_id) else {
                return GraphSourceName::Open;
            };
            match graph.declared_member(scope, first) {
                SourceMemberLookup::Present(ty) => {
                    selected = Some(ty);
                    break;
                }
                SourceMemberLookup::Absent => {}
                _ => return GraphSourceName::Open,
            }
            // A nested type's header sees enclosing member types before the
            // enclosing type parameters, including inherited member types.
            if !in_body {
                match graph.inherited_member(scope, first).lookup {
                    SourceMemberLookup::Present(ty) => {
                        selected = Some(ty);
                        break;
                    }
                    SourceMemberLookup::Absent => {}
                    _ => return GraphSourceName::Open,
                }
            }
            let Some(parameters) = graph.type_parameters(scope_id) else {
                return GraphSourceName::Open;
            };
            if parameters.iter().any(|p| p == first) {
                return if crossed_static || parts.len() != 1 {
                    GraphSourceName::Open
                } else {
                    GraphSourceName::Parameter
                };
            }
            if in_body {
                match graph.inherited_member(scope, first).lookup {
                    SourceMemberLookup::Present(ty) => {
                        selected = Some(ty);
                        break;
                    }
                    SourceMemberLookup::Absent => {}
                    _ => return GraphSourceName::Open,
                }
            }
            crossed_static |= graph.is_static(scope_id);
        }
        let Some(mut ty) = selected else {
            if parts.len() == 1 {
                if self.single_static_imports.contains_key(first)
                    || !self.wildcard_imports.is_empty()
                    || self.uncertain_imports
                {
                    let Some(inventory) = self.hierarchy_inventory else {
                        return GraphSourceName::Open;
                    };
                    return match graph.single_import_type(
                        requester,
                        first,
                        inventory.indexed_packages,
                    ) {
                        SourceMemberLookup::Present(ty) => {
                            GraphSourceName::Type(graph.name_of_type(ty).to_owned())
                        }
                        _ => GraphSourceName::Open,
                    };
                }
                return GraphSourceName::Legacy;
            }
            let Some(inventory) = self.hierarchy_inventory else {
                return GraphSourceName::Open;
            };
            let components = parts.iter().map(String::as_str).collect::<Vec<_>>();
            return match graph.qualified_import_or_package_type(
                requester,
                &components,
                inventory.indexed_packages,
            ) {
                SourceMemberLookup::Present(ty) => {
                    GraphSourceName::Type(graph.name_of_type(ty).to_owned())
                }
                SourceMemberLookup::Absent => GraphSourceName::Legacy,
                SourceMemberLookup::Ambiguous | SourceMemberLookup::Open => GraphSourceName::Open,
            };
        };
        for part in &parts[1..] {
            ty = match graph.lookup_member(ty, part) {
                SourceMemberLookup::Present(ty) => ty,
                _ => return GraphSourceName::Open,
            };
        }
        GraphSourceName::Type(graph.name_of_type(ty).to_owned())
    }
}

#[cfg(test)]
pub(super) fn local_type_references_stay_open_for_test(
    source: &str,
    inventory: &SourceHierarchyInventory<'_>,
) -> Vec<bool> {
    let tree = parse_tree(source).expect("Java fixture parses");
    let root = tree.root_node();
    let known = HashSet::default();
    let resolver = SourceTypeResolution::new(
        root,
        source,
        "b".to_owned(),
        &known,
        Some(inventory),
        source_body_only_recovery(root),
    );
    let mut pending = vec![root];
    let mut result = Vec::new();
    while let Some(node) = pending.pop() {
        if node.kind() == "scoped_type_identifier" && node_text(node, source) == "a.C.M" {
            result.push(matches!(
                resolver.graph_source_name(node, source),
                GraphSourceName::Open
            ));
        } else {
            pending.extend(named_children_iter(node));
        }
    }
    result
}

const JAVA_LANG_TYPES: &[&str] = &[
    "Boolean",
    "Byte",
    "Character",
    "Class",
    "ClassLoader",
    "Cloneable",
    "Comparable",
    "Double",
    "Enum",
    "Error",
    "Exception",
    "Float",
    "Integer",
    "Iterable",
    "Long",
    "Math",
    "Number",
    "Object",
    "Record",
    "RuntimeException",
    "Short",
    "String",
    "StringBuilder",
    "System",
    "Thread",
    "Throwable",
    "Void",
];

fn terminal_identifier(node: Node<'_>, source: &str) -> Option<String> {
    let mut current = node;
    loop {
        if current.kind() == "identifier" {
            return Some(node_text(current, source).trim().to_owned());
        }
        current = current
            .child_by_field_name("name")
            .or_else(|| current.named_child(current.named_child_count().checked_sub(1)?))?;
    }
}

pub(crate) struct JavaSourceTypeScope {
    pub(crate) type_kind: TypeKind,
    pub(crate) is_static: bool,
    pub(crate) name: String,
    pub(crate) enclosing: Vec<String>,
    pub(crate) visibility: Visibility,
}

pub(crate) struct JavaSourceDeclarationIndex {
    pub(crate) package_name: String,
    pub(crate) type_names: Vec<String>,
    pub(crate) type_scopes: Vec<JavaSourceTypeScope>,
    #[cfg(test)]
    pub(crate) top_level_names: Vec<String>,
    pub(crate) recovered: bool,
}

#[cfg(test)]
pub(crate) fn source_declaration_index(source: &str) -> Option<JavaSourceDeclarationIndex> {
    let mut remaining = usize::MAX;
    let mut limit_hit = false;
    source_declaration_index_bounded(source, &mut remaining, &mut limit_hit)
}

#[cfg(test)]
pub(crate) fn source_declaration_index_bounded(
    source: &str,
    remaining: &mut usize,
    limit_hit: &mut bool,
) -> Option<JavaSourceDeclarationIndex> {
    let tree = parse_tree(source)?;
    source_declaration_index_from_root(
        tree.root_node(),
        source,
        remaining,
        limit_hit,
        source_body_only_recovery(tree.root_node()),
    )
}

// Parsing is uncancellable; callers without a token classify at the same
// boundary as the existing AST census. The stack carries body ownership, so
// classification never calls Node::parent(), whose cost depends on depth.
pub(super) fn source_body_recovery(
    root: Node<'_>,
    cancellation: Option<&CancellationToken>,
) -> bool {
    source_body_recovery_inner(root, cancellation, &mut 0)
}

fn source_body_recovery_inner(
    root: Node<'_>,
    cancellation: Option<&CancellationToken>,
    visits: &mut usize,
) -> bool {
    if !root.has_error() {
        return false;
    }
    let mut pending = vec![(root, false, false, false)];
    let mut found = false;
    while let Some((node, body, inside_body, inside_error)) = pending.pop() {
        *visits += 1;
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return false;
        }
        let inside_body = inside_body || (body && node.has_error());
        if body && node.has_error() {
            let mut cursor = node.walk();
            let mut closed = false;
            for child in node.children(&mut cursor) {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return false;
                }
                closed |= child.kind() == "}" && !child.is_missing();
            }
            if !closed {
                return false;
            }
        }
        if inside_body && (node.kind() == "class_body" || source_type_kind(node.kind()).is_some()) {
            return false;
        }
        let recovery = node.is_error() || node.is_missing();
        let inside_error = inside_error || recovery;
        if recovery {
            if !inside_body {
                return false;
            }
            found = true;
        }
        if inside_error
            && (matches!(
                node.kind(),
                "{" | "}"
                    | "class_body"
                    | "modifiers"
                    | "method_declaration"
                    | "constructor_declaration"
                    | "compact_constructor_declaration"
                    | "field_declaration"
                    | "constant_declaration"
            ) || source_type_kind(node.kind()).is_some())
        {
            return false;
        }
        let executable_body = matches!(
            node.kind(),
            "method_declaration" | "constructor_declaration" | "compact_constructor_declaration"
        )
        .then(|| node.child_by_field_name("body"))
        .flatten();
        let initializer = matches!(
            node.kind(),
            "static_initializer" | "class_body" | "enum_body"
        );
        let mut cursor = node.walk();
        pending.extend(node.children(&mut cursor).map(|child| {
            let body = executable_body == Some(child) || (initializer && child.kind() == "block");
            (child, body, inside_body, inside_error)
        }));
    }
    found
}

#[cfg(test)]
pub(super) fn source_body_only_recovery(root: Node<'_>) -> bool {
    source_body_recovery(root, None)
}

pub(super) fn declaration_has_recovered_syntax(node: Node<'_>, body_only_recovery: bool) -> bool {
    node.has_error() && !body_only_recovery
}

pub(super) fn source_declaration_index_from_root(
    root: Node<'_>,
    source: &str,
    remaining: &mut usize,
    limit_hit: &mut bool,
    body_only_recovery: bool,
) -> Option<JavaSourceDeclarationIndex> {
    let package_name = determine_package_name(root, source);
    let mut recovered = declaration_has_recovered_syntax(root, body_only_recovery);
    let mut result = Vec::new();
    let mut type_scopes = Vec::new();
    #[cfg(test)]
    let mut top_level_names = Vec::new();
    let mut stack = Vec::new();
    for index in (0..root.named_child_count()).rev() {
        if let Some(node) = root.named_child(index)
            && source_type_kind(node.kind()).is_some()
        {
            stack.push((node, Vec::<String>::new(), Visibility::Public, false));
        }
    }
    while let Some((node, enclosing, parent_visibility, parent_interface)) = stack.pop() {
        let Some(name_node) = node.child_by_field_name("name") else {
            recovered = true;
            continue;
        };
        let simple = node_text(name_node, source).trim();
        if simple.is_empty() {
            recovered = true;
            continue;
        }
        if !take_record(remaining, limit_hit) {
            recovered = true;
            break;
        }
        #[cfg(test)]
        if enclosing.is_empty() {
            top_level_names.push(simple.to_owned());
        }
        let mut path = enclosing.clone();
        path.push(simple.to_owned());
        let nested = path.join(".");
        let name = if package_name.is_empty() {
            nested
        } else {
            format!("{package_name}.{nested}")
        };
        let default_visibility = if parent_interface {
            Visibility::Public
        } else {
            Visibility::Package
        };
        let visibility = restrict_visibility(
            source_visibility(node, default_visibility),
            parent_visibility,
        );
        result.push(name.clone());
        let type_kind = source_type_kind(node.kind()).expect("stack holds Java types");
        let is_static = !enclosing.is_empty()
            && (parent_interface
                || java_modifier_keywords(node).any(|modifier| modifier == "static")
                || matches!(
                    type_kind,
                    TypeKind::Interface | TypeKind::Annotation | TypeKind::Enum | TypeKind::Record
                ));
        type_scopes.push(JavaSourceTypeScope {
            type_kind,
            is_static,
            name,
            enclosing,
            visibility,
        });
        let is_interface = matches!(
            node.kind(),
            "interface_declaration" | "annotation_type_declaration"
        );
        if let Some(body) = node.child_by_field_name("body") {
            for child in class_like_body_children_rev(body) {
                if source_type_kind(child.kind()).is_some() {
                    stack.push((child, path.clone(), visibility, is_interface));
                }
            }
        } else {
            recovered = true;
        }
    }
    Some(JavaSourceDeclarationIndex {
        package_name,
        type_names: result,
        type_scopes,
        #[cfg(test)]
        top_level_names,
        recovered,
    })
}

#[cfg(test)]
pub(crate) fn source_declared_type_names(source: &str) -> Vec<String> {
    source_declaration_index(source)
        .map(|index| index.type_names)
        .unwrap_or_default()
}

/// The bounded declaration surface needed by the JVM external index.
///
/// The regular artifact producer turns this same parsed representation into
/// semantic-model facts. The external index only needs the type identity,
/// hierarchy, and written member names, so keeping this small view lets it
/// consume the class entry it already read instead of producing a whole pack
/// and parsing the class entry again.
pub(crate) struct JavaClassSurface {
    /// Structured producer loss, independent of diagnostic retention.
    pub(crate) semantic_loss: bool,
    pub(crate) name: String,
    pub(crate) package_name: String,
    pub(crate) type_kind: TypeKind,
    pub(crate) visibility: Visibility,
    pub(crate) is_abstract: bool,
    pub(crate) is_sealed: bool,
    pub(crate) is_final: Option<bool>,
    pub(crate) type_parameters: Vec<String>,
    pub(crate) enclosing_type_parameters: Vec<String>,
    pub(crate) hierarchy: Vec<HierarchyFact>,
    pub(crate) jvm_inventory:
        Option<Box<brokk_bifrost_analysis::analyzer::semantic_model::JvmOwnerInventory>>,
    pub(crate) locator: Box<Locator>,
    pub(crate) members: Vec<JavaClassSurfaceMember>,
}

pub(crate) struct JavaClassSurfaceMember {
    pub(crate) name: String,
    pub(crate) visibility: Visibility,
    /// The type the class file's member table writes as this member's return
    /// type, decoded from the generic signature when the class carries one and
    /// from the descriptor otherwise.
    ///
    /// This is what types a chained receiver (#2454): `response.getWriter()`
    /// has no written type anywhere in the reading file, and the jar that
    /// declares `getWriter` is the only surface that says it returns
    /// `java.io.PrintWriter`. `class_method_member` already decodes it for the
    /// full pack-production path, so dropping it here would make the same jar
    /// answer the question on one path and not on the other.
    pub(crate) returns: Option<TypeRef>,
    /// Whether the class file's member table marks this member `static`
    /// (`FieldFlags::ACC_STATIC`/`MethodFlags::ACC_STATIC`), read verbatim
    /// from `JavaApiMember::is_static` (#2538).
    pub(crate) is_static: bool,
    /// The member kind the producer already classified this member as,
    /// including whether a field is both `static` and `final`
    /// (`MemberKind::Constant`, set by `class_field_member` exactly when the
    /// class file's `FieldFlags::ACC_STATIC` and `FieldFlags::ACC_FINAL` are
    /// both present). Kept verbatim from `JavaApiMember::member_kind` (#2538):
    /// dropping it here, the way this surface previously did, made a
    /// `static final` external field indistinguishable from an ordinary
    /// mutable one to every caller of [`JavaClassSurface`].
    pub(crate) member_kind: MemberKind,
    pub(crate) is_abstract: bool,
    pub(crate) is_virtual: bool,
    pub(crate) non_overridable:
        Option<brokk_bifrost_analysis::analyzer::semantic_model::NonOverridableEvidence>,
    pub(crate) callable_family_complete: bool,
    pub(crate) signature: Option<Signature>,
    /// Kept verbatim from `JavaApiMember::type_parameter_bounds` so the bounded
    /// surface path mints the same member identity as full pack production.
    pub(crate) type_parameter_bounds: Vec<Vec<TypeRef>>,
    pub(crate) locator: Locator,
}

pub(crate) enum JavaClassSurfaceOutcome {
    Declared(JavaClassSurface),
    Excluded,
    Skipped,
    Invalid,
}

/// Offline absence inventories retain even synthetic, bridge and nonpublic names.
/// Decode erased descriptors with the same structured reader as the API projection.
#[cfg(test)]
pub(super) fn class_inventory_names(
    bytes: &[u8],
    max_depth: usize,
) -> Vec<(String, MemberKind, Visibility, usize, Option<TypeRef>)> {
    let class_file =
        brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::class_file::parse(bytes)
            .expect("inventory class file");
    let mut names = Vec::new();
    for field in class_file.fields() {
        names.push((
            utf8_at(&class_file, field.name_index()).unwrap().to_owned(),
            MemberKind::Field,
            field_visibility(field.access_flags()),
            0,
            None,
        ));
    }
    for method in class_file.methods() {
        let name = utf8_at(&class_file, method.name_index()).unwrap();
        if matches!(name, "<init>" | "<clinit>") {
            continue;
        }
        let descriptor = utf8_at(&class_file, method.descriptor_index()).unwrap();
        let mut cursor = SignatureCursor::new(descriptor.as_bytes(), max_depth);
        let (parameters, returns) = cursor
            .parse_method_descriptor()
            .expect("inventory descriptor");
        assert!(cursor.at_end());
        names.push((
            name.to_owned(),
            MemberKind::Method,
            method_visibility(method.access_flags()),
            parameters.len(),
            returns,
        ));
    }
    names
}

/// Parse one class entry into the bounded external declaration surface.
///
/// `remaining_records` is shared by the whole artifact, matching the limit
/// used by full Java pack production. The caller applies its own member-surface
/// budget when retaining the returned members.
#[allow(clippy::too_many_arguments)]
pub(crate) fn class_surface(
    jar_name: &str,
    class_entry: &str,
    bytes: &[u8],
    resolve_enclosing: &mut dyn FnMut(&EnclosingScope) -> Option<Vec<String>>,
    max_depth: usize,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> JavaClassSurfaceOutcome {
    if !class_entry_matches_binary(class_entry, bytes, false) {
        return JavaClassSurfaceOutcome::Invalid;
    }
    class_surface_including_private(
        jar_name,
        class_entry,
        bytes,
        resolve_enclosing,
        max_depth,
        remaining_records,
        record_limit_hit,
        diagnostics,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn class_surface_including_private(
    jar_name: &str,
    class_entry: &str,
    bytes: &[u8],
    resolve_enclosing: &mut dyn FnMut(&EnclosingScope) -> Option<Vec<String>>,
    max_depth: usize,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
    include_private: bool,
) -> JavaClassSurfaceOutcome {
    match class_api_type(
        jar_name,
        class_entry,
        bytes,
        resolve_enclosing,
        max_depth,
        remaining_records,
        record_limit_hit,
        diagnostics,
    ) {
        ClassEntryResult::Declaration(declaration) => {
            if !include_private && declaration.visibility == Visibility::Private {
                return JavaClassSurfaceOutcome::Excluded;
            }
            JavaClassSurfaceOutcome::Declared(JavaClassSurface {
                semantic_loss: declaration.jvm_inventory.as_ref().is_none_or(|inventory| {
                    !inventory.callables_complete
                        || !inventory.values_complete
                        || !inventory.types_complete
                        || !inventory.supertypes_complete
                }),
                name: declaration.name,
                package_name: declaration.package_name,
                type_kind: declaration.type_kind,
                visibility: declaration.visibility,
                is_abstract: declaration.is_abstract,
                is_final: declaration.is_final,
                is_sealed: declaration.is_sealed,
                type_parameters: declaration.type_parameters,
                enclosing_type_parameters: declaration.enclosing_type_parameters,
                hierarchy: declaration.hierarchy,
                jvm_inventory: declaration.jvm_inventory,
                locator: declaration.locator,
                members: declaration
                    .members
                    .into_iter()
                    .map(|member| JavaClassSurfaceMember {
                        non_overridable: member.non_overridable,
                        name: member.name,
                        visibility: member.visibility,
                        is_static: member.is_static,
                        member_kind: member.member_kind,
                        returns: member
                            .signature
                            .as_ref()
                            .and_then(|signature| signature.returns.clone()),
                        is_abstract: member.is_abstract,
                        is_virtual: member.is_virtual,
                        callable_family_complete: member.callable_family_complete,
                        signature: member.signature,
                        type_parameter_bounds: member.type_parameter_bounds,
                        locator: member.locator,
                    })
                    .collect(),
            })
        }
        ClassEntryResult::Excluded => JavaClassSurfaceOutcome::Excluded,
        ClassEntryResult::Skipped => JavaClassSurfaceOutcome::Skipped,
        ClassEntryResult::Invalid => JavaClassSurfaceOutcome::Invalid,
    }
}

/// Convert one parsed class surface into the same declaration facts emitted
/// by the ordinary Java class-JAR producer. JMOD production uses this helper
/// after reading a class entry from each module archive, so it does not need
/// to parse class bytes a second time or maintain a parallel identity scheme.
#[cfg(test)]
pub(crate) fn class_surface_facts(
    surface: JavaClassSurface,
    max_records: usize,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> (Vec<TypeFact>, Vec<MemberFact>) {
    class_surface_facts_with_loss_report(surface, max_records, diagnostics, None)
}

pub(crate) fn class_surface_facts_with_loss_report(
    surface: JavaClassSurface,
    max_records: usize,
    diagnostics: &mut BoundedProducerDiagnostics,
    loss_report: Option<&mut ProductionLossReport>,
) -> (Vec<TypeFact>, Vec<MemberFact>) {
    let declaration = JavaApiType {
        enclosing_type_parameters: surface.enclosing_type_parameters,
        name: surface.name,
        package_name: surface.package_name,
        enclosing: Vec::new(),
        type_kind: surface.type_kind,
        visibility: surface.visibility,
        declared_visibility: surface.visibility,
        hierarchy_unknown_candidates: Vec::new(),
        hierarchy_unknown_unbounded: false,
        hierarchy_unknown_truncated: false,
        source_hierarchy_complete: false,
        hierarchy_unknown_edges: Vec::new(),
        is_abstract: surface.is_abstract,
        is_final: surface.is_final,
        is_sealed: surface.is_sealed,
        callable_surface_complete: false,
        jvm_inventory: surface.jvm_inventory,
        hidden_jvm_inventory: None,
        type_parameters: surface.type_parameters,
        type_parameter_constraints: Vec::new(),
        hierarchy: surface.hierarchy,
        locator: surface.locator,
        members: surface
            .members
            .into_iter()
            .map(|member| JavaApiMember {
                non_overridable: member.non_overridable,
                name: member.name,
                member_kind: member.member_kind,
                visibility: member.visibility,
                is_static: member.is_static,
                is_abstract: member.is_abstract,
                is_virtual: member.is_virtual,
                callable_family_complete: member.callable_family_complete,
                signature: member.signature,
                type_parameter_bounds: member.type_parameter_bounds,
                locator: member.locator,
            })
            .collect(),
    };
    java_api_facts_with_loss_report(vec![declaration], max_records, diagnostics, loss_report)
}

/// The lexical generic scope a class file is declared in: a class, and for a
/// local or anonymous class the method or constructor whose body declares it
/// (JVMS 4.7.7 `EnclosingMethod`).
/// Metadata claimed by a descendant about one of its enclosing classes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BinaryAncestorClaim {
    Local { name: Option<String>, flags: u16 },
    Member { outer: String, flags: u16 },
}

/// A unique self entry proves the immediate raw enclosing class, even when a
/// more distant local owner prevents construction of a named owner chain.
pub(crate) struct BinaryRawEnclosing {
    pub(crate) outer: String,
    pub(crate) member_flags: u16,
    /// Every present ancestor row must agree with independently checked bytes.
    pub(crate) ancestor_claims: Vec<(String, BinaryAncestorClaim)>,
}

/// The self row of an already-proven local class, if one was supplied.
/// An absent row cannot corroborate a descendant's claim about it.
pub(crate) fn class_local_ancestor_claim(bytes: &[u8]) -> Option<BinaryAncestorClaim> {
    let class =
        brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::class_file::parse(bytes)
            .ok()?;
    let this = class_name_at(&class, class.this_class())?;
    let row = class
        .attributes()
        .iter()
        .filter_map(|attribute| match attribute {
            Attribute::InnerClasses { classes } => Some(classes),
            _ => None,
        })
        .flatten()
        .find(|row| {
            class_name_at(&class, row.inner_class_info_index()).as_deref() == Some(&this)
        })?;
    let name = if row.inner_name_index() == 0 {
        None
    } else {
        Some(utf8_at(&class, row.inner_name_index())?.to_owned())
    };
    Some(BinaryAncestorClaim::Local {
        name,
        flags: row.inner_class_access_flags().bits(),
    })
}

/// The structured owner of an already validated local or anonymous class.
#[cfg(test)]
pub(crate) fn class_local_enclosing_owner(bytes: &[u8]) -> Option<String> {
    class_local_enclosing_method(bytes).map(|(owner, _)| owner)
}

/// The owner and optional exact method claim of a validated local class.
pub(crate) fn class_local_enclosing_method(
    bytes: &[u8],
) -> Option<(String, Option<(String, String)>)> {
    let class =
        brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::class_file::parse(bytes)
            .ok()?;
    let (owner, method) = class
        .attributes()
        .iter()
        .find_map(|attribute| match attribute {
            Attribute::EnclosingMethod {
                class_index,
                method_index,
            } => Some((*class_index, *method_index)),
            _ => None,
        })?;
    let owner = class_name_at(&class, owner)?;
    if method == 0 {
        return Some((owner, None));
    }
    let ConstantPool::NameAndType {
        name_index,
        descriptor_index,
    } = class.constant_pool().get(method as usize)?
    else {
        return None;
    };
    Some((
        owner,
        Some((
            utf8_at(&class, *name_index)?.to_owned(),
            utf8_at(&class, *descriptor_index)?.to_owned(),
        )),
    ))
}

/// One local's independently observed self row and its host's row status.
pub(crate) struct BinaryLocalHostQuery {
    pub(crate) expected: Option<BinaryAncestorClaim>,
    /// 0: absent, 1: consistent, 2: unusable or duplicate.
    pub(crate) state: u8,
}

/// Inspect only requested methods and local rows in one owner parse.
pub(crate) fn class_check_owner_claims(
    bytes: &[u8],
    queries: &mut HashMap<String, HashMap<String, u8>>,
    locals: &mut HashMap<String, BinaryLocalHostQuery>,
    cancellation: Option<&CancellationToken>,
) -> Option<()> {
    let class =
        brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::class_file::parse(bytes)
            .ok()?;
    for method in class.methods() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return None;
        }
        let name = utf8_at(&class, method.name_index())?;
        if let Some(descriptors) = queries.get_mut(name) {
            let descriptor = utf8_at(&class, method.descriptor_index())?;
            if let Some(count) = descriptors.get_mut(descriptor) {
                let mut code = method
                    .attributes()
                    .iter()
                    .filter_map(|attribute| match attribute {
                        Attribute::Code { length } => Some(length),
                        _ => None,
                    });
                let has_body = code
                    .next()
                    .is_some_and(|bytes| *bytes != 0 && *bytes <= u16::MAX as usize)
                    && code.next().is_none();
                let concrete = !method
                    .access_flags()
                    .intersects(MethodFlags::ACC_ABSTRACT | MethodFlags::ACC_NATIVE)
                    && has_body;
                *count = if *count == 0 && concrete { 1 } else { 2 };
            }
        }
    }
    if locals.is_empty() {
        return Some(());
    }
    for attribute in class.attributes() {
        let Attribute::InnerClasses { classes } = attribute else {
            continue;
        };
        for row in classes {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return None;
            }
            let Some(ConstantPool::Class { name_index }) = class
                .constant_pool()
                .get(row.inner_class_info_index() as usize)
            else {
                return None;
            };
            let raw = utf8_at(&class, *name_index)?;
            if let Some(query) = locals.get_mut(raw) {
                let name = if row.inner_name_index() == 0 {
                    Some(None)
                } else {
                    utf8_at(&class, row.inner_name_index()).map(Some)
                };
                let matches = row.outer_class_info_index() == 0 && name.is_some_and(|name| matches!(
                    &query.expected,
                    Some(BinaryAncestorClaim::Local { name: expected, flags })
                        if expected.as_deref() == name && *flags == row.inner_class_access_flags().bits()
                ));
                query.state = if query.state == 0 && matches { 1 } else { 2 };
            }
        }
    }
    Some(())
}

#[cfg(test)]
pub(crate) fn class_count_queried_methods(
    bytes: &[u8],
    queries: &mut HashMap<String, HashMap<String, u8>>,
    cancellation: Option<&CancellationToken>,
) -> Option<()> {
    class_check_owner_claims(bytes, queries, &mut HashMap::default(), cancellation)
}

/// One uniquely declared member-class row, validated against its binary
/// identity. Both the child's self row and its owner's row use this check.
fn binary_exact_member_link(class: &ClassFile, inner: &str) -> Option<(String, u16)> {
    let mut rows = class
        .attributes()
        .iter()
        .filter_map(|attribute| match attribute {
            Attribute::InnerClasses { classes } => Some(classes),
            _ => None,
        })
        .flatten()
        .filter(|entry| {
            class_name_at(class, entry.inner_class_info_index()).as_deref() == Some(inner)
        });
    let row = rows.next()?;
    if rows.next().is_some() {
        return None;
    }
    binary_validate_member_row(class, inner, row)
}

fn binary_validate_member_row(
    class: &ClassFile,
    inner: &str,
    row: &brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::attributes::InnerClassRecord,
) -> Option<(String, u16)> {
    if row.outer_class_info_index() == 0 || row.inner_name_index() == 0 {
        return None;
    }
    let simple = utf8_at(class, row.inner_name_index())?;
    let outer = class_name_at(class, row.outer_class_info_index())?;
    if simple.is_empty()
        || simple.contains(['.', ';', '[', '/', '\\', '\0'])
        || inner
            .strip_prefix(outer.as_str())
            .and_then(|suffix| suffix.strip_prefix('$'))
            != Some(simple)
        || outer.rsplit_once('/').map(|(package, _)| package)
            != inner.rsplit_once('/').map(|(package, _)| package)
    {
        return None;
    }
    Some((outer, row.inner_class_access_flags().bits()))
}

/// Index the actual owner's reciprocal member rows once. The caller verifies
/// the owner's exact directory identity and compares the child's self flags.
pub(crate) fn class_exact_member_links(bytes: &[u8], owner: &str) -> Option<HashMap<String, u16>> {
    let class =
        brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::class_file::parse(bytes)
            .ok()?;
    if !binary_enclosing_metadata_valid(&class)
        || class_name_at(&class, class.this_class()).as_deref() != Some(owner)
    {
        return None;
    }
    let mut seen = HashSet::default();
    let mut links = HashMap::default();
    for row in class
        .attributes()
        .iter()
        .filter_map(|attribute| match attribute {
            Attribute::InnerClasses { classes } => Some(classes),
            _ => None,
        })
        .flatten()
    {
        let inner = class_name_at(&class, row.inner_class_info_index())?;
        if !seen.insert(inner.clone()) {
            return None;
        }
        if row.outer_class_info_index() == 0 {
            continue;
        }
        let outer = class_name_at(&class, row.outer_class_info_index())?;
        if outer == owner {
            let (validated_outer, flags) = binary_validate_member_row(&class, &inner, row)?;
            if validated_outer != owner {
                return None;
            }
            links.insert(inner, flags);
        }
    }
    Some(links)
}

pub(crate) fn class_exact_raw_enclosing(bytes: &[u8]) -> Option<BinaryRawEnclosing> {
    let class =
        brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::class_file::parse(bytes)
            .ok()?;
    if !binary_enclosing_metadata_valid(&class)
        || class
            .attributes()
            .iter()
            .any(|attribute| matches!(attribute, Attribute::EnclosingMethod { .. }))
    {
        return None;
    }
    let this = class_name_at(&class, class.this_class())?;
    let (outer, member_flags) = binary_exact_member_link(&class, &this)?;
    let mut current = outer.clone();
    let mut ancestor_claims = Vec::new();
    let mut seen = HashSet::default();
    loop {
        if seen.len() >= MAX_BINARY_ENCLOSING_DEPTH || !seen.insert(current.clone()) {
            return None;
        }
        let mut rows = class
            .attributes()
            .iter()
            .filter_map(|attribute| match attribute {
                Attribute::InnerClasses { classes } => Some(classes),
                _ => None,
            })
            .flatten()
            .filter(|entry| {
                class_name_at(&class, entry.inner_class_info_index()).as_deref()
                    == Some(current.as_str())
            });
        let Some(row) = rows.next() else { break };
        if rows.next().is_some() {
            return None;
        }
        if row.outer_class_info_index() == 0 {
            let name = if row.inner_name_index() == 0 {
                None
            } else {
                Some(utf8_at(&class, row.inner_name_index())?.to_owned())
            };
            ancestor_claims.push((
                current,
                BinaryAncestorClaim::Local {
                    name,
                    flags: row.inner_class_access_flags().bits(),
                },
            ));
            break;
        }
        let name = utf8_at(&class, row.inner_name_index())?;
        let claimed = class_name_at(&class, row.outer_class_info_index())?;
        if name.is_empty()
            || name.contains(['.', ';', '[', '/', '\\', '\0'])
            || current
                .strip_prefix(claimed.as_str())
                .and_then(|suffix| suffix.strip_prefix('$'))
                != Some(name)
        {
            return None;
        }
        ancestor_claims.push((
            current,
            BinaryAncestorClaim::Member {
                outer: claimed.clone(),
                flags: row.inner_class_access_flags().bits(),
            },
        ));
        current = claimed;
    }
    Some(BinaryRawEnclosing {
        outer,
        member_flags,
        ancestor_claims,
    })
}

/// Extract root-selection metadata without decoding members. Callers validate
/// the archive entry path independently and apply enclosing visibility.
pub(crate) fn class_declared_identity(
    entry: &str,
    bytes: &[u8],
) -> Option<(String, String, Visibility)> {
    let class =
        brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::class_file::parse(bytes)
            .ok()?;
    let enclosing_names = BinaryEnclosingNames::new(&class)?;
    let flags = class.access_flags();
    let has_permitted_subclasses = class
        .attributes()
        .iter()
        .any(|attribute| matches!(attribute, Attribute::PermittedSubclasses));
    if brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::module_class_status(entry, &class)
        != brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::ModuleClassStatus::Ordinary
        || invalid_class_finality(
            flags.contains(ClassFlags::ACC_FINAL),
            flags.contains(ClassFlags::ACC_INTERFACE),
            has_permitted_subclasses,
        )
    {
        return None;
    }
    let binary = class_name_at(&class, class.this_class())?;
    if binary.contains(['.', ';', '[', '\\', '\0']) || binary.split('/').any(str::is_empty) {
        return None;
    }
    class_exact_enclosing(bytes)?;
    let package = binary
        .rsplit_once('/')
        .map_or_else(String::new, |(package, _)| package.replace('/', "."));
    Some((
        enclosing_names.name(&binary),
        package,
        binary_class_visibility(&class, &binary),
    ))
}

#[cfg(test)]
mod tests {

    use crate::analyzer::jvm::java_artifact::*;

    #[test]
    fn enclosing_method_descriptor_requires_erased_complete_method() {
        for descriptor in [
            "()V",
            "(I[Ljava/lang/String;J)Ljava/lang/Object;",
            "(Lpkg/É;Lpkg/𐐀;)V",
            "(Lpkg/A+B;Lpkg/A(B)@C;)V",
        ] {
            assert!(enclosing_method_descriptor_valid("method", descriptor));
        }
        for descriptor in [
            "I",
            "(V)V",
            "()Vextra",
            "(TT;)V",
            "(Ljava/util/List<Ljava/lang/String;>;)V",
            "(Ljava//lang/Object;)V",
        ] {
            assert!(
                !enclosing_method_descriptor_valid("method", descriptor),
                "{descriptor}"
            );
        }
        assert!(enclosing_method_descriptor_valid("<init>", "(I)V"));
        assert!(!enclosing_method_descriptor_valid("<init>", "()I"));
        assert!(!enclosing_method_descriptor_valid("<clinit>", "()V"));
        assert!(!enclosing_method_descriptor_valid("bad/name", "()V"));
        assert!(enclosing_method_descriptor_valid(
            "method",
            &format!("({})V", "Llong;".repeat(255))
        ));
        assert!(!enclosing_method_descriptor_valid(
            "method",
            &format!("({})V", "Llong;".repeat(256))
        ));
        for rank in [254, 255, 256] {
            for component in ["I", "Ljava/lang/Object;"] {
                let array = format!("{}{component}", "[".repeat(rank));
                let expected = rank <= 255;
                assert_eq!(
                    enclosing_method_descriptor_valid("method", &format!("({array})V")),
                    expected,
                    "parameter rank {rank}, {component}"
                );
                assert_eq!(
                    enclosing_method_descriptor_valid("method", &format!("(){array}")),
                    expected,
                    "return rank {rank}, {component}"
                );
            }
        }
        assert!(enclosing_method_descriptor_valid(
            "method",
            &format!("({})V", "[J".repeat(255))
        ));
        assert!(!enclosing_method_descriptor_valid(
            "method",
            &format!("({})V", "[J".repeat(256))
        ));
        assert!(enclosing_method_descriptor_valid(
            "method",
            "(J[D[[Ljava/lang/String;I)D"
        ));
        assert!(!enclosing_method_descriptor_valid("method", "([V)V"));
        assert!(!enclosing_method_descriptor_valid("method", "(Lpkg/;)V"));
        assert!(!enclosing_method_descriptor_valid(
            "method",
            "(Lpkg/Bad.Name;)V"
        ));
    }

    use crate::analyzer::jvm::external::TestClassFile;

    use crate::analyzer::jvm::external::TestClassMethod;

    use crate::analyzer::jvm::external::write_test_class_jar;

    use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredSemanticModelPack;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::CompilerOptions;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::compile_pack;
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use zip::write::SimpleFileOptions;

    #[test]
    fn unknown_constant_pool_tag_gets_its_own_diagnostic() {
        let temp = tempfile::tempdir().unwrap();
        let jar = temp.path().join("unknown-tag.jar");
        let mut class =
            include_bytes!("fixtures/enclosing-signature/enclosing/Outer.class").to_vec();
        class[10] = 2;
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &jar,
            &[("enclosing/Outer.class", class.as_slice())],
            SimpleFileOptions::default(),
        );
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(jar, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        assert!(
            production
                .diagnostics
                .iter()
                .any(|d| d.code == "java.class.unknown_constant_tag"),
            "{:?}",
            production.diagnostics
        );
        assert!(
            !production
                .diagnostics
                .iter()
                .any(|d| d.code == "java.class.invalid")
        );
    }

    #[test]
    #[hardwon(
        "#19083: ACC_MODULE on an ordinary class entry was dropped silently, hiding an incomplete inventory"
    )]
    fn module_class_is_excluded_without_invalid_diagnostic() {
        // One module descriptor and one ordinary class prove the producer ran.
        let module: &[u8] = &[
            0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61, 0, 3, 1, 0, 11, b'm', b'o', b'd', b'u', b'l',
            b'e', b'-', b'i', b'n', b'f', b'o', 7, 0, 1, 0x80, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0,
        ];
        let class =
            brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::class_file::parse(
                module,
            )
            .unwrap();
        let limits = ArtifactProducerLimits::default();
        let mut remaining = limits.max_records;
        let mut truncated = false;
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        assert!(matches!(
            class_api_type_decoded(
                "x.jar",
                "module-info.class",
                &class,
                &mut |_| None,
                limits.max_signature_depth,
                &mut remaining,
                &mut truncated,
                &mut diagnostics
            ),
            ClassEntryResult::Excluded
        ));
        for (entry, expected) in [
            ("module-info.class", true),
            ("META-INF/versions/17/module-info.class", true),
            ("META-INF/versions/9/p/module-info.class", false),
            ("META-INF/versions/9/notmodule-info.class", false),
            ("META-INF/versions/8/module-info.class", false),
            ("META-INF/versions/09/module-info.class", false),
            ("META-INF/versions/9/Foo.class", false),
            ("p/module-info.class", true),
            ("p/notmodule-info.class", true),
        ] {
            let actual = brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::module_class_status(entry, &class);
            assert_eq!(matches!(actual, brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::ModuleClassStatus::Descriptor), expected, "{entry}");
        }
        assert!(matches!(
            brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::module_class_status(
                "META-INF/versions/17/p/Foo.class", &class
            ),
            brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::ModuleClassStatus::Invalid
        ));
        let temp = tempfile::tempdir().unwrap();
        let jar = temp.path().join("module.jar");
        let other = include_bytes!("fixtures/enclosing-signature/enclosing/Outer.class");
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &jar,
            &[
                ("module-info.class", module),
                ("META-INF/versions/17/module-info.class", module),
                ("enclosing/Outer.class", other.as_slice()),
            ],
            SimpleFileOptions::default(),
        );
        let production = JavaJarPackProducer
            .produce_exact_artifact(&request(jar, ExternalArtifactKind::JavaClassJar), &limits);
        assert!(production.pack.is_some());
        assert!(
            !production
                .diagnostics
                .iter()
                .any(|d| d.code == "java.class.multi_release_unselected"),
            "{:?}",
            production.diagnostics
        );
        assert!(
            !production
                .diagnostics
                .iter()
                .any(|d| d.code == "java.class.invalid"),
            "{:?}",
            production.diagnostics
        );

        let mut malformed = module.to_vec();
        malformed[11..13].copy_from_slice(&3u16.to_be_bytes());
        malformed.splice(13..24, b"p/C".iter().copied());
        let invalid_jar = temp.path().join("invalid-module-flag.jar");
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &invalid_jar,
            &[
                ("p/C.class", malformed.as_slice()),
                ("enclosing/Outer.class", other.as_slice()),
            ],
            SimpleFileOptions::default(),
        );
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(invalid_jar, ExternalArtifactKind::JavaClassJar),
            &limits,
        );
        assert!(
            production
                .diagnostics
                .iter()
                .any(|d| d.code == "java.class.invalid" && d.message.contains("ACC_MODULE")),
            "{:?}",
            production.diagnostics
        );
        assert!(!production.loss_report.exhaustive);
        let pack = production.pack.expect("the valid class produces a pack");
        let (types, _) = declarations(&pack);
        assert!(
            types.iter().any(|ty| ty.name == "enclosing.Outer"),
            "{types:?}"
        );
        assert!(!types.iter().any(|ty| ty.name == "p.C"));
    }

    #[test]
    fn invalid_class_diagnostics_identify_decode_and_identity_failures() {
        let root = tempfile::tempdir().unwrap();
        let jar = root.path().join("invalid-classes.jar");
        let class = include_bytes!("fixtures/enclosing-signature/enclosing/Outer.class");
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &jar,
            &[
                ("truncated.class", &class[..8]),
                ("wrong/Name.class", class.as_slice()),
            ],
            SimpleFileOptions::default(),
        );
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(jar, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        let messages = production
            .diagnostics
            .iter()
            .filter(|d| d.code == "java.class.invalid")
            .map(|d| d.message.as_str())
            .collect::<Vec<_>>();
        assert!(
            messages
                .iter()
                .any(|message| message.contains("decoder failed: Truncated")),
            "{messages:?}"
        );
        assert!(
            messages
                .iter()
                .any(|message| message.contains("path does not match")),
            "{messages:?}"
        );
    }

    #[test]
    #[hardwon("#19083: Scala attributes caused otherwise valid class files to be rejected")]
    fn scala_unknown_attributes_publish_types() {
        let temp = tempfile::tempdir().unwrap();
        let jar = temp.path().join("scala.jar");
        let any_val = include_bytes!("fixtures/scala19083/scala/AnyVal.class");
        let app = include_bytes!("fixtures/scala19083/scala/App.class");
        let can_throw = include_bytes!("fixtures/scala19083/scala/CanThrow.class");
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &jar,
            &[
                ("scala/AnyVal.class", any_val.as_slice()),
                ("scala/App.class", app.as_slice()),
                ("scala/CanThrow.class", can_throw.as_slice()),
            ],
            SimpleFileOptions::default(),
        );
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(jar, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        assert!(
            !production
                .diagnostics
                .iter()
                .any(|d| d.code == "java.class.invalid"),
            "{:?}",
            production.diagnostics
        );
        let pack = production
            .pack
            .expect("Scala classes should produce a pack");
        let AuthoredPayload::DeclarationFacts { types, .. } = &pack.shards[0].payload else {
            panic!("expected declaration facts")
        };
        for name in ["scala.AnyVal", "scala.App", "scala.CanThrow"] {
            assert!(
                types.iter().any(|ty| ty.name == name),
                "missing {name}: {types:?}"
            );
        }
    }

    #[test]
    fn verified_class_archive_visitor_matches_java_pack_production() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::{
            ClassArchiveEvent, ClassArchiveFailure, ClassArchiveLimits, visit_class_archive,
        };
        let temp = tempfile::tempdir().unwrap();
        let jar = temp.path().join("fixture.jar");
        let class = include_bytes!("fixtures/enclosing-signature/enclosing/Outer.class");
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &jar,
            &[("enclosing/Outer.class", class.as_slice())],
            SimpleFileOptions::default(),
        );
        let request = request(jar.clone(), ExternalArtifactKind::JavaClassJar);
        let limits = ArtifactProducerLimits::default();
        let artifact = read_exact_artifact_while(&jar, &limits, || false).unwrap();
        let expected =
            JavaJarPackProducer.produce_loaded_artifact(&request, &limits, None, &artifact);
        let bounds = ClassArchiveLimits {
            max_entries: MAX_ARCHIVE_ENTRIES,
            max_directory_bytes: MAX_CENTRAL_DIRECTORY_BYTES,
            max_entry_bytes: MAX_CLASS_ENTRY_BYTES,
            max_decoded_bytes: MAX_TOTAL_ARCHIVE_BYTES,
        };
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut truncated = false;
        let mut declarations = Vec::new();
        let mut evidence = Vec::new();
        let mut saw_listing = false;
        let summary = visit_class_archive(artifact.bytes(), bounds, None, |listing, event| {
            let raw = match event {
                ClassArchiveEvent::Listing => {
                    assert_eq!(
                        listing.entries.as_slice(),
                        &[Some("enclosing/Outer.class".to_owned())]
                    );
                    saw_listing = true;
                    return true;
                }
                ClassArchiveEvent::Class(raw) => raw,
                _ => return true,
            };
            assert!(!listing.incomplete);
            assert!(listing.entries.is_empty());
            assert!(class_entry_matches_binary(&raw.name, &raw.bytes, false));
            let ClassEntryResult::Declaration(mut declaration) = class_api_type_decoded(
                "fixture.jar",
                &raw.name,
                &raw.class,
                &mut |_| None,
                limits.max_signature_depth,
                &mut remaining,
                &mut truncated,
                &mut diagnostics,
            ) else {
                panic!("fixture class must decode");
            };
            let enclosing = class_exact_enclosing_decoded(&raw.class);
            assert_eq!(enclosing, class_exact_enclosing(&raw.bytes));
            assert_eq!(
                class_is_local_or_anonymous_decoded(&raw.class),
                class_is_local_or_anonymous(&raw.bytes)
            );
            let decoded_evidence = binary_hierarchy_evidence_decoded(&raw.class).unwrap();
            let byte_evidence = binary_hierarchy_evidence(&raw.bytes).unwrap();
            assert_eq!(decoded_evidence.binary_name, byte_evidence.binary_name);
            assert_eq!(decoded_evidence.targets, byte_evidence.targets);
            assert_eq!(decoded_evidence.returns, byte_evidence.returns);
            declaration.enclosing = enclosing.unwrap();
            evidence.push(decoded_evidence);
            declarations.push(declaration);
            true
        })
        .unwrap();
        assert!(saw_listing);
        assert!(summary.listing.entries.is_empty());
        assert_eq!(summary.issue_count, 0);
        assert_eq!(declarations.len(), 1);
        apply_enclosing_visibility(&mut declarations);
        let mut losses = ProductionLossReport::default();
        let mut budget = SourceLossBudget::new(limits.max_records);
        let actual = finish_production(
            &request,
            &limits,
            artifact.sha256(),
            super::super::jvm_pack_producer_version(),
            declarations,
            Some(evidence),
            diagnostics,
            &mut losses,
            &mut budget,
        );
        assert_eq!(actual.pack, expected.pack);
        assert_eq!(actual.loss_report, expected.loss_report);
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let empty = zip::ZipWriter::new(Cursor::new(Vec::new()))
            .finish()
            .unwrap();
        let mut open_empty = ZipArchive::new(empty).unwrap();
        assert!(matches!(
            brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::visit_open_class_archive(
                &mut open_empty,
                bounds,
                Some(&cancellation),
                |_, _, _| panic!("cancelled visitor ran")
            ),
            Err(ClassArchiveFailure::Cancelled)
        ));
        assert!(matches!(
            visit_class_archive(
                artifact.bytes(),
                bounds,
                Some(&cancellation),
                |_, _| panic!("cancelled visitor ran")
            ),
            Err(ClassArchiveFailure::Cancelled)
        ));
    }

    #[test]
    fn loaded_unsupported_artifact_kinds_do_not_select_java_entries() {
        let temp = tempfile::tempdir().unwrap();
        let jar = temp.path().join("unsupported.jar");
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &jar,
            &[
                ("pkg/Invalid.java", b"\xff".as_slice()),
                (
                    "pkg/Valid.java",
                    b"package pkg; public class Valid {}".as_slice(),
                ),
            ],
            SimpleFileOptions::default(),
        );
        let limits = ArtifactProducerLimits::default();
        let artifact = read_exact_artifact_while(&jar, &limits, || false).unwrap();
        for kind in [
            ExternalArtifactKind::KotlinSourceJar,
            ExternalArtifactKind::JdkSourceZip,
        ] {
            let production = JavaJarPackProducer.produce_loaded_artifact(
                &request(jar.clone(), kind),
                &limits,
                None,
                &artifact,
            );
            let codes: Vec<_> = production
                .diagnostics
                .iter()
                .map(|diagnostic| diagnostic.code.as_str())
                .collect();
            assert!(production.pack.is_none(), "{kind:?}");
            assert!(
                codes.contains(&"java.archive.no_external_declarations"),
                "{kind:?}: {codes:?}"
            );
            assert!(
                !codes.contains(&"java.source.encoding"),
                "{kind:?}: {codes:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "4e716f572c5c: cancellation during the final class entry returned a successful archive summary"
    )]
    fn class_visitor_reports_cancellation_during_last_callback() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::{
            ClassArchiveEvent, ClassArchiveFailure, ClassArchiveLimits, visit_class_archive,
        };
        let temp = tempfile::tempdir().unwrap();
        let jar = temp.path().join("cancel.jar");
        let class = include_bytes!("fixtures/enclosing-signature/enclosing/Outer.class");
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &jar,
            &[("enclosing/Outer.class", class.as_slice())],
            SimpleFileOptions::default(),
        );
        let bytes = fs::read(jar).unwrap();
        let limits = ClassArchiveLimits {
            max_entries: MAX_ARCHIVE_ENTRIES,
            max_directory_bytes: MAX_CENTRAL_DIRECTORY_BYTES,
            max_entry_bytes: MAX_CLASS_ENTRY_BYTES,
            max_decoded_bytes: MAX_TOTAL_ARCHIVE_BYTES,
        };
        let cancellation = CancellationToken::new();
        let mut visited_class = false;
        let result = visit_class_archive(&bytes, limits, Some(&cancellation), |_, event| {
            if matches!(event, ClassArchiveEvent::Class(_)) {
                visited_class = true;
                cancellation.cancel();
            }
            true
        });
        assert!(visited_class);
        assert!(matches!(result, Err(ClassArchiveFailure::Cancelled)));
    }

    #[test]
    fn class_visitor_and_producer_skip_versioned_module_and_report_wrong_path() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::{
            ClassArchiveEvent, ClassArchiveIssue, ClassArchiveLimits, visit_class_archive,
        };
        let temp = tempfile::tempdir().unwrap();
        let jar = temp.path().join("issues.jar");
        let class = include_bytes!("fixtures/enclosing-signature/enclosing/Outer.class");
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &jar,
            &[
                ("META-INF/versions/17/module-info.class", class.as_slice()),
                ("wrong/Name.class", class.as_slice()),
            ],
            SimpleFileOptions::default(),
        );
        let limits = ArtifactProducerLimits::default();
        let artifact = read_exact_artifact_while(&jar, &limits, || false).unwrap();
        let bounds = ClassArchiveLimits {
            max_entries: MAX_ARCHIVE_ENTRIES,
            max_directory_bytes: MAX_CENTRAL_DIRECTORY_BYTES,
            max_entry_bytes: MAX_CLASS_ENTRY_BYTES,
            max_decoded_bytes: MAX_TOTAL_ARCHIVE_BYTES,
        };
        let mut emitted_classes = 0;
        let mut issues = Vec::new();
        let summary = visit_class_archive(artifact.bytes(), bounds, None, |_, event| {
            match event {
                ClassArchiveEvent::Class(_) => emitted_classes += 1,
                ClassArchiveEvent::Issue(issue) => issues.push(issue),
                _ => {}
            }
            true
        })
        .unwrap();
        assert_eq!(emitted_classes, 0);
        assert_eq!(summary.issue_count, 1);
        assert!(matches!(
            issues.as_slice(),
            [ClassArchiveIssue::InvalidClass { .. }]
        ));
        let production = JavaJarPackProducer.produce_loaded_artifact(
            &request(jar, ExternalArtifactKind::JavaClassJar),
            &limits,
            None,
            &artifact,
        );
        let codes: Vec<_> = production
            .diagnostics
            .iter()
            .map(|d| d.code.as_str())
            .collect();
        assert!(
            !codes.contains(&"java.class.multi_release_unselected"),
            "{codes:?}"
        );
        assert!(codes.contains(&"java.class.invalid"), "{codes:?}");
        assert!(!production.loss_report.exhaustive);
    }

    #[test]
    #[hardwon("#10572: JVM class finality was conflated with restricted sealed inheritance")]
    fn class_finality_tracks_class_flags_and_attributes_across_surface_and_pack() {
        use crate::analyzer::jvm::external::{TestClassAccess, test_class_file_bytes_with_access};
        use brokk_bifrost_semantic_model::analyzer::semantic_model::{
            CompilerOptions, DecodeLimits, compile_pack, decode_shard_for_manifest,
        };
        let temp = tempfile::tempdir().unwrap();
        let jar = temp.path().join("finality.jar");
        let mut archive = zip::ZipWriter::new(fs::File::create(&jar).unwrap());
        let limits = ArtifactProducerLimits::default();
        let mut expected = Vec::new();
        for (name, flags, attribute, kind, sealed, finality) in [
            ("Open", 0x0021, None, TypeKind::Class, false, false),
            ("Final", 0x0031, None, TypeKind::Class, false, true),
            (
                "Sealed",
                0x0021,
                Some("PermittedSubclasses"),
                TypeKind::Class,
                true,
                false,
            ),
            (
                "Record",
                0x0031,
                Some("Record"),
                TypeKind::Record,
                false,
                true,
            ),
            ("Enum", 0x4031, None, TypeKind::Enum, false, true),
            (
                "EnumBodies",
                0x4021,
                Some("PermittedSubclasses"),
                TypeKind::Enum,
                true,
                false,
            ),
        ] {
            let internal = format!("fixture/{name}");
            let class = TestClassFile {
                internal_name: &internal,
                super_internal_name: "java/lang/Object",
                methods: &[],
                private_nested: false,
            };
            let mut bytes = test_class_file_bytes_with_access(
                &class,
                TestClassAccess {
                    class: flags,
                    methods: &[],
                    interfaces: &[],
                },
            );
            if let Some(attribute) = attribute {
                // Extend the fixture's constant pool and class attribute table,
                // as an independent class writer would. No javac is needed.
                let pool_count = u16::from_be_bytes([bytes[8], bytes[9]]);
                let mut constants = vec![1];
                constants.extend_from_slice(&(attribute.len() as u16).to_be_bytes());
                constants.extend_from_slice(attribute.as_bytes());
                if sealed {
                    constants.push(1);
                    constants.extend_from_slice(&13u16.to_be_bytes());
                    constants.extend_from_slice(b"fixture/Child");
                    constants.push(7);
                    constants.extend_from_slice(&(pool_count + 1).to_be_bytes());
                }
                let offset = bytes.len() - 14;
                bytes.splice(offset..offset, constants);
                bytes[8..10]
                    .copy_from_slice(&(pool_count + if sealed { 3 } else { 1 }).to_be_bytes());
                let end = bytes.len();
                bytes[end - 2..].copy_from_slice(&1u16.to_be_bytes());
                bytes.extend_from_slice(&pool_count.to_be_bytes());
                bytes.extend_from_slice(&(if sealed { 4u32 } else { 2u32 }).to_be_bytes());
                bytes.extend_from_slice(&(if sealed { 1u16 } else { 0u16 }).to_be_bytes());
                if sealed {
                    bytes.extend_from_slice(&(pool_count + 2).to_be_bytes());
                }
            }
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = limits.max_records;
            let mut exhausted = false;
            let entry = format!("{internal}.class");
            let JavaClassSurfaceOutcome::Declared(surface) = class_surface(
                "finality.jar",
                &entry,
                &bytes,
                &mut |_| None,
                limits.max_signature_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
            ) else {
                panic!("class must parse: {name}")
            };
            assert_eq!(
                (surface.is_final, surface.is_sealed, surface.type_kind),
                (Some(finality), sealed, kind),
                "{name}"
            );
            let (types, _) = class_surface_facts(surface, limits.max_records, &mut diagnostics);
            assert!(class_declared_identity("fixture/Valid.class", &bytes).is_some());
            if sealed {
                // A contradictory producer claim cannot certify finality.
                // This fixture's class attribute adds ten bytes to its header.
                let mut invalid = bytes.clone();
                let flags_offset = invalid.len() - 24;
                invalid[flags_offset..flags_offset + 2]
                    .copy_from_slice(&(flags | 0x0010).to_be_bytes());
                assert!(class_declared_identity("fixture/Invalid.class", &invalid).is_none());
                assert!(matches!(
                    class_surface(
                        "invalid.jar",
                        &entry,
                        &invalid,
                        &mut |_| None,
                        limits.max_signature_depth,
                        &mut remaining,
                        &mut exhausted,
                        &mut diagnostics,
                    ),
                    JavaClassSurfaceOutcome::Invalid
                ));
            }
            assert_eq!(
                (types[0].is_final, types[0].is_sealed),
                (Some(finality), sealed),
                "{name}"
            );
            archive
                .start_file(&entry, SimpleFileOptions::default())
                .unwrap();
            use std::io::Write;
            archive.write_all(&bytes).unwrap();
            expected.push((format!("fixture.{name}"), finality, sealed));
        }
        archive.finish().unwrap();
        let production = JavaJarPackProducer
            .produce_exact_artifact(&request(jar, ExternalArtifactKind::JavaClassJar), &limits);
        assert!(
            production.diagnostics.is_empty(),
            "{:?}",
            production.diagnostics
        );
        let pack = production.pack.unwrap();
        assert_eq!(pack.schema_version, 48);
        assert_eq!(
            pack.producer.version,
            super::super::jvm_pack_producer_version()
        );
        let compiled = compile_pack(&pack, &CompilerOptions::default()).unwrap();
        let decoded = decode_shard_for_manifest(
            &compiled.manifest,
            &compiled.shards[0].descriptor,
            &compiled.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .unwrap();
        let (types, _, _) = decoded.payload().declaration_facts().unwrap();
        for (name, finality, sealed) in expected {
            let fact = types.iter().find(|fact| fact.name == name).unwrap();
            assert_eq!(
                (fact.is_final, fact.is_sealed),
                (Some(finality), sealed),
                "{name}"
            );
        }
    }

    #[test]
    fn metadata_root_rejects_module_and_final_interface_headers() {
        use crate::analyzer::jvm::external::{TestClassAccess, test_class_file_bytes_with_access};
        let class = TestClassFile {
            internal_name: "fixture/Invalid",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        };
        for flags in [0x8010, 0x0211] {
            let bytes = test_class_file_bytes_with_access(
                &class,
                TestClassAccess {
                    class: flags,
                    methods: &[],
                    interfaces: &[],
                },
            );
            assert!(class_declared_identity("fixture/Valid.class", &bytes).is_none());
        }
    }

    #[test]
    #[hardwon("#10572: Java source records and explicit final classes lacked independent finality")]
    fn source_class_finality_withholds_recovered_and_enum_claims() {
        let source = "package fixture; public final class Final {} public class Open {} public record Rec(int x) {} public enum Enum { ONLY } public enum Bodies { ONE { void run() {} }; } public sealed class Sealed permits Final {} public final class Broken {";
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let names = source_declared_type_names(source).into_iter().collect();
        let types = source_api_types(
            "fixture/Types.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
        );
        for (name, finality, sealed) in [
            ("Final", Some(true), false),
            ("Open", Some(false), false),
            ("Rec", Some(true), false),
            ("Enum", Some(true), false),
            ("Bodies", Some(false), true),
            ("Sealed", Some(false), true),
            ("Broken", None, false),
        ] {
            let fact = types
                .iter()
                .find(|fact| fact.name == format!("fixture.{name}"))
                .unwrap();
            assert_eq!(
                (fact.is_final, fact.is_sealed),
                (finality, sealed),
                "{name}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#9901: anonymous classes ignored their EnclosingMethod, so method and class type variables marked the JDK incomplete"
    )]
    fn local_class_signatures_resolve_through_enclosing_method() {
        let entries: &[(&str, &[u8])] = &[
            (
                "enclosing/Pipeline.class",
                include_bytes!("fixtures/enclosing-signature/enclosing/Pipeline.class"),
            ),
            (
                "enclosing/Pipeline$1.class",
                include_bytes!("fixtures/enclosing-signature/enclosing/Pipeline$1.class"),
            ),
            (
                "enclosing/Pipeline$2.class",
                include_bytes!("fixtures/enclosing-signature/enclosing/Pipeline$2.class"),
            ),
            (
                "enclosing/Pipeline$2$1.class",
                include_bytes!("fixtures/enclosing-signature/enclosing/Pipeline$2$1.class"),
            ),
            (
                "enclosing/Pipeline$3.class",
                include_bytes!("fixtures/enclosing-signature/enclosing/Pipeline$3.class"),
            ),
        ];
        let temp = tempfile::tempdir().unwrap();
        let jar = temp.path().join("pipeline.jar");
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &jar,
            entries,
            SimpleFileOptions::default(),
        );
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(jar.clone(), ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        assert_eq!(
            production.completeness,
            Completeness::Complete,
            "{:?}",
            production.diagnostics
        );
        // The anonymous classes are omitted from the projection; read each
        // one at the class-file boundary to check the scope it resolved.
        let limits = ArtifactProducerLimits::default();
        let mut archive = ZipArchive::new(fs::File::open(&jar).unwrap()).unwrap();
        let mut scopes = EnclosingScopeResolver::default();
        let mut scope_of = |entry: &str| {
            let mut remaining = limits.max_records;
            let mut truncated = false;
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let bytes = entries.iter().find(|(name, _)| *name == entry).unwrap().1;
            let ClassEntryResult::Declaration(declaration) = class_api_type(
                "pipeline.jar",
                entry,
                bytes,
                &mut |scope| scopes.parameters(scope, &mut archive, "", limits.max_signature_depth),
                limits.max_signature_depth,
                &mut remaining,
                &mut truncated,
                &mut diagnostics,
            ) else {
                panic!("{entry} must decode");
            };
            let inventory = declaration.jvm_inventory.unwrap();
            assert!(inventory.callables_complete, "{entry}");
            declaration.enclosing_type_parameters
        };
        // In the constructor: the class's T.
        assert_eq!(scope_of("enclosing/Pipeline$1.class"), ["T"]);
        // In the generic instance method map: its R, then the class's T.
        assert_eq!(scope_of("enclosing/Pipeline$2.class"), ["R", "T"]);
        // Nested in Pipeline$2.wrap, which declares nothing: the chain
        // continues through Pipeline$2's own EnclosingMethod.
        assert_eq!(scope_of("enclosing/Pipeline$2$1.class"), ["R", "T"]);
        // In the static generic method each: its S, and not the class's T.
        assert_eq!(scope_of("enclosing/Pipeline$3.class"), ["S"]);
    }

    #[test]
    #[hardwon(
        "d746d47df946: jar-path outer-class reread failures were not recorded, so callable families stayed complete"
    )]
    fn an_unreadable_outer_class_certifies_no_inner_callable_family() {
        let inner: &[u8] =
            include_bytes!("fixtures/enclosing-signature/enclosing/Outer$Inner.class");
        // The constructor `Inner(Outer)` names no type variable, so only the
        // unknown enclosing scope can withhold its family's certificate.
        for outer in [None, Some(b"not a class file".as_slice())] {
            let mut entries = vec![("enclosing/Outer$Inner.class", inner)];
            entries.extend(outer.map(|bytes| ("enclosing/Outer.class", bytes)));
            let temp = tempfile::tempdir().unwrap();
            let jar = temp.path().join("enclosing.jar");
            brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
                &jar,
                &entries,
                SimpleFileOptions::default(),
            );
            let production = JavaJarPackProducer.produce_exact_artifact(
                &request(jar.clone(), ExternalArtifactKind::JavaClassJar),
                &ArtifactProducerLimits::default(),
            );
            assert_eq!(production.completeness, Completeness::Partial, "{outer:?}");
            assert!(
                production
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.code
                        == super::super::producer_codes::JAVA_ARCHIVE_ENTRY_READ.code
                        && diagnostic.message.contains("enclosing/Outer")),
                "{:?}",
                production.diagnostics
            );
            let limits = ArtifactProducerLimits::default();
            let mut archive = ZipArchive::new(fs::File::open(&jar).unwrap()).unwrap();
            let mut scopes = EnclosingScopeResolver::default();
            let mut remaining = limits.max_records;
            let mut truncated = false;
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let ClassEntryResult::Declaration(declaration) = class_api_type(
                "enclosing.jar",
                "enclosing/Outer$Inner.class",
                inner,
                &mut |scope| scopes.parameters(scope, &mut archive, "", limits.max_signature_depth),
                limits.max_signature_depth,
                &mut remaining,
                &mut truncated,
                &mut diagnostics,
            ) else {
                panic!("the inner class must decode");
            };
            assert!(
                declaration
                    .members
                    .iter()
                    .any(|member| member.member_kind == MemberKind::Constructor),
                "{:#?}",
                declaration.members
            );
            assert!(
                declaration
                    .members
                    .iter()
                    .all(|member| !member.callable_family_complete),
                "{outer:?}: {:#?}",
                declaration.members
            );
            assert!(!declaration.jvm_inventory.unwrap().callables_complete);
        }
    }

    #[test]
    #[hardwon("#8415: the class-file reader silently erased valid enclosing-scope Signatures")]
    fn enclosing_signature_scope_class_file_boundary() {
        let entries: &[(&str, &[u8])] = &[
            (
                "enclosing/Outer.class",
                include_bytes!("fixtures/enclosing-signature/enclosing/Outer.class"),
            ),
            (
                "enclosing/Outer$Inner.class",
                include_bytes!("fixtures/enclosing-signature/enclosing/Outer$Inner.class"),
            ),
            (
                "enclosing/Outer$1Local.class",
                include_bytes!("fixtures/enclosing-signature/enclosing/Outer$1Local.class"),
            ),
            (
                "enclosing/Shadow.class",
                include_bytes!("fixtures/enclosing-signature/enclosing/Shadow.class"),
            ),
            (
                "enclosing/Shadow$Inner.class",
                include_bytes!("fixtures/enclosing-signature/enclosing/Shadow$Inner.class"),
            ),
        ];
        let temp = tempfile::tempdir().unwrap();
        let jar = temp.path().join("enclosing.jar");
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &jar,
            entries,
            SimpleFileOptions::default(),
        );
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(jar.clone(), ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        let pack = production.pack.as_ref().expect("generated production");
        compile_pack(pack, &CompilerOptions::default())
            .unwrap_or_else(|errors| panic!("{errors:#?}"));
        assert_eq!(pack.schema_version, 51);
        let mut legacy = pack.clone();
        for shard in &mut legacy.shards {
            if let AuthoredPayload::DeclarationFacts { types, .. } = &mut shard.payload {
                for fact in types {
                    fact.is_final = None;
                    if let Some(inventory) = &mut fact.jvm_inventory {
                        inventory.enclosing_type_parameters =
                            std::mem::take(&mut fact.enclosing_type_parameters);
                    }
                }
            }
        }
        for version in [21, 22, 50] {
            legacy.schema_version = version;
            compile_pack(&legacy, &CompilerOptions::default())
                .unwrap_or_else(|errors| panic!("legacy schema {version}: {errors:#?}"));
        }
        legacy.schema_version = 20;
        let errors = compile_pack(&legacy, &CompilerOptions::default())
            .expect_err("legacy scope requires schema 21");
        assert!(
            errors
                .iter()
                .any(|d| d.code == "jvm_inventory.schema_version"),
            "{errors:#?}"
        );

        let mut mixed = pack.clone();
        let AuthoredPayload::DeclarationFacts { types, .. } = &mut mixed.shards[0].payload else {
            panic!("Java producer must emit declarations");
        };
        let inner = types
            .iter_mut()
            .find(|owner| owner.name == "enclosing.Outer.Inner")
            .unwrap();
        inner
            .jvm_inventory
            .as_mut()
            .unwrap()
            .enclosing_type_parameters = vec!["T".to_owned()];
        let errors = compile_pack(&mixed, &CompilerOptions::default()).expect_err("mixed carriers");
        assert!(
            errors
                .iter()
                .any(|d| d.code == "type.legacy_enclosing_scope"),
            "{errors:#?}"
        );

        let mut tampered = pack.clone();
        let AuthoredPayload::DeclarationFacts { types, .. } = &mut tampered.shards[0].payload
        else {
            panic!("Java producer must emit declarations");
        };
        types
            .iter_mut()
            .find(|owner| owner.name == "enclosing.Outer.Inner")
            .unwrap()
            .enclosing_type_parameters = vec!["Q".to_owned()];
        let errors = compile_pack(&tampered, &CompilerOptions::default())
            .expect_err("unknown enclosing binder");
        assert!(
            errors
                .iter()
                .any(|d| d.code == "type.invalid_enclosing_parameter"),
            "{errors:#?}"
        );
        let (types, members) = declarations(pack);
        let inner = types
            .iter()
            .find(|owner| owner.name == "enclosing.Outer.Inner")
            .unwrap();
        assert_eq!(inner.enclosing_type_parameters, ["T"]);
        let member = |name: &str| {
            members
                .iter()
                .chain(
                    inner
                        .jvm_inventory
                        .as_ref()
                        .unwrap()
                        .additional_members
                        .iter(),
                )
                .find(|member| member.owner == inner.id && member.name == name)
                .unwrap()
        };
        let t = TypeRef::TypeParameter {
            name: "T".to_owned(),
        };
        assert_eq!(
            member("get").signature.as_ref().unwrap().returns,
            Some(t.clone())
        );
        assert_eq!(
            member("value").signature.as_ref().unwrap().returns,
            Some(t.clone())
        );
        assert_eq!(
            member("put").signature.as_ref().unwrap().parameters[0].r#type,
            TypeRef::Named {
                name: "java.util.List".to_owned(),
                arguments: vec![t.clone()],
                nullable: false
            }
        );
        let shadow = types
            .iter()
            .find(|owner| owner.name == "enclosing.Shadow.Inner")
            .unwrap();
        assert_eq!(shadow.type_parameters, ["T"]);
        let get = members
            .iter()
            .find(|member| member.owner == shadow.id && member.name == "get")
            .unwrap();
        assert_eq!(get.signature.as_ref().unwrap().returns, Some(t));
        // Local's `T` is Outer's, reached through its EnclosingMethod (#9901).
        assert!(
            !production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "java.class.unresolved_type_parameter"),
            "{:?}",
            production.diagnostics
        );
        // Local classes are omitted from the public projection. Inspect the
        // same class-file boundary directly: without its enclosing scope the
        // local class's inventory is incomplete.
        let limits = ArtifactProducerLimits::default();
        let mut remaining = limits.max_records;
        let mut truncated = false;
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let ClassEntryResult::Declaration(local) = class_api_type(
            "enclosing.jar",
            entries[2].0,
            entries[2].1,
            &mut |_| Some(Vec::new()),
            limits.max_signature_depth,
            &mut remaining,
            &mut truncated,
            &mut diagnostics,
        ) else {
            panic!("local class must decode before projection");
        };
        assert!(!local.jvm_inventory.as_ref().unwrap().callables_complete);
        // Patch a Signature constant, keeping the class-file constant length.
        // No declaring scope in this archive contains Z.
        let mut malformed = entries[1].1.to_vec();
        let mut patched = 0;
        for offset in 0..malformed.len().saturating_sub(2) {
            if &malformed[offset..offset + 3] == b"TT;" {
                malformed[offset + 1] = b'Z';
                patched += 1;
            }
        }
        assert!(patched > 0);
        let malformed_entries = [
            (entries[0].0, entries[0].1),
            (entries[1].0, malformed.as_slice()),
        ];
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &jar,
            &malformed_entries,
            SimpleFileOptions::default(),
        );
        let malformed = JavaJarPackProducer.produce_exact_artifact(
            &request(jar, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        assert!(
            malformed
                .diagnostics
                .iter()
                .any(
                    |diagnostic| diagnostic.code == "java.class.unresolved_type_parameter"
                        && diagnostic.message.contains('Z')
                        && diagnostic.message.contains("get")
                ),
            "{:?}",
            malformed.diagnostics
        );
        let pack = malformed.pack.as_ref().unwrap();
        compile_pack(pack, &CompilerOptions::default())
            .unwrap_or_else(|errors| panic!("{errors:#?}"));
        let (types, _) = declarations(pack);
        let inner = types
            .iter()
            .find(|owner| owner.name == "enclosing.Outer.Inner")
            .unwrap();
        let inventory = inner.jvm_inventory.as_ref().unwrap();
        assert!(!inventory.callables_complete);
        assert!(!inventory.values_complete);
    }

    const SURFACE_SOURCE: &str = "package fixture.api;\n\
        import java.util.List;\n\
        public class Surface<T> extends Base implements Contract {\n\
          public T value;\n\
          public static int mutableStatic;\n\
          public static final int CONST_VALUE = 7;\n\
          public Surface() {}\n\
          protected List<T> copy(T input) { return null; }\n\
          public <U> U convert(U value) { return value; }\n\
          public void arrays(int value) {}\n\
          public void arrays(int[] value) {}\n\
          public void arrays(int[][] value) {}\n\
          public void spread() {}\n\
          public void spread(String... values) {}\n\
          public static class Nested {}\n\
          private static class Hidden { public static class Leaks {} }\n\
        }\n";
    const BASE_SOURCE: &str = "package fixture.api; public class Base {}\n";
    const CONTRACT_SOURCE: &str = "package fixture.api; public interface Contract {}\n";
    const PAIR_SOURCE: &str =
        "package fixture.api; public record Pair(String name, int count) {}\n";
    const FLAVOR_SOURCE: &str = "package fixture.api; public enum Flavor { VANILLA }\n";
    const DOLLAR_SOURCE: &str = "package fixture.api; public class Dollar$Type { public Dollar$Type self() { return this; } }\n";

    #[test]
    fn curated_jdk_member_identity_requires_exact_owner_receiver_and_string_overload() {
        let string = TypeRef::named("java.lang.String".to_owned());
        let string_array = TypeRef::Array {
            element: Box::new(string.clone()),
        };

        assert_eq!(
            curated_jdk_member_ids(
                "java.lang.System",
                MemberKind::Method,
                true,
                "getenv",
                std::slice::from_ref(&string),
            ),
            Some("member.system.getenv-string")
        );
        assert_eq!(
            curated_jdk_formal_name(
                "java.lang.Runtime",
                MemberKind::Method,
                false,
                "exec",
                std::slice::from_ref(&string),
            ),
            Some("command")
        );
        assert_eq!(
            curated_jdk_member_ids(
                "java.lang.Runtime",
                MemberKind::Method,
                false,
                "exec",
                &[string_array],
            ),
            None
        );
        assert_eq!(
            curated_jdk_member_ids(
                "fixture.Runtime",
                MemberKind::Method,
                false,
                "exec",
                &[string],
            ),
            None
        );
    }

    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon(
        "c58371a3c6b7: Pins the exact JDBC declaration shape that prevents a mismatched external overload acquiring a query sink identity"
    )]
    fn jdbc_execute_query_alias_requires_exact_structured_identity() {
        let string = TypeRef::named("java.lang.String".to_owned());
        assert_eq!(
            curated_jdk_member_ids(
                "java.sql.Statement",
                MemberKind::Method,
                false,
                "executeQuery",
                std::slice::from_ref(&string)
            ),
            Some("member.statement.executequery")
        );
        assert_eq!(
            curated_jdk_formal_name(
                "java.sql.Statement",
                MemberKind::Method,
                false,
                "executeQuery",
                std::slice::from_ref(&string)
            ),
            Some("sql")
        );
        for (owner, kind, is_static, parameters) in [
            (
                "fixture.Statement",
                MemberKind::Method,
                false,
                vec![string.clone()],
            ),
            (
                "java.sql.PreparedStatement",
                MemberKind::Method,
                false,
                vec![],
            ),
            (
                "java.sql.Statement",
                MemberKind::Method,
                true,
                vec![string.clone()],
            ),
            (
                "java.sql.Statement",
                MemberKind::Constructor,
                false,
                vec![string.clone()],
            ),
            (
                "java.sql.Statement",
                MemberKind::Method,
                false,
                vec![TypeRef::Array {
                    element: Box::new(string.clone()),
                }],
            ),
            (
                "java.sql.Statement",
                MemberKind::Method,
                false,
                vec![string.clone(), TypeRef::named("int".to_owned())],
            ),
        ] {
            assert_eq!(
                curated_jdk_member_ids(owner, kind, is_static, "executeQuery", &parameters),
                None,
                "{owner} {kind:?} static={is_static} parameters={parameters:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#3699: Runs pinned real JDK source and class archives through both producers and pack compilation, then compares the selected overload"
    )]
    #[ignore = "requires BIFROST_JDK_SOURCE_ZIP pointing to Temurin 21.0.8 src.zip"]
    fn pinned_jdk_execute_query_family_has_one_structured_declaration() {
        use sha2::{Digest, Sha256};
        let path = std::env::var_os("BIFROST_JDK_SOURCE_ZIP").expect("set BIFROST_JDK_SOURCE_ZIP");
        let path = PathBuf::from(path);
        let bytes = fs::read(&path).unwrap();
        assert_eq!(
            brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                &Sha256::digest(&bytes).into()
            ),
            "5440baccc6c54b18671ab9cb9bf6ffdd7698d3a85ee74faa0b47b111312f200c"
        );
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let entry = "java.sql/java/sql/Statement.java";
        let mut source = String::new();
        archive
            .by_name(entry)
            .unwrap()
            .read_to_string(&mut source)
            .unwrap();
        assert_eq!(
            brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                &Sha256::digest(source.as_bytes()).into()
            ),
            "a39ef7455400ad8ef34cb6343c4a8ec2ae8332992cd825c5ed6580e85c07fc0d"
        );
        let tree = parse_tree(&source).unwrap();
        assert!(!tree.root_node().has_error());
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let known = [
            "java.lang.String",
            "java.sql.Statement",
            "java.sql.ResultSet",
            "java.sql.Wrapper",
            "java.sql.SQLWarning",
            "java.sql.Connection",
            "java.lang.AutoCloseable",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let mut remaining = limits.max_records;
        let mut truncated = false;
        let declarations = source_api_types(
            entry,
            &source,
            &known,
            limits.max_signature_depth,
            &mut remaining,
            &mut truncated,
            &mut diagnostics,
        );
        assert!(!truncated);
        let (source_diagnostics, suppressed) = diagnostics.finish();
        assert_eq!(suppressed.total(), 0);
        // The selected declaration index supplies the implicit java.lang
        // import, including AutoCloseable, without a type-name whitelist.
        assert!(source_diagnostics.is_empty(), "{source_diagnostics:#?}");
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let jmod = path
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("jmods/java.sql.jmod");
        let binary_bytes = fs::read(jmod).unwrap();
        assert_eq!(
            brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                &Sha256::digest(&binary_bytes).into()
            ),
            "bb044edbda73bba35f2cd5c5c482652322f9c07cf353a2ae0ecc5ba79a791ec8"
        );
        let mut binary = ZipArchive::new(Cursor::new(binary_bytes)).unwrap();
        let mut class = Vec::new();
        binary
            .by_name("classes/java/sql/Statement.class")
            .unwrap()
            .read_to_end(&mut class)
            .unwrap();
        let ClassEntryResult::Declaration(binary_owner) = class_api_type(
            "java.sql.jmod",
            "classes/java/sql/Statement.class",
            &class,
            &mut |_| Some(Vec::new()),
            limits.max_signature_depth,
            &mut remaining,
            &mut truncated,
            &mut diagnostics,
        ) else {
            panic!("exact JDK class must declare Statement");
        };
        assert!(!truncated);
        assert!(diagnostics.is_empty(), "{:?}", diagnostics.finish());
        assert_eq!(binary_owner.name, "java.sql.Statement");
        let binary_family = binary_owner
            .members
            .iter()
            .filter(|member| member.name == "executeQuery")
            .collect::<Vec<_>>();
        assert_eq!(binary_family.len(), 1, "{binary_family:#?}");
        assert!(binary_family[0].callable_family_complete);
        eprintln!("Pinned binary executeQuery family: {binary_family:#?}");
        let owner = declarations
            .iter()
            .find(|owner| owner.name == "java.sql.Statement")
            .unwrap();
        assert_eq!(owner.type_kind, TypeKind::Interface);
        let family = owner
            .members
            .iter()
            .filter(|member| member.name == "executeQuery")
            .collect::<Vec<_>>();
        assert_eq!(family.len(), 1, "{family:#?}");
        let member = family[0];
        assert_eq!(member.member_kind, MemberKind::Method);
        assert!(!member.is_static);
        assert!(member.is_abstract && member.is_virtual);
        let signature = member.signature.as_ref().unwrap();
        assert_eq!(signature.parameters.len(), 1);
        assert_eq!(signature.parameters[0].name.as_deref(), Some("sql"));
        assert_eq!(
            signature.parameters[0].r#type,
            TypeRef::named("java.lang.String".to_owned())
        );
        assert!(!signature.parameters[0].variadic);
        assert_eq!(
            signature.returns,
            Some(TypeRef::named("java.sql.ResultSet".to_owned()))
        );
        let binary_signature = binary_family[0].signature.as_ref().unwrap();
        assert_eq!(binary_family[0].member_kind, member.member_kind);
        assert_eq!(binary_family[0].is_static, member.is_static);
        assert_eq!(
            binary_signature.parameters.len(),
            signature.parameters.len()
        );
        assert_eq!(
            binary_signature.parameters[0].r#type,
            signature.parameters[0].r#type
        );
        assert_eq!(binary_signature.returns, signature.returns);
        eprintln!("Pinned Statement.executeQuery structured family: {member:#?}");
        let (types, members) = java_api_facts(declarations, limits.max_records, &mut diagnostics);
        let owner = types
            .iter()
            .find(|owner| owner.name == "java.sql.Statement")
            .unwrap();
        let generated = members
            .iter()
            .filter(|member| member.owner == owner.id && member.name == "executeQuery")
            .collect::<Vec<_>>();
        assert_eq!(generated.len(), 1);
        let generated = generated[0];
        assert_eq!(generated.aliases, ["member.statement.executequery"]);
        assert!(generated.callable_family_complete);
        assert_eq!(
            generated.signature.as_ref().unwrap().parameters[0]
                .name
                .as_deref(),
            Some("sql")
        );
        eprintln!("Pinned generated executeQuery identity: {generated:#?}");
    }

    #[test]
    #[hardwon("#7781: dropped synthetic and bridge members kept indexed JDK owners incomplete")]
    #[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
    fn real_jdk_java_source_inventory_excludes_only_synthetic_members() {
        let home =
            PathBuf::from(std::env::var_os("BIFROST_JDK_HOME").expect("set BIFROST_JDK_HOME"));
        let mut archive =
            ZipArchive::new(fs::File::open(home.join("jmods/java.base.jmod")).unwrap()).unwrap();
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        for name in ["java/io/File", "java/nio/file/Path", "java/time/DayOfWeek"] {
            let entry = format!("classes/{name}.class");
            let mut bytes = Vec::new();
            archive
                .by_name(&entry)
                .unwrap()
                .read_to_end(&mut bytes)
                .unwrap();
            let class = brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::class_file::parse(&bytes).unwrap();
            if name != "java/time/DayOfWeek" {
                assert!(
                    class
                        .methods()
                        .iter()
                        .any(|method| method.access_flags().contains(MethodFlags::ACC_BRIDGE))
                );
            }
            if name == "java/io/File" {
                assert!(
                    class
                        .fields()
                        .iter()
                        .any(|field| field.access_flags().contains(FieldFlags::ACC_SYNTHETIC))
                );
            }
            let mut remaining = limits.max_records;
            let mut truncated = false;
            let ClassEntryResult::Declaration(owner) = class_api_type(
                "java.base.jmod",
                &entry,
                &bytes,
                &mut |_| Some(Vec::new()),
                limits.max_signature_depth,
                &mut remaining,
                &mut truncated,
                &mut diagnostics,
            ) else {
                panic!("JDK class must declare {name}");
            };
            assert!(!truncated);
            let inventory = owner.jvm_inventory.as_ref().unwrap();
            assert!(inventory.callables_complete, "{name}: {inventory:?}");
            assert!(inventory.values_complete, "{name}: {inventory:?}");
            if name == "java/time/DayOfWeek" {
                for method in ["values", "valueOf"] {
                    assert!(
                        owner.members.iter().any(|member| member.name == method),
                        "{method} stays counted"
                    );
                }
            }
        }
        assert!(diagnostics.is_empty(), "{:?}", diagnostics.finish());
    }

    struct JavaFixture {
        _temp: tempfile::TempDir,
        source_jar: PathBuf,
        class_jar: PathBuf,
        classes: PathBuf,
    }

    impl JavaFixture {
        fn new_if_supported() -> Option<Self> {
            if let Err(reason) = probe_java_fixture_toolchain() {
                eprintln!(
                    "skipping Java artifact producer test: JDK 16+ with `javac` and `jar` is required ({reason})"
                );
                return None;
            }
            Some(Self::new())
        }

        /// Build the real fixture assertively. The separate capability probe
        /// is the only path that may skip: a fixture regression on a supported
        /// toolchain must remain a test failure.
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let source_root = temp.path().join("src");
            let package_root = source_root.join("fixture/api");
            let classes = temp.path().join("classes");
            fs::create_dir_all(&package_root).unwrap();
            fs::create_dir(&classes).unwrap();
            fs::write(package_root.join("Surface.java"), SURFACE_SOURCE).unwrap();
            fs::write(package_root.join("Base.java"), BASE_SOURCE).unwrap();
            fs::write(package_root.join("Contract.java"), CONTRACT_SOURCE).unwrap();
            fs::write(package_root.join("Pair.java"), PAIR_SOURCE).unwrap();
            fs::write(package_root.join("Flavor.java"), FLAVOR_SOURCE).unwrap();
            fs::write(package_root.join("Dollar$Type.java"), DOLLAR_SOURCE).unwrap();
            let source_jar = temp.path().join("fixture-sources.jar");
            write_source_jar(&source_jar);
            brokk_bifrost_analysis::test_support::run_command_success(
                Command::new("javac")
                    .arg("-parameters")
                    .arg("-d")
                    .arg(&classes)
                    .arg(package_root.join("Surface.java"))
                    .arg(package_root.join("Base.java"))
                    .arg(package_root.join("Contract.java"))
                    .arg(package_root.join("Pair.java"))
                    .arg(package_root.join("Flavor.java"))
                    .arg(package_root.join("Dollar$Type.java")),
            );
            let class_jar = temp.path().join("fixture.jar");
            brokk_bifrost_analysis::test_support::run_command_success(
                Command::new("jar")
                    .current_dir(&classes)
                    .arg("cf")
                    .arg(&class_jar)
                    .arg("."),
            );
            Self {
                _temp: temp,
                source_jar,
                class_jar,
                classes,
            }
        }
    }

    macro_rules! java_fixture {
        () => {
            match JavaFixture::new_if_supported() {
                Some(fixture) => fixture,
                None => return,
            }
        };
    }

    #[test]
    #[hardwon(
        "#21444: one body-only parse error in a Java source archive collapsed the whole JDK pack"
    )]
    fn body_recovery_visits_many_errors_once() {
        let statements = "switch (v) { case A _, B _ -> 2; default -> 0; }".repeat(300);
        let source = format!("class Api {{ void f(Object v) {{ {statements} }} }}");
        let tree = parse_tree(&source).unwrap();
        let mut visits = 0;
        assert!(source_body_recovery_inner(
            tree.root_node(),
            None,
            &mut visits
        ));
        assert!(visits <= tree.root_node().descendant_count());
    }

    #[test]
    #[hardwon(
        "#21444: one body-only parse error in a Java source archive collapsed the whole JDK pack"
    )]
    fn body_recovery_many_sibling_methods_is_linear() {
        let methods = "void f() {}".repeat(2000);
        let source = format!(
            "class Api {{ {methods} void broken(Object v) {{ switch (v) {{ case A _, B _ -> 2; default -> 0; }} }} }}"
        );
        let tree = parse_tree(&source).unwrap();
        let mut visits = 0;
        assert!(source_body_recovery_inner(
            tree.root_node(),
            None,
            &mut visits
        ));
        assert!(visits <= tree.root_node().descendant_count());
    }

    #[test]
    #[hardwon(
        "#21444: one body-only parse error in a Java source archive collapsed the whole JDK pack"
    )]
    fn source_jar_recovery_rebuilds_previous_inventory() {
        use crate::analyzer::jvm::external::{
            JvmExternalDeclarationIndex, JvmExternalDeclarations, QueryGapRecorder,
        };
        use brokk_bifrost_analysis::analyzer::{Language, TestProject};
        use brokk_bifrost_core::analyzer::config::JvmExternalArtifact;
        use brokk_bifrost_store::analyzer::store::{
            AnalyzerStore,
            jvm_external_publication::{
                jvm_external_projection_identity_before_last_token, jvm_external_provider_id,
                jvm_external_provider_id_for_identity,
            },
        };
        use std::sync::Arc;

        let root = tempfile::tempdir().unwrap();
        let jar = root.path().join("fixture-sources.jar");
        let source = "package fixture; public class Api { public String trim() { return null; } public void f(Object x) { switch (x) { case A _, B _ -> 2; default -> 0; } } }";
        let mut zip = zip::ZipWriter::new(fs::File::create(&jar).unwrap());
        zip.start_file("fixture/Api.java", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(source.as_bytes()).unwrap();
        zip.finish().unwrap();
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(jar.clone(), ExternalArtifactKind::JavaSourceJar),
            &ArtifactProducerLimits::default(),
        );
        assert_eq!(production.completeness, Completeness::Complete);
        assert!(
            production.diagnostics.is_empty(),
            "{:?}",
            production.diagnostics
        );
        let digest = production.artifact_sha256.unwrap();
        let old_identity = jvm_external_projection_identity_before_last_token();
        let old_provider = jvm_external_provider_id_for_identity(&digest, &old_identity);
        let new_provider = jvm_external_provider_id(&digest);
        assert_ne!(old_provider, new_provider);
        let warm_store = AnalyzerStore::open_ephemeral().unwrap();
        let old = old_provider.clone();
        let hash = digest.clone();
        warm_store.conn.execute_fixture(move |conn| -> brokk_bifrost_store::analyzer::store::Result<()> {
            conn.execute("INSERT INTO jvm_external_provider_publications(provider_id,semantic_sha256,source_identity,projection_identity,publication_state) VALUES(?1,?2,'',?3,'uncertified')", rusqlite::params![old, hash, old_identity])?;
            conn.execute("INSERT INTO jvm_external_owners VALUES(?1,'fixture.Api',0,0,0,0,NULL)", [&old])?;
            Ok(())
        }).unwrap();
        assert!(
            warm_store
                .jvm_inventory_provider_exists(&old_provider)
                .unwrap()
        );
        assert!(
            !warm_store
                .jvm_inventory_provider_exists(&new_provider)
                .unwrap()
        );
        let project = Arc::new(TestProject::new(root.path(), Language::Java));
        let analyzer = crate::analyzer::java::JavaAnalyzer::new(project.clone());
        let mut config = brokk_bifrost_analysis::test_support::hermetic_jvm_config().jvm;
        config
            .external_dependencies
            .artifact_paths
            .push(JvmExternalArtifact {
                artifact_path: jar,
                ..Default::default()
            });
        let warm = JvmExternalDeclarationIndex::build_for_project_with_inventory(
            &config,
            project.as_ref(),
            &warm_store,
            &analyzer,
        )
        .unwrap();
        assert!(warm.get("fixture.Api").is_some());
        assert_eq!(warm.production_diagnostic_count(), 0);
        assert!(
            warm_store
                .jvm_inventory_provider_exists(&new_provider)
                .unwrap()
        );
        let cold_store = AnalyzerStore::open_ephemeral().unwrap();
        let cold = JvmExternalDeclarationIndex::build_for_project_with_inventory(
            &config,
            project.as_ref(),
            &cold_store,
            &analyzer,
        )
        .unwrap();
        assert!(cold.get("fixture.Api").is_some());
        assert_eq!(
            cold.production_diagnostic_count(),
            warm.production_diagnostic_count()
        );
        let warm_surface = JvmExternalDeclarations::new(warm.as_ref(), None);
        let recorder = QueryGapRecorder::new(&analyzer);
        assert!(warm_surface.get(&recorder, "fixture.Api").is_some());
        assert!(warm_surface.carries_no_gaps());
        let rows = |store: &AnalyzerStore| {
            let mut rows = Vec::new();
            store
                .visit_jvm_inventory_snapshot(std::slice::from_ref(&new_provider), |row| {
                    rows.push((
                        row.owner.to_owned(),
                        row.name.to_owned(),
                        row.ordinal,
                        row.is_static,
                        row.parameters_json.to_owned(),
                    ));
                    Ok(())
                })
                .unwrap();
            rows
        };
        let warm_rows = rows(&warm_store);
        assert!(warm_rows.iter().any(|row| row.1 == "trim"));
        assert_eq!(warm_rows, rows(&cold_store));
        assert_eq!(
            warm_store
                .jvm_external_provider_inventory_digest(&new_provider)
                .unwrap(),
            cold_store
                .jvm_external_provider_inventory_digest(&new_provider)
                .unwrap()
        );

        let bad_jar = root.path().join("header-sources.jar");
        let mut bad_zip = zip::ZipWriter::new(fs::File::create(&bad_jar).unwrap());
        bad_zip
            .start_file("fixture/Bad.java", SimpleFileOptions::default())
            .unwrap();
        bad_zip
            .write_all(b"package fixture; public class Bad extends { }")
            .unwrap();
        bad_zip.finish().unwrap();
        let bad = JavaJarPackProducer.produce_exact_artifact(
            &request(bad_jar.clone(), ExternalArtifactKind::JavaSourceJar),
            &ArtifactProducerLimits::default(),
        );
        assert_eq!(bad.completeness, Completeness::Partial);
        assert!(
            bad.diagnostics
                .iter()
                .any(|d| d.code == "java.source.parse")
        );
        let mut bad_config = config.clone();
        bad_config.external_dependencies.artifact_paths = vec![JvmExternalArtifact {
            artifact_path: bad_jar,
            ..Default::default()
        }];
        let bad_store = AnalyzerStore::open_ephemeral().unwrap();
        let bad_index = JvmExternalDeclarationIndex::build_for_project_with_inventory(
            &bad_config,
            project.as_ref(),
            &bad_store,
            &analyzer,
        )
        .unwrap();
        assert!(bad_index.production_diagnostic_count() > 0);
        let bad_surface = JvmExternalDeclarations::new(bad_index.as_ref(), None);
        assert!(bad_surface.get(&recorder, "fixture.Bad").is_some());
        assert!(!bad_surface.carries_no_gaps());
    }

    fn request(path: PathBuf, artifact_kind: ExternalArtifactKind) -> ArtifactProductionRequest {
        brokk_bifrost_analysis::test_support::artifact_production_request(
            path,
            artifact_kind,
            "fixture.java-api",
            "maven",
            "fixture:java-api",
            "generated fixture",
        )
    }

    /// #2454's chained-receiver ladder types `response.getWriter()` by reading
    /// the declared return type of `getWriter` out of the surface that declares
    /// it, and for a dependency jar that surface is this bounded `class_surface`
    /// path -- the one `JvmExternalDeclarationIndex` uses. The full
    /// pack-production path already decodes the same return type, so a surface
    /// member that dropped it made one jar answer the question on one path and
    /// not on the other.
    ///
    /// That is not hypothetical: a merge repair set this field to `None`, and
    /// the OWASP corpus census lost every chained identity it had gained --
    /// `java.io.PrintWriter.println` fell from 1061 cases to 0 and
    /// `org.owasp.esapi.Encoder.encodeForHTML` from 577 to 0 -- with no test
    /// failing, because #2454's own fixtures declare their types through an
    /// activated pack rather than through a jar.
    #[test]
    #[hardwon(
        "#21444: one body-only parse error in a Java source archive collapsed the whole JDK pack; final-entry cancellation must not certify it"
    )]
    fn cancellation_during_final_recovered_source_entry_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        let source = "package java.lang; public class ZLast { public void f(Object v) { switch (v) { case A _, B _ -> 2; default -> 0; } } }";
        for mode in [1, 2] {
            let path = root.path().join(format!("fixture-{mode}.zip"));
            let mut zip = zip::ZipWriter::new(fs::File::create(&path).unwrap());
            if mode == 2 {
                zip.start_file("java.base/module-info.java", SimpleFileOptions::default())
                    .unwrap();
                zip.write_all(b"module java.base { exports java.lang; }")
                    .unwrap();
                zip.start_file(
                    "java.base/java/lang/Object.java",
                    SimpleFileOptions::default(),
                )
                .unwrap();
                zip.write_all(b"package java.lang; public class Object {}")
                    .unwrap();
            }
            let entry = if mode == 2 {
                "java.base/java/lang/ZLast.java"
            } else {
                "java/lang/ZLast.java"
            };
            zip.start_file(entry, SimpleFileOptions::default()).unwrap();
            zip.write_all(source.as_bytes()).unwrap();
            zip.finish().unwrap();
            let token = CancellationToken::new();
            CANCEL_FINAL_SOURCE_ENTRY.with(|state| state.set(mode));
            let limits = ArtifactProducerLimits::default();
            let production = if mode == 1 {
                JavaJarPackProducer.produce(
                    &request(path, ExternalArtifactKind::JavaSourceJar),
                    &limits,
                    Some(&token),
                )
            } else {
                let request = crate::analyzer::jvm::jdk_artifact_request(
                    path,
                    ExternalArtifactKind::JdkSourceZip,
                    "21.0.2",
                    Vec::new(),
                );
                let artifact = brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact(&request.path, &limits).unwrap();
                super::super::jdk_artifact::JdkSourceArchivePackProducer::new(
                    super::super::jdk_artifact::JdkSourceArchiveLayout::ModulePrefixed,
                )
                .produce_loaded_artifact(
                    &request,
                    &limits,
                    Some(&token),
                    &artifact,
                )
            };
            CANCEL_FINAL_SOURCE_ENTRY.with(|state| {
                assert_eq!(state.replace(0), 3, "final source extraction must run");
            });
            assert_ne!(production.completeness, Completeness::Complete);
            assert!(
                production
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "artifact.cancelled"),
                "{:?}",
                production.diagnostics
            );
        }
    }

    #[test]
    #[hardwon(
        "#2454: Checks class-file return types survive the bounded surface used by external receiver resolution"
    )]
    fn the_bounded_class_surface_carries_each_member_declared_return_type() {
        let fixture = java_fixture!();
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining_records = limits.max_records;
        let mut record_limit_hit = false;
        let entry = "fixture/api/Dollar$Type.class";
        let bytes = fs::read(fixture.classes.join("fixture/api/Dollar$Type.class")).unwrap();
        let JavaClassSurfaceOutcome::Declared(surface) = class_surface(
            "fixture.jar",
            entry,
            &bytes,
            &mut |_| Some(Vec::new()),
            limits.max_signature_depth,
            &mut remaining_records,
            &mut record_limit_hit,
            &mut diagnostics,
        ) else {
            panic!("the fixture class must declare a surface");
        };
        let self_member = surface
            .members
            .iter()
            .find(|member| member.name == "self")
            .expect("the surface must carry the declared method");
        assert_eq!(
            self_member.returns,
            Some(TypeRef::named("fixture.api.Dollar$Type".to_owned())),
            "a surface member must carry the return type its class file writes: {:?}",
            self_member.returns
        );
    }

    /// #2538: a `static final` field's class-file access flags
    /// (`ACC_STATIC`/`ACC_FINAL`) must survive `class_surface`'s narrowing
    /// step so a later caller (`JvmExternalMember::is_compile_time_constant`)
    /// can prove a read of it carries no attacker-influenced value flow. A
    /// plain instance field and a mutable (non-`final`) static field must
    /// both report the shapes that keep them *ineligible* for that proof, so
    /// the discharge this member carries fails closed rather than
    /// over-claiming.
    #[test]
    #[hardwon(
        "#1900: Checks compiled access flags distinguish static-final constants from mutable and instance fields before policy analysis"
    )]
    fn the_bounded_class_surface_carries_static_and_final_access_flags() {
        let fixture = java_fixture!();
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining_records = limits.max_records;
        let mut record_limit_hit = false;
        let entry = "fixture/api/Surface.class";
        let bytes = fs::read(fixture.classes.join("fixture/api/Surface.class")).unwrap();
        let JavaClassSurfaceOutcome::Declared(surface) = class_surface(
            "fixture.jar",
            entry,
            &bytes,
            &mut |_| Some(Vec::new()),
            limits.max_signature_depth,
            &mut remaining_records,
            &mut record_limit_hit,
            &mut diagnostics,
        ) else {
            panic!("the fixture class must declare a surface");
        };
        let member = |name: &str| {
            surface
                .members
                .iter()
                .find(|member| member.name == name)
                .unwrap_or_else(|| panic!("the surface must carry the declared member {name}"))
        };

        let constant = member("CONST_VALUE");
        assert!(
            constant.is_static,
            "a `public static final` field must carry is_static: true"
        );
        assert_eq!(
            constant.member_kind,
            MemberKind::Constant,
            "a field with both ACC_STATIC and ACC_FINAL must classify as MemberKind::Constant, \
             got {:?}",
            constant.member_kind
        );

        let mutable_static = member("mutableStatic");
        assert!(
            mutable_static.is_static,
            "a `public static` (non-final) field must still carry is_static: true"
        );
        assert_ne!(
            mutable_static.member_kind,
            MemberKind::Constant,
            "a `static` field without ACC_FINAL must not classify as MemberKind::Constant"
        );

        let instance = member("value");
        assert!(
            !instance.is_static,
            "a plain instance field must not carry is_static: true"
        );
        assert_ne!(
            instance.member_kind,
            MemberKind::Constant,
            "a non-static instance field must not classify as MemberKind::Constant"
        );
    }

    #[test]
    fn source_and_class_jars_share_declaration_ids_and_keep_distinct_origins() {
        let fixture = java_fixture!();
        let source = JavaJarPackProducer.produce_exact_artifact(
            &request(
                fixture.source_jar.clone(),
                ExternalArtifactKind::JavaSourceJar,
            ),
            &ArtifactProducerLimits::default(),
        );
        let class = JavaJarPackProducer.produce_exact_artifact(
            &request(
                fixture.class_jar.clone(),
                ExternalArtifactKind::JavaClassJar,
            ),
            &ArtifactProducerLimits::default(),
        );
        // Without a self InnerClasses entry, `$` alone cannot prove whether
        // this is a top-level class or a nested class missing metadata.
        let class_without_dollar = fixture._temp.path().join("fixture-unambiguous.jar");
        let mut input = zip::ZipArchive::new(fs::File::open(&fixture.class_jar).unwrap()).unwrap();
        let mut output = zip::ZipWriter::new(fs::File::create(&class_without_dollar).unwrap());
        for index in 0..input.len() {
            let mut entry = input.by_index(index).unwrap();
            let name = entry.name().unwrap().into_owned();
            if entry.is_dir() || name == "fixture/api/Dollar$Type.class" {
                continue;
            }
            output
                .start_file(name, SimpleFileOptions::default())
                .unwrap();
            std::io::copy(&mut entry, &mut output).unwrap();
        }
        output.finish().unwrap();
        let unambiguous = JavaJarPackProducer.produce_exact_artifact(
            &request(class_without_dollar, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        assert_eq!(
            source.completeness,
            Completeness::Complete,
            "{:?}",
            source.diagnostics
        );
        assert!(source.diagnostics.is_empty(), "{:?}", source.diagnostics);
        assert_eq!(
            unambiguous.completeness,
            Completeness::Complete,
            "diagnostics: {:?}, losses: {:?}",
            unambiguous.diagnostics,
            unambiguous.loss_report
        );
        assert!(unambiguous.loss_report.losses.is_empty());
        assert!(unambiguous.loss_report.exhaustive);
        assert_eq!(class.completeness, Completeness::Partial);
        assert!(!class.loss_report.exhaustive);
        assert_eq!(class.loss_report.losses, [ProductionLoss::Unscoped]);
        assert!(class.diagnostics.is_empty(), "{:?}", class.diagnostics);
        let source_pack = source.pack.as_ref().unwrap();
        let class_pack = class.pack.as_ref().unwrap();
        compile_pack(source_pack, &CompilerOptions::default()).unwrap();
        compile_pack(class_pack, &CompilerOptions::default()).unwrap();
        let (source_types, source_members) = declarations(source_pack);
        let (class_types, class_members) = declarations(class_pack);

        let source_surface = source_types
            .iter()
            .find(|fact| fact.name == "fixture.api.Surface")
            .unwrap();
        let class_surface = class_types
            .iter()
            .find(|fact| fact.name == "fixture.api.Surface")
            .unwrap();
        assert_eq!(source_surface.id, class_surface.id);
        assert_eq!(source_surface.type_parameters, ["T"]);
        assert_eq!(class_surface.type_parameters, ["T"]);
        assert!(matches!(source_surface.locator, Locator::Source { .. }));
        assert!(matches!(class_surface.locator, Locator::Artifact { .. }));
        assert!(!source_types.iter().any(|fact| fact.name.contains("Hidden")));
        assert!(!class_types.iter().any(|fact| fact.name.contains("Hidden")));
        assert!(
            source_members
                .iter()
                .all(|member| !member.callable_family_complete),
            "a source archive cannot certify that its callable families are exhaustive"
        );

        let class_member = |name: &str| {
            class_members
                .iter()
                .find(|fact| fact.owner == class_surface.id && fact.name == name)
                .unwrap_or_else(|| panic!("missing class member {name}"))
        };
        assert!(class_member("copy").callable_family_complete);
        assert!(!class_member("value").callable_family_complete);
        assert!(
            class_members
                .iter()
                .filter(|member| member.owner == class_surface.id && member.name == "spread")
                .any(|member| {
                    member
                        .signature
                        .as_ref()
                        .is_some_and(|signature| signature.parameters.iter().any(|p| p.variadic))
                        && member.callable_family_complete
                }),
            "complete classfile inventories include variable-arity declarations"
        );

        for member_name in ["<init>", "value", "copy", "convert"] {
            let source_member = source_members
                .iter()
                .find(|fact| fact.owner == source_surface.id && fact.name == member_name)
                .unwrap_or_else(|| panic!("missing source member {member_name}"));
            let class_member = class_members
                .iter()
                .find(|fact| fact.owner == class_surface.id && fact.name == member_name)
                .unwrap_or_else(|| panic!("missing class member {member_name}"));
            assert_eq!(
                source_member.id, class_member.id,
                "identity mismatch for {member_name}: source={:?}, class={:?}",
                source_member.signature, class_member.signature
            );
        }
        for (type_name, member_names) in [
            (
                "fixture.api.Pair",
                &["<init>", "name", "count", "equals", "hashCode", "toString"][..],
            ),
            ("fixture.api.Flavor", &["values", "valueOf"][..]),
            ("fixture.api.Dollar$Type", &["<init>", "self"][..]),
        ] {
            let source_type = source_types
                .iter()
                .find(|fact| fact.name == type_name)
                .unwrap();
            let class_type = class_types
                .iter()
                .find(|fact| fact.name == type_name)
                .unwrap();
            assert_eq!(source_type.id, class_type.id);
            for member_name in member_names {
                let source_member = source_members
                    .iter()
                    .find(|fact| fact.owner == source_type.id && fact.name == *member_name)
                    .unwrap_or_else(|| panic!("missing source member {type_name}.{member_name}"));
                let class_member = class_members
                    .iter()
                    .find(|fact| fact.owner == class_type.id && fact.name == *member_name)
                    .unwrap_or_else(|| panic!("missing class member {type_name}.{member_name}"));
                assert_eq!(
                    source_member.id, class_member.id,
                    "identity mismatch for {type_name}.{member_name}: source={:?}, class={:?}",
                    source_member.signature, class_member.signature
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "b610cdc85704: A class-file record limit must clear completeness claims even for retained prefix members"
    )]
    fn a_truncated_class_table_clears_retained_callable_family_claims() {
        let temp = tempfile::tempdir().unwrap();
        let class_jar = temp.path().join("truncated.jar");
        write_test_class_jar(
            &class_jar,
            &[TestClassFile {
                internal_name: "fixture/api/Truncated",
                super_internal_name: "java/lang/Object",
                methods: &[
                    TestClassMethod {
                        name: "first",
                        descriptor: "()V",
                        is_static: false,
                    },
                    TestClassMethod {
                        name: "second",
                        descriptor: "()V",
                        is_static: false,
                    },
                ],
                private_nested: false,
            }],
        );
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(class_jar, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits {
                max_records: 2,
                ..ArtifactProducerLimits::default()
            },
        );
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.records")
        );
        let pack = production
            .pack
            .expect("the retained prefix remains inspectable");
        let (_, members) = declarations(&pack);
        assert_eq!(members.len(), 1, "{members:#?}");
        assert!(
            members
                .iter()
                .all(|member| !member.callable_family_complete),
            "a truncated class table cannot certify even a retained family"
        );
    }

    #[test]
    #[hardwon(
        "b610cdc85704: One undecodable class-file overload invalidates only that callable family while an unrelated readable family stays complete"
    )]
    fn an_unreadable_overload_clears_only_its_callable_family_claims() {
        let temp = tempfile::tempdir().unwrap();
        let class_jar = temp.path().join("unsupported-signature.jar");
        write_test_class_jar(
            &class_jar,
            &[TestClassFile {
                internal_name: "fixture/api/PartiallyDecoded",
                super_internal_name: "java/lang/Object",
                methods: &[
                    TestClassMethod {
                        name: "target",
                        descriptor: "()V",
                        is_static: false,
                    },
                    TestClassMethod {
                        name: "target",
                        descriptor: "(?)V",
                        is_static: false,
                    },
                    TestClassMethod {
                        name: "unrelated",
                        descriptor: "()V",
                        is_static: false,
                    },
                ],
                private_nested: false,
            }],
        );
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(class_jar, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(production.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "java.class.unsupported_method_signature"
                && diagnostic.declaration.as_deref() == Some("fixture.api.PartiallyDecoded.target")
        }));
        let pack = production
            .pack
            .expect("the readable class members remain inspectable");
        let (types, members) = declarations(&pack);
        let inventory = types[0].jvm_inventory.as_ref().unwrap();
        assert!(
            !inventory.callables_complete,
            "a decode failure keeps the owner open"
        );
        assert!(
            inventory.values_complete,
            "the empty field table is still complete"
        );
        let target = members
            .iter()
            .find(|member| member.name == "target")
            .expect("the readable overload remains retained");
        assert!(!target.callable_family_complete);
        let unrelated = members
            .iter()
            .find(|member| member.name == "unrelated")
            .expect("the unrelated family remains retained");
        assert!(unrelated.callable_family_complete);
    }

    #[test]
    fn signature_cursor_is_depth_bounded() {
        let mut cursor = SignatureCursor::new(b"[[[[I", 3);
        assert!(cursor.parse_type(0).is_none());
    }

    #[test]
    fn source_callable_inventory_is_scoped_and_clears_on_loss() {
        let source = "package fixture; public interface Good { void run(); } public interface Deep { java.util.List<java.lang.String> get(); } public class Root { public int hashCode() { return 1; } private Root(int hidden) {} public Root() {} } public class Empty {}";
        let limits = ArtifactProducerLimits::default();
        let names = source_declared_type_names(source).into_iter().collect();
        for (depth, budget, expected) in [
            (32, 100, [true, true]),
            (1, 100, [true, false]),
            (32, 1, [false, false]),
        ] {
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = budget;
            let mut exhausted = false;
            let types = source_api_types(
                "fixture/Good.java",
                source,
                &names,
                depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
            );
            for (name, complete) in ["fixture.Good", "fixture.Deep"].into_iter().zip(expected) {
                let observed = types
                    .iter()
                    .find(|ty| ty.name == name)
                    .is_some_and(|ty| ty.callable_surface_complete);
                assert_eq!(observed, complete, "{name}, depth {depth}, budget {budget}");
            }
            if budget == 100 {
                for name in ["fixture.Root", "fixture.Empty"] {
                    assert!(
                        types
                            .iter()
                            .find(|ty| ty.name == name)
                            .unwrap()
                            .callable_surface_complete
                    );
                }
            }
            if budget == 100 && depth == 32 {
                let (facts, _) = java_api_facts(types, 1, &mut diagnostics);
                assert!(
                    !facts[0].callable_surface_complete,
                    "fact retention must preserve the coverage boundary"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#3713: Real Java source parsing must distinguish final methods from methods merely non-static or virtual by default"
    )]
    fn source_final_method_attestation_does_not_infer_from_default_virtuality() {
        let source = "package fixture; public class Methods { public final void fixed() {} public void open() {} public static void utility() {} public Methods() {} }";
        let names = source_declared_type_names(source).into_iter().collect();
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let types = source_api_types(
            "fixture/Methods.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
        );
        let methods = &types[0].members;
        for method in methods {
            assert_eq!(
                method.non_overridable.is_some(),
                method.name == "fixed",
                "{method:?}"
            );
        }
    }

    #[test]
    fn jdk_hidden_implicit_object_requires_certified_class_and_clean_header() {
        let limits = ArtifactProducerLimits::default();
        let object = || SourceHierarchyType {
            is_static: false,
            type_kind: TypeKind::Class,
            module: "java.base".to_owned(),
            package: "java.lang".to_owned(),
            enclosing: Vec::new(),
            visibility: Visibility::Public,
        };
        for (source, objects, complete, expected) in [
            ("package p; class Hidden {}", vec![object()], true, true),
            ("package p; class Hidden {}", vec![], true, false),
            (
                "package p; class Hidden {}",
                vec![object(), object()],
                true,
                false,
            ),
            ("package p; class Hidden {}", vec![object()], false, false),
            (
                "package p; class Hidden extends Missing {}",
                vec![object()],
                true,
                false,
            ),
            (
                "package p; class Hidden extends {}",
                vec![object()],
                true,
                false,
            ),
            (
                "package p; interface Hidden {}",
                vec![object()],
                true,
                false,
            ),
            ("package p; enum Hidden { A }", vec![object()], true, false),
            ("package p; record Hidden() {}", vec![object()], true, false),
        ] {
            let mut index = HashMap::default();
            if !objects.is_empty() {
                index.insert("java.lang.Object".to_owned(), objects);
            }
            let inventory = SourceHierarchyInventory {
                modules_by_name: &index,
                indexed_packages: &HashSet::default(),
                graph: None,
                graph_required: false,
                names_complete: complete,
                complete,
                current_module: "java.base".to_owned(),
            };
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = limits.max_records;
            let mut exhausted = false;
            let names = source_declared_type_names(source).into_iter().collect();
            let types = source_api_types_with_hidden(
                "p/Hidden.java",
                source,
                &names,
                limits.max_signature_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
                true,
                Some(&inventory),
                None,
            );
            let Some(hidden) = types.iter().find(|ty| ty.name == "p.Hidden") else {
                assert!(!expected, "malformed header must remain open");
                continue;
            };
            let inventory = hidden.hidden_jvm_inventory.as_ref().unwrap();
            let object_id = type_declaration_id(TypeIdentity {
                ecosystem: "jvm",
                name: "java.lang.Object",
            });
            let has_object = inventory.supertypes.iter().any(|edge| matches!(&edge.target, TypeRef::Declared { id, arguments, nullable: false } if id == &object_id && arguments.is_empty()));
            assert_eq!(has_object, expected, "{source}");
            if source.contains("class Hidden") {
                assert_eq!(inventory.supertypes_complete, expected, "{source}");
            }
        }
        let mut interface_object = object();
        interface_object.type_kind = TypeKind::Interface;
        let index = [("java.lang.Object".to_owned(), vec![interface_object])]
            .into_iter()
            .collect();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &index,
            indexed_packages: &HashSet::default(),
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "java.base".to_owned(),
        };
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let source = "package p; class Hidden {}";
        let names = source_declared_type_names(source).into_iter().collect();
        let types = source_api_types_with_hidden(
            "p/Hidden.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            None,
        );
        assert!(
            !types[0]
                .hidden_jvm_inventory
                .as_ref()
                .unwrap()
                .supertypes_complete
        );
        let index = [("java.lang.Object".to_owned(), vec![object()])]
            .into_iter()
            .collect();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &index,
            indexed_packages: &HashSet::default(),
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "java.base".to_owned(),
        };
        let source = "package java.lang; public class Object {}";
        let names = source_declared_type_names(source).into_iter().collect();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let types = source_api_types_with_hidden(
            "java/lang/Object.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            None,
        );
        let root = types[0].hidden_jvm_inventory.as_ref().unwrap();
        assert!(root.supertypes_complete);
        assert!(root.supertypes.is_empty(), "Object cannot extend itself");
    }

    #[test]
    fn jdk_hierarchy_certification_requires_complete_unique_same_module_scope() {
        let source = "package p; class Hidden {} public class Child extends Hidden {}";
        let names = source_declared_type_names(source).into_iter().collect();
        for (complete, modules, certified) in [
            (true, vec!["m"], true),
            (false, vec!["m"], false),
            (true, vec!["m", "m"], false),
            (true, vec!["other"], false),
        ] {
            let inventory = SourceHierarchyInventory {
                modules_by_name: &[(
                    "p.Hidden".to_owned(),
                    modules
                        .into_iter()
                        .map(|module| SourceHierarchyType {
                            is_static: false,
                            type_kind: TypeKind::Class,
                            module: module.to_owned(),
                            package: "p".to_owned(),
                            enclosing: Vec::new(),
                            visibility: Visibility::Package,
                        })
                        .collect(),
                )]
                .into_iter()
                .collect(),
                indexed_packages: &HashSet::default(),
                graph: None,
                graph_required: false,
                names_complete: complete,
                complete,
                current_module: "m".to_owned(),
            };
            let limits = ArtifactProducerLimits::default();
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = limits.max_records;
            let mut exhausted = false;
            let types = source_api_types_with_hidden(
                "p/Child.java",
                source,
                &names,
                limits.max_signature_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
                true,
                Some(&inventory),
                None,
            );
            let child = types.iter().find(|ty| ty.name == "p.Child").unwrap();
            assert_eq!(
                matches!(&child.hierarchy[0].target, TypeRef::Declared { .. }),
                certified
            );
            assert_eq!(child.callable_surface_complete, certified);
        }
    }

    #[test]
    fn jdk_hierarchy_certifies_accessible_cross_package_imports_and_qualified_names() {
        for (header, visibility, duplicate, complete, expected) in [
            (
                "import internal.Hidden;",
                Visibility::Public,
                false,
                true,
                true,
            ),
            ("", Visibility::Public, false, true, true),
            (
                "import internal.Hidden;",
                Visibility::Package,
                false,
                true,
                false,
            ),
            ("", Visibility::Public, true, true, false),
            ("", Visibility::Public, false, false, false),
        ] {
            let extends = if header.is_empty() {
                "internal.Hidden"
            } else {
                "Hidden"
            };
            let source = format!("package api; {header} public class Child extends {extends} {{}}");
            let names = ["api.Child".to_owned(), "internal.Hidden".to_owned()]
                .into_iter()
                .collect();
            let make_entry = || SourceHierarchyType {
                is_static: false,
                type_kind: TypeKind::Class,
                module: "m".to_owned(),
                package: "internal".to_owned(),
                enclosing: Vec::new(),
                visibility,
            };
            let mut entries = vec![make_entry()];
            if duplicate {
                entries.push(make_entry());
            }
            let inventory = SourceHierarchyInventory {
                modules_by_name: &[("internal.Hidden".to_owned(), entries)]
                    .into_iter()
                    .collect(),
                indexed_packages: &HashSet::default(),
                graph: None,
                graph_required: false,
                names_complete: complete,
                complete,
                current_module: "m".to_owned(),
            };
            let limits = ArtifactProducerLimits::default();
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = limits.max_records;
            let mut exhausted = false;
            let types = source_api_types_with_hidden(
                "api/Child.java",
                &source,
                &names,
                limits.max_signature_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
                true,
                Some(&inventory),
                None,
            );
            let child = types.iter().find(|ty| ty.name == "api.Child").unwrap();
            assert_eq!(
                matches!(&child.hierarchy[0].target, TypeRef::Declared { .. }),
                expected,
                "{source}"
            );
            assert_eq!(child.callable_surface_complete, expected, "{source}");
        }
    }

    #[test]
    fn source_generic_bounds_preserve_intersections_and_type_variables() {
        let source = "package p; public class A {} public interface B<X> {} public class C<T extends A & B<T>> { public <U extends B<T> & B<U>> U f(U x) { return x; } public <V> V g(V x) { return x; } }";
        let names = source_declared_type_names(source).into_iter().collect();
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let types = source_api_types(
            "p/C.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
        );
        let (facts, members) = java_api_facts(types, limits.max_records, &mut diagnostics);
        let class = facts.iter().find(|ty| ty.name == "p.C").unwrap();
        assert_eq!(class.type_parameter_constraints.len(), 1);
        let constraint = &class.type_parameter_constraints[0];
        assert_eq!(constraint.parameter, "T");
        assert_eq!(constraint.constraint.referenced_types.len(), 2);
        assert!(
            matches!(&constraint.constraint.referenced_types[1], TypeRef::Named { name, arguments, .. } if name == "p.B" && matches!(&arguments[0], TypeRef::TypeParameter { name } if name == "T"))
        );
        let method = members.iter().find(|member| member.name == "f").unwrap();
        let bounds = method.signature.as_ref().unwrap().bounds.as_ref().unwrap();
        assert_eq!(bounds.len(), 2);
        assert!(matches!(&bounds[0].subject, TypeRef::TypeParameter { name } if name == "U"));
        let unbounded = members.iter().find(|member| member.name == "g").unwrap();
        assert!(
            unbounded
                .signature
                .as_ref()
                .unwrap()
                .bounds
                .as_ref()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn source_unresolved_generic_bound_reports_loss_and_opens_family() {
        let source = "package p; public class C { public <T extends Missing> T f(T x) { return x; } public void f() {} }";
        let names = source_declared_type_names(source).into_iter().collect();
        let entries = [(
            "p.C".to_owned(),
            vec![SourceHierarchyType {
                is_static: false,
                type_kind: TypeKind::Class,
                module: "m".to_owned(),
                package: "p".to_owned(),
                enclosing: Vec::new(),
                visibility: Visibility::Public,
            }],
        )]
        .into_iter()
        .collect();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &entries,
            indexed_packages: &HashSet::default(),
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut report = ProductionLossReport::default();
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let types = source_api_types_with_hidden(
            "p/C.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            Some(&mut report),
        );
        assert!(report.losses.iter().any(|loss| matches!(loss, ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "p.C")));
        let class = types.iter().find(|ty| ty.name == "p.C").unwrap();
        let f = class
            .members
            .iter()
            .find(|member| member.name == "f")
            .unwrap();
        assert!(!f.callable_family_complete);
        assert_eq!(
            class
                .members
                .iter()
                .filter(|member| member.name == "f")
                .count(),
            1
        );
    }

    #[test]
    fn source_method_trailing_dimensions_and_static_final_field_kind() {
        let source = "package p; public class C { public int f()[][] { return null; } public static final int K = 1; public static int V = 2; }";
        let names = source_declared_type_names(source).into_iter().collect();
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let types = source_api_types(
            "p/C.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
        );
        let class = types.iter().find(|ty| ty.name == "p.C").unwrap();
        let method = class
            .members
            .iter()
            .find(|member| member.name == "f")
            .unwrap();
        let returns = method.signature.as_ref().unwrap().returns.as_ref().unwrap();
        assert!(
            matches!(returns, TypeRef::Array { element } if matches!(element.as_ref(), TypeRef::Array { .. }))
        );
        assert_eq!(
            class
                .members
                .iter()
                .find(|member| member.name == "K")
                .unwrap()
                .member_kind,
            MemberKind::Constant
        );
        assert_eq!(
            class
                .members
                .iter()
                .find(|member| member.name == "V")
                .unwrap()
                .member_kind,
            MemberKind::Field
        );
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn source_hidden_hierarchy_sanitization_is_per_edge() {
        let source = "package p; public class C extends p.B.Inner implements external.Visible {}";
        let entry = SourceHierarchyType {
            is_static: false,
            type_kind: TypeKind::Class,
            module: "m".to_owned(),
            package: "p".to_owned(),
            enclosing: Vec::new(),
            visibility: Visibility::Public,
        };
        let map = [("p.B".to_owned(), vec![entry])].into_iter().collect();
        let names = ["p.B".to_owned()].into_iter().collect();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &map,
            indexed_packages: &HashSet::default(),
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let mut types = source_api_types_with_hidden(
            "p/C.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            None,
        );
        let owner = types.iter_mut().find(|ty| ty.name == "p.C").unwrap();
        assert_eq!(owner.hierarchy.len(), 2);
        let hidden = ["p.A.Inner".to_owned()].into_iter().collect();
        assert_eq!(
            sanitize_source_hierarchy(owner, &hidden, &HashSet::default()),
            (true, false)
        );
        assert_eq!(owner.hierarchy.len(), 1);
        assert!(
            matches!(&owner.hierarchy[0].target, TypeRef::Named { name, .. } if name == "external.Visible")
        );
        assert!(!owner.callable_surface_complete);
    }

    #[test]
    fn source_hidden_hierarchy_sanitization_removes_hidden_generic_argument() {
        let source = "package p; public class C extends external.Container<internal.Hidden> {}";
        let names = HashSet::default();
        let map = HashMap::default();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &map,
            indexed_packages: &HashSet::default(),
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let mut types = source_api_types_with_hidden(
            "p/C.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            None,
        );
        let owner = types.iter_mut().find(|ty| ty.name == "p.C").unwrap();
        assert_eq!(owner.hierarchy.len(), 1);
        let hidden = ["internal.Hidden".to_owned()].into_iter().collect();
        assert_eq!(
            sanitize_source_hierarchy(owner, &hidden, &HashSet::default()),
            (true, false)
        );
        assert!(owner.hierarchy.is_empty());
    }

    #[test]
    fn source_annotated_hidden_hierarchy_argument_is_not_exposed() {
        let source = "package p; public class C extends @Ann external.Container<p.B.Inner> {}";
        let entry = SourceHierarchyType {
            is_static: false,
            type_kind: TypeKind::Class,
            module: "m".to_owned(),
            package: "p".to_owned(),
            enclosing: Vec::new(),
            visibility: Visibility::Public,
        };
        let map = [("p.B".to_owned(), vec![entry])].into_iter().collect();
        let names = ["p.B".to_owned()].into_iter().collect();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &map,
            indexed_packages: &HashSet::default(),
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let mut types = source_api_types_with_hidden(
            "p/C.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            None,
        );
        let owner = types.iter_mut().find(|ty| ty.name == "p.C").unwrap();
        let hidden = ["p.A.Inner".to_owned()].into_iter().collect();
        if !owner.hierarchy.is_empty() {
            assert!(sanitize_source_hierarchy(owner, &hidden, &HashSet::default()).0);
            assert!(owner.hierarchy.is_empty());
        } else {
            assert!(!diagnostics.is_empty());
        }
    }

    #[test]
    fn source_hidden_hierarchy_argument_inherited_prefix_is_open() {
        let source = "package p; public class C extends external.Container<p.B.Inner> {}";
        let entry = SourceHierarchyType {
            is_static: false,
            type_kind: TypeKind::Class,
            module: "m".to_owned(),
            package: "p".to_owned(),
            enclosing: Vec::new(),
            visibility: Visibility::Public,
        };
        let map = [("p.B".to_owned(), vec![entry])].into_iter().collect();
        let names = ["p.B".to_owned()].into_iter().collect();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &map,
            indexed_packages: &HashSet::default(),
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let mut types = source_api_types_with_hidden(
            "p/C.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            None,
        );
        let owner = types.iter_mut().find(|ty| ty.name == "p.C").unwrap();
        let hidden = ["p.A.Inner".to_owned()].into_iter().collect();
        assert_eq!(
            sanitize_source_hierarchy(owner, &hidden, &HashSet::default()),
            (true, false)
        );
        assert!(owner.hierarchy.is_empty());
    }

    #[test]
    fn source_hidden_owners_lower_without_nonpublic_implicit_constructors() {
        let source = "package p; class Hidden { public void hiddenMethod() {} public static class Nested {} } record HiddenRecord(int value) {}";
        let names = source_declared_type_names(source).into_iter().collect();
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let declarations = source_api_types_with_hidden(
            "p/Hidden.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            None,
            None,
        );
        let (types, members) = java_api_facts(declarations, limits.max_records, &mut diagnostics);
        let hidden = types.iter().find(|ty| ty.name == "p.Hidden").unwrap();
        let nested = types
            .iter()
            .find(|ty| ty.name == "p.Hidden.Nested")
            .unwrap();
        let record = types.iter().find(|ty| ty.name == "p.HiddenRecord").unwrap();
        assert!(members.iter().any(|member| member.owner == hidden.id
            && member.name == "hiddenMethod"
            && member.visibility == Visibility::Public));
        assert!(!members.iter().any(
            |member| member.owner == hidden.id && member.member_kind == MemberKind::Constructor
        ));
        assert!(!members.iter().any(
            |member| member.owner == record.id && member.member_kind == MemberKind::Constructor
        ));
        assert!(members.iter().any(|member| member.owner == nested.id
            && member.member_kind == MemberKind::Constructor
            && member.visibility == Visibility::Public));
        assert!(hidden.jvm_inventory.is_none() && record.jvm_inventory.is_none());
        assert!(hidden.callable_surface_complete);
        assert!(!exhausted);
    }

    #[test]
    fn source_hierarchy_qualified_type_with_indexed_wildcard_package() {
        let source = "package java.lang; import java.nio.charset.*; import static p.Constants.VALUE; public class C implements java.io.Serializable {}";
        let entry = |kind, package: &str| SourceHierarchyType {
            is_static: false,
            type_kind: kind,
            module: "java.base".to_owned(),
            package: package.to_owned(),
            enclosing: Vec::new(),
            visibility: Visibility::Public,
        };
        for (shadow, package_type, expected) in [
            (false, false, true),
            (true, false, false),
            (false, true, false),
        ] {
            let mut map = HashMap::default();
            map.insert(
                "java.io.Serializable".to_owned(),
                vec![entry(TypeKind::Interface, "java.io")],
            );
            if shadow {
                map.insert(
                    "java.nio.charset.java".to_owned(),
                    vec![entry(TypeKind::Class, "java.nio.charset")],
                );
            }
            if package_type {
                map.insert(
                    "java.nio.charset".to_owned(),
                    vec![entry(TypeKind::Class, "java.nio")],
                );
            }
            let names = map.keys().cloned().collect();
            let packages = [
                "java.lang".to_owned(),
                "java.io".to_owned(),
                "java.nio.charset".to_owned(),
            ]
            .into_iter()
            .collect();
            let inventory = SourceHierarchyInventory {
                modules_by_name: &map,
                indexed_packages: &packages,
                graph: None,
                graph_required: false,
                names_complete: true,
                complete: true,
                current_module: "java.base".to_owned(),
            };
            let limits = ArtifactProducerLimits::default();
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = limits.max_records;
            let mut exhausted = false;
            let types = source_api_types_with_hidden(
                "java/lang/C.java",
                source,
                &names,
                limits.max_signature_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
                true,
                Some(&inventory),
                None,
            );
            let class = types.iter().find(|ty| ty.name == "java.lang.C").unwrap();
            let declared = class
                .hierarchy
                .first()
                .is_some_and(|edge| matches!(&edge.target, TypeRef::Declared { .. }));
            assert_eq!(declared, expected);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17669: wildcard super in a method bound must not turn a scoped loss into an unscoped loss"
    )]
    fn source_wildcard_method_bounds_keep_super_and_extends_structured() {
        let source = r#"package p;
            import java.util.concurrent.Flow.Subscriber;
            public class Bounds {
                public <S extends Subscriber<? super String>, T> void lower(S subscriber) {}
                public <S extends Subscriber<? extends String>, T> void upper(S subscriber) {}
                public <S extends Subscriber<? super Missing>> void unknown(S subscriber) {}
            }"#;
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("Bounds.java");
        let missing = temp.path().join("Missing.java");
        std::fs::write(&file, source).unwrap();
        std::fs::write(&missing, "package p; class Missing {} ").unwrap();
        if probe_java_fixture_toolchain().is_ok() {
            brokk_bifrost_analysis::test_support::run_command_success(
                Command::new("javac")
                    .arg("-d")
                    .arg(temp.path())
                    .arg(&file)
                    .arg(&missing),
            );
        }
        let tree = parse_tree(source).unwrap();
        assert!(!tree.root_node().has_error());
        let owner = named_children_iter(tree.root_node())
            .find(|node| node.kind() == "class_declaration")
            .unwrap();
        let methods = named_children_iter(owner.child_by_field_name("body").unwrap())
            .filter(|node| node.kind() == "method_declaration")
            .collect::<Vec<_>>();
        assert_eq!(methods.len(), 3);
        for method in methods {
            assert!(
                !source_bound_limit_or_malformed(method, 32),
                "{}",
                node_text(method, source)
            );
        }
        let names = ["p.Bounds".to_owned()].into_iter().collect();
        let entries = [(
            "p.Bounds".to_owned(),
            vec![SourceHierarchyType {
                type_kind: TypeKind::Class,
                is_static: false,
                module: "m".to_owned(),
                package: "p".to_owned(),
                enclosing: Vec::new(),
                visibility: Visibility::Public,
            }],
        )]
        .into_iter()
        .collect();
        let packages = ["p".to_owned()].into_iter().collect();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &entries,
            indexed_packages: &packages,
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let mut losses = ProductionLossReport::default();
        let types = source_api_types_with_hidden(
            "p/Bounds.java",
            source,
            &names,
            32,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            Some(&mut losses),
        );
        let class = types.iter().find(|ty| ty.name == "p.Bounds").unwrap();
        for (method, expected) in [
            ("lower", WildcardVariance::Super),
            ("upper", WildcardVariance::Extends),
        ] {
            let member = class
                .members
                .iter()
                .find(|member| member.name == method)
                .unwrap();
            let bounds = member.signature.as_ref().unwrap().bounds.as_ref().unwrap();
            assert!(matches!(&bounds[0].bound.trait_type,
                TypeRef::Named { name, arguments, .. }
                    if name == "java.util.concurrent.Flow.Subscriber"
                    && matches!(&arguments[0], TypeRef::Wildcard { variance, bound: Some(bound) }
                        if *variance == expected && matches!(bound.as_ref(), TypeRef::Named { name, .. } if name == "java.lang.String"))));
        }
        assert!(losses.losses.iter().any(|loss| matches!(loss,
            ProductionLoss::VerifiedDeclaration { reason, .. } if reason == "unsupported method type parameter bound")));
        assert!(
            !losses
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(!exhausted);
    }

    #[test]
    fn source_bound_depth_ignores_bodies_but_preserves_real_limits() {
        let source = "package p; public class C<T extends Missing> { public <U extends Missing> void f() { if (true) { if (true) {} } } }";
        let tree = parse_tree(source).unwrap();
        assert!(!tree.root_node().has_error());
        let class = named_children_iter(tree.root_node())
            .find(|node| node.kind() == "class_declaration")
            .unwrap();
        let body = class.child_by_field_name("body").unwrap();
        let method = named_children_iter(body)
            .find(|node| node.kind() == "method_declaration")
            .unwrap();
        assert!(source_depth_exceeds(class, 3));
        assert!(source_depth_exceeds(method, 3));
        assert!(!source_bound_limit_or_malformed(class, 3));
        assert!(!source_bound_limit_or_malformed(method, 3));

        let deep =
            "package p; public class C<T extends java.util.List<java.util.List<Missing>>> {}";
        let deep_tree = parse_tree(deep).unwrap();
        assert!(!deep_tree.root_node().has_error());
        let deep_class = named_children_iter(deep_tree.root_node())
            .find(|node| node.kind() == "class_declaration")
            .unwrap();
        assert!(source_bound_limit_or_malformed(deep_class, 2));
    }

    #[test]
    fn source_loss_budget_caps_events_and_bytes_with_one_open_marker() {
        let mut budget = SourceLossBudget::new(1);
        let mut report = ProductionLossReport::default();
        assert_eq!(
            budget.record(&mut report, ProductionLoss::Unscoped, 0),
            Some(0)
        );
        assert_eq!(
            budget.record(&mut report, ProductionLoss::Unscoped, 0),
            None
        );
        assert_eq!(
            budget.record(&mut report, ProductionLoss::Unscoped, 0),
            None
        );
        assert!(budget.exhausted);
        assert_eq!(
            report.losses,
            vec![ProductionLoss::Unscoped, ProductionLoss::Unscoped]
        );

        let mut budget = SourceLossBudget::new(10);
        let mut report = ProductionLossReport::default();
        assert_eq!(
            budget.record(&mut report, ProductionLoss::Unscoped, usize::MAX),
            None
        );
        assert!(budget.exhausted);
        assert_eq!(report.losses, vec![ProductionLoss::Unscoped]);

        let mut budget = SourceLossBudget::new(1);
        let mut report = ProductionLossReport::default();
        assert!(budget.reserve(&mut report, 20));
        assert!(report.losses.is_empty());
        assert!(!budget.reserve(&mut report, 20));
        assert_eq!(report.losses, vec![ProductionLoss::Unscoped]);
    }

    #[test]
    fn source_typed_losses_ignore_diagnostic_display_caps_and_stop_on_budget() {
        let source = "package p; public class C<T extends Missing> { public Missing f() { return null; } public Missing g() { return null; } }";
        let entry = SourceHierarchyType {
            is_static: false,
            type_kind: TypeKind::Class,
            module: "m".to_owned(),
            package: "p".to_owned(),
            enclosing: Vec::new(),
            visibility: Visibility::Public,
        };
        let map = [("p.C".to_owned(), vec![entry])].into_iter().collect();
        let names = ["p.C".to_owned()].into_iter().collect();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &map,
            indexed_packages: &HashSet::default(),
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        for header_only in [true, false] {
            let mut observed = Vec::new();
            for display_cap in [0, 100] {
                let limits = ArtifactProducerLimits {
                    max_diagnostics: display_cap,
                    max_diagnostic_message_bytes: display_cap,
                    ..ArtifactProducerLimits::default()
                };
                let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
                let mut report = ProductionLossReport::default();
                let mut witnesses = Vec::new();
                let mut records = limits.max_records;
                let mut records_hit = false;
                let mut headers = 10;
                let mut headers_hit = false;
                let mode = if header_only {
                    SourceEmissionMode::HierarchyOnly {
                        remaining: &mut headers,
                        limit_hit: &mut headers_hit,
                    }
                } else {
                    SourceEmissionMode::All
                };
                let mut budget = SourceLossBudget::new(10);
                source_api_types_in_mode_with_budget(
                    "p/C.java",
                    source,
                    &names,
                    32,
                    &mut records,
                    &mut records_hit,
                    &mut diagnostics,
                    true,
                    Some(&inventory),
                    Some(&mut report),
                    mode,
                    Some(&mut witnesses),
                    Some(&mut budget),
                    None,
                );
                assert!(!budget.exhausted);
                assert!(!witnesses.is_empty());
                observed.push((
                    report.losses,
                    witnesses
                        .into_iter()
                        .map(|w| (w.loss_index, w.owner_fqn, w.method_name, w.expected_key))
                        .collect::<Vec<_>>(),
                ));
            }
            assert_eq!(observed[0], observed[1]);
        }
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut report = ProductionLossReport::default();
        let mut witnesses = Vec::new();
        let mut records = limits.max_records;
        let mut records_hit = false;
        let mut budget = SourceLossBudget::new(1);
        source_api_types_in_mode_with_budget(
            "p/C.java",
            source,
            &names,
            32,
            &mut records,
            &mut records_hit,
            &mut diagnostics,
            true,
            Some(&inventory),
            Some(&mut report),
            SourceEmissionMode::All,
            Some(&mut witnesses),
            Some(&mut budget),
            None,
        );
        assert!(budget.exhausted);
        assert_eq!(report.losses.len(), 2);
        assert!(matches!(report.losses[1], ProductionLoss::Unscoped));
        assert_eq!(witnesses.len(), 1);
        assert_eq!(witnesses[0].loss_index, 0);
    }

    #[test]
    fn source_shallow_bound_losses_remain_scoped_despite_deep_bodies() {
        let source = "package p; public class C<T extends Missing> { public <U extends Missing> void f() { if (true) { if (true) {} } } }";
        let entry = SourceHierarchyType {
            is_static: false,
            type_kind: TypeKind::Class,
            module: "m".to_owned(),
            package: "p".to_owned(),
            enclosing: Vec::new(),
            visibility: Visibility::Public,
        };
        let map = [("p.C".to_owned(), vec![entry])].into_iter().collect();
        let names = ["p.C".to_owned()].into_iter().collect();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &map,
            indexed_packages: &HashSet::default(),
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut report = ProductionLossReport::default();
        let mut witnesses = Vec::new();
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        source_api_types_in_mode_with_witnesses(
            "p/C.java",
            source,
            &names,
            3,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            Some(&mut report),
            SourceEmissionMode::All,
            Some(&mut witnesses),
        );
        assert_eq!(report.losses.len(), 2);
        assert!(
            report
                .losses
                .iter()
                .all(|loss| matches!(loss, ProductionLoss::VerifiedDeclaration { .. }))
        );
        assert!(
            witnesses
                .iter()
                .any(|witness| witness.owner_fqn == "p.C" && witness.method_name.is_none())
        );
        assert!(witnesses.iter().any(
            |witness| witness.owner_fqn == "p.C" && witness.method_name.as_deref() == Some("f")
        ));

        let deep =
            "package p; public class C<T extends java.util.List<java.util.List<Missing>>> {}";
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut report = ProductionLossReport::default();
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        source_api_types_in_mode_with_witnesses(
            "p/C.java",
            deep,
            &names,
            2,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            Some(&mut report),
            SourceEmissionMode::All,
            None,
        );
        assert!(
            report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
    }

    #[test]
    fn source_family_loss_witness_is_structural_and_preserves_other_families() {
        let source = "package p; public class C { public Missing f() { return null; } public int f(int x) { return x; } public int g() { return 1; } }";
        let entry = SourceHierarchyType {
            is_static: false,
            type_kind: TypeKind::Class,
            module: "m".to_owned(),
            package: "p".to_owned(),
            enclosing: Vec::new(),
            visibility: Visibility::Public,
        };
        for (entries, max_depth, expect_family) in [
            (vec![entry.clone()], 32, true),
            (vec![entry.clone(), entry.clone()], 32, false),
            (vec![entry], 0, false),
        ] {
            let map = [("p.C".to_owned(), entries)].into_iter().collect();
            let names = ["p.C".to_owned()].into_iter().collect();
            let inventory = SourceHierarchyInventory {
                modules_by_name: &map,
                indexed_packages: &HashSet::default(),
                graph: None,
                graph_required: false,
                names_complete: true,
                complete: true,
                current_module: "m".to_owned(),
            };
            let limits = ArtifactProducerLimits::default();
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut report = ProductionLossReport::default();
            let mut witnesses = Vec::new();
            let mut remaining = limits.max_records;
            let mut exhausted = false;
            let types = source_api_types_in_mode_with_witnesses(
                "p/C.java",
                source,
                &names,
                max_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
                true,
                Some(&inventory),
                Some(&mut report),
                SourceEmissionMode::All,
                Some(&mut witnesses),
            );
            let class = types.iter().find(|ty| ty.name == "p.C").unwrap();
            if expect_family {
                assert_eq!(witnesses.len(), 1);
                let witness = &witnesses[0];
                assert_eq!(witness.source_path, "p/C.java");
                assert_eq!(witness.module, "m");
                assert_eq!(witness.owner_fqn, "p.C");
                assert_eq!(witness.method_name.as_deref(), Some("f"));
                assert_eq!(witness.expected_key, "p.C.f");
                assert!(
                    matches!(&report.losses[witness.loss_index], ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "p.C.f")
                );
                assert!(
                    !class
                        .members
                        .iter()
                        .find(|member| member.name == "f")
                        .unwrap()
                        .callable_family_complete
                );
                assert!(
                    class
                        .members
                        .iter()
                        .find(|member| member.name == "g")
                        .unwrap()
                        .callable_family_complete
                );
            } else {
                assert!(witnesses.is_empty());
                assert!(
                    report
                        .losses
                        .iter()
                        .any(|loss| matches!(loss, ProductionLoss::Unscoped))
                );
            }
        }
    }

    #[test]
    fn source_index_records_static_members() {
        let source = "package p; public class Outer { public static class S {} public class N {} public interface I {} }";
        let index = source_declaration_index(source).unwrap();
        assert!(!index.recovered);
        let scope = |name: &str| {
            index
                .type_scopes
                .iter()
                .find(|scope| scope.name == name)
                .unwrap()
        };
        assert!(scope("p.Outer.S").is_static);
        assert!(!scope("p.Outer.N").is_static);
        assert!(scope("p.Outer.I").is_static);
    }

    #[test]
    #[hardwon("#17669: a missing source graph cannot certify single-static imports")]
    fn source_single_static_type_import_without_graph_stays_open() {
        let entry =
            |kind, module: &str, package: &str, enclosing: Vec<String>, is_static, visibility| {
                SourceHierarchyType {
                    type_kind: kind,
                    module: module.to_owned(),
                    package: package.to_owned(),
                    enclosing,
                    is_static,
                    visibility,
                }
            };
        for case in [
            "positive",
            "nonstatic",
            "private_enclosing",
            "duplicate",
            "incomplete",
            "object_member",
            "no_object",
            "owner_parent",
            "owner_interface",
            "lexical",
            "type_parameter",
            "owner_type_parameter",
            "import_collision",
            "static_import_collision",
            "same_package_shadow",
            "wrong_module",
            "incomplete_names",
        ] {
            let object = entry(
                TypeKind::Class,
                "java.base",
                "java.lang",
                vec![],
                false,
                Visibility::Public,
            );
            let outer = entry(
                TypeKind::Class,
                "m",
                "p",
                vec![],
                false,
                if case == "private_enclosing" {
                    Visibility::Private
                } else {
                    Visibility::Public
                },
            );
            let member = entry(
                TypeKind::Class,
                if case == "wrong_module" { "other" } else { "m" },
                "p",
                vec!["Outer".to_owned()],
                case != "nonstatic",
                Visibility::Public,
            );
            let mut map = HashMap::default();
            if case != "no_object" {
                map.insert("java.lang.Object".to_owned(), vec![object]);
            }
            map.insert("p.Outer".to_owned(), vec![outer]);
            map.insert(
                "p.Outer.Encoding".to_owned(),
                if case == "duplicate" {
                    vec![member.clone(), member]
                } else {
                    vec![member]
                },
            );
            if case == "object_member" {
                map.insert(
                    "java.lang.Object.Encoding".to_owned(),
                    vec![entry(
                        TypeKind::Class,
                        "java.base",
                        "java.lang",
                        vec!["Object".to_owned()],
                        true,
                        Visibility::Public,
                    )],
                );
            }
            if case == "lexical" {
                map.insert(
                    "p.Provider.Encoding".to_owned(),
                    vec![entry(
                        TypeKind::Class,
                        "m",
                        "p",
                        vec!["Provider".to_owned()],
                        true,
                        Visibility::Public,
                    )],
                );
            }
            if case == "same_package_shadow" {
                map.insert(
                    "p.Encoding".to_owned(),
                    vec![entry(
                        TypeKind::Class,
                        "m",
                        "p",
                        vec![],
                        false,
                        Visibility::Public,
                    )],
                );
            }
            let names = map.keys().cloned().collect();
            let inventory = SourceHierarchyInventory {
                modules_by_name: &map,
                indexed_packages: &HashSet::default(),
                graph: None,
                graph_required: false,
                names_complete: case != "incomplete" && case != "incomplete_names",
                complete: case != "incomplete",
                current_module: "m".to_owned(),
            };
            let parent = if case == "owner_parent" {
                " extends Other"
            } else if case == "owner_interface" {
                " implements Other"
            } else {
                ""
            };
            let conflict = if case == "import_collision" {
                "import other.Encoding;"
            } else if case == "static_import_collision" {
                "import static other.Outer.Encoding;"
            } else {
                ""
            };
            let generic = if case == "type_parameter" {
                "<Encoding> "
            } else {
                ""
            };
            let owner_generic = if case == "owner_type_parameter" {
                "<Encoding>"
            } else {
                ""
            };
            let source = format!(
                "package p; import static p.Outer.Encoding; {conflict} public class Provider{owner_generic}{parent} {{ public {generic}void convert(Encoding value) {{}} }}"
            );
            let limits = ArtifactProducerLimits::default();
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = limits.max_records;
            let mut exhausted = false;
            let types = source_api_types_with_hidden(
                "p/Provider.java",
                &source,
                &names,
                limits.max_signature_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
                true,
                Some(&inventory),
                None,
            );
            let owner = types.iter().find(|ty| ty.name == "p.Provider").unwrap();
            let resolved = owner.members.iter().find(|member| member.name == "convert")
                .and_then(|member| member.signature.as_ref())
                .and_then(|signature| signature.parameters.first())
                .is_some_and(|parameter| matches!(&parameter.r#type, TypeRef::Named { name, .. } if name == "p.Outer.Encoding"));
            assert!(
                !resolved,
                "a missing graph cannot certify the import: {case}"
            );
        }
    }

    #[test]
    fn source_hierarchy_static_type_import_without_graph_stays_open() {
        let source = "package p; import static p.Flow.Publisher; public class C implements Publisher<Object> {}";
        let entry = |kind| SourceHierarchyType {
            is_static: true,
            type_kind: kind,
            module: "m".to_owned(),
            package: "p".to_owned(),
            enclosing: vec!["Flow".to_owned()],
            visibility: Visibility::Public,
        };
        for (complete, entries) in [
            (true, vec![entry(TypeKind::Interface)]),
            (false, vec![entry(TypeKind::Interface)]),
            (
                true,
                vec![entry(TypeKind::Interface), entry(TypeKind::Interface)],
            ),
            (
                true,
                vec![SourceHierarchyType {
                    is_static: false,
                    ..entry(TypeKind::Class)
                }],
            ),
            (
                true,
                vec![SourceHierarchyType {
                    visibility: Visibility::Private,
                    ..entry(TypeKind::Interface)
                }],
            ),
        ] {
            let outer = SourceHierarchyType {
                type_kind: TypeKind::Class,
                is_static: false,
                module: "m".to_owned(),
                package: "p".to_owned(),
                enclosing: Vec::new(),
                visibility: Visibility::Public,
            };
            let map = [
                ("p.Flow.Publisher".to_owned(), entries),
                ("p.Flow".to_owned(), vec![outer]),
            ]
            .into_iter()
            .collect();
            let names = ["p.Flow.Publisher".to_owned()].into_iter().collect();
            let inventory = SourceHierarchyInventory {
                modules_by_name: &map,
                indexed_packages: &HashSet::default(),
                graph: None,
                graph_required: false,
                names_complete: complete,
                complete,
                current_module: "m".to_owned(),
            };
            let limits = ArtifactProducerLimits::default();
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = limits.max_records;
            let mut exhausted = false;
            let types = source_api_types_with_hidden(
                "p/C.java",
                source,
                &names,
                limits.max_signature_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
                true,
                Some(&inventory),
                None,
            );
            let class = types.iter().find(|ty| ty.name == "p.C").unwrap();
            let is_declared = class
                .hierarchy
                .first()
                .is_some_and(|edge| matches!(&edge.target, TypeRef::Declared { .. }));
            assert!(!is_declared, "a missing graph cannot certify the import");
        }
    }

    #[test]
    fn source_hierarchy_type_on_demand_does_not_certify_implicit_java_lang() {
        let source = "package p; import q.Outer.*; public class C implements Cloneable {}";
        let entry = |kind, module: &str, package: &str| SourceHierarchyType {
            is_static: false,
            type_kind: kind,
            module: module.to_owned(),
            package: package.to_owned(),
            enclosing: Vec::new(),
            visibility: Visibility::Public,
        };
        let map = [
            (
                "java.lang.Cloneable".to_owned(),
                vec![entry(TypeKind::Interface, "java.base", "java.lang")],
            ),
            ("q.Outer".to_owned(), vec![entry(TypeKind::Class, "m", "q")]),
        ]
        .into_iter()
        .collect();
        let names = ["java.lang.Cloneable".to_owned(), "q.Outer".to_owned()]
            .into_iter()
            .collect();
        let packages = ["java.lang".to_owned(), "p".to_owned(), "q".to_owned()]
            .into_iter()
            .collect();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &map,
            indexed_packages: &packages,
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let types = source_api_types_with_hidden(
            "p/C.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            None,
        );
        let class = types.iter().find(|ty| ty.name == "p.C").unwrap();
        assert!(
            !class
                .hierarchy
                .iter()
                .any(|edge| matches!(&edge.target, TypeRef::Declared { .. }))
        );
        assert!(class.hierarchy_unknown_unbounded);
    }

    #[test]
    fn source_hierarchy_static_import_collision_stays_open() {
        let source = "package p; import static p.Flow.Publisher; import static q.Flow.Publisher; public class C implements Publisher<Object> {}";
        let entry = SourceHierarchyType {
            is_static: false,
            type_kind: TypeKind::Interface,
            module: "m".to_owned(),
            package: "p".to_owned(),
            enclosing: vec!["Flow".to_owned()],
            visibility: Visibility::Public,
        };
        let map = [("p.Flow.Publisher".to_owned(), vec![entry])]
            .into_iter()
            .collect();
        let names = ["p.Flow.Publisher".to_owned()].into_iter().collect();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &map,
            indexed_packages: &HashSet::default(),
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let types = source_api_types_with_hidden(
            "p/C.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            None,
        );
        let class = types.iter().find(|ty| ty.name == "p.C").unwrap();
        assert!(
            !class
                .hierarchy
                .iter()
                .any(|edge| matches!(&edge.target, TypeRef::Declared { .. }))
        );
    }

    #[test]
    fn source_hierarchy_unknown_candidates_use_structured_scope_not_named_spelling() {
        let entry = |package: &str| SourceHierarchyType {
            is_static: false,
            type_kind: TypeKind::Class,
            module: "m".to_owned(),
            package: package.to_owned(),
            enclosing: Vec::new(),
            visibility: Visibility::Package,
        };
        let map = [
            ("a.Shared".to_owned(), vec![entry("a")]),
            ("b.Shared".to_owned(), vec![entry("b")]),
            ("p.Hidden".to_owned(), vec![entry("p")]),
            ("p.B".to_owned(), vec![entry("p")]),
        ]
        .into_iter()
        .collect();
        let names = [
            "a.Shared".to_owned(),
            "b.Shared".to_owned(),
            "p.Hidden".to_owned(),
            "p.B".to_owned(),
        ]
        .into_iter()
        .collect();
        let packages = ["a".to_owned(), "b".to_owned(), "p".to_owned()]
            .into_iter()
            .collect();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &map,
            indexed_packages: &packages,
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        for (imports, target, expected, unbounded) in [
            ("", "external.Base", vec![], false),
            ("", "p.B.Inner", vec![], true),
            ("import p.B;", "B.Inner", vec![], true),
            (
                "import a.*; import b.*;",
                "Shared",
                vec!["a.Shared", "b.Shared"],
                false,
            ),
            ("import static a.Owner.*;", "Base", vec![], true),
        ] {
            let source = format!("package p; {imports} public class C extends {target} {{}}");
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = limits.max_records;
            let mut exhausted = false;
            let types = source_api_types_with_hidden(
                "p/C.java",
                &source,
                &names,
                limits.max_signature_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
                true,
                Some(&inventory),
                None,
            );
            let owner = types.iter().find(|ty| ty.name == "p.C").unwrap();
            assert_eq!(owner.hierarchy_unknown_candidates, expected, "{source}");
            assert_eq!(owner.hierarchy_unknown_unbounded, unbounded, "{source}");
        }
    }

    fn zip64_with_comment(comment_len: u16) -> Vec<u8> {
        let mut bytes = vec![0u8; 46];
        bytes[..4].copy_from_slice(b"PK\x01\x02");
        let mut record = [0u8; 56];
        record[..4].copy_from_slice(b"PK\x06\x06");
        record[4..12].copy_from_slice(&44u64.to_le_bytes());
        record[24..32].copy_from_slice(&1u64.to_le_bytes());
        record[32..40].copy_from_slice(&1u64.to_le_bytes());
        record[40..48].copy_from_slice(&46u64.to_le_bytes());
        bytes.extend_from_slice(&record);
        let mut locator = [0u8; 20];
        locator[..4].copy_from_slice(b"PK\x06\x07");
        locator[8..16].copy_from_slice(&46u64.to_le_bytes());
        locator[16..20].copy_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&locator);
        let mut eocd = [0u8; 22];
        eocd[..4].copy_from_slice(b"PK\x05\x06");
        eocd[8..10].copy_from_slice(&u16::MAX.to_le_bytes());
        eocd[10..12].copy_from_slice(&u16::MAX.to_le_bytes());
        eocd[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        eocd[20..22].copy_from_slice(&comment_len.to_le_bytes());
        bytes.extend_from_slice(&eocd);
        bytes.resize(bytes.len() + usize::from(comment_len), b'x');
        bytes
    }

    #[test]
    fn optional_zip64_and_offset_only_saturation_share_bounded_parser() {
        for comment in [0, u16::MAX] {
            let mut optional = zip64_with_comment(comment);
            let eocd = 46 + 56 + 20;
            optional[eocd + 8..eocd + 10].copy_from_slice(&1u16.to_le_bytes());
            optional[eocd + 10..eocd + 12].copy_from_slice(&1u16.to_le_bytes());
            optional[eocd + 12..eocd + 16].copy_from_slice(&46u32.to_le_bytes());
            for offset_only in [false, true] {
                let mut bytes = optional.clone();
                if offset_only {
                    bytes[eocd + 16..eocd + 20].copy_from_slice(&u32::MAX.to_le_bytes());
                }
                for jmod in [false, true] {
                    let archive = if jmod {
                        [b"JM\x01\x00".as_slice(), bytes.as_slice()].concat()
                    } else {
                        bytes.clone()
                    };
                    assert_eq!(zip_directory_status(&archive), ZipDirectoryStatus::Valid);
                    let mut reader = std::io::Cursor::new(&archive);
                    reader.set_position(7);
                    assert_eq!(
                        zip_directory_status_seekable(&mut reader, 10, 1000, || false),
                        ZipDirectoryStatus::Valid
                    );
                    assert!(zip_directory_matches_seekable(
                        &mut reader,
                        if jmod { 4 } else { 0 },
                        1,
                        10,
                        1000,
                        || false
                    ));
                    assert_eq!(reader.position(), 7);
                }
            }
            for field in [8usize, 12, 16] {
                let mut bad = optional.clone();
                bad[eocd + field] ^= 1;
                if field == 8 {
                    bad[eocd + 10] ^= 1;
                }
                assert_eq!(zip_directory_status(&bad), ZipDirectoryStatus::Invalid);
                let mut reader = std::io::Cursor::new(bad);
                reader.set_position(7);
                assert_eq!(
                    zip_directory_status_seekable(&mut reader, 10, 1000, || false),
                    ZipDirectoryStatus::Invalid
                );
                assert_eq!(reader.position(), 7);
            }
            let mut malformed = optional.clone();
            malformed[46 + 4] = 43;
            assert_eq!(
                zip_directory_status(&malformed),
                ZipDirectoryStatus::Invalid
            );
        }
    }

    #[test]
    fn classic_directory_tail_resembling_zip64_locator_stays_classic() {
        let mut bytes = vec![0u8; 66];
        bytes[..4].copy_from_slice(b"PK\x01\x02");
        bytes[32..34].copy_from_slice(&20u16.to_le_bytes());
        bytes[46..50].copy_from_slice(b"PK\x06\x07");
        let mut eocd = [0u8; 22];
        eocd[..4].copy_from_slice(b"PK\x05\x06");
        eocd[8..10].copy_from_slice(&1u16.to_le_bytes());
        eocd[10..12].copy_from_slice(&1u16.to_le_bytes());
        eocd[12..16].copy_from_slice(&66u32.to_le_bytes());
        bytes.extend_from_slice(&eocd);
        assert_eq!(zip_directory_status(&bytes), ZipDirectoryStatus::Valid);
        let mut reader = std::io::Cursor::new(bytes);
        reader.set_position(3);
        assert!(zip_directory_matches_seekable(
            &mut reader,
            0,
            1,
            10,
            1000,
            || false
        ));
        assert_eq!(reader.position(), 3);
    }

    #[test]
    fn zip64_locator_outside_eocd_tail_is_read_and_cursor_restored() {
        // At 65515 the entire locator fits in the tail; at 65516 its first
        // byte is outside; at 65535 the EOCD begins exactly at the tail start.
        for comment_len in [0, 65515, 65516, u16::MAX] {
            let bytes = zip64_with_comment(comment_len);
            assert_eq!(zip_directory_declared_entries(&bytes), Some(1));
            let mut reader = std::io::Cursor::new(bytes);
            reader.set_position(7);
            assert_eq!(
                zip_directory_status_seekable(&mut reader, 10, 1000, || false),
                ZipDirectoryStatus::Valid,
                "comment={comment_len}"
            );
            assert_eq!(reader.position(), 7);
            assert!(
                zip_directory_matches_seekable(&mut reader, 0, 1, 10, 1000, || false),
                "comment={comment_len}"
            );
            assert_eq!(reader.position(), 7);
        }
    }

    #[test]
    fn zip64_locator_outside_tail_rejects_malformed_truncated_and_cancelled() {
        let bytes = zip64_with_comment(u16::MAX);
        let mut malformed = bytes.clone();
        malformed[46 + 56] = b'X';
        let mut bad_offset = bytes.clone();
        bad_offset[46 + 56 + 8..46 + 56 + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        let mut truncated = bytes.clone();
        truncated.pop();
        let mut absent_locator = vec![0u8; 22];
        absent_locator[..4].copy_from_slice(b"PK\x05\x06");
        absent_locator[8..10].copy_from_slice(&u16::MAX.to_le_bytes());
        absent_locator[10..12].copy_from_slice(&u16::MAX.to_le_bytes());
        absent_locator[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        for bytes in [malformed, bad_offset, truncated, absent_locator] {
            let mut reader = std::io::Cursor::new(bytes);
            reader.set_position(3);
            assert_eq!(
                zip_directory_status_seekable(&mut reader, 10, 1000, || false),
                ZipDirectoryStatus::Invalid
            );
            assert_eq!(reader.position(), 3);
            assert!(!zip_directory_matches_seekable(
                &mut reader,
                0,
                1,
                10,
                1000,
                || false
            ));
            assert_eq!(reader.position(), 3);
        }
        let mut reader = std::io::Cursor::new(bytes);
        reader.set_position(3);
        assert_eq!(
            zip_directory_status_seekable(&mut reader, 10, 1000, || true),
            ZipDirectoryStatus::Invalid
        );
        assert_eq!(reader.position(), 3);
    }

    #[test]
    fn zip64_locator_read_failure_restores_cursor() {
        struct FailLocator {
            inner: std::io::Cursor<Vec<u8>>,
            locator: u64,
        }
        impl Read for FailLocator {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.inner.position() == self.locator {
                    return Err(std::io::Error::other("locator read failed"));
                }
                self.inner.read(buf)
            }
        }
        impl Seek for FailLocator {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.inner.seek(pos)
            }
        }
        let mut reader = FailLocator {
            inner: std::io::Cursor::new(zip64_with_comment(u16::MAX)),
            locator: 102,
        };
        reader.inner.set_position(7);
        assert_eq!(
            zip_directory_status_seekable(&mut reader, 10, 1000, || false),
            ZipDirectoryStatus::Invalid
        );
        assert_eq!(reader.inner.position(), 7);
    }

    #[test]
    fn zip_directory_scan_rejects_undercount_and_restores_cursor() {
        let mut bytes = vec![0u8; 46 * 2];
        bytes[..4].copy_from_slice(b"PK\x01\x02");
        bytes[46..50].copy_from_slice(b"PK\x01\x02");
        let mut eocd = [0u8; 22];
        eocd[..4].copy_from_slice(b"PK\x05\x06");
        eocd[8..10].copy_from_slice(&1u16.to_le_bytes());
        eocd[10..12].copy_from_slice(&1u16.to_le_bytes());
        eocd[12..16].copy_from_slice(&92u32.to_le_bytes());
        bytes.extend_from_slice(&eocd);
        let mut reader = std::io::Cursor::new(bytes);
        reader.set_position(3);
        assert!(!zip_directory_matches_seekable(
            &mut reader,
            0,
            1,
            10,
            1000,
            || false
        ));
        assert_eq!(reader.position(), 3);
        let result = brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::visit_class_archive(
            reader.get_ref(),
            brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::ClassArchiveLimits {
                max_entries: 10,
                max_directory_bytes: 1000,
                max_entry_bytes: 1000,
                max_decoded_bytes: 1000,
            },
            None,
            |_, _| panic!("undercounted directory must not be visited"),
        );
        assert!(matches!(
            result,
            Err(brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::ClassArchiveFailure::InvalidArchive)
        ));
    }

    #[test]
    fn zip_directory_scan_accepts_relative_zip64_jmod_prefix() {
        let mut bytes = b"JM\x01\x00".to_vec();
        let mut header = [0u8; 46];
        header[..4].copy_from_slice(b"PK\x01\x02");
        bytes.extend_from_slice(&header);
        let mut record = [0u8; 56];
        record[..4].copy_from_slice(b"PK\x06\x06");
        record[4..12].copy_from_slice(&44u64.to_le_bytes());
        record[24..32].copy_from_slice(&1u64.to_le_bytes());
        record[32..40].copy_from_slice(&1u64.to_le_bytes());
        record[40..48].copy_from_slice(&46u64.to_le_bytes());
        bytes.extend_from_slice(&record);
        let mut locator = [0u8; 20];
        locator[..4].copy_from_slice(b"PK\x06\x07");
        locator[8..16].copy_from_slice(&46u64.to_le_bytes());
        locator[16..20].copy_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&locator);
        let mut eocd = [0u8; 22];
        eocd[..4].copy_from_slice(b"PK\x05\x06");
        eocd[8..10].copy_from_slice(&u16::MAX.to_le_bytes());
        eocd[10..12].copy_from_slice(&u16::MAX.to_le_bytes());
        eocd[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&eocd);
        assert!(zip_directory_matches(&bytes, 4, 1, 10, 1000));
        assert_eq!(zip_directory_declared_entries(&bytes), Some(1));
    }

    #[test]
    fn zip_declared_entries_ignores_eocd_signature_inside_comment() {
        let mut bytes = vec![0u8; 22];
        bytes[..4].copy_from_slice(b"PK\x05\x06");
        bytes[8..10].copy_from_slice(&3u16.to_le_bytes());
        bytes[10..12].copy_from_slice(&3u16.to_le_bytes());
        let comment = b"comment PK\x05\x06 not-an-end-record";
        bytes[20..22].copy_from_slice(&(comment.len() as u16).to_le_bytes());
        bytes.extend_from_slice(comment);
        assert_eq!(zip_directory_declared_entries(&bytes), Some(3));
    }

    #[test]
    fn source_hierarchy_unknown_qualified_name_limit_stays_unbounded() {
        let target = std::iter::repeat_n("Part", 150)
            .collect::<Vec<_>>()
            .join(".");
        let source = format!("package p; public class C extends {target} {{}}");
        let names = HashSet::default();
        let map = HashMap::default();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &map,
            indexed_packages: &HashSet::default(),
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let types = source_api_types_with_hidden(
            "p/C.java",
            &source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            None,
        );
        let owner = types.iter().find(|ty| ty.name == "p.C").unwrap();
        assert!(owner.hierarchy_unknown_unbounded);
        assert!(owner.hierarchy_unknown_truncated);
        assert!(owner.hierarchy_unknown_candidates.is_empty());
    }

    #[test]
    #[hardwon("#17669: nested JDK hierarchy names lost their direct enclosing member type")]
    fn direct_innermost_member_type_scope() {
        let source = r#"package p;
            class Base { public static class Inherited {} public static class Member {} }
            class Outer<T> extends Base {
                class T {}
                T classParameterShadow(T value) { return value; }
                class Parent<X> {}
                class Header<T> extends Parent<T> {}
                public static class Subset {}
                public static class Child extends Subset {}
                public static class Member {}
                public Member result() { return null; }
                public <T> T variable(T value) { return value; }
                public <Member> Member collision(Member value) { return value; }
                public static class Middle {
                    public static class Miss extends Subset {}
                    public static class InheritedMiss extends Inherited {}
                }
            }"#;
        let tree = parse_tree(source).unwrap();
        let index = source_declaration_index(source).unwrap();
        let names = index.type_names.iter().cloned().collect::<HashSet<_>>();
        let entries = index
            .type_scopes
            .iter()
            .map(|scope| {
                (
                    scope.name.clone(),
                    vec![SourceHierarchyType {
                        type_kind: scope.type_kind,
                        is_static: scope.is_static,
                        module: "m".to_owned(),
                        package: "p".to_owned(),
                        enclosing: scope.enclosing.clone(),
                        visibility: scope.visibility,
                    }],
                )
            })
            .collect();
        let packages = HashSet::default();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &entries,
            indexed_packages: &packages,
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let resolution = SourceTypeResolution::new(
            tree.root_node(),
            source,
            "p".to_owned(),
            &names,
            Some(&inventory),
            source_body_only_recovery(tree.root_node()),
        );
        let mut nodes = vec![tree.root_node()];
        let mut found = Vec::new();
        while let Some(node) = nodes.pop() {
            if node.kind() == "class_declaration" || node.kind() == "method_declaration" {
                found.push(node);
            }
            nodes.extend(named_children_iter(node));
        }
        let named = |kind: &str, name: &str| {
            *found
                .iter()
                .find(|node| {
                    node.kind() == kind
                        && node
                            .child_by_field_name("name")
                            .is_some_and(|n| node_text(n, source) == name)
                })
                .unwrap()
        };
        let child = named("class_declaration", "Child");
        let target = child
            .child_by_field_name("superclass")
            .unwrap()
            .named_child(0)
            .unwrap();
        assert_eq!(
            resolution
                .certified_hierarchy_name(child, target, source, &[], 32)
                .as_deref(),
            Some("p.Outer.Subset")
        );
        let result = named("method_declaration", "result")
            .child_by_field_name("type")
            .unwrap();
        assert_eq!(
            resolution.resolve_at(result, source, "Member").as_deref(),
            Some("p.Outer.Member")
        );
        let variable = named("method_declaration", "variable")
            .child_by_field_name("type")
            .unwrap();
        assert!(matches!(
            source_type_ref(variable, source, &resolution, &[], &["T".to_owned()], 0, 32),
            Some(TypeRef::TypeParameter { .. })
        ));
        let collision = named("method_declaration", "collision")
            .child_by_field_name("type")
            .unwrap();
        assert!(matches!(
            source_type_ref(collision, source, &resolution, &[], &["Member".to_owned()], 0, 32),
            Some(TypeRef::TypeParameter { name }) if name == "Member"
        ));
        let class_shadow = named("method_declaration", "classParameterShadow")
            .child_by_field_name("type")
            .unwrap();
        assert!(matches!(
            source_type_ref(class_shadow, source, &resolution, &["T".to_owned()], &[], 0, 32),
            Some(TypeRef::Named { name, .. }) if name == "p.Outer.T"
        ));
        let header = named("class_declaration", "Header");
        let generic = header
            .child_by_field_name("superclass")
            .unwrap()
            .named_child(0)
            .unwrap();
        assert!(matches!(
            source_type_ref(generic, source, &resolution, &["T".to_owned()], &[], 0, 32),
            Some(TypeRef::Named { arguments, .. }) if matches!(arguments.as_slice(), [TypeRef::TypeParameter { name }] if name == "T")
        ));
        for name in ["Miss", "InheritedMiss"] {
            let child = named("class_declaration", name);
            let target = child
                .child_by_field_name("superclass")
                .unwrap()
                .named_child(0)
                .unwrap();
            assert!(
                resolution
                    .direct_innermost_member(target, source, node_text(target, source))
                    .is_none()
            );
            assert!(
                resolution
                    .certified_hierarchy_name(child, target, source, &[], 32)
                    .is_none()
            );
        }
    }

    #[test]
    #[hardwon("#17669: a direct hierarchy base certified a shadowed inherited type argument")]
    fn direct_hierarchy_requires_proven_type_arguments() {
        let source = r#"package p;
            class Outer {
                static class Arg {}
                static class Base { static class Arg {} }
                static class Middle extends Base {
                    static class Parent<T> {}
                    static class UnsafeChild extends Parent<Arg> {}
                    static class UnsafeImport extends Parent<String> {}
                }
                static class Safe {
                    static class Arg {}
                    static class Wrapper<T> {}
                    static class Parent<T> {}
                    static class SafeChild extends Parent<Wrapper<? extends Arg[]>> {}
                    static class TypeParam<T> extends Parent<T> {}
                }
            }"#;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("Outer.java");
        std::fs::write(&path, source).unwrap();
        if probe_java_fixture_toolchain().is_ok() {
            brokk_bifrost_analysis::test_support::run_command_success(
                Command::new("javac").arg("-d").arg(temp.path()).arg(&path),
            );
        }
        let tree = parse_tree(source).unwrap();
        let index = source_declaration_index(source).unwrap();
        let names = index.type_names.iter().cloned().collect::<HashSet<_>>();
        let entries = index
            .type_scopes
            .iter()
            .map(|scope| {
                (
                    scope.name.clone(),
                    vec![SourceHierarchyType {
                        type_kind: scope.type_kind,
                        is_static: scope.is_static,
                        module: "m".to_owned(),
                        package: "p".to_owned(),
                        enclosing: scope.enclosing.clone(),
                        visibility: scope.visibility,
                    }],
                )
            })
            .collect();
        let packages = HashSet::default();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &entries,
            indexed_packages: &packages,
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let resolution = SourceTypeResolution::new(
            tree.root_node(),
            source,
            "p".to_owned(),
            &names,
            Some(&inventory),
            source_body_only_recovery(tree.root_node()),
        );
        let mut pending = vec![tree.root_node()];
        let mut declarations = HashMap::default();
        while let Some(node) = pending.pop() {
            if node.kind() == "class_declaration" {
                let name = node.child_by_field_name("name").unwrap();
                declarations.insert(node_text(name, source).to_owned(), node);
            }
            pending.extend(named_children_iter(node));
        }
        for (name, parameters, expected) in [
            ("UnsafeChild", Vec::<String>::new(), None),
            ("UnsafeImport", Vec::<String>::new(), None),
            (
                "SafeChild",
                Vec::<String>::new(),
                Some("p.Outer.Safe.Parent"),
            ),
            (
                "TypeParam",
                vec!["T".to_owned()],
                Some("p.Outer.Safe.Parent"),
            ),
        ] {
            let owner = declarations[name];
            let target = owner
                .child_by_field_name("superclass")
                .unwrap()
                .named_child(0)
                .unwrap();
            assert_eq!(
                resolution
                    .certified_hierarchy_name(owner, target, source, &parameters, 32)
                    .as_deref(),
                expected,
                "{name}"
            );
        }
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let mut types = source_api_types_with_hidden(
            "p/Outer.java",
            source,
            &names,
            32,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            None,
        );
        let hidden = ["p.Outer.Base.Arg".to_owned()].into_iter().collect();
        for (name, certified) in [
            ("p.Outer.Middle.UnsafeChild", false),
            ("p.Outer.Middle.UnsafeImport", false),
            ("p.Outer.Safe.SafeChild", true),
            ("p.Outer.Safe.TypeParam", true),
        ] {
            let owner = types.iter_mut().find(|ty| ty.name == name).unwrap();
            assert_eq!(owner.hierarchy.len(), 1, "{name}: {owner:?}");
            assert_eq!(
                matches!(&owner.hierarchy[0].target, TypeRef::Declared { .. }),
                certified,
                "{name}: {owner:?}"
            );
            let (removed, truncated) =
                sanitize_source_hierarchy(owner, &hidden, &HashSet::default());
            assert_eq!(removed, !certified, "{name}: {owner:?}");
            assert!(!truncated, "{name}: {owner:?}");
        }
    }

    #[test]
    fn source_nested_hierarchy_uncertainty_is_not_truncation() {
        let source = "package p; public class Outer { public class Child extends Missing {} }";
        let names = source_declared_type_names(source).into_iter().collect();
        let map = HashMap::default();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &map,
            indexed_packages: &HashSet::default(),
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let types = source_api_types_with_hidden(
            "p/Outer.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            None,
        );
        let child = types.iter().find(|ty| ty.name == "p.Outer.Child").unwrap();
        assert!(child.hierarchy_unknown_unbounded);
        assert!(!child.hierarchy_unknown_truncated);
    }

    #[test]
    fn source_hierarchy_pass_uses_separate_budget_and_selected_nested_owner() {
        let source = "package p; public class Outer { public static class Inner { public void f() {} } } class Other {}";
        let names = source_declared_type_names(source).into_iter().collect();
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = 0;
        let mut exhausted = false;
        let mut cap = 3;
        let mut cap_hit = false;
        let headers = source_api_types_in_mode(
            "p/Outer.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            None,
            None,
            SourceEmissionMode::HierarchyOnly {
                remaining: &mut cap,
                limit_hit: &mut cap_hit,
            },
        );
        assert_eq!(headers.len(), 3);
        assert!(headers.iter().all(|header| header.members.is_empty()));
        assert_eq!(remaining, 0);
        assert!(!exhausted && !cap_hit);
        let mut remaining = limits.max_records;
        let selected = ["p.Outer.Inner".to_owned()].into_iter().collect();
        let selected_types = source_api_types_in_mode(
            "p/Outer.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            None,
            None,
            SourceEmissionMode::Selected(&selected),
        );
        assert_eq!(selected_types.len(), 1);
        assert_eq!(selected_types[0].name, "p.Outer.Inner");
        assert!(
            selected_types[0]
                .members
                .iter()
                .any(|member| member.name == "f")
        );
        let mut budget = 1;
        let mut hit = false;
        let index = source_declaration_index_bounded(source, &mut budget, &mut hit).unwrap();
        assert!(hit && index.recovered);
        assert_eq!(index.type_names.len(), 1);
    }

    #[test]
    fn source_field_declarator_dimensions_are_per_declaration() {
        let source = "package p; public class C { public int a[], b[][], c; }";
        let names = source_declared_type_names(source).into_iter().collect();
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let types = source_api_types(
            "p/C.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
        );
        let class = types.iter().find(|ty| ty.name == "p.C").unwrap();
        let mut observed = Vec::new();
        for name in ["a", "b", "c"] {
            let mut ty = class
                .members
                .iter()
                .find(|member| member.name == name)
                .unwrap()
                .signature
                .as_ref()
                .unwrap()
                .returns
                .as_ref()
                .unwrap();
            let mut depth = 0;
            while let TypeRef::Array { element } = ty {
                depth += 1;
                ty = element;
            }
            observed.push(depth);
        }
        assert_eq!(observed, vec![1, 2, 0]);
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn source_index_flags_malformed_declaration() {
        let index = source_declaration_index("package p; public class C {").unwrap();
        assert!(index.recovered);
    }

    #[test]
    fn source_enum_wrapper_retains_members_constants_and_nested_declarations() {
        let source = "package p; public enum E { A; public void f() {} public static class N {} }";
        let index = source_declaration_index(source).unwrap();
        assert!(!index.recovered);
        assert!(index.type_names.iter().any(|name| name == "p.E.N"));
        let names = index.type_names.into_iter().collect();
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let types = source_api_types(
            "p/E.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
        );
        assert!(types.iter().any(|ty| ty.name == "p.E.N"));
        let e = types.iter().find(|ty| ty.name == "p.E").unwrap();
        assert!(
            e.members
                .iter()
                .any(|m| m.name == "f" && m.member_kind == MemberKind::Method)
        );
        assert!(
            e.members
                .iter()
                .any(|m| m.name == "A" && m.member_kind == MemberKind::Constant && m.is_static)
        );
        assert!(e.members.iter().any(|m| m.name == "values"));
        assert!(e.members.iter().any(|m| m.name == "valueOf"));
        assert!(!exhausted);
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn jdk_source_valid_declarations_and_excluded_private_members_have_no_loss() {
        let source = "package p; public class C<T> { private Missing ignored; private Missing ignoredMethod(Missing x) { return null; } public C() {} public <U> U method(U x) { return x; } } public record R(int x) { public R {} } public @interface A { int value(); }";
        let names = source_declared_type_names(source).into_iter().collect();
        let map = HashMap::default();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &map,
            indexed_packages: &HashSet::default(),
            graph: None,
            graph_required: false,
            names_complete: true,
            complete: true,
            current_module: "m".to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut report = ProductionLossReport::default();
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let types = source_api_types_with_hidden(
            "p/C.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            Some(&mut report),
        );
        assert_eq!(types.len(), 3);
        assert!(report.losses.is_empty(), "{:?}", report.losses);
        assert!(diagnostics.is_empty());
        assert!(
            types
                .iter()
                .find(|ty| ty.name == "p.C")
                .unwrap()
                .members
                .iter()
                .any(|member| member.name == "method")
        );
        assert!(
            types
                .iter()
                .find(|ty| ty.name == "p.R")
                .unwrap()
                .members
                .iter()
                .any(|member| member.name == "x")
        );
    }

    #[test]
    fn jdk_hierarchy_implicit_java_lang_obeys_import_precedence_and_ambiguity() {
        for (imports, local, competing, expected) in [
            ("", false, false, Some("java.lang.Cloneable")),
            ("", true, false, Some("java.util.Cloneable")),
            ("import other.*;", false, true, None),
            ("import static other.Outer.*;", false, false, None),
        ] {
            let source = format!(
                "package java.util; {imports} public class HashMap implements Cloneable {{}}"
            );
            let entry = |module: &str, package: &str| SourceHierarchyType {
                is_static: false,
                type_kind: TypeKind::Class,
                module: module.to_owned(),
                package: package.to_owned(),
                enclosing: Vec::new(),
                visibility: Visibility::Public,
            };
            let mut map = HashMap::default();
            map.insert(
                "java.lang.Cloneable".to_owned(),
                vec![entry("java.base", "java.lang")],
            );
            if local {
                map.insert(
                    "java.util.Cloneable".to_owned(),
                    vec![entry("java.base", "java.util")],
                );
            }
            if competing {
                map.insert(
                    "other.Cloneable".to_owned(),
                    vec![entry("java.base", "other")],
                );
            }
            let names = map.keys().cloned().collect();
            let inventory = SourceHierarchyInventory {
                modules_by_name: &map,
                indexed_packages: &HashSet::default(),
                graph: None,
                graph_required: false,
                names_complete: true,
                complete: true,
                current_module: "java.base".to_owned(),
            };
            let limits = ArtifactProducerLimits::default();
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = limits.max_records;
            let mut exhausted = false;
            let types = source_api_types_with_hidden(
                "java/util/HashMap.java",
                &source,
                &names,
                limits.max_signature_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
                true,
                Some(&inventory),
                None,
            );
            let child = types
                .iter()
                .find(|ty| ty.name == "java.util.HashMap")
                .unwrap();
            let id = child.hierarchy.first().and_then(|edge| match &edge.target {
                TypeRef::Declared { id, .. } => Some(id.as_str()),
                _ => None,
            });
            let expected_id = expected.map(|name| {
                type_declaration_id(TypeIdentity {
                    ecosystem: "jvm",
                    name,
                })
            });
            assert_eq!(id, expected_id.as_deref(), "{imports}");
        }
    }

    #[test]
    fn jdk_source_loss_requires_unique_indexed_owner_and_preserves_open_limits() {
        for (source, duplicate, complete, max_depth, expect_owner) in [
            (
                "package p; public class C { public Missing f() { return null; } }",
                false,
                true,
                32,
                true,
            ),
            (
                "package p; public class C { public Missing f() { return null; } }",
                true,
                true,
                32,
                false,
            ),
            (
                "package p; public class C { public Missing f() { return null; } }",
                false,
                false,
                32,
                false,
            ),
            (
                "package p; public class C { public Missing[] f() { return null; } }",
                false,
                true,
                0,
                false,
            ),
        ] {
            let names = ["p.C".to_owned()].into_iter().collect();
            let entry = || SourceHierarchyType {
                is_static: false,
                type_kind: TypeKind::Class,
                module: "m".to_owned(),
                package: "p".to_owned(),
                enclosing: Vec::new(),
                visibility: Visibility::Public,
            };
            let mut entries = vec![entry()];
            if duplicate {
                entries.push(entry());
            }
            let inventory = SourceHierarchyInventory {
                modules_by_name: &[("p.C".to_owned(), entries)].into_iter().collect(),
                indexed_packages: &HashSet::default(),
                graph: None,
                graph_required: false,
                names_complete: complete,
                complete,
                current_module: "m".to_owned(),
            };
            let limits = ArtifactProducerLimits::default();
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut report = ProductionLossReport::default();
            let mut remaining = limits.max_records;
            let mut exhausted = false;
            source_api_types_with_hidden(
                "p/C.java",
                source,
                &names,
                max_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
                true,
                Some(&inventory),
                Some(&mut report),
            );
            assert!(!report.losses.is_empty());
            if expect_owner {
                assert!(report.losses.iter().any(|loss| matches!(loss, ProductionLoss::VerifiedDeclaration { key, .. } if key.as_str() == "p.C")));
            } else {
                assert!(
                    report
                        .losses
                        .iter()
                        .any(|loss| matches!(loss, ProductionLoss::Unscoped))
                );
                assert!(
                    !report
                        .losses
                        .iter()
                        .any(|loss| matches!(loss, ProductionLoss::VerifiedDeclaration { .. }))
                );
            }
        }
    }

    #[test]
    fn jdk_source_parser_and_record_losses_are_unscoped() {
        for (source, remaining) in [
            ("package p; public class C { public void f( }", 100),
            ("package p; public class C {}", 0),
        ] {
            let names = ["p.C".to_owned()].into_iter().collect();
            let inventory = SourceHierarchyInventory {
                modules_by_name: &[(
                    "p.C".to_owned(),
                    vec![SourceHierarchyType {
                        is_static: false,
                        type_kind: TypeKind::Class,
                        module: "m".to_owned(),
                        package: "p".to_owned(),
                        enclosing: Vec::new(),
                        visibility: Visibility::Public,
                    }],
                )]
                .into_iter()
                .collect(),
                indexed_packages: &HashSet::default(),
                graph: None,
                graph_required: false,
                names_complete: true,
                complete: true,
                current_module: "m".to_owned(),
            };
            let limits = ArtifactProducerLimits::default();
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut report = ProductionLossReport::default();
            let mut remaining = remaining;
            let mut exhausted = false;
            source_api_types_with_hidden(
                "p/C.java",
                source,
                &names,
                limits.max_signature_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
                true,
                Some(&inventory),
                Some(&mut report),
            );
            assert!(
                report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            );
        }
    }

    #[test]
    fn jdk_self_return_requires_unshadowed_unique_owner() {
        let source = "package p; public class Child { public Child self() { return this; } public <Child> Child generic() { return null; } }";
        let names = ["p.Child".to_owned()].into_iter().collect();
        let limits = ArtifactProducerLimits::default();
        for (complete, duplicate) in [(true, false), (false, false), (true, true)] {
            let entry = || SourceHierarchyType {
                is_static: false,
                type_kind: TypeKind::Class,
                module: "m".to_owned(),
                package: "p".to_owned(),
                enclosing: Vec::new(),
                visibility: Visibility::Public,
            };
            let mut entries = vec![entry()];
            if duplicate {
                entries.push(entry());
            }
            let inventory = SourceHierarchyInventory {
                modules_by_name: &[("p.Child".to_owned(), entries)].into_iter().collect(),
                indexed_packages: &HashSet::default(),
                graph: None,
                graph_required: false,
                names_complete: complete,
                complete,
                current_module: "m".to_owned(),
            };
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = limits.max_records;
            let mut exhausted = false;
            let types = source_api_types_with_hidden(
                "p/Child.java",
                source,
                &names,
                limits.max_signature_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
                true,
                Some(&inventory),
                None,
            );
            let child = types.iter().find(|ty| ty.name == "p.Child").unwrap();
            let method = |name: &str| {
                child
                    .members
                    .iter()
                    .find(|member| member.name == name)
                    .unwrap()
                    .signature
                    .as_ref()
                    .unwrap()
                    .returns
                    .as_ref()
                    .unwrap()
            };
            assert_eq!(
                matches!(method("self"), TypeRef::Declared { .. }),
                complete && !duplicate
            );
            assert!(matches!(method("generic"), TypeRef::TypeParameter { .. }));
        }
    }

    #[test]
    fn source_hierarchy_resolves_implicit_java_lang_from_selected_declarations() {
        let limits = ArtifactProducerLimits::default();
        for (imports, extra_type, expected) in [
            ("", None, Some("java.lang.AutoCloseable")),
            ("import java.lang.*;", None, Some("java.lang.AutoCloseable")),
            ("import other.*;", Some("other.AutoCloseable"), None),
            (
                "import other.AutoCloseable;",
                Some("other.AutoCloseable"),
                Some("other.AutoCloseable"),
            ),
            (
                "",
                Some("fixture.AutoCloseable"),
                Some("fixture.AutoCloseable"),
            ),
        ] {
            let source = format!(
                "package fixture; {imports} public interface Base<T, S extends Base<T, S>> extends AutoCloseable {{ void close(); }}"
            );
            let mut names: HashSet<_> = source_declared_type_names(&source).into_iter().collect();
            names.insert("java.lang.AutoCloseable".to_owned());
            names.extend(extra_type.map(str::to_owned));
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = limits.max_records;
            let mut exhausted = false;
            let types = source_api_types(
                "fixture/Base.java",
                &source,
                &names,
                limits.max_signature_depth,
                &mut remaining,
                &mut exhausted,
                &mut diagnostics,
            );
            assert!(!exhausted);
            let base = types.iter().find(|ty| ty.name == "fixture.Base").unwrap();
            assert_eq!(
                base.callable_surface_complete,
                expected.is_some(),
                "{imports}"
            );
            let observed = base
                .hierarchy
                .iter()
                .map(|edge| &edge.target)
                .collect::<Vec<_>>();
            let expected = expected.map(|name| TypeRef::Named {
                name: name.to_owned(),
                arguments: Vec::new(),
                nullable: false,
            });
            assert_eq!(observed, expected.iter().collect::<Vec<_>>(), "{imports}");
            let (diagnostics, suppressed) = diagnostics.finish();
            assert_eq!(
                diagnostics.is_empty(),
                expected.is_some(),
                "{diagnostics:?}"
            );
            assert_eq!(suppressed.total(), 0);
        }
    }

    #[test]
    fn source_interface_contract_distinguishes_abstract_static_and_sealed() {
        let source = r#"package fixture;
            import other.Closed;
            public interface Action {
                @SuppressWarnings("static") void run();
                static Action make() { return () -> {}; }
                default int size() { return 1; }
                sealed interface Closed permits Open { void call(); }
                non-sealed interface Open extends Closed {}
                interface Own extends Action { interface Action {} }
            }
        "#;
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let names = source_declared_type_names(source).into_iter().collect();
        let types = source_api_types(
            "fixture/Action.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
        );
        assert!(!exhausted);
        let (diagnostics, suppressed) = diagnostics.finish();
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(suppressed.total(), 0, "{suppressed:?}");
        let action = types.iter().find(|ty| ty.name == "fixture.Action").unwrap();
        assert!(!action.is_sealed);
        assert!(action.callable_surface_complete);
        let run = action
            .members
            .iter()
            .find(|member| member.name == "run")
            .unwrap();
        assert!(run.is_abstract && !run.is_static);
        assert!(run.signature.as_ref().unwrap().returns.is_none());
        let make = action
            .members
            .iter()
            .find(|member| member.name == "make")
            .unwrap();
        assert!(make.is_static && !make.is_abstract);
        assert!(make.signature.as_ref().unwrap().returns.is_some());
        let size = action
            .members
            .iter()
            .find(|member| member.name == "size")
            .unwrap();
        assert!(!size.is_static && !size.is_abstract);
        for (owner, target) in [
            ("fixture.Action.Open", "fixture.Action.Closed"),
            ("fixture.Action.Own", "fixture.Action"),
        ] {
            let declaration = types.iter().find(|ty| ty.name == owner).unwrap();
            assert!(
                matches!(declaration.hierarchy.as_slice(), [HierarchyFact {
                target: TypeRef::Named { name, .. }, ..
            }] if name == target),
                "{declaration:?}"
            );
        }
        assert!(
            types
                .iter()
                .find(|ty| ty.name == "fixture.Action.Closed")
                .unwrap()
                .is_sealed
        );
        assert!(
            !types
                .iter()
                .find(|ty| ty.name == "fixture.Action.Open")
                .unwrap()
                .is_sealed
        );
    }

    #[test]
    #[hardwon("12f08ab47955: unknown enum abstractness dropped an entire dependency source pack")]
    fn source_jar_enum_serializable_constant_body_is_published() {
        let temp = tempfile::tempdir().unwrap();
        let source_jar = temp.path().join("enum-sources.jar");
        let mut zip = zip::ZipWriter::new(fs::File::create(&source_jar).unwrap());
        zip.start_file("E.java", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(b"public enum E implements java.io.Serializable { A {} }")
            .unwrap();
        zip.finish().unwrap();
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(source_jar, ExternalArtifactKind::JavaSourceJar),
            &ArtifactProducerLimits::default(),
        );
        assert!(
            production.loss_report.losses.is_empty(),
            "{:#?}",
            production.loss_report
        );
        let pack = production.pack.expect("enum source produces a pack");
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("expected declaration facts");
        };
        let owner = types.iter().find(|ty| ty.name == "E").unwrap();
        assert!(!owner.is_abstract);
        let mut names = members
            .iter()
            .filter(|member| member.owner == owner.id)
            .map(|member| member.name.as_str())
            .collect::<Vec<_>>();
        names.sort_unstable();
        assert_eq!(names, ["A", "valueOf", "values"]);
        compile_pack(&pack, &CompilerOptions::default()).unwrap();
    }

    /// JLS 8.10.3: an explicit accessor, canonical constructor, `equals`,
    /// `hashCode`, or `toString` replaces the implicit record member. JDK 25's
    /// `java.security.PEMRecord` declares `toString`; emitting the implicit one
    /// beside it gave two members one stable id and the compiler rejected the
    /// whole JDK pack, so automatic JDK production failed on every session.
    #[test]
    #[hardwon(
        "1e157ded5965: Synthesized record members must yield to matching explicit declarations"
    )]
    fn record_implicit_members_yield_to_explicit_declarations() {
        const EXPLICIT_SOURCE: &str = "package fixture.api;\n\
            public record Explicit(String name, int count) {\n\
              public Explicit { }\n\
              public Explicit(String name) { this(name, 0); }\n\
              public String name() { return name; }\n\
              @Override public boolean equals(Object other) { return true; }\n\
              @Override public int hashCode() { return 0; }\n\
              @Override public String toString() { return \"\"; }\n\
            }\n";
        const IMPLICIT_SOURCE: &str = "package fixture.api;\n\
            public record Implicit(String name, int count) {\n\
              public Implicit(String name) { this(name, 0); }\n\
              public boolean equals(Implicit other) { return true; }\n\
            }\n";
        let temp = tempfile::tempdir().unwrap();
        let source_jar = temp.path().join("records-sources.jar");
        let file = fs::File::create(&source_jar).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        for (name, source) in [
            ("fixture/api/Explicit.java", EXPLICIT_SOURCE),
            ("fixture/api/Implicit.java", IMPLICIT_SOURCE),
        ] {
            zip.start_file(name, SimpleFileOptions::default()).unwrap();
            zip.write_all(source.as_bytes()).unwrap();
        }
        zip.finish().unwrap();

        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(source_jar, ExternalArtifactKind::JavaSourceJar),
            &ArtifactProducerLimits::default(),
        );
        assert!(
            production.diagnostics.is_empty(),
            "{:#?}",
            production.diagnostics
        );
        let pack = production.pack.expect("record sources produce a pack");
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("expected declaration facts");
        };
        let signatures = |type_name: &str| {
            let owner = types.iter().find(|fact| fact.name == type_name).unwrap();
            let mut signatures = members
                .iter()
                .filter(|fact| fact.owner == owner.id)
                .map(|fact| {
                    let parameters = fact
                        .signature
                        .as_ref()
                        .unwrap()
                        .parameters
                        .iter()
                        .map(|parameter| match &parameter.r#type {
                            TypeRef::Named { name, .. } => name.clone(),
                            other => panic!("unexpected parameter type {other:?}"),
                        })
                        .collect::<Vec<_>>();
                    format!("{}({})", fact.name, parameters.join(","))
                })
                .collect::<Vec<_>>();
            signatures.sort();
            signatures
        };
        assert_eq!(
            signatures("fixture.api.Explicit"),
            [
                "<init>(java.lang.String)",
                "<init>(java.lang.String,int)",
                "count()",
                "equals(java.lang.Object)",
                "hashCode()",
                "name()",
                "toString()",
            ]
        );
        assert_eq!(
            signatures("fixture.api.Implicit"),
            [
                "<init>(java.lang.String)",
                "<init>(java.lang.String,int)",
                "count()",
                "equals(fixture.api.Implicit)",
                "equals(java.lang.Object)",
                "hashCode()",
                "name()",
                "toString()",
            ]
        );
        compile_pack(&pack, &CompilerOptions::default())
            .unwrap_or_else(|diagnostics| panic!("{diagnostics:#?}"));
    }

    #[test]
    fn source_jar_semantic_receipt_does_not_depend_on_diagnostic_caps() {
        let temp = tempfile::tempdir().unwrap();
        for (name, source, depth, expect_loss) in [
            (
                "clean.jar",
                "package p; public class C { public int f() { return 0; } }",
                64,
                false,
            ),
            (
                "loss.jar",
                "package p; public class C { public java.util.List<String> f() { return null; } public int g() { return 1; } }",
                1,
                true,
            ),
        ] {
            let path = temp.path().join(name);
            brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
                &path,
                &[("p/C.java", source.as_bytes())],
                SimpleFileOptions::default(),
            );
            let request = request(path, ExternalArtifactKind::JavaSourceJar);
            let produce = |count, bytes| {
                JavaJarPackProducer.produce_exact_artifact(
                    &request,
                    &ArtifactProducerLimits {
                        max_diagnostics: count,
                        max_diagnostic_message_bytes: bytes,
                        max_signature_depth: depth,
                        ..ArtifactProducerLimits::default()
                    },
                )
            };
            let baseline = produce(100, 4096);
            assert!(baseline.pack.is_some());
            assert_eq!(!baseline.loss_report.losses.is_empty(), expect_loss);
            assert_eq!(
                baseline.completeness,
                if expect_loss {
                    Completeness::Partial
                } else {
                    Completeness::Complete
                }
            );
            if expect_loss {
                assert!(
                    baseline
                        .loss_report
                        .losses
                        .iter()
                        .all(|loss| matches!(loss, ProductionLoss::Unscoped))
                );
            }
            for actual in [produce(0, 0), produce(1, 1)] {
                assert_eq!(actual.loss_report, baseline.loss_report);
                assert_eq!(actual.completeness, baseline.completeness);
                assert_eq!(
                    serde_json::to_value(actual.pack.as_ref().unwrap()).unwrap(),
                    serde_json::to_value(baseline.pack.as_ref().unwrap()).unwrap()
                );
            }
        }
    }

    #[test]
    fn source_jar_duplicate_owner_stays_open_even_if_diagnostics_are_suppressed() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("duplicate-sources.jar");
        let first = b"package p; public class C { public int f() { return 1; } }";
        let second = b"package p; public class C { public int g() { return 2; } }";
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &path,
            &[
                ("p/C.java", first.as_slice()),
                ("p/Other.java", second.as_slice()),
            ],
            SimpleFileOptions::default(),
        );
        let request = request(path, ExternalArtifactKind::JavaSourceJar);
        let shown = JavaJarPackProducer
            .produce_exact_artifact(&request, &ArtifactProducerLimits::default());
        let hidden = JavaJarPackProducer.produce_exact_artifact(
            &request,
            &ArtifactProducerLimits {
                max_diagnostics: 0,
                ..ArtifactProducerLimits::default()
            },
        );
        assert_eq!(shown.loss_report, hidden.loss_report);
        assert_eq!(shown.completeness, Completeness::Partial);
        assert_eq!(hidden.completeness, Completeness::Partial);
        assert!(
            shown
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
    }

    #[test]
    fn source_jar_limits_and_diagnostics_are_bounded() {
        let temp = tempfile::tempdir().unwrap();
        let source_jar = temp.path().join("fixture-sources.jar");
        write_source_jar(&source_jar);
        let limited = JavaJarPackProducer.produce_exact_artifact(
            &request(source_jar.clone(), ExternalArtifactKind::JavaSourceJar),
            &ArtifactProducerLimits {
                max_records: 1,
                ..ArtifactProducerLimits::default()
            },
        );
        assert_eq!(limited.completeness, Completeness::Partial);
        assert!(!limited.loss_report.exhaustive);
        assert!(
            limited
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        let pack = limited.pack.as_ref().expect("one retained type fits");
        let (types, members) = declarations(pack);
        assert_eq!(types.len() + members.len(), 1);
        assert!(types.iter().all(|ty| !ty.callable_surface_complete));
        assert!(
            limited
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.records")
        );

        let zero = JavaJarPackProducer.produce_exact_artifact(
            &request(source_jar, ExternalArtifactKind::JavaSourceJar),
            &ArtifactProducerLimits {
                max_records: 0,
                max_diagnostics: 0,
                ..ArtifactProducerLimits::default()
            },
        );
        assert!(zero.pack.is_none());
        assert_eq!(zero.completeness, Completeness::Partial);
        assert!(!zero.loss_report.exhaustive);
        assert!(
            zero.loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );

        let invalid_jar = temp.path().join("invalid-sources.jar");
        let file = fs::File::create(&invalid_jar).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        for index in 0..3 {
            zip.start_file(
                format!("fixture/Invalid{index}.java"),
                SimpleFileOptions::default(),
            )
            .unwrap();
            zip.write_all(&[0xff]).unwrap();
        }
        zip.finish().unwrap();
        let invalid = JavaJarPackProducer.produce_exact_artifact(
            &request(invalid_jar, ExternalArtifactKind::JavaSourceJar),
            &ArtifactProducerLimits {
                max_diagnostics: 1,
                ..ArtifactProducerLimits::default()
            },
        );
        assert_eq!(invalid.diagnostics.len(), 1);
        assert!(invalid.suppressed_diagnostics.total() >= 2);
        assert!(invalid.pack.is_none());
    }

    #[test]
    #[hardwon(
        "#3466: The real Java grammar places interface parents in extends_interfaces; archive production must publish the inherited API edge"
    )]
    fn a_source_interface_extends_records_its_superinterfaces() {
        let temp = tempfile::tempdir().unwrap();
        let source_jar = temp.path().join("extends-sources.jar");
        {
            let file = fs::File::create(&source_jar).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            for (name, source) in [
                (
                    "fixture/api/Parent.java",
                    "package fixture.api;\npublic interface Parent {\n  String getParameter(String name);\n}\n",
                ),
                (
                    "fixture/api/Child.java",
                    "package fixture.api;\npublic interface Child extends Parent {}\n",
                ),
            ] {
                zip.start_file(name, SimpleFileOptions::default()).unwrap();
                zip.write_all(source.as_bytes()).unwrap();
            }
            zip.finish().unwrap();
        }
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(source_jar, ExternalArtifactKind::JavaSourceJar),
            &ArtifactProducerLimits::default(),
        );
        assert_eq!(
            production.completeness,
            Completeness::Complete,
            "{:?}",
            production.diagnostics
        );
        let pack = production.pack.as_ref().unwrap();
        let (types, _) = declarations(pack);
        let child = types
            .iter()
            .find(|fact| fact.name == "fixture.api.Child")
            .expect("Child is declared");

        // `interface Child extends Parent` spells the superinterface in an
        // `extends_interfaces` child rather than a field. Losing that edge
        // loses every member Child inherits, which is what a source archive
        // has to answer for an instance call on the child type (#3466).
        assert_eq!(child.hierarchy.len(), 1, "{:#?}", child.hierarchy);
        let relation = &child.hierarchy[0];
        assert_eq!(
            relation.target,
            TypeRef::Named {
                name: "fixture.api.Parent".to_owned(),
                arguments: Vec::new(),
                nullable: false,
            }
        );
        assert_eq!(
            relation.hierarchy_kind,
            HierarchyKind::Implements,
            "the source half matches the class-file producer, which records every interface-table entry the same way"
        );
    }

    #[test]
    fn malformed_jar_returns_one_failed_production() {
        let temp = tempfile::NamedTempFile::new().unwrap();
        fs::write(temp.path(), b"not a jar").unwrap();
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(
                temp.path().to_path_buf(),
                ExternalArtifactKind::JavaClassJar,
            ),
            &ArtifactProducerLimits::default(),
        );
        assert!(production.pack.is_none());
        assert_eq!(production.diagnostics[0].code, "java.archive.invalid");
    }

    #[test]
    fn jar_directory_preflight_retains_bounded_limit_diagnostic() {
        let temp = tempfile::NamedTempFile::new().unwrap();
        let mut eocd = [0u8; 22];
        eocd[..4].copy_from_slice(b"PK\x05\x06");
        let entries = u16::try_from(MAX_ARCHIVE_ENTRIES + 1)
            .unwrap()
            .to_le_bytes();
        eocd[8..10].copy_from_slice(&entries);
        eocd[10..12].copy_from_slice(&entries);
        fs::write(temp.path(), eocd).unwrap();
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(
                temp.path().to_path_buf(),
                ExternalArtifactKind::JavaClassJar,
            ),
            &ArtifactProducerLimits::default(),
        );
        assert!(production.pack.is_none());
        assert_eq!(production.diagnostics[0].code, "limit.archive_directory");
    }

    /// The shape of `javax.swing.JList.AccessibleJList.AccessibleJListChild`,
    /// plus the other places an inner class can name its enclosing class's
    /// type variable: a field, a method, and a supertype.
    const INNER_SOURCE: &str = "package fixture.inner;\n\
        import java.util.Iterator;\n\
        import java.util.List;\n\
        public class Outer<E> {\n\
          public List<E> items() { return null; }\n\
          public class Accessible {\n\
            public class Child {\n\
              public E current;\n\
              public Child(Outer<E> parent, int indexInParent) {}\n\
              public E element() { return null; }\n\
              public <T> T convert(T value, E element) { return value; }\n\
            }\n\
          }\n\
          public class Cursor implements Iterator<E> {\n\
            public boolean hasNext() { return false; }\n\
            public E next() { return null; }\n\
          }\n\
        }\n";

    /// The original #3444 regression must still compile, now retaining the
    /// enclosing scope instead of erasing it. Child reaches E through two
    /// enclosing classes, while Cursor names E in a hierarchy target.
    #[test]
    #[hardwon("#3444: Actual javac inner-class signatures naming enclosing variables must compile")]
    fn inner_class_signature_preserves_enclosing_scope() {
        if let Err(reason) = probe_java_fixture_toolchain() {
            eprintln!(
                "skipping Java artifact producer test: JDK 16+ with `javac` and `jar` is required ({reason})"
            );
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("src/fixture/inner/Outer.java");
        let classes = temp.path().join("classes");
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::create_dir(&classes).unwrap();
        fs::write(&source, INNER_SOURCE).unwrap();
        brokk_bifrost_analysis::test_support::run_command_success(
            Command::new("javac").arg("-d").arg(&classes).arg(&source),
        );
        let jar = temp.path().join("inner.jar");
        brokk_bifrost_analysis::test_support::run_command_success(
            Command::new("jar")
                .current_dir(&classes)
                .arg("cf")
                .arg(&jar)
                .arg("."),
        );

        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(jar, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        assert!(
            production.diagnostics.is_empty(),
            "{:?}",
            production.diagnostics
        );
        let pack = production.pack.as_ref().unwrap();
        compile_pack(pack, &CompilerOptions::default()).unwrap();
        let (types, members) = declarations(pack);
        let declared = |name: &str| {
            types
                .iter()
                .find(|fact| fact.name == name)
                .unwrap_or_else(|| panic!("missing type {name}"))
        };
        let signature = |owner: &str, name: &str| {
            let owner = &declared(owner).id;
            members
                .iter()
                .find(|fact| &fact.owner == owner && fact.name == name)
                .and_then(|fact| fact.signature.as_ref())
                .unwrap_or_else(|| panic!("missing member {name}"))
        };
        let parameters = |signature: &Signature| {
            signature
                .parameters
                .iter()
                .map(|parameter| parameter.r#type.clone())
                .collect::<Vec<_>>()
        };
        let enclosing = TypeRef::TypeParameter {
            name: "E".to_owned(),
        };
        let method = TypeRef::TypeParameter {
            name: "T".to_owned(),
        };
        let child = "fixture.inner.Outer.Accessible.Child";

        // A generic Signature names the source parameters, omitting the synthetic enclosing instance.
        let constructor = signature(child, "<init>");
        assert_eq!(
            parameters(constructor),
            [
                TypeRef::Named {
                    name: "fixture.inner.Outer".to_owned(),
                    arguments: vec![enclosing.clone()],
                    nullable: false
                },
                TypeRef::named("int".to_owned()),
            ]
        );
        assert_eq!(signature(child, "current").returns, Some(enclosing.clone()));
        assert_eq!(signature(child, "element").returns, Some(enclosing.clone()));
        let convert = signature(child, "convert");
        assert_eq!(convert.type_parameters, ["T"]);
        assert_eq!(parameters(convert), [method.clone(), enclosing.clone()]);
        assert_eq!(convert.returns, Some(method));

        let cursor = declared("fixture.inner.Outer.Cursor");
        assert!(cursor.type_parameters.is_empty());
        assert_eq!(
            cursor
                .hierarchy
                .iter()
                .map(|relation| (relation.hierarchy_kind, relation.target.clone()))
                .collect::<Vec<_>>(),
            [(
                HierarchyKind::Implements,
                TypeRef::Named {
                    name: "java.util.Iterator".to_owned(),
                    arguments: vec![enclosing.clone()],
                    nullable: false
                }
            )]
        );
        assert_eq!(
            signature("fixture.inner.Outer.Cursor", "next").returns,
            Some(enclosing)
        );

        assert_eq!(declared("fixture.inner.Outer").type_parameters, ["E"]);
        assert_eq!(
            signature("fixture.inner.Outer", "items").returns,
            Some(TypeRef::Named {
                name: "java.util.List".to_owned(),
                arguments: vec![TypeRef::TypeParameter {
                    name: "E".to_owned()
                }],
                nullable: false,
            })
        );
    }

    #[test]
    fn class_jar_omits_only_proven_irrelevant_local_and_anonymous_classes() {
        if probe_java_fixture_toolchain().is_err() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("Root.java");
        let classes = temp.path().join("classes");
        fs::create_dir(&classes).unwrap();
        fs::write(&source, "package fixture; public class Root { public void f() { class Local {} new Local(); new Runnable() { public void run() {} }; } }").unwrap();
        brokk_bifrost_analysis::test_support::run_command_success(
            Command::new("javac").arg("-d").arg(&classes).arg(&source),
        );
        let package = classes.join("fixture");
        let mut entries: Vec<(String, Vec<u8>)> = fs::read_dir(package)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    format!("fixture/{}", entry.file_name().to_string_lossy()),
                    fs::read(entry.path()).unwrap(),
                )
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let local = entries
            .iter()
            .find(|(name, _)| name.ends_with("Local.class"))
            .unwrap();
        assert!(class_is_local_or_anonymous(&local.1));
        assert!(entries.iter().any(|(name, bytes)| name.contains('$')
            && !name.ends_with("Local.class")
            && class_is_local_or_anonymous(bytes)));
        let local_binary = local.0.strip_suffix(".class").unwrap().to_owned();
        let make_jar = |name: &str, entries: &[(String, Vec<u8>)]| {
            let path = temp.path().join(name);
            let refs: Vec<_> = entries
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
                .collect();
            brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
                &path,
                &refs,
                SimpleFileOptions::default(),
            );
            JavaJarPackProducer.produce_exact_artifact(
                &request(path, ExternalArtifactKind::JavaClassJar),
                &ArtifactProducerLimits::default(),
            )
        };
        let clean = make_jar("clean.jar", &entries);
        assert!(clean.loss_report.exhaustive, "{:?}", clean.diagnostics);
        assert!(clean.loss_report.losses.is_empty());
        let (types, _) = declarations(clean.pack.as_ref().unwrap());
        assert!(types.iter().any(|fact| fact.name == "fixture.Root"));
        assert!(types.iter().all(|fact| !fact.name.contains('$')));

        // A transformer may rename the local class without renaming its true
        // enclosing class or method. Its class-file metadata still proves a
        // local declaration even though the names no longer share a prefix.
        let mut transformed = entries.clone();
        let local = transformed
            .iter_mut()
            .find(|(name, _)| name.ends_with("Local.class"))
            .unwrap();
        let old = b"fixture/Root$1Local";
        let new = b"fixture/Else$1Local";
        assert_eq!(old.len(), new.len());
        let mut replacements = 0;
        for start in 0..=local.1.len().saturating_sub(old.len()) {
            if local.1[start..start + old.len()] == old[..] {
                local.1[start..start + old.len()].copy_from_slice(new);
                replacements += 1;
            }
        }
        assert!(replacements > 0);
        local.0 = "fixture/Else$1Local.class".to_owned();
        assert!(class_is_local_or_anonymous(&local.1));
        assert_eq!(
            class_local_enclosing_method(&local.1),
            Some((
                "fixture/Root".to_owned(),
                Some(("f".to_owned(), "()V".to_owned()))
            ))
        );
        let renamed = make_jar("transformed.jar", &transformed);
        assert_eq!(
            renamed.completeness,
            Completeness::Complete,
            "{:?}",
            renamed.diagnostics
        );
        assert!(renamed.loss_report.exhaustive);
        assert!(renamed.loss_report.losses.is_empty());
        let (types, _) = declarations(renamed.pack.as_ref().unwrap());
        assert!(types.iter().any(|fact| fact.name == "fixture.Root"));
        assert!(types.iter().all(|fact| !fact.name.contains('$')));

        let named = crate::analyzer::jvm::external::test_class_file_bytes(&TestClassFile {
            internal_name: "fixture/Named",
            super_internal_name: &local_binary,
            methods: &[],
            private_nested: false,
        });
        entries.push(("fixture/Named.class".to_owned(), named));
        let referenced = make_jar("referenced.jar", &entries);
        assert!(!referenced.loss_report.exhaustive);
        assert!(
            referenced
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );

        entries.pop();
        entries.push(("fixture/Broken.class".to_owned(), vec![0, 1, 2]));
        let malformed = make_jar("malformed.jar", &entries);
        assert!(!malformed.loss_report.exhaustive);
        assert!(
            malformed
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
    }

    #[test]
    fn enclosing_scope_never_reads_at_zero_or_exact_budget() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("scope.jar");
        let bytes = crate::analyzer::jvm::external::test_class_file_bytes(&TestClassFile {
            internal_name: "p/Outer",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        });
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &path,
            &[("p/Outer.class", bytes.as_slice())],
            SimpleFileOptions::default(),
        );
        for budget in [0, bytes.len() as u64] {
            let mut archive = ZipArchive::new(fs::File::open(&path).unwrap()).unwrap();
            let mut scopes = EnclosingScopeResolver::default();
            scopes.limit_rereads_to(budget);
            assert!(scopes.read_scope("p/Outer", &mut archive, "", 32).is_none());
            assert!(scopes.limit_hit.contains("p/Outer"));
            assert_eq!(scopes.remaining_bytes(), Some(budget));
        }
    }

    #[test]
    fn failed_enclosing_scope_read_charges_decoded_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("crc.jar");
        let data = vec![b'x'; 8192];
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &path,
            &[("p/Outer.class", data.as_slice())],
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
        );
        let mut zip_bytes = fs::read(&path).unwrap();
        let position = zip_bytes
            .windows(data.len())
            .position(|window| window == data.as_slice())
            .unwrap();
        zip_bytes[position] ^= 1;
        let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
        let mut scopes = EnclosingScopeResolver::default();
        scopes.limit_rereads_to(10_000);
        assert!(scopes.read_scope("p/Outer", &mut archive, "", 32).is_none());
        assert!(scopes.failed.contains("p/Outer"));
        assert!(scopes.remaining_bytes().unwrap() < 10_000);
    }

    #[test]
    fn versioned_jar_withholds_nested_but_preserves_unrelated_top_level() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("nested.jar");
        let outer = include_bytes!("fixtures/enclosing-signature/enclosing/Outer.class");
        let inner = include_bytes!("fixtures/enclosing-signature/enclosing/Outer$Inner.class");
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &path,
            &[
                ("enclosing/Outer.class", outer.as_slice()),
                ("enclosing/Outer$Inner.class", inner.as_slice()),
                (
                    "META-INF/versions/17/unrelated/Other.class",
                    outer.as_slice(),
                ),
            ],
            SimpleFileOptions::default(),
        );
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(path, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        assert!(!production.loss_report.exhaustive);
        let (types, _) = declarations(production.pack.as_ref().unwrap());
        assert!(types.iter().any(|fact| fact.name == "enclosing.Outer"));
        assert!(
            !types
                .iter()
                .any(|fact| fact.name == "enclosing.Outer.Inner")
        );
    }

    #[test]
    fn class_jar_leaves_versioned_entries_and_competing_base_open() {
        let temp = tempfile::tempdir().unwrap();
        let bytes = crate::analyzer::jvm::external::test_class_file_bytes(&TestClassFile {
            internal_name: "fixture/Api",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        });
        let base = ("fixture/Api.class", bytes.as_slice());
        let versioned = ("META-INF/versions/17/fixture/Api.class", bytes.as_slice());
        for (name, entries, has_base) in [
            ("base.jar", vec![base], true),
            ("versioned.jar", vec![versioned], false),
            ("both.jar", vec![base, versioned], false),
            ("both-suppressed.jar", vec![base, versioned], false),
            (
                "invalid-versioned.jar",
                vec![
                    base,
                    ("META-INF/versions/17/../Api.class", bytes.as_slice()),
                ],
                false,
            ),
        ] {
            let path = temp.path().join(name);
            brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
                &path,
                &entries,
                SimpleFileOptions::default(),
            );
            let limits = if name == "both-suppressed.jar" {
                ArtifactProducerLimits {
                    max_diagnostics: 0,
                    ..ArtifactProducerLimits::default()
                }
            } else {
                ArtifactProducerLimits::default()
            };
            let production = JavaJarPackProducer.produce_exact_artifact(
                &request(path, ExternalArtifactKind::JavaClassJar),
                &limits,
            );
            if name == "base.jar" {
                assert!(production.loss_report.exhaustive);
                assert!(production.loss_report.losses.is_empty());
            } else {
                assert!(!production.loss_report.exhaustive);
                assert!(
                    production
                        .loss_report
                        .losses
                        .iter()
                        .any(|loss| matches!(loss, ProductionLoss::Unscoped))
                );
                if name == "both-suppressed.jar" {
                    assert!(production.suppressed_diagnostics.total() > 0);
                } else {
                    assert!(
                        production
                            .diagnostics
                            .iter()
                            .any(|diagnostic| diagnostic.code
                                == "java.class.multi_release_unselected")
                    );
                }
            }
            if has_base {
                let (types, _) = declarations(production.pack.as_ref().unwrap());
                assert_eq!(
                    types
                        .iter()
                        .filter(|fact| fact.name == "fixture.Api")
                        .count(),
                    1
                );
                assert!(types.iter().all(|fact| match &fact.locator {
                    Locator::Artifact { symbol, .. } => !symbol.starts_with("META-INF/versions/"),
                    _ => false,
                }));
            } else {
                assert!(production.pack.is_none());
            }
        }
        let other = crate::analyzer::jvm::external::test_class_file_bytes(&TestClassFile {
            internal_name: "fixture/Other",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        });
        for (name, entries) in [
            (
                "unrelated.jar",
                vec![("fixture/Other.class", other.as_slice()), versioned],
            ),
            (
                "shadowed-and-unrelated.jar",
                vec![base, ("fixture/Other.class", other.as_slice()), versioned],
            ),
        ] {
            let path = temp.path().join(name);
            brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
                &path,
                &entries,
                SimpleFileOptions::default(),
            );
            let production = JavaJarPackProducer.produce_exact_artifact(
                &request(path, ExternalArtifactKind::JavaClassJar),
                &ArtifactProducerLimits::default(),
            );
            assert!(!production.loss_report.exhaustive);
            assert!(
                production
                    .loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            );
            let (types, _) = declarations(production.pack.as_ref().unwrap());
            assert!(types.iter().any(|fact| fact.name == "fixture.Other"));
            assert!(!types.iter().any(|fact| fact.name == "fixture.Api"));
        }
    }

    #[test]
    fn class_jar_rejects_classfile_at_a_different_binary_path() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("misnamed.jar");
        let bytes = crate::analyzer::jvm::external::test_class_file_bytes(&TestClassFile {
            internal_name: "p/Outer$Inner",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        });
        assert!(!class_entry_matches_binary(
            "p/Outer/Inner.class",
            &bytes,
            false
        ));
        assert!(class_entry_matches_binary(
            "p/Outer$Inner.class",
            &bytes,
            false
        ));
        assert!(!class_entry_matches_binary(
            "META-INF/versions/17/p/Outer$Inner.class",
            &bytes,
            false
        ));
        assert!(!class_entry_matches_binary(
            "classes/p/Outer$Inner.class",
            &bytes,
            false
        ));
        assert!(class_entry_matches_binary(
            "classes/p/Outer$Inner.class",
            &bytes,
            true
        ));
        assert!(!class_entry_matches_binary(
            "META-INF/versions/17/p/Outer$Inner.class",
            &bytes,
            true
        ));
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            &path,
            &[("p/Outer/Inner.class", bytes.as_slice())],
            SimpleFileOptions::default(),
        );
        let mut archive = ZipArchive::new(fs::File::open(&path).unwrap()).unwrap();
        let mut scopes = EnclosingScopeResolver::default();
        assert!(
            scopes
                .read_scope("p/Outer/Inner", &mut archive, "", 32)
                .is_none()
        );
        assert!(scopes.failed.contains("p/Outer/Inner"));
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(path, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        assert!(!production.loss_report.exhaustive);
        assert!(production.pack.is_none());
    }

    #[test]
    fn class_jar_field_generic_loss_opens_value_inventory() {
        if probe_java_fixture_toolchain().is_err() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let classes = temp.path().join("classes");
        fs::create_dir(&classes).unwrap();
        let source = temp.path().join("Fields.java");
        fs::write(&source, "package fixture; public class Fields { public java.util.List<java.util.List<String>> complex; public String plain; }").unwrap();
        brokk_bifrost_analysis::test_support::run_command_success(
            Command::new("javac").arg("-d").arg(&classes).arg(&source),
        );
        let path = temp.path().join("fields.jar");
        brokk_bifrost_analysis::test_support::run_command_success(
            Command::new("jar")
                .current_dir(&classes)
                .arg("cf")
                .arg(&path)
                .arg("."),
        );
        let limits = ArtifactProducerLimits {
            max_signature_depth: 2,
            ..ArtifactProducerLimits::default()
        };
        let production = JavaJarPackProducer
            .produce_exact_artifact(&request(path, ExternalArtifactKind::JavaClassJar), &limits);
        assert!(!production.loss_report.exhaustive);
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        assert!(
            production
                .diagnostics
                .iter()
                .any(|d| d.code == "java.class.unsupported_field_signature")
        );
        let (types, members) = declarations(production.pack.as_ref().unwrap());
        let owner = types.iter().find(|ty| ty.name == "fixture.Fields").unwrap();
        assert!(!owner.jvm_inventory.as_ref().unwrap().values_complete);
        assert!(
            members
                .iter()
                .any(|member| member.owner == owner.id && member.name == "plain")
        );
        assert!(
            members
                .iter()
                .any(|member| member.owner == owner.id && member.name == "complex")
        );
    }

    #[test]
    fn unreadable_enclosing_generic_scope_is_not_certified_as_empty() {
        use crate::analyzer::jvm::external::{TestClassGenerics, write_test_generic_class_jar};
        let temp = tempfile::tempdir().unwrap();
        let class = TestClassFile {
            internal_name: "fixture/Outer",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        };
        for (label, signature, success) in
            [("plain", None, true), ("invalid", Some("invalid"), false)]
        {
            let path = temp.path().join(format!("{label}.jar"));
            write_test_generic_class_jar(
                &path,
                &[(
                    &class,
                    TestClassGenerics {
                        signature,
                        ..TestClassGenerics::default()
                    },
                )],
            );
            let mut archive = ZipArchive::new(fs::File::open(path).unwrap()).unwrap();
            let mut resolver = EnclosingScopeResolver::default();
            assert_eq!(
                resolver
                    .read_scope("fixture/Outer", &mut archive, "", 64)
                    .is_some(),
                success
            );
            assert_eq!(resolver.has_unread(), !success);
        }
    }

    #[test]
    fn class_jar_semantic_loss_and_compiled_bytes_ignore_display_limits() {
        use crate::analyzer::jvm::external::{TestClassGenerics, write_test_generic_class_jar};
        use brokk_bifrost_semantic_model::analyzer::semantic_model::{
            CompilerOptions, compile_pack,
        };
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("generic.jar");
        let methods = [TestClassMethod {
            name: "f",
            descriptor: "()Ljava/util/List;",
            is_static: false,
        }];
        let class = TestClassFile {
            internal_name: "fixture/Owner",
            super_internal_name: "java/lang/Object",
            methods: &methods,
            private_nested: false,
        };
        write_test_generic_class_jar(
            &path,
            &[(
                &class,
                TestClassGenerics {
                    method_signatures: &["not-a-signature"],
                    ..TestClassGenerics::default()
                },
            )],
        );
        let request = request(path.clone(), ExternalArtifactKind::JavaClassJar);
        let produce = |max_diagnostics, max_diagnostic_message_bytes| {
            JavaJarPackProducer.produce_exact_artifact(
                &request,
                &ArtifactProducerLimits {
                    max_diagnostics,
                    max_diagnostic_message_bytes,
                    ..ArtifactProducerLimits::default()
                },
            )
        };
        let shown = produce(100, 4096);
        let suppressed = produce(0, 4096);
        let byte_capped = produce(100, 1);
        assert!(!shown.diagnostics.is_empty());
        assert!(suppressed.diagnostics.is_empty());
        assert!(suppressed.suppressed_diagnostics.total() > 0);
        for actual in [&suppressed, &byte_capped] {
            assert_eq!(actual.loss_report, shown.loss_report);
            assert_eq!(
                serde_json::to_value(actual.pack.as_ref().unwrap()).unwrap(),
                serde_json::to_value(shown.pack.as_ref().unwrap()).unwrap()
            );
            let left =
                compile_pack(shown.pack.as_ref().unwrap(), &CompilerOptions::default()).unwrap();
            let right =
                compile_pack(actual.pack.as_ref().unwrap(), &CompilerOptions::default()).unwrap();
            assert_eq!(left.manifest_bytes, right.manifest_bytes);
            assert_eq!(left.shards, right.shards);
        }
        assert!(
            shown
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
        let stopped = JavaJarPackProducer.produce_exact_artifact(
            &request,
            &ArtifactProducerLimits {
                max_artifact_bytes: 1,
                max_diagnostics: 0,
                ..ArtifactProducerLimits::default()
            },
        );
        assert!(stopped.pack.is_none());
        assert!(!stopped.loss_report.exhaustive);
        assert!(
            stopped
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
    }

    #[test]
    fn class_jar_method_generic_loss_keeps_the_erased_family_open() {
        use crate::analyzer::jvm::external::{TestClassGenerics, write_test_generic_class_jar};
        let temp = tempfile::tempdir().unwrap();
        let methods = [
            TestClassMethod {
                name: "complex",
                descriptor: "()Ljava/util/List;",
                is_static: false,
            },
            TestClassMethod {
                name: "plain",
                descriptor: "()Ljava/lang/String;",
                is_static: false,
            },
        ];
        let class = TestClassFile {
            internal_name: "fixture/Methods",
            super_internal_name: "java/lang/Object",
            methods: &methods,
            private_nested: false,
        };
        for (label, signature, depth, expected_complete, max_diagnostics) in [
            ("malformed", "not-a-signature", 64, false, 100),
            (
                "too-deep",
                "()Ljava/util/List<Ljava/util/List<Ljava/lang/String;>;>;",
                2,
                false,
                100,
            ),
            ("suppressed", "not-a-signature", 64, false, 0),
            (
                "valid",
                "()Ljava/util/List<Ljava/lang/String;>;",
                64,
                true,
                100,
            ),
        ] {
            let path = temp.path().join(format!("{label}.jar"));
            write_test_generic_class_jar(
                &path,
                &[(
                    &class,
                    TestClassGenerics {
                        method_signatures: &[signature],
                        ..TestClassGenerics::default()
                    },
                )],
            );
            let limits = ArtifactProducerLimits {
                max_signature_depth: depth,
                max_diagnostics,
                ..ArtifactProducerLimits::default()
            };
            let production = JavaJarPackProducer.produce_exact_artifact(
                &request(path, ExternalArtifactKind::JavaClassJar),
                &limits,
            );
            let (types, members) = declarations(production.pack.as_ref().unwrap());
            let owner = types
                .iter()
                .find(|ty| ty.name == "fixture.Methods")
                .unwrap();
            let complex = members
                .iter()
                .find(|member| member.owner == owner.id && member.name == "complex")
                .unwrap();
            let plain = members
                .iter()
                .find(|member| member.owner == owner.id && member.name == "plain")
                .unwrap();
            assert_eq!(
                complex.callable_family_complete, expected_complete,
                "{label}"
            );
            assert!(
                plain.callable_family_complete,
                "descriptor-only method must remain complete: {label}"
            );
            assert_eq!(
                owner.jvm_inventory.as_ref().unwrap().callables_complete,
                expected_complete,
                "{label}"
            );
            if expected_complete {
                assert!(
                    production.diagnostics.is_empty(),
                    "{:?}",
                    production.diagnostics
                );
            } else {
                assert!(!production.loss_report.exhaustive);
                assert!(
                    production
                        .loss_report
                        .losses
                        .iter()
                        .any(|loss| matches!(loss, ProductionLoss::Unscoped))
                );
                assert!(
                    production
                        .diagnostics
                        .iter()
                        .any(|d| d.code == "java.class.unsupported_method_signature")
                        || production.suppressed_diagnostics.total() > 0
                );
            }
        }
    }

    #[test]
    fn class_signature_must_match_the_entire_erased_parent_list() {
        use crate::analyzer::jvm::external::{TestClassGenerics, write_test_generic_class_jar};
        let temp = tempfile::tempdir().unwrap();
        let a_methods = [TestClassMethod {
            name: "overload",
            descriptor: "()Ljava/lang/String;",
            is_static: false,
        }];
        let b_methods = [TestClassMethod {
            name: "overload",
            descriptor: "(I)Ljava/lang/String;",
            is_static: false,
        }];
        let a = TestClassFile {
            internal_name: "fixture/A",
            super_internal_name: "java/lang/Object",
            methods: &a_methods,
            private_nested: false,
        };
        let b = TestClassFile {
            internal_name: "fixture/B",
            super_internal_name: "java/lang/Object",
            methods: &b_methods,
            private_nested: false,
        };
        let child = TestClassFile {
            internal_name: "fixture/Child",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        };
        let full = ["fixture/A", "fixture/B"];
        let duplicate = ["fixture/A", "fixture/A"];
        let package_lookalike = ["fixture/Outer/Inner"];
        let cases: &[(&str, &[&str], &str, bool)] = &[
            (
                "valid",
                &full,
                "Ljava/lang/Object;Lfixture/A;Lfixture/B;",
                true,
            ),
            (
                "duplicate_signature",
                &full,
                "Ljava/lang/Object;Lfixture/A;Lfixture/A;",
                false,
            ),
            (
                "missing_interface",
                &full,
                "Ljava/lang/Object;Lfixture/A;",
                false,
            ),
            (
                "wrong_superclass",
                &full,
                "Lfixture/A;Lfixture/A;Lfixture/B;",
                false,
            ),
            (
                "swapped_interfaces",
                &full,
                "Ljava/lang/Object;Lfixture/B;Lfixture/A;",
                false,
            ),
            (
                "duplicate_header",
                &duplicate,
                "Ljava/lang/Object;Lfixture/A;Lfixture/A;",
                false,
            ),
            (
                "nested_name_is_not_package_name",
                &package_lookalike,
                "Ljava/lang/Object;Lfixture/Outer.Inner;",
                false,
            ),
        ];
        for (label, interfaces, signature, complete) in cases {
            let path = temp.path().join(format!("{label}.jar"));
            write_test_generic_class_jar(
                &path,
                &[
                    (
                        &a,
                        TestClassGenerics {
                            is_interface: true,
                            ..TestClassGenerics::default()
                        },
                    ),
                    (
                        &b,
                        TestClassGenerics {
                            is_interface: true,
                            ..TestClassGenerics::default()
                        },
                    ),
                    (
                        &child,
                        TestClassGenerics {
                            interfaces,
                            signature: Some(signature),
                            ..TestClassGenerics::default()
                        },
                    ),
                ],
            );
            let production = JavaJarPackProducer.produce_exact_artifact(
                &request(path, ExternalArtifactKind::JavaClassJar),
                &ArtifactProducerLimits::default(),
            );
            let (types, members) = declarations(production.pack.as_ref().unwrap());
            let owner = types.iter().find(|ty| ty.name == "fixture.Child").unwrap();
            let inventory = owner.jvm_inventory.as_ref().unwrap();
            assert_eq!(
                inventory.supertypes_complete, *complete,
                "{label}: {inventory:?}"
            );
            assert!(members.iter().any(|member| member.name == "overload"
                && member.owner == types.iter().find(|ty| ty.name == "fixture.B").unwrap().id));
            if *complete {
                assert_eq!(inventory.supertypes.len(), 3, "{label}");
                assert_eq!(owner.hierarchy.len(), 2, "{label}");
            } else {
                assert!(!production.loss_report.exhaustive, "{label}");
                assert!(owner.hierarchy.is_empty(), "{label}: {:?}", owner.hierarchy);
                assert!(
                    inventory.supertypes.is_empty(),
                    "{label}: {:?}",
                    inventory.supertypes
                );
                assert!(
                    production
                        .diagnostics
                        .iter()
                        .any(|diagnostic| diagnostic.code == "java.class.unsupported_signature"),
                    "{label}: {:?}",
                    production.diagnostics
                );
            }
        }
    }

    #[test]
    fn malformed_inner_class_cycles_and_excessive_depth_fail_closed() {
        fn utf8(pool: &mut Vec<u8>, next: &mut u16, value: &str) -> u16 {
            let index = *next;
            *next += 1;
            pool.push(1);
            pool.extend_from_slice(&(value.len() as u16).to_be_bytes());
            pool.extend_from_slice(value.as_bytes());
            index
        }
        fn class(pool: &mut Vec<u8>, next: &mut u16, value: &str) -> u16 {
            let name = utf8(pool, next, value);
            let index = *next;
            *next += 1;
            pool.push(7);
            pool.extend_from_slice(&name.to_be_bytes());
            index
        }
        fn fixture(depth: usize, cycle: bool) -> Vec<u8> {
            let mut pool = Vec::new();
            let mut next = 1;
            let child = class(&mut pool, &mut next, "fixture/Child");
            let classes = (0..=depth)
                .map(|i| class(&mut pool, &mut next, &format!("p/T{i}")))
                .collect::<Vec<_>>();
            let names = (0..depth)
                .map(|i| utf8(&mut pool, &mut next, &format!("T{i}")))
                .collect::<Vec<_>>();
            let attribute = utf8(&mut pool, &mut next, "InnerClasses");
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&0xCAFEBABEu32.to_be_bytes());
            bytes.extend_from_slice(&0u16.to_be_bytes());
            bytes.extend_from_slice(&52u16.to_be_bytes());
            bytes.extend_from_slice(&next.to_be_bytes());
            bytes.extend_from_slice(&pool);
            bytes.extend_from_slice(&0x0021u16.to_be_bytes());
            bytes.extend_from_slice(&child.to_be_bytes());
            bytes.extend_from_slice(&classes[0].to_be_bytes());
            bytes.extend_from_slice(&0u16.to_be_bytes()); // interfaces
            bytes.extend_from_slice(&0u16.to_be_bytes()); // fields
            bytes.extend_from_slice(&0u16.to_be_bytes()); // methods
            bytes.extend_from_slice(&1u16.to_be_bytes()); // class attributes
            bytes.extend_from_slice(&attribute.to_be_bytes());
            bytes.extend_from_slice(&(2u32 + 8 * depth as u32).to_be_bytes());
            bytes.extend_from_slice(&(depth as u16).to_be_bytes());
            for i in 0..depth {
                bytes.extend_from_slice(&classes[i].to_be_bytes());
                let outer = if cycle && i + 1 == depth {
                    classes[0]
                } else {
                    classes[i + 1]
                };
                bytes.extend_from_slice(&outer.to_be_bytes());
                bytes.extend_from_slice(&names[i].to_be_bytes());
                bytes.extend_from_slice(&0x0001u16.to_be_bytes());
            }
            bytes
        }
        let limits = ArtifactProducerLimits::default();
        for (depth, cycle) in [(1, true), (2, true), (257, false)] {
            let bytes = fixture(depth, cycle);
            let parsed = brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::class_file::parse(&bytes).unwrap();
            assert!(!binary_enclosing_metadata_valid(&parsed));
            assert!(BinaryEnclosingNames::new(&parsed).is_none());
            assert!(binary_hierarchy_evidence(&bytes).is_none());
            assert!(class_declared_identity("fixture/Valid.class", &bytes).is_none());
            assert!(class_exact_enclosing(&bytes).is_none());
            assert!(class_exact_raw_enclosing(&bytes).is_none());
            let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
            let mut remaining = limits.max_records;
            let mut truncated = false;
            assert!(matches!(
                class_api_type(
                    "test.jar",
                    "fixture/Child.class",
                    &bytes,
                    &mut |_| Some(Vec::new()),
                    limits.max_signature_depth,
                    &mut remaining,
                    &mut truncated,
                    &mut diagnostics
                ),
                ClassEntryResult::Invalid
            ));
        }
        let valid = fixture(2, false);
        let parsed =
            brokk_bifrost_semantic_model::analyzer::semantic_model::classfile::class_file::parse(
                &valid,
            )
            .unwrap();
        assert!(binary_enclosing_metadata_valid(&parsed));
        assert!(binary_hierarchy_evidence(&valid).is_some());
    }

    #[test]
    #[hardwon(
        "#13100: binary enum recorded raw Enum plus Enum<Owner>, preventing supertype certification"
    )]
    fn binary_enum_inventory_has_one_parameterized_superclass() {
        let fixture = java_fixture!();
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(
                fixture.class_jar.clone(),
                ExternalArtifactKind::JavaClassJar,
            ),
            &ArtifactProducerLimits::default(),
        );
        let (types, _) = declarations(production.pack.as_ref().unwrap());
        let owner = types
            .iter()
            .find(|ty| ty.name == "fixture.api.Flavor")
            .unwrap();
        let inventory = owner.jvm_inventory.as_ref().unwrap();
        assert!(inventory.types_complete);
        assert!(inventory.supertypes_complete, "{inventory:?}");
        let parents: Vec<_> = inventory
            .supertypes
            .iter()
            .filter(|edge| edge.hierarchy_kind == HierarchyKind::Extends)
            .collect();
        assert_eq!(parents.len(), 1, "{parents:?}");
        assert!(
            matches!(&parents[0].target,
                TypeRef::Named { name, arguments, .. } if name == "java.lang.Enum"
                    && arguments.len() == 1
                    && matches!(&arguments[0], TypeRef::Named { name, arguments, .. } if name == "fixture.api.Flavor" && arguments.is_empty())
            ),
            "{:?}",
            parents[0]
        );
    }

    #[test]
    fn interface_signature_accounts_for_implicit_object_superclass() {
        use crate::analyzer::jvm::external::{TestClassGenerics, write_test_generic_class_jar};
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("interface.jar");
        let parent = TestClassFile {
            internal_name: "fixture/Parent",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        };
        let child = TestClassFile {
            internal_name: "fixture/Child",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        };
        write_test_generic_class_jar(
            &path,
            &[
                (
                    &parent,
                    TestClassGenerics {
                        is_interface: true,
                        ..TestClassGenerics::default()
                    },
                ),
                (
                    &child,
                    TestClassGenerics {
                        is_interface: true,
                        interfaces: &["fixture/Parent"],
                        signature: Some("Ljava/lang/Object;Lfixture/Parent;"),
                        ..TestClassGenerics::default()
                    },
                ),
            ],
        );
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(path, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        let (types, _) = declarations(production.pack.as_ref().unwrap());
        let child = types.iter().find(|ty| ty.name == "fixture.Child").unwrap();
        let inventory = child.jvm_inventory.as_ref().unwrap();
        assert!(inventory.supertypes_complete);
        assert_eq!(inventory.supertypes.len(), 2);
        assert!(
            matches!(&inventory.supertypes[0].target, TypeRef::Named { name, .. } if name == "java.lang.Object")
        );
        assert_eq!(child.hierarchy.len(), 1);
    }

    #[test]
    fn java_archives_refuse_duplicate_raw_entry_names() {
        let temp = tempfile::tempdir().unwrap();
        let class = crate::analyzer::jvm::external::test_class_file_bytes(&TestClassFile {
            internal_name: "fixture/A",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        });
        let source = b"package fixture; public class A {}";
        for (kind, first, second, data) in [
            (
                ExternalArtifactKind::JavaClassJar,
                "fixture/A.class",
                "fixture/B.class",
                class.as_slice(),
            ),
            (
                ExternalArtifactKind::JavaSourceJar,
                "fixture/A.java",
                "fixture/B.java",
                source.as_slice(),
            ),
        ] {
            let unique = temp
                .path()
                .join(format!("unique-{}", first.ends_with("class")));
            brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
                &unique,
                &[(first, data)],
                SimpleFileOptions::default(),
            );
            let result = JavaJarPackProducer
                .produce_exact_artifact(&request(unique, kind), &ArtifactProducerLimits::default());
            assert!(result.pack.is_some(), "{:?}", result.diagnostics);

            let duplicate = temp
                .path()
                .join(format!("duplicate-{}", first.ends_with("class")));
            brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
                &duplicate,
                &[(first, data), (second, data)],
                SimpleFileOptions::default(),
            );
            let mut zip_bytes = fs::read(&duplicate).unwrap();
            let mut replacements = 0;
            for position in 0..=zip_bytes.len() - second.len() {
                if &zip_bytes[position..position + second.len()] == second.as_bytes() {
                    zip_bytes[position..position + first.len()].copy_from_slice(first.as_bytes());
                    replacements += 1;
                }
            }
            assert_eq!(replacements, 2, "both local and central paths must collide");
            assert_eq!(zip_directory_declared_entries(&zip_bytes), Some(2));
            assert_eq!(ZipArchive::new(Cursor::new(&zip_bytes)).unwrap().len(), 1);
            fs::write(&duplicate, zip_bytes).unwrap();
            let result = JavaJarPackProducer.produce_exact_artifact(
                &request(duplicate, kind),
                &ArtifactProducerLimits::default(),
            );
            assert!(result.pack.is_none());
            assert!(!result.loss_report.exhaustive);
            assert!(
                result
                    .loss_report
                    .losses
                    .iter()
                    .any(|loss| matches!(loss, ProductionLoss::Unscoped))
            );
        }
    }

    #[test]
    #[hardwon("#21134: external nested hierarchy names need referencing-class evidence")]
    fn class_jar_external_nested_hierarchy_requires_complete_inner_chain() {
        use crate::analyzer::jvm::external::{TestClassAccess, test_class_file_bytes_with_access};
        use std::io::Write;

        type Link<'a> = (&'a str, Option<&'a str>, Option<&'a str>);
        fn bytes(
            target: &str,
            links: &[Link<'_>],
            duplicate_interface: bool,
            split_attributes: bool,
        ) -> Vec<u8> {
            let class = TestClassFile {
                internal_name: "fixture/Child",
                super_internal_name: "java/lang/Object",
                methods: &[],
                private_nested: false,
            };
            let interfaces = if duplicate_interface {
                vec![target, target]
            } else {
                vec![target]
            };
            let mut bytes = test_class_file_bytes_with_access(
                &class,
                TestClassAccess {
                    class: 0x0021,
                    methods: &[],
                    interfaces: &interfaces,
                },
            );
            if links.is_empty() {
                return bytes;
            }
            let count = u16::from_be_bytes([bytes[8], bytes[9]]);
            let mut next = count;
            let mut constants = Vec::new();
            fn utf8(out: &mut Vec<u8>, next: &mut u16, s: &str) -> u16 {
                let index = *next;
                *next += 1;
                out.push(1);
                out.extend_from_slice(&(s.len() as u16).to_be_bytes());
                out.extend_from_slice(s.as_bytes());
                index
            }
            fn class_constant(out: &mut Vec<u8>, next: &mut u16, s: &str) -> u16 {
                let name = utf8(out, next, s);
                let index = *next;
                *next += 1;
                out.push(7);
                out.extend_from_slice(&name.to_be_bytes());
                index
            }
            let attribute = utf8(&mut constants, &mut next, "InnerClasses");
            let records: Vec<_> = links
                .iter()
                .map(|(inner, outer, simple)| {
                    let inner = class_constant(&mut constants, &mut next, inner);
                    let outer = outer.map_or(0, |s| class_constant(&mut constants, &mut next, s));
                    let simple = simple.map_or(0, |s| utf8(&mut constants, &mut next, s));
                    (inner, outer, simple)
                })
                .collect();
            let offset = bytes.len() - 14 - interfaces.len() * 2;
            bytes.splice(offset..offset, constants);
            bytes[8..10].copy_from_slice(&next.to_be_bytes());
            let end = bytes.len();
            let groups: Vec<&[(u16, u16, u16)]> = if split_attributes {
                vec![&records[..1], &records[1..]]
            } else {
                vec![&records]
            };
            bytes[end - 2..].copy_from_slice(&(groups.len() as u16).to_be_bytes());
            for group in groups {
                bytes.extend_from_slice(&attribute.to_be_bytes());
                bytes.extend_from_slice(&(2u32 + 8 * group.len() as u32).to_be_bytes());
                bytes.extend_from_slice(&(group.len() as u16).to_be_bytes());
                for &(inner, outer, simple) in group {
                    for value in [inner, outer, simple, 1] {
                        bytes.extend_from_slice(&value.to_be_bytes());
                    }
                }
            }
            bytes
        }
        let map = [("java/util/Map$Entry", Some("java/util/Map"), Some("Entry"))];
        let chain = [
            (
                "org/eclipse/jetty/server/Handler$Abstract$NonBlocking",
                Some("org/eclipse/jetty/server/Handler$Abstract"),
                Some("NonBlocking"),
            ),
            (
                "org/eclipse/jetty/server/Handler$Abstract",
                Some("org/eclipse/jetty/server/Handler"),
                Some("Abstract"),
            ),
        ];
        let package_dollar = [
            (
                "com/example$api/Outer$Middle$Inner",
                Some("com/example$api/Outer$Middle"),
                Some("Inner"),
            ),
            (
                "com/example$api/Outer$Middle",
                Some("com/example$api/Outer"),
                Some("Middle"),
            ),
        ];
        let trailing_root = [("p/$Inner", Some("p/"), Some("Inner"))];
        let empty_root = [("$Inner", Some(""), Some("Inner"))];
        let dollar = [("p/Outer$A$B", Some("p/Outer"), Some("A$B"))];
        let invalid_prefix = [("p/Outer$extra/Inner", Some("p/Outer"), Some("extra/Inner"))];
        let invalid_middle = [("p/Outer$Inner/Name", Some("p/Outer"), Some("Inner/Name"))];
        let local = [("p/Outer$Local", None, Some("Local"))];
        let anonymous = [("p/Outer$1", Some("p/Outer"), None)];
        let contradiction = [("p/Outer$Inner", Some("p/Outer"), Some("Wrong"))];
        let duplicate = [
            ("p/Outer$Inner", Some("p/Outer"), Some("Inner")),
            ("p/Outer$Inner", Some("p/Outer"), Some("Inner")),
        ];
        let cases: &[(&str, &str, &[Link<'_>], bool, bool)] = &[
            ("map", "java/util/Map$Entry", &map, false, true),
            (
                "chain",
                "org/eclipse/jetty/server/Handler$Abstract$NonBlocking",
                &chain,
                false,
                true,
            ),
            ("dollar_simple", "p/Outer$A$B", &dollar, false, true),
            (
                "dollar_package",
                "com/example$api/Outer$Middle$Inner",
                &package_dollar,
                false,
                true,
            ),
            (
                "split_attributes",
                "com/example$api/Outer$Middle$Inner",
                &package_dollar,
                false,
                false,
            ),
            ("trailing_root", "p/$Inner", &trailing_root, false, false),
            ("empty_root", "$Inner", &empty_root, false, false),
            (
                "missing_intermediate",
                "org/eclipse/jetty/server/Handler$Abstract$NonBlocking",
                &chain[..1],
                false,
                false,
            ),
            ("omitted", "java/util/Map$Entry", &[], false, false),
            ("literal_dollar", "p/Literal$Name", &[], false, false),
            (
                "invalid_prefix",
                "p/Outer$extra/Inner",
                &invalid_prefix,
                false,
                false,
            ),
            (
                "invalid_middle",
                "p/Outer$Inner/Name",
                &invalid_middle,
                false,
                false,
            ),
            ("local", "p/Outer$Local", &local, false, false),
            ("anonymous", "p/Outer$1", &anonymous, false, false),
            (
                "contradictory",
                "p/Outer$Inner",
                &contradiction,
                false,
                false,
            ),
            ("duplicate", "p/Outer$Inner", &duplicate, false, false),
            ("collision", "java/util/Map$Entry", &map, true, false),
        ];
        let temp = tempfile::tempdir().unwrap();
        for (label, target, links, collision, complete) in cases {
            let path = temp.path().join(format!("{label}.jar"));
            let mut jar = zip::ZipWriter::new(fs::File::create(&path).unwrap());
            jar.start_file(
                "fixture/Child.class",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            jar.write_all(&bytes(
                target,
                links,
                *collision,
                *label == "split_attributes",
            ))
            .unwrap();
            jar.finish().unwrap();
            let production = JavaJarPackProducer.produce_exact_artifact(
                &request(path, ExternalArtifactKind::JavaClassJar),
                &ArtifactProducerLimits::default(),
            );
            if let Some(pack) = &production.pack {
                let (types, _) = declarations(pack);
                if let Some(owner) = types.iter().find(|fact| fact.name == "fixture.Child") {
                    assert_eq!(
                        owner.jvm_inventory.as_ref().unwrap().supertypes_complete,
                        *complete,
                        "{label}"
                    );
                    let expected = match *label {
                        "map" => Some("java.util.Map.Entry"),
                        "chain" => Some("org.eclipse.jetty.server.Handler.Abstract.NonBlocking"),
                        "dollar_simple" => Some("p.Outer.A$B"),
                        "dollar_package" => Some("com.example$api.Outer.Middle.Inner"),
                        _ => None,
                    };
                    if let Some(expected) = expected {
                        assert!(owner.jvm_inventory.as_ref().unwrap().supertypes.iter().any(
                            |edge| matches!(&edge.target, TypeRef::Named { name, .. } if name == expected)
                        ), "{label}");
                    }
                } else {
                    assert!(!complete, "{label}");
                }
            } else {
                assert!(!complete, "{label}");
            }
            if matches!(
                *label,
                "omitted"
                    | "invalid_prefix"
                    | "invalid_middle"
                    | "split_attributes"
                    | "trailing_root"
                    | "empty_root"
            ) {
                assert_eq!(production.completeness, Completeness::Partial);
            }
            assert_eq!(
                production.loss_report.exhaustive, *complete,
                "{label}: {:?}",
                production.diagnostics
            );
        }
    }

    #[test]
    fn class_jar_enumerates_external_parent_without_claiming_a_binding() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("external-parent.jar");
        write_test_class_jar(
            &path,
            &[TestClassFile {
                internal_name: "fixture/Child",
                super_internal_name: "missing/Parent",
                methods: &[],
                private_nested: false,
            }],
        );
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(path, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        assert!(production.loss_report.exhaustive);
        assert!(production.loss_report.losses.is_empty());
        let (types, _) = declarations(production.pack.as_ref().unwrap());
        let owner = types
            .iter()
            .find(|fact| fact.name == "fixture.Child")
            .unwrap();
        let inventory = owner.jvm_inventory.as_ref().unwrap();
        assert!(inventory.supertypes_complete);
        assert!(inventory.supertypes.iter().any(|edge| matches!(
            &edge.target, TypeRef::Named { name, .. } if name == "missing.Parent"
        )));
        let dollar_path = temp.path().join("dollar-parent.jar");
        write_test_class_jar(
            &dollar_path,
            &[TestClassFile {
                internal_name: "fixture/Child",
                super_internal_name: "missing/Outer$Inner",
                methods: &[],
                private_nested: false,
            }],
        );
        let dollar = JavaJarPackProducer.produce_exact_artifact(
            &request(dollar_path, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        let (types, _) = declarations(dollar.pack.as_ref().unwrap());
        let inventory = types
            .iter()
            .find(|fact| fact.name == "fixture.Child")
            .unwrap()
            .jvm_inventory
            .as_ref()
            .unwrap();
        assert!(!inventory.supertypes_complete);
        assert!(inventory.supertypes.iter().any(|edge| matches!(
            &edge.target, TypeRef::Named { name, .. } if name == "missing.Outer$Inner"
        )));
    }

    #[test]
    fn class_jar_record_loss_never_claims_exhaustive_inventory() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("limited.jar");
        write_test_class_jar(
            &path,
            &[TestClassFile {
                internal_name: "fixture/Child",
                super_internal_name: "java/lang/Object",
                methods: &[],
                private_nested: false,
            }],
        );
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(path, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits {
                max_records: 0,
                max_diagnostics: 0,
                ..ArtifactProducerLimits::default()
            },
        );
        assert!(!production.loss_report.exhaustive);
        assert!(
            production
                .loss_report
                .losses
                .iter()
                .any(|loss| matches!(loss, ProductionLoss::Unscoped))
        );
    }

    #[test]
    fn class_jar_retains_only_exact_reachable_hidden_ancestors() {
        if probe_java_fixture_toolchain().is_err() {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("Public.java");
        let classes = temp.path().join("classes");
        fs::create_dir(&classes).unwrap();
        fs::write(&source, r#"
            package fixture;
            class Base { public void inherited() {} }
            class Hidden { static class Nested extends Base { public Nested self() { return this; } } }
            class Unrelated {}
            public class Public extends Hidden.Nested { public Hidden.Nested get() { return null; } public Public self() { return this; } public static class Child extends Public {} }
        "#).unwrap();
        brokk_bifrost_analysis::test_support::run_command_success(
            Command::new("javac").arg("-d").arg(&classes).arg(&source),
        );
        let jar = temp.path().join("fixture.jar");
        brokk_bifrost_analysis::test_support::run_command_success(
            Command::new("jar")
                .current_dir(&classes)
                .arg("cf")
                .arg(&jar)
                .arg("."),
        );
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(jar, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        assert!(production.loss_report.exhaustive);
        assert!(production.loss_report.losses.is_empty());
        let (types, members) = declarations(production.pack.as_ref().unwrap());
        let public = types.iter().find(|ty| ty.name == "fixture.Public").unwrap();
        let child = types
            .iter()
            .find(|ty| ty.name == "fixture.Public.Child")
            .unwrap();
        assert!(child.hierarchy.iter().any(|edge| matches!(
            &edge.target, TypeRef::Declared { id, .. } if id == &public.id
        )));
        assert!(child.jvm_inventory.as_ref().unwrap().supertypes_complete);
        let hidden = types
            .iter()
            .find(|ty| ty.name == "fixture.Hidden.Nested")
            .unwrap();
        let base = types.iter().find(|ty| ty.name == "fixture.Base").unwrap();
        let base_inventory = base.jvm_inventory.as_ref().unwrap();
        assert!(base_inventory.supertypes_complete);
        assert!(base_inventory.supertypes.iter().any(|edge| matches!(
            &edge.target, TypeRef::Named { name, .. } if name == "java.lang.Object"
        )));
        let marker = hidden.jvm_hierarchy_only.as_ref().unwrap();
        assert_eq!(marker.package, "fixture");
        assert_eq!(marker.enclosing, ["Hidden"]);
        assert!(public.hierarchy.iter().any(|edge| matches!(
            &edge.target, TypeRef::Declared { id, .. } if id == &hidden.id
        )));
        assert!(hidden.hierarchy.iter().any(|edge| matches!(
            &edge.target, TypeRef::Declared { id, .. } if id == &base.id
        )));
        assert!(
            members
                .iter()
                .any(|member| member.owner == base.id && member.name == "inherited")
        );
        let self_method = members
            .iter()
            .find(|member| member.owner == hidden.id && member.name == "self")
            .unwrap();
        assert!(
            matches!(self_method.signature.as_ref().and_then(|s| s.returns.as_ref()),
            Some(TypeRef::Declared { id, .. }) if id == &hidden.id)
        );
        let public_method = members
            .iter()
            .find(|member| member.owner == public.id && member.name == "get")
            .unwrap();
        assert!(
            matches!(public_method.signature.as_ref().and_then(|s| s.returns.as_ref()),
            Some(TypeRef::Named { name, .. }) if name == "fixture.Hidden.Nested")
        );
        let public_self = members
            .iter()
            .find(|member| member.owner == public.id && member.name == "self")
            .unwrap();
        assert!(
            matches!(public_self.signature.as_ref().and_then(|s| s.returns.as_ref()),
            Some(TypeRef::Declared { id, .. }) if id == &public.id)
        );
        assert!(!types.iter().any(|ty| ty.name == "fixture.Unrelated"));
    }

    /// Produce one class jar and return its declarations plus the compiled
    /// result, so a member-identity test states both halves of the contract:
    /// the ids are distinct and the sealed pack still compiles.
    fn class_jar_declarations(
        entries: &[(
            &TestClassFile<'_>,
            crate::analyzer::jvm::external::TestClassGenerics<'_>,
        )],
    ) -> (Vec<TypeFact>, Vec<MemberFact>) {
        use crate::analyzer::jvm::external::write_test_generic_class_jar;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("bounds.jar");
        write_test_generic_class_jar(&path, entries);
        let production = JavaJarPackProducer.produce_exact_artifact(
            &request(path, ExternalArtifactKind::JavaClassJar),
            &ArtifactProducerLimits::default(),
        );
        let pack = production.pack.as_ref().unwrap_or_else(|| {
            panic!(
                "class jar producer must return a pack: {:?}",
                production.diagnostics
            )
        });
        compile_pack(pack, &CompilerOptions::default())
            .unwrap_or_else(|errors| panic!("pack compilation failed: {errors:#?}"));
        let (types, members) = declarations(pack);
        (types.to_vec(), members.to_vec())
    }

    fn member_ids(members: &[MemberFact], owner: &str, name: &str) -> Vec<String> {
        let mut ids = members
            .iter()
            .filter(|member| member.name == name)
            .filter(|member| {
                // Owner ids are stable per type name, so match on the produced
                // type fact name through the caller's owner id.
                member.owner == owner
            })
            .map(|member| member.id.clone())
            .collect::<Vec<_>>();
        ids.sort();
        ids
    }

    fn source_self_return(complete: bool, nested: bool) -> (TypeFact, MemberFact) {
        let (name, package, module, source, method, enclosing) = if nested {
            (
                "java.net.http.HttpRequest.Builder",
                "java.net.http",
                "java.net.http",
                "package java.net.http; public class HttpRequest { public static class Builder { public Builder uri() { return this; } } }",
                "uri",
                vec!["HttpRequest".to_owned()],
            )
        } else {
            (
                "javax.xml.parsers.DocumentBuilderFactory",
                "javax.xml.parsers",
                "java.xml",
                "package javax.xml.parsers; public abstract class DocumentBuilderFactory { public static DocumentBuilderFactory newInstance() { return null; } }",
                "newInstance",
                Vec::new(),
            )
        };
        let entry = SourceHierarchyType {
            is_static: false,
            type_kind: TypeKind::Class,
            module: module.to_owned(),
            package: package.to_owned(),
            enclosing,
            visibility: Visibility::Public,
        };
        let map = [(name.to_owned(), vec![entry])].into_iter().collect();
        let names = [name.to_owned()].into_iter().collect();
        let packages = [package.to_owned()].into_iter().collect();
        let inventory = SourceHierarchyInventory {
            modules_by_name: &map,
            indexed_packages: &packages,
            graph: None,
            graph_required: false,
            names_complete: true,
            complete,
            current_module: module.to_owned(),
        };
        let limits = ArtifactProducerLimits::default();
        let mut diagnostics = BoundedProducerDiagnostics::new(&limits);
        let mut remaining = limits.max_records;
        let mut exhausted = false;
        let declarations = source_api_types_with_hidden(
            "javax/xml/parsers/DocumentBuilderFactory.java",
            source,
            &names,
            limits.max_signature_depth,
            &mut remaining,
            &mut exhausted,
            &mut diagnostics,
            true,
            Some(&inventory),
            None,
        );
        let (types, members) = java_api_facts(declarations, limits.max_records, &mut diagnostics);
        let owner = types.into_iter().find(|ty| ty.name == name).unwrap();
        let member = members
            .into_iter()
            .find(|m| m.owner == owner.id && m.name == method)
            .unwrap();
        (owner, member)
    }

    #[test]
    #[hardwon("#22041: certified source self-returns changed released JDK member ids")]
    fn certified_self_return_preserves_released_jdk_member_id() {
        let (owner, member) = source_self_return(true, false);
        assert!(
            matches!(member.signature.as_ref().unwrap().returns.as_ref(), Some(TypeRef::Declared { id, .. }) if id == &owner.id)
        );
        assert_eq!(
            member.id,
            "member.1808fd13866afab1832f7b11dbe7f89ae53b222549f66732aee3a3f6576cfe85"
        );
    }

    #[test]
    #[hardwon("#22041: self-return certification changed source member identity")]
    fn self_return_member_id_does_not_depend_on_certification() {
        for nested in [false, true] {
            let (owner, certified) = source_self_return(true, nested);
            let (_, uncertified) = source_self_return(false, nested);
            assert!(
                matches!(certified.signature.as_ref().unwrap().returns.as_ref(), Some(TypeRef::Declared { id, .. }) if id == &owner.id)
            );
            assert!(
                matches!(uncertified.signature.as_ref().unwrap().returns.as_ref(), Some(TypeRef::Named { name, .. }) if name == &owner.name)
            );
            assert_eq!(certified.id, uncertified.id);
        }
    }

    /// #19009: `Args.notEmpty(T, String): T` in docker-java-transport-zerodep is
    /// declared twice, once with `T extends CharSequence` and once with an
    /// unbounded `T`. The erased descriptors differ, but the generic signatures
    /// both write `TT;`, so the member identity -- which folded in generic arity
    /// and parameter types but not bounds -- gave both overloads one id and
    /// sealed pack compilation rejected the whole jar.
    #[test]
    #[hardwon(
        "#19009: bound-only method overloads shared one stable member id, so pack validation rejected every declaration of the jar"
    )]
    fn bound_only_method_overloads_keep_distinct_member_ids() {
        use crate::analyzer::jvm::external::TestClassGenerics;
        let methods = [
            TestClassMethod {
                name: "notEmpty",
                descriptor: "(Ljava/lang/CharSequence;Ljava/lang/String;)Ljava/lang/CharSequence;",
                is_static: true,
            },
            TestClassMethod {
                name: "notEmpty",
                descriptor: "(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/Object;",
                is_static: true,
            },
        ];
        let class = TestClassFile {
            internal_name: "fixture/Args",
            super_internal_name: "java/lang/Object",
            methods: &methods,
            private_nested: false,
        };
        let (types, members) = class_jar_declarations(&[(
            &class,
            TestClassGenerics {
                method_signatures: &[
                    "<T::Ljava/lang/CharSequence;>(TT;Ljava/lang/String;)TT;",
                    "<T:Ljava/lang/Object;>(TT;Ljava/lang/String;)TT;",
                ],
                ..TestClassGenerics::default()
            },
        )]);
        let owner = types
            .iter()
            .find(|ty| ty.name == "fixture.Args")
            .expect("fixture.Args is produced")
            .id
            .clone();
        let ids = member_ids(&members, &owner, "notEmpty");
        assert_eq!(ids.len(), 2, "both overloads are produced: {ids:?}");
        assert_ne!(ids[0], ids[1], "the two overloads keep distinct ids");
    }

    /// #19009: the same collision reached constructors, whose identity shares the
    /// method shape (name `<init>`, no return type).
    #[test]
    #[hardwon(
        "#19009: bound-only constructor overloads shared one stable member id, so pack validation rejected every declaration of the jar"
    )]
    fn bound_only_constructor_overloads_keep_distinct_member_ids() {
        use crate::analyzer::jvm::external::TestClassGenerics;
        let methods = [
            TestClassMethod {
                name: "<init>",
                descriptor: "(Ljava/lang/CharSequence;)V",
                is_static: false,
            },
            TestClassMethod {
                name: "<init>",
                descriptor: "(Ljava/lang/Number;)V",
                is_static: false,
            },
        ];
        let class = TestClassFile {
            internal_name: "fixture/Factory",
            super_internal_name: "java/lang/Object",
            methods: &methods,
            private_nested: false,
        };
        let (types, members) = class_jar_declarations(&[(
            &class,
            TestClassGenerics {
                method_signatures: &[
                    "<T::Ljava/lang/CharSequence;>(TT;)V",
                    "<T::Ljava/lang/Number;>(TT;)V",
                ],
                ..TestClassGenerics::default()
            },
        )]);
        let owner = types
            .iter()
            .find(|ty| ty.name == "fixture.Factory")
            .expect("fixture.Factory is produced")
            .id
            .clone();
        let ids = member_ids(&members, &owner, "<init>");
        assert_eq!(ids.len(), 2, "both constructors are produced: {ids:?}");
        assert_ne!(ids[0], ids[1], "the two constructors keep distinct ids");
    }

    /// #19009: micrometer-core's `CaffeineCacheMetrics.monitor` overloads over
    /// `C extends Cache` and `C extends AsyncCache`, in both the `String[]` and
    /// the `Iterable` form. Two collision groups, four overloads.
    #[test]
    #[hardwon(
        "#19009: micrometer CaffeineCacheMetrics.monitor overloads over two cache bounds shared one stable member id per arity shape"
    )]
    fn bound_only_overload_pairs_across_two_arities_keep_distinct_member_ids() {
        use crate::analyzer::jvm::external::TestClassGenerics;
        let methods = [
            TestClassMethod {
                name: "monitor",
                descriptor: "(Lfixture/Cache;[Ljava/lang/String;)V",
                is_static: false,
            },
            TestClassMethod {
                name: "monitor",
                descriptor: "(Lfixture/AsyncCache;[Ljava/lang/String;)V",
                is_static: false,
            },
            TestClassMethod {
                name: "monitor",
                descriptor: "(Lfixture/Cache;Ljava/lang/Iterable;)V",
                is_static: false,
            },
            TestClassMethod {
                name: "monitor",
                descriptor: "(Lfixture/AsyncCache;Ljava/lang/Iterable;)V",
                is_static: false,
            },
        ];
        let class = TestClassFile {
            internal_name: "fixture/CaffeineCacheMetrics",
            super_internal_name: "java/lang/Object",
            methods: &methods,
            private_nested: false,
        };
        let (types, members) = class_jar_declarations(&[(
            &class,
            TestClassGenerics {
                method_signatures: &[
                    "<C::Lfixture/Cache;>(TC;[Ljava/lang/String;)V",
                    "<C::Lfixture/AsyncCache;>(TC;[Ljava/lang/String;)V",
                    "<C::Lfixture/Cache;>(TC;Ljava/lang/Iterable;)V",
                    "<C::Lfixture/AsyncCache;>(TC;Ljava/lang/Iterable;)V",
                ],
                ..TestClassGenerics::default()
            },
        )]);
        let owner = types
            .iter()
            .find(|ty| ty.name == "fixture.CaffeineCacheMetrics")
            .expect("fixture.CaffeineCacheMetrics is produced")
            .id
            .clone();
        let ids = member_ids(&members, &owner, "monitor");
        assert_eq!(ids.len(), 4, "all four overloads are produced: {ids:?}");
        let distinct = ids.iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(distinct.len(), 4, "each overload keeps its own id: {ids:?}");
    }

    /// #19009: an explicit `java.lang.Object` conjunct ahead of an interface
    /// bound was dropped while parsing, so `<T extends Object & Contract>` and
    /// `<T extends Contract>` became one declaration shape even though they
    /// erase differently (to `Object` and to `Contract`).
    #[test]
    #[hardwon(
        "#19009: the leading java.lang.Object conjunct of an intersection bound was stripped while parsing, collapsing two distinct overloads into one member id"
    )]
    fn leading_object_conjunct_keeps_an_intersection_bound_distinct() {
        use crate::analyzer::jvm::external::TestClassGenerics;
        let methods = [
            TestClassMethod {
                name: "f",
                descriptor: "(Ljava/lang/Object;)V",
                is_static: false,
            },
            TestClassMethod {
                name: "f",
                descriptor: "(Lfixture/Contract;)V",
                is_static: false,
            },
        ];
        let class = TestClassFile {
            internal_name: "fixture/Bounds",
            super_internal_name: "java/lang/Object",
            methods: &methods,
            private_nested: false,
        };
        let contract = TestClassFile {
            internal_name: "fixture/Contract",
            super_internal_name: "java/lang/Object",
            methods: &[],
            private_nested: false,
        };
        let (types, members) = class_jar_declarations(&[
            (
                &contract,
                TestClassGenerics {
                    is_interface: true,
                    ..TestClassGenerics::default()
                },
            ),
            (
                &class,
                TestClassGenerics {
                    method_signatures: &[
                        "<T:Ljava/lang/Object;:Lfixture/Contract;>(TT;)V",
                        "<T::Lfixture/Contract;>(TT;)V",
                    ],
                    ..TestClassGenerics::default()
                },
            ),
        ]);
        let owner = types
            .iter()
            .find(|ty| ty.name == "fixture.Bounds")
            .expect("fixture.Bounds is produced")
            .id
            .clone();
        let ids = member_ids(&members, &owner, "f");
        assert_eq!(ids.len(), 2, "both overloads are produced: {ids:?}");
        assert_ne!(ids[0], ids[1], "the two overloads keep distinct ids");
    }

    /// One source jar and one class jar built from the same `javac` output, so a
    /// source/binary comparison reads real declarations on both sides.
    struct BoundsFixture {
        _temp: tempfile::TempDir,
        source_jar: PathBuf,
        class_jar: PathBuf,
    }

    /// The bound shapes #19009 has to keep apart, plus the ones it has to keep
    /// equal. Both jars are produced from the same compilation, so every member
    /// below exists in each.
    const BOUNDS_SOURCES: &[(&str, &str)] = &[
        (
            "Marker.java",
            "package fixture.api;\npublic interface Marker {}\n",
        ),
        (
            "Bounds.java",
            "package fixture.api;\n\
             public class Bounds {\n\
               public <T extends Object & Marker> T objectThenMarker(T value) { return value; }\n\
               public <T extends Marker> T markerOnly(T value) { return value; }\n\
               public <T extends Marker & Comparable<T>> T markerThenComparable(T value) { return value; }\n\
               public <T extends Comparable<T> & Marker> T comparableThenMarker(T value) { return value; }\n\
               public <T, U extends T> U second(T first, U second) { return second; }\n\
               public <T extends Comparable<T>> T recursive(T value) { return value; }\n\
             }\n",
        ),
        (
            "Positional.java",
            "package fixture.api;\n\
             public class Positional {\n\
               public <A, B extends Number> void first(A a, B b) {}\n\
               public <A extends Number, B> void second(A a, B b) {}\n\
             }\n",
        ),
        (
            "Unbounded.java",
            "package fixture.api;\n\
             public class Unbounded { public <T> T plain(T value) { return value; } }\n",
        ),
        (
            "ExplicitObject.java",
            "package fixture.api;\n\
             public class ExplicitObject { public <T extends Object> T plain(T value) { return value; } }\n",
        ),
        (
            "Shadow.java",
            "package fixture.api;\n\
             public class Shadow<U extends Number> {\n\
               public <T extends Comparable<T>> T self(T value) { return value; }\n\
               public <T extends Comparable<U>> T outer(T value) { return value; }\n\
             }\n",
        ),
    ];

    impl BoundsFixture {
        fn new_if_supported() -> Option<Self> {
            if let Err(reason) = probe_java_fixture_toolchain() {
                eprintln!(
                    "skipping Java bound parity test: JDK 16+ with `javac` and `jar` is required ({reason})"
                );
                return None;
            }
            Some(Self::new())
        }

        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let source_root = temp.path().join("src");
            let package_root = source_root.join("fixture/api");
            let classes = temp.path().join("classes");
            fs::create_dir_all(&package_root).unwrap();
            fs::create_dir(&classes).unwrap();
            let mut sources = Vec::new();
            for (name, source) in BOUNDS_SOURCES {
                let path = package_root.join(name);
                fs::write(&path, source).unwrap();
                sources.push(path);
            }
            let source_jar = temp.path().join("bounds-sources.jar");
            brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
                &source_jar,
                &BOUNDS_SOURCES
                    .iter()
                    .map(|(name, source)| (format!("fixture/api/{name}"), source.as_bytes()))
                    .collect::<Vec<_>>()
                    .iter()
                    .map(|(path, source)| (path.as_str(), *source))
                    .collect::<Vec<_>>(),
                SimpleFileOptions::default(),
            );
            brokk_bifrost_analysis::test_support::run_command_success(
                Command::new("javac").arg("-d").arg(&classes).args(&sources),
            );
            let class_jar = temp.path().join("bounds.jar");
            brokk_bifrost_analysis::test_support::run_command_success(
                Command::new("jar")
                    .current_dir(&classes)
                    .arg("cf")
                    .arg(&class_jar)
                    .arg("."),
            );
            Self {
                _temp: temp,
                source_jar,
                class_jar,
            }
        }
    }

    /// The id a member must have, recomputed from the published fact plus the
    /// declared bounds the producers are expected to have parsed.
    fn expected_member_id(
        owner_id: &str,
        member: &MemberFact,
        type_parameter_bounds: &[Vec<TypeRef>],
    ) -> String {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::{
            MemberIdentity, member_declaration_id,
        };
        let signature = member
            .signature
            .as_ref()
            .expect("a produced Java member has a signature");
        let parameter_types = signature
            .parameters
            .iter()
            .map(|parameter| parameter.r#type.clone())
            .collect::<Vec<_>>();
        member_declaration_id(MemberIdentity {
            owner_id,
            kind: member.member_kind,
            is_static: member.is_static,
            parameter_arity: parameter_types.len(),
            name: &member.name,
            generic_arity: signature.type_parameters.len(),
            parameter_types: &parameter_types,
            parameter_variadics: &[],
            extension_receiver: None,
            return_type: signature.returns.as_ref(),
            method_type_parameters: &signature.type_parameters,
            type_parameter_bounds,
        })
    }

    fn named(name: &str) -> TypeRef {
        TypeRef::named(name.to_owned())
    }

    fn parameterized(name: &str, argument: &str) -> TypeRef {
        TypeRef::Named {
            name: name.to_owned(),
            arguments: vec![TypeRef::TypeParameter {
                name: argument.to_owned(),
            }],
            nullable: false,
        }
    }

    /// #19009: the class-file producer and the Java source producer must parse
    /// the same declared bounds into the same dense positional form, or a paired
    /// source/binary dependency would mint two different ids for one member and
    /// the merge would report a conflict. The fixture is compiled by `javac`, so
    /// both sides are real: the binary reads the `Signature` attribute and the
    /// source reads the written `type_bound` nodes.
    #[test]
    #[hardwon(
        "#19009: Java source and Java class-file producers must agree on declared method type-parameter bounds, or a paired dependency merges with a conflict"
    )]
    fn source_and_binary_agree_on_declared_method_type_parameter_bounds() {
        let Some(fixture) = BoundsFixture::new_if_supported() else {
            return;
        };
        let produce = |path: PathBuf, kind: ExternalArtifactKind| {
            let production = JavaJarPackProducer
                .produce_exact_artifact(&request(path, kind), &ArtifactProducerLimits::default());
            let pack = production.pack.as_ref().unwrap_or_else(|| {
                panic!("producer must return a pack: {:?}", production.diagnostics)
            });
            compile_pack(pack, &CompilerOptions::default())
                .unwrap_or_else(|errors| panic!("pack compilation failed: {errors:#?}"));
            let (types, members) = declarations(pack);
            (
                types
                    .iter()
                    .map(|ty| (ty.id.clone(), ty.name.clone()))
                    .collect::<HashMap<_, _>>(),
                members.to_vec(),
            )
        };
        let (source_owners, source_members) = produce(
            fixture.source_jar.clone(),
            ExternalArtifactKind::JavaSourceJar,
        );
        let (binary_owners, binary_members) = produce(
            fixture.class_jar.clone(),
            ExternalArtifactKind::JavaClassJar,
        );

        // One expected dense positional bound vector per generic member.
        let marker = named("fixture.api.Marker");
        let comparable_t = parameterized("java.lang.Comparable", "T");
        let comparable_u = parameterized("java.lang.Comparable", "U");
        let object = named("java.lang.Object");
        let number = named("java.lang.Number");
        let cases: &[(&str, &str, Vec<Vec<TypeRef>>)] = &[
            (
                "fixture.api.Bounds",
                "objectThenMarker",
                vec![vec![object.clone(), marker.clone()]],
            ),
            (
                "fixture.api.Bounds",
                "markerOnly",
                vec![vec![marker.clone()]],
            ),
            (
                "fixture.api.Bounds",
                "markerThenComparable",
                vec![vec![marker.clone(), comparable_t.clone()]],
            ),
            (
                "fixture.api.Bounds",
                "comparableThenMarker",
                vec![vec![comparable_t.clone(), marker.clone()]],
            ),
            (
                "fixture.api.Bounds",
                "second",
                vec![
                    Vec::new(),
                    vec![TypeRef::TypeParameter {
                        name: "T".to_owned(),
                    }],
                ],
            ),
            (
                "fixture.api.Bounds",
                "recursive",
                vec![vec![comparable_t.clone()]],
            ),
            (
                "fixture.api.Positional",
                "first",
                vec![Vec::new(), vec![number.clone()]],
            ),
            (
                "fixture.api.Positional",
                "second",
                vec![vec![number.clone()], Vec::new()],
            ),
            ("fixture.api.Unbounded", "plain", vec![Vec::new()]),
            ("fixture.api.ExplicitObject", "plain", vec![Vec::new()]),
            (
                "fixture.api.Shadow",
                "self",
                vec![vec![comparable_t.clone()]],
            ),
            ("fixture.api.Shadow", "outer", vec![vec![comparable_u]]),
        ];
        let find =
            |owners: &HashMap<String, String>, members: &[MemberFact], owner: &str, name: &str| {
                let owner_id = owners
                    .iter()
                    .find(|(_, owner_name)| owner_name.as_str() == owner)
                    .map(|(id, _)| id.clone())
                    .unwrap_or_else(|| panic!("{owner} is produced"));
                members
                    .iter()
                    .find(|member| member.owner == owner_id && member.name == name)
                    .unwrap_or_else(|| panic!("{owner}.{name} is produced"))
                    .clone()
            };
        for (owner, name, expected_bounds) in cases {
            let source = find(&source_owners, &source_members, owner, name);
            let binary = find(&binary_owners, &binary_members, owner, name);
            let source_id = expected_member_id(&source.owner, &source, expected_bounds);
            let binary_id = expected_member_id(&binary.owner, &binary, expected_bounds);
            assert_eq!(
                source.id, source_id,
                "{owner}.{name} source id matches its declared bounds"
            );
            assert_eq!(
                source.id, binary.id,
                "{owner}.{name} source and binary agree"
            );
            assert_eq!(binary.id, binary_id, "{owner}.{name} binary id");
        }

        // An unbounded parameter and an explicit sole `Object` bound are the same
        // declaration, so both must fall through to the pre-#19009 identity.
        for (owner, name) in [
            ("fixture.api.Unbounded", "plain"),
            ("fixture.api.ExplicitObject", "plain"),
        ] {
            let source = find(&source_owners, &source_members, owner, name);
            let binary = find(&binary_owners, &binary_members, owner, name);
            for member in [&source, &binary] {
                assert_eq!(
                    member.id,
                    expected_member_id(&member.owner, member, &[]),
                    "{owner}.{name} keeps the identity it had before bounds were hashed"
                );
            }
        }

        // Members with no declared bound at all must keep the exact id the
        // pre-#19009 identity minted, byte for byte, on both sides. These
        // literals were read off the pre-fix tree (`fdba1a87ccc`); a regression
        // here would silently invalidate every cached JVM pack that #19009 is
        // not supposed to disturb.
        for (owner, name, pre_fix_id) in [
            (
                "fixture.api.Unbounded",
                "plain",
                "member.009fdf4730e27fbc96c4d59d7603feaa6559cf8c0dd9489405f8254715562359",
            ),
            (
                "fixture.api.ExplicitObject",
                "plain",
                "member.006223f44abafe47a7df6d1f567f1d1a9240061b5d0073b30117f8a1d60a45ea",
            ),
            (
                "fixture.api.Unbounded",
                "<init>",
                "member.f705d7a0f0f8368f618dabde959a32cbb57058a502e28f483fa70d2055c5d7ac",
            ),
            (
                "fixture.api.ExplicitObject",
                "<init>",
                "member.e5e48ed62ce105b109fa02f9a6aad5cf4b13a10fc9c343748b30d4a03f82b0bc",
            ),
            (
                "fixture.api.Bounds",
                "<init>",
                "member.206b8cc2580827ebbefc3720710559e2009a3329d68b3d70fd38af9b729954a1",
            ),
            (
                "fixture.api.Positional",
                "<init>",
                "member.54c93c30adc6c9c67dac8ee8ca935a8748afe9df6e88e5781d365187a4cea24c",
            ),
            (
                "fixture.api.Shadow",
                "<init>",
                "member.ed7f81d42339abd9c7d9fb63e932caaf84687a3bee7ce16361c4965d459bc227",
            ),
        ] {
            let source = find(&source_owners, &source_members, owner, name);
            let binary = find(&binary_owners, &binary_members, owner, name);
            assert_eq!(
                source.id, pre_fix_id,
                "{owner}.{name} source id is unchanged"
            );
            assert_eq!(
                binary.id, pre_fix_id,
                "{owner}.{name} binary id is unchanged"
            );
        }

        // The pairs that must stay apart, and the ones that must not be equal by
        // accident.
        let id = |owner: &str, name: &str| find(&source_owners, &source_members, owner, name).id;
        assert_ne!(
            id("fixture.api.Bounds", "objectThenMarker"),
            id("fixture.api.Bounds", "markerOnly"),
            "an explicit leading Object conjunct is not the same declaration as the interface alone"
        );
        assert_ne!(
            id("fixture.api.Bounds", "markerThenComparable"),
            id("fixture.api.Bounds", "comparableThenMarker"),
            "declared intersection order is part of the identity"
        );
        assert_ne!(
            id("fixture.api.Positional", "first"),
            id("fixture.api.Positional", "second"),
            "bounds are positional, not keyed by parameter name"
        );
        assert_ne!(
            id("fixture.api.Shadow", "self"),
            id("fixture.api.Shadow", "outer"),
            "a bound naming the member's own binder is not the enclosing binder of the same spelling"
        );
    }

    fn declarations(pack: &AuthoredSemanticModelPack) -> (&[TypeFact], &[MemberFact]) {
        let (types, members, _) =
            brokk_bifrost_analysis::analyzer::test_support::authored_declaration_facts(
                &pack.shards[0].payload,
            )
            .expect("Java producer must emit declarations");
        (types, members)
    }

    fn write_source_jar(path: &Path) {
        let entries = [
            ("fixture/api/Surface.java", SURFACE_SOURCE.as_bytes()),
            ("fixture/api/Base.java", BASE_SOURCE.as_bytes()),
            ("fixture/api/Contract.java", CONTRACT_SOURCE.as_bytes()),
            ("fixture/api/Pair.java", PAIR_SOURCE.as_bytes()),
            ("fixture/api/Flavor.java", FLAVOR_SOURCE.as_bytes()),
            ("fixture/api/Dollar$Type.java", DOLLAR_SOURCE.as_bytes()),
        ];
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap(
            path,
            &entries,
            SimpleFileOptions::default(),
        );
    }

    fn probe_java_fixture_toolchain() -> Result<(), String> {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("FixtureProbe.java");
        let classes = temp.path().join("classes");
        fs::create_dir(&classes).unwrap();
        fs::write(&source, "record FixtureProbe(int value) {}\n").unwrap();

        probe_command(Command::new("javac").arg("-d").arg(&classes).arg(&source))?;
        probe_command(
            Command::new("jar")
                .current_dir(&classes)
                .arg("cf")
                .arg(temp.path().join("fixture-probe.jar"))
                .arg("."),
        )
    }

    fn probe_command(command: &mut Command) -> Result<(), String> {
        let output = command
            .output()
            .map_err(|error| format!("failed to run {command:?}: {error}"))?;
        if output.status.success() {
            return Ok(());
        }
        Err(format!(
            "{command:?} exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}
