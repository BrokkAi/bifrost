use crate::analyzer::jvm::java_array_dimension_count;

use crate::analyzer::jvm::restrict_visibility;

use crate::analyzer::jvm::take_artifact_record as take_record;

use crate::analyzer::jvm::visibility_from_java_access_flags;

use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_semantic::analyzer::semantic_model::model::{
    GenericTraitBound, ImplementedTraitFact,
};
#[cfg(test)]
use brokk_bifrost_semantic::analyzer::semantic_model::producer::ExternalArtifactPackProducer;

use brokk_bifrost_semantic::analyzer::semantic_model::producer::ArtifactProducerLimits;

use brokk_bifrost_semantic::analyzer::semantic_model::producer::ArtifactProduction;

use brokk_bifrost_semantic::analyzer::semantic_model::producer::ArtifactProductionRequest;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredPayload;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredShard;

use brokk_bifrost_semantic::analyzer::semantic_model::producer::BoundedProducerDiagnostics;

use brokk_bifrost_semantic::analyzer::semantic_model::producer::ExactArtifact;

use brokk_bifrost_semantic::analyzer::semantic_model::producer::ExternalArtifactKind;

use brokk_bifrost_analysis::analyzer::semantic_model::HierarchyFact;

use brokk_bifrost_analysis::analyzer::semantic_model::HierarchyKind;

use brokk_bifrost_analysis::analyzer::semantic_model::Locator;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberFact;

use brokk_bifrost_semantic::analyzer::semantic_model::identity::MemberIdentity;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberKind;

use brokk_bifrost_analysis::analyzer::semantic_model::Parameter;

use brokk_bifrost_analysis::analyzer::semantic_model::ParameterPassingMode;

use brokk_bifrost_semantic::analyzer::semantic_model::producer::ProducerDiagnostic;

use brokk_bifrost_semantic::analyzer::semantic_model::producer::ProducerDiagnosticSeverity;

use brokk_bifrost_analysis::analyzer::semantic_model::Signature;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeFact;

use brokk_bifrost_semantic::analyzer::semantic_model::identity::TypeIdentity;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeKind;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;

use brokk_bifrost_analysis::analyzer::semantic_model::Visibility;

use brokk_bifrost_analysis::analyzer::semantic_model::WildcardVariance;

use brokk_bifrost_semantic::analyzer::semantic_model::identity::member_declaration_id;

use brokk_bifrost_semantic::analyzer::semantic_model::producer::read_exact_artifact_while;

use brokk_bifrost_semantic::analyzer::semantic_model::identity::type_declaration_id;

use brokk_bifrost_core::analyzer::tree_walk::named_children_iter;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_jvm::java::declarations::{
    determine_package_name, explicit_java_source_visibility, java_modifier_keywords, node_text,
    parse_tree,
};
use jclassfile::attributes::{Attribute, NestedClassFlags};
use jclassfile::class_file::{ClassFile, ClassFlags};
use jclassfile::constant_pool::ConstantPool;
use jclassfile::fields::{FieldFlags, FieldInfo};
use jclassfile::methods::{MethodFlags, MethodInfo};
use std::collections::BTreeSet;
use std::io::{Cursor, Read, Seek, SeekFrom};
use tree_sitter::Node;
use zip::ZipArchive;

pub(crate) const MAX_ARCHIVE_ENTRIES: usize = 10_000;
pub(crate) const MAX_SOURCE_ENTRY_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CLASS_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const MAX_TOTAL_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_CENTRAL_DIRECTORY_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct JavaJarPackProducer;

#[derive(Debug)]
pub(crate) struct JavaApiType {
    pub(crate) name: String,
    pub(crate) package_name: String,
    type_kind: TypeKind,
    pub(crate) visibility: Visibility,
    is_abstract: bool,
    is_sealed: bool,
    is_final: Option<bool>,
    callable_surface_complete: bool,
    jvm_inventory: Option<Box<brokk_bifrost_analysis::analyzer::semantic_model::JvmOwnerInventory>>,
    type_parameters: Vec<String>,
    hierarchy: Vec<HierarchyFact>,
    locator: Box<Locator>,
    members: Vec<JavaApiMember>,
}

#[derive(Debug)]
struct JavaApiMember {
    name: String,
    member_kind: MemberKind,
    visibility: Visibility,
    is_static: bool,
    is_abstract: bool,
    is_virtual: bool,
    non_overridable:
        Option<brokk_bifrost_analysis::analyzer::semantic_model::NonOverridableEvidence>,
    /// Whether the producer accounted for this member's complete owner/name
    /// callable family; set by `CallableFamilyCoverage::certify`.
    callable_family_complete: bool,
    signature: Option<Signature>,
    locator: Locator,
}

/// Which owner/name callable families one owner's producer accounted for.
///
/// A family is complete when the owner's declarations were read in full and
/// no declaration with that name failed to decode. Both the class-file and the
/// source producers record failures here and certify members through
/// `certify`, so a family claim means the same thing in either kind of pack.
/// A declaration the producer omits on purpose (a synthetic or bridge method,
/// or a source member outside the public API surface) is not a failure: it is
/// not part of the family that callers outside the owner can select.
#[derive(Default)]
struct CallableFamilyCoverage {
    owner_incomplete: bool,
    incomplete_names: HashSet<String>,
}

impl CallableFamilyCoverage {
    /// The owner's declarations could not all be read, so no family is known.
    fn mark_owner_incomplete(&mut self) {
        self.owner_incomplete = true;
    }

    /// A declaration named `name` could not be represented.
    fn mark_name_incomplete(&mut self, name: &str) {
        self.incomplete_names.insert(name.to_owned());
    }

    fn is_complete(&self) -> bool {
        !self.owner_incomplete && self.incomplete_names.is_empty()
    }

    /// Certifies each member whose family is complete. A truncated record
    /// budget leaves every family open.
    fn certify(&self, members: &mut [JavaApiMember], record_limit_hit: bool) {
        let owner_complete = !self.owner_incomplete && !record_limit_hit;
        for member in members {
            member.callable_family_complete =
                owner_complete && !self.incomplete_names.contains(&member.name);
        }
    }
}

brokk_bifrost_semantic::implement_external_artifact_pack_producer!(JavaJarPackProducer, produce);

impl JavaJarPackProducer {
    fn produce(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
    ) -> ArtifactProduction {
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
            Err(diagnostic) => return ArtifactProduction::failed(diagnostic, limits),
        };
        self.produce_loaded_artifact(request, limits, cancellation, &artifact)
    }

    pub fn produce_loaded_artifact(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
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
        if zip_directory_status(artifact.bytes()) == ZipDirectoryStatus::Exceeded {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: super::producer_codes::LIMIT_ARCHIVE_DIRECTORY
                        .code
                        .to_owned(),
                    location: None,
                    declaration: None,
                    message: "JAR central directory exceeds bounded entry or byte limits"
                        .to_owned(),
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
        let mut diagnostics = BoundedProducerDiagnostics::new(limits);
        let mut enclosing_scopes = EnclosingScopeResolver::default();
        let mut declarations = Vec::new();
        let mut source_entries = Vec::new();
        let mut remaining_records = limits.max_records;
        let mut record_limit_hit = false;
        let mut total_bytes = 0u64;
        let entry_limit = archive.len().min(MAX_ARCHIVE_ENTRIES);
        if archive.len() > MAX_ARCHIVE_ENTRIES {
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
                    diagnostics.warning(
                        super::producer_codes::JAVA_ARCHIVE_ENTRY_NAME.code,
                        None,
                        format!("could not decode archive entry name at index {index}: {error}"),
                    );
                    continue;
                }
            };
            let selected = match request.artifact_kind {
                ExternalArtifactKind::JavaSourceJar => entry_name.ends_with(".java"),
                ExternalArtifactKind::JavaClassJar => {
                    entry_name.ends_with(".class") && !entry_name.ends_with("module-info.class")
                }
                ExternalArtifactKind::ScalaSourceJar | ExternalArtifactKind::KotlinSourceJar => {
                    false
                }
                ExternalArtifactKind::JdkSourceZip => false,
                ExternalArtifactKind::DotNetAssembly => false,
                ExternalArtifactKind::NpmPackageManifest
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
            let entry_limit = match request.artifact_kind {
                ExternalArtifactKind::JavaSourceJar => MAX_SOURCE_ENTRY_BYTES,
                ExternalArtifactKind::JavaClassJar => MAX_CLASS_ENTRY_BYTES,
                ExternalArtifactKind::ScalaSourceJar | ExternalArtifactKind::KotlinSourceJar => {
                    unreachable!()
                }
                ExternalArtifactKind::JdkSourceZip => unreachable!(),
                ExternalArtifactKind::DotNetAssembly => unreachable!(),
                ExternalArtifactKind::NpmPackageManifest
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
                | ExternalArtifactKind::TypeScriptLibrarySet => unreachable!(),
            };
            let next_total = total_bytes.saturating_add(entry.size());
            if entry.size() > entry_limit || next_total > MAX_TOTAL_ARCHIVE_BYTES {
                diagnostics.warning(
                    "limit.archive_bytes",
                    Some(entry_name),
                    "archive entry exceeded the bounded Java extraction budget",
                );
                continue;
            }
            total_bytes = next_total;
            let mut bytes = Vec::with_capacity(entry.size() as usize);
            if entry
                .take(entry_limit.saturating_add(1))
                .read_to_end(&mut bytes)
                .is_err()
                || bytes.len() as u64 > entry_limit
            {
                diagnostics.warning(
                    super::producer_codes::JAVA_ARCHIVE_ENTRY_READ.code,
                    Some(entry_name),
                    "could not read bounded archive entry bytes",
                );
                continue;
            }
            match request.artifact_kind {
                ExternalArtifactKind::JavaSourceJar => match String::from_utf8(bytes) {
                    Ok(source) => source_entries.push((entry_name, source)),
                    Err(_) => diagnostics.warning(
                        super::producer_codes::JAVA_SOURCE_ENCODING.code,
                        Some(entry_name),
                        "Java source entry is not valid UTF-8",
                    ),
                },
                ExternalArtifactKind::JavaClassJar => match class_api_type(
                    &jar_name,
                    &entry_name,
                    &bytes,
                    &mut |outer| {
                        enclosing_scopes.parameters(
                            outer,
                            &mut archive,
                            "",
                            limits.max_signature_depth,
                        )
                    },
                    limits.max_signature_depth,
                    &mut remaining_records,
                    &mut record_limit_hit,
                    &mut diagnostics,
                ) {
                    ClassEntryResult::Declaration(declaration) => declarations.push(declaration),
                    ClassEntryResult::Excluded => {}
                    ClassEntryResult::Skipped => {}
                    ClassEntryResult::Invalid => diagnostics.warning(
                        super::producer_codes::JAVA_CLASS_INVALID.code,
                        Some(entry_name),
                        "class entry did not contain supported bounded metadata",
                    ),
                },
                ExternalArtifactKind::ScalaSourceJar | ExternalArtifactKind::KotlinSourceJar => {
                    unreachable!()
                }
                ExternalArtifactKind::JdkSourceZip => unreachable!(),
                ExternalArtifactKind::DotNetAssembly => unreachable!(),
                ExternalArtifactKind::NpmPackageManifest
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
                | ExternalArtifactKind::TypeScriptLibrarySet => unreachable!(),
            }
        }
        enclosing_scopes.report_unread(
            &mut diagnostics,
            None,
            super::producer_codes::JAVA_ARCHIVE_ENTRY_READ.code,
        );
        if request.artifact_kind == ExternalArtifactKind::JavaSourceJar {
            let known_types = source_entries
                .iter()
                .flat_map(|(_, source)| source_declared_type_names(source))
                .collect::<HashSet<_>>();
            for (entry_name, source) in source_entries {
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
                let mut source_declarations = source_api_types(
                    &entry_name,
                    &source,
                    &known_types,
                    limits.max_signature_depth,
                    &mut remaining_records,
                    &mut record_limit_hit,
                    &mut diagnostics,
                );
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
        apply_enclosing_visibility(&mut declarations);
        declarations.retain(|declaration| {
            matches!(
                declaration.visibility,
                Visibility::Public | Visibility::Protected
            )
        });
        finish_production(
            request,
            limits,
            artifact.sha256(),
            declarations,
            diagnostics,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ZipDirectoryStatus {
    Valid,
    Invalid,
    Exceeded,
}

pub(crate) fn zip_directory_status(bytes: &[u8]) -> ZipDirectoryStatus {
    zip_directory_status_with_limits(bytes, MAX_ARCHIVE_ENTRIES, MAX_CENTRAL_DIRECTORY_BYTES)
}

pub(crate) fn zip_directory_status_with_limits(
    bytes: &[u8],
    max_entries: usize,
    max_directory_bytes: u64,
) -> ZipDirectoryStatus {
    const EOCD: &[u8; 4] = b"PK\x05\x06";
    const ZIP64_LOCATOR: &[u8; 4] = b"PK\x06\x07";
    const ZIP64_EOCD: &[u8; 4] = b"PK\x06\x06";
    let search_start = bytes.len().saturating_sub(u16::MAX as usize + 22);
    let Some(eocd) = (search_start..bytes.len().saturating_sub(3))
        .rev()
        .find(|offset| bytes.get(*offset..offset + 4) == Some(EOCD))
    else {
        return ZipDirectoryStatus::Invalid;
    };
    let Some(entries) = little_u16(bytes, eocd + 10) else {
        return ZipDirectoryStatus::Invalid;
    };
    let Some(directory_bytes) = little_u32(bytes, eocd + 12) else {
        return ZipDirectoryStatus::Invalid;
    };
    if entries != u16::MAX && directory_bytes != u32::MAX {
        return if usize::from(entries) <= max_entries
            && u64::from(directory_bytes) <= max_directory_bytes
        {
            ZipDirectoryStatus::Valid
        } else {
            ZipDirectoryStatus::Exceeded
        };
    }
    let locator_start = eocd.saturating_sub(20);
    if bytes.get(locator_start..locator_start + 4) != Some(ZIP64_LOCATOR) {
        return ZipDirectoryStatus::Invalid;
    }
    let Some(zip64_offset) =
        little_u64(bytes, locator_start + 8).and_then(|offset| usize::try_from(offset).ok())
    else {
        return ZipDirectoryStatus::Invalid;
    };
    if bytes.get(zip64_offset..zip64_offset + 4) != Some(ZIP64_EOCD) {
        return ZipDirectoryStatus::Invalid;
    }
    let Some(entries) = little_u64(bytes, zip64_offset + 32) else {
        return ZipDirectoryStatus::Invalid;
    };
    let Some(directory_bytes) = little_u64(bytes, zip64_offset + 40) else {
        return ZipDirectoryStatus::Invalid;
    };
    if entries <= max_entries as u64 && directory_bytes <= max_directory_bytes {
        ZipDirectoryStatus::Valid
    } else {
        ZipDirectoryStatus::Exceeded
    }
}

/// The same bounded EOCD/ZIP64 preflight for a seekable exact archive. Only
/// the EOCD tail and fixed-width ZIP64 record are read before ZipArchive.
pub(crate) fn zip_directory_status_seekable<R: Read + Seek>(
    reader: &mut R,
    max_entries: usize,
    max_directory_bytes: u64,
    mut cancelled: impl FnMut() -> bool,
) -> ZipDirectoryStatus {
    if cancelled() {
        return ZipDirectoryStatus::Invalid;
    }
    let Ok(len) = reader.seek(SeekFrom::End(0)) else {
        return ZipDirectoryStatus::Invalid;
    };
    let tail_len = len.min(u16::MAX as u64 + 22) as usize;
    if reader.seek(SeekFrom::Start(len - tail_len as u64)).is_err() {
        return ZipDirectoryStatus::Invalid;
    }
    let mut tail = vec![0; tail_len];
    if cancelled() || reader.read_exact(&mut tail).is_err() || cancelled() {
        return ZipDirectoryStatus::Invalid;
    }
    let Some(eocd) = (0..tail.len().saturating_sub(3))
        .rev()
        .find(|&offset| tail.get(offset..offset + 4) == Some(b"PK\x05\x06"))
    else {
        return ZipDirectoryStatus::Invalid;
    };
    let (Some(entries), Some(directory_bytes)) =
        (little_u16(&tail, eocd + 10), little_u32(&tail, eocd + 12))
    else {
        return ZipDirectoryStatus::Invalid;
    };
    if entries != u16::MAX && directory_bytes != u32::MAX {
        return if usize::from(entries) <= max_entries
            && u64::from(directory_bytes) <= max_directory_bytes
        {
            ZipDirectoryStatus::Valid
        } else {
            ZipDirectoryStatus::Exceeded
        };
    }
    let locator = eocd.saturating_sub(20);
    if tail.get(locator..locator + 4) != Some(b"PK\x06\x07") {
        return ZipDirectoryStatus::Invalid;
    }
    let Some(offset) = little_u64(&tail, locator + 8) else {
        return ZipDirectoryStatus::Invalid;
    };
    if offset.checked_add(56).is_none_or(|end| end > len)
        || reader.seek(SeekFrom::Start(offset)).is_err()
        || cancelled()
    {
        return ZipDirectoryStatus::Invalid;
    }
    let mut record = [0_u8; 56];
    if reader.read_exact(&mut record).is_err() || cancelled() || &record[..4] != b"PK\x06\x06" {
        return ZipDirectoryStatus::Invalid;
    }
    let (Some(entries), Some(directory_bytes)) = (little_u64(&record, 32), little_u64(&record, 40))
    else {
        return ZipDirectoryStatus::Invalid;
    };
    if entries <= max_entries as u64 && directory_bytes <= max_directory_bytes {
        ZipDirectoryStatus::Valid
    } else {
        ZipDirectoryStatus::Exceeded
    }
}

fn little_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let mut cursor = offset;
    Some(u16::from_le_bytes(
        brokk_bifrost_analysis::analyzer::common::take_little_endian_array::<2>(
            bytes,
            &mut cursor,
        )?,
    ))
}

fn little_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let mut cursor = offset;
    Some(u32::from_le_bytes(
        brokk_bifrost_analysis::analyzer::common::take_little_endian_array::<4>(
            bytes,
            &mut cursor,
        )?,
    ))
}

fn little_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let mut cursor = offset;
    Some(u64::from_le_bytes(
        brokk_bifrost_analysis::analyzer::common::take_little_endian_array::<8>(
            bytes,
            &mut cursor,
        )?,
    ))
}

pub(crate) fn apply_enclosing_visibility(declarations: &mut [JavaApiType]) {
    let visibility_by_name = declarations
        .iter()
        .map(|declaration| (declaration.name.clone(), declaration.visibility))
        .collect::<HashMap<_, _>>();
    for declaration in declarations {
        let mut current = declaration.name.as_str();
        while let Some((owner, _)) = current.rsplit_once('.') {
            let Some(visibility) = visibility_by_name.get(owner).copied() else {
                break;
            };
            declaration.visibility = restrict_visibility(declaration.visibility, visibility);
            current = owner;
        }
    }
}

fn finish_production(
    request: &ArtifactProductionRequest,
    limits: &ArtifactProducerLimits,
    artifact_sha256: &str,
    declarations: Vec<JavaApiType>,
    mut diagnostics: BoundedProducerDiagnostics,
) -> ArtifactProduction {
    let (types, members) = java_api_facts(declarations, limits.max_records, &mut diagnostics);
    if types.is_empty() {
        diagnostics.error(
            super::producer_codes::JAVA_ARCHIVE_NO_EXTERNAL_DECLARATIONS.code,
            None,
            "JAR contains no externally visible Java declarations",
        );
    }
    let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
    let shards = if types.is_empty() {
        Vec::new()
    } else {
        vec![AuthoredShard {
            id: "declarations.external".to_owned(),
            activation: request.activation.clone(),
            payload: AuthoredPayload::DeclarationFacts {
                assembly_identity: None,
                type_forwards: Vec::new(),
                types,
                members,
                relations: Vec::new(),
            },
            runtime_values: None,
            runtime_contracts: None,
            collection_flows: None,
            deferred_yields: None,
            conditional_type_refinements: None,
            callable_values: None,
        }]
    };
    let mut production =
        brokk_bifrost_semantic::analyzer::semantic_model::producer::finish_authored_pack_production(
            request,
            artifact_sha256,
            "bifrost-java-jar",
            "java",
            diagnostics,
            suppressed_diagnostics,
            shards,
        );
    if let Some(pack) = &mut production.pack {
        pack.schema_version =
            brokk_bifrost_semantic::analyzer::semantic_model::CLASS_FINALITY_MIN_SCHEMA_VERSION;
        pack.producer.version = super::jvm_pack_producer_version().to_owned();
    }
    production
}

pub(crate) fn java_api_facts(
    declarations: Vec<JavaApiType>,
    max_records: usize,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> (Vec<TypeFact>, Vec<MemberFact>) {
    let mut type_ids = HashMap::default();
    for declaration in &declarations {
        type_ids.insert(
            declaration.name.clone(),
            type_declaration_id(TypeIdentity {
                ecosystem: "jvm",
                name: &declaration.name,
            }),
        );
    }
    let mut types = Vec::new();
    let mut members = Vec::new();
    for declaration in declarations {
        if types.len().saturating_add(members.len()) >= max_records {
            diagnostics.warning(
                "limit.records",
                None,
                format!("producer stopped after {} declaration records", max_records),
            );
            break;
        }
        let owner_name = declaration.name.clone();
        let type_id = type_ids
            .get(&declaration.name)
            .expect("parsed Java type receives an id")
            .clone();
        types.push(TypeFact {
            type_parameter_kinds: Vec::new(),
            alias_target: None,
            tuple_fields: None,
            implemented_traits_complete: false,
            generic_trait_impls_complete: false,
            jvm_inventory: declaration.jvm_inventory.map(|inventory| *inventory),
            type_parameter_defaults: Vec::new(),
            implemented_traits: Vec::new(),
            generic_trait_impls: Vec::new(),
            runtime_bases: None,
            ambient_use: None,
            id: type_id.clone(),
            name: declaration.name,
            type_kind: declaration.type_kind,
            visibility: declaration.visibility,
            is_abstract: declaration.is_abstract,
            is_final: declaration.is_final,
            is_sealed: declaration.is_sealed,
            callable_surface_complete: declaration.callable_surface_complete
                && declaration.members.len()
                    < max_records.saturating_sub(types.len() + members.len()),
            has_explicit_type_terms: false,
            type_parameters: declaration.type_parameters,
            type_parameter_constraints: Vec::new(),
            underlying_type: None,
            value_semantics: None,
            embedded_types: Vec::new(),
            hierarchy: declaration.hierarchy,
            aliases: Vec::new(),
            extension_surfaces: Vec::new(),
            rust_stability: None,
            guard: None,
            locator: *declaration.locator,
        });
        for mut member in declaration.members {
            if types.len().saturating_add(members.len()) >= max_records {
                diagnostics.warning(
                    "limit.records",
                    None,
                    format!("producer stopped after {} declaration records", max_records),
                );
                break;
            }
            let parameter_types = member
                .signature
                .as_ref()
                .map(|signature| {
                    signature
                        .parameters
                        .iter()
                        .map(|parameter| parameter.r#type.clone())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let generic_arity = member
                .signature
                .as_ref()
                .map_or(0, |signature| signature.type_parameters.len());
            let id = member_declaration_id(MemberIdentity {
                owner_id: &type_id,
                kind: member.member_kind,
                is_static: member.is_static,
                parameter_arity: parameter_types.len(),
                name: &member.name,
                generic_arity,
                parameter_types: &parameter_types,
                parameter_variadics: &[],
                extension_receiver: None,
                return_type: member
                    .signature
                    .as_ref()
                    .and_then(|signature| signature.returns.as_ref()),
            });
            let curated_member_id = curated_jdk_member_ids(
                &owner_name,
                member.member_kind,
                member.is_static,
                &member.name,
                &parameter_types,
            );
            let aliases = curated_member_id.into_iter().map(str::to_owned).collect();
            if let (Some(formal_name), Some(signature)) = (
                curated_jdk_formal_name(
                    &owner_name,
                    member.member_kind,
                    member.is_static,
                    &member.name,
                    &parameter_types,
                ),
                member.signature.as_mut(),
            ) {
                debug_assert_eq!(signature.parameters.len(), 1);
                signature.parameters[0].name = Some(formal_name.to_owned());
            }
            let fact = MemberFact {
                target_independent: None,
                inherent_impl_self_arguments: None,
                inherent_impl_bounds: None,
                implemented_trait: None,
                self_form: None,
                non_overridable: member.non_overridable,
                ambient_use: None,
                value_type: None,
                proxied_type: None,
                id,
                owner: type_id.clone(),
                name: member.name,
                member_kind: member.member_kind,
                visibility: member.visibility,
                is_static: member.is_static,
                is_abstract: member.is_abstract,
                is_virtual: member.is_virtual,
                implicit_operation: None,
                explicit_operation: None,
                callable_family_complete: (member.callable_family_complete
                    || curated_member_id.is_some())
                    && matches!(
                        member.member_kind,
                        MemberKind::Constructor | MemberKind::Method
                    )
                    && member.signature.is_some(),
                exact_return_classes: Vec::new(),
                signature: member.signature,
                receiver: None,
                extension_receiver: None,
                extension_receiver_constraints: Vec::new(),
                aliases,
                rust_stability: None,
                guard: None,
                locator: member.locator,
            };
            if matches!(fact.visibility, Visibility::Public | Visibility::Protected) {
                members.push(fact);
            } else {
                types
                    .last_mut()
                    .expect("owner fact precedes its members")
                    .jvm_inventory
                    .as_mut()
                    .expect("class-file inventory carries non-public members")
                    .additional_members
                    .push(fact);
            }
        }
    }
    (types, members)
}

fn curated_jdk_formal_name(
    owner: &str,
    kind: MemberKind,
    is_static: bool,
    name: &str,
    parameter_types: &[TypeRef],
) -> Option<&'static str> {
    match curated_jdk_member_ids(owner, kind, is_static, name, parameter_types)? {
        "member.system.getenv-string" => Some("name"),
        "member.runtime.exec-string" => Some("command"),
        "member.statement.execute" | "member.statement.executequery" => Some("sql"),
        "member.files.delete-if-exists-path" => Some("path"),
        "member.string.trim" | "member.string.strip" => None,
        _ => unreachable!("reviewed JDK member IDs have reviewed formal names"),
    }
}

fn curated_jdk_member_ids(
    owner: &str,
    kind: MemberKind,
    is_static: bool,
    name: &str,
    parameter_types: &[TypeRef],
) -> Option<&'static str> {
    if kind != MemberKind::Method {
        return None;
    }
    if parameter_types.is_empty() {
        // Java SE 21 declares exactly these no-argument String families. Keep
        // the review attached to the owner, receiver form, and arity; source
        // parsing alone cannot certify a complete overload family.
        return match (owner, is_static, name) {
            ("java.lang.String", false, "trim") => Some("member.string.trim"),
            ("java.lang.String", false, "strip") => Some("member.string.strip"),
            _ => None,
        };
    }
    if parameter_types.len() != 1 {
        return None;
    }
    let TypeRef::Named {
        name: parameter_type,
        arguments,
        ..
    } = &parameter_types[0]
    else {
        return None;
    };
    if !arguments.is_empty() {
        return None;
    }
    match (owner, is_static, name, parameter_type.as_str()) {
        ("java.lang.System", true, "getenv", "java.lang.String") => {
            Some("member.system.getenv-string")
        }
        ("java.lang.Runtime", false, "exec", "java.lang.String") => {
            Some("member.runtime.exec-string")
        }
        ("java.sql.Statement", false, "execute", "java.lang.String") => {
            Some("member.statement.execute")
        }
        ("java.sql.Statement", false, "executeQuery", "java.lang.String") => {
            Some("member.statement.executequery")
        }
        ("java.nio.file.Files", true, "deleteIfExists", "java.nio.file.Path") => {
            Some("member.files.delete-if-exists-path")
        }
        _ => None,
    }
}

pub(crate) fn source_api_types(
    source_path: &str,
    source: &str,
    known_types: &HashSet<String>,
    max_depth: usize,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> Vec<JavaApiType> {
    let Some(tree) = parse_tree(source) else {
        diagnostics.warning(
            super::producer_codes::JAVA_SOURCE_PARSE.code,
            Some(source_path.to_owned()),
            "Java source entry could not be parsed",
        );
        return Vec::new();
    };
    if tree.root_node().has_error() {
        diagnostics.warning(
            super::producer_codes::JAVA_SOURCE_PARSE.code,
            Some(source_path.to_owned()),
            "Java source entry contains parse errors",
        );
    }
    let root = tree.root_node();
    let package_name = determine_package_name(root, source);
    let resolution = SourceTypeResolution::new(root, source, package_name.clone(), known_types);
    let mut result = Vec::new();
    let mut stack = Vec::new();
    for index in (0..root.named_child_count()).rev() {
        if let Some(child) = root.named_child(index)
            && source_type_kind(child.kind()).is_some()
        {
            stack.push((child, None::<String>, Visibility::Public, false));
        }
    }
    while let Some((node, parent_name, parent_visibility, parent_is_interface)) = stack.pop() {
        let Some(name_node) = node.child_by_field_name("name") else {
            continue;
        };
        let simple_name = node_text(name_node, source).trim();
        if simple_name.is_empty() {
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
        let modifiers = java_modifier_keywords(node).collect::<Vec<_>>();
        let type_parameters = source_type_parameters(node, source);
        let (hierarchy, hierarchy_complete) = source_hierarchy(
            node,
            source,
            &resolution,
            &type_parameters,
            max_depth,
            diagnostics,
            source_path,
            &name,
        );
        if matches!(visibility, Visibility::Public | Visibility::Protected) {
            if !take_record(remaining_records, record_limit_hit) {
                break;
            }
            let (mut members, mut callable_families) = source_members(
                node,
                source,
                &resolution,
                &name,
                type_kind,
                visibility,
                &type_parameters,
                max_depth,
                remaining_records,
                record_limit_hit,
                diagnostics,
                source_path,
            );
            // Error recovery can swallow a declaration, and the class-file
            // producer likewise leaves families open for an unresolved
            // hierarchy.
            if root.has_error() || !hierarchy_complete {
                callable_families.mark_owner_incomplete();
            }
            callable_families.certify(&mut members, *record_limit_hit);
            // Reconcile the complete direct AST method inventory with the
            // retained records. Unsupported signatures or budget truncation
            // reduce the retained count and cannot silently license absence.
            let callable_surface_complete =
                matches!(type_kind, TypeKind::Interface | TypeKind::Class)
                    && !root.has_error()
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
                        for child in named_children_iter(body) {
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
                        if type_kind == TypeKind::Class && !has_constructor {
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
                name: name.clone(),
                package_name: package_name.clone(),
                type_kind,
                visibility,
                is_abstract: modifiers.contains(&"abstract")
                    || matches!(type_kind, TypeKind::Interface | TypeKind::Annotation),
                is_final: if node.has_error() || node.is_error() || node.is_missing() {
                    None
                } else {
                    match type_kind {
                        TypeKind::Class => Some(modifiers.contains(&"final")),
                        TypeKind::Record => Some(true),
                        _ => None,
                    }
                },
                is_sealed: modifiers.contains(&"sealed"),
                callable_surface_complete,
                jvm_inventory: None,
                type_parameters,
                hierarchy,
                locator: Box::new(Locator::Source {
                    path: source_path.to_owned(),
                    symbol: Some(name.clone()),
                }),
                members,
            });
        }
        let Some(body) = node.child_by_field_name("body") else {
            continue;
        };
        for index in (0..body.named_child_count()).rev() {
            if let Some(child) = body.named_child(index)
                && source_type_kind(child.kind()).is_some()
            {
                stack.push((
                    child,
                    Some(nested_name.clone()),
                    visibility,
                    matches!(type_kind, TypeKind::Interface | TypeKind::Annotation),
                ));
            }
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
    max_depth: usize,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
    source_path: &str,
) -> (Vec<JavaApiMember>, CallableFamilyCoverage) {
    let mut callable_families = CallableFamilyCoverage::default();
    let Some(body) = owner.child_by_field_name("body") else {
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
    }
    for node in named_children_iter(body) {
        match node.kind() {
            "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "annotation_type_element_declaration" => {
                let compact = node.kind() == "compact_constructor_declaration";
                let constructor = compact || node.kind() == "constructor_declaration";
                has_constructor |= constructor;
                let Some(name_node) = node.child_by_field_name("name") else {
                    callable_families.mark_owner_incomplete();
                    continue;
                };
                let declared_name = node_text(name_node, source).trim();
                let name = if constructor { "<init>" } else { declared_name };
                let default_visibility = if interface_owner {
                    Visibility::Public
                } else {
                    Visibility::Package
                };
                let visibility = source_visibility(node, default_visibility);
                if !matches!(visibility, Visibility::Public | Visibility::Protected) {
                    continue;
                }
                let type_parameters = source_type_parameters(node, source);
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
                        callable_families.mark_name_incomplete(name);
                        continue;
                    };
                    parameters
                };
                let returns = if constructor {
                    None
                } else {
                    node.child_by_field_name("type").and_then(|r#type| {
                        source_type_ref(
                            r#type,
                            source,
                            resolution,
                            owner_parameters,
                            &type_parameters,
                            0,
                            max_depth,
                        )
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
                    callable_families.mark_name_incomplete(name);
                    continue;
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
                        bounds: None,
                        type_parameters,
                        parameters,
                        returns,
                    }),
                    locator: Locator::Source {
                        path: source_path.to_owned(),
                        symbol: Some(format!("{owner_name}.{declared_name}")),
                    },
                });
            }
            "field_declaration" | "constant_declaration" => {
                let Some(type_node) = node.child_by_field_name("type") else {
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
                    diagnostics.warning_for_declaration(
                        super::producer_codes::JAVA_SOURCE_UNSUPPORTED_FIELD_TYPE.code,
                        Some(source_path.to_owned()),
                        owner_name,
                        format!("could not represent field type in {owner_name}"),
                    );
                    continue;
                };
                let default_visibility = if interface_owner {
                    Visibility::Public
                } else {
                    Visibility::Package
                };
                let visibility = source_visibility(node, default_visibility);
                if !matches!(visibility, Visibility::Public | Visibility::Protected) {
                    continue;
                }
                let modifiers = java_modifier_keywords(node).collect::<Vec<_>>();
                for declarator in named_children_iter(node) {
                    if declarator.kind() != "variable_declarator" {
                        continue;
                    }
                    let Some(name_node) = declarator.child_by_field_name("name") else {
                        continue;
                    };
                    let name = node_text(name_node, source).trim();
                    if !take_record(remaining_records, record_limit_hit) {
                        break;
                    }
                    result.push(JavaApiMember {
                        non_overridable: None,
                        name: name.to_owned(),
                        member_kind: if node.kind() == "constant_declaration" {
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
                            returns: Some(field_type.clone()),
                        }),
                        locator: Locator::Source {
                            path: source_path.to_owned(),
                            symbol: Some(format!("{owner_name}.{name}")),
                        },
                    });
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
            if !declares_member(&result, MemberKind::Constructor, "<init>", &components) {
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
            push_generated_member(
                &mut result,
                remaining_records,
                record_limit_hit,
                generated_java_member(
                    name,
                    MemberKind::Method,
                    Visibility::Public,
                    false,
                    parameters,
                    Some(returns),
                    owner_name,
                    source_path,
                ),
            );
        }
    } else if owner_kind == TypeKind::Enum {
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
    } else if owner_kind == TypeKind::Class && !has_constructor {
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
        return Some(Vec::new());
    };
    let mut result = Vec::new();
    for parameter in named_children_iter(parameters) {
        if !matches!(parameter.kind(), "formal_parameter" | "spread_parameter") {
            continue;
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
            continue;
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
) -> (Vec<HierarchyFact>, bool) {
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
        let Some(candidates) = hierarchy_type_nodes(container) else {
            complete = false;
            diagnostics.warning_for_declaration(
                super::producer_codes::JAVA_SOURCE_UNSUPPORTED_HIERARCHY_TYPE.code,
                Some(source_path.to_owned()),
                declaration,
                "could not enumerate Java hierarchy syntax",
            );
            continue;
        };
        for candidate in candidates {
            if let Some(target) = source_type_ref(
                candidate,
                source,
                resolution,
                type_parameters,
                &[],
                0,
                max_depth,
            ) {
                result.push(HierarchyFact {
                    hierarchy_kind,
                    target,
                    declaration_ordinal: None,
                });
            } else {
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
    (result, complete)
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
            for index in (0..node.named_child_count()).rev() {
                stack.push(
                    node.named_child(index)
                        .expect("named child index is in bounds"),
                );
            }
        } else if !matches!(node.kind(), "line_comment" | "block_comment") {
            return None;
        }
    }
    (!result.is_empty()).then_some(result)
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
                name: resolution.resolve_at(node, source, &name)?,
                arguments,
                nullable: false,
            })
        }
        "annotated_type" => source_type_ref(
            node.child_by_field_name("type")?,
            source,
            resolution,
            owner_parameters,
            member_parameters,
            depth + 1,
            max_depth,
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
            let name = compact_type_name(node_text(node, source));
            if owner_parameters.iter().any(|parameter| parameter == &name)
                || member_parameters.iter().any(|parameter| parameter == &name)
            {
                Some(TypeRef::TypeParameter { name })
            } else {
                Some(TypeRef::Named {
                    name: resolution.resolve_at(node, source, &name)?,
                    arguments: Vec::new(),
                    nullable: false,
                })
            }
        }
        "integral_type" | "floating_point_type" | "boolean_type" | "primitive_type" => {
            Some(TypeRef::Named {
                name: compact_type_name(node_text(node, source)),
                arguments: Vec::new(),
                nullable: false,
            })
        }
        "scoped_type_identifier" => Some(TypeRef::Named {
            name: resolution.resolve_at(
                node,
                source,
                &compact_type_name(node_text(node, source)),
            )?,
            arguments: Vec::new(),
            nullable: false,
        }),
        _ if node.named_child_count() == 1 => source_type_ref(
            node.named_child(0)?,
            source,
            resolution,
            owner_parameters,
            member_parameters,
            depth + 1,
            max_depth,
        ),
        _ => None,
    }
}

fn source_type_parameters(node: Node<'_>, source: &str) -> Vec<String> {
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
            parameter
                .child_by_field_name("name")
                .or_else(|| parameter.named_child(0))
        })
        .map(|name| node_text(name, source).trim().to_owned())
        .collect()
}

fn source_visibility(node: Node<'_>, default: Visibility) -> Visibility {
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

struct SourceTypeResolution<'a> {
    package_name: String,
    explicit_imports: HashMap<String, String>,
    wildcard_imports: Vec<String>,
    known_types: &'a HashSet<String>,
}

impl<'a> SourceTypeResolution<'a> {
    fn new(
        root: Node<'_>,
        source: &str,
        package_name: String,
        known_types: &'a HashSet<String>,
    ) -> Self {
        let mut explicit_imports = HashMap::default();
        let mut wildcard_imports = Vec::new();
        for import in named_children_iter(root) {
            if import.kind() != "import_declaration"
                || (0..import.child_count())
                    .filter_map(|index| import.child(index))
                    .any(|child| child.kind() == "static")
            {
                continue;
            }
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
            if wildcard {
                wildcard_imports.push(qualified);
            } else if let Some(simple) = terminal_identifier(imported_name, source) {
                explicit_imports.insert(simple, qualified);
            }
        }
        Self {
            package_name,
            explicit_imports,
            wildcard_imports,
            known_types,
        }
    }

    fn resolve_at(&self, node: Node<'_>, source: &str, name: &str) -> Option<String> {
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

pub(crate) struct JavaSourceDeclarationIndex {
    pub(crate) package_name: String,
    pub(crate) type_names: Vec<String>,
    #[cfg(test)]
    pub(crate) top_level_names: Vec<String>,
    #[cfg(test)]
    pub(crate) recovered: bool,
}

pub(crate) fn source_declaration_index(source: &str) -> Option<JavaSourceDeclarationIndex> {
    let tree = parse_tree(source)?;
    let root = tree.root_node();
    let package_name = determine_package_name(root, source);
    let mut result = Vec::new();
    #[cfg(test)]
    let mut top_level_names = Vec::new();
    let mut stack = Vec::new();
    for index in (0..root.named_child_count()).rev() {
        if let Some(node) = root.named_child(index)
            && source_type_kind(node.kind()).is_some()
        {
            stack.push((node, None::<String>));
        }
    }
    while let Some((node, parent)) = stack.pop() {
        let Some(name_node) = node.child_by_field_name("name") else {
            continue;
        };
        let simple = node_text(name_node, source).trim();
        #[cfg(test)]
        if parent.is_none() {
            top_level_names.push(simple.to_owned());
        }
        let nested = parent
            .as_deref()
            .map(|parent| format!("{parent}.{simple}"))
            .unwrap_or_else(|| simple.to_owned());
        result.push(if package_name.is_empty() {
            nested.clone()
        } else {
            format!("{package_name}.{nested}")
        });
        if let Some(body) = node.child_by_field_name("body") {
            for index in (0..body.named_child_count()).rev() {
                if let Some(child) = body.named_child(index)
                    && source_type_kind(child.kind()).is_some()
                {
                    stack.push((child, Some(nested.clone())));
                }
            }
        }
    }
    Some(JavaSourceDeclarationIndex {
        package_name,
        type_names: result,
        #[cfg(test)]
        top_level_names,
        #[cfg(test)]
        recovered: root.has_error(),
    })
}

pub(crate) fn source_declared_type_names(source: &str) -> Vec<String> {
    source_declaration_index(source)
        .map(|index| index.type_names)
        .unwrap_or_default()
}

enum ClassEntryResult {
    Declaration(JavaApiType),
    Excluded,
    Skipped,
    Invalid,
}

/// The bounded declaration surface needed by the JVM external index.
///
/// The regular artifact producer turns this same parsed representation into
/// semantic-model facts. The external index only needs the type identity,
/// hierarchy, and written member names, so keeping this small view lets it
/// consume the class entry it already read instead of producing a whole pack
/// and parsing the class entry again.
pub(crate) struct JavaClassSurface {
    pub(crate) name: String,
    pub(crate) package_name: String,
    pub(crate) type_kind: TypeKind,
    pub(crate) visibility: Visibility,
    pub(crate) is_abstract: bool,
    pub(crate) is_sealed: bool,
    pub(crate) is_final: Option<bool>,
    pub(crate) type_parameters: Vec<String>,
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
    let class_file = jclassfile::class_file::parse(bytes).expect("inventory class file");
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
            if declaration.visibility == Visibility::Private {
                return JavaClassSurfaceOutcome::Excluded;
            }
            JavaClassSurfaceOutcome::Declared(JavaClassSurface {
                name: declaration.name,
                package_name: declaration.package_name,
                type_kind: declaration.type_kind,
                visibility: declaration.visibility,
                is_abstract: declaration.is_abstract,
                is_final: declaration.is_final,
                is_sealed: declaration.is_sealed,
                type_parameters: declaration.type_parameters,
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
pub(crate) fn class_surface_facts(
    surface: JavaClassSurface,
    max_records: usize,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> (Vec<TypeFact>, Vec<MemberFact>) {
    let declaration = JavaApiType {
        name: surface.name,
        package_name: surface.package_name,
        type_kind: surface.type_kind,
        visibility: surface.visibility,
        is_abstract: surface.is_abstract,
        is_final: surface.is_final,
        is_sealed: surface.is_sealed,
        callable_surface_complete: false,
        jvm_inventory: surface.jvm_inventory,
        type_parameters: surface.type_parameters,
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
                locator: member.locator,
            })
            .collect(),
    };
    java_api_facts(vec![declaration], max_records, diagnostics)
}

/// The lexical generic scope a class file is declared in: a class, and for a
/// local or anonymous class the method or constructor whose body declares it
/// (JVMS 4.7.7 `EnclosingMethod`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EnclosingScope {
    pub(crate) class: String,
    /// Method name followed by its descriptor, as `EnclosingMethod` names it.
    /// `None` for a member class, and for a local or anonymous class declared
    /// in an initializer (`method_index` 0).
    pub(crate) method: Option<String>,
}

/// One class read by the resolver: its own type parameters, the scope it is
/// itself declared in, and the methods that can enclose a local class with
/// scope effects (a generic method declares type parameters; a static method
/// hides the class's).
struct ResolvedScope {
    type_parameters: Vec<String>,
    parent: Option<EnclosingScope>,
    methods: HashMap<String, (Vec<String>, bool)>,
}

/// Artifact-local memo of lexical generic scopes. Never retained by the index.
///
/// An outer class that cannot be reread leaves its nested classes' scopes
/// unknown. The resolver remembers it, answers `None` for every scope chain
/// through it, and names it in the diagnostics its caller emits, whatever the
/// budget.
#[derive(Default)]
pub(crate) struct EnclosingScopeResolver {
    /// `None` memoizes an outer class whose reread failed or was refused.
    scopes: HashMap<String, Option<ResolvedScope>>,
    budget: RereadBudget,
    limit_hit: BTreeSet<String>,
    failed: BTreeSet<String>,
}

/// Decoded bytes the resolver may spend rereading outer classes. Each reread
/// is also bounded by `MAX_CLASS_ENTRY_BYTES`.
#[derive(Default)]
enum RereadBudget {
    #[default]
    Unlimited,
    Remaining(u64),
}

/// The scope whose type variables a class's signatures may name. A local or
/// anonymous class sees its enclosing method's type parameters and, unless
/// that method is static, its enclosing class's chain; a non-static member
/// class sees its outer class's chain; a static member or top-level class
/// sees none.
fn enclosing_scope(class: &ClassFile) -> Option<EnclosingScope> {
    if let Some((class_index, method_index)) =
        class
            .attributes()
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::EnclosingMethod {
                    class_index,
                    method_index,
                } => Some((*class_index, *method_index)),
                _ => None,
            })
    {
        let method = match class.constant_pool().get(method_index as usize) {
            Some(ConstantPool::NameAndType {
                name_index,
                descriptor_index,
            }) => Some(format!(
                "{}{}",
                utf8_at(class, *name_index)?,
                utf8_at(class, *descriptor_index)?
            )),
            _ => None,
        };
        return Some(EnclosingScope {
            class: class_name_at(class, class_index)?,
            method,
        });
    }
    let name = class_name_at(class, class.this_class())?;
    class.attributes().iter().find_map(|attribute| {
        let Attribute::InnerClasses { classes } = attribute else {
            return None;
        };
        classes.iter().find_map(|entry| {
            (class_name_at(class, entry.inner_class_info_index()).as_deref() == Some(&name)
                && entry.outer_class_info_index() != 0
                && !entry
                    .inner_class_access_flags()
                    .contains(NestedClassFlags::ACC_STATIC))
            .then(|| class_name_at(class, entry.outer_class_info_index()))
            .flatten()
            .map(|class| EnclosingScope {
                class,
                method: None,
            })
        })
    })
}

impl EnclosingScopeResolver {
    /// JMOD reads have already spent their main class-output budget. Charge
    /// outer-class fallback reads to its remainder instead of allowing an
    /// unbounded series of repeated decompressions.
    pub(crate) fn limit_rereads_to(&mut self, remaining: u64) {
        self.budget = RereadBudget::Remaining(remaining);
    }

    /// Report every outer class this artifact could not reread. `read_code`
    /// is the caller's archive entry-read code.
    pub(crate) fn report_unread(
        &self,
        diagnostics: &mut BoundedProducerDiagnostics,
        location: Option<&str>,
        read_code: &str,
    ) {
        if !self.limit_hit.is_empty() {
            diagnostics.warning(
                "limit.archive_bytes",
                location.map(str::to_owned),
                format!(
                    "enclosing-class rereads exceeded the decoded-byte budget: {:?}",
                    self.limit_hit
                ),
            );
        }
        if !self.failed.is_empty() {
            diagnostics.warning(
                read_code,
                location.map(str::to_owned),
                format!(
                    "could not read bounded enclosing-class bytes: {:?}",
                    self.failed
                ),
            );
        }
    }

    /// The type parameters `scope` makes visible, innermost first, or `None`
    /// when some class on its enclosing chain could not be reread.
    pub(crate) fn parameters<R: std::io::Read + std::io::Seek>(
        &mut self,
        scope: &EnclosingScope,
        archive: &mut ZipArchive<R>,
        prefix: &str,
        max_depth: usize,
    ) -> Option<Vec<String>> {
        let mut next = Some(scope.clone());
        let mut names = Vec::new();
        let mut visited = HashSet::default();
        while let Some(scope) = next {
            if !visited.insert(scope.class.clone()) {
                break;
            }
            if !self.scopes.contains_key(&scope.class) {
                let resolved = self.read_scope(&scope.class, archive, prefix, max_depth);
                self.scopes.insert(scope.class.clone(), resolved);
            }
            let resolved = self.scopes[&scope.class].as_ref()?;
            let method = scope
                .method
                .as_ref()
                .and_then(|method| resolved.methods.get(method));
            let class_parameters = match method {
                Some((parameters, is_static)) => {
                    for parameter in parameters {
                        if !names.contains(parameter) {
                            names.push(parameter.clone());
                        }
                    }
                    // A static method's body sees no instance type variables
                    // of its class or of the classes enclosing it.
                    if *is_static {
                        break;
                    }
                    &resolved.type_parameters
                }
                None => &resolved.type_parameters,
            };
            for parameter in class_parameters {
                if !names.contains(parameter) {
                    names.push(parameter.clone());
                }
            }
            next = resolved.parent.clone();
        }
        Some(names)
    }

    fn read_scope<R: std::io::Read + std::io::Seek>(
        &mut self,
        name: &str,
        archive: &mut ZipArchive<R>,
        prefix: &str,
        max_depth: usize,
    ) -> Option<ResolvedScope> {
        let Ok(mut entry) = archive.by_name(&format!("{prefix}{name}.class")) else {
            self.failed.insert(name.to_owned());
            return None;
        };
        let allowed = match self.budget {
            RereadBudget::Unlimited => MAX_CLASS_ENTRY_BYTES,
            RereadBudget::Remaining(remaining) => remaining.min(MAX_CLASS_ENTRY_BYTES),
        };
        if entry.size() > allowed {
            self.limit_hit.insert(name.to_owned());
            return None;
        }
        let mut bytes = Vec::new();
        if entry
            .by_ref()
            .take(allowed.saturating_add(1))
            .read_to_end(&mut bytes)
            .is_err()
        {
            self.failed.insert(name.to_owned());
            return None;
        }
        if bytes.len() as u64 > allowed {
            self.limit_hit.insert(name.to_owned());
            return None;
        }
        if let RereadBudget::Remaining(remaining) = &mut self.budget {
            *remaining -= bytes.len() as u64;
        }
        let Ok(class) = jclassfile::class_file::parse(&bytes) else {
            self.failed.insert(name.to_owned());
            return None;
        };
        let type_parameters = signature_attribute(class.attributes(), &class)
            .and_then(|signature| {
                let mut cursor = SignatureCursor::new(signature.as_bytes(), max_depth);
                cursor.parse_class_signature().filter(|_| cursor.at_end())
            })
            .map(|(parameters, _)| parameters)
            .unwrap_or_default();
        let mut methods = HashMap::default();
        for method in class.methods() {
            let is_static = method.access_flags().contains(MethodFlags::ACC_STATIC);
            let parameters = signature_attribute(method.attributes(), &class)
                .and_then(|signature| {
                    let mut cursor = SignatureCursor::new(signature.as_bytes(), max_depth);
                    cursor.parse_method_signature().filter(|_| cursor.at_end())
                })
                .map(|(parameters, _, _, _)| parameters)
                .unwrap_or_default();
            if !is_static && parameters.is_empty() {
                continue;
            }
            let (Some(method_name), Some(descriptor)) = (
                utf8_at(&class, method.name_index()),
                utf8_at(&class, method.descriptor_index()),
            ) else {
                continue;
            };
            methods.insert(
                format!("{method_name}{descriptor}"),
                (parameters, is_static),
            );
        }
        Some(ResolvedScope {
            type_parameters,
            parent: enclosing_scope(&class),
            methods,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn class_api_type(
    jar_name: &str,
    class_entry: &str,
    bytes: &[u8],
    resolve_enclosing: &mut dyn FnMut(&EnclosingScope) -> Option<Vec<String>>,
    max_depth: usize,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> ClassEntryResult {
    if !take_record(remaining_records, record_limit_hit) {
        return ClassEntryResult::Skipped;
    }
    let Ok(class_file) = jclassfile::class_file::parse(bytes) else {
        return ClassEntryResult::Invalid;
    };
    let flags = class_file.access_flags();
    // #10572: impossible class-finality claims must not enter generated packs.
    let has_permitted_subclasses = class_file
        .attributes()
        .iter()
        .any(|attribute| matches!(attribute, Attribute::PermittedSubclasses { .. }));
    if flags.contains(ClassFlags::ACC_FINAL)
        && (has_permitted_subclasses || flags.contains(ClassFlags::ACC_INTERFACE))
    {
        return ClassEntryResult::Invalid;
    }
    if flags.contains(ClassFlags::ACC_MODULE) {
        return ClassEntryResult::Excluded;
    }
    let Some(internal_name) = class_name_at(&class_file, class_file.this_class()) else {
        return ClassEntryResult::Invalid;
    };
    // An unreadable enclosing chain leaves the class's scope unknown: its
    // signatures may name type variables nobody can account for, so no family
    // of this owner is certified. The resolver's caller reports the class it
    // could not reread.
    let (enclosing_type_parameters, enclosing_scope_known) =
        match enclosing_scope(&class_file).map(|scope| resolve_enclosing(&scope)) {
            Some(Some(parameters)) => (parameters, true),
            Some(None) => (Vec::new(), false),
            None => (Vec::new(), true),
        };
    let name = binary_declared_class_name(&class_file, &internal_name);
    let visibility = binary_class_visibility(&class_file, &internal_name);
    let class_signature =
        signature_attribute(class_file.attributes(), &class_file).and_then(|signature| {
            let mut cursor = SignatureCursor::new(signature.as_bytes(), max_depth);
            cursor.parse_class_signature().filter(|_| cursor.at_end())
        });
    let class_signature_decoded = class_signature.is_some();
    let mut scope_parameters = enclosing_type_parameters.to_vec();
    if let Some((parameters, _)) = &class_signature {
        scope_parameters.extend(parameters.iter().cloned());
    }
    let hierarchy_unresolved = class_signature
        .as_ref()
        .and_then(|(_, hierarchy)| {
            unresolved_type_variable(
                hierarchy.iter().map(|relation| &relation.target),
                &[&scope_parameters],
            )
        })
        .map(str::to_owned);
    if let Some(parameter) = &hierarchy_unresolved {
        report_unresolved_parameter(&class_file, class_entry, &name, parameter, diagnostics);
    }
    let (type_parameters, mut hierarchy) = match class_signature {
        Some((type_parameters, hierarchy))
            if type_variables_in_scope(
                hierarchy.iter().map(|relation| &relation.target),
                &[&scope_parameters],
            ) =>
        {
            (type_parameters, hierarchy)
        }
        // A non-static inner class can extend or implement a type applied to
        // its enclosing class's type variable, for example `Iterator<E>`. The
        // class keeps its own type parameters; only its supertypes are erased.
        Some((type_parameters, _)) => (type_parameters, erased_class_hierarchy(&class_file)),
        None => (Vec::new(), erased_class_hierarchy(&class_file)),
    };
    for relation in &mut hierarchy {
        normalize_binary_type_ref(&mut relation.target, &class_file);
    }
    let mut callable_families = CallableFamilyCoverage::default();
    if hierarchy_unresolved.is_some() || !enclosing_scope_known {
        callable_families.mark_owner_incomplete();
    }
    if signature_attribute(class_file.attributes(), &class_file).is_some()
        && !class_signature_decoded
    {
        callable_families.mark_owner_incomplete();
        diagnostics.warning_for_declaration(
            super::producer_codes::JAVA_CLASS_UNSUPPORTED_SIGNATURE.code,
            Some(class_entry.to_owned()),
            &name,
            "could not fully decode generic class signature; erased hierarchy was retained",
        );
    }
    let mut members = Vec::new();
    let mut field_types_complete = true;
    for field in class_file.fields() {
        if let Some(member) = class_field_member(
            jar_name,
            class_entry,
            &name,
            &scope_parameters,
            &class_file,
            field,
            max_depth,
            &mut field_types_complete,
            diagnostics,
        ) {
            if !take_record(remaining_records, record_limit_hit) {
                break;
            }
            members.push(member);
        }
    }
    for method in class_file.methods() {
        if *record_limit_hit {
            break;
        }
        if let Some(member) = class_method_member(
            jar_name,
            class_entry,
            &name,
            &scope_parameters,
            &class_file,
            method,
            max_depth,
            &mut callable_families,
            diagnostics,
        ) {
            if !take_record(remaining_records, record_limit_hit) {
                break;
            }
            members.push(member);
        }
    }
    callable_families.certify(&mut members, *record_limit_hit);
    let type_kind = if class_file
        .attributes()
        .iter()
        .any(|attribute| matches!(attribute, Attribute::Record { .. }))
    {
        TypeKind::Record
    } else if flags.contains(ClassFlags::ACC_ANNOTATION) {
        TypeKind::Annotation
    } else if flags.contains(ClassFlags::ACC_ENUM) {
        TypeKind::Enum
    } else if flags.contains(ClassFlags::ACC_INTERFACE) {
        TypeKind::Interface
    } else {
        TypeKind::Class
    };
    // Count declarations selectable from Java source. JLS 13.1 distinguishes
    // synthetic constructs from implicit declarations, and javac excludes
    // synthetic symbols from member lookup. Keep mandated/implicit members
    // (default constructors, enum values/valueOf, record accessors) counted.
    // Kotlin's @JvmSynthetic is a known exception: a real declaration hidden
    // from Java. Kotlin/Scala producers currently emit jvm_inventory = None;
    // revisit this rule before a Kotlin viewer consumes this inventory.
    // Decode failures and exhausted budgets still leave the namespace open.
    let values_complete = field_types_complete
        && !*record_limit_hit
        && members
            .iter()
            .filter(|member| matches!(member.member_kind, MemberKind::Field | MemberKind::Constant))
            .count()
            == class_file
                .fields()
                .iter()
                .filter(|field| !field.access_flags().contains(FieldFlags::ACC_SYNTHETIC))
                .count();
    let callables_complete = !*record_limit_hit
        && callable_families.is_complete()
        && members
            .iter()
            .filter(|member| {
                matches!(
                    member.member_kind,
                    MemberKind::Method | MemberKind::Constructor
                )
            })
            .count()
            == class_file
                .methods()
                .iter()
                .filter(|method| {
                    !method
                        .access_flags()
                        .intersects(MethodFlags::ACC_SYNTHETIC | MethodFlags::ACC_BRIDGE)
                        && utf8_at(&class_file, method.name_index()) != Some("<clinit>")
                })
                .count();
    let mut nested_types = Vec::new();
    let mut types_complete = true;
    for attribute in class_file.attributes() {
        let Attribute::InnerClasses { classes } = attribute else {
            continue;
        };
        for inner in classes {
            if class_name_at(&class_file, inner.outer_class_info_index()).as_deref()
                != Some(internal_name.as_str())
            {
                continue;
            }
            match (
                utf8_at(&class_file, inner.inner_name_index()),
                class_name_at(&class_file, inner.inner_class_info_index()),
            ) {
                (Some(simple), Some(binary)) => nested_types.push(
                    brokk_bifrost_analysis::analyzer::semantic_model::JvmNestedType {
                        name: simple.to_owned(),
                        owner_fqn: binary_declared_class_name(&class_file, &binary),
                        visibility: nested_visibility(inner.inner_class_access_flags()),
                        is_static: inner
                            .inner_class_access_flags()
                            .contains(NestedClassFlags::ACC_STATIC),
                    },
                ),
                _ => types_complete = false,
            }
        }
    }
    let mut inventory_hierarchy = hierarchy.clone();
    if class_file.super_class() != 0
        && let Some(parent) = class_name_at(&class_file, class_file.super_class())
        && matches!(
            parent.as_str(),
            "java/lang/Object" | "java/lang/Enum" | "java/lang/Record"
        )
    {
        inventory_hierarchy.insert(
            0,
            HierarchyFact {
                hierarchy_kind: HierarchyKind::Extends,
                target: TypeRef::named(binary_declared_class_name(&class_file, &parent)),
                declaration_ordinal: None,
            },
        );
    }
    let supertypes_complete = inventory_hierarchy.len()
        == class_file.interfaces().len() + usize::from(class_file.super_class() != 0);
    let jvm_inventory = Some(Box::new(
        brokk_bifrost_analysis::analyzer::semantic_model::JvmOwnerInventory {
            enclosing_type_parameters: enclosing_type_parameters.to_vec(),
            callables_complete,
            values_complete,
            types_complete,
            supertypes_complete,
            supertypes: inventory_hierarchy,
            nested_types,
            additional_members: Vec::new(),
        },
    ));
    ClassEntryResult::Declaration(JavaApiType {
        name: name.clone(),
        package_name: internal_name
            .rsplit_once('/')
            .map_or_else(String::new, |(package, _)| package.replace('/', ".")),
        type_kind,
        visibility,
        is_abstract: flags.contains(ClassFlags::ACC_ABSTRACT),
        is_final: Some(flags.contains(ClassFlags::ACC_FINAL)),
        is_sealed: has_permitted_subclasses,
        callable_surface_complete: false,
        jvm_inventory,
        type_parameters,
        hierarchy,
        locator: Box::new(Locator::Artifact {
            path: jar_name.to_owned(),
            symbol: class_entry.to_owned(),
        }),
        members,
    })
}

/// The supertypes a class file names in `super_class` and `interfaces`,
/// without the type arguments a `Signature` attribute would add.
fn erased_class_hierarchy(class_file: &ClassFile) -> Vec<HierarchyFact> {
    let mut hierarchy = Vec::new();
    if class_file.super_class() != 0
        && let Some(superclass) = class_name_at(class_file, class_file.super_class())
        && superclass != "java/lang/Object"
        && superclass != "java/lang/Enum"
        && superclass != "java/lang/Record"
    {
        hierarchy.push(HierarchyFact {
            hierarchy_kind: HierarchyKind::Extends,
            target: TypeRef::named(binary_declared_class_name(class_file, &superclass)),
            declaration_ordinal: None,
        });
    }
    for interface in class_file.interfaces() {
        if let Some(interface) = class_name_at(class_file, *interface) {
            hierarchy.push(HierarchyFact {
                hierarchy_kind: HierarchyKind::Implements,
                target: TypeRef::named(binary_declared_class_name(class_file, &interface)),
                declaration_ordinal: None,
            });
        }
    }
    hierarchy
}

pub(super) fn unresolved_type_variable<'a>(
    types: impl IntoIterator<Item = &'a TypeRef>,
    scopes: &[&[String]],
) -> Option<&'a str> {
    let mut pending = types.into_iter().collect::<Vec<_>>();
    while let Some(r#type) = pending.pop() {
        match r#type {
            TypeRef::TypeParameter { name } => {
                if !scopes.iter().any(|scope| scope.contains(name)) {
                    return Some(name);
                }
            }
            TypeRef::Projection { .. } | TypeRef::Unknown => {}
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                pending.extend(arguments);
            }
            TypeRef::Array { element }
            | TypeRef::ByRef { element, .. }
            | TypeRef::Pointer { element }
            | TypeRef::Slice { element }
            | TypeRef::FixedArray { element, .. }
            | TypeRef::Channel { element, .. } => pending.push(element),
            TypeRef::Map { key, value } => pending.extend([&**key, &**value]),
            TypeRef::Wildcard { bound, .. } => pending.extend(bound.as_deref()),
            TypeRef::Tuple { elements } => pending.extend(elements),
            TypeRef::Function { parameters, result } => {
                pending.extend(parameters.iter().map(|parameter| &parameter.r#type));
                pending.extend(result.as_deref());
            }
        }
    }
    None
}

fn type_variables_in_scope<'a>(
    types: impl IntoIterator<Item = &'a TypeRef>,
    scopes: &[&[String]],
) -> bool {
    unresolved_type_variable(types, scopes).is_none()
}

fn report_unresolved_parameter(
    class: &ClassFile,
    class_entry: &str,
    declaration: &str,
    parameter: &str,
    diagnostics: &mut BoundedProducerDiagnostics,
) {
    let enclosing = class
        .attributes()
        .iter()
        .find_map(|attribute| {
            let Attribute::EnclosingMethod {
                class_index,
                method_index,
            } = attribute
            else {
                return None;
            };
            let owner = class_name_at(class, *class_index).unwrap_or_default();
            let method = match class.constant_pool().get(*method_index as usize) {
                Some(ConstantPool::NameAndType { name_index, .. }) => {
                    utf8_at(class, *name_index).unwrap_or("<unknown>")
                }
                _ => "<initializer>",
            };
            Some(format!(
                "; local or anonymous class enclosed by {owner}.{method}"
            ))
        })
        .unwrap_or_default();
    diagnostics.warning_for_declaration(
        "java.class.unresolved_type_parameter", Some(class_entry.to_owned()), declaration,
        format!("{declaration}: unresolved type parameter {parameter}{enclosing}; erased signature retained"),
    );
}

#[allow(clippy::too_many_arguments)]
fn class_field_member(
    jar_name: &str,
    class_entry: &str,
    owner_name: &str,
    owner_type_parameters: &[String],
    class_file: &ClassFile,
    field: &FieldInfo,
    max_depth: usize,
    field_types_complete: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> Option<JavaApiMember> {
    let flags = field.access_flags();
    let visibility = field_visibility(flags);
    if flags.contains(FieldFlags::ACC_SYNTHETIC) {
        return None;
    }
    let name = utf8_at(class_file, field.name_index())?.to_owned();
    let descriptor = utf8_at(class_file, field.descriptor_index())?;
    let mut decoded = signature_attribute(field.attributes(), class_file)
        .and_then(|signature| {
            let mut cursor = SignatureCursor::new(signature.as_bytes(), max_depth);
            cursor.parse_type(0).filter(|_| cursor.at_end())
        })
        .filter(|field_type| {
            if let Some(parameter) =
                unresolved_type_variable([field_type], &[owner_type_parameters])
            {
                *field_types_complete = false;
                report_unresolved_parameter(
                    class_file,
                    class_entry,
                    &format!("{owner_name}.{name}"),
                    parameter,
                    diagnostics,
                );
                false
            } else {
                true
            }
        });
    if decoded.is_none() {
        let mut cursor = SignatureCursor::new(descriptor.as_bytes(), max_depth);
        decoded = cursor.parse_type(0).filter(|_| cursor.at_end());
    }
    let Some(mut field_type) = decoded else {
        diagnostics.warning_for_declaration(
            super::producer_codes::JAVA_CLASS_UNSUPPORTED_FIELD_SIGNATURE.code,
            Some(class_entry.to_owned()),
            format!("{owner_name}.{name}"),
            format!("could not decode field signature for {owner_name}.{name}"),
        );
        return None;
    };
    normalize_binary_type_ref(&mut field_type, class_file);
    Some(JavaApiMember {
        non_overridable: None,
        name: name.clone(),
        member_kind: if flags.contains(FieldFlags::ACC_FINAL)
            && flags.contains(FieldFlags::ACC_STATIC)
        {
            MemberKind::Constant
        } else {
            MemberKind::Field
        },
        visibility,
        is_static: flags.contains(FieldFlags::ACC_STATIC),
        is_abstract: false,
        is_virtual: false,
        callable_family_complete: false,
        signature: Some(Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: Some(field_type),
        }),
        locator: Locator::Artifact {
            path: jar_name.to_owned(),
            symbol: format!("{class_entry}#{name}:{descriptor}"),
        },
    })
}

/// Recover erased parameter identities from a class member's artifact locator.
/// Offline model expansion needs JVM erasure rather than generic type variables.
pub(crate) fn erased_class_method_parameters(
    locator: &Locator,
    max_depth: usize,
) -> Option<Vec<TypeRef>> {
    let Locator::Artifact { symbol, .. } = locator else {
        return None;
    };
    let (_, method) = symbol.split_once('#')?;
    let descriptor = &method[method.find('(')?..];
    let mut cursor = SignatureCursor::new(descriptor.as_bytes(), max_depth);
    let (parameters, _) = cursor.parse_method_descriptor()?;
    cursor.at_end().then_some(parameters)
}

/// One predicate per declared conjunct, in declared order: `T extends A & B`
/// gives `T: A` and `T: B`. Object conjuncts were already omitted.
fn method_bound_predicates(
    type_parameters: &[String],
    bounds: Vec<Vec<TypeRef>>,
) -> Vec<GenericTraitBound> {
    debug_assert_eq!(type_parameters.len(), bounds.len());
    type_parameters
        .iter()
        .zip(bounds)
        .flat_map(|(name, bounds)| {
            bounds.into_iter().map(move |trait_type| GenericTraitBound {
                subject: TypeRef::TypeParameter { name: name.clone() },
                bound: ImplementedTraitFact {
                    rust_stability: None,
                    trait_type,
                    is_negative: false,
                    type_parameters: Vec::new(),
                    self_pattern: None,
                    bounds: Vec::new(),
                    associated_types: Vec::new(),
                },
                maybe: false,
            })
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn class_method_member(
    jar_name: &str,
    class_entry: &str,
    owner_name: &str,
    owner_type_parameters: &[String],
    class_file: &ClassFile,
    method: &MethodInfo,
    max_depth: usize,
    callable_families: &mut CallableFamilyCoverage,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> Option<JavaApiMember> {
    let flags = method.access_flags();
    let visibility = method_visibility(flags);
    if flags.intersects(MethodFlags::ACC_SYNTHETIC | MethodFlags::ACC_BRIDGE) {
        return None;
    }
    let Some(binary_name) = utf8_at(class_file, method.name_index()) else {
        callable_families.mark_owner_incomplete();
        diagnostics.warning_for_declaration(
            super::producer_codes::JAVA_CLASS_UNSUPPORTED_METHOD_NAME.code,
            Some(class_entry.to_owned()),
            owner_name,
            format!("could not decode a method name declared by {owner_name}"),
        );
        return None;
    };
    if binary_name == "<clinit>" {
        return None;
    }
    let Some(descriptor) = utf8_at(class_file, method.descriptor_index()) else {
        callable_families.mark_name_incomplete(binary_name);
        diagnostics.warning_for_declaration(
            super::producer_codes::JAVA_CLASS_UNSUPPORTED_METHOD_SIGNATURE.code,
            Some(class_entry.to_owned()),
            format!("{owner_name}.{binary_name}"),
            format!("could not read method signature for {owner_name}.{binary_name}"),
        );
        return None;
    };
    let generic = signature_attribute(method.attributes(), class_file)
        .and_then(|signature| {
            let mut cursor = SignatureCursor::new(signature.as_bytes(), max_depth);
            cursor.parse_method_signature().filter(|_| cursor.at_end())
        })
        .filter(|(type_parameters, _, parameters, returns)| {
            if let Some(parameter) = unresolved_type_variable(
                parameters.iter().chain(returns),
                &[owner_type_parameters, type_parameters],
            ) {
                callable_families.mark_name_incomplete(binary_name);
                report_unresolved_parameter(
                    class_file,
                    class_entry,
                    &format!("{owner_name}.{binary_name}"),
                    parameter,
                    diagnostics,
                );
                false
            } else {
                true
            }
        });
    let (type_parameters, mut type_parameter_bounds, mut parameter_types, mut returns) =
        match generic {
            Some(value) => value,
            None => {
                let mut cursor = SignatureCursor::new(descriptor.as_bytes(), max_depth);
                let Some((parameters, returns)) =
                    cursor.parse_method_descriptor().filter(|_| cursor.at_end())
                else {
                    callable_families.mark_name_incomplete(binary_name);
                    diagnostics.warning_for_declaration(
                        super::producer_codes::JAVA_CLASS_UNSUPPORTED_METHOD_SIGNATURE.code,
                        Some(class_entry.to_owned()),
                        format!("{owner_name}.{binary_name}"),
                        format!("could not decode method signature for {owner_name}.{binary_name}"),
                    );
                    return None;
                };
                (Vec::new(), Vec::new(), parameters, returns)
            }
        };
    // A bound can name a type variable that neither the owner nor the method
    // declares, for example `<U extends T>` in a non-static inner class whose
    // enclosing scope is not recorded. The pack validator rejects such a bound
    // and with it the whole pack, so the bounds of this method become unknown
    // (the fail-closed state) while its signature is kept.
    let bounds_known = unresolved_type_variable(
        type_parameter_bounds.iter().flatten(),
        &[owner_type_parameters, type_parameters.as_slice()],
    )
    .is_none();
    for bound in type_parameter_bounds.iter_mut().flatten() {
        normalize_binary_type_ref(bound, class_file);
    }
    for parameter in &mut parameter_types {
        normalize_binary_type_ref(parameter, class_file);
    }
    if let Some(returns) = &mut returns {
        normalize_binary_type_ref(returns, class_file);
    }
    let parameter_names = method
        .attributes()
        .iter()
        .find_map(|attribute| match attribute {
            Attribute::MethodParameters { parameters } => Some(
                parameters
                    .iter()
                    .map(|parameter| {
                        (parameter.name_index() != 0)
                            .then(|| utf8_at(class_file, parameter.name_index()).map(str::to_owned))
                            .flatten()
                    })
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        })
        .unwrap_or_default();
    let parameter_count = parameter_types.len();
    let parameters = parameter_types
        .into_iter()
        .enumerate()
        .map(|(index, r#type)| Parameter {
            name: parameter_names.get(index).cloned().flatten(),
            r#type,
            optional: false,
            variadic: flags.contains(MethodFlags::ACC_VARARGS) && index + 1 == parameter_count,
            role: None,
            passing_mode: ParameterPassingMode::PositionalOnly,
        })
        .collect();
    let constructor = binary_name == "<init>";
    Some(JavaApiMember {
        non_overridable: (!constructor
            && !flags.contains(MethodFlags::ACC_STATIC)
            && flags.contains(MethodFlags::ACC_FINAL))
        .then_some(brokk_bifrost_analysis::analyzer::semantic_model::NonOverridableEvidence::JavaFinalMethod),
        name: binary_name.to_owned(),
        member_kind: if constructor {
            MemberKind::Constructor
        } else {
            MemberKind::Method
        },
        visibility,
        is_static: flags.contains(MethodFlags::ACC_STATIC),
        is_abstract: flags.contains(MethodFlags::ACC_ABSTRACT),
        is_virtual: !constructor
            && !flags.contains(MethodFlags::ACC_STATIC)
            && !flags.contains(MethodFlags::ACC_FINAL),
        callable_family_complete: false,
        signature: Some(Signature {
            bounds: (!type_parameters.is_empty() && bounds_known)
                .then(|| method_bound_predicates(&type_parameters, type_parameter_bounds)),
            type_parameters,
            parameters,
            returns,
        }),
        locator: Locator::Artifact {
            path: jar_name.to_owned(),
            symbol: format!("{class_entry}#{binary_name}{descriptor}"),
        },
    })
}

fn signature_attribute<'a>(attributes: &[Attribute], class_file: &'a ClassFile) -> Option<&'a str> {
    attributes.iter().find_map(|attribute| match attribute {
        Attribute::Signature { signature_index } => utf8_at(class_file, *signature_index),
        _ => None,
    })
}

fn utf8_at(class_file: &ClassFile, index: u16) -> Option<&str> {
    let ConstantPool::Utf8 { value } = class_file.constant_pool().get(index as usize)? else {
        return None;
    };
    Some(value)
}

fn class_name_at(class_file: &ClassFile, index: u16) -> Option<String> {
    let ConstantPool::Class { name_index } = class_file.constant_pool().get(index as usize)? else {
        return None;
    };
    utf8_at(class_file, *name_index).map(str::to_owned)
}

fn binary_declared_class_name(class_file: &ClassFile, internal_name: &str) -> String {
    for attribute in class_file.attributes() {
        let Attribute::InnerClasses { classes } = attribute else {
            continue;
        };
        for class in classes {
            let Some(candidate) = class_name_at(class_file, class.inner_class_info_index()) else {
                continue;
            };
            if candidate != internal_name
                || class.outer_class_info_index() == 0
                || class.inner_name_index() == 0
            {
                continue;
            }
            let Some(outer) = class_name_at(class_file, class.outer_class_info_index()) else {
                continue;
            };
            let Some(inner) = utf8_at(class_file, class.inner_name_index()) else {
                continue;
            };
            return format!(
                "{}.{}",
                binary_declared_class_name(class_file, &outer),
                inner
            );
        }
    }
    internal_name.replace('/', ".")
}

fn normalize_binary_type_ref(r#type: &mut TypeRef, class_file: &ClassFile) {
    match r#type {
        TypeRef::Named {
            name, arguments, ..
        } => {
            let internal_name = name.replace('.', "/");
            *name = binary_declared_class_name(class_file, &internal_name);
            for argument in arguments {
                normalize_binary_type_ref(argument, class_file);
            }
        }
        TypeRef::Array { element }
        | TypeRef::ByRef { element, .. }
        | TypeRef::Pointer { element }
        | TypeRef::Slice { element }
        | TypeRef::FixedArray { element, .. }
        | TypeRef::Channel { element, .. } => {
            normalize_binary_type_ref(element, class_file);
        }
        TypeRef::Map { key, value } => {
            normalize_binary_type_ref(key, class_file);
            normalize_binary_type_ref(value, class_file);
        }
        TypeRef::Wildcard { bound, .. } => {
            if let Some(bound) = bound {
                normalize_binary_type_ref(bound, class_file);
            }
        }
        TypeRef::Tuple { elements } => {
            for element in elements {
                normalize_binary_type_ref(element, class_file);
            }
        }
        TypeRef::Function { parameters, result } => {
            for parameter in parameters {
                normalize_binary_type_ref(&mut parameter.r#type, class_file);
            }
            if let Some(result) = result {
                normalize_binary_type_ref(result, class_file);
            }
        }
        TypeRef::Projection { .. }
        | TypeRef::Unknown
        | TypeRef::Declared { .. }
        | TypeRef::TypeParameter { .. } => {}
    }
}

fn binary_class_visibility(class_file: &ClassFile, internal_name: &str) -> Visibility {
    let mut visibility = if class_file.access_flags().contains(ClassFlags::ACC_PUBLIC) {
        Visibility::Public
    } else {
        Visibility::Package
    };
    for attribute in class_file.attributes() {
        let Attribute::InnerClasses { classes } = attribute else {
            continue;
        };
        for class in classes {
            let Some(inner_name) = class_name_at(class_file, class.inner_class_info_index()) else {
                continue;
            };
            if internal_name.starts_with(&format!("{inner_name}$"))
                && nested_visibility(class.inner_class_access_flags()) == Visibility::Private
            {
                return Visibility::Private;
            }
            if inner_name == internal_name {
                visibility = nested_visibility(class.inner_class_access_flags());
            }
        }
    }
    visibility
}

fn nested_visibility(flags: &NestedClassFlags) -> Visibility {
    visibility_from_java_access_flags(
        flags.contains(NestedClassFlags::ACC_PUBLIC),
        flags.contains(NestedClassFlags::ACC_PROTECTED),
        flags.contains(NestedClassFlags::ACC_PRIVATE),
    )
}

fn field_visibility(flags: &FieldFlags) -> Visibility {
    visibility_from_java_access_flags(
        flags.contains(FieldFlags::ACC_PUBLIC),
        flags.contains(FieldFlags::ACC_PROTECTED),
        flags.contains(FieldFlags::ACC_PRIVATE),
    )
}

fn method_visibility(flags: &MethodFlags) -> Visibility {
    visibility_from_java_access_flags(
        flags.contains(MethodFlags::ACC_PUBLIC),
        flags.contains(MethodFlags::ACC_PROTECTED),
        flags.contains(MethodFlags::ACC_PRIVATE),
    )
}

type ParsedMethodSignature = (
    Vec<String>,
    Vec<Vec<TypeRef>>,
    Vec<TypeRef>,
    Option<TypeRef>,
);

struct SignatureCursor<'a> {
    bytes: &'a [u8],
    position: usize,
    max_depth: usize,
}

impl<'a> SignatureCursor<'a> {
    fn new(bytes: &'a [u8], max_depth: usize) -> Self {
        Self {
            bytes,
            position: 0,
            max_depth,
        }
    }

    fn at_end(&self) -> bool {
        self.position == self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn take(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.position += 1;
        Some(byte)
    }

    fn consume(&mut self, expected: u8) -> bool {
        if self.peek() != Some(expected) {
            return false;
        }
        self.position += 1;
        true
    }

    fn parse_class_signature(&mut self) -> Option<(Vec<String>, Vec<HierarchyFact>)> {
        let (type_parameters, _) = self.parse_type_parameters(0)?;
        let superclass = self.parse_type(0)?;
        let mut hierarchy = Vec::new();
        if !matches!(&superclass, TypeRef::Named { name, .. } if name == "java.lang.Object") {
            hierarchy.push(HierarchyFact {
                hierarchy_kind: HierarchyKind::Extends,
                target: superclass,
                declaration_ordinal: None,
            });
        }
        while !self.at_end() {
            hierarchy.push(HierarchyFact {
                hierarchy_kind: HierarchyKind::Implements,
                target: self.parse_type(0)?,
                declaration_ordinal: None,
            });
        }
        Some((type_parameters, hierarchy))
    }

    fn parse_method_signature(&mut self) -> Option<ParsedMethodSignature> {
        let (type_parameters, bounds) = self.parse_type_parameters(0)?;
        let (parameters, returns) = self.parse_method_descriptor()?;
        while self.consume(b'^') {
            self.parse_type(0)?;
        }
        Some((type_parameters, bounds, parameters, returns))
    }

    fn parse_method_descriptor(&mut self) -> Option<(Vec<TypeRef>, Option<TypeRef>)> {
        if !self.consume(b'(') {
            return None;
        }
        let mut parameters = Vec::new();
        while self.peek()? != b')' {
            parameters.push(self.parse_type(0)?);
        }
        self.take();
        let returns = if self.consume(b'V') {
            None
        } else {
            Some(self.parse_type(0)?)
        };
        Some((parameters, returns))
    }

    fn parse_type_parameters(&mut self, depth: usize) -> Option<(Vec<String>, Vec<Vec<TypeRef>>)> {
        if !self.consume(b'<') {
            return Some((Vec::new(), Vec::new()));
        }
        if depth >= self.max_depth {
            return None;
        }
        let mut parameters = Vec::new();
        let mut bounds = Vec::new();
        while self.peek()? != b'>' {
            let start = self.position;
            while self.peek()? != b':' {
                self.position += 1;
            }
            let name = std::str::from_utf8(self.bytes.get(start..self.position)?)
                .ok()?
                .to_owned();
            if name.is_empty() {
                return None;
            }
            parameters.push(name);
            self.take();
            let mut parameter_bounds = Vec::new();
            if self.peek()? != b':' {
                let bound = self.parse_type(depth + 1)?;
                if !matches!(&bound, TypeRef::Named { name, .. } if name == "java.lang.Object") {
                    parameter_bounds.push(bound);
                }
            }
            while self.consume(b':') {
                let bound = self.parse_type(depth + 1)?;
                if !matches!(&bound, TypeRef::Named { name, .. } if name == "java.lang.Object") {
                    parameter_bounds.push(bound);
                }
            }
            bounds.push(parameter_bounds);
        }
        self.take();
        Some((parameters, bounds))
    }

    fn parse_type(&mut self, depth: usize) -> Option<TypeRef> {
        if depth >= self.max_depth {
            return None;
        }
        match self.take()? {
            b'B' => Some(TypeRef::named("byte".to_owned())),
            b'C' => Some(TypeRef::named("char".to_owned())),
            b'D' => Some(TypeRef::named("double".to_owned())),
            b'F' => Some(TypeRef::named("float".to_owned())),
            b'I' => Some(TypeRef::named("int".to_owned())),
            b'J' => Some(TypeRef::named("long".to_owned())),
            b'S' => Some(TypeRef::named("short".to_owned())),
            b'Z' => Some(TypeRef::named("boolean".to_owned())),
            b'[' => Some(TypeRef::Array {
                element: Box::new(self.parse_type(depth + 1)?),
            }),
            b'T' => {
                let name = self.parse_identifier_until(b';')?;
                Some(TypeRef::TypeParameter { name })
            }
            b'L' => self.parse_class_type(depth + 1),
            _ => None,
        }
    }

    fn parse_class_type(&mut self, depth: usize) -> Option<TypeRef> {
        if depth >= self.max_depth {
            return None;
        }
        let mut name = String::new();
        let mut arguments = Vec::new();
        loop {
            match self.peek()? {
                b';' => {
                    self.take();
                    break;
                }
                b'<' => {
                    self.take();
                    while self.peek()? != b'>' {
                        match self.peek()? {
                            b'*' => {
                                self.take();
                                arguments.push(TypeRef::Wildcard {
                                    variance: WildcardVariance::Any,
                                    bound: None,
                                });
                            }
                            b'+' => {
                                self.take();
                                arguments.push(TypeRef::Wildcard {
                                    variance: WildcardVariance::Extends,
                                    bound: Some(Box::new(self.parse_type(depth + 1)?)),
                                });
                            }
                            b'-' => {
                                self.take();
                                arguments.push(TypeRef::Wildcard {
                                    variance: WildcardVariance::Super,
                                    bound: Some(Box::new(self.parse_type(depth + 1)?)),
                                });
                            }
                            _ => arguments.push(self.parse_type(depth + 1)?),
                        }
                    }
                    self.take();
                }
                b'/' | b'.' => {
                    self.take();
                    name.push('.');
                }
                b'$' => {
                    self.take();
                    name.push('$');
                }
                byte if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') => {
                    self.take();
                    name.push(byte as char);
                }
                _ => return None,
            }
        }
        (!name.is_empty()).then_some(TypeRef::Named {
            name,
            arguments,
            nullable: false,
        })
    }

    fn parse_identifier_until(&mut self, delimiter: u8) -> Option<String> {
        let start = self.position;
        while self.peek()? != delimiter {
            self.position += 1;
        }
        let value = std::str::from_utf8(self.bytes.get(start..self.position)?)
            .ok()?
            .to_owned();
        self.take();
        (!value.is_empty()).then_some(value)
    }
}

#[cfg(test)]
mod tests {

    use crate::analyzer::jvm::java_artifact::*;

    use brokk_bifrost_analysis::analyzer::semantic_model::Completeness;

    use crate::analyzer::jvm::external::TestClassFile;

    use crate::analyzer::jvm::external::TestClassMethod;

    use crate::analyzer::jvm::external::write_test_class_jar;

    use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredSemanticModelPack;

    use brokk_bifrost_semantic::analyzer::semantic_model::compiler::CompilerOptions;

    use brokk_bifrost_semantic::analyzer::semantic_model::compiler::compile_pack;
    use std::fs;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use zip::write::SimpleFileOptions;

    #[test]
    #[hardwon("#10572: JVM class finality was conflated with restricted sealed inheritance")]
    fn class_finality_tracks_class_flags_and_attributes_across_surface_and_pack() {
        use crate::analyzer::jvm::external::{TestClassAccess, test_class_file_bytes_with_access};
        use brokk_bifrost_semantic::analyzer::semantic_model::{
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
            if sealed {
                // A contradictory producer claim cannot certify finality.
                // This fixture's class attribute adds ten bytes to its header.
                let mut invalid = bytes.clone();
                let flags_offset = invalid.len() - 24;
                invalid[flags_offset..flags_offset + 2]
                    .copy_from_slice(&(flags | 0x0010).to_be_bytes());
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
        assert_eq!(pack.schema_version, 43);
        assert!(pack.producer.version.ends_with("+jvm-pack-2"));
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
            ("Enum", None, false),
            ("Bodies", None, false),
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
            inventory.enclosing_type_parameters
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
        // Schema 20 shipped without enclosing_type_parameters, so a pack that
        // carries the field must say 21; under the older label it is rejected.
        assert!(pack.schema_version >= 21, "{}", pack.schema_version);
        let mut relabeled = pack.clone();
        relabeled.schema_version = 20;
        // Schema 20 also predates class finality (43); clear it so the check
        // below isolates the enclosing-type-parameter gate.
        for shard in &mut relabeled.shards {
            if let AuthoredPayload::DeclarationFacts { types, .. } = &mut shard.payload {
                for fact in types {
                    fact.is_final = None;
                }
            }
        }
        let errors = compile_pack(&relabeled, &CompilerOptions::default())
            .expect_err("enclosing type parameters must not validate under schema 20");
        assert!(
            errors
                .iter()
                .any(|diagnostic| diagnostic.code == "jvm_inventory.schema_version"),
            "{errors:#?}"
        );
        // The validator's enclosing-chain check must reach Outer through the
        // nested_types relation: an enclosing name Outer does not declare is
        // rejected rather than silently skipped.
        let mut tampered = pack.clone();
        let AuthoredPayload::DeclarationFacts { types, .. } = &mut tampered.shards[0].payload
        else {
            panic!("Java producer must emit declarations");
        };
        types
            .iter_mut()
            .find(|owner| owner.name == "enclosing.Outer.Inner")
            .and_then(|owner| owner.jvm_inventory.as_mut())
            .expect("inner class inventory")
            .enclosing_type_parameters = vec!["Q".to_owned()];
        let errors = compile_pack(&tampered, &CompilerOptions::default()).expect_err(
            "an enclosing parameter the outer class does not declare must not validate",
        );
        assert!(
            errors
                .iter()
                .any(|diagnostic| diagnostic.code == "jvm_inventory.unknown_enclosing_parameter"),
            "{errors:#?}"
        );
        let (types, members) = declarations(pack);
        let inner = types
            .iter()
            .find(|owner| owner.name == "enclosing.Outer.Inner")
            .unwrap();
        assert_eq!(
            inner
                .jvm_inventory
                .as_ref()
                .unwrap()
                .enclosing_type_parameters,
            ["T"]
        );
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
            let class = jclassfile::class_file::parse(&bytes).unwrap();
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
        assert_eq!(
            source.completeness,
            Completeness::Complete,
            "{:?}",
            source.diagnostics
        );
        assert!(source.diagnostics.is_empty(), "{:?}", source.diagnostics);
        assert_eq!(
            class.completeness,
            Completeness::Complete,
            "{:?}",
            class.diagnostics
        );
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
    fn source_jar_limits_and_diagnostics_are_bounded() {
        let temp = tempfile::tempdir().unwrap();
        let source_jar = temp.path().join("fixture-sources.jar");
        write_source_jar(&source_jar);
        let limited = JavaJarPackProducer.produce_exact_artifact(
            &request(source_jar, ExternalArtifactKind::JavaSourceJar),
            &ArtifactProducerLimits {
                max_records: 1,
                ..ArtifactProducerLimits::default()
            },
        );
        assert_eq!(limited.completeness, Completeness::Partial);
        assert!(limited.pack.is_some());
        assert!(
            limited
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.records")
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
        assert!(matches!(
            production.diagnostics[0].code.as_str(),
            "java.archive.invalid" | "limit.archive_directory"
        ));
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
