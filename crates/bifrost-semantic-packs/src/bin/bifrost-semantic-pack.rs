use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use brokk_bifrost_analysis::CancellationToken;
// Links the complete language table (`__brokk_bifrost_language_supports_v1`).
use brokk_bifrost_analysis::analyzer::semantic_model::csmi::{
    CsmiDiagnostic, CsmiDocument, CsmiProfileValidation, CsmiResourceError, CsmiResourceResolver,
    CsmiVocabularySupport, validate_csmi_document, validate_csmi_pack, validate_resource_size,
};
use brokk_bifrost_analysis::analyzer::semantic_model::{
    CatalogCoordinate, CatalogOpenMode, CatalogOptions, CompilerOptions,
    SemanticModelActivationControl, SemanticModelActivationEvidence,
    SemanticModelActivationRequest, SemanticModelControlAction, SemanticModelControlScope,
    SemanticModelPackSelector, SemanticModelResolutionOutcome, SemanticModelRuntimeLimits,
    SemanticPackCatalog, SourceFormat, WorkspaceSemanticModelOptions, compile_source,
    discover_workspace_semantic_models, lint_semantic_model_source, resolve_active_semantic_models,
    semantic_model_inventory, source_format_for_path, validate_semantic_model_source,
    write_compiled_semantic_model_pack,
};
use brokk_bifrost_language_registry as _;
use brokk_bifrost_semantic_packs::release_bundle::{
    BundleInput, ReleaseBundleRejects, generate_release_bundle, install_release_bundle,
    merge_release_bundles, verify_release_bundle,
};
use brokk_bifrost_semantic_packs::summary_foundry::framework_pack::{
    convert_framework_candidates, write_framework_packs,
};
use brokk_bifrost_semantic_packs::summary_foundry::golden_pack::{
    convert_golden_candidates, realm_by_name, write_golden_packs,
};
use brokk_bifrost_semantic_packs::summary_foundry::sanitizer_pack::{
    convert_sanitizer_candidates, write_sanitizer_packs,
};
use brokk_bifrost_semantic_packs::summary_foundry::{
    FoundryPins, FoundryRunInputs, run_foundry_join,
};
use semver::{Version, VersionReq};
use serde::Deserialize;
use serde::Serialize;
use serde_json::json;

const CLI_ERROR_FORMAT: &str = "bifrost_semantic_model_cli_error/v1";
const CSMI_CHECK_FORMAT: &str = "bifrost_csmi_check/v2";
const MAX_INVENTORY_PACKS: usize = 65_536;

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Human,
    Json,
}

struct CommandFailure {
    code: u8,
    message: String,
    format: OutputFormat,
}

fn main() -> ExitCode {
    match run(env::args_os().skip(1).collect()) {
        Ok(code) => ExitCode::from(code),
        Err(failure) => {
            match failure.format {
                OutputFormat::Human => eprintln!("error: {}", failure.message),
                OutputFormat::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "format": CLI_ERROR_FORMAT,
                        "code": "command.failed",
                        "exit_status": failure.code,
                        "error": failure.message,
                    }))
                    .expect("CLI error JSON is serializable")
                ),
            }
            ExitCode::from(failure.code)
        }
    }
}

fn run(mut arguments: Vec<OsString>) -> Result<u8, CommandFailure> {
    let format = remove_format(&mut arguments)?;
    let Some(command) = take_utf8(&mut arguments, 0)? else {
        return Err(failure(2, usage(), format));
    };
    match command.as_str() {
        "validate" => validate_command(arguments, format),
        "lint" => lint_command(arguments, format),
        "csmi-check" => csmi_check_command(arguments, format),
        "compile" => compile_command(arguments, format),
        "list" => list_command(arguments, format),
        "workspace-check" => workspace_check_command(arguments, format),
        "generate" => generate_command(arguments, format),
        "merge" => merge_command(arguments, format),
        "verify" => verify_command(arguments, format),
        "install" => install_command(arguments, format),
        "reindex" => reindex_command(arguments, format),
        "repair-quarantine" => repair_quarantine_command(arguments, format),
        "codeql-rust-audit" => codeql_rust_audit_command(arguments, format),
        "codeql-rust-summaries" => codeql_rust_summaries_command(arguments, format),
        "codeql-jdk-summaries" => codeql_jdk_summaries_command(arguments, format),
        "codeql-jvm-catalogs" => codeql_jvm_catalogs_command(arguments, format),
        "summary-corpus-join" => summary_corpus_join_command(arguments, format),
        "sanitizer-pack" => sanitizer_pack_command(arguments, format),
        "framework-decl-pack" => framework_decl_pack_command(arguments, format),
        "golden-summary-pack" => golden_summary_pack_command(arguments, format),
        _ => Err(failure(2, usage(), format)),
    }
}

fn codeql_rust_audit_command(
    arguments: Vec<OsString>,
    format: OutputFormat,
) -> Result<u8, CommandFailure> {
    let [root, report] = arguments.as_slice() else {
        return Err(failure(
            2,
            "usage: bifrost-semantic-pack codeql-rust-audit RUST_QL_LIB REPORT_JSON",
            format,
        ));
    };
    let files = rust_mad_files(Path::new(root), format)?;
    let audit =
        brokk_bifrost_semantic_packs::summary_foundry::codeql::rust::audit_pinned_rust_models(
            &files,
        )
        .map_err(|error| failure(2, error, format))?;
    let bytes =
        serde_json::to_vec_pretty(&audit).map_err(|error| failure(2, error.to_string(), format))?;
    let destination = Path::new(report);
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .map_err(|error| failure(2, format!("create report: {error}"), format))?;
    std::io::Write::write_all(&mut temporary, &bytes)
        .map_err(|error| failure(2, format!("write report: {error}"), format))?;
    temporary
        .persist(destination)
        .map_err(|error| failure(2, format!("persist report: {error}"), format))?;
    Ok(0)
}

fn rust_mad_files(
    root: &Path,
    format: OutputFormat,
) -> Result<Vec<(String, Vec<u8>)>, CommandFailure> {
    let mut files = Vec::new();
    for relative in ["codeql/rust/frameworks", "ext/generated"] {
        let directory = root.join(relative);
        let input = brokk_bifrost_semantic_packs::summary_foundry::read_codeql_models(&directory)
            .map_err(|error| failure(2, format!("read {relative}: {error}"), format))?;
        files.extend(
            input
                .into_iter()
                .map(|(name, bytes)| (format!("{relative}/{name}"), bytes)),
        );
    }
    Ok(files)
}

fn codeql_rust_summaries_command(
    arguments: Vec<OsString>,
    format: OutputFormat,
) -> Result<u8, CommandFailure> {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        ArtifactProducerLimits, ArtifactProductionRequest, ExternalArtifactKind,
        read_exact_source_set,
    };
    use brokk_bifrost_rust_analysis::analyzer::rust::RustdocJsonPackProducer;
    use brokk_bifrost_semantic_packs::release_bundle::{PinnedPackKind, PinnedPackSpec};
    use brokk_bifrost_semantic_packs::summary_foundry::codeql::rust::{
        StdlibDeclarationEvidence, apply_std_summary_output, audit_pinned_rust_models,
        build_std_taint_summary_pack, preflight_std_free_functions, std_endpoint_catalogs,
    };
    use sha2::Digest as _;
    let [
        mad_root,
        spec_path,
        source_root,
        pack_path,
        catalog_dir,
        report_path,
    ] = arguments.as_slice()
    else {
        return Err(failure(
            2,
            "usage: bifrost-semantic-pack codeql-rust-summaries RUST_QL_LIB STDLIB_SPEC STDLIB_SOURCE_SET PACK_JSON CATALOG_DIR REPORT_JSON",
            format,
        ));
    };
    let files = rust_mad_files(Path::new(mad_root), format)?;
    let mut audit = audit_pinned_rust_models(&files).map_err(|error| failure(2, error, format))?;
    let spec_bytes = fs::read(spec_path).map_err(|error| failure(2, error.to_string(), format))?;
    let spec: PinnedPackSpec = serde_json::from_slice(&spec_bytes)
        .map_err(|error| failure(2, format!("stdlib spec: {error}"), format))?;
    let PinnedPackKind::RustdocJsonSet { crates } = &spec.kind else {
        return Err(failure(
            2,
            "expected a rustdoc JSON source-set spec",
            format,
        ));
    };
    let paths = crates
        .iter()
        .map(|item| PathBuf::from(&item.path))
        .collect::<Vec<_>>();
    let limits = ArtifactProducerLimits::default();
    let artifact = read_exact_source_set(Path::new(source_root), &paths, 3, 8, &limits)
        .map_err(|error| failure(2, format!("stdlib source set: {error:?}"), format))?;
    if artifact.sha256() != spec.artifact.sha256 {
        return Err(failure(
            2,
            "stdlib source-set digest differs from pinned spec",
            format,
        ));
    }
    let request = ArtifactProductionRequest {
        path: PathBuf::from(source_root),
        artifact_kind: ExternalArtifactKind::RustdocJsonSet,
        pack_id: spec.pack_id.clone(),
        pack_version: spec.pack_version.clone(),
        ecosystem: spec.ecosystem.clone(),
        compatibility: spec.compatibility.clone(),
        activation: spec.activation.clone(),
        provenance: spec.provenance.clone(),
        license: spec.license.clone(),
        safety: spec.safety.clone(),
    };
    let crate_paths = crates
        .iter()
        .map(|item| (item.name.clone(), item.path.clone()))
        .collect::<Vec<_>>();
    let production = RustdocJsonPackProducer.produce_loaded_source_set(
        &request,
        &limits,
        None,
        &artifact,
        &crate_paths,
    );
    let declarations = production.pack.ok_or_else(|| {
        failure(
            2,
            format!("stdlib declarations: {:?}", production.diagnostics),
            format,
        )
    })?;
    let expected = StdlibDeclarationEvidence {
        pack_id: &spec.pack_id,
        version: &spec.pack_version,
        source_set_digest: &spec.artifact.sha256,
    };
    let certified = preflight_std_free_functions(&audit, &declarations, &expected)
        .map_err(|error| failure(2, error, format))?;
    let (pack, emitted) = build_std_taint_summary_pack(&audit, &declarations, &expected)
        .map_err(|error| failure(2, error, format))?;
    let emitted_transfer_count = pack
        .shards
        .iter()
        .map(|shard| {
            match &shard.payload {
            brokk_bifrost_analysis::analyzer::semantic_model::AuthoredPayload::ProcedureSummaries {
                summaries,
            } => summaries.iter().map(|summary| summary.transfers.len()).sum::<usize>(),
            _ => 0,
        }
        })
        .sum();
    let (catalogs, catalog_rows) = std_endpoint_catalogs(&audit, &certified)
        .map_err(|error| failure(2, format!("Rust endpoint catalogs: {error}"), format))?;
    let pack_bytes =
        serde_json::to_vec_pretty(&pack).map_err(|error| failure(2, error.to_string(), format))?;
    compile_source(SourceFormat::Json, &pack_bytes, &CompilerOptions::default())
        .map_err(|errors| failure(2, format!("generated pack is invalid: {errors:?}"), format))?;
    apply_std_summary_output(
        &mut audit,
        &certified,
        &emitted,
        &catalog_rows,
        emitted_transfer_count,
        &pack_bytes,
    )
    .map_err(|error| failure(2, error, format))?;
    fs::create_dir_all(catalog_dir).map_err(|error| failure(2, error.to_string(), format))?;
    for (name, catalog) in catalogs {
        let bytes = serde_json::to_vec_pretty(&catalog)
            .map_err(|error| failure(2, error.to_string(), format))?;
        audit.artifact_digests.insert(
            format!("catalog:{name}"),
            brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
                &sha2::Sha256::digest(&bytes).into(),
            ),
        );
        fs::write(Path::new(catalog_dir).join(format!("{name}.json")), bytes)
            .map_err(|error| failure(2, error.to_string(), format))?;
    }
    audit
        .artifact_digests
        .insert(spec.pack_id.clone(), spec.artifact.sha256.clone());
    let report_bytes =
        serde_json::to_vec_pretty(&audit).map_err(|error| failure(2, error.to_string(), format))?;
    for (path, bytes) in [
        (Path::new(pack_path), pack_bytes),
        (Path::new(report_path), report_bytes),
    ] {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| failure(2, error.to_string(), format))?;
        }
        fs::write(path, bytes).map_err(|error| failure(2, error.to_string(), format))?;
    }
    Ok(0)
}

fn codeql_jdk_summaries_command(
    arguments: Vec<OsString>,
    format: OutputFormat,
) -> Result<u8, CommandFailure> {
    let [models, commit, java_home, pack_path, report_path] = arguments.as_slice() else {
        return Err(failure(
            2,
            "usage: bifrost-semantic-pack codeql-jdk-summaries EXT_DIRECTORY CODEQL_COMMIT JAVA_HOME PACK_JSON REPORT_JSON",
            format,
        ));
    };
    use brokk_bifrost_semantic_packs::summary_foundry::codeql::jdk;
    let JdkGenerationInputs { files, types } =
        jdk_generation_inputs(models, commit, java_home, format)?;
    let commit = commit.to_str().expect("validated UTF-8 commit");
    let (pack, report) = jdk::generate_jdk_summaries(&files, &types, commit)
        .map_err(|error| failure(2, error.to_string(), format))?;
    let source = serde_json::to_string_pretty(&pack).expect("pack is serializable") + "\n";
    compile_source(
        SourceFormat::Json,
        source.as_bytes(),
        &CompilerOptions::default(),
    )
    .map_err(|errors| failure(2, format!("generated pack is invalid: {errors:?}"), format))?;
    let report = serde_json::to_string_pretty(&report).expect("report is serializable") + "\n";
    for (path, bytes) in [
        (Path::new(pack_path), source),
        (Path::new(report_path), report),
    ] {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| failure(2, error.to_string(), format))?;
        }
        fs::write(path, bytes).map_err(|error| failure(2, error.to_string(), format))?;
    }
    Ok(0)
}

struct JdkGenerationInputs {
    files: Vec<(String, Vec<u8>)>,
    types: Vec<brokk_bifrost_semantic_packs::summary_foundry::codeql::jdk::JvmType>,
}

fn jdk_generation_inputs(
    models: &OsString,
    commit: &OsString,
    java_home: &OsString,
    format: OutputFormat,
) -> Result<JdkGenerationInputs, CommandFailure> {
    use brokk_bifrost_jvm_analysis::analyzer::jvm::external::JvmDependencyPackAdapter;
    use brokk_bifrost_semantic_packs::summary_foundry::{codeql::jdk, read_codeql_models};
    validate_codeql_commit(commit, format)?;
    let files = read_codeql_models(Path::new(models))
        .map_err(|error| failure(2, error.to_string(), format))?;
    let production = JvmDependencyPackAdapter::read_jdk_jmod_declarations(Path::new(java_home))
        .map_err(|error| failure(2, error, format))?;
    if production.completeness
        != brokk_bifrost_analysis::analyzer::semantic_model::Completeness::Complete
    {
        return Err(failure(
            2,
            format!(
                "JDK declarations are incomplete: {:?}",
                production.diagnostics
            ),
            format,
        ));
    }
    let declarations = production
        .pack
        .ok_or_else(|| failure(2, "JDK producer emitted no pack", format))?;
    let types = jdk::declarations(&declarations).map_err(|error| failure(2, error, format))?;
    Ok(JdkGenerationInputs { files, types })
}

fn codeql_jvm_catalogs_command(
    arguments: Vec<OsString>,
    format: OutputFormat,
) -> Result<u8, CommandFailure> {
    let [
        models,
        commit,
        prefix,
        version,
        directory,
        report_path,
        inputs @ ..,
    ] = arguments.as_slice()
    else {
        return Err(failure(
            2,
            "usage: bifrost-semantic-pack codeql-jvm-catalogs EXT_DIRECTORY CODEQL_COMMIT CATALOG_PREFIX CATALOG_VERSION CATALOG_DIR REPORT_JSON (--java-home DIR | --jar FILE)...",
            format,
        ));
    };
    if inputs.is_empty() || inputs.len() % 2 != 0 {
        return Err(failure(2, usage(), format));
    }
    let prefix = prefix
        .to_str()
        .filter(|prefix| {
            !prefix.is_empty()
                && prefix
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
        .ok_or_else(|| {
            failure(
                2,
                "CATALOG_PREFIX must be lowercase ASCII letters, digits, and hyphens",
                format,
            )
        })?;
    let version = version
        .to_str()
        .and_then(|text| text.parse::<u32>().ok())
        .filter(|version| *version > 0)
        .ok_or_else(|| {
            failure(
                2,
                "CATALOG_VERSION must be a positive 32-bit integer",
                format,
            )
        })?;
    use brokk_bifrost_analysis::analyzer::semantic_model::Completeness;
    use brokk_bifrost_jvm_analysis::analyzer::jvm::external::JvmDependencyPackAdapter;
    use brokk_bifrost_semantic_packs::summary_foundry::{codeql::jdk, read_codeql_models};
    let commit_text = validate_codeql_commit(commit, format)?;
    let files = read_codeql_models(Path::new(models))
        .map_err(|error| failure(2, error.to_string(), format))?;
    let mut types = Vec::new();
    let (input_pairs, remainder) = inputs.as_chunks::<2>();
    assert!(remainder.is_empty(), "input pairs were validated above");
    for pair in input_pairs {
        let input_path = Path::new(&pair[1]);
        let production = match pair[0].to_str() {
            Some("--java-home") => JvmDependencyPackAdapter::read_jdk_jmod_declarations(input_path)
                .map_err(|error| failure(2, error, format))?,
            Some("--jar") => JvmDependencyPackAdapter::read_jar_declarations(input_path)
                .map_err(|error| failure(2, error, format))?,
            _ => return Err(failure(2, usage(), format)),
        };
        if production.completeness != Completeness::Complete {
            return Err(failure(
                2,
                format!(
                    "JVM declarations are incomplete for {}: {:?}",
                    input_path.display(),
                    production.diagnostics
                ),
                format,
            ));
        }
        let declarations = production.pack.ok_or_else(|| {
            failure(
                2,
                format!("JVM producer emitted no pack for {}", input_path.display()),
                format,
            )
        })?;
        types.extend(jdk::declarations(&declarations).map_err(|error| failure(2, error, format))?);
    }
    let (catalogs, report) = brokk_bifrost_semantic_packs::summary_foundry::codeql::jdk::catalogs::generate_jvm_catalogs(
        &files, &types, commit_text, prefix, version,
    ).map_err(|error| failure(2, error.to_string(), format))?;
    fs::create_dir_all(directory).map_err(|error| failure(2, error.to_string(), format))?;
    for (name, catalog) in catalogs {
        let bytes = serde_json::to_string_pretty(&catalog).expect("catalog JSON") + "\n";
        fs::write(Path::new(directory).join(format!("{name}.json")), bytes)
            .map_err(|error| failure(2, error.to_string(), format))?;
    }
    if let Some(parent) = Path::new(report_path).parent() {
        fs::create_dir_all(parent).map_err(|error| failure(2, error.to_string(), format))?;
    }
    let mut report = serde_json::to_value(&report).expect("report JSON");
    report.sort_all_objects();
    fs::write(
        report_path,
        serde_json::to_string_pretty(&report).expect("report JSON") + "\n",
    )
    .map_err(|error| failure(2, error.to_string(), format))?;
    Ok(0)
}

fn validate_codeql_commit(commit: &OsString, format: OutputFormat) -> Result<&str, CommandFailure> {
    let commit = commit
        .to_str()
        .ok_or_else(|| failure(2, "CodeQL commit must be UTF-8", format))?;
    if commit.len() != 40 || !commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(failure(
            2,
            "CodeQL commit must be a full 40-character hexadecimal revision",
            format,
        ));
    }
    Ok(commit)
}

fn csmi_check_command(
    arguments: Vec<OsString>,
    format: OutputFormat,
) -> Result<u8, CommandFailure> {
    let [input] = arguments.as_slice() else {
        return Err(failure(2, usage(), format));
    };
    let input = PathBuf::from(input);
    let bytes = read(&input, format)?;
    let is_manifest = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|value| value.get("documentType")?.as_str().map(str::to_owned))
        .is_some_and(|document_type| document_type == "pack-manifest");
    let support = CsmiVocabularySupport::empty();
    let report = if is_manifest {
        let root = input.parent().unwrap_or_else(|| Path::new("."));
        let result = validate_csmi_pack(&bytes, &DirectoryCsmiResources { root }, &support);
        CsmiCheckReport {
            format: CSMI_CHECK_FORMAT,
            input_kind: "pack",
            structural_valid: result.structural_valid,
            semantic_valid: result.semantic_valid,
            integrity_valid: Some(result.integrity_valid),
            interpretable: result.interpretable,
            valid: result.valid(),
            profiles: result.profiles.into_iter().map(Into::into).collect(),
            diagnostics: result.diagnostics,
        }
    } else {
        let result = validate_csmi_document(&bytes, &support);
        let input_kind = match result.document.as_ref() {
            Some(CsmiDocument::Manifest(_)) => "pack",
            Some(CsmiDocument::Semantic(_)) | None => "document",
        };
        CsmiCheckReport {
            format: CSMI_CHECK_FORMAT,
            input_kind,
            structural_valid: result.structural_valid,
            semantic_valid: result.semantic_valid,
            integrity_valid: None,
            interpretable: result.interpretable,
            valid: result.valid(),
            profiles: result.profiles.into_iter().map(Into::into).collect(),
            diagnostics: result.diagnostics,
        }
    };
    match format {
        OutputFormat::Json => print_json(&report),
        OutputFormat::Human => {
            println!(
                "CSMI {}: {} (structural={}, semantic={}, integrity={}, interpretable={})",
                report.input_kind,
                if report.valid { "valid" } else { "invalid" },
                report.structural_valid,
                report.semantic_valid,
                report
                    .integrity_valid
                    .map_or("not-applicable".to_owned(), |value| value.to_string()),
                report.interpretable,
            );
            for diagnostic in &report.diagnostics {
                println!(
                    "error {} at {}: {}",
                    diagnostic.code, diagnostic.path, diagnostic.message
                );
            }
            for profile in &report.profiles {
                println!(
                    "profile {} {}: schema-recognized={}, structural={}, semantic-support={}",
                    profile.identifier,
                    profile.version,
                    profile.schema_recognized,
                    profile.structural_valid,
                    profile.semantically_supported,
                );
            }
        }
    }
    Ok(u8::from(!report.valid))
}

struct DirectoryCsmiResources<'a> {
    root: &'a Path,
}

impl CsmiResourceResolver for DirectoryCsmiResources<'_> {
    fn read_resource(&self, path: &str, expected_size: u64) -> Result<Vec<u8>, CsmiResourceError> {
        let mut resource_path = self.root.to_path_buf();
        for component in Path::new(path).components() {
            let std::path::Component::Normal(component) = component else {
                return Err(CsmiResourceError::InvalidPath {
                    path: path.to_owned(),
                    reason: "resource path must contain only normal relative components".to_owned(),
                });
            };
            resource_path.push(component);
            let metadata =
                fs::symlink_metadata(&resource_path).map_err(|_| CsmiResourceError::Missing {
                    path: path.to_owned(),
                })?;
            if metadata.file_type().is_symlink() {
                return Err(CsmiResourceError::InvalidPath {
                    path: path.to_owned(),
                    reason: "resource path must not traverse a symbolic link".to_owned(),
                });
            }
        }
        let bytes = fs::read(resource_path).map_err(|_| CsmiResourceError::Missing {
            path: path.to_owned(),
        })?;
        validate_resource_size(path, &bytes, expected_size)?;
        Ok(bytes)
    }
}

#[derive(Serialize)]
struct CsmiCheckReport {
    format: &'static str,
    input_kind: &'static str,
    structural_valid: bool,
    semantic_valid: bool,
    integrity_valid: Option<bool>,
    interpretable: bool,
    valid: bool,
    profiles: Vec<CsmiCheckProfileReport>,
    #[serde(serialize_with = "serialize_csmi_diagnostics")]
    diagnostics: Vec<CsmiDiagnostic>,
}

#[derive(Serialize)]
struct CsmiCheckProfileReport {
    identifier: String,
    version: String,
    schema: String,
    schema_recognized: bool,
    structural_valid: bool,
    semantically_supported: bool,
}

impl From<CsmiProfileValidation> for CsmiCheckProfileReport {
    fn from(profile: CsmiProfileValidation) -> Self {
        Self {
            identifier: profile.identifier,
            version: profile.version,
            schema: profile.schema,
            schema_recognized: profile.recognized,
            structural_valid: profile.structural_valid,
            semantically_supported: profile.semantically_supported,
        }
    }
}

fn serialize_csmi_diagnostics<S>(
    diagnostics: &[CsmiDiagnostic],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    diagnostics
        .iter()
        .map(|diagnostic| {
            json!({
                "severity": "error",
                "code": diagnostic.code,
                "path": diagnostic.path,
                "message": diagnostic.message,
            })
        })
        .collect::<Vec<_>>()
        .serialize(serializer)
}

fn validate_command(arguments: Vec<OsString>, format: OutputFormat) -> Result<u8, CommandFailure> {
    let (source_format, bytes) = read_source_argument(arguments, format)?;
    let report = validate_semantic_model_source(source_format, &bytes, &CompilerOptions::default());
    print_source_report(&report, format);
    Ok(u8::from(!report.valid || !report.diagnostics.is_empty()))
}

fn lint_command(arguments: Vec<OsString>, format: OutputFormat) -> Result<u8, CommandFailure> {
    let (source_format, bytes) = read_source_argument(arguments, format)?;
    let report = lint_semantic_model_source(source_format, &bytes, &CompilerOptions::default());
    print_source_report(&report, format);
    Ok(u8::from(!report.valid || !report.diagnostics.is_empty()))
}

fn read_source_argument(
    arguments: Vec<OsString>,
    format: OutputFormat,
) -> Result<(SourceFormat, Vec<u8>), CommandFailure> {
    let [source] = arguments.as_slice() else {
        return Err(failure(2, usage(), format));
    };
    let path = PathBuf::from(source);
    Ok((source_format(&path, format)?, read(&path, format)?))
}

fn compile_command(arguments: Vec<OsString>, format: OutputFormat) -> Result<u8, CommandFailure> {
    let [source, output] = arguments.as_slice() else {
        return Err(failure(2, usage(), format));
    };
    let source = PathBuf::from(source);
    let output = PathBuf::from(output);
    let source_format = source_format(&source, format)?;
    let bytes = read(&source, format)?;
    let compiled = match compile_source(source_format, &bytes, &CompilerOptions::default()) {
        Ok(compiled) => compiled,
        Err(_) => {
            let report =
                validate_semantic_model_source(source_format, &bytes, &CompilerOptions::default());
            print_source_report(&report, format);
            return Ok(1);
        }
    };
    let report = write_compiled_semantic_model_pack(&output, &compiled).map_err(|error_value| {
        failure(
            2,
            format!("cannot write {}: {error_value}", output.display()),
            format,
        )
    })?;
    match format {
        OutputFormat::Json => print_json(&report),
        OutputFormat::Human => println!(
            "compiled {} shard(s) to {} ({})",
            report.shard_paths.len(),
            output.display(),
            report.manifest_content_sha256
        ),
    }
    Ok(0)
}

fn quarantine_recovery_guidance(catalog_root: &Path) -> String {
    #[cfg(windows)]
    {
        format!(
            "Inspect recovery with: bifrost-semantic-pack repair-quarantine CATALOG --dry-run\nCatalog path: {}",
            catalog_root.display()
        )
    }
    #[cfg(not(windows))]
    {
        if let Some(root) = catalog_root.to_str() {
            let quoted_root = format!("'{}'", root.replace('\'', "'\\''"));
            format!(
                "Inspect recovery with: bifrost-semantic-pack repair-quarantine {quoted_root} --dry-run"
            )
        } else {
            "Inspect this catalog with repair-quarantine --dry-run, passing its original filesystem path.".into()
        }
    }
}

fn list_command(arguments: Vec<OsString>, format: OutputFormat) -> Result<u8, CommandFailure> {
    let (catalog_root, activation_path) = match arguments.as_slice() {
        [catalog_root] => (PathBuf::from(catalog_root), None),
        [catalog_root, activation_path] => (
            PathBuf::from(catalog_root),
            Some(PathBuf::from(activation_path)),
        ),
        _ => return Err(failure(2, usage(), format)),
    };
    let catalog = SemanticPackCatalog::open(
        &catalog_root,
        CatalogOpenMode::ReadOnly,
        CatalogOptions::default(),
    )
    .map_err(|error_value| failure(2, error_value.to_string(), format))?;
    let active = if let Some(path) = activation_path {
        let input: ActivationInput = serde_json::from_slice(&read(&path, format)?)
            .map_err(|error_value| failure(2, error_value.to_string(), format))?;
        let request = input.into_request(format)?;
        match resolve_active_semantic_models(&catalog, &request, &CancellationToken::default()) {
            SemanticModelResolutionOutcome::Ready(active) => Some(active),
            SemanticModelResolutionOutcome::Incomplete { .. }
            | SemanticModelResolutionOutcome::Cancelled(_)
            | SemanticModelResolutionOutcome::Unavailable(_) => {
                return Err(failure(
                    2,
                    "activation did not produce a complete active model set",
                    format,
                ));
            }
        }
    } else {
        None
    };
    let quarantined_count: u64 = catalog
        .connection
        .lock()
        .expect("semantic-pack catalog connection mutex poisoned")
        .query_row(
            "SELECT COUNT(*) FROM catalog_packs WHERE state='quarantined'",
            [],
            |row| row.get(0),
        )
        .map_err(|error| {
            failure(
                2,
                format!("count quarantined catalog packs: {error}"),
                format,
            )
        })?;
    let report = semantic_model_inventory(&catalog, active.as_ref(), MAX_INVENTORY_PACKS).map_err(
        |error| {
            let message = if quarantined_count > 0 {
                format!("{error}\n{}", quarantine_recovery_guidance(&catalog_root))
            } else {
                error.to_string()
            };
            failure(2, message, format)
        },
    )?;
    match format {
        OutputFormat::Json => print_json(&report),
        OutputFormat::Human => {
            for pack in &report.installed {
                let sources = pack
                    .sources
                    .iter()
                    .map(|source| format!("{}:{}", source.source_kind, source.source_id))
                    .collect::<Vec<_>>()
                    .join(", ");
                println!(
                    "installed {} {} [{}] sources=[{}]",
                    pack.pack_id, pack.pack_version, pack.state, sources
                );
            }
            if report
                .installed
                .iter()
                .any(|pack| pack.state == "quarantined")
            {
                println!("{}", quarantine_recovery_guidance(&catalog_root));
            }
            for pack in &report.active {
                println!(
                    "active {} {} {} via {}:{}; {}",
                    pack.pack_id,
                    pack.pack_version,
                    pack.shard_id,
                    pack.source_kind,
                    pack.source_id,
                    pack.activation_reason
                );
            }
            for explanation in &report.activation_explanations {
                println!(
                    "{} {} {} via {}:{}; {}",
                    explanation.status,
                    explanation.pack_id.as_deref().unwrap_or("<unknown>"),
                    explanation.shard_id,
                    explanation.source_kind,
                    explanation.source_id,
                    explanation.reason
                );
            }
        }
    }
    Ok(if report.complete { 0 } else { 2 })
}

fn workspace_check_command(
    arguments: Vec<OsString>,
    format: OutputFormat,
) -> Result<u8, CommandFailure> {
    let [workspace] = arguments.as_slice() else {
        return Err(failure(2, usage(), format));
    };
    let report = discover_workspace_semantic_models(
        Path::new(workspace),
        WorkspaceSemanticModelOptions::default(),
    );
    match format {
        OutputFormat::Json => print_json(&report),
        OutputFormat::Human => {
            println!(
                "workspace rules: {} ({})",
                if report.enabled {
                    "enabled"
                } else {
                    "disabled"
                },
                report.directory
            );
            for file in &report.files {
                println!(
                    "{} {} sha256={} pack={}",
                    if file.valid { "valid" } else { "invalid" },
                    file.path,
                    file.source_sha256,
                    file.pack_id.as_deref().unwrap_or("<unknown>")
                );
                for diagnostic in &file.diagnostics {
                    println!(
                        "  {:?} {} {}: {}",
                        diagnostic.severity, diagnostic.code, diagnostic.path, diagnostic.message
                    );
                }
            }
            for diagnostic in &report.diagnostics {
                println!(
                    "{:?} {} {}: {}",
                    diagnostic.severity, diagnostic.code, diagnostic.path, diagnostic.message
                );
            }
        }
    }
    if !report.complete && report.files.iter().all(|file| file.valid) {
        Ok(2)
    } else {
        Ok(u8::from(!report.complete))
    }
}

fn generate_command(arguments: Vec<OsString>, format: OutputFormat) -> Result<u8, CommandFailure> {
    require_human_release_output(format)?;
    let Some(output_root) = arguments.first().map(PathBuf::from) else {
        return Err(failure(2, usage(), format));
    };
    let remaining = &arguments[1..];
    if remaining.is_empty() || !remaining.len().is_multiple_of(2) {
        return Err(failure(2, usage(), format));
    }
    let inputs = remaining
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| BundleInput {
            spec_path: PathBuf::from(&pair[0]),
            artifact_path: PathBuf::from(&pair[1]),
        })
        .collect::<Vec<_>>();
    // A one-shot bundle generation owns its retention budget.
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::new(
        brokk_bifrost_analysis::analyzer::AnalyzerConfig::default().retention_budget_bytes(),
    );
    let bundle = generate_release_bundle(&output_root, &inputs, &budget)
        .map_err(|error_value| failure(2, error_value.to_string(), format))?;
    println!(
        "generated {} pinned semantic packs in {}",
        bundle.index.packs.len(),
        output_root.display()
    );
    print_release_rejects(&bundle.rejects);
    Ok(0)
}

fn verify_command(arguments: Vec<OsString>, format: OutputFormat) -> Result<u8, CommandFailure> {
    require_human_release_output(format)?;
    let [output_root] = arguments.as_slice() else {
        return Err(failure(2, usage(), format));
    };
    let output_root = PathBuf::from(output_root);
    let bundle = verify_release_bundle(&output_root)
        .map_err(|error_value| failure(2, error_value.to_string(), format))?;
    println!(
        "verified {} pinned semantic packs in {}",
        bundle.index.packs.len(),
        output_root.display()
    );
    print_release_rejects(&bundle.rejects);
    Ok(0)
}

fn merge_command(arguments: Vec<OsString>, format: OutputFormat) -> Result<u8, CommandFailure> {
    require_human_release_output(format)?;
    let [output, inputs @ ..] = arguments.as_slice() else {
        return Err(failure(2, usage(), format));
    };
    if inputs.is_empty() {
        return Err(failure(2, usage(), format));
    }
    let output_root = PathBuf::from(output);
    let input_roots = inputs.iter().map(PathBuf::from).collect::<Vec<_>>();
    let bundle = merge_release_bundles(&output_root, &input_roots)
        .map_err(|error_value| failure(2, error_value.to_string(), format))?;
    println!(
        "merged {} pinned semantic packs in {}",
        bundle.index.packs.len(),
        output_root.display()
    );
    print_release_rejects(&bundle.rejects);
    Ok(0)
}

/// Print the structured extraction burn-down report: one summary line per
/// pack, then every rejected entry with its reject reason.
fn print_release_rejects(rejects: &ReleaseBundleRejects) {
    for pack in &rejects.packs {
        println!(
            "rejects {}@{}: {} rejected entries, {} suppressed",
            pack.pack_id,
            pack.pack_version,
            pack.rejects.len(),
            pack.suppressed_rejects
        );
        for reject in &pack.rejects {
            println!(
                "  {} {} {}: {}",
                reject.severity,
                reject.code,
                reject.location.as_deref().unwrap_or("<pack>"),
                reject.message
            );
        }
    }
}

fn repair_quarantine_command(
    mut arguments: Vec<OsString>,
    format: OutputFormat,
) -> Result<u8, CommandFailure> {
    const RESTART_NOTICE: &str = "Already-running Bifrost processes (MCP servers, LSP, CLI watchers) must be restarted after repair to see restored packs.";
    let dry_run = if let Some(index) = arguments
        .iter()
        .position(|argument| argument == "--dry-run")
    {
        arguments.remove(index);
        true
    } else {
        false
    };
    let [root] = arguments.as_slice() else {
        return Err(failure(2, usage(), format));
    };
    // Repair is an operation on installed state, never catalog creation.
    let database = Path::new(root).join("catalog.db");
    let metadata = std::fs::metadata(&database).map_err(|error| {
        failure(
            2,
            format!("inspect existing catalog {}: {error}", database.display()),
            format,
        )
    })?;
    if !metadata.is_file() {
        return Err(failure(
            2,
            format!(
                "catalog database is not a regular file: {}",
                database.display()
            ),
            format,
        ));
    }
    let catalog = if dry_run {
        SemanticPackCatalog::open(
            Path::new(root),
            CatalogOpenMode::ReadOnly,
            CatalogOptions::default(),
        )
    } else {
        SemanticPackCatalog::open_for_repair(Path::new(root), CatalogOptions::default())
    }
    .map_err(|error| {
        let message = if matches!(&error, brokk_bifrost_analysis::analyzer::semantic_model::catalog::CatalogError::ReadOnlySchema { .. }) {
            format!("{error}\nRun writable repair to migrate this catalog: bifrost-semantic-pack repair-quarantine CATALOG\nCatalog path (substitute CATALOG using its original filesystem path): {}", Path::new(root).display())
        } else { error.to_string() };
        failure(2, message, format)
    })?;
    let outcomes = if dry_run {
        catalog.inspect_quarantine()
    } else {
        catalog.repair_quarantine()
    }
    .map_err(|error| failure(2, error.to_string(), format))?;
    let unresolved = outcomes.iter().any(|outcome| matches!(outcome.status,
        brokk_bifrost_analysis::analyzer::semantic_model::catalog::QuarantineRepairStatus::Unresolved
        | brokk_bifrost_analysis::analyzer::semantic_model::catalog::QuarantineRepairStatus::ContentDefect));
    match format {
        OutputFormat::Json => print_json(
            &json!({"dry_run": dry_run, "packs": outcomes, "restart_notice": RESTART_NOTICE}),
        ),
        OutputFormat::Human => {
            println!("{RESTART_NOTICE}");
            for outcome in outcomes {
                println!(
                    "{} {:?}: {}",
                    outcome.manifest_digest, outcome.status, outcome.detail
                );
            }
        }
    }
    Ok(u8::from(unresolved))
}

fn reindex_command(arguments: Vec<OsString>, format: OutputFormat) -> Result<u8, CommandFailure> {
    let [root] = arguments.as_slice() else {
        return Err(failure(2, usage(), format));
    };
    let catalog = SemanticPackCatalog::open(
        Path::new(root),
        CatalogOpenMode::ReadWrite,
        CatalogOptions::default(),
    )
    .map_err(|error| failure(2, error.to_string(), format))?;
    let shards = catalog
        .reindex(&CancellationToken::default())
        .map_err(|error| failure(2, error.to_string(), format))?;
    match format {
        OutputFormat::Json => print_json(&json!({"reindexed_shards":shards})),
        OutputFormat::Human => println!("reindexed {shards} semantic shards"),
    }
    Ok(0)
}

fn install_command(arguments: Vec<OsString>, format: OutputFormat) -> Result<u8, CommandFailure> {
    require_human_release_output(format)?;
    let [bundle_root, catalog_root] = arguments.as_slice() else {
        return Err(failure(2, usage(), format));
    };
    let bundle_root = PathBuf::from(bundle_root);
    let catalog_root = PathBuf::from(catalog_root);
    let catalog = SemanticPackCatalog::open(
        &catalog_root,
        CatalogOpenMode::ReadWrite,
        CatalogOptions::default(),
    )
    .map_err(|error_value| failure(2, error_value.to_string(), format))?;
    let installed = install_release_bundle(&bundle_root, &catalog)
        .map_err(|error_value| failure(2, error_value.to_string(), format))?;
    for pack in &installed {
        if !pack.diagnostics.is_empty() {
            println!(
                "{} install diagnostics: {:?}",
                pack.pack_id, pack.diagnostics
            );
        }
    }
    println!(
        "installed {} pinned semantic packs from {} into {}",
        installed.len(),
        bundle_root.display(),
        catalog_root.display()
    );
    Ok(0)
}

/// Translate both pinned summary corpora, round-trip them, and join them.
///
/// The report is written to a file rather than to stdout because it carries
/// every dispute, gap, and skipped row, which is the point of the artifact.
fn summary_corpus_join_command(
    arguments: Vec<OsString>,
    format: OutputFormat,
) -> Result<u8, CommandFailure> {
    require_human_release_output(format)?;
    let (pins, codeql_models, joern_source, report, jvm_sources) = match arguments.as_slice() {
        [pins, codeql_models, joern_source, report] => {
            (pins, codeql_models, joern_source, report, None)
        }
        [pins, codeql_models, joern_source, report, jvm_sources] => (
            pins,
            codeql_models,
            joern_source,
            report,
            Some(PathBuf::from(jvm_sources)),
        ),
        _ => return Err(failure(2, usage(), format)),
    };
    let report_path = PathBuf::from(report);
    let pins = FoundryPins::read(Path::new(pins))
        .map_err(|error_value| failure(2, error_value.to_string(), format))?;
    let mut inputs = FoundryRunInputs::from_pins(
        &pins,
        PathBuf::from(codeql_models),
        PathBuf::from(joern_source),
    )
    .map_err(|error_value| failure(2, error_value.to_string(), format))?;
    inputs.jvm_sources = jvm_sources;
    let joined = run_foundry_join(&inputs)
        .map_err(|error_value| failure(2, error_value.to_string(), format))?;
    if let Some(parent) = report_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|error_value| {
            failure(
                2,
                format!("cannot create {}: {error_value}", parent.display()),
                format,
            )
        })?;
    }
    fs::write(&report_path, joined.to_json()).map_err(|error_value| {
        failure(
            2,
            format!("cannot write {}: {error_value}", report_path.display()),
            format,
        )
    })?;
    for translation in &joined.translation {
        println!(
            "{} entries={} ({} flow, {} no-flow) transfers={} rows={} skipped={}",
            translation.corpus.as_str(),
            translation.entries,
            translation.flow_entries,
            translation.no_flow_entries,
            translation.transfers,
            translation.rows_read,
            translation.skipped_rows
        );
        for (reason, count) in &translation.skips_by_reason {
            println!("  skipped {reason}: {count}");
        }
        for (note, count) in &translation.notes_by_kind {
            println!("  note {note}: {count}");
        }
    }
    if let Some(derivation) = &joined.derivation {
        println!(
            "derived entries={} ({} flow, {} no-flow, {} complete) transfers={} files={} procedures={}",
            derivation.entries,
            derivation.flow_entries,
            derivation.no_flow_entries,
            derivation.complete_entries,
            derivation.transfers,
            derivation.files_read,
            derivation.procedures_read
        );
        println!(
            "  flows finer than the shipped projection: {}",
            derivation.qualified_flows
        );
        for (boundary, count) in &derivation.boundaries_by_kind {
            println!("  boundary {boundary}: {count}");
        }
        for unavailable in &derivation.unavailable_files {
            println!("  unavailable {unavailable}");
        }
    }
    for round_trip in &joined.round_trip {
        println!(
            "{} round-trip entries={} shards={} manifest={}",
            round_trip.corpus.as_str(),
            round_trip.entries,
            round_trip.shards,
            round_trip
                .manifest_content_sha256
                .as_deref()
                .unwrap_or("<failed>")
        );
        for diagnostic in &round_trip.diagnostics {
            println!("  {diagnostic}");
        }
    }
    println!(
        "join agreements={} ({} at the argument-level projection only) disputes={} gaps={}",
        joined.join.agreement_count,
        joined.join.agreements_at_projection_only,
        joined.join.dispute_count,
        joined.join.gap_count
    );
    for (corpus, count) in &joined.join.gaps_by_missing_slot {
        println!("  gaps missing from {corpus}: {count}");
    }
    println!("wrote {}", report_path.display());
    Ok(u8::from(!joined.round_trip_is_clean()))
}

/// Convert the audited k3 sanitizer candidates into `procedure_summaries` packs,
/// gate every entry through the adversarial mechanism gate, and write the pack
/// sources plus the audit report. The conversion is deterministic, so re-running
/// over unchanged candidates rewrites identical bytes.
fn sanitizer_pack_command(
    arguments: Vec<OsString>,
    format: OutputFormat,
) -> Result<u8, CommandFailure> {
    require_human_release_output(format)?;
    let [candidates_dir, output_root] = arguments.as_slice() else {
        return Err(failure(2, usage(), format));
    };
    let conversion = convert_sanitizer_candidates(Path::new(candidates_dir))
        .map_err(|error_value| failure(2, error_value.to_string(), format))?;
    let written = write_sanitizer_packs(&conversion, Path::new(output_root))
        .map_err(|error_value| failure(2, error_value.to_string(), format))?;

    let audit = &conversion.audit;
    println!(
        "gated {} candidates: {} shipped summaries, {} gate-rejected, {} overloads folded, {} adversarial probes",
        audit.candidates_total,
        audit.shipped_summaries,
        audit.gate_rejected,
        audit.folded_overloads,
        audit.adversarial_probes,
    );
    for pack in &audit.packs {
        println!(
            "  {} [{}] {} summaries, {} probes, artifact={}",
            pack.pack_id,
            if pack.pinned { "pinned" } else { "staged" },
            pack.shipped_summaries,
            pack.adversarial_probes,
            pack.artifact,
        );
    }
    for reject in &audit.gate_rejects {
        println!(
            "  reject {} {}: {}",
            reject.reason, reject.target_symbol, reject.message
        );
    }
    for path in &written {
        println!("wrote {}", path.display());
    }
    Ok(0)
}

/// Convert the framework declaration candidates into `declaration_facts` packs
/// so the framework types resolve `external_indexed`, and write the pack sources
/// plus the audit report. The conversion is deterministic.
fn framework_decl_pack_command(
    arguments: Vec<OsString>,
    format: OutputFormat,
) -> Result<u8, CommandFailure> {
    require_human_release_output(format)?;
    let [candidates_dir, output_root] = arguments.as_slice() else {
        return Err(failure(2, usage(), format));
    };
    let conversion = convert_framework_candidates(Path::new(candidates_dir))
        .map_err(|error_value| failure(2, error_value.to_string(), format))?;
    let written = write_framework_packs(&conversion, Path::new(output_root))
        .map_err(|error_value| failure(2, error_value.to_string(), format))?;

    let audit = &conversion.audit;
    println!(
        "converted {} types and {} members into {} declaration pack(s)",
        audit.types_total,
        audit.members_total,
        audit.packs.len(),
    );
    for pack in &audit.packs {
        println!(
            "  {} [{}] {} types, {} members, artifact={}",
            pack.pack_id,
            if pack.pinned { "pinned" } else { "staged" },
            pack.types,
            pack.members,
            pack.artifact,
        );
        if let Some(reason) = &pack.staged_reason {
            println!("    staged: {reason}");
        }
    }
    for path in &written {
        println!("wrote {}", path.display());
    }
    Ok(0)
}

/// Convert one realm's golden-core flow-through summaries into a
/// `procedure_summaries` pack, drop the duplicate-target candidates, and write
/// the pack source plus the audit report. The conversion is deterministic.
fn golden_summary_pack_command(
    arguments: Vec<OsString>,
    format: OutputFormat,
) -> Result<u8, CommandFailure> {
    require_human_release_output(format)?;
    let [candidates_dir, output_root, realm_name] = arguments.as_slice() else {
        return Err(failure(2, usage(), format));
    };
    let realm = realm_name
        .to_str()
        .and_then(realm_by_name)
        .ok_or_else(|| failure(2, usage(), format))?;
    let conversion = convert_golden_candidates(Path::new(candidates_dir), realm)
        .map_err(|error_value| failure(2, error_value.to_string(), format))?;
    let written = write_golden_packs(&conversion, Path::new(output_root))
        .map_err(|error_value| failure(2, error_value.to_string(), format))?;

    let audit = &conversion.audit;
    println!(
        "converted {} candidates: {} shipped summaries, {} rejected",
        audit.candidates_total, audit.shipped_summaries, audit.rejected,
    );
    for pack in &audit.packs {
        println!(
            "  {} [{}] {} summaries, artifact={}",
            pack.pack_id,
            if pack.pinned { "pinned" } else { "staged" },
            pack.shipped_summaries,
            pack.artifact,
        );
    }
    for reject in &audit.rejects {
        println!(
            "  reject {} {}: {}",
            reject.reason, reject.target_symbol, reject.message
        );
    }
    for path in &written {
        println!("wrote {}", path.display());
    }
    Ok(0)
}

fn require_human_release_output(format: OutputFormat) -> Result<(), CommandFailure> {
    if format == OutputFormat::Json {
        Err(failure(
            2,
            "release commands do not support --format json",
            format,
        ))
    } else {
        Ok(())
    }
}

fn remove_format(arguments: &mut Vec<OsString>) -> Result<OutputFormat, CommandFailure> {
    let Some(index) = arguments.iter().position(|argument| argument == "--format") else {
        return Ok(OutputFormat::Human);
    };
    if index + 1 >= arguments.len() {
        return Err(failure(2, usage(), OutputFormat::Human));
    }
    let value = arguments.remove(index + 1);
    arguments.remove(index);
    let value = value
        .into_string()
        .map_err(|_| failure(2, "output format is not UTF-8", OutputFormat::Human))?;
    match value.as_str() {
        "human" => Ok(OutputFormat::Human),
        "json" => Ok(OutputFormat::Json),
        _ => Err(failure(
            2,
            "output format must be human or json",
            OutputFormat::Human,
        )),
    }
}

fn take_utf8(
    arguments: &mut Vec<OsString>,
    index: usize,
) -> Result<Option<String>, CommandFailure> {
    if index >= arguments.len() {
        return Ok(None);
    }
    arguments
        .remove(index)
        .into_string()
        .map(Some)
        .map_err(|_| failure(2, "command is not UTF-8", OutputFormat::Human))
}

fn source_format(path: &Path, format: OutputFormat) -> Result<SourceFormat, CommandFailure> {
    source_format_for_path(path).ok_or_else(|| {
        failure(
            2,
            "source file must have a .json, .yaml, or .yml suffix",
            format,
        )
    })
}

fn read(path: &Path, format: OutputFormat) -> Result<Vec<u8>, CommandFailure> {
    fs::read(path).map_err(|error_value| {
        failure(
            2,
            format!("cannot read {}: {error_value}", path.display()),
            format,
        )
    })
}

fn print_source_report(
    report: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSourceReport,
    format: OutputFormat,
) {
    match format {
        OutputFormat::Json => print_json(report),
        OutputFormat::Human => {
            println!(
                "{} source sha256={} pack={} version={}",
                if report.valid { "valid" } else { "invalid" },
                report.source_sha256,
                report.pack_id.as_deref().unwrap_or("<unknown>"),
                report.pack_version.as_deref().unwrap_or("<unknown>")
            );
            for diagnostic in &report.diagnostics {
                println!(
                    "{:?} {} {}: {}",
                    diagnostic.severity, diagnostic.code, diagnostic.path, diagnostic.message
                );
            }
        }
    }
}

fn print_json(value: &impl Serialize) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).expect("report JSON is serializable")
    );
}

fn failure(code: u8, message: impl Into<String>, format: OutputFormat) -> CommandFailure {
    CommandFailure {
        code,
        message: message.into(),
        format,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationInput {
    schema_version: u32,
    bifrost_version: String,
    evidence: Vec<ActivationEvidenceInput>,
    #[serde(default)]
    controls: Vec<ActivationControlInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationEvidenceInput {
    language: String,
    ecosystem: String,
    package: Option<CoordinateInput>,
    module: Option<CoordinateInput>,
    toolchain: Option<CoordinateInput>,
    target: Option<String>,
    configuration: Option<String>,
    artifact_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoordinateInput {
    name: String,
    version: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
struct ActivationControlInput {
    scope: ControlScopeInput,
    action: ControlActionInput,
    pack_id: String,
    version: Option<String>,
    manifest_digest: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ControlScopeInput {
    User,
    Workspace,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ControlActionInput {
    Enable,
    Disable,
}

impl ActivationInput {
    fn into_request(
        self,
        format: OutputFormat,
    ) -> Result<SemanticModelActivationRequest, CommandFailure> {
        if self.schema_version != 1 {
            return Err(failure(2, "activation schema_version must be 1", format));
        }
        let bifrost_version = Version::parse(&self.bifrost_version)
            .map_err(|error_value| failure(2, error_value.to_string(), format))?;
        let evidence = self
            .evidence
            .into_iter()
            .map(|evidence| evidence.into_evidence(format))
            .collect::<Result<Vec<_>, _>>()?;
        let controls = self
            .controls
            .into_iter()
            .map(|control| control.into_control(format))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version,
            evidence,
            controls,
            limits: SemanticModelRuntimeLimits::default(),
        })
    }
}

impl ActivationEvidenceInput {
    fn into_evidence(
        self,
        format: OutputFormat,
    ) -> Result<SemanticModelActivationEvidence, CommandFailure> {
        if self.artifact_sha256.as_deref().is_some_and(|digest| {
            !brokk_bifrost_analysis::analyzer::canonical_hash::is_lower_sha256(digest)
        }) {
            return Err(failure(
                2,
                "activation evidence artifact digest must be lowercase SHA-256",
                format,
            ));
        }
        Ok(SemanticModelActivationEvidence {
            authored_block: None,
            language: self.language,
            ecosystem: self.ecosystem,
            package: self
                .package
                .map(|value| value.into_coordinate(format))
                .transpose()?,
            module: self
                .module
                .map(|value| value.into_coordinate(format))
                .transpose()?,
            toolchain: self
                .toolchain
                .map(|value| value.into_coordinate(format))
                .transpose()?,
            target: self.target,
            configuration: self.configuration,
            production_input_digest: None,
verified_raw_artifacts: (self.artifact_sha256).into_iter().map(|sha256: String| brokk_bifrost_analysis::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_analysis::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &sha256)).collect(),
        })
    }
}

impl CoordinateInput {
    fn into_coordinate(self, format: OutputFormat) -> Result<CatalogCoordinate, CommandFailure> {
        let version = self
            .version
            .map(|version| Version::parse(&version))
            .transpose()
            .map_err(|error_value| failure(2, error_value.to_string(), format))?;
        Ok(CatalogCoordinate {
            name: self.name,
            version,
        })
    }
}

impl ActivationControlInput {
    fn into_control(
        self,
        format: OutputFormat,
    ) -> Result<SemanticModelActivationControl, CommandFailure> {
        let version = self
            .version
            .map(|version| VersionReq::parse(&version))
            .transpose()
            .map_err(|error_value| failure(2, error_value.to_string(), format))?;
        Ok(SemanticModelActivationControl {
            scope: match self.scope {
                ControlScopeInput::User => SemanticModelControlScope::User,
                ControlScopeInput::Workspace => SemanticModelControlScope::Workspace,
            },
            action: match self.action {
                ControlActionInput::Enable => SemanticModelControlAction::Enable,
                ControlActionInput::Disable => SemanticModelControlAction::Disable,
            },
            selector: SemanticModelPackSelector {
                pack_id: self.pack_id,
                version,
                manifest_digest: self.manifest_digest,
            },
        })
    }
}

fn usage() -> &'static str {
    concat!(
        "usage:\n",
        "  bifrost-semantic-pack validate SOURCE [--format human|json]\n",
        "  bifrost-semantic-pack lint SOURCE [--format human|json]\n",
        "  bifrost-semantic-pack csmi-check FILE [--format human|json]\n",
        "  bifrost-semantic-pack compile SOURCE OUTPUT [--format human|json]\n",
        "  bifrost-semantic-pack list CATALOG [ACTIVATION.json] [--format human|json]\n",
        "  bifrost-semantic-pack workspace-check WORKSPACE [--format human|json]\n",
        "  bifrost-semantic-pack generate OUTPUT SPEC ARTIFACT [SPEC ARTIFACT ...]\n",
        "  bifrost-semantic-pack merge OUTPUT INPUT...\n",
        "  bifrost-semantic-pack verify OUTPUT\n",
        "  bifrost-semantic-pack install BUNDLE CATALOG\n",
        "  bifrost-semantic-pack reindex CATALOG [--format human|json]\n",
        "  bifrost-semantic-pack repair-quarantine CATALOG [--dry-run] [--format human|json]\n",
        "    --dry-run leaves database contents and objects unchanged; SQLite may create WAL/SHM sidecars and needs catalog directory write access.\n",
        "  bifrost-semantic-pack codeql-rust-audit RUST_QL_LIB REPORT_JSON\n",
        "  bifrost-semantic-pack codeql-jdk-summaries EXT_DIRECTORY CODEQL_COMMIT JAVA_HOME PACK_JSON REPORT_JSON\n",
        "  bifrost-semantic-pack codeql-jvm-catalogs EXT_DIRECTORY CODEQL_COMMIT CATALOG_PREFIX CATALOG_VERSION CATALOG_DIR REPORT_JSON (--java-home DIR | --jar FILE)...\n",
        "  bifrost-semantic-pack codeql-rust-summaries RUST_QL_LIB STDLIB_SPEC STDLIB_SOURCE_SET PACK_JSON CATALOG_DIR REPORT_JSON\n",
        "  bifrost-semantic-pack summary-corpus-join PINS CODEQL_MODELS ",
        "JOERN_SOURCE REPORT.json [JVM_SOURCES]\n",
        "  bifrost-semantic-pack sanitizer-pack CANDIDATES_DIR OUTPUT_ROOT\n",
        "  bifrost-semantic-pack framework-decl-pack CANDIDATES_DIR OUTPUT_ROOT\n",
        "  bifrost-semantic-pack golden-summary-pack CANDIDATES_DIR OUTPUT_ROOT REALM",
    )
}
