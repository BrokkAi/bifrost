//! C# source-to-compilation membership from MSBuild configuration.
//!
//! A `global using` applies to the compilation that contains its source file,
//! and the global namespace a type lookup sees is that of the compilation and
//! the projects it references, not of every C# file below the analyzer
//! workspace root. [`compilation_facts`] derives the common, statically
//! decidable MSBuild shapes from one revision's retained configuration inputs
//! without executing MSBuild; the store publishes them as rows with that
//! revision (`brokk_bifrost_analysis::analyzer::store::csharp_compilation`).
//! Unsupported or ambiguous shapes are recorded gaps that leave membership
//! unproven, never a complete absence.

#[path = "compilation_sdk_properties.rs"]
mod sdk_properties;
#[path = "compilation_symbols.rs"]
mod symbols;
pub(super) use symbols::{
    capture_ancestor_configuration_paths,
    capture_ancestor_configuration_paths_capturing_unavailable, restore_paths_from_retained_inputs,
};

use brokk_bifrost_analysis::analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::store::UnavailableConfigurationCause;
use brokk_bifrost_analysis::analyzer::store::csharp_compilation::SelectedCSharpCompilationsApi;
use brokk_bifrost_analysis::analyzer::workspace_authority::{AuthorityInputs, memo_attribution};

use super::cache::CSharpMemoCaches;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

use brokk_bifrost_analysis::analyzer::common::local_xml_name;

use brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest;

use brokk_bifrost_core::analyzer::capabilities::{
    CSharpCompilationMembershipCompleteness, CSharpCompilationMembershipOpenCause,
};
use brokk_bifrost_core::analyzer::project::Project;

pub(super) type CompilationConfigIdentities = (
    StableDigest,
    StableDigest,
    StableDigest,
    bool,
    CSharpCompilationMembershipCompleteness,
);

type GlobalUsingDependencies = (
    HashMap<ProjectFile, HashSet<ProjectFile>>,
    bool,
    Option<CSharpCompilationMembershipOpenCause>,
);

/// The listing is exhaustive for membership only if it cannot hide another
/// project anywhere, even outside every visible project's Compile roots.
///
/// A project file whose capture was read is present, even when the listing
/// also records an omission for that path. A project file the capture did
/// not read is unknown, with that omission's reason, and is not missing.
/// Non-regular entries stay outside the analyzer universe. A directory
/// omission wins over a project-file omission.
/// Whether an omission row may stand for an unentered directory, which can
/// hold project files and sources that C# membership cannot see.
fn omission_may_be_directory(
    reason: brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason,
) -> bool {
    use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason as Reason;
    matches!(
        reason,
        Reason::Unknown
            | Reason::NotSelected
            | Reason::WalkError
            | Reason::NonUtf8GitPath
            | Reason::NonUtf8Directory
            | Reason::SymlinkToDirectory
            | Reason::UnreadableSymlink
    )
}

fn compilation_membership_completeness(
    omissions: &[brokk_bifrost_core::analyzer::project::WorkspaceFileOmission],
    captured: &[brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput],
) -> CSharpCompilationMembershipCompleteness {
    use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason as Reason;
    use brokk_bifrost_core::path_utils::workspace_relative_slash_path;
    // Prefer a directory cause regardless of enumeration order. A path named
    // like a project file still hides a directory under one of these reasons.
    if omissions
        .iter()
        .any(|omission| omission_may_be_directory(omission.reason))
    {
        return CSharpCompilationMembershipCompleteness::Open(
            CSharpCompilationMembershipOpenCause::DirectoryOmitted,
        );
    }
    // Capture stores the lossy slash form. Compare that form, not raw Path
    // equality, so a read non-UTF-8 project file matches its omission.
    let present = captured
        .iter()
        .filter(|input| {
            input.file_present && is_csharp_project_file(Path::new(input.relative_path()))
        })
        .map(|input| workspace_relative_slash_path(Path::new(input.relative_path())))
        .collect::<BTreeSet<_>>();
    if let Some(omission) = omissions
        .iter()
        .filter(|omission| {
            omission.reason != Reason::NonRegular
                && is_csharp_project_file(&omission.path)
                && !present.contains(&workspace_relative_slash_path(&omission.path))
        })
        .min_by(|left, right| {
            left.reason
                .cmp(&right.reason)
                .then_with(|| left.path.cmp(&right.path))
        })
    {
        return CSharpCompilationMembershipCompleteness::Open(
            CSharpCompilationMembershipOpenCause::ProjectFileUnknown(omission.reason),
        );
    }
    CSharpCompilationMembershipCompleteness::Complete
}

/// One shared explanation for an open C# compilation membership, used by both
/// the inventory obligation and the semantic-evidence diagnostic.
fn open_membership_evidence(cause: CSharpCompilationMembershipOpenCause) -> String {
    format!(
        "C# compilation membership is open: {cause:?}. Run without --sources, or open a session over the full workspace, to get an answer."
    )
}

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use crate::analyzer::csharp::CSharpAnalyzer;
use brokk_bifrost_analysis::analyzer::store::csharp_compilation::{
    self, CSharpCompilationFact, CSharpCompilationFacts, CSharpCompilationGap,
    CSharpCompilationMetadata, CSharpCompileItem, CSharpCompileItemKind, CSharpConfigurationInput,
    CSharpConfigurationSource, CSharpGlobalUsing,
};
use brokk_bifrost_analysis::analyzer::store::workspace_inputs::NativeConfigurationOverlayAuthority;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::path_utils::rel_path_string;
use brokk_bifrost_csharp::graph_support::CSharpCompilationVisibility;

const CONFIG_IDENTITY_DOMAIN: &[u8] = b"bifrost-csharp-compilation-config:v2";
const MAX_PROJECT_BYTES: usize = 2 * 1024 * 1024;
const MAX_PROJECT_FILES: usize = 4 * 1024;
const MAX_CONFIG_FILES: usize = 16 * 1024;
const MAX_XML_DEPTH: usize = 128;
const MAX_XML_NODES: usize = 64 * 1024;

/// The Compile items evaluated from the captured configuration inputs: the one
/// model both the guard and the content-key fold read. It reuses
/// `compilation_facts_with_roots`, including imported items and unresolved
/// regions, and infers nothing from XML text or visible sources.
struct EvaluatedConfiguration {
    captured: Vec<CSharpConfigurationInput>,
    facts: CSharpCompilationFacts,
    roots: BTreeSet<PathBuf>,
}

fn evaluate_configuration(
    inputs: &[brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput],
) -> EvaluatedConfiguration {
    let captured = inputs
        .iter()
        .map(|input| CSharpConfigurationInput {
            rel_path: input.relative_path().to_owned(),
            source: if input.file_present {
                CSharpConfigurationSource::Bytes(input.source_bytes().into())
            } else {
                CSharpConfigurationSource::Absent
            },
        })
        .collect::<Vec<_>>();
    let (facts, roots) = compilation_facts_with_roots(&captured);
    EvaluatedConfiguration {
        captured,
        facts,
        roots,
    }
}

impl EvaluatedConfiguration {
    /// An explicit Compile item the omission replaces: the compilation holds
    /// that file whatever its extension, so a symlink at `<Compile Include=
    /// "Generated.code" />` is source it lost although no C# rule claims the name.
    fn replaces_explicit_compile_item(
        &self,
        omission: &brokk_bifrost_core::analyzer::project::WorkspaceFileOmission,
    ) -> bool {
        use brokk_bifrost_core::path_utils::strip_native_path_prefix;
        self.facts
            .compilations
            .iter()
            .flat_map(|compilation| &compilation.items)
            .filter(|item| item.kind == CSharpCompileItemKind::Include)
            .any(|item| {
                strip_native_path_prefix(Path::new(&item.rel_path), &omission.path)
                    .is_some_and(|remaining| remaining.as_os_str().is_empty())
            })
    }
}

/// Whether an omission is relevant to the C# configuration: it can hide a C#
/// source or configuration input, or it replaces an explicit Compile item. The
/// guard below and the workspace content key read this one test, so the key
/// moves exactly when the authority can change.
fn omission_is_relevant_to_configuration(
    omission: &brokk_bifrost_core::analyzer::project::WorkspaceFileOmission,
    evaluated: &EvaluatedConfiguration,
) -> bool {
    brokk_bifrost_analysis::analyzer::languages::omission_hides_source(Language::CSharp, omission)
        || evaluated.replaces_explicit_compile_item(omission)
}

/// Whether omissions can change discovered projects, evaluated Compile items,
/// generated inputs, or captured configuration paths (including absence).
/// `evaluated` is `None` exactly when there are no omissions.
fn configuration_inputs_may_be_hidden(
    inputs: &[brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput],
    omissions: &[brokk_bifrost_core::analyzer::project::WorkspaceFileOmission],
    evaluated: Option<&EvaluatedConfiguration>,
) -> bool {
    use brokk_bifrost_analysis::analyzer::languages::omission_hides_source;
    use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason;
    use brokk_bifrost_core::path_utils::strip_native_path_prefix;
    let Some(evaluated) = evaluated else {
        return false;
    };
    if !omissions
        .iter()
        .any(|omission| omission_is_relevant_to_configuration(omission, evaluated))
    {
        return false;
    }
    // The branches below that read the whole configuration (generated inputs,
    // open Compile regions, roots, project files, configuration inputs) apply
    // only to an omission that can hide a C# source or configuration input.
    let hides = omissions
        .iter()
        .any(|omission| omission_hides_source(Language::CSharp, omission));
    if hides
        && evaluated.captured.iter().any(|input| {
            input
                .source
                .as_deref()
                .and_then(|source| std::str::from_utf8(source).ok())
                .is_some_and(|source| parse_project(source).has_generated_inputs)
        })
    {
        return true;
    }
    if omissions
        .iter()
        .any(|omission| evaluated.replaces_explicit_compile_item(omission))
    {
        return true;
    }
    let mut roots = evaluated.roots.clone();
    for compilation in &evaluated.facts.compilations {
        if let Some(project) = &compilation.project_path {
            roots.insert(
                Path::new(project)
                    .parent()
                    .expect("project parent")
                    .to_path_buf(),
            );
        }
        for item in &compilation.items {
            if hides
                && matches!(
                    item.kind,
                    CSharpCompileItemKind::Open | CSharpCompileItemKind::OpenTree
                )
            {
                return true;
            }
        }
    }
    omissions.iter().any(|omission| {
        if !omission_hides_source(Language::CSharp, omission) {
            return false;
        }
        let may_be_directory = omission_may_be_directory(omission.reason);
        if (omission.reason != WorkspaceFileOmissionReason::SymlinkToDirectory
            && is_csharp_project_file(&omission.path))
            || roots.iter().any(|root| {
                strip_native_path_prefix(&omission.path, root).is_some()
                    || (may_be_directory
                        && strip_native_path_prefix(root, &omission.path).is_some())
            })
        {
            return true;
        }
        if omission.path.as_os_str().is_empty() {
            return true;
        }
        let unknown_name = omission.reason == WorkspaceFileOmissionReason::NonUtf8GitPath
            || omission
                .path
                .file_name()
                .is_none_or(|name| name.to_str().is_none());
        inputs.iter().any(|input| {
            let probe = Path::new(input.relative_path());
            if strip_native_path_prefix(probe, &omission.path)
                .is_some_and(|remaining| may_be_directory || remaining.as_os_str().is_empty())
            {
                return true;
            }
            unknown_name
                && probe
                    .parent()
                    .zip(omission.path.parent())
                    .is_some_and(|(probe, omitted)| {
                        strip_native_path_prefix(probe, omitted)
                            .is_some_and(|remaining| remaining.as_os_str().is_empty())
                    })
        })
    })
}

/// One authority decision for memo attribution, recording and replay. Digest
/// bytes are independent of whether the captured inventory can certify them.
fn configuration_authority(
    answer: Option<&CompilationConfigIdentities>,
) -> AuthorityInputs<'static> {
    match answer {
        Some(answer) if !answer.3 => AuthorityInputs::Fact {
            language: Language::CSharp,
            subject: brokk_bifrost_analysis::analyzer::read_ledger::FactSubject::Whole,
            answer: answer.0,
        },
        _ => AuthorityInputs::Unnamed,
    }
}

/// Identity of one workspace listing's MSBuild configuration inputs, present
/// only when every input below the cap was read. With a request cell, the
/// listing is the request's shared one rather than a second walk (#13799); a
/// failed listing is not stored there, so the retry contract is unchanged.
fn read_config_digest(
    project: &dyn Project,
    request_listing: Option<&brokk_bifrost_analysis::analyzer::WorkspaceFileListingCell>,
) -> Option<CompilationConfigIdentities> {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
    let listing = match request_listing {
        Some(cell) => cell.listing(project),
        None => project.all_files_with_omissions(),
    }
    .ok()?;
    let omissions = Arc::clone(listing.omissions());
    let snapshot = brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::WorkspaceBuildSnapshot::from_listing(
        project, None, &[], listing,
    );
    let capture = TreeSitterAnalyzer::workspace_configuration_inputs(
        project,
        &super::adapter::CSharpAdapter,
        Some(snapshot.as_ref()),
    )
    .ok()?;
    // An input that could be neither read nor proven absent has no identity
    // here, exactly as one over the byte cap has none.
    if !capture.unavailable.is_empty() {
        return None;
    }
    let inputs = capture.inputs;
    if inputs.len() > MAX_CONFIG_FILES {
        return None;
    }
    // Evaluated once when anything was omitted; the guard and the content-key fold
    // below read the same model and the same relevance test.
    let evaluated = (!omissions.is_empty()).then(|| evaluate_configuration(&inputs));
    let configuration_inputs_may_be_hidden =
        configuration_inputs_may_be_hidden(&inputs, &omissions, evaluated.as_ref());
    // This digest is replayed for an export of the tree without recomputing it
    // (#11607). That is sound only while every input is a file under the
    // workspace root: an input from above the root, an SDK install or the
    // user's NuGet configuration would be an environment input an export does
    // not hold.
    for input in &inputs {
        assert!(
            Path::new(input.relative_path())
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
            "a C# configuration input must be a path under the workspace root: {:?}",
            input.relative_path()
        );
    }
    let mut hasher = CanonicalHasher::new(CONFIG_IDENTITY_DOMAIN);
    let identity_items = inputs
        .iter()
        .map(|input| {
            (
                input.relative_path().to_owned(),
                input.content_oid().to_string(),
                input.file_present,
            )
        })
        .collect::<Vec<_>>();
    // `inputs` is moved by the digest loop below. Membership has to see the
    // captured presence bits before that move.
    let membership = compilation_membership_completeness(&omissions, &inputs);
    for input in inputs {
        if input.source_bytes().len() > MAX_PROJECT_BYTES {
            return None;
        }
        hasher.value(input.relative_path().as_bytes());
        hasher.value(&[u8::from(input.file_present)]);
        hasher.value(input.source_bytes());
    }
    let identity = csharp_compilation::compilation_input_digest(
        identity_items
            .iter()
            .map(|(path, oid, present)| (path.as_str(), oid.as_str(), *present)),
    );
    let config = hasher.finish();
    let mut workspace_config = config;
    // The authority fact describes the listed configuration files. Omissions
    // affect only the workspace content key, and are captured by this same fill.
    // Complete inventories retain exactly the old configuration digest.
    if evaluated.as_ref().is_some_and(|evaluated| {
        omissions
            .iter()
            .any(|omission| omission_is_relevant_to_configuration(omission, evaluated))
    }) {
        let mut omissions = omissions.as_ref().clone();
        omissions.sort();
        omissions.dedup();
        let mut hasher = CanonicalHasher::new(b"bifrost-csharp-workspace-config-omissions:v1");
        hasher.value(&config);
        for omission in &omissions {
            hasher.value(omission.path.as_os_str().as_encoded_bytes());
            hasher.value(format!("{:?}", omission.reason).as_bytes());
        }
        workspace_config = hasher.finish();
    }
    Some((
        StableDigest::from_array(config),
        StableDigest::from_array(identity),
        StableDigest::from_array(workspace_config),
        configuration_inputs_may_be_hidden,
        membership,
    ))
}

/// Imported-file nesting a project's evaluation chain may follow.
const MAX_IMPORT_DEPTH: usize = 8;

/// Membership rules for one revision's MSBuild configuration inputs, ordered
/// by path. Pure: the store calls it while publishing the revision.
///
/// Each SDK project is evaluated statically over its chain of files: the
/// nearest `Directory.Build.props` and `Directory.Packages.props` above it,
/// the project file, then the nearest `Directory.Build.targets`, each preceded
/// by the static `<Import>`s it opens with. Properties take their last value
/// across the chain and items apply in chain order, relative to the project
/// directory. A file in the chain this parser cannot follow is a gap.
pub(crate) fn compilation_facts(inputs: &[CSharpConfigurationInput]) -> CSharpCompilationFacts {
    compilation_facts_with_roots(inputs).0
}

fn compilation_facts_with_roots(
    inputs: &[CSharpConfigurationInput],
) -> (CSharpCompilationFacts, BTreeSet<PathBuf>) {
    let mut glob_roots = BTreeSet::new();
    let by_path = configuration_by_path(inputs);
    let mut facts = CSharpCompilationFacts {
        membership_complete: true,
        ..CSharpCompilationFacts::default()
    };
    let gap = |facts: &mut CSharpCompilationFacts, code: &str, path: &str, evidence: &str| {
        if let Some(index) = facts
            .gaps
            .iter()
            .position(|gap| gap.code == code && gap.path == path && gap.evidence == evidence)
        {
            return index;
        }
        facts.gaps.push(CSharpCompilationGap {
            code: code.to_owned(),
            path: path.to_owned(),
            evidence: evidence.to_owned(),
        });
        facts.gaps.len() - 1
    };
    // Every configuration input parsed once; `None` when unread or not UTF-8.
    let mut parsed = HashMap::<&str, Option<ParsedProject>>::default();
    let mut projects = Vec::new();
    for input in inputs {
        if matches!(input.source, CSharpConfigurationSource::Absent) {
            continue;
        }
        if let CSharpConfigurationSource::Unavailable(cause) = input.source {
            // Neither read nor proven absent: its content is unknown, so
            // anything it can influence is open.
            facts.membership_complete = false;
            let (code, evidence) = match cause {
                UnavailableConfigurationCause::Oversized => (
                    "configuration_byte_cap",
                    "configuration input exceeds the capture byte cap".to_owned(),
                ),
                other => (
                    "configuration_unavailable",
                    format!("configuration input is unavailable ({})", other.as_str()),
                ),
            };
            gap(&mut facts, code, &input.rel_path, &evidence);
            parsed.insert(input.rel_path.as_str(), None);
            if is_csharp_project_file(Path::new(&input.rel_path)) {
                projects.push(input.rel_path.as_str());
            }
            continue;
        }
        if input.source.is_none() {
            facts.membership_complete = false;
            gap(
                &mut facts,
                "configuration_byte_cap",
                &input.rel_path,
                "configuration input exceeds the publication byte cap",
            );
        }
        let fragment = input
            .source
            .as_deref()
            .and_then(|source| std::str::from_utf8(source).ok())
            .map(parse_project);
        if input.source.is_some() && fragment.is_none() {
            facts.membership_complete = false;
            gap(
                &mut facts,
                "configuration_not_utf8",
                &input.rel_path,
                "configuration input is not UTF-8",
            );
        }
        parsed.insert(input.rel_path.as_str(), fragment);
        if is_csharp_project_file(Path::new(&input.rel_path)) {
            projects.push(input.rel_path.as_str());
        }
    }
    if projects.len() > MAX_PROJECT_FILES {
        facts.membership_complete = false;
        gap(
            &mut facts,
            csharp_compilation::PROJECT_FILE_CAP,
            projects[MAX_PROJECT_FILES],
            &format!("more than {MAX_PROJECT_FILES} project files"),
        );
        projects.truncate(MAX_PROJECT_FILES);
    }
    if projects.is_empty() {
        facts.compilations.push(CSharpCompilationFact {
            symbols: Default::default(),
            project_path: None,
            items: Vec::new(),
            inventory_gap_indices: Vec::new(),
            references: Vec::new(),
            references_complete: true,
            transitive_flow: false,
            metadata: CSharpCompilationMetadata {
                global_usings_complete: true,
                internals_visible_to_complete: true,
                ..Default::default()
            },
        });
        finish_compilation_facts(&mut facts);
        return (facts, glob_roots);
    }

    // A traversal project builds other projects and compiles no source, so
    // it is not a compilation and no reference can name one.
    let compiles_nothing = |path: &str| {
        parsed
            .get(path)
            .and_then(Option::as_ref)
            .is_some_and(|project| project.compiles_nothing && project.complete)
    };
    let project_paths = projects
        .iter()
        .copied()
        .filter(|path| !compiles_nothing(path))
        .collect::<HashSet<_>>();
    for project_path in projects {
        if compiles_nothing(project_path) {
            continue;
        }
        let directory = Path::new(project_path)
            .parent()
            .expect("a project file path has a parent");
        let Some(Some(project)) = parsed.get(project_path) else {
            // Unread or undecodable (already a gap): its items and
            // references are unknown.
            let indices = facts
                .gaps
                .iter()
                .enumerate()
                .filter_map(|(index, gap)| {
                    (gap.path == project_path
                        && matches!(
                            gap.code.as_str(),
                            "configuration_byte_cap"
                                | "configuration_not_utf8"
                                | "configuration_unavailable"
                        ))
                    .then_some(index)
                })
                .collect::<Vec<_>>();
            assert!(!indices.is_empty(), "an unread project records its cause");
            let items = indices
                .iter()
                .map(|&index| CSharpCompileItem {
                    kind: CSharpCompileItemKind::OpenTree,
                    rel_path: String::new(),
                    excluded_trees: Vec::new(),
                    gap_indices: vec![index],
                })
                .collect();
            facts.compilations.push(CSharpCompilationFact {
                symbols: symbols::derive_indexed(&by_path, Some(project_path), None),
                project_path: Some(project_path.to_owned()),
                items,
                inventory_gap_indices: indices,
                references: Vec::new(),
                references_complete: false,
                transitive_flow: false,
                metadata: CSharpCompilationMetadata::default(),
            });
            continue;
        };

        // The evaluation chain, in order. Microsoft.Common.props imports the
        // props files before Microsoft.NET.Sdk.props adds the default Compile
        // item; Sdk.targets expands the default excludes and fills in empty
        // defaults before Microsoft.Common.targets imports
        // Directory.Build.targets.
        // Only the SDK imports those files implicitly; a project without one
        // reaches them only through its own (dynamic, so unsupported)
        // Microsoft.Common imports.
        let mut chain = Vec::<(&str, &ParsedProject)>::new();
        let mut metadata_roots = Vec::new();
        let mut chain_gaps = Vec::<(&str, String, Option<String>)>::new();
        let implicit_imports =
            |names: &[&'static str], chain: &mut Vec<_>, gaps: &mut Vec<_>, roots: &mut Vec<_>| {
                if project.sdks.is_empty() {
                    return;
                }
                for name in names {
                    match nearest_configuration(&by_path, directory, name) {
                        NearestConfiguration::Found(path) => {
                            roots.push(path);
                            expand_chain(&parsed, &by_path, path, 0, chain, gaps)
                        }
                        NearestConfiguration::Unknown(candidate) => gaps.push((
                            project_path,
                            format!("candidate {candidate:?} has unknown presence"),
                            Some((*name).to_owned()),
                        )),
                        NearestConfiguration::Absent => {}
                    }
                }
            };
        implicit_imports(
            &["Directory.Build.props"],
            &mut chain,
            &mut chain_gaps,
            &mut metadata_roots,
        );
        // The membership property pass assumes "empty until assigned" only for
        // this closure: later SDK, package and project props may set anything.
        let props_end = chain.len();
        implicit_imports(
            &["Directory.Packages.props"],
            &mut chain,
            &mut chain_gaps,
            &mut metadata_roots,
        );
        let intermediate = project
            .properties
            .base_intermediate_output_path
            .as_deref()
            .or_else(|| {
                chain.iter().rev().find_map(|(_, fragment)| {
                    fragment.properties.base_intermediate_output_path.as_deref()
                })
            })
            .filter(|path| static_item_path(path))
            .unwrap_or("obj");
        let restore_paths = ["props", "targets"].map(|suffix| {
            let pattern = format!(
                "{intermediate}/{}.nuget.g.{suffix}",
                Path::new(project_path)
                    .file_name()
                    .expect("project")
                    .to_string_lossy()
            );
            match static_membership_pattern(directory, &pattern) {
                MembershipPattern::Resolved { path, .. } => Some(path),
                MembershipPattern::Unknown | MembershipPattern::OutsideWorkspace => None,
            }
        });
        if let Some((path, _)) = restore_paths[0]
            .as_deref()
            .and_then(|path| parsed.get_key_value(path))
            && by_path
                .get(*path)
                .is_some_and(|input| configuration_input_is_acquired(input))
        {
            metadata_roots.push(path);
            expand_chain(&parsed, &by_path, path, 0, &mut chain, &mut chain_gaps);
        }
        let body_start = chain.len();
        metadata_roots.push(project_path);
        expand_chain(
            &parsed,
            &by_path,
            project_path,
            0,
            &mut chain,
            &mut chain_gaps,
        );
        let targets_start = chain.len();
        implicit_imports(
            &["Directory.Build.targets"],
            &mut chain,
            &mut chain_gaps,
            &mut metadata_roots,
        );
        if let Some((path, _)) = restore_paths[1]
            .as_deref()
            .and_then(|path| parsed.get_key_value(path))
            && by_path
                .get(*path)
                .is_some_and(|input| configuration_input_is_acquired(input))
        {
            metadata_roots.push(path);
            expand_chain(&parsed, &by_path, path, 0, &mut chain, &mut chain_gaps);
        }
        let instances = symbols::framework_instances(&by_path, project_path);
        // Evaluate membership in each inner build, while retaining one shared
        // file product. A single-target authored framework is not a global.
        let instances = if instances.is_empty() {
            vec![None]
        } else {
            instances.into_iter().map(Some).collect()
        };
        for framework in &instances {
            let globals = framework
                .as_ref()
                .map_or_else(Vec::new, |instance| instance.globals());
            let metadata_chain_complete = chain_gaps.is_empty();
            let mut pending_regions = Vec::<(String, MembershipRegion, usize)>::new();
            let mut inventory_gap_indices = Vec::new();
            for (path, evidence, import) in &chain_gaps {
                facts.membership_complete = false;
                let index = facts
                    .gaps
                    .iter()
                    .position(|gap| {
                        gap.path == *path
                            && matches!(
                                gap.code.as_str(),
                                "configuration_byte_cap" | "configuration_not_utf8"
                            )
                    })
                    .unwrap_or_else(|| gap(&mut facts, "unresolved_import", path, evidence));
                pending_regions.push((
                    (*path).to_owned(),
                    import
                        .clone()
                        .map(MembershipRegion::Import)
                        .unwrap_or(MembershipRegion::Root),
                    index,
                ));
            }

            let mut properties = DefaultItemProperties::default();
            // Output-root exclusions are applied from the evaluated roots below.
            // Before any authored assignment, the extra exclusion list is empty.
            let mut default_excludes = String::new();
            let mut default_candidates = vec!["bin/**".to_owned(), "obj/**".to_owned()];
            let mut default_unknown = false;
            let mut output_roots = None;
            let mut default_position = None;
            let mut transitive_flow = project.sdk_project;
            let mut parsed_references_complete = true;
            let mut references_mutated = false;
            let mut operations = Vec::new();
            let mut deferred_items = Vec::new();
            let mut raw_references = Vec::new();
            let chain_source = |path: &str| {
                by_path
                    .get(path)
                    .and_then(|input| input.source.as_deref())
                    .and_then(|bytes| std::str::from_utf8(bytes).ok())
            };
            // AD3d: property groups and their conditions in import order.
            let mut ordered = symbols::OrderedProperties::new(
                chain.iter().filter_map(|(path, _)| chain_source(path)),
                &Path::new(project_path)
                    .file_stem()
                    .expect("project")
                    .to_string_lossy(),
                &globals,
            );
            for (index, (path, fragment)) in chain.iter().enumerate() {
                if index == props_end {
                    ordered.leave_props_phase();
                }
                if index == body_start {
                    default_position = Some(operations.len());
                }
                if index == targets_start {
                    output_roots = Some(properties.fill_sdk_defaults());
                }
                let is_project = *path == project_path;
                for issue in &fragment.issues {
                    let index = gap(
                        &mut facts,
                        "unsupported_project_items",
                        path,
                        &issue.evidence,
                    );
                    let region = match &issue.region {
                        MembershipRegion::Root => MembershipRegion::Root,
                        MembershipRegion::Project => MembershipRegion::Project,
                        MembershipRegion::Pattern(value) => {
                            MembershipRegion::Pattern(value.clone())
                        }
                        MembershipRegion::DefaultTrees => MembershipRegion::DefaultTrees,
                        MembershipRegion::Import(value) => MembershipRegion::Import(value.clone()),
                    };
                    pending_regions.push(((*path).to_owned(), region, index));
                }
                if !is_project && (fragment.sdk_project || fragment.compiles_nothing) {
                    let index = gap(
                        &mut facts,
                        "unsupported_project_items",
                        path,
                        "an imported file selects an SDK",
                    );
                    pending_regions.push(((*path).to_owned(), MembershipRegion::Root, index));
                }
                let fragment_source = chain_source(path);
                let mut decisions = Vec::new();
                let mut observed_excludes = Ok(default_excludes.clone());
                match fragment_source {
                    Some(source) => {
                        ordered.apply_observing(source, |name, decision, value, state| {
                            if let Some(kind) = property_kind(name)
                                && !matches!(
                                    kind,
                                    PropertyKind::Metadata(_) | PropertyKind::ReferenceFlow
                                )
                            {
                                let mut known = state.clone();
                                known.insert(
                                    "defaultitemexcludes".to_owned(),
                                    observed_excludes.clone(),
                                );
                                let expanded = symbols::expand(value, &known);
                                if kind == PropertyKind::DefaultItemExcludes
                                    && decision != Some(false)
                                {
                                    observed_excludes = if decision == Some(true) {
                                        expanded.clone()
                                    } else {
                                        Err("condition")
                                    };
                                }
                                decisions.push((kind, decision, expanded.ok()));
                            }
                        })
                    }
                    None => ordered.poison(),
                }
                // Unsupported XML shapes may not expose the same assignments to
                // both readers. Keep every guard open in that case.
                let aligned = decisions.len() == fragment.default_assignments.len()
                    && decisions
                        .iter()
                        .zip(&fragment.default_assignments)
                        .all(|((kind, _, _), assignment)| *kind == assignment.kind);
                for (index, assignment) in fragment.default_assignments.iter().enumerate() {
                    let (kind, raw_value) = (&assignment.kind, &assignment.value);
                    let (decision, expanded_value) = if aligned {
                        (decisions[index].1, decisions[index].2.as_ref())
                    } else {
                        (None, None)
                    };
                    if decision == Some(false) {
                        continue;
                    }
                    let conditioned = decision != Some(true) || assignment.conditions.is_none();
                    let value = expanded_value.unwrap_or(raw_value);
                    if !conditioned && let Some(slot) = properties.slot(*kind) {
                        *slot = Some(value.trim().to_owned());
                    }
                    let late = output_roots.is_some()
                        && matches!(
                            kind,
                            PropertyKind::BaseOutputPath | PropertyKind::BaseIntermediateOutputPath
                        );
                    let mut known = HashMap::default();
                    known.insert(
                        "defaultitemexcludes".to_owned(),
                        Ok(default_excludes.clone()),
                    );
                    let expanded = symbols::expand(value, &known);
                    let kind_label = match kind {
                        PropertyKind::OutputTree(name)
                        | PropertyKind::DefaultPattern(name)
                        | PropertyKind::ProjectDefault(name) => (*name).to_owned(),
                        _ => format!("{kind:?}"),
                    };
                    let unmodeled_default = matches!(
                        kind,
                        PropertyKind::OutputTree(_)
                            | PropertyKind::DefaultPattern(_)
                            | PropertyKind::ProjectDefault(_)
                    );
                    let mut patterns = Vec::new();
                    let mut project_region = false;
                    match kind {
                        PropertyKind::DefaultItemExcludes => match expanded {
                            Ok(value) => {
                                patterns.extend(
                                    value
                                        .split(';')
                                        .filter(|s| !s.trim().is_empty())
                                        .map(str::to_owned),
                                );
                                if !conditioned {
                                    default_excludes = value;
                                }
                            }
                            Err(_) => project_region = true,
                        },
                        PropertyKind::BaseOutputPath | PropertyKind::BaseIntermediateOutputPath => {
                            if static_property_value(value) {
                                patterns.push(if value.is_empty() {
                                    if matches!(kind, PropertyKind::BaseOutputPath) {
                                        "bin"
                                    } else {
                                        "obj"
                                    }
                                    .into()
                                } else {
                                    value.clone()
                                });
                            } else {
                                project_region = true;
                            }
                        }
                        PropertyKind::OutputTree(_) => {
                            if static_property_value(value) {
                                if !value.trim().is_empty() {
                                    patterns.push(value.clone());
                                }
                            } else {
                                project_region = true;
                            }
                        }
                        PropertyKind::DefaultPattern(_) => match expanded {
                            Ok(value) => patterns.extend(
                                value
                                    .split(';')
                                    .filter(|s| !s.trim().is_empty())
                                    .map(str::to_owned),
                            ),
                            Err(_) => project_region = true,
                        },
                        PropertyKind::ProjectDefault(_) => project_region = true,
                        PropertyKind::EnableDefaultItems
                        | PropertyKind::EnableDefaultCompileItems => {
                            if conditioned
                                || !matches!(
                                    value.trim().to_ascii_lowercase().as_str(),
                                    "" | "true" | "false"
                                )
                            {
                                project_region = true;
                            }
                        }
                        PropertyKind::Unsupported => {
                            let index = gap(
                                &mut facts,
                                "unsupported_project_items",
                                path,
                                "an unmodeled property can change imported membership",
                            );
                            pending_regions.push((
                                (*path).to_owned(),
                                MembershipRegion::Root,
                                index,
                            ));
                        }
                        PropertyKind::Metadata(_) | PropertyKind::ReferenceFlow => unreachable!(),
                    }
                    default_unknown |= project_region;
                    for pattern in &patterns {
                        let candidate = if matches!(
                            kind,
                            PropertyKind::BaseOutputPath
                                | PropertyKind::BaseIntermediateOutputPath
                                | PropertyKind::OutputTree(_)
                        ) {
                            format!("{}/**", pattern.trim_end_matches(['/', '\\']))
                        } else {
                            pattern.clone()
                        };
                        default_candidates.push(candidate);
                    }
                    if project_region || conditioned || late || unmodeled_default {
                        let index = gap(
                            &mut facts,
                            "open_default_glob",
                            path,
                            &format!(
                                "{kind_label} assignment is conditioned, late or unknown: {raw_value}"
                            ),
                        );
                        pending_regions.push((
                            (*path).to_owned(),
                            MembershipRegion::DefaultTrees,
                            index,
                        ));
                    }
                }
                transitive_flow &= fragment.transitive_flow;
                if !fragment.references_complete {
                    parsed_references_complete = false;
                    gap(
                        &mut facts,
                        "unsupported_project_reference",
                        path,
                        "a ProjectReference is conditioned, inside a Target, dynamic or carries unsupported metadata",
                    );
                }
                if fragment.references_mutated {
                    references_mutated = true;
                    gap(
                        &mut facts,
                        "unsupported_project_reference",
                        path,
                        "a ProjectReference Remove, Update or item definition can change any reference",
                    );
                }
                for item in &fragment.deferred_items {
                    deferred_items.push((
                        *path,
                        operations.len() + item.position,
                        index < body_start,
                        item,
                    ));
                }
                operations.extend(fragment.operations.iter().cloned());
                raw_references.extend(fragment.references.iter().map(|raw| (*path, raw)));
            }
            // MSBuild evaluates items only after all imported property groups.
            let mut resolved_items = Vec::new();
            for (path, position, before_defaults, item) in deferred_items {
                match ordered.decide_final(&item.conditions) {
                    Some(false) => continue,
                    Some(true) => {
                        let expanded = item
                            .attributes
                            .iter()
                            .map(|(name, value)| {
                                let value =
                                    if matches!(name.as_str(), "Include" | "Remove" | "Exclude") {
                                        ordered.expand_final(value)?
                                    } else {
                                        value.clone()
                                    };
                                Ok((name.clone(), value))
                            })
                            .collect::<Result<Vec<_>, &'static str>>();
                        if let Ok(attributes) = expanded {
                            let mut resolved = Vec::new();
                            let mut complete = true;
                            collect_compile_operation(
                                &attributes,
                                false,
                                &mut resolved,
                                &mut complete,
                            );
                            if complete {
                                if before_defaults
                                    && let Some(default_position) = default_position.as_mut()
                                {
                                    *default_position += resolved.len();
                                }
                                resolved_items.push((position, resolved));
                                continue;
                            }
                        }
                    }
                    None => {}
                }
                for issue in &item.issues {
                    let index = gap(
                        &mut facts,
                        "unsupported_project_items",
                        path,
                        &issue.evidence,
                    );
                    pending_regions.push((path.to_owned(), issue.region.clone(), index));
                }
            }
            // Reverse insertion preserves positions, including adjacent deferred items.
            for (position, resolved) in resolved_items.into_iter().rev() {
                operations.splice(position..position, resolved);
            }
            // Enumeration is independent of SDK path handling. Use the acquired
            // ordered import chain for both SDK paths and symbol instances.
            let sources = chain
                .iter()
                .filter_map(|(path, _)| by_path.get(*path).copied())
                .filter_map(|input| input.source.as_deref())
                .filter_map(|bytes| std::str::from_utf8(bytes).ok())
                .collect::<Vec<_>>();
            let sdk_properties = symbols::membership_properties(sources.iter().copied());
            let declared = symbols::declared_frameworks(&sdk_properties);
            if project
                .sdks
                .iter()
                .any(|sdk| sdk_path_properties(sdk).is_some())
            {
                // SDK paths retain their project-level evaluation in this slice.
                // A single TargetFramework already enters that evaluation as authored.
                let frameworks = sdk_properties.as_ref().ok().and_then(|properties| {
                    if properties.contains_key("targetframework") {
                        return None;
                    }
                    properties
                        .get("targetframeworks")?
                        .as_ref()
                        .ok()
                        .map(|_| &declared)
                });
                for sdk in &project.sdks {
                    if inherited_razor_defaults(sdk) {
                        // Generated sources can collide with checked-in files under the
                        // intermediate directory. Keep those paths open independently
                        // of the generated declaration inventory.
                        let evaluations = frameworks.as_ref().map_or_else(
                            || vec![sdk_properties.clone()],
                            |entries| {
                                entries
                                    .iter()
                                    .map(|entry| {
                                        symbols::membership_properties_with_globals(
                                            sources.iter().copied(),
                                            &[("TargetFramework", entry)],
                                        )
                                    })
                                    .collect()
                            },
                        );
                        let evaluations = if evaluations.is_empty() {
                            vec![Err("empty_target_frameworks")]
                        } else {
                            evaluations
                        };
                        for properties in evaluations {
                            let intermediate = properties
                                .as_ref()
                                .ok()
                                .and_then(|properties| properties.get("intermediateoutputpath"));
                            let reason = properties.as_ref().err().copied().or_else(|| {
                                intermediate.and_then(|value| value.as_ref().err().copied())
                            });
                            let evidence = format!(
                                "Razor generator and embedded validation declarations are unacquired{}",
                                reason
                                    .map(|reason| format!(
                                        "; SDK property evaluation unknown: {reason}"
                                    ))
                                    .unwrap_or_default()
                            );
                            let index = gap(
                                &mut facts,
                                "unsupported_project_items",
                                project_path,
                                &evidence,
                            );
                            inventory_gap_indices.push(index);
                            pending_regions.push((
                                project_path.to_owned(),
                                intermediate
                                    .and_then(|value| value.as_ref().ok())
                                    .map_or(MembershipRegion::Root, |path| {
                                        MembershipRegion::Pattern(format!("{path}/**"))
                                    }),
                                index,
                            ));
                        }
                        continue;
                    }
                    if let Some((names, declarations)) = sdk_path_properties(sdk) {
                        let mut evidence = Vec::new();
                        let mut open_root = false;
                        let selected = frameworks.map(Vec::as_slice);
                        if selected.is_some_and(<[_]>::is_empty) {
                            open_root = true;
                            evidence.push("TargetFrameworks has no selected framework".to_owned());
                        }
                        if selected.is_none()
                            && sdk_properties.as_ref().ok().is_some_and(|properties| {
                                !properties.contains_key("targetframework")
                                    && properties
                                        .get("targetframeworks")
                                        .is_some_and(Result::is_err)
                            })
                            && let Some(raw) =
                                symbols::raw_target_frameworks(sources.iter().copied())
                        {
                            evidence.push(format!(
                                "TargetFrameworks has an unenumerable entry in {raw:?}"
                            ));
                        }
                        let evaluations = selected.map_or_else(
                            || vec![(None, sdk_properties.clone())],
                            |entries| {
                                entries
                                    .iter()
                                    .map(|entry| {
                                        let valid =
                                            !entry.contains(['$', '@', '%', '/', '\\', ':']);
                                        (
                                            Some(entry.as_str()),
                                            if valid {
                                                symbols::membership_properties_with_globals(
                                                    sources.iter().copied(),
                                                    &[("TargetFramework", entry)],
                                                )
                                            } else {
                                                Err("unknown_framework_entry")
                                            },
                                        )
                                    })
                                    .collect::<Vec<_>>()
                            },
                        );
                        for (framework, properties) in &evaluations {
                            if let Err(reason) = properties {
                                open_root = true;
                                if let Some(framework) = framework {
                                    evidence.push(format!(
                                        "TargetFramework={framework} evaluation unknown: {reason}"
                                    ));
                                }
                            }
                            for name in names {
                                let value = properties
                                    .as_ref()
                                    .ok()
                                    .and_then(|properties| {
                                        properties.get(&name.to_ascii_lowercase())
                                    })
                                    .and_then(|value| value.as_ref().ok());
                                let inside = value.is_some_and(|value| {
                                    static_item_path(value)
                                        && !value.contains(':')
                                        && resolve_item_path(directory, value)
                                            .is_some_and(|path| path.starts_with(directory))
                                });
                                open_root |= !inside;
                                evidence.push(format!(
                                    "{}{name}={} ({})",
                                    framework
                                        .map(|entry| format!("TargetFramework={entry} "))
                                        .unwrap_or_default(),
                                    value.map(String::as_str).unwrap_or("unknown"),
                                    if inside {
                                        "inside project"
                                    } else {
                                        "outside or unknown"
                                    }
                                ));
                            }
                        }
                        let unknown = sdk_properties
                            .as_ref()
                            .err()
                            .map(|reason| format!("; SDK property evaluation unknown: {reason}"))
                            .unwrap_or_default();
                        let index = gap(
                            &mut facts,
                            "unsupported_project_items",
                            project_path,
                            &format!(
                                "{sdk} {declarations} and SDK Compile effects: {}{unknown}; workspace SDK defaults: AppDesignerFolder=Properties, BaseIntermediateOutputPath=obj/, Configuration=Debug, IntermediateOutputPath under BaseIntermediateOutputPath/Configuration/TargetFramework",
                                evidence.join("; ")
                            ),
                        );
                        pending_regions.push((
                            project_path.to_owned(),
                            if open_root {
                                MembershipRegion::Root
                            } else {
                                MembershipRegion::Project
                            },
                            index,
                        ));
                    }
                }
            }
            let (base_output, base_intermediate) =
                output_roots.unwrap_or_else(|| properties.fill_sdk_defaults());
            let mut enabled =
                |value: &Option<String>| match value.as_deref().map(str::to_ascii_lowercase) {
                    Some(value) if value == "true" => true,
                    // An empty value written after the SDK filled in its default is
                    // not `true`.
                    Some(value) if value.is_empty() || value == "false" => false,
                    value => {
                        facts.membership_complete = false;
                        gap(
                            &mut facts,
                            "unsupported_project_items",
                            project_path,
                            &format!("a default-item property has the value {value:?}"),
                        );
                        false
                    }
                };
            let default_items = project.sdk_project
                && enabled(&properties.enable_default_items)
                && enabled(&properties.enable_default_compile_items);
            if default_items {
                let mut excluded_trees = Vec::new();
                for root in [base_output, base_intermediate] {
                    if static_item_path(&root) {
                        excluded_trees.push(root);
                    } else {
                        facts.membership_complete = false;
                        let index = gap(&mut facts, "unresolved_compile_item", project_path, &root);
                        pending_regions.push((
                            project_path.to_owned(),
                            MembershipRegion::Project,
                            index,
                        ));
                    }
                }
                for pattern in default_excludes.split(';').filter(|p| !p.trim().is_empty()) {
                    let pattern = pattern.trim().replace('\\', "/");
                    // Only a whole-tree exclusion can enter excluded_trees. A
                    // filename pattern opens its literal region instead of
                    // discarding every sibling in that directory.
                    let tree = tree_glob(&pattern).or_else(|| {
                        pattern
                            .strip_suffix("/**")
                            .filter(|base| static_item_path(base))
                            .map(str::to_owned)
                    });
                    if let Some(tree) = tree {
                        excluded_trees.push(tree);
                    } else {
                        let index = gap(&mut facts, "open_default_glob", project_path, &pattern);
                        pending_regions.push((
                            project_path.to_owned(),
                            MembershipRegion::Pattern(pattern),
                            index,
                        ));
                    }
                }
                // A project its own props import revisits is not in the chain
                // (a recorded gap); its default item position is then moot.
                operations.insert(
                    default_position.unwrap_or(operations.len()),
                    CompileOperation {
                        kind: CompileOperationKind::DefaultTree,
                        path: ".".to_owned(),
                        exclude: None,
                        excluded_trees,
                    },
                );
            }

            // Item paths are relative to the project directory, wherever the
            // item was written.
            let mut items = Vec::new();
            for operation in operations {
                let path = match static_membership_pattern(directory, &operation.path) {
                    MembershipPattern::Resolved { path, tree } => {
                        let path_value = Path::new(&path);
                        glob_roots.insert(
                            if tree
                                || matches!(
                                    operation.kind,
                                    CompileOperationKind::IncludeTree
                                        | CompileOperationKind::DefaultTree
                                )
                            {
                                path_value.to_path_buf()
                            } else {
                                path_value.parent().unwrap_or(Path::new("")).to_path_buf()
                            },
                        );
                        path
                    }
                    region => {
                        let index = gap(
                            &mut facts,
                            "unresolved_compile_item",
                            project_path,
                            &format!("Compile item {:?}: {}", operation.path, region.evidence()),
                        );
                        inventory_gap_indices.push(index);
                        if matches!(region, MembershipPattern::Unknown) {
                            pending_regions.push((
                                project_path.to_owned(),
                                MembershipRegion::Root,
                                index,
                            ));
                        }
                        continue;
                    }
                };
                if let Some(exclude) = operation.exclude.as_deref() {
                    match static_membership_pattern(directory, exclude) {
                        MembershipPattern::Resolved { path: excluded, .. } => {
                            if excluded == path {
                                continue;
                            }
                        }
                        region => {
                            let index = gap(
                                &mut facts,
                                "unresolved_compile_item",
                                project_path,
                                &format!("Compile exclude {exclude:?}: {}", region.evidence()),
                            );
                            inventory_gap_indices.push(index);
                            if matches!(region, MembershipPattern::Unknown) {
                                pending_regions.push((
                                    project_path.to_owned(),
                                    MembershipRegion::Root,
                                    index,
                                ));
                                continue;
                            }
                        }
                    }
                }
                let mut excluded_trees = Vec::new();
                for tree in &operation.excluded_trees {
                    match static_membership_pattern(directory, tree) {
                        MembershipPattern::Resolved { path, .. } => excluded_trees.push(path),
                        region => {
                            let index = gap(
                                &mut facts,
                                "unresolved_compile_item",
                                project_path,
                                &format!("Compile excluded tree {tree:?}: {}", region.evidence()),
                            );
                            inventory_gap_indices.push(index);
                            if matches!(region, MembershipPattern::Unknown) {
                                pending_regions.push((
                                    project_path.to_owned(),
                                    MembershipRegion::Root,
                                    index,
                                ));
                            } else if matches!(region, MembershipPattern::OutsideWorkspace) {
                                // Every pure escape is an ancestor of the workspace root,
                                // so excluding it excludes the whole workspace.
                                excluded_trees.push(String::new());
                            }
                        }
                    }
                }
                items.push(CSharpCompileItem {
                    kind: match operation.kind {
                        CompileOperationKind::Include => CSharpCompileItemKind::Include,
                        CompileOperationKind::IncludeTree => CSharpCompileItemKind::IncludeTree,
                        CompileOperationKind::DefaultTree => CSharpCompileItemKind::DefaultTree,
                        CompileOperationKind::Remove => CSharpCompileItemKind::Remove,
                    },
                    rel_path: path,
                    excluded_trees,
                    gap_indices: Vec::new(),
                });
            }
            let packages = chain
                .iter()
                .flat_map(|(_, fragment)| fragment.package_references.iter())
                .collect::<Vec<_>>();
            if !packages.is_empty()
                && restore_paths.iter().any(|expected| {
                    expected.as_deref().is_none_or(|expected| {
                        !inputs.iter().any(|input| {
                            input.rel_path == expected && configuration_input_is_acquired(input)
                        })
                    })
                })
            {
                let assets = restore_paths[0]
                    .as_deref()
                    .and_then(|path| Path::new(path).parent())
                    .map(|parent| parent.join("project.assets.json"))
                    .and_then(|assets| {
                        inputs
                            .iter()
                            .find(|input| Path::new(&input.rel_path) == assets)
                    })
                    .and_then(|input| input.source.as_deref())
                    .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok());
                for (id, declared) in &packages {
                    let versions = assets
                        .as_ref()
                        .and_then(|assets| assets.get("libraries"))
                        .and_then(serde_json::Value::as_object)
                        .into_iter()
                        .flat_map(|libraries| libraries.iter())
                        .filter_map(|(name, value)| {
                            let (package, version) = name.rsplit_once('/')?;
                            (package.eq_ignore_ascii_case(id)
                                && value.get("type").and_then(serde_json::Value::as_str)
                                    == Some("package"))
                            .then_some(version.to_owned())
                        })
                        .collect::<Vec<_>>();
                    let versions = if versions.is_empty() {
                        vec![if static_property_value(declared) {
                            (*declared).clone()
                        } else {
                            "unresolved-version".to_owned()
                        }]
                    } else {
                        versions
                    };
                    for version in versions {
                        inventory_gap_indices.push(gap(&mut facts,"unacquired_package_import",project_path,&format!("package ({id}, {version}): injected declarations are unacquired; a package target may remove workspace items")));
                    }
                }
            }
            default_candidates.sort();
            default_candidates.dedup();
            let pending_regions = pending_regions
                .into_iter()
                .flat_map(|(path, region, index)| {
                    if matches!(region, MembershipRegion::DefaultTrees) {
                        if default_unknown {
                            vec![(path, MembershipRegion::Project, index)]
                        } else {
                            default_candidates
                                .iter()
                                .cloned()
                                .map(|candidate| {
                                    (path.clone(), MembershipRegion::Pattern(candidate), index)
                                })
                                .collect()
                        }
                    } else {
                        vec![(path, region, index)]
                    }
                })
                .collect::<Vec<_>>();
            for (written_in, region, index) in pending_regions {
                if let MembershipRegion::Import(value) = &region {
                    let acquired = resolve_item_path(
                        Path::new(&written_in).parent().unwrap_or(Path::new("")),
                        value,
                    )
                    .map(|path| portable_rel_path(&path))
                    .is_some_and(|path| {
                        inputs.iter().any(|input| {
                            input.rel_path == path && configuration_input_is_acquired(input)
                        })
                    });
                    if !acquired && let Some(subject) = package_import_subject(value, &packages) {
                        inventory_gap_indices.push(gap(&mut facts,"unacquired_package_import",&written_in,&format!("package {subject}: injected declarations are unacquired; a package target may remove workspace items")));
                        continue;
                    }
                }
                inventory_gap_indices.push(index);
                let (tree, path) = match region {
                    MembershipRegion::Root | MembershipRegion::Import(_) => (true, String::new()),
                    MembershipRegion::Project => (true, portable_rel_path(directory)),
                    MembershipRegion::DefaultTrees => {
                        unreachable!("expanded after every assignment")
                    }
                    MembershipRegion::Pattern(pattern) => {
                        match static_membership_pattern(directory, &pattern) {
                            MembershipPattern::Resolved { tree, path } => (tree, path),
                            MembershipPattern::Unknown => (true, String::new()),
                            MembershipPattern::OutsideWorkspace => {
                                inventory_gap_indices.push(gap(
                                &mut facts,
                                "unresolved_compile_item",
                                &written_in,
                                &format!(
                                    "Compile pattern {pattern:?}: outside the selected workspace"
                                ),
                            ));
                                continue;
                            }
                        }
                    }
                };
                items.push(CSharpCompileItem {
                    kind: if tree {
                        CSharpCompileItemKind::OpenTree
                    } else {
                        CSharpCompileItemKind::Open
                    },
                    rel_path: path,
                    excluded_trees: Vec::new(),
                    gap_indices: vec![index],
                });
            }
            inventory_gap_indices.sort_unstable();
            inventory_gap_indices.dedup();
            // Only SDK projects receive their references' references by default;
            // a legacy project's direct references still reach it.
            if !transitive_flow {
                gap(
                    &mut facts,
                    "unproven_transitive_reference_flow",
                    project_path,
                    if project.sdk_project {
                        "DisableTransitiveProjectReferences is set"
                    } else {
                        "a non-SDK project's transitive reference flow is not modeled"
                    },
                );
            }
            // A mutation can withdraw or change any reference of the project,
            // wherever that reference was written.
            let mut references_complete = parsed_references_complete && !references_mutated;
            let mut references = Vec::new();
            if references_mutated {
                raw_references.clear();
            }
            for (written_in, raw) in raw_references {
                match resolve_item_path(directory, raw).map(|path| portable_rel_path(&path)) {
                    Some(target) if project_paths.contains(target.as_str()) => {
                        if !references.contains(&target) {
                            references.push(target);
                        }
                    }
                    // A reference outside the selected C# projects (missing, out
                    // of the workspace, over the cap, or another language) can
                    // still forward C# references transitively.
                    _ => {
                        references_complete = false;
                        gap(&mut facts, "unresolved_project_reference", written_in, raw);
                    }
                }
            }
            let mut compilation = CSharpCompilationFact {
                symbols: Default::default(),
                project_path: Some(project_path.to_owned()),
                items,
                inventory_gap_indices,
                references,
                references_complete,
                transitive_flow,
                metadata: derive_metadata(
                    project_path,
                    project,
                    &chain,
                    body_start,
                    metadata_chain_complete,
                    &symbols::metadata_properties(
                        &by_path,
                        project_path,
                        framework.as_ref(),
                        &metadata_roots,
                    ),
                    &mut facts.gaps,
                ),
            };
            compilation.symbols =
                symbols::derive_indexed(&by_path, Some(project_path), framework.as_ref());
            facts.compilations.push(compilation);
        }
    }
    finish_compilation_facts(&mut facts);
    (facts, glob_roots)
}
fn finish_compilation_facts(facts: &mut CSharpCompilationFacts) {
    let global_gaps = facts
        .gaps
        .iter()
        .enumerate()
        .filter_map(|(i, g)| csharp_compilation::is_membership_cap(&g.code).then_some(i))
        .collect::<Vec<_>>();
    for compilation in &mut facts.compilations {
        for &index in &global_gaps {
            compilation.items.push(CSharpCompileItem {
                kind: CSharpCompileItemKind::OpenTree,
                rel_path: String::new(),
                excluded_trees: Vec::new(),
                gap_indices: vec![index],
            });
            compilation.inventory_gap_indices.push(index);
        }
        compilation.inventory_gap_indices.sort_unstable();
        compilation.inventory_gap_indices.dedup();
    }
    // Until nearest-framework selection is implemented, multiple target instances
    // are an open reference edge. Do not choose the first or create a cross product.
    let mut instance_counts = HashMap::<String, usize>::default();
    for compilation in &facts.compilations {
        if let Some(path) = &compilation.project_path {
            *instance_counts.entry(path.clone()).or_default() += 1;
        }
    }
    for compilation in &mut facts.compilations {
        compilation.references.retain(|target| {
            if instance_counts[target] == 1 {
                return true;
            }
            compilation.references_complete = false;
            facts.gaps.push(CSharpCompilationGap {
                code: "ambiguous_project_reference_framework".into(),
                path: compilation
                    .project_path
                    .clone()
                    .expect("project reference owner"),
                evidence: format!(
                    "ProjectReference {target}: nearest target framework is not selected"
                ),
            });
            false
        });
    }
    facts.membership_complete = !facts.compilations.iter().any(|c| {
        c.items.iter().any(|i| {
            matches!(
                i.kind,
                CSharpCompileItemKind::Open | CSharpCompileItemKind::OpenTree
            )
        })
    });
}

// Empty retained probes represent absence. None instead means a selected
// configuration input whose bytes were capped, so it stays an ordinary
// acquired-but-unread import rather than an unacquired package obligation.
fn configuration_input_is_acquired(input: &CSharpConfigurationInput) -> bool {
    !matches!(input.source, CSharpConfigurationSource::Absent)
}

/// A selected MSBuild item value, not C# syntax. Preserve parent components
/// until the literal prefix is resolved against the declaring project.
enum MembershipPattern {
    Unknown,
    OutsideWorkspace,
    Resolved { tree: bool, path: String },
}
impl MembershipPattern {
    fn evidence(&self) -> &'static str {
        match self {
            Self::Unknown => "pattern cannot be resolved",
            Self::OutsideWorkspace => "outside the selected workspace",
            Self::Resolved { .. } => unreachable!("resolved patterns need no gap"),
        }
    }
}
fn static_membership_pattern(directory: &Path, value: &str) -> MembershipPattern {
    let value = value.trim().replace('\\', "/");
    // Without an absolute workspace root these values cannot be located.
    // Only a pure relative parent escape proves an outside-workspace inventory.
    if !static_property_value(&value) || value.starts_with('/') || value.contains(':') {
        return MembershipPattern::Unknown;
    }
    // The producer is shared by linked worktrees and cannot know the absolute
    // root name. A normal component after escaping could re-enter that root.
    let mut depth = directory.components().count();
    let mut escaped = false;
    for component in Path::new(&value).components() {
        match component {
            std::path::Component::ParentDir => {
                if depth == 0 {
                    escaped = true;
                } else {
                    depth -= 1;
                }
            }
            std::path::Component::Normal(_) => {
                if escaped {
                    return MembershipPattern::Unknown;
                }
                depth += 1;
            }
            _ => {}
        }
    }
    let mut base = PathBuf::new();
    let mut tree = false;
    for part in Path::new(&value).components() {
        if part.as_os_str().to_string_lossy().contains(['*', '?']) {
            tree = true;
            break;
        }
        base.push(part.as_os_str());
    }
    match resolve_item_path(directory, base.to_str().expect("UTF-8 item value")) {
        Some(path) => MembershipPattern::Resolved {
            tree,
            path: portable_rel_path(&path),
        },
        None => MembershipPattern::OutsideWorkspace,
    }
}
fn package_import_subject(value: &str, packages: &[&(String, String)]) -> Option<String> {
    let value = value.replace('\\', "/");
    let nuget_root = value.starts_with("$(NuGetPackageRoot)");
    let value = value.strip_prefix("$(NuGetPackageRoot)").unwrap_or(&value);
    if !static_property_value(value) {
        return None;
    }
    let path = Path::new(value);
    let name = path.file_name()?.to_str()?;
    if name.ends_with(".nuget.g.props") || name.ends_with(".nuget.g.targets") {
        return Some(format!(
            "(restore-generated, unresolved-version) from {value}"
        ));
    }
    if !name.ends_with(".props") && !name.ends_with(".targets") {
        return None;
    }
    let parts = path
        .components()
        .map(|c| c.as_os_str().to_str())
        .collect::<Option<Vec<_>>>()?;
    // https://learn.microsoft.com/en-us/nuget/concepts/msbuild-props-and-targets#build-folders
    const BUILD_FOLDERS: [&str; 3] = ["build", "buildTransitive", "buildMultiTargeting"];
    let build = parts.iter().position(|p| BUILD_FOLDERS.contains(p))?;
    // A package build folder alone is not package provenance. The root is
    // NuGet's, or the path names a package from structured PackageReference.
    if build >= 2
        && (nuget_root
            || packages
                .iter()
                .any(|package| package.0.eq_ignore_ascii_case(parts[build - 2])))
    {
        return Some(format!("({}, {})", parts[build - 2], parts[build - 1]));
    }
    if build >= 1 {
        for (id, _) in packages {
            if let Some(version) = parts[build - 1].strip_prefix(&format!("{id}."))
                && !version.is_empty()
            {
                return Some(format!("({id}, {version})"));
            }
        }
    }
    None
}

/// Ordered configuration items; these are MSBuild values, not C# source syntax.
#[derive(Debug)]
struct MetadataOperation {
    item: String,
    conditions: Vec<Arc<str>>,
    target: String,
    remove: bool,
    alias: Option<String>,
    is_static: bool,
}

fn metadata_operation(
    item: &str,
    attributes: &[(String, String)],
    conditioned: bool,
) -> Option<MetadataOperation> {
    if conditioned
        || attributes.iter().any(|(name, value)| {
            (!name.eq_ignore_ascii_case("Condition") && !static_property_value(value))
                || !["Include", "Remove", "Static", "Alias", "Label", "Condition"]
                    .iter()
                    .any(|allowed| name.eq_ignore_ascii_case(allowed))
        })
    {
        return None;
    }
    let include = attribute(attributes, "Include");
    let remove = attribute(attributes, "Remove");
    if include.is_some() == remove.is_some() {
        return None;
    }
    let target = include.or(remove)?.trim();
    let alias = attribute(attributes, "Alias").map(str::to_owned);
    let is_static = match attribute(attributes, "Static") {
        None => false,
        Some(value) if value.eq_ignore_ascii_case("true") => true,
        Some(value) if value.eq_ignore_ascii_case("false") => false,
        _ => return None,
    };
    let identifier = |name: &str| {
        let mut chars = name.strip_prefix('@').unwrap_or(name).chars();
        chars
            .next()
            .is_some_and(|ch| ch == '_' || ch.is_alphabetic())
            && chars.all(|ch| ch == '_' || ch.is_alphanumeric())
    };
    if target.is_empty()
        || target.contains(['*', '?', ';'])
        || (item == "using" && !target.split('.').all(identifier))
        || alias.as_deref().is_some_and(|alias| !identifier(alias))
        || (is_static && alias.is_some())
        || (item == "internalsvisibleto" && (alias.is_some() || is_static))
    {
        return None;
    }
    Some(MetadataOperation {
        item: item.to_owned(),
        conditions: Vec::new(),
        target: target.to_owned(),
        remove: remove.is_some(),
        alias,
        is_static,
    })
}

fn derive_metadata(
    project_path: &str,
    project: &ParsedProject,
    chain: &[(&str, &ParsedProject)],
    body_start: usize,
    chain_complete: bool,
    evaluated: &symbols::MetadataProperties,
    gaps: &mut Vec<CSharpCompilationGap>,
) -> CSharpCompilationMetadata {
    use brokk_bifrost_csharp::compilation::{ImplicitUsingCondition, SDK_IMPLICIT_USINGS};
    let mut result = CSharpCompilationMetadata {
        assembly_name: Path::new(project_path)
            .file_stem()
            .and_then(|name| name.to_str())
            .map(str::to_owned),
        global_usings_complete: chain_complete,
        internals_visible_to_complete: chain_complete,
        ..Default::default()
    };
    let properties = chain
        .iter()
        .flat_map(|(_, fragment)| fragment.properties.metadata.keys())
        .map(String::as_str)
        .chain(["targetframework"])
        .map(|name| (name, evaluated.get(name).flatten()))
        .collect::<HashMap<_, _>>();
    let frameworks = properties
        .get("targetframework")
        .filter(|value| value.is_none_or(|value| !value.is_empty()))
        .or_else(|| properties.get("targetframeworks"));
    let mut gap = |code: &str, path: &str, evidence: String| {
        gaps.push(CSharpCompilationGap {
            code: code.to_owned(),
            path: path.to_owned(),
            evidence,
        })
    };
    let envelope_complete =
        chain_complete && chain.iter().all(|(_, fragment)| fragment.metadata_complete);
    if !envelope_complete {
        result.global_usings_complete = false;
        result.internals_visible_to_complete = false;
        result.assembly_name = None;
        gap(
            "unresolved_compilation_metadata",
            project_path,
            "an unsupported configuration shape can change compilation metadata".to_owned(),
        );
    }
    if let Some(value) = properties.get("assemblyname") {
        match value {
            Some(value) if !value.is_empty() => result.assembly_name = Some((*value).to_owned()),
            Some(_) => {} // The SDK's empty-name default is MSBuildProjectName.
            None => {
                result.assembly_name = None;
                gap(
                    "unresolved_assembly_name",
                    project_path,
                    "AssemblyName has a dynamic value or condition".to_owned(),
                );
            }
        }
    }
    if !envelope_complete {
        result.assembly_name = None;
    }
    let mut sdk_rows = Vec::new();
    for sdk in &project.sdks {
        match SDK_IMPLICIT_USINGS
            .iter()
            .find(|(name, _)| sdk.eq_ignore_ascii_case(name))
        {
            Some(row) => sdk_rows.push(row),
            None => {
                result.global_usings_complete = false;
                result.internals_visible_to_complete = false;
                result.assembly_name = None;
                gap(
                    "unknown_implicit_usings_sdk",
                    project_path,
                    format!("unmodeled SDK {sdk}"),
                );
            }
        }
    }
    let implicit = match properties.get("implicitusings") {
        None => false,
        Some(Some(value)) => {
            value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("enable")
        }
        Some(None) => {
            result.global_usings_complete = false;
            gap(
                "unresolved_global_usings",
                project_path,
                "ImplicitUsings has a dynamic value or condition".to_owned(),
            );
            false
        }
    };
    // .NET 10 Razor targets can add a using before GenerateGlobalUsings,
    // based on .razor inputs this configuration-only evaluator does not see.
    let uses_razor = project.sdks.iter().any(|sdk| {
        [
            "Microsoft.NET.Sdk.Razor",
            "Microsoft.NET.Sdk.Web",
            "Microsoft.NET.Sdk.BlazorWebAssembly",
        ]
        .iter()
        .any(|name| sdk.eq_ignore_ascii_case(name))
    });
    let targeting_net10 = frameworks.and_then(|value| *value).is_some_and(|value| {
        value.split(';').any(|tfm| {
            let tfm = tfm.trim().to_ascii_lowercase();
            tfm.strip_prefix("net")
                .filter(|version| version.contains('.'))
                .and_then(|version| version.split('.').next())
                .and_then(|version| version.parse::<u32>().ok())
                .is_some_and(|version| version >= 10)
        })
    });
    let embedded_using_disabled = match properties.get("includeembeddedvalidationglobalusing") {
        Some(Some(value)) if !value.is_empty() => !value.eq_ignore_ascii_case("true"),
        Some(None) => false,
        _ => properties
            .get("generateembeddedvalidatabletypeattribute")
            .is_some_and(|value| {
                value.is_some_and(|value| !value.is_empty() && !value.eq_ignore_ascii_case("true"))
            }),
    };
    if uses_razor && targeting_net10 && !embedded_using_disabled {
        result.global_usings_complete = false;
        gap("unresolved_global_usings", project_path,
            ".NET 10 Razor _AddEmbeddedValidationAttribute can add Microsoft.Extensions.Validation.Embedded based on unevaluated Razor inputs".to_owned());
    }
    let mut implicit_usings = Vec::<CSharpGlobalUsing>::new();
    let make_implicit = |target: &str| {
        CSharpGlobalUsing(
            "namespace".to_owned(),
            target.split('.').map(str::to_owned).collect(),
            None,
            "implicit".to_owned(),
        )
    };
    if implicit && !sdk_rows.is_empty() {
        // Inferred TargetFrameworkIdentifier participates in the SDK item
        // condition after MSBuild's property pass. Mixed inner builds do not
        // establish one compilation-wide list.
        let framework = match properties.get("targetframeworkidentifier") {
            Some(Some(value)) if !value.is_empty() => {
                Some(value.eq_ignore_ascii_case(".NETFramework"))
            }
            Some(None) => None,
            _ => {
                match frameworks {
                    Some(None) => None,
                    Some(Some(value)) if !value.is_empty() => {
                        let mut kinds = value.split(';').map(|tfm| {
                            let tfm = tfm.trim().to_ascii_lowercase();
                            if tfm.starts_with("netstandard")
                                || tfm.starts_with("netcoreapp")
                                || tfm.starts_with("net") && tfm.contains('.')
                            {
                                Some(false)
                            } else if tfm.strip_prefix("net").is_some_and(|version| {
                                !version.is_empty() && version.bytes().all(|ch| ch.is_ascii_digit())
                            }) {
                                Some(true)
                            } else {
                                None
                            }
                        });
                        let first = kinds.next().flatten();
                        if kinds.all(|kind| kind == first) {
                            first
                        } else {
                            None
                        }
                    }
                    // An unset framework identifier compares unequal to .NETFramework.
                    _ => Some(false),
                }
            }
        };
        for (target, condition) in SDK_IMPLICIT_USINGS[0].1 {
            if *condition == ImplicitUsingCondition::NotNetFramework {
                if framework.is_none() {
                    result.global_usings_complete = false;
                    gap("unresolved_global_usings", project_path, "TargetFrameworkIdentifier does not establish the System.Net.Http condition".to_owned());
                }
                if framework != Some(false) {
                    continue;
                }
            }
            let property = match condition {
                ImplicitUsingCondition::WindowsForms => Some("usewindowsforms"),
                ImplicitUsingCondition::WpfRemove => Some("usewpf"),
                _ => None,
            };
            if let Some(property) = property {
                match properties.get(property) {
                    Some(None) => {
                        result.global_usings_complete = false;
                        gap(
                            "unresolved_global_usings",
                            project_path,
                            format!("{property} has a dynamic value or condition"),
                        );
                        continue;
                    }
                    Some(Some(value)) if value.eq_ignore_ascii_case("true") => {}
                    _ => continue,
                }
            }
            if *condition == ImplicitUsingCondition::WpfRemove {
                implicit_usings.retain(|using| using.1.join(".") != *target);
            } else {
                implicit_usings.push(make_implicit(target));
            }
        }
        for row in sdk_rows {
            if row.0.eq_ignore_ascii_case("Microsoft.NET.Sdk") {
                continue;
            }
            match properties.get("language") {
                Some(None) => {
                    result.global_usings_complete = false;
                    gap(
                        "unresolved_global_usings",
                        project_path,
                        "Language has a dynamic value or condition".to_owned(),
                    );
                    continue;
                }
                Some(Some(language)) if !language.eq_ignore_ascii_case("C#") => continue,
                _ => {}
            }
            let mut extra = row.1;
            if row.0.eq_ignore_ascii_case("Microsoft.NET.Sdk.Web") {
                // Web/Sdk/Sdk.props delegates browser targets to BlazorWasmSdk.
                let browser = match frameworks {
                    Some(None) => None,
                    Some(Some(value)) => {
                        let mut platforms = value.split(';').map(|tfm| {
                            tfm.split('-').nth(1).is_some_and(|platform| {
                                platform
                                    .chars()
                                    .take_while(|ch| !ch.is_ascii_digit())
                                    .collect::<String>()
                                    .eq_ignore_ascii_case("browser")
                            })
                        });
                        let first = platforms.next().unwrap_or(false);
                        platforms.all(|platform| platform == first).then_some(first)
                    }
                    None => Some(false),
                };
                match browser {
                    Some(true) => {
                        extra = SDK_IMPLICIT_USINGS
                            .iter()
                            .find(|(sdk, _)| *sdk == "Microsoft.NET.Sdk.BlazorWebAssembly")
                            .expect("Blazor SDK table row")
                            .1
                    }
                    Some(false) => {}
                    None => {
                        result.global_usings_complete = false;
                        gap(
                            "unresolved_global_usings",
                            project_path,
                            "TargetFramework does not establish the Web SDK browser condition"
                                .to_owned(),
                        );
                        continue;
                    }
                }
            }
            implicit_usings.extend(extra.iter().map(|(target, _)| make_implicit(target)));
        }
    }
    for (index, (path, fragment)) in chain.iter().enumerate() {
        if index == body_start {
            result.global_usings.append(&mut implicit_usings);
        }
        for (item, evidence) in &fragment.metadata_gaps {
            if item == "internalsvisibleto" {
                result.internals_visible_to_complete = false;
                gap("unresolved_internals_visible_to", path, evidence.clone());
            } else {
                result.global_usings_complete = false;
                gap("unresolved_global_usings", path, evidence.clone());
            }
        }
        for operation in &fragment.metadata_operations {
            match evaluated.decide(&operation.conditions) {
                Some(false) => continue,
                Some(true) => {}
                None => {
                    let code = if operation.item == "internalsvisibleto" {
                        result.internals_visible_to_complete = false;
                        "unresolved_internals_visible_to"
                    } else {
                        result.global_usings_complete = false;
                        "unresolved_global_usings"
                    };
                    gap(
                        code,
                        path,
                        format!(
                            "undecided {} item conditions: {:?}",
                            operation.item, operation.conditions
                        ),
                    );
                    continue;
                }
            }
            if operation.item == "internalsvisibleto" {
                if operation.remove {
                    result
                        .internals_visible_to
                        .retain(|name| !name.eq_ignore_ascii_case(&operation.target));
                } else {
                    result.internals_visible_to.push(operation.target.clone());
                }
            } else if operation.remove {
                result
                    .global_usings
                    .retain(|using| !using.1.join(".").eq_ignore_ascii_case(&operation.target));
            } else {
                result.global_usings.push(CSharpGlobalUsing(
                    if operation.alias.is_some() {
                        "alias"
                    } else if operation.is_static {
                        "static"
                    } else {
                        "namespace"
                    }
                    .to_owned(),
                    operation.target.split('.').map(str::to_owned).collect(),
                    operation.alias.clone(),
                    "item".to_owned(),
                ));
            }
        }
    }
    result
}

/// Exact nearest-file search. A missing selected row or capped input cannot
/// prove absence, so both stop the walk with an unknown candidate.
#[derive(Debug)]
pub(super) enum NearestConfiguration<'a> {
    Found(&'a str),
    Absent,
    Unknown(String),
}

pub(super) type ConfigurationByPath<'a> = HashMap<&'a str, &'a CSharpConfigurationInput>;

pub(super) fn configuration_by_path(
    inputs: &[CSharpConfigurationInput],
) -> ConfigurationByPath<'_> {
    let mut by_path = HashMap::default();
    for input in inputs {
        by_path.entry(input.rel_path.as_str()).or_insert(input);
    }
    by_path
}

pub(super) fn nearest_configuration<'a>(
    inputs: &ConfigurationByPath<'a>,
    directory: &Path,
    name: &str,
) -> NearestConfiguration<'a> {
    for ancestor in directory.ancestors() {
        let candidate = portable_rel_path(&ancestor.join(name));
        match inputs.get(candidate.as_str()).copied() {
            Some(input) => match input.source {
                CSharpConfigurationSource::Absent => continue,
                CSharpConfigurationSource::Bytes(_) => {
                    return NearestConfiguration::Found(&input.rel_path);
                }
                CSharpConfigurationSource::Capped | CSharpConfigurationSource::Unavailable(_) => {
                    return NearestConfiguration::Unknown(candidate);
                }
            },
            None => return NearestConfiguration::Unknown(candidate),
        }
    }
    NearestConfiguration::Absent
}

/// Append `path` to `chain`, preceded by the files it imports. Imports that
/// leave the inputs, cycle or nest too deeply are recorded in `gaps`.
fn expand_chain<'a>(
    parsed: &'a HashMap<&'a str, Option<ParsedProject>>,
    inputs: &ConfigurationByPath<'a>,
    path: &'a str,
    depth: usize,
    chain: &mut Vec<(&'a str, &'a ParsedProject)>,
    gaps: &mut Vec<(&'a str, String, Option<String>)>,
) {
    if depth > MAX_IMPORT_DEPTH {
        gaps.push((
            path,
            format!("imports nest deeper than {MAX_IMPORT_DEPTH}"),
            None,
        ));
        return;
    }
    if chain.iter().any(|(chained, _)| *chained == path) {
        gaps.push((path, "the import chain revisits this file".to_owned(), None));
        return;
    }
    let Some((path, Some(fragment))) = parsed
        .get_key_value(path)
        .map(|(path, fragment)| (*path, fragment.as_ref()))
    else {
        gaps.push((
            path,
            "imported file is not a readable configuration input".to_owned(),
            Some(path.to_owned()),
        ));
        return;
    };
    let directory = Path::new(path).parent().unwrap_or(Path::new(""));
    for import in &fragment.imports {
        let function = get_path_of_file_above(import);
        let mut function_gap = None;
        let resolved = if let Some((name, start)) = function {
            match resolve_item_path(directory, start) {
                Some(start) => match nearest_configuration(inputs, &start, name) {
                    NearestConfiguration::Found(path) => Some(path),
                    NearestConfiguration::Absent => None,
                    NearestConfiguration::Unknown(candidate) => {
                        function_gap = Some(format!(
                            "GetPathOfFileAbove({name:?}): candidate {candidate:?} has unknown presence; the file may exist there unselected"
                        ));
                        None
                    }
                },
                None => {
                    function_gap = Some(format!(
                        "GetPathOfFileAbove({name:?}) starts outside the selected workspace from {directory:?}/{start}"
                    ));
                    None
                }
            }
        } else {
            resolve_item_path(directory, import)
                .map(|resolved| portable_rel_path(&resolved))
                .and_then(|resolved| parsed.get_key_value(resolved.as_str()).map(|(key, _)| *key))
        };
        match resolved {
            Some(imported) => expand_chain(parsed, inputs, imported, depth + 1, chain, gaps),
            None => gaps.push((
                path,
                function_gap
                    .unwrap_or_else(|| format!("import {import} is not a configuration input")),
                Some(import.clone()),
            )),
        }
    }
    chain.push((path, fragment));
}

/// Workspace-relative path text as the store spells it.
fn portable_rel_path(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(value) => Some(value.to_string_lossy()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub(crate) struct CSharpCompilationInventory {
    pub(crate) membership: Option<CSharpCompilationMembershipOpenCause>,
    pub(crate) other_obligations: Vec<String>,
}

impl CSharpCompilationInventory {
    pub(crate) fn into_obligations(self) -> Vec<String> {
        let mut reasons = self.other_obligations;
        reasons.extend(self.membership.map(open_membership_evidence));
        reasons.sort();
        reasons.dedup();
        reasons
    }
}

impl CSharpAnalyzer {
    /// Selected compilation configurations for a tool result, read outside policy units.
    pub fn selected_usage_graph_configurations(
        &self,
    ) -> Option<Vec<csharp_compilation::SelectedCSharpCompilationConfiguration>> {
        let selection = self.selected_compilations()??;
        self.record_membership_read(selection.configurations())
    }

    /// The compilation rules this generation's selected revision publishes.
    /// `Some(None)` when the revision has no valid selection; `None` after a
    /// store error, which is recorded.
    fn selected_compilations(&self) -> Option<Option<Box<dyn SelectedCSharpCompilationsApi + '_>>> {
        self.compilation_authority_inputs();
        let snapshots = self.inner.selected_workspace_snapshots();
        let Some(snapshot) = snapshots.get(csharp_compilation::STORAGE_LANGUAGE) else {
            return Some(None);
        };
        let store = self.inner.analyzer_store();
        // Rows describe the selected disk configuration. A request whose
        // overlay changes a configuration input needs a membership they
        // cannot state.
        let overlay =
            self.record_configuration_read(store.native_configuration_overlay_mismatch(
                self.inner.project(),
                &snapshots,
                csharp_compilation::STORAGE_LANGUAGE,
                Language::CSharp,
                &CancellationToken::new(),
            ))?;
        if overlay != NativeConfigurationOverlayAuthority::Current {
            return Some(None);
        }
        self.inner.store_query_or_record(
            |_| {},
            store.selected_csharp_compilations_api(snapshot),
            "reading selected C# compilation membership",
        )
    }

    // Configuration publication reads consume MSBuild inputs, not source inventory.
    pub(super) fn record_configuration_read<T>(
        &self,
        result: Result<T, brokk_bifrost_analysis::analyzer::store::StoreError>,
    ) -> Option<T> {
        self.compilation_authority_inputs();
        self.inner
            .store_query_or_record(|_| {}, result, "reading C# compilation configuration")
    }

    fn record_membership_path(&self, file: &ProjectFile) {
        // The resolver records PathAbsent on an actual negative probe.
        if let Some(oid) = self.inner.resolve_live_oid_for_file(file) {
            if let Some(variant) = self.inner.selected_parse_variant(file) {
                self.inner.record_reads(|sink| {
                    sink.push(brokk_bifrost_analysis::analyzer::ReadKey::file(
                        Language::CSharp,
                        rel_path_string(file),
                        oid,
                        variant,
                    ))
                });
            } else {
                self.refuse_read_reuse();
            }
        }
    }

    /// The head's digest of one compilation's global-using fact, computed by
    /// the store function the recording reader uses. None leaves the recorded
    /// key unverifiable, which invalidates it. The native C# readers exist only
    /// under test support, so a production build records no such key and has
    /// nothing to verify.
    #[cfg(not(any(test, feature = "test-support")))]
    pub(super) fn compilation_global_using_answer(
        &self,
        _label: &str,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest> {
        None
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn compilation_global_using_answer(
        &self,
        label: &str,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest> {
        use brokk_bifrost_analysis::analyzer::native_points::{
            open_native_point_operation_with_services, selected_analyzer_services,
        };
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedOperationOpenOutcome;
        let _scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(self);
        let cancellation = self.inner.active_query_cancellation().unwrap_or_default();
        let services = selected_analyzer_services(self);
        let operation = match open_native_point_operation_with_services(
            &self.inner,
            &services,
            &cancellation,
        ) {
            Ok(SelectedOperationOpenOutcome::Ready(operation)) => operation,
            Ok(_) => return None,
            Err(error) => {
                self.inner.record_query_failure(error);
                return None;
            }
        };
        match operation.compilation_global_using_digest(label) {
            Ok(digest) => digest,
            Err(error) => {
                self.inner.record_query_failure(error);
                None
            }
        }
    }

    pub(super) fn record_membership_read<T>(
        &self,
        result: Result<T, brokk_bifrost_analysis::analyzer::store::StoreError>,
    ) -> Option<T> {
        self.inner.store_query_or_record(
            |sink| sink.push(self.inner.scope_read_key()),
            result,
            "reading C# compilation membership",
        )
    }

    /// Where `candidate`'s source sits relative to the compilation holding
    /// `reference`. `None` after a recorded store error.
    pub(crate) fn compilation_visibility(
        &self,
        reference: &ProjectFile,
        candidate: &ProjectFile,
    ) -> Option<CSharpCompilationVisibility> {
        // A hidden project can add another compiled instance with different
        // visibility, so neither positive nor negative agreement is proven.
        if self.compilation_membership_completeness().cause().is_some() {
            return Some(CSharpCompilationVisibility::Unresolved);
        }
        let Some(selection) = self.selected_compilations()? else {
            return Some(CSharpCompilationVisibility::Unresolved);
        };
        self.record_membership_path(reference);
        self.record_membership_path(candidate);
        let Some(from) =
            self.record_configuration_read(selection.compilations_of(&rel_path_string(reference)))?
        else {
            return Some(CSharpCompilationVisibility::Unresolved);
        };
        let Some(to) =
            self.record_configuration_read(selection.compilations_of(&rel_path_string(candidate)))?
        else {
            return Some(CSharpCompilationVisibility::Unresolved);
        };
        if !from.open.is_empty() || !to.open.is_empty() {
            return Some(CSharpCompilationVisibility::Unresolved);
        }
        let from = from.proven;
        let to = to.proven;
        if from.is_empty() || to.is_empty() {
            return Some(CSharpCompilationVisibility::Unresolved);
        }
        // A source compiled by several projects is one physical node for
        // several compiled instances; it has one answer only when every
        // instance agrees.
        let mut answer = None;
        let meets = |compilations: &[i64]| {
            to.iter()
                .any(|target| compilations.binary_search(target).is_ok())
        };
        for compilation in from {
            // Visible needs a proven path: proven edges, walked beyond the
            // direct ones only through proven transitive flow. Not visible
            // needs the opposite proof: outside every edge's reach, with
            // every reached project's references known.
            let visible = self.record_configuration_read(selection.visible_closure(compilation))?;
            let instance = if meets(&visible) {
                CSharpCompilationVisibility::Visible
            } else {
                let (reached, complete) =
                    self.record_configuration_read(selection.referenced_closure(compilation))?;
                // Closure completeness includes every reached inventory.
                if complete && !meets(&reached) {
                    CSharpCompilationVisibility::NotVisible
                } else {
                    CSharpCompilationVisibility::Unresolved
                }
            };
            if answer.is_some_and(|answer| answer != instance) {
                return Some(CSharpCompilationVisibility::Unresolved);
            }
            answer = Some(instance);
        }
        answer
    }

    /// Request-owned evidence for definitions and decided-negative legacy answers.
    /// Missing declarations can come from any open reachable inventory, even when
    /// no candidate exists to trigger compilation_visibility.
    pub(crate) fn compilation_inventory(
        &self,
        reference: &ProjectFile,
    ) -> Option<CSharpCompilationInventory> {
        let mut inventory = CSharpCompilationInventory {
            membership: self.compilation_membership_completeness().cause(),
            other_obligations: Vec::new(),
        };
        let reasons = &mut inventory.other_obligations;
        let Some(selection) = self.selected_compilations()? else {
            reasons.push("selected C# compilation inventory is unavailable".into());
            return Some(inventory);
        };
        if selection.membership_capped() {
            reasons.extend(
                self.record_membership_read(selection.gaps())?
                    .into_iter()
                    .filter(|gap| csharp_compilation::is_membership_cap(&gap.code))
                    .map(|gap| format!("{} at {}: {}", gap.code, gap.path, gap.evidence)),
            );
            return Some(inventory);
        }
        let Some(membership) =
            self.record_membership_read(selection.compilations_of(&rel_path_string(reference)))?
        else {
            reasons.push("caller is not selected by the C# compilation inventory".into());
            return Some(inventory);
        };
        for open in membership.open {
            for region in open.regions.iter() {
                for gap in &region.gaps {
                    reasons.push(format!(
                        "compilation {:?}: {} region {}: {} at {}: {}",
                        open.project_path,
                        region.kind,
                        region.rel_path,
                        gap.code,
                        gap.path,
                        gap.evidence
                    ));
                }
            }
        }
        for id in membership.proven {
            for inventory in self.record_membership_read(selection.open_inventories(id))? {
                for gap in inventory.gaps {
                    reasons.push(format!(
                        "compilation {:?} inventory is open: {} at {}: {}",
                        inventory.project_path, gap.code, gap.path, gap.evidence
                    ));
                }
            }
        }
        Some(inventory)
    }

    #[cfg(test)]
    pub(crate) fn compilation_inventory_obligations(
        &self,
        reference: &ProjectFile,
    ) -> Option<Vec<String>> {
        self.compilation_inventory(reference)
            .map(CSharpCompilationInventory::into_obligations)
    }

    /// For each of `files`, the global-using sources compiled with it, and
    /// whether that answer is complete. `None` after a recorded store error.
    pub(crate) fn global_using_dependencies(
        &self,
        files: &[ProjectFile],
        global_using_files: &[ProjectFile],
    ) -> Option<GlobalUsingDependencies> {
        let Some(selection) = self.selected_compilations()? else {
            return Some((
                HashMap::default(),
                false,
                self.compilation_membership_completeness().cause(),
            ));
        };
        // The proof boundary: membership complete, every explicit include
        // selected, and at most one project. An SDK default glob also
        // compiles sources the listing omits (ignored generated files), and
        // ignored project files are never inputs; no recorded input proves
        // either absent. One project (or none) is the boundary the earlier
        // compilation index already certified and is kept; several projects
        // were never certified and stay incomplete.
        let membership_cause = self.compilation_membership_completeness().cause();
        let mut complete = membership_cause.is_none()
            && !selection.membership_capped()
            && self.record_membership_read(selection.membership_complete())?
            && self.record_membership_read(selection.includes_selected())?
            && self.record_membership_read(selection.project_count())? <= 1;
        if !complete && brokk_bifrost_core::profiling::enabled() {
            brokk_bifrost_core::profiling::note(format!(
                "csharp compilation membership unproven: {:?}",
                self.record_membership_read(selection.gaps())?
            ));
        }
        let mut compilation_of = |file: &ProjectFile| -> Option<Option<i64>> {
            let compilations =
                self.record_membership_read(selection.compilations_of(&rel_path_string(file)))?;
            Some(match compilations.as_ref() {
                Some(membership) if membership.open.is_empty() && membership.proven.len() == 1 => {
                    let id = membership.proven[0];
                    if !self
                        .record_membership_read(selection.inventory_gaps(id))?
                        .is_empty()
                    {
                        complete = false;
                    }
                    Some(id)
                }
                // Unproven, uncompiled, or one physical node for several
                // compiled instances.
                _ => {
                    complete = false;
                    None
                }
            })
        };
        let mut globals = Vec::new();
        for global in global_using_files {
            if let Some(compilation) = compilation_of(global)? {
                globals.push((global, compilation));
            }
        }
        let mut by_file = HashMap::default();
        for file in files {
            let Some(compilation) = compilation_of(file)? else {
                continue;
            };
            let dependencies = globals
                .iter()
                .filter(|(_, global)| *global == compilation)
                .map(|(global, _)| (*global).clone())
                .collect::<HashSet<_>>();
            if !dependencies.is_empty() {
                by_file.insert(file.clone(), dependencies);
            }
        }
        Some((by_file, complete, membership_cause))
    }

    /// Identity of the build configuration that the compilation graph reads.
    ///
    /// Snapshot freshness checks ask for it on every request, including when
    /// the graph itself is partial and so is rebuilt per request instead of
    /// memoized. The fixed-size configuration identities, including the
    /// omission contribution to the content key, are memoized for the generation. An unknown identity (a failed listing, a
    /// capped or unreadable configuration file) publishes nothing, and the next lookup retries.
    pub(super) fn compilation_config_identities(&self) -> Option<CompilationConfigIdentities> {
        config_identities(&self.memo_caches, self, self.inner.project())
    }

    pub(crate) fn compilation_membership_completeness(
        &self,
    ) -> CSharpCompilationMembershipCompleteness {
        let completeness = self
            .compilation_config_identities()
            .map(|answer| answer.4)
            .unwrap_or(CSharpCompilationMembershipCompleteness::Open(
                CSharpCompilationMembershipOpenCause::ListingUnavailable,
            ));
        brokk_bifrost_analysis::analyzer::workspace_authority::record_workspace_authority_read(
            self,
            brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::CSharpCompilationMembershipCompleteness,
            AuthorityInputs::Fact {
                language: Language::CSharp,
                subject: brokk_bifrost_analysis::analyzer::read_ledger::FactSubject::Whole,
                answer: Self::compilation_membership_answer(completeness),
            },
        );
        if let Some(cause) = completeness.cause() {
            // Sets cached by the import and dead-code wrappers cannot claim
            // exhaustive membership merely because their visible rows loaded.
            brokk_bifrost_analysis::analyzer::IAnalyzer::record_query_incomplete(
                self,
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                    open_membership_evidence(cause).into(),
                ),
            );
        }
        completeness
    }

    pub(super) fn compilation_membership_answer(
        completeness: CSharpCompilationMembershipCompleteness,
    ) -> StableDigest {
        let label = membership_answer_label(completeness);
        StableDigest::sha256(format!("csharp-compilation-membership:v1:{label}"))
    }

    pub(crate) fn compilation_config_digest(&self) -> Option<StableDigest> {
        match configuration_authority(self.compilation_config_identities().as_ref()) {
            AuthorityInputs::Fact { answer, .. } => Some(answer),
            _ => None,
        }
    }

    // The native read slice consumes this alongside the recorded configuration fact.
    #[allow(dead_code)]
    pub(crate) fn compilation_input_digest(&self) -> Option<StableDigest> {
        self.compilation_config_identities()
            .map(|(_, identity, _, _, _)| identity)
    }
}

/// The generation's configuration identities, read through `memo_caches` and
/// attributed to `analyzer`. The outer analyzer and its inner tree-sitter
/// analyzer both reach the one memo through here.
fn config_identities(
    memo_caches: &CSharpMemoCaches,
    analyzer: &dyn IAnalyzer,
    project: &dyn Project,
) -> Option<CompilationConfigIdentities> {
    let request_listing = analyzer.workspace_file_index_cell();
    memo_caches.compilation_config_digest.read(
        &memo_attribution(analyzer),
        |cell| {
            brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell_pool_while(
                analyzer,
                cell,
                &|| true,
                || read_config_digest(project, request_listing.as_deref()),
                || read_config_digest(project, request_listing.as_deref()),
            )
            .map(|digest| **digest)
        },
        |answer| configuration_authority(answer.as_ref()),
    )
}

/// C#'s workspace content identity folds the compilation configuration into
/// the source identity (#13307). Installed in the inner analyzer by
/// [`CSharpAnalyzer`] with the generation's own memo, so the inner analyzer's
/// recorded scope reads and the verifier agree by construction.
pub(super) struct CSharpIdentityExtension {
    pub(super) memo_caches: Arc<CSharpMemoCaches>,
}

impl brokk_bifrost_analysis::analyzer::content_identity::WorkspaceIdentityExtension
    for CSharpIdentityExtension
{
    fn fold(
        &self,
        analyzer: &dyn IAnalyzer,
        project: &dyn Project,
        sources: StableDigest,
    ) -> Option<StableDigest> {
        let (_, _, compilation_digest, _, _) =
            config_identities(&self.memo_caches, analyzer, project)?;
        let mut hasher = CanonicalHasher::new(b"bifrost-csharp-content-with-compilation-config:v1");
        hasher.field("sources", sources.as_bytes());
        hasher.field("compilation_config", compilation_digest.as_bytes());
        Some(StableDigest::from_array(hasher.finish()))
    }
}

fn membership_answer_label(completeness: CSharpCompilationMembershipCompleteness) -> String {
    match completeness {
        CSharpCompilationMembershipCompleteness::Complete => "complete".to_owned(),
        CSharpCompilationMembershipCompleteness::Open(cause) => open_cause_label(cause),
    }
}

fn open_cause_label(cause: CSharpCompilationMembershipOpenCause) -> String {
    match cause {
        CSharpCompilationMembershipOpenCause::DirectoryOmitted => "directory_omitted".to_owned(),
        CSharpCompilationMembershipOpenCause::ListingUnavailable => {
            "listing_unavailable".to_owned()
        }
        CSharpCompilationMembershipOpenCause::ProjectFileUnknown(reason) => {
            format!("project_file_unknown_{}", omission_reason_label(reason))
        }
    }
}

fn omission_reason_label(
    reason: brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason,
) -> &'static str {
    use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason as Reason;
    match reason {
        Reason::Unknown => "unknown",
        Reason::NotSupplied => "not_supplied",
        Reason::WalkError => "walk_error",
        Reason::NonUtf8GitPath => "non_utf8_git_path",
        Reason::Symlink => "symlink",
        Reason::SymlinkToDirectory => "symlink_to_directory",
        Reason::DanglingSymlink => "dangling_symlink",
        Reason::UnreadableSymlink => "unreadable_symlink",
        Reason::NonRegular => "non_regular",
        Reason::NonUtf8Name => "non_utf8_name",
        Reason::NonUtf8Directory => "non_utf8_directory",
        Reason::BoundedTree => "bounded_tree",
        Reason::NotSelected => "not_selected",
    }
}

#[derive(Debug)]
struct DeferredCompileItem {
    position: usize,
    attributes: Vec<(String, String)>,
    conditions: Vec<Arc<str>>,
    issues: Vec<MembershipIssue>,
}

#[derive(Debug)]
struct ParsedProject {
    // Certification-only evidence; these generated items are not modeled.
    has_generated_inputs: bool,
    sdks: Vec<String>,
    metadata_operations: Vec<MetadataOperation>,
    metadata_complete: bool,
    metadata_gaps: Vec<(String, String)>,
    /// A .NET SDK project, which compiles C# with default Compile items.
    sdk_project: bool,
    /// A traversal or no-targets SDK project: no compilation at all.
    compiles_nothing: bool,
    operations: Vec<CompileOperation>,
    deferred_items: Vec<DeferredCompileItem>,
    issues: Vec<MembershipIssue>,
    default_assignments: Vec<DefaultAssignment>,
    package_references: Vec<(String, String)>,
    /// Whether the Compile items and default-item properties are all in
    /// supported static shapes.
    complete: bool,
    /// Raw `Include` paths of the ProjectReference items whose shape and
    /// metadata prove a plain compile reference, in order.
    references: Vec<String>,
    /// Whether `references` are all of the project's ProjectReference items.
    references_complete: bool,
    /// Whether a ProjectReference Remove, Update or item definition can
    /// withdraw or change references written anywhere in the chain.
    references_mutated: bool,
    /// Whether no property changes the SDK's default transitive flow of
    /// references into this project.
    transitive_flow: bool,
    /// Files this one imports first, relative to its own directory, in order.
    imports: Vec<String>,
    /// The file's own default-item settings, for combining with the files
    /// imported around a project.
    properties: DefaultItemProperties,
}

#[derive(Debug)]
struct MembershipIssue {
    region: MembershipRegion,
    evidence: String,
}
#[derive(Debug, Clone)]
enum MembershipRegion {
    Root,
    Project,
    Pattern(String),
    DefaultTrees,
    Import(String),
}

/// The last unconditioned value a file (or a chain prefix) assigns to each
/// property the SDK default Compile item reads; `None` when unassigned.
#[derive(Debug, Default, Clone)]
struct DefaultItemProperties {
    enable_default_items: Option<String>,
    enable_default_compile_items: Option<String>,
    base_output_path: Option<String>,
    base_intermediate_output_path: Option<String>,
    default_item_excludes: Option<String>,
    // Some(None) is an assignment whose value or condition is not statically known.
    metadata: HashMap<String, Option<String>>,
}

impl DefaultItemProperties {
    fn slot(&mut self, kind: PropertyKind) -> Option<&mut Option<String>> {
        match kind {
            PropertyKind::EnableDefaultItems => Some(&mut self.enable_default_items),
            PropertyKind::EnableDefaultCompileItems => Some(&mut self.enable_default_compile_items),
            PropertyKind::DefaultItemExcludes => Some(&mut self.default_item_excludes),
            PropertyKind::BaseOutputPath => Some(&mut self.base_output_path),
            PropertyKind::BaseIntermediateOutputPath => {
                Some(&mut self.base_intermediate_output_path)
            }
            PropertyKind::Unsupported
            | PropertyKind::ReferenceFlow
            | PropertyKind::Metadata(_)
            | PropertyKind::OutputTree(_)
            | PropertyKind::DefaultPattern(_)
            | PropertyKind::ProjectDefault(_) => None,
        }
    }

    fn is_empty(&self) -> bool {
        self.enable_default_items.is_none()
            && self.enable_default_compile_items.is_none()
            && self.default_item_excludes.is_none()
            && !self.sets_output_roots()
    }

    fn sets_output_roots(&self) -> bool {
        self.base_output_path.is_some() || self.base_intermediate_output_path.is_some()
    }

    /// What Sdk.targets does before Directory.Build.targets: an unset or
    /// empty `EnableDefault*Items` becomes `true`
    /// (Microsoft.NET.Sdk.DefaultItems.targets), and the default excludes
    /// take the build output roots then in effect, `bin` and `obj` when
    /// unset or empty (Microsoft.Common.props, Microsoft.NET.DefaultOutputPaths.targets).
    /// Returns those roots.
    fn fill_sdk_defaults(&mut self) -> (String, String) {
        for value in [
            &mut self.enable_default_items,
            &mut self.enable_default_compile_items,
        ] {
            if value.as_deref().is_none_or(str::is_empty) {
                *value = Some("true".to_owned());
            }
        }
        let root = |value: &Option<String>, default: &str| match value.as_deref() {
            None | Some("") => default.to_owned(),
            Some(value) => value.to_owned(),
        };
        (
            root(&self.base_output_path, "bin"),
            root(&self.base_intermediate_output_path, "obj"),
        )
    }
}

/// A ProjectReference element whose children are still being read. It
/// becomes an edge only if none of them is unsupported metadata.
#[derive(Debug)]
struct PendingReference {
    depth: usize,
    path: String,
    supported: bool,
}

#[derive(Debug, Clone)]
struct CompileOperation {
    kind: CompileOperationKind,
    /// A file, or for [`CompileOperationKind::IncludeTree`] a directory.
    path: String,
    /// An `Exclude` filters only this `Include` item; it is not a removal
    /// from the compilation's pre-existing SDK default items.
    exclude: Option<String>,
    /// For a tree include, directories its `Exclude` globs leave out.
    excluded_trees: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
enum CompileOperationKind {
    Include,
    /// `<dir>/**/*.cs`: every C# source below a directory.
    IncludeTree,
    /// The SDK default Compile item of the project directory.
    DefaultTree,
    Remove,
}

#[derive(Debug)]
struct ElementFrame {
    name: String,
    conditioned: bool,
    // The `Condition` texts guarding this element, outermost first, or `None`
    // when a Target, Choose, When or Otherwise guards it: those are not
    // decided by the membership property pass.
    conditions: Option<Vec<Arc<str>>>,
}

#[derive(Debug)]
struct PropertyCapture {
    depth: usize,
    conditioned: bool,
    conditions: Option<Vec<Arc<str>>>,
    kind: PropertyKind,
    text: String,
}

/// One default-item property assignment, in document order. `conditions` is
/// `None` when its guard is outside the decidable condition subset.
#[derive(Debug)]
struct DefaultAssignment {
    kind: PropertyKind,
    conditions: Option<Vec<Arc<str>>>,
    value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PropertyKind {
    Metadata(&'static str),
    DefaultItemExcludes,
    EnableDefaultItems,
    EnableDefaultCompileItems,
    BaseOutputPath,
    BaseIntermediateOutputPath,
    OutputTree(&'static str),
    DefaultPattern(&'static str),
    ProjectDefault(&'static str),
    /// A property that changes the default Compile item or which files the
    /// evaluation imports in a way this parser does not model.
    Unsupported,
    /// `DisableTransitiveProjectReferences` changes which referenced
    /// projects' references a compilation sees.
    ReferenceFlow,
}

fn parse_project(source: &str) -> ParsedProject {
    // Untrimmed: a property value is trimmed once, whole, so whitespace next
    // to a character reference inside it survives.
    let mut reader = Reader::from_str(source);
    let mut stack = Vec::<ElementFrame>::new();
    let mut has_generated_inputs = false;
    let mut operations = Vec::new();
    let mut deferred_items = Vec::new();
    let mut metadata_operations = Vec::new();
    let mut metadata_gaps = Vec::new();
    let mut metadata_imports_complete = true;
    let mut references = Vec::new();
    let mut references_complete = true;
    let mut references_mutated = false;
    let mut transitive_flow = true;
    let mut imports = Vec::new();
    let mut pending_reference = None::<PendingReference>;
    let mut sdks = Vec::<String>::new();
    let mut properties = DefaultItemProperties::default();
    let mut complete = true;
    let mut issues = Vec::new();
    let mut default_assignments = Vec::new();
    let mut package_references = Vec::new();
    let mut capture = None::<PropertyCapture>;
    let mut buffer = Vec::new();
    let mut nodes = 0usize;

    loop {
        let event = match reader.read_event_into(&mut buffer) {
            Ok(event) => event,
            Err(_) => {
                complete = false;
                issues.push(MembershipIssue {
                    region: MembershipRegion::Root,
                    evidence: "invalid XML or unsupported project shape".into(),
                });
                break;
            }
        };
        let (element, is_empty) = match event {
            Event::Start(start) => (start, false),
            Event::Empty(empty) => (empty, true),
            // Every piece of character data is held to XML 1.0 whether or not
            // a membership property captures it: a parser that certifies
            // membership must not accept a malformed configuration file.
            Event::Text(text) => {
                match text.xml10_content() {
                    Ok(text) if is_xml_text(&text) => {
                        if let Some(capture) = capture.as_mut() {
                            capture.text.push_str(&text);
                        }
                    }
                    _ => {
                        complete = false;
                        issues.push(MembershipIssue {
                            region: MembershipRegion::Root,
                            evidence: "invalid XML character data".into(),
                        });
                    }
                }
                buffer.clear();
                continue;
            }
            Event::GeneralRef(reference) => {
                // A character reference or one of XML's predefined entities;
                // a project declares no others this parser could expand.
                let expansion = xml_reference_value(&reference);
                match expansion {
                    Some(text) if is_xml_text(&text) => {
                        if let Some(capture) = capture.as_mut() {
                            capture.text.push_str(&text);
                        }
                    }
                    _ => {
                        complete = false;
                        issues.push(MembershipIssue {
                            region: MembershipRegion::Root,
                            evidence: "invalid XML character data".into(),
                        });
                    }
                }
                buffer.clear();
                continue;
            }
            Event::CData(text) => {
                match text.decode() {
                    Ok(text) if is_xml_text(&text) => {
                        if let Some(capture) = capture.as_mut() {
                            capture.text.push_str(&text);
                        }
                    }
                    _ => {
                        complete = false;
                        issues.push(MembershipIssue {
                            region: MembershipRegion::Root,
                            evidence: "invalid XML character data".into(),
                        });
                    }
                }
                buffer.clear();
                continue;
            }
            Event::Comment(_) | Event::PI(_) | Event::Decl(_) | Event::DocType(_) => {
                // Their raw bytes are a slice of the UTF-8 source.
                if !std::str::from_utf8(&buffer).is_ok_and(is_xml_text) {
                    complete = false;
                    issues.push(MembershipIssue {
                        region: MembershipRegion::Root,
                        evidence: "invalid XML or unsupported project shape".into(),
                    });
                }
                buffer.clear();
                continue;
            }
            Event::End(end) => {
                if capture
                    .as_ref()
                    .is_some_and(|capture| capture.depth == stack.len())
                {
                    let property = capture.take().expect("capture was checked");
                    if is_xml_text(&property.text) {
                        if !matches!(
                            property.kind,
                            PropertyKind::Metadata(_) | PropertyKind::ReferenceFlow
                        ) {
                            default_assignments.push(DefaultAssignment {
                                kind: property.kind,
                                conditions: property.conditions.clone(),
                                value: property.text.clone(),
                            });
                        }
                        assign_property(
                            property.kind,
                            property.conditioned,
                            &property.text,
                            &mut properties,
                            &mut transitive_flow,
                            &mut complete,
                        );
                    } else {
                        complete = false;
                        issues.push(MembershipIssue {
                            region: MembershipRegion::Root,
                            evidence: "invalid XML or unsupported project shape".into(),
                        });
                    }
                }
                if pending_reference
                    .as_ref()
                    .is_some_and(|pending| pending.depth == stack.len())
                {
                    let pending = pending_reference.take().expect("pending was checked");
                    if pending.supported {
                        references.push(pending.path);
                    }
                }
                let end_name = msbuild_name(end.name().as_ref());
                if stack
                    .pop()
                    .is_none_or(|frame| end_name.as_deref() != Some(frame.name.as_str()))
                {
                    complete = false;
                    issues.push(MembershipIssue {
                        region: MembershipRegion::Root,
                        evidence: "invalid XML or unsupported project shape".into(),
                    });
                    break;
                }
                buffer.clear();
                continue;
            }
            Event::Eof => break,
        };
        nodes = nodes.saturating_add(1);
        if nodes > MAX_XML_NODES || (!is_empty && stack.len() >= MAX_XML_DEPTH) {
            complete = false;
            issues.push(MembershipIssue {
                region: MembershipRegion::Root,
                evidence: "invalid XML or unsupported project shape".into(),
            });
            break;
        }
        let Some(name) = msbuild_name(element.name().as_ref()) else {
            complete = false;
            issues.push(MembershipIssue {
                region: MembershipRegion::Root,
                evidence: "invalid XML or unsupported project shape".into(),
            });
            break;
        };
        let Some(attributes) = element_attributes(&reader, &element) else {
            complete = false;
            issues.push(MembershipIssue {
                region: MembershipRegion::Root,
                evidence: "invalid XML or unsupported project shape".into(),
            });
            break;
        };
        if let Some(capture) = capture.as_mut() {
            // XML children in a scalar property are not a statically known value.
            capture.conditioned = true;
            capture.conditions = None;
            complete = false;
            issues.push(MembershipIssue {
                region: MembershipRegion::Root,
                evidence: "invalid XML or unsupported project shape".into(),
            });
        }
        let parent = stack.last().map(|frame| frame.name.as_str());
        let conditioned = stack.last().is_some_and(|frame| frame.conditioned)
            || is_conditioning_element(&name, &attributes);
        let mut conditions = stack
            .last()
            .map_or_else(|| Some(Vec::new()), |frame| frame.conditions.clone());
        if matches!(name.as_str(), "target" | "choose" | "when" | "otherwise") {
            conditions = None;
        }
        if let (Some(list), Some(condition)) =
            (conditions.as_mut(), attribute(&attributes, "Condition"))
        {
            list.push(Arc::from(condition));
        }
        if parent == Some("projectreference") && !is_supported_reference_metadata(&name) {
            references_complete = false;
            if let Some(pending) = pending_reference.as_mut() {
                pending.supported = false;
            }
        }
        // An element directly in a PropertyGroup is a property assignment.
        let is_property = parent == Some("propertygroup");
        let property = is_property.then(|| property_kind(&name)).flatten();
        let in_item_definitions = stack
            .iter()
            .any(|frame| frame.name == "itemdefinitiongroup");
        let mut reference = None;
        if !is_property && matches!(name.as_str(), "using" | "internalsvisibleto") {
            match metadata_operation(
                &name,
                &attributes,
                conditions.is_none() || in_item_definitions || !is_empty,
            ) {
                Some(mut operation) => {
                    operation.conditions = conditions.clone().expect("supported item conditions");
                    metadata_operations.push(operation);
                }
                None => metadata_gaps.push((
                    name.clone(),
                    format!("unsupported {name} item: {attributes:?}"),
                )),
            }
        }
        if !is_property
            && matches!(
                name.as_str(),
                "analyzer" | "additionalfiles" | "page" | "applicationdefinition"
            )
        {
            has_generated_inputs = true;
        }
        match name.as_str() {
            "project" | "sdk" => {
                let attribute_name = if name == "project" { "Sdk" } else { "Name" };
                if name == "project" && conditioned {
                    complete = false;
                    issues.push(MembershipIssue {
                        region: MembershipRegion::Root,
                        evidence: "invalid XML or unsupported project shape".into(),
                    });
                }
                let value = attribute(&attributes, attribute_name);
                if name == "sdk"
                    && (conditioned
                        || value.is_none()
                        || attributes
                            .iter()
                            .any(|(_, value)| !static_property_value(value)))
                {
                    complete = false;
                    issues.push(MembershipIssue {
                        region: MembershipRegion::Root,
                        evidence: "invalid XML or unsupported project shape".into(),
                    });
                } else if let Some(value) = value {
                    if conditioned || !static_property_value(value) {
                        complete = false;
                        issues.push(MembershipIssue {
                            region: MembershipRegion::Root,
                            evidence: "invalid XML or unsupported project shape".into(),
                        });
                    } else {
                        sdks.extend(sdk_names(value));
                    }
                }
            }
            "import" => {
                let content_seen = !operations.is_empty()
                    || !references.is_empty()
                    || references_mutated
                    || !properties.is_empty()
                    || !transitive_flow;
                let metadata_seen = !metadata_operations.is_empty()
                    || !metadata_gaps.is_empty()
                    || !properties.metadata.is_empty();
                let imports_before = imports.len();
                let mut import_complete = true;
                collect_import(
                    &attributes,
                    conditioned,
                    stack.last().is_some_and(|frame| frame.conditioned),
                    content_seen,
                    &mut imports,
                    &mut import_complete,
                );
                if !import_complete {
                    complete = false;
                    metadata_imports_complete = false;
                    issues.push(MembershipIssue {
                        region: MembershipRegion::Import(
                            attribute(&attributes, "Project").unwrap_or("").to_owned(),
                        ),
                        evidence: format!("unresolved Import: {attributes:?}"),
                    });
                }
                if metadata_seen && imports.len() != imports_before {
                    metadata_imports_complete = false;
                    metadata_gaps.push(("configuration".to_owned(),
                        "an Import follows compilation metadata whose evaluation order is unmodeled".to_owned()));
                }
            }
            "compile" if !is_property => {
                let mut item_complete = true;
                collect_compile_operation(
                    &attributes,
                    conditioned,
                    &mut operations,
                    &mut item_complete,
                );
                if !item_complete {
                    complete = false;
                    let mut item_issues = Vec::new();
                    let paths = [
                        attribute(&attributes, "Include"),
                        attribute(&attributes, "Remove"),
                    ];
                    let mut found = false;
                    for path in paths.into_iter().flatten() {
                        for pattern in path.split(';').filter(|p| !p.trim().is_empty()) {
                            found = true;
                            item_issues.push(MembershipIssue {
                                region: MembershipRegion::Pattern(pattern.to_owned()),
                                evidence: format!("open Compile item: {attributes:?}"),
                            });
                        }
                    }
                    if !found {
                        item_issues.push(MembershipIssue {
                            region: MembershipRegion::Root,
                            evidence: format!("unsupported Compile item: {attributes:?}"),
                        });
                    }
                    let mut static_complete = true;
                    collect_compile_operation(
                        &attributes,
                        false,
                        &mut Vec::new(),
                        &mut static_complete,
                    );
                    let has_property_path = attributes.iter().any(|(name, value)| {
                        matches!(name.as_str(), "Include" | "Remove" | "Exclude")
                            && value.contains("$(")
                    });
                    let eligible = (static_complete || has_property_path)
                        && !(attribute(&attributes, "Include").is_some()
                            && attribute(&attributes, "Remove").is_some())
                        && conditions.is_some()
                        && attributes.iter().all(|(name, value)| {
                            !matches!(name.as_str(), "Include" | "Remove" | "Exclude")
                                || (!value.contains("$([")
                                    && !value.contains("@(")
                                    && !value.contains("%("))
                        });
                    if eligible {
                        deferred_items.push(DeferredCompileItem {
                            position: operations.len(),
                            attributes: attributes.clone(),
                            conditions: conditions.clone().expect("checked conditions"),
                            issues: item_issues,
                        });
                    } else {
                        issues.extend(item_issues);
                    }
                }
            }
            "output"
                if attribute(&attributes, "ItemName")
                    .is_some_and(|name| name.eq_ignore_ascii_case("Compile")) =>
            {
                issues.push(MembershipIssue {
                    region: MembershipRegion::Root,
                    evidence: format!("task output can publish Compile items: {attributes:?}"),
                });
                complete = false;
            }
            "createitem" => {
                issues.push(MembershipIssue {
                    region: MembershipRegion::Root,
                    evidence: format!("CreateItem can publish Compile items: {attributes:?}"),
                });
                complete = false;
            }
            "packagereference" if !is_property => {
                if let Some(id) = attribute(&attributes, "Include") {
                    package_references.push((
                        id.to_owned(),
                        attribute(&attributes, "Version")
                            .or_else(|| attribute(&attributes, "VersionOverride"))
                            .unwrap_or("unresolved-version")
                            .to_owned(),
                    ));
                }
            }
            "projectreference" if !is_property => {
                // A definition sets defaults for every ProjectReference; a
                // Remove or Update can withdraw or change one written
                // anywhere in the chain.
                if in_item_definitions
                    || attribute(&attributes, "Remove").is_some()
                    || attribute(&attributes, "Update").is_some()
                {
                    references_mutated = true;
                } else {
                    reference = project_reference_path(&attributes, conditioned);
                    if reference.is_none() {
                        references_complete = false;
                    }
                }
            }
            _ => {}
        }
        if is_empty {
            if let Some(kind) = property {
                if !matches!(
                    kind,
                    PropertyKind::Metadata(_) | PropertyKind::ReferenceFlow
                ) {
                    default_assignments.push(DefaultAssignment {
                        kind,
                        conditions: conditions.clone(),
                        value: String::new(),
                    });
                }
                assign_property(
                    kind,
                    conditioned,
                    "",
                    &mut properties,
                    &mut transitive_flow,
                    &mut complete,
                );
            }
            if let Some(path) = reference {
                references.push(path);
            }
        } else {
            stack.push(ElementFrame {
                name,
                conditioned,
                conditions: conditions.clone(),
            });
            if let Some(path) = reference {
                // Child metadata can still disqualify the edge.
                pending_reference = Some(PendingReference {
                    depth: stack.len(),
                    path,
                    supported: true,
                });
            }
            if let Some(kind) = property {
                capture = Some(PropertyCapture {
                    depth: stack.len(),
                    conditioned,
                    conditions,
                    kind,
                    text: String::new(),
                });
            }
        }
        buffer.clear();
    }
    if nodes == 0 || !stack.is_empty() || capture.is_some() {
        complete = false;
        issues.push(MembershipIssue {
            region: MembershipRegion::Root,
            evidence: "invalid XML or unsupported project shape".into(),
        });
    }
    if pending_reference.is_some() {
        references_complete = false;
    }
    let metadata_complete = metadata_imports_complete
        && !issues.iter().any(|issue| {
            matches!(
                issue.region,
                MembershipRegion::Root | MembershipRegion::Import(_)
            )
        });
    // Razor inherits NET defaults. Web and Blazor still require their tooling
    // removals; other SDKs retain their existing membership obligations.
    let sdk_project = sdks
        .iter()
        .any(|sdk| sdk.eq_ignore_ascii_case("Microsoft.NET.Sdk") || inherited_razor_defaults(sdk));
    let is_compiles_nothing_sdk = |sdk: &String| {
        sdk.eq_ignore_ascii_case("Microsoft.Build.Traversal")
            || sdk.eq_ignore_ascii_case("Microsoft.Build.NoTargets")
    };
    let compiles_nothing = !sdks.is_empty() && sdks.iter().all(is_compiles_nothing_sdk);
    if sdks.iter().any(|sdk| {
        !sdk.eq_ignore_ascii_case("Microsoft.NET.Sdk")
            && !is_compiles_nothing_sdk(sdk)
            && sdk_path_properties(sdk).is_none()
    }) || ((sdk_project || sdks.iter().any(|sdk| sdk_path_properties(sdk).is_some()))
        && sdks.iter().any(is_compiles_nothing_sdk))
    {
        complete = false;
        issues.push(MembershipIssue {
            region: MembershipRegion::Root,
            evidence: format!("unmodeled SDK membership: {sdks:?}"),
        });
    }
    ParsedProject {
        has_generated_inputs,
        sdks,
        metadata_operations,
        metadata_complete,
        metadata_gaps,
        sdk_project,
        compiles_nothing,
        operations,
        deferred_items,
        issues,
        default_assignments,
        package_references,
        complete,
        references,
        references_complete,
        references_mutated,
        transitive_flow,
        imports,
        properties,
    }
}

/// An element's local name, lowercase: MSBuild compares item, property and
/// metadata names case-insensitively, and treating its element keywords the
/// same way only adds gaps.
fn msbuild_name(raw: &[u8]) -> Option<String> {
    local_xml_name(raw).map(|name| name.to_ascii_lowercase())
}

/// An `<Import>` this parser can follow: unconditioned, before any content
/// it would have to interleave with, naming a static path relative to the
/// importing file (optionally spelled `$(MSBuildThisFileDirectory)...`).
fn collect_import(
    attributes: &[(String, String)],
    conditioned: bool,
    parent_conditioned: bool,
    content_seen: bool,
    imports: &mut Vec<String>,
    complete: &mut bool,
) {
    const THIS_FILE_DIRECTORY: &str = "$(MSBuildThisFileDirectory)";
    let project = attribute(attributes, "Project").map(str::trim);
    let function = project.and_then(get_path_of_file_above);
    let condition = attribute(attributes, "Condition");
    let function_condition = function.is_some()
        && condition.is_none_or(|value| {
            project.is_some_and(|project| value.trim() == format!("Exists('{project}')"))
        });
    let supported_attributes = attributes.iter().all(|(name, _)| {
        matches!(name.as_str(), "Project" | "Label") || (function_condition && name == "Condition")
    });
    if function_condition && !content_seen && supported_attributes && !parent_conditioned {
        imports.push(project.unwrap().to_owned());
        return;
    }
    let path = attribute(attributes, "Project").map(|project| {
        let project = project.trim();
        match project.get(..THIS_FILE_DIRECTORY.len()) {
            Some(prefix) if prefix.eq_ignore_ascii_case(THIS_FILE_DIRECTORY) => {
                &project[THIS_FILE_DIRECTORY.len()..]
            }
            _ => project,
        }
    });
    match path {
        Some(path)
            if !conditioned && !content_seen && supported_attributes && static_item_path(path) =>
        {
            imports.push(path.to_owned());
        }
        _ => *complete = false,
    }
}

/// Read the one supported MSBuild property function without evaluating other expressions.
fn get_path_of_file_above(value: &str) -> Option<(&str, &str)> {
    let args = value
        .strip_prefix("$([MSBuild]::GetPathOfFileAbove(")?
        .strip_suffix("))")?;
    let args = args.strip_prefix('\'')?;
    let (name, rest) = args.split_once('\'')?;
    if !static_item_path(name) || name != name.trim() || name.contains(['/', '\\', ':', '\'', '%'])
    {
        return None;
    }
    let start = if rest.is_empty() {
        ""
    } else {
        let start = rest.strip_prefix(", '")?.strip_suffix('\'')?;
        start.strip_prefix("$(MSBuildThisFileDirectory)")?
    };
    if start != start.trim()
        || start.contains(['$', '\'', ',', '%'])
        || Path::new(start).is_absolute()
    {
        return None;
    }
    Some((name, start))
}

/// The SDK names an `Sdk` value lists, without versions (`Name/1.0`).
fn sdk_names(value: &str) -> impl Iterator<Item = String> + '_ {
    value
        .split(';')
        .map(|sdk| sdk.split('/').next().unwrap_or_default().trim())
        .filter(|sdk| !sdk.is_empty())
        .map(str::to_owned)
}

/// Whether `name` (with `attributes`) makes its contents depend on something
/// static evaluation does not decide: an explicit `Condition`, a
/// `Choose`/`When`/`Otherwise` branch, or a `Target` body, whose items and
/// properties apply only if and when the target executes.
fn is_conditioning_element(name: &str, attributes: &[(String, String)]) -> bool {
    matches!(name, "target" | "choose" | "when" | "otherwise")
        || attribute(attributes, "Condition").is_some()
}

/// SDK effects bounded by the declared path properties below.
// dotnet/sdk d037e5f857b3:
// src/RazorSdk/Sdk/Sdk.props:13-23 imports Microsoft.NET.Sdk.
// Web and Blazor retain their project obligations until the Web.ProjectSystem
// tooling item-set exclusions are evaluated in the ordered props phase.
fn inherited_razor_defaults(sdk: &str) -> bool {
    sdk.eq_ignore_ascii_case("Microsoft.NET.Sdk.Razor")
}

fn sdk_path_properties(sdk: &str) -> Option<(&'static [&'static str], &'static str)> {
    const WEB: &[&str] = &["AppDesignerFolder"];
    const GENERATED: &[&str] = &[
        "BaseIntermediateOutputPath",
        "Configuration",
        "TargetFramework",
        "IntermediateOutputPath",
    ];
    match sdk.to_ascii_lowercase().as_str() {
        // dotnet/sdk release/10.0.3xx and release/10.0.4xx:
        // src/WebSdk/ProjectSystem/Targets/Microsoft.NET.Sdk.Web.DefaultItems.props:19-35.
        "microsoft.net.sdk.web" => Some((WEB, "generated Razor/cshtml declarations")),
        // dotnet/sdk release/10.0.3xx and release/10.0.4xx:
        // src/WebSdk/Worker/Targets/Microsoft.NET.Sdk.Worker.props:48 imports AppDesignerFolder removals.
        "microsoft.net.sdk.worker" => Some((WEB, "unmodeled worker declaration inventory")),
        // dotnet/sdk release/10.0.3xx and release/10.0.4xx:
        // src/RazorSdk/Targets/Microsoft.NET.Sdk.Razor.GenerateAssemblyInfo.targets:25,167-168.
        "microsoft.net.sdk.razor" => Some((GENERATED, "generated Razor/cshtml declarations")),
        // dotnet/sdk release/10.0.3xx and release/10.0.4xx:
        // src/BlazorWasmSdk/Targets/Microsoft.NET.Sdk.BlazorWebAssembly.Current.props:37 imports Razor.
        "microsoft.net.sdk.blazorwebassembly" => {
            Some((GENERATED, "generated Razor component declarations"))
        }
        // dotnet/wpf release/10.0 (the desktop SDK for both SDK bands):
        // src/Microsoft.DotNet.Wpf/src/PresentationBuildTasks/Microsoft.WinFX.targets:237-244.
        "microsoft.net.sdk.windowsdesktop" => {
            Some((GENERATED, "generated XAML .g.cs declarations"))
        }
        _ => None,
    }
}

/// How assigning the property `name` (lowercase; MSBuild property names
/// compare case-insensitively) bears on Compile membership.
fn property_kind(name: &str) -> Option<PropertyKind> {
    Some(match name {
        "includeembeddedvalidationglobalusing" => {
            PropertyKind::Metadata("includeembeddedvalidationglobalusing")
        }
        "generateembeddedvalidatabletypeattribute" => {
            PropertyKind::Metadata("generateembeddedvalidatabletypeattribute")
        }
        "language" => PropertyKind::Metadata("language"),
        "implicitusings" => PropertyKind::Metadata("implicitusings"),
        "assemblyname" => PropertyKind::Metadata("assemblyname"),
        "targetframeworkidentifier" => PropertyKind::Metadata("targetframeworkidentifier"),
        "usewpf" => PropertyKind::Metadata("usewpf"),
        "usewindowsforms" => PropertyKind::Metadata("usewindowsforms"),
        "targetframework" => PropertyKind::Metadata("targetframework"),
        "targetframeworks" => PropertyKind::Metadata("targetframeworks"),
        "enabledefaultitems" => PropertyKind::EnableDefaultItems,
        "enabledefaultcompileitems" => PropertyKind::EnableDefaultCompileItems,
        "baseoutputpath" => PropertyKind::BaseOutputPath,
        "baseintermediateoutputpath" => PropertyKind::BaseIntermediateOutputPath,
        "disabletransitiveprojectreferences" => PropertyKind::ReferenceFlow,
        // The other inputs of the SDK default Compile item and its excludes
        // (Microsoft.NET.Sdk.DefaultItems.props/.targets, the output paths
        // PublishDir derives from, the artifacts layout).
        "defaultitemexcludes" => PropertyKind::DefaultItemExcludes,
        "defaultexcludesinprojectfolder" => {
            PropertyKind::DefaultPattern("DefaultExcludesInProjectFolder")
        }
        "defaultitemexcludesinprojectfolder" => {
            PropertyKind::DefaultPattern("DefaultItemExcludesInProjectFolder")
        }
        "disabledefaultitemsinprojectfolder" => {
            PropertyKind::ProjectDefault("DisableDefaultItemsInProjectFolder")
        }
        "defaultlanguagesourceextension" => {
            PropertyKind::ProjectDefault("DefaultLanguageSourceExtension")
        }
        "usingnetsdkdefaults" => PropertyKind::ProjectDefault("UsingNETSdkDefaults"),
        "useartifactsoutput" => PropertyKind::ProjectDefault("UseArtifactsOutput"),
        "outputpath" => PropertyKind::OutputTree("OutputPath"),
        "intermediateoutputpath" => PropertyKind::OutputTree("IntermediateOutputPath"),
        "publishdir" => PropertyKind::OutputTree("PublishDir"),
        "artifactspath" => PropertyKind::OutputTree("ArtifactsPath"),
        // The import hooks of Microsoft.Common.props/.targets and the SDK's
        // Sdk.props/.targets (`ImportDirectoryBuildProps`,
        // `CustomBeforeMicrosoftCommonTargets`, `DirectoryBuildPropsPath`,
        // `AlternateCommonProps`, `LanguageTargets`, `NuGetPropsFile`, ...)
        // move, add or disable imported files.
        _ if name.starts_with("import")
            || name.starts_with("custombefore")
            || name.starts_with("customafter")
            || [
                "props",
                "targets",
                "propspath",
                "targetspath",
                "propsfile",
                "targetsfile",
            ]
            .iter()
            .any(|suffix| name.ends_with(suffix)) =>
        {
            PropertyKind::Unsupported
        }
        _ => return None,
    })
}

/// Record one assignment of a property of `kind` with the value `text`.
fn assign_property(
    kind: PropertyKind,
    conditioned: bool,
    text: &str,
    properties: &mut DefaultItemProperties,
    transitive_flow: &mut bool,
    complete: &mut bool,
) {
    if let PropertyKind::Metadata(name) = kind {
        let value = text.trim();
        properties.metadata.insert(
            name.to_owned(),
            (!conditioned && static_property_value(value)).then(|| value.to_owned()),
        );
        return;
    }
    if matches!(kind, PropertyKind::ReferenceFlow) {
        // Any setting, conditioned or not, may withhold the references'
        // references from this project.
        *transitive_flow = false;
        return;
    }
    match properties.slot(kind) {
        Some(slot) if !conditioned => *slot = Some(text.trim().to_owned()),
        _ => *complete = false,
    }
}

/// Decode XML character references and the five predefined entities.
fn xml_reference_value(reference: &quick_xml::events::BytesRef<'_>) -> Option<String> {
    let value = match reference.resolve_char_ref() {
        Ok(Some(character)) => Some(character.to_string()),
        Ok(None) => reference
            .decode()
            .ok()
            .and_then(|name| quick_xml::escape::resolve_xml_entity(&name).map(str::to_owned)),
        Err(_) => None,
    }?;
    is_xml_text(&value).then_some(value)
}

fn static_property_value(value: &str) -> bool {
    !value.bytes().any(|byte| matches!(byte, b'$' | b'@' | b'%'))
}

fn collect_compile_operation(
    attributes: &[(String, String)],
    conditioned: bool,
    operations: &mut Vec<CompileOperation>,
    complete: &mut bool,
) {
    if conditioned {
        *complete = false;
        return;
    }
    let include = attribute(attributes, "Include");
    let remove = attribute(attributes, "Remove");
    let exclude = attribute(attributes, "Exclude");
    if include.is_some() && remove.is_some() {
        *complete = false;
        return;
    }
    if let Some(path) = include {
        if let Some(directory) = tree_glob(path) {
            // A tree include's Exclude may only leave out whole trees.
            let mut excluded_trees = Vec::new();
            for pattern in exclude.into_iter().flat_map(|exclude| exclude.split(';')) {
                let pattern = pattern.trim();
                if pattern.is_empty() {
                    continue;
                }
                match tree_glob(pattern) {
                    Some(excluded) => excluded_trees.push(excluded),
                    None => {
                        *complete = false;
                        return;
                    }
                }
            }
            operations.push(CompileOperation {
                kind: CompileOperationKind::IncludeTree,
                path: directory,
                exclude: None,
                excluded_trees,
            });
            return;
        }
        if !static_item_path(path) {
            *complete = false;
            return;
        }
        if exclude.is_some_and(|excluded| !static_item_path(excluded)) {
            *complete = false;
            return;
        }
        operations.push(CompileOperation {
            kind: CompileOperationKind::Include,
            path: path.to_owned(),
            exclude: exclude.map(str::to_owned),
            excluded_trees: Vec::new(),
        });
    } else if let Some(path) = remove {
        if static_item_path(path) {
            operations.push(CompileOperation {
                kind: CompileOperationKind::Remove,
                path: path.to_owned(),
                exclude: None,
                excluded_trees: Vec::new(),
            });
        } else {
            *complete = false;
        }
    }
}

/// The directory of a recursive C# glob `<dir>/**/*.cs` (`**/*.cs` for the
/// item's own directory), or `None` for any other pattern.
fn tree_glob(pattern: &str) -> Option<String> {
    let pattern = pattern.trim().replace('\\', "/");
    let directory = if pattern.eq_ignore_ascii_case("**/*.cs") {
        ""
    } else {
        let split = pattern.len().checked_sub("/**/*.cs".len())?;
        let (directory, glob) = pattern.split_at(split);
        if !glob.eq_ignore_ascii_case("/**/*.cs") {
            return None;
        }
        directory
    };
    (directory.is_empty() || static_item_path(directory)).then(|| directory.to_owned())
}

/// Item metadata that does not change whether or how a referenced project's
/// declarations reach this compilation. Anything else (`Aliases`,
/// `ReferenceOutputAssembly`, `PrivateAssets`, `SetTargetFramework`, ...) is
/// unsupported, not ignored.
fn is_supported_reference_metadata(name: &str) -> bool {
    ["Name", "Project", "Private"]
        .iter()
        .any(|supported| name.eq_ignore_ascii_case(supported))
}

/// The `Include` path of a ProjectReference whose own attributes prove a
/// plain compile reference, or `None` when it is conditioned, dynamic or
/// carries unsupported metadata.
fn project_reference_path(attributes: &[(String, String)], conditioned: bool) -> Option<String> {
    if conditioned
        || attributes.iter().any(|(name, _)| {
            !name.eq_ignore_ascii_case("Include") && !is_supported_reference_metadata(name)
        })
    {
        return None;
    }
    attribute(attributes, "Include")
        .filter(|path| static_item_path(path))
        .map(str::to_owned)
}

/// Whether `text` holds only XML 1.0 characters
/// (<https://www.w3.org/TR/REC-xml/#NT-Char>). A character reference to any
/// other is not well-formed (the Legal Character constraint), and quick-xml
/// checks only that a reference names a Unicode scalar value.
fn is_xml_text(text: &str) -> bool {
    text.chars().all(|character| {
        matches!(
            character,
            '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}'
        )
    })
}

pub(super) fn element_attributes(
    reader: &Reader<&[u8]>,
    element: &BytesStart<'_>,
) -> Option<Vec<(String, String)>> {
    element
        .attributes()
        .map(|attribute| {
            let attribute = attribute.ok()?;
            let name = local_xml_name(attribute.key.as_ref())?;
            let value = attribute
                .decoded_and_normalized_value(quick_xml::XmlVersion::Implicit1_0, reader.decoder())
                .ok()?
                .into_owned();
            is_xml_text(&value).then_some((name, value))
        })
        .collect()
}

/// The value of the attribute `name`, compared case-insensitively.
pub(super) fn attribute<'a>(attributes: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn static_item_path(path: &str) -> bool {
    let path = path.trim();
    !path.is_empty()
        && !path
            .bytes()
            .any(|byte| matches!(byte, b'*' | b'?' | b';' | b'$' | b'@' | b'%'))
}

fn resolve_item_path(project_directory: &Path, raw: &str) -> Option<PathBuf> {
    let portable = raw
        .trim()
        .chars()
        .map(|character| if character == '\\' { '/' } else { character })
        .collect::<String>();
    let item = Path::new(&portable);
    if item.is_absolute() || portable.contains(':') {
        return None;
    }
    let mut components = Vec::<OsString>::new();
    for component in project_directory.join(item).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(value) => components.push(value.to_os_string()),
            Component::ParentDir => {
                components.pop()?;
            }
            Component::Prefix(_) | Component::RootDir => return None,
        }
    }
    Some(components.into_iter().collect())
}

pub(super) fn is_csharp_project_file(path: &Path) -> bool {
    has_extension(path, "csproj")
}

fn has_extension(path: &Path, expected: &str) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case(expected))
}

#[cfg(test)]
mod tests {

    use crate::analyzer::csharp::compilation::*;

    use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput;
    use brokk_bifrost_core::analyzer::project::{
        SharedWorkspaceFileListing, TestProject, WorkspaceFileOmission, WorkspaceFileOmissionReason,
    };
    use brokk_bifrost_test_macros::hardwon;
    use std::fs;
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn fixture(files: &[(&str, &str)]) -> (tempfile::TempDir, TestProject, Vec<ProjectFile>) {
        let root = tempfile::tempdir().expect("temporary project");
        for (path, source) in files {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().expect("fixture parent")).expect("create parent");
            fs::write(path, source).expect("write fixture");
        }
        let project = TestProject::new(root.path(), Language::CSharp);
        let analyzed = project
            .analyzable_files(Language::CSharp)
            .expect("C# files")
            .into_iter()
            .collect();
        (root, project, analyzed)
    }

    fn file(project: &TestProject, path: &str) -> ProjectFile {
        project
            .file_by_rel_path(Path::new(path))
            .expect("fixture file")
    }

    /// The analyzer of `files`, whose build publishes the membership rows.
    fn analyzed(
        files: &[(&str, &str)],
    ) -> (
        tempfile::TempDir,
        Arc<TestProject>,
        Vec<ProjectFile>,
        CSharpAnalyzer,
    ) {
        let (root, project, analyzed) = fixture(files);
        let project = Arc::new(project);
        let analyzer = CSharpAnalyzer::new(Arc::clone(&project) as Arc<dyn Project>);
        ensure_test_resolution(&analyzer);
        (root, project, analyzed, analyzer)
    }

    fn ensure_test_resolution(analyzer: &CSharpAnalyzer) {
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
        let result = analyzer
            .ensure_resolution_for_tool(&cancellation, &cancellation)
            .expect("compilation fixture resolution");
        assert!(
            matches!(
                result,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{result:?}"
        );
    }

    fn global_dependencies(
        analyzer: &CSharpAnalyzer,
        files: &[ProjectFile],
        global: &ProjectFile,
    ) -> (HashMap<ProjectFile, HashSet<ProjectFile>>, bool) {
        let (dependencies, complete, _) = analyzer
            .global_using_dependencies(files, std::slice::from_ref(global))
            .expect("membership reads succeed");
        (dependencies, complete)
    }

    #[test]
    #[hardwon(
        "#8632: a parent-relative conditional Compile item opened the wrong path, leaving a false proven owner"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn parent_relative_open_membership_keeps_independent_proven_owner() {
        let case = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/golden/open-membership/parent-relative");
        let names = [
            "Feature/Feature.csproj",
            "Plain/Plain.csproj",
            "Outside/Outside.csproj",
            "Shared.cs",
            "Feature/Probe.cs",
            "obj/Feature.csproj.nuget.g.props",
        ];
        let owned = names
            .iter()
            .map(|name| (*name, fs::read_to_string(case.join(name)).unwrap()))
            .collect::<Vec<_>>();
        let files = owned
            .iter()
            .map(|(name, source)| (*name, source.as_str()))
            .collect::<Vec<_>>();
        let (_root, _project, _files, analyzer) = analyzed(&files);
        let selected = analyzer.selected_compilations().unwrap().unwrap();
        let membership = selected.compilations_of("Shared.cs").unwrap().unwrap();
        assert_eq!(membership.open.len(), 2, "{membership:?}");
        assert_eq!(
            membership.open[0].project_path.as_deref(),
            Some("Feature/Feature.csproj")
        );
        assert_eq!(membership.open[0].regions[0].rel_path, "Shared.cs");
        let restored = selected
            .compilations_of("Feature/Probe.cs")
            .unwrap()
            .unwrap();
        assert_eq!(
            restored.proven,
            [membership.open[0].compilation_id],
            "the parent-relative restore props must publish its Compile item"
        );
        assert_eq!(restored.open.len(), 1, "{restored:?}");
        assert_eq!(
            restored.open[0].project_path.as_deref(),
            Some("Outside/Outside.csproj")
        );
        assert!(
            restored.open[0]
                .regions
                .iter()
                .all(|region| region.rel_path.is_empty())
        );
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.analyzer_store().as_ref(),
        )
        .read_conn()
        .unwrap();
        let projects = membership
            .proven
            .iter()
            .map(|id| {
                conn.query_row(
                    "SELECT project_path FROM csharp_compilations WHERE compilation_id=?1",
                    [id],
                    |row| row.get::<_, String>(0),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(projects, ["Plain/Plain.csproj"]);
        let (id, inventory): (i64,bool) = conn.query_row("SELECT compilation_id,inventory_open FROM csharp_compilations WHERE project_path='Outside/Outside.csproj'", [], |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert!(inventory);
        let items: i64 = conn
            .query_row(
                "SELECT count(*) FROM csharp_compilation_items WHERE compilation_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            items, 2,
            "escaping items with remaining names must open the workspace root"
        );
        assert!(
            selected
                .inventory_gaps(id)
                .unwrap()
                .iter()
                .any(|g| g.evidence.contains("External.cs"))
        );
        let (_root, _project, _files, unknown) = analyzed(&[
            (
                "Feature/Feature.csproj",
                r#"<Project><ItemGroup><Compile Include="C:Shared.cs" /></ItemGroup></Project>"#,
            ),
            ("Shared.cs", "class Shared {}"),
        ]);
        let selected = unknown.selected_compilations().unwrap().unwrap();
        let membership = selected.compilations_of("Shared.cs").unwrap().unwrap();
        assert_eq!(
            membership.open.len(),
            1,
            "an unlocatable drive-relative item is not a proven outside item: {membership:?}"
        );
        assert_eq!(membership.open[0].regions[0].rel_path, "");
        let (root, _, _, _) = analyzed(&[]);
        let root_name = root.path().file_name().unwrap().to_str().unwrap();
        let pattern = format!("../../{root_name}/Shared.cs");
        // This path really re-enters this workspace; production must remain
        // conservative without depending on this absolute location.
        fs::create_dir(root.path().join("Feature")).unwrap();
        fs::write(root.path().join("Shared.cs"), "class Shared {}").unwrap();
        assert_eq!(
            root.path()
                .join("Feature")
                .join(&pattern)
                .canonicalize()
                .unwrap(),
            root.path().join("Shared.cs").canonicalize().unwrap()
        );
        let xml =
            format!("<Project><ItemGroup><Compile Include=\"{pattern}\" /></ItemGroup></Project>");
        let facts = facts_of(&[("Feature/Feature.csproj", &xml)]);
        assert!(!facts.membership_complete, "{facts:?}");
        assert!(
            facts.compilations[0].items.iter().any(|item| item.kind
                == CSharpCompileItemKind::OpenTree
                && item.rel_path.is_empty()),
            "{facts:?}"
        );
        assert!(matches!(
            static_membership_pattern(Path::new("Feature"), "../.."),
            MembershipPattern::OutsideWorkspace
        ));
    }

    #[test]
    fn capped_empty_global_using_inputs_remain_incomplete() {
        let paths = (0..=MAX_PROJECT_FILES)
            .map(|index| format!("P{index:04}.csproj"))
            .collect::<Vec<_>>();
        let mut inputs = paths
            .iter()
            .map(|path| {
                (
                    path.as_str(),
                    "<Project Sdk=\"Microsoft.Build.NoTargets\" />",
                )
            })
            .collect::<Vec<_>>();
        inputs.push(("Caller.cs", "class Caller {}"));
        let (_root, _project, _, analyzer) = analyzed(&inputs);
        {
            let selected = analyzer.selected_compilations().unwrap().unwrap();
            assert!(selected.membership_capped());
            assert_eq!(selected.project_count().unwrap(), 0);
        }
        let (dependencies, complete, _) = analyzer.global_using_dependencies(&[], &[]).unwrap();
        assert!(dependencies.is_empty());
        assert!(!complete);
    }

    #[test]
    #[hardwon("#8831: any Target made the property evaluator drop every property of its file")]
    #[hardwon(
        "#8845: a multi-targeting Razor project could not evaluate IntermediateOutputPath, so its row stayed Root"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn target_assignments_open_only_their_properties() {
        use std::fmt::Write;
        let (_root, _project, _files, analyzer) = analyzed(&[
            (
                "Plain/Plain.csproj",
                r#"<Project Sdk="Microsoft.NET.Sdk.Razor"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup><Target Name="Clean"><PropertyGroup><CleanGeneratedFiles>true</CleanGeneratedFiles></PropertyGroup><ItemGroup><Compile Include="Generated.cs" /></ItemGroup></Target></Project>"#,
            ),
            ("Plain/Source.cs", "class Plain {}"),
            (
                "Path/Path.csproj",
                r#"<Project Sdk="Microsoft.NET.Sdk.Razor"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup><Target Name="Build"><PropertyGroup><IntermediateOutputPath>other/</IntermediateOutputPath></PropertyGroup></Target><PropertyGroup><IntermediateOutputPath>obj/</IntermediateOutputPath></PropertyGroup></Project>"#,
            ),
            ("Path/Source.cs", "class PathSource {}"),
            (
                "Multi/Multi.csproj",
                r#"<Project Sdk="Microsoft.NET.Sdk.Razor"><PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup></Project>"#,
            ),
            ("Multi/Source.cs", "class Multi {}"),
            (
                "Unknown/Unknown.csproj",
                r#"<Project Sdk="Microsoft.NET.Sdk.Razor"><PropertyGroup><TargetFrameworks>net8.0;$(Undefined)</TargetFrameworks></PropertyGroup></Project>"#,
            ),
            ("Unknown/Source.cs", "class Unknown {}"),
            (
                "Local/Local.csproj",
                r#"<Project Sdk="Microsoft.NET.Sdk.Razor" TreatAsLocalProperty="TargetFramework"><PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup></Project>"#,
            ),
            ("Local/Source.cs", "class Local {}"),
            (
                "Dynamic/Dynamic.csproj",
                r#"<Project Sdk="Microsoft.NET.Sdk.Razor"><PropertyGroup><TargetFramework>net10.0</TargetFramework><Dest>DefineConstants</Dest></PropertyGroup><Target Name="Build"><CreateProperty Value="X"><Output TaskParameter="Value" PropertyName="$(Dest)" /></CreateProperty></Target></Project>"#,
            ),
            ("Dynamic/Source.cs", "class DynamicSource {}"),
        ]);
        let selected = analyzer.selected_compilations().unwrap().unwrap();
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.analyzer_store().as_ref(),
        )
        .read_conn()
        .unwrap();
        let mut rendered = String::new();
        for (project, source) in [
            ("Plain/Plain.csproj", "Plain/Source.cs"),
            ("Path/Path.csproj", "Path/Source.cs"),
            ("Multi/Multi.csproj", "Multi/Source.cs"),
            ("Unknown/Unknown.csproj", "Unknown/Source.cs"),
            ("Local/Local.csproj", "Local/Source.cs"),
            ("Dynamic/Dynamic.csproj", "Dynamic/Source.cs"),
        ] {
            let (id, inventory_open): (i64, bool) = conn.query_row(
                "SELECT compilation_id, inventory_open FROM csharp_compilations WHERE project_path=?1",
                [project], |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            assert!(inventory_open, "{project}");
            let membership = selected.compilations_of(source).unwrap().unwrap();
            let regions = membership
                .open
                .iter()
                .filter(|entry| entry.compilation_id == id)
                .flat_map(|entry| {
                    entry
                        .regions
                        .iter()
                        .map(|region| (region.kind.as_str(), region.rel_path.as_str()))
                })
                .collect::<Vec<_>>();
            if project == "Plain/Plain.csproj" || project == "Multi/Multi.csproj" {
                assert!(regions.is_empty(), "{project}: {membership:?}");
                assert!(membership.proven.contains(&id));
            } else {
                assert!(!regions.is_empty(), "{project}: {membership:?}");
            }
            if project == "Dynamic/Dynamic.csproj" {
                assert!(
                    regions.iter().any(|(_, path)| path.is_empty()),
                    "{project}: {regions:?}"
                );
            }
            writeln!(
                rendered,
                "{project}: inventory_open={inventory_open} regions={regions:?}"
            )
            .unwrap();
        }
        assert!(selected.gaps().unwrap().iter().any(|gap| {
            gap.path == "Local/Local.csproj" && gap.evidence.contains("treat_as_local_property")
        }));
        let project = "Append/Append.csproj";
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/golden/compilation-symbols/Append");
        let mut symbol_inputs = vec![CSharpConfigurationInput {
            rel_path: project.into(),
            source: CSharpConfigurationSource::Bytes(br#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework><DefineConstants>FOO</DefineConstants></PropertyGroup><Target><PropertyGroup><DefineConstants>BAR</DefineConstants></PropertyGroup></Target><PropertyGroup><DefineConstants>LATER</DefineConstants></PropertyGroup></Project>"#.to_vec().into_boxed_slice()),
        }];
        for directory in ["", "Append/"] {
            for name in [
                "Directory.Build.props",
                "Directory.Packages.props",
                "Directory.Build.targets",
            ] {
                symbol_inputs.push(CSharpConfigurationInput {
                    rel_path: format!("{directory}{name}"),
                    source: CSharpConfigurationSource::Absent,
                });
            }
        }
        for name in [
            "project.assets.json",
            "Append.csproj.nuget.g.props",
            "Append.csproj.nuget.g.targets",
        ] {
            symbol_inputs.push(CSharpConfigurationInput {
                rel_path: format!("Append/obj/{name}"),
                source: CSharpConfigurationSource::Bytes(
                    fs::read(fixture.join("obj").join(name))
                        .unwrap()
                        .into_boxed_slice(),
                ),
            });
        }
        let symbols = symbols::derive(&symbol_inputs, Some(project), "net10.0");
        assert!(symbols.symbols.is_empty());
        writeln!(
            rendered,
            "{project}: symbols_reason={:?}",
            symbols.open_reason
        )
        .unwrap();
        symbol_inputs[0].source = CSharpConfigurationSource::Bytes(br#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework><Dest>DefineConstants</Dest></PropertyGroup><Target Name="Build"><CreateProperty Value="X"><Output TaskParameter="Value" PropertyName="$(Dest)" /></CreateProperty></Target></Project>"#.to_vec().into_boxed_slice());
        let dynamic_symbols = symbols::derive(&symbol_inputs, Some(project), "net10.0");
        assert!(dynamic_symbols.symbols.is_empty());
        writeln!(
            rendered,
            "Append/Append.csproj dynamic Output: symbols_reason={:?}",
            dynamic_symbols.open_reason
        )
        .unwrap();
        let expected = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/golden/target-property-scope/expected.txt");
        if std::env::var_os("BIFROST_BLESS").is_some() {
            fs::write(&expected, &rendered).unwrap();
        }
        assert_eq!(rendered, fs::read_to_string(expected).unwrap());
    }

    #[test]
    #[hardwon(
        "#9973: unknown_configuration_presence violated the csharp_compilations open_reason CHECK"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn oversized_near_props_open_reason_is_persisted() {
        let oversized = format!("<Project><!--{}--></Project>", "x".repeat(2 * 1024 * 1024));
        let (_root, _project, _, analyzer) = analyzed(&[
            ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"/>"),
            ("App/Source.cs", "class Source {}"),
            ("App/Directory.Build.props", &oversized),
        ]);
        analyzer.selected_compilations().unwrap().unwrap();
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.analyzer_store().as_ref(),
        )
        .read_conn()
        .unwrap();
        let reason: String = conn
            .query_row(
                "SELECT open_reason FROM csharp_compilations WHERE project_path='App/App.csproj'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(reason, "unknown_configuration_presence");
    }

    #[test]
    #[hardwon("#9973: target_assignment violated the csharp_compilations open_reason CHECK")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn target_assignment_open_reason_is_persisted() {
        let assets = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/golden/compilation-symbols/Append/obj");
        let props = fs::read_to_string(assets.join("Append.csproj.nuget.g.props")).unwrap();
        let targets = fs::read_to_string(assets.join("Append.csproj.nuget.g.targets")).unwrap();
        let project_assets = fs::read_to_string(assets.join("project.assets.json")).unwrap();
        let (_root, _project, _, analyzer) = analyzed(&[
            (
                "Append/Append.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework><DefineConstants>FOO</DefineConstants></PropertyGroup><Target><PropertyGroup><DefineConstants>BAR</DefineConstants></PropertyGroup></Target></Project>",
            ),
            ("Append/Source.cs", "class Source {}"),
            ("Append/obj/Append.csproj.nuget.g.props", &props),
            ("Append/obj/Append.csproj.nuget.g.targets", &targets),
            ("Append/obj/project.assets.json", &project_assets),
        ]);
        analyzer.selected_compilations().unwrap().unwrap();
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.analyzer_store().as_ref(),
        )
        .read_conn()
        .unwrap();
        let reason: String = conn.query_row(
            "SELECT open_reason FROM csharp_compilations WHERE project_path='Append/Append.csproj'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(reason, "target_assignment");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn framework_instances_keep_one_selected_file_product() {
        let base =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/golden/per-framework-items");
        let names = [
            "App.csproj",
            "Caller.cs",
            "Peer.cs",
            "Removed.cs",
            "obj/project.assets.json",
            "obj/App.csproj.nuget.g.props",
            "obj/App.csproj.nuget.g.targets",
        ];
        let owned = names
            .iter()
            .map(|name| {
                (
                    format!("App/{name}"),
                    fs::read_to_string(base.join(name)).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let files = owned
            .iter()
            .map(|(path, source)| (path.as_str(), source.as_str()))
            .collect::<Vec<_>>();
        let (_root, _, _, analyzer) = analyzed(&files);
        assert!(brokk_bifrost_analysis::CodeUnitIndex::all_declarations(&analyzer).count() > 0);
        let selection = analyzer.selected_compilations().unwrap().unwrap();
        let placements = selection.compilations_of("App/Caller.cs").unwrap().unwrap();
        assert_eq!(placements.proven.len(), 2);
        for id in placements.proven {
            let metadata = selection.metadata(id).unwrap().unwrap();
            let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.inner.analyzer_store().as_ref(),
            )
            .read_conn()
            .unwrap();
            let framework: String = conn
                .query_row(
                    "SELECT target_framework FROM csharp_compilations WHERE compilation_id=?1",
                    [id],
                    |row| row.get(0),
                )
                .unwrap();
            let (namespace, friend) = match framework.as_str() {
                "net6.0" => ("Older", "OldFriend"),
                "net8.0" => ("Newer", "NewFriend"),
                _ => panic!("unexpected framework {framework}"),
            };
            assert!(metadata.global_usings_complete);
            assert!(metadata.internals_visible_to_complete);
            assert_eq!(metadata.internals_visible_to, vec![friend]);
            assert!(
                metadata
                    .global_usings
                    .iter()
                    .any(|using| using.1 == [namespace])
            );
        }
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.analyzer_store().as_ref(),
        )
        .read_conn()
        .unwrap();
        for name in ["Caller.cs", "Peer.cs", "Removed.cs"] {
            let count: i64 = conn.query_row("SELECT count(*) FROM workspace_file_versions v WHERE v.valid_until IS NULL AND v.rel_path = ?1 AND v.decision_digest IS NOT NULL", [format!("App/{name}")], |row| row.get(0)).unwrap();
            assert_eq!(count, 1, "one selected file product for {name}");
        }
    }

    #[test]
    #[hardwon(
        "#8147+#8837: ignored inputs and a nearer empty props file could close stale membership and symbols"
    )]
    #[hardwon(
        "#7314: empty or repeated frameworks and failed enumeration discarded branches or crashed publication"
    )]
    #[hardwon("#7314: symbol PropertyGroup conditions were reevaluated after sibling assignments")]
    #[hardwon("419d2f57df9a: early props saw a seeded TargetFramework in a single-target project")]
    #[hardwon("541f8d3d8b24: framework enumeration ignored assignments at import positions")]
    #[hardwon("9b78a10914df: locally treated framework globals produced closed symbol sets")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn selected_compilation_symbols_match_the_compiler_golden() {
        use std::fmt::Write;
        let fixture_root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/golden/compilation-symbols");
        let mut owned = Vec::new();
        for entry in walkdir::WalkDir::new(&fixture_root) {
            let entry = entry.unwrap();
            if entry.file_type().is_file() {
                let path = entry.path().strip_prefix(&fixture_root).unwrap();
                if path.extension().is_some_and(|extension| {
                    matches!(
                        extension.to_str(),
                        Some("csproj" | "props" | "targets" | "json" | "cs")
                    )
                }) {
                    owned.push((
                        portable_rel_path(path),
                        fs::read_to_string(entry.path()).unwrap(),
                    ));
                }
            }
        }
        let files = owned
            .iter()
            .map(|(path, source)| (path.as_str(), source.as_str()))
            .collect::<Vec<_>>();
        let (root, delegate, _) = fixture(&files);
        let project = Arc::new(FlakyListingProject {
            delegate,
            fail_listing: AtomicBool::new(false),
            omit_build_files: true,
        });
        let analyzer = CSharpAnalyzer::new(Arc::clone(&project) as Arc<dyn Project>);
        let render = |analyzer: &CSharpAnalyzer| {
            // Force publication before reading the selected rows.
            analyzer.selected_compilations().unwrap().unwrap();
            let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.inner.analyzer_store().as_ref(),
            )
            .read_conn()
            .unwrap();
            let mut statement = conn.prepare("SELECT c.compilation_id, c.project_path, c.configuration, c.target_framework, c.symbols_closed, c.open_reason, lower(hex(c.symbol_set_digest)), json(c.named_open_symbols) FROM csharp_compilations c JOIN csharp_compilation_selections s ON s.set_id = c.set_id ORDER BY c.project_path, c.target_framework").unwrap();
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, bool>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let mut output = String::new();
            for (id, path, configuration, framework, closed, reason, digest, named_open) in rows {
                let named_open: BTreeSet<String> = serde_json::from_str(&named_open).unwrap();
                writeln!(output, "named-open={named_open:?}").unwrap();
                writeln!(output, "{path:?}: configuration={configuration} framework={framework:?} closed={closed} reason={reason:?} digest={digest}").unwrap();
                let mut symbols = conn.prepare("SELECT symbol, source FROM csharp_compilation_symbols WHERE compilation_id = ?1 ORDER BY symbol").unwrap();
                let symbols = symbols
                    .query_map([id], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                for (symbol, source) in &symbols {
                    writeln!(output, "  {symbol} ({source})").unwrap();
                }
                if let Some(path) = path {
                    let directory = Path::new(&path).parent().unwrap();
                    let oracle = fixture_root.join(directory).join("compiler-symbols.txt");
                    if oracle.exists() {
                        let expected = fs::read_to_string(oracle)
                            .unwrap()
                            .lines()
                            .map(str::to_owned)
                            .collect::<BTreeSet<_>>();
                        let candidates = fs::read_to_string(fixture_root.join("candidates.txt"))
                            .unwrap()
                            .lines()
                            .map(str::to_owned)
                            .collect::<BTreeSet<_>>();
                        let actual = symbols
                            .iter()
                            .map(|(symbol, _)| symbol.clone())
                            .collect::<BTreeSet<_>>();
                        assert!(
                            actual.is_subset(&candidates),
                            "unprobed symbols: {actual:?}"
                        );
                        if closed {
                            // The compiler oracle selected Debug; configuration symbols
                            // are deliberately unknown in the analyzer environment.
                            let expected = expected
                                .difference(&named_open)
                                .cloned()
                                .collect::<BTreeSet<_>>();
                            assert_eq!(expected, actual, "{path}");
                        } else {
                            assert!(actual.is_subset(&expected), "{path}: {actual:?}");
                        }
                    }
                }
            }
            output
        };
        let mut output = render(&analyzer);
        let (_, _, _, loose) = analyzed(&[("Loose.cs", "class Loose {}")]);
        output.push_str(&render(&loose));
        // Absence is captured even when enumeration ignores obj. A later
        // restore changes the input digest without changing any project byte.
        let capture = || {
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer::workspace_configuration_inputs(project.as_ref(), analyzer.inner.adapter(), None).unwrap().inputs
        };
        let before = capture();
        assert!(before.iter().any(|input| input.relative_path()
            == "Unrestored/obj/project.assets.json"
            && input.source_bytes().is_empty()));
        let restored = root.path().join("Unrestored/obj");
        fs::create_dir_all(&restored).unwrap();
        fs::write(
            restored.join("project.assets.json"),
            r#"{"project":{"restore":{"originalTargetFrameworks":["net10.0"]}}}"#,
        )
        .unwrap();
        for suffix in ["props", "targets"] {
            fs::write(
                restored.join(format!("Unrestored.csproj.nuget.g.{suffix}")),
                "<Project/>",
            )
            .unwrap();
        }
        let after = capture();
        let digest =
            |inputs: &[brokk_bifrost_analysis::analyzer::store::WorkspaceConfigurationInput]| {
                brokk_bifrost_analysis::analyzer::store::configuration_digest(inputs.iter().map(
                    |input| {
                        (
                            input.relative_path(),
                            input.content_oid(),
                            Some(input.file_present),
                        )
                    },
                ))
            };
        assert_ne!(digest(&before), digest(&after));
        let set_digest = |analyzer: &CSharpAnalyzer| {
            analyzer.selected_compilations().unwrap().unwrap();
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer.inner.analyzer_store().as_ref()).read_conn().unwrap().query_row(
                "SELECT lower(hex(input_digest)) FROM csharp_compilation_sets ORDER BY set_id DESC LIMIT 1", [],
                |row| row.get::<_, String>(0),
            ).unwrap()
        };
        let old_digest = set_digest(&analyzer);
        let head = analyzer.update_all();
        assert_ne!(old_digest, set_digest(&head));
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            head.inner.analyzer_store().as_ref(),
        )
        .read_conn()
        .unwrap();
        let closed: bool = conn.query_row("SELECT symbols_closed FROM csharp_compilations WHERE project_path = 'Unrestored/Unrestored.csproj' ORDER BY set_id DESC LIMIT 1", [], |row| row.get(0)).unwrap();
        assert!(closed);

        writeln!(
            output,
            "restore appearance changes configuration digest: true"
        )
        .unwrap();
        drop(conn);
        assert!(
            before
                .iter()
                .any(|input| input.relative_path() == "Directory.Build.props"
                    && input.source_bytes().is_empty())
        );
        let previous = set_digest(&head);
        fs::write(root.path().join("Directory.Build.props"), "<Project><PropertyGroup><DefineConstants>ANCESTOR</DefineConstants></PropertyGroup></Project>").unwrap();
        let ancestor = head.update_all();
        assert_ne!(previous, set_digest(&ancestor));
        assert!(
            !project
                .all_files()
                .unwrap()
                .iter()
                .any(|file| file.rel_path() == Path::new("Directory.Build.props"))
        );
        writeln!(
            output,
            "ignored ancestor props appearance changes set digest: true"
        )
        .unwrap();
        let previous = set_digest(&ancestor);
        fs::write(root.path().join("Directory.Build.props"), "<Project><PropertyGroup><DefineConstants>ANCESTOR_EDIT</DefineConstants></PropertyGroup></Project>").unwrap();
        let edited = ancestor.update_all();
        assert_ne!(previous, set_digest(&edited));
        let symbols = |analyzer: &CSharpAnalyzer| {
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer.inner.analyzer_store().as_ref()).read_conn().unwrap().prepare("SELECT symbol FROM csharp_compilation_symbols s JOIN csharp_compilations c USING(compilation_id) WHERE c.project_path = 'Console/Console.csproj' AND c.set_id = (SELECT max(set_id) FROM csharp_compilation_sets) ORDER BY symbol").unwrap().query_map([], |row| row.get::<_, String>(0)).unwrap().collect::<Result<BTreeSet<_>, _>>().unwrap()
        };
        assert!(symbols(&edited).contains("ANCESTOR_EDIT"));
        // The root props file proves Console's membership before a nearer file appears.
        let console_membership = |analyzer: &CSharpAnalyzer| {
            let selected = analyzer.selected_compilations().unwrap().unwrap();
            let membership = selected
                .compilations_of("Console/Source.cs")
                .unwrap()
                .unwrap();
            let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.inner.analyzer_store().as_ref(),
            )
            .read_conn()
            .unwrap();
            let console_id: i64 = conn.query_row(
                "SELECT compilation_id FROM csharp_compilations WHERE project_path = 'Console/Console.csproj' AND set_id = (SELECT max(set_id) FROM csharp_compilation_sets)",
                [],
                |row| row.get(0),
            ).unwrap();
            (console_id, membership)
        };
        let (console_id, root_membership) = console_membership(&edited);
        assert!(root_membership.proven.contains(&console_id));
        assert!(
            !root_membership
                .open
                .iter()
                .any(|item| item.compilation_id == console_id)
        );
        writeln!(
            output,
            "ignored ancestor props edit changes set digest and defines ANCESTOR_EDIT: true"
        )
        .unwrap();
        let probe_state = |analyzer: &CSharpAnalyzer| {
            let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.inner.analyzer_store().as_ref(),
            )
            .read_conn()
            .unwrap();
            let revision: i64 = conn
                .query_row(
                    "SELECT max(revision) FROM workspace_revisions WHERE lang='csharp'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let rows = conn.prepare(
                "SELECT rel_path, blob_oid, file_present FROM workspace_file_versions WHERE lang='csharp' AND input_kind='configuration' AND valid_until IS NULL ORDER BY rel_path"
            ).unwrap().query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, Option<bool>>(2)?)))
                .unwrap().collect::<Result<Vec<_>, _>>().unwrap();
            let present = rows
                .iter()
                .find(|(path, _, _)| path == "Console/Directory.Build.props")
                .expect("retained probe")
                .2;
            let digest = brokk_bifrost_analysis::analyzer::store::configuration_digest(
                rows.iter().map(|(path, oid, present)| {
                    (path.as_str(), git2::Oid::from_str(oid).unwrap(), *present)
                }),
            );
            (present, revision, digest)
        };
        let before_probe = probe_state(&edited);
        assert_eq!(before_probe.0, Some(false));
        let previous = set_digest(&edited);
        fs::write(root.path().join("Console/Directory.Build.props"), "").unwrap();
        let empty_nearer = edited.update_all();
        assert_ne!(previous, set_digest(&empty_nearer));
        let after_probe = probe_state(&empty_nearer);
        assert_eq!(after_probe.0, Some(true));
        assert!(after_probe.1 > before_probe.1);
        assert_ne!(after_probe.2, before_probe.2);
        let (new_console_id, placement) = console_membership(&empty_nearer);
        assert!(!placement.proven.contains(&new_console_id));
        let console_open = placement
            .open
            .iter()
            .find(|item| item.compilation_id == new_console_id)
            .expect("present empty nearer props opens Console membership");
        assert!(
            console_open
                .regions
                .iter()
                .flat_map(|region| &region.gaps)
                .any(|gap| gap.path == "Console/Directory.Build.props"
                    && gap.code == "unsupported_project_items"
                    && gap.evidence == "invalid XML or unsupported project shape")
        );
        writeln!(output, "present empty nearer props opens membership: true").unwrap();
        let previous = set_digest(&empty_nearer);
        fs::write(root.path().join("Console/Directory.Build.props"), "<Project><PropertyGroup><DefineConstants>NEARER</DefineConstants></PropertyGroup></Project>").unwrap();
        let nearer = empty_nearer.update_all();
        assert_ne!(previous, set_digest(&nearer));
        assert!(symbols(&nearer).contains("NEARER"));
        assert!(!symbols(&nearer).contains("ANCESTOR_EDIT"));
        writeln!(
            output,
            "ignored nearer props appearance changes set digest and shadows ancestor: true"
        )
        .unwrap();
        let expected = fixture_root.join("expected.txt");
        if std::env::var_os("BIFROST_BLESS").is_some() {
            fs::write(&expected, &output).unwrap();
        }
        assert_eq!(fs::read_to_string(expected).unwrap(), output);
    }

    #[test]
    #[hardwon(
        "#7314: review found stale metadata after failed, restore, legacy and SDK-mutated property evaluation"
    )]
    fn compilation_metadata_round_trips_configuration_golden() {
        use std::fmt::Write;
        let fixture_root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/compilation-metadata");
        let projects = [
            "App",
            "Default",
            "Framework",
            "Mixed",
            "Web",
            "Browser",
            "MixedWeb",
            "Worker",
            "Razor",
            "Razor10",
            "Razor10Disabled",
            "Blazor",
            "Desktop",
            "Unknown",
            "Conditional",
            "Restored",
            "Legacy",
            "SdkMutable",
            "Failed",
        ];
        let mut owned = vec![
            (
                "Directory.Build.props".to_owned(),
                fs::read_to_string(fixture_root.join("Directory.Build.props")).unwrap(),
            ),
            (
                "Directory.Build.targets".to_owned(),
                fs::read_to_string(fixture_root.join("Directory.Build.targets")).unwrap(),
            ),
        ];
        for name in projects {
            let path = format!("{name}/{name}.csproj");
            owned.push((
                path.clone(),
                fs::read_to_string(fixture_root.join(path)).unwrap(),
            ));
            owned.push((format!("{name}/Source.cs"), "class Source {}".to_owned()));
            for relative in [
                format!("{name}/obj/{name}.csproj.nuget.g.targets"),
                format!("{name}/Directory.Build.props"),
            ] {
                let path = fixture_root.join(&relative);
                if path.is_file() {
                    owned.push((relative, fs::read_to_string(path).unwrap()));
                }
            }
        }
        let files = owned
            .iter()
            .map(|(path, source)| (path.as_str(), source.as_str()))
            .collect::<Vec<_>>();
        let (_root, _project, _files, analyzer) = analyzed(&files);
        let selection = analyzer
            .selected_compilations()
            .unwrap()
            .expect("published compilation set");
        let mut rendered = String::new();
        for name in projects {
            let membership = selection
                .compilations_of(&format!("{name}/Source.cs"))
                .unwrap()
                .unwrap();
            let project_path = format!("{name}/{name}.csproj");
            let compilation_id = membership
                .proven
                .first()
                .copied()
                .or_else(|| {
                    membership
                        .open
                        .iter()
                        .find(|placement| {
                            placement.project_path.as_deref() == Some(project_path.as_str())
                        })
                        .map(|placement| placement.compilation_id)
                })
                .expect("fixture project has a proven or open placement");
            let metadata = selection
                .metadata(compilation_id)
                .unwrap()
                .expect("selected compilation");
            writeln!(rendered, "{name}: assembly={:?}", metadata.assembly_name).unwrap();
            writeln!(
                rendered,
                "  usings complete={}",
                metadata.global_usings_complete
            )
            .unwrap();
            for using in metadata.global_usings {
                writeln!(
                    rendered,
                    "    {} {} alias={:?} origin={}",
                    using.0,
                    using.1.join("."),
                    using.2,
                    using.3
                )
                .unwrap();
            }
            writeln!(
                rendered,
                "  friends complete={}: {:?}",
                metadata.internals_visible_to_complete, metadata.internals_visible_to
            )
            .unwrap();
        }
        writeln!(rendered, "gaps:").unwrap();
        for gap in selection.gaps().unwrap() {
            writeln!(rendered, "  {} {} {}", gap.code, gap.path, gap.evidence).unwrap();
        }
        let expected = fixture_root.join("expected.txt");
        if std::env::var_os("BIFROST_BLESS").is_some() {
            fs::write(&expected, &rendered).unwrap();
        }
        assert_eq!(fs::read_to_string(expected).unwrap(), rendered);
    }

    #[test]
    fn borrowed_membership_answers_keep_the_request_capture_on_memo_hits() {
        use brokk_bifrost_analysis::analyzer::{
            FactSubject, LookupQuestion, ReadKey, WorkspaceFactFamily, capture_query_reads,
        };
        use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex};
        use brokk_bifrost_csharp::graph::membership_scope::MembershipScopedSource;

        let (_root, project, _files, analyzer) = analyzed(&[
            ("App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("Caller.cs", "public class Caller {}"),
            ("Declared.cs", "public class Declared {}"),
        ]);
        let reference = file(&project, "Caller.cs");
        let declaring = file(&project, "Declared.cs");
        let unit = analyzer
            .declarations(&declaring)
            .into_iter()
            .find(CodeUnit::is_class)
            .expect("declared class");

        // Graph scanners borrow the request's source and build a fresh view
        // per scan. Repeat with a warm analyzer but a new request capture.
        for _ in 0..2 {
            let (_, reads) = capture_query_reads(&analyzer, || {
                let membership = MembershipScopedSource::new(&analyzer, &reference);
                assert!(membership.admit(&unit));
                // This answer is served by the view's CaptureScopedMemo.
                assert!(membership.admit(&unit));
                assert_eq!(membership.doubt(), 0);
            });
            assert_eq!(reads.unattributed_reads(), 0);
            let keys = reads.keys();
            assert!(
                keys.iter().any(|key| matches!(
                    key,
                    ReadKey::Lookup {
                        question: LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::CSharpCompilationConfiguration,
                            language: Language::CSharp,
                            subject: FactSubject::Whole,
                        },
                        ..
                    }
                )),
                "membership must retain its selected configuration authority: {keys:?}"
            );
            assert!(
                keys.iter().any(|key| matches!(
                    key,
                    ReadKey::File { rel_path, .. } if rel_path.as_ref() == "Declared.cs"
                )),
                "membership must retain the queried source: {keys:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#8837: an absent-to-empty props transition replayed a retained proven membership answer"
    )]
    fn retained_membership_answer_opens_after_empty_nearer_props_appears() {
        use brokk_bifrost_analysis::analyzer::{
            FactSubject, LookupQuestion, ReadKey, WorkspaceFactFamily, capture_query_reads,
        };
        use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex};
        use brokk_bifrost_csharp::graph::membership_scope::MembershipScopedSource;

        let (root, project, _, analyzer) = analyzed(&[
            ("Directory.Build.props", "<Project/>"),
            ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("App/Caller.cs", "class Caller {}"),
            ("App/Declared.cs", "class Declared {}"),
        ]);
        let reference = file(&project, "App/Caller.cs");
        let declaring = file(&project, "App/Declared.cs");
        let unit = analyzer
            .declarations(&declaring)
            .into_iter()
            .find(CodeUnit::is_class)
            .expect("declared class");

        // Warm the retained membership route before the configuration changes.
        let (_, reads) = capture_query_reads(&analyzer, || {
            let membership = MembershipScopedSource::new(&analyzer, &reference);
            assert!(membership.admit(&unit));
            assert!(membership.admit(&unit));
            assert_eq!(membership.doubt(), 0);
        });
        assert!(
            reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::CSharpCompilationConfiguration,
                        language: Language::CSharp,
                        subject: FactSubject::Whole,
                    },
                    ..
                }
            )),
            "retained membership must depend on configuration: {:?}",
            reads.keys()
        );

        fs::write(root.path().join("App/Directory.Build.props"), "").unwrap();
        let updated = analyzer.update_all();
        let (_, reads) = capture_query_reads(&updated, || {
            let membership = MembershipScopedSource::new(&updated, &reference);
            assert!(membership.admit(&unit));
            assert!(membership.admit(&unit));
            assert!(
                membership.doubt() > 0,
                "empty nearer props must open the retained membership answer"
            );
        });
        assert!(
            reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::CSharpCompilationConfiguration,
                        language: Language::CSharp,
                        subject: FactSubject::Whole,
                    },
                    ..
                }
            )),
            "updated membership must retain new configuration authority: {:?}",
            reads.keys()
        );
    }

    /// Open membership: a hidden project file the listing omitted.
    fn open_membership() -> (
        tempfile::TempDir,
        Arc<RecordedOmissionProject>,
        CSharpAnalyzer,
    ) {
        analyzed_recording(
            &[
                ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
                ("App/Caller.cs", "class Caller {}"),
                ("App/Declared.cs", "class Declared { int Field; }"),
                (
                    "Hidden/Hidden.csproj",
                    "<Project Sdk=\"Microsoft.NET.Sdk\" />",
                ),
            ],
            &["Hidden/Hidden.csproj"],
            &[project_omission(
                "Hidden/Hidden.csproj",
                WorkspaceFileOmissionReason::Symlink,
            )],
        )
    }

    #[test]
    fn obligation_log_slices_replays_and_gates_one_site() {
        use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex};
        use brokk_bifrost_csharp::graph::membership_scope::{
            DoubtMemo, MembershipScopedSource, Obligation, SiteAdmission,
        };
        use brokk_bifrost_csharp::graph_support::CSharpSource as _;

        let (root, _project, analyzer) = open_membership();
        assert!(
            analyzer
                .compilation_membership_completeness()
                .cause()
                .is_some()
        );
        let reference = ProjectFile::new(root.path(), "App/Caller.cs");
        let declaring = ProjectFile::new(root.path(), "App/Declared.cs");
        let class = analyzer
            .declarations(&declaring)
            .into_iter()
            .find(CodeUnit::is_class)
            .expect("declared class");
        let field = analyzer
            .declarations(&declaring)
            .into_iter()
            .find(|unit| !unit.is_class())
            .expect("declared field");
        let candidate = Obligation::CandidateMembership {
            file: declaring.clone(),
        };

        let membership = MembershipScopedSource::with_open_cause(
            &analyzer,
            &reference,
            Some(CSharpCompilationMembershipOpenCause::ListingUnavailable),
        );
        assert!(membership.open_cause().is_some());
        let first = membership.site();
        assert_eq!(membership.admit_site(first), SiteAdmission::Proven);

        // A derivation that admits an unproven field logs one candidate
        // obligation; a memo hit replays it at a later site.
        let mut memo = DoubtMemo::<u8, usize>::default();
        let derived = *memo.get_or_derive(1, &membership, || {
            assert!(membership.admit(&field));
            1
        });
        assert_eq!(derived, 1);
        assert_eq!(membership.admit_site(first), SiteAdmission::Withdrawn);
        assert_eq!(membership.doubt(), 1);

        let second = membership.site();
        assert_eq!(membership.admit_site(second), SiteAdmission::Proven);
        assert_eq!(memo.get(&1, &membership), Some(&1));
        assert_eq!(membership.admit_site(second), SiteAdmission::Withdrawn);
        assert_eq!(membership.doubt(), 2);

        // Enumerating a type's members is logged before its candidates.
        let third = membership.site();
        membership.get_members_in_class(&class);
        assert_eq!(membership.admit_site(third), SiteAdmission::Withdrawn);
        assert_eq!(
            membership.obligations()[membership.obligations().len() - 2..],
            [
                Obligation::EnumeratedTypeMembers {
                    type_fq: class.fq_name(),
                    name: String::new(),
                },
                candidate,
            ]
        );

        // An enumeration that returns no candidate is logged, but
        // `Enumerated*` obligations do not gate.
        let fourth = membership.site();
        assert!(!membership.workspace_namespace_exists("Nowhere"));
        assert_eq!(membership.admit_site(fourth), SiteAdmission::Proven);
        assert_eq!(
            membership.obligations().last(),
            Some(&Obligation::EnumeratedNamespaceTier {
                namespace: "Nowhere".to_owned(),
                name: String::new(),
            })
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#13133: memo replays copied obligations, so nested reuse grew the request log multiplicatively"
    )]
    #[test]
    fn nested_memo_reuse_grows_the_log_by_one_entry_per_hit() {
        use brokk_bifrost_core::analyzer::CodeUnitIndex;
        use brokk_bifrost_csharp::graph::membership_scope::{DoubtMemo, MembershipScopedSource};

        let (root, _project, analyzer) = open_membership();
        let reference = ProjectFile::new(root.path(), "App/Caller.cs");
        let declaring = ProjectFile::new(root.path(), "App/Declared.cs");
        let field = analyzer
            .declarations(&declaring)
            .into_iter()
            .find(|unit| !unit.is_class())
            .expect("declared field");
        let membership = MembershipScopedSource::with_open_cause(
            &analyzer,
            &reference,
            Some(CSharpCompilationMembershipOpenCause::ListingUnavailable),
        );

        let mut a = DoubtMemo::<u8, ()>::default();
        a.get_or_derive(1, &membership, || {
            assert!(membership.admit(&field));
        });
        let derived_b = membership.doubted(|| {
            a.get(&1, &membership);
            a.get(&1, &membership);
        });
        assert_eq!(derived_b.obligations().len(), 1);

        let mut b = DoubtMemo::<u8, ()>::default();
        b.insert(1, derived_b);
        for hit in 1..=20 {
            let before = membership.log_len();
            b.get(&1, &membership);
            assert_eq!(membership.log_len(), before + 1, "hit {hit}");
        }
    }

    #[test]
    fn complete_membership_logs_no_obligation() {
        use brokk_bifrost_core::analyzer::CodeUnit;
        use brokk_bifrost_core::analyzer::CodeUnitIndex;
        use brokk_bifrost_csharp::graph::membership_scope::{
            MembershipScopedSource, SiteAdmission,
        };
        use brokk_bifrost_csharp::graph_support::CSharpSource as _;

        let (_root, project, _files, analyzer) = analyzed(&[
            ("App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("Caller.cs", "class Caller {}"),
            ("Declared.cs", "class Declared { int Field; }"),
        ]);
        let reference = file(&project, "Caller.cs");
        let declaring = file(&project, "Declared.cs");
        let class = analyzer
            .declarations(&declaring)
            .into_iter()
            .find(CodeUnit::is_class)
            .expect("declared class");
        let membership = MembershipScopedSource::new(&analyzer, &reference);
        assert_eq!(membership.open_cause(), None);
        let mark = membership.site();
        membership.get_members_in_class(&class);
        assert!(!membership.workspace_namespace_exists("Nowhere"));
        assert_eq!(membership.admit_site(mark), SiteAdmission::Proven);
        assert_eq!(membership.obligations(), Vec::new());
        assert_eq!(membership.doubt(), 0);
    }

    #[test]
    fn sibling_projects_scope_global_using_sources() {
        let (_root, project, analyzed, analyzer) = analyzed(&[
            ("A/A.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("A/GlobalUsings.cs", "global using A.Shared;"),
            ("A/App.cs", "namespace A; class App {}"),
            ("B/B.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("B/App.cs", "namespace B; class App {}"),
        ]);
        let global = file(&project, "A/GlobalUsings.cs");
        let (dependencies, complete) = global_dependencies(&analyzer, &analyzed, &global);

        // Edges stay inside the declaring project, but several projects'
        // default globs may compile sources the listing omits.
        assert!(!complete, "several projects are never a proven inventory");
        assert!(dependencies[&file(&project, "A/App.cs")].contains(&global));
        assert!(!dependencies.contains_key(&file(&project, "B/App.cs")));
    }

    #[test]
    fn explicit_linked_source_joins_the_declaring_compilation() {
        let (_root, project, analyzed, analyzer) = analyzed(&[
            (
                "A/A.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><Compile Include=\"../Shared/Linked.cs\"><Link>Linked.cs</Link></Compile></ItemGroup></Project>",
            ),
            ("A/GlobalUsings.cs", "global using A.Shared;"),
            ("Shared/Linked.cs", "namespace Shared; class Linked {}"),
        ]);
        let global = file(&project, "A/GlobalUsings.cs");
        let (dependencies, complete) = global_dependencies(&analyzer, &analyzed, &global);

        assert!(complete);
        assert!(dependencies[&file(&project, "Shared/Linked.cs")].contains(&global));
    }

    #[test]
    fn source_set_without_csproj_is_one_loose_compilation() {
        let (_root, project, analyzed, analyzer) = analyzed(&[
            ("GlobalUsings.cs", "global using Demo;"),
            ("App.cs", "namespace Demo; class App {}"),
        ]);
        let global = file(&project, "GlobalUsings.cs");
        let (dependencies, complete) = global_dependencies(&analyzer, &analyzed, &global);

        assert!(complete);
        assert!(dependencies[&file(&project, "App.cs")].contains(&global));
    }

    #[test]
    fn unresolved_msbuild_item_is_incomplete_without_workspace_fallback() {
        let (_root, project, analyzed, analyzer) = analyzed(&[
            (
                "A/A.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><Compile Include=\"$(SharedRoot)/Linked.cs\" /></ItemGroup></Project>",
            ),
            ("A/GlobalUsings.cs", "global using A.Shared;"),
            ("A/App.cs", "namespace A; class App {}"),
            ("Loose/Other.cs", "namespace Loose; class Other {}"),
        ]);
        let global = file(&project, "A/GlobalUsings.cs");
        let (dependencies, complete) = global_dependencies(&analyzer, &analyzed, &global);

        assert!(!complete);
        assert!(dependencies.is_empty(), "{dependencies:?}");
        assert_eq!(
            analyzer.compilation_visibility(
                &file(&project, "A/App.cs"),
                &file(&project, "Loose/Other.cs")
            ),
            Some(CSharpCompilationVisibility::Unresolved)
        );
    }

    #[test]
    fn one_physical_source_in_two_compilations_is_reported_ambiguous() {
        let (_root, project, analyzed, analyzer) = analyzed(&[
            ("A/A.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("A/GlobalUsings.cs", "global using A.Shared;"),
            (
                "A/Nested/Nested.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\" />",
            ),
            ("A/Nested/Shared.cs", "namespace Shared; class Value {}"),
        ]);
        let global = file(&project, "A/GlobalUsings.cs");
        let shared = file(&project, "A/Nested/Shared.cs");
        let (dependencies, complete) = global_dependencies(&analyzer, &analyzed, &global);

        assert!(!complete);
        assert!(!dependencies.contains_key(&shared));
        assert_eq!(
            analyzer.compilation_visibility(&shared, &global),
            Some(CSharpCompilationVisibility::Unresolved)
        );
    }

    #[test]
    #[hardwon(
        "#6296: a global-namespace type in an unreferenced project shadowed an imported type"
    )]
    fn project_references_decide_cross_compilation_visibility() {
        let sdk = "<Project Sdk=\"Microsoft.NET.Sdk\" />";
        let (_root, project, _analyzed, analyzer) = analyzed(&[
            (
                "App/App.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../Lib/Lib.csproj\" /></ItemGroup></Project>",
            ),
            ("App/Program.cs", "class Program {}"),
            ("App/Shadow.cs", "class Shadow {}"),
            (
                "Lib/Lib.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"..\\Core\\Core.csproj\"><Private>false</Private></ProjectReference></ItemGroup></Project>",
            ),
            ("Lib/Lib.cs", "class Lib {}"),
            ("Core/Core.csproj", sdk),
            ("Core/Core.cs", "class Core {}"),
            ("Core/bin/Generated.cs", "class Generated {}"),
            ("Tests/Tests.csproj", sdk),
            ("Tests/Fake.cs", "class Fake {}"),
            (
                "Aliased/Aliased.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../Core/Core.csproj\" Aliases=\"core\" /></ItemGroup></Project>",
            ),
            ("Aliased/Use.cs", "class Use {}"),
            (
                "Dangling/Dangling.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../Missing/Missing.csproj\" /></ItemGroup></Project>",
            ),
            ("Dangling/Use.cs", "class Use {}"),
            ("Loose.cs", "class Loose {}"),
        ]);
        let visibility = |from: &str, to: &str| {
            analyzer
                .compilation_visibility(&file(&project, from), &file(&project, to))
                .expect("membership reads succeed")
        };
        use CSharpCompilationVisibility::{NotVisible, Unresolved, Visible};

        assert_eq!(visibility("App/Program.cs", "App/Shadow.cs"), Visible);
        assert_eq!(visibility("App/Program.cs", "Lib/Lib.cs"), Visible);
        assert_eq!(
            visibility("App/Program.cs", "Core/Core.cs"),
            Visible,
            "SDK references flow transitively"
        );
        assert_eq!(visibility("Core/Core.cs", "App/Program.cs"), NotVisible);
        assert_eq!(visibility("App/Program.cs", "Tests/Fake.cs"), NotVisible);
        assert_eq!(
            visibility("App/Program.cs", "Core/bin/Generated.cs"),
            Unresolved,
            "build output is outside the default glob, so it belongs to no compilation"
        );
        assert_eq!(
            visibility("Aliased/Use.cs", "Core/Core.cs"),
            Unresolved,
            "an aliased reference does not merge into the global namespace"
        );
        assert_eq!(visibility("Aliased/Use.cs", "Tests/Fake.cs"), Unresolved);
        assert_eq!(visibility("Dangling/Use.cs", "Tests/Fake.cs"), Unresolved);
        assert_eq!(visibility("Dangling/Use.cs", "Dangling/Use.cs"), Visible);
        assert_eq!(visibility("Loose.cs", "App/Program.cs"), Unresolved);
    }

    #[test]
    #[hardwon(
        "#6296: ProjectReference metadata, Target bodies and disabled transitive flow published a visible edge"
    )]
    fn unproven_reference_shapes_never_prove_visibility() {
        let sdk = "<Project Sdk=\"Microsoft.NET.Sdk\" />";
        let app = |items: &str| format!("<Project Sdk=\"Microsoft.NET.Sdk\">{items}</Project>");
        for (project, evidence) in [
            (
                app(
                    "<ItemGroup><ProjectReference Include=\"../Lib/Lib.csproj\"><ReferenceOutputAssembly>false</ReferenceOutputAssembly></ProjectReference></ItemGroup>",
                ),
                "child ReferenceOutputAssembly",
            ),
            (
                app(
                    "<ItemGroup><ProjectReference Include=\"../Lib/Lib.csproj\"><Aliases>lib</Aliases></ProjectReference></ItemGroup>",
                ),
                "child Aliases",
            ),
            (
                app(
                    "<Target Name=\"NeverCalled\"><ItemGroup><ProjectReference Include=\"../Lib/Lib.csproj\" /></ItemGroup></Target>",
                ),
                "item inside a Target",
            ),
            (
                app(
                    "<Choose><When Condition=\"'$(X)' == 'y'\" /><Otherwise><ItemGroup><ProjectReference Include=\"../Lib/Lib.csproj\" /></ItemGroup></Otherwise></Choose>",
                ),
                "item inside an Otherwise branch",
            ),
        ] {
            let (_root, files, _analyzed, analyzer) = analyzed(&[
                ("App/App.csproj", &project),
                ("App/Program.cs", "class Program {}"),
                ("Lib/Lib.csproj", sdk),
                ("Lib/Lib.cs", "class Lib {}"),
            ]);
            assert_eq!(
                analyzer.compilation_visibility(
                    &file(&files, "App/Program.cs"),
                    &file(&files, "Lib/Lib.cs")
                ),
                Some(CSharpCompilationVisibility::Unresolved),
                "{evidence}"
            );
        }

        // Disabled transitive flow keeps direct references and unproves the
        // references' references.
        let (_root, files, _analyzed, analyzer) = analyzed(&[
            (
                "App/App.csproj",
                &app(
                    "<PropertyGroup><DisableTransitiveProjectReferences>true</DisableTransitiveProjectReferences></PropertyGroup><ItemGroup><ProjectReference Include=\"../Lib/Lib.csproj\" /></ItemGroup>",
                ),
            ),
            ("App/Program.cs", "class Program {}"),
            (
                "Lib/Lib.csproj",
                &app("<ItemGroup><ProjectReference Include=\"../Core/Core.csproj\" /></ItemGroup>"),
            ),
            ("Lib/Lib.cs", "class Lib {}"),
            ("Core/Core.csproj", sdk),
            ("Core/Core.cs", "class Core {}"),
        ]);
        let program = file(&files, "App/Program.cs");
        assert_eq!(
            analyzer.compilation_visibility(&program, &file(&files, "Lib/Lib.cs")),
            Some(CSharpCompilationVisibility::Visible)
        );
        assert_eq!(
            analyzer.compilation_visibility(&program, &file(&files, "Core/Core.cs")),
            Some(CSharpCompilationVisibility::Unresolved)
        );
    }

    #[test]
    fn compile_items_inside_a_target_leave_membership_unproven() {
        // Old producers applied the Target's include unconditionally and
        // proved the linked source a member of App.
        let (_root, files, _analyzed, analyzer) = analyzed(&[
            (
                "App/App.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><Target Name=\"NeverCalled\"><ItemGroup><Compile Include=\"../Shared/Linked.cs\" /></ItemGroup></Target></Project>",
            ),
            ("App/Program.cs", "class Program {}"),
            ("Shared/Linked.cs", "class Linked {}"),
        ]);
        assert_eq!(
            analyzer.compilation_visibility(
                &file(&files, "App/Program.cs"),
                &file(&files, "Shared/Linked.cs")
            ),
            Some(CSharpCompilationVisibility::Unresolved)
        );
    }

    #[test]
    #[hardwon("#6296: an ignored Directory.Build.props never entered the compilation inputs")]
    fn ignored_directory_build_files_are_probed_inputs() {
        let (root, files, analyzer) = analyzed_ignoring(
            &[
                (
                    "Directory.Build.props",
                    "<Project><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup></Project>",
                ),
                ("A/A.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
                ("A/App.cs", "class App {}"),
                ("A/Other.cs", "class Other {}"),
            ],
            &["Directory.Build.props"],
        );
        assert!(
            !files
                .all_files()
                .expect("listing")
                .iter()
                .any(|listed| listed.rel_path() == Path::new("Directory.Build.props")),
            "the fixture's Directory.Build.props is ignored by the listing"
        );
        let app = file(&files.delegate, "A/App.cs");
        let other = file(&files.delegate, "A/Other.cs");
        assert_eq!(
            analyzer.compilation_visibility(&app, &other),
            Some(CSharpCompilationVisibility::Unresolved)
        );

        assert!(
            analyzer
                .selected_compilations()
                .unwrap()
                .unwrap()
                .compilations_of(&rel_path_string(&app))
                .unwrap()
                .is_none(),
            "unavailable file evidence leaves membership unproven"
        );
        fs::remove_file(root.path().join("Directory.Build.props")).expect("remove props");
        assert!(
            analyzer.inner.workspace_configuration_changed(),
            "removing the ignored input changes the configuration"
        );
        let props = ProjectFile::new(root.path().to_path_buf(), "Directory.Build.props");
        let updated = analyzer.update(&BTreeSet::from([props]));
        ensure_test_resolution(&updated);
        assert_eq!(
            updated.compilation_visibility(&app, &other),
            Some(CSharpCompilationVisibility::Visible)
        );
        assert!(
            !updated
                .selected_compilations()
                .unwrap()
                .unwrap()
                .compilations_of(&rel_path_string(&app))
                .unwrap()
                .unwrap()
                .proven
                .is_empty()
        );
    }

    #[test]
    #[hardwon(
        "#6296: with no selected global using, global-using dependencies claimed completeness without the membership proof"
    )]
    fn global_dependency_completeness_needs_the_membership_proof_without_known_globals() {
        use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
        // What the file-dependency provider reports for `files` when no
        // selected source declares a global using.
        let provider_complete = |analyzer: &CSharpAnalyzer, files: &[ProjectFile]| {
            let dependencies = analyzer
                .additional_direct_file_dependencies(files, &CancellationToken::new())
                .expect("not cancelled");
            assert!(dependencies.dependencies.is_empty(), "{dependencies:?}");
            dependencies.complete
        };
        let sdk = "<Project Sdk=\"Microsoft.NET.Sdk\" />";

        let (_root, _project, analyzed_files, analyzer) =
            analyzed(&[("A/A.csproj", sdk), ("A/App.cs", "class App {}")]);
        assert!(
            provider_complete(&analyzer, &analyzed_files),
            "one project with proven membership"
        );

        let (_root, _project, analyzed_files, analyzer) = analyzed(&[
            ("A/A.csproj", sdk),
            ("A/App.cs", "class App {}"),
            ("B/B.csproj", sdk),
            ("B/Other.cs", "class Other {}"),
        ]);
        assert!(
            !provider_complete(&analyzer, &analyzed_files),
            "several projects' default globs are not a proven inventory"
        );

        // An ignored source the SDK default glob still compiles: no recorded
        // input shows it, so the selection cannot certify completeness.
        let (_root, project, analyzer) = analyzed_ignoring(
            &[
                ("A/A.csproj", sdk),
                ("A/Use.cs", "namespace A; class Use { Service service; }"),
                ("A/Types.cs", "namespace Shared; public class Service {}"),
                ("A/Generated/Globals.cs", "global using Shared;"),
                ("B/B.csproj", sdk),
                ("B/Other.cs", "class Other {}"),
            ],
            &["A/Generated/Globals.cs"],
        );
        let listed = project
            .analyzable_files(Language::CSharp)
            .expect("C# files")
            .into_iter()
            .collect::<Vec<_>>();
        assert!(
            !provider_complete(&analyzer, &listed),
            "an ignored default-glob source may hold global usings"
        );

        let (_root, project, analyzer) = analyzed_ignoring(
            &[
                (
                    "A/A.csproj",
                    "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><Compile Include=\"../Generated/Globals.cs\" /></ItemGroup></Project>",
                ),
                ("A/App.cs", "class App {}"),
                ("Generated/Globals.cs", "global using Shared;"),
            ],
            &["Generated/Globals.cs"],
        );
        let listed = project
            .analyzable_files(Language::CSharp)
            .expect("C# files")
            .into_iter()
            .collect::<Vec<_>>();
        assert!(
            !provider_complete(&analyzer, &listed),
            "an unselected included source may hold global usings"
        );

        let (_root, _project, analyzed_files, analyzer) = analyzed(&[
            (
                "Directory.Build.props",
                "<Project><Import Project=\"$(RepoRoot)eng/common.props\" /></Project>",
            ),
            ("A/A.csproj", sdk),
            ("A/App.cs", "class App {}"),
        ]);
        assert!(
            !provider_complete(&analyzer, &analyzed_files),
            "a recorded gap stays a gap"
        );

        let (root, _project, analyzed_files, analyzer) =
            analyzed(&[("A/A.csproj", sdk), ("A/App.cs", "class App {}")]);
        let csproj = root.path().join("A/A.csproj");
        std::fs::write(
            &csproj,
            "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><Compile Include=\"../Elsewhere.cs\" /></ItemGroup></Project>",
        )
        .unwrap();
        assert!(
            !provider_complete(&analyzer.update_all(), &analyzed_files),
            "rows cannot describe an edited project file"
        );
    }

    #[test]
    fn directory_build_chains_and_tree_includes_are_evaluated() {
        let sdk = "<Project Sdk=\"Microsoft.NET.Sdk\" />";
        let (_root, project, _analyzed, analyzer) = analyzed(&[
            (
                "Directory.Build.props",
                "<Project><PropertyGroup><LangVersion>13</LangVersion></PropertyGroup><ItemGroup Condition=\"'$(Configuration)' == 'Release'\"><SourceRoot Include=\"$(MSBuildThisFileDirectory)/\" /></ItemGroup></Project>",
            ),
            (
                "tests/Directory.Build.props",
                "<Project><PropertyGroup><AssemblyName>Tests</AssemblyName></PropertyGroup><Import Project=\"$(MSBuildThisFileDirectory)..\\Directory.Build.props\" /><ItemGroup><ProjectReference Include=\"../../Lib/Lib.csproj\" /></ItemGroup></Project>",
            ),
            ("Lib/Lib.csproj", sdk),
            ("Lib/Lib.cs", "class Lib {}"),
            ("Lib/obj/Generated.cs", "class Generated {}"),
            ("tests/T/T.csproj", sdk),
            ("tests/T/Test.cs", "class Test {}"),
            (
                "Strong/Strong.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><Compile Include=\"..\\Lib\\**\\*.cs\" Exclude=\"..\\Lib\\obj\\**\\*.cs\" /></ItemGroup></Project>",
            ),
            ("Strong/S.cs", "class S {}"),
        ]);
        let visibility = |from: &str, to: &str| {
            analyzer
                .compilation_visibility(&file(&project, from), &file(&project, to))
                .expect("membership reads succeed")
        };
        use CSharpCompilationVisibility::{NotVisible, Unresolved, Visible};
        assert_eq!(
            visibility("tests/T/Test.cs", "Lib/Lib.cs"),
            Visible,
            "a ProjectReference written in an imported Directory.Build.props applies to the project"
        );
        assert_eq!(
            visibility("Strong/S.cs", "Lib/Lib.cs"),
            Visible,
            "a tree include compiles the other directory's sources"
        );
        assert_eq!(
            visibility("Lib/Lib.cs", "Strong/S.cs"),
            Unresolved,
            "Lib.cs is compiled by Lib, which cannot see Strong, and by Strong, which can"
        );
        assert_eq!(visibility("Lib/Lib.cs", "tests/T/Test.cs"), NotVisible);
        assert_eq!(
            visibility("Strong/S.cs", "Lib/obj/Generated.cs"),
            Unresolved,
            "the tree's Exclude and the default glob both leave build output out"
        );
    }

    #[test]
    fn unfollowable_directory_build_inputs_leave_membership_unproven() {
        let sdk = "<Project Sdk=\"Microsoft.NET.Sdk\" />";
        for (props, evidence) in [
            (
                "<Project><Import Project=\"$(RepoRoot)eng/common.props\" /></Project>",
                "a dynamic import",
            ),
            (
                "<Project><Import Project=\"missing.props\" /></Project>",
                "an import outside the inputs",
            ),
            (
                "<Project><PropertyGroup><EnableDefaultCompileItems Condition=\"'$(X)' == 'y'\">false</EnableDefaultCompileItems></PropertyGroup></Project>",
                "a conditioned default-item property",
            ),
            (
                "<Project><PropertyGroup><ImportDirectoryBuildTargets>false</ImportDirectoryBuildTargets></PropertyGroup></Project>",
                "a moved import scope",
            ),
            (
                "<Project><ItemGroup><Compile Include=\"Gen/*.g.cs\" /></ItemGroup></Project>",
                "a non-tree glob",
            ),
        ] {
            let (_root, project, _analyzed, analyzer) = analyzed(&[
                ("Directory.Build.props", props),
                ("A/A.csproj", sdk),
                ("A/App.cs", "class App {}"),
                ("A/Other.cs", "class Other {}"),
            ]);
            assert_eq!(
                analyzer.compilation_visibility(
                    &file(&project, "A/App.cs"),
                    &file(&project, "A/Other.cs")
                ),
                Some(if evidence == "a non-tree glob" {
                    CSharpCompilationVisibility::Visible
                } else {
                    CSharpCompilationVisibility::Unresolved
                }),
                "{evidence}"
            );
        }
    }

    #[test]
    fn project_and_source_updates_republish_membership() {
        let (root, project, _analyzed, analyzer) = analyzed(&[
            ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("App/Program.cs", "class Program {}"),
            ("Lib/Lib.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("Lib/Lib.cs", "class Lib {}"),
        ]);
        let program = file(&project, "App/Program.cs");
        let lib = file(&project, "Lib/Lib.cs");
        assert_eq!(
            analyzer.compilation_visibility(&program, &lib),
            Some(CSharpCompilationVisibility::NotVisible)
        );

        fs::write(
            root.path().join("App/App.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../Lib/Lib.csproj\" /></ItemGroup></Project>",
        )
        .expect("edit project file");
        let referenced = analyzer.update(&BTreeSet::from([file(&project, "App/App.csproj")]));
        assert_eq!(
            referenced.compilation_visibility(&program, &lib),
            Some(CSharpCompilationVisibility::Visible)
        );

        fs::write(root.path().join("Lib/Added.cs"), "class Added {}").expect("add source");
        let added = file(&project, "Lib/Added.cs");
        let with_source = referenced.update(&BTreeSet::from([added.clone()]));
        assert_eq!(
            with_source.compilation_visibility(&program, &added),
            Some(CSharpCompilationVisibility::Visible),
            "a new source joins its project's default glob without new rules"
        );
        assert_eq!(
            referenced.compilation_visibility(&program, &added),
            Some(CSharpCompilationVisibility::Unresolved),
            "the earlier revision does not select the new source"
        );
    }

    #[test]
    fn configuration_edit_leaves_previous_membership_unproven() {
        let (root, project, _analyzed, analyzer) = analyzed(&[
            ("A/A.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("A/App.cs", "class App {}"),
            ("A/Other.cs", "class Other {}"),
        ]);
        let app = file(&project, "A/App.cs");
        let other = file(&project, "A/Other.cs");
        assert_eq!(
            analyzer.compilation_visibility(&app, &other),
            Some(CSharpCompilationVisibility::Visible)
        );
        let csproj = root.path().join("A/A.csproj");
        std::fs::write(
            &csproj,
            "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><Compile Remove=\"Other.cs\" /></ItemGroup></Project>",
        )
        .unwrap();
        let cloned = analyzer.update_all();
        assert_eq!(
            cloned.compilation_visibility(&app, &other),
            Some(CSharpCompilationVisibility::Unresolved)
        );
    }

    fn two_project_fixture() -> (tempfile::TempDir, Arc<TestProject>, CSharpAnalyzer) {
        let (root, project, _analyzed) = fixture(&[
            ("A/A.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("A/App.cs", "namespace A; class App {}"),
            ("B/B.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("B/App.cs", "namespace B; class App {}"),
        ]);
        let project = Arc::new(project);
        let analyzer = CSharpAnalyzer::new(Arc::clone(&project) as Arc<dyn Project>);
        ensure_test_resolution(&analyzer);
        (root, project, analyzer)
    }

    #[test]
    #[hardwon(
        "#5682: a partial C# compilation graph re-listed the workspace on every snapshot identity check"
    )]
    fn partial_compilation_graph_keeps_one_snapshot_identity_without_retaining_the_graph() {
        let (_root, project, analyzer) = two_project_fixture();
        let identity = analyzer
            .workspace_content_identities()
            .expect("known config identity");
        let listings = project.workspace_file_listing_count();

        for _ in 0..5 {
            assert_eq!(
                analyzer.workspace_content_identities().as_ref(),
                Some(&identity)
            );
        }
        assert_eq!(project.workspace_file_listing_count(), listings);
        assert!(
            analyzer
                .memo_caches
                .compilation_config_digest
                .account(|cell| usize::from(cell.is_ready()))
                == 1
        );
    }

    /// Delegates to a disk project but leaves `ignored` out of its listings,
    /// as ignore rules do; the files stay readable by path.
    struct IgnoringProject {
        delegate: TestProject,
        ignored: Vec<PathBuf>,
    }

    /// The effective rules of a test project are the delegate's rules plus the
    /// fixed paths this wrapper leaves out of every listing.
    fn fixed_exclusion_rules_digest(
        domain: &[u8],
        delegate: &TestProject,
        exclusions: &[PathBuf],
    ) -> io::Result<[u8; 32]> {
        let mut normalized = exclusions
            .iter()
            .map(|path| brokk_bifrost_core::path_utils::workspace_relative_slash_path(path))
            .collect::<Vec<_>>();
        normalized.sort();
        let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(domain);
        hash.field("delegate", &delegate.ignore_rules_digest()?);
        hash.sequence("exclusions", &normalized, |hash, path| {
            hash.value(path.as_bytes())
        });
        Ok(hash.finish())
    }

    impl Project for IgnoringProject {
        fn root(&self) -> &Path {
            self.delegate.root()
        }

        // A hand-written project names its effective ignore rules.
        fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
            fixed_exclusion_rules_digest(
                b"bifrost-csharp-ignoring-project-rules:v1",
                &self.delegate,
                &self.ignored,
            )
        }

        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.delegate.analyzer_languages()
        }

        fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
            self.all_files_with_omissions()
                .map(|listing| (**listing.files()).clone())
        }

        fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
            let listing = self.delegate.all_files_with_omissions()?;
            let mut files = (**listing.files()).clone();
            files.retain(|file| !self.ignored.iter().any(|path| file.rel_path() == path));
            // Ignore-rule exclusions are outside the listing's universe, not omissions.
            let omissions = listing
                .omissions()
                .iter()
                .filter(|omission| !self.ignored.contains(&omission.path))
                .cloned()
                .collect();
            Ok(SharedWorkspaceFileListing::from_parts(
                Arc::new(files),
                Arc::new(omissions),
                Arc::clone(listing.aliases()),
            ))
        }

        fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
            let mut files = self.delegate.analyzable_files(language)?;
            files.retain(|file| !self.ignored.iter().any(|path| file.rel_path() == path));
            Ok(files)
        }

        fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
            self.delegate.file_by_rel_path(rel_path)
        }
    }

    /// The analyzer of `files` over a project whose listings omit `ignored`.
    fn analyzed_ignoring(
        files: &[(&str, &str)],
        ignored: &[&str],
    ) -> (tempfile::TempDir, Arc<IgnoringProject>, CSharpAnalyzer) {
        let (root, delegate, _analyzed) = fixture(files);
        let project = Arc::new(IgnoringProject {
            delegate,
            ignored: ignored.iter().map(PathBuf::from).collect(),
        });
        let analyzer = CSharpAnalyzer::new(Arc::clone(&project) as Arc<dyn Project>);
        (root, project, analyzer)
    }

    /// A disk project whose listing drops `unlisted` paths and records
    /// `extra_omissions`. Dropped files stay on disk, so capture can still
    /// read a path that the listing kept.
    struct RecordedOmissionProject {
        delegate: TestProject,
        unlisted: Vec<PathBuf>,
        extra_omissions: Vec<WorkspaceFileOmission>,
    }

    impl Project for RecordedOmissionProject {
        fn root(&self) -> &Path {
            self.delegate.root()
        }

        // A hand-written project names its effective ignore rules.
        fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
            fixed_exclusion_rules_digest(
                b"bifrost-csharp-recorded-omission-project-rules:v1",
                &self.delegate,
                &self.unlisted,
            )
        }

        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.delegate.analyzer_languages()
        }

        fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
            self.all_files_with_omissions()
                .map(|listing| (**listing.files()).clone())
        }

        fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
            let listing = self.delegate.all_files_with_omissions()?;
            let mut files = (**listing.files()).clone();
            files.retain(|file| !self.unlisted.iter().any(|path| file.rel_path() == path));
            let mut omissions = (**listing.omissions()).clone();
            omissions.extend(self.extra_omissions.iter().cloned());
            Ok(SharedWorkspaceFileListing::from_parts(
                Arc::new(files),
                Arc::new(omissions),
                Arc::clone(listing.aliases()),
            ))
        }

        fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
            let mut files = self.delegate.analyzable_files(language)?;
            files.retain(|file| !self.unlisted.iter().any(|path| file.rel_path() == path));
            Ok(files)
        }

        fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
            self.delegate.file_by_rel_path(rel_path)
        }
    }

    fn analyzed_recording(
        files: &[(&str, &str)],
        unlisted: &[&str],
        extra_omissions: &[WorkspaceFileOmission],
    ) -> (
        tempfile::TempDir,
        Arc<RecordedOmissionProject>,
        CSharpAnalyzer,
    ) {
        let (root, delegate, _analyzed) = fixture(files);
        let project = Arc::new(RecordedOmissionProject {
            delegate,
            unlisted: unlisted.iter().map(PathBuf::from).collect(),
            extra_omissions: extra_omissions.to_vec(),
        });
        let analyzer = CSharpAnalyzer::new(Arc::clone(&project) as Arc<dyn Project>);
        (root, project, analyzer)
    }

    fn project_omission(path: &str, reason: WorkspaceFileOmissionReason) -> WorkspaceFileOmission {
        WorkspaceFileOmission {
            directory_entries: None,
            link_target: None,
            path: PathBuf::from(path),
            reason,
            bounded: None,
        }
    }

    fn present_csproj(path: &str) -> WorkspaceConfigurationInput {
        WorkspaceConfigurationInput::new(
            path.to_owned(),
            br#"<Project Sdk="Microsoft.NET.Sdk" />"#.to_vec().into_boxed_slice(),
        )
    }

    #[test]
    #[hardwon("#12546: a listed csproj with an omission was reported missing")]
    fn listed_csproj_with_an_omission_is_present() {
        let (_root, _project, analyzer) = analyzed_recording(
            &[
                ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
                ("App/App.cs", "class App {}"),
            ],
            &[],
            &[project_omission(
                "App/App.csproj",
                WorkspaceFileOmissionReason::Symlink,
            )],
        );
        assert_eq!(
            analyzer.compilation_membership_completeness(),
            CSharpCompilationMembershipCompleteness::Complete,
            "a listed project file that capture read is present"
        );

        let captured = [present_csproj("App/App.csproj")];
        let non_utf8 = [project_omission(
            "App/App.csproj",
            WorkspaceFileOmissionReason::NonUtf8Name,
        )];
        assert_eq!(
            super::compilation_membership_completeness(&non_utf8, &captured),
            CSharpCompilationMembershipCompleteness::Complete,
            "presence is the captured read, not the omission reason"
        );

        // The capture key and the omission path meet as lossy slash forms.
        // A raw Path compare would miss a name that is not UTF-8.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mut bytes = b"App/".to_vec();
            bytes.push(0xFF);
            bytes.extend_from_slice(b".csproj");
            let path = PathBuf::from(std::ffi::OsString::from_vec(bytes));
            assert!(
                super::is_csharp_project_file(&path),
                "extension csproj stays a project file when the name is not UTF-8"
            );
            let shown = brokk_bifrost_core::path_utils::workspace_relative_slash_path(&path);
            let omission = WorkspaceFileOmission {
                directory_entries: None,
                link_target: None,
                path,
                reason: WorkspaceFileOmissionReason::NonUtf8Name,
                bounded: None,
            };
            assert_eq!(
                super::compilation_membership_completeness(
                    std::slice::from_ref(&omission),
                    &[WorkspaceConfigurationInput::new(
                        shown,
                        br#"<Project Sdk="Microsoft.NET.Sdk" />"#.to_vec().into_boxed_slice(),
                    )]
                ),
                CSharpCompilationMembershipCompleteness::Complete
            );
            assert_eq!(
                super::compilation_membership_completeness(std::slice::from_ref(&omission), &[]),
                CSharpCompilationMembershipCompleteness::Open(
                    CSharpCompilationMembershipOpenCause::ProjectFileUnknown(
                        WorkspaceFileOmissionReason::NonUtf8Name
                    )
                )
            );
        }
    }

    #[test]
    fn omitted_csproj_is_unknown_with_its_cause() {
        let (_root, project, analyzer) = analyzed_recording(
            &[
                ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
                ("App/App.cs", "class App {}"),
                (
                    "Hidden/Hidden.csproj",
                    "<Project Sdk=\"Microsoft.NET.Sdk\" />",
                ),
                ("Hidden/Hidden.cs", "class Hidden {}"),
            ],
            &["Hidden/Hidden.csproj"],
            &[project_omission(
                "Hidden/Hidden.csproj",
                WorkspaceFileOmissionReason::Symlink,
            )],
        );
        assert_eq!(
            analyzer.compilation_membership_completeness(),
            CSharpCompilationMembershipCompleteness::Open(
                CSharpCompilationMembershipOpenCause::ProjectFileUnknown(
                    WorkspaceFileOmissionReason::Symlink
                )
            ),
            "an unread omitted project file is unknown, not missing"
        );
        let caller = project
            .file_by_rel_path(Path::new("App/App.cs"))
            .expect("caller");
        let reasons = analyzer
            .compilation_inventory_obligations(&caller)
            .expect("obligations");
        let membership = reasons
            .iter()
            .find(|reason| reason.starts_with("C# compilation membership is open:"))
            .expect("membership obligation");
        assert_eq!(
            membership,
            "C# compilation membership is open: ProjectFileUnknown(Symlink). Run without --sources, or open a session over the full workspace, to get an answer."
        );
        assert!(
            !membership.contains("missing") && !membership.contains("ProjectFileOmitted"),
            "{membership}"
        );

        let captured = [present_csproj("App/App.csproj")];
        for reason in [
            WorkspaceFileOmissionReason::Symlink,
            WorkspaceFileOmissionReason::NonUtf8Name,
            WorkspaceFileOmissionReason::NotSupplied,
        ] {
            let omissions = [project_omission("Hidden/Hidden.csproj", reason)];
            assert_eq!(
                super::compilation_membership_completeness(&omissions, &captured),
                CSharpCompilationMembershipCompleteness::Open(
                    CSharpCompilationMembershipOpenCause::ProjectFileUnknown(reason)
                ),
                "{reason:?}"
            );
        }
        let absent = [WorkspaceConfigurationInput::absent(
            "Hidden/Hidden.csproj".to_owned(),
        )];
        let unread = [project_omission(
            "Hidden/Hidden.csproj",
            WorkspaceFileOmissionReason::Symlink,
        )];
        assert_eq!(
            super::compilation_membership_completeness(&unread, &absent),
            CSharpCompilationMembershipCompleteness::Open(
                CSharpCompilationMembershipOpenCause::ProjectFileUnknown(
                    WorkspaceFileOmissionReason::Symlink
                )
            ),
            "file_present false is not a read"
        );
        let non_regular = [project_omission(
            "Hidden/Hidden.csproj",
            WorkspaceFileOmissionReason::NonRegular,
        )];
        assert_eq!(
            super::compilation_membership_completeness(&non_regular, &[]),
            CSharpCompilationMembershipCompleteness::Complete,
            "a non-regular entry stays outside the analyzer universe"
        );
        let directory_wins = [
            project_omission("Other", WorkspaceFileOmissionReason::SymlinkToDirectory),
            project_omission("Hidden/Hidden.csproj", WorkspaceFileOmissionReason::Symlink),
        ];
        assert_eq!(
            super::compilation_membership_completeness(&directory_wins, &captured),
            CSharpCompilationMembershipCompleteness::Open(
                CSharpCompilationMembershipOpenCause::DirectoryOmitted
            )
        );
        let several = [
            project_omission("Z/Z.csproj", WorkspaceFileOmissionReason::Symlink),
            project_omission("A/A.csproj", WorkspaceFileOmissionReason::NotSupplied),
        ];
        assert_eq!(
            super::compilation_membership_completeness(&several, &[]),
            CSharpCompilationMembershipCompleteness::Open(
                CSharpCompilationMembershipOpenCause::ProjectFileUnknown(
                    WorkspaceFileOmissionReason::NotSupplied
                )
            ),
            "several unknown project files keep the minimum reason, then path"
        );
    }

    #[test]
    #[hardwon("#17352: an unentered non-UTF-8 directory left C# membership complete")]
    fn non_utf8_directory_opens_membership() {
        let captured = [present_csproj("App/App.csproj")];
        let directory = [project_omission(
            "pkg",
            WorkspaceFileOmissionReason::NonUtf8Directory,
        )];
        assert_eq!(
            super::compilation_membership_completeness(&directory, &captured),
            CSharpCompilationMembershipCompleteness::Open(
                CSharpCompilationMembershipOpenCause::DirectoryOmitted,
            )
        );
    }

    #[test]
    fn a_recorded_selection_opens_membership_like_an_unknown_listing() {
        // A partial selection (`--sources`) records one root omission. C#
        // membership must stay open under it exactly as under `Unknown`, with
        // its own digest label, and whether or not the csproj was captured.
        let captured = [present_csproj("App/App.csproj")];
        for captured in [&captured[..], &[][..]] {
            let unknown = [project_omission("", WorkspaceFileOmissionReason::Unknown)];
            let not_selected = [project_omission(
                "",
                WorkspaceFileOmissionReason::NotSelected,
            )];
            let expected = CSharpCompilationMembershipCompleteness::Open(
                CSharpCompilationMembershipOpenCause::DirectoryOmitted,
            );
            assert_eq!(
                super::compilation_membership_completeness(&unknown, captured),
                expected
            );
            assert_eq!(
                super::compilation_membership_completeness(&not_selected, captured),
                expected,
                "NotSelected must not read as Complete"
            );
        }
        assert_eq!(
            omission_reason_label(WorkspaceFileOmissionReason::NotSelected),
            "not_selected"
        );
        assert_ne!(
            omission_reason_label(WorkspaceFileOmissionReason::NotSelected),
            omission_reason_label(WorkspaceFileOmissionReason::Unknown)
        );
        // An unselected csproj under a selection is not a directory omission
        // by name; the root row keeps membership open on its own.
        let (_root, _project, analyzer) = analyzed_recording(
            &[
                ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
                ("App/App.cs", "class App {}"),
                ("Other/Other.cs", "class Other {}"),
            ],
            &["App/App.csproj", "Other/Other.cs"],
            &[project_omission(
                "",
                WorkspaceFileOmissionReason::NotSelected,
            )],
        );
        assert_eq!(
            analyzer.compilation_membership_completeness(),
            CSharpCompilationMembershipCompleteness::Open(
                CSharpCompilationMembershipOpenCause::DirectoryOmitted
            )
        );
    }

    /// Delegates to a disk project, but its listing fails while `fail_listing`
    /// is set: the transient failure of a workspace walk.
    struct FlakyListingProject {
        delegate: TestProject,
        fail_listing: AtomicBool,
        omit_build_files: bool,
    }

    impl Project for FlakyListingProject {
        fn project_read_slot(
            &self,
        ) -> Option<&brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot> {
            self.delegate.project_read_slot()
        }
        fn install_read_recorder(
            &self,
            capability: brokk_bifrost_core::analyzer::project_reads::ReadCapability,
        ) -> bool {
            self.delegate.install_read_recorder(capability)
        }
        fn invalidate_cached_file_listing(&self) {
            self.delegate.invalidate_cached_file_listing();
        }
        fn file_listing_stamp(
            &self,
        ) -> Option<Vec<brokk_bifrost_core::analyzer::project::ProjectViewStamp>> {
            self.delegate.file_listing_stamp()
        }
        fn root(&self) -> &Path {
            self.delegate.root()
        }

        // A hand-written project names its effective ignore rules.
        fn ignore_rules_digest(&self) -> io::Result<[u8; 32]> {
            let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                b"bifrost-csharp-flaky-listing-project-rules:v1",
            );
            hash.field("delegate", &self.delegate.ignore_rules_digest()?);
            hash.field("omit_build_files", &[u8::from(self.omit_build_files)]);
            Ok(hash.finish())
        }

        fn analyzer_languages(&self) -> BTreeSet<Language> {
            self.delegate.analyzer_languages()
        }

        fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
            self.all_files_with_omissions()
                .map(|listing| (**listing.files()).clone())
        }

        fn all_files_with_omissions(&self) -> io::Result<SharedWorkspaceFileListing> {
            if self.fail_listing.load(Ordering::SeqCst) {
                return Err(io::Error::other("listing interrupted"));
            }
            self.delegate.all_files_with_omissions().map(|listing| {
                let files = listing
                    .files()
                    .iter()
                    .filter(|file| {
                        !self.omit_build_files
                            || !file
                                .rel_path()
                                .file_name()
                                .and_then(|name| name.to_str())
                                .is_some_and(|name| {
                                    matches!(
                                        name,
                                        "Directory.Build.props"
                                            | "Directory.Build.targets"
                                            | "Directory.Packages.props"
                                    )
                                })
                    })
                    .cloned()
                    .collect();
                SharedWorkspaceFileListing::from_parts(
                    Arc::new(files),
                    Arc::clone(listing.omissions()),
                    Arc::clone(listing.aliases()),
                )
            })
        }

        fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
            self.delegate.analyzable_files(language)
        }

        fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
            self.delegate.file_by_rel_path(rel_path)
        }

        fn workspace_file_listing_count(&self) -> usize {
            self.delegate.workspace_file_listing_count()
        }
    }

    #[test]
    #[hardwon(
        "#5682: an unknown C# config identity must not be memoized for the rest of its generation"
    )]
    fn unknown_config_identity_is_retried_in_the_same_generation() {
        let (root, delegate, _analyzed) = fixture(&[
            ("A/A.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("A/App.cs", "namespace A; class App {}"),
            ("B/B.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("B/App.cs", "namespace B; class App {}"),
        ]);
        let project = Arc::new(FlakyListingProject {
            delegate,
            fail_listing: AtomicBool::new(false),
            omit_build_files: false,
        });
        let analyzer = CSharpAnalyzer::new(Arc::clone(&project) as Arc<dyn Project>);

        project.fail_listing.store(true, Ordering::SeqCst);
        assert_eq!(analyzer.workspace_content_identities(), None);
        project.fail_listing.store(false, Ordering::SeqCst);

        let csproj = root.path().join("B/B.csproj");
        let original = fs::read_to_string(&csproj).expect("read project file");
        let oversized = format!(
            "<Project Sdk=\"Microsoft.NET.Sdk\"><!--{}--></Project>",
            " ".repeat(MAX_PROJECT_BYTES)
        );
        fs::write(&csproj, oversized).expect("write oversized project file");
        assert_eq!(analyzer.workspace_content_identities(), None);

        fs::write(&csproj, original).expect("restore project file");
        let identity = analyzer
            .workspace_content_identities()
            .expect("recovered config identity");
        assert_eq!(
            analyzer.workspace_content_identities().as_ref(),
            Some(&identity)
        );
    }

    /// The digest is a function of the listing's contents, not of where the
    /// listing came from: a request cell that another consumer filled first
    /// gives the bytes a fresh walk gives, without walking again (#13799).
    #[test]
    fn config_digest_is_identical_from_the_request_cell_and_from_a_fresh_walk() {
        let (_root, project, _analyzer) = two_project_fixture();
        let fresh = read_config_digest(project.as_ref(), None).expect("fresh digest");

        let cell = brokk_bifrost_analysis::analyzer::WorkspaceFileListingCell::default();
        cell.listing(project.as_ref())
            .expect("another consumer walks first");
        let walks = project.workspace_file_listing_count();
        let shared =
            read_config_digest(project.as_ref(), Some(&cell)).expect("digest from the cell");

        assert_eq!(
            (shared.0, shared.1, shared.2, shared.3),
            (fresh.0, fresh.1, fresh.2, fresh.3)
        );
        assert_eq!(shared.4, fresh.4);
        assert_eq!(
            project.workspace_file_listing_count(),
            walks,
            "the digest must reuse the cell's listing"
        );
    }

    /// A failed walk is not a listing: the cell stores nothing for it, so the
    /// next ask in the same request walks again (the #5682 retry contract at
    /// the cell), and a listing that succeeded is then reused.
    #[test]
    fn failed_listing_is_not_stored_in_the_request_cell() {
        let (_root, delegate, _analyzed) = fixture(&[
            ("A/A.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("A/App.cs", "namespace A; class App {}"),
        ]);
        let project = FlakyListingProject {
            delegate,
            fail_listing: AtomicBool::new(true),
            omit_build_files: false,
        };
        let cell = brokk_bifrost_analysis::analyzer::WorkspaceFileListingCell::default();
        let baseline = project.workspace_file_listing_count();

        assert!(cell.listing(&project).is_err());
        project.fail_listing.store(false, Ordering::SeqCst);
        cell.listing(&project).expect("the next ask walks again");
        let walks = project.workspace_file_listing_count();
        assert_eq!(
            walks,
            baseline + 1,
            "the next ask must walk, not serve the failure"
        );
        cell.listing(&project).expect("the success is reused");
        assert_eq!(project.workspace_file_listing_count(), walks);
    }

    /// The cell keys a listing by the project view that produced it. Another
    /// view of the same root can list different files, so it walks its own
    /// listing rather than reusing the first view's.
    #[test]
    fn request_cell_listings_are_keyed_by_project_view() {
        let files = [
            ("A/A.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("A/Directory.Build.props", "<Project />"),
            ("A/App.cs", "namespace A; class App {}"),
        ];
        let (_root, delegate, _analyzed) = fixture(&files);
        let (all, hiding) = (
            FlakyListingProject {
                delegate: TestProject::new(delegate.root(), Language::CSharp),
                fail_listing: AtomicBool::new(false),
                omit_build_files: false,
            },
            FlakyListingProject {
                delegate,
                fail_listing: AtomicBool::new(false),
                omit_build_files: true,
            },
        );
        let cell = brokk_bifrost_analysis::analyzer::WorkspaceFileListingCell::default();
        let (all_baseline, hiding_baseline) = (
            all.workspace_file_listing_count(),
            hiding.workspace_file_listing_count(),
        );

        let all_listing = cell.listing(&all).expect("first view lists");
        let hiding_listing = cell.listing(&hiding).expect("second view lists");
        assert_ne!(
            all_listing.files(),
            hiding_listing.files(),
            "a view that hides files must not be served another view's listing"
        );
        assert_eq!(all.workspace_file_listing_count(), all_baseline + 1);
        assert_eq!(hiding.workspace_file_listing_count(), hiding_baseline + 1);
        assert_eq!(
            cell.listing(&all).expect("reuse").files(),
            all_listing.files()
        );
        assert_eq!(
            cell.listing(&hiding).expect("reuse").files(),
            hiding_listing.files()
        );
        assert_eq!(all.workspace_file_listing_count(), all_baseline + 1);
        assert_eq!(hiding.workspace_file_listing_count(), hiding_baseline + 1);
    }

    #[test]
    fn config_and_source_edits_rotate_the_snapshot_identity_on_update() {
        let (root, project, analyzer) = two_project_fixture();
        let initial = analyzer
            .workspace_content_identities()
            .expect("initial identity");

        fs::write(
            root.path().join("A/A.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><Nullable>enable</Nullable></PropertyGroup></Project>",
        )
        .expect("edit project file");
        // A generation answers from the inputs it was built from.
        assert_eq!(
            analyzer.workspace_content_identities().as_ref(),
            Some(&initial)
        );
        let config_updated = analyzer.update(&BTreeSet::from([file(&project, "A/A.csproj")]));
        let after_config = config_updated
            .workspace_content_identities()
            .expect("updated config identity");
        assert_ne!(after_config, initial);

        fs::write(
            root.path().join("B/App.cs"),
            "namespace B; class App { void Run() {} }",
        )
        .expect("edit source file");
        let source_updated = config_updated.update(&BTreeSet::from([file(&project, "B/App.cs")]));
        let after_source = source_updated
            .workspace_content_identities()
            .expect("updated source identity");
        assert_ne!(after_source, after_config);
        assert_eq!(
            config_updated.compilation_config_digest(),
            source_updated.compilation_config_digest()
        );
    }

    #[test]
    fn selected_compilation_input_identity_matches_capture_after_absent_probe_appears() {
        let (root, project, _, analyzer) = analyzed(&[
            (
                "Directory.Build.props",
                "<Project><PropertyGroup><DefineConstants>ROOT</DefineConstants></PropertyGroup></Project>",
            ),
            ("App/Directory.Build.props", ""),
            ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"/>"),
            ("App/Program.cs", "class Program {}"),
        ]);
        let inputs = brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer::workspace_configuration_inputs(
            project.as_ref(), analyzer.inner.adapter(), None,
        ).unwrap().inputs;
        assert!(inputs.iter().any(
            |input| input.relative_path() == "App/Directory.Build.targets" && !input.file_present
        ));
        let selected = |analyzer: &CSharpAnalyzer| {
            let identity = analyzer
                .compilation_input_digest()
                .expect("complete configuration");
            let selection = analyzer
                .selected_compilations()
                .expect("store read")
                .expect("selected set");
            assert_eq!(identity.as_bytes(), &selection.input_digest());
            identity
        };
        let before = selected(&analyzer);
        fs::write(root.path().join("App/Directory.Build.targets"), "").unwrap();
        let updated = analyzer.update_all();
        let after = selected(&updated);
        assert_ne!(before, after);
    }

    #[test]
    fn disabled_default_items_do_not_claim_directory_sources() {
        let (_root, project, analyzed, analyzer) = analyzed(&[
            (
                "A/A.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><EnableDefaultItems>false</EnableDefaultItems></PropertyGroup><ItemGroup><Compile Include=\"GlobalUsings.cs\" /></ItemGroup></Project>",
            ),
            ("A/GlobalUsings.cs", "global using A.Shared;"),
            ("A/Unlisted.cs", "namespace A; class Unlisted {}"),
        ]);
        let global = file(&project, "A/GlobalUsings.cs");
        let unlisted = file(&project, "A/Unlisted.cs");
        let (dependencies, complete) = global_dependencies(&analyzer, &analyzed, &global);

        assert!(!complete, "an uncompiled source has no proven compilation");
        assert!(!dependencies.contains_key(&unlisted));
        assert_eq!(
            analyzer.compilation_visibility(&global, &unlisted),
            Some(CSharpCompilationVisibility::Unresolved)
        );
    }

    #[test]
    fn static_default_tree_excludes_keep_membership_complete() {
        let (_root, project, analyzed, analyzer) = analyzed(&[
            (
                "A/A.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><DefaultItemExcludes>Generated/**/*.cs</DefaultItemExcludes></PropertyGroup></Project>",
            ),
            ("A/GlobalUsings.cs", "global using A.Shared;"),
            ("A/App.cs", "namespace A; class App {}"),
        ]);
        let global = file(&project, "A/GlobalUsings.cs");
        let (dependencies, complete) = global_dependencies(&analyzer, &analyzed, &global);

        assert!(complete);
        assert_eq!(
            dependencies[&file(&project, "A/App.cs")],
            [global].into_iter().collect()
        );
    }

    #[test]
    fn literal_exclude_filters_only_its_include_item() {
        let (_root, project, analyzed, analyzer) = analyzed(&[
            (
                "A/A.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup><Compile Include=\"GlobalUsings.cs\" /><Compile Include=\"App.cs\" Exclude=\"GlobalUsings.cs\" /></ItemGroup></Project>",
            ),
            ("A/GlobalUsings.cs", "global using A.Shared;"),
            ("A/App.cs", "namespace A; class App {}"),
        ]);
        let global = file(&project, "A/GlobalUsings.cs");
        let (dependencies, complete) = global_dependencies(&analyzer, &analyzed, &global);

        assert!(complete);
        assert!(dependencies[&file(&project, "A/App.cs")].contains(&global));
    }

    #[test]
    fn conditional_sdk_declarations_are_incomplete_without_default_membership() {
        for source in [
            "<Project Sdk=\"Microsoft.NET.Sdk\" Condition=\"'$(UseSdk)' == 'true'\" />",
            "<Project><Sdk Name=\"Microsoft.NET.Sdk\" Condition=\"'$(UseSdk)' == 'true'\" /></Project>",
        ] {
            let parsed = parse_project(source);
            assert!(!parsed.complete, "{source}");
            assert!(!parsed.sdk_project, "{source}");
        }
    }

    #[test]
    fn project_clone_rebuilds_compilation_config_identity_from_edit() {
        let (root, project, _analyzed) = fixture(&[
            ("A/A.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("A/App.cs", "namespace A; class App {}"),
        ]);
        let project: Arc<dyn Project> = Arc::new(project);
        let analyzer = CSharpAnalyzer::new(Arc::clone(&project));
        let before = analyzer
            .compilation_config_digest()
            .expect("disk config identity");

        let csproj = ProjectFile::new(root.path(), "A/A.csproj");
        csproj.write("<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><Nullable>enable</Nullable></PropertyGroup></Project>").unwrap();
        let cloned = analyzer.update(&std::collections::BTreeSet::from([csproj]));
        let after = cloned
            .compilation_config_digest()
            .expect("edited config identity");

        assert_ne!(before, after);
    }

    /// Where the selected rules place `path`: compiled by some project,
    /// outside every compilation, or unproven.
    fn membership(analyzer: &CSharpAnalyzer, path: &str) -> &'static str {
        let selection = analyzer
            .selected_compilations()
            .expect("membership reads succeed")
            .expect("a selected membership");
        match selection
            .compilations_of(path)
            .expect("membership reads succeed")
        {
            None => "unproven",
            Some(membership) if !membership.open.is_empty() => "unproven",
            Some(membership) if membership.proven.is_empty() => "outside",
            Some(_) => "member",
        }
    }

    fn facts_of(files: &[(&str, &str)]) -> CSharpCompilationFacts {
        let mut inputs = files
            .iter()
            .map(|(path, source)| CSharpConfigurationInput {
                rel_path: (*path).to_owned(),
                source: CSharpConfigurationSource::Bytes(source.as_bytes().into()),
            })
            .collect::<Vec<_>>();
        for (path, _) in files.iter().filter(|(path, _)| path.ends_with(".csproj")) {
            let directory = Path::new(path).parent().expect("project parent");
            for ancestor in directory.ancestors() {
                for name in [
                    "Directory.Build.props",
                    "Directory.Build.targets",
                    "Directory.Packages.props",
                ] {
                    let candidate = portable_rel_path(&ancestor.join(name));
                    if !inputs.iter().any(|input| input.rel_path == candidate) {
                        inputs.push(CSharpConfigurationInput {
                            rel_path: candidate,
                            source: CSharpConfigurationSource::Absent,
                        });
                    }
                }
            }
        }
        inputs.sort_by(|left, right| left.rel_path.cmp(&right.rel_path));
        compilation_facts(&inputs)
    }

    #[test]
    #[hardwon("#8837: absent intermediate probes stopped GetPathOfFileAbove before a root file")]
    fn get_path_of_file_above_membership_golden() {
        use std::fmt::Write;
        let resolved_files = [
            (
                "Directory.Build.props",
                "<Project><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup></Project>",
            ),
            (
                "src/Directory.Build.props",
                "<Project><Import Project=\"$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '$(MSBuildThisFileDirectory)../'))\" /></Project>",
            ),
            (
                "src/App/App.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><Compile Include=\"Source.cs\" /></ItemGroup></Project>",
            ),
            ("src/App/Source.cs", "class Source {}"),
            ("src/App/Extra.cs", "class Extra {}"),
            (
                "conditioned/Directory.Build.props",
                r#"<Project><Import Project="$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '$(MSBuildThisFileDirectory)../'))" Condition="Exists('$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '$(MSBuildThisFileDirectory)../'))')" /></Project>"#,
            ),
            (
                "conditioned/Conditional.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><Compile Include=\"Source.cs\" /></ItemGroup></Project>",
            ),
            ("conditioned/Source.cs", "class Conditional {}"),
        ];
        let missing_files = [
            (
                "other/Directory.Build.props",
                "<Project><Import Project=\"$([MSBuild]::GetPathOfFileAbove('Missing.props'))\" /></Project>",
            ),
            (
                "other/Other.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\" />",
            ),
            ("other/Source.cs", "class Other {}"),
        ];
        let unselected_files = [
            (
                "Custom.props",
                "<Project><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup></Project>",
            ),
            (
                "src/App/App.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><Import Project=\"$([MSBuild]::GetPathOfFileAbove('Custom.props'))\" /><ItemGroup><Compile Include=\"Source.cs\" /></ItemGroup></Project>",
            ),
            ("src/App/Source.cs", "class Source {}"),
            ("src/App/Extra.cs", "class Extra {}"),
        ];
        let escaped_start_files = [
            (
                "src/Common.props",
                "<Project><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup></Project>",
            ),
            (
                "src/App/%2e%2e/Common.props",
                "<Project><PropertyGroup><EnableDefaultCompileItems>true</EnableDefaultCompileItems></PropertyGroup></Project>",
            ),
            (
                "src/App/App.csproj",
                r#"<Project Sdk="Microsoft.NET.Sdk"><Import Project="$([MSBuild]::GetPathOfFileAbove('Common.props', '$(MSBuildThisFileDirectory)%2e%2e/'))" /><ItemGroup><Compile Include="Source.cs" /></ItemGroup></Project>"#,
            ),
            ("src/App/Source.cs", "class Source {}"),
            ("src/App/Extra.cs", "class Extra {}"),
        ];
        let spaced_start_files = [
            (
                "src/App/ dir/Common.props",
                "<Project><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup></Project>",
            ),
            (
                "src/App/dir/Common.props",
                "<Project><PropertyGroup><EnableDefaultCompileItems>true</EnableDefaultCompileItems></PropertyGroup></Project>",
            ),
            (
                "src/App/App.csproj",
                r#"<Project Sdk="Microsoft.NET.Sdk"><Import Project="$([MSBuild]::GetPathOfFileAbove('Common.props', '$(MSBuildThisFileDirectory) dir/'))" /><ItemGroup><Compile Include="Source.cs" /></ItemGroup></Project>"#,
            ),
            ("src/App/Source.cs", "class Source {}"),
            ("src/App/Extra.cs", "class Extra {}"),
        ];
        let empty_nearer_files = [
            (
                "Common.props",
                "<Project><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup></Project>",
            ),
            ("src/App/Common.props", ""),
            (
                "src/App/App.csproj",
                r#"<Project Sdk="Microsoft.NET.Sdk"><Import Project="$([MSBuild]::GetPathOfFileAbove('Common.props'))" /><ItemGroup><Compile Include="Source.cs" /></ItemGroup></Project>"#,
            ),
            ("src/App/Source.cs", "class Source {}"),
            ("src/App/Extra.cs", "class Extra {}"),
        ];
        let absent_intermediate_files = [
            (
                "Directory.Build.props",
                "<Project><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup></Project>",
            ),
            (
                "nested/one/two/Directory.Build.props",
                "<Project><Import Project=\"$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '$(MSBuildThisFileDirectory)../'))\" /></Project>",
            ),
            (
                "nested/one/two/App.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><Compile Include=\"Source.cs\" /></ItemGroup></Project>",
            ),
            ("nested/one/two/Source.cs", "class Source {}"),
            ("nested/one/two/Extra.cs", "class Extra {}"),
        ];
        let mut output = String::new();
        for (label, files, paths) in [
            (
                "absent-intermediate",
                absent_intermediate_files.as_slice(),
                &["nested/one/two/Source.cs", "nested/one/two/Extra.cs"][..],
            ),
            (
                "resolved",
                resolved_files.as_slice(),
                &[
                    "src/App/Source.cs",
                    "src/App/Extra.cs",
                    "conditioned/Source.cs",
                ][..],
            ),
            (
                "missing",
                missing_files.as_slice(),
                &["other/Source.cs"][..],
            ),
            (
                "unselected-nearer-candidate",
                unselected_files.as_slice(),
                &["src/App/Source.cs", "src/App/Extra.cs"][..],
            ),
            (
                "escaped-start",
                escaped_start_files.as_slice(),
                &["src/App/Source.cs", "src/App/Extra.cs"][..],
            ),
            (
                "spaced-start",
                spaced_start_files.as_slice(),
                &["src/App/Source.cs", "src/App/Extra.cs"][..],
            ),
            (
                "empty-nearer-input",
                empty_nearer_files.as_slice(),
                &["src/App/Source.cs", "src/App/Extra.cs"][..],
            ),
        ] {
            writeln!(output, "{label}:").unwrap();
            let (_root, _, _, analyzer) = analyzed(files);
            let facts = facts_of(files);
            let selection = analyzer.selected_compilations().unwrap().unwrap();
            for path in paths {
                let placement = selection.compilations_of(path).unwrap().unwrap();
                writeln!(
                    output,
                    "{path}: proven={} open={}",
                    placement.proven.len(),
                    placement.open.len()
                )
                .unwrap();
            }
            for fact in &facts.compilations {
                writeln!(
                    output,
                    "project={:?} items={:?}",
                    fact.project_path,
                    fact.items
                        .iter()
                        .map(|item| (&item.kind, &item.rel_path))
                        .collect::<Vec<_>>()
                )
                .unwrap();
            }
            for gap in &facts.gaps {
                writeln!(output, "gap={} {:?}: {}", gap.code, gap.path, gap.evidence).unwrap();
            }
        }
        let expected = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/golden/get-path-of-file-above/expected.txt");
        if std::env::var_os("BIFROST_BLESS").is_some() {
            fs::write(&expected, &output).unwrap();
        }
        assert_eq!(fs::read_to_string(expected).unwrap(), output);
    }

    #[test]
    #[hardwon("#10356: derived Razor and Web SDK projects left every hand-written source open")]
    fn derived_sdk_membership_golden() {
        use std::fmt::Write;
        let mut output = String::new();
        {
            let sdk = "Microsoft.NET.Sdk.Razor";
            let project = format!(
                r#"<Project Sdk="{sdk}"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>"#
            );
            let files = [
                ("App/App.csproj", project.as_str()),
                ("App/A.cs", "class A {}"),
                ("App/obj/Debug/net10.0/Generated.cs", "class Generated {}"),
            ];
            let (_root, _, _, analyzer) = analyzed(&files);
            writeln!(output, "{sdk}:").unwrap();
            for path in ["App/A.cs", "App/obj/Debug/net10.0/Generated.cs"] {
                writeln!(output, "{path}: {}", membership(&analyzer, path)).unwrap();
            }
            let facts = facts_of(&files);
            assert!(!facts.compilations[0].inventory_gap_indices.is_empty());
        }
        for (label, properties, collision) in [
            (
                "no-framework-suffix",
                "<AppendTargetFrameworkToOutputPath>false</AppendTargetFrameworkToOutputPath>",
                "App/obj/Debug/EmbeddedAttribute.cs",
            ),
            (
                "unknown-output",
                "<IntermediateOutputPath>$(ExternalOutput)</IntermediateOutputPath>",
                "Sibling/EmbeddedAttribute.cs",
            ),
        ] {
            let project = format!(
                r#"<Project Sdk="Microsoft.NET.Sdk.Razor"><PropertyGroup><TargetFramework>net10.0</TargetFramework>{properties}</PropertyGroup></Project>"#
            );
            let files = [
                ("App/App.csproj", project.as_str()),
                (collision, "class EmbeddedAttribute {}"),
            ];
            let (_root, _, _, analyzer) = analyzed(&files);
            writeln!(
                output,
                "{label}: {collision}: {}",
                membership(&analyzer, collision)
            )
            .unwrap();
        }
        let expected = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/golden/derived-sdk-membership/expected.txt");
        if std::env::var_os("BIFROST_BLESS").is_some() {
            fs::write(&expected, &output).unwrap();
        }
        assert_eq!(fs::read_to_string(expected).unwrap(), output);
    }

    #[test]
    #[hardwon(
        "#7314: a property the project defaults later left Newtonsoft's conditioned output roots open (AD3d)"
    )]
    #[hardwon(
        "#7314: AD3d EC2 r5: an unknown operand in an and hid its false operand, leaving Newtonsoft's library open"
    )]
    #[hardwon(
        "#7314: flattened import order made earlier default assignments claim complete membership"
    )]
    fn ordered_property_evaluation_membership_golden() {
        use std::fmt::Write;
        // Newtonsoft.Json's shape: Directory.Build.props reads a property the
        // project body defaults later. In MSBuild order it is still empty at the
        // props, so the redirecting group never executes.
        let props = r#"<Project><PropertyGroup Condition="'$(MSBuildProjectName)'=='App' and '$(LibFramework)'!=''"><BaseIntermediateOutputPath>obj\$(LibFramework)\</BaseIntermediateOutputPath><BaseOutputPath>bin\$(LibFramework)\</BaseOutputPath><DefaultItemExcludes>$(DefaultItemExcludes);obj\**;bin\**</DefaultItemExcludes></PropertyGroup></Project>"#;
        let defaulted_later = [
            ("Directory.Build.props", props),
            (
                "App/App.csproj",
                r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><PropertyGroup Condition="'$(TargetFramework)'=='net8.0'"><LibFramework Condition="'$(LibFramework)'==''">$(TargetFramework)</LibFramework></PropertyGroup></Project>"#,
            ),
            ("App/A.cs", "class A {}"),
        ];
        // The twin: nothing in the tree assigns the property, so its value can
        // only come from outside the declared workspace and the roots stay open.
        let never_assigned = [
            ("Directory.Build.props", props),
            (
                "App/App.csproj",
                r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>"#,
            ),
            ("App/A.cs", "class A {}"),
        ];
        // Three-valued conditions over the never-assigned property: the known
        // parts decide the first three (Newtonsoft.Json's library names another
        // project), and the unknown operand truly decides the last.
        let condition = "'$(MSBuildProjectName)'=='App' and '$(LibFramework)'!=''";
        let variant = |replacement: &str| props.replace(condition, replacement);
        let decided = [
            (
                "other-project-never-assigned",
                variant("'$(MSBuildProjectName)'=='Tests' and '$(LibFramework)'!=''"),
            ),
            (
                "nested-decided-by-known-parts",
                variant("!('$(MSBuildProjectName)'=='App' or ('$(LibFramework)'=='a' and false))"),
            ),
            (
                "function-and-false",
                variant("Exists('$(LibFramework)') and '$(MSBuildProjectName)'=='Tests'"),
            ),
            (
                "unknown-decides-or",
                variant("'$(MSBuildProjectName)'=='Tests' or '$(LibFramework)'!=''"),
            ),
        ];
        let decided = decided
            .iter()
            .map(|(label, props)| {
                (
                    *label,
                    [
                        ("Directory.Build.props", props.as_str()),
                        never_assigned[1],
                        never_assigned[2],
                    ],
                )
            })
            .collect::<Vec<_>>();
        let mut output = String::new();
        for (label, files) in [
            ("defaulted-later", defaulted_later.as_slice()),
            ("never-assigned", never_assigned.as_slice()),
        ]
        .into_iter()
        .chain(
            decided
                .iter()
                .map(|(label, files)| (*label, files.as_slice())),
        ) {
            writeln!(output, "{label}:").unwrap();
            let (_root, _, _, analyzer) = analyzed(files);
            let facts = facts_of(files);
            writeln!(output, "App/A.cs: {}", membership(&analyzer, "App/A.cs")).unwrap();
            for gap in &facts.gaps {
                writeln!(output, "gap={} {:?}: {}", gap.code, gap.path, gap.evidence).unwrap();
            }
        }
        for (label, item, property, path) in [
            (
                "item-property-later",
                r#"<Compile Include="$(Gen)\B.cs" />"#,
                "<Gen>Generated</Gen>",
                "App/Generated/B.cs",
            ),
            (
                "item-property-unassigned",
                r#"<Compile Include="$(Gen)\B.cs" />"#,
                "",
                "App/Generated/B.cs",
            ),
            (
                "item-condition-on-later",
                r#"<Compile Include="C.cs" Condition="'$(Flag)'=='on'" />"#,
                "<Flag>on</Flag>",
                "App/C.cs",
            ),
            (
                "item-condition-off-later",
                r#"<Compile Include="C.cs" Condition="'$(Flag)'=='on'" />"#,
                "<Flag>off</Flag>",
                "App/C.cs",
            ),
            // MSBuild compares numbers numerically: '01' equals '1', so this
            // differing spelling stays undecided rather than a false guard.
            (
                "item-condition-numeric-spelling",
                r#"<Compile Include="C.cs" Condition="'$(N)'=='1'" />"#,
                "<N>01</N>",
                "App/C.cs",
            ),
        ] {
            let project = format!(
                r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup>{item}</ItemGroup><PropertyGroup>{property}</PropertyGroup></Project>"#
            );
            let files = [("App/App.csproj", project.as_str()), (path, "class C {}")];
            writeln!(output, "{label}:").unwrap();
            let (_root, _, _, analyzer) = analyzed(&files);
            writeln!(output, "{path}: {}", membership(&analyzer, path)).unwrap();
            for gap in &facts_of(&files).gaps {
                writeln!(output, "gap={} {:?}: {}", gap.code, gap.path, gap.evidence).unwrap();
            }
        }
        // Review regressions. Each comment says what MSBuild does; the earlier
        // pass decided each of the first three as a false "member".
        let disable_when = |condition: &str| {
            format!(
                r#"<Project><PropertyGroup Condition="{condition}"><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup></Project>"#
            )
        };
        let mode_is_x = disable_when("'$(Mode)'=='x'");
        let sdk_is_set = disable_when("'$(UsingMicrosoftNETSdk)'=='true'");
        let off_is_empty = disable_when("'$(Off)'==''");
        let q_is_empty_project = r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup Condition="'$(Q)'==''"><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup></Project>"#;
        for (label, files) in [
            // The project assigns Mode before importing Mode.props, which then
            // disables default items; the chain cannot order the two exactly.
            (
                "import-order",
                vec![
                    (
                        "App/App.csproj",
                        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><Mode>x</Mode></PropertyGroup><Import Project="Mode.props" /></Project>"#,
                    ),
                    ("App/Mode.props", mode_is_x.as_str()),
                    ("App/A.cs", "class A {}"),
                ],
            ),
            // Sdk.props sets UsingMicrosoftNETSdk before Directory.Build.props.
            (
                "sdk-property",
                vec![
                    ("Directory.Build.props", sdk_is_set.as_str()),
                    (
                        "App/App.csproj",
                        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><UsingMicrosoftNETSdk>true</UsingMicrosoftNETSdk></PropertyGroup></Project>"#,
                    ),
                    ("App/A.cs", "class A {}"),
                ],
            ),
            // Off is empty at the props, so the true guard disables defaults.
            (
                "true-guard",
                vec![
                    ("Directory.Build.props", off_is_empty.as_str()),
                    (
                        "App/App.csproj",
                        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><Off>x</Off></PropertyGroup></Project>"#,
                    ),
                    ("App/A.cs", "class A {}"),
                ],
            ),
            // A later group sees the executed scalar assignment in this file.
            (
                "same-fragment-defaults",
                vec![
                    (
                        "App/App.csproj",
                        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><Mode>off</Mode></PropertyGroup><PropertyGroup Condition="'$(Mode)'=='off'"><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><PropertyGroup Condition="'$(Mode)'=='on'"><EnableDefaultCompileItems>true</EnableDefaultCompileItems></PropertyGroup></Project>"#,
                    ),
                    ("App/A.cs", "class A {}"),
                ],
            ),
            (
                "same-fragment-excludes",
                vec![
                    (
                        "App/App.csproj",
                        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><Excluded>.</Excluded></PropertyGroup><PropertyGroup Condition="'$(Excluded)'=='.'"><DefaultItemExcludes>$(DefaultItemExcludes);$(Excluded)/**</DefaultItemExcludes></PropertyGroup></Project>"#,
                    ),
                    ("App/A.cs", "class A {}"),
                ],
            ),
            (
                "default-before-import-disables",
                vec![
                    (
                        "App/App.csproj",
                        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><EnableDefaultCompileItems>true</EnableDefaultCompileItems></PropertyGroup><Import Project="Defaults.props" /></Project>"#,
                    ),
                    (
                        "App/Defaults.props",
                        r#"<Project><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup></Project>"#,
                    ),
                    ("App/A.cs", "class A {}"),
                ],
            ),
            (
                "default-before-import-enables",
                vec![
                    (
                        "App/App.csproj",
                        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><Import Project="Defaults.props" /></Project>"#,
                    ),
                    (
                        "App/Defaults.props",
                        r#"<Project><PropertyGroup><EnableDefaultCompileItems>true</EnableDefaultCompileItems></PropertyGroup></Project>"#,
                    ),
                    ("App/A.cs", "class A {}"),
                ],
            ),
            (
                "default-before-import-false-from-import",
                vec![
                    (
                        "App/App.csproj",
                        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup Condition="'$(X)'==''"><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><Import Project="Defaults.props" /></Project>"#,
                    ),
                    (
                        "App/Defaults.props",
                        r#"<Project><PropertyGroup><X>set</X></PropertyGroup></Project>"#,
                    ),
                    ("App/A.cs", "class A {}"),
                ],
            ),
            (
                "default-after-import-enables",
                vec![
                    (
                        "App/App.csproj",
                        r#"<Project Sdk="Microsoft.NET.Sdk"><Import Project="Defaults.props" /><PropertyGroup><EnableDefaultCompileItems>true</EnableDefaultCompileItems></PropertyGroup></Project>"#,
                    ),
                    (
                        "App/Defaults.props",
                        r#"<Project><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup></Project>"#,
                    ),
                    ("App/A.cs", "class A {}"),
                ],
            ),
            // The group's guard holds on entry, so Q is assigned even though P
            // changes first; the project's guard on Q is then false.
            (
                "group-entry",
                vec![
                    (
                        "Directory.Build.props",
                        r#"<Project><PropertyGroup Condition="'$(P)'==''"><P>x</P><Q>y</Q></PropertyGroup></Project>"#,
                    ),
                    ("App/App.csproj", q_is_empty_project),
                    ("App/A.cs", "class A {}"),
                ],
            ),
        ] {
            writeln!(output, "{label}:").unwrap();
            let (_root, _, _, analyzer) = analyzed(&files);
            writeln!(output, "App/A.cs: {}", membership(&analyzer, "App/A.cs")).unwrap();
            for gap in &facts_of(&files).gaps {
                writeln!(output, "gap={} {:?}: {}", gap.code, gap.path, gap.evidence).unwrap();
            }
        }
        // Configuration is deliberately not an instance dimension. Exercise the
        // persisted owner environment, including project-authored DEBUG.
        // Configuration-conditioned DefineConstants keeps the whole environment
        // open in this slice. The following ordered-evaluation step narrows that.
        for (label, properties, frameworks, items) in [
            ("configuration-open", "", vec!["net10.0"], ""),
            (
                "configuration-expansion",
                "<DefineConstants>$(Configuration)</DefineConstants>",
                vec!["net10.0"],
                "",
            ),
            (
                "configuration-alias",
                "<Alias>$(Configuration)</Alias><DefineConstants>$(Alias)</DefineConstants>",
                vec!["net10.0"],
                "",
            ),
            (
                "configuration-explicit",
                "<DefineConstants>DEBUG;TRACE</DefineConstants>",
                vec!["net10.0"],
                "",
            ),
            (
                "configuration-authored",
                "<Configurations>Debug;Release;Staging;Test-Foo.Bar Baz</Configurations>",
                vec!["net10.0"],
                "",
            ),
            (
                "configuration-disabled",
                "<Configurations>Debug;Release;Staging</Configurations><DisableImplicitConfigurationDefines>true</DisableImplicitConfigurationDefines>",
                vec!["net10.0"],
                "",
            ),
            (
                "configuration-condition",
                "<DefineConstants Condition=\"'$(Configuration)'=='Staging'\">CUSTOM</DefineConstants>",
                vec!["net10.0"],
                "",
            ),
            (
                "framework-multiple",
                "",
                vec!["net8.0", "netstandard2.0"],
                "",
            ),
            ("framework-single", "", vec!["net8.0"], ""),
            (
                "framework-conditioned-constants",
                r#"<DefineConstants Condition="'$(TargetFramework)'=='net8.0'">$(DefineConstants);MODERN</DefineConstants>"#,
                vec!["net6.0", "net8.0", "net8.0-windows"],
                "",
            ),
            (
                "framework-defines-disabled",
                "<DisableImplicitFrameworkDefines>true</DisableImplicitFrameworkDefines>",
                vec!["net6.0", "net8.0", "net8.0-windows"],
                "",
            ),
            (
                "configuration-default",
                "<Configuration Condition=\"'$(Configuration)'==''\">Staging</Configuration>",
                vec!["net10.0"],
                "",
            ),
            (
                "configuration-composite",
                "",
                vec!["net10.0"],
                "<ItemGroup Condition=\"'$(Configuration)|$(Platform)' == 'Staging|AnyCPU'\"><None Include=\"readme.txt\" /></ItemGroup>",
            ),
        ] {
            use brokk_bifrost_csharp::preprocessor::{
                OwnerEnvironments, SymbolEnvironment, scan_and_decide_preprocessor,
            };
            let assets = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/golden/compilation-symbols/Append/obj");
            let props = fs::read_to_string(assets.join("Append.csproj.nuget.g.props")).unwrap();
            let targets = fs::read_to_string(assets.join("Append.csproj.nuget.g.targets")).unwrap();
            let mut assets: serde_json::Value = serde_json::from_str(
                &fs::read_to_string(assets.join("project.assets.json")).unwrap(),
            )
            .unwrap();
            assets["project"]["restore"]["originalTargetFrameworks"] =
                serde_json::json!(frameworks);
            let assets = serde_json::to_string(&assets).unwrap();
            let framework_property = if frameworks.len() == 1 {
                format!("<TargetFramework>{}</TargetFramework>", frameworks[0])
            } else {
                format!(
                    "<TargetFrameworks>{}</TargetFrameworks>",
                    frameworks.join(";")
                )
            };
            let project = format!(
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup>{framework_property}{properties}</PropertyGroup>{items}</Project>"
            );
            let (_root, _, _, analyzer) = analyzed(&[
                ("Append/Append.csproj", &project),
                ("Append/Source.cs", "class Source {}"),
                ("Append/obj/Append.csproj.nuget.g.props", &props),
                ("Append/obj/Append.csproj.nuget.g.targets", &targets),
                ("Append/obj/project.assets.json", &assets),
            ]);
            let selected = analyzer.selected_compilations().unwrap().unwrap();
            let configuration = selected.configurations().unwrap().remove(0);
            let membership = selected
                .compilations_of("Append/Source.cs")
                .unwrap()
                .unwrap();
            let snapshot = analyzer.inner.selected_workspace_snapshots();
            let captured = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.inner.analyzer_store().as_ref(),
            )
            .csharp_selected_compilation_set(snapshot.get("csharp").unwrap())
            .unwrap()
            .unwrap();
            let owners = membership
                .proven
                .iter()
                .map(|&id| {
                    let environment =
                        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                            analyzer.inner.analyzer_store().as_ref(),
                        )
                        .csharp_owner_environment(captured, id)
                        .unwrap()
                        .unwrap();
                    SymbolEnvironment {
                        compilation_key: environment.owner_key,
                        defined: environment.symbols.into_iter().collect(),
                        named_open: environment.named_open.into_iter().collect(),
                        closed: environment.closed,
                        open_reason: environment.open_reason,
                    }
                })
                .collect::<Vec<_>>();
            writeln!(output, "{label}: named-open={:?}", configuration.named_open).unwrap();
            for symbol in [
                "DEBUG",
                "Debug",
                "RELEASE",
                "TRACE",
                "STAGING",
                "TEST_FOO_BAR_BAZ",
                "UNRELATED",
                "NET8_0_OR_GREATER",
                "MODERN",
            ] {
                let source = format!(
                    "#if {symbol}\nclass Enabled {{}}\n#else\nclass Disabled {{}}\n#endif\n"
                );
                let scan = scan_and_decide_preprocessor(&source, OwnerEnvironments::Known(&owners));
                writeln!(output, "{symbol}: {:?}", scan.decisions.chains).unwrap();
            }
        }
        let expected = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/golden/ordered-property-evaluation/expected.txt");
        if std::env::var_os("BIFROST_BLESS").is_some() {
            fs::create_dir_all(expected.parent().unwrap()).unwrap();
            fs::write(&expected, &output).unwrap();
        }
        assert_eq!(fs::read_to_string(expected).unwrap(), output);
    }

    #[test]
    #[hardwon(
        "#6296: a Directory.Build.props Compile Remove applied after the SDK default Include"
    )]
    fn props_items_apply_before_the_sdk_default_items() {
        // Microsoft.Common.props imports Directory.Build.props before
        // Microsoft.NET.Sdk.props adds the default Compile glob; the
        // project body and Directory.Build.targets come after it.
        let (_root, _project, _analyzed, analyzer) = analyzed(&[
            (
                "Directory.Build.props",
                "<Project><ItemGroup><Compile Remove=\"Early.cs\" /></ItemGroup></Project>",
            ),
            (
                "App.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><Compile Remove=\"Body.cs\" /></ItemGroup></Project>",
            ),
            (
                "Directory.Build.targets",
                "<Project><ItemGroup><Compile Remove=\"Late.cs\" /></ItemGroup></Project>",
            ),
            ("Early.cs", "class Early {}"),
            ("Body.cs", "class Body {}"),
            ("Late.cs", "class Late {}"),
        ]);
        assert_eq!(membership(&analyzer, "Early.cs"), "member");
        assert_eq!(membership(&analyzer, "Body.cs"), "outside");
        assert_eq!(membership(&analyzer, "Late.cs"), "outside");
    }

    #[test]
    #[hardwon(
        "#6296: the default glob dropped every bin/obj component and kept hidden directories and moved output roots"
    )]
    fn sdk_default_glob_excludes_its_output_roots_and_hidden_directories() {
        let (_root, _project, _analyzed, analyzer) = analyzed(&[
            (
                "Plain/Plain.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\" />",
            ),
            ("Plain/Use.cs", "class Use {}"),
            ("Plain/bin/B.cs", "class B {}"),
            ("Plain/obj/O.cs", "class O {}"),
            ("Plain/Sub/bin/Real.cs", "class Real {}"),
            ("Plain/Sub/obj/Kept.cs", "class Kept {}"),
            ("Plain/.hidden/Hidden.cs", "class Hidden {}"),
            ("Plain/Sub/.vs/Nested.cs", "class Nested {}"),
            (
                "Moved/Directory.Build.props",
                "<Project><PropertyGroup><BaseIntermediateOutputPath>generated</BaseIntermediateOutputPath></PropertyGroup></Project>",
            ),
            (
                "Moved/Moved.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><BaseOutputPath>artifacts/</BaseOutputPath></PropertyGroup></Project>",
            ),
            ("Moved/bin/B.cs", "class B {}"),
            ("Moved/obj/O.cs", "class O {}"),
            ("Moved/artifacts/G.cs", "class G {}"),
            ("Moved/generated/G.cs", "class G {}"),
        ]);
        for (path, expected) in [
            ("Plain/Use.cs", "member"),
            ("Plain/bin/B.cs", "outside"),
            ("Plain/obj/O.cs", "outside"),
            ("Plain/Sub/bin/Real.cs", "member"),
            ("Plain/Sub/obj/Kept.cs", "member"),
            ("Plain/.hidden/Hidden.cs", "outside"),
            ("Plain/Sub/.vs/Nested.cs", "outside"),
            ("Moved/bin/B.cs", "member"),
            ("Moved/obj/O.cs", "member"),
            ("Moved/artifacts/G.cs", "outside"),
            ("Moved/generated/G.cs", "outside"),
        ] {
            assert_eq!(membership(&analyzer, path), expected, "{path}");
        }
        for (output, expected) in [("../../outside/", "unproven"), ("../../", "outside")] {
            let xml = format!(
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><BaseIntermediateOutputPath>{output}</BaseIntermediateOutputPath></PropertyGroup></Project>"
            );
            let (_root, _, _, analyzer) =
                analyzed(&[("App/App.csproj", &xml), ("App/A.cs", "class A {}")]);
            assert_eq!(membership(&analyzer, "App/A.cs"), expected, "{output}");
        }
    }

    #[test]
    #[hardwon("#6296: SDK properties that change the default Compile set were ignored")]
    fn unevaluated_default_item_properties_leave_membership_unproven() {
        let project = |properties: &str| {
            format!(
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup>{properties}</PropertyGroup></Project>"
            )
        };
        for properties in [
            "<DefaultItemExcludesInProjectFolder>Excluded/**</DefaultItemExcludesInProjectFolder>",
            "<DefaultExcludesInProjectFolder>Excluded/**</DefaultExcludesInProjectFolder>",
            "<DisableDefaultItemsInProjectFolder>true</DisableDefaultItemsInProjectFolder>",
            "<DefaultLanguageSourceExtension>.cs2</DefaultLanguageSourceExtension>",
            "<UsingNETSdkDefaults>false</UsingNETSdkDefaults>",
            "<OutputPath>out/</OutputPath>",
            "<PublishDir>out/</PublishDir>",
            "<UseArtifactsOutput>true</UseArtifactsOutput>",
            "<ArtifactsPath>out</ArtifactsPath>",
            "<BaseOutputPath>$(Root)out/</BaseOutputPath>",
            "<CustomBeforeDirectoryBuildProps>x.props</CustomBeforeDirectoryBuildProps>",
            "<AlternateCommonProps>x.props</AlternateCommonProps>",
            "<BeforeMicrosoftNETSdkTargets>x.targets</BeforeMicrosoftNETSdkTargets>",
            "<LanguageTargets>x.targets</LanguageTargets>",
        ] {
            let facts = facts_of(&[("App/App.csproj", &project(properties))]);
            assert!(!facts.membership_complete, "{properties}: {facts:?}");
        }
        // A normal component after escape may re-enter the actual root.
        let facts = facts_of(&[(
            "App/App.csproj",
            &project("<BaseIntermediateOutputPath>../../outside/</BaseIntermediateOutputPath>"),
        )]);
        assert!(!facts.membership_complete, "{facts:?}");
        // The default excludes are expanded before Directory.Build.targets.
        let facts = facts_of(&[
            ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            (
                "Directory.Build.targets",
                "<Project><PropertyGroup><BaseOutputPath>out/</BaseOutputPath></PropertyGroup></Project>",
            ),
        ]);
        assert!(!facts.membership_complete, "{facts:?}");
        // An SDK whose default items are not modeled.
        let facts = facts_of(&[(
            "App/App.csproj",
            "<Project Sdk=\"Microsoft.NET.Sdk.Web\" />",
        )]);
        assert!(!facts.membership_complete, "{facts:?}");
    }

    #[test]
    #[hardwon(
        "#6296: ProjectReference Remove, Update and item definitions left the earlier edge proven"
    )]
    fn project_reference_mutations_withhold_their_edges() {
        let app = |items: &str| format!("<Project Sdk=\"Microsoft.NET.Sdk\">{items}</Project>");
        let include = "<ItemGroup><ProjectReference Include=\"../Lib/Lib.csproj\" /></ItemGroup>";
        for (project, targets, expected) in [
            (app(include), None, CSharpCompilationVisibility::Visible),
            (
                app("<ItemGroup><projectreference Include=\"../Lib/Lib.csproj\" /></ItemGroup>"),
                None,
                CSharpCompilationVisibility::Visible,
            ),
            (
                app(&format!(
                    "{include}<ItemGroup><ProjectReference Remove=\"../Lib/Lib.csproj\" /></ItemGroup>"
                )),
                None,
                CSharpCompilationVisibility::Unresolved,
            ),
            (
                app(&format!(
                    "{include}<ItemGroup><ProjectReference Update=\"../Lib/Lib.csproj\" ReferenceOutputAssembly=\"false\" /></ItemGroup>"
                )),
                None,
                CSharpCompilationVisibility::Unresolved,
            ),
            (
                app(&format!(
                    "<ItemDefinitionGroup><ProjectReference><ReferenceOutputAssembly>false</ReferenceOutputAssembly></ProjectReference></ItemDefinitionGroup>{include}"
                )),
                None,
                CSharpCompilationVisibility::Unresolved,
            ),
            (
                app(include),
                Some(
                    "<Project><ItemGroup><ProjectReference Update=\"@(ProjectReference)\" ReferenceOutputAssembly=\"false\" /></ItemGroup></Project>",
                ),
                CSharpCompilationVisibility::Unresolved,
            ),
            (
                app(
                    "<ItemGroup><projectreference Include=\"../Lib/Lib.csproj\"><referenceoutputassembly>false</referenceoutputassembly></projectreference></ItemGroup>",
                ),
                None,
                CSharpCompilationVisibility::Unresolved,
            ),
        ] {
            let mut files = vec![
                ("App/App.csproj", project.as_str()),
                ("App/Program.cs", "class Program {}"),
                ("Lib/Lib.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
                ("Lib/Lib.cs", "class Lib {}"),
            ];
            if let Some(targets) = targets {
                files.push(("Directory.Build.targets", targets));
            }
            let (_root, project_files, _analyzed, analyzer) = analyzed(&files);
            assert_eq!(
                analyzer.compilation_visibility(
                    &file(&project_files, "App/Program.cs"),
                    &file(&project_files, "Lib/Lib.cs")
                ),
                Some(expected),
                "{project} {targets:?}"
            );
        }
    }

    #[test]
    #[hardwon("#6296: an empty EnableDefaultCompileItems kept the earlier false")]
    fn an_empty_property_assignment_restores_the_sdk_default() {
        let disabled = "<Project><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup></Project>";
        let project = |properties: &str| {
            format!(
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup>{properties}</PropertyGroup></Project>"
            )
        };
        for (props, body, targets, expected) in [
            (
                Some(disabled),
                "<EnableDefaultCompileItems />",
                None,
                "member",
            ),
            (
                Some(disabled),
                "<EnableDefaultCompileItems></EnableDefaultCompileItems>",
                None,
                "member",
            ),
            (Some(disabled), "", None, "outside"),
            // The SDK fills an empty value in before Directory.Build.targets;
            // an empty value written there stays empty, which is not true.
            (
                None,
                "",
                Some(
                    "<Project><PropertyGroup><EnableDefaultCompileItems /></PropertyGroup></Project>",
                ),
                "outside",
            ),
        ] {
            let body = project(body);
            let mut files = vec![("App.csproj", body.as_str()), ("X.cs", "class X {}")];
            if let Some(props) = props {
                files.push(("Directory.Build.props", props));
            }
            if let Some(targets) = targets {
                files.push(("Directory.Build.targets", targets));
            }
            let (_root, _project, _analyzed, analyzer) = analyzed(&files);
            assert_eq!(
                membership(&analyzer, "X.cs"),
                expected,
                "{props:?} {body} {targets:?}"
            );
        }
        let (_root, _project, _analyzed, analyzer) = analyzed(&[
            ("App.csproj", &project("<BaseOutputPath />")),
            ("bin/B.cs", "class B {}"),
        ]);
        assert_eq!(membership(&analyzer, "bin/B.cs"), "outside");
    }

    #[test]
    #[hardwon("#6296: MSBuild property and item names were matched case-sensitively")]
    fn msbuild_property_and_item_names_ignore_case() {
        let (_root, _project, _analyzed, analyzer) = analyzed(&[
            (
                "App.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><enabledefaultcompileitems>false</enabledefaultcompileitems></PropertyGroup><ItemGroup><COMPILE Include=\"Listed.cs\" /></ItemGroup></Project>",
            ),
            ("Listed.cs", "class Listed {}"),
            ("Unlisted.cs", "class Unlisted {}"),
        ]);
        assert_eq!(membership(&analyzer, "Listed.cs"), "member");
        assert_eq!(membership(&analyzer, "Unlisted.cs"), "outside");

        let facts = facts_of(&[(
            "App.csproj",
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><defaultitemexcludes>X/**</defaultitemexcludes></PropertyGroup></Project>",
        )]);
        assert!(facts.membership_complete, "{facts:?}");
        assert!(
            facts.compilations[0].items[0]
                .excluded_trees
                .contains(&"X".to_owned())
        );
    }
    #[test]
    fn review_r5_unsupported_property_gaps_reach_membership_reader() {
        for property in [
            "<DefaultItemExcludesInProjectFolder>Excluded/**</DefaultItemExcludesInProjectFolder>",
            "<DefaultExcludesInProjectFolder>Excluded/**</DefaultExcludesInProjectFolder>",
            "<PublishDir>Excluded/</PublishDir>",
            "<DefaultLanguageSourceExtension>.cs2</DefaultLanguageSourceExtension>",
            "<BaseOutputPath>$(Root)out/</BaseOutputPath>",
        ] {
            let xml = format!(
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup>{property}</PropertyGroup></Project>"
            );
            let (_root, _, _, analyzer) =
                analyzed(&[("App.csproj", &xml), ("Excluded/X.cs", "class X {}")]);
            assert_eq!(
                membership(&analyzer, "Excluded/X.cs"),
                "unproven",
                "{property}"
            );
        }
        let (_root, _, _, analyzer) = analyzed(&[
            (
                "App.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><BaseIntermediateOutputPath>../../outside/</BaseIntermediateOutputPath></PropertyGroup></Project>",
            ),
            ("Excluded/X.cs", "class X {}"),
        ]);
        assert_eq!(membership(&analyzer, "Excluded/X.cs"), "unproven");
    }
    #[test]
    #[hardwon("#6296: an XML character reference in a property value was dropped")]
    fn review_r5_xml_character_references_in_output_root() {
        let (_root, _, _, analyzer) = analyzed(&[
            (
                "App.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><BaseOutputPath>o&#117;t/</BaseOutputPath></PropertyGroup></Project>",
            ),
            ("out/G.cs", "class G {}"),
            ("ot/H.cs", "class H {}"),
        ]);
        assert_eq!(
            membership(&analyzer, "out/G.cs"),
            "outside",
            "XML character reference must decode to out/"
        );
        assert_eq!(membership(&analyzer, "ot/H.cs"), "member");
    }
    #[test]
    #[hardwon("#6296: a non-SDK project received the implicit Directory.Build imports")]
    fn review_r5_non_sdk_has_no_implicit_directory_build_import() {
        let (_root, _, _, analyzer) = analyzed(&[
            (
                "App.csproj",
                "<Project><ItemGroup><Compile Include=\"Listed.cs\" /></ItemGroup></Project>",
            ),
            (
                "Directory.Build.targets",
                "<Project><ItemGroup><Compile Include=\"Extra.cs\" /></ItemGroup></Project>",
            ),
            ("Listed.cs", "class Listed {}"),
            ("Extra.cs", "class Extra {}"),
        ]);
        assert_eq!(membership(&analyzer, "Listed.cs"), "member");
        assert_eq!(
            membership(&analyzer, "Extra.cs"),
            "outside",
            "No Sdk or explicit common targets import"
        );
    }

    #[test]
    fn review_r5_nested_imports_restore_the_import_base_and_targets_order() {
        let (_root, _, _, analyzer) = analyzed(&[
            (
                "App.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><Compile Include=\"Z.cs\"/></ItemGroup></Project>",
            ),
            (
                "Directory.Build.props",
                "<Project><Import Project=\"config/outer.props\"/><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup></Project>",
            ),
            (
                "config/outer.props",
                "<Project><Import Project=\"inner/one.props\"/><Import Project=\"two.props\"/></Project>",
            ),
            (
                "config/inner/one.props",
                "<Project><ItemGroup><Compile Include=\"X.cs\"/></ItemGroup></Project>",
            ),
            (
                "config/two.props",
                "<Project><ItemGroup><Compile Include=\"Y.cs\"/></ItemGroup></Project>",
            ),
            (
                "Directory.Build.targets",
                "<Project><Import Project=\"config/late.targets\"/><ItemGroup><Compile Include=\"Extra.cs\"/></ItemGroup></Project>",
            ),
            (
                "config/late.targets",
                "<Project><ItemGroup><Compile Remove=\"X.cs\"/></ItemGroup></Project>",
            ),
            ("X.cs", "class X {}"),
            ("Y.cs", "class Y {}"),
            ("Z.cs", "class Z {}"),
            ("Extra.cs", "class Extra {}"),
        ]);
        for (path, expected) in [
            ("X.cs", "outside"),
            ("Y.cs", "member"),
            ("Z.cs", "member"),
            ("Extra.cs", "member"),
        ] {
            assert_eq!(membership(&analyzer, path), expected, "{path}");
        }
    }
    #[test]
    fn review_r5_unmodeled_import_forms_are_unproven_in_reader() {
        for import in [
            "<Import Project=\"x.props\" Condition=\"'true' == 'true'\"/>",
            "<Import Project=\"*.props\"/>",
            "<Import Project=\"$([MSBuild]::GetPathOfFileAbove('x.props'))\"/>",
        ] {
            let props = format!("<Project>{import}</Project>");
            let (_root, _, _, analyzer) = analyzed(&[
                ("App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"/>"),
                ("Directory.Build.props", &props),
                ("x.props", "<Project/>"),
                ("X.cs", "class X {}"),
            ]);
            let expected = if import.contains("GetPathOfFileAbove") {
                "member"
            } else {
                "unproven"
            };
            assert_eq!(membership(&analyzer, "X.cs"), expected, "{import}");
        }
    }

    #[test]
    #[hardwon("#6296: an XML character reference in a property value was dropped")]
    fn xml_references_in_property_values_decode_or_leave_membership_unproven() {
        let project = |root: &str| {
            format!(
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><BaseOutputPath>{root}</BaseOutputPath></PropertyGroup></Project>"
            )
        };
        for (root, excluded, expected) in [
            ("o&#x75;t/", "out/G.cs", "outside"),
            ("a&amp;b/", "a&b/G.cs", "outside"),
            ("o&unknown;t/", "out/G.cs", "unproven"),
            ("o&#xD800;t/", "out/G.cs", "unproven"),
        ] {
            let (_root, _, _, analyzer) =
                analyzed(&[("App.csproj", &project(root)), (excluded, "class G {}")]);
            assert_eq!(membership(&analyzer, excluded), expected, "{root}");
        }
    }

    #[test]
    fn non_sdk_projects_reach_directory_build_files_only_through_their_imports() {
        // A legacy project imports Microsoft.Common.props/.targets (which
        // import the Directory.Build files) through dynamic paths: a gap.
        let (_root, _, _, analyzer) = analyzed(&[
            (
                "App.csproj",
                "<Project><Import Project=\"$(MSBuildToolsPath)\\Microsoft.CSharp.targets\" /><ItemGroup><Compile Include=\"Listed.cs\" /></ItemGroup></Project>",
            ),
            (
                "Directory.Build.targets",
                "<Project><ItemGroup><Compile Include=\"Extra.cs\" /></ItemGroup></Project>",
            ),
            ("Listed.cs", "class Listed {}"),
            ("Extra.cs", "class Extra {}"),
        ]);
        assert_eq!(membership(&analyzer, "Extra.cs"), "unproven");
        // An SDK project does receive them.
        let (_root, _, _, analyzer) = analyzed(&[
            ("App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            (
                "Directory.Build.targets",
                "<Project><ItemGroup><Compile Remove=\"Extra.cs\" /></ItemGroup></Project>",
            ),
            ("Listed.cs", "class Listed {}"),
            ("Extra.cs", "class Extra {}"),
        ]);
        assert_eq!(membership(&analyzer, "Listed.cs"), "member");
        assert_eq!(membership(&analyzer, "Extra.cs"), "outside");
    }
    // (label, encoded path fragment, decoded path fragment, invalid XML).
    fn review_r6_references() -> [(&'static str, &'static str, &'static str, bool); 16] {
        [
            ("decimal", "o&#117;t", "out", false),
            ("hex", "o&#x75;t", "out", false),
            ("amp", "a&amp;b", "a&b", false),
            ("lt", "a&lt;b", "a<b", false),
            ("gt", "a&gt;b", "a>b", false),
            ("quot", "a&quot;b", "a\"b", false),
            ("apos", "a&apos;b", "a'b", false),
            ("undefined", "o&unknown;t", "out", true),
            ("custom", "o&custom;t", "out", false),
            ("bad-number", "o&#xZZ;t", "out", true),
            ("unterminated", "o&amp", "out", true),
            ("empty-reference", "o&;t", "out", true),
            ("illegal-xml-char", "o&#1;t", "out", true),
            ("null-char", "o&#0;t", "out", true),
            ("surrogate", "o&#xD800;t", "out", true),
            ("out-of-range", "o&#x110000;t", "out", true),
        ]
    }

    fn review_r6_check(
        analyzer: &CSharpAnalyzer,
        path: &str,
        expected: &str,
        must_gap: bool,
        label: &str,
        failures: &mut Vec<String>,
    ) {
        let actual = membership(analyzer, path);
        let selection = analyzer.selected_compilations().unwrap().unwrap();
        let gaps = selection.gaps().unwrap();
        let valid = if actual == "unproven" {
            !gaps.is_empty()
        } else {
            !must_gap && actual == expected
        };
        eprintln!(
            "R6 {label}: actual={actual} expected={expected} must_gap={must_gap} gaps={gaps:?}"
        );
        if !valid {
            failures.push(format!(
                "{label}: actual={actual}, expected={expected}, must_gap={must_gap}, gaps={gaps:?}"
            ));
        }
    }

    /// [`review_r6_check`] for a reference whose decoded value names a path.
    /// The decoded value is read from the facts the membership rows are
    /// published from, not from a fixture file name: a host file system need
    /// not represent it (Windows refuses `<`, `>` and `"`). The membership SQL
    /// reader is checked for `X.cs`, a source the decoded value does not name,
    /// and must agree with the facts on whether membership is proven.
    fn review_r6_decoded_check(
        xml: &str,
        exact: impl Fn(&CSharpCompileItem) -> bool,
        expected: &str,
        must_gap: bool,
        label: &str,
        failures: &mut Vec<String>,
    ) {
        let facts = facts_of(&[("App.csproj", xml)]);
        let decodes_or_gaps = if facts.membership_complete {
            !must_gap
                && facts
                    .compilations
                    .iter()
                    .flat_map(|compilation| &compilation.items)
                    .any(exact)
        } else {
            !facts.gaps.is_empty()
        };
        let (_root, _, _, analyzer) = analyzed(&[("App.csproj", xml), ("X.cs", "class X {}")]);
        let proven = membership(&analyzer, "X.cs") != "unproven";
        if !decodes_or_gaps || proven != facts.membership_complete {
            failures.push(format!(
                "{label}: decodes_or_gaps={decodes_or_gaps}, proven={proven}, facts={facts:?}"
            ));
        }
        review_r6_check(&analyzer, "X.cs", expected, must_gap, label, failures);
    }

    #[test]
    #[hardwon("#6296: a reference to a character XML 1.0 forbids was accepted")]
    fn review_r6_property_reference_matrix_uses_membership_sql() {
        let mut failures = Vec::new();
        for (label, encoded, decoded, must_gap) in review_r6_references() {
            let dtd = if label == "custom" {
                "<!DOCTYPE Project [<!ENTITY custom 'u'>]>"
            } else {
                ""
            };
            for property in [
                "BaseOutputPath",
                "DefaultItemExcludes",
                "EnableDefaultCompileItems",
            ] {
                let value = match property {
                    "BaseOutputPath" => format!("{encoded}/"),
                    "DefaultItemExcludes" => format!("{encoded}/**/*.cs"),
                    _ => match label {
                        "decimal" => "tr&#117;e".to_owned(),
                        "hex" => "tr&#x75;e".to_owned(),
                        "custom" => "tr&custom;e".to_owned(),
                        _ => encoded.to_owned(),
                    },
                };
                let xml = format!(
                    "{dtd}<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><{property}>{value}</{property}></PropertyGroup></Project>"
                );
                let enables = matches!(label, "decimal" | "hex" | "custom");
                let label = format!("{property}/{label}");
                if property == "EnableDefaultCompileItems" {
                    // The property decides every source alike, so no path
                    // need name the decoded value.
                    let (_root, _, _, analyzer) =
                        analyzed(&[("App.csproj", &xml), ("X.cs", "class X {}")]);
                    review_r6_check(
                        &analyzer,
                        "X.cs",
                        if enables { "member" } else { "outside" },
                        must_gap,
                        &label,
                        &mut failures,
                    );
                } else {
                    // The default tree leaves out the decoded directory.
                    review_r6_decoded_check(
                        &xml,
                        |item| {
                            item.kind == CSharpCompileItemKind::DefaultTree
                                && item.excluded_trees.iter().any(|tree| tree == decoded)
                        },
                        "member",
                        must_gap,
                        &label,
                        &mut failures,
                    );
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    #[hardwon("#6296: a reference to a character XML 1.0 forbids was accepted")]
    fn review_r6_item_attribute_reference_matrix_uses_membership_sql() {
        let mut failures = Vec::new();
        for (label, encoded, decoded, must_gap) in review_r6_references() {
            let dtd = if label == "custom" {
                "<!DOCTYPE Project [<!ENTITY custom 'u'>]>"
            } else {
                ""
            };
            for operation in ["Include", "Remove"] {
                let properties = if operation == "Include" {
                    "<PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup>"
                } else {
                    ""
                };
                let xml = format!(
                    "{dtd}<Project Sdk=\"Microsoft.NET.Sdk\">{properties}<ItemGroup><Compile {operation}=\"{encoded}.cs\"/></ItemGroup></Project>"
                );
                let (kind, expected) = if operation == "Include" {
                    (CSharpCompileItemKind::Include, "outside")
                } else {
                    (CSharpCompileItemKind::Remove, "member")
                };
                // The item carries exactly the decoded path.
                review_r6_decoded_check(
                    &xml,
                    |item| item.kind == kind && item.rel_path == format!("{decoded}.cs"),
                    expected,
                    must_gap,
                    &format!("{operation}/{label}"),
                    &mut failures,
                );
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn review_r6_directory_build_import_trigger_matrix_uses_membership_sql() {
        let mut failures = Vec::new();
        for (label, xml, expected, must_gap, additional) in [
            (
                "sdk-attribute",
                "<Project Sdk=\"Microsoft.NET.Sdk\"/>",
                "member",
                false,
                None,
            ),
            (
                "sdk-element",
                "<Project><Sdk Name=\"Microsoft.NET.Sdk\"/></Project>",
                "member",
                false,
                None,
            ),
            (
                "import-sdk",
                "<Project><Import Project=\"Sdk.props\" Sdk=\"Microsoft.NET.Sdk\"/><Import Project=\"Sdk.targets\" Sdk=\"Microsoft.NET.Sdk\"/></Project>",
                "member",
                false,
                None,
            ),
            (
                "no-common",
                "<Project><ItemGroup><Compile Include=\"Listed.cs\"/></ItemGroup></Project>",
                "outside",
                false,
                None,
            ),
            (
                "missing-common-props",
                "<Project><Import Project=\"Microsoft.Common.props\"/><ItemGroup><Compile Include=\"Listed.cs\"/></ItemGroup></Project>",
                "unproven",
                true,
                None,
            ),
            (
                "missing-csharp-targets",
                "<Project><Import Project=\"Microsoft.CSharp.targets\"/><ItemGroup><Compile Include=\"Listed.cs\"/></ItemGroup></Project>",
                "unproven",
                true,
                None,
            ),
            (
                "dynamic-common-props",
                "<Project><Import Project=\"$(MSBuildExtensionsPath)/Microsoft.Common.props\"/><ItemGroup><Compile Include=\"Listed.cs\"/></ItemGroup></Project>",
                "unproven",
                true,
                None,
            ),
            (
                "dynamic-csharp-targets",
                "<Project><Import Project=\"$(MSBuildToolsPath)/Microsoft.CSharp.targets\"/><ItemGroup><Compile Include=\"Listed.cs\"/></ItemGroup></Project>",
                "unproven",
                true,
                None,
            ),
            (
                "local-common-props",
                "<Project><Import Project=\"Microsoft.Common.props\"/><ItemGroup><Compile Include=\"Listed.cs\"/></ItemGroup></Project>",
                "outside",
                false,
                Some((
                    "Microsoft.Common.props",
                    "<Project><Import Project=\"Directory.Build.props\"/></Project>",
                )),
            ),
            (
                "local-csharp-targets",
                "<Project><Import Project=\"Microsoft.CSharp.targets\"/><ItemGroup><Compile Include=\"Listed.cs\"/></ItemGroup></Project>",
                "member",
                false,
                Some((
                    "Microsoft.CSharp.targets",
                    "<Project><Import Project=\"Directory.Build.targets\"/></Project>",
                )),
            ),
        ] {
            let mut files = vec![
                ("App.csproj", xml),
                ("Listed.cs", "class Listed {}"),
                ("Extra.cs", "class Extra {}"),
                ("Directory.Build.props", "<Project/>"),
                (
                    "Directory.Build.targets",
                    "<Project><ItemGroup><Compile Include=\"Extra.cs\"/></ItemGroup></Project>",
                ),
            ];
            if let Some(file) = additional {
                files.push(file);
            }
            let (_root, _, _, analyzer) = analyzed(&files);
            review_r6_check(
                &analyzer,
                "Extra.cs",
                expected,
                must_gap,
                label,
                &mut failures,
            );
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    #[hardwon("#6296: a reference to a character XML 1.0 forbids was accepted")]
    fn xml_character_boundaries_decide_membership_in_text_and_attributes() {
        // XML 1.0 Char: tab, LF, CR, U+0020-U+D7FF, U+E000-U+FFFD and
        // U+10000-U+10FFFF.
        for (reference, legal) in [
            ("&#x9;", true),
            ("&#xA;", true),
            ("&#xD;", true),
            ("&#x1;", false),
            ("&#x8;", false),
            ("&#x1F;", false),
            ("&#x20;", true),
            ("&#xD7FF;", true),
            ("&#xE000;", true),
            ("&#xFFFD;", true),
            ("&#xFFFE;", false),
            ("&#xFFFF;", false),
            ("&#x10000;", true),
            ("&#x10FFFF;", true),
        ] {
            let property = format!(
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><BaseOutputPath>o{reference}t/</BaseOutputPath></PropertyGroup></Project>"
            );
            let attribute = format!(
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup><Compile Include=\"o{reference}t.cs\" /></ItemGroup></Project>"
            );
            for (project, proven) in [(property, "member"), (attribute, "outside")] {
                let (_root, _, _, analyzer) =
                    analyzed(&[("App.csproj", &project), ("X.cs", "class X {}")]);
                assert_eq!(
                    membership(&analyzer, "X.cs"),
                    if legal { proven } else { "unproven" },
                    "{project}"
                );
            }
        }
    }
    #[test]
    fn review_r7_boundary_values_decode_exactly_or_gap_in_membership_sql() {
        let mut failures = Vec::new();
        for (label, encoded, decoded) in [
            ("tab-decimal", "&#9;", Some('\t')),
            ("lf", "&#xA;", Some('\n')),
            ("cr", "&#xD;", Some('\r')),
            ("control-1f", "&#x1F;", None),
            ("fffe", "&#xFFFE;", None),
            ("ffff", "&#xFFFF;", None),
            ("surrogate", "&#xD800;", None),
            ("max-scalar", "&#x10FFFF;", Some('\u{10FFFF}')),
            ("raw-control", "\u{1}", None),
        ] {
            for context in ["BaseOutputPath", "Include", "Remove"] {
                let xml = match context {
                    "BaseOutputPath" => format!(
                        "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><BaseOutputPath>o{encoded}t/</BaseOutputPath></PropertyGroup></Project>"
                    ),
                    "Include" => format!(
                        "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup><Compile Include=\"o{encoded}t.cs\"/></ItemGroup></Project>"
                    ),
                    _ => format!(
                        "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><Compile Remove=\"o{encoded}t.cs\"/></ItemGroup></Project>"
                    ),
                };
                // The decoded scalar is read from the facts the membership
                // rows are published from, not from a fixture file name: a
                // host file system need not represent it (macOS refuses
                // U+10FFFF, Windows the control characters).
                let facts = facts_of(&[("App.csproj", &xml)]);
                let exact = decoded.is_some_and(|c| {
                    facts
                        .compilations
                        .iter()
                        .flat_map(|compilation| &compilation.items)
                        .any(|item| match context {
                            "BaseOutputPath" => {
                                item.kind == CSharpCompileItemKind::DefaultTree
                                    && item.excluded_trees.contains(&format!("o{c}t"))
                            }
                            "Include" => {
                                item.kind == CSharpCompileItemKind::Include
                                    && item.rel_path == format!("o{c}t.cs")
                            }
                            _ => {
                                item.kind == CSharpCompileItemKind::Remove
                                    && item.rel_path == format!("o{c}t.cs")
                            }
                        })
                });
                let decodes_or_gaps = if facts.membership_complete {
                    exact
                } else {
                    !facts.gaps.is_empty()
                };
                // The membership SQL reader agrees for a source the decoded
                // item does not name.
                let expected = if decoded.is_none() {
                    "unproven"
                } else if context == "Include" {
                    "outside"
                } else {
                    "member"
                };
                let (_root, _, _, analyzer) =
                    analyzed(&[("App.csproj", &xml), ("X.cs", "class X {}")]);
                let actual = membership(&analyzer, "X.cs");
                let gaps = analyzer
                    .selected_compilations()
                    .unwrap()
                    .unwrap()
                    .gaps()
                    .unwrap();
                let correct = actual == expected
                    || (decoded.is_some() && actual == "unproven" && !gaps.is_empty());
                let correct = correct
                    && (actual != "unproven" || !gaps.is_empty())
                    && decodes_or_gaps
                    && (actual == "unproven") == !facts.membership_complete;
                eprintln!(
                    "R7 {context}/{label}: exact={exact}, expected={expected}, actual={actual}, gaps={gaps:?}"
                );
                if !correct {
                    failures.push(format!(
                        "{context}/{label}: exact={exact}, expected={expected}, actual={actual}, facts={facts:?}, gaps={gaps:?}"
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }
    #[test]
    #[hardwon("#6296: forbidden XML characters outside membership properties were accepted")]
    fn review_r7_forbidden_xml_text_in_other_properties_is_unproven() {
        let mut failures = Vec::new();
        for (label, text) in [
            ("raw-control", "\u{1}"),
            ("numeric-control", "&#1;"),
            ("hex-control", "&#x1F;"),
            ("forbidden-noncharacter", "&#xFFFF;"),
        ] {
            let xml = format!(
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><Description>{text}</Description></PropertyGroup></Project>"
            );
            let (_root, _, _, analyzer) = analyzed(&[("App.csproj", &xml), ("X.cs", "class X {}")]);
            let actual = membership(&analyzer, "X.cs");
            let gaps = analyzer
                .selected_compilations()
                .unwrap()
                .unwrap()
                .gaps()
                .unwrap();
            eprintln!("R7 Description/{label}: actual={actual}, gaps={gaps:?}");
            if actual != "unproven" || gaps.is_empty() {
                failures.push(format!("{label}: actual={actual}, gaps={gaps:?}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    #[hardwon("#6296: forbidden XML characters outside membership properties were accepted")]
    fn every_xml_content_path_is_held_to_xml_characters() {
        let project =
            |content: &str| format!("<Project Sdk=\"Microsoft.NET.Sdk\">{content}</Project>");
        for (content, expected) in [
            // Benign content anywhere keeps the proof.
            (
                "<PropertyGroup><Description>A&amp;B &#x9;caf&#xE9; &#x10FFFF;</Description></PropertyGroup><!-- note --><?pi ok?>",
                "member",
            ),
            (
                "<PropertyGroup><Description><![CDATA[a < b]]></Description></PropertyGroup>",
                "member",
            ),
            (
                "<PropertyGroup><Description>&#xFFFE;</Description></PropertyGroup>",
                "unproven",
            ),
            (
                "<PropertyGroup><Description>&undeclared;</Description></PropertyGroup>",
                "unproven",
            ),
            (
                "<PropertyGroup><Description><![CDATA[\u{1}]]></Description></PropertyGroup>",
                "unproven",
            ),
            (
                "<Target Name=\"T\"><Message Text=\"x\" /></Target>",
                "member",
            ),
            ("<!-- \u{1} -->", "unproven"),
            ("<?pi \u{1}?>", "unproven"),
            (
                "<ItemGroup><None Include=\"a&#x1;b\" /></ItemGroup>",
                "unproven",
            ),
            (
                "<Target Name=\"T\"><Message Text=\"x\" />\u{1}</Target>",
                "unproven",
            ),
        ] {
            let (_root, _, _, analyzer) =
                analyzed(&[("App.csproj", &project(content)), ("X.cs", "class X {}")]);
            assert_eq!(membership(&analyzer, "X.cs"), expected, "{content:?}");
        }
    }

    /// As [`facts_of`], with `unavailable` paths replaced (or added) as
    /// unavailable configuration evidence.
    fn facts_with_unavailable(
        files: &[(&str, &str)],
        unavailable: &[(&str, UnavailableConfigurationCause)],
    ) -> CSharpCompilationFacts {
        let mut inputs = files
            .iter()
            .filter(|(path, _)| unavailable.iter().all(|(gone, _)| gone != path))
            .map(|(path, source)| CSharpConfigurationInput {
                rel_path: (*path).to_owned(),
                source: CSharpConfigurationSource::Bytes(source.as_bytes().into()),
            })
            .collect::<Vec<_>>();
        for (path, cause) in unavailable {
            inputs.push(CSharpConfigurationInput {
                rel_path: (*path).to_owned(),
                source: CSharpConfigurationSource::Unavailable(*cause),
            });
        }
        for (path, _) in files.iter().filter(|(path, _)| path.ends_with(".csproj")) {
            let directory = Path::new(path).parent().expect("project parent");
            for ancestor in directory.ancestors() {
                for name in [
                    "Directory.Build.props",
                    "Directory.Build.targets",
                    "Directory.Packages.props",
                ] {
                    let candidate = portable_rel_path(&ancestor.join(name));
                    if !inputs.iter().any(|input| input.rel_path == candidate) {
                        inputs.push(CSharpConfigurationInput {
                            rel_path: candidate,
                            source: CSharpConfigurationSource::Absent,
                        });
                    }
                }
            }
        }
        inputs.sort_by(|left, right| left.rel_path.cmp(&right.rel_path));
        compilation_facts(&inputs)
    }

    fn compilation_of<'a>(
        facts: &'a CSharpCompilationFacts,
        project: &str,
    ) -> &'a CSharpCompilationFact {
        facts
            .compilations
            .iter()
            .find(|compilation| compilation.project_path.as_deref() == Some(project))
            .unwrap_or_else(|| panic!("compilation {project} in {facts:?}"))
    }

    #[test]
    #[hardwon("#22308: an unavailable .csproj was treated as absent or aborted the capture")]
    fn an_unavailable_project_file_opens_only_its_own_compilation() {
        let healthy = "<Project Sdk=\"Microsoft.NET.Sdk\" />";
        for cause in [
            UnavailableConfigurationCause::Oversized,
            UnavailableConfigurationCause::ReadUnavailable,
        ] {
            let facts = facts_with_unavailable(
                &[("A/A.csproj", healthy), ("B/B.csproj", healthy)],
                &[("A/A.csproj", cause)],
            );
            assert!(!facts.membership_complete, "{cause:?}: {facts:?}");
            let broken = compilation_of(&facts, "A/A.csproj");
            assert!(
                broken
                    .items
                    .iter()
                    .any(|item| item.kind == CSharpCompileItemKind::OpenTree),
                "{cause:?}: {broken:?}"
            );
            assert!(
                broken.symbols.open_reason.is_some(),
                "{cause:?}: {broken:?}"
            );
            assert!(broken.symbols.symbols.is_empty(), "{cause:?}: {broken:?}");
            let sibling = compilation_of(&facts, "B/B.csproj");
            assert!(
                sibling
                    .items
                    .iter()
                    .all(|item| item.kind != CSharpCompileItemKind::OpenTree),
                "{cause:?}: {sibling:?}"
            );
            let baseline = facts_of(&[("A/A.csproj", healthy), ("B/B.csproj", healthy)]);
            let untouched = compilation_of(&baseline, "B/B.csproj");
            assert_eq!(
                sibling.symbols.open_reason, untouched.symbols.open_reason,
                "{cause:?}"
            );
            assert_eq!(sibling.items.len(), untouched.items.len(), "{cause:?}");
            let expected_code = if cause == UnavailableConfigurationCause::Oversized {
                "configuration_byte_cap"
            } else {
                "configuration_unavailable"
            };
            assert!(
                facts
                    .gaps
                    .iter()
                    .any(|gap| gap.code == expected_code && gap.path == "A/A.csproj"),
                "{cause:?}: {:?}",
                facts.gaps
            );
        }
    }

    #[test]
    #[hardwon("#22308: an unavailable ancestor Directory.Build.props was read as absent")]
    fn an_unavailable_ancestor_props_opens_descendant_projects_only() {
        let healthy = "<Project Sdk=\"Microsoft.NET.Sdk\" />";
        let facts = facts_with_unavailable(
            &[
                ("App/App.csproj", healthy),
                ("Other/Other.csproj", healthy),
                ("App/Directory.Build.props", "<Project />"),
            ],
            &[(
                "App/Directory.Build.props",
                UnavailableConfigurationCause::Oversized,
            )],
        );
        let app = compilation_of(&facts, "App/App.csproj");
        assert_eq!(
            app.symbols.open_reason.as_deref(),
            Some("unknown_configuration_presence"),
            "{app:?}"
        );
        let other = compilation_of(&facts, "Other/Other.csproj");
        let baseline = facts_of(&[
            ("App/App.csproj", healthy),
            ("Other/Other.csproj", healthy),
            ("App/Directory.Build.props", "<Project />"),
        ]);
        assert_ne!(
            compilation_of(&baseline, "App/App.csproj")
                .symbols
                .open_reason
                .as_deref(),
            Some("unknown_configuration_presence"),
            "the readable props is not an unknown input"
        );
        assert_eq!(
            other.symbols.open_reason,
            compilation_of(&baseline, "Other/Other.csproj")
                .symbols
                .open_reason,
            "{other:?}"
        );
    }

    #[test]
    #[hardwon("#22308: strict C# metadata hook dropped non-regular and refused ancestors")]
    fn strict_metadata_hook_errors_on_any_unavailable_ancestor() {
        use brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport;
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use brokk_bifrost_core::contained_read::{ContainedReadRefusal, NonRegularFile};

        struct OverrideKindProject {
            delegate: TestProject,
            target: PathBuf,
            kind: WorkspacePathKind,
        }

        impl Project for OverrideKindProject {
            fn root(&self) -> &Path {
                self.delegate.root()
            }

            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.delegate.analyzer_languages()
            }

            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.delegate.all_files()
            }

            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.delegate.analyzable_files(language)
            }

            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.delegate.file_by_rel_path(rel_path)
            }

            fn lookup_literal(&self, rel_path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                if rel_path == self.target {
                    return (None, self.kind);
                }
                self.delegate.lookup_literal(rel_path)
            }
        }

        let support = crate::analyzer::csharp::CSharpSupport;
        for (kind, expected_cause) in [
            (
                WorkspacePathKind::Directory,
                UnavailableConfigurationCause::NonRegular,
            ),
            (
                WorkspacePathKind::Refused,
                UnavailableConfigurationCause::Refused,
            ),
            (
                WorkspacePathKind::Indeterminate,
                UnavailableConfigurationCause::Indeterminate,
            ),
        ] {
            let (_root, delegate, _) = fixture(&[
                ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
                ("App/A.cs", "class A {}"),
            ]);
            let files = delegate.all_files().expect("all files");
            let target = PathBuf::from("App/Directory.Build.props");
            let project = OverrideKindProject {
                delegate,
                target: target.clone(),
                kind,
            };

            let mut strict_inputs = BTreeSet::new();
            let err = support
                .include_native_metadata_paths(&project, &files, &mut strict_inputs)
                .expect_err("strict hook must fail closed on unavailable ancestor");
            match expected_cause {
                UnavailableConfigurationCause::Refused => {
                    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err:?}");
                    assert!(
                        err.get_ref()
                            .and_then(|inner| inner.downcast_ref::<ContainedReadRefusal>())
                            .is_some(),
                        "expected ContainedReadRefusal: {err:?}"
                    );
                }
                UnavailableConfigurationCause::NonRegular => {
                    assert!(
                        err.get_ref()
                            .and_then(|inner| inner.downcast_ref::<NonRegularFile>())
                            .is_some(),
                        "expected NonRegularFile: {err:?}"
                    );
                }
                UnavailableConfigurationCause::Indeterminate => {
                    assert_eq!(err.kind(), io::ErrorKind::Other, "{err:?}");
                }
                other => panic!("unexpected cause {other:?}"),
            }

            let mut captured_inputs = BTreeSet::new();
            let mut unavailable = std::collections::BTreeMap::new();
            support
                .include_native_metadata_paths_capturing_unavailable(
                    &project,
                    &files,
                    &mut captured_inputs,
                    &mut unavailable,
                )
                .expect("capturing hook retains unavailable ancestor instead of failing");
            let expected_file = ProjectFile::new(project.root(), target);
            assert_eq!(unavailable.get(&expected_file), Some(&expected_cause));
            assert!(
                !captured_inputs.contains(&expected_file),
                "unavailable ancestor must stay out of captured inputs"
            );
        }
    }

    fn strict_and_capturing(
        project: &TestProject,
        files: &BTreeSet<ProjectFile>,
        seed: &BTreeSet<ProjectFile>,
    ) -> (
        io::Result<BTreeSet<ProjectFile>>,
        BTreeSet<ProjectFile>,
        std::collections::BTreeMap<ProjectFile, UnavailableConfigurationCause>,
    ) {
        use brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport;
        let support = crate::analyzer::csharp::CSharpSupport;
        let mut strict = seed.clone();
        let strict = support
            .include_native_metadata_paths(project, files, &mut strict)
            .map(|()| strict);
        let mut captured = seed.clone();
        let mut unavailable = std::collections::BTreeMap::new();
        support
            .include_native_metadata_paths_capturing_unavailable(
                project,
                files,
                &mut captured,
                &mut unavailable,
            )
            .expect("capturing hook never fails on unavailable ancestors");
        (strict, captured, unavailable)
    }

    #[test]
    #[hardwon("#22308: strict C# capture returned proven-absent or synthetic root ancestors")]
    fn projectless_workspace_captures_no_synthetic_absent_ancestors() {
        use brokk_bifrost_core::contained_read::NonRegularFile;
        let (root, project, _) = fixture(&[("Main.cs", "class Main {}")]);
        let files = project.all_files().expect("all files");
        let none = BTreeSet::new();

        let (strict, captured, unavailable) = strict_and_capturing(&project, &files, &none);
        assert_eq!(strict.expect("strict"), none);
        assert_eq!(captured, none);
        assert!(unavailable.is_empty(), "{unavailable:?}");

        fs::write(root.path().join("Directory.Build.props"), "<Project />").expect("write");
        let props = ProjectFile::new(project.root(), "Directory.Build.props");
        let present = BTreeSet::from([props.clone()]);
        let (strict, captured, unavailable) = strict_and_capturing(&project, &files, &none);
        assert_eq!(strict.expect("strict"), present);
        assert_eq!(captured, present);
        assert!(unavailable.is_empty(), "{unavailable:?}");

        fs::remove_file(root.path().join("Directory.Build.props")).expect("remove");
        fs::create_dir(root.path().join("Directory.Build.props")).expect("directory");
        let (strict, captured, unavailable) = strict_and_capturing(&project, &files, &none);
        let err = strict.expect_err("an unavailable ancestor fails the strict hook");
        assert!(
            err.get_ref()
                .is_some_and(|inner| inner.downcast_ref::<NonRegularFile>().is_some()),
            "{err:?}"
        );
        assert_eq!(captured, none);
        assert_eq!(
            unavailable.into_iter().collect::<Vec<_>>(),
            [(props, UnavailableConfigurationCause::NonRegular)]
        );
    }

    #[test]
    #[hardwon("#22308: strict C# capture returned synthetic nonexistent ancestors of a project")]
    fn strict_capture_admits_only_present_ancestors_while_capturing_proves_absence() {
        let (_root, project, _) = fixture(&[
            ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("App/A.cs", "class A {}"),
            ("Directory.Build.props", "<Project />"),
        ]);
        let files = project.all_files().expect("all files");
        let none = BTreeSet::new();
        let root_props = ProjectFile::new(project.root(), "Directory.Build.props");
        let app_props = ProjectFile::new(project.root(), "App/Directory.Build.props");

        let (strict, captured, unavailable) = strict_and_capturing(&project, &files, &none);
        let strict = strict.expect("strict");
        assert_eq!(strict, BTreeSet::from([root_props.clone()]));
        for file in &strict {
            project
                .read_file_snapshot(file)
                .expect("every strict entry is readable");
        }
        assert!(captured.contains(&root_props), "{captured:?}");
        assert!(
            captured.contains(&app_props),
            "the capturing hook keeps its absence proof: {captured:?}"
        );
        assert!(unavailable.is_empty(), "{unavailable:?}");
    }

    #[test]
    #[hardwon("#22308: a project supplied only through build inputs lost its ancestor capture")]
    fn project_supplied_only_through_inputs_seeds_ancestors() {
        let (_root, project, _) = fixture(&[
            ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />"),
            ("App/A.cs", "class A {}"),
            ("Directory.Build.props", "<Project />"),
        ]);
        let source = ProjectFile::new(project.root(), "App/A.cs");
        let files = BTreeSet::from([source]);
        let csproj = ProjectFile::new(project.root(), "App/App.csproj");
        let seed = BTreeSet::from([csproj.clone()]);
        let root_props = ProjectFile::new(project.root(), "Directory.Build.props");
        let app_props = ProjectFile::new(project.root(), "App/Directory.Build.props");

        let (strict, captured, _) = strict_and_capturing(&project, &files, &seed);
        assert_eq!(
            strict.expect("strict"),
            BTreeSet::from([csproj.clone(), root_props.clone()])
        );
        assert!(captured.contains(&root_props) && captured.contains(&app_props));
        assert!(captured.contains(&csproj));
    }
}
