use crate::bindings::{
    PythonLexicalScopeInventory, PythonReceiverStability, python_callable_receiver_stability,
    python_direct_scope_bindings_bounded, python_receiver_canonical_name,
    python_receiver_canonical_name_for,
};
use crate::imports::{python_import_infos_from_node, python_import_syntaxes_from_node};
use crate::syntax::{
    PythonOverloadDecoratorBindings, PythonOverloadDecoratorName, expression_name_node,
    python_parameter_name, python_plain_string_literal,
};
use brokk_bifrost_core::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
use brokk_bifrost_core::analyzer::model::{
    CallableArity, CodeUnitType, DispatchExtensibility, ParameterMetadata, SignatureMetadata,
    StructuredImportPathKind, StructuredTypeIdentity,
};
use brokk_bifrost_core::analyzer::parsed_file::{
    ParsedFile, ParsedSourceFacts, SourceDeclarationMetadataLink, SourceImportFact,
};
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::analyzer::python_facts::{PythonCallableReturnFact, PythonSourceFacts};
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;
use brokk_bifrost_core::analyzer::rust_facts::RustItemSourceFacts;
use brokk_bifrost_core::analyzer::source_facts::{
    PrimarySourceFactCollector, SourceDeclarationId, SourceImportId, SourceOccurrenceId,
};
use brokk_bifrost_core::analyzer::structural::callable::CallSiteContext;
use brokk_bifrost_core::analyzer::structural::collector::StructuralFactCollector;
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use brokk_bifrost_core::analyzer::structural::spec::{CompiledKinds, StructuralSpec};
use brokk_bifrost_core::analyzer::tree_walk::{
    ParentIndex, WalkControl, node_range, walk_named_tree_preorder,
};
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_core::path_normalization::NormalizePath;
use brokk_bifrost_core::text_utils::{
    compute_line_starts, find_line_index_for_offset, nfkc_normalize,
};
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use tree_sitter::{Node, Parser, Tree};

use crate::source_properties::{python_annotation_references, python_return_type_identity};
use crate::structural::{PYTHON_STRUCTURAL_SPEC, python_unwrap_parenthesized};

/// Restore a published module identity without probing packaging inputs.
/// Match whole path components so a hidden directory's leading dot stays inside
/// its segment. The stored rendered name is a value, not source syntax.
pub fn python_module_components_from_name(file: &ProjectFile, name: &str) -> Option<Vec<String>> {
    // A package initializer drops its file stem unless its selected import
    // root is its own directory. In that case the module is named __init__.
    // Reuse the producer's rule at each possible root instead of taking only
    // suffixes of the project-root name, which has already dropped that stem.
    let roots = file.rel_path().parent()?.ancestors().collect::<Vec<_>>();
    roots.into_iter().rev().find_map(|root| {
        let components = python_module_components_from_root(file, root);
        (components.join(".") == name).then_some(components)
    })
}

/// The module-name components `file`'s path yields when it is named from the
/// project root, which is the longest name the workspace can give it:
/// `dependency/core/lib/common/__init__.py` is
/// `["dependency", "core", "lib", "common"]`.
///
/// A Python module name is relative to the `sys.path` entry an import of it
/// resolves against, so one file has one valid absolute name per ancestor
/// directory on that path. Each is a suffix of this one, except an initializer
/// directly at the import root, which is named `__init__`.
/// [`python_import_root_selection`] picks the single name that becomes the module's
/// identity; this is what an import written against any deeper root has to be
/// matched against (#3506).
pub fn python_project_module_components(file: &ProjectFile) -> Vec<String> {
    python_module_components_from_root(file, Path::new(""))
}

/// `file`'s module-name components relative to `import_root_rel`, which must be
/// a prefix of the file's own relative path.
pub fn python_module_components_from_root(
    file: &ProjectFile,
    import_root_rel: &Path,
) -> Vec<String> {
    let mut components = python_package_components_for_file(file, import_root_rel);
    let module_name = file
        .rel_path()
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default();
    if module_name != "__init__" || components.is_empty() {
        components.push(module_name.to_string());
    }
    components
}

/// Decode packaging inputs consistently across live and retained reads.
/// TOML requires UTF-8; Python setup sources use the project source decoder.
pub fn decode_python_packaging_manifest(path: &Path, bytes: Vec<u8>) -> std::io::Result<String> {
    if path
        .file_name()
        .is_some_and(|name| name == "pyproject.toml")
    {
        String::from_utf8(bytes)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    } else {
        brokk_bifrost_core::analyzer::project::decode_source_bytes(bytes)
    }
}

/// Availability of a selected packaging configuration source.
pub enum PythonImportRootConfigSource<'a> {
    Absent,
    Present(Cow<'a, str>),
    Unavailable,
}

/// Whether a selected package marker file (`__init__.py`) exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PythonMarkerPresence {
    Present,
    Absent,
    /// The marker was refused, is not a regular file or could not be
    /// determined: neither its presence nor its absence is known.
    Unavailable,
}

/// Structured, selected inputs to the shared Python packaging-root algorithm.
pub trait PythonImportRootInputs {
    fn contains(&self, relative_path: &Path) -> bool;
    /// Presence of one package marker. An implementation that cannot see an
    /// unavailable marker keeps the default, which is exactly `contains`.
    fn marker_presence(&self, relative_path: &Path) -> PythonMarkerPresence {
        if self.contains(relative_path) {
            PythonMarkerPresence::Present
        } else {
            PythonMarkerPresence::Absent
        }
    }
    fn configuration_source(&self, relative_path: &Path) -> std::io::Result<Option<Cow<'_, str>>>;
    fn configuration_roots(
        &self,
        path: &Path,
        source: &str,
    ) -> Result<Vec<String>, PythonImportRootUnknownCause> {
        parse_python_packaging_roots(path, source)
    }
    fn configuration_source_status(
        &self,
        relative_path: &Path,
    ) -> std::io::Result<PythonImportRootConfigSource<'_>> {
        Ok(match self.configuration_source(relative_path)? {
            Some(source) => PythonImportRootConfigSource::Present(source),
            None => PythonImportRootConfigSource::Absent,
        })
    }
}

pub struct ProjectImportRootInputs<'a>(pub &'a dyn Project);
impl PythonImportRootInputs for ProjectImportRootInputs<'_> {
    fn contains(&self, relative_path: &Path) -> bool {
        self.0.file_by_rel_path(relative_path).is_some()
    }
    fn configuration_source(&self, relative_path: &Path) -> std::io::Result<Option<Cow<'_, str>>> {
        match self.configuration_source_status(relative_path)? {
            PythonImportRootConfigSource::Present(source) => Ok(Some(source)),
            PythonImportRootConfigSource::Absent => Ok(None),
            PythonImportRootConfigSource::Unavailable => {
                Err(std::io::Error::other("Python configuration is unavailable"))
            }
        }
    }
    fn marker_presence(&self, relative_path: &Path) -> PythonMarkerPresence {
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        match self.0.lookup_literal(relative_path) {
            (Some(_), WorkspacePathKind::File) => PythonMarkerPresence::Present,
            (None, WorkspacePathKind::Absent) => PythonMarkerPresence::Absent,
            _ => PythonMarkerPresence::Unavailable,
        }
    }
    fn configuration_source_status(
        &self,
        relative_path: &Path,
    ) -> std::io::Result<PythonImportRootConfigSource<'_>> {
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        // Only a proven absence is absence. A refused, non-regular or
        // undeterminable path must not read as a missing manifest.
        Ok(match self.0.lookup_literal(relative_path) {
            (None, WorkspacePathKind::Absent) => PythonImportRootConfigSource::Absent,
            (Some(file), WorkspacePathKind::File) => match self.0.read_file_snapshot(&file) {
                Ok(snapshot) => {
                    match decode_python_packaging_manifest(relative_path, snapshot.bytes().to_vec())
                    {
                        Ok(source) => PythonImportRootConfigSource::Present(Cow::Owned(source)),
                        Err(_) => PythonImportRootConfigSource::Unavailable,
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    PythonImportRootConfigSource::Absent
                }
                Err(_) => PythonImportRootConfigSource::Unavailable,
            },
            _ => PythonImportRootConfigSource::Unavailable,
        })
    }
}

/// Why a selected packaging manifest cannot establish a Python import root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PythonImportRootUnknownCause {
    Unavailable,
    InvalidToml,
    InvalidTomlShape,
    InvalidSetupSyntax,
    /// A recognized top-level `setup()` call whose root arguments cannot be
    /// determined without executing it (`*args`, `**kwargs`, variables).
    DynamicSetupArguments,
    /// A well-formed declaration that does not name one static import root,
    /// such as a `package-dir` table with non-empty keys.
    UnsupportedPackagingShape,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PythonImportRootUnknown {
    pub manifest: PathBuf,
    pub cause: PythonImportRootUnknownCause,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PythonImportRootSelection {
    pub canonical: PathBuf,
    pub declared: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PythonImportRootOutcome {
    Selected(PythonImportRootSelection),
    Unknown(PythonImportRootUnknown),
}

/// Select the source's root from the selected project view.
pub fn python_import_root_selection(
    project: &dyn Project,
    file: &ProjectFile,
) -> PythonImportRootOutcome {
    python_import_root_selection_typed(
        file.root(),
        file.rel_path(),
        &ProjectImportRootInputs(project),
    )
}

/// Select from one snapshot, preserving unavailable packaging evidence.
pub fn python_import_root_selection_typed(
    workspace_root: &Path,
    relative_path: &Path,
    inputs: &impl PythonImportRootInputs,
) -> PythonImportRootOutcome {
    use PythonImportRootOutcome::{Selected, Unknown};
    let workspace_root = workspace_root.to_path_buf().normalize();
    let Some(parent) = relative_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Selected(PythonImportRootSelection {
            canonical: PathBuf::new(),
            declared: None,
        });
    };
    for directory in parent.ancestors() {
        for name in PYTHON_MANIFEST_NAMES {
            let path = directory.join(name);
            let source = match inputs.configuration_source_status(&path) {
                Ok(PythonImportRootConfigSource::Present(source)) => source,
                Ok(PythonImportRootConfigSource::Absent) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Ok(PythonImportRootConfigSource::Unavailable) | Err(_) => {
                    return Unknown(PythonImportRootUnknown {
                        manifest: path,
                        cause: PythonImportRootUnknownCause::Unavailable,
                    });
                }
            };
            let roots = match inputs.configuration_roots(&path, &source) {
                Ok(roots) => roots,
                Err(cause) => {
                    return Unknown(PythonImportRootUnknown {
                        manifest: path,
                        cause,
                    });
                }
            };
            let mut roots = roots
                .iter()
                .map(|entry| workspace_root.join(directory).join(entry).normalize())
                .filter_map(|root| {
                    root.strip_prefix(&workspace_root)
                        .ok()
                        .map(Path::to_path_buf)
                })
                .filter(|root| parent.starts_with(root))
                .collect::<Vec<_>>();
            roots.sort_by_key(|root| root.components().count());
            if let Some(canonical) = roots.pop() {
                return Selected(PythonImportRootSelection {
                    declared: Some(canonical.clone()),
                    canonical,
                });
            }
        }
    }
    // The package root is the parent of the outermost marker. A marker the
    // selection cannot see changes that answer only if it lies above the
    // outermost present one, or if none is present; nearer unavailable markers
    // sit inside a chain whose outer end is already known.
    let mut outermost = None;
    let mut unavailable_above: Vec<(&Path, PathBuf)> = Vec::new();
    for directory in parent.ancestors() {
        let marker = directory.join(PYTHON_PACKAGE_MARKER_NAMES[0]);
        match inputs.marker_presence(&marker) {
            PythonMarkerPresence::Present => {
                outermost = Some(directory);
                unavailable_above.clear();
            }
            PythonMarkerPresence::Unavailable => unavailable_above.push((directory, marker)),
            PythonMarkerPresence::Absent => {}
        }
    }
    let canonical = outermost
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new(""));
    // An unavailable marker above the outermost present one changes the root
    // exactly when, were it present, the parent of that directory would
    // differ from the root already selected.
    fn parent_of(directory: &Path) -> &Path {
        directory.parent().unwrap_or_else(|| Path::new(""))
    }
    if let Some((_, manifest)) = unavailable_above
        .into_iter()
        .rev()
        .find(|(directory, _)| parent_of(directory) != canonical)
    {
        return Unknown(PythonImportRootUnknown {
            manifest,
            cause: PythonImportRootUnknownCause::Unavailable,
        });
    }
    Selected(PythonImportRootSelection {
        canonical: canonical.to_path_buf(),
        declared: None,
    })
}

/// Interpret one selected manifest without applying file-relative precedence.
///
/// `Ok(vec![])` declares no root, so the caller continues to the next manifest.
/// `Err` means the manifest is a recognized packaging declaration whose root
/// cannot be determined statically; nothing may fall through past it (#22070).
pub fn parse_python_packaging_roots(
    path: &Path,
    source: &str,
) -> Result<Vec<String>, PythonImportRootUnknownCause> {
    match path.file_name().and_then(|name| name.to_str()) {
        Some("pyproject.toml") => parse_pyproject_packaging_roots(source),
        Some("setup.py") => parse_setup_py_packaging_roots(source),
        _ => Ok(Vec::new()),
    }
}

/// Read every `setup()` call of one `setup.py` and require them to agree.
fn parse_setup_py_packaging_roots(
    source: &str,
) -> Result<Vec<String>, PythonImportRootUnknownCause> {
    let tree = parse_python_tree(source).ok_or(PythonImportRootUnknownCause::InvalidSetupSyntax)?;
    let root = tree.root_node();
    if root.has_error() {
        return Err(PythonImportRootUnknownCause::InvalidSetupSyntax);
    }
    let mut readings = Vec::new();
    for (call, bindings) in setup_py_setup_calls(source, root) {
        readings.push(setup_root_arguments(call, source, &bindings).outcome()?);
    }
    let mut readings = readings.into_iter();
    let Some(first) = readings.next() else {
        return Ok(Vec::new());
    };
    if readings.any(|reading| reading != first) {
        return Err(PythonImportRootUnknownCause::DynamicSetupArguments);
    }
    Ok(first
        .into_iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect())
}

#[derive(Clone, Copy)]
enum SetupString<'a> {
    Text(&'a str),
    Unevaluated,
    NotAString,
}
#[derive(Clone, Copy, Debug)]
struct MalformedSetupArgument;
type RootReading = Result<Option<PathBuf>, MalformedSetupArgument>;
#[derive(Default)]
struct SetupRootArguments {
    packages: Option<RootReading>,
    package_dir: Option<RootReading>,
    malformed: bool,
    ambiguous: bool,
    dynamic_packages: bool,
    dynamic_package_dir: bool,
    unsupported_package_dir: bool,
}
impl SetupRootArguments {
    fn root(&self) -> Option<PathBuf> {
        if self.ambiguous {
            return None;
        }
        self.packages.as_ref()?;
        if let Some(directory) = &self.package_dir {
            return directory.as_ref().ok()?.clone();
        }
        self.packages.as_ref()?.as_ref().ok()?.clone()
    }
    /// The root this call declares, `None` when it declares none, or why the
    /// arguments of a recognized call cannot be read statically.
    fn outcome(&self) -> Result<Option<PathBuf>, PythonImportRootUnknownCause> {
        use PythonImportRootUnknownCause::{
            DynamicSetupArguments, InvalidSetupSyntax, UnsupportedPackagingShape,
        };
        if self.malformed {
            return Err(InvalidSetupSyntax);
        }
        for reading in [&self.packages, &self.package_dir].into_iter().flatten() {
            let path = reading.as_ref().map_err(|_| InvalidSetupSyntax)?;
            if path
                .as_ref()
                .is_some_and(|path| invalid_setup_root(&path.to_string_lossy()))
            {
                return Err(InvalidSetupSyntax);
            }
        }
        if self.ambiguous || self.dynamic_package_dir {
            return Err(DynamicSetupArguments);
        }
        if self.unsupported_package_dir {
            return Err(UnsupportedPackagingShape);
        }
        let root = self.root();
        if root.is_none() && self.dynamic_packages {
            return Err(DynamicSetupArguments);
        }
        Ok(root)
    }
}

fn invalid_setup_root(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.contains('\0')
        || text.contains('\u{fffd}')
        || text.starts_with('\\')
        || Path::new(text).is_absolute()
        || Path::new(text).has_root()
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

fn invalid_setup_literal_root(node: Node<'_>, source: &str) -> bool {
    let node = python_unwrap_parenthesized(node);
    matches!(node.kind(), "string" | "concatenated_string")
        && crate::decode_python_string_value(node, source)
            .is_ok_and(|text| invalid_setup_root(&text))
}

fn classify_setup_string<'a>(node: Node<'_>, source: &'a str) -> SetupString<'a> {
    let node = python_unwrap_parenthesized(node);
    let is_bytes = |item: Node<'_>| {
        let mut cursor = item.walk();
        item.children(&mut cursor).any(|part| {
            part.kind() == "string_start"
                && py_node_text(part, source)
                    .chars()
                    .take_while(|c| *c != '\'' && *c != '"')
                    .any(|c| c == 'b' || c == 'B')
        })
    };
    if node.kind() == "string" && is_bytes(node) {
        return SetupString::NotAString;
    }
    if node.kind() == "concatenated_string" {
        let mut cursor = node.walk();
        if node
            .named_children(&mut cursor)
            .any(|child| child.kind() == "string" && is_bytes(child))
        {
            return SetupString::NotAString;
        }
    }
    if let Some(text) = python_plain_string_literal(node, source) {
        return SetupString::Text(text);
    }
    match node.kind() {
        "integer"
        | "float"
        | "true"
        | "false"
        | "none"
        | "ellipsis"
        | "list"
        | "tuple"
        | "set"
        | "dictionary"
        | "list_comprehension"
        | "dictionary_comprehension"
        | "set_comprehension"
        | "generator_expression"
        | "lambda"
        | "not_operator" => SetupString::NotAString,
        "unary_operator"
            if node.child_by_field_name("argument").is_some_and(|child| {
                matches!(
                    python_unwrap_parenthesized(child).kind(),
                    "integer" | "float" | "true" | "false"
                )
            }) =>
        {
            SetupString::NotAString
        }
        _ => SetupString::Unevaluated,
    }
}

fn setup_root_arguments(
    call: Node<'_>,
    source: &str,
    bindings: &HashMap<Vec<String>, String>,
) -> SetupRootArguments {
    let mut result = SetupRootArguments::default();
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return result;
    };
    let mut cursor = arguments.walk();
    let args = arguments
        .named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .collect::<Vec<_>>();
    for argument in args {
        if argument.kind() != "keyword_argument" {
            result.ambiguous = true;
            continue;
        }
        let (Some(name), Some(value)) = (
            argument.child_by_field_name("name"),
            argument.child_by_field_name("value"),
        ) else {
            continue;
        };
        let name = py_node_text(name, source).trim();
        let value = python_unwrap_parenthesized(value);
        if name == "packages" {
            let reading = if value.kind() == "none" {
                Ok(None)
            } else if matches!(value.kind(), "list" | "tuple" | "set") {
                let mut cursor = value.walk();
                let mut count = 0;
                let mut legacy_valid = true;
                let mut malformed = false;
                for node in value
                    .named_children(&mut cursor)
                    .filter(|n| n.kind() != "comment")
                {
                    count += 1;
                    malformed |=
                        matches!(classify_setup_string(node, source), SetupString::NotAString);
                    legacy_valid &= python_plain_string_literal(node, source)
                        .is_some_and(|name| !name.is_empty());
                }
                if malformed {
                    Err(MalformedSetupArgument)
                } else {
                    result.dynamic_packages |= count > 0 && !legacy_valid;
                    Ok((count > 0 && legacy_valid).then(PathBuf::new))
                }
            } else if value.kind() == "call"
                && matches!(
                    setup_py_call_imported_function(value, source, bindings),
                    Some("find_packages" | "find_namespace_packages")
                )
            {
                let mut bad = false;
                let mut valid = true;
                let mut seen_where = false;
                let mut seen_include = false;
                let mut seen_exclude = false;
                let mut positional = 0;
                let mut root: Option<Option<PathBuf>> = None;
                if let Some(args) = value.child_by_field_name("arguments") {
                    let mut cursor = args.walk();
                    for arg in args
                        .named_children(&mut cursor)
                        .filter(|n| n.kind() != "comment")
                    {
                        let slot = if arg.kind() == "keyword_argument" {
                            let name = arg
                                .child_by_field_name("name")
                                .map(|n| py_node_text(n, source).trim());
                            let node = arg.child_by_field_name("value");
                            match name {
                                Some("where") => {
                                    if seen_where {
                                        valid = false;
                                    }
                                    seen_where = true;
                                    node
                                }
                                Some("include") => {
                                    if seen_include {
                                        valid = false;
                                    }
                                    seen_include = true;
                                    None
                                }
                                Some("exclude") => {
                                    if seen_exclude {
                                        valid = false;
                                    }
                                    seen_exclude = true;
                                    None
                                }
                                _ => {
                                    valid = false;
                                    None
                                }
                            }
                        } else if matches!(arg.kind(), "list_splat" | "dictionary_splat") {
                            valid = false;
                            None
                        } else {
                            let number = positional;
                            positional += 1;
                            match number {
                                0 => {
                                    if seen_where {
                                        valid = false;
                                    }
                                    seen_where = true;
                                    Some(arg)
                                }
                                1 => {
                                    if seen_exclude {
                                        valid = false;
                                    }
                                    seen_exclude = true;
                                    None
                                }
                                2 => {
                                    if seen_include {
                                        valid = false;
                                    }
                                    seen_include = true;
                                    None
                                }
                                _ => {
                                    valid = false;
                                    None
                                }
                            }
                        };
                        if let Some(node) = slot {
                            bad |= match classify_setup_string(node, source) {
                                SetupString::Text(text) => {
                                    result.malformed |= invalid_setup_root(text);
                                    false
                                }
                                SetupString::NotAString => true,
                                SetupString::Unevaluated => {
                                    result.malformed |= invalid_setup_literal_root(node, source);
                                    false
                                }
                            };
                            root = Some(
                                python_plain_string_literal(node, source)
                                    .filter(|text| !invalid_setup_root(text))
                                    .map(PathBuf::from),
                            );
                        }
                    }
                } else {
                    valid = false;
                }
                if bad {
                    Err(MalformedSetupArgument)
                } else if valid {
                    let reading = root.unwrap_or_else(|| Some(PathBuf::new()));
                    result.dynamic_packages |= reading.is_none();
                    Ok(reading)
                } else {
                    result.dynamic_packages = true;
                    Ok(None)
                }
            } else if matches!(
                value.kind(),
                "list_comprehension" | "set_comprehension" | "generator_expression"
            ) {
                result.dynamic_packages = true;
                Ok(None)
            } else if matches!(value.kind(), "string" | "concatenated_string") {
                Err(MalformedSetupArgument)
            } else {
                match classify_setup_string(value, source) {
                    SetupString::Text(_) | SetupString::NotAString => Err(MalformedSetupArgument),
                    SetupString::Unevaluated => {
                        result.dynamic_packages = true;
                        Ok(None)
                    }
                }
            };
            if result.packages.is_some() {
                result.ambiguous = true;
                result.malformed |= reading.is_err();
                continue;
            }
            result.packages = Some(reading);
        } else if name == "package_dir" {
            let reading = if value.kind() == "none" {
                Ok(None)
            } else if value.kind() == "dictionary" {
                let mut bad = false;
                let mut cursor = value.walk();
                let mut count = 0;
                let mut legacy_root = None;
                let mut dynamic = false;
                for pair in value
                    .named_children(&mut cursor)
                    .filter(|n| n.kind() != "comment")
                {
                    count += 1;
                    if pair.kind() != "pair" {
                        dynamic = true;
                        continue;
                    }
                    for field in ["key", "value"] {
                        if let Some(node) = pair.child_by_field_name(field) {
                            bad |= match classify_setup_string(node, source) {
                                SetupString::Text(text) => {
                                    result.malformed |=
                                        field == "value" && invalid_setup_root(text);
                                    false
                                }
                                SetupString::NotAString => true,
                                SetupString::Unevaluated => {
                                    dynamic = true;
                                    result.malformed |= field == "value"
                                        && invalid_setup_literal_root(node, source);
                                    false
                                }
                            };
                        }
                    }
                    if let (Some(key), Some(root)) = (
                        pair.child_by_field_name("key")
                            .and_then(|n| python_plain_string_literal(n, source)),
                        pair.child_by_field_name("value")
                            .and_then(|n| python_plain_string_literal(n, source)),
                    ) && key.is_empty()
                        && !invalid_setup_root(root)
                    {
                        legacy_root = Some(PathBuf::from(root));
                    }
                }
                result.dynamic_package_dir |= dynamic;
                result.unsupported_package_dir |=
                    !dynamic && count > 0 && (count > 1 || legacy_root.is_none());
                if bad {
                    Err(MalformedSetupArgument)
                } else if count == 0 {
                    Ok(Some(PathBuf::new()))
                } else if count == 1 {
                    Ok(legacy_root)
                } else {
                    Ok(None)
                }
            } else if value.kind() == "dictionary_comprehension" {
                result.dynamic_package_dir = true;
                Ok(None)
            } else if matches!(value.kind(), "string" | "concatenated_string") {
                Err(MalformedSetupArgument)
            } else {
                match classify_setup_string(value, source) {
                    SetupString::Text(_) | SetupString::NotAString => Err(MalformedSetupArgument),
                    SetupString::Unevaluated => {
                        result.dynamic_package_dir = true;
                        Ok(None)
                    }
                }
            };
            if result.package_dir.is_some() {
                result.ambiguous = true;
                result.malformed |= reading.is_err();
                continue;
            }
            result.package_dir = Some(reading);
        }
    }
    result
}

/// Look up `path` in a parsed `pyproject.toml`: `None` when a key is absent,
/// `InvalidTomlShape` when an intermediate value is not a table.
fn pyproject_entry<'a>(
    document: &'a toml::Value,
    path: &[&str],
) -> Result<Option<&'a toml::Value>, PythonImportRootUnknownCause> {
    let mut node = document;
    for key in path {
        let table = node
            .as_table()
            .ok_or(PythonImportRootUnknownCause::InvalidTomlShape)?;
        let Some(next) = table.get(*key) else {
            return Ok(None);
        };
        node = next;
    }
    Ok(Some(node))
}

/// A manifest-relative path in lexical normal form (`"."`, `""` and `"./src/"`
/// become `""` and `"src"`). Relative parent components are retained when
/// they cannot be cancelled; the workspace boundary is checked after joining.
fn normalize_pyproject_rel_path(text: &str) -> Result<PathBuf, PythonImportRootUnknownCause> {
    use std::path::Component;
    if invalid_setup_root(text) {
        return Err(PythonImportRootUnknownCause::InvalidTomlShape);
    }
    let mut normalized = PathBuf::new();
    for component in Path::new(text).components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    normalized.pop();
                } else {
                    normalized.push("..");
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(PythonImportRootUnknownCause::InvalidTomlShape);
            }
        }
    }
    Ok(normalized)
}

fn pyproject_rel_path(value: &toml::Value) -> Result<PathBuf, PythonImportRootUnknownCause> {
    normalize_pyproject_rel_path(
        value
            .as_str()
            .ok_or(PythonImportRootUnknownCause::InvalidTomlShape)?,
    )
}

/// Parse the statically supported setuptools root declarations.
fn parse_pyproject_packaging_roots(
    source: &str,
) -> Result<Vec<String>, PythonImportRootUnknownCause> {
    let document: toml::Value = source
        .parse()
        .map_err(|_| PythonImportRootUnknownCause::InvalidToml)?;
    let where_roots = setuptools_where_roots(&document)?;
    let directory = setuptools_package_dir_root(&document)?;
    let Some(directory) = directory else {
        return Ok(where_roots);
    };
    if where_roots
        .iter()
        .any(|entry| normalize_pyproject_rel_path(entry).ok().as_ref() != Some(&directory))
    {
        return Err(PythonImportRootUnknownCause::UnsupportedPackagingShape);
    }
    Ok(vec![if directory.as_os_str().is_empty() {
        ".".to_owned()
    } else {
        path_components(&directory).join("/")
    }])
}

fn setuptools_where_roots(
    document: &toml::Value,
) -> Result<Vec<String>, PythonImportRootUnknownCause> {
    let mut node = document;
    for key in ["tool", "setuptools", "packages", "find", "where"] {
        let table = node
            .as_table()
            .ok_or(PythonImportRootUnknownCause::InvalidTomlShape)?;
        let Some(next) = table.get(key) else {
            return Ok(Vec::new());
        };
        node = next;
        if key == "packages"
            && let Some(packages) = node.as_array()
        {
            if packages.iter().any(|value| value.as_str().is_none()) {
                return Err(PythonImportRootUnknownCause::InvalidTomlShape);
            }
            return Ok(Vec::new());
        }
    }
    node.as_array()
        .ok_or(PythonImportRootUnknownCause::InvalidTomlShape)?
        .iter()
        .map(|value| {
            value
                .as_str()
                .filter(|text| !text.contains('\0'))
                .map(str::to_owned)
                .ok_or(PythonImportRootUnknownCause::InvalidTomlShape)
        })
        .collect()
}

/// `tool.setuptools.package-dir`: only the `"" = root` mapping is one static
/// root; a mapping for a named package is a different arrangement.
fn setuptools_package_dir_root(
    document: &toml::Value,
) -> Result<Option<PathBuf>, PythonImportRootUnknownCause> {
    let Some(value) = pyproject_entry(document, &["tool", "setuptools", "package-dir"])? else {
        return Ok(None);
    };
    let table = value
        .as_table()
        .ok_or(PythonImportRootUnknownCause::InvalidTomlShape)?;
    let mut root = None;
    let mut named_package = false;
    for (key, value) in table {
        let path = pyproject_rel_path(value)?;
        if key.is_empty() {
            root = Some(path);
        } else {
            named_package = true;
        }
    }
    if named_package {
        return Err(PythonImportRootUnknownCause::UnsupportedPackagingShape);
    }
    Ok(root)
}

fn python_package_components_for_file(file: &ProjectFile, import_root_rel: &Path) -> Vec<String> {
    let Some(parent_rel) = file.rel_path().parent() else {
        return Vec::new();
    };
    let relative_package = parent_rel
        .strip_prefix(import_root_rel)
        .expect("a Python import root is a prefix of the paths it names modules for");
    path_components(relative_package)
}

/// Packaging inputs retained by the analyzer and selected by environment staging.
pub const PYTHON_CONFIGURATION_INPUT_NAMES: [&str; 3] = [
    PYTHON_MANIFEST_NAMES[0],
    PYTHON_MANIFEST_NAMES[1],
    PYTHON_PACKAGE_MARKER_NAMES[0],
];

/// Packaging manifests that can declare a Python import root, nearest first
/// within a directory.
pub const PYTHON_MANIFEST_NAMES: [&str; 2] = ["pyproject.toml", "setup.py"];

/// Files whose presence marks a directory as a package.
pub const PYTHON_PACKAGE_MARKER_NAMES: [&str; 1] = ["__init__.py"];

/// The directory the package a repeated spelling starts from has to add to its
/// own `__path__` for `source_root_rel` to be a root the specifier is written
/// against, or `None` when the specifier does not spell that root's own path
/// again at its head (#3506).
///
/// A packaging declaration states where a project's packages begin, so a
/// shorter spelling below it normally names a different arrangement of the same
/// directories rather than the module: `otherpkg/vendor/api.py` under
/// `where = ["."]` is `otherpkg.vendor.api`, and `vendor.api`, whose implied
/// root is `otherpkg`, is not another name for it. The double-nested
/// distribution directory is the one shape a declaration leaves open, because
/// the specifier writes the implied root's own path again before the module's
/// path: from `rtdetr_pose/`, `rtdetr_pose.config` names `config.py` in the
/// same-named package that directory holds, the file the workspace indexes as
/// `rtdetr_pose.rtdetr_pose.config`.
///
/// The shape is a naming question only, and it is not evidence that the import
/// works. The interpreter finds the module through the package the specifier
/// starts from -- `rtdetr_pose/__init__.py` -- and only that package's own
/// statement that `rtdetr_pose/rtdetr_pose` is on its search path makes the
/// shorter spelling name the file. The repeated directory name and the empty
/// markers that make the directories packages state nothing on their own, so
/// this returns the directory such a statement has to name, relative to the
/// project root, and the snapshot decides whether the marker states it.
pub(crate) fn python_repeated_root_extension_dir(
    file: &ProjectFile,
    source_root_rel: &Path,
    declared_root_rel: &Path,
) -> Option<PathBuf> {
    let implied_rel = source_root_rel.strip_prefix(declared_root_rel).ok()?;
    let implied = path_components(implied_rel);
    if implied.is_empty()
        || !python_module_components_from_root(file, source_root_rel).starts_with(&implied)
    {
        return None;
    }
    Some(source_root_rel.join(implied_rel))
}

/// Interpret a legacy setuptools root statically, without executing setup.py.
/// A direct top-level call to an imported setuptools or distutils.core setup
/// binding must supply packages. A literal package_dir establishes the root;
/// otherwise packages must be a nonempty literal collection or supported
/// discovery call. Unsupported shapes and shadowed imports declare no root.
#[cfg(test)]
fn parse_setuptools_setup_py_import_root(source: &str) -> Option<PathBuf> {
    parse_setup_py_packaging_roots(source)
        .ok()?
        .into_iter()
        .next()
        .map(PathBuf::from)
}

/// Read a setuptools declaration from a selected source snapshot.
pub fn setuptools_setup_py_python_requires_from_source(source: &str) -> Option<String> {
    let tree = parse_python_tree(source)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut requirement: Option<String> = None;
    for (call, _) in setup_py_setup_calls(source, root) {
        let Some(arguments) = call.child_by_field_name("arguments") else {
            continue;
        };
        if arguments.kind() != "argument_list" {
            continue;
        }
        let mut cursor = arguments.walk();
        for argument in arguments.named_children(&mut cursor) {
            if argument.kind() != "keyword_argument" {
                continue;
            }
            let Some(name) = argument.child_by_field_name("name") else {
                continue;
            };
            if py_node_text(name, source).trim() != "python_requires" {
                continue;
            }
            let value = argument.child_by_field_name("value")?;
            let declared = python_plain_string_literal(value, source)?.to_owned();
            if requirement
                .replace(declared.clone())
                .is_some_and(|previous| previous != declared)
            {
                return None;
            }
        }
    }
    requirement
}

/// One supported setuptools keyword, with its original AST range. Unknown
/// expressions remain `None`; this function never executes the script.
#[derive(Debug, Clone)]
pub struct SetuptoolsLiteralArgument {
    pub name: String,
    pub value: Option<SetuptoolsLiteralValue>,
    pub byte_range: std::ops::Range<usize>,
    pub call_index: usize,
}

#[derive(Debug, Clone)]
pub enum SetuptoolsLiteralValue {
    String(String),
    Strings(Vec<String>),
    Extras(Vec<(String, Vec<String>)>),
}

pub fn setuptools_setup_py_literal_arguments(
    source: &str,
) -> Option<Vec<SetuptoolsLiteralArgument>> {
    let tree = parse_python_tree(source)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let mut output = Vec::new();
    for (call_index, (call, _)) in setup_py_setup_calls(source, root).into_iter().enumerate() {
        let arguments = call.child_by_field_name("arguments")?;
        let mut cursor = arguments.walk();
        for argument in arguments.named_children(&mut cursor) {
            if argument.kind() == "dictionary_splat" {
                output.push(SetuptoolsLiteralArgument {
                    name: "**kwargs".to_owned(),
                    value: None,
                    byte_range: argument.byte_range(),
                    call_index,
                });
                continue;
            }
            if argument.kind() != "keyword_argument" {
                continue;
            }
            let name = py_node_text(argument.child_by_field_name("name")?, source).to_owned();
            let node = argument.child_by_field_name("value")?;
            let value = match name.as_str() {
                "name" | "version" | "python_requires" => python_plain_string_literal(node, source)
                    .map(|value| SetuptoolsLiteralValue::String(value.to_owned())),
                "install_requires" | "setup_requires" | "tests_require" => {
                    setuptools_literal_strings(node, source).map(SetuptoolsLiteralValue::Strings)
                }
                "extras_require" => {
                    let mut entries = Vec::new();
                    let mut cursor = node.walk();
                    let mut complete = node.kind() == "dictionary";
                    for pair in node.named_children(&mut cursor) {
                        let entry = pair
                            .child_by_field_name("key")
                            .and_then(|key| python_plain_string_literal(key, source))
                            .zip(
                                pair.child_by_field_name("value")
                                    .and_then(|value| setuptools_literal_strings(value, source)),
                            );
                        if let Some((key, values)) = entry {
                            entries.push((key.to_owned(), values));
                        } else {
                            complete = false;
                        }
                    }
                    complete.then_some(SetuptoolsLiteralValue::Extras(entries))
                }
                _ => continue,
            };
            output.push(SetuptoolsLiteralArgument {
                name,
                value,
                byte_range: node.byte_range(),
                call_index,
            });
        }
    }
    Some(output)
}

fn setuptools_literal_strings(node: Node<'_>, source: &str) -> Option<Vec<String>> {
    if !matches!(node.kind(), "list" | "tuple") {
        return None;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| child.kind() != "comment")
        .map(|child| python_plain_string_literal(child, source).map(str::to_owned))
        .collect()
}

/// Every top-level call to an imported setuptools `setup` binding, paired with
/// the import bindings that were live where the call appears.
///
/// The walk tracks bindings across the module's top-level statements, so a name
/// a later statement rebinds stops being read as setuptools' `setup`. It does
/// not enter function, class, or lambda bodies: a call there is conditional on
/// something this reader does not evaluate.
fn setup_py_setup_calls<'tree>(
    source: &str,
    root: Node<'tree>,
) -> Vec<(Node<'tree>, HashMap<Vec<String>, String>)> {
    let mut setup_bindings: HashMap<Vec<String>, String> = HashMap::default();
    let mut calls = Vec::new();
    let mut cursor = root.walk();

    for statement in root.named_children(&mut cursor) {
        if matches!(
            statement.kind(),
            "import_statement" | "import_from_statement"
        ) {
            for binding in setup_py_bound_names(statement, source) {
                setup_bindings.retain(|path, _| path.first() != Some(&binding));
            }
            for import in python_import_infos_from_node(statement, source) {
                if import.is_wildcard {
                    setup_bindings.clear();
                    continue;
                }
                let Some(path) = import.path else { continue };
                let segments = path.segments.iter().map(String::as_str).collect::<Vec<_>>();
                match path.kind {
                    Some(StructuredImportPathKind::ImportFrom) => {
                        let function_name = match segments.as_slice() {
                            ["setuptools", "setup"] | ["distutils", "core", "setup"] => "setup",
                            ["setuptools", "find_packages"] => "find_packages",
                            ["setuptools", "find_namespace_packages"] => "find_namespace_packages",
                            _ => continue,
                        };
                        setup_bindings.insert(
                            vec![import.identifier.expect("imported function binds a name")],
                            function_name.to_string(),
                        );
                    }
                    Some(StructuredImportPathKind::Namespace) => {
                        let function_names = match segments.as_slice() {
                            ["setuptools"] => {
                                ["setup", "find_packages", "find_namespace_packages"].as_slice()
                            }
                            ["distutils", "core"] => ["setup"].as_slice(),
                            _ => continue,
                        };
                        let binding_prefix = import
                            .alias
                            .map(|alias| vec![alias])
                            .unwrap_or_else(|| path.segments.clone());
                        for function_name in function_names {
                            let mut callable = binding_prefix.clone();
                            callable.push((*function_name).to_string());
                            setup_bindings.insert(callable, (*function_name).to_string());
                        }
                    }
                    _ => continue,
                }
            }
            continue;
        }

        if statement.kind() == "expression_statement"
            && statement.named_child_count() == 1
            && let Some(call) = statement.named_child(0)
            && call.kind() == "call"
            && setup_py_call_imported_function(call, source, &setup_bindings)
                .is_some_and(|function| function == "setup")
        {
            calls.push((call, setup_bindings.clone()));
        }

        for binding in setup_py_bound_names(statement, source) {
            setup_bindings.retain(|path, _| path.first() != Some(&binding));
        }
    }
    calls
}

/// Return names that a top-level statement binds in the module scope.
///
/// The walk is iterative and does not enter function, class, or lambda bodies.
/// Bindings in control-flow statements still invalidate an imported setup name:
/// their execution is conditional, so retaining the import would overclaim its
/// identity at a later top-level call.
fn setup_py_bound_names(statement: Node<'_>, source: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut pending = vec![statement];
    while let Some(node) = pending.pop() {
        for binding in python_direct_scope_bindings_bounded(node, source, || true)
            .expect("unbounded setup.py binding walk")
        {
            let name = py_node_text(binding.declaration, source).trim();
            if !name.is_empty() {
                names.push(name.to_string());
            }
        }
        let excluded_body = matches!(
            node.kind(),
            "function_definition" | "class_definition" | "lambda"
        )
        .then(|| node.child_by_field_name("body").map(|body| body.id()))
        .flatten();
        let mut cursor = node.walk();
        pending.extend(
            node.named_children(&mut cursor)
                .filter(|child| Some(child.id()) != excluded_body),
        );
    }
    names
}

fn setup_py_call_imported_function<'a>(
    call: Node<'_>,
    source: &str,
    setup_bindings: &'a HashMap<Vec<String>, String>,
) -> Option<&'a str> {
    let mut function = call.child_by_field_name("function")?;
    let mut path = Vec::new();
    while function.kind() == "attribute" {
        let attribute = function.child_by_field_name("attribute")?;
        path.push(py_node_text(attribute, source).to_string());
        let object = function.child_by_field_name("object")?;
        function = object;
    }
    if function.kind() != "identifier" {
        return None;
    }
    path.push(py_node_text(function, source).to_string());
    path.reverse();
    setup_bindings.get(&path).map(String::as_str)
}

fn path_components(path: &Path) -> Vec<String> {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy().to_string())
        .filter(|component| !component.is_empty())
        .collect()
}

pub fn python_is_decorated_function_boundary(node: Node<'_>) -> bool {
    if node.kind() != "decorated_definition" {
        return false;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|child| child.kind() == "function_definition")
}

fn scope_global_names(node: Node<'_>, source: &str) -> Rc<HashSet<String>> {
    let inventory = PythonLexicalScopeInventory::collect_bounded(node, source, [], || true)
        .expect("unbounded directive inventory");
    Rc::new(inventory.global_names().map(str::to_owned).collect())
}

#[derive(Clone)]
pub struct Scope {
    kind: ScopeKind,
    path: String,
    /// The structured qualified name matching `path`. Tracked independently of
    /// whether this scope level was actually `capture`d as a `CodeUnit`, so a
    /// nested class/function that IS captured can always extend an ancestor's
    /// `fq` even when an intermediate scope level (e.g. a non-captured nested
    /// function) has no `code_unit` of its own to read `.fq()` from.
    fq: FqName,
    code_unit: Option<CodeUnit>,
    method_receiver: Option<MethodReceiver>,
    // Frames share one scope inventory rather than copying directive names.
    globals: Rc<HashSet<String>>,
}

/// The parameter that holds the object an undecorated method is called on.
#[derive(Clone)]
struct MethodReceiver {
    name: String,
    stability: PythonReceiverStability,
    /// False when the parameter holds the class. A write through it still
    /// declares the member, but gives an instance no value of its own.
    holds_instance: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    Class,
    Function,
}

fn is_python_trivia(node: Node<'_>) -> bool {
    matches!(node.kind(), "comment" | "line_continuation")
}

fn python_body_skip(node: Node<'_>, _body: Node<'_>) -> bool {
    is_python_trivia(node)
        || matches!(
            node.kind(),
            "string_content" | "string_start" | "string_end"
        )
}

fn python_string_has_interpolation(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|child| child.kind() == "interpolation")
}

fn python_body_atomic(node: Node<'_>, parent_is_concatenated: bool) -> bool {
    match node.kind() {
        "string" => !parent_is_concatenated && !python_string_has_interpolation(node),
        "concatenated_string" => {
            let mut cursor = node.walk();
            let interpolated = node
                .named_children(&mut cursor)
                .any(|child| child.kind() == "string" && python_string_has_interpolation(child));
            !interpolated
        }
        _ => false,
    }
}

pub struct PythonVisitor<'source, 'parsed, 'structural>
where
    'source: 'structural,
{
    pub file: &'parsed ProjectFile,
    pub source: &'source str,
    pub package_name: &'parsed str,
    module_fq: &'parsed FqName,
    pub parsed: &'parsed mut ParsedFile,
    pub module: Option<CodeUnit>,
    overload_decorators: PythonOverloadDecoratorBindings,
    final_dispatch: crate::syntax::PythonFinalDispatch<'structural, 'source>,
    source_facts: PrimarySourceFactCollector<'source>,
    structural: StructuralFactCollector<'structural, 'structural>,
    structural_kinds: &'structural CompiledKinds,
    call_site_context: &'structural CallSiteContext,
    structural_parents: Vec<Option<u32>>,
    source_imports: Vec<SourceImportFact>,
    generic_imports: Vec<SourceImportId>,
    source_declaration_units: Vec<(SourceDeclarationId, CodeUnit)>,
    receiver_field_owners: HashMap<CodeUnit, (SourceDeclarationId, CodeUnit)>,
    receiver_field_witnesses: crate::resolution::ReceiverFieldWrites,
    // Source links can outlive the indexed unit when an enclosing class is replaced.
    // This membership belongs only to the current file walk.
    source_declaration_unit_keys: HashSet<CodeUnit>,
    python_source_facts: PythonSourceFacts,
    python_callable_return_by_node: HashMap<usize, usize>,
    overload_metadata: Vec<(CodeUnit, usize, Vec<PythonOverloadDecoratorName>)>,
    body_counts: brokk_bifrost_core::analyzer::tree_walk::ActiveBodyCounts<'structural>,
}

struct PythonFrame<'tree> {
    node: Node<'tree>,
    parent_is_concatenated: bool,
    scope: Vec<Scope>,
    module_control_depth: usize,
    declaration: bool,
    wrapper: Option<Node<'tree>>,
    lexical_scopes: Vec<Node<'tree>>,
}

enum PythonWork<'tree> {
    Enter(PythonFrame<'tree>),
    Exit(Node<'tree>),
}

struct DeclarationChildren<'tree> {
    body: Option<(Node<'tree>, Vec<Scope>)>,
    container_scope: Option<Vec<Scope>>,
    container_depth: usize,
}

impl<'source, 'parsed, 'structural> PythonVisitor<'source, 'parsed, 'structural>
where
    'source: 'structural,
{
    pub fn visit_container(
        &mut self,
        node: Node<'structural>,
        scope: &[Scope],
        module_control_depth: usize,
    ) {
        let mut stack = vec![PythonWork::Enter(PythonFrame {
            node,
            parent_is_concatenated: false,
            scope: scope.to_vec(),
            module_control_depth,
            declaration: true,
            wrapper: None,
            lexical_scopes: Vec::new(),
        })];
        while let Some(work) = stack.pop() {
            let PythonWork::Enter(frame) = work else {
                let PythonWork::Exit(node) = work else {
                    unreachable!()
                };
                self.body_counts
                    .exit_node(node, &mut self.parsed.body_normalized_token_counts);
                self.structural_parents
                    .pop()
                    .expect("Python structural parent stack must balance");
                continue;
            };
            self.body_counts.enter_node(
                frame.node,
                self.source,
                python_body_skip,
                python_body_atomic(frame.node, frame.parent_is_concatenated),
            );
            let structural_parent = self.structural_parents.last().copied().flatten();
            let structural_id = self.admit_structural(frame.node, structural_parent);
            self.structural_parents
                .push(structural_id.or(structural_parent));

            if frame.node.kind() == "identifier" {
                let text = py_node_text(frame.node, self.source).trim();
                if !text.is_empty() {
                    self.parsed.type_identifiers.insert(text.to_string());
                }
            }

            if frame.node.kind() == "function_definition" {
                self.capture_function_return_fact(frame.node, frame.wrapper);
            }

            if matches!(
                frame.node.kind(),
                "import_statement" | "import_from_statement"
            ) {
                self.visit_import_statement(frame.node, &frame.lexical_scopes);
            }

            let declaration_children = if frame.declaration {
                self.visit_statement(
                    frame.node,
                    &frame.scope,
                    frame.module_control_depth,
                    frame.wrapper,
                )
            } else {
                DeclarationChildren {
                    body: None,
                    container_scope: None,
                    container_depth: frame.module_control_depth,
                }
            };

            let mut children = Vec::new();
            let mut cursor = frame.node.walk();
            let mut push_named = |child: Node<'structural>| {
                let mut child_scope = frame.scope.clone();
                let mut declaration = false;
                let mut wrapper = None;
                let mut child_depth = frame.module_control_depth;

                if let Some((body, scope)) = &declaration_children.body
                    && child.id() == body.id()
                {
                    declaration = true;
                    child_scope = scope.clone();
                } else if let Some(scope) = &declaration_children.container_scope {
                    declaration = true;
                    child_scope = scope.clone();
                    child_depth = declaration_children.container_depth;
                } else if frame.declaration
                    && frame.node.kind() == "decorated_definition"
                    && matches!(child.kind(), "class_definition" | "function_definition")
                {
                    // The wrapper owns the source range, while its concrete
                    // definition owns the declaration semantics.
                    declaration = true;
                    wrapper = Some(frame.node);
                }

                let mut lexical_scopes = frame.lexical_scopes.clone();
                if matches!(
                    frame.node.kind(),
                    "class_definition" | "function_definition" | "lambda"
                ) {
                    lexical_scopes.push(frame.node);
                }
                children.push(PythonFrame {
                    node: child,
                    parent_is_concatenated: frame.node.kind() == "concatenated_string",
                    scope: child_scope,
                    module_control_depth: child_depth,
                    declaration,
                    wrapper,
                    lexical_scopes,
                });
            };
            if self.body_counts.has_active() {
                for child in frame.node.children(&mut cursor) {
                    if child.is_named() {
                        push_named(child);
                    } else {
                        self.body_counts.visit_anonymous(
                            child,
                            self.source,
                            python_body_skip,
                            |node| python_body_atomic(node, false),
                        );
                    }
                }
            } else {
                for child in frame.node.named_children(&mut cursor) {
                    push_named(child);
                }
            }

            stack.push(PythonWork::Exit(frame.node));
            stack.extend(children.into_iter().rev().map(PythonWork::Enter));
        }
    }

    fn admit_structural(&mut self, node: Node<'structural>, parent: Option<u32>) -> Option<u32> {
        if !node.is_named() {
            return parent;
        }
        let Some(raw_kind) = self.structural_kinds.kind_of(&node) else {
            return parent;
        };
        if !PYTHON_STRUCTURAL_SPEC.should_extract(node, raw_kind) {
            return parent;
        }
        let kind = PYTHON_STRUCTURAL_SPEC.refine_kind(
            node,
            raw_kind,
            parent.map(|id| self.structural.normalized_kind(id)),
            self.source,
            self.call_site_context,
        );
        let fact_id = self
            .structural
            .enter(node, kind, parent, &mut self.source_facts)
            .expect("Python structural fact collection must remain unbounded");
        let mut sink = self.structural.role_sink(&mut self.source_facts);
        PYTHON_STRUCTURAL_SPEC.extract(node, kind, &mut sink);
        let parts = sink.into_parts();
        self.structural
            .accept_roles(fact_id, parts)
            .expect("Python structural role collection must remain unbounded");
        Some(fact_id)
    }

    fn replace_source_declaration(
        &mut self,
        declaration_node: Node<'_>,
        name_node: Option<Node<'_>>,
        unit: CodeUnit,
        metadata_ordinal: Option<usize>,
    ) -> SourceDeclarationId {
        self.source_declaration_units
            .retain(|(_, existing)| existing != &unit);
        self.parsed
            .source_declaration_metadata
            .retain(|link| link.unit != unit);
        self.record_source_declaration(declaration_node, name_node, unit, metadata_ordinal)
    }

    fn record_source_declaration(
        &mut self,
        declaration_node: Node<'_>,
        name_node: Option<Node<'_>>,
        unit: CodeUnit,
        metadata_ordinal: Option<usize>,
    ) -> SourceDeclarationId {
        let declaration = self.source_facts.declare_node(declaration_node, name_node);
        self.link_source_declaration(declaration, unit, metadata_ordinal);
        declaration
    }

    fn capture_function_return_fact<'tree>(
        &mut self,
        node: Node<'tree>,
        wrapper: Option<Node<'tree>>,
    ) {
        let declaration_node = wrapper
            .or_else(|| {
                node.parent()
                    .filter(|parent| parent.kind() == "decorated_definition")
            })
            .unwrap_or(node);
        let declaration = self
            .source_facts
            .declare_node(declaration_node, node.child_by_field_name("name"));
        let return_annotation = node
            .child_by_field_name("return_type")
            .map(|annotation| self.source_facts.intern_node(annotation));
        let annotation_references = node
            .child_by_field_name("return_type")
            .map(|annotation| {
                python_annotation_references(annotation, self.source, &mut self.source_facts)
            })
            .unwrap_or_default();
        let runtime_type = node
            .child_by_field_name("return_type")
            .and_then(|annotation| python_return_type_identity(annotation, self.source));
        let fact_index = self.python_source_facts.callable_returns.len();
        self.python_source_facts
            .callable_returns
            .push(PythonCallableReturnFact {
                declaration,
                return_annotation,
                annotation_references,
                runtime_type,
            });
        assert!(
            self.python_callable_return_by_node
                .insert(node.id(), fact_index)
                .is_none(),
            "each Python function definition must have one callable return fact"
        );
    }

    fn link_source_declaration(
        &mut self,
        declaration: SourceDeclarationId,
        unit: CodeUnit,
        metadata_ordinal: Option<usize>,
    ) {
        self.source_declaration_unit_keys.insert(unit.clone());
        self.source_declaration_units
            .push((declaration, unit.clone()));
        if let Some(metadata_ordinal) = metadata_ordinal {
            self.parsed
                .source_declaration_metadata
                .push(SourceDeclarationMetadataLink {
                    declaration,
                    unit,
                    metadata_ordinal,
                });
        }
    }

    fn visit_statement<'tree: 'structural>(
        &mut self,
        node: Node<'tree>,
        scope: &[Scope],
        module_control_depth: usize,
        wrapper: Option<Node<'tree>>,
    ) -> DeclarationChildren<'tree> {
        match node.kind() {
            "decorated_definition" => DeclarationChildren {
                body: None,
                container_scope: None,
                container_depth: module_control_depth,
            },
            "class_definition" | "function_definition" => {
                self.visit_definition(node, wrapper, scope, module_control_depth)
            }
            "expression_statement" => {
                self.visit_expression_statement(node, scope, module_control_depth);
                DeclarationChildren {
                    body: None,
                    container_scope: None,
                    container_depth: module_control_depth,
                }
            }
            "type_alias_statement" => {
                for binding in python_direct_scope_bindings_bounded(node, self.source, || true)
                    .expect("unbounded alias binding collection")
                {
                    self.visit_named_value(
                        node,
                        binding.declaration,
                        scope,
                        module_control_depth,
                        CodeUnitType::Class,
                    );
                }
                DeclarationChildren {
                    body: None,
                    container_scope: None,
                    container_depth: module_control_depth,
                }
            }
            "import_statement" | "import_from_statement" => DeclarationChildren {
                body: None,
                container_scope: None,
                container_depth: module_control_depth,
            },
            "if_statement" | "try_statement" | "with_statement" | "for_statement"
            | "while_statement" => {
                let next_depth = if scope.is_empty() {
                    module_control_depth + 1
                } else {
                    module_control_depth
                };
                DeclarationChildren {
                    body: None,
                    container_scope: Some(scope.to_vec()),
                    container_depth: next_depth,
                }
            }
            "elif_clause" | "else_clause" | "except_clause" | "finally_clause" => {
                DeclarationChildren {
                    body: None,
                    container_scope: Some(scope.to_vec()),
                    container_depth: module_control_depth,
                }
            }
            "block" | "module" => DeclarationChildren {
                body: None,
                container_scope: Some(scope.to_vec()),
                container_depth: module_control_depth,
            },
            _ => DeclarationChildren {
                body: None,
                container_scope: None,
                container_depth: module_control_depth,
            },
        }
    }

    fn visit_definition<'tree: 'structural>(
        &mut self,
        definition: Node<'tree>,
        wrapper: Option<Node<'tree>>,
        scope: &[Scope],
        module_control_depth: usize,
    ) -> DeclarationChildren<'tree> {
        match definition.kind() {
            "class_definition" => self.visit_class_definition(
                definition,
                wrapper.unwrap_or(definition),
                scope,
                module_control_depth,
            ),
            "function_definition" => self.visit_function_definition(
                definition,
                wrapper.unwrap_or(definition),
                scope,
                module_control_depth,
            ),
            _ => DeclarationChildren {
                body: None,
                container_scope: None,
                container_depth: module_control_depth,
            },
        }
    }

    fn visit_class_definition<'tree>(
        &mut self,
        node: Node<'tree>,
        range_node: Node<'tree>,
        scope: &[Scope],
        module_control_depth: usize,
    ) -> DeclarationChildren<'tree> {
        let Some(name_node) = node.child_by_field_name("name") else {
            return DeclarationChildren {
                body: None,
                container_scope: None,
                container_depth: module_control_depth,
            };
        };
        let name = py_node_text(name_node, self.source).trim();
        if name.is_empty() {
            return DeclarationChildren {
                body: None,
                container_scope: None,
                container_depth: module_control_depth,
            };
        }

        let capture = !scope.is_empty() || module_control_depth <= 1;

        let short_name = scope
            .last()
            .map(|parent| format!("{}${name}", parent.path))
            .unwrap_or_else(|| name.to_string());
        // A nested class (any parent scope, Class or Function) is always joined
        // with a literal `$` in the legacy convention above, which is exactly
        // what `SegmentKind::Nested` renders regardless of the preceding
        // segment's kind; a top-level class has no parent and is a plain `Type`
        // hanging off the module-path `Package` chain.
        let fq = match scope.last() {
            Some(parent) => parent
                .fq
                .clone()
                .with_pushed(segment_interner().intern(name, SegmentKind::Nested)),
            None => self
                .module_fq
                .clone()
                .with_pushed(segment_interner().intern(name, SegmentKind::Type)),
        };
        let code_unit = CodeUnit::new_fq(
            self.file.clone(),
            CodeUnitType::Class,
            self.package_name.to_string(),
            short_name.clone(),
            fq.clone(),
        );
        if capture {
            self.parsed
                .replace_code_unit(code_unit.clone(), range_node, self.source, None, None);
            self.parsed.add_signature(
                code_unit.clone(),
                python_class_signature(range_node, self.source),
            );
            if let Some(module) = &self.module
                && scope.is_empty()
            {
                self.parsed.add_child(module.clone(), code_unit.clone());
            }
            if let Some(parent) = scope.last()
                && let Some(parent_cu) = &parent.code_unit
            {
                self.parsed.add_child(parent_cu.clone(), code_unit.clone());
            }
            self.parsed.set_raw_supertypes(
                code_unit.clone(),
                extract_python_supertypes(node, self.source),
            );
            self.replace_source_declaration(range_node, Some(name_node), code_unit.clone(), None);
        }

        let mut next_scope = scope.to_vec();
        if capture {
            next_scope.push(Scope {
                kind: ScopeKind::Class,
                path: short_name,
                fq,
                code_unit: Some(code_unit),
                method_receiver: None,
                globals: scope_global_names(node, self.source),
            });
        }
        DeclarationChildren {
            body: node
                .child_by_field_name("body")
                .map(|body| (body, next_scope)),
            container_scope: None,
            container_depth: module_control_depth,
        }
    }

    fn visit_function_definition<'tree: 'structural>(
        &mut self,
        node: Node<'tree>,
        range_node: Node<'tree>,
        scope: &[Scope],
        module_control_depth: usize,
    ) -> DeclarationChildren<'tree> {
        let Some(name_node) = node.child_by_field_name("name") else {
            return DeclarationChildren {
                body: None,
                container_scope: None,
                container_depth: module_control_depth,
            };
        };
        let name = py_node_text(name_node, self.source).trim();
        if name.is_empty() {
            return DeclarationChildren {
                body: None,
                container_scope: None,
                container_depth: module_control_depth,
            };
        }

        // Only the shapes a reviewed summary can name are declarations: a
        // function written at module level (at most one control level deep, so
        // a `def` under `if TYPE_CHECKING:` still counts) or directly in a
        // class body. A function nested inside another function's body is a
        // local binding of its enclosing function, not a member of any owner,
        // so it mints no declaration and no procedure key; `@x.setter` is a
        // write into its class's attribute rather than a callable member.
        let property_accessor = python_property_accessor(range_node, self.source);
        let short_name = if let Some(parent) = scope.last() {
            match parent.kind {
                ScopeKind::Class => format!("{}.{}", parent.path, name),
                ScopeKind::Function => format!("{}${name}", parent.path),
            }
        } else {
            name.to_string()
        };
        // Mirrors `short_name` above segment-for-segment: a method owned
        // directly by a class joins with `.` (`Member`), while a function
        // nested under another function is a local/closure and joins with the
        // literal `$` that `SegmentKind::Nested` renders.
        let fq = if let Some(parent) = scope.last() {
            match parent.kind {
                ScopeKind::Class => parent
                    .fq
                    .clone()
                    .with_pushed(segment_interner().intern(name, SegmentKind::Member)),
                ScopeKind::Function => parent
                    .fq
                    .clone()
                    .with_pushed(segment_interner().intern(name, SegmentKind::Nested)),
            }
        } else {
            self.module_fq
                .clone()
                .with_pushed(segment_interner().intern(name, SegmentKind::Member))
        };

        let property_field = property_accessor
            .and_then(|_| scope.last())
            .filter(|parent| parent.kind == ScopeKind::Class)
            .and_then(|parent| parent.code_unit.as_ref())
            .and_then(|owner| self.parsed.children.get(owner))
            .and_then(|children| {
                children
                    .iter()
                    .rev()
                    .find(|unit| unit.is_field() && unit.fq() == &fq)
            })
            .cloned();
        // An unrelated user decorator named getter still declares a function.
        // Setter/deleter admission keeps the existing exclusion when no field
        // is available to link.
        let capture = property_field.is_none()
            && !matches!(property_accessor, Some("setter" | "deleter"))
            && ((scope.is_empty() && module_control_depth <= 1)
                || scope
                    .last()
                    .is_some_and(|parent| parent.kind == ScopeKind::Class));

        if capture {
            let code_unit_type = if python_function_has_property_decorator(node, self.source) {
                CodeUnitType::Field
            } else {
                CodeUnitType::Function
            };
            let signature = node
                .child_by_field_name("parameters")
                .map(|parameters| py_node_text(parameters, self.source).trim().to_string());
            let code_unit = CodeUnit::with_signature_and_fq(
                self.file.clone(),
                code_unit_type,
                self.package_name.to_string(),
                short_name.clone(),
                signature,
                false,
                fq.clone(),
            );
            // Only a redefinition can invalidate earlier declaration links.
            // Scanning every prior link for each fresh function is quadratic.
            let replaces_declaration = self.parsed.contains_declaration(&code_unit);
            let replaces_links = self.source_declaration_unit_keys.contains(&code_unit);
            if replaces_declaration {
                let previous_ranges = self.parsed.declaration_ranges(&code_unit).to_vec();
                self.parsed.replace_code_unit(
                    code_unit.clone(),
                    range_node,
                    self.source,
                    None,
                    None,
                );
                for range in previous_ranges {
                    self.parsed.add_declaration_range(&code_unit, range);
                }
            } else {
                self.parsed
                    .add_code_unit(code_unit.clone(), range_node, self.source, None, None);
            }
            if code_unit_type == CodeUnitType::Function
                && !node.has_error()
                && !node.is_missing()
                && !range_node.has_error()
                && let Some(body) = node.child_by_field_name("body")
                && !body.has_error()
                && !body.is_missing()
                && body
                    .named_children(&mut body.walk())
                    .any(|child| !is_python_trivia(child))
            {
                self.body_counts.register(
                    body,
                    node,
                    code_unit.clone(),
                    brokk_bifrost_core::analyzer::tree_walk::node_range(range_node),
                );
            }
            let signature = python_function_signature(node, self.source);
            let fact_index = *self
                .python_callable_return_by_node
                .get(&node.id())
                .expect("function return fact must precede declaration admission");
            let return_fact = &self.python_source_facts.callable_returns[fact_index];
            let return_declaration = return_fact.declaration;
            let return_type_identity = return_fact.runtime_type.clone();
            let return_type_text = return_fact.return_annotation.map(|annotation| {
                let range = self.source_facts.occurrence(annotation).range;
                self.source[range.start_byte..range.end_byte].to_string()
            });
            let metadata_ordinal = self.parsed.add_signature_with_metadata(
                code_unit.clone(),
                python_signature_metadata(
                    signature,
                    node,
                    self.source,
                    return_type_text.as_deref(),
                    return_type_identity,
                    self.final_dispatch.dispatch(node),
                ),
            );
            if replaces_links {
                self.overload_metadata
                    .retain(|(existing, _, _)| existing != &code_unit);
                self.source_declaration_units
                    .retain(|(_, existing)| existing != &code_unit);
                self.parsed
                    .source_declaration_metadata
                    .retain(|link| link.unit != code_unit);
            }
            self.overload_metadata.push((
                code_unit.clone(),
                metadata_ordinal,
                PythonOverloadDecoratorBindings::overload_decorator_names(node, self.source),
            ));
            self.link_source_declaration(
                return_declaration,
                code_unit.clone(),
                Some(metadata_ordinal),
            );
            if let Some(module) = &self.module
                && scope.is_empty()
            {
                self.parsed.add_child(module.clone(), code_unit.clone());
            }
            if let Some(parent) = scope.last()
                && parent.kind == ScopeKind::Class
                && let Some(parent_cu) = &parent.code_unit
            {
                self.parsed.add_child(parent_cu.clone(), code_unit.clone());
            }
            let scope_code_unit = Some(code_unit);
            let mut next_scope = scope.to_vec();
            next_scope.push(Scope {
                kind: ScopeKind::Function,
                path: short_name,
                fq,
                code_unit: scope_code_unit,
                method_receiver: scope
                    .last()
                    .is_some_and(|parent| parent.kind == ScopeKind::Class)
                    .then(|| python_instance_method_receiver_name(node, self.source))
                    .flatten()
                    .and_then(|receiver| {
                        let stability =
                            python_callable_receiver_stability(node, self.source, &receiver);
                        (stability != PythonReceiverStability::Unstable).then(|| MethodReceiver {
                            name: python_receiver_canonical_name_for(&receiver, node, self.source)
                                .into_owned(),
                            stability,
                            holds_instance: python_method_receives_instance(node, self.source),
                        })
                    }),
                globals: scope_global_names(node, self.source),
            });
            return DeclarationChildren {
                body: node
                    .child_by_field_name("body")
                    .map(|body| (body, next_scope)),
                container_scope: None,
                container_depth: module_control_depth,
            };
        }

        if let Some(field) = property_field {
            // Accessors assign the same public member but retain their own
            // authored identities and unknown decorated runtime values.
            self.record_source_declaration(range_node, Some(name_node), field.clone(), None);
            // The function belongs to the property. Its decorator expressions
            // execute outside that definition and remain usages of the member.
            self.parsed.add_declaration_range(&field, node_range(node));
        }

        let mut next_scope = scope.to_vec();
        next_scope.push(Scope {
            kind: ScopeKind::Function,
            path: short_name,
            fq,
            code_unit: None,
            method_receiver: None,
            globals: scope_global_names(node, self.source),
        });
        DeclarationChildren {
            body: node
                .child_by_field_name("body")
                .map(|body| (body, next_scope)),
            container_scope: None,
            container_depth: module_control_depth,
        }
    }

    fn visit_expression_statement(
        &mut self,
        node: Node<'_>,
        scope: &[Scope],
        module_control_depth: usize,
    ) {
        let Some(assignment) = node.named_child(0) else {
            return;
        };
        if !matches!(assignment.kind(), "assignment" | "augmented_assignment") {
            return;
        }
        let targets = python_chained_assignment_targets(assignment);
        if targets.is_empty() {
            return;
        }
        for left in &targets {
            self.visit_instance_attribute_assignment(
                *left,
                scope,
                assignment.end_byte(),
                assignment.kind() == "augmented_assignment"
                    || assignment.child_by_field_name("right").is_some(),
            );
        }
        let names = targets
            .iter()
            .flat_map(|left| collect_assigned_name_nodes(*left, self.source));
        for name_node in names {
            self.visit_named_value(
                node,
                name_node,
                scope,
                module_control_depth,
                CodeUnitType::Field,
            );
        }
    }

    fn visit_named_value(
        &mut self,
        node: Node<'_>,
        name_node: Node<'_>,
        scope: &[Scope],
        module_control_depth: usize,
        kind: CodeUnitType,
    ) {
        let name = py_node_text(name_node, self.source).trim().to_string();
        if name.is_empty() {
            return;
        }
        let global = scope
            .last()
            .is_some_and(|parent| parent.globals.contains(&name));
        let (short_name, fq) = if let Some(parent) = scope.last().filter(|_| !global) {
            if parent.kind != ScopeKind::Class {
                return;
            }
            (
                format!("{}.{}", parent.path, name),
                parent
                    .fq
                    .clone()
                    .with_pushed(segment_interner().intern(&name, SegmentKind::Member)),
            )
        } else if global || module_control_depth <= 1 {
            (
                name.clone(),
                self.module_fq
                    .clone()
                    .with_pushed(segment_interner().intern(&name, SegmentKind::Member)),
            )
        } else {
            return;
        };
        let code_unit = CodeUnit::new_fq(
            self.file.clone(),
            kind,
            self.package_name.to_string(),
            short_name,
            fq,
        );
        // Reassigning a module or class attribute does not mint a new
        // logical member. Keep every writer's range and exact
        // SourceDeclarationId: references between assignments select the
        // active writer, and the native bridge looks up each writer's
        // exact declaration.
        // A redirected writer executes inside its function. Its exact source
        // declaration links to the module field without adding a nested field
        // range that would replace that function as the enclosing usage owner.
        if !global || !self.parsed.contains_declaration(&code_unit) {
            self.parsed
                .add_code_unit(code_unit.clone(), node, self.source, None, None);
            self.parsed.add_signature(
                code_unit.clone(),
                py_node_text(node, self.source).trim().to_string(),
            );
        }
        self.record_source_declaration(node, Some(name_node), code_unit.clone(), None);
        if let Some(module) = &self.module
            && (scope.is_empty() || global)
        {
            self.parsed.add_child(module.clone(), code_unit.clone());
        }
        if let Some(parent) = scope.last()
            && !global
            && parent.kind == ScopeKind::Class
            && let Some(parent_cu) = &parent.code_unit
        {
            self.parsed.add_child(parent_cu.clone(), code_unit);
        }
    }

    fn visit_instance_attribute_assignment(
        &mut self,
        left: Node<'_>,
        scope: &[Scope],
        assignment_end: usize,
        runtime_write: bool,
    ) {
        let Some(function) = scope
            .last()
            .filter(|scope| scope.kind == ScopeKind::Function)
        else {
            return;
        };
        let Some(receiver) = function.method_receiver.as_ref() else {
            return;
        };
        if matches!(receiver.stability, PythonReceiverStability::PrefixBeforeByte(cutoff) if assignment_end > cutoff)
        {
            return;
        }
        let Some(parent) = scope
            .get(scope.len().saturating_sub(2))
            .filter(|scope| scope.kind == ScopeKind::Class)
        else {
            return;
        };
        let Some(parent_cu) = parent.code_unit.clone() else {
            return;
        };
        for (name, node) in collect_self_assigned_attributes(left, self.source, &receiver.name) {
            let code_unit = CodeUnit::new_fq(
                self.file.clone(),
                CodeUnitType::Field,
                self.package_name.to_string(),
                format!("{}.{}", parent.path, name),
                parent
                    .fq
                    .clone()
                    .with_pushed(segment_interner().intern(&name, SegmentKind::Member)),
            );
            if runtime_write && receiver.holds_instance {
                self.receiver_field_witnesses
                    .entry(code_unit.clone())
                    .or_insert_with(|| (parent_cu.clone(), Vec::new()))
                    .1
                    .push((node.start_byte(), node.end_byte()));
            }
            if !self.parsed.contains_declaration(&code_unit) {
                self.parsed.replace_code_unit(
                    code_unit.clone(),
                    node,
                    self.source,
                    Some(parent_cu.clone()),
                    Some(parent_cu.clone()),
                );
                let declaration =
                    self.record_source_declaration(node, Some(node), code_unit.clone(), None);
                self.receiver_field_owners
                    .insert(code_unit.clone(), (declaration, parent_cu.clone()));
            }
            self.parsed.add_signature(
                code_unit.clone(),
                py_node_text(node, self.source).trim().to_string(),
            );
        }
    }

    fn visit_import_statement(&mut self, node: Node<'_>, lexical_scopes: &[Node<'_>]) {
        for syntax in python_import_syntaxes_from_node(node, self.source) {
            if lexical_scopes.is_empty() {
                self.overload_decorators.collect_import(&syntax.info);
            }
            let declaration = self.source_facts.intern_node(syntax.declaration);
            let target = syntax
                .target
                .map(|node| self.source_facts.intern_node(node));
            let alias_occurrence = syntax.alias.map(|node| self.source_facts.intern_node(node));
            let lexical_scopes = lexical_scopes
                .iter()
                .map(|node| self.source_facts.intern_node(*node))
                .collect();
            let source_import = SourceImportFact::from_import(
                syntax.info,
                declaration,
                target,
                alias_occurrence,
                lexical_scopes,
            );
            let id = SourceImportId::try_from_index(self.source_imports.len())
                .expect("Python source import ids must fit in a u32");
            self.source_imports.push(source_import);
            self.generic_imports.push(id);
        }
    }

    fn finish(
        self,
        root: Node<'_>,
        native_step: impl FnOnce(
            &mut ParsedFile,
            &mut PrimarySourceFactCollector<'source>,
            &[(SourceDeclarationId, CodeUnit)],
            &HashMap<CodeUnit, (SourceDeclarationId, CodeUnit)>,
            &crate::resolution::ReceiverFieldWrites,
        ) -> NativeSourceBridges,
    ) {
        let PythonVisitor {
            parsed,
            source,
            mut source_facts,
            structural,
            structural_parents,
            source_imports,
            generic_imports,
            source_declaration_units,
            mut receiver_field_owners,
            mut receiver_field_witnesses,
            python_source_facts,
            python_callable_return_by_node: _,
            overload_decorators,
            overload_metadata,
            ..
        } = self;
        assert_eq!(structural_parents, vec![None]);
        let structural = structural
            .finish(root)
            .expect("Python structural fact collection must finish");
        // Class replacement can withdraw a field and later reuse its public
        // CodeUnit for a class-dictionary write. Only still-published receiver
        // declarations belong to the instance-field admission map.
        receiver_field_owners.retain(|unit, (declaration, _)| {
            let source = source_facts.declaration(*declaration);
            let range = source_facts.occurrence(source.occurrence).range;
            parsed
                .ranges
                .get(unit)
                .is_some_and(|ranges| ranges.contains(&range))
        });
        // Keep the runtime writes in the currently published class. A field
        // without one is only annotated.
        receiver_field_witnesses.retain(|_, (owner, writes)| {
            let Some(ranges) = parsed.ranges.get(owner) else {
                return false;
            };
            writes.retain(|(start, _)| {
                ranges
                    .iter()
                    .any(|range| range.start_byte <= *start && *start < range.end_byte)
            });
            !writes.is_empty()
        });
        let (native_site_occurrences, native_declaration_sources) = native_step(
            parsed,
            &mut source_facts,
            &source_declaration_units,
            &receiver_field_owners,
            &receiver_field_witnesses,
        );
        let occurrences = source_facts.finish();
        assert!(
            python_source_facts.valid_links(&occurrences),
            "Python callable return facts must link to exact source identities"
        );
        for (unit, metadata_ordinal, decorators) in overload_metadata {
            let declaration_only = decorators
                .iter()
                .any(|name| overload_decorators.matches_overload_binding(name));
            if declaration_only
                && let Some(metadata) = parsed
                    .signature_metadata
                    .get_mut(&unit)
                    .and_then(|entries| entries.get_mut(metadata_ordinal))
            {
                *metadata = metadata.clone().with_declaration_only(true);
            }
        }
        parsed.imports = generic_imports
            .iter()
            .map(|id| source_imports[id.index()].import_info(&occurrences))
            .collect();
        parsed.source_declaration_units = source_declaration_units;
        parsed.source_facts = Some(ParsedSourceFacts {
            cpp: None,
            go: None,
            java: None,
            js_ts: None,
            php: None,
            scala: None,
            ruby: None,
            source_bytes: source.len(),
            occurrences,
            structural,
            python: Some(python_source_facts),
            native_site_occurrences,
            native_declaration_sources,
            declaration_visibilities: None,
            rust_declaration_properties: Vec::new(),
            rust_modules: None,
            rust_types: Vec::new(),
            rust_items: RustItemSourceFacts::default(),
            imports: source_imports,
            generic_imports,
            rust_import_contexts: Vec::new(),
        });
    }
}

type NativeSourceBridges = (
    Vec<SourceOccurrenceId>,
    Vec<(ResolutionSiteId, SourceDeclarationId)>,
);

/// Build coordinated production Python declarations, source and native facts.
pub fn parse_python_file(
    project: &dyn Project,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
) -> ParsedFile {
    let components = match python_import_root_selection(project, file) {
        PythonImportRootOutcome::Selected(selection) => Some(python_module_components_from_root(
            file,
            &selection.canonical,
        )),
        PythonImportRootOutcome::Unknown(_) => None,
    };
    parse_python_file_for_module(file, source, tree, components)
}

/// Parse source-owned facts without claiming a workspace module identity.
pub fn parse_python_content_file(file: &ProjectFile, source: &str, tree: &Tree) -> ParsedFile {
    parse_python_file_for_module(file, source, tree, None)
}

fn parse_python_file_for_module(
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    module_components: Option<Vec<String>>,
) -> ParsedFile {
    parse_python_file_with_step(
        file,
        source,
        tree,
        module_components,
        |parsed, collector, units, receiver_fields, receiver_witnesses| {
            // Class replacement withdraws old descendant CodeUnits, while their
            // source occurrences and lexical identities remain in the native facts.
            let (facts, occurrences, declarations) = crate::resolution::produce(
                tree.root_node(),
                source,
                collector,
                units
                    .iter()
                    .filter(|(_, unit)| parsed.contains_declaration(unit)),
                receiver_fields,
                receiver_witnesses,
            );
            parsed.resolution_facts = facts;
            (occurrences, declarations)
        },
    )
}

fn parse_python_file_with_step<'source>(
    file: &ProjectFile,
    source: &'source str,
    tree: &Tree,
    module_components: Option<Vec<String>>,
    native_step: impl FnOnce(
        &mut ParsedFile,
        &mut PrimarySourceFactCollector<'source>,
        &[(SourceDeclarationId, CodeUnit)],
        &HashMap<CodeUnit, (SourceDeclarationId, CodeUnit)>,
        &crate::resolution::ReceiverFieldWrites,
    ) -> NativeSourceBridges,
) -> ParsedFile {
    let has_module = module_components.is_some();
    let module_components = module_components.unwrap_or_default();
    let module_name = module_components.join(".");
    let module_fq = FqName::from_package_components(&module_components);
    let mut parsed = ParsedFile::new(module_name.clone());
    let root = tree.root_node();

    let module_code_unit = has_module
        .then(|| module_code_unit_from_fq(file, &module_components, module_fq.clone()))
        .flatten();
    if let Some(module) = module_code_unit.clone() {
        parsed.add_code_unit(module, root, source, None, None);
    }

    let overload_decorators = PythonOverloadDecoratorBindings::default();
    let structural_kinds = CompiledKinds::compile(
        &tree_sitter_python::LANGUAGE.into(),
        PYTHON_STRUCTURAL_SPEC.kind_table(),
    );
    let call_site_context = PYTHON_STRUCTURAL_SPEC.call_site_context(root, source);
    let mut visitor = PythonVisitor {
        file,
        source,
        package_name: &module_name,
        module_fq: &module_fq,
        parsed: &mut parsed,
        module: module_code_unit,
        overload_decorators,
        final_dispatch: crate::syntax::PythonFinalDispatch::new(root, source),
        source_facts: PrimarySourceFactCollector::new(source),
        structural: StructuralFactCollector::new(
            &PYTHON_STRUCTURAL_SPEC,
            source,
            &call_site_context,
            ParentIndex::new(root),
            usize::MAX,
            None,
        ),
        structural_kinds: &structural_kinds,
        call_site_context: &call_site_context,
        structural_parents: vec![None],
        source_imports: Vec::new(),
        generic_imports: Vec::new(),
        source_declaration_units: Vec::new(),
        receiver_field_owners: HashMap::default(),
        receiver_field_witnesses: HashMap::default(),
        source_declaration_unit_keys: HashSet::default(),
        python_source_facts: PythonSourceFacts::default(),
        python_callable_return_by_node: HashMap::default(),
        overload_metadata: Vec::new(),
        body_counts: Default::default(),
    };
    visitor.visit_container(root, &[], 0);
    visitor.finish(root, native_step);

    parsed
}

pub use brokk_bifrost_core::analyzer::common::node_source_text as py_node_text;

pub fn python_module_name(
    project: &dyn Project,
    file: &ProjectFile,
) -> Result<String, PythonImportRootUnknown> {
    match python_import_root_selection(project, file) {
        PythonImportRootOutcome::Selected(selection) => {
            Ok(python_module_components_from_root(file, &selection.canonical).join("."))
        }
        PythonImportRootOutcome::Unknown(unknown) => Err(unknown),
    }
}

/// Hydrate a module unit using its already published identity.
pub fn module_code_unit_from_name(file: &ProjectFile, name: &str) -> Option<CodeUnit> {
    let components = python_module_components_from_name(file, name)?;
    module_code_unit_from_components(file, &components)
}

pub fn module_code_unit(project: &dyn Project, file: &ProjectFile) -> Option<CodeUnit> {
    let PythonImportRootOutcome::Selected(selection) = python_import_root_selection(project, file)
    else {
        return None;
    };
    let components = python_module_components_from_root(file, &selection.canonical);
    module_code_unit_from_components(file, &components)
}

/// Build a path module without rendering and reparsing its selected components.
pub fn module_code_unit_from_components(
    file: &ProjectFile,
    components: &[String],
) -> Option<CodeUnit> {
    module_code_unit_from_fq(
        file,
        components,
        FqName::from_package_components(components),
    )
}

fn module_code_unit_from_fq(
    file: &ProjectFile,
    components: &[String],
    structured_fq: FqName,
) -> Option<CodeUnit> {
    let (short_name, package_components) = components.split_last()?;
    let package_name = package_components.join(".");
    Some(CodeUnit::new_fq(
        file.clone(),
        CodeUnitType::Module,
        package_name,
        short_name.clone(),
        structured_fq,
    ))
}

fn python_class_signature(node: Node<'_>, source: &str) -> String {
    python_header_with_decorators(node, source)
}

fn python_function_signature(function: Node<'_>, source: &str) -> String {
    let header_end = (0..function.child_count())
        .rev()
        .filter_map(|index| function.child(index))
        .find(|child| child.kind() == ":")
        .map_or_else(
            || {
                function
                    .child_by_field_name("body")
                    .map_or(function.end_byte(), |body| body.start_byte())
            },
            |colon| colon.end_byte(),
        );
    let header_node = python_function_header_node(function);
    let header_start = header_node.start_byte();
    let header = source
        .get(header_start..header_end)
        .expect("Python function header must be a source range")
        .trim_end();
    format!(
        "{} ...",
        python_dedent_function_header(header, header_node.start_position().column)
    )
}

fn python_dedent_function_header(header: &str, base_indent: usize) -> String {
    let mut lines = header.lines();
    let Some(first) = lines.next() else {
        return String::new();
    };
    let mut dedented = String::with_capacity(header.len());
    dedented.push_str(first);
    for line in lines {
        dedented.push('\n');
        dedented.push_str(&line[python_header_indent_bytes(line, base_indent)..]);
    }
    dedented
}

/// Map an AST byte position in a source prefix to the matching offset after
/// function-header dedenting and CRLF normalization.
fn python_dedented_header_offset(source_prefix: &str, base_indent: usize) -> usize {
    let mut removed_bytes = 0;
    let mut line_start = 0;
    let mut continuation_line = false;

    while line_start < source_prefix.len() {
        let newline = source_prefix.as_bytes()[line_start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|offset| line_start + offset);
        let line_end = newline.unwrap_or(source_prefix.len());
        let line = &source_prefix[line_start..line_end];
        if continuation_line {
            removed_bytes += python_header_indent_bytes(line, base_indent);
        }
        let Some(newline) = newline else {
            break;
        };
        if newline > 0 && source_prefix.as_bytes()[newline - 1] == b'\r' {
            removed_bytes += 1;
        }
        line_start = newline + 1;
        continuation_line = true;
    }

    source_prefix.len() - removed_bytes
}

fn python_header_indent_bytes(line: &str, base_indent: usize) -> usize {
    line.bytes()
        .take_while(|byte| matches!(*byte, b' ' | b'\t'))
        .count()
        .min(base_indent)
}

fn python_signature_metadata(
    signature: String,
    node: Node<'_>,
    source: &str,
    return_type_text: Option<&str>,
    return_type_identity: Option<StructuredTypeIdentity>,
    dispatch: DispatchExtensibility,
) -> SignatureMetadata {
    let Some(parameters_node) = node.child_by_field_name("parameters") else {
        return SignatureMetadata::new(signature, Vec::new())
            .with_return_type_text(return_type_text)
            .with_return_type_identity(return_type_identity)
            .with_dispatch_extensibility(dispatch)
            .with_callable_modifiers(
                python_callable_is_static(node, source),
                false,
                DeclaredVisibility::Unknown,
            );
    };
    let arity = python_callable_arity(parameters_node, source);
    // Parameter labels use offsets from their exact AST nodes, so repeated
    // spellings in annotations/defaults cannot masquerade as another
    // parameter's identity. The full source header, including multiline
    // continuations and decorators, is retained in the signature label.
    let header_node = python_function_header_node(node);
    let header_start = header_node.start_byte();
    let base_indent = header_node.start_position().column;
    let parameters = python_parameter_label_nodes(parameters_node)
        .into_iter()
        .map(|label_node| {
            // A Python 2 tuple parameter can span lines, so dedent it as the
            // signature was.
            let label =
                python_dedent_function_header(py_node_text(label_node, source), base_indent);
            let label_range = label_node.byte_range();
            let source_prefix = source
                .get(header_start..label_range.start)
                .expect("Python parameter must follow its function header");
            let start_byte = python_dedented_header_offset(source_prefix, base_indent);
            let end_byte = start_byte + label.len();
            assert_eq!(
                signature.get(start_byte..end_byte),
                Some(label.as_str()),
                "Python parameter metadata must point at its exact signature label"
            );
            ParameterMetadata::new(label, start_byte, end_byte)
        })
        .collect();
    let metadata = SignatureMetadata::new(signature, parameters)
        .with_return_type_text(return_type_text)
        .with_return_type_identity(return_type_identity)
        .with_dispatch_extensibility(dispatch)
        .with_callable_modifiers(
            python_callable_is_static(node, source),
            false,
            DeclaredVisibility::Unknown,
        );
    if let Some(arity) = arity {
        metadata.with_callable_arity(arity)
    } else {
        metadata
    }
}

/// Positional arity of one Python parameter list, derived from its structured
/// parameter nodes. Keyword-only parameters are intentionally excluded from
/// positional counts; `*args` makes the upper bound open, while `**kwargs`
/// does not accept extra positional values.
fn python_callable_arity(parameters: Node<'_>, source: &str) -> Option<CallableArity> {
    let mut required = 0;
    let mut total = 0;
    let mut repeated = false;
    let mut keyword_only = false;
    let mut cursor = parameters.walk();
    for parameter in parameters.named_children(&mut cursor) {
        match parameter.kind() {
            "positional_separator" => continue,
            "keyword_separator" => {
                keyword_only = true;
                continue;
            }
            "ERROR" => return None,
            _ => {}
        }
        if !matches!(
            parameter.kind(),
            "identifier"
                | "typed_parameter"
                | "default_parameter"
                | "typed_default_parameter"
                | "list_splat_pattern"
                | "dictionary_splat_pattern"
        ) {
            continue;
        }
        let label = python_parameter_label_node(parameter)?;
        source.get(label.byte_range())?;
        match python_parameter_splat(parameter) {
            Some(PythonParameterSplat::Positional) => {
                repeated = true;
                keyword_only = true;
            }
            Some(PythonParameterSplat::Keyword) => {}
            None if !keyword_only => {
                total += 1;
                if !matches!(
                    parameter.kind(),
                    "default_parameter" | "typed_default_parameter"
                ) {
                    required += 1;
                }
            }
            None => {}
        }
    }
    Some(CallableArity::new(required, total, repeated))
}

fn python_function_header_node(node: Node<'_>) -> Node<'_> {
    node.parent()
        .filter(|parent| parent.kind() == "decorated_definition")
        .unwrap_or(node)
}

/// Whether this Python callable binds no instance receiver, read from its own
/// declaration nodes (#3451).
///
/// Recording the fact is what makes a Python declaration keyable for
/// procedure-summary binding: `receiver_contract_of` refuses to answer for a
/// callable whose adapter never inspected modifiers, so before this every
/// Python workspace callee contributed `callee_unkeyable` and no Python effect
/// coverage could be exhaustive.
///
/// Only a callable written in a class body can bind an instance receiver, and
/// the two decorators that remove it are `@staticmethod` and `@classmethod`.
/// The decorator check is the language's own
/// [`python_function_has_decorator`], read through the `decorated_definition`
/// node that owns the decorators, so the receiver contract agrees with the
/// receiver [`python_instance_method_receiver_name`] already resolves. A
/// module-level function, and a function nested in another function's body, has
/// no type owner at all, so its contract falls out of the owner rather than out
/// of this flag; it is not static either.
///
/// Python spells no constructor modifier for `__init__`: calling the class
/// reaches an ordinary instance method, exactly as Ruby's `initialize`, so the
/// constructor flag stays false and its receiver contract is `Instance`.
/// Visibility is a naming convention (`_name`), not a declaration node, so it
/// stays `Unknown`.
fn python_callable_is_static(node: Node<'_>, source: &str) -> bool {
    debug_assert!(
        node.kind() == "function_definition",
        "Python callable signature metadata is built for function_definition, not {}",
        node.kind()
    );
    python_function_has_decorator(node, source, "staticmethod")
        || python_function_has_decorator(node, source, "classmethod")
}

fn python_parameter_label_nodes(parameters_node: Node<'_>) -> Vec<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::named_children_iter(parameters_node)
        .filter_map(python_parameter_label_node)
        .collect()
}

/// The identifier node that names one parameter's binding.
///
/// The grammar gives `default_parameter` and `typed_default_parameter` a
/// `name` field but gives `typed_parameter` and the two splat patterns none,
/// so a caller that reads only the field loses the binding name of every
/// annotated parameter. Every Python surface that names parameters reads them
/// through this function.
/// Which splat a Python formal parameter spells, looking through the
/// annotation wrapper.
///
/// `*args` is a `list_splat_pattern` and `**kwargs` a
/// `dictionary_splat_pattern`, but the grammar spells `*args: str` as a
/// `typed_parameter` that holds one, so a test on the parameter's own node kind
/// misses every annotated variadic. A parameter that misses it binds like an
/// ordinary formal: one positional actual each, and the rest spill onto the
/// formals that follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonParameterSplat {
    /// `*args`: collects every remaining positional actual.
    Positional,
    /// `**kwargs`: collects every remaining keyword actual.
    Keyword,
}

pub fn python_parameter_splat(parameter: Node<'_>) -> Option<PythonParameterSplat> {
    let splat = match parameter.kind() {
        kind @ ("list_splat_pattern" | "dictionary_splat_pattern") => kind,
        _ => {
            let mut cursor = parameter.walk();
            parameter
                .named_children(&mut cursor)
                .map(|child| child.kind())
                .find(|kind| matches!(*kind, "list_splat_pattern" | "dictionary_splat_pattern"))?
        }
    };
    match splat {
        "list_splat_pattern" => Some(PythonParameterSplat::Positional),
        "dictionary_splat_pattern" => Some(PythonParameterSplat::Keyword),
        _ => unreachable!("the splat kind was matched above"),
    }
}

pub fn python_parameter_label_node(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "identifier" => Some(node),
        "typed_parameter"
        | "typed_default_parameter"
        | "default_parameter"
        | "list_splat_pattern"
        | "dictionary_splat_pattern"
        | "keyword_separator" => node.child_by_field_name("name").or_else(|| {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .find_map(python_parameter_label_node)
        }),
        _ => None,
    }
}

fn python_property_accessor<'source>(node: Node<'_>, source: &'source str) -> Option<&'source str> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| child.kind() == "decorator")
        .filter_map(|decorator| decorator.named_child(0))
        .filter(|expression| expression.kind() == "attribute")
        .filter_map(|expression| expression.child_by_field_name("attribute"))
        .map(|accessor| py_node_text(accessor, source))
        .filter(|accessor| matches!(*accessor, "getter" | "setter" | "deleter"))
        // Any setter/deleter keeps the existing capture exclusion, even with
        // another getter decorator on the same definition.
        .min_by_key(|accessor| *accessor == "getter")
}

pub fn python_expanded_comment_start(source: &str, start_byte: usize) -> usize {
    let line_starts = compute_line_starts(source);
    let line_index = find_line_index_for_offset(&line_starts, start_byte);

    let mut comment_start = start_byte;
    for line_idx in (0..line_index).rev() {
        let line_start = line_starts[line_idx];
        let line_end = line_starts
            .get(line_idx + 1)
            .copied()
            .unwrap_or(source.len());
        let line = &source[line_start..line_end];
        let trimmed = line.trim_start();

        if trimmed.trim().is_empty() {
            continue;
        }

        if trimmed.starts_with('#') {
            comment_start = line_start;
            continue;
        }

        break;
    }

    comment_start
}

fn python_header_with_decorators(node: Node<'_>, source: &str) -> String {
    let raw = py_node_text(node, source);
    let lines: Vec<_> = raw
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .collect();
    let mut relevant = Vec::new();
    for line in lines {
        let trimmed = line.trim_start();
        if trimmed.starts_with('@')
            || trimmed.starts_with("def ")
            || trimmed.starts_with("async def ")
            || trimmed.starts_with("class ")
        {
            relevant.push(trimmed.to_string());
            if trimmed.starts_with("def ")
                || trimmed.starts_with("async def ")
                || trimmed.starts_with("class ")
            {
                break;
            }
        }
    }
    relevant.join("\n")
}

/// Every positional base of a class, as the spelling the hierarchy resolver
/// should look up.
///
/// A base this function omits is indistinguishable from a class that has no
/// such base, so member lookup would treat an incompletely modeled hierarchy
/// as a complete one and prove a member absent that the base declares. Every
/// positional base therefore contributes a spelling:
///
/// * A dotted name is its own spelling.
/// * A subscripted base (`Base[T]`, `MutableMapping[str, Any]`) contributes
///   its generic origin, which is the class the runtime actually inherits.
/// * Any other positional base -- a call such as `namedtuple(...)`, an
///   unpacked base list, a conditional expression -- contributes its source
///   spelling. Resolution fails on it, and the caller reports an unresolved
///   base instead of a complete member list.
///
/// A keyword argument (`metaclass=`, and the arbitrary keywords
/// `__init_subclass__` accepts) is not a base and contributes nothing here.
fn extract_python_supertypes(node: Node<'_>, source: &str) -> Vec<String> {
    let Some(superclasses) = node.child_by_field_name("superclasses") else {
        return Vec::new();
    };
    let mut result = Vec::new();
    let mut cursor = superclasses.walk();
    for child in superclasses.named_children(&mut cursor) {
        if child.kind() == "keyword_argument" {
            continue;
        }
        let named = python_base_origin_node(child);
        let text = py_node_text(named, source).trim();
        if !text.is_empty() {
            result.push(text.to_string());
        }
    }
    result
}

/// The node whose text names a base class: the value a subscripted base
/// applies its type arguments to, or the base expression itself.
pub fn python_base_origin_node<'tree>(base: Node<'tree>) -> Node<'tree> {
    if base.kind() != "subscript" {
        return base;
    }
    let Some(value) = base.child_by_field_name("value") else {
        return base;
    };
    if matches!(value.kind(), "identifier" | "attribute") {
        value
    } else {
        base
    }
}

fn collect_assigned_name_nodes<'tree>(node: Node<'tree>, _source: &str) -> Vec<Node<'tree>> {
    let mut names = Vec::new();
    walk_named_tree_preorder(node, true, |node| {
        match node.kind() {
            // An attribute or subscript target (`foo.bar = …`, `foo[i] = …`)
            // mutates an existing object; it declares neither the receiver nor
            // the member as a name, so do not descend into it.
            "attribute" | "subscript" => WalkControl::SkipChildren,
            "identifier" => {
                names.push(node);
                WalkControl::Continue
            }
            _ => WalkControl::Continue,
        }
    });
    names
}

fn collect_self_assigned_attributes<'tree>(
    node: Node<'tree>,
    source: &str,
    receiver_name: &str,
) -> Vec<(String, Node<'tree>)> {
    let mut attributes = Vec::new();
    collect_direct_self_assigned_attributes(node, source, receiver_name, &mut attributes);
    attributes
}

fn collect_direct_self_assigned_attributes<'tree>(
    node: Node<'tree>,
    source: &str,
    receiver_name: &str,
    attributes: &mut Vec<(String, Node<'tree>)>,
) {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        match node.kind() {
            "attribute" => {
                let Some(object) = node.child_by_field_name("object") else {
                    continue;
                };
                if object.kind() != "identifier"
                    || python_receiver_canonical_name(object, source) != receiver_name
                {
                    continue;
                }
                let Some(attribute) = node.child_by_field_name("attribute") else {
                    continue;
                };
                let name = py_node_text(attribute, source).trim();
                if !name.is_empty() {
                    attributes.push((name.to_string(), attribute));
                }
            }
            // The grammar spells an unpacking target three ways: a bare comma list
            // is a `pattern_list`, and parentheses or brackets around it make a
            // `tuple_pattern` or a `list_pattern`. Omitting the bracketed forms
            // dropped every attribute a multi-line unpacking assigns.
            "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "tuple"
            | "list"
            | "parenthesized_expression" => {
                let mut cursor = node.walk();
                let children: Vec<_> = node.named_children(&mut cursor).collect();
                pending.extend(children.into_iter().rev());
            }
            _ => {}
        }
    }
}

/// The first parameter of a method without `@staticmethod` or `@classmethod`.
/// It holds the class, not an instance, when
/// [`python_method_receives_instance`] is false.
fn python_instance_method_receiver_name(node: Node<'_>, source: &str) -> Option<String> {
    if python_function_has_decorator(node, source, "staticmethod")
        || python_function_has_decorator(node, source, "classmethod")
    {
        return None;
    }
    python_first_parameter_name(node, source)
}

/// Whether Python makes a method of this name static without a decorator:
/// `__new__` receives the class as a written argument, so `Fac.__new__(Other)`
/// binds its first parameter to `Other` (#22976).
pub fn python_method_name_is_implicitly_static(name: &str) -> bool {
    nfkc_normalize(name) == "__new__"
}

/// Whether Python binds a method of this name to the class without a decorator.
pub(crate) fn python_method_name_receives_class(name: &str) -> bool {
    python_method_name_is_implicitly_static(name)
        || matches!(
            nfkc_normalize(name).as_ref(),
            "__init_subclass__" | "__class_getitem__"
        )
}

/// Whether a method's first parameter can hold an instance of its class. A
/// decorator that returns a plain function does not change what the name says.
pub(crate) fn python_method_receives_instance(method: Node<'_>, source: &str) -> bool {
    !python_function_has_decorator(method, source, "staticmethod")
        && !python_function_has_decorator(method, source, "classmethod")
        && !method
            .child_by_field_name("name")
            .is_some_and(|name| python_method_name_receives_class(py_node_text(name, source)))
}

pub fn python_function_has_decorator(node: Node<'_>, source: &str, decorator_name: &str) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() != "decorated_definition" {
        return false;
    }
    let mut cursor = parent.walk();
    parent
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "decorator")
        .filter_map(|decorator| decorator.named_child(0))
        .filter_map(expression_name_node)
        .any(|name| py_node_text(name, source).trim() == decorator_name)
}

/// Whether a function's decorator syntax makes it a Python property descriptor.
///
/// The terminal decorator name is selected from the decorator AST, so both
/// `@cached_property` and `@functools.cached_property` are recognized without
/// searching source text. Declaration indexing and type-flow use this shared
/// predicate so a cached property is both a present attribute and an unmodeled
/// descriptor read.
pub fn python_function_has_property_decorator(node: Node<'_>, source: &str) -> bool {
    python_function_has_decorator(node, source, "property")
        || python_function_has_decorator(node, source, "cached_property")
}

/// The name a callable binds its first parameter to, which for a method is
/// the receiver every `self.x` and `setattr(self, ...)` in its body names.
pub fn python_first_parameter_name(node: Node<'_>, source: &str) -> Option<String> {
    let parameters = node.child_by_field_name("parameters")?;
    let mut cursor = parameters.walk();
    parameters
        .named_children(&mut cursor)
        .find_map(|child| python_parameter_name(child, source))
}

pub fn collect_python_identifiers(node: Node<'_>, source: &str, identifiers: &mut HashSet<String>) {
    brokk_bifrost_core::analyzer::tree_walk::collect_trimmed_node_texts(
        node,
        source,
        identifiers,
        |node| node.kind() == "identifier",
    );
}

pub fn parse_python_tree(source: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .expect("failed to load python parser");
    parser.parse(source, None)
}

#[cfg(test)]
mod primary_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::python_facts::PythonAnnotationReferenceName;

    fn parse(source: &str) -> ParsedFile {
        let file = ProjectFile::new(std::env::temp_dir(), "m4.py");
        let tree = parse_python_tree(source).expect("Python fixture tree");
        parse_python_file(
            &brokk_bifrost_core::analyzer::project::TestProject::new(
                file.root(),
                brokk_bifrost_core::analyzer::Language::Python,
            ),
            &file,
            source,
            &tree,
        )
    }

    #[test]
    fn body_counts_preserve_format_and_nested_local_semantics() {
        let a = parse("def f(x):\n    return g(x)\n");
        let b = parse("def f(long_name):\n    return g(\n        long_name, # comment\n    )\n");
        let count = |p: &ParsedFile| {
            let u = p
                .declarations()
                .iter()
                .find(|u| u.identifier() == "f")
                .unwrap();
            p.body_normalized_token_counts
                .get(&(u.clone(), p.ranges[u][0]))
                .copied()
        };
        assert!(count(&a).is_some());
        assert_eq!(count(&a), count(&b));
        let nested = parse("def f():\n    def local():\n        return 1\n    return local()\n");
        assert!(count(&nested).is_some());
        assert!(
            !nested
                .declarations()
                .iter()
                .any(|u| u.identifier() == "local")
        );
        let tuple = parse("def f(x):\n    return (x,)\n");
        let commented_tuple = parse("def f(x):\n    return (\n        x, # comment\n    )\n");
        let paren = parse("def f(x):\n    return (x)\n");
        assert_eq!(count(&tuple), count(&commented_tuple));
        assert_eq!(count(&tuple), count(&paren));
        let decorated = parse("@decorator\ndef f():\n    return 'short'\n");
        let different = parse("@decorator\ndef f():\n    return \"a much longer literal\"\n");
        assert!(count(&decorated).is_some());
        assert_eq!(count(&decorated), count(&different));
        let broken = parse("def f():\n    x = (1 + )\n");
        assert_eq!(count(&broken), None);
        let pass = parse("def f():\n    pass\n");
        let ellipsis = parse("def f():\n    ...\n");
        assert!(count(&pass).is_some_and(|n| n > 0));
        assert!(count(&ellipsis).is_some_and(|n| n > 0));
        let continued = parse("def f(x):\n    return g(\\\n        x)\n");
        assert_eq!(count(&a), count(&continued));
        let get = |expr: &str| count(&parse(&format!("def f():\n    return {expr}\n"))).unwrap();
        assert_eq!(get("g(x,)"), get("g(x, \\\n)"));
        assert_eq!(get("(x,)"), get("(x, \\\n)"));
        assert_eq!(get("(x,)"), get("(x)"));
        assert_eq!(get("value[index,]"), get("value[index]"));
        assert_eq!(get("value[a, b]"), get("value[a, b,]"));
        assert!(get("f\"{compute(a + b)}\"") > get("\"plain\""));
        let bare = get("f\"{x}\"");
        for expression in [
            "f\"text{x}\"",
            "f\"{x}text\"",
            "f\"a\\nb{x}c\\nd\"",
            "f'''{x}'''",
        ] {
            assert_eq!(bare, get(expression), "{expression}");
        }
        let stmt =
            |statement: &str| count(&parse(&format!("def f():\n    {statement}\n"))).unwrap();
        assert_eq!(stmt("(x,) = value"), stmt("(x) = value"));
        assert_eq!(stmt("(x,) = value"), stmt("(\n x, # comment\n) = value"));
        assert_eq!(stmt("(x, y) = value"), stmt("(x, y,) = value"));
        assert_eq!(
            stmt("match value:\n        case (x,): pass"),
            stmt("match value:\n        case (x): pass")
        );
        assert_eq!(get("f\"prefix {x}\""), get("f\"prefix \" f\"{x}\""));
        assert!(get("f\"{'a'}\"") > get("f\"a\""));
        assert!(get("f\"{x:{w}}\"") > get("f\"{x}\""));
        assert_eq!(get("x is not None and x not in ys"), 10);
        assert_eq!(get("(x is not None and x not in ys)"), 12);
        assert_eq!(get("(x is not None # note\n and x not in ys)"), 12);
        assert_eq!(count(&parse("def f():\n    return f\"{x\"\n")), None);

        assert_eq!(count(&parse("def f():\n")), None);
        assert_eq!(count(&parse("def f():\n    # note\n")), None);
        assert!(get("(x, y)") > get("(x,)"));
        assert_eq!(get("f\"short {x}\""), get("f\"longer text {y}\""));
        assert!(get("\"a\" f\"{compute(a + b)}\"") > get("\"a\" \"b\""));
    }

    fn parse_native(source: &str) -> ParsedFile {
        let file = ProjectFile::new(std::env::temp_dir(), "m4.py");
        let tree = parse_python_tree(source).expect("Python fixture tree");
        parse_python_file(
            &brokk_bifrost_core::analyzer::project::TestProject::new(
                file.root(),
                brokk_bifrost_core::analyzer::Language::Python,
            ),
            &file,
            source,
            &tree,
        )
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21280: rebound receiver writes published instance fields"
    )]
    fn rebound_receivers_do_not_publish_fields() {
        for binding in [
            "self = other",
            "self.x = (self := other)",
            "def inner(self=(self := other)): pass",
            "class Inner:\n            self = 1\n            def deeper():\n                nonlocal self\n                self = other",
            "def outer():\n            global self\n            self = 1\n            def deeper():\n                nonlocal self\n                self = other",
            "self: Other\n        self = other",
            "(self): Other = other",
            "def inner():\n            (self): Other\n            def deeper():\n                nonlocal self\n                self = other",
            "def inner():\n            ((self)): Other\n            def deeper():\n                nonlocal self\n                self = other",
            "(self, _) = pair",
            "self = alias = other",
            "[*self, _] = pair",
            "self += other",
            "for self in xs: pass",
            "with ctx() as self: pass",
            "try: pass\n        except Exception as self: pass",
            "(self := other)",
            "[self := other for _ in xs]",
            "del self",
            "def self(): pass",
            "class self: pass",
            "import os as self",
            "import self",
            "from m import self",
            "type self = int",
            "try: pass\n        except* Exception as self: pass",
            "ｓｅｌｆ = other",
            "def inner():\n            nonlocal ｓｅｌｆ",
            "match other:\n            case self: pass",
            "match other:\n            case _ as self: pass",
            "def inner():\n            nonlocal self\n            self = other",
            "for _ in xs:\n            self.x = Widget()\n            self = other",
            "for _ in xs: self.x = Widget(); self = other",
        ] {
            let source = format!(
                "class C:\n    def __init__(self, other):\n        {binding}\n        self.x = Widget()\n"
            );
            let parsed = parse(&source);
            assert!(
                !parsed
                    .ranges
                    .keys()
                    .any(|unit| unit.kind() == CodeUnitType::Field && unit.terminal_name() == "x"),
                "{source}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21280: non-rebinding shadows must retain receiver fields"
    )]
    fn receiver_shadowing_and_bare_annotation_remain_stable() {
        for body in [
            "pass",
            "caf\u{e9} = 1",
            "def inner(self):\n            def deeper():\n                nonlocal self\n                self = other",
            "def inner():\n            self: Other\n            def deeper():\n                nonlocal self\n                self = other",
            "self: Other",
            "(self): Other",
            "((self)): Other",
            "def inner(self):\n            self = other",
            "def inner():\n            global self\n            self = other",
        ] {
            let source = format!(
                "class C:\n    def __init__(self, other):\n        {body}\n        self.x = Widget()\n"
            );
            let parsed = parse(&source);
            assert!(
                parsed
                    .ranges
                    .keys()
                    .any(|unit| unit.kind() == CodeUnitType::Field && unit.terminal_name() == "x"),
                "{source}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21280: rebound writes contaminated other methods' field witnesses"
    )]
    fn rebound_writes_do_not_promote_annotations_or_replace_valid_writes() {
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberAccess;
        for annotation in ["", "    x: Widget\n"] {
            let source = format!(
                "class C:\n{annotation}    def bad(self, other):\n        self = other\n        self.x = Bad()\n"
            );
            let parsed = parse(&source);
            let facts = &parsed.resolution_facts;
            assert!(
                !facts.member_owners.iter().any(|owner| {
                    let site = facts.sites[owner.member.index()];
                    &source[site.start_byte..site.end_byte] == "x"
                        && owner.access == ResolutionMemberAccess::Instance
                }),
                "{source}"
            );
        }
        let good = "    def __init__(self):\n        self.x = Good()\n";
        let bad = "    def bad(self, other):\n        self = other\n        self.x = Bad()\n";
        for annotation in ["", "    x: Widget\n"] {
            for (first, second) in [(good, bad), (bad, good)] {
                let source = format!("class C:\n{annotation}{first}{second}");
                let parsed = parse(&source);
                let facts = &parsed.resolution_facts;
                let member = facts
                    .member_owners
                    .iter()
                    .find(|owner| {
                        let site = facts.sites[owner.member.index()];
                        &source[site.start_byte..site.end_byte] == "x"
                            && owner.access == ResolutionMemberAccess::Instance
                    })
                    .expect("stable receiver field")
                    .member;
                let output = facts.declaration_type_slots.iter().find(|row| row.declaration == member && row.role == brokk_bifrost_core::analyzer::resolution_facts::DeclarationTypeRole::Value).expect("field value").slot;
                let write_value = |expression: &str| {
                    let offset = source.find(expression).unwrap() + "self.".len();
                    facts
                        .python_receiver_writes
                        .iter()
                        .find(|write| facts.sites[write.site.index()].start_byte == offset)
                        .expect("attribute write fact")
                        .value
                        .expect("initializer")
                };
                let reaches = |input| {
                    let mut pending = vec![input];
                    let mut seen = HashSet::default();
                    while let Some(slot) = pending.pop() {
                        if slot == output {
                            return true;
                        }
                        if seen.insert(slot) {
                            pending.extend(
                                facts
                                    .type_transfers
                                    .iter()
                                    .filter(|row| row.input == slot)
                                    .map(|row| row.output),
                            );
                        }
                    }
                    false
                };
                assert!(reaches(write_value("self.x = Good()")), "{source}");
                assert!(!reaches(write_value("self.x = Bad()")), "{source}");
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21280: private-mangled receiver rebinding aliases share one lexical slot"
    )]
    fn private_receiver_mangling_respects_scope() {
        for (receiver, body, stable) in [
            (
                "__self",
                "_C__self = other\n        __self.x = Widget()",
                false,
            ),
            (
                "_C__self",
                "__self = other\n        _C__self.x = Widget()",
                false,
            ),
            (
                "__self",
                "def inner():\n            nonlocal _C__self\n            _C__self = other\n        __self.x = Widget()",
                false,
            ),
            ("self", "__tmp = 1\n        self.x = Widget()", true),
            (
                "__self",
                "class Inner:\n            def f():\n                nonlocal __self\n        __self.x = Widget()",
                true,
            ),
            (
                "self",
                "_ = [1 for self in xs]\n        self.x = Widget()",
                true,
            ),
        ] {
            let source =
                format!("class C:\n    def __init__({receiver}, other, xs):\n        {body}\n");
            let parsed = parse(&source);
            let field = parsed
                .ranges
                .keys()
                .any(|unit| unit.kind() == CodeUnitType::Field && unit.terminal_name() == "x");
            assert_eq!(field, stable, "{source}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21280: receiver entry prefix survives later rebinding")]
    fn receiver_entry_prefix_keeps_only_its_initializers() {
        use brokk_bifrost_core::analyzer::resolution_facts::{
            DeclarationTypeRole, ResolutionMemberAccess,
        };
        for body in [
            "self.x = Good()\n        self = other\n        self.y = Bad()",
            "self.x = Good()\n        self = other\n        self.x = Bad()",
            "self.x = Good(); self = other; self.y = Bad()",
            "self.x = Good(); self = other; self.x = Bad()",
            "self.x = Good()\n        def inner():\n            nonlocal self\n            self = other\n        inner()\n        self.y = Bad()",
        ] {
            for inline in [false, true] {
                if inline && body.contains('\n') {
                    continue;
                }
                let source = if inline {
                    format!("class C:\n    def __init__(self, other): {body}\n")
                } else {
                    format!("class C:\n    def __init__(self, other):\n        {body}\n")
                };
                let parsed = parse(&source);
                let facts = &parsed.resolution_facts;
                let field = facts
                    .member_owners
                    .iter()
                    .find(|row| {
                        let site = facts.sites[row.member.index()];
                        &source[site.start_byte..site.end_byte] == "x"
                            && row.access == ResolutionMemberAccess::Instance
                    })
                    .expect("prefix field")
                    .member;
                assert!(
                    !parsed
                        .ranges
                        .keys()
                        .any(|unit| unit.kind() == CodeUnitType::Field
                            && unit.terminal_name() == "y"),
                    "{source}"
                );
                let output = facts
                    .declaration_type_slots
                    .iter()
                    .find(|row| row.declaration == field && row.role == DeclarationTypeRole::Value)
                    .unwrap()
                    .slot;
                let reaches = |needle: &str| {
                    let offset = source.find(needle).unwrap() + "self.".len();
                    let input = facts
                        .python_receiver_writes
                        .iter()
                        .find(|write| facts.sites[write.site.index()].start_byte == offset)
                        .unwrap()
                        .value
                        .unwrap();
                    let mut pending = vec![input];
                    let mut seen = HashSet::default();
                    while let Some(slot) = pending.pop() {
                        if slot == output {
                            return true;
                        }
                        if seen.insert(slot) {
                            pending.extend(
                                facts
                                    .type_transfers
                                    .iter()
                                    .filter(|row| row.input == slot)
                                    .map(|row| row.output),
                            );
                        }
                    }
                    false
                };
                assert!(reaches("self.x = Good()"), "{source}");
                if body.contains("self.x = Bad()") {
                    assert!(!reaches("self.x = Bad()"), "{source}");
                }
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22737: a field kept only its first receiver write, so later types vanished from a complete answer"
    )]
    fn every_receiver_write_reaches_the_field_value() {
        use brokk_bifrost_core::analyzer::resolution_facts::{
            DeclarationTypeRole, ResolutionMemberAccess,
        };
        let init = "    def __init__(self, xs):\n        self.x = W()\n";
        for (rest, known, unknown) in [
            ("", &["W()"][..], false),
            ("        self.x = V()\n", &["V()", "W()"], false),
            (
                "    def reset(self):\n        self.x = V()\n",
                &["V()", "W()"],
                false,
            ),
            ("        self.x = None\n", &["None", "W()"], false),
            ("        self.x = self.y = V()\n", &["V()", "W()"], false),
            ("        self.x += 1\n", &["W()"], true),
            ("        (self.x) = V()\n", &["V()", "W()"], false),
            ("        ((self.x)) = V()\n", &["V()", "W()"], false),
            ("        (self.x,) = xs\n", &["W()"], true),
            ("        [self.x] = xs\n", &["W()"], true),
            ("        self.x, y = xs\n", &["W()"], true),
            ("        for self.x in xs: pass\n", &["W()"], true),
            ("        with xs as self.x: pass\n", &["W()"], true),
            (
                "        def inner():\n            self.x = V()\n",
                &["W()"],
                true,
            ),
            (
                "    @p.setter\n    def p(self, v):\n        self.x = V()\n",
                &["W()"],
                true,
            ),
            (
                "    def bad(self, other):\n        self = other\n        self.x = V()\n",
                &["W()"],
                true,
            ),
            (
                "        def inner(self):\n            self.x = V()\n",
                &["W()"],
                false,
            ),
            (
                "        def inner():\n            self = xs\n            self.x = V()\n",
                &["W()"],
                false,
            ),
            (
                "        def inner():\n            global self\n            self.x = V()\n",
                &["W()"],
                false,
            ),
            (
                "        def inner():\n            nonlocal self\n            self = xs\n            self.x = V()\n",
                &["W()"],
                true,
            ),
            (
                "        def inner():\n            self = xs\n            def deep():\n                self.x = V()\n",
                &["W()"],
                false,
            ),
            (
                "        def inner():\n            class D:\n                self = xs\n                def deep(s):\n                    self.x = V()\n",
                &["W()"],
                true,
            ),
            (
                "        def inner[self]():\n            self.x = V()\n",
                &["W()"],
                false,
            ),
            (
                "        class D[self]:\n            def deep(s):\n                self.x = V()\n",
                &["W()"],
                false,
            ),
            (
                "        def inner():\n            self: W\n            self.x = V()\n",
                &["W()"],
                false,
            ),
            (
                "        def inner():\n            (self): W\n            self.x = V()\n",
                &["W()"],
                true,
            ),
            (
                "        class D:\n            self.x = V()\n",
                &["W()"],
                true,
            ),
            (
                "        class D:\n            self.x = V()\n            self = xs\n",
                &["W()"],
                false,
            ),
            (
                "        class D:\n            self = xs\n            self.x = V()\n",
                &["W()"],
                false,
            ),
            (
                "        class D:\n            if xs: self = xs\n            self.x = V()\n",
                &["W()"],
                false,
            ),
            (
                "        class D:\n            global self\n            self.x = V()\n",
                &["W()"],
                false,
            ),
            (
                "        class D:\n            nonlocal self\n            self = xs\n            self.x = V()\n",
                &["W()"],
                true,
            ),
            (
                "        class D:\n            self = xs\n            y = [0 for self.x in xs]\n",
                &["W()"],
                true,
            ),
            (
                "        def inner(self=[0 for self.x in xs]): pass\n",
                &["W()"],
                true,
            ),
            (
                "        [0 for self in [0 for self.x in xs]]\n",
                &["W()"],
                true,
            ),
            (
                "        [[0 for self.x in xs] for self in xs]\n",
                &["W()"],
                false,
            ),
            (
                "        y = self.x = self.y = V()\n",
                &["V()", "W()"],
                false,
            ),
            (
                "        [0 for self in xs for self.x in xs]\n",
                &["W()"],
                false,
            ),
            ("        [0 for self.x in xs]\n", &["W()"], true),
            ("        xs.x = V()\n", &["W()"], false),
        ] {
            for annotation in ["", "    x: W\n"] {
                let source = format!("class C:\n{annotation}{init}{rest}");
                let parsed = parse(&source);
                let facts = &parsed.resolution_facts;
                let text = |site: ResolutionSiteId| {
                    let site = facts.sites[site.index()];
                    &source[site.start_byte..site.end_byte]
                };
                let member = facts
                    .member_owners
                    .iter()
                    .find(|row| {
                        text(row.member) == "x" && row.access == ResolutionMemberAccess::Instance
                    })
                    .expect("instance field")
                    .member;
                let values = facts
                    .declaration_type_slots
                    .iter()
                    .filter(|row| {
                        row.declaration == member && row.role == DeclarationTypeRole::Value
                    })
                    .collect::<Vec<_>>();
                assert_eq!(values.len(), 1, "one value per field: {source}");
                let mut pending = vec![values[0].slot];
                let mut seen = HashSet::default();
                while let Some(slot) = pending.pop() {
                    if seen.insert(slot) {
                        pending.extend(
                            facts
                                .type_transfers
                                .iter()
                                .filter(|row| row.output == slot)
                                .map(|row| row.input),
                        );
                    }
                }
                let sites = seen
                    .iter()
                    .map(|slot| facts.type_slots[slot.index()].site)
                    .collect::<HashSet<_>>();
                let mut reached = sites
                    .iter()
                    .map(|site| text(*site))
                    .filter(|text| ["W()", "V()", "None"].contains(text))
                    .collect::<Vec<_>>();
                reached.sort_unstable();
                assert_eq!(reached, known, "{source}");
                assert_eq!(
                    facts.gaps.iter().any(|gap| sites.contains(&gap.site)),
                    unknown,
                    "{source}"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21280: receiver canonical names preserve equivalent spellings"
    )]
    fn receiver_canonical_spelling_and_shadowing() {
        for (class, receiver, body, expected) in [
            ("C", "caf\u{e9}", "caf\u{e9}.x = Widget()", true),
            (
                "C",
                "\u{ff53}\u{ff45}\u{ff4c}\u{ff46}",
                "self.x = Widget()",
                true,
            ),
            ("C", "__self", "_C__self.x = Widget()", true),
            (
                "\u{ff23}",
                "_C__self",
                "__self = other\n        _C__self.x = Widget()",
                false,
            ),
        ] {
            let source =
                format!("class {class}:\n    def __init__({receiver}, other):\n        {body}\n");
            let parsed = parse(&source);
            let present = parsed
                .ranges
                .keys()
                .any(|unit| unit.kind() == CodeUnitType::Field && unit.terminal_name() == "x");
            assert_eq!(present, expected, "{source}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#17023: private spelling aliases share one lexical slot")]
    fn private_binding_slots_and_directives_use_compiler_names() {
        let source = "_C__g = 0\nclass C:\n    def f(self, __p):\n        _C__p = 1\n        __x = 1\n        _C__x = 2\n        def inner():\n            nonlocal _C__x\n            __x = 3\n            return _C__x\n        global __g\n        _C__g = __x\n        return _C__p\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let name = |site| {
            let identifier = facts
                .identifiers
                .iter()
                .find(|identifier| identifier.site == site)
                .unwrap();
            facts.names[identifier.name.index()].spelling.as_str()
        };
        for expected in ["_C__p", "_C__x", "_C__g"] {
            let slots = facts
                .binding_slots
                .iter()
                .filter(|slot| name(slot.declaration) == expected)
                .collect::<Vec<_>>();
            assert_eq!(slots.len(), 1, "{expected}");
            let writes = facts
                .binding_events
                .iter()
                .filter(|event| event.slot == slots[0].declaration)
                .collect::<Vec<_>>();
            assert!(writes.len() >= 2, "{expected}");
            for event in writes {
                assert_eq!(name(event.target), expected);
                let site = &facts.sites[event.target.index()];
                assert!(site.start_byte < site.end_byte, "{expected}");
                if let Some(authored) = event.authored_declaration {
                    assert_eq!(name(authored), expected);
                }
            }
        }
        assert_eq!(facts.binding_directives.len(), 2);
        for directive in &facts.binding_directives {
            assert_eq!(
                name(directive.reference),
                name(directive.target.expect("canonical directive target"))
            );
        }
    }

    #[test]
    fn private_nonlocal_write_has_its_own_source_declaration() {
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionBindingEventKind;

        let source = "class C:\n    def outer():\n        _C__x = 1\n        def inner():\n            nonlocal __x\n            __x = 2\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let source_facts = parsed.source_facts.as_ref().unwrap();
        let start = source.rfind("__x = 2").unwrap();
        let event = facts
            .binding_events
            .iter()
            .find(|event| {
                event.kind == ResolutionBindingEventKind::Assign
                    && facts.sites[event.target.index()].start_byte == start
            })
            .expect("canonical nonlocal assignment");
        let authored = event
            .authored_declaration
            .expect("authored assignment site");
        let declaration = source_facts
            .native_declaration_sources
            .iter()
            .find_map(|&(site, declaration)| (site == authored).then_some(declaration))
            .expect("assignment has source identity");
        let row = source_facts.occurrences.declaration(declaration);
        let name = source_facts.occurrences.occurrence(row.name.unwrap()).range;
        assert_eq!(&source[name.start_byte..name.end_byte], "__x");
        assert_eq!(name.start_byte, start);
    }

    #[test]
    fn private_binding_constructs_keep_canonical_events_and_positions() {
        let source = "class C:\n    def f(self):\n        from pkg import value as __v\n        _C__v = 1\n        for __i in ():\n            _C__i = 2\n        with manager() as __w:\n            _C__w = 3\n        try:\n            pass\n        except Exception as __e:\n            _C__e = 4\n        return [__t for __t in () for _C__t in ()]\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        for name in ["_C__v", "_C__i", "_C__w", "_C__e", "_C__t"] {
            let slots = facts
                .binding_slots
                .iter()
                .filter(|slot| {
                    facts.identifiers.iter().any(|id| {
                        id.site == slot.declaration && facts.names[id.name.index()].spelling == name
                    })
                })
                .collect::<Vec<_>>();
            assert_eq!(slots.len(), 1, "{name}");
            let events = facts
                .binding_events
                .iter()
                .filter(|event| event.slot == slots[0].declaration)
                .collect::<Vec<_>>();
            assert!(events.len() >= 2, "{name}");
            for event in events {
                let site = &facts.sites[event.target.index()];
                assert!(site.start_byte < site.end_byte, "{name}");
                let id = facts
                    .identifiers
                    .iter()
                    .find(|id| id.site == event.target)
                    .unwrap();
                assert_eq!(facts.names[id.name.index()].spelling, name);
            }
        }
    }

    #[test]
    fn private_from_import_retains_write_but_has_no_provider_route() {
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ResolutionBindingEventKind, ResolutionGapKind, ResolutionRouteGap,
        };
        let source = "class C:\n    from pkg import __member as item\n    item()\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let event = facts
            .binding_events
            .iter()
            .find(|event| event.kind == ResolutionBindingEventKind::Import)
            .expect("the unsupported route must retain its binding event");
        let target = &facts.sites[event.target.index()];
        assert_eq!(&source[target.start_byte..target.end_byte], "item");
        assert!(facts.gaps.iter().any(|gap| gap.site == event.target
            && gap.kind == ResolutionGapKind::UnsupportedScopeOrBinder));
        assert!(facts.gaps.iter().any(|gap| matches!(
            gap.route(),
            Some(ResolutionRouteGap::OmittedReference { .. })
        )));
        assert!(
            facts
                .python_imports
                .iter()
                .all(|import| { import.binding_event != Some(event.ordinal) })
        );
        assert!(
            facts.import_routes.is_empty(),
            "no competing provider may be selected"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17023: dotted import operands are not mangled segment by segment"
    )]
    fn private_dotted_import_operand_retains_native_provider_route() {
        for (statement, expected, binder) in [
            (
                "import pkg.__child as child",
                vec!["pkg", "__child"],
                "child",
            ),
            (
                "import __pkg.child as __alias",
                vec!["__pkg", "child"],
                "_C__alias",
            ),
            (
                "from .__pkg.child import value",
                vec!["__pkg", "child", "value"],
                "value",
            ),
        ] {
            let source = format!("class C:\n    {statement}\n");
            let parsed = parse(&source);
            let facts = &parsed.resolution_facts;
            assert_eq!(facts.import_routes.len(), 1, "{statement}");
            let route = &facts.import_routes[0];
            let segments = facts
                .import_route_segments
                .iter()
                .filter(|segment| segment.import_site == route.site)
                .map(|segment| facts.names[segment.name.index()].spelling.as_ref())
                .collect::<Vec<&str>>();
            assert_eq!(segments, expected, "{statement}");
            let name = route.bound_name.expect("named import binder");
            assert_eq!(facts.names[name.index()].spelling, binder, "{statement}");
            assert_eq!(facts.python_imports.len(), 1, "{statement}");
            for operand in &facts.python_import_module_operands {
                let site = &facts.sites[operand.reference_site.index()];
                let spelling = &source[site.start_byte..site.end_byte];
                let identifier = facts
                    .identifiers
                    .iter()
                    .find(|id| id.site == operand.reference_site)
                    .unwrap();
                assert_eq!(
                    facts.names[identifier.name.index()].spelling,
                    spelling,
                    "{statement}"
                );
            }
        }
        for statement in [
            "import __pkg as item",
            "from .__pkg import item",
            "from pkg import __item as item",
        ] {
            let source = format!("class C:\n    {statement}\n");
            let parsed = parse(&source);
            assert!(
                parsed.resolution_facts.import_routes.is_empty(),
                "{statement}"
            );
            assert!(parsed.resolution_facts.gaps.iter().any(|gap| gap.kind == brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::UnsupportedScopeOrBinder), "{statement}");
        }
    }

    #[test]
    fn private_global_keeps_authored_source_and_fails_closed() {
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ResolutionBindingEventKind, ResolutionGapKind, ResolutionRouteGap,
        };
        let source = "__g = 0\n_C__g = 10\nclass C:\n    def f(self):\n        global __g\n        __g = 1\n        _C__g = 2\n        return _C__g\n";
        let parsed = parse(source);
        let source_facts = parsed.source_facts.as_ref().unwrap();
        let mut ordinary = parsed
            .source_declaration_units
            .iter()
            .filter_map(|(id, unit)| {
                if !matches!(unit.short_name(), "__g" | "_C__g") {
                    return None;
                }
                let declaration = source_facts.occurrences.declaration(*id);
                let range = source_facts.occurrences.occurrence(declaration.name?).range;
                Some((
                    unit.short_name().to_owned(),
                    range.start_byte,
                    source[range.start_byte..range.end_byte].to_owned(),
                ))
            })
            .collect::<Vec<_>>();
        ordinary.sort_by_key(|row| row.1);
        assert_eq!(
            ordinary
                .iter()
                .map(|(unit, _, spelling)| (unit.as_str(), spelling.as_str()))
                .collect::<Vec<_>>(),
            [("__g", "__g"), ("_C__g", "_C__g"), ("__g", "__g")]
        );
        let facts = &parsed.resolution_facts;
        let name = |site| {
            let id = facts.identifiers.iter().find(|id| id.site == site).unwrap();
            facts.names[id.name.index()].spelling.as_str()
        };
        let slots = facts
            .binding_slots
            .iter()
            .filter(|slot| {
                facts.sites[slot.declaration.index()].scope.index() == 0
                    && name(slot.declaration) == "_C__g"
            })
            .collect::<Vec<_>>();
        assert_eq!(slots.len(), 1);
        let writes = facts
            .binding_events
            .iter()
            .filter(|event| {
                event.slot == slots[0].declaration
                    && event.kind == ResolutionBindingEventKind::Assign
                    && facts.sites[event.target.index()].start_byte
                        > source.find("global __g").unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(writes.len(), 2);
        for event in writes {
            assert!(event.authored_declaration.is_none());
            assert!(facts.gaps.iter().any(|gap| gap.site == event.target
                && gap.kind == ResolutionGapKind::UnsupportedScopeOrBinder));
            assert!(facts.gaps.iter().any(|gap| gap.site == event.target && matches!(gap.route(), Some(ResolutionRouteGap::UnknownBinder { name: Some(name), .. }) if facts.names[name.index()].spelling == "_C__g")));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "6b123df7cc68: quicksilver round 6 on brokk-bifrost-python: nested assignment targets recursively exhausted the stack"
    )]
    fn qs6_nested_unpacking_is_stack_safe() {
        let depth = 1024;
        let source = format!(
            "{}self.first, self.last{} = pair\n",
            "[".repeat(depth),
            "]".repeat(depth)
        );
        let tree = parse_python_tree(&source).unwrap();
        assert!(!tree.root_node().has_error());
        let assignment = tree
            .root_node()
            .named_child(0)
            .unwrap()
            .named_child(0)
            .unwrap();
        let target = assignment.child_by_field_name("left").unwrap();
        let attributes = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(64 * 1024)
                .spawn_scoped(scope, || {
                    collect_self_assigned_attributes(target, &source, "self")
                })
                .unwrap()
                .join()
                .unwrap()
        });
        assert_eq!(
            attributes
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["first", "last"]
        );
    }

    #[test]
    fn qs6_setuptools_literal_dependency_boundary() {
        // setup.py is an external artifact: tuples and lists both encode a
        // sequence; executing an expression is outside static acquisition.
        let source = "from setuptools import setup\nsetup(install_requires=('requests>=2',), setup_requires=['wheel'], tests_require=('pytest',), extras_require={'speed': ('orjson',)})\nsetup(install_requires=dynamic())\n";
        let arguments = setuptools_setup_py_literal_arguments(source).unwrap();
        let rendered = arguments
            .iter()
            .map(|argument| {
                format!(
                    "{} {} {:?} {}",
                    argument.call_index,
                    argument.name,
                    argument.value,
                    &source[argument.byte_range.clone()]
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            rendered,
            concat!(
                "0 install_requires Some(Strings([\"requests>=2\"])) ('requests>=2',)\n",
                "0 setup_requires Some(Strings([\"wheel\"])) ['wheel']\n",
                "0 tests_require Some(Strings([\"pytest\"])) ('pytest',)\n",
                "0 extras_require Some(Extras([(\"speed\", [\"orjson\"])])) {'speed': ('orjson',)}\n",
                "1 install_requires None dynamic()",
            )
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3673: declarations ignored an overlay-only setuptools manifest"
    )]
    fn snapshot_root_declaration_witness() {
        use brokk_bifrost_core::analyzer::project::{FilesystemProject, Project};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        std::fs::create_dir_all(root.join("source").join("pkg")).unwrap();
        std::fs::write(
            root.join("pyproject.toml"),
            "[tool.setuptools.packages.find]\nwhere = ['source']\n",
        )
        .unwrap();
        let manifest = ProjectFile::new(&root, "pyproject.toml");
        let file = ProjectFile::new(&root, "source/pkg/model.py");
        std::fs::write(file.abs_path(), "class Widget:\n    pass\n").unwrap();
        let snapshot = FilesystemProject::new(&root).unwrap();
        assert!(snapshot.read_source(&manifest).unwrap().contains("source"));
        let source = snapshot.read_source(&file).unwrap();
        let tree = parse_python_tree(&source).unwrap();
        let parsed = parse_python_file(&snapshot, &file, &source, &tree);
        let names: Vec<_> = parsed
            .declarations()
            .iter()
            .map(CodeUnit::fq_name)
            .collect();
        assert!(names.contains(&"pkg.model.Widget".to_string()), "{names:?}");
    }

    #[test]
    fn python_unwrap_parenthesized_skips_comments() {
        let source = "VALUE = (\n    # before\n    \"value\"  # after\n)\n";
        let tree = parse_python_tree(source).expect("Python fixture tree");
        let mut pending = vec![tree.root_node()];
        let parenthesized = loop {
            let node = pending.pop().expect("parenthesized expression exists");
            if node.kind() == "parenthesized_expression" {
                break node;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        };

        assert_eq!(python_unwrap_parenthesized(parenthesized).kind(), "string");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "f4495e5c7c62: replacing a duplicate Python class left stale descendant callable metadata links"
    )]
    fn replacing_a_class_withdraws_descendant_metadata_links() {
        let parsed = parse_native(
            "from typing import overload\nclass Replaced:\n    def obsolete(self): pass\n    @overload\n    def current(self): pass\n    class Nested:\n        def stale(self): pass\n\nclass Kept:\n    def stable(self): pass\n\nclass Replaced:\n    def current(self): pass\n",
        );
        for bridge in &parsed.resolution_facts.definition_units {
            assert!(
                parsed.contains_declaration(&bridge.unit),
                "native definitions must not resurrect withdrawn descendants: {bridge:?}"
            );
        }
        let mut names = parsed
            .source_declaration_metadata
            .iter()
            .map(|link| {
                assert!(
                    parsed.signature_metadata[&link.unit]
                        .get(link.metadata_ordinal)
                        .is_some(),
                    "the link must name retained callable metadata: {link:?}"
                );
                link.unit.short_name().to_string()
            })
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(names, ["Kept.stable", "Replaced.current"]);
        let current = parsed
            .source_declaration_metadata
            .iter()
            .find(|link| link.unit.short_name() == "Replaced.current")
            .unwrap();
        assert!(
            !parsed.signature_metadata[&current.unit][current.metadata_ordinal]
                .is_declaration_only(),
            "a withdrawn overload must not mark the new implementation"
        );
        assert_eq!(
            parsed
                .source_declaration_units
                .iter()
                .filter(|(_, unit)| unit.short_name() == "Replaced.current")
                .count(),
            1,
            "the new method replaces even an already-withdrawn source link"
        );
    }

    #[test]
    fn canonical_declarations_share_structural_name_identity_and_exact_ranges() {
        let source = "@decorate\nclass Item:\n    value = 1\n    value = 2\n    def write(self):\n        self.member = 1\n        self.member = 2\n\nfirst, second = 1, 2\n";
        let parsed = parse(source);
        let facts = parsed
            .source_facts
            .as_ref()
            .expect("canonical Python facts");
        for (id, unit) in &parsed.source_declaration_units {
            let declaration = facts.occurrences.declaration(*id);
            let range = facts.occurrences.occurrence(declaration.occurrence).range;
            assert!(parsed.ranges[unit].contains(&range), "{unit:?}: {range:?}");
            let name = declaration.name.expect("source declaration name");
            assert!(
                facts
                    .structural
                    .nodes()
                    .iter()
                    .any(|node| node.occurrence == name),
                "shared name identity for {unit:?}"
            );
        }
        let fields = parsed
            .source_declaration_units
            .iter()
            .filter(|(_, unit)| unit.short_name() == "Item.value")
            .collect::<Vec<_>>();
        assert_eq!(fields.len(), 2);
        assert_ne!(fields[0].0, fields[1].0);
        assert_eq!(
            parsed
                .source_declaration_units
                .iter()
                .filter(|(_, unit)| unit.short_name() == "Item.member")
                .count(),
            1
        );
        let class = parsed
            .source_declaration_units
            .iter()
            .find(|(_, unit)| unit.short_name() == "Item")
            .expect("decorated class");
        let range = facts
            .occurrences
            .occurrence(facts.occurrences.declaration(class.0).occurrence)
            .range;
        assert_eq!(range.start_byte, 0);
        assert_eq!(&source[range.start_byte..range.start_byte + 9], "@decorate");
    }

    #[test]
    fn imports_keep_scope_order_and_late_overload_capture_without_local_pollution() {
        let source = "@overload\ndef public(value: int):\n    pass\nfrom typing import overload\n\ndef outer():\n    from typing import overload as local_only\n@local_only\ndef ordinary(value: int):\n    pass\nmatch 1:\n    case 1:\n        from .models import Item as Imported\n";
        let parsed = parse(source);
        let facts = parsed.source_facts.as_ref().expect("canonical imports");
        assert_eq!(facts.imports.len(), 3);
        assert!(
            facts.imports[0]
                .path
                .as_ref()
                .unwrap()
                .lexical_scopes
                .is_empty()
        );
        assert_eq!(
            facts.imports[1].path.as_ref().unwrap().lexical_scopes.len(),
            1
        );
        assert!(
            facts.imports[2]
                .path
                .as_ref()
                .unwrap()
                .lexical_scopes
                .is_empty()
        );
        for (id, import) in facts.generic_imports.iter().zip(&parsed.imports) {
            assert_eq!(
                &facts.imports[id.index()].import_info(&facts.occurrences),
                import
            );
        }
        let metadata = |name: &str| {
            parsed
                .signature_metadata
                .iter()
                .find(|(unit, _)| unit.short_name() == name)
                .unwrap()
                .1
        };
        assert!(metadata("public")[0].is_declaration_only());
        assert!(!metadata("ordinary")[0].is_declaration_only());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "1fa35d421feb: aliased import leaves pointed at imported-name ranges instead of the whole import statement"
    )]
    fn aliased_import_leaves_keep_the_statement_and_exact_binder_tokens() {
        let source = "from pkg import alpha as beta, beta as alpha\n";
        let parsed = parse(source);
        assert_eq!(parsed.imports.len(), 2);
        for (import, name) in parsed.imports.iter().zip(["beta", "alpha"]) {
            assert_eq!(import.path.as_ref().unwrap().declaration_start_byte, 0);
            let span = import.binder_span.as_ref().expect("exact alias binder");
            assert_eq!(&source[span.start_byte..span.end_byte], name);
        }
    }

    #[test]
    fn parameter_offsets_use_ast_tokens_instead_of_annotation_spelling() {
        let source = "@decorate(\"(first, second)\")\ndef call(first: Literal[\"second\"], second: int):\n    pass\n";
        let parsed = parse(source);
        let metadata = parsed
            .signature_metadata
            .values()
            .flatten()
            .find(|metadata| metadata.parameters().len() == 2)
            .expect("parameter metadata");
        let second = &metadata.parameters()[1];
        assert_eq!(
            &metadata.label()[second.start_byte()..second.end_byte()],
            "second"
        );
        assert_eq!(
            second.start_byte(),
            metadata.label().rfind("second:").unwrap()
        );
    }

    #[test]
    fn multiline_parameter_metadata_keeps_each_formal_name_at_its_ast_offset() {
        let source = concat!(
            "@decorate\n",
            "def call(\n",
            "    bare,\n",
            "    typed: T,\n",
            "    default=1,\n",
            "    typed_default: U = 2,\n",
            "    *args: V,\n",
            "    required_kw,\n",
            "    **kwargs: W,\n",
            "):\n",
            "    pass\n",
        );
        let parsed = parse(source);
        let metadata = parsed
            .signature_metadata
            .values()
            .flatten()
            .find(|metadata| metadata.parameters().len() == 7)
            .expect("multiline callable parameter metadata");
        let names = metadata
            .parameters()
            .iter()
            .map(|parameter| &metadata.label()[parameter.start_byte()..parameter.end_byte()])
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "bare",
                "typed",
                "default",
                "typed_default",
                "args",
                "required_kw",
                "kwargs"
            ]
        );
        assert!(metadata.label().contains("    typed_default: U = 2,"));
        assert!(metadata.label().ends_with(" ..."));
    }

    #[test]
    fn crlf_multiline_parameter_metadata_keeps_each_formal_name_at_its_ast_offset() {
        let source = concat!(
            "@decorate\r\n",
            "def call(\r\n",
            "    bare,\r\n",
            "    typed: T,\r\n",
            "    default=1,\r\n",
            "):\r\n",
            "    pass\r\n",
        );
        let parsed = parse(source);
        let metadata = parsed
            .signature_metadata
            .values()
            .flatten()
            .find(|metadata| metadata.parameters().len() == 3)
            .expect("multiline callable parameter metadata");
        let names = metadata
            .parameters()
            .iter()
            .map(|parameter| &metadata.label()[parameter.start_byte()..parameter.end_byte()])
            .collect::<Vec<_>>();
        assert_eq!(names, ["bare", "typed", "default"]);
    }

    #[test]
    fn crlf_parameter_metadata_preserves_normalized_signature_offsets() {
        for indentation in ["", "    "] {
            let header = concat!(
                "@decorate\r\n",
                "def call(\r\n",
                "    first: T,\r\n",
                "    second: U = 2,\r\n",
                "):\r\n",
                "    pass\r\n",
            );
            let source = if indentation.is_empty() {
                header.to_owned()
            } else {
                format!(
                    "class Service:\r\n{}",
                    header
                        .split_inclusive('\n')
                        .map(|line| format!("{indentation}{line}"))
                        .collect::<String>()
                )
            };
            let parsed = parse(&source);
            let metadata = parsed
                .signature_metadata
                .values()
                .flatten()
                .find(|metadata| metadata.parameters().len() == 2)
                .expect("CRLF callable metadata");
            assert!(!metadata.label().contains('\r'));
            let labels = metadata
                .parameters()
                .iter()
                .map(|parameter| &metadata.label()[parameter.start_byte()..parameter.end_byte()])
                .collect::<Vec<_>>();
            assert_eq!(labels, ["first", "second"]);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4455: multiline Python parameter offsets dropped a newline before an unindented label"
    )]
    fn multiline_parameter_offsets_follow_ast_ranges_through_header_normalization() {
        let source = concat!(
            "def manyargs(first: Annotated[int, 'second'] = second, second: int = 1,\r\n",
            "# comment between parameters\r\n",
            "third: int = second,\r\n",
            "/,\r\n",
            "*args: object,\r\n",
            "keyword: int = 2,\r\n",
            "**kwargs: object,\r\n",
            "):\r\n",
            "    pass\r\n",
            "def keyword_only(\r\n",
            "positional,\r\n",
            "*,\r\n",
            "required,\r\n",
            "):\r\n",
            "    pass\r\n",
            "class Service:\n",
            "\tdef tabbed(\n",
            "\t\tfirst,\n",
            "\t\tsecond,\n",
            "\t):\n",
            "\t\tpass\n",
        );
        let parsed = parse(source);
        let metadata = |name: &str| {
            parsed
                .signature_metadata
                .iter()
                .find(|(unit, _)| unit.short_name() == name)
                .unwrap_or_else(|| {
                    let available = parsed
                        .signature_metadata
                        .keys()
                        .map(|unit| unit.short_name())
                        .collect::<Vec<_>>();
                    panic!("callable metadata for {name}; available names: {available:?}");
                })
                .1
                .first()
                .expect("one signature")
        };
        let parameter_names = |name: &str| {
            let metadata = metadata(name);
            metadata
                .parameters()
                .iter()
                .map(|parameter| &metadata.label()[parameter.start_byte()..parameter.end_byte()])
                .collect::<Vec<_>>()
        };

        let manyargs = metadata("manyargs");
        assert_eq!(
            parameter_names("manyargs"),
            ["first", "second", "third", "args", "keyword", "kwargs"]
        );
        assert!(
            manyargs
                .label()
                .contains("# comment between parameters\nthird: int")
        );
        assert!(manyargs.label().contains("\n/,\n*args: object"));
        assert!(!manyargs.label().contains('\r'));
        assert_eq!(parameter_names("keyword_only"), ["positional", "required"]);
        assert_eq!(parameter_names("Service.tabbed"), ["first", "second"]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10621: parenthesized attribute roots lost their lexical prefix reference"
    )]
    fn attribute_roots_publish_transparent_lexical_prefixes() {
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ResolutionRootImportAnchor, ResolutionSiteKind, ResolutionTypeTransferKind,
        };

        for (expression, prefix) in [
            ("models.Widget()", Some("models")),
            ("(models).Widget()", Some("models")),
            ("(((models))).Widget()", Some("models")),
            ("(models # transparent comment\n).Widget()", Some("models")),
            ("((alias)).Widget()", Some("alias")),
            ("((package.models)).Widget()", Some("models")),
            ("((package).models).Widget()", Some("models")),
            ("models().Widget()", None),
            ("(models()).Widget()", None),
            ("models[0].Widget()", None),
            ("(models[0]).Widget()", None),
            ("(models,).Widget()", None),
        ] {
            let source = format!("import models\nimport models as alias\n{expression}\n");
            let parsed = parse(&source);
            let facts = &parsed.resolution_facts;
            let member = facts
                .sites
                .iter()
                .find(|site| {
                    site.kind == ResolutionSiteKind::MemberReference
                        && &source[site.start_byte..site.end_byte] == "Widget"
                })
                .expect("callee member reference");
            let routes = facts
                .root_references
                .iter()
                .filter(|route| route.reference == member.id)
                .collect::<Vec<_>>();
            if let Some(prefix) = prefix {
                let [route] = routes.as_slice() else {
                    panic!("{expression}: expected one lexical route, got {routes:?}");
                };
                assert_eq!(route.anchor, ResolutionRootImportAnchor::Lexical);
                let token = &facts.sites[route.prefix_reference.expect("lexical prefix").index()];
                assert_eq!(
                    &source[token.start_byte..token.end_byte],
                    prefix,
                    "{expression}"
                );
                let segments = facts
                    .root_reference_segments
                    .iter()
                    .filter(|segment| segment.reference == member.id)
                    .collect::<Vec<_>>();
                assert_eq!(segments.len(), 1, "{expression}: {segments:?}");
                assert_eq!(segments[0].position, 0);
                assert_eq!(facts.names[segments[0].name.index()].spelling, prefix);
            } else {
                assert!(routes.is_empty(), "{expression}: {routes:?}");
            }
            let identifier = facts
                .identifiers
                .iter()
                .find(|id| id.site == member.id)
                .unwrap();
            let receiver = identifier.qualifier.expect("retain the typed receiver");
            assert!(
                facts.type_transfers.iter().any(|transfer| {
                    transfer.output == receiver
                        && transfer.kind == ResolutionTypeTransferKind::Receiver
                }),
                "{expression}: retain the receiver transfer"
            );
        }
    }

    #[test]
    fn empty_and_recovered_python_publish_canonical_structural_facts() {
        use brokk_bifrost_core::analyzer::resolution_facts::{
            PythonNativeCuratedSurface, PythonNativeWildcardPolicy, ResolutionGapKind,
            ResolutionScopeKind, ResolutionSiteKind,
        };

        for (source, expected_declarations) in [
            ("", Vec::new()),
            (
                "class Broken(:\n    pass\ndef valid(value):\n    return value\n",
                vec![
                    (ResolutionSiteKind::TypeDeclaration, "Broken"),
                    (ResolutionSiteKind::CallableDeclaration, "valid"),
                    (ResolutionSiteKind::ValueDeclaration, "value"),
                ],
            ),
            (
                "def broken(:\n    pass\n",
                vec![(ResolutionSiteKind::CallableDeclaration, "broken")],
            ),
        ] {
            let parsed = parse(source);
            let facts = parsed.source_facts.expect("complete producer publication");
            assert_eq!(facts.source_bytes, source.len());
            assert!(facts.python.is_some());
            let resolution = &parsed.resolution_facts;
            let module = resolution
                .scopes
                .iter()
                .find(|scope| scope.parent.is_none())
                .expect("canonical module scope, including recovered roots");
            assert_eq!(module.kind, ResolutionScopeKind::CompilationUnit);
            assert_eq!((module.start_byte, module.end_byte), (0, source.len()));
            let module_site = resolution
                .sites
                .iter()
                .find(|site| Some(site.id) == module.owner)
                .expect("module declaration owns the scope");
            assert_eq!(module_site.kind, ResolutionSiteKind::ModuleDeclaration);
            assert_eq!(module_site.scope, module.id);
            assert_eq!(
                (module_site.start_byte, module_site.end_byte),
                (0, source.len())
            );
            assert_eq!(resolution.python_export_surfaces.len(), 1);
            let exports = &resolution.python_export_surfaces[0];
            assert_eq!(exports.module_scope, module.id);
            assert_eq!(exports.curated, PythonNativeCuratedSurface::Absent);
            assert_eq!(
                exports.wildcard_policy,
                PythonNativeWildcardPolicy::PublicNames
            );
            assert_eq!(facts.native_site_occurrences.len(), resolution.sites.len());
            assert!(
                facts
                    .native_declaration_sources
                    .iter()
                    .any(|(site, _)| *site == module_site.id),
                "the module must have a canonical source declaration"
            );
            let declarations = resolution
                .sites
                .iter()
                .filter(|site| {
                    matches!(
                        site.kind,
                        ResolutionSiteKind::TypeDeclaration
                            | ResolutionSiteKind::CallableDeclaration
                            | ResolutionSiteKind::ValueDeclaration
                    )
                })
                .map(|site| (site.kind, &source[site.start_byte..site.end_byte]))
                .collect::<Vec<_>>();
            assert_eq!(declarations, expected_declarations);
            assert_eq!(
                resolution
                    .gaps
                    .iter()
                    .any(|gap| gap.kind == ResolutionGapKind::MalformedSyntax),
                !source.is_empty(),
                "recovered trees retain malformed-syntax evidence"
            );
            assert!(
                facts
                    .occurrences
                    .occurrences()
                    .iter()
                    .all(|occurrence| occurrence.range.end_byte <= source.len())
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18891: reflective writes left a complete Python export surface"
    )]
    fn reflective_writes_make_export_surface_unknown() {
        use brokk_bifrost_core::analyzer::resolution_facts::{
            PythonNativeCuratedSurface as Surface, PythonNativeWildcardPolicy as Policy,
        };
        for source in [
            "__all__ = []\nglobals()[\"__all__\"] = [\"Public\"]\n",
            "__all__ = []\nvars()[\"__all__\"] = [\"Public\"]\n",
            "import sys\n__all__ = []\nsetattr(sys.modules[__name__], \"__all__\", [\"Public\"])\n",
            "import sys\n__all__ = []\ndelattr(sys.modules[__name__], \"__all__\")\n",
            "__all__ = []\nglobals().update(__all__=[\"Public\"])\n",
            "g = globals()\n__all__ = [\"A\"]\ng[\"__all__\"] = [\"B\"]\n",
            "__all__ = []\ndef f():\n    globals()[\"__all__\"] = [\"Public\"]\n",
            "import sys\n__all__ = []\ndef f():\n    setattr(sys.modules[__name__], \"__all__\", [\"Public\"])\n",
            "__all__ = []\nfor k in names:\n    globals()[k] = 1\n",
            "globals()[k] = v\n",
            "__all__ = []\nglobals()[\"unrelated\"] = 1\n",
            "__all__ = [\"A\"]\nmarker: globals().update(extra)\n",
        ] {
            let facts = parse(source).resolution_facts;
            let surface = &facts.python_export_surfaces[0];
            assert_eq!(
                (surface.curated, surface.wildcard_policy),
                (Surface::Unreadable, Policy::Unknown),
                "{source}"
            );
        }
        for source in [
            "__all__ = [\"A\"]\nglobals().get(\"x\")\n",
            "__all__ = [\"A\"]\ndef f():\n    locals()[\"__all__\"] = []\n",
        ] {
            let facts = parse(source).resolution_facts;
            let surface = &facts.python_export_surfaces[0];
            assert_eq!(
                (surface.curated, surface.wildcard_policy),
                (Surface::Listed, Policy::Curated),
                "{source}"
            );
            assert!(
                facts
                    .python_export_members
                    .iter()
                    .any(|member| facts.names[member.name.index()].spelling == "A")
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13682: empty string in Python __all__ panicked intern_name"
    )]
    fn empty_string_in_all_degrades_the_export_surface_to_unreadable() {
        use brokk_bifrost_core::analyzer::resolution_facts::PythonNativeCuratedSurface;

        let parsed = parse("__all__ = ['']\n");
        let facts = &parsed.resolution_facts;
        assert_eq!(facts.python_export_surfaces.len(), 1);
        assert_eq!(
            facts.python_export_surfaces[0].curated,
            PythonNativeCuratedSurface::Unreadable
        );
        assert!(facts.names.iter().all(|name| !name.spelling.is_empty()));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12614: augmented attribute assignments lost their receiver writes"
    )]
    fn augmented_attribute_writes_keep_receiver_without_claiming_rhs_value() {
        let facts = parse("def f(obj):\n    obj.__bases__ += value\n    obj.other |= value\n")
            .resolution_facts;
        let writes = facts
            .python_receiver_writes
            .iter()
            .map(|write| {
                let id = facts
                    .identifiers
                    .iter()
                    .find(|id| id.site == write.site)
                    .unwrap();
                (facts.names[id.name.index()].spelling.as_str(), write.value)
            })
            .collect::<Vec<_>>();
        assert!(writes.contains(&("__bases__", None)), "{writes:?}");
        assert!(writes.contains(&("other", None)), "{writes:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12614: unpacked and annotation-only attribute targets were misclassified"
    )]
    fn unpacked_attribute_targets_write_but_annotations_alone_do_not() {
        let facts = parse("def f(obj):\n    obj.a, [obj.b, *obj.c] = values\n    obj.not_written: int\n    obj.typed: int = value\n").resolution_facts;
        let writes = facts
            .python_receiver_writes
            .iter()
            .map(|write| {
                let id = facts
                    .identifiers
                    .iter()
                    .find(|id| id.site == write.site)
                    .unwrap();
                (facts.names[id.name.index()].spelling.as_str(), write.value)
            })
            .collect::<Vec<_>>();
        for name in ["a", "b", "c"] {
            assert!(writes.contains(&(name, None)), "{writes:?}");
        }
        assert!(
            !writes.iter().any(|(name, _)| *name == "not_written"),
            "{writes:?}"
        );
        assert!(
            writes
                .iter()
                .any(|(name, value)| *name == "typed" && value.is_some()),
            "{writes:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12614: loop, with and comprehension attribute targets lost their writes"
    )]
    fn binding_targets_record_attribute_writes() {
        let source = "async def f(obj):\n    for obj.a in xs: pass\n    async for obj.b in xs: pass\n    with ctx() as obj.c, ctx() as (obj.d, obj.e): pass\n    async with ctx() as obj.f: pass\n    [x for obj.g in xs]\n    (x async for obj.h in xs)\n";
        let facts = parse(source).resolution_facts;
        let writes = facts
            .python_receiver_writes
            .iter()
            .map(|write| {
                let id = facts
                    .identifiers
                    .iter()
                    .find(|id| id.site == write.site)
                    .unwrap();
                (facts.names[id.name.index()].spelling.as_str(), write.value)
            })
            .collect::<Vec<_>>();
        for name in ["a", "b", "c", "d", "e", "f", "g", "h"] {
            assert_eq!(
                writes
                    .iter()
                    .filter(|(actual, value)| *actual == name && value.is_none())
                    .count(),
                1,
                "{writes:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12614: qualified builtins.type mutation calls were missed"
    )]
    fn qualified_builtin_type_attribute_operations_are_recorded() {
        use brokk_bifrost_core::analyzer::resolution_facts::PythonMemberForm;
        let facts = parse("import builtins\nbuiltins.type.__setattr__(C, '__bases__', x)\nbuiltins.type.__delattr__(C, '__mro_entries__')\n").resolution_facts;
        let forms = facts
            .python_member_operations
            .iter()
            .map(|operation| operation.form)
            .collect::<Vec<_>>();
        assert!(forms.contains(&PythonMemberForm::Setattr), "{forms:?}");
        assert!(forms.contains(&PythonMemberForm::Delattr), "{forms:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12717: type(x).member writes are parsed as type aliases"
    )]
    fn misparsed_type_call_attribute_writes_keep_their_names() {
        let facts = parse("class C:\n    def f(self):\n        type(self).__bases__ = (Right,)\n        type(self).attr = 1\n").resolution_facts;
        let names = facts
            .python_receiver_writes
            .iter()
            .map(|write| {
                let identifier = facts
                    .identifiers
                    .iter()
                    .find(|id| id.site == write.site)
                    .unwrap();
                facts.names[identifier.name.index()].spelling.as_str()
            })
            .collect::<Vec<_>>();
        assert!(names.contains(&"__bases__"), "{names:?}");
        assert!(names.contains(&"attr"), "{names:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13682: empty string member names in getattr, setattr and ** mappings panicked intern_name"
    )]
    fn empty_string_member_names_stay_dynamic() {
        use brokk_bifrost_core::analyzer::resolution_facts::PythonMemberNames;

        for source in [
            "def f(x):\n    return getattr(x, '')\n",
            "def f(o, v):\n    setattr(o, '', v)\n",
            "def f(x):\n    return getattr(x, '' + y)\n",
            "def f(o):\n    o.__dict__.update({'': 1})\n",
            "def f(o):\n    o.__dict__.update(**{'': 1})\n",
        ] {
            let facts = parse(source).resolution_facts;
            assert!(
                facts.names.iter().all(|name| !name.spelling.is_empty()),
                "no empty spelling is interned for {source:?}"
            );
            assert!(
                facts
                    .python_member_operations
                    .iter()
                    .any(|op| op.names == PythonMemberNames::Any),
                "empty member name degrades to PythonMemberNames::Any for {source:?}: {facts:#?}"
            );
        }
    }

    /// A MISSING or zero-width name leaves a malformed-syntax gap and no empty
    /// spelling (the Python counterpart of Rust's
    /// `missing_names_leave_gaps_not_empty_spellings`, #4286).
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13682: a MISSING Python name panicked the producer on an empty spelling"
    )]
    fn missing_names_leave_gaps_not_empty_spellings() {
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;

        let mut saw_missing = false;
        for source in [
            "for in x: pass\n",
            "from x import\n",
            "import \n",
            "from . import (a,\n",
            "class C(metaclass=): pass\n",
            "class C(=x): pass\n",
            "def f(,): pass\n",
            "x = (\n",
            "lambda: (yield\n",
        ] {
            let tree = parse_python_tree(source).expect("Python fixture tree");
            assert!(tree.root_node().has_error(), "{source:?} is recovered");
            saw_missing |= tree.root_node().to_sexp().contains("MISSING");
            let facts = parse(source).resolution_facts;
            assert!(
                facts.names.iter().all(|name| !name.spelling.is_empty()),
                "no empty spelling is interned for {source:?}: {facts:#?}"
            );
            assert!(
                facts
                    .gaps
                    .iter()
                    .any(|gap| gap.kind == ResolutionGapKind::MalformedSyntax),
                "the recovered tree keeps malformed-syntax evidence for {source:?}"
            );
        }
        assert!(saw_missing, "recovery inserts a MISSING node in this table");
    }

    #[test]
    fn unmounted_annotated_functions_keep_source_declarations_and_return_facts() {
        let source = "if outer:\n    if inner:\n        def hidden(value: int) -> Hidden:\n            pass\n\ndef visible() -> Visible:\n    pass\n";
        let parsed = parse(source);
        let facts = parsed
            .source_facts
            .as_ref()
            .expect("canonical Python facts");
        let python = facts.python.as_ref().expect("Python source facts");
        assert_eq!(python.callable_returns.len(), 2);

        let fact_named = |name: &str| {
            python
                .callable_returns
                .iter()
                .find(|fact| {
                    let declaration = facts.occurrences.declaration(fact.declaration);
                    let Some(name_occurrence) = declaration.name else {
                        return false;
                    };
                    let range = facts.occurrences.occurrence(name_occurrence).range;
                    &source[range.start_byte..range.end_byte] == name
                })
                .expect("callable return fact")
        };
        let hidden = fact_named("hidden");
        let hidden_declaration = facts.occurrences.declaration(hidden.declaration);
        let hidden_range = facts
            .occurrences
            .occurrence(hidden_declaration.occurrence)
            .range;
        assert_eq!(
            &source[hidden_range.start_byte..hidden_range.start_byte + 3],
            "def"
        );
        let hidden_annotation = hidden.return_annotation.expect("hidden annotation");
        let hidden_annotation_range = facts.occurrences.occurrence(hidden_annotation).range;
        assert_eq!(
            &source[hidden_annotation_range.start_byte..hidden_annotation_range.end_byte],
            "Hidden"
        );
        assert!(
            parsed
                .source_declaration_units
                .iter()
                .all(|(_, unit)| unit.short_name() != "hidden")
        );

        let visible = fact_named("visible");
        assert!(visible.return_annotation.is_some());
        assert!(visible.runtime_type.is_some());
        assert!(
            parsed
                .source_declaration_units
                .iter()
                .any(|(_, unit)| unit.short_name() == "visible")
        );
        let visible_metadata = parsed
            .signature_metadata
            .iter()
            .find(|(unit, _)| unit.short_name() == "visible")
            .and_then(|(_, metadata)| metadata.first())
            .expect("visible signature metadata");
        assert_eq!(visible_metadata.return_type_text(), Some("Visible"));
        assert_eq!(
            visible_metadata.return_type_identity(),
            visible.runtime_type.as_ref()
        );
    }

    #[test]
    fn return_fact_preserves_unsupported_annotation_without_runtime_identity() {
        let source = "def unsupported() -> Left | Right:\n    pass\n\ndef plain():\n    pass\n";
        let parsed = parse(source);
        let facts = parsed
            .source_facts
            .as_ref()
            .expect("canonical Python facts");
        let python = facts.python.as_ref().expect("Python source facts");
        let by_name = |name: &str| {
            python
                .callable_returns
                .iter()
                .find(|fact| {
                    let declaration = facts.occurrences.declaration(fact.declaration);
                    let Some(name_occurrence) = declaration.name else {
                        return false;
                    };
                    let range = facts.occurrences.occurrence(name_occurrence).range;
                    &source[range.start_byte..range.end_byte] == name
                })
                .expect("callable return fact")
        };
        let unsupported = by_name("unsupported");
        assert!(unsupported.return_annotation.is_some());
        assert!(unsupported.runtime_type.is_none());
        let plain = by_name("plain");
        assert!(plain.return_annotation.is_none());
        assert!(plain.runtime_type.is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "45e71db39f13: generic Python annotations mistook a list element for the returned class owner"
    )]
    fn return_annotation_references_preserve_runtime_owners() {
        let source = "def generic() -> list[User]:\n    pass\n\ndef nested() -> list[pkg.User]:\n    pass\n\ndef direct() -> pkg.User:\n    pass\n\ndef quoted() -> \"pkg.User\":\n    pass\n\ndef unsupported() -> Left | Right:\n    pass\n";
        let parsed = parse(source);
        let facts = parsed
            .source_facts
            .as_ref()
            .expect("canonical Python facts");
        let python = facts.python.as_ref().expect("Python source facts");
        let fact_named = |name: &str| {
            python
                .callable_returns
                .iter()
                .find(|fact| {
                    let declaration = facts.occurrences.declaration(fact.declaration);
                    let Some(name_occurrence) = declaration.name else {
                        return false;
                    };
                    let range = facts.occurrences.occurrence(name_occurrence).range;
                    &source[range.start_byte..range.end_byte] == name
                })
                .expect("callable return fact")
        };
        let generic = fact_named("generic");
        assert_eq!(
            generic
                .annotation_references
                .iter()
                .map(|reference| &reference.name)
                .collect::<Vec<_>>(),
            vec![&PythonAnnotationReferenceName::Lexical("list".to_string())]
        );

        // Generic arguments describe elements, not the returned runtime owner.
        let nested = fact_named("nested");
        assert_eq!(nested.annotation_references.len(), 1);
        assert!(matches!(
            &nested.annotation_references[0].name,
            PythonAnnotationReferenceName::Lexical(name) if name == "list"
        ));

        let direct = fact_named("direct");
        assert_eq!(direct.annotation_references.len(), 3);
        assert_eq!(direct.annotation_references[0].subtree_end, 3);
        assert_eq!(direct.annotation_references[0].lookup_depth, 1);
        assert!(matches!(
            &direct.annotation_references[0].name,
            PythonAnnotationReferenceName::Qualified(path)
                if path == &vec!["pkg".to_string(), "User".to_string()]
        ));

        let quoted = fact_named("quoted");
        assert_eq!(quoted.annotation_references.len(), 1);
        assert!(matches!(
            &quoted.annotation_references[0].name,
            PythonAnnotationReferenceName::Lexical(name) if name == "pkg.User"
        ));
        assert_eq!(quoted.annotation_references[0].lookup_depth, 2);

        let unsupported = fact_named("unsupported");
        assert!(
            unsupported
                .annotation_references
                .iter()
                .all(|reference| !matches!(
                    &reference.name,
                    PythonAnnotationReferenceName::Qualified(_)
                ))
        );
    }
}

/// Every target a possibly chained assignment binds.
///
/// Python's `encrypt = decrypt = process` binds both names, but the grammar
/// spells it as one `assignment` whose `right` is another `assignment`. Reading
/// only the outermost `left` declares `encrypt` and silently drops `decrypt`,
/// so the alias reads as an absent member on the class that defines it.
fn python_chained_assignment_targets<'tree>(assignment: Node<'tree>) -> Vec<Node<'tree>> {
    super::imports::python_assignment_chain(assignment).0
}

#[cfg(test)]
mod supertype_tests {
    use super::extract_python_supertypes;
    use tree_sitter::Node;

    fn class_node<'tree>(tree: &'tree tree_sitter::Tree, source: &str) -> Node<'tree> {
        let mut cursor = tree.root_node().walk();
        tree.root_node()
            .named_children(&mut cursor)
            .find(|node| node.kind() == "class_definition")
            .unwrap_or_else(|| panic!("source declares a class: {source}"))
    }

    fn parse(source: &str) -> tree_sitter::Tree {
        super::parse_python_tree(source).expect("the source parses")
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "50c1574b2070: unsupported Python positional bases were dropped and created false complete absence"
    )]
    fn every_positional_base_contributes_a_spelling() {
        for (source, expected) in [
            ("class A(Base): pass\n", vec!["Base"]),
            ("class A(pkg.Base): pass\n", vec!["pkg.Base"]),
            // The generic origin is the class the runtime inherits; dropping
            // a subscripted base made an incomplete hierarchy look complete.
            ("class A(Base[int]): pass\n", vec!["Base"]),
            ("class A(pkg.Base[str, int]): pass\n", vec!["pkg.Base"]),
            (
                "class A(Mapping[str, Any], Base): pass\n",
                vec!["Mapping", "Base"],
            ),
            // Not a base: a keyword argument configures class creation.
            ("class A(Base, metaclass=Meta): pass\n", vec!["Base"]),
            ("class A(metaclass=Meta): pass\n", Vec::new()),
            // Unnameable bases still register, so resolution reports an
            // unresolved base rather than a complete member list.
            (
                "class A(namedtuple(\"P\", \"x\")): pass\n",
                vec!["namedtuple(\"P\", \"x\")"],
            ),
            ("class A(*bases): pass\n", vec!["*bases"]),
            ("class A: pass\n", Vec::new()),
        ] {
            let tree = parse(source);
            let node = class_node(&tree, source);
            assert_eq!(
                extract_python_supertypes(node, source),
                expected,
                "supertypes of {source}"
            );
        }
    }
}

#[cfg(test)]
mod callable_modifier_tests {
    use super::*;

    /// The Python half of #3451. Every declaration this walk mints as a
    /// callable states whether it binds an instance receiver, read from its own
    /// decorator and definition nodes: `@staticmethod` and `@classmethod`
    /// remove the receiver, every other `def` in a class body keeps it, and a
    /// module-level or async function has none to keep. `receiver_contract_of`
    /// reports no contract at all for a callable whose adapter never inspected
    /// modifiers, so without this every Python procedure key is refused.
    ///
    /// The kinds that are deliberately not keyable are asserted here with their
    /// reason, so the coverage is the walk's decision rather than an omission:
    ///
    /// - `@property` is a `Field`, because Python reads it as an attribute; a
    ///   member whose unit kind is not a callable minted no key before and does
    ///   not now.
    /// - `assigned = lambda ...` is a `Field` too: the module walk records the
    ///   assignment as a field and never mints a callable declaration for the
    ///   lambda, so there are no signature modifiers to read and nothing for a
    ///   reviewed summary to bind.
    /// - `inner`, a function defined inside another function's body, is a local
    ///   binding of its enclosing function rather than a member of any owner, so
    ///   this walk mints no declaration, no `SignatureMetadata`, and no
    ///   procedure key for it.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3451: Python callable receiver modifiers were missing, leaving workspace procedures unkeyable"
    )]
    fn callable_metadata_records_python_receiver_contracts_structurally() {
        let source = "def free(value):\n    return value\n\nclass Widget:\n    def __init__(self, spec):\n        self.spec = spec\n\n    def render(self, target):\n        return target\n\n    @staticmethod\n    def build(spec):\n        return spec\n\n    @classmethod\n    def measure(cls, target):\n        return target\n\n    @property\n    def label(self):\n        return \"widget\"\n\nasync def fetch_all(url):\n    return url\n\ndef outer(seed):\n    def inner(value):\n        return value\n    return inner(seed)\n\nassigned = lambda value: value\n";
        let file = ProjectFile::new(std::env::temp_dir(), "widget.py");
        let tree = parse_python_tree(source).expect("parse the Python fixture");
        let parsed = parse_python_file(
            &brokk_bifrost_core::analyzer::project::TestProject::new(
                file.root(),
                brokk_bifrost_core::analyzer::Language::Python,
            ),
            &file,
            source,
            &tree,
        );

        let entry = |fq_name: &str| {
            parsed
                .signature_metadata
                .iter()
                .find(|(unit, _)| unit.fq_name() == fq_name)
                .unwrap_or_else(|| {
                    panic!(
                        "missing Python declaration {fq_name}; recorded {:?}",
                        parsed
                            .signature_metadata
                            .keys()
                            .map(CodeUnit::fq_name)
                            .collect::<Vec<_>>()
                    )
                })
        };
        let modifiers = |fq_name: &str| {
            let (_, entries) = entry(fq_name);
            let metadata = entries
                .first()
                .unwrap_or_else(|| panic!("{fq_name} carries no signature metadata"));
            assert!(
                metadata.callable_modifiers_recorded(),
                "{fq_name} must record that the walk read its declaration shape"
            );
            (
                metadata.callable_is_static(),
                metadata.callable_is_constructor(),
                metadata.parameters().len(),
            )
        };

        assert_eq!(modifiers("widget.free"), (false, false, 1));
        assert_eq!(
            modifiers("widget.Widget.__init__"),
            (false, false, 2),
            "`__init__` is an ordinary instance method, exactly as Ruby's `initialize`"
        );
        assert_eq!(modifiers("widget.Widget.render"), (false, false, 2));
        assert_eq!(
            modifiers("widget.Widget.build"),
            (true, false, 1),
            "`@staticmethod` binds no instance receiver"
        );
        assert_eq!(
            modifiers("widget.Widget.measure"),
            (true, false, 2),
            "`@classmethod` receives the class, not an instance"
        );
        assert_eq!(
            modifiers("widget.fetch_all"),
            (false, false, 1),
            "an async def is the same function_definition node"
        );
        assert_eq!(modifiers("widget.outer"), (false, false, 1));

        let (property_unit, property_entries) = entry("widget.Widget.label");
        assert_eq!(
            property_unit.kind(),
            CodeUnitType::Field,
            "`@property` is read as an attribute, so it mints a Field and no key"
        );
        assert!(!property_unit.is_callable());
        assert!(
            property_entries
                .first()
                .expect("the property still carries signature metadata")
                .callable_modifiers_recorded(),
            "the shared metadata path records modifiers for every declaration it mints"
        );

        // The assignment walk records `assigned` as a field through
        // `add_signature`, which mints no `SignatureMetadata` at all, so there
        // are no callable modifiers to record and nothing a reviewed summary
        // could bind.
        let lambda_unit = parsed
            .declarations()
            .iter()
            .find(|unit| unit.fq_name() == "widget.assigned")
            .expect("the module walk still records the name-bound lambda's assignment");
        assert_eq!(
            lambda_unit.kind(),
            CodeUnitType::Field,
            "a name-bound lambda is recorded as a field, not as a callable declaration"
        );
        assert!(
            !parsed.signature_metadata.contains_key(lambda_unit),
            "a field assignment carries signature text but no callable signature metadata"
        );
        assert!(
            parsed
                .declarations()
                .iter()
                .all(|unit| unit.terminal_name() != "inner"),
            "a function nested in another function is a local binding, not a declaration"
        );
    }
}

#[cfg(test)]
mod issue_21881_typed_root_tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: undecodable manifest text cannot select a fallback root"
    )]
    fn manifest_decoding_matches_format() {
        assert!(
            decode_python_packaging_manifest(Path::new("pyproject.toml"), b"# \xff".to_vec())
                .is_err()
        );
        assert!(
            decode_python_packaging_manifest(Path::new("setup.py"), b"# \xff".to_vec()).is_ok()
        );
        assert!(
            decode_python_packaging_manifest(Path::new("setup.py"), b"# \xff\0".to_vec()).is_err()
        );
    }

    struct Inputs(HashMap<PathBuf, String>);
    impl PythonImportRootInputs for Inputs {
        fn contains(&self, path: &Path) -> bool {
            self.0.contains_key(path)
        }
        fn configuration_source(&self, path: &Path) -> std::io::Result<Option<Cow<'_, str>>> {
            Ok(self.0.get(path).map(|value| Cow::Borrowed(value.as_str())))
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: content facts do not depend on a selected module"
    )]
    fn content_only_parse_has_relative_declarations_and_source_facts() {
        let source = "class Widget:\n    def run(self):\n        return helper()\n";
        let tree = parse_python_tree(source).unwrap();
        for path in ["bad/src/x.py", "good/src/y.py"] {
            let file = ProjectFile::new(std::env::temp_dir(), path);
            let parsed = parse_python_content_file(&file, source, &tree);
            let units = parsed.declarations();
            assert!(units.iter().any(|unit| unit.fq_name() == "Widget"));
            assert!(units.iter().all(|unit| !unit.is_module()));
            assert!(parsed.source_facts.is_some());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22070: static pyproject package-dir roots must apply to declaration indexing as well as typed root selection"
    )]
    fn package_dir_selects_namespace_declaration_root() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        let inputs = Inputs(HashMap::from([(
            PathBuf::from("pyproject.toml"),
            "[tool.setuptools.package-dir]\n'' = 'src'".into(),
        )]));
        let file = ProjectFile::new(&root, "src/pkg/mod.py");
        let canonical = PathBuf::from("src");
        assert_eq!(
            python_import_root_selection_typed(&root, file.rel_path(), &inputs),
            PythonImportRootOutcome::Selected(PythonImportRootSelection {
                canonical: canonical.clone(),
                declared: Some(canonical.clone())
            })
        );
        assert_eq!(
            python_package_components_for_file(&file, &canonical),
            vec!["pkg"]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22070: absolute where roots retain workspace containment across readers"
    )]
    fn absolute_manifest_roots_match_live_and_typed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        let inside = root.join("src");
        let outside = root.parent().unwrap().join("outside-22070");
        for (entry, expected) in [(&inside, Some(PathBuf::from("src"))), (&outside, None)] {
            let inputs = Inputs(HashMap::from([(
                PathBuf::from("pyproject.toml"),
                format!(
                    "[tool.setuptools.packages.find]\nwhere = ['{}']",
                    entry.display()
                ),
            )]));
            let source = Path::new("src/pkg/mod.py");
            let selected = python_import_root_selection_typed(&root, source, &inputs);
            assert_eq!(
                selected,
                PythonImportRootOutcome::Selected(PythonImportRootSelection {
                    canonical: expected.clone().unwrap_or_default(),
                    declared: expected
                })
            );
        }
    }

    #[cfg(windows)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22070: native separators in where roots remain selectable"
    )]
    fn windows_where_root_matches_live_and_typed() {
        let inputs = Inputs(HashMap::from([(
            PathBuf::from("pyproject.toml"),
            "[tool.setuptools.packages.find]\nwhere = ['src\\python']".into(),
        )]));
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap().normalize();
        let source = Path::new("src/python/pkg/mod.py");
        let expected = PathBuf::from("src").join("python");
        assert_eq!(
            python_import_root_selection_typed(&root, source, &inputs),
            PythonImportRootOutcome::Selected(PythonImportRootSelection {
                canonical: expected.clone(),
                declared: Some(expected)
            })
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22070: normalize relative setuptools roots before workspace containment"
    )]
    fn relative_manifest_roots_match_live_and_typed() {
        for (manifest, entry, source, canonical, declared) in [
            (
                "pyproject.toml",
                "src/../lib",
                "lib/pkg/mod.py",
                "lib",
                Some("lib"),
            ),
            (
                "sub/pyproject.toml",
                "../sub/lib",
                "sub/lib/pkg/mod.py",
                "sub/lib",
                Some("sub/lib"),
            ),
            ("pyproject.toml", "../outside", "pkg/mod.py", "", None),
        ] {
            let inputs = Inputs(HashMap::from([(
                PathBuf::from(manifest),
                format!("[tool.setuptools.packages.find]\nwhere = ['{entry}']"),
            )]));
            let root = Path::new("/workspace");
            let source = Path::new(source);
            let expected = PythonImportRootSelection {
                canonical: PathBuf::from(canonical),
                declared: declared.map(PathBuf::from),
            };
            assert_eq!(
                python_import_root_selection_typed(root, source, &inputs),
                PythonImportRootOutcome::Selected(expected.clone())
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: malformed packaging must not select a fallback root"
    )]
    fn malformed_manifest_does_not_fall_back() {
        let inputs = Inputs(HashMap::from([(
            PathBuf::from("pkg/pyproject.toml"),
            "[tool.setuptools.packages.find]\nwhere = ['src', 7]".into(),
        )]));
        assert_eq!(
            python_import_root_selection_typed(
                Path::new("/workspace"),
                Path::new("pkg/src/x.py"),
                &inputs
            ),
            PythonImportRootOutcome::Unknown(PythonImportRootUnknown {
                manifest: PathBuf::from("pkg/pyproject.toml"),
                cause: PythonImportRootUnknownCause::InvalidTomlShape,
            })
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: nearest manifest controls uncertain Python placement"
    )]
    fn manifest_precedence_and_syntax() {
        fn decide(files: &[(&str, &str)], source: &str) -> PythonImportRootOutcome {
            let inputs = Inputs(
                files
                    .iter()
                    .map(|(path, content)| (PathBuf::from(path), (*content).to_owned()))
                    .collect(),
            );
            python_import_root_selection_typed(Path::new("/workspace"), Path::new(source), &inputs)
        }
        let valid = "[tool.setuptools.packages.find]\nwhere = ['src']";
        let bad = "[bad";
        assert!(matches!(
            decide(
                &[("pyproject.toml", bad), ("pkg/pyproject.toml", valid)],
                "pkg/src/x.py"
            ),
            PythonImportRootOutcome::Selected(_)
        ));
        assert!(matches!(
            decide(
                &[("pyproject.toml", valid), ("pkg/pyproject.toml", bad)],
                "pkg/src/x.py"
            ),
            PythonImportRootOutcome::Unknown(_)
        ));
        assert!(matches!(
            decide(
                &[
                    ("pkg/pyproject.toml", bad),
                    (
                        "pkg/setup.py",
                        "from setuptools import setup; setup(packages=['x'])"
                    )
                ],
                "pkg/src/x.py"
            ),
            PythonImportRootOutcome::Unknown(_)
        ));
        assert!(matches!(
            decide(&[("pyproject.toml", bad)], "x.py"),
            PythonImportRootOutcome::Selected(_)
        ));
        assert!(matches!(
            decide(&[("pkg/setup.py", "def broken(:")], "pkg/src/x.py"),
            PythonImportRootOutcome::Unknown(_)
        ));
        assert!(matches!(
            decide(
                &[(
                    "pkg/setup.py",
                    "from setuptools import setup\nsetup(packages=discover(), package_dir=locations)\n"
                )],
                "pkg/src/x.py"
            ),
            PythonImportRootOutcome::Unknown(PythonImportRootUnknown {
                cause: PythonImportRootUnknownCause::DynamicSetupArguments,
                ..
            })
        ));
        assert!(matches!(
            decide(
                &[("pkg/pyproject.toml", "[tool]\nsetuptools = 'bad'")],
                "pkg/src/x.py"
            ),
            PythonImportRootOutcome::Unknown(_)
        ));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: malformed static setup arguments cannot certify roots"
    )]
    fn malformed_static_setup_arguments() {
        for call in [
            "setup(packages=42, package_dir={'': 'src'})",
            "setup(package_dir=42)",
            "setup(package_dir='src')",
            "setup(packages='pkg')",
            "setup(packages=find_packages(where=42))",
            "setup(packages=find_packages(where='/abs'))",
        ] {
            let source = format!("from setuptools import setup, find_packages\n{call}\n");
            assert_eq!(
                parse_python_packaging_roots(Path::new("setup.py"), &source),
                Err(PythonImportRootUnknownCause::InvalidSetupSyntax),
                "{call}"
            );
        }
        let source =
            "from setuptools import setup\nsetup(packages=discover(), package_dir=locations)\n";
        assert_eq!(
            parse_python_packaging_roots(Path::new("setup.py"), source),
            Err(PythonImportRootUnknownCause::DynamicSetupArguments)
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: setup string evidence distinguishes malformed literals from dynamic inputs"
    )]
    fn setup_root_checked_literal_matrix() {
        let prefix = "from setuptools import setup, find_packages\n";
        for (call, expected) in [
            ("setup(packages=[b'x'], package_dir={'': 'src'})", false),
            ("setup(packages=['x'], package_dir={'': b'src'})", false),
            ("setup(packages=find_packages(where=b'src'))", false),
            ("setup(packages=[b'x'])", false),
            ("setup(packages=None, package_dir={'': 'src'})", true),
            ("setup(packages=[''], package_dir={'': 'src'})", true),
            (
                "setup(packages=['\u{fffd}'], package_dir={'': 'src'})",
                true,
            ),
            ("setup(packages=[u'x'], package_dir={'': 'src'})", true),
            ("setup(packages=['x'], package_dir={b'': 'src'})", false),
            ("setup(packages=find_packages(b'src'))", false),
            ("setup(packages=find_packages(where='/abs'))", false),
            ("setup(packages=find_packages(where='\\\\abs'))", false),
            ("setup(packages=find_packages(where='C:dir'))", false),
        ] {
            let source = format!("{prefix}{call}\n");
            let answer = parse_python_packaging_roots(Path::new("setup.py"), &source);
            if expected {
                assert_eq!(answer, Ok(vec!["src".to_owned()]), "{call}");
            } else {
                assert_eq!(
                    answer,
                    Err(PythonImportRootUnknownCause::InvalidSetupSyntax),
                    "{call}"
                );
            }
        }
        assert!(
            parse_python_packaging_roots(
                Path::new("pyproject.toml"),
                "[tool.setuptools.packages.find]\nwhere=[\"a\\u0000b\"]"
            )
            .is_err()
        );
        let absolute = "from setuptools import setup, find_packages\nsetup(packages=find_packages(where='/abs'))\n";
        assert_eq!(parse_setuptools_setup_py_import_root(absolute), None);
        assert!(matches!(
            parse_python_packaging_roots(Path::new("setup.py"), absolute),
            Err(PythonImportRootUnknownCause::InvalidSetupSyntax)
        ));
        let damaged =
            "from setuptools import setup\nsetup(packages=['x'], package_dir={'': 's\u{fffd}'})\n";
        assert_eq!(parse_setuptools_setup_py_import_root(damaged), None);
        assert!(matches!(
            parse_python_packaging_roots(Path::new("setup.py"), damaged),
            Err(PythonImportRootUnknownCause::InvalidSetupSyntax)
        ));
        for (call, expected) in [
            (
                "setup(packages=['pkg'], package_dir={'pkg': 'src'})",
                Err(PythonImportRootUnknownCause::UnsupportedPackagingShape),
            ),
            (
                "setup(packages=['pkg'], package_dir=locations)",
                Err(PythonImportRootUnknownCause::DynamicSetupArguments),
            ),
            ("setup(package_dir={'': 'src'})", Ok(vec![])),
            (
                "setup(packages=['x'], **kwargs)",
                Err(PythonImportRootUnknownCause::DynamicSetupArguments),
            ),
            (
                "setup(packages=[p for p in xs])",
                Err(PythonImportRootUnknownCause::DynamicSetupArguments),
            ),
            (
                "setup(packages={p for p in xs})",
                Err(PythonImportRootUnknownCause::DynamicSetupArguments),
            ),
            (
                "setup(packages=(p for p in xs))",
                Err(PythonImportRootUnknownCause::DynamicSetupArguments),
            ),
            (
                "setup(package_dir={k: v for k, v in xs})",
                Err(PythonImportRootUnknownCause::DynamicSetupArguments),
            ),
        ] {
            assert_eq!(
                parse_python_packaging_roots(Path::new("setup.py"), &format!("{prefix}{call}\n")),
                expected,
                "{call}"
            );
        }
        for call in [
            "setup(packages=42, **kwargs)",
            "setup(*args, packages=[b'x'])",
            "setup(packages=r'pkg')",
            "setup(packages=u'pkg')",
            "setup(packages=f'{x}')",
            "setup(packages='a' 'b')",
            "setup(package_dir=r'src')",
            "setup(package_dir=f'{x}')",
        ] {
            assert!(
                matches!(
                    parse_python_packaging_roots(
                        Path::new("setup.py"),
                        &format!("{prefix}{call}\n")
                    ),
                    Err(PythonImportRootUnknownCause::InvalidSetupSyntax)
                ),
                "{call}"
            );
        }
        let later =
            "from setuptools import setup\nsetup(packages=discover())\nsetup(packages=[b'x'])\n";
        assert!(matches!(
            parse_python_packaging_roots(Path::new("setup.py"), later),
            Err(PythonImportRootUnknownCause::DynamicSetupArguments)
        ));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: setup string classifier distinguishes Python expression kinds"
    )]
    fn setup_string_expression_matrix() {
        let expressions = [
            ("'x'", 0),
            ("b'x'", 2),
            ("B'x'", 2),
            ("b'x' 'y'", 2),
            ("1", 2),
            ("1.0", 2),
            ("True", 2),
            ("False", 2),
            ("None", 2),
            ("...", 2),
            ("[]", 2),
            ("(1,)", 2),
            ("{1}", 2),
            ("{}", 2),
            ("[x for x in xs]", 2),
            ("{x: x for x in xs}", 2),
            ("{x for x in xs}", 2),
            ("(x for x in xs)", 2),
            ("lambda: x", 2),
            ("-1", 2),
            ("+1", 2),
            ("~True", 2),
            ("x", 1),
            ("x.y", 1),
            ("f()", 1),
            ("x[0]", 1),
            ("x + y", 1),
            ("x if y else z", 1),
            ("not x", 2),
            ("x or y", 1),
            ("x == y", 1),
            ("(y := x)", 1),
            ("u'x'", 1),
            ("r'x'", 1),
            ("f'{x}'", 1),
            ("'x' 'y'", 1),
        ];
        let mut kinds = std::collections::HashSet::new();
        for (expression, expected) in expressions {
            let source = format!("x = {expression}\n");
            let tree = parse_python_tree(&source).unwrap();
            let statement = tree.root_node().named_child(0).unwrap();
            let assignment = statement.named_child(0).unwrap();
            let value = assignment.child_by_field_name("right").unwrap();
            kinds.insert(python_unwrap_parenthesized(value).kind().to_owned());
            let actual = match classify_setup_string(value, &source) {
                SetupString::Text(_) => 0,
                SetupString::Unevaluated => 1,
                SetupString::NotAString => 2,
            };
            assert_eq!(actual, expected, "{expression}: {}", value.kind());
        }
        for kind in [
            "not_operator",
            "boolean_operator",
            "comparison_operator",
            "named_expression",
        ] {
            assert!(
                kinds.contains(kind),
                "missing expression kind {kind}: {kinds:?}"
            );
        }
        let source = "async def f():\n    x = await y\n";
        let tree = parse_python_tree(source).unwrap();
        let function = tree.root_node().named_child(0).unwrap();
        let body = function.child_by_field_name("body").unwrap();
        let assignment = body.named_child(0).unwrap().named_child(0).unwrap();
        let value = assignment.child_by_field_name("right").unwrap();
        assert_eq!(value.kind(), "await");
        assert!(matches!(
            classify_setup_string(value, source),
            SetupString::Unevaluated
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22070: well-formed pyproject.toml packaging tables name a root or report why they cannot"
    )]
    fn pyproject_packaging_tables() {
        use PythonImportRootUnknownCause::{InvalidTomlShape, UnsupportedPackagingShape};
        let roots = |toml: &str| parse_python_packaging_roots(Path::new("pyproject.toml"), toml);
        let ok = |names: &[&str]| Ok(names.iter().map(|name| (*name).to_owned()).collect());
        for (toml, expected) in [
            ("", ok(&[])),
            ("[tool.setuptools.package-dir]\n'' = 'src'", ok(&["src"])),
            (
                "[tool.setuptools]\npackage-dir = { '' = 'lib' }",
                ok(&["lib"]),
            ),
            (
                "[tool.setuptools.package-dir]\n'' = 'src'\nother = 'elsewhere'",
                Err(UnsupportedPackagingShape),
            ),
            (
                "[tool.setuptools.package-dir]\nother = 'elsewhere'",
                Err(UnsupportedPackagingShape),
            ),
            (
                "[tool.setuptools.package-dir]\n'' = 3",
                Err(InvalidTomlShape),
            ),
            (
                "[tool.setuptools.package-dir]\n'' = '/abs'",
                Err(InvalidTomlShape),
            ),
            (
                "[tool.setuptools]\npackage-dir = 'src'",
                Err(InvalidTomlShape),
            ),
            (
                "[tool.setuptools.packages.find]\nwhere = ['./src/']\n[tool.setuptools.package-dir]\n'' = 'src'",
                ok(&["src"]),
            ),
            (
                "[tool.setuptools.packages.find]\nwhere = ['src']\n[tool.setuptools.package-dir]\n'' = 'lib'",
                Err(UnsupportedPackagingShape),
            ),
            (
                "[tool.setuptools.packages.find]\nwhere = ['../src']",
                ok(&["../src"]),
            ),
            (
                "[tool.setuptools.packages.find]\nwhere = ['src/../lib']",
                ok(&["src/../lib"]),
            ),
            (
                "[tool.setuptools.packages.find]\nwhere = ['src/../lib']\n[tool.setuptools.package-dir]\n'' = 'lib'",
                ok(&["lib"]),
            ),
            (
                "[tool.setuptools.packages.find]\nwhere = ['src/..']",
                ok(&["src/.."]),
            ),
            (
                "[tool.setuptools.packages.find]\nwhere = ['a/../../shared']",
                ok(&["a/../../shared"]),
            ),
            (
                "[tool.setuptools.packages.find]\nwhere = ['src\\python']",
                ok(&["src\\python"]),
            ),
            (
                "[tool.setuptools.packages.find]\nwhere = ['/abs/src']\n[tool.setuptools.package-dir]\n'' = 'src'",
                Err(UnsupportedPackagingShape),
            ),
            (
                "[tool.setuptools.packages.find]\nwhere = ['src/../src']\n[tool.setuptools.package-dir]\n'' = 'src'",
                ok(&["src"]),
            ),
        ] {
            assert_eq!(roots(toml), expected, "{toml}");
        }
        // An unrecognized manifest name is not parsed as setup.py.
        assert_eq!(
            parse_python_packaging_roots(Path::new("other.cfg"), "setup(**options)"),
            Ok(vec![])
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22070: a recognized setup() call with arguments that cannot be read statically is unknown, not absent"
    )]
    fn setup_py_tri_state() {
        use PythonImportRootUnknownCause::{DynamicSetupArguments, UnsupportedPackagingShape};
        let prefix = "from setuptools import setup, find_packages\n";
        let roots = |source: &str| parse_python_packaging_roots(Path::new("setup.py"), source);
        let ok = |names: &[&str]| Ok(names.iter().map(|name| (*name).to_owned()).collect());
        for (source, expected) in [
            ("", ok(&[])),
            ("def setup(**kwargs): pass\nsetup(**kwargs)\n", ok(&[])),
            ("from unrelated import setup\nsetup(**kwargs)\n", ok(&[])),
            ("setup = other\nsetup(packages=variable)\n", ok(&[])),
            (
                "from setuptools import setup\ndef f():\n    setup(**kwargs)\n",
                ok(&[]),
            ),
            ("setup(name='x')", ok(&[])),
            (
                "from setuptools import setup\nsetup(name='x', version='1')\n",
                ok(&[]),
            ),
            (
                "from setuptools import setup\nsetup(package_dir={'': 'src'})\n",
                ok(&[]),
            ),
            (
                "from setuptools import setup\nsetup(packages=['a'])\n",
                ok(&[""]),
            ),
            (
                "from setuptools import setup\nsetup(packages=discover(), package_dir={'': 'src'})\n",
                ok(&["src"]),
            ),
            (
                "from setuptools import setup, find_packages\nsetup(packages=find_packages(where=variable), package_dir={'': 'src'})\n",
                ok(&["src"]),
            ),
            (
                "from setuptools import setup\nsetup(**kwargs)\n",
                Err(DynamicSetupArguments),
            ),
            (
                "from setuptools import setup\nsetup(*args)\n",
                Err(DynamicSetupArguments),
            ),
            (
                "from setuptools import setup\nsetup({'packages': []})\n",
                Err(DynamicSetupArguments),
            ),
            (
                "from setuptools import setup\nsetup(packages=['a'], packages=['b'])\n",
                Err(DynamicSetupArguments),
            ),
            (
                "from setuptools import setup\nsetup(packages=discover())\n",
                Err(DynamicSetupArguments),
            ),
            (
                "from setuptools import setup\nsetup(package_dir=locations)\n",
                Err(DynamicSetupArguments),
            ),
            (
                "from setuptools import setup\nsetup(packages=['a'], package_dir=dict())\n",
                Err(DynamicSetupArguments),
            ),
            (
                "from setuptools import setup, find_packages\nsetup(packages=find_packages(where=variable))\n",
                Err(DynamicSetupArguments),
            ),
            (
                "from setuptools import setup, find_packages\nsetup(packages=find_packages(variable))\n",
                Err(DynamicSetupArguments),
            ),
            (
                "from setuptools import setup, find_packages\nsetup(packages=find_packages(**options))\n",
                Err(DynamicSetupArguments),
            ),
            (
                "from setuptools import setup\nsetup(packages=find_packages())\n",
                Err(DynamicSetupArguments),
            ),
            (
                "from setuptools import setup\nsetup(package_dir={'pkg': 'src'})\n",
                Err(UnsupportedPackagingShape),
            ),
            (
                "from setuptools import setup\nsetup(packages=['a'], package_dir={'': 'a', 'b': 'c'})\n",
                Err(UnsupportedPackagingShape),
            ),
            (
                "from setuptools import setup\nsetup(packages=['a'], package_dir={'': 'x'})\nsetup(packages=['a'], package_dir={'': 'y'})\n",
                Err(DynamicSetupArguments),
            ),
            (
                "from setuptools import setup\nsetup(packages=['a'], package_dir={'': 'x'})\nsetup(name='b')\n",
                Err(DynamicSetupArguments),
            ),
        ] {
            assert_eq!(roots(source), expected, "{source}");
        }
        assert_eq!(
            roots(&format!(
                "{prefix}setup(packages=find_packages(where='src'))\n"
            )),
            ok(&["src"])
        );
        // The live reader reads the same shapes and answers no root for an unknown one.
        assert_eq!(
            parse_setuptools_setup_py_import_root(&format!("{prefix}setup(**options)\n")),
            None
        );
        assert_eq!(
            parse_setuptools_setup_py_import_root(&format!(
                "{prefix}setup(packages=['a'], package_dir={{'': 'src'}})\n"
            )),
            Some(PathBuf::from("src"))
        );
    }
}

#[cfg(test)]
mod issue_21881_marker_tests {
    use super::*;
    use std::collections::HashSet;

    struct Markers {
        present: HashSet<PathBuf>,
        unavailable: HashSet<PathBuf>,
        manifests: HashSet<PathBuf>,
    }
    impl PythonImportRootInputs for Markers {
        fn contains(&self, path: &Path) -> bool {
            self.present.contains(path) || self.manifests.contains(path)
        }
        fn marker_presence(&self, path: &Path) -> PythonMarkerPresence {
            if self.unavailable.contains(path) {
                PythonMarkerPresence::Unavailable
            } else if self.present.contains(path) {
                PythonMarkerPresence::Present
            } else {
                PythonMarkerPresence::Absent
            }
        }
        fn configuration_source(&self, path: &Path) -> std::io::Result<Option<Cow<'_, str>>> {
            Ok(self.manifests.contains(path).then_some(Cow::Borrowed(
                "[tool.setuptools.packages.find]\nwhere = ['src']",
            )))
        }
    }

    fn markers(present: &[&str], unavailable: &[&str], manifests: &[&str]) -> Markers {
        let set = |paths: &[&str]| paths.iter().map(PathBuf::from).collect();
        Markers {
            present: set(present),
            unavailable: set(unavailable),
            manifests: set(manifests),
        }
    }

    fn select(inputs: &Markers, source: &str) -> PythonImportRootOutcome {
        python_import_root_selection_typed(Path::new("/workspace"), Path::new(source), inputs)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: an unavailable __init__.py above the outermost present marker changes the package root"
    )]
    fn an_unavailable_marker_matters_only_above_the_outermost_present_one() {
        // Unavailable marker above the outermost present one.
        let above = markers(&["a/b/__init__.py"], &["a/__init__.py"], &[]);
        assert!(
            matches!(
                select(&above, "a/b/c/mod.py"),
                PythonImportRootOutcome::Unknown(PythonImportRootUnknown {
                    cause: PythonImportRootUnknownCause::Unavailable,
                    ..
                })
            ),
            "{:?}",
            select(&above, "a/b/c/mod.py")
        );
        // No present marker and an unavailable one directly below the project
        // root: were it present, its parent is still the project root.
        let none = markers(&[], &["a/__init__.py"], &[]);
        assert_eq!(
            select(&none, "a/b/mod.py"),
            PythonImportRootOutcome::Selected(PythonImportRootSelection {
                canonical: PathBuf::new(),
                declared: None,
            })
        );
        // An unavailable marker deeper than that could move the root.
        let deeper = markers(&[], &["a/b/__init__.py"], &[]);
        assert!(matches!(
            select(&deeper, "a/b/c/mod.py"),
            PythonImportRootOutcome::Unknown(_)
        ));
        // Unavailable marker below the outermost present one: the chain end is known.
        let below = markers(&["a/__init__.py"], &["a/b/__init__.py"], &[]);
        assert_eq!(
            select(&below, "a/b/c/mod.py"),
            PythonImportRootOutcome::Selected(PythonImportRootSelection {
                canonical: PathBuf::new(),
                declared: None,
            })
        );
        // A present marker keeps its answer when no marker is unavailable.
        let clean = markers(&["a/__init__.py"], &[], &[]);
        assert!(matches!(
            select(&clean, "a/b/mod.py"),
            PythonImportRootOutcome::Selected(_)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: an unavailable root __init__.py cannot move the root of a depth-one package"
    )]
    fn an_unavailable_root_marker_above_a_depth_one_package_keeps_the_project_root() {
        let inputs = markers(&["pkg/__init__.py"], &["__init__.py"], &[]);
        assert_eq!(
            select(&inputs, "pkg/mod.py"),
            PythonImportRootOutcome::Selected(PythonImportRootSelection {
                canonical: PathBuf::new(),
                declared: None,
            })
        );
    }

    /// The selection is `Selected(r)` exactly when every way of resolving the
    /// unavailable markers yields the same root `r`.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: marker fallback must be unknown exactly when some completion changes the root"
    )]
    fn the_marker_ladder_is_selected_exactly_when_every_completion_agrees() {
        fn concrete_root(dirs: &[PathBuf], present: &[bool]) -> PathBuf {
            // The outermost present marker is the shortest directory.
            let outermost = (0..dirs.len()).find(|index| present[*index]);
            outermost
                .and_then(|index| dirs[index].parent())
                .unwrap_or_else(|| Path::new(""))
                .to_path_buf()
        }
        for depth in 1..=5usize {
            let components = (0..depth)
                .map(|index| format!("d{index}"))
                .collect::<Vec<_>>();
            // Directories from the project root down to the file's parent.
            let dirs = (0..=depth)
                .map(|length| components[..length].iter().collect::<PathBuf>())
                .collect::<Vec<_>>();
            let file = format!("{}/mod.py", components.join("/"));
            for code in 0..3usize.pow(dirs.len() as u32) {
                let states = (0..dirs.len())
                    .map(|index| (code / 3usize.pow(index as u32)) % 3)
                    .collect::<Vec<_>>();
                let (mut present, mut unavailable) = (Vec::new(), Vec::new());
                for (directory, state) in dirs.iter().zip(&states) {
                    let marker = directory.join("__init__.py");
                    match state {
                        1 => present.push(marker),
                        2 => unavailable.push(marker),
                        _ => {}
                    }
                }
                let unknown_indices = (0..dirs.len())
                    .filter(|index| states[*index] == 2)
                    .collect::<Vec<_>>();
                let mut roots = std::collections::BTreeSet::new();
                for completion in 0..(1usize << unknown_indices.len()) {
                    let mut concrete = states.iter().map(|state| *state == 1).collect::<Vec<_>>();
                    for (bit, index) in unknown_indices.iter().enumerate() {
                        concrete[*index] = completion >> bit & 1 == 1;
                    }
                    roots.insert(concrete_root(&dirs, &concrete));
                }
                let inputs = Markers {
                    present: present.iter().cloned().collect(),
                    unavailable: unavailable.iter().cloned().collect(),
                    manifests: HashSet::new(),
                };
                let outcome = select(&inputs, &file);
                match (roots.len(), &outcome) {
                    (1, PythonImportRootOutcome::Selected(selection)) => assert_eq!(
                        Some(&selection.canonical),
                        roots.iter().next(),
                        "{file} states {states:?}"
                    ),
                    (1, other) => {
                        panic!("{file} states {states:?}: expected Selected, got {other:?}")
                    }
                    (_, PythonImportRootOutcome::Unknown(_)) => {}
                    (_, other) => panic!(
                        "{file} states {states:?}: completions {roots:?} disagree, got {other:?}"
                    ),
                }
            }
        }
    }

    #[test]
    fn a_nearer_manifest_wins_before_the_marker_fallback() {
        let inputs = markers(&[], &["a/__init__.py"], &["a/pyproject.toml"]);
        assert_eq!(
            select(&inputs, "a/src/mod.py"),
            PythonImportRootOutcome::Selected(PythonImportRootSelection {
                canonical: PathBuf::from("a/src"),
                declared: Some(PathBuf::from("a/src")),
            })
        );
    }
}
