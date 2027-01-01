//! Same-file Scala implicit-conversion and value-class/opaque adaptation.
//!
//! Selection is structural: tree-sitter fields, declaration ranges, and
//! procedure identities. A uniquely selected conversion is never treated as
//! identity merely because its body is missing. An incomplete catalog walk
//! never certifies that a candidate is unique.
//!
//! A `given` declares the language's conversion only when its carrier binds
//! the Scala library declaration. A source-owned, imported, aliased, or
//! shadowed type that happens to be spelled `Conversion` is not a carrier,
//! exactly as a source-owned `AnyVal` is not a value-class base.

use std::sync::Arc;

use crate::analyzer::scala::semantic::scala_type_name_is_language_defined;

use tree_sitter::Node;

use brokk_bifrost_semantic::analyzer::semantic::lowering::nonempty_node_text as nonempty_text;

use brokk_bifrost_analysis::analyzer::semantic::ProcedureId;

use brokk_bifrost_core::analyzer::tree_walk::children_by_field_name;

use brokk_bifrost_core::analyzer::tree_walk::{named_children, non_comment_named_children};

use brokk_bifrost_core::analyzer::Range;
use brokk_bifrost_core::analyzer::model::{ImportInfo, ScalaExportSelector};
use brokk_bifrost_core::analyzer::structural::adapter_helpers::{nearest_ancestor, node_range};
use brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole;
use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_jvm::scala::ambient_use::scala_has_modifier;
use brokk_bifrost_jvm::scala::graph::namespace::{
    scala_nearest_unindexed_type_owner, scala_unindexed_type_binding_shadows,
};
use brokk_bifrost_jvm::scala::imports::{
    scala_export_info_from_node, scala_import_infos_from_node, scala_lexical_scope_path,
};
use brokk_bifrost_jvm::scala::resolution::scala_identifier_spelling;
use brokk_bifrost_jvm::scala::structural::{
    SCALA_KIND_TABLE, SCALA_STRUCTURAL_SPEC, scala_occurrence_role,
};

use brokk_bifrost_jvm::scala::scala_default_type_name;

use brokk_bifrost_jvm::scala::wildcard_imports::scala_enclosing_package_segments_at;

use brokk_bifrost_jvm::scala::wildcard_imports::scala_import_visible_at;

use brokk_bifrost_jvm::scala::wildcard_imports::scala_package_prefixes_at;

use brokk_bifrost_jvm::scala::supertypes::scala_type_lookup_segments;

const ADAPTATION_NODE_BUDGET: usize = 256;
const ADAPTATION_COLLECT_NODE_BUDGET: usize = 32_768;

/// The Scala library trait a `given` must implement to be the language's
/// implicit conversion mechanism.
const LIBRARY_CONVERSION_NAME: &str = "Conversion";

type NominalType = Arc<[String]>;
type NominalTypePair = (NominalType, NominalType);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScalaConversionCallableKind {
    Function,
    Constructor { value_class: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdaptationFailure {
    Unresolved,
    Ambiguous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScalaTypeBinding<'tree> {
    Declaration(Node<'tree>),
    TypeParameter,
    Prelude,
}

/// See [`ScalaAdaptationCatalog::library_name`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LibraryName {
    /// No other binding is visible.
    Library,
    /// None is visible, but a wildcard import or export, or the unread rest
    /// of a large file, could supply one.
    Unproven,
    /// The file declares, imports or exports the name.
    Rebound,
}

fn is_interpolation_name(name: &str) -> bool {
    name == "StringContext" || scala_type_name_is_language_defined(name)
}

#[derive(Debug, Clone)]
struct CatalogImport {
    info: ImportInfo,
    given_wildcard: bool,
    owner_shadowed: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct SelectedScalaAdaptation {
    pub(crate) kind: SelectedAdaptationKind,
    #[allow(dead_code)]
    pub(crate) source_type: Arc<[String]>,
    #[allow(dead_code)]
    pub(crate) target_type: Arc<[String]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectedAdaptationKind {
    ImplicitCall {
        procedure: Option<ProcedureId>,
        callable: ScalaConversionCallableKind,
    },
    OpaqueWrap,
    OpaqueUnwrap,
}

#[derive(Debug, Clone)]
struct ScalaImplicitConversion<'tree> {
    node: Node<'tree>,
    scope: Node<'tree>,
    owner: Option<Node<'tree>>,
    name: Box<str>,
    source_type: Arc<[String]>,
    target_type: Arc<[String]>,
    procedure: Option<ProcedureId>,
    callable_kind: ScalaConversionCallableKind,
}

#[derive(Debug, Clone)]
pub(crate) struct ScalaValueClass<'tree> {
    pub(crate) class: Node<'tree>,
    #[allow(dead_code)]
    pub(crate) name: Box<str>,
    pub(crate) payload_name: Box<str>,
    pub(crate) payload_type: Arc<[String]>,
    #[allow(dead_code)]
    pub(crate) wrapper_type: Arc<[String]>,
    pub(crate) constructor: Option<ProcedureId>,
}

struct ScalaWrapperMetadata<'tree> {
    class: Node<'tree>,
    name: Box<str>,
    payload_name: Box<str>,
    payload_type: Arc<[String]>,
    wrapper_type: Arc<[String]>,
    constructor: Option<ProcedureId>,
}

#[derive(Debug, Clone)]
struct ScalaOpaqueAlias<'tree> {
    owner: Option<Node<'tree>>,
    node: Node<'tree>,
    alias: Arc<[String]>,
    underlying: Arc<[String]>,
}

#[derive(Debug, Clone)]
struct TypeDeclaration<'tree> {
    node: Node<'tree>,
    enclosing_template: Option<Node<'tree>>,
    package: Arc<[String]>,
    owners: Arc<[String]>,
    name: Box<str>,
}

impl TypeDeclaration<'_> {
    fn full_path(&self) -> Vec<String> {
        let mut path = Vec::with_capacity(self.package.len() + self.owners.len() + 1);
        path.extend(self.package.iter().cloned());
        path.extend(self.owners.iter().cloned());
        path.push(self.name.to_string());
        path
    }
}

struct ScalaTermBinding<'tree> {
    binder: Node<'tree>,
    scope: Node<'tree>,
    activation: Range,
}

impl ScalaTermBinding<'_> {
    fn is_active_at(&self, source: &str, name: &str, site: Node<'_>) -> bool {
        nonempty_text(source, self.binder) == Some(name)
            && self.activation.start_byte <= site.start_byte()
            && site.start_byte() < self.activation.end_byte
            && owner_encloses(Some(self.scope), site)
    }
}

pub(crate) struct ScalaAdaptationCatalog<'tree> {
    conversions: Vec<ScalaImplicitConversion<'tree>>,
    value_classes: Vec<ScalaValueClass<'tree>>,
    opaque_aliases: Vec<ScalaOpaqueAlias<'tree>>,
    type_declarations: Vec<TypeDeclaration<'tree>>,
    imports: Vec<CatalogImport>,
    term_bindings: Vec<ScalaTermBinding<'tree>>,
    /// The names string interpolation relies on that this file declares,
    /// imports or exports, in any scope. See [`Self::library_name`].
    rebound_interpolation_names: HashSet<Box<str>>,
    /// Whether an export binds names that this file does not spell out.
    has_open_export: bool,
    complete: bool,
}

impl<'tree> ScalaAdaptationCatalog<'tree> {
    pub(crate) fn collect(
        source: &str,
        root: Node<'tree>,
        procedure_targets: &HashMap<usize, ProcedureId>,
    ) -> Self {
        let Ok(catalog) = Self::collect_charged(source, root, procedure_targets, &mut || {
            Ok::<_, std::convert::Infallible>(())
        });
        catalog
    }

    /// Collect with `charge` called once per item: before each examined node,
    /// and after the walk before each import's owner-shadowing check, each
    /// given and each class in both class passes. Lowering can stop between
    /// items on its work budget or cancellation. Lookups inside one item
    /// (`resolve_stable_owner`, `type_declaration`, `bind_nominal_type`, which
    /// lowering-time `select` shares) are not charged per candidate (#23671).
    /// The fixed node cap still marks the catalog incomplete on its own.
    pub(crate) fn collect_charged<Stop>(
        source: &str,
        root: Node<'tree>,
        procedure_targets: &HashMap<usize, ProcedureId>,
        charge: &mut impl FnMut() -> Result<(), Stop>,
    ) -> Result<Self, Stop> {
        let mut conversions = Vec::new();
        let mut class_nodes = Vec::new();
        let mut opaque_aliases = Vec::new();
        let mut type_declarations = Vec::new();
        let mut imports = Vec::new();
        let mut term_bindings = Vec::new();
        let mut given_nodes = Vec::new();
        let mut rebound_interpolation_names = HashSet::default();
        let mut has_open_export = false;
        let mut stack = vec![root];
        let mut examined = 0_usize;
        let mut complete = true;
        while let Some(node) = stack.pop() {
            charge()?;
            examined += 1;
            if examined > ADAPTATION_COLLECT_NODE_BUDGET {
                complete = false;
                break;
            }
            let role = scala_occurrence_role(node, source);
            let is_self_alias = node.kind() == "identifier"
                && node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "self_type");
            if (is_self_alias
                || matches!(
                    role,
                    Some(OccurrenceRole::Binder | OccurrenceRole::DeclarationName)
                ))
                && let Some(name) = nonempty_text(source, node).map(scala_identifier_spelling)
                && is_interpolation_name(name)
            {
                rebound_interpolation_names.insert(name.into());
            }
            if role == Some(OccurrenceRole::Binder) {
                let scope = scala_scope_for(node, root);
                let Some(activation) =
                    SCALA_STRUCTURAL_SPEC.binding_activation(node, node_range(scope))
                else {
                    complete = false;
                    break;
                };
                term_bindings.push(ScalaTermBinding {
                    binder: node,
                    scope,
                    activation: activation.activation,
                });
            }
            match node.kind() {
                "function_definition" if scala_has_modifier(node, "implicit") => {
                    if let Some(conversion) =
                        implicit_def_conversion(node, source, procedure_targets)
                    {
                        conversions.push(conversion);
                    }
                }
                "given_definition" => {
                    given_nodes.push(node);
                }
                "class_definition" => {
                    class_nodes.push(node);
                    if let Some(declaration) = type_declaration(node, source, root) {
                        type_declarations.push(declaration);
                    }
                }
                "object_definition" | "trait_definition" | "enum_definition" => {
                    if let Some(declaration) = type_declaration(node, source, root) {
                        type_declarations.push(declaration);
                    }
                }
                "type_definition" => {
                    if let Some(alias) = opaque_alias(node, source, root) {
                        opaque_aliases.push(alias);
                    }
                    if let Some(declaration) = type_declaration(node, source, root) {
                        type_declarations.push(declaration);
                    }
                }
                "export_declaration" => match scala_export_info_from_node(node, source) {
                    Some(export) => {
                        for selector in export.selectors {
                            match selector {
                                ScalaExportSelector::Named {
                                    visible_name: Some(name),
                                    ..
                                } => {
                                    let name = scala_identifier_spelling(&name);
                                    if is_interpolation_name(name) {
                                        rebound_interpolation_names.insert(name.into());
                                    }
                                }
                                ScalaExportSelector::Named {
                                    visible_name: None, ..
                                } => {}
                                ScalaExportSelector::Wildcard
                                | ScalaExportSelector::GivenWildcard => has_open_export = true,
                            }
                        }
                    }
                    None => has_open_export = true,
                },
                "import_declaration" => {
                    let given_wildcard = import_is_given_wildcard(node, source);
                    imports.extend(scala_import_infos_from_node(node, source).into_iter().map(
                        |info| CatalogImport {
                            info,
                            given_wildcard,
                            owner_shadowed: false,
                        },
                    ));
                }
                _ => {}
            }
            let mut children = named_children(node);
            children.reverse();
            stack.extend(children);
        }
        // Resolve roots at the import declaration, before a later use can
        // introduce a different lexical binder with the same spelling.
        let mut shadowed_owners = Vec::with_capacity(imports.len());
        for import in &imports {
            charge()?;
            let shadowed = 'shadowed: {
                let Some(path) = import_owner_path(import) else {
                    break 'shadowed false;
                };
                let Some(root_name) = path.first() else {
                    break 'shadowed false;
                };
                let declaration = import_declaration(import, root);
                let Ok(owner) = resolve_stable_owner(&type_declarations, source, path, declaration)
                else {
                    break 'shadowed false;
                };
                let root_owner = std::iter::successors(Some(owner.node), |node| node.parent())
                    .find(|node| {
                        is_stable_owner(*node)
                            && template_name(*node, source).as_deref() == Some(root_name)
                    });
                let owner_scope = root_owner.map_or(root, |node| scala_scope_for(node, root));
                let shadows_owner = |scope| {
                    owner_encloses(Some(scope), declaration)
                        && owner_encloses(Some(owner_scope), scope)
                };
                term_bindings.iter().any(|binding| {
                    binding.is_active_at(source, root_name, declaration)
                        && shadows_owner(binding.scope)
                }) || imports_visible_at(&imports, source, declaration)
                    .iter()
                    .any(|other| {
                        !other.info.is_wildcard
                            && other.info.local_name() == Some(root_name)
                            && shadows_owner(scala_scope_for(import_declaration(other, root), root))
                    })
            };
            shadowed_owners.push(shadowed);
        }
        for (import, shadowed) in imports.iter_mut().zip(shadowed_owners) {
            import.owner_shadowed = shadowed;
        }
        rebound_interpolation_names.extend(
            imports
                .iter()
                .filter(|import| !import.info.is_wildcard)
                .filter_map(|import| import.info.local_name())
                .map(scala_identifier_spelling)
                .filter(|name| is_interpolation_name(name))
                .map(Box::from),
        );
        let mut catalog = Self {
            conversions,
            value_classes: Vec::new(),
            opaque_aliases,
            type_declarations,
            imports,
            term_bindings,
            rebound_interpolation_names,
            has_open_export,
            complete,
        };
        // A given is the language's conversion only when its carrier binds the
        // Scala library declaration, so the candidate cannot be recognized
        // until the walk has collected this file's type declarations, imports,
        // and lexical bindings.
        for node in given_nodes {
            charge()?;
            if let Some(conversion) = given_conversion(node, source, procedure_targets, &catalog) {
                catalog.conversions.push(conversion);
            }
        }
        for class in &class_nodes {
            charge()?;
            if scala_has_modifier(*class, "implicit")
                && let Some(conversion) =
                    implicit_class_conversion(*class, source, root, procedure_targets, &catalog)
            {
                catalog.conversions.push(conversion);
            }
        }
        let mut value_classes = Vec::new();
        for class in class_nodes {
            charge()?;
            value_classes.extend(value_class_declaration(
                class,
                source,
                root,
                procedure_targets,
                &catalog,
            ));
        }
        catalog.value_classes = value_classes;
        Ok(catalog)
    }

    pub(crate) fn select(
        &self,
        source: &str,
        use_site: Node<'tree>,
        source_type: &[String],
        target_type: &[String],
    ) -> Result<SelectedScalaAdaptation, AdaptationFailure> {
        if self.types_match(source, source_type, use_site, target_type, use_site) {
            return Err(AdaptationFailure::Unresolved);
        }
        let mut matches = Vec::new();
        for conversion in &self.conversions {
            if self.types_match(
                source,
                &conversion.source_type,
                conversion.node,
                source_type,
                use_site,
            ) && self.types_match(
                source,
                &conversion.target_type,
                conversion.node,
                target_type,
                use_site,
            ) && self.conversion_in_scope(source, conversion, use_site, source_type, target_type)
            {
                matches.push(SelectedScalaAdaptation {
                    kind: SelectedAdaptationKind::ImplicitCall {
                        procedure: conversion.procedure,
                        callable: conversion.callable_kind,
                    },
                    source_type: Arc::clone(&conversion.source_type),
                    target_type: Arc::clone(&conversion.target_type),
                });
            }
        }
        for alias in &self.opaque_aliases {
            if !owner_encloses(alias.owner, use_site) {
                continue;
            }
            if self.types_match(source, &alias.underlying, alias.node, source_type, use_site)
                && self.types_match(source, &alias.alias, alias.node, target_type, use_site)
            {
                matches.push(SelectedScalaAdaptation {
                    kind: SelectedAdaptationKind::OpaqueWrap,
                    source_type: Arc::clone(&alias.underlying),
                    target_type: Arc::clone(&alias.alias),
                });
            }
            if self.types_match(source, &alias.alias, alias.node, source_type, use_site)
                && self.types_match(source, &alias.underlying, alias.node, target_type, use_site)
            {
                matches.push(SelectedScalaAdaptation {
                    kind: SelectedAdaptationKind::OpaqueUnwrap,
                    source_type: Arc::clone(&alias.alias),
                    target_type: Arc::clone(&alias.underlying),
                });
            }
        }
        match matches.len() {
            1 if self.complete => Ok(matches.remove(0)),
            n if n >= 2 => Err(AdaptationFailure::Ambiguous),
            _ => Err(AdaptationFailure::Unresolved),
        }
    }

    pub(crate) fn value_class_for_type(
        &self,
        source: &str,
        use_site: Node<'tree>,
        type_path: &[String],
    ) -> Option<&ScalaValueClass<'tree>> {
        let ScalaTypeBinding::Declaration(node) =
            self.bind_nominal_type(source, type_path, use_site).ok()?
        else {
            return None;
        };
        let mut found = self
            .value_classes
            .iter()
            .filter(|class| class.class.id() == node.id())
            .collect::<Vec<_>>();
        match found.len() {
            1 => found.pop(),
            _ => None,
        }
    }

    pub(crate) fn value_class_unwrap(
        &self,
        source: &str,
        wrapper_type: &[String],
        field: &str,
        use_site: Node<'tree>,
    ) -> Option<&ScalaValueClass<'tree>> {
        let class = self.value_class_for_type(source, use_site, wrapper_type)?;
        (class.payload_name.as_ref() == field).then_some(class)
    }

    pub(crate) fn bind_nominal_type(
        &self,
        source: &str,
        type_path: &[String],
        use_site: Node<'tree>,
    ) -> Result<ScalaTypeBinding<'tree>, AdaptationFailure> {
        let declarations = &self.type_declarations;
        let imports = &self.imports;
        let path = type_path;
        if !self.complete || path.is_empty() {
            return Err(AdaptationFailure::Unresolved);
        }
        if path.len() == 1 {
            let name = path[0].as_str();
            if scala_unindexed_type_binding_shadows(source, use_site, name) {
                return Ok(ScalaTypeBinding::TypeParameter);
            }
            if let Some(declaration) = unique_nested_type(declarations, name, use_site)? {
                return Ok(ScalaTypeBinding::Declaration(declaration.node));
            }
            if let Some(declaration) =
                unique_imported_type(declarations, imports, source, name, use_site)?
            {
                return Ok(ScalaTypeBinding::Declaration(declaration.node));
            }
            if let Some(declaration) = unique_top_level_type(declarations, source, name, use_site)?
            {
                return Ok(ScalaTypeBinding::Declaration(declaration.node));
            }
            if is_library_type_path(path) {
                return Ok(ScalaTypeBinding::Prelude);
            }
            return Err(AdaptationFailure::Unresolved);
        }
        if path[0] != "_root_"
            && (scala_unindexed_type_binding_shadows(source, use_site, &path[0])
                || self
                    .term_bindings
                    .iter()
                    .any(|binding| binding.is_active_at(source, &path[0], use_site))
                || imports_visible_at(imports, source, use_site)
                    .iter()
                    .any(|import| {
                        import.info.is_wildcard
                            || import.info.local_name() == Some(path[0].as_str())
                    }))
        {
            return Err(AdaptationFailure::Unresolved);
        }
        if let Some(declaration) = unique_exact_type(declarations, path)? {
            return Ok(ScalaTypeBinding::Declaration(declaration.node));
        }
        if is_library_type_path(path) {
            return Ok(ScalaTypeBinding::Prelude);
        }
        Err(AdaptationFailure::Unresolved)
    }

    /// What this file shows about a name that string interpolation relies on.
    /// A declaration or import counts in whichever scope it is, because the
    /// type of an interpolated value can be written outside the scope that
    /// interpolates it.
    ///
    /// Lowering reads one file and its products are keyed by that file, so a
    /// declaration in another file of the package is not visible here. The
    /// same holds for the names that `bind_nominal_type` binds to the prelude.
    pub(crate) fn library_name(&self, name: &str) -> LibraryName {
        assert!(is_interpolation_name(name), "{name} is not tracked");
        if self.rebound_interpolation_names.contains(name) {
            LibraryName::Rebound
        } else if !self.complete
            || self.has_open_export
            || self.imports.iter().any(|import| import.info.is_wildcard)
        {
            LibraryName::Unproven
        } else {
            LibraryName::Library
        }
    }

    fn types_match(
        &self,
        source: &str,
        left: &[String],
        left_site: Node<'tree>,
        right: &[String],
        right_site: Node<'tree>,
    ) -> bool {
        match (
            self.bind_nominal_type(source, left, left_site),
            self.bind_nominal_type(source, right, right_site),
        ) {
            (Ok(ScalaTypeBinding::Declaration(left)), Ok(ScalaTypeBinding::Declaration(right))) => {
                left.id() == right.id()
            }
            (Ok(ScalaTypeBinding::Prelude), Ok(ScalaTypeBinding::Prelude)) => {
                scala_nominal_types_match(left, right)
            }
            (Ok(ScalaTypeBinding::TypeParameter), Ok(ScalaTypeBinding::TypeParameter)) => {
                left == right
                    && scala_nearest_unindexed_type_owner(source, left_site, &left[0])
                        == scala_nearest_unindexed_type_owner(source, right_site, &right[0])
            }
            _ => false,
        }
    }

    fn payload_matches(
        &self,
        source: &str,
        class: &ScalaValueClass<'tree>,
        observed: &[String],
        use_site: Node<'tree>,
    ) -> bool {
        self.types_match(source, &class.payload_type, class.class, observed, use_site)
    }

    pub(crate) fn value_class_boxes(
        &self,
        source: &str,
        use_site: Node<'tree>,
        payload_type: &[String],
        wrapper_type: &[String],
    ) -> bool {
        self.value_class_unboxes(source, use_site, wrapper_type, payload_type)
    }

    pub(crate) fn value_class_unboxes(
        &self,
        source: &str,
        use_site: Node<'tree>,
        wrapper_type: &[String],
        payload_type: &[String],
    ) -> bool {
        self.value_class_for_type(source, use_site, wrapper_type)
            .is_some_and(|class| self.payload_matches(source, class, payload_type, use_site))
    }

    fn conversion_in_scope(
        &self,
        source: &str,
        conversion: &ScalaImplicitConversion<'tree>,
        use_site: Node<'tree>,
        source_type: &[String],
        target_type: &[String],
    ) -> bool {
        if owner_encloses(Some(conversion.scope), use_site) {
            if is_local_scope(conversion.scope)
                && use_site.start_byte() < conversion.node.start_byte()
            {
                return false;
            }
            return true;
        }
        if self.companion_in_implicit_scope(source, conversion, use_site, source_type, target_type)
        {
            return true;
        }
        self.explicit_import_selects(source, conversion, use_site)
    }

    fn companion_in_implicit_scope(
        &self,
        source: &str,
        conversion: &ScalaImplicitConversion<'tree>,
        use_site: Node<'tree>,
        source_type: &[String],
        target_type: &[String],
    ) -> bool {
        let Some(owner) = conversion.owner else {
            return false;
        };
        if owner.kind() != "object_definition" {
            return false;
        }
        let Some(companion) = unique_companion_class(&self.type_declarations, owner, source) else {
            return false;
        };
        let companion_path = companion.full_path();
        self.types_match(
            source,
            &companion_path,
            companion.node,
            source_type,
            use_site,
        ) || self.types_match(
            source,
            &companion_path,
            companion.node,
            target_type,
            use_site,
        )
    }

    fn explicit_import_selects(
        &self,
        source: &str,
        conversion: &ScalaImplicitConversion<'tree>,
        use_site: Node<'tree>,
    ) -> bool {
        let Some(owner) = conversion.owner else {
            return false;
        };
        let mut matched = false;
        for import in imports_visible_at(&self.imports, source, use_site) {
            if import.info.is_wildcard
                || import.given_wildcard
                || import_source_member(import) != Some(conversion.name.as_ref())
            {
                continue;
            }
            match resolve_import_owner(self, source, import, use_site) {
                Ok(declared) if declared.node.id() == owner.id() => matched = true,
                _ => return false,
            }
        }
        matched
    }
}

fn unique_companion_class<'a, 'tree>(
    declarations: &'a [TypeDeclaration<'tree>],
    owner: Node<'tree>,
    source: &str,
) -> Option<&'a TypeDeclaration<'tree>> {
    let owner_name = template_name(owner, source)?;
    let owner_package = compilation_unit(owner)
        .map(|root| scala_enclosing_package_segments_at(root, source, owner.start_byte()))
        .unwrap_or_default();
    let owner_owners = enclosing_template_names(owner, source);
    let companions = declarations
        .iter()
        .filter(|declaration| {
            matches!(
                declaration.node.kind(),
                "class_definition" | "trait_definition" | "enum_definition"
            ) && declaration.name.as_ref() == owner_name.as_ref()
                && declaration.package.as_ref() == owner_package.as_slice()
                && declaration.owners.as_ref() == owner_owners.as_slice()
        })
        .collect::<Vec<_>>();
    match companions.as_slice() {
        [companion] => Some(*companion),
        _ => None,
    }
}

fn implicit_def_conversion<'tree>(
    node: Node<'tree>,
    source: &str,
    procedure_targets: &HashMap<usize, ProcedureId>,
) -> Option<ScalaImplicitConversion<'tree>> {
    let name = node
        .child_by_field_name("name")
        .and_then(|name| nonempty_text(source, name))?;
    let (source_type, _) = single_strict_value_parameter(node, source)?;
    direct_function_conversion(node, source, name, source_type, procedure_targets)
}

fn direct_function_conversion<'tree>(
    node: Node<'tree>,
    source: &str,
    name: &str,
    source_type: Arc<[String]>,
    procedure_targets: &HashMap<usize, ProcedureId>,
) -> Option<ScalaImplicitConversion<'tree>> {
    let target_type = declared_result_type(node, source)?;
    Some(scala_conversion(
        node,
        Box::from(name),
        source_type,
        target_type,
        procedure_targets.get(&node.id()).copied(),
        ScalaConversionCallableKind::Function,
    ))
}

fn given_conversion<'tree>(
    node: Node<'tree>,
    source: &str,
    procedure_targets: &HashMap<usize, ProcedureId>,
    catalog: &ScalaAdaptationCatalog<'tree>,
) -> Option<ScalaImplicitConversion<'tree>> {
    if node.child_by_field_name("type_parameters").is_some() {
        return None;
    }
    let name = node
        .child_by_field_name("name")
        .and_then(|name| nonempty_text(source, name))
        .unwrap_or("given");
    if let Some((source_type, _)) = single_strict_value_parameter(node, source) {
        return direct_function_conversion(node, source, name, source_type, procedure_targets);
    }
    let return_type = node.child_by_field_name("return_type")?;
    let (source_type, target_type) = conversion_type_pair(return_type, source, catalog)?;
    let body = given_body(node)?;
    let callable = conversion_callable_from_body(body, source)?;
    Some(scala_conversion(
        node,
        Box::from(name),
        source_type,
        target_type,
        procedure_targets.get(&callable.id()).copied(),
        ScalaConversionCallableKind::Function,
    ))
}

fn implicit_class_conversion<'tree>(
    node: Node<'tree>,
    source: &str,
    root: Node<'tree>,
    procedure_targets: &HashMap<usize, ProcedureId>,
    catalog: &ScalaAdaptationCatalog<'tree>,
) -> Option<ScalaImplicitConversion<'tree>> {
    let metadata = scala_wrapper_metadata(node, source, root, procedure_targets)?;
    let value_class = extends_language_anyval(node, source, catalog);
    Some(scala_conversion(
        node,
        metadata.name,
        metadata.payload_type,
        metadata.wrapper_type,
        metadata.constructor,
        ScalaConversionCallableKind::Constructor { value_class },
    ))
}

fn value_class_declaration<'tree>(
    node: Node<'tree>,
    source: &str,
    root: Node<'tree>,
    procedure_targets: &HashMap<usize, ProcedureId>,
    catalog: &ScalaAdaptationCatalog<'tree>,
) -> Option<ScalaValueClass<'tree>> {
    if !extends_language_anyval(node, source, catalog) {
        return None;
    }
    let metadata = scala_wrapper_metadata(node, source, root, procedure_targets)?;
    Some(ScalaValueClass {
        class: metadata.class,
        name: metadata.name,
        payload_name: metadata.payload_name,
        payload_type: metadata.payload_type,
        wrapper_type: metadata.wrapper_type,
        constructor: metadata.constructor,
    })
}

fn scala_wrapper_metadata<'tree>(
    node: Node<'tree>,
    source: &str,
    root: Node<'tree>,
    procedure_targets: &HashMap<usize, ProcedureId>,
) -> Option<ScalaWrapperMetadata<'tree>> {
    let name = node
        .child_by_field_name("name")
        .and_then(|name| nonempty_text(source, name))?;
    let (payload_name, payload_type) = unique_class_parameter(node, source)?;
    let wrapper_type = declaration_path(node, source, root)
        .unwrap_or_else(|| Arc::<[String]>::from(vec![name.to_string()]));
    Some(ScalaWrapperMetadata {
        class: node,
        name: Box::from(name),
        payload_name,
        payload_type,
        wrapper_type,
        constructor: procedure_targets.get(&node.id()).copied(),
    })
}

fn opaque_alias<'tree>(
    node: Node<'tree>,
    source: &str,
    root: Node<'tree>,
) -> Option<ScalaOpaqueAlias<'tree>> {
    if !named_children(node)
        .into_iter()
        .any(|child| child.kind() == "opaque_modifier")
    {
        return None;
    }
    if node.child_by_field_name("type_parameters").is_some() {
        return None;
    }
    let name = node
        .child_by_field_name("name")
        .and_then(|name| nonempty_text(source, name))?;
    let underlying = node.child_by_field_name("type")?;
    let underlying = type_identity(underlying, source)?;
    let alias = declaration_path(node, source, root)
        .unwrap_or_else(|| Arc::<[String]>::from(vec![name.to_string()]));
    Some(ScalaOpaqueAlias {
        owner: enclosing_template(node),
        node,
        alias,
        underlying,
    })
}

fn type_declaration<'tree>(
    node: Node<'tree>,
    source: &str,
    root: Node<'tree>,
) -> Option<TypeDeclaration<'tree>> {
    let name = template_name(node, source)?;
    Some(TypeDeclaration {
        node,
        enclosing_template: enclosing_template(node),
        package: Arc::from(scala_enclosing_package_segments_at(
            root,
            source,
            node.start_byte(),
        )),
        owners: Arc::from(enclosing_template_names(node, source)),
        name,
    })
}

fn declaration_path(node: Node<'_>, source: &str, root: Node<'_>) -> Option<NominalType> {
    let declaration = type_declaration(node, source, root)?;
    Some(Arc::from(declaration.full_path()))
}

fn scala_conversion<'tree>(
    node: Node<'tree>,
    name: Box<str>,
    source_type: Arc<[String]>,
    target_type: Arc<[String]>,
    procedure: Option<ProcedureId>,
    callable_kind: ScalaConversionCallableKind,
) -> ScalaImplicitConversion<'tree> {
    ScalaImplicitConversion {
        node,
        scope: declaring_scope(node),
        owner: enclosing_template(node),
        name,
        source_type,
        target_type,
        procedure,
        callable_kind,
    }
}

fn given_body(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("body").or_else(|| {
        node.child_by_field_name("return_type")
            .and_then(|return_type| return_type.child_by_field_name("body"))
    })
}

fn conversion_callable_from_body<'tree>(body: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    match body.kind() {
        "lambda_expression" => Some(body),
        "block" | "indented_block" => {
            let children = named_children(body);
            match children.as_slice() {
                [inner] if inner.kind() == "lambda_expression" => Some(*inner),
                _ => None,
            }
        }
        "with_template_body" | "template_body" => unique_apply_method(body, source),
        _ => None,
    }
}

fn unique_apply_method<'tree>(body: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let mut found = Vec::new();
    let mut stack = named_children(body);
    let mut examined = 0_usize;
    while let Some(node) = stack.pop() {
        examined += 1;
        if examined > ADAPTATION_NODE_BUDGET {
            return None;
        }
        if matches!(
            node.kind(),
            "class_definition" | "object_definition" | "trait_definition" | "enum_definition"
        ) {
            continue;
        }
        if node.kind() == "function_definition"
            && node
                .child_by_field_name("name")
                .and_then(|name| nonempty_text(source, name))
                == Some("apply")
        {
            found.push(node);
        }
        stack.extend(named_children(node));
    }
    let [apply] = found.as_slice() else {
        return None;
    };
    Some(*apply)
}

fn single_strict_value_parameter<'tree>(
    callable: Node<'tree>,
    source: &str,
) -> Option<(Arc<[String]>, Node<'tree>)> {
    if callable.child_by_field_name("type_parameters").is_some() {
        return None;
    }
    let lists = children_by_field_name(callable, "parameters");
    let [list] = lists.as_slice() else {
        return None;
    };
    if parameter_list_is_contextual(*list) {
        return None;
    }
    let parameters = named_children(*list)
        .into_iter()
        .filter(|child| child.kind() == "parameter")
        .collect::<Vec<_>>();
    let [parameter] = parameters.as_slice() else {
        return None;
    };
    if subtree_has_kind(*parameter, "lazy_parameter_type") {
        return None;
    }
    let declared = parameter.child_by_field_name("type")?;
    Some((type_identity(declared, source)?, *parameter))
}

fn unique_class_parameter(class: Node<'_>, source: &str) -> Option<(Box<str>, Arc<[String]>)> {
    let lists = children_by_field_name(class, "class_parameters");
    let [list] = lists.as_slice() else {
        return None;
    };
    let parameters = named_children(*list)
        .into_iter()
        .filter(|child| child.kind() == "class_parameter")
        .collect::<Vec<_>>();
    let [parameter] = parameters.as_slice() else {
        return None;
    };
    let name = parameter
        .child_by_field_name("name")
        .and_then(|name| nonempty_text(source, name))?;
    let declared = parameter.child_by_field_name("type")?;
    Some((Box::from(name), type_identity(declared, source)?))
}

fn declared_result_type(callable: Node<'_>, source: &str) -> Option<Arc<[String]>> {
    type_identity(callable.child_by_field_name("return_type")?, source)
}

fn conversion_type_pair<'tree>(
    node: Node<'tree>,
    source: &str,
    catalog: &ScalaAdaptationCatalog<'tree>,
) -> Option<NominalTypePair> {
    let generic = find_conversion_generic(node, source, catalog)?;
    let arguments = generic.child_by_field_name("type_arguments")?;
    let types = non_comment_named_children(arguments).collect::<Vec<_>>();
    let [source_type, target_type] = types.as_slice() else {
        return None;
    };
    Some((
        type_identity(*source_type, source)?,
        type_identity(*target_type, source)?,
    ))
}

/// The `Conversion[A, B]` carrier of a given's result type, when the carrier
/// path binds the Scala library trait.
///
/// A type spelled `Conversion` is the language's conversion mechanism only
/// when nothing in scope claims that spelling first, so the carrier must bind
/// the library declaration exactly as a value-class base must bind `AnyVal`.
fn find_conversion_generic<'tree>(
    node: Node<'tree>,
    source: &str,
    catalog: &ScalaAdaptationCatalog<'tree>,
) -> Option<Node<'tree>> {
    let mut stack = vec![node];
    let mut examined = 0_usize;
    while let Some(current) = stack.pop() {
        examined += 1;
        if examined > ADAPTATION_NODE_BUDGET {
            return None;
        }
        if current.kind() == "generic_type" {
            let base = current
                .child_by_field_name("type")
                .map(|base| scala_type_lookup_segments(base, source))
                .unwrap_or_default();
            if base.last().map(String::as_str) == Some(LIBRARY_CONVERSION_NAME)
                && matches!(
                    catalog.bind_nominal_type(source, &base, current),
                    Ok(ScalaTypeBinding::Prelude)
                )
            {
                return Some(current);
            }
        }
        if matches!(current.kind(), "type_arguments" | "annotation") {
            continue;
        }
        stack.extend(named_children(current));
    }
    None
}

fn extends_language_anyval<'tree>(
    class: Node<'tree>,
    source: &str,
    catalog: &ScalaAdaptationCatalog<'tree>,
) -> bool {
    class.child_by_field_name("extend").is_some_and(|extend| {
        let segments = scala_type_lookup_segments(extend, source);
        matches!(
            catalog.bind_nominal_type(source, &segments, class),
            Ok(ScalaTypeBinding::Prelude)
        ) && segments.last().map(String::as_str) == Some("AnyVal")
    })
}

pub(crate) fn type_identity(node: Node<'_>, source: &str) -> Option<Arc<[String]>> {
    let segments = scala_type_lookup_segments(node, source);
    (!segments.is_empty()).then(|| Arc::from(segments.into_boxed_slice()))
}

pub(crate) fn scala_nominal_types_match(left: &[String], right: &[String]) -> bool {
    if left == right {
        return true;
    }
    let (Some(left_name), Some(right_name)) = (left.last(), right.last()) else {
        return false;
    };
    left_name == right_name
        && scala_default_type_name(left_name)
        && is_prelude_type_path(left)
        && is_prelude_type_path(right)
}

pub(crate) fn is_prelude_type_path(segments: &[String]) -> bool {
    match segments {
        [name] => scala_default_type_name(name),
        [package, name] if package == "scala" => scala_default_type_name(name),
        [root, package, name] if root == "_root_" && package == "scala" => {
            scala_default_type_name(name)
        }
        _ => false,
    }
}

/// Whether `segments` spell the Scala library's conversion carrier.
///
/// The trait is a member of package `scala`, which a compilation unit puts in
/// scope without an import, so the bare spelling denotes it exactly when no
/// closer binding claims the name. The name stays out of
/// [`scala_default_type_name`] because that list also answers the diagnostics
/// ladder, where a source-owned `Conversion` must keep shadowing the library
/// type; the adaptation catalog declares only what it binds.
fn is_library_conversion_path(segments: &[String]) -> bool {
    match segments {
        [name] => name == LIBRARY_CONVERSION_NAME,
        [package, name] => package == "scala" && name == LIBRARY_CONVERSION_NAME,
        [root, package, name] => {
            root == "_root_" && package == "scala" && name == LIBRARY_CONVERSION_NAME
        }
        _ => false,
    }
}

/// Whether `segments` can only denote a type the Scala library declares.
///
/// A path that passes this test binds the library declaration, because the
/// fallback tier that consults it is reached only after every declaration,
/// import, type parameter, and lexical binding the catalog can see fails to
/// claim the path.
fn is_library_type_path(segments: &[String]) -> bool {
    is_prelude_type_path(segments) || is_library_conversion_path(segments)
}

fn unique_exact_type<'a, 'tree>(
    declarations: &'a [TypeDeclaration<'tree>],
    path: &[String],
) -> Result<Option<&'a TypeDeclaration<'tree>>, AdaptationFailure> {
    let exact = declarations
        .iter()
        .filter(|declaration| {
            is_type_namespace(declaration.node) && declaration.full_path() == path
        })
        .collect::<Vec<_>>();
    unique_candidate(&exact)
}

fn unique_candidate<'a, T>(candidates: &[&'a T]) -> Result<Option<&'a T>, AdaptationFailure> {
    match candidates {
        [candidate] => Ok(Some(*candidate)),
        [] => Ok(None),
        _ => Err(AdaptationFailure::Ambiguous),
    }
}

fn unique_nested_type<'a, 'tree>(
    declarations: &'a [TypeDeclaration<'tree>],
    name: &str,
    use_site: Node<'tree>,
) -> Result<Option<&'a TypeDeclaration<'tree>>, AdaptationFailure> {
    let mut nested = declarations
        .iter()
        .filter(|declaration| {
            is_type_namespace(declaration.node)
                && declaration.name.as_ref() == name
                && !declaration.owners.is_empty()
                && owner_encloses(declaration.enclosing_template, use_site)
        })
        .collect::<Vec<_>>();
    if nested.len() > 1 {
        nested.sort_by_key(|declaration| {
            declaration
                .enclosing_template
                .map(|owner| owner.end_byte() - owner.start_byte())
                .unwrap_or(usize::MAX)
        });
        let innermost = nested[0]
            .enclosing_template
            .map(|owner| owner.end_byte() - owner.start_byte());
        nested.retain(|declaration| {
            declaration
                .enclosing_template
                .map(|owner| owner.end_byte() - owner.start_byte())
                == innermost
        });
    }
    unique_candidate(&nested)
}

fn unique_top_level_type<'a, 'tree>(
    declarations: &'a [TypeDeclaration<'tree>],
    source: &str,
    name: &str,
    use_site: Node<'tree>,
) -> Result<Option<&'a TypeDeclaration<'tree>>, AdaptationFailure> {
    let use_package = compilation_unit(use_site)
        .map(|root| scala_enclosing_package_segments_at(root, source, use_site.start_byte()))
        .unwrap_or_default();
    let top_level = declarations
        .iter()
        .filter(|declaration| {
            is_type_namespace(declaration.node)
                && declaration.name.as_ref() == name
                && declaration.owners.is_empty()
                && declaration.package.as_ref() == use_package.as_slice()
        })
        .collect::<Vec<_>>();
    unique_candidate(&top_level)
}

fn unique_imported_type<'a, 'tree>(
    declarations: &'a [TypeDeclaration<'tree>],
    imports: &[CatalogImport],
    source: &str,
    name: &str,
    use_site: Node<'tree>,
) -> Result<Option<&'a TypeDeclaration<'tree>>, AdaptationFailure> {
    let visible = imports_visible_at(imports, source, use_site);
    let explicit = visible
        .iter()
        .copied()
        .filter(|import| {
            !import.info.is_wildcard
                && !import.given_wildcard
                && import.info.local_name() == Some(name)
        })
        .collect::<Vec<_>>();
    if !explicit.is_empty() {
        let mut resolved = Vec::new();
        for import in explicit {
            match imported_type_declaration(declarations, source, import, use_site) {
                Ok(Some(declaration)) => resolved.push(declaration),
                Ok(None) | Err(AdaptationFailure::Unresolved) => {
                    return Err(AdaptationFailure::Unresolved);
                }
                Err(AdaptationFailure::Ambiguous) => return Err(AdaptationFailure::Ambiguous),
            }
        }
        resolved.sort_by_key(|declaration| declaration.node.id());
        resolved.dedup_by_key(|declaration| declaration.node.id());
        return unique_candidate(&resolved)?
            .ok_or(AdaptationFailure::Unresolved)
            .map(Some);
    }
    let mut wildcard_types = Vec::new();
    for import in visible
        .iter()
        .copied()
        .filter(|import| import.info.is_wildcard && !import.given_wildcard)
    {
        match resolve_import_owner_parts(declarations, source, import, use_site) {
            Ok(owner) => {
                if let Some(declaration) =
                    unique_type_member_in_owner(declarations, owner.node, name)?
                {
                    wildcard_types.push(declaration);
                }
            }
            Err(AdaptationFailure::Ambiguous) => return Err(AdaptationFailure::Ambiguous),
            Err(AdaptationFailure::Unresolved) => return Err(AdaptationFailure::Unresolved),
        }
    }
    wildcard_types.sort_by_key(|declaration| declaration.node.id());
    wildcard_types.dedup_by_key(|declaration| declaration.node.id());
    unique_candidate(&wildcard_types)
}

fn imported_type_declaration<'a, 'tree>(
    declarations: &'a [TypeDeclaration<'tree>],
    source: &str,
    import: &CatalogImport,
    use_site: Node<'tree>,
) -> Result<Option<&'a TypeDeclaration<'tree>>, AdaptationFailure> {
    let owner = resolve_import_owner_parts(declarations, source, import, use_site)?;
    let Some(member) = import_source_member(import) else {
        return Ok(None);
    };
    unique_type_member_in_owner(declarations, owner.node, member)
}

fn unique_type_member_in_owner<'a, 'tree>(
    declarations: &'a [TypeDeclaration<'tree>],
    owner: Node<'tree>,
    member: &str,
) -> Result<Option<&'a TypeDeclaration<'tree>>, AdaptationFailure> {
    let members = declarations
        .iter()
        .filter(|declaration| {
            is_type_namespace(declaration.node)
                && declaration.name.as_ref() == member
                && declaration
                    .enclosing_template
                    .is_some_and(|template| template.id() == owner.id())
        })
        .collect::<Vec<_>>();
    unique_candidate(&members)
}

fn imports_visible_at<'a>(
    imports: &'a [CatalogImport],
    source: &str,
    use_site: Node<'_>,
) -> Vec<&'a CatalogImport> {
    let Some(root) = compilation_unit(use_site) else {
        return Vec::new();
    };
    let prefixes = scala_package_prefixes_at(root, source, use_site.start_byte());
    let scopes = scala_lexical_scope_path(use_site);
    imports
        .iter()
        .filter(|import| {
            scala_import_visible_at(&import.info, &prefixes, &scopes, use_site.start_byte())
        })
        .collect()
}

fn resolve_import_owner<'a, 'tree>(
    catalog: &'a ScalaAdaptationCatalog<'tree>,
    source: &str,
    import: &CatalogImport,
    use_site: Node<'tree>,
) -> Result<&'a TypeDeclaration<'tree>, AdaptationFailure> {
    resolve_import_owner_parts(&catalog.type_declarations, source, import, use_site)
}

fn resolve_import_owner_parts<'a, 'tree>(
    declarations: &'a [TypeDeclaration<'tree>],
    source: &str,
    import: &CatalogImport,
    use_site: Node<'tree>,
) -> Result<&'a TypeDeclaration<'tree>, AdaptationFailure> {
    if import.owner_shadowed {
        return Err(AdaptationFailure::Unresolved);
    }
    let Some(owner_path) = import_owner_path(import) else {
        return Err(AdaptationFailure::Unresolved);
    };
    let root = compilation_unit(use_site).ok_or(AdaptationFailure::Unresolved)?;
    resolve_stable_owner(
        declarations,
        source,
        owner_path,
        import_declaration(import, root),
    )
}

fn resolve_stable_owner<'a, 'tree>(
    declarations: &'a [TypeDeclaration<'tree>],
    source: &str,
    path: &[String],
    use_site: Node<'tree>,
) -> Result<&'a TypeDeclaration<'tree>, AdaptationFailure> {
    if path.is_empty() {
        return Err(AdaptationFailure::Unresolved);
    }
    if path.len() > 1 {
        let exact = declarations
            .iter()
            .filter(|declaration| {
                is_stable_owner(declaration.node) && declaration.full_path() == path
            })
            .collect::<Vec<_>>();
        return unique_candidate(&exact)?.ok_or(AdaptationFailure::Unresolved);
    }
    let name = path[0].as_str();
    if let Some(declaration) = unique_nested_stable(declarations, name, use_site)? {
        return Ok(declaration);
    }
    let use_package = compilation_unit(use_site)
        .map(|root| scala_enclosing_package_segments_at(root, source, use_site.start_byte()))
        .unwrap_or_default();
    let top_level = declarations
        .iter()
        .filter(|declaration| {
            is_stable_owner(declaration.node)
                && declaration.name.as_ref() == name
                && declaration.owners.is_empty()
                && declaration.package.as_ref() == use_package.as_slice()
        })
        .collect::<Vec<_>>();
    unique_candidate(&top_level)?.ok_or(AdaptationFailure::Unresolved)
}

fn unique_nested_stable<'a, 'tree>(
    declarations: &'a [TypeDeclaration<'tree>],
    name: &str,
    use_site: Node<'tree>,
) -> Result<Option<&'a TypeDeclaration<'tree>>, AdaptationFailure> {
    let nested = declarations
        .iter()
        .filter(|declaration| {
            is_stable_owner(declaration.node)
                && declaration.name.as_ref() == name
                && !declaration.owners.is_empty()
                && owner_encloses(declaration.enclosing_template, use_site)
        })
        .collect::<Vec<_>>();
    unique_candidate(&nested)
}

fn scala_scope_for<'tree>(node: Node<'tree>, root: Node<'tree>) -> Node<'tree> {
    nearest_ancestor(node, |kind| {
        SCALA_KIND_TABLE.iter().any(|(syntax, normalized)| {
            *syntax == kind
                && SCALA_STRUCTURAL_SPEC
                    .scope_formation(*normalized)
                    .opens_scope()
        })
    })
    .unwrap_or(root)
}

fn import_declaration<'tree>(import: &CatalogImport, root: Node<'tree>) -> Node<'tree> {
    let start = import
        .info
        .path
        .as_ref()
        .expect("catalog import has a structured path")
        .declaration_start_byte;
    let token = root
        .descendant_for_byte_range(start, start + 1)
        .expect("catalog import belongs to this syntax tree");
    if token.kind() == "import_declaration" {
        token
    } else {
        nearest_ancestor(token, |kind| kind == "import_declaration")
            .expect("structured import start identifies its declaration")
    }
}

fn import_owner_path(import: &CatalogImport) -> Option<&[String]> {
    let segments = import.info.path.as_ref()?.segments.as_slice();
    if import.info.is_wildcard {
        return (!segments.is_empty()).then_some(segments);
    }
    (segments.len() >= 2).then_some(&segments[..segments.len() - 1])
}

fn import_source_member(import: &CatalogImport) -> Option<&str> {
    if import.info.is_wildcard {
        return None;
    }
    import
        .info
        .path
        .as_ref()
        .and_then(|path| path.segments.last())
        .map(String::as_str)
}

fn import_is_given_wildcard(import: Node<'_>, source: &str) -> bool {
    let mut stack = vec![import];
    while let Some(node) = stack.pop() {
        if node.kind() == "namespace_wildcard" {
            if nonempty_text(source, node) == Some("given") {
                return true;
            }
            if (0..node.child_count()).any(|index| {
                node.child(index)
                    .is_some_and(|child| !child.is_named() && child.kind() == "given")
            }) {
                return true;
            }
        }
        stack.extend(named_children(node));
    }
    false
}

fn enclosing_template_names(node: Node<'_>, source: &str) -> Vec<String> {
    brokk_bifrost_jvm::scala::graph::syntax::enclosing_template_declarations(node)
        .into_iter()
        .rev()
        .filter_map(|declaration| template_name(declaration, source).map(String::from))
        .collect()
}

fn declaring_scope(mut node: Node<'_>) -> Node<'_> {
    while let Some(parent) = node.parent() {
        if matches!(
            parent.kind(),
            "function_definition"
                | "lambda_expression"
                | "class_definition"
                | "object_definition"
                | "trait_definition"
                | "enum_definition"
                | "package_clause"
                | "compilation_unit"
        ) {
            return parent;
        }
        node = parent;
    }
    node
}

fn is_type_namespace(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "class_definition" | "trait_definition" | "enum_definition" | "type_definition"
    )
}

fn is_stable_owner(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "class_definition" | "object_definition" | "trait_definition" | "enum_definition"
    )
}

fn is_local_scope(scope: Node<'_>) -> bool {
    matches!(
        scope.kind(),
        "function_definition" | "lambda_expression" | "block" | "indented_block"
    )
}

fn owner_encloses(owner: Option<Node<'_>>, use_site: Node<'_>) -> bool {
    let Some(owner) = owner else {
        return true;
    };
    let mut current = Some(use_site);
    while let Some(node) = current {
        if node.id() == owner.id() {
            return true;
        }
        current = node.parent();
    }
    false
}

use crate::analyzer::scala::syntax::{compilation_unit, enclosing_template};

fn template_name(node: Node<'_>, source: &str) -> Option<Box<str>> {
    node.child_by_field_name("name")
        .and_then(|name| nonempty_text(source, name))
        .map(Box::from)
}

fn parameter_list_is_contextual(list: Node<'_>) -> bool {
    let mut cursor = list.walk();
    list.children(&mut cursor)
        .any(|child| matches!(child.kind(), "using" | "implicit"))
}

fn subtree_has_kind(node: Node<'_>, kind: &str) -> bool {
    crate::analyzer::scala::syntax::subtree_has_kind(node, kind, ADAPTATION_NODE_BUDGET)
}

#[cfg(test)]
mod tests {

    use crate::analyzer::scala::semantic_adaptation::AdaptationFailure;

    use crate::analyzer::scala::semantic_adaptation::ScalaAdaptationCatalog;

    use crate::analyzer::scala::semantic_adaptation::ScalaTypeBinding;

    use crate::analyzer::scala::semantic_adaptation::SelectedAdaptationKind;

    use brokk_bifrost_core::hash::HashMap;
    use brokk_bifrost_test_macros::hardwon;

    impl ScalaAdaptationCatalog<'_> {
        fn force_incomplete(&mut self) {
            self.complete = false;
        }
    }

    #[track_caller]
    fn parse(source: &str) -> tree_sitter::Tree {
        brokk_bifrost_analysis::test_support::parse_valid_fixture_tree(
            source,
            brokk_bifrost_jvm::scala::language::LANGUAGE.into(),
            "Scala fixture must parse:\n",
        )
    }

    fn catalog<'tree>(
        source: &'tree str,
        tree: &'tree tree_sitter::Tree,
    ) -> ScalaAdaptationCatalog<'tree> {
        ScalaAdaptationCatalog::collect(source, tree.root_node(), &HashMap::default())
    }

    #[test]
    fn uniquely_selected_given_conversion_is_in_scope_of_its_object() {
        const SOURCE: &str = r#"
object Exact {
  given Conversion[Int, String] = (value: Int) => value.toString
  def convert(value: Int): String = value
}
object WrongScope {
  given Conversion[Int, String] = (value: Int) => "wrong"
  def convert(value: Int): String = value
}
object Empty {
  def none(value: Int): String = value
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let exact = find_named(&tree, SOURCE, "object_definition", "Exact");
        let convert = find_child_named(exact, SOURCE, "function_definition", "convert");
        let selected = catalog
            .select(SOURCE, convert, &["Int".to_owned()], &["String".to_owned()])
            .expect("unique in-scope Conversion");
        assert!(matches!(
            selected.kind,
            SelectedAdaptationKind::ImplicitCall { .. }
        ));
        let none = find_named(&tree, SOURCE, "function_definition", "none");
        assert!(
            catalog
                .select(SOURCE, none, &["Int".to_owned()], &["String".to_owned()],)
                .is_err(),
            "a use site outside the given's object must not select it"
        );
    }

    #[test]
    fn source_owned_anyval_is_not_language_anyval() {
        const SOURCE: &str = r#"
class AnyVal
class Meter(val value: Int) extends AnyVal
object App { def fake(raw: Int): Meter = new Meter(raw) }
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let fake = find_named(&tree, SOURCE, "function_definition", "fake");
        assert!(
            catalog
                .value_class_for_type(SOURCE, fake, &["Meter".to_owned()])
                .is_none(),
            "a class that extends a source-owned AnyVal is not a value class"
        );
    }

    #[test]
    fn genuine_value_class_is_distinct_from_qualified_ordinary_class() {
        const SOURCE: &str = r#"
class Meter(val value: Int) extends AnyVal
package other {
  class Meter(val value: Int)
}
object App {
  def wrap(raw: Int): Meter = new Meter(raw)
  def fakeNew(raw: Int): other.Meter = new other.Meter(raw)
  def fakeUnwrap(m: other.Meter): Int = m.value
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let wrap = find_named(&tree, SOURCE, "function_definition", "wrap");
        assert!(
            catalog
                .value_class_for_type(SOURCE, wrap, &["Meter".to_owned()])
                .is_some(),
            "file-local Meter must remain a value class"
        );
        let fake_new = find_named(&tree, SOURCE, "function_definition", "fakeNew");
        assert!(
            catalog
                .value_class_for_type(SOURCE, fake_new, &["other".to_owned(), "Meter".to_owned()])
                .is_none(),
            "other.Meter must not inherit the local value-class identity"
        );
        let fake_unwrap = find_named(&tree, SOURCE, "function_definition", "fakeUnwrap");
        assert!(
            catalog
                .value_class_unwrap(
                    SOURCE,
                    &["other".to_owned(), "Meter".to_owned()],
                    "value",
                    fake_unwrap
                )
                .is_none(),
            "unwrapping must require the wrapper's exact type identity"
        );
    }

    #[test]
    fn method_local_implicit_does_not_leak_into_sibling() {
        const SOURCE: &str = r#"
object App {
  def inside(x: Int): String = {
    implicit def convert(i: Int): String = i.toString
    x
  }
  def outside(x: Int): String = x
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let inside = find_named(&tree, SOURCE, "function_definition", "inside");
        let inside_use = function_result_site(inside);
        catalog
            .select(
                SOURCE,
                inside_use,
                &["Int".to_owned()],
                &["String".to_owned()],
            )
            .expect("method-local implicit is in scope at its own use site");
        let outside = find_named(&tree, SOURCE, "function_definition", "outside");
        let outside_use = function_result_site(outside);
        assert!(
            matches!(
                catalog.select(
                    SOURCE,
                    outside_use,
                    &["Int".to_owned()],
                    &["String".to_owned()],
                ),
                Err(AdaptationFailure::Unresolved)
            ),
            "a sibling must not see a method-local implicit"
        );
    }

    #[test]
    fn method_local_import_does_not_leak_into_sibling() {
        const SOURCE: &str = r#"
object Convert { implicit def convert(x: Int): String = x.toString }
object App {
  def inside(x: Int): String = { import Convert.convert; x }
  def outside(x: Int): String = x
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let inside = find_named(&tree, SOURCE, "function_definition", "inside");
        let inside_use = function_result_site(inside);
        catalog
            .select(
                SOURCE,
                inside_use,
                &["Int".to_owned()],
                &["String".to_owned()],
            )
            .expect("explicit import in the same method selects the conversion");
        let outside = find_named(&tree, SOURCE, "function_definition", "outside");
        let outside_use = function_result_site(outside);
        assert!(
            matches!(
                catalog.select(
                    SOURCE,
                    outside_use,
                    &["Int".to_owned()],
                    &["String".to_owned()],
                ),
                Err(AdaptationFailure::Unresolved)
            ),
            "a sibling must not see a method-local import"
        );
    }

    #[test]
    fn object_member_implicit_stays_in_scope_and_wildcard_given_does_not_select() {
        const SOURCE: &str = r#"
object Givens {
  given Conversion[Int, String] = (value: Int) => value.toString
}
object App {
  implicit def convert(i: Int): String = i.toString
  def use(x: Int): String = x
}
object Wildcard {
  def wildcard(x: Int): String = {
    import Givens.given
    x
  }
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let use_site =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "use"));
        catalog
            .select(
                SOURCE,
                use_site,
                &["Int".to_owned()],
                &["String".to_owned()],
            )
            .expect("an implicit declared in the same object remains selectable");
        let wildcard =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "wildcard"));
        assert!(
            matches!(
                catalog.select(
                    SOURCE,
                    wildcard,
                    &["Int".to_owned()],
                    &["String".to_owned()],
                ),
                Err(AdaptationFailure::Unresolved)
            ),
            "a Scala 3 given wildcard import must not uniquely select a conversion"
        );
    }

    #[test]
    fn incomplete_catalog_does_not_certify_uniqueness() {
        const SOURCE: &str = r#"
class Meter(val value: Int) extends AnyVal
object Exact {
  given Conversion[Int, String] = (value: Int) => value.toString
  def convert(value: Int): String = value
}
"#;
        let tree = parse(SOURCE);
        let mut catalog = catalog(SOURCE, &tree);
        let convert = find_named(&tree, SOURCE, "function_definition", "convert");
        catalog
            .select(SOURCE, convert, &["Int".to_owned()], &["String".to_owned()])
            .expect("complete catalog may select the unique given");
        catalog.force_incomplete();
        assert!(
            catalog
                .select(SOURCE, convert, &["Int".to_owned()], &["String".to_owned()],)
                .is_err(),
            "an incomplete catalog must not certify a unique conversion"
        );
        assert!(
            catalog
                .value_class_for_type(SOURCE, convert, &["Meter".to_owned()])
                .is_none(),
            "an incomplete catalog must not certify a unique value class"
        );
        let meter = find_named(&tree, SOURCE, "class_definition", "Meter");
        assert!(
            !matches!(
                catalog.bind_nominal_type(SOURCE, &["AnyVal".to_owned()], meter),
                Ok(ScalaTypeBinding::Prelude)
            ),
            "an incomplete catalog must not certify prelude AnyVal"
        );
    }

    #[test]
    fn imported_ordinary_member_does_not_select_unrelated_implicit() {
        const SOURCE: &str = r#"
object Actual { implicit def convert(x: Int): String = x.toString }
object Other { def convert(x: Int): String = x.toString }
object App {
  import Other.convert
  def outside(x: Int): String = x
}
object Aliased {
  import Other.{convert => conv}
  def aliased(x: Int): String = x
}
object Hidden {
  import Other.{convert => _}
  def hidden(x: Int): String = x
}
object Selected {
  import Actual.{convert => conv}
  def selected(x: Int): String = x
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        for name in ["outside", "aliased", "hidden"] {
            let use_site =
                function_result_site(find_named(&tree, SOURCE, "function_definition", name));
            assert!(
                matches!(
                    catalog.select(
                        SOURCE,
                        use_site,
                        &["Int".to_owned()],
                        &["String".to_owned()],
                    ),
                    Err(AdaptationFailure::Unresolved)
                ),
                "{name}: imported ordinary convert must not select Actual.convert"
            );
        }
        let selected =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "selected"));
        catalog
            .select(
                SOURCE,
                selected,
                &["Int".to_owned()],
                &["String".to_owned()],
            )
            .expect("import Actual.convert as conv still selects Actual.convert");
    }

    #[test]
    fn imported_anyval_is_not_language_anyval() {
        const SOURCE: &str = r#"
object Foreign { class AnyVal }
import Foreign.AnyVal
class Meter(val value: Int) extends AnyVal
object App { def fake(raw: Int): Meter = new Meter(raw) }
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let fake = find_named(&tree, SOURCE, "function_definition", "fake");
        assert!(
            catalog
                .value_class_for_type(SOURCE, fake, &["Meter".to_owned()])
                .is_none(),
            "Meter that extends an imported AnyVal is not a value class"
        );
        let meter = find_named(&tree, SOURCE, "class_definition", "Meter");
        assert!(
            !matches!(
                catalog.bind_nominal_type(SOURCE, &["AnyVal".to_owned()], meter),
                Ok(ScalaTypeBinding::Prelude)
            ),
            "imported AnyVal must not bind as prelude"
        );
    }

    #[test]
    fn type_parameter_shadows_value_class_unwrap() {
        const SOURCE: &str = r#"
class Ordinary(val value: Int)
class Meter(val value: Int) extends AnyVal
object App {
  def shadow[Meter <: Ordinary](m: Meter): Int = m.value
  def real(m: Meter): Int = m.value
}
class Host[Meter <: Ordinary] {
  def nested(m: Meter): Int = m.value
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let shadow = find_named(&tree, SOURCE, "function_definition", "shadow");
        let shadowed = function_result_site(shadow);
        assert!(
            catalog
                .value_class_unwrap(SOURCE, &["Meter".to_owned()], "value", shadowed)
                .is_none(),
            "a type-parameter Meter must not unwrap as the file value class"
        );
        let nested =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "nested"));
        assert!(
            catalog
                .value_class_unwrap(SOURCE, &["Meter".to_owned()], "value", nested)
                .is_none(),
            "an enclosing type-parameter Meter must not unwrap as the file value class"
        );
        let real = function_result_site(find_named(&tree, SOURCE, "function_definition", "real"));
        assert!(
            catalog
                .value_class_unwrap(SOURCE, &["Meter".to_owned()], "value", real)
                .is_some(),
            "an unshadowed Meter parameter still unwraps as the value class"
        );
    }

    #[test]
    fn qualified_scala_anyval_remains_a_value_class() {
        const SOURCE: &str = r#"
class AnyVal
class Meter(val value: Int) extends scala.AnyVal
object App { def wrap(raw: Int): Meter = new Meter(raw) }
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let wrap = find_named(&tree, SOURCE, "function_definition", "wrap");
        assert!(
            catalog
                .value_class_for_type(SOURCE, wrap, &["Meter".to_owned()])
                .is_some(),
            "qualified scala.AnyVal still identifies a value class"
        );
    }

    fn function_result_site(function: tree_sitter::Node<'_>) -> tree_sitter::Node<'_> {
        let body = function.child_by_field_name("body").unwrap_or(function);
        let mut current = body;
        loop {
            let children = {
                let mut cursor = current.walk();
                current
                    .named_children(&mut cursor)
                    .filter(|child| {
                        !matches!(
                            child.kind(),
                            "comment" | "line_comment" | "block_comment" | "import_declaration"
                        )
                    })
                    .collect::<Vec<_>>()
            };
            match children.last() {
                Some(last) if last.id() != current.id() => current = *last,
                _ => return current,
            }
        }
    }

    fn find_named<'tree>(
        tree: &'tree tree_sitter::Tree,
        source: &str,
        kind: &str,
        name: &str,
    ) -> tree_sitter::Node<'tree> {
        find_child_named(tree.root_node(), source, kind, name)
    }

    fn find_child_named<'tree>(
        root: tree_sitter::Node<'tree>,
        source: &str,
        kind: &str,
        name: &str,
    ) -> tree_sitter::Node<'tree> {
        let is_match = |node: tree_sitter::Node<'tree>| {
            node.kind() == kind
                && node
                    .child_by_field_name("name")
                    .and_then(|declared| source.get(declared.byte_range()))
                    == Some(name)
        };
        if is_match(root) {
            return root;
        }
        let mut found = None;
        brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(root, false, |node| {
            if is_match(node) {
                found = Some(node);
                brokk_bifrost_core::analyzer::tree_walk::WalkControl::Break
            } else {
                brokk_bifrost_core::analyzer::tree_walk::WalkControl::Continue
            }
        });
        found.unwrap_or_else(|| panic!("missing {kind} named {name}"))
    }
    #[test]
    fn unresolved_import_competitor_does_not_prove_a_known_type() {
        const SOURCE: &str = "object Local { class Meter(val value: Int) extends AnyVal }\nimport Local.Meter\nimport external.Meter\nobject App { def fake(raw: Int): Meter = new Meter(raw) }";
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let site = function_result_site(find_named(&tree, SOURCE, "function_definition", "fake"));
        assert!(matches!(
            catalog.bind_nominal_type(SOURCE, &["Meter".to_owned()], site),
            Err(AdaptationFailure::Unresolved)
        ));
    }

    #[test]
    fn import_owner_value_binding_prevents_an_unrelated_implicit_proof() {
        const SOURCE: &str = "object Convert { implicit def convert(x: Int): String = x.toString }\nobject Other { def convert(x: Int): String = x.toString }\nobject App { val Convert = Other; import Convert.convert; def outside(x: Int): String = x }";
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let site =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "outside"));
        assert!(matches!(
            catalog.select(SOURCE, site, &["Int".to_owned()], &["String".to_owned()]),
            Err(AdaptationFailure::Unresolved)
        ));
    }

    #[test]
    #[hardwon("#3648: an unresolved wildcard must leave the prelude base identity unproven")]
    fn unresolved_wildcard_does_not_certify_prelude_anyval() {
        const SOURCE: &str = "import external.*\nclass Meter(val value: Int) extends AnyVal\nclass Exact(val value: Int) extends _root_.scala.AnyVal";
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let meter = find_named(&tree, SOURCE, "class_definition", "Meter");
        assert!(matches!(
            catalog.bind_nominal_type(SOURCE, &["AnyVal".to_owned()], meter),
            Err(AdaptationFailure::Unresolved)
        ));
        assert!(
            !catalog
                .value_classes
                .iter()
                .any(|class| class.class == meter)
        );
        let exact = find_named(&tree, SOURCE, "class_definition", "Exact");
        assert!(
            catalog
                .value_classes
                .iter()
                .any(|class| class.class == exact)
        );
    }
    #[test]
    #[hardwon("#3648: a shadowed scala root must not certify prelude conversion identity")]
    fn qualified_prelude_root_respects_term_shadowing() {
        const SOURCE: &str = "object Foreign { class AnyVal }\nobject App { val scala = Foreign; class Meter(val value: Int) extends scala.AnyVal; class Exact(val value: Int) extends _root_.scala.AnyVal }";
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let meter = find_named(&tree, SOURCE, "class_definition", "Meter");
        assert!(matches!(
            catalog.bind_nominal_type(SOURCE, &["scala".to_owned(), "AnyVal".to_owned()], meter),
            Err(AdaptationFailure::Unresolved)
        ));
        assert!(
            !catalog
                .value_classes
                .iter()
                .any(|class| class.class == meter)
        );
        let exact = find_named(&tree, SOURCE, "class_definition", "Exact");
        assert!(
            catalog
                .value_classes
                .iter()
                .any(|class| class.class == exact)
        );
    }

    /// The issue #3648 fixture: a source-owned trait spelled `Conversion` is
    /// not the library trait, so its `apply` never becomes an implicit call.
    #[test]
    #[hardwon("#3648: a source-owned Conversion was mistaken for scala.Conversion")]
    fn source_owned_conversion_is_not_language_conversion() {
        const SOURCE: &str = r#"
trait Conversion[A, B] { def apply(x: A): B }
object App {
  given Conversion[Int, String] with {
    def apply(x: Int): String = x.toString
  }
  def outside(x: Int): String = x
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let site =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "outside"));
        assert!(
            matches!(
                catalog.bind_nominal_type(SOURCE, &["Conversion".to_owned()], site),
                Ok(ScalaTypeBinding::Declaration(_))
            ),
            "the source-owned trait claims the carrier spelling"
        );
        assert!(
            matches!(
                catalog.select(SOURCE, site, &["Int".to_owned()], &["String".to_owned()]),
                Err(AdaptationFailure::Unresolved)
            ),
            "a source-owned Conversion must not lower the return as a conversion"
        );
    }

    #[test]
    #[hardwon("#3648: an imported workspace Conversion was mistaken for scala.Conversion")]
    fn imported_conversion_is_not_language_conversion() {
        const SOURCE: &str = r#"
object Foreign { trait Conversion[A, B] { def apply(x: A): B } }
import Foreign.Conversion
object App {
  given Conversion[Int, String] with {
    def apply(x: Int): String = x.toString
  }
  def outside(x: Int): String = x
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let site =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "outside"));
        assert!(
            matches!(
                catalog.bind_nominal_type(SOURCE, &["Conversion".to_owned()], site),
                Ok(ScalaTypeBinding::Declaration(_))
            ),
            "the imported workspace trait claims the carrier spelling"
        );
        assert!(
            matches!(
                catalog.select(SOURCE, site, &["Int".to_owned()], &["String".to_owned()]),
                Err(AdaptationFailure::Unresolved)
            ),
            "an imported Conversion must not lower the return as a conversion"
        );
    }

    #[test]
    #[hardwon("#3648: a type alias bypassed exact Conversion identity")]
    fn conversion_alias_is_not_language_conversion() {
        const SOURCE: &str = r#"
object App {
  type Conversion[A, B] = scala.Conversion[A, B]
  given Conversion[Int, String] with {
    def apply(x: Int): String = x.toString
  }
  def outside(x: Int): String = x
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let site =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "outside"));
        assert!(
            matches!(
                catalog.select(SOURCE, site, &["Int".to_owned()], &["String".to_owned()]),
                Err(AdaptationFailure::Unresolved)
            ),
            "a Conversion alias is a workspace declaration, not the library trait"
        );
    }

    #[test]
    #[hardwon("#3648: an unresolved import falsely proved the library Conversion trait")]
    fn unresolved_conversion_import_does_not_bind_the_library_trait() {
        const SOURCE: &str = r#"
import external.Conversion
object App {
  given Conversion[Int, String] with {
    def apply(x: Int): String = x.toString
  }
  def outside(x: Int): String = x
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let site =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "outside"));
        assert!(
            matches!(
                catalog.bind_nominal_type(SOURCE, &["Conversion".to_owned()], site),
                Err(AdaptationFailure::Unresolved)
            ),
            "an unfollowable import blocks the library trait"
        );
        assert!(
            matches!(
                catalog.select(SOURCE, site, &["Int".to_owned()], &["String".to_owned()]),
                Err(AdaptationFailure::Unresolved)
            ),
            "an unresolved carrier must stay incomplete"
        );
    }

    #[test]
    #[hardwon("#3648: an unresolved wildcard falsely proved the library Conversion trait")]
    fn unresolved_wildcard_does_not_certify_the_library_trait() {
        const SOURCE: &str = r#"
import external.*
object App {
  given Conversion[Int, String] with {
    def apply(x: Int): String = x.toString
  }
  def outside(x: Int): String = x
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let site =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "outside"));
        assert!(
            matches!(
                catalog.select(SOURCE, site, &["Int".to_owned()], &["String".to_owned()]),
                Err(AdaptationFailure::Unresolved)
            ),
            "a wildcard import the catalog cannot enumerate must not certify the library trait"
        );
    }

    #[test]
    #[hardwon("#3648: a foreign qualified Conversion was mistaken for scala.Conversion")]
    fn foreign_qualified_conversion_is_not_language_conversion() {
        const SOURCE: &str = r#"
object App {
  given other.Conversion[Int, String] with {
    def apply(x: Int): String = x.toString
  }
  def outside(x: Int): String = x
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let site =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "outside"));
        assert!(
            matches!(
                catalog.bind_nominal_type(
                    SOURCE,
                    &["other".to_owned(), "Conversion".to_owned()],
                    site
                ),
                Err(AdaptationFailure::Unresolved)
            ),
            "a foreign qualified Conversion is not the library trait"
        );
        assert!(
            matches!(
                catalog.select(SOURCE, site, &["Int".to_owned()], &["String".to_owned()]),
                Err(AdaptationFailure::Unresolved)
            ),
            "a foreign qualified Conversion must not lower the return as a conversion"
        );
    }

    #[test]
    #[hardwon("#3648: exact scala.Conversion identity stopped selecting the carrier")]
    fn qualified_library_conversion_remains_the_language_conversion() {
        const SOURCE: &str = r#"
trait Conversion[A, B] { def apply(x: A): B }
object App {
  given scala.Conversion[Int, String] with {
    def apply(x: Int): String = x.toString
  }
  def convert(x: Int): String = x
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let site =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "convert"));
        let selected = catalog
            .select(SOURCE, site, &["Int".to_owned()], &["String".to_owned()])
            .expect("qualified scala.Conversion is the library trait");
        assert!(matches!(
            selected.kind,
            SelectedAdaptationKind::ImplicitCall { .. }
        ));
    }

    #[test]
    #[hardwon("#3648: a shadowed scala root falsely proved library Conversion identity")]
    fn shadowed_scala_root_does_not_certify_the_library_trait() {
        const SOURCE: &str = r#"
object Foreign { trait Conversion[A, B] { def apply(x: A): B } }
object App {
  val scala = Foreign
  given scala.Conversion[Int, String] with {
    def apply(x: Int): String = x.toString
  }
  def outside(x: Int): String = x
}
object Exact {
  given _root_.scala.Conversion[Int, String] with {
    def apply(x: Int): String = x.toString
  }
  def convert(x: Int): String = x
}
"#;
        let tree = parse(SOURCE);
        let catalog = catalog(SOURCE, &tree);
        let shadowed =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "outside"));
        assert!(
            matches!(
                catalog.select(
                    SOURCE,
                    shadowed,
                    &["Int".to_owned()],
                    &["String".to_owned()]
                ),
                Err(AdaptationFailure::Unresolved)
            ),
            "a shadowed scala root must not bind the library trait"
        );
        let exact =
            function_result_site(find_named(&tree, SOURCE, "function_definition", "convert"));
        catalog
            .select(SOURCE, exact, &["Int".to_owned()], &["String".to_owned()])
            .expect("_root_.scala.Conversion is the library trait");
    }
}
