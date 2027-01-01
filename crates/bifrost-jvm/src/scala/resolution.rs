//! Scala lowering for file-local, target-independent resolution facts.
//!
//! The walk records source declarations and references only. Binding across
//! files, contextual search, parent linearization and compiler-generated JVM
//! names remain selected-context work or explicit gaps.

use brokk_bifrost_core::analyzer::Range;
use brokk_bifrost_core::analyzer::fq_name::{SegmentKind, segment_interner};
use brokk_bifrost_core::analyzer::model::{CodeUnit, CodeUnitType, DeclarationKind};
use brokk_bifrost_core::analyzer::parsed_file::ParsedFile;
use brokk_bifrost_core::analyzer::resolution_facts::{
    BindingProjectionFact, BindingProjectionKind, DeclarationTypeRole, DeclarationTypeSlotFact,
    FileResolutionFacts, PositionedIdentifierFact, ResolutionAdditionalDefinitionNamespaceFact,
    ResolutionBinaryOwnerRoute, ResolutionBinderFact, ResolutionBinderKind,
    ResolutionCallArgumentListFact, ResolutionCallFact, ResolutionCallTypeArgumentFact,
    ResolutionCallableParameterFact, ResolutionCallableParameterListFact,
    ResolutionCallableParameterSemanticsFact, ResolutionCallableReceiverOrigin,
    ResolutionCallableReceiverOriginFact, ResolutionCallableSignatureFact,
    ResolutionDeclarationVisibilityFact, ResolutionDefinitionUnitFact,
    ResolutionEngineRuleEligibilityFact, ResolutionEngineRuleKind, ResolutionGapFact,
    ResolutionGapKind, ResolutionIdentifierRole, ResolutionImportRouteFact,
    ResolutionImportRouteKind, ResolutionImportRouteSegmentFact, ResolutionImportSelectorFact,
    ResolutionImportSelectorKind, ResolutionInvocationRole, ResolutionInvocationRoleFact,
    ResolutionJvmAliasFact, ResolutionJvmAliasId, ResolutionJvmAliasKind,
    ResolutionJvmAliasOwnerSegmentFact, ResolutionJvmAliasStatus, ResolutionLocalWriteFact,
    ResolutionMemberAccess, ResolutionMemberKind, ResolutionMemberOwnerFact,
    ResolutionMemberQualifierCompatibility, ResolutionNameId, ResolutionNamedArgumentLabelFact,
    ResolutionNamespace, ResolutionPackageFact, ResolutionPackageObjectExportFact,
    ResolutionPackageSegmentFact, ResolutionReferenceEnumerationGapFact,
    ResolutionReferenceOwnerFact, ResolutionRootExportFact, ResolutionRootImportAnchor,
    ResolutionRootImportDemandFact, ResolutionRootImportFact, ResolutionRootImportKind,
    ResolutionRootImportKindFact, ResolutionRootImportSegmentFact, ResolutionRootReferenceFact,
    ResolutionRouteGap, ResolutionRouteOwner, ResolutionScopeFact, ResolutionScopeId,
    ResolutionScopeInheritance, ResolutionScopeKind, ResolutionSingletonRelationFact,
    ResolutionSingletonRelationKind, ResolutionSiteFact, ResolutionSiteId, ResolutionSiteKind,
    ResolutionSupertypeFact, ResolutionSupertypeKind, ResolutionTypeSlotFact, ResolutionTypeSlotId,
    ResolutionTypeSlotRole, ResolutionTypeTransferFact, ResolutionTypeTransferKind,
    ResolutionTypeTransferValueTransform, SameNameGlobDemands,
};
use brokk_bifrost_core::analyzer::source_facts::{
    PrimarySourceFactCollector, SourceDeclarationId, SourceOccurrenceId, SourceOccurrenceProvenance,
};
use brokk_bifrost_core::analyzer::structural::adapter_helpers::field_name_in_parent;
use brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole;
use brokk_bifrost_core::analyzer::structural::resolution::{
    BindingKind, DeclaredVisibility, HoistingClass,
};
use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;
use brokk_bifrost_core::analyzer::tree_walk::{
    expression_target_node, first_non_extra_named_child, named_children_iter, node_range,
    non_comment_named_child_count, non_comment_named_children, unwrap_parenthesized_expression,
};
use brokk_bifrost_core::analyzer::type_layers::LayerChange;
use brokk_bifrost_core::hash::{HashMap, HashSet};
use tree_sitter::Node;

use crate::constructor_site::ConstructorSite;
use crate::resolution_scan_index::ResolutionScanIndex;
use crate::scala::imports::scala_export_info_from_node;
use crate::scala::structural::{
    SCALA_STRUCTURAL_SPEC, postfix_operator_node, scala_occurrence_role,
};
use crate::scala::supertypes::{scala_self_type_lookup_nodes, scala_supertype_lookup_nodes};

/// Scala templates, enum bodies and anonymous instance bodies.
pub(crate) const SCALA_MEMBER_TYPE_CENSUS: crate::member_type_coverage::MemberTypeCensus =
    crate::member_type_coverage::MemberTypeCensus {
        type_bodies: &["template_body", "with_template_body", "enum_body"],
        wrappers: &["enum_case_definitions"],
        type_declarations: &[
            "class_definition", "trait_definition", "enum_definition",
            "type_definition",
        ],
        // An enum case is a member of the enum's companion, not of the enum
        // class; the lowerer moves its member row to the companion.
        non_type_members: &[
            "object_definition", "simple_enum_case", "full_enum_case", "function_definition",
            "function_declaration", "val_definition", "var_definition",
            "val_declaration", "var_declaration", "given_definition",
            "extension_definition", "import_declaration", "annotation", "modifiers",
            "ascription_expression", "assignment_expression", "block", "boolean_literal",
            "call_expression", "case_block", "character_literal", "do_while_expression",
            "field_expression", "floating_point_literal", "for_expression",
            "generic_function", "identifier", "if_expression", "infix_expression",
            "instance_expression", "integer_literal", "interpolated_string_expression",
            "lambda_expression", "macro_body", "match_expression", "method_value",
            "null_literal", "operator_identifier", "parenthesized_expression",
            "postfix_expression", "prefix_expression", "quote_expression",
            "return_expression", "self_type", "splice_expression", "string",
            "throw_expression", "try_expression", "tuple_expression", "unit",
            "while_expression", "wildcard", "xml_expression",
        ],
        trivia: &["comment"],
        opaque: &[
            ("export_declaration", brokk_bifrost_core::analyzer::resolution_facts::MemberTypesOpenReason::ExportClause),
            ("package_clause", brokk_bifrost_core::analyzer::resolution_facts::MemberTypesOpenReason::UnrecognizedForm),
            ("package_object", brokk_bifrost_core::analyzer::resolution_facts::MemberTypesOpenReason::UnrecognizedForm),
        ],
        entry_bodies: &[],
        declaration_site: scala_member_type_site,
    };

// Derived from the pinned Scala NODE_TYPES; the grammar census test below
// checks these tables, including shared expression/pattern kinds.
const SCALA_EXPRESSION_FIELDS: &[(&str, &str)] = &[
    ("assignment_expression", "right"),
    ("catch_clause", "body"),
    ("class_parameter", "default_value"),
    ("do_while_expression", "body"),
    ("do_while_expression", "condition"),
    ("for_expression", "body"),
    ("function_definition", "body"),
    ("generic_function", "function"),
    ("if_expression", "alternative"),
    ("if_expression", "condition"),
    ("if_expression", "consequence"),
    ("match_expression", "body"),
    ("match_expression", "value"),
    ("parameter", "default_value"),
    ("try_expression", "body"),
    ("val_definition", "value"),
    ("var_definition", "value"),
    ("while_expression", "body"),
    ("while_expression", "condition"),
];
// These fields also contain declarations; only a child that is itself an
// expression may inherit the field's expression role.
const SCALA_MIXED_EXPRESSION_FIELDS: &[(&str, &str)] =
    &[("case_clause", "body"), ("extension_definition", "body")];
// These fields contain only argument-list or expression-block containers.
const SCALA_EXPRESSION_ARGUMENT_FIELDS: &[(&str, &str)] = &[
    ("annotation", "arguments"),
    ("call_expression", "arguments"),
    ("extends_clause", "arguments"),
    ("given_definition", "arguments"),
    ("instance_expression", "arguments"),
];
const SCALA_UNFIELDED_EXPRESSION_PARENTS: &[&str] = &[
    "arguments",
    "block",
    "catch_clause",
    "compilation_unit",
    "early_defs",
    "enum_body",
    "finally_clause",
    "indented_block",
    "lambda_expression",
    "parenthesized_expression",
    "refinement",
    "return_expression",
    "splice_expression",
    "structural_type",
    "template_body",
    "throw_expression",
    "tuple_expression",
    "with_template_body",
];
const SCALA_EXPRESSION_KINDS: &[&str] = &[
    "ascription_expression",
    "assignment_expression",
    "block",
    "boolean_literal",
    "call_expression",
    "case_block",
    "character_literal",
    "do_while_expression",
    "field_expression",
    "floating_point_literal",
    "for_expression",
    "generic_function",
    "identifier",
    "if_expression",
    "indented_block",
    "indented_cases",
    "infix_expression",
    "instance_expression",
    "integer_literal",
    "interpolated_string_expression",
    "lambda_expression",
    "macro_body",
    "match_expression",
    "method_value",
    "null_literal",
    "operator_identifier",
    "parenthesized_expression",
    "postfix_expression",
    "prefix_expression",
    "quote_expression",
    "return_expression",
    "splice_expression",
    "string",
    "throw_expression",
    "try_expression",
    "tuple_expression",
    "unit",
    "while_expression",
    "wildcard",
    "xml_expression",
];

/// Every concrete named kind of brokk-tree-sitter-scala 0.26.3 in exactly
/// one class, in the shared census shape. `type_identifier` tokens and
/// `ERROR` recovery nodes are real tree kinds the grammar's `NODE_TYPES`
/// does not list as concrete entries; `scala_node_kind_class` dispositions
/// them around this table (type identifiers are lowered; `ERROR` is
/// unsupported and already receives the malformed-syntax enumeration gap).
pub(crate) const SCALA_NODE_CENSUS: crate::member_type_coverage::NodeKindCensus =
    crate::member_type_coverage::NodeKindCensus {
        lowered: &[
            "access_modifier",
            "alternative_pattern",
            "annotated_type",
            "annotation",
            "arguments",
            "arrow_renamed_identifier",
            "as_renamed_identifier",
            "assignment_expression",
            "binding",
            "bindings",
            "call_expression",
            "capture_pattern",
            "case_class_pattern",
            "case_clause",
            "catch_clause",
            "class_definition",
            "class_parameter",
            "class_parameters",
            "context_bound",
            "contravariant_type_parameter",
            "covariant_type_parameter",
            "enum_body",
            "enum_case_definitions",
            "enum_definition",
            "enumerator",
            "export_declaration",
            "extension_definition",
            "field_expression",
            "full_enum_case",
            "function_declaration",
            "function_definition",
            "generic_function",
            "generic_type",
            "given_definition",
            "given_pattern",
            "identifier",
            "identifiers",
            "import_declaration",
            "infix_expression",
            "infix_pattern",
            "instance_expression",
            "lambda_expression",
            "named_pattern",
            "named_tuple_pattern",
            "object_definition",
            "operator_identifier",
            "package_clause",
            "package_object",
            "parameter",
            "parameters",
            "postfix_expression",
            "projected_type",
            "repeat_pattern",
            "self_type",
            "simple_enum_case",
            "stable_identifier",
            "stable_type_identifier",
            "template_body",
            "trait_definition",
            "tuple_pattern",
            "type_definition",
            "type_lambda",
            "type_parameters",
            "typed_pattern",
            "val_declaration",
            "val_definition",
            "var_declaration",
            "var_definition",
            "with_template_body",
        ],
        descended: &[
            "access_qualifier",
            "applied_constructor_type",
            "ascription_expression",
            "block",
            "capture_ref",
            "capture_set",
            "capture_variable",
            "capturing_type",
            "case_block",
            "colon_argument",
            "comment",
            "compilation_unit",
            "compound_type",
            "derives_clause",
            "do_while_expression",
            "early_defs",
            "enumerators",
            "existential_type",
            "extends_clause",
            "finally_clause",
            "for_expression",
            "function_type",
            "given_conditional",
            "guard",
            "if_expression",
            "indented_block",
            "indented_cases",
            "infix_type",
            "interpolated_string",
            "interpolated_string_expression",
            "interpolation",
            "lazy_parameter_type",
            "literal_type",
            "lower_bound",
            "macro_body",
            "match_expression",
            "match_type",
            "method_value",
            "modifiers",
            "name_and_type",
            "named_tuple_type",
            "named_type_argument",
            "namespace_selectors",
            "package_identifier",
            "parameter_types",
            "parenthesized_expression",
            "prefix_expression",
            "quote_expression",
            "refinement",
            "repeated_parameter_type",
            "return_expression",
            "singleton_type",
            "splice_expression",
            "string",
            "structural_type",
            "throw_expression",
            "try_expression",
            "tuple_expression",
            "tuple_type",
            "type_arguments",
            "type_case_clause",
            "upper_bound",
            "uses_clause",
            "using_directive",
            "using_directive_key",
            "using_directive_value",
            "vararg",
            "view_bound",
            "while_expression",
            "xml_attribute",
            "xml_element",
            "xml_expression",
            "xml_pattern",
        ],
        leaf: &[
            "block_comment",
            "boolean_literal",
            "character_literal",
            "consume_modifier",
            "end_marker",
            "erased_modifier",
            "escape_sequence",
            "floating_point_literal",
            "infix_modifier",
            "inline_modifier",
            "integer_literal",
            "into_modifier",
            "namespace_wildcard",
            "null_literal",
            "opaque_modifier",
            "open_modifier",
            "tracked_modifier",
            "transparent_modifier",
            "unit",
            "update_modifier",
            "wildcard",
            "xml_cdata",
            "xml_comment",
            "xml_name",
            "xml_processing_instruction",
            "xml_string",
            "xml_text",
        ],
        unsupported: &[],
    };

/// The census class of one Scala node kind, including the two kinds real
/// trees carry that `NODE_TYPES` does not list concretely.
pub(crate) fn scala_node_kind_class(kind: &str) -> crate::member_type_coverage::NodeKindClass {
    use crate::member_type_coverage::NodeKindClass;
    match kind {
        "type_identifier" => NodeKindClass::Lowered,
        "ERROR" => NodeKindClass::Unsupported,
        _ => SCALA_NODE_CENSUS.classify(kind),
    }
}

fn scala_member_type_site(declaration: Node<'_>) -> Option<Node<'_>> {
    declaration_name(declaration).map(|_| declaration)
}

pub(super) struct ScalaResolutionExtraction {
    pub facts: FileResolutionFacts,
    pub site_occurrences: Vec<SourceOccurrenceId>,
    pub declaration_sources: Vec<(ResolutionSiteId, SourceDeclarationId)>,
}

struct WalkItem<'tree> {
    node: Node<'tree>,
    scope: ResolutionScopeId,
    owner: Option<ResolutionSiteId>,
    type_owner: Option<ResolutionSiteId>,
}

struct ScalaImportRoute<'nodes, 'tree> {
    site: ResolutionSiteId,
    scope: ResolutionScopeId,
    anchor: ResolutionRootImportAnchor,
    path: &'nodes [ResolutionNameId],
    source: Option<Node<'tree>>,
    local: Option<Node<'tree>>,
    star: bool,
    activation_start: usize,
}

/// A case class whose compiler-added members are published.
struct ScalaCaseClass<'source> {
    node: Node<'source>,
    site: ResolutionSiteId,
    /// The class's synthetic constructor declaration, where its members are
    /// located.
    constructor: SourceDeclarationId,
}

/// One member the compiler adds to a case class or its companion.
struct ScalaCaseMember<'source> {
    name: &'static str,
    /// The source template used for duplicate checks and the member's anchor.
    owner: Node<'source>,
    owner_site: ResolutionSiteId,
    owner_scope: ResolutionScopeId,
    access: (
        ResolutionMemberAccess,
        ResolutionMemberQualifierCompatibility,
    ),
    /// `None` when the class's parameter lists are not modeled (curried or
    /// contextual), which leaves the member's applicability open.
    parameters: Option<Vec<ScalaCaseMemberParameter<'source>>>,
    returns_class: bool,
}

#[derive(Clone, Copy)]
struct ScalaCaseMemberParameter<'source> {
    label: &'source str,
    /// The class parameter this one mirrors; `None` for a parameter typed as
    /// the class itself.
    declared: Option<Node<'source>>,
    has_default: bool,
}

struct ScalaConventionReceiverIndex {
    projections: HashMap<(ResolutionSiteId, BindingProjectionKind), ResolutionTypeSlotId>,
    namespaces: HashMap<ResolutionSiteId, ResolutionNamespace>,
    expression_slots: HashMap<ResolutionSiteId, ResolutionTypeSlotId>,
}

/// The first and last index into `FileResolutionFacts::identifiers` for each
/// site, so a repair reads a site's rows without scanning the whole list.
type IdentifierBounds = HashMap<ResolutionSiteId, (usize, usize)>;

struct ScalaResolutionBuilder<'a, 'source> {
    source: &'source str,
    collector: &'a mut PrimarySourceFactCollector<'source>,
    facts: FileResolutionFacts,
    scan_index: ResolutionScanIndex,
    site_occurrences: Vec<SourceOccurrenceId>,
    declaration_sources: Vec<(ResolutionSiteId, SourceDeclarationId)>,
    name_ids: HashMap<String, ResolutionNameId>,
    sites_by_node: HashMap<usize, ResolutionSiteId>,
    declaration_sites: HashMap<usize, ResolutionSiteId>,
    declaration_nodes: HashMap<ResolutionSiteId, Node<'source>>,
    declaration_owner_parents: HashMap<ResolutionSiteId, Option<ResolutionSiteId>>,
    package_declarations: HashMap<usize, ResolutionSiteId>,
    scopes_by_node: HashMap<usize, ResolutionScopeId>,
    package_objects: Vec<(ResolutionSiteId, ResolutionScopeId)>,
    member_type_bodies: Vec<crate::member_type_coverage::MemberTypeBody>,
    expression_slots_by_node: HashMap<usize, ResolutionTypeSlotId>,
    call_result_slots_by_node: HashMap<usize, ResolutionTypeSlotId>,
    call_ranges: HashSet<(usize, usize)>,
    qualified_type_prefixes: HashMap<usize, ResolutionSiteId>,
    parameter_list_ordinals: HashMap<usize, u32>,
    scope_ranges: Vec<Range>,
    /// The `apply` and `unapply` sites published for each case class, by class node.
    case_class_members: HashMap<usize, (Option<ResolutionSiteId>, Option<ResolutionSiteId>)>,
    synthesized_companions: HashMap<usize, ResolutionSiteId>,
    next_parameter_ordinal: HashMap<ResolutionSiteId, u32>,
    pending_declared_value_types: Vec<(
        ResolutionSiteId,
        ResolutionTypeSlotId,
        Node<'source>,
        ResolutionScopeId,
    )>,
    pending_function_types: Vec<(
        ResolutionSiteId,
        ResolutionTypeSlotId,
        Node<'source>,
        ResolutionScopeId,
    )>,
    pending_type_aliases: Vec<(ResolutionSiteId, ResolutionTypeSlotId, Node<'source>)>,
    pending_initializers: Vec<(ResolutionTypeSlotId, Node<'source>, ResolutionScopeId)>,
    pending_initializer_values: Vec<(ResolutionTypeSlotId, Node<'source>, ResolutionScopeId)>,
    pending_writes: Vec<(Node<'source>, ResolutionScopeId)>,
    /// A `super.member` receiver and the template whose parent linearization
    /// answers it. The identity slots are connected after the walk has
    /// published every supertype edge.
    super_receivers: Vec<(ResolutionSiteId, ResolutionTypeSlotId)>,
    super_receiver_slots_by_node: HashMap<usize, ResolutionTypeSlotId>,
    /// Members selected on `this`: they carry no qualifier and are looked up
    /// in the body of the template that contains `this`.
    current_instance_members: HashSet<ResolutionSiteId>,
    wildcard_imports: Vec<(ResolutionSiteId, ResolutionScopeId, usize)>,
    /// Identifier tokens accounted for as listed non-reference roles (see
    /// the shared closed-world audit): package/import path segments, access
    /// qualifiers, the `super` keyword, a `this` self alias, an auxiliary
    /// constructor's `this`, and named type argument labels. Each is marked
    /// where its role is decided, with the reason at that site.
    non_reference_tokens: HashSet<usize>,
    /// Sites that already carry a reference enumeration gap, seeded
    /// once from published facts and updated on insert, so dedup is
    /// a hash lookup instead of a scan of the growing gap list.
    enumeration_gap_sites: HashSet<ResolutionSiteId>,
    convention_gaps: HashSet<(
        ResolutionNameId,
        ResolutionNamespace,
        ResolutionIdentifierRole,
    )>,
    /// Merged byte ranges of the enumeration gaps published before the
    /// shared audit, indexed by `prepare_closed_world_audit`.
    audit_covered_ranges: Vec<(usize, usize)>,
    /// Declaration name token ids, indexed by `prepare_closed_world_audit`.
    audit_declaration_names: HashSet<usize>,
    /// Identifier fact names by site range, indexed by
    /// `prepare_closed_world_audit`.
    audit_identifier_ranges: HashMap<(usize, usize), Vec<ResolutionNameId>>,
    root_scope: ResolutionScopeId,
    placement_site: ResolutionSiteId,
}

pub(super) fn extract_scala_resolution<'source>(
    root: Node<'source>,
    source: &'source str,
    parsed: &ParsedFile,
    source_declarations: &brokk_bifrost_core::analyzer::scala_facts::ScalaSourceFacts,
    collector: &mut PrimarySourceFactCollector<'source>,
    package_contexts: &crate::scala::graph::syntax::ScalaPackageContextIndex,
) -> ScalaResolutionExtraction {
    let root_scope = ResolutionScopeId::new(0);
    let root_occurrence = collector.intern_node(root);
    let placement_site = ResolutionSiteId::new(0);
    let root_range = collector.occurrence(root_occurrence).range;
    let mut builder = ScalaResolutionBuilder {
        source,
        collector,
        facts: FileResolutionFacts {
            scopes: vec![ResolutionScopeFact {
                id: root_scope,
                parent: None,
                owner: None,
                kind: ResolutionScopeKind::CompilationUnit,
                inheritance: ResolutionScopeInheritance::Lexical,
                start_byte: root_range.start_byte,
                end_byte: root_range.end_byte,
            }],
            ..FileResolutionFacts::default()
        },
        scan_index: ResolutionScanIndex::default(),
        site_occurrences: Vec::new(),
        declaration_sources: Vec::new(),
        name_ids: HashMap::default(),
        sites_by_node: HashMap::default(),
        declaration_sites: HashMap::default(),
        declaration_nodes: HashMap::default(),
        declaration_owner_parents: HashMap::default(),
        package_declarations: HashMap::default(),
        scopes_by_node: HashMap::default(),
        package_objects: Vec::new(),
        member_type_bodies: Vec::new(),
        expression_slots_by_node: HashMap::default(),
        call_result_slots_by_node: HashMap::default(),
        call_ranges: HashSet::default(),
        qualified_type_prefixes: HashMap::default(),
        parameter_list_ordinals: HashMap::default(),
        scope_ranges: vec![node_range(root)],
        case_class_members: HashMap::default(),
        synthesized_companions: HashMap::default(),
        next_parameter_ordinal: HashMap::default(),
        pending_declared_value_types: Vec::new(),
        pending_function_types: Vec::new(),
        pending_type_aliases: Vec::new(),
        pending_initializers: Vec::new(),
        pending_initializer_values: Vec::new(),
        pending_writes: Vec::new(),
        super_receivers: Vec::new(),
        super_receiver_slots_by_node: HashMap::default(),
        current_instance_members: HashSet::default(),
        wildcard_imports: Vec::new(),
        non_reference_tokens: HashSet::default(),
        enumeration_gap_sites: HashSet::default(),
        convention_gaps: HashSet::default(),
        audit_covered_ranges: Vec::new(),
        audit_declaration_names: HashSet::default(),
        audit_identifier_ranges: HashMap::default(),
        root_scope,
        placement_site,
    };
    let placement_site = builder.add_site(root, ResolutionSiteKind::UnsupportedRoute, root_scope);
    assert_eq!(placement_site, builder.placement_site);
    // Package membership, import precedence, and unqualified package requests
    // are published as source-owned facts and joined by selected context.
    builder.walk(root, parsed, source_declarations);
    builder.finish_constructors(root, parsed, source_declarations);
    builder.finish_case_class_members(root, parsed);
    builder.finish_enum_companions(root, parsed);
    builder.finish_declared_value_types();
    builder.finish_callable_result_types(root);
    builder.finish_packages(root);
    builder.finish_supertypes(root);
    builder.finish_super_receivers();
    builder.finish_calls(root);
    builder.finish_s4b_boundaries(root);
    builder.finish_infix_conventions(root);
    builder.finish_apply_conventions(root);
    builder.finish_argument_labels(root);
    builder.finish_prefix_operators(root);
    builder.finish_writes();
    builder.finish_import_demands();
    builder.finish_function_types();
    builder.finish_shape_dependent_gaps(root);
    builder.finish_export_references(root);
    builder.finish_generic_formals();
    // Companion relations and projected aliases must exist before regions are
    // copied from their canonical source declarations.
    builder.finish_access_boundaries(root, source_declarations, package_contexts);
    builder.repair_value_reference_owners();
    // The shared lowering contracts are checked against the finished fact set,
    // so each repair runs after every pass that can publish a row.
    builder.facts.repair_repeated_parameters();
    // The repairs below each scanned the finished identifier rows per fact,
    // which is quadratic on large or generated files. One index by site serves
    // all three.
    let identifier_bounds = builder.identifier_bounds_by_site();
    builder.repair_local_writes(&identifier_bounds);
    builder.repair_receiver_origins(&identifier_bounds);
    builder.repair_root_exports(&identifier_bounds);
    crate::closed_world::audit_closed_world(&mut builder, root);
    // The AST package index is the authority at each exact reference site,
    // including qualified heads and references outside declaration ranges.
    let mut contexts = std::collections::BTreeMap::new();
    for identifier in &builder.facts.identifiers {
        if identifier.role != ResolutionIdentifierRole::Reference {
            continue;
        }
        let site = &builder.facts.sites[identifier.site.index()];
        if site.start_byte == site.end_byte || site.end_byte > source.len() {
            continue;
        }
        let prefixes = package_contexts
            .prefixes_at(site.start_byte as usize)
            .to_vec();
        if let Some(previous) = contexts.insert(identifier.site, prefixes.clone()) {
            assert_eq!(previous, prefixes, "one package context per reference site");
        }
    }
    builder.facts.lexical_package_contexts = contexts
        .into_iter()
        .map(|(reference, prefixes)| {
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionLexicalPackageContextFact {
                reference,
                prefixes,
            }
        })
        .collect();
    builder.validate();
    builder.facts.member_type_coverage = crate::member_type_coverage::member_type_coverage(
        root,
        &builder.member_type_bodies,
        &builder.facts,
        &SCALA_MEMBER_TYPE_CENSUS,
    );
    crate::implicit_supertype::publish_written_supertype_names(&mut builder.facts);
    ScalaResolutionExtraction {
        facts: builder.facts,
        site_occurrences: builder.site_occurrences,
        declaration_sources: builder.declaration_sources,
    }
}

impl<'collector, 'source> ScalaResolutionBuilder<'collector, 'source> {
    fn walk(
        &mut self,
        root: Node<'source>,
        parsed: &ParsedFile,
        source_declarations: &brokk_bifrost_core::analyzer::scala_facts::ScalaSourceFacts,
    ) {
        let mut stack = vec![WalkItem {
            node: root,
            scope: self.root_scope,
            owner: None,
            type_owner: None,
        }];
        // A template's TypeBody scope spans its whole declaration, header
        // included. A qualified parent's type-constructor path (`replica.Base` in
        // `extends replica.Base`) cannot name the template's own members,
        // inherited or declared, nor its type or value parameters, so it is
        // looked up in the scope enclosing the template. Looking it up in the
        // template's own scope made a qualified parent wait on the hierarchy
        // that the parent itself establishes (#5104). Type arguments and
        // parent constructor arguments keep the template scope. The path still
        // belongs to the template whose header contains it, so its references
        // carry explicit containment rows instead of the enclosing scope's
        // owner.
        let mut parent_path_scopes = HashMap::<usize, ResolutionScopeId>::default();
        let mut parent_paths = Vec::new();
        while let Some(item) = stack.pop() {
            let item = WalkItem {
                scope: parent_path_scopes
                    .remove(&item.node.id())
                    .unwrap_or(item.scope),
                ..item
            };
            let node = item.node;
            if node.is_error()
                || node.is_missing()
                || (matches!(
                    node.kind(),
                    "identifier" | "type_identifier" | "operator_identifier"
                ) && crate::recovered_name(node, self.source))
            {
                if let Some(&site) = self.sites_by_node.get(&node.id()) {
                    self.gap(site, ResolutionGapKind::MalformedSyntax);
                    self.facts.reference_enumeration_gaps.push(
                        ResolutionReferenceEnumerationGapFact {
                            site,
                            kind: ResolutionGapKind::MalformedSyntax,
                        },
                    );
                } else {
                    let site =
                        self.add_site(node, ResolutionSiteKind::UnsupportedDeclaration, item.scope);
                    crate::add_malformed_enumeration_gap(&mut self.facts, site);
                }
                continue;
            }

            let declaration = self.lower_declaration(
                node,
                item.scope,
                item.owner,
                item.type_owner,
                parsed,
                source_declarations,
            );
            let declaration = if node.kind() == "given_definition" && declaration.is_none() {
                self.lower_anonymous_given(node, item.scope, item.type_owner)
            } else {
                declaration
            };
            if let Some(declaration) = declaration {
                self.declaration_owner_parents
                    .insert(declaration, item.owner);
            }
            let mut child_owner = declaration.or(item.owner);
            let mut child_type_owner = item.type_owner;
            if is_type_declaration(node.kind()) {
                child_type_owner = declaration;
            }

            if node.kind() == "package_clause" {
                let site = self.add_site(node, ResolutionSiteKind::PackageDeclaration, item.scope);
                if let Some(name) = node.child_by_field_name("name") {
                    let mut identifiers = Vec::new();
                    let mut names = vec![name];
                    while let Some(part) = names.pop() {
                        if matches!(part.kind(), "identifier" | "operator_identifier") {
                            identifiers.push(part);
                        } else {
                            let mut cursor = part.walk();
                            let children = part.named_children(&mut cursor).collect::<Vec<_>>();
                            names.extend(children.into_iter().rev());
                        }
                    }
                    identifiers.sort_unstable_by_key(Node::start_byte);
                    // Package path segments are listed non-references: only
                    // the last segment declares the package, and the earlier
                    // segments are its scope (the last is site-backed too).
                    for segment in &identifiers {
                        self.non_reference_tokens.insert(segment.id());
                    }
                    if let Some(last) = identifiers.last().copied() {
                        self.identifier(
                            site,
                            last,
                            ResolutionIdentifierRole::Declaration,
                            ResolutionNamespace::Package,
                            None,
                        );
                    }
                }
                child_owner = Some(site);
            }

            if node.kind() == "import_declaration" {
                self.lower_import(node, item.scope);
                self.mark_identifier_tokens_non_reference(node);
            }

            if (node.kind() == "assignment_expression" && !is_named_argument(node))
                || (node.kind() == "infix_expression"
                    && node
                        .child_by_field_name("operator")
                        .is_some_and(|operator| scala_assignment_operator(operator, self.source)))
            {
                self.pending_writes.push((node, item.scope));
            }

            if node.kind() == "call_expression" || node.kind() == "infix_expression" {
                let curried_function = application_is_curried_function(node);
                // Scala parses later argument lists of `new C(first)(second)`
                // as a call_expression over the instance_expression. The
                // constructor call-shape owns those lists; treating this node
                // as an ordinary call descends into the first argument and
                // mistakes its callee for the constructed value's callee.
                let constructor_argument_list = scala_constructor_instance(node).is_some();
                if !curried_function && !constructor_argument_list {
                    // The result slot exists before any descendant is lowered,
                    // so a selection or argument written on the call's value
                    // reads this slot instead of inventing one.
                    let call = self.add_site(node, ResolutionSiteKind::Call, item.scope);
                    let result = self.add_slot(call, ResolutionTypeSlotRole::CallResult);
                    self.call_result_slots_by_node.insert(node.id(), result);
                }
            }
            // `f(a)[T]` applies `[T]` to the value `f(a)` returns. That
            // application is its own call site, which fails closed because its
            // callee is an expression value rather than a named member.
            if type_application_applies_call_result(node) {
                let call = self.add_site(node, ResolutionSiteKind::Call, item.scope);
                let result = self.add_slot(call, ResolutionTypeSlotRole::CallResult);
                self.call_result_slots_by_node.insert(node.id(), result);
            }
            if node.kind() == "context_bound" {
                let site =
                    self.add_site(node, ResolutionSiteKind::UnsupportedDeclaration, item.scope);
                self.gap(site, ResolutionGapKind::UnsupportedScopeOrBinder);
            }

            // An interpolator prefix names a member on an implicit
            // StringContext, not an unqualified lexical reference.
            let interpolator_prefix = node.parent().is_some_and(|parent| {
                parent.kind() == "interpolated_string_expression"
                    && parent.child_by_field_name("interpolator") == Some(node)
            });
            if interpolator_prefix {
                self.non_reference_tokens.insert(node.id());
            } else {
                self.lower_occurrence(
                    node,
                    item.scope,
                    item.owner,
                    item.type_owner,
                    parsed,
                    source_declarations,
                );
            }

            let (child_scope, child_owner, child_type_owner) =
                self.scope_for_children(node, item.scope, child_owner, child_type_owner);
            if child_scope != item.scope {
                for (_, lookup) in scala_supertype_lookup_nodes(node) {
                    // A bare parent name is resolved by the hierarchy's local
                    // lexical batch, which never waits on the owner's own
                    // inherited branch, so it keeps the template scope until
                    // the enclosing scope ranks same-unit definitions above a
                    // positioned wildcard import (#7814).
                    if lookup.kind() == "type_identifier" {
                        continue;
                    }
                    parent_path_scopes.insert(lookup.id(), item.scope);
                    let template = self
                        .scope(child_scope)
                        .owner
                        .expect("a template scope has its declaration owner");
                    parent_paths.push((lookup, template));
                }
            }
            let mut cursor = node.walk();
            let mut children = node.named_children(&mut cursor).collect::<Vec<_>>();
            // A right-associative operator selects on its right operand, so
            // that operand is lowered before the operator reads its value.
            if node.kind() == "infix_expression"
                && let Some((receiver, _)) =
                    super::graph::syntax::infix_receiver_and_argument(self.source, node)
                && node.child_by_field_name("right") == Some(receiver)
                && let Some(operator) = node.child_by_field_name("operator")
            {
                children.retain(|child| *child != operator);
                children.push(operator);
            }
            for child in children.into_iter().rev() {
                stack.push(WalkItem {
                    node: child,
                    scope: child_scope,
                    owner: child_owner,
                    type_owner: child_type_owner,
                });
            }
        }
        let mut owned = self
            .facts
            .reference_owners
            .iter()
            .map(|row| row.reference)
            .collect::<HashSet<_>>();
        for (lookup, template) in parent_paths {
            let mut nodes = vec![lookup];
            while let Some(node) = nodes.pop() {
                nodes.extend(node.named_children(&mut node.walk()));
                for site in [
                    self.sites_by_node.get(&node.id()),
                    self.qualified_type_prefixes.get(&node.id()),
                ]
                .into_iter()
                .flatten()
                .copied()
                {
                    let is_reference = self
                        .facts
                        .identifiers
                        .iter()
                        .find(|identifier| identifier.site == site)
                        .is_some_and(|identifier| {
                            identifier.role == ResolutionIdentifierRole::Reference
                        });
                    if is_reference && owned.insert(site) {
                        self.facts
                            .reference_owners
                            .push(ResolutionReferenceOwnerFact {
                                reference: site,
                                owner: Some(template),
                            });
                    }
                }
            }
        }
    }

    fn lower_declaration(
        &mut self,
        node: Node<'source>,
        scope: ResolutionScopeId,
        _owner: Option<ResolutionSiteId>,
        type_owner: Option<ResolutionSiteId>,
        parsed: &ParsedFile,
        source_declarations: &brokk_bifrost_core::analyzer::scala_facts::ScalaSourceFacts,
    ) -> Option<ResolutionSiteId> {
        if node.kind() == "instance_expression" {
            self.lower_anonymous_type(node, scope, parsed);
            // Arguments and parent type references retain the enclosing scope.
            // Only the template body enters the anonymous owner's scope.
            return None;
        }
        let scope = if matches!(node.kind(), "function_definition" | "function_declaration") {
            enclosing_extension_definition(node)
                .filter(|extension| nearest_ancestor(*extension, "given_definition").is_none())
                .and_then(|extension| self.scopes_by_node.get(&extension.id()).copied())
                .and_then(|extension_scope| self.scope(extension_scope).parent)
                .unwrap_or(scope)
        } else {
            scope
        };
        let (kind, namespace, binder, member_kind) = match node.kind() {
            "class_definition" | "trait_definition" | "enum_definition" | "full_enum_case"
            | "package_object" => (
                ResolutionSiteKind::TypeDeclaration,
                ResolutionNamespace::Type,
                Some(ResolutionBinderKind::Type),
                Some(ResolutionMemberKind::NestedType),
            ),
            // An object is a term that owns a member scope: the declaration
            // occupies the Value namespace only, so a type position finds the
            // class beside it and not the object.
            "object_definition" => (
                ResolutionSiteKind::TypeDeclaration,
                ResolutionNamespace::Value,
                Some(ResolutionBinderKind::Type),
                Some(ResolutionMemberKind::Field),
            ),
            "type_definition" => (
                ResolutionSiteKind::TypeAliasDeclaration,
                ResolutionNamespace::Type,
                Some(ResolutionBinderKind::Type),
                Some(ResolutionMemberKind::AssociatedType),
            ),
            "function_definition" | "function_declaration" | "given_definition" => (
                ResolutionSiteKind::CallableDeclaration,
                ResolutionNamespace::Callable,
                Some(ResolutionBinderKind::Callable),
                Some(ResolutionMemberKind::Method),
            ),
            "val_definition" | "var_definition" | "val_declaration" | "var_declaration"
            | "simple_enum_case" => (
                ResolutionSiteKind::ValueDeclaration,
                ResolutionNamespace::Value,
                Some(if type_owner.is_some() {
                    ResolutionBinderKind::Field
                } else {
                    ResolutionBinderKind::Local
                }),
                Some(ResolutionMemberKind::Field),
            ),
            _ => return None,
        };
        let name = declaration_name(node);
        if name.is_none()
            && matches!(
                node.kind(),
                "val_definition"
                    | "var_definition"
                    | "val_declaration"
                    | "var_declaration"
                    | "given_definition"
            )
        {
            return None;
        }
        let names = if matches!(
            node.kind(),
            "val_definition" | "var_definition" | "val_declaration" | "var_declaration"
        ) {
            let mut cursor = node.walk();
            node.children_by_field_name("name", &mut cursor)
                .map(Some)
                .collect::<Vec<_>>()
        } else {
            vec![name]
        };
        let mut first_site = None;
        for (ordinal, name) in names.into_iter().enumerate() {
            let site_node = if ordinal == 0 {
                node
            } else {
                name.expect("additional value declaration name")
            };
            let site = self.add_site(site_node, kind, scope);
            first_site.get_or_insert(site);
            self.declaration_sites.entry(node.id()).or_insert(site);
            self.declaration_nodes.insert(site, node);
            if node.kind() == "package_object"
                && let Some(name) = name
            {
                let package_declaration =
                    self.add_site(name, ResolutionSiteKind::PackageDeclaration, scope);
                self.package_declarations
                    .insert(node.id(), package_declaration);
            }
            if let Some(name) = name {
                self.identifier(
                    site,
                    name,
                    ResolutionIdentifierRole::Declaration,
                    namespace,
                    None,
                );
                let occurrence = self.collector.intern_node(node);
                let name_occurrence = self.collector.intern_node(name);
                let declaration = self.collector.declare(occurrence, Some(name_occurrence));
                let has_source_declaration_unit = parsed
                    .source_declaration_units
                    .iter()
                    .any(|(source, _)| *source == declaration);
                if has_source_declaration_unit {
                    self.declaration_sources.push((site, declaration));
                    let unit = parsed
                        .source_declaration_units
                        .iter()
                        .find_map(|(source, unit)| {
                            if *source != declaration || unit.is_synthetic() {
                                return None;
                            }
                            let matches_declaration_kind = match node.kind() {
                                "class_definition" | "trait_definition" | "object_definition"
                                | "enum_definition" | "full_enum_case" | "package_object"
                                | "type_definition" => unit.is_class(),
                                "function_definition"
                                | "function_declaration"
                                | "given_definition" => unit.is_function(),
                                "val_definition" | "var_definition" | "val_declaration"
                                | "simple_enum_case" | "var_declaration" => unit.is_field(),
                                _ => false,
                            };
                            matches_declaration_kind.then_some(unit)
                        });
                    if let Some(unit) = unit {
                        self.facts
                            .definition_units
                            .push(ResolutionDefinitionUnitFact {
                                declaration: site,
                                unit: unit.clone(),
                            });
                    }
                    // Only a transparent alias publishes an identity slot: its
                    // value arrives through a transfer from the written type.
                    // An abstract member and an opaque alias name a type of
                    // their own, so a reference to either projects the
                    // declaration itself as the type object. Publishing an
                    // identity slot with no producer instead would leave every
                    // reference to that type without a value.
                    if node.kind() == "type_definition"
                        && let Some(target) = node.child_by_field_name("type")
                        && !has_opaque_modifier(node)
                    {
                        let slot = self.add_slot(site, ResolutionTypeSlotRole::TargetTypeIdentity);
                        self.facts
                            .declaration_type_slots
                            .push(DeclarationTypeSlotFact {
                                declaration: site,
                                slot,
                                role: DeclarationTypeRole::Identity,
                            });
                        self.pending_type_aliases.push((site, slot, target));
                    }
                    let visibility_eligible = kind == ResolutionSiteKind::TypeDeclaration
                        || namespace == ResolutionNamespace::Type
                        || namespace == ResolutionNamespace::Callable
                        || (member_kind == Some(ResolutionMemberKind::Field)
                            && type_owner.is_some()
                            && self.scope(scope).kind == ResolutionScopeKind::TypeBody);
                    if visibility_eligible {
                        self.publish_declaration_visibility(site, declaration, source_declarations);
                    }
                } else if node.kind() == "package_object" {
                    // The incumbent Scala declaration model projects package
                    // object members directly into the package. Preserve the
                    // package object itself as a native source declaration too.
                    self.declaration_sources.push((site, declaration));
                } else {
                    // A declaration the parser indexes no unit for (a local `def`,
                    // `type` or class) is still a lexical binder.
                    self.publish_unitless_declaration(
                        site,
                        declaration,
                        if matches!(node.kind(), "val_declaration" | "var_declaration") {
                            DeclarationKind::LocalVariable
                        } else {
                            DeclarationKind::BlockLocalItem
                        },
                    );
                }
                // A val or var declared directly in a structural type does
                // not bind in the enclosing root/package scope. These local
                // binders would also create an invalid source-order root
                // export. Keep type-body cases for the separate member-scope
                // correction.
                let root_refinement_value =
                    matches!(node.kind(), "val_declaration" | "var_declaration")
                        && node
                            .parent()
                            .is_some_and(|parent| parent.kind() == "structural_type")
                        && type_owner.is_none()
                        && matches!(
                            self.scope(scope).kind,
                            ResolutionScopeKind::CompilationUnit | ResolutionScopeKind::Package
                        );
                if !root_refinement_value {
                    self.publish_declaration_binder(
                        node,
                        site,
                        scope,
                        type_owner,
                        namespace,
                        binder,
                        member_kind,
                    );
                }
                if matches!(node.kind(), "val_declaration" | "var_declaration") {
                    self.add_declared_value_slot(
                        site,
                        DeclarationTypeRole::Value,
                        node.child_by_field_name("type"),
                    );
                }
            }
        }
        first_site
    }

    /// Constructors share the JVM constructor namespace and publication rules.
    /// A primary constructor has its own parser declaration when parameters are
    /// written; an unwritten zero-argument constructor is anchored at its class.
    fn finish_constructors(
        &mut self,
        root: Node<'source>,
        parsed: &ParsedFile,
        source_declarations: &brokk_bifrost_core::analyzer::scala_facts::ScalaSourceFacts,
    ) {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
            let primary = matches!(node.kind(), "class_definition" | "full_enum_case");
            let auxiliary = node.kind() == "function_definition"
                && declaration_name(node)
                    .is_some_and(|name| node_text(name, self.source) == "this");
            if !primary && !auxiliary {
                continue;
            }
            let Some(&declared) = self.declaration_sites.get(&node.id()) else {
                continue;
            };
            let (site, owner, scope) = if primary {
                let scope = self.scopes_by_node[&node.id()];
                let site =
                    self.add_site_distinct(node, ResolutionSiteKind::ConstructorDeclaration, scope);
                let occurrence = self.collector.intern_node(node);
                let modifier =
                    crate::scala::graph::syntax::scala_primary_constructor_modifier(node);
                let modifier_occurrence =
                    modifier.map(|modifier| self.collector.intern_node(modifier));
                let source = if let Some((constructor, unit)) = parsed
                    .source_declaration_units
                    .iter()
                    .find(|(source, unit)| {
                        let declaration = self.collector.declaration(*source);
                        (declaration.occurrence == occurrence
                            || Some(declaration.occurrence) == modifier_occurrence)
                            && declaration.name.is_none()
                            && unit.is_function()
                    }) {
                    self.facts
                        .definition_units
                        .push(ResolutionDefinitionUnitFact {
                            declaration: site,
                            unit: unit.clone(),
                        });
                    *constructor
                } else {
                    self.declaration_sources
                        .iter()
                        .find_map(|(class, source)| (*class == declared).then_some(*source))
                        .expect("a Scala class already has its source declaration")
                };
                self.declaration_sources.push((site, source));
                let source_node =
                    if Some(self.collector.declaration(source).occurrence) == modifier_occurrence {
                        modifier.expect("a modifier-anchored constructor has its modifier")
                    } else {
                        node
                    };
                self.declaration_nodes.insert(site, source_node);
                self.publish_declaration_visibility(site, source, source_declarations);
                self.facts
                    .callable_signatures
                    .push(ResolutionCallableSignatureFact {
                        callable: site,
                        type_parameter_count: 0,
                        result_types: Vec::new(),
                    });
                let mut ordinal = 0;
                for (list_ordinal, list) in super::declarations::scala_class_parameter_lists(node)
                    .into_iter()
                    .enumerate()
                {
                    let list_ordinal =
                        u32::try_from(list_ordinal).expect("Scala constructor lists fit u32");
                    self.facts
                        .callable_parameter_lists
                        .push(ResolutionCallableParameterListFact {
                            callable: site,
                            list_ordinal,
                            contextual: scala_parameter_list_is_contextual(list),
                        });
                    let mut cursor = list.walk();
                    for parameter in list.named_children(&mut cursor).filter(|parameter| {
                        matches!(parameter.kind(), "class_parameter" | "parameter")
                    }) {
                        let Some(name) = parameter.child_by_field_name("name") else {
                            self.gap(site, ResolutionGapKind::UnsupportedCallApplicability);
                            continue;
                        };
                        let Some(&parameter_site) = self.sites_by_node.get(&name.id()) else {
                            self.gap(site, ResolutionGapKind::UnsupportedCallApplicability);
                            continue;
                        };
                        let existing = self
                            .facts
                            .declaration_type_slots
                            .iter()
                            .find(|slot| slot.declaration == parameter_site)
                            .map(|slot| slot.slot);
                        let value_type = existing.unwrap_or_else(|| {
                            self.add_declared_value_slot(
                                parameter_site,
                                DeclarationTypeRole::Parameter,
                                parameter.child_by_field_name("type"),
                            )
                        });
                        self.publish_callable_parameter(
                            site,
                            parameter_site,
                            parameter,
                            value_type,
                            list_ordinal,
                            ordinal,
                        );
                        ordinal += 1;
                    }
                }
                (site, declared, scope)
            } else {
                let scope = self.facts.sites[declared.index()].scope;
                let Some(owner) = self.scope(scope).owner else {
                    self.gap(declared, ResolutionGapKind::UnsupportedScopeOrBinder);
                    continue;
                };
                self.facts.sites[declared.index()].kind =
                    ResolutionSiteKind::ConstructorDeclaration;
                self.facts
                    .identifiers
                    .retain(|identifier| identifier.site != declared);
                self.scan_index.invalidate_identifiers();
                self.facts
                    .binders
                    .retain(|binder| binder.declaration != declared);
                self.facts
                    .member_owners
                    .retain(|member| member.member != declared);
                (declared, owner, scope)
            };
            let owner_name = self
                .facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.site == owner
                        && identifier.role == ResolutionIdentifierRole::Declaration
                })
                .map(|identifier| identifier.name);
            // Recovery left the class without a name, so its constructor has
            // none either. The class carries the malformed-syntax gap.
            let owner_name = owner_name
                .unwrap_or_else(|| self.intern_synthetic(&format!("<missing owner\n{owner}>")));
            ConstructorSite {
                site,
                owner,
                owner_name,
                scope,
            }
            .publish(&mut self.facts);
        }
    }

    fn publish_callable_parameter(
        &mut self,
        callable: ResolutionSiteId,
        parameter: ResolutionSiteId,
        node: Node<'source>,
        value_type: ResolutionTypeSlotId,
        list_ordinal: u32,
        ordinal: u32,
    ) {
        self.facts
            .callable_parameters
            .push(ResolutionCallableParameterFact {
                callable,
                list_ordinal,
                ordinal,
                parameter,
                value_type,
                repeated: contains_kind(node, "repeated_parameter_type"),
            });
        let name = node
            .child_by_field_name("name")
            .expect("named Scala callable parameter");
        if crate::recovered_name(name, self.source) {
            self.gap(parameter, ResolutionGapKind::MalformedSyntax);
            return;
        }
        let label = self.intern_synthetic(node_text(name, self.source));
        self.facts
            .callable_parameter_semantics
            .push(ResolutionCallableParameterSemanticsFact {
                callable,
                parameter,
                list_ordinal,
                ordinal,
                label,
                has_default: has_field_descendant(node, "default_value"),
            });
    }

    fn lower_anonymous_type(
        &mut self,
        instance: Node<'source>,
        scope: ResolutionScopeId,
        parsed: &ParsedFile,
    ) {
        let mut cursor = instance.walk();
        let Some(body) = instance
            .named_children(&mut cursor)
            .find(|child| matches!(child.kind(), "template_body" | "with_template_body"))
        else {
            return;
        };
        let occurrence = self.collector.intern_node(instance);
        let declaration = self.collector.declare(occurrence, None);
        let unit = parsed
            .source_declaration_units
            .iter()
            .find_map(|(source, unit)| {
                (*source == declaration && unit.is_class() && unit.is_synthetic()).then_some(unit)
            })
            .expect("an anonymous Scala template has its source-backed owner");
        let site = self.add_site(body, ResolutionSiteKind::TypeDeclaration, scope);
        let name = self.intern_synthetic(unit.identifier());
        self.facts.identifiers.push(PositionedIdentifierFact {
            site,
            name,
            role: ResolutionIdentifierRole::Declaration,
            namespace: ResolutionNamespace::Type,
            qualifier: None,
        });
        self.declaration_sites.insert(instance.id(), site);
        self.declaration_nodes.insert(site, instance);
        self.declaration_sources.push((site, declaration));
        self.facts
            .definition_units
            .push(ResolutionDefinitionUnitFact {
                declaration: site,
                unit: unit.clone(),
            });
    }

    /// The visibility the source facts give a declaration. A declaration they
    /// do not describe is `Unknown`.
    fn source_visibility(
        declaration: SourceDeclarationId,
        source_declarations: &brokk_bifrost_core::analyzer::scala_facts::ScalaSourceFacts,
    ) -> DeclaredVisibility {
        use brokk_bifrost_core::analyzer::scala_facts::ScalaDeclarationVisibility;
        source_declarations
            .declarations
            .iter()
            .find(|fact| fact.declaration == declaration)
            .map(|fact| match fact.visibility {
                ScalaDeclarationVisibility::Public => DeclaredVisibility::Public,
                ScalaDeclarationVisibility::Protected => DeclaredVisibility::Protected,
                ScalaDeclarationVisibility::NonApi => DeclaredVisibility::Private,
            })
            .unwrap_or(DeclaredVisibility::Unknown)
    }

    fn finish_access_boundaries(
        &mut self,
        _root: Node<'source>,
        source: &brokk_bifrost_core::analyzer::scala_facts::ScalaSourceFacts,
        package_contexts: &crate::scala::graph::syntax::ScalaPackageContextIndex,
    ) {
        use brokk_bifrost_core::analyzer::source_facts::DeclarationAccessBoundary;
        let template_sites = self
            .facts
            .scopes
            .iter()
            .filter(|scope| scope.kind == ResolutionScopeKind::TypeBody)
            .filter_map(|scope| scope.owner)
            .collect::<HashSet<_>>();
        let templates = self
            .declaration_sources
            .iter()
            .filter(|(site, _)| template_sites.contains(site))
            .map(|(site, source)| (*source, *site))
            .collect::<HashMap<_, _>>();
        let mut declarations = HashMap::default();
        for &(site, declaration) in &self.declaration_sources {
            let Some(node) = self.declaration_nodes.get(&site) else {
                continue;
            };
            if node_range(*node)
                != self
                    .collector
                    .occurrence(self.collector.declaration(declaration).occurrence)
                    .range
            {
                continue;
            }
            // An unwritten constructor shares its class's source declaration.
            // The authored declaration remains the canonical modifier owner.
            if self.declaration_sites.get(&node.id()) == Some(&site) {
                declarations.insert(declaration, site);
            } else {
                declarations.entry(declaration).or_insert(site);
            }
        }
        let mut pending = Vec::new();
        let mut qualifier_references = HashSet::default();
        for fact in &source.declarations {
            let Some(&site) = declarations.get(&fact.declaration) else {
                continue;
            };
            let Some(&node) = self.declaration_nodes.get(&site) else {
                continue;
            };
            let modifier_owner = if self.facts.sites[site.index()].kind
                == ResolutionSiteKind::ConstructorDeclaration
                && matches!(node.kind(), "class_definition" | "full_enum_case")
            {
                let Some(modifier) =
                    crate::scala::graph::syntax::scala_primary_constructor_modifier(node)
                else {
                    continue;
                };
                modifier
            } else {
                node
            };
            let Some(qualifier) =
                crate::scala::graph::syntax::scala_access_qualifier(modifier_owner)
            else {
                continue;
            };
            // Both dialects use the ordinary access modifier for [this]. Scala
            // 2's extra instance restriction rejects invalid code but does not
            // change the declaration named by any valid program.
            if node_text(qualifier, self.source) == "this" {
                continue;
            }
            let publish_reference = qualifier_references.insert(qualifier.id());
            let scope = self.facts.sites[site.index()].scope;
            let boundary = match &fact.access_boundary {
                Some(DeclarationAccessBoundary::Package(package)) => {
                    DeclarationAccessBoundary::Package(package.clone())
                }
                Some(DeclarationAccessBoundary::Template(owner)) => {
                    let target = *templates
                        .get(owner)
                        .expect("an enclosing template has a native declaration");
                    DeclarationAccessBoundary::Template(target)
                }
                None => {
                    // This is a missing lexical owner, independent of the
                    // coarse modifier's access obligation. Ordinary private
                    // access must not discharge invalid-qualifier evidence.
                    {
                        let classified_route = ResolutionRouteGap::UnknownAlias {
                            owner: ResolutionRouteOwner::DeclarationAccess(site),
                            binary_owner: self.binary_owner_prefix(scope),
                            name: None,
                            kind: None,
                        };
                        self.facts.add_route_gap(site, classified_route);
                    };
                    if !publish_reference || crate::recovered_name(qualifier, self.source) {
                        continue;
                    }
                    let reference =
                        self.add_site(qualifier, ResolutionSiteKind::ValueReference, scope);
                    self.identifier(
                        reference,
                        qualifier,
                        ResolutionIdentifierRole::Reference,
                        ResolutionNamespace::Value,
                        None,
                    );
                    {
                        let classified_route = ResolutionRouteGap::UnknownAlias {
                            owner: ResolutionRouteOwner::DeclarationAccess(site),
                            binary_owner: self.binary_owner_prefix(scope),
                            name: None,
                            kind: None,
                        };
                        self.facts.add_route_gap(reference, classified_route);
                    };
                    self.facts
                        .reference_owners
                        .push(ResolutionReferenceOwnerFact {
                            reference,
                            owner: Some(site),
                        });
                    self.facts.lexical_owner_references.push(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionLexicalOwnerReferenceFact {
                            reference,
                            declaration: None,
                        },
                    );
                    continue;
                }
            };
            // Some non-public fields previously had no access row at all.
            // Publish their unchanged modifier so the explicit region can be
            // checked, instead of dropping that region on a field declaration.
            if !self
                .facts
                .declaration_visibilities
                .iter()
                .any(|row| row.declaration == site)
            {
                self.publish_visibility_rows(
                    site,
                    Self::source_visibility(fact.declaration, source),
                );
            }
            self.facts.declaration_access_boundaries.push(
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionDeclarationAccessBoundaryFact { declaration: site, boundary: boundary.clone() }
            );
            if publish_reference {
                pending.push((site, modifier_owner, qualifier, scope, boundary));
            }
        }
        // Every native projection of one source declaration shares its region.
        // The source producer adds generated companion facts after extraction
        // by inheriting the case class/enum fact. Mirror that same inheritance
        // before projecting source boundaries onto all native declarations.
        let mut source_boundaries = source
            .declarations
            .iter()
            .filter_map(|fact| {
                let boundary = match fact.access_boundary.as_ref()? {
                    DeclarationAccessBoundary::Package(package) => {
                        DeclarationAccessBoundary::Package(package.clone())
                    }
                    DeclarationAccessBoundary::Template(owner) => {
                        DeclarationAccessBoundary::Template(templates[owner])
                    }
                };
                Some((
                    fact.declaration,
                    (boundary, Self::source_visibility(fact.declaration, source)),
                ))
            })
            .collect::<HashMap<_, _>>();
        for definition in &self.facts.definition_units {
            if !definition.unit.is_synthetic() {
                continue;
            }
            let Some(class) = self.facts.singleton_relations.iter().find_map(|relation| {
                (relation.declaration == definition.declaration && relation.kind ==
                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionSingletonRelationKind::Companion)
                    .then_some(relation.enclosing_type).flatten()
            }) else { continue; };
            let companion_source = self
                .declaration_sources
                .iter()
                .find_map(|(site, source)| (*site == definition.declaration).then_some(*source))
                .expect("a generated companion has source authority");
            if source
                .declarations
                .iter()
                .any(|fact| fact.declaration == companion_source)
            {
                continue;
            }
            let class_source = self
                .declaration_sources
                .iter()
                .find_map(|(site, source)| (*site == class).then_some(*source))
                .expect("a generated companion has its class source authority");
            if let Some(boundary) = source_boundaries.get(&class_source).cloned() {
                assert!(
                    source_boundaries
                        .insert(companion_source, boundary)
                        .is_none()
                );
            }
        }
        for (site, declaration) in self.declaration_sources.clone() {
            let Some((boundary, visibility)) = source_boundaries.get(&declaration) else {
                continue;
            };
            if let Some(existing) = self
                .facts
                .declaration_access_boundaries
                .iter()
                .find(|row| row.declaration == site)
            {
                assert_eq!(&existing.boundary, boundary);
                continue;
            }
            if !self
                .facts
                .declaration_visibilities
                .iter()
                .any(|row| row.declaration == site)
            {
                self.publish_visibility_rows(site, *visibility);
            }
            self.facts.declaration_access_boundaries.push(
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionDeclarationAccessBoundaryFact {
                    declaration: site, boundary: boundary.clone(),
                }
            );
            self.facts.gaps.retain(|gap| {
                gap.site != site || gap.kind != ResolutionGapKind::UnsupportedVisibility
            });
        }
        let mut package_targets = HashMap::default();
        for (owner, modifier_owner, qualifier, scope, boundary) in pending {
            let target = match boundary {
                DeclarationAccessBoundary::Template(target) => target,
                DeclarationAccessBoundary::Package(package) => {
                    let segment = scala_package_boundary_node(modifier_owner, package_contexts, &package)
                        .expect("canonical Scala package boundary uses the same modifier owner and AST selection");
                    let key = (segment.start_byte(), segment.end_byte());
                    if let Some(&target) = package_targets.get(&key) {
                        target
                    } else {
                        let target = self.add_site_distinct(
                            segment,
                            ResolutionSiteKind::PackageDeclaration,
                            self.root_scope,
                        );
                        self.identifier(
                            target,
                            segment,
                            ResolutionIdentifierRole::Declaration,
                            ResolutionNamespace::Package,
                            None,
                        );
                        let declaration = self.collector.declare_node(segment, Some(segment));
                        self.publish_unitless_declaration(
                            target,
                            declaration,
                            DeclarationKind::BlockLocalItem,
                        );
                        package_targets.insert(key, target);
                        target
                    }
                }
            };
            let namespace = self
                .facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.site == target
                        && identifier.role == ResolutionIdentifierRole::Declaration
                })
                .expect("an owner has its declaration identifier")
                .namespace;
            let reference = self.add_site(qualifier, ResolutionSiteKind::TypeReference, scope);
            self.identifier(
                reference,
                qualifier,
                ResolutionIdentifierRole::Reference,
                namespace,
                None,
            );
            self.facts
                .reference_owners
                .push(ResolutionReferenceOwnerFact {
                    reference,
                    owner: Some(owner),
                });
            self.facts.lexical_owner_references.push(brokk_bifrost_core::analyzer::resolution_facts::ResolutionLexicalOwnerReferenceFact { reference, declaration: Some(target) });
        }
    }

    fn publish_visibility_rows(&mut self, site: ResolutionSiteId, visibility: DeclaredVisibility) {
        self.facts.visibility_eligibilities.push(
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionVisibilityEligibilityFact {
                declaration: site,
            },
        );
        self.facts
            .declaration_visibilities
            .push(ResolutionDeclarationVisibilityFact {
                declaration: site,
                visibility,
            });
    }

    /// Publish the declaration's exact visibility for the shared JVM access
    /// rule. The selected access policy decides Scala private/protected scope.
    fn publish_declaration_visibility(
        &mut self,
        site: ResolutionSiteId,
        declaration: SourceDeclarationId,
        source_declarations: &brokk_bifrost_core::analyzer::scala_facts::ScalaSourceFacts,
    ) {
        let visibility = Self::source_visibility(declaration, source_declarations);
        self.publish_visibility_rows(site, visibility);
        if visibility == DeclaredVisibility::Unknown {
            // Recovered declarations can have a native lexical binder without
            // a parser visibility fact. Their constructors must retain that
            // uncertainty rather than publishing an unsupported access proof.
            self.gap(site, ResolutionGapKind::UnsupportedVisibility);
        }
    }

    /// An anonymous given is a term the compiler names from its type, so a
    /// reference can only reach it through that synthesized name. Publish it
    /// as an exact callable declaration under the synthesized name. Its
    /// binder, signature and definition are not modeled, so the declaration
    /// carries an omitted-binder gap: lookups of that one name stay open and
    /// every other lookup in the scope stays exact. A type shape the naming
    /// rule does not cover leaves the binder unnamed, which opens the whole
    /// scope instead.
    fn lower_anonymous_given(
        &mut self,
        node: Node<'source>,
        scope: ResolutionScopeId,
        type_owner: Option<ResolutionSiteId>,
    ) -> Option<ResolutionSiteId> {
        let name = scala_anonymous_given_name(node, self.source);
        let site = self.add_site(
            node,
            if name.is_some() {
                ResolutionSiteKind::CallableDeclaration
            } else {
                ResolutionSiteKind::UnsupportedDeclaration
            },
            scope,
        );
        self.gap(site, ResolutionGapKind::UnsupportedScopeOrBinder);
        self.facts
            .reference_enumeration_gaps
            .push(ResolutionReferenceEnumerationGapFact {
                site,
                kind: ResolutionGapKind::UnsupportedScopeOrBinder,
            });
        let name = name?;
        self.declaration_sites.insert(node.id(), site);
        self.declaration_nodes.insert(site, node);
        let name = self.intern_synthetic(&name);
        self.facts.identifiers.push(PositionedIdentifierFact {
            site,
            name,
            role: ResolutionIdentifierRole::Declaration,
            namespace: ResolutionNamespace::Callable,
            qualifier: None,
        });
        self.publish_declaration_binder(
            node,
            site,
            scope,
            type_owner,
            ResolutionNamespace::Callable,
            Some(ResolutionBinderKind::Callable),
            Some(ResolutionMemberKind::Method),
        );
        Some(site)
    }

    /// Publish the lexical binder and ownership facts of a declaration whose
    /// identifier is already positioned: its binder, extra namespaces, member
    /// or root-export row, and callable shape.
    #[allow(clippy::too_many_arguments)]
    fn publish_declaration_binder(
        &mut self,
        node: Node<'source>,
        site: ResolutionSiteId,
        scope: ResolutionScopeId,
        type_owner: Option<ResolutionSiteId>,
        namespace: ResolutionNamespace,
        binder: Option<ResolutionBinderKind>,
        member_kind: Option<ResolutionMemberKind>,
    ) {
        let scope_fact = self.scope(scope);
        let (binder_kind, hoisting) = match binder {
            Some(ResolutionBinderKind::Field) if type_owner.is_some() => {
                (ResolutionBinderKind::Field, HoistingClass::ScopeWide)
            }
            Some(ResolutionBinderKind::Local) => {
                (ResolutionBinderKind::Local, HoistingClass::SourceOrder)
            }
            Some(kind) => (kind, HoistingClass::ScopeWide),
            None => unreachable!(),
        };
        self.facts.binders.push(ResolutionBinderFact {
            declaration: site,
            scope,
            kind: binder_kind,
            hoisting,
            activation_start: if hoisting == HoistingClass::SourceOrder {
                node.end_byte()
            } else {
                scope_fact.start_byte
            },
            activation_end: scope_fact.end_byte,
        });
        if node.kind() == "object_definition" {
            self.facts.additional_definition_namespaces.push(
                ResolutionAdditionalDefinitionNamespaceFact {
                    declaration: site,
                    namespace: ResolutionNamespace::Value,
                    hoisting,
                },
            );
        }
        if let Some(type_owner) = type_owner
            && let Some(member_kind) = member_kind
            && self.scope(scope).kind == ResolutionScopeKind::TypeBody
        {
            let (access, compatibility) = self.member_access(type_owner, member_kind);
            self.facts.member_owners.push(ResolutionMemberOwnerFact {
                member: site,
                owner: type_owner,
                kind: member_kind,
                access,
                qualifier_compatibility: compatibility,
            });
        } else if node.kind() != "package_object"
            && matches!(
                self.scope(scope).kind,
                ResolutionScopeKind::CompilationUnit | ResolutionScopeKind::Package
            )
        {
            self.facts.root_exports.push(ResolutionRootExportFact {
                root_scope: scope,
                declaration: site,
                namespace,
            });
        }
        if namespace == ResolutionNamespace::Callable {
            self.facts
                .callable_signatures
                .push(ResolutionCallableSignatureFact {
                    callable: site,
                    type_parameter_count: type_parameter_count(node),
                    result_types: Vec::new(),
                });
            self.next_parameter_ordinal.insert(site, 0);
            let mut cursor = node.walk();
            for (ordinal, parameters) in node
                .children_by_field_name("parameters", &mut cursor)
                .filter(|child| child.kind() == "parameters")
                .enumerate()
            {
                let list_ordinal =
                    u32::try_from(ordinal).expect("Scala callable parameter-list count fits u32");
                self.parameter_list_ordinals
                    .insert(parameters.id(), list_ordinal);
                self.facts
                    .callable_parameter_lists
                    .push(ResolutionCallableParameterListFact {
                        callable: site,
                        list_ordinal,
                        contextual: scala_parameter_list_is_contextual(parameters),
                    });
            }
        }
    }

    /// A lexical binder with no parser unit (a local `def` or `type`, a type
    /// parameter, a parameter, a pattern variable) is still a located
    /// declaration: it is bridged to its source site and marked lexical, so a
    /// reference to it resolves to it exactly, as Kotlin and Go publish theirs.
    fn publish_unitless_declaration(
        &mut self,
        site: ResolutionSiteId,
        declaration: SourceDeclarationId,
        kind: DeclarationKind,
    ) {
        self.declaration_sources.push((site, declaration));
        self.collector.mark_lexical(declaration, kind);
    }

    /// How a member of `owner` is selected. A nested type belongs to the type.
    /// An `object` is a value as well as a type, so its methods and fields are
    /// reached through the object (`Owner.member`) or a value of it. The
    /// members of any other template need an instance.
    fn member_access(
        &self,
        owner: ResolutionSiteId,
        kind: ResolutionMemberKind,
    ) -> (
        ResolutionMemberAccess,
        ResolutionMemberQualifierCompatibility,
    ) {
        let singleton = self
            .declaration_nodes
            .get(&owner)
            .is_some_and(|node| node.kind() == "object_definition");
        match kind {
            ResolutionMemberKind::NestedType => (
                ResolutionMemberAccess::Type,
                ResolutionMemberQualifierCompatibility::TypeOnly,
            ),
            ResolutionMemberKind::Method | ResolutionMemberKind::Field if singleton => (
                ResolutionMemberAccess::Type,
                ResolutionMemberQualifierCompatibility::RuntimeOrType,
            ),
            _ => (
                ResolutionMemberAccess::Instance,
                ResolutionMemberQualifierCompatibility::RuntimeOnly,
            ),
        }
    }

    /// The type body scope of the template whose body contains `this`, or
    /// `None` when that template has no published declaration of its own.
    fn this_type_body_scope(&self, this: Node<'source>) -> Option<ResolutionScopeId> {
        let mut current = this.parent();
        while let Some(node) = current {
            if matches!(node.kind(), "template_body" | "with_template_body") {
                if let Some(scope) = self.scopes_by_node.get(&node.id()) {
                    return Some(*scope);
                }
                let template = node.parent().filter(|template| {
                    matches!(
                        template.kind(),
                        "class_definition"
                            | "trait_definition"
                            | "object_definition"
                            | "enum_definition"
                    )
                })?;
                return self.scopes_by_node.get(&template.id()).copied();
            }
            current = node.parent();
        }
        None
    }

    fn lower_occurrence(
        &mut self,
        node: Node<'source>,
        scope: ResolutionScopeId,
        owner: Option<ResolutionSiteId>,
        type_owner: Option<ResolutionSiteId>,
        parsed: &ParsedFile,
        source_declarations: &brokk_bifrost_core::analyzer::scala_facts::ScalaSourceFacts,
    ) {
        // The self-type header's first child is a template alias declaration,
        // not a reference. Its ascription is lowered normally; the alias is
        // published after all of those reference projections are available.
        if node.parent().is_some_and(|parent| {
            parent.kind() == "self_type"
                && parent
                    .named_child(0)
                    .is_some_and(|binder| binder.id() == node.id())
        }) {
            // A self alias spelled `self` publishes a declaration; spelled
            // `this` it is the keyword itself and declares nothing.
            if node_text(node, self.source).trim() == "this" {
                self.non_reference_tokens.insert(node.id());
            }
            return;
        }
        // An anonymous type formal occupies an ordinal but binds no name.
        if node.kind() == "wildcard" && is_type_parameter_name(node) {
            let site = self.add_site(node, ResolutionSiteKind::TypeDeclaration, scope);
            self.identifier(
                site,
                node,
                ResolutionIdentifierRole::Declaration,
                ResolutionNamespace::Type,
                None,
            );
            let occurrence = self.collector.intern_node(node);
            let declaration = self.collector.declare(occurrence, Some(occurrence));
            self.publish_unitless_declaration(site, declaration, DeclarationKind::Parameter);
            let slot = self.add_slot(site, ResolutionTypeSlotRole::TargetTypeIdentity);
            self.facts
                .declaration_type_slots
                .push(DeclarationTypeSlotFact {
                    declaration: site,
                    slot,
                    role: DeclarationTypeRole::Identity,
                });
            self.gap(site, ResolutionGapKind::UnsupportedExpressionType);
            return;
        }
        // A nested projection owner is itself selected through a type. It is
        // not a fresh lexical root; leave its terminal enumeration incomplete.
        if is_projected_selector(node)
            && node
                .parent()
                .and_then(|parent| parent.child_by_field_name("type"))
                .and_then(unwrap_type_grouping)
                .is_some_and(|owner| owner.kind() == "projected_type")
        {
            let site = self.add_site(node, ResolutionSiteKind::UnsupportedRoute, scope);
            let name = self.intern_synthetic(node_text(node, self.source));
            self.facts.add_route_gap(
                site,
                ResolutionRouteGap::OmittedReference {
                    scope,
                    terminal: Some(name),
                    namespace: Some(ResolutionNamespace::Type),
                },
            );
            self.enumeration_gap_at(node, scope);
            return;
        }
        let Some(role) = scala_occurrence_role(node, self.source) else {
            // An identifier token with no role is never dropped silently: it
            // opens the file's reference enumeration instead.
            if matches!(
                node.kind(),
                "identifier" | "operator_identifier" | "type_identifier"
            ) {
                self.enumeration_gap_at(node, scope);
            }
            return;
        };
        // A type-lambda binder (`[x] =>> x`) is a listed non-reference
        // role in S4a: no declaration row is published for it (declarations
        // for type-lambda binders move to S4b/S5), and its uses are
        // accounted by their ordinary reference rows.
        if role == OccurrenceRole::DeclarationName
            && node.parent().is_some_and(|parent| {
                parent.kind() == "type_lambda" && field_name_in_parent(parent, node) == Some("name")
            })
        {
            self.non_reference_tokens.insert(node.id());
            return;
        }
        if role == OccurrenceRole::DeclarationName && is_type_parameter_name(node) {
            self.lower_type_parameter(node, scope, parsed);
            return;
        }
        if role == OccurrenceRole::Binder {
            self.lower_binder(node, scope, owner, type_owner, parsed, source_declarations);
            return;
        }
        if role == OccurrenceRole::PathSegment {
            let path_segments = qualified_path_segments_for_prefix(node);
            let qualified_root_route = path_segments
                .as_ref()
                .and_then(|segments| segments.last().copied())
                .and_then(|terminal| {
                    let role = scala_occurrence_role(terminal, self.source)?;
                    scala_occurrence_namespace(terminal, role, self.source)
                })
                .is_some();
            if qualified_root_route
                && let Some(segments) = &path_segments
                && scala_qualified_path_anchor(segments, self.source)
                    == ResolutionRootImportAnchor::Absolute
            {
                // Segments of a `_root_`-rooted path publish no rows of
                // their own; the terminal's absolute root reference carries
                // the whole path.
                for segment in segments {
                    self.non_reference_tokens.insert(segment.id());
                }
            }
            if !qualified_root_route
                && nearest_ancestor(node, "import_declaration").is_none()
                && nearest_ancestor(node, "package_clause").is_none()
                && let Some(chain) = nearest_path_chain(node)
            {
                let route = self.add_site(chain, ResolutionSiteKind::UnsupportedRoute, scope);
                {
                    let classified_route = ResolutionRouteGap::OmittedReference {
                        scope,
                        terminal: terminal_identifier(chain)
                            .filter(|terminal| !crate::recovered_name(*terminal, self.source))
                            .map(|terminal| {
                                self.intern_synthetic(node_text(terminal, self.source))
                            }),
                        namespace: terminal_identifier(chain).and_then(|terminal| {
                            scala_occurrence_role(terminal, self.source).and_then(|role| {
                                scala_occurrence_namespace(terminal, role, self.source)
                            })
                        }),
                    };
                    self.facts.add_route_gap(route, classified_route);
                };
                if !self
                    .facts
                    .reference_enumeration_gaps
                    .iter()
                    .any(|gap| gap.site == route)
                {
                    self.facts.reference_enumeration_gaps.push(
                        ResolutionReferenceEnumerationGapFact {
                            site: route,
                            kind: ResolutionGapKind::UnsupportedRoute,
                        },
                    );
                }
            }
            return;
        }
        if node
            .parent()
            .is_some_and(|parent| parent.kind() == "access_qualifier")
        {
            // An access qualifier (`private[pkg]`, `private[this]`) names the
            // region, not a declaration this relation can target; its
            // package reading is published by access-boundary finishing.
            self.non_reference_tokens.insert(node.id());
            return;
        }
        if role == OccurrenceRole::LabelOrKey {
            // Argument labels select a callee parameter (never a reverse
            // target: declarations have no parameter kind) or an annotation
            // element; `finish_argument_labels` publishes their final-form
            // rows, and `publish_call_argument_lists` already published the
            // ordinary-call ones. A named type argument's label selects a
            // type parameter, a binder that is likewise never a target.
            if node
                .parent()
                .is_some_and(|parent| parent.kind() == "named_type_argument")
            {
                self.non_reference_tokens.insert(node.id());
            }
            return;
        }
        if self.sites_by_node.contains_key(&node.id()) {
            return;
        }
        if role == OccurrenceRole::DeclarationName {
            // An auxiliary constructor's `this` publishes under the class
            // name as a constructor declaration; the keyword itself
            // declares nothing.
            if node_text(node, self.source).trim() == "this" {
                self.non_reference_tokens.insert(node.id());
            }
            return;
        }
        if matches!(
            role,
            OccurrenceRole::ImportAlias | OccurrenceRole::ImportTarget
        ) {
            // The import clause publishing accounts for these tokens.
            return;
        }
        if role == OccurrenceRole::Binder {
            self.lower_binder(node, scope, owner, type_owner, parsed, source_declarations);
            return;
        }
        if is_super_identifier(node, self.source) {
            // The `super` keyword selects the parent linearization; the
            // member token after it carries the reference.
            self.non_reference_tokens.insert(node.id());
            return;
        }
        let import_ancestor = nearest_ancestor(node, "import_declaration");
        if import_ancestor.is_some() {
            return;
        }
        let Some(namespace) = scala_occurrence_namespace(node, role, self.source) else {
            if matches!(
                node.kind(),
                "identifier" | "operator_identifier" | "type_identifier"
            ) {
                self.enumeration_gap_at(node, scope);
            }
            return;
        };
        let kind = if is_call_target(node) {
            ResolutionSiteKind::CallableReference
        } else {
            match namespace {
                ResolutionNamespace::Type => ResolutionSiteKind::TypeReference,
                ResolutionNamespace::Callable => ResolutionSiteKind::CallableReference,
                _ if role == OccurrenceRole::MemberPosition => ResolutionSiteKind::MemberReference,
                _ => ResolutionSiteKind::ValueReference,
            }
        };
        let receiver = if role == OccurrenceRole::MemberPosition {
            scala_member_receiver(node, self.source)
        } else {
            None
        };
        let path_segments = if matches!(
            namespace,
            ResolutionNamespace::Type
                | ResolutionNamespace::Value
                | ResolutionNamespace::TypeOrValue
        ) || (namespace == ResolutionNamespace::Callable
            && is_call_target(node))
        {
            qualified_path_segments(node, self.source)
        } else {
            None
        };
        // A path headed by `this` selects a member of the current instance. An
        // expression path keeps its receiver, so the terminal is qualified by
        // that receiver's slot and `this.member` is answered by the this_scope
        // route below. A path written without a receiver - a stable type path
        // such as `this.a.T` or `this.T`, and the same spelling in a pattern -
        // has neither: there is no receiver slot to qualify the terminal and no
        // member route to look it up in. Lowering its terminal unqualified would
        // let it bind a shadowing type parameter or an enclosing declaration of
        // the same name, so this producer leaves the site incomplete instead.
        if receiver.is_none()
            && path_segments.as_ref().is_some_and(|segments| {
                segments
                    .first()
                    .is_some_and(|head| is_this_identifier(*head, self.source))
            })
        {
            let site = self.add_site(node, ResolutionSiteKind::UnsupportedRoute, scope);
            let name = self.intern_synthetic(node_text(node, self.source));
            self.facts.add_route_gap(
                site,
                ResolutionRouteGap::OmittedReference {
                    scope,
                    terminal: Some(name),
                    namespace: Some(namespace),
                },
            );
            self.enumeration_gap_at(node, scope);
            return;
        }
        let qualified_segments = path_segments.filter(|segments| {
            !receiver.is_some_and(|receiver| is_this_identifier(receiver, self.source))
                && !segments
                    .first()
                    .is_some_and(|head| is_this_identifier(*head, self.source))
        });
        // `this.member` looks the member up in the body of the template that
        // contains `this`, with no qualifier value, as Java and Kotlin do.
        let this_scope = receiver
            .filter(|receiver| is_this_identifier(*receiver, self.source))
            .and_then(|receiver| self.this_type_body_scope(receiver));
        let namespace = if this_scope.is_some() && namespace == ResolutionNamespace::TypeOrValue {
            ResolutionNamespace::Value
        } else {
            namespace
        };
        // A stable path is a typed member chain beside its package
        // interpretation, exactly as Java's scoped type is: the terminal is a
        // member of what its qualifier names. A type path stays in the Type
        // namespace. A term path (an extractor head, a singleton type's path)
        // names a type object or a value at every segment, so it is a
        // type-or-value path. A projection `Owner#Member` keeps its root route
        // only.
        let namespace = if qualified_segments.is_some()
            && namespace != ResolutionNamespace::Type
            && !(is_call_target(node) && namespace == ResolutionNamespace::Callable)
        {
            ResolutionNamespace::TypeOrValue
        } else {
            namespace
        };
        let qualified_anchor = qualified_segments
            .as_ref()
            .map(|segments| scala_qualified_path_anchor(segments, self.source));
        let qualified_route_segments = qualified_segments.as_ref().map(|segments| {
            if qualified_anchor == Some(ResolutionRootImportAnchor::Absolute) {
                &segments[1..]
            } else {
                segments.as_slice()
            }
        });
        let mut qualifier = None;
        let mut qualified_prefix = None;
        let mut kind = kind;
        if let Some(segments) = qualified_route_segments {
            // Keep the terminal's type role so prefix lowering can retain the
            // ordinary lexical lookup of a stable type-path head.
            let prefix_namespace =
                if is_call_target(node) && namespace == ResolutionNamespace::Callable {
                    ResolutionNamespace::TypeOrValue
                } else {
                    namespace
                };
            if segments.len() > 1 && qualified_anchor != Some(ResolutionRootImportAnchor::Absolute)
            {
                let (prefix, chain_qualifier) = self.lower_qualified_prefixes(
                    segments,
                    scope,
                    owner,
                    prefix_namespace,
                    qualified_anchor.expect("qualified path has an anchor"),
                    !is_projected_selector(node),
                );
                qualified_prefix = Some(prefix);
                if let Some(chain_qualifier) = chain_qualifier {
                    qualifier = Some(chain_qualifier);
                    kind = ResolutionSiteKind::MemberReference;
                }
            }
        }
        // `super.member` is an up-call answered by the enclosing template's
        // parent linearization, never by its own override. The receiver is a
        // type identity, not a value `super` declares, so it must not lower as
        // an ordinary expression reference. Its identity slots are connected
        // once the walk has published the template's supertype edges.
        let super_receiver = if qualifier.is_none() && this_scope.is_none() {
            receiver.filter(|receiver| is_super_identifier(*receiver, self.source))
        } else {
            None
        };
        if qualifier.is_none()
            && this_scope.is_none()
            && super_receiver.is_none()
            && let Some(receiver) = receiver
        {
            qualifier = Some(self.expression_slot(receiver, scope));
        }
        let site = self.add_site(node, kind, this_scope.unwrap_or(scope));
        if let Some(receiver) = super_receiver {
            qualifier = Some(self.super_receiver_slot(receiver, site));
        }
        if this_scope.is_some() {
            self.current_instance_members.insert(site);
        }
        // A root route keeps a structured type qualifier only where lowering
        // can read its receiver: a bare route names that prefix as its lexical
        // prefix reference, and an explicit module route keeps its whole route,
        // whose final segment is the receiver. An absolute route whose prefix
        // is a single segment - `_root_.foo.B` - can express neither, so its
        // terminal keeps no qualifier, and the ambiguity gap says why.
        if qualifier.is_some()
            && qualified_route_segments.is_some_and(|segments| {
                let prefix_segments = &segments[..segments.len().saturating_sub(1)];
                let prefix_reference_published = qualified_anchor
                    == Some(ResolutionRootImportAnchor::Lexical)
                    && qualified_prefix.is_some();
                let module_route_receiver = prefix_segments.len() >= 2
                    && prefix_segments.last().is_some_and(|segment| {
                        !matches!(
                            node_text(*segment, self.source).trim(),
                            "crate" | "self" | "super"
                        )
                    });
                !(prefix_reference_published || module_route_receiver)
            })
        {
            qualifier = None;
            self.gap(site, ResolutionGapKind::AmbiguousQualifiedType);
        }
        self.identifier(
            site,
            node,
            ResolutionIdentifierRole::Reference,
            namespace,
            qualifier,
        );
        self.facts
            .reference_owners
            .push(ResolutionReferenceOwnerFact {
                reference: site,
                owner: self.declaration_owner(owner),
            });
        // A reference that reads a value or selects a member is an expression:
        // its value is the declared type of what it binds, so a receiver or an
        // argument written as that reference has a producer.
        let reads_value = matches!(
            kind,
            ResolutionSiteKind::ValueReference | ResolutionSiteKind::MemberReference
        ) && matches!(
            namespace,
            ResolutionNamespace::Value | ResolutionNamespace::TypeOrValue
        ) && match role {
            OccurrenceRole::ValueReference | OccurrenceRole::ReceiverPosition => true,
            OccurrenceRole::MemberPosition => receiver.is_some(),
            _ => false,
        } && !is_this_or_super_identifier(node, self.source);
        if namespace == ResolutionNamespace::Type {
            self.projected_identity_slot(site, namespace);
        } else if reads_value
            || (qualified_segments.is_some() && namespace == ResolutionNamespace::TypeOrValue)
        {
            let value = self.projected_identity_slot(site, namespace);
            self.expression_slots_by_node.insert(node.id(), value);
        }
        if reads_value && !is_call_target(node) && !is_assignment_target(node) {
            // SLS 2.13 6.26 Method Conversions: a bare term can bind a method
            // before evaluation, implicit application, or eta expansion is
            // decided. Preserve the no-list syntax; this is not `m()`.
            let output = self.add_slot(site, ResolutionTypeSlotRole::ExpressionValue);
            self.facts.binding_projections.push(BindingProjectionFact {
                reference: site,
                output,
                kind: if bare_reference_has_no_expected_type(node, self.source) {
                    BindingProjectionKind::BareTermBindingNoExpectedType
                } else {
                    BindingProjectionKind::BareTermBinding
                },
            });
        }
        if let (Some(segments), Some(anchor)) = (qualified_route_segments, qualified_anchor) {
            if qualifier.is_some() {
                self.gap(site, ResolutionGapKind::AmbiguousQualifiedType);
            }
            self.record_qualified_type_root_reference(
                segments,
                site,
                scope,
                qualified_prefix,
                false,
                anchor,
            );
        }
        if qualifier.is_some()
            && receiver.is_some_and(|receiver| {
                // Parentheses do not change which expression produces the
                // receiver value, so they get the answer of what they wrap.
                let receiver = expression_target_node(receiver);
                let literal =
                    scala_literal_type_name(receiver.kind(), receiver, self.source).is_some();
                if literal
                    || matches!(
                        receiver.kind(),
                        "call_expression" | "infix_expression" | "instance_expression"
                    )
                {
                    let selected_slot = self
                        .call_result_slots_by_node
                        .get(&receiver.id())
                        .or_else(|| self.expression_slots_by_node.get(&receiver.id()))
                        .copied();
                    // A literal's value is its own slot, typed by syntax alone;
                    // a call or construction is typed by what it produces.
                    return selected_slot == qualifier
                        && selected_slot.is_some_and(|slot| {
                            self.facts.type_slots[slot.index()].site != site
                                && (literal
                                    || self.call_result_slots_by_node.contains_key(&receiver.id())
                                    || self.scan_index.has_transfer_output(
                                        &self.facts,
                                        slot,
                                        ResolutionTypeTransferKind::Construction,
                                    ))
                        });
                }
                let mut current = receiver;
                let mut expected =
                    self.facts.type_slots[qualifier.expect("qualified receiver slot").index()].site;
                loop {
                    let node = if current.kind() == "field_expression" {
                        let Some(field) = current.child_by_field_name("field") else {
                            return false;
                        };
                        field
                    } else if current.kind() == "identifier" {
                        current
                    } else {
                        return false;
                    };
                    let Some(&segment) = self.sites_by_node.get(&node.id()) else {
                        return false;
                    };
                    if segment != expected {
                        return false;
                    }
                    let Some(identifier_qualifier) = self.scan_index.first_qualifier(
                        &self.facts,
                        segment,
                        ResolutionIdentifierRole::Reference,
                    ) else {
                        return false;
                    };
                    if current.kind() == "identifier" {
                        return true;
                    }
                    let Some(next) = current.child_by_field_name("value") else {
                        return false;
                    };
                    let Some(slot) = identifier_qualifier else {
                        return false;
                    };
                    expected = self.facts.type_slots[slot.index()].site;
                    current = next;
                }
            })
            && !self.scan_index.has_root(&self.facts, site)
        {
            // Each lexical segment or completed call/construction has its own
            // selected slot feeding this site's qualifier. This site owns no
            // root route; explicit roots above remain authoritative.
            self.facts.typed_receiver_prefix_absences.push(site);
        }
        if namespace == ResolutionNamespace::Callable {
            let origin = if this_scope.is_some() {
                ResolutionCallableReceiverOrigin::CurrentInstance
            } else {
                scala_callable_receiver_origin(node, self.source)
            };
            // A qualified path lowers its prefix into this site's qualifier
            // slot, so its receiver is an explicit expression even where the
            // grammar spells no `field_expression` receiver. An implicit origin
            // would contradict the qualified identifier row.
            let origin = match origin {
                ResolutionCallableReceiverOrigin::Implicit if qualifier.is_some() => {
                    ResolutionCallableReceiverOrigin::ExplicitExpression
                }
                origin => origin,
            };
            self.facts
                .callable_receiver_origins
                .push(ResolutionCallableReceiverOriginFact {
                    reference: site,
                    origin,
                });
        }
        if role == OccurrenceRole::PatternPosition
            && let Some((pattern, invocation)) = pattern_invocation(node)
        {
            // The pattern keeps its own site. The extractor role belongs to the
            // head reference, as a call's role belongs to its callee: the head
            // is what a reader resolves, and the pattern's arguments are other
            // references that carry no role.
            self.add_site(pattern, ResolutionSiteKind::Pattern, scope);
            self.facts
                .invocation_roles
                .push(ResolutionInvocationRoleFact {
                    site,
                    role: if contains_kind(pattern, "repeat_pattern") {
                        ResolutionInvocationRole::UnapplySeq
                    } else {
                        invocation
                    },
                    receiver: None,
                    result: None,
                });
        }
    }

    fn lower_type_parameter(
        &mut self,
        node: Node<'source>,
        scope: ResolutionScopeId,
        parsed: &ParsedFile,
    ) {
        let site = self.add_site(node, ResolutionSiteKind::TypeDeclaration, scope);
        self.identifier(
            site,
            node,
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Type,
            None,
        );
        let occurrence = self.collector.intern_node(node);
        let declaration = self.collector.declare(occurrence, Some(occurrence));
        if parsed
            .source_declaration_units
            .iter()
            .any(|(source, _)| *source == declaration)
        {
            self.declaration_sources.push((site, declaration));
        } else {
            self.publish_unitless_declaration(site, declaration, DeclarationKind::Parameter);
        }
        let slot = self.add_slot(site, ResolutionTypeSlotRole::TargetTypeIdentity);
        self.facts
            .declaration_type_slots
            .push(DeclarationTypeSlotFact {
                declaration: site,
                slot,
                role: DeclarationTypeRole::Identity,
            });
        let scope_fact = self.scope(scope);
        self.facts.binders.push(ResolutionBinderFact {
            declaration: site,
            scope,
            kind: ResolutionBinderKind::Type,
            hoisting: HoistingClass::ScopeWide,
            activation_start: scope_fact.start_byte,
            activation_end: scope_fact.end_byte,
        });
        // Match Go's generic-formal frontier: the identity slot is stable,
        // while its concrete type remains unknown until a call supplies an
        // explicit positional type argument.
        self.facts
            .add_gap(site, ResolutionGapKind::UnsupportedExpressionType);
    }

    fn finish_generic_formals(&mut self) {
        let signatures = self.facts.callable_signatures.clone();
        for signature in signatures {
            if signature.type_parameter_count == 0 {
                continue;
            }
            let Some(owner_node) = self.declaration_nodes.get(&signature.callable).copied() else {
                // Compiler-synthesized case-class callables share the class's
                // parameter declarations; the persisted relation assigns each
                // formal declaration to one callable owner.
                continue;
            };
            let names: Vec<_> = type_parameters(owner_node)
                .into_iter()
                .filter_map(|parameter| {
                    if matches!(
                        parameter.kind(),
                        "covariant_type_parameter" | "contravariant_type_parameter"
                    ) {
                        parameter.child_by_field_name("name")
                    } else {
                        Some(parameter)
                    }
                })
                .collect();
            assert_eq!(
                names.len(),
                usize::try_from(signature.type_parameter_count)
                    .expect("Scala type parameter count fits usize"),
                "every callable type parameter has a declaration site"
            );
            for (ordinal, node) in names.into_iter().enumerate() {
                let parameter = self
                    .sites_by_node
                    .get(&node.id())
                    .copied()
                    .expect("lowered Scala type parameter has a site");
                self.facts.add_generic_formal(
                    signature.callable,
                    u32::try_from(ordinal).expect("Scala generic formal ordinal fits u32"),
                    parameter,
                );
            }
        }
    }

    fn lower_binder(
        &mut self,
        node: Node<'source>,
        scope: ResolutionScopeId,
        owner: Option<ResolutionSiteId>,
        type_owner: Option<ResolutionSiteId>,
        parsed: &ParsedFile,
        source_declarations: &brokk_bifrost_core::analyzer::scala_facts::ScalaSourceFacts,
    ) {
        let scope_range = self.scope_ranges[scope.index()];
        let Some(activation) = SCALA_STRUCTURAL_SPEC.binding_activation(node, scope_range) else {
            let site = self.add_site(node, ResolutionSiteKind::UnsupportedDeclaration, scope);
            self.gap(site, ResolutionGapKind::UnsupportedScopeOrBinder);
            return;
        };
        let kind = match activation.kind {
            BindingKind::TypeParameter => ResolutionBinderKind::Type,
            BindingKind::Parameter => ResolutionBinderKind::Parameter,
            BindingKind::ImportBinder => ResolutionBinderKind::Import,
            BindingKind::PatternBinder | BindingKind::LoopVariable => ResolutionBinderKind::Pattern,
            BindingKind::CatchOrResource => ResolutionBinderKind::Local,
            BindingKind::Local if type_owner.is_some() && is_member_value(node) => {
                ResolutionBinderKind::Field
            }
            BindingKind::Local => ResolutionBinderKind::Local,
        };
        let namespace = match kind {
            ResolutionBinderKind::Type => ResolutionNamespace::Type,
            ResolutionBinderKind::Import => ResolutionNamespace::Value,
            _ => ResolutionNamespace::Value,
        };
        let site = self.add_site(
            node,
            if kind == ResolutionBinderKind::Type {
                ResolutionSiteKind::TypeDeclaration
            } else {
                ResolutionSiteKind::ValueDeclaration
            },
            scope,
        );
        self.identifier(
            site,
            node,
            ResolutionIdentifierRole::Declaration,
            namespace,
            None,
        );
        let declaration_node = binder_owner_node(node);
        self.declaration_nodes
            .entry(site)
            .or_insert(declaration_node);
        let declaration = self.collector.intern_node(declaration_node);
        let name = self.collector.intern_node(node);
        let source_declaration = self.collector.declare(declaration, Some(name));
        if parsed
            .source_declaration_units
            .iter()
            .any(|(source, _)| *source == source_declaration)
        {
            self.declaration_sources.push((site, source_declaration));
        } else {
            self.publish_unitless_declaration(
                site,
                source_declaration,
                scala_lexical_binder_kind(activation.kind, declaration_node),
            );
        }
        self.facts.binders.push(ResolutionBinderFact {
            declaration: site,
            scope,
            kind,
            hoisting: activation.hoisting,
            activation_start: activation.activation.start_byte,
            activation_end: activation.activation.end_byte,
        });
        // A `val`, `var` or case-class parameter is a field of its class. The
        // declaration facts give exactly those parameters a field unit.
        let class_parameter_field = kind == ResolutionBinderKind::Parameter
            && declaration_node.kind() == "class_parameter"
            && self
                .declaration_sources
                .iter()
                .any(|(declared, _)| *declared == site);
        if (kind == ResolutionBinderKind::Field || class_parameter_field)
            && let Some(type_owner) = type_owner
            && self.scope(scope).kind == ResolutionScopeKind::TypeBody
        {
            let (access, qualifier_compatibility) =
                self.member_access(type_owner, ResolutionMemberKind::Field);
            self.facts.member_owners.push(ResolutionMemberOwnerFact {
                member: site,
                owner: type_owner,
                kind: ResolutionMemberKind::Field,
                access,
                qualifier_compatibility,
            });
            if self
                .declaration_sources
                .iter()
                .any(|(declared, _)| *declared == site)
            {
                // A public member field is visible to an import. One that is
                // not stays without a row, as it was: a lexical lookup inside
                // its own owner needs no visibility, and an import of it stays
                // open.
                let visibility = Self::source_visibility(source_declaration, source_declarations);
                if visibility == DeclaredVisibility::Public {
                    self.publish_visibility_rows(site, visibility);
                }
            }
        } else if kind != ResolutionBinderKind::Parameter
            && matches!(
                self.scope(scope).kind,
                ResolutionScopeKind::CompilationUnit | ResolutionScopeKind::Package
            )
        {
            self.facts.root_exports.push(ResolutionRootExportFact {
                root_scope: scope,
                declaration: site,
                namespace,
            });
        }
        let initializer = binder_initializer(node, declaration_node);
        if kind == ResolutionBinderKind::Parameter
            && nearest_ancestor(node, "lambda_expression").is_none()
            && let Some(callable) = owner
            && self
                .facts
                .callable_signatures
                .iter()
                .any(|row| row.callable == callable)
            && let Some(parameters) = nearest_ancestor(node, "parameters")
            && !has_contextual_parameter_marker(parameters)
            && let Some(&list_ordinal) = self.parameter_list_ordinals.get(&parameters.id())
        {
            let ordinal = self
                .next_parameter_ordinal
                .get(&callable)
                .copied()
                .unwrap_or(0);
            let value_type = self.add_declared_value_slot(
                site,
                DeclarationTypeRole::Parameter,
                declaration_node.child_by_field_name("type"),
            );
            self.publish_callable_parameter(
                callable,
                site,
                declaration_node,
                value_type,
                list_ordinal,
                ordinal,
            );
            self.next_parameter_ordinal.insert(
                callable,
                ordinal
                    .checked_add(1)
                    .expect("Scala parameter count fits u32"),
            );
        } else if let Some(role) = declared_value_role(node, declaration_node) {
            self.add_declared_value_slot(site, role, declaration_node.child_by_field_name("type"));
        } else if let Some(value) =
            initializer.filter(|_| declaration_node.child_by_field_name("type").is_none())
        {
            let slot = self.add_declared_value_slot(site, DeclarationTypeRole::Value, None);
            self.pending_initializers.push((slot, value, scope));
        } else if matches!(
            kind,
            ResolutionBinderKind::Pattern | ResolutionBinderKind::Parameter
        ) {
            // A binder declares a value even when its inferred type is unknown.
            // Keep that declaration evidence without claiming a callable shape.
            let role = if kind == ResolutionBinderKind::Parameter {
                DeclarationTypeRole::Parameter
            } else {
                DeclarationTypeRole::Value
            };
            self.add_declared_value_slot(site, role, None);
        }
        if matches!(
            kind,
            ResolutionBinderKind::Local | ResolutionBinderKind::Pattern
        ) {
            if let Some(value) = initializer {
                let output = self.add_slot(site, ResolutionTypeSlotRole::AssignmentValue);
                self.pending_initializer_values.push((output, value, scope));
            } else if kind == ResolutionBinderKind::Local
                && matches!(declaration_node.kind(), "val_definition" | "var_definition")
                && declaration_node.child_by_field_name("value").is_some()
            {
                // A destructured local receives an unknown component of the
                // initializer. Do not copy the whole tuple or gap the binder.
                assert!(!direct_value_binding(node, declaration_node));
                let incoming =
                    self.add_site_distinct(node, ResolutionSiteKind::UnsupportedExpression, scope);
                assert_ne!(incoming, site);
                self.gap(incoming, ResolutionGapKind::InferredType);
                let input = self.add_slot(incoming, ResolutionTypeSlotRole::ExpressionValue);
                let output = self.add_slot(site, ResolutionTypeSlotRole::AssignmentValue);
                self.facts
                    .type_transfers
                    .push(ResolutionTypeTransferFact::new(
                        input,
                        output,
                        ResolutionTypeTransferKind::Assignment,
                        LayerChange::NONE,
                        ResolutionTypeTransferValueTransform::Preserve,
                    ));
            }
        }
    }

    fn lower_import(&mut self, node: Node<'source>, scope: ResolutionScopeId) {
        if crate::recovered_name(node, self.source) {
            let site = self.add_site(node, ResolutionSiteKind::UnsupportedRoute, scope);
            self.gap(site, ResolutionGapKind::MalformedSyntax);
            return;
        }
        let clauses = import_clauses(node);
        if clauses.is_empty() {
            let site = self.add_site(node, ResolutionSiteKind::ImportDeclaration, scope);
            self.facts.add_route_gap(
                site,
                ResolutionRouteGap::UnknownBinder {
                    scope,
                    name: None,
                    namespace: None,
                    may_publish: false,
                },
            );
            self.facts
                .reference_enumeration_gaps
                .push(ResolutionReferenceEnumerationGapFact {
                    site,
                    kind: ResolutionGapKind::UnsupportedRoute,
                });
            return;
        }
        for (mut path, selectors) in clauses {
            let root_anchor = if path
                .first()
                .is_some_and(|segment| node_text(*segment, self.source) == "_root_")
            {
                ResolutionRootImportAnchor::Absolute
            } else {
                ResolutionRootImportAnchor::Lexical
            };
            if root_anchor == ResolutionRootImportAnchor::Absolute {
                path.remove(0);
            }
            if !selectors.is_empty() {
                for selector in selectors {
                    let (source, local, star, unsupported) = match selector.kind() {
                        "identifier" | "operator_identifier" => {
                            (Some(selector), Some(selector), false, false)
                        }
                        "wildcard" | "namespace_wildcard" => (None, None, true, false),
                        "arrow_renamed_identifier" | "as_renamed_identifier" => {
                            let source = selector.child_by_field_name("name");
                            let alias = selector.child_by_field_name("alias");
                            let hidden = alias.is_some_and(|alias| alias.kind() == "wildcard");
                            (source, alias.filter(|_| !hidden), false, hidden)
                        }
                        _ => (None, None, false, true),
                    };
                    let site =
                        self.add_site(selector, ResolutionSiteKind::ImportDeclaration, scope);
                    if unsupported
                        || source.is_none() && !star
                        || path.is_empty() && source.is_none()
                    {
                        {
                            let classified_route = ResolutionRouteGap::UnknownBinder {
                                scope,
                                name: local.map(|local| {
                                    self.intern_synthetic(node_text(local, self.source))
                                }),
                                namespace: None,
                                may_publish: false,
                            };
                            self.facts.add_route_gap(site, classified_route);
                        };
                        self.facts.reference_enumeration_gaps.push(
                            ResolutionReferenceEnumerationGapFact {
                                site,
                                kind: ResolutionGapKind::UnsupportedRoute,
                            },
                        );
                        continue;
                    }
                    let route_names = path
                        .iter()
                        .map(|segment| self.intern_synthetic(node_text(*segment, self.source)))
                        .collect::<Vec<_>>();
                    self.publish_import_route(ScalaImportRoute {
                        site,
                        scope,
                        anchor: root_anchor,
                        path: &route_names,
                        source,
                        local,
                        star,
                        activation_start: node.end_byte(),
                    });
                    if let Some(source) = source {
                        let mut segments = path.clone();
                        segments.push(source);
                        self.publish_import_reference(&segments, scope, root_anchor);
                    } else {
                        self.publish_import_reference(&path, scope, root_anchor);
                    }
                    let source_name =
                        source.map(|source| self.intern_synthetic(node_text(source, self.source)));
                    let local_name =
                        local.map(|local| self.intern_synthetic(node_text(local, self.source)));
                    self.facts
                        .import_selectors
                        .push(ResolutionImportSelectorFact {
                            site,
                            kind: if star {
                                ResolutionImportSelectorKind::Star
                            } else {
                                ResolutionImportSelectorKind::Named
                            },
                            source_name,
                            local_name,
                        });
                }
                continue;
            }
            if path.is_empty() {
                let site = self.add_site(node, ResolutionSiteKind::ImportDeclaration, scope);
                self.facts.add_route_gap(
                    site,
                    ResolutionRouteGap::UnknownBinder {
                        scope,
                        name: None,
                        namespace: None,
                        may_publish: false,
                    },
                );
                self.facts
                    .reference_enumeration_gaps
                    .push(ResolutionReferenceEnumerationGapFact {
                        site,
                        kind: ResolutionGapKind::UnsupportedRoute,
                    });
                continue;
            }
            let target = path.last().copied().expect("nonempty import path");
            let route_prefix = &path[..path.len() - 1];
            let route_names = route_prefix
                .iter()
                .map(|segment| self.intern_synthetic(node_text(*segment, self.source)))
                .collect::<Vec<_>>();
            let site = self.add_site_distinct(node, ResolutionSiteKind::ImportDeclaration, scope);
            self.publish_import_route(ScalaImportRoute {
                site,
                scope,
                anchor: root_anchor,
                path: &route_names,
                source: Some(target),
                local: Some(target),
                star: false,
                activation_start: node.end_byte(),
            });
            self.publish_import_reference(&path, scope, root_anchor);
            let target_name = self.intern_synthetic(node_text(target, self.source));
            self.facts
                .import_selectors
                .push(ResolutionImportSelectorFact {
                    site,
                    kind: ResolutionImportSelectorKind::Named,
                    source_name: Some(target_name),
                    local_name: Some(target_name),
                });
        }
    }

    fn publish_import_route(&mut self, route: ScalaImportRoute<'_, 'source>) {
        let ScalaImportRoute {
            site,
            scope,
            anchor,
            path,
            source,
            local,
            star,
            activation_start,
        } = route;
        if source
            .into_iter()
            .chain(local)
            .any(|name| crate::recovered_name(name, self.source))
        {
            self.gap(site, ResolutionGapKind::MalformedSyntax);
            return;
        }
        let kind = if star {
            ResolutionImportRouteKind::Star
        } else {
            ResolutionImportRouteKind::Named
        };
        let bound_name = local.map(|local| self.intern_synthetic(node_text(local, self.source)));
        let mut names = path.to_vec();
        if let Some(source) = source {
            names.push(self.intern_synthetic(node_text(source, self.source)));
        }
        self.facts.import_routes.push(ResolutionImportRouteFact {
            site,
            root_scope: scope,
            kind,
            bound_name,
        });
        self.facts
            .import_route_segments
            .extend(names.iter().copied().enumerate().map(|(ordinal, name)| {
                ResolutionImportRouteSegmentFact {
                    import_site: site,
                    ordinal: u32::try_from(ordinal).expect("Scala import path length fits u32"),
                    name,
                }
            }));
        self.facts.root_imports.push(ResolutionRootImportFact {
            site,
            root_scope: scope,
            anchor,
            // A Scala import binds only the names written after it.
            position: Some(activation_start),
        });
        self.facts
            .root_import_kinds
            .push(ResolutionRootImportKindFact {
                import_site: site,
                kind: if star {
                    ResolutionRootImportKind::Glob
                } else {
                    ResolutionRootImportKind::Named
                },
            });
        let root_names = if star {
            names.as_slice()
        } else {
            &names[..names.len().saturating_sub(1)]
        };
        self.facts
            .root_import_segments
            .extend(
                root_names
                    .iter()
                    .copied()
                    .enumerate()
                    .map(|(position, name)| ResolutionRootImportSegmentFact {
                        import_site: site,
                        position: u32::try_from(position)
                            .expect("Scala import route length fits u32"),
                        name,
                    }),
            );
        if let Some(local) = local {
            // The positioned root route binds `bound_name` to the selected
            // symbol, including a rename. A local declaration would invent a
            // second symbol and a partial scope-wide activation.
            let demand_name = source
                .map(|source| self.intern_synthetic(node_text(source, self.source)))
                .unwrap_or_else(|| self.intern_synthetic(node_text(local, self.source)));
            for namespace in [
                ResolutionNamespace::Type,
                ResolutionNamespace::Value,
                ResolutionNamespace::Callable,
                ResolutionNamespace::Package,
            ] {
                self.facts
                    .root_import_demands
                    .push(ResolutionRootImportDemandFact {
                        import_site: site,
                        namespace,
                        name: demand_name,
                    });
            }
        }
        if star {
            self.wildcard_imports.push((site, scope, activation_start));
        }
    }

    fn publish_import_reference(
        &mut self,
        segments: &[Node<'source>],
        scope: ResolutionScopeId,
        anchor: ResolutionRootImportAnchor,
    ) {
        let node = *segments.last().expect("an import reference has a target");
        let namespace = ResolutionNamespace::TypeOrValue;
        let owner = self.declaration_owner(self.scope(scope).owner);
        let (prefix, qualifier) = if segments.len() > 1 {
            // An absolute `_root_` route already names the full package or
            // object owner. Giving its terminal a typed qualifier as well
            // would publish an invalid one-segment root reference. Lexical
            // imports still need their typed prefix to test shadowing.
            let (prefix, qualifier) = self.lower_qualified_prefixes(
                segments,
                scope,
                owner,
                namespace,
                anchor,
                anchor == ResolutionRootImportAnchor::Lexical,
            );
            (Some(prefix), qualifier)
        } else {
            (None, None)
        };
        let reference = self.add_site_distinct(
            node,
            if qualifier.is_some() {
                ResolutionSiteKind::MemberReference
            } else {
                ResolutionSiteKind::ValueReference
            },
            scope,
        );
        self.identifier(
            reference,
            node,
            ResolutionIdentifierRole::Reference,
            namespace,
            qualifier,
        );
        self.facts
            .reference_owners
            .push(ResolutionReferenceOwnerFact { reference, owner });
        self.projected_identity_slot(reference, namespace);
        if qualifier.is_some() {
            self.gap(reference, ResolutionGapKind::AmbiguousQualifiedType);
        }
        self.record_qualified_type_root_reference(
            segments, reference, scope, prefix, false, anchor,
        );
        // SLS 4.7: an import's stable qualifier starts in the enclosing
        // lexical scope. An explicit _root_ path keeps its absolute route.
        if anchor == ResolutionRootImportAnchor::Lexical {
            let head = prefix.unwrap_or(reference);
            self.facts.sites[head.index()].kind = ResolutionSiteKind::ImportQualifierReference;
        }
    }

    fn finish_import_demands(&mut self) {
        let call_callees = self
            .facts
            .calls
            .iter()
            .map(|call| call.callee)
            .collect::<HashSet<_>>();
        let mut candidates = SameNameGlobDemands::default();
        for &(import_site, import_scope, activation_start) in &self.wildcard_imports {
            let references = self
                .facts
                .identifiers
                .iter()
                .filter(|identifier| identifier.role == ResolutionIdentifierRole::Reference)
                .filter(|identifier| {
                    let site = self.facts.sites[identifier.site.index()];
                    scope_is_ancestor(&self.facts.scopes, import_scope, site.scope)
                        && site.start_byte >= activation_start
                })
                .copied()
                .collect::<Vec<_>>();
            for reference in references {
                // A path segment can name an object that the wildcard binds
                // (`import Owner.*` after `import pkg.*` demands `Owner` from
                // `pkg.*`), so a package-namespace reference demands the term and
                // type namespaces as well as the package namespace.
                let namespaces: &[ResolutionNamespace] = if call_callees.contains(&reference.site) {
                    crate::package_lookup::callee_import_namespaces(
                        brokk_bifrost_core::analyzer::Language::Scala,
                    )
                } else {
                    match reference.namespace {
                        ResolutionNamespace::Callable => {
                            &[ResolutionNamespace::Callable, ResolutionNamespace::Value]
                        }
                        ResolutionNamespace::TypeOrValue => &[
                            ResolutionNamespace::Type,
                            ResolutionNamespace::Value,
                            ResolutionNamespace::Callable,
                        ],
                        ResolutionNamespace::Package => &[
                            ResolutionNamespace::Package,
                            ResolutionNamespace::Type,
                            ResolutionNamespace::Value,
                            ResolutionNamespace::Callable,
                        ],
                        _ => std::slice::from_ref(&reference.namespace),
                    }
                };
                for &namespace in namespaces {
                    candidates.insert(ResolutionRootImportDemandFact {
                        import_site,
                        namespace,
                        name: reference.name,
                    });
                }
            }
        }
        // Each wildcard selector has its own site and only this pass publishes
        // demands for it, so first-occurrence deduplication over these
        // candidates is the whole duplicate check.
        self.facts.extend_unique_same_name_glob_demands(candidates);
    }

    fn scope_for_children(
        &mut self,
        node: Node<'source>,
        parent: ResolutionScopeId,
        owner: Option<ResolutionSiteId>,
        type_owner: Option<ResolutionSiteId>,
    ) -> (
        ResolutionScopeId,
        Option<ResolutionSiteId>,
        Option<ResolutionSiteId>,
    ) {
        let anonymous_owner = node
            .parent()
            .filter(|parent| {
                matches!(node.kind(), "template_body" | "with_template_body")
                    && parent.kind() == "instance_expression"
            })
            .and_then(|instance| self.declaration_sites.get(&instance.id()).copied());
        let kind = match node.kind() {
            "template_body" | "with_template_body" if anonymous_owner.is_some() => Some((
                ResolutionScopeKind::TypeBody,
                ResolutionScopeInheritance::Lexical,
            )),
            "package_clause" if node.child_by_field_name("body").is_some() => Some((
                ResolutionScopeKind::Package,
                ResolutionScopeInheritance::Lexical,
            )),
            "package_object" => Some((
                ResolutionScopeKind::Package,
                ResolutionScopeInheritance::Lexical,
            )),
            "class_definition" | "trait_definition" | "object_definition" | "enum_definition"
            | "full_enum_case" => Some((
                ResolutionScopeKind::TypeBody,
                ResolutionScopeInheritance::Lexical,
            )),
            "function_definition" | "function_declaration" | "lambda_expression" => Some((
                ResolutionScopeKind::Executable,
                ResolutionScopeInheritance::Lexical,
            )),
            "block"
            | "indented_block"
            | "case_block"
            | "case_clause"
            | "for_expression"
            | "extension_definition" => Some((
                ResolutionScopeKind::Block,
                ResolutionScopeInheritance::Lexical,
            )),
            _ => None,
        };
        let Some((kind, inheritance)) = kind else {
            return (parent, owner, type_owner);
        };
        let id = ResolutionScopeId::try_from_index(self.facts.scopes.len())
            .expect("Scala scope count fits u32");
        self.facts.scopes.push(ResolutionScopeFact {
            id,
            parent: Some(parent),
            owner: anonymous_owner
                .or_else(|| self.declaration_sites.get(&node.id()).copied())
                .or(owner),
            kind,
            inheritance,
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
        });
        self.scope_ranges.push(node_range(node));
        self.scopes_by_node.insert(node.id(), id);
        if kind == ResolutionScopeKind::TypeBody {
            let canonical_owner =
                anonymous_owner.or_else(|| self.declaration_sites.get(&node.id()).copied());
            if let Some(owner) = canonical_owner {
                let body = if anonymous_owner.is_some() {
                    Some(node)
                } else {
                    let mut cursor = node.walk();
                    node.named_children(&mut cursor).find(|child| {
                        matches!(
                            child.kind(),
                            "template_body" | "with_template_body" | "enum_body"
                        )
                    })
                };
                if let Some(body) = body {
                    self.member_type_bodies
                        .push(crate::member_type_coverage::MemberTypeBody::new(
                            owner, body,
                        ));
                }
            }
        }
        if node.kind() == "package_object"
            && let Some(package_object) = self.declaration_sites.get(&node.id()).copied()
        {
            self.package_objects.push((package_object, id));
        }
        let child_owner = anonymous_owner
            .or_else(|| self.declaration_sites.get(&node.id()).copied())
            .or(owner);
        let child_type_owner = if anonymous_owner.is_some() {
            anonymous_owner
        } else if is_type_declaration(node.kind()) {
            self.declaration_sites.get(&node.id()).copied()
        } else {
            type_owner
        };
        (id, child_owner, child_type_owner)
    }

    fn finish_packages(&mut self, root: Node<'source>) {
        let mut stack = vec![root];
        let mut package_nodes = Vec::new();
        let mut root_package_clauses = Vec::new();
        while let Some(node) = stack.pop() {
            let mut cursor = node.walk();
            let children = node.named_children(&mut cursor).collect::<Vec<_>>();
            stack.extend(children.iter().copied().rev());
            if !matches!(node.kind(), "package_clause" | "package_object") {
                continue;
            }
            package_nodes.push(node);
            if node.kind() == "package_clause"
                && node.child_by_field_name("body").is_none()
                && !has_package_scope_ancestor(node)
            {
                root_package_clauses.push(node);
            }
        }
        root_package_clauses.sort_unstable_by_key(Node::start_byte);

        let root_declaration = root_package_clauses
            .last()
            .and_then(|node| self.sites_by_node.get(&node.id()).copied());
        let root_package_prefix = root_package_clauses.clone();
        let mut routes = vec![(
            self.root_scope,
            root_declaration,
            root_package_clauses,
            None,
        )];
        for node in package_nodes {
            let Some(root_scope) = self.scopes_by_node.get(&node.id()).copied() else {
                continue;
            };
            let declaration = if node.kind() == "package_object" {
                self.package_declarations.get(&node.id()).copied()
            } else {
                self.sites_by_node.get(&node.id()).copied()
            };
            routes.push((root_scope, declaration, vec![node], Some(node)));
        }

        for (root_scope, declaration, own_nodes, origin) in routes {
            self.facts.packages.push(ResolutionPackageFact {
                root_scope,
                declaration,
                placement_gap_site: self.placement_site,
            });
            // Unbraced root clauses have no body, so they never appear among a
            // braced route's package ancestors: the prefix always precedes them.
            let path_nodes = match origin {
                Some(origin) => {
                    let mut path_nodes = root_package_prefix.clone();
                    path_nodes.extend(package_ancestor_nodes(origin));
                    path_nodes
                }
                None => own_nodes,
            };
            let mut segments = Vec::new();
            for package_node in path_nodes {
                if let Some(name) = package_node.child_by_field_name("name") {
                    segments.extend(package_name_nodes(name));
                }
            }
            if segments
                .iter()
                .any(|segment| crate::recovered_name(*segment, self.source))
            {
                self.gap(self.placement_site, ResolutionGapKind::MalformedSyntax);
                continue;
            }
            // An unnamed package route carries no path segments: a clause whose
            // declaration site is missing leaves the placement open, and segment
            // rows would claim a package this file never declares.
            if declaration.is_none() && !segments.is_empty() {
                self.gap(self.placement_site, ResolutionGapKind::MalformedSyntax);
                continue;
            }
            for (ordinal, segment) in segments.into_iter().enumerate() {
                let name = self.intern_synthetic(node_text(segment, self.source));
                self.facts
                    .package_segments
                    .push(ResolutionPackageSegmentFact {
                        root_scope,
                        ordinal: u32::try_from(ordinal)
                            .expect("Scala package path length fits u32"),
                        name,
                    });
            }
        }

        let package_roots = self
            .facts
            .packages
            .iter()
            .map(|package| package.root_scope)
            .collect::<Vec<_>>();
        for export in &self.facts.root_exports {
            if package_roots.contains(&export.root_scope) {
                self.facts.package_members.push(
                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionPackageMemberFact {
                        root_scope: export.root_scope,
                        declaration: export.declaration,
                        namespace: export.namespace,
                    },
                );
            }
        }
        for &(package_object, package_scope) in &self.package_objects {
            for member in self
                .facts
                .package_members
                .iter()
                .filter(|member| member.root_scope == package_scope)
            {
                self.facts
                    .package_object_exports
                    .push(ResolutionPackageObjectExportFact {
                        package_object,
                        package_scope,
                        member: member.declaration,
                    });
            }
        }
        self.facts
            .package_object_exports
            .sort_unstable_by_key(|export| (export.package_object, export.member));
        self.facts
            .package_object_exports
            .dedup_by_key(|export| (export.package_object, export.member));
        self.finish_package_references();
        self.facts.name_unnamed_sites(&mut self.site_occurrences);
        self.facts.validate_package_relations();
    }

    fn finish_package_references(&mut self) {
        let mut imports_by_name: HashMap<_, Vec<_>> = HashMap::default();
        for selector in &self.facts.import_selectors {
            let Some(name) = selector.local_name else {
                continue;
            };
            let site = &self.facts.sites[selector.site.index()];
            imports_by_name
                .entry(name)
                .or_default()
                .push((site.scope, site.end_byte));
        }
        let extension_calls = self
            .facts
            .callable_receiver_origins
            .iter()
            .filter(|origin| origin.origin == ResolutionCallableReceiverOrigin::ExplicitExpression)
            .map(|origin| origin.reference)
            .collect::<HashSet<_>>();
        let references = crate::package_lookup::source_owned_package_references(
            &self.facts,
            |identifier, _| {
                identifier.qualifier.is_none()
                    || (identifier.namespace == ResolutionNamespace::Callable
                        && extension_calls.contains(&identifier.site))
            },
            |identifier, site| {
                let imported = imports_by_name
                    .get(&identifier.name)
                    .is_some_and(|imports| {
                        imports.iter().any(|(scope, activation)| {
                            site.start_byte >= *activation
                                && scope_is_ancestor(&self.facts.scopes, *scope, site.scope)
                        })
                    });
                (!imported
                    && matches!(
                        identifier.namespace,
                        ResolutionNamespace::Type
                            | ResolutionNamespace::Value
                            | ResolutionNamespace::Callable
                            | ResolutionNamespace::TypeOrValue
                    ))
                .then(|| self.package_scope_for(site.scope))
            },
        );
        self.facts.package_references.extend(references);
    }

    fn binary_owner_prefix(&self, scope: ResolutionScopeId) -> ResolutionBinaryOwnerRoute {
        let scope = self.package_scope_for(scope);
        assert!(
            self.facts
                .packages
                .iter()
                .any(|package| package.root_scope == scope),
            "an unknown binary owner needs a known source package prefix"
        );
        let mut prefix = self
            .facts
            .package_segments
            .iter()
            .filter(|segment| segment.root_scope == scope)
            .map(|segment| (segment.ordinal, segment.name))
            .collect::<Vec<_>>();
        prefix.sort_unstable_by_key(|(ordinal, _)| *ordinal);
        ResolutionBinaryOwnerRoute::UnknownWithin {
            scope,
            prefix: prefix.into_iter().map(|(_, name)| name).collect(),
        }
    }

    fn package_scope_for(&self, mut scope: ResolutionScopeId) -> ResolutionScopeId {
        loop {
            let fact = &self.facts.scopes[scope.index()];
            if fact.kind == ResolutionScopeKind::Package {
                return scope;
            }
            match fact.parent {
                Some(parent) => scope = parent,
                None => return self.root_scope,
            }
        }
    }

    fn finish_supertypes(&mut self, root: Node<'source>) {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
            if node.kind() == "self_type" {
                let mut ancestor = node.parent();
                let subtype = loop {
                    let Some(candidate) = ancestor else {
                        break None;
                    };
                    if let Some(&site) = self.declaration_sites.get(&candidate.id())
                        && (is_type_declaration(candidate.kind())
                            || candidate.kind() == "instance_expression")
                    {
                        break Some(site);
                    }
                    ancestor = candidate.parent();
                };
                if let Some(subtype) = subtype {
                    let mut parent_ordinal = self
                        .facts
                        .supertypes
                        .iter()
                        .filter(|edge| edge.subtype == subtype)
                        .count() as u32;
                    let mut identity_slots = Vec::new();
                    for (_, lookup) in scala_self_type_lookup_nodes(node) {
                        let published = terminal_identifier(lookup)
                            .and_then(|terminal| self.sites_by_node.get(&terminal.id()).copied())
                            .and_then(|reference| {
                                self.projected_slot(
                                    reference,
                                    BindingProjectionKind::TargetTypeIdentity,
                                )
                                .map(|slot| (reference, slot))
                            });
                        let Some((reference, slot)) = published else {
                            self.gap(subtype, ResolutionGapKind::UnsupportedHierarchyTraversal);
                            continue;
                        };
                        self.facts.supertypes.push(ResolutionSupertypeFact {
                            subtype,
                            parent_ordinal,
                            supertype_reference: reference,
                            supertype_slot: slot,
                            kind: ResolutionSupertypeKind::SelfType,
                        });
                        identity_slots.push(slot);
                        self.gap(reference, ResolutionGapKind::UnsupportedHierarchyTraversal);
                        parent_ordinal = parent_ordinal
                            .checked_add(1)
                            .expect("Scala self-type parent ordinal fits u32");
                    }
                    let name = node.named_child(0).expect("a self-type has a binder");
                    if node_text(name, self.source) != "this" {
                        let scope = self
                            .facts
                            .scopes
                            .iter()
                            .find(|scope| {
                                scope.owner == Some(subtype)
                                    && scope.kind == ResolutionScopeKind::TypeBody
                            })
                            .expect("a self-type belongs to its template body")
                            .id;
                        let scope_fact = *self.scope(scope);
                        let alias =
                            self.add_site(name, ResolutionSiteKind::ValueDeclaration, scope);
                        self.identifier(
                            alias,
                            name,
                            ResolutionIdentifierRole::Declaration,
                            ResolutionNamespace::Value,
                            None,
                        );
                        let occurrence = self.collector.intern_node(node);
                        let name_occurrence = self.collector.intern_node(name);
                        let declaration = self.collector.declare(occurrence, Some(name_occurrence));
                        self.publish_unitless_declaration(
                            alias,
                            declaration,
                            DeclarationKind::LocalVariable,
                        );
                        self.facts.binders.push(ResolutionBinderFact {
                            declaration: alias,
                            scope,
                            kind: ResolutionBinderKind::Local,
                            hoisting: HoistingClass::ScopeWide,
                            activation_start: scope_fact.start_byte,
                            activation_end: scope_fact.end_byte,
                        });
                        if identity_slots.is_empty() {
                            let identity = if let Some(annotation) =
                                non_comment_named_children(node).nth(1)
                            {
                                self.declared_type_identity_slot(alias, annotation)
                            } else {
                                // Without an ascription the alias denotes the
                                // enclosing instance's nominal type.
                                let identity = self
                                    .add_slot(subtype, ResolutionTypeSlotRole::TargetTypeIdentity);
                                self.facts
                                    .declaration_type_slots
                                    .push(DeclarationTypeSlotFact {
                                        declaration: subtype,
                                        slot: identity,
                                        role: DeclarationTypeRole::NominalIdentity,
                                    });
                                identity
                            };
                            identity_slots.push(identity);
                        }
                        let value =
                            self.add_declared_value_slot(alias, DeclarationTypeRole::Value, None);
                        // Compound bounds share the same multi-input producer
                        // family as Java type-parameter bounds. The alias value
                        // then has one ordinary declared-type producer.
                        let identity = if identity_slots.len() == 1 {
                            identity_slots[0]
                        } else {
                            let union =
                                self.add_slot(alias, ResolutionTypeSlotRole::TargetTypeIdentity);
                            for identity in identity_slots {
                                crate::call_arguments::publish_jvm_type_union_transfer(
                                    &mut self.facts,
                                    identity,
                                    union,
                                );
                            }
                            union
                        };
                        crate::call_arguments::publish_jvm_declared_type_transfer(
                            &mut self.facts,
                            identity,
                            value,
                            ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
                        );
                    }
                }
                continue;
            }
            let Some(subtype) = self.declaration_sites.get(&node.id()).copied() else {
                continue;
            };
            if !is_type_declaration(node.kind()) && node.kind() != "instance_expression" {
                continue;
            }
            // The hierarchy edge reuses the identity slot that the parent
            // type reference already projects, and the traversal gap sits on
            // that reference, exactly as the Java producer publishes an
            // `extends` clause. A parent with no positioned type reference
            // gets no edge and leaves the gap on the subtype.
            let mut parent_ordinal = 0u32;
            for (ordinal, (_owner, lookup)) in
                scala_supertype_lookup_nodes(node).into_iter().enumerate()
            {
                let published = terminal_identifier(lookup)
                    .and_then(|terminal| self.sites_by_node.get(&terminal.id()).copied())
                    .and_then(|reference| {
                        self.projected_slot(reference, BindingProjectionKind::TargetTypeIdentity)
                            .map(|slot| (reference, slot))
                    });
                let Some((reference, slot)) = published else {
                    self.gap(subtype, ResolutionGapKind::UnsupportedHierarchyTraversal);
                    continue;
                };
                self.facts.supertypes.push(ResolutionSupertypeFact {
                    subtype,
                    parent_ordinal,
                    supertype_reference: reference,
                    supertype_slot: slot,
                    kind: if ordinal == 0
                        && matches!(node.kind(), "class_definition" | "instance_expression")
                    {
                        ResolutionSupertypeKind::Superclass
                    } else {
                        ResolutionSupertypeKind::Interface
                    },
                });
                parent_ordinal = parent_ordinal
                    .checked_add(1)
                    .expect("Scala parent count fits u32");
                self.gap(reference, ResolutionGapKind::UnsupportedHierarchyTraversal);
            }
            if parent_ordinal == 0
                && node.child_by_field_name("extend").is_none()
                && matches!(
                    node.kind(),
                    "class_definition" | "trait_definition" | "object_definition"
                )
            {
                let occurrence = self.site_occurrences[subtype.index()];
                let scope = self.facts.sites[subtype.index()].scope;
                let reference =
                    self.push_site(occurrence, ResolutionSiteKind::SyntheticReference, scope);
                let name = self.intern_synthetic("AnyRef");
                let prefix = [self.intern_synthetic("scala")];
                crate::implicit_supertype::publish_implicit_supertype(
                    &mut self.facts,
                    brokk_bifrost_core::analyzer::Language::Scala,
                    subtype,
                    reference,
                    name,
                    &prefix,
                    ResolutionSupertypeKind::ImplicitSuperclass,
                );
                parent_ordinal = 1;
            }
            // The compiler mixes `Product with Serializable` into every case
            // class and case object after the written parents.
            if matches!(node.kind(), "class_definition" | "object_definition")
                && has_case_modifier(node)
            {
                for (name, route) in SCALA_CASE_IMPLICIT_PARENTS {
                    self.add_implicit_supertype(subtype, parent_ordinal, name, route);
                    parent_ordinal = parent_ordinal
                        .checked_add(1)
                        .expect("Scala parent count fits u32");
                }
            }
        }
    }

    /// Connect each `super.member` receiver to the enclosing template's parent
    /// identities. The identity projection reads the written parent reference,
    /// not the edge's full frontier: the enclosing type's hierarchy
    /// uncertainty does not make this receiver's type unknown. Multiple
    /// written parents form a union of the identities the linearization may
    /// select.
    fn finish_super_receivers(&mut self) {
        let pending = std::mem::take(&mut self.super_receivers);
        self.scan_index.invalidate_super_receivers();
        for (owner, receiver) in pending {
            let site = self.facts.type_slots[receiver.index()].site;
            let references = self
                .facts
                .supertypes
                .iter()
                .filter(|edge| {
                    edge.subtype == owner && edge.kind != ResolutionSupertypeKind::SelfType
                })
                .map(|edge| edge.supertype_reference)
                .collect::<Vec<_>>();
            if references.is_empty() {
                self.gap(site, ResolutionGapKind::InferredType);
                continue;
            }
            let mut identities = Vec::with_capacity(references.len());
            for reference in references {
                let identity = self.add_slot(site, ResolutionTypeSlotRole::TargetTypeIdentity);
                self.facts
                    .binding_projections
                    .push(BindingProjectionFact::target_type_identity(
                        reference, identity,
                    ));
                identities.push(identity);
            }
            let input = if let [identity] = identities.as_slice() {
                *identity
            } else {
                let union = self.add_slot(site, ResolutionTypeSlotRole::TargetTypeIdentity);
                for identity in identities {
                    crate::call_arguments::publish_jvm_type_union_transfer(
                        &mut self.facts,
                        identity,
                        union,
                    );
                }
                union
            };
            self.facts
                .type_transfers
                .push(ResolutionTypeTransferFact::new(
                    input,
                    receiver,
                    ResolutionTypeTransferKind::Receiver,
                    LayerChange::NONE,
                    ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
                ));
        }
    }

    /// A parent the language supplies without a written clause. The reference
    /// is the producer's own device: an absolute route that no source
    /// declaration can shadow, with no authored range, exactly as the Java
    /// producer supplies `java.lang.Object`. It is an ordinary interface edge
    /// that is open until the hierarchy resolves it.
    fn add_implicit_supertype(
        &mut self,
        subtype: ResolutionSiteId,
        parent_ordinal: u32,
        name: &str,
        route: &[&str],
    ) {
        let occurrence = self.site_occurrences[subtype.index()];
        let scope = self.facts.sites[subtype.index()].scope;
        let reference = self.push_site(occurrence, ResolutionSiteKind::SyntheticReference, scope);
        let name = self.intern_synthetic(name);
        self.facts.identifiers.push(PositionedIdentifierFact {
            site: reference,
            name,
            role: ResolutionIdentifierRole::Reference,
            namespace: ResolutionNamespace::Type,
            qualifier: None,
        });
        self.facts
            .reference_owners
            .push(ResolutionReferenceOwnerFact {
                reference,
                owner: Some(subtype),
            });
        let slot = self.projected_identity_slot(reference, ResolutionNamespace::Type);
        let root = ResolutionRootReferenceFact {
            reference,
            root_scope: self.package_scope_for(scope),
            anchor: ResolutionRootImportAnchor::Absolute,
            prefix_reference: None,
            owner_continued: false,
        };
        let route = route
            .iter()
            .map(|spelling| self.intern_synthetic(spelling))
            .collect::<Vec<_>>();
        self.facts.push_root_reference(root, route);
        self.facts.supertypes.push(ResolutionSupertypeFact {
            subtype,
            parent_ordinal,
            supertype_reference: reference,
            supertype_slot: slot,
            kind: ResolutionSupertypeKind::Interface,
        });
        self.gap(reference, ResolutionGapKind::UnsupportedHierarchyTraversal);
    }

    /// The members the compiler adds to a case class: `copy` on the class, and
    /// `apply` and `unapply` (`unapplySeq` for a repeated parameter) on its
    /// companion object. A missing source companion receives a synthetic site.
    ///
    /// Each member is a callable declaration positioned at the owner's name
    /// token, with the constructor's parameters, and is located at the class's
    /// synthetic constructor declaration, the canonical identity the
    /// incumbent gives a case class's `apply` and extractor.
    fn finish_case_class_members(&mut self, root: Node<'source>, parsed: &ParsedFile) {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
            if node.kind() != "class_definition" || !has_case_modifier(node) {
                continue;
            }
            let Some(site) = self.declaration_sites.get(&node.id()).copied() else {
                continue;
            };
            self.add_case_class_members(node, site, parsed);
        }
    }

    fn add_case_class_members(
        &mut self,
        class: Node<'source>,
        class_site: ResolutionSiteId,
        parsed: &ParsedFile,
    ) {
        let companion = scala_companion_object(class, self.source);
        let (companion_node, companion_site, companion_scope, companion_access) = match companion {
            Some(object) => {
                let site = self.declaration_sites[&object.id()];
                let scope = self.scopes_by_node[&object.id()];
                (
                    object,
                    site,
                    scope,
                    (
                        ResolutionMemberAccess::Type,
                        ResolutionMemberQualifierCompatibility::RuntimeOrType,
                    ),
                )
            }
            None => {
                let (site, scope) = self.add_synthesized_companion(class, class_site, parsed);
                (
                    class,
                    site,
                    scope,
                    (
                        ResolutionMemberAccess::Type,
                        ResolutionMemberQualifierCompatibility::RuntimeOrType,
                    ),
                )
            }
        };
        let lists = super::declarations::scala_class_parameter_lists(class);
        // Without a parameter list the class has no constructor to locate the
        // members at.
        let Some(&first_list) = lists.first() else {
            return;
        };
        let source = self.source;
        // The members are located at the synthetic constructor. A class that
        // has no parser unit (a local class) has no constructor unit either,
        // and its members are located at the class's lexical declaration.
        let constructor = {
            let occurrence = self.collector.intern_node(class);
            let constructor = self.collector.declare(occurrence, None);
            if parsed
                .source_declaration_units
                .iter()
                .any(|(declaration, _)| *declaration == constructor)
            {
                constructor
            } else {
                let name = self.collector.intern_node(
                    declaration_name(class).expect("a named Scala case class declaration"),
                );
                self.collector.declare(occurrence, Some(name))
            }
        };
        let class = ScalaCaseClass {
            node: class,
            site: class_site,
            constructor,
        };
        // A curried or contextual class has further lists whose shape the
        // members do not model; their applicability stays open.
        let modeled = lists.len() == 1;
        let mut mirrored = Vec::new();
        let mut cursor = first_list.walk();
        for parameter in first_list.named_children(&mut cursor) {
            if !matches!(parameter.kind(), "parameter" | "class_parameter") {
                continue;
            }
            let Some(name) = parameter.child_by_field_name("name") else {
                continue;
            };
            mirrored.push(ScalaCaseMemberParameter {
                label: node_text(name, source).trim(),
                declared: Some(parameter),
                has_default: has_field_descendant(parameter, "default_value"),
            });
        }
        let extractor = if scala_case_class_has_repeated_parameter(class.node) {
            "unapplySeq"
        } else {
            "unapply"
        };
        let apply = self.add_case_class_member(
            &class,
            ScalaCaseMember {
                name: "apply",
                owner: companion_node,
                owner_site: companion_site,
                owner_scope: companion_scope,
                access: companion_access,
                parameters: modeled.then(|| mirrored.clone()),
                returns_class: true,
            },
        );
        let unapply = self.add_case_class_member(
            &class,
            ScalaCaseMember {
                name: extractor,
                owner: companion_node,
                owner_site: companion_site,
                owner_scope: companion_scope,
                access: companion_access,
                parameters: Some(vec![ScalaCaseMemberParameter {
                    label: "x$0",
                    declared: None,
                    has_default: false,
                }]),
                returns_class: false,
            },
        );
        self.add_case_class_member(
            &class,
            ScalaCaseMember {
                name: "copy",
                owner: class.node,
                owner_site: class.site,
                owner_scope: self.scopes_by_node[&class.node.id()],
                access: (
                    ResolutionMemberAccess::Instance,
                    ResolutionMemberQualifierCompatibility::RuntimeOnly,
                ),
                parameters: modeled.then(|| {
                    mirrored
                        .iter()
                        .map(|parameter| ScalaCaseMemberParameter {
                            has_default: true,
                            ..*parameter
                        })
                        .collect()
                }),
                returns_class: true,
            },
        );
        self.case_class_members
            .insert(class.node.id(), (apply, unapply));
    }

    fn add_synthesized_companion(
        &mut self,
        class: Node<'source>,
        class_site: ResolutionSiteId,
        parsed: &ParsedFile,
    ) -> (ResolutionSiteId, ResolutionScopeId) {
        let source_declaration = self
            .declaration_sources
            .iter()
            .find_map(|(site, declaration)| (*site == class_site).then_some(*declaration))
            .expect("a class or enum has a source declaration");
        let class_unit = parsed
            .source_declaration_units
            .iter()
            .find_map(|(declaration, unit)| (*declaration == source_declaration).then_some(unit));
        let name = declaration_name(class).expect("a named Scala class or enum");
        let name_text = node_text(name, self.source).trim();
        let parent_scope = self.facts.sites[class_site.index()].scope;
        let occurrence = self.collector.intern_subspan_bytes(
            name.start_byte(),
            name.end_byte(),
            SourceOccurrenceProvenance::ExplicitSubspan,
        );
        let declaration = self.collector.declare(occurrence, Some(occurrence));
        let site = self.push_site(
            occurrence,
            ResolutionSiteKind::TypeDeclaration,
            parent_scope,
        );
        self.identifier(
            site,
            name,
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Value,
            None,
        );
        self.publish_declaration_binder(
            class,
            site,
            parent_scope,
            self.scope(parent_scope).owner,
            ResolutionNamespace::Value,
            Some(ResolutionBinderKind::Type),
            Some(ResolutionMemberKind::Field),
        );
        // A singleton owns a type-body scope while its name binds as a term,
        // just like an explicitly written object.
        self.facts.additional_definition_namespaces.push(
            ResolutionAdditionalDefinitionNamespaceFact {
                declaration: site,
                namespace: ResolutionNamespace::Value,
                hoisting: HoistingClass::ScopeWide,
            },
        );
        self.declaration_sources.push((site, declaration));
        if let Some(class_unit) = class_unit {
            let visibility = self
                .facts
                .declaration_visibilities
                .iter()
                .find(|visibility| visibility.declaration == class_site)
                .expect("an indexed class or enum publishes its source visibility")
                .visibility;
            self.publish_visibility_rows(site, visibility);
            let companion_fq = class_unit
                .fq()
                .parent()
                .expect("a class code unit has an enclosing name")
                .with_pushed(segment_interner().intern(name_text, SegmentKind::Companion));
            let companion_unit = CodeUnit::with_signature_and_fq(
                class_unit.source().clone(),
                CodeUnitType::Class,
                class_unit.package_name(),
                format!("{}$", class_unit.short_name()),
                None,
                true,
                companion_fq,
            );
            self.facts
                .definition_units
                .push(ResolutionDefinitionUnitFact {
                    declaration: site,
                    unit: companion_unit,
                });
        } else {
            // Local templates have lexical source declarations rather than
            // indexed parser units. Their companions have the same lifetime.
            self.collector
                .mark_lexical(declaration, DeclarationKind::BlockLocalItem);
        }
        let scope = ResolutionScopeId::try_from_index(self.facts.scopes.len())
            .expect("Scala resolution scope count fits u32");
        let range = node_range(name);
        self.facts.scopes.push(ResolutionScopeFact {
            id: scope,
            parent: Some(parent_scope),
            owner: Some(site),
            kind: ResolutionScopeKind::TypeBody,
            inheritance: ResolutionScopeInheritance::Lexical,
            start_byte: range.start_byte,
            end_byte: range.end_byte,
        });
        self.scope_ranges.push(range);
        self.synthesized_companions.insert(class.id(), site);
        (site, scope)
    }

    fn finish_enum_companions(&mut self, root: Node<'source>, parsed: &ParsedFile) {
        let mut stack = vec![root];
        let mut companions = HashMap::default();
        while let Some(node) = stack.pop() {
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
            if node.kind() != "enum_definition" || declaration_name(node).is_none() {
                continue;
            }
            let Some(enum_site) = self.declaration_sites.get(&node.id()).copied() else {
                continue;
            };
            let (companion, scope) = match scala_companion_object(node, self.source) {
                Some(object) => (
                    self.declaration_sites[&object.id()],
                    self.scopes_by_node[&object.id()],
                ),
                None => {
                    let (site, scope) = self.add_synthesized_companion(node, enum_site, parsed);
                    self.facts
                        .singleton_relations
                        .push(ResolutionSingletonRelationFact {
                            declaration: site,
                            enclosing_type: Some(enum_site),
                            kind: ResolutionSingletonRelationKind::Companion,
                        });
                    (site, scope)
                }
            };
            // The virtual companion body includes cases written on the enum
            // as well as members written in an explicit companion object.
            let old_scope = *self.scope(scope);
            let enum_range = node_range(node);
            let range = &mut self.scope_ranges[scope.index()];
            range.start_byte = range.start_byte.min(enum_range.start_byte);
            range.end_byte = range.end_byte.max(enum_range.end_byte);
            range.start_line = range.start_line.min(enum_range.start_line);
            range.end_line = range.end_line.max(enum_range.end_line);
            let range = *range;
            self.facts.scopes[scope.index()].start_byte = range.start_byte;
            self.facts.scopes[scope.index()].end_byte = range.end_byte;
            for binder in self
                .facts
                .binders
                .iter_mut()
                .filter(|binder| binder.scope == scope)
            {
                if binder.activation_start == old_scope.start_byte {
                    binder.activation_start = range.start_byte;
                }
                if binder.activation_end == old_scope.end_byte {
                    binder.activation_end = range.end_byte;
                }
            }
            let route_names = self
                .facts
                .definition_units
                .iter()
                .find(|definition| definition.declaration == companion)
                .filter(|definition| {
                    definition.unit.fq().segments().iter().all(|&segment| {
                        matches!(
                            segment_interner().resolve(segment).1,
                            SegmentKind::Package | SegmentKind::Companion
                        )
                    })
                })
                .map(|definition| {
                    definition
                        .unit
                        .fq()
                        .segments()
                        .iter()
                        .map(|&segment| segment_interner().resolve(segment).0.to_string())
                        .collect::<Vec<_>>()
                });
            let route = route_names.map(|names| {
                names
                    .iter()
                    .map(|name| self.intern_synthetic(name))
                    .collect::<Vec<_>>()
            });
            companions.insert(enum_site, (companion, scope, node, route));
            // The companion's member types include the cases written in the
            // enum body, which its own body census does not see, so it gets
            // no coverage claim.
            self.member_type_bodies
                .retain(|body| body.owner() != companion);
        }
        // Only cases are static members of the companion. Written enum
        // methods and fields remain instance members of the enum class.
        let mut cases = Vec::new();
        for member in &mut self.facts.member_owners {
            if let Some((companion, scope, owner, _)) = companions.get(&member.owner)
                && let Some(&case) = self.declaration_nodes.get(&member.member)
                && matches!(case.kind(), "simple_enum_case" | "full_enum_case")
            {
                let enum_site = member.owner;
                member.owner = *companion;
                member.access = ResolutionMemberAccess::Type;
                member.qualifier_compatibility =
                    ResolutionMemberQualifierCompatibility::RuntimeOrType;
                cases.push((member.member, *scope, *owner, case, enum_site));
            }
        }
        for (site, companion_scope, owner, case, enum_site) in cases {
            let enum_scope = self.facts.sites[site.index()].scope;
            self.facts.sites[site.index()].scope = companion_scope;
            let scope = *self.scope(companion_scope);
            let binder = self
                .facts
                .binders
                .iter_mut()
                .find(|binder| binder.declaration == site)
                .expect("an enum case has a declaration binder");
            assert_eq!(binder.hoisting, HoistingClass::ScopeWide);
            *binder = ResolutionBinderFact::scope_wide(site, binder.kind, scope);
            // A parameterized case's body keeps the lexical context of its
            // written enum template, including its imports.

            // Enum bodies implicitly import their own cases. Use the same
            // exact named routes as written imports, rather than retaining
            // duplicate instance-member declarations on the enum class.
            let name = declaration_name(case).expect("a named enum case");
            if crate::recovered_name(name, self.source) {
                self.gap(site, ResolutionGapKind::MalformedSyntax);
                continue;
            }
            let import =
                self.add_site_distinct(case, ResolutionSiteKind::ImportDeclaration, enum_scope);
            let Some(route) = &companions[&enum_site].3 else {
                // A local or instance-owned companion has no stable absolute
                // source route. Its written lexical owner is still exact.
                // Keep its implicit import open rather than resolving the
                // enum's name through declarations in its own body.
                {
                    let classified_route = ResolutionRouteGap::UnknownBinder {
                        scope: enum_scope,
                        name: Some(self.intern_synthetic(node_text(name, self.source))),
                        namespace: None,
                        may_publish: false,
                    };
                    self.facts.add_route_gap(import, classified_route);
                };
                self.facts
                    .reference_enumeration_gaps
                    .push(ResolutionReferenceEnumerationGapFact {
                        site: import,
                        kind: ResolutionGapKind::UnsupportedRoute,
                    });
                continue;
            };
            self.publish_import_route(ScalaImportRoute {
                site: import,
                scope: enum_scope,
                anchor: ResolutionRootImportAnchor::Absolute,
                path: route,
                source: Some(name),
                local: Some(name),
                star: false,
                activation_start: owner.start_byte(),
            });
            let name = self.intern_synthetic(node_text(name, self.source));
            self.facts
                .import_selectors
                .push(ResolutionImportSelectorFact {
                    site: import,
                    kind: ResolutionImportSelectorKind::Named,
                    source_name: Some(name),
                    local_name: Some(name),
                });
        }
    }

    /// Publish one compiler-added member, unless the source already declares a
    /// member of that name (and, for the companion's `apply` and `unapply`, the
    /// same parameter count) in the owner: the written member replaces it.
    fn add_case_class_member(
        &mut self,
        class: &ScalaCaseClass<'source>,
        member: ScalaCaseMember<'source>,
    ) -> Option<ResolutionSiteId> {
        let owner_site = member.owner_site;
        let owner_scope = member.owner_scope;
        let same_count = (member.owner.id() != class.node.id())
            .then(|| member.parameters.as_ref().map(Vec::len))
            .flatten();
        let member_name = self.intern_synthetic(member.name);
        if crate::synthetic_members::declares_callable(
            &self.facts,
            owner_scope,
            member_name,
            same_count,
        ) {
            return None;
        }
        let anchor = declaration_name(member.owner).expect("a named case class or companion");
        let occurrence = self.collector.intern_node(anchor);
        let range = self.collector.occurrence(occurrence).range;
        let site = self.push_site(
            occurrence,
            ResolutionSiteKind::CallableDeclaration,
            owner_scope,
        );
        self.facts.identifiers.push(PositionedIdentifierFact {
            site,
            name: member_name,
            role: ResolutionIdentifierRole::Declaration,
            namespace: ResolutionNamespace::Callable,
            qualifier: None,
        });
        self.declaration_sources.push((site, class.constructor));
        let owner_scope_fact = *self.scope(owner_scope);
        self.facts.binders.push(ResolutionBinderFact::scope_wide(
            site,
            ResolutionBinderKind::Callable,
            owner_scope_fact,
        ));
        let (access, qualifier_compatibility) = member.access;
        self.facts.member_owners.push(ResolutionMemberOwnerFact {
            member: site,
            owner: owner_site,
            kind: ResolutionMemberKind::Method,
            access,
            qualifier_compatibility,
        });
        let signature = self.facts.callable_signatures.len();
        self.facts
            .callable_signatures
            .push(ResolutionCallableSignatureFact {
                callable: site,
                type_parameter_count: type_parameter_count(class.node),
                result_types: Vec::new(),
            });
        let Some(parameters) = member.parameters else {
            self.gap(site, ResolutionGapKind::UnsupportedCallApplicability);
            return Some(site);
        };
        self.facts
            .callable_parameter_lists
            .push(ResolutionCallableParameterListFact {
                callable: site,
                list_ordinal: 0,
                contextual: false,
            });
        // The parameters live in a scope of their own, so that their names do
        // not become binders of the owner's body. The scope spans this
        // member's anchor token only: a mirrored parameter's written type is
        // positioned in the class's scope, where the source writes it and its
        // names resolve, and a site must be contained by its scope.
        let scope = ResolutionScopeId::try_from_index(self.facts.scopes.len())
            .expect("Scala scope count fits u32");
        self.facts.scopes.push(ResolutionScopeFact {
            id: scope,
            parent: Some(owner_scope),
            owner: Some(site),
            kind: ResolutionScopeKind::Executable,
            inheritance: ResolutionScopeInheritance::Lexical,
            start_byte: range.start_byte,
            end_byte: range.end_byte,
        });
        self.scope_ranges.push(range);
        let class_scope = self.facts.sites[class.site.index()].scope;
        let scope_fact = *self.scope(scope);
        for (ordinal, parameter) in parameters.iter().enumerate() {
            let ordinal = u32::try_from(ordinal).expect("Scala parameter count fits u32");
            let parameter_site =
                self.push_site(occurrence, ResolutionSiteKind::ValueDeclaration, scope);
            let label = self.intern_synthetic(parameter.label);
            self.facts.identifiers.push(PositionedIdentifierFact {
                site: parameter_site,
                name: label,
                role: ResolutionIdentifierRole::Declaration,
                namespace: ResolutionNamespace::Value,
                qualifier: None,
            });
            self.facts.binders.push(ResolutionBinderFact::scope_wide(
                parameter_site,
                ResolutionBinderKind::Parameter,
                scope_fact,
            ));
            let value_type = match parameter.declared {
                Some(declared) => {
                    if let Some(name) = declared.child_by_field_name("name") {
                        let declaration = self.collector.intern_node(declared);
                        let name = self.collector.intern_node(name);
                        let declaration = self.collector.declare(declaration, Some(name));
                        self.declaration_sources.push((parameter_site, declaration));
                    }
                    self.add_declared_value_slot_in(
                        parameter_site,
                        DeclarationTypeRole::Parameter,
                        declared.child_by_field_name("type"),
                        self.scope_containing(class_scope, declared),
                    )
                }
                None => {
                    let value_type = self.add_declared_value_slot(
                        parameter_site,
                        DeclarationTypeRole::Parameter,
                        None,
                    );
                    let class_type = self.synthetic_class_type_slot(class, site, occurrence);
                    crate::call_arguments::publish_jvm_declared_type_transfer(
                        &mut self.facts,
                        class_type,
                        value_type,
                        ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
                    );
                    value_type
                }
            };
            self.facts
                .callable_parameters
                .push(ResolutionCallableParameterFact {
                    callable: site,
                    list_ordinal: 0,
                    ordinal,
                    parameter: parameter_site,
                    value_type,
                    repeated: parameter
                        .declared
                        .is_some_and(|declared| contains_kind(declared, "repeated_parameter_type")),
                });
            self.facts.callable_parameter_semantics.push(
                ResolutionCallableParameterSemanticsFact {
                    callable: site,
                    parameter: parameter_site,
                    list_ordinal: 0,
                    ordinal,
                    label,
                    has_default: parameter.has_default,
                },
            );
        }
        if member.returns_class {
            let class_type = self.synthetic_class_type_slot(class, site, occurrence);
            let value_type = self.add_slot(site, ResolutionTypeSlotRole::DeclaredValue);
            self.facts
                .declaration_type_slots
                .push(DeclarationTypeSlotFact {
                    declaration: site,
                    slot: value_type,
                    role: DeclarationTypeRole::Return,
                });
            crate::call_arguments::publish_jvm_declared_type_transfer(
                &mut self.facts,
                class_type,
                value_type,
                ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
            );
            self.facts.callable_signatures[signature].result_types.push(
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionCallableResultTypeFact {
                    ordinal: 0,
                    value_type,
                },
            );
        }
        Some(site)
    }

    /// A reference to the case class, written by the producer for a
    /// compiler-added member's type. It is looked up from the scope that
    /// declares the class, so the class's own hierarchy does not intervene.
    fn synthetic_class_type_slot(
        &mut self,
        class: &ScalaCaseClass<'source>,
        owner: ResolutionSiteId,
        occurrence: SourceOccurrenceId,
    ) -> ResolutionTypeSlotId {
        let scope = self.facts.sites[class.site.index()].scope;
        let reference = self.push_site(occurrence, ResolutionSiteKind::SyntheticReference, scope);
        let source = self.source;
        if declaration_name(class.node).is_none_or(|name| crate::recovered_name(name, source)) {
            self.gap(reference, ResolutionGapKind::MalformedSyntax);
            return self.add_slot(reference, ResolutionTypeSlotRole::TargetTypeIdentity);
        }
        let spelling = node_text(
            declaration_name(class.node).expect("a named case class"),
            source,
        )
        .trim();
        let name = self.intern_synthetic(spelling);
        self.facts.identifiers.push(PositionedIdentifierFact {
            site: reference,
            name,
            role: ResolutionIdentifierRole::Reference,
            namespace: ResolutionNamespace::Type,
            qualifier: None,
        });
        self.facts
            .reference_owners
            .push(ResolutionReferenceOwnerFact {
                reference,
                owner: Some(owner),
            });
        self.projected_identity_slot(reference, ResolutionNamespace::Type)
    }

    fn publish_call_argument_lists(
        &mut self,
        call: ResolutionSiteId,
        lists: Vec<Vec<Node<'source>>>,
    ) {
        let call_scope = self.facts.sites[call.index()].scope;
        let mut argument_ordinal = 0u32;
        for (list_ordinal, arguments) in lists.into_iter().enumerate() {
            let list_ordinal = u32::try_from(list_ordinal).expect("Scala call lists fit u32");
            self.facts
                .call_argument_lists
                .push(ResolutionCallArgumentListFact { call, list_ordinal });
            for argument in arguments {
                let named_argument = is_named_argument(argument);
                let label = if named_argument {
                    let label_node = argument
                        .child_by_field_name("left")
                        .expect("a named Scala argument has a label node");
                    if crate::recovered_name(label_node, self.source) {
                        self.gap(call, ResolutionGapKind::MalformedSyntax);
                        continue;
                    }
                    let name = self.intern_synthetic(node_text(label_node, self.source));
                    let scope = self.facts.sites[call.index()].scope;
                    let reference = self.add_site_distinct(
                        label_node,
                        ResolutionSiteKind::ValueReference,
                        scope,
                    );
                    self.identifier(
                        reference,
                        label_node,
                        ResolutionIdentifierRole::Reference,
                        ResolutionNamespace::Value,
                        None,
                    );
                    self.facts
                        .reference_owners
                        .push(ResolutionReferenceOwnerFact {
                            reference,
                            owner: self.declaration_owner(self.scope(scope).owner),
                        });
                    self.facts
                        .named_argument_labels
                        .push(ResolutionNamedArgumentLabelFact {
                            call,
                            reference,
                            label: name,
                        });
                    Some(name)
                } else {
                    None
                };
                let argument_value = if named_argument {
                    argument.child_by_field_name("right")
                } else {
                    Some(argument)
                }
                .map(expression_target_node);
                let argument_input =
                    argument_value.map(|value| self.expression_slot(value, call_scope));
                crate::call_arguments::publish_jvm_call_argument(
                    &mut self.facts,
                    call,
                    list_ordinal,
                    argument_ordinal,
                    argument_input,
                    label,
                );
                argument_ordinal = argument_ordinal
                    .checked_add(1)
                    .expect("Scala call argument count fits u32");
            }
        }
    }

    fn finish_constructor_call(&mut self, instance: Node<'source>) {
        let mut cursor = instance.walk();
        if instance
            .named_children(&mut cursor)
            .any(|node| matches!(node.kind(), "template_body" | "early_defs"))
        {
            return;
        }
        let Some(head) = non_comment_named_children(instance)
            .next()
            .and_then(scala_callable_result_type_head)
        else {
            return;
        };
        let Some(&type_reference) = self.sites_by_node.get(&head.id()) else {
            return;
        };
        let Some(constructed_type) =
            self.projected_slot(type_reference, BindingProjectionKind::TargetTypeIdentity)
        else {
            return;
        };
        let scope = self.facts.sites[type_reference.index()].scope;
        let call = self.add_site(instance, ResolutionSiteKind::Call, scope);
        let callee = self.add_site_distinct(head, ResolutionSiteKind::ConstructorReference, scope);
        self.identifier(
            callee,
            head,
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Constructor,
            Some(constructed_type),
        );
        if matches!(head.kind(), "identifier" | "type_identifier") {
            // The simple constructed type is resolved by constructed_type;
            // constructor lookup has no second lexical prefix of its own.
            self.facts.typed_receiver_prefix_absences.push(callee);
        }
        self.gap(callee, ResolutionGapKind::UnsupportedCallApplicability);
        self.facts
            .reference_owners
            .push(ResolutionReferenceOwnerFact {
                reference: callee,
                owner: self.declaration_owner(self.scope(scope).owner),
            });
        let result = self.add_slot(call, ResolutionTypeSlotRole::CallResult);
        // Shared JVM construction projection takes the nominal type from the
        // qualifier, independently of which constructor's arguments apply.
        self.facts.binding_projections.push(BindingProjectionFact {
            reference: callee,
            output: result,
            kind: BindingProjectionKind::TargetConstructorOwnerType,
        });
        self.call_result_slots_by_node.insert(instance.id(), result);
        let mut argument_nodes = Vec::new();
        let mut cursor = instance.walk();
        argument_nodes.extend(instance.children_by_field_name("arguments", &mut cursor));
        let mut outer = instance;
        while let Some(parent) = outer.parent().filter(|parent| {
            parent.kind() == "call_expression"
                && parent.child_by_field_name("function") == Some(outer)
        }) {
            if let Some(arguments) = parent.child_by_field_name("arguments") {
                argument_nodes.push(arguments);
            }
            self.call_result_slots_by_node.insert(parent.id(), result);
            outer = parent;
        }
        let lists = argument_nodes
            .into_iter()
            .map(|arguments| non_comment_named_children(arguments).collect())
            .collect();
        self.publish_call_argument_lists(call, lists);
        self.facts.calls.push(ResolutionCallFact {
            call,
            callee,
            receiver: None,
            result,
            extra_result_slots: Vec::new(),
            explicit_type_argument_count: 0,
        });
        self.facts
            .invocation_roles
            .push(ResolutionInvocationRoleFact {
                site: call,
                role: ResolutionInvocationRole::Direct,
                receiver: None,
                result: Some(result),
            });
        self.facts
            .engine_rule_eligibilities
            .push(ResolutionEngineRuleEligibilityFact {
                site: call,
                rule: ResolutionEngineRuleKind::DefaultConstruction,
            });
        self.facts
            .engine_rule_eligibilities
            .push(ResolutionEngineRuleEligibilityFact {
                site: call,
                rule: ResolutionEngineRuleKind::DirectOwnerExactPrimitiveDominance,
            });
    }

    fn finish_calls(&mut self, root: Node<'source>) {
        let mut stack = vec![(root, false)];
        while let Some((node, visited)) = stack.pop() {
            if !visited {
                stack.push((node, true));
                let mut cursor = node.walk();
                let mut children = node.named_children(&mut cursor).collect::<Vec<_>>();
                children.reverse();
                stack.extend(children.into_iter().map(|child| (child, false)));
                continue;
            }
            if node.kind() == "instance_expression" {
                self.finish_constructor_call(node);
                continue;
            }
            // A type-argument application of an application's result is its own
            // call site on that returned value; its callee is an expression
            // value, so it resolves incomplete rather than folding into the
            // inner call.
            if type_application_applies_call_result(node) {
                if let Some(call) = self.sites_by_node.get(&node.id()).copied() {
                    self.gap(call, ResolutionGapKind::UnsupportedCallApplicability);
                }
                continue;
            }
            if !matches!(node.kind(), "call_expression" | "infix_expression")
                || scala_constructor_instance(node).is_some()
            {
                continue;
            }
            let Some(call) = self.sites_by_node.get(&node.id()).copied() else {
                continue;
            };
            let mut application_nodes = Vec::new();
            let mut chain_generic_functions = Vec::new();
            let mut infix_receiver = None;
            // A type-argument application written on an application in this
            // chain applies the value that application returns, not the chain's
            // callee. The outer site then has no named callee and fails closed.
            let mut applies_a_call_result = false;
            let mut function = if node.kind() == "call_expression" {
                let mut function = node.child_by_field_name("function");
                application_nodes.push(node);
                while let Some(expression) = function {
                    // Parentheses around a curried function value, as in
                    // `(parsedxml2 \\ "book") { ... }`, do not separate the
                    // applied callee from the inner application. Both lists
                    // belong to one call fact, exactly as `f(a)(b)` does.
                    let application = unwrap_parenthesized_expression(expression);
                    match application.kind() {
                        "call_expression" => {
                            application_nodes.push(application);
                            function = application.child_by_field_name("function");
                        }
                        "infix_expression" => {
                            application_nodes.push(application);
                            infix_receiver = super::graph::syntax::infix_receiver_and_argument(
                                self.source,
                                application,
                            )
                            .map(|(receiver, _)| receiver);
                            function = application.child_by_field_name("operator");
                            break;
                        }
                        // A type-argument application of the callee wraps the
                        // next application, as `f[T](a)(b)` does: the chain
                        // stays one call and this list belongs to that call.
                        // Written on an application it applies that
                        // application's result instead.
                        "generic_function" => {
                            if type_application_applies_call_result(application) {
                                applies_a_call_result = true;
                                break;
                            }
                            chain_generic_functions.push(application);
                            function = application.child_by_field_name("function");
                        }
                        // An eta-expansion applied to arguments, as
                        // `(o()_)("")` does, keeps the chain in one call too.
                        "method_value" => {
                            function = first_non_extra_named_child(application);
                        }
                        _ => {
                            function = Some(application);
                            break;
                        }
                    }
                }
                function
            } else {
                application_nodes.push(node);
                infix_receiver =
                    super::graph::syntax::infix_receiver_and_argument(self.source, node)
                        .map(|(receiver, _)| receiver);
                node.child_by_field_name("operator")
            };
            application_nodes.reverse();
            chain_generic_functions.reverse();
            if applies_a_call_result {
                // The outer application calls the value the inner application
                // returns. Its callee is an expression value, never the inner
                // callee, so this site resolves incomplete.
                self.gap(call, ResolutionGapKind::UnsupportedCallApplicability);
                continue;
            }
            let Some(function) = function.take() else {
                self.gap(call, ResolutionGapKind::UnsupportedCallApplicability);
                continue;
            };
            // Every type-argument application of the chain belongs to this one
            // call, in source order, so the explicit count and the published
            // rows stay one list. A comment inside the list is an extra node,
            // never a type argument.
            let explicit_type_argument_nodes = chain_generic_functions
                .iter()
                .filter_map(|function| function.child_by_field_name("type_arguments"))
                .flat_map(|arguments| {
                    named_children_iter(arguments)
                        .filter(|argument| !argument.is_extra())
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            let explicit_type_arguments =
                (!explicit_type_argument_nodes.is_empty()).then_some(explicit_type_argument_nodes);
            let callable_function = function;
            let Some(callee_node) = terminal_identifier(callable_function) else {
                self.gap(call, ResolutionGapKind::UnsupportedCallApplicability);
                continue;
            };
            let Some(callee) = self.sites_by_node.get(&callee_node.id()).copied() else {
                self.gap(call, ResolutionGapKind::UnsupportedCallApplicability);
                continue;
            };
            let callee_kind = self.facts.sites[callee.index()].kind;
            let callee_namespace = self
                .facts
                .identifiers
                .iter()
                .find(|identifier| identifier.site == callee)
                .map(|identifier| identifier.namespace);
            let callable_projection_namespace = match callee_namespace {
                Some(ResolutionNamespace::Callable) => true,
                Some(ResolutionNamespace::Value) => matches!(
                    callee_kind,
                    ResolutionSiteKind::CallableReference | ResolutionSiteKind::MemberReference
                ),
                Some(ResolutionNamespace::TypeOrValue) => {
                    callee_kind == ResolutionSiteKind::CallableReference
                }
                _ => false,
            };
            if !callable_projection_namespace
                || !matches!(
                    callee_kind,
                    ResolutionSiteKind::CallableReference
                        | ResolutionSiteKind::ConstructorReference
                        | ResolutionSiteKind::MemberReference
                )
            {
                self.gap(call, ResolutionGapKind::UnsupportedCallApplicability);
                continue;
            }
            // This callee-owned marker carries the selected lowering provenance
            // consumed by the shared JVM callable-result projector. The typed
            // lowerer excludes this origin from lexical declaration gaps.
            self.gap(callee, ResolutionGapKind::UnsupportedCallApplicability);
            // `this.m(x)` and `this m x` both call a member of the current
            // instance, which carries no receiver input of its own. An
            // explicit type argument list wraps the selection, so the receiver
            // belongs to the wrapped function: `w.m[T](x)` is still `w.m`.
            let receiver_node = infix_receiver
                .or_else(|| {
                    (callable_function.kind() == "field_expression")
                        .then(|| callable_function.child_by_field_name("value"))
                        .flatten()
                })
                .filter(|_| !self.current_instance_members.contains(&callee));
            let call_scope = self.facts.sites[call.index()].scope;
            let receiver = receiver_node.map(|receiver_node| {
                let input = self.expression_slot(receiver_node, call_scope);
                let output = self.add_slot(call, ResolutionTypeSlotRole::Receiver);
                self.add_call_input_transfer(input, output, ResolutionTypeTransferKind::Receiver);
                output
            });
            let result = *self
                .call_result_slots_by_node
                .get(&node.id())
                .expect("a Scala call site is allocated its result slot");
            self.facts.binding_projections.push(BindingProjectionFact {
                reference: callee,
                output: result,
                kind: BindingProjectionKind::TargetCallableResultType,
            });
            let invocation = if callee_namespace == Some(ResolutionNamespace::Value) {
                ResolutionInvocationRole::Apply
            } else {
                ResolutionInvocationRole::Direct
            };
            self.facts
                .invocation_roles
                .push(ResolutionInvocationRoleFact {
                    site: call,
                    role: invocation,
                    receiver,
                    result: Some(result),
                });
            if application_nodes.iter().any(|application| {
                application.kind() == "infix_expression"
                    && super::graph::syntax::infix_arguments(self.source, *application)
                        .is_some_and(|infix| infix.named)
            }) {
                self.gap(call, ResolutionGapKind::UnsupportedCallApplicability);
            }
            if application_nodes.iter().any(|application| {
                application.kind() == "infix_expression"
                    && super::graph::syntax::infix_arguments(self.source, *application)
                        .is_some_and(|infix| infix.adaptable)
            }) {
                self.facts
                    .engine_rule_eligibilities
                    .push(ResolutionEngineRuleEligibilityFact {
                        site: call,
                        rule: ResolutionEngineRuleKind::ScalaInfixArgumentAdaptation,
                    });
            }
            let lists = application_nodes
                .into_iter()
                .map(|application| {
                    if application.kind() == "infix_expression" {
                        super::graph::syntax::infix_arguments(self.source, application)
                            .map(|infix| infix.arguments)
                            .unwrap_or_default()
                    } else if let Some(arguments) = application.child_by_field_name("arguments") {
                        if arguments.kind() == "arguments" {
                            non_comment_named_children(arguments).collect()
                        } else {
                            vec![arguments]
                        }
                    } else {
                        Vec::new()
                    }
                })
                .collect();
            self.publish_call_argument_lists(call, lists);
            self.facts.calls.push(ResolutionCallFact {
                call,
                callee,
                receiver,
                result,
                extra_result_slots: Vec::new(),
                explicit_type_argument_count: explicit_type_arguments.as_ref().map_or(
                    0,
                    |arguments| {
                        u32::try_from(arguments.len())
                            .expect("Scala explicit call type argument count fits u32")
                    },
                ),
            });
            if let Some(arguments) = explicit_type_arguments {
                for (ordinal, argument) in arguments.into_iter().enumerate() {
                    let identity = self.declared_type_identity_slot(call, argument);
                    let value = self.add_slot(call, ResolutionTypeSlotRole::DeclaredValue);
                    self.facts.type_transfers.push(ResolutionTypeTransferFact {
                        input: identity,
                        output: value,
                        kind: ResolutionTypeTransferKind::DeclaredType,
                        change: LayerChange::NONE,
                        value_transform: ResolutionTypeTransferValueTransform::ToRuntime {
                            addressable: false,
                        },
                    });
                    self.facts
                        .call_type_arguments
                        .push(ResolutionCallTypeArgumentFact {
                            call,
                            ordinal: u32::try_from(ordinal)
                                .expect("Scala explicit type argument count fits u32"),
                            value,
                        });
                }
            }
            self.facts
                .engine_rule_eligibilities
                .push(ResolutionEngineRuleEligibilityFact {
                    site: call,
                    rule: ResolutionEngineRuleKind::DirectOwnerExactPrimitiveDominance,
                });
        }
    }

    /// Convention lowering may select inherited or implicit members, so only
    /// publish the open name frontier for these forms.
    fn finish_s4b_boundaries(&mut self, root: Node<'source>) {
        // The third field proves expression position; the fourth records a
        // recovery or quoted subtree in which no descendant can be proven.
        let mut stack = vec![(root, self.root_scope, false, false)];
        while let Some((node, parent_scope, expression, blocked)) = stack.pop() {
            let scope = self
                .scopes_by_node
                .get(&node.id())
                .copied()
                .unwrap_or(parent_scope);
            match node.kind() {
                "for_expression" => {
                    // Any step may select an object or value whose apply is called.
                    self.convention_boundary_gap(node, scope, "apply");
                    let mut names = [false; 5];
                    let mut generators = 0;
                    let mut valid = !node.has_error();
                    let mut cursor = node.walk();
                    let enumerators = node
                        .named_children(&mut cursor)
                        .find(|n| n.kind() == "enumerators");
                    if let Some(enumerators) = enumerators {
                        let mut cursor = enumerators.walk();
                        for enumerator in enumerators
                            .named_children(&mut cursor)
                            .filter(|n| !n.is_extra())
                        {
                            if enumerator.kind() == "guard" && generators > 0 {
                                names[2] = true;
                                names[3] = true;
                                continue;
                            }
                            if enumerator.kind() != "enumerator" || enumerator.has_error() {
                                valid = false;
                                break;
                            }
                            let mut children = enumerator.walk();
                            let named: Vec<_> = enumerator
                                .named_children(&mut children)
                                .filter(|n| !n.is_extra())
                                .collect();
                            let mut children = enumerator.walk();
                            let operators: Vec<_> = enumerator
                                .children(&mut children)
                                .filter(|n| matches!(n.kind(), "<-" | "="))
                                .collect();
                            if !(2..=3).contains(&named.len())
                                || operators.len() != 1
                                || (named.len() == 3 && named[2].kind() != "guard")
                            {
                                valid = false;
                                break;
                            }
                            if named.len() == 3 {
                                names[2] = true;
                                names[3] = true;
                            }
                            if operators[0].kind() == "<-" {
                                generators += 1;
                                let pattern = named[0];
                                let simple = pattern.kind() == "wildcard"
                                    || (pattern.kind() == "identifier"
                                        && node_text(pattern, self.source)
                                            .chars()
                                            .next()
                                            .is_some_and(char::is_lowercase));
                                let mut children = enumerator.walk();
                                let case_pattern = enumerator
                                    .children(&mut children)
                                    .any(|n| n.kind() == "case");
                                if !simple || case_pattern {
                                    names[2] = true;
                                    names[3] = true;
                                }
                            } else if generators > 0 {
                                names[0] = true;
                            } else {
                                valid = false;
                                break;
                            }
                        }
                    } else {
                        valid = false;
                    }
                    if generators == 0 || node.child_by_field_name("body").is_none() {
                        valid = false;
                    }
                    if valid {
                        let mut cursor = node.walk();
                        let yielding = node.children(&mut cursor).any(|n| n.kind() == "yield");
                        if yielding {
                            names[0] = true;
                            names[1] = generators > 1;
                        } else {
                            names[4] = true;
                        }
                    } else {
                        names.fill(true);
                    }
                    for (name, needed) in ["map", "flatMap", "withFilter", "filter", "foreach"]
                        .into_iter()
                        .zip(names)
                    {
                        if needed {
                            self.convention_boundary_gap(node, scope, name);
                        }
                    }
                }
                "interpolated_string_expression" => {
                    let recovered_prefix = node
                        .child_by_field_name("interpolator")
                        .is_none_or(|prefix| crate::recovered_name(prefix, self.source));
                    if !expression || blocked || node.has_error() || recovered_prefix {
                        self.convention_boundary_gap(node, scope, "unapply");
                        self.convention_boundary_gap(node, scope, "unapplySeq");
                    }
                    self.convention_boundary_gap(node, scope, "StringContext");
                    self.convention_boundary_gap(node, scope, "apply");
                    if let Some(prefix) = node.child_by_field_name("interpolator")
                        && !prefix.is_missing()
                        && !prefix.has_error()
                    {
                        let name = scala_identifier_spelling(node_text(prefix, self.source).trim())
                            .to_owned();
                        if name.is_empty() {
                            self.enumeration_gap_at(node, scope);
                        } else {
                            self.convention_boundary_gap(prefix, scope, &name);
                        }
                    } else {
                        self.enumeration_gap_at(node, scope);
                    }
                }
                "derives_clause" => self.convention_boundary_gap(node, scope, "derived"),
                _ => {}
            }
            for index in 0..node.child_count() {
                let Some(child) = node.child(index).filter(|child| child.is_named()) else {
                    continue;
                };
                let field = node.field_name_for_child(index as u32);
                let blocked = blocked
                    || node.is_error()
                    || node.is_missing()
                    || scala_recovered_subtree(child, self.source)
                    || matches!(
                        node.kind(),
                        "quote_expression"
                            | "splice_expression"
                            | "interpolation"
                            | "xml_pattern"
                            | "xml_expression"
                    );
                // Unrecognized edges are uncertain. In particular, pattern
                // nodes and pattern fields never inherit expression status.
                let child_expression = !blocked
                    && match field {
                        Some(field) => {
                            let key = (node.kind(), field);
                            SCALA_EXPRESSION_FIELDS.binary_search(&key).is_ok()
                                || (SCALA_MIXED_EXPRESSION_FIELDS.binary_search(&key).is_ok()
                                    && SCALA_EXPRESSION_KINDS.binary_search(&child.kind()).is_ok())
                                || (expression
                                    && SCALA_EXPRESSION_ARGUMENT_FIELDS.binary_search(&key).is_ok())
                        }
                        None if node.kind() == "enumerator" => {
                            let mut cursor = node.walk();
                            let mut named =
                                node.named_children(&mut cursor).filter(|n| !n.is_extra());
                            let first = named.next();
                            let second = named.next();
                            let mut cursor = node.walk();
                            let operator = node
                                .children(&mut cursor)
                                .any(|n| matches!(n.kind(), "<-" | "="));
                            operator
                                && first.is_some()
                                && second == Some(child)
                                && !node.has_error()
                        }
                        None if expression => {
                            SCALA_UNFIELDED_EXPRESSION_PARENTS
                                .binary_search(&node.kind())
                                .is_ok()
                                && SCALA_EXPRESSION_KINDS.binary_search(&child.kind()).is_ok()
                        }
                        None => false,
                    };
                stack.push((child, scope, child_expression, blocked));
            }
        }
    }

    /// Cover every application; inherited members can shadow lexical methods.
    fn finish_apply_conventions(&mut self, root: Node<'source>) {
        if !self.convention_gap_pending("apply") {
            return;
        }
        let mut stack = vec![(root, self.root_scope)];
        while let Some((node, parent_scope)) = stack.pop() {
            let scope = self
                .scopes_by_node
                .get(&node.id())
                .copied()
                .unwrap_or(parent_scope);
            if matches!(node.kind(), "call_expression" | "infix_expression") {
                self.convention_boundary_gap(node, scope, "apply");
                return;
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor).map(|child| (child, scope)));
        }
    }

    /// Cover operator and member spellings before resolving a target.
    fn finish_infix_conventions(&mut self, root: Node<'source>) {
        let mut stack = vec![(root, self.root_scope)];
        while let Some((node, parent_scope)) = stack.pop() {
            let scope = self
                .scopes_by_node
                .get(&node.id())
                .copied()
                .unwrap_or(parent_scope);
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor).map(|child| (child, scope)));
            // Recovery can split `c(0) =` into a call followed by an ERROR
            // containing the assignment token. Preserve its update frontier.
            if node.is_error() && self.convention_gap_pending("update") {
                let mut children = node.walk();
                let assignment = node
                    .children(&mut children)
                    .any(|child| child.kind() == "=");
                let mut previous = node.prev_named_sibling();
                while previous.is_some_and(|sibling| sibling.is_extra()) {
                    previous = previous.and_then(|sibling| sibling.prev_named_sibling());
                }
                if assignment
                    && let Some(call) =
                        previous.filter(|sibling| sibling.kind() == "call_expression")
                {
                    self.convention_boundary_gap(call, scope, "update");
                }
            }
            let member = match node.kind() {
                "infix_expression" => node.child_by_field_name("operator"),
                "field_expression" => node.child_by_field_name("field"),
                "postfix_expression" => postfix_operator_node(node),
                "call_expression" => node.child_by_field_name("function").filter(|function| {
                    matches!(function.kind(), "identifier" | "operator_identifier")
                }),
                _ => None,
            };
            let Some(member) = member.filter(|member| !member.is_missing() && !member.has_error())
            else {
                continue;
            };
            let spelling = scala_identifier_spelling(node_text(member, self.source).trim());
            if matches!(spelling, "==" | "!=") && self.convention_gap_pending("equals") {
                self.convention_boundary_gap(member, scope, "equals");
            }
            if scala_assignment_operator(member, self.source)
                && let Some(fallback) = spelling.strip_suffix('=')
                && !fallback.is_empty()
                && self.convention_gap_pending(fallback)
            {
                self.convention_boundary_gap(member, scope, fallback);
            }
            if (matches!(
                spelling,
                "apply" | "update" | "unary_!" | "unary_~" | "unary_-" | "unary_+"
            ) || (spelling.ends_with("_=") && spelling.len() > 2))
                && self.convention_gap_pending(spelling)
            {
                self.convention_boundary_gap(member, scope, spelling);
            }
        }
    }

    /// A written type is the identity slot of its head reference; a type
    /// whose head is not a plain, qualified, applied or projected name has no
    /// identity and keeps an `UnsupportedTypeSyntax` gap on its own site, so
    /// the gap qualifies the type and not the declaration that writes it.
    fn declared_type_identity_slot(
        &mut self,
        declaration: ResolutionSiteId,
        type_node: Node<'source>,
    ) -> ResolutionTypeSlotId {
        let scope = self.facts.sites[declaration.index()].scope;
        self.declared_type_identity_slot_in(declaration, scope, type_node)
    }

    /// The identity slot of a written type, positioned in `scope`: the scope
    /// that contains the type, where its names resolve. That is the
    /// declaration's own scope for a written declaration, and the class's
    /// scope for a parameter a compiler-added member mirrors.
    fn declared_type_identity_slot_in(
        &mut self,
        declaration: ResolutionSiteId,
        scope: ResolutionScopeId,
        type_node: Node<'source>,
    ) -> ResolutionTypeSlotId {
        if let Some(name) = scala_intrinsic_declared_type_name(type_node) {
            let type_site = self.add_site(type_node, ResolutionSiteKind::TypeReference, scope);
            let slot = self.add_slot(type_site, ResolutionTypeSlotRole::TargetTypeIdentity);
            if type_node.kind() == "function_type"
                && type_node
                    .child_by_field_name("return_type")
                    .is_none_or(|result| result.is_missing() || result.has_error())
            {
                self.gap(type_site, ResolutionGapKind::UnsupportedTypeSyntax);
                return slot;
            }
            let name = self.intern_synthetic(&name);
            self.facts.intrinsic_type_seeds.push(
                brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeSeedFact::direct(
                    slot,
                    name,
                    brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeKind::LanguageBuiltin,
                ),
            );
            if type_node.kind() == "function_type" {
                self.pending_function_types
                    .push((declaration, slot, type_node, scope));
            }
            return slot;
        }
        scala_callable_result_type_head(type_node)
            .and_then(|head| self.sites_by_node.get(&head.id()).copied())
            .and_then(|reference| {
                self.projected_slot(reference, BindingProjectionKind::TargetTypeIdentity)
            })
            .unwrap_or_else(|| {
                let type_site = self.add_site(type_node, ResolutionSiteKind::TypeReference, scope);
                self.gap(type_site, ResolutionGapKind::UnsupportedTypeSyntax);
                self.add_slot(type_site, ResolutionTypeSlotRole::TargetTypeIdentity)
            })
    }

    /// The runtime value slot a declaration's written type gives it. `role`
    /// is `Value` for a val or var and `Parameter` for a parameter. The slot
    /// takes its type in `finish_declared_value_types`, once every type
    /// reference is positioned. A declaration without a written type keeps a
    /// slot with no producer for inference to fill.
    fn add_declared_value_slot(
        &mut self,
        declaration: ResolutionSiteId,
        role: DeclarationTypeRole,
        type_node: Option<Node<'source>>,
    ) -> ResolutionTypeSlotId {
        let scope = self.facts.sites[declaration.index()].scope;
        self.add_declared_value_slot_in(declaration, role, type_node, scope)
    }

    /// `scope` is the scope that contains the written type; see
    /// [`Self::declared_type_identity_slot_in`].
    fn add_declared_value_slot_in(
        &mut self,
        declaration: ResolutionSiteId,
        role: DeclarationTypeRole,
        type_node: Option<Node<'source>>,
        scope: ResolutionScopeId,
    ) -> ResolutionTypeSlotId {
        let slot = self.add_slot(declaration, ResolutionTypeSlotRole::DeclaredValue);
        self.facts
            .declaration_type_slots
            .push(DeclarationTypeSlotFact {
                declaration,
                slot,
                role,
            });
        if let Some(type_node) = type_node {
            self.pending_declared_value_types
                .push((declaration, slot, type_node, scope));
        }
        slot
    }

    /// The innermost scope at or above `scope` whose range contains `node`.
    /// The compilation-unit scope spans the whole file, so the walk ends.
    fn scope_containing(&self, scope: ResolutionScopeId, node: Node<'source>) -> ResolutionScopeId {
        let mut current = scope;
        loop {
            let fact = self.scope(current);
            if fact.start_byte <= node.start_byte() && node.end_byte() <= fact.end_byte {
                return current;
            }
            current = fact
                .parent
                .expect("the compilation-unit scope contains every node");
        }
    }

    fn finish_declared_value_types(&mut self) {
        let mut explicit_functions = HashSet::default();
        for (declaration, output, type_node, scope) in
            std::mem::take(&mut self.pending_declared_value_types)
        {
            if type_node.kind() == "function_type" {
                explicit_functions.insert(output);
            }
            let input = self.declared_type_identity_slot_in(declaration, scope, type_node);
            crate::call_arguments::publish_jvm_declared_type_transfer(
                &mut self.facts,
                input,
                output,
                ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
            );
        }
        for (output, value, scope) in std::mem::take(&mut self.pending_initializers) {
            // A written function type owns its callable input and result shape.
            // Other annotations retain concrete initializer inference, including aliases.
            if explicit_functions.contains(&output) {
                continue;
            }
            let input = self.expression_slot(value, scope);
            self.facts
                .type_transfers
                .push(ResolutionTypeTransferFact::new(
                    input,
                    output,
                    ResolutionTypeTransferKind::Initialization,
                    LayerChange::NONE,
                    ResolutionTypeTransferValueTransform::Preserve,
                ));
        }
        for (output, value, scope) in std::mem::take(&mut self.pending_initializer_values) {
            let input = self.expression_slot(value, scope);
            self.facts
                .type_transfers
                .push(ResolutionTypeTransferFact::new(
                    input,
                    output,
                    ResolutionTypeTransferKind::Assignment,
                    LayerChange::NONE,
                    ResolutionTypeTransferValueTransform::Preserve,
                ));
        }
        for (alias, identity, target) in std::mem::take(&mut self.pending_type_aliases) {
            let input = self.declared_type_identity_slot(alias, target);
            if let Some(terminal) = scala_callable_result_type_head(target)
                && let Some(&reference) = self.sites_by_node.get(&terminal.id())
            {
                crate::implicit_supertype::publish_alias_supertype_name(&mut self.facts, reference);
            }
            self.facts
                .type_transfers
                .push(ResolutionTypeTransferFact::new(
                    input,
                    identity,
                    ResolutionTypeTransferKind::TypeAlias,
                    LayerChange::NONE,
                    ResolutionTypeTransferValueTransform::Preserve,
                ));
        }
    }

    /// Every write requires setter or update coverage (#20793).
    fn finish_write_conventions(&mut self, node: Node<'source>, scope: ResolutionScopeId) {
        let Some(left) = node.child_by_field_name("left").map(expression_target_node) else {
            return;
        };
        // Setter and update conventions apply their selected member to arguments.
        self.convention_boundary_gap(node, scope, "apply");
        match left.kind() {
            "identifier" | "operator_identifier" => {
                let spelling = node_text(left, self.source).trim();
                self.convention_boundary_gap(
                    node,
                    scope,
                    &format!("{}_=", scala_identifier_spelling(spelling)),
                );
            }
            "field_expression" => {
                let Some(field) = left.child_by_field_name("field") else {
                    return;
                };
                if field.is_missing()
                    || field.has_error()
                    || crate::recovered_name(field, self.source)
                {
                    return;
                }
                let spelling = node_text(field, self.source).trim();
                if spelling.is_empty() {
                    return;
                }
                self.convention_boundary_gap(
                    node,
                    scope,
                    &format!("{}_=", scala_identifier_spelling(spelling)),
                );
            }
            "prefix_expression" => {
                let mut cursor = left.walk();
                if let Some(operator) = left.children(&mut cursor).find(|child| !child.is_extra()) {
                    let name = match operator.kind() {
                        "!" => Some("unary_!"),
                        "~" => Some("unary_~"),
                        "-" => Some("unary_-"),
                        "+" => Some("unary_+"),
                        _ => None,
                    };
                    if let Some(name) = name {
                        self.convention_boundary_gap(operator, scope, &format!("{name}_="));
                    }
                }
            }
            "call_expression" => self.convention_boundary_gap(left, scope, "update"),
            _ => {}
        }
    }

    fn finish_writes(&mut self) {
        for (node, scope) in std::mem::take(&mut self.pending_writes) {
            if super::graph::syntax::is_infix_named_argument(node)
                && node.parent().is_some_and(|tuple| {
                    tuple.kind() == "tuple_expression"
                        && tuple.parent().is_some_and(|infix| {
                            infix.kind() == "infix_expression"
                                && infix.child_by_field_name("right") == Some(tuple)
                                && super::graph::syntax::infix_arguments(self.source, infix)
                                    .is_some_and(|arguments| arguments.named)
                        })
                })
            {
                continue;
            }
            self.finish_write_conventions(node, scope);
            let target = node.child_by_field_name("left").filter(|left| {
                matches!(left.kind(), "identifier" | "operator_identifier")
                    && !left.is_missing()
                    && !left.has_error()
            });
            let value = if node.kind() == "assignment_expression"
                && target.is_some()
                && let Some(right) = node.child_by_field_name("right")
            {
                self.expression_slot(right, scope)
            } else {
                // An assignment operator is a method application or a
                // read/modify/write operation, never a copy of its RHS.
                // An infix write already owns a call site and its receiver.
                // Keep mutation uncertainty off that supported receiver.
                let site =
                    self.add_site_distinct(node, ResolutionSiteKind::UnsupportedExpression, scope);
                self.gap(site, ResolutionGapKind::UnsupportedExpression);
                self.add_slot(site, ResolutionTypeSlotRole::ExpressionValue)
            };
            if let Some(target) = target {
                if let Some(target) = self.sites_by_node.get(&target.id()).copied() {
                    self.facts
                        .local_writes
                        .push(ResolutionLocalWriteFact { target, value });
                } else {
                    let site = self.facts.type_slots[value.index()].site;
                    self.gap(site, ResolutionGapKind::UnsupportedScopeOrBinder);
                }
            }
        }
    }

    fn finish_function_types(&mut self) {
        while let Some((declaration, owner, function, scope)) = self.pending_function_types.pop() {
            let mut types = Vec::new();
            if let Some(parameters) = function.child_by_field_name("parameter_types") {
                types.extend(non_comment_named_children(parameters));
            }
            let Some(result) = function
                .child_by_field_name("return_type")
                .filter(|node| !node.is_missing() && !node.has_error())
            else {
                self.facts.gaps.push(ResolutionGapFact::new(
                    self.facts.type_slots[owner.index()].site,
                    ResolutionGapKind::UnsupportedTypeSyntax,
                ));
                continue;
            };
            types.push(result);
            let arguments = types
                .into_iter()
                .map(|ty| self.declared_type_identity_slot_in(declaration, scope, ty))
                .collect::<Vec<_>>();
            let site = self.facts.type_slots[owner.index()].site;
            crate::call_arguments::publish_jvm_function_type_arguments(
                &mut self.facts,
                owner,
                site,
                &arguments,
            );
        }
    }

    fn finish_callable_result_types(&mut self, root: Node<'source>) {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
            if !matches!(
                node.kind(),
                "function_definition" | "function_declaration" | "given_definition"
            ) {
                continue;
            }
            let Some(callable) = self.declaration_sites.get(&node.id()).copied() else {
                continue;
            };
            let Some(return_type) = node.child_by_field_name("return_type") else {
                continue;
            };
            let input = self.declared_type_identity_slot(callable, return_type);
            let value_type = self.add_slot(callable, ResolutionTypeSlotRole::DeclaredValue);
            self.facts
                .declaration_type_slots
                .push(DeclarationTypeSlotFact {
                    declaration: callable,
                    slot: value_type,
                    role: DeclarationTypeRole::Return,
                });
            self.facts.type_transfers.push(ResolutionTypeTransferFact {
                input,
                output: value_type,
                kind: ResolutionTypeTransferKind::DeclaredType,
                change: LayerChange::NONE,
                value_transform: ResolutionTypeTransferValueTransform::ToRuntime {
                    addressable: false,
                },
            });
            // SLS 2.13 section 6.26.2 (Method Conversions, Evaluation): a
            // parameterless method of type => T evaluates to T at a bare use.
            // An empty parameter list, type parameters, or an extension receiver
            // instead needs application or type inference evidence.
            let mut parameter_cursor = node.walk();
            let has_parameter_list = node
                .children_by_field_name("parameters", &mut parameter_cursor)
                .any(|child| child.kind() == "parameters");
            if !has_parameter_list
                && type_parameter_count(node) == 0
                && enclosing_extension_definition(node).is_none()
            {
                let evaluated = self.add_slot(callable, ResolutionTypeSlotRole::DeclaredValue);
                self.facts
                    .declaration_type_slots
                    .push(DeclarationTypeSlotFact {
                        declaration: callable,
                        slot: evaluated,
                        role: DeclarationTypeRole::EvaluatedValue,
                    });
                self.facts.type_transfers.push(ResolutionTypeTransferFact {
                    input,
                    output: evaluated,
                    kind: ResolutionTypeTransferKind::DeclaredType,
                    change: LayerChange::NONE,
                    value_transform: ResolutionTypeTransferValueTransform::ToRuntime {
                        addressable: false,
                    },
                });
            }
            let signature = self
                .facts
                .callable_signatures
                .iter_mut()
                .find(|signature| signature.callable == callable)
                .expect("a Scala callable declaration has its signature row");
            assert!(
                signature.result_types.is_empty(),
                "a Scala callable starts without inferred result types"
            );
            signature.result_types.push(
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionCallableResultTypeFact {
                    ordinal: 0,
                    value_type,
                },
            );
        }
    }

    fn finish_shape_dependent_gaps(&mut self, root: Node<'source>) {
        let mut stack = vec![root];
        let mut type_declarations = Vec::new();
        let mut extensions = Vec::new();
        while let Some(node) = stack.pop() {
            let mut cursor = node.walk();
            let children = node.named_children(&mut cursor).collect::<Vec<_>>();
            stack.extend(children.iter().copied().rev());
            match node.kind() {
                "object_definition" | "trait_definition" | "class_definition"
                | "package_object" => {
                    if let Some(site) = self.declaration_sites.get(&node.id()).copied() {
                        type_declarations.push((node, site));
                    }
                }
                "extension_definition" => extensions.push(node),
                _ => {}
            }
        }

        for (node, site) in type_declarations {
            if node.kind() == "trait_definition" {
                // The source declaration and interface member names are stable.
                // Only the Scala 2.11 Trait$class implementation owner is
                // compiler-dependent, so keep that uncertainty on its JVM
                // aliases instead of blocking source routes through the trait.
                self.add_trait_jvm_aliases(node, site);
                continue;
            }
            if node.kind() == "class_definition" && has_case_modifier(node) {
                self.add_case_class_companion_aliases(node, site);
                if !scala_has_companion_object(node, self.source) {
                    let companion = self.synthesized_companions[&node.id()];
                    self.facts
                        .singleton_relations
                        .push(ResolutionSingletonRelationFact {
                            declaration: companion,
                            enclosing_type: Some(site),
                            kind: ResolutionSingletonRelationKind::Companion,
                        });
                }
            }
            if !matches!(node.kind(), "object_definition" | "package_object") {
                continue;
            }

            let companion = if node.kind() == "object_definition" {
                node.child_by_field_name("name").and_then(|name| {
                    node.parent().and_then(|parent| {
                        let mut cursor = parent.walk();
                        parent
                            .named_children(&mut cursor)
                            .filter(|sibling| {
                                sibling.id() != node.id()
                                    && matches!(
                                        sibling.kind(),
                                        "class_definition" | "trait_definition" | "enum_definition"
                                    )
                            })
                            .find(|sibling| {
                                declaration_name(*sibling).is_some_and(|sibling_name| {
                                    node_text(sibling_name, self.source)
                                        == node_text(name, self.source)
                                })
                            })
                            .and_then(|sibling| self.declaration_sites.get(&sibling.id()).copied())
                    })
                })
            } else {
                None
            };
            let enclosing_type = companion.or_else(|| {
                let owner = self.scope(self.facts.sites[site.index()].scope).owner?;
                matches!(
                    self.facts.sites[owner.index()].kind,
                    ResolutionSiteKind::TypeDeclaration
                )
                .then_some(owner)
            });
            self.facts
                .singleton_relations
                .push(ResolutionSingletonRelationFact {
                    declaration: site,
                    enclosing_type,
                    kind: if companion.is_some() {
                        ResolutionSingletonRelationKind::Companion
                    } else {
                        ResolutionSingletonRelationKind::Object
                    },
                });

            if node.kind() == "package_object" {
                let package_scope = self
                    .package_objects
                    .iter()
                    .find_map(|(package_object, scope)| (*package_object == site).then_some(*scope))
                    .expect("package object has a package scope");
                self.add_package_object_module_alias(site, package_scope);
            } else if node.kind() == "object_definition"
                && let Some(name) = declaration_name(node)
                && matches!(
                    self.scope(self.facts.sites[site.index()].scope).kind,
                    ResolutionScopeKind::CompilationUnit | ResolutionScopeKind::Package
                )
            {
                let scope = self.facts.sites[site.index()].scope;
                if !self.add_object_module_alias(site, name, scope) {
                    {
                        let classified_route = ResolutionRouteGap::UnknownAlias {
                            owner: ResolutionRouteOwner::Declaration(site),
                            binary_owner: self
                                .binary_owner_prefix(self.facts.sites[site.index()].scope),
                            name: Some(self.intern_synthetic("MODULE$")),
                            kind: Some(ResolutionJvmAliasKind::SingletonInstance),
                        };
                        self.facts.add_route_gap(site, classified_route);
                    };
                }
            } else if node.kind() == "object_definition"
                && let Some(name) = declaration_name(node)
                && self.scope(self.facts.sites[site.index()].scope).kind
                    == ResolutionScopeKind::TypeBody
            {
                let scope = self.facts.sites[site.index()].scope;
                if !self.add_object_module_alias(site, name, scope) {
                    {
                        let classified_route = ResolutionRouteGap::UnknownAlias {
                            owner: ResolutionRouteOwner::Declaration(site),
                            binary_owner: self
                                .binary_owner_prefix(self.facts.sites[site.index()].scope),
                            name: Some(self.intern_synthetic("MODULE$")),
                            kind: Some(ResolutionJvmAliasKind::SingletonInstance),
                        };
                        self.facts.add_route_gap(site, classified_route);
                    };
                }
            } else if node.kind() == "object_definition" {
                {
                    let classified_route = ResolutionRouteGap::UnknownAlias {
                        owner: ResolutionRouteOwner::Declaration(site),
                        binary_owner: self
                            .binary_owner_prefix(self.facts.sites[site.index()].scope),
                        name: Some(self.intern_synthetic("MODULE$")),
                        kind: Some(ResolutionJvmAliasKind::SingletonInstance),
                    };
                    self.facts.add_route_gap(site, classified_route);
                };
            }
        }

        for extension in extensions {
            self.lower_extension_receivers(extension);
        }

        self.finish_exports(root);
    }

    fn add_object_module_alias(
        &mut self,
        declaration: ResolutionSiteId,
        name: Node<'source>,
        scope: ResolutionScopeId,
    ) -> bool {
        let Some(owner_segments) = self.jvm_type_owner_segments(scope, name, "$") else {
            return false;
        };
        let member_name = self.intern_synthetic("MODULE$");
        let alias = ResolutionJvmAliasId::try_from_index(self.facts.jvm_aliases.len())
            .expect("Scala JVM alias count fits u32");
        self.facts.jvm_aliases.push(ResolutionJvmAliasFact {
            id: alias,
            declaration,
            member_name,
            kind: ResolutionJvmAliasKind::SingletonInstance,
            is_static: true,
            parameter_count: 0,
            status: ResolutionJvmAliasStatus::CompilerModeDependent,
        });
        self.facts
            .jvm_alias_owner_segments
            .extend(
                owner_segments
                    .into_iter()
                    .enumerate()
                    .map(|(ordinal, name)| ResolutionJvmAliasOwnerSegmentFact {
                        alias,
                        ordinal: u32::try_from(ordinal).expect("Scala JVM owner path fits u32"),
                        name,
                    }),
            );
        // The source declaration route is complete through its root exports
        // and singleton relation. Compiler-mode uncertainty remains on this
        // alias status, where selected JVM composition keeps it open.
        true
    }

    fn finish_exports(&mut self, root: Node<'source>) {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            let mut cursor = node.walk();
            let children = node.named_children(&mut cursor).collect::<Vec<_>>();
            stack.extend(children.iter().copied().rev());
            if node.kind() != "export_declaration" {
                continue;
            }
            if node.has_error() {
                self.unsupported_export(node);
                continue;
            }

            let Some(scope) = self.enclosing_resolution_scope(node) else {
                self.unsupported_export(node);
                continue;
            };
            let scope_fact = self.scope(scope);
            if scope_fact.kind != ResolutionScopeKind::TypeBody {
                self.unsupported_export(node);
                continue;
            }
            let Some(exporter) = scope_fact.owner else {
                self.unsupported_export(node);
                continue;
            };
            let Some(export) = scala_export_info_from_node(node, self.source) else {
                self.unsupported_export(node);
                continue;
            };
            let Some(source_owner) = self.resolve_export_owner(scope, &export.owner_path) else {
                self.unsupported_export(node);
                continue;
            };
            let selector_nodes = scala_export_selector_nodes(node);
            if selector_nodes.len() != export.selectors.len() {
                self.unsupported_export(node);
                continue;
            }
            // The owner path as written, built into a typed reference chain
            // once and only when an exported type needs its identity.
            let mut owner_path_nodes = {
                let mut cursor = node.walk();
                node.children_by_field_name("path", &mut cursor)
                    .filter(Node::is_named)
                    .collect::<Vec<_>>()
            };
            owner_path_nodes.truncate(export.owner_path.len());
            let mut owner_chain = None;
            let named_sources = export
                .selectors
                .iter()
                .filter_map(|selector| match selector {
                    brokk_bifrost_core::analyzer::model::ScalaExportSelector::Named {
                        source_name,
                        ..
                    } => Some(source_name.as_str()),
                    brokk_bifrost_core::analyzer::model::ScalaExportSelector::Wildcard
                    | brokk_bifrost_core::analyzer::model::ScalaExportSelector::GivenWildcard => {
                        None
                    }
                })
                .collect::<HashSet<_>>();
            let mut complete = true;
            let mut published = false;
            // A forwarded term is reachable through its JVM spelling only. No
            // lexical or qualified binder names it, so lookups of it must stay
            // open instead of reporting an absent member.
            let mut term_open = false;
            for (selector, selector_node) in export.selectors.iter().zip(selector_nodes) {
                match selector {
                    brokk_bifrost_core::analyzer::model::ScalaExportSelector::Named {
                        visible_name: None,
                        ..
                    } => {}
                    brokk_bifrost_core::analyzer::model::ScalaExportSelector::Named {
                        source_name,
                        visible_name: Some(visible_name),
                    } => {
                        let members = self.export_members_named(source_owner, source_name);
                        if members.is_empty() {
                            complete = false;
                            continue;
                        }
                        for member in members.iter().copied() {
                            let type_member = matches!(
                                self.facts.sites[member.index()].kind,
                                ResolutionSiteKind::TypeDeclaration
                                    | ResolutionSiteKind::TypeAliasDeclaration
                            );
                            if type_member {
                                if members.len() == 1
                                    && self.publish_export_type_alias(
                                        ExportedType {
                                            member,
                                            exporter,
                                            scope,
                                            owner_path: &owner_path_nodes,
                                            owner_chain: &mut owner_chain,
                                        },
                                        selector_node,
                                        source_name,
                                        visible_name,
                                    )
                                {
                                    published = true;
                                } else {
                                    complete = false;
                                }
                            } else if self.publish_export_jvm_alias(member, exporter, visible_name)
                            {
                                published = true;
                                term_open = true;
                            } else {
                                complete = false;
                            }
                        }
                    }
                    brokk_bifrost_core::analyzer::model::ScalaExportSelector::Wildcard => {
                        // Members the owner inherits are exported too, and
                        // this producer sees only the owner's own members.
                        if self
                            .facts
                            .supertypes
                            .iter()
                            .any(|supertype| supertype.subtype == source_owner)
                        {
                            complete = false;
                        }
                        for member in self.export_members(source_owner) {
                            let Some(source_name) =
                                self.declaration_spelling(member).map(str::to_owned)
                            else {
                                complete = false;
                                continue;
                            };
                            if named_sources.contains(source_name.as_str()) {
                                continue;
                            }
                            let type_member = matches!(
                                self.facts.sites[member.index()].kind,
                                ResolutionSiteKind::TypeDeclaration
                                    | ResolutionSiteKind::TypeAliasDeclaration
                            );
                            let published_member = if type_member {
                                self.publish_export_type_alias(
                                    ExportedType {
                                        member,
                                        exporter,
                                        scope,
                                        owner_path: &owner_path_nodes,
                                        owner_chain: &mut owner_chain,
                                    },
                                    selector_node,
                                    &source_name,
                                    &source_name,
                                )
                            } else {
                                term_open = true;
                                self.publish_export_jvm_alias(member, exporter, &source_name)
                            };
                            if published_member {
                                published = true;
                            } else {
                                complete = false;
                            }
                        }
                    }
                    brokk_bifrost_core::analyzer::model::ScalaExportSelector::GivenWildcard => {
                        complete = false;
                    }
                }
            }
            if !complete || !published || term_open {
                self.unsupported_export(node);
            }
        }
    }

    fn enclosing_resolution_scope(&self, node: Node<'source>) -> Option<ResolutionScopeId> {
        let mut current = Some(node);
        while let Some(candidate) = current {
            if let Some(scope) = self.scopes_by_node.get(&candidate.id()) {
                return Some(*scope);
            }
            current = candidate.parent();
        }
        None
    }

    /// An export clause whose members are not all published leaves the
    /// exporting type's member set open, the same incompleteness an
    /// unresolved supertype leaves. Direct members still outrank that branch,
    /// so only lookups the exports could have answered stay incomplete. An
    /// export outside a type body has no member set to hold open.
    fn unsupported_export(&mut self, node: Node<'source>) {
        let scope = self
            .enclosing_resolution_scope(node)
            .unwrap_or(self.root_scope);
        let scope_fact = self.scope(scope);
        if scope_fact.kind == ResolutionScopeKind::TypeBody
            && let Some(exporter) = scope_fact.owner
        {
            self.gap(exporter, ResolutionGapKind::UnsupportedHierarchyTraversal);
            return;
        }
        let site = self.add_site(node, ResolutionSiteKind::UnsupportedRoute, scope);
        let names = scala_export_info_from_node(node, self.source).map(|export| {
            export.selectors.into_iter().filter_map(|selector| match selector {
                brokk_bifrost_core::analyzer::model::ScalaExportSelector::Named { visible_name, .. } => visible_name.map(Some),
                brokk_bifrost_core::analyzer::model::ScalaExportSelector::Wildcard
                | brokk_bifrost_core::analyzer::model::ScalaExportSelector::GivenWildcard => Some(None),
            }).collect::<Vec<_>>()
        }).unwrap_or_else(|| vec![None]);
        for name in names {
            let name = name.as_deref().and_then(|name| self.intern_name(name));
            self.facts.add_route_gap(
                site,
                ResolutionRouteGap::UnknownBinder {
                    scope,
                    name,
                    namespace: None,
                    may_publish: true,
                },
            );
        }
        self.facts
            .reference_enumeration_gaps
            .push(ResolutionReferenceEnumerationGapFact {
                site,
                kind: ResolutionGapKind::UnsupportedRoute,
            });
    }

    /// Resolve the stable path of an export clause to a singleton declared in
    /// this file. The first segment follows Scala's lexical rule: the nearest
    /// enclosing scope that declares an object of that name wins. Later
    /// segments are members of the previous object. A path that starts at an
    /// import, a value or another file names an owner this producer cannot
    /// see, so the caller holds the member set open.
    fn resolve_export_owner(
        &self,
        mut scope: ResolutionScopeId,
        path: &[String],
    ) -> Option<ResolutionSiteId> {
        let (first, rest) = path.split_first()?;
        let mut owner = loop {
            let mut candidates = self
                .facts
                .sites
                .iter()
                .filter(|site| site.scope == scope && self.is_singleton_declaration(site.id))
                .map(|site| site.id)
                .filter(|site| self.declaration_spelling(*site) == Some(first.as_str()))
                .collect::<Vec<_>>();
            candidates.sort_unstable();
            candidates.dedup();
            match candidates.as_slice() {
                [] => scope = self.scope(scope).parent?,
                [found] => break *found,
                _ => return None,
            }
        };
        for segment in rest {
            let mut candidates = self
                .export_members_named(owner, segment)
                .into_iter()
                .filter(|member| self.is_singleton_declaration(*member))
                .collect::<Vec<_>>();
            candidates.sort_unstable();
            candidates.dedup();
            let [next] = candidates.as_slice() else {
                return None;
            };
            owner = *next;
        }
        Some(owner)
    }

    fn is_singleton_declaration(&self, site: ResolutionSiteId) -> bool {
        self.facts.sites[site.index()].kind == ResolutionSiteKind::TypeDeclaration
            && self.facts.singleton_relations.iter().any(|relation| {
                relation.declaration == site
                    && matches!(
                        relation.kind,
                        ResolutionSingletonRelationKind::Object
                            | ResolutionSingletonRelationKind::Companion
                    )
            })
    }

    fn export_members(&self, owner: ResolutionSiteId) -> Vec<ResolutionSiteId> {
        let mut members = self
            .facts
            .member_owners
            .iter()
            .filter(|relation| relation.owner == owner)
            .map(|relation| relation.member)
            .collect::<Vec<_>>();
        members.sort_unstable();
        members.dedup();
        members
    }

    fn export_members_named(&self, owner: ResolutionSiteId, name: &str) -> Vec<ResolutionSiteId> {
        self.export_members(owner)
            .into_iter()
            .filter(|member| self.declaration_spelling(*member) == Some(name))
            .collect()
    }

    fn declaration_spelling(&self, declaration: ResolutionSiteId) -> Option<&str> {
        self.facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.site == declaration
                    && identifier.role == ResolutionIdentifierRole::Declaration
            })
            .map(|identifier| self.facts.names[identifier.name.index()].spelling.as_str())
    }

    /// Export `exported.member` under `visible_name`. The alias takes the type
    /// identity of its target through a reference to it, written as the export
    /// path qualified by the member's own name, exactly as a qualified type
    /// path in source would be.
    fn publish_export_type_alias(
        &mut self,
        exported: ExportedType<'_, 'source>,
        syntax: Node<'source>,
        source_name: &str,
        visible_name: &str,
    ) -> bool {
        let ExportedType {
            member: target,
            exporter,
            scope,
            owner_path,
            owner_chain,
        } = exported;
        if !matches!(
            self.facts.sites[target.index()].kind,
            ResolutionSiteKind::TypeDeclaration | ResolutionSiteKind::TypeAliasDeclaration
        ) || self.is_singleton_declaration(target)
        {
            return false;
        }
        let Some(source_declaration) = self
            .declaration_sources
            .iter()
            .find_map(|(site, source)| (*site == target).then_some(*source))
        else {
            return false;
        };
        let Some(target_member) = self
            .facts
            .member_owners
            .iter()
            .find(|relation| relation.member == target)
            .copied()
        else {
            return false;
        };
        let owner_slot = match *owner_chain {
            Some(slot) => slot,
            None => {
                let slot = self.lower_export_owner_chain(owner_path, scope, exporter);
                *owner_chain = Some(slot);
                slot
            }
        };
        let Some(name) = self.intern_name(visible_name) else {
            return false;
        };
        let target_identity =
            self.lower_exported_member_reference(syntax, source_name, scope, exporter, owner_slot);
        let alias = self.add_site_distinct(syntax, ResolutionSiteKind::TypeAliasDeclaration, scope);
        self.facts.identifiers.push(PositionedIdentifierFact {
            site: alias,
            name,
            role: ResolutionIdentifierRole::Declaration,
            namespace: ResolutionNamespace::Type,
            qualifier: None,
        });
        self.facts.binders.push(ResolutionBinderFact {
            declaration: alias,
            scope,
            kind: ResolutionBinderKind::Type,
            hoisting: HoistingClass::ScopeWide,
            activation_start: self.scope(scope).start_byte,
            activation_end: self.scope(scope).end_byte,
        });
        // The alias is a member of the exporter with the shape its target has
        // in the owner it was written in, so qualifiers reach it the same way.
        self.facts.member_owners.push(ResolutionMemberOwnerFact {
            member: alias,
            owner: exporter,
            kind: ResolutionMemberKind::AssociatedType,
            ..target_member
        });
        let identity = self.add_slot(alias, ResolutionTypeSlotRole::TargetTypeIdentity);
        self.facts
            .declaration_type_slots
            .push(DeclarationTypeSlotFact {
                declaration: alias,
                slot: identity,
                role: DeclarationTypeRole::Identity,
            });
        self.facts.type_transfers.push(ResolutionTypeTransferFact {
            input: target_identity,
            output: identity,
            kind: ResolutionTypeTransferKind::TypeAlias,
            change: LayerChange::NONE,
            value_transform: ResolutionTypeTransferValueTransform::Preserve,
        });
        self.declaration_sources.push((alias, source_declaration));
        let visibility = self
            .facts
            .declaration_visibilities
            .iter()
            .find(|visibility| visibility.declaration == target)
            .map(|visibility| visibility.visibility)
            .unwrap_or(DeclaredVisibility::Unknown);
        self.facts.visibility_eligibilities.push(
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionVisibilityEligibilityFact {
                declaration: alias,
            },
        );
        self.facts
            .declaration_visibilities
            .push(ResolutionDeclarationVisibilityFact {
                declaration: alias,
                visibility,
            });
        if visibility != DeclaredVisibility::Public {
            self.gap(alias, ResolutionGapKind::UnsupportedVisibility);
        }
        true
    }

    /// The typed chain an export path spells: its first segment is an
    /// ordinary Type reference in the exporter's body, and every later segment
    /// a member reference qualified by the segment before it. The returned
    /// slot is the identity of the exported owner. The path names a singleton
    /// declared in this file (`resolve_export_owner`), so no package reading
    /// of it exists and the chain carries no ambiguity gap.
    fn lower_export_owner_chain(
        &mut self,
        path: &[Node<'source>],
        scope: ResolutionScopeId,
        exporter: ResolutionSiteId,
    ) -> ResolutionTypeSlotId {
        let mut qualifier = None;
        for segment in path {
            // Every segment names a singleton, which is a term.
            let kind = if qualifier.is_some() {
                ResolutionSiteKind::MemberReference
            } else {
                ResolutionSiteKind::ValueReference
            };
            let site = self.add_site(*segment, kind, scope);
            self.identifier(
                site,
                *segment,
                ResolutionIdentifierRole::Reference,
                ResolutionNamespace::TypeOrValue,
                qualifier,
            );
            let output = self.reference_identity_slot(
                site,
                Some(exporter),
                ResolutionNamespace::TypeOrValue,
            );
            qualifier = Some(output);
        }
        qualifier.expect("an export has an owner path")
    }

    /// A reference, qualified by the exported owner, to the member an export
    /// selector names. Its identity slot feeds the alias the export declares.
    fn lower_exported_member_reference(
        &mut self,
        selector: Node<'source>,
        source_name: &str,
        scope: ResolutionScopeId,
        exporter: ResolutionSiteId,
        owner: ResolutionTypeSlotId,
    ) -> ResolutionTypeSlotId {
        let site = self.add_site_distinct(selector, ResolutionSiteKind::MemberReference, scope);
        let name = self.intern_synthetic(source_name);
        self.facts.identifiers.push(PositionedIdentifierFact {
            site,
            name,
            role: ResolutionIdentifierRole::Reference,
            namespace: ResolutionNamespace::Type,
            qualifier: Some(owner),
        });
        self.reference_identity_slot(site, Some(exporter), ResolutionNamespace::Type)
    }

    /// The slot a reference projects, with the reference owned by the
    /// declaration it is written in.
    fn reference_identity_slot(
        &mut self,
        site: ResolutionSiteId,
        owner: Option<ResolutionSiteId>,
        namespace: ResolutionNamespace,
    ) -> ResolutionTypeSlotId {
        self.facts
            .reference_owners
            .push(ResolutionReferenceOwnerFact {
                reference: site,
                owner: self.declaration_owner(owner),
            });
        self.projected_identity_slot(site, namespace)
    }

    /// The slot a reference projects. A Type reference projects the identity
    /// of the type it names. A term path segment may name a type object or a
    /// value, so it projects either and a qualified member continues from
    /// whichever it is. A Value reference projects the declared type of the
    /// value it reads.
    fn projected_identity_slot(
        &mut self,
        site: ResolutionSiteId,
        namespace: ResolutionNamespace,
    ) -> ResolutionTypeSlotId {
        let (role, kind) = match namespace {
            ResolutionNamespace::Type => (
                ResolutionTypeSlotRole::TargetTypeIdentity,
                BindingProjectionKind::TargetTypeIdentity,
            ),
            ResolutionNamespace::Value => (
                ResolutionTypeSlotRole::ExpressionValue,
                BindingProjectionKind::TargetDeclaredValueType,
            ),
            ResolutionNamespace::TypeOrValue => (
                ResolutionTypeSlotRole::ExpressionValue,
                BindingProjectionKind::TargetTypeOrDeclaredValueType,
            ),
            _ => unreachable!("a reference that projects a type or value has such a namespace"),
        };
        let output = self.add_slot(site, role);
        self.facts.binding_projections.push(BindingProjectionFact {
            reference: site,
            output,
            kind,
        });
        output
    }

    fn publish_export_jvm_alias(
        &mut self,
        target: ResolutionSiteId,
        exporter: ResolutionSiteId,
        visible_name: &str,
    ) -> bool {
        let Some(exporter_node) = self.declaration_nodes.get(&exporter).copied() else {
            return false;
        };
        let Some(exporter_name) = declaration_name(exporter_node) else {
            return false;
        };
        let suffix = if exporter_node.kind() == "object_definition" {
            "$"
        } else {
            ""
        };
        let Some(owner_segments) = self.jvm_type_owner_segments(
            self.facts.sites[exporter.index()].scope,
            exporter_name,
            suffix,
        ) else {
            return false;
        };
        let Some(target_node) = self.declaration_nodes.get(&target).copied() else {
            return false;
        };
        let Some(member_name) = self.intern_name(&scala_jvm_member_name(visible_name)) else {
            return false;
        };
        match target_node.kind() {
            "function_definition" | "function_declaration" | "given_definition" => {
                self.add_jvm_alias(
                    target,
                    member_name,
                    ResolutionJvmAliasKind::Method,
                    false,
                    scala_callable_parameter_count(target_node),
                    ResolutionJvmAliasStatus::SourceProven,
                    owner_segments,
                );
                true
            }
            "val_definition" | "var_definition" | "val_declaration" | "var_declaration" => {
                self.add_jvm_alias(
                    target,
                    member_name,
                    ResolutionJvmAliasKind::Getter,
                    false,
                    0,
                    ResolutionJvmAliasStatus::SourceProven,
                    owner_segments.clone(),
                );
                if matches!(target_node.kind(), "var_definition" | "var_declaration") {
                    let setter_name = self.intern_synthetic(&format!("{visible_name}_$eq"));
                    self.add_jvm_alias(
                        target,
                        setter_name,
                        ResolutionJvmAliasKind::Setter,
                        false,
                        1,
                        ResolutionJvmAliasStatus::SourceProven,
                        owner_segments,
                    );
                }
                true
            }
            _ => false,
        }
    }

    fn add_package_object_module_alias(
        &mut self,
        declaration: ResolutionSiteId,
        package_scope: ResolutionScopeId,
    ) {
        assert!(
            self.facts
                .packages
                .iter()
                .any(|package| package.root_scope == package_scope)
        );
        let mut segments = self
            .facts
            .package_segments
            .iter()
            .filter(|segment| segment.root_scope == package_scope)
            .map(|segment| (segment.ordinal, segment.name))
            .collect::<Vec<_>>();
        segments.sort_unstable_by_key(|(ordinal, _)| *ordinal);
        let mut owner_segments = segments
            .into_iter()
            .map(|(_, name)| name)
            .collect::<Vec<_>>();
        owner_segments.push(self.intern_synthetic("package$"));
        let member_name = self.intern_synthetic("MODULE$");
        self.add_jvm_alias(
            declaration,
            member_name,
            ResolutionJvmAliasKind::SingletonInstance,
            true,
            0,
            ResolutionJvmAliasStatus::CompilerModeDependent,
            owner_segments,
        );
    }

    fn add_trait_jvm_aliases(&mut self, node: Node<'source>, declaration: ResolutionSiteId) {
        let name = declaration_name(node).expect("named Scala trait declaration");
        let scope = self.facts.sites[declaration.index()].scope;
        let Some(interface_owner) = self.jvm_type_owner_segments(scope, name, "") else {
            return;
        };
        let Some(legacy_owner) = self.jvm_type_owner_segments(scope, name, "$class") else {
            return;
        };
        let mut members = Vec::new();
        let mut stack = vec![node];
        while let Some(member_node) = stack.pop() {
            let is_callable = matches!(
                member_node.kind(),
                "function_definition" | "function_declaration"
            );
            let value_declaration = scala_enclosing_value_declaration(member_node);
            let is_field_declaration = value_declaration.is_some();
            if (is_callable || is_field_declaration)
                && let Some(member) = self
                    .declaration_sites
                    .get(&member_node.id())
                    .or_else(|| self.sites_by_node.get(&member_node.id()))
                    .copied()
                && self.facts.member_owners.iter().any(|owner| {
                    owner.member == member
                        && owner.owner == declaration
                        && owner.kind
                            == if is_callable {
                                ResolutionMemberKind::Method
                            } else {
                                ResolutionMemberKind::Field
                            }
                })
            {
                let member_name = if is_callable || member_node.kind().ends_with("declaration") {
                    declaration_name(member_node)
                        .expect("Scala trait member declaration has a name")
                } else if is_field_declaration
                    && matches!(
                        member_node.kind(),
                        "val_definition" | "var_definition" | "val_declaration" | "var_declaration"
                    )
                {
                    declaration_name(member_node).expect("Scala trait field declaration has a name")
                } else {
                    member_node
                };
                let encoded_name = scala_jvm_member_name(node_text(member_name, self.source));
                let has_body = member_node.child_by_field_name("body").is_some();
                let parameter_count = if is_callable {
                    scala_callable_parameter_count(member_node)
                } else {
                    0
                };
                members.push((
                    member,
                    encoded_name,
                    is_callable,
                    value_declaration.is_some_and(|declaration| {
                        matches!(declaration.kind(), "var_definition" | "var_declaration")
                    }),
                    has_body,
                    value_declaration.is_some_and(|declaration| {
                        matches!(declaration.kind(), "val_definition" | "var_definition")
                    }),
                    parameter_count,
                ));
            }
            let mut cursor = member_node.walk();
            stack.extend(member_node.named_children(&mut cursor));
        }

        let mut has_initializers = false;
        for (
            member,
            member_name,
            is_callable,
            is_var,
            has_body,
            has_initializer,
            parameter_count,
        ) in members
        {
            let name = self.intern_synthetic(&member_name);
            if is_callable {
                self.add_jvm_alias(
                    member,
                    name,
                    ResolutionJvmAliasKind::Method,
                    false,
                    parameter_count,
                    ResolutionJvmAliasStatus::SourceProven,
                    interface_owner.clone(),
                );
                if has_body {
                    self.add_jvm_alias(
                        member,
                        name,
                        ResolutionJvmAliasKind::Method,
                        true,
                        parameter_count
                            .checked_add(1)
                            .expect("Scala trait receiver fits JVM parameter count"),
                        ResolutionJvmAliasStatus::CompilerModeDependent,
                        legacy_owner.clone(),
                    );
                }
            } else {
                self.add_jvm_alias(
                    member,
                    name,
                    ResolutionJvmAliasKind::Getter,
                    false,
                    0,
                    ResolutionJvmAliasStatus::SourceProven,
                    interface_owner.clone(),
                );
                if is_var {
                    let setter_name = self.intern_synthetic(&format!("{member_name}_$eq"));
                    self.add_jvm_alias(
                        member,
                        setter_name,
                        ResolutionJvmAliasKind::Setter,
                        false,
                        1,
                        ResolutionJvmAliasStatus::SourceProven,
                        interface_owner.clone(),
                    );
                }
                has_initializers |= has_initializer;
            }
        }
        if has_initializers {
            let initializer = self.intern_synthetic("$init$");
            self.add_jvm_alias(
                declaration,
                initializer,
                ResolutionJvmAliasKind::Method,
                true,
                1,
                ResolutionJvmAliasStatus::CompilerModeDependent,
                legacy_owner,
            );
        }
    }

    /// The JVM spellings of the companion's `apply` and `unapply`, projected back to
    /// the members published for the case class.
    fn add_case_class_companion_aliases(
        &mut self,
        node: Node<'source>,
        declaration: ResolutionSiteId,
    ) {
        let Some(&(apply, unapply)) = self.case_class_members.get(&node.id()) else {
            return;
        };
        let name = declaration_name(node).expect("named Scala case class declaration");
        let scope = self.facts.sites[declaration.index()].scope;
        let Some(owner_segments) = self.jvm_type_owner_segments(scope, name, "$") else {
            for (member, spelling) in [
                (apply, "apply"),
                (
                    unapply,
                    if scala_case_class_has_repeated_parameter(node) {
                        "unapplySeq"
                    } else {
                        "unapply"
                    },
                ),
            ] {
                if let Some(member) = member {
                    let name = self.intern_synthetic(spelling);
                    self.facts.add_route_gap(
                        member,
                        ResolutionRouteGap::UnknownAlias {
                            owner: ResolutionRouteOwner::Declaration(declaration),
                            binary_owner: self.binary_owner_prefix(scope),
                            name: Some(name),
                            kind: Some(ResolutionJvmAliasKind::Method),
                        },
                    );
                }
            }
            return;
        };
        if let Some(apply) = apply {
            let apply_name = self.intern_synthetic("apply");
            self.add_jvm_alias(
                apply,
                apply_name,
                ResolutionJvmAliasKind::Method,
                false,
                scala_case_class_parameter_count(node),
                ResolutionJvmAliasStatus::CompilerModeDependent,
                owner_segments.clone(),
            );
        }
        if let Some(unapply) = unapply {
            let unapply_name =
                self.intern_synthetic(if scala_case_class_has_repeated_parameter(node) {
                    "unapplySeq"
                } else {
                    "unapply"
                });
            self.add_jvm_alias(
                unapply,
                unapply_name,
                ResolutionJvmAliasKind::Method,
                false,
                1,
                ResolutionJvmAliasStatus::CompilerModeDependent,
                owner_segments,
            );
        }
    }

    fn jvm_type_owner_segments(
        &mut self,
        scope: ResolutionScopeId,
        name: Node<'source>,
        suffix: &str,
    ) -> Option<Vec<ResolutionNameId>> {
        if !matches!(
            self.scope(scope).kind,
            ResolutionScopeKind::CompilationUnit
                | ResolutionScopeKind::Package
                | ResolutionScopeKind::TypeBody
        ) {
            return None;
        }
        let package_root_scope = self.package_scope_for(scope);
        assert!(
            self.facts
                .packages
                .iter()
                .any(|package| package.root_scope == package_root_scope)
        );
        let mut owner_names = Vec::new();
        let mut owner = self.scope(scope).owner;
        while let Some(owner_site) = owner {
            match self.facts.sites[owner_site.index()].kind {
                ResolutionSiteKind::TypeDeclaration => {}
                ResolutionSiteKind::PackageDeclaration => break,
                _ => return None,
            }
            let owner_name = self.facts.identifiers.iter().find_map(|identifier| {
                (identifier.site == owner_site
                    && identifier.role == ResolutionIdentifierRole::Declaration)
                    .then(|| self.facts.names[identifier.name.index()].spelling.clone())
            })?;
            owner_names.push(scala_identifier_spelling(&owner_name).to_owned());
            owner = self.scope(self.facts.sites[owner_site.index()].scope).owner;
        }
        owner_names.reverse();
        owner_names.push(scala_identifier_spelling(node_text(name, self.source)).to_owned());
        let binary_name = self.intern_synthetic(&format!("{}{}", owner_names.join("$"), suffix));
        let mut segments = self
            .facts
            .package_segments
            .iter()
            .filter(|segment| segment.root_scope == package_root_scope)
            .map(|segment| (segment.ordinal, segment.name))
            .collect::<Vec<_>>();
        segments.sort_unstable_by_key(|(ordinal, _)| *ordinal);
        let mut owner_segments = segments
            .into_iter()
            .map(|(_, name)| name)
            .collect::<Vec<_>>();
        owner_segments.push(binary_name);
        Some(owner_segments)
    }

    #[allow(clippy::too_many_arguments)]
    fn add_jvm_alias(
        &mut self,
        declaration: ResolutionSiteId,
        member_name: ResolutionNameId,
        kind: ResolutionJvmAliasKind,
        is_static: bool,
        parameter_count: u32,
        status: ResolutionJvmAliasStatus,
        owner_segments: Vec<ResolutionNameId>,
    ) {
        let alias = ResolutionJvmAliasId::try_from_index(self.facts.jvm_aliases.len())
            .expect("Scala JVM alias count fits u32");
        self.facts.jvm_aliases.push(ResolutionJvmAliasFact {
            id: alias,
            declaration,
            member_name,
            kind,
            is_static,
            parameter_count,
            status,
        });
        self.facts
            .jvm_alias_owner_segments
            .extend(
                owner_segments
                    .into_iter()
                    .enumerate()
                    .map(|(ordinal, name)| ResolutionJvmAliasOwnerSegmentFact {
                        alias,
                        ordinal: u32::try_from(ordinal).expect("Scala JVM owner path fits u32"),
                        name,
                    }),
            );
    }

    /// Name the direct methods whose receiver contract is missing. Local
    /// functions inside those methods keep their independent binder identity.
    fn extension_route_binders(
        &self,
        extension: Node<'source>,
    ) -> Vec<(ResolutionScopeId, Option<ResolutionNameId>)> {
        self.facts
            .identifiers
            .iter()
            .filter_map(|identifier| {
                let site = self.facts.sites[identifier.site.index()];
                if identifier.role != ResolutionIdentifierRole::Declaration
                    || identifier.namespace != ResolutionNamespace::Callable
                    || site.start_byte < extension.start_byte()
                    || site.end_byte > extension.end_byte()
                {
                    return None;
                }
                let node = *self.declaration_nodes.get(&identifier.site)?;
                if !matches!(node.kind(), "function_definition" | "function_declaration") {
                    return None;
                }
                let enclosing_callable = node
                    .parent()
                    .and_then(|parent| nearest_ancestor(parent, "function_definition"));
                if enclosing_callable.is_some_and(|owner| {
                    extension.start_byte() <= owner.start_byte()
                        && owner.end_byte() <= extension.end_byte()
                }) {
                    return None;
                }
                Some((site.scope, Some(identifier.name)))
            })
            .collect()
    }

    fn lower_extension_receivers(&mut self, extension: Node<'source>) {
        let Some(&extension_scope) = self.scopes_by_node.get(&extension.id()) else {
            // Recovery left the extension where the scope walk does not enter.
            let site = self.add_site(
                extension,
                ResolutionSiteKind::UnsupportedDeclaration,
                self.root_scope,
            );
            self.gap(site, ResolutionGapKind::MalformedSyntax);
            return;
        };
        let binding_scope = self
            .scope(extension_scope)
            .parent
            .expect("extension has an enclosing binding scope");
        if nearest_ancestor(extension, "given_definition").is_some() {
            // Native facts do not yet model given discovery or given imports.
            // Keep the named omission visible in the enclosing scope, without
            // exporting an ordinary callable as a substitute for that search.
            let scope = binding_scope;
            let mut stack = vec![extension];
            while let Some(node) = stack.pop() {
                if node.id() != extension.id()
                    && matches!(node.kind(), "function_definition" | "function_declaration")
                {
                    if let Some(name) = declaration_name(node) {
                        let site = self.add_site_distinct(
                            node,
                            ResolutionSiteKind::UnsupportedDeclaration,
                            scope,
                        );
                        self.identifier(
                            site,
                            name,
                            ResolutionIdentifierRole::Declaration,
                            ResolutionNamespace::Callable,
                            None,
                        );
                        self.gap(site, ResolutionGapKind::UnsupportedScopeOrBinder);
                        self.facts.reference_enumeration_gaps.push(
                            ResolutionReferenceEnumerationGapFact {
                                site,
                                kind: ResolutionGapKind::UnsupportedScopeOrBinder,
                            },
                        );
                    }
                    continue;
                }
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
            return;
        }
        let mut cursor = extension.walk();
        let Some(parameters) = extension
            .children_by_field_name("parameters", &mut cursor)
            .find(|parameters| parameters.kind() == "parameters")
        else {
            let site = self.add_site(
                extension,
                ResolutionSiteKind::UnsupportedRoute,
                binding_scope,
            );
            let mut binders = self.extension_route_binders(extension);
            if binders.is_empty() {
                binders.push((binding_scope, None));
            }
            for (scope, name) in binders {
                self.facts.add_route_gap(
                    site,
                    ResolutionRouteGap::UnknownBinder {
                        scope,
                        name,
                        namespace: Some(ResolutionNamespace::Callable),
                        may_publish: true,
                    },
                );
            }
            return;
        };
        let mut cursor = parameters.walk();
        let receiver_parameter = parameters
            .named_children(&mut cursor)
            .find(|child| matches!(child.kind(), "parameter" | "class_parameter"));
        let receiver_type =
            receiver_parameter.and_then(|parameter| parameter.child_by_field_name("type"));
        let mut stack = vec![extension];
        let mut method_count = 0usize;
        let mut unsupported = receiver_type.is_none();
        while let Some(node) = stack.pop() {
            let mut cursor = node.walk();
            let children = node.named_children(&mut cursor).collect::<Vec<_>>();
            if node.id() != extension.id()
                && matches!(node.kind(), "function_definition" | "function_declaration")
            {
                method_count += 1;
                if let (Some(callable), Some(receiver_type)) = (
                    self.declaration_sites.get(&node.id()).copied(),
                    receiver_type,
                ) {
                    // Use the same structured type interpretation as ordinary
                    // formals: a generic receiver names its head, not its last
                    // type argument, and compound types retain their frontier.
                    let receiver_type = self.declared_type_identity_slot(callable, receiver_type);
                    self.facts.extension_receivers.push(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionExtensionReceiverFact {
                            callable,
                            receiver_type,
                        },
                    );
                } else {
                    unsupported = true;
                }
                continue;
            }
            stack.extend(children.into_iter().rev());
        }
        if unsupported || method_count == 0 {
            let site = self.add_site(
                extension,
                ResolutionSiteKind::UnsupportedRoute,
                binding_scope,
            );
            let mut binders = self.extension_route_binders(extension);
            if binders.is_empty() {
                binders.push((binding_scope, None));
            }
            for (scope, name) in binders {
                self.facts.add_route_gap(
                    site,
                    ResolutionRouteGap::UnknownBinder {
                        scope,
                        name,
                        namespace: Some(ResolutionNamespace::Callable),
                        may_publish: true,
                    },
                );
            }
            self.facts
                .reference_enumeration_gaps
                .push(ResolutionReferenceEnumerationGapFact {
                    site,
                    kind: ResolutionGapKind::UnsupportedRoute,
                });
        }
    }

    /// The slot that holds the value of an expression. A reference or a
    /// selection owns the slot its binding projects, a call owns its result,
    /// and a literal or `new` expression seeds its own. Any other expression
    /// has no modeled type: it keeps an `InferredType` gap on its site.
    fn expression_slot(
        &mut self,
        node: Node<'source>,
        scope: ResolutionScopeId,
    ) -> ResolutionTypeSlotId {
        let expression = expression_target_node(node);
        if let Some(slot) = self.super_receiver_slots_by_node.get(&expression.id()) {
            return *slot;
        }
        if let Some(slot) = self.call_result_slots_by_node.get(&expression.id()) {
            return *slot;
        }
        // A selection `owner.member` denotes the value of its selected member
        // reference, so its value is that reference's slot.
        let value_node = if expression.kind() == "field_expression" {
            expression
                .child_by_field_name("field")
                .unwrap_or(expression)
        } else {
            expression
        };
        if let Some(slot) = self.expression_slots_by_node.get(&value_node.id()) {
            return *slot;
        }
        // `value.asInstanceOf[T]` is a generic function application with no
        // value arguments. Its written target is the expression's static type,
        // independently of whether the target reference currently resolves.
        let cast_type = if expression.kind() == "generic_function"
            && let Some(function) = expression
                .child_by_field_name("function")
                .map(expression_target_node)
            && function.kind() == "field_expression"
            && function.child_by_field_name("value").is_some()
            && let Some(field) = function.child_by_field_name("field")
            && scala_identifier_spelling(node_text(field, self.source)) == "asInstanceOf"
            && let Some(arguments) = expression.child_by_field_name("type_arguments")
        {
            let mut cursor = arguments.walk();
            let mut types = arguments
                .named_children(&mut cursor)
                .filter(|node| !node.is_extra());
            let first = types.next();
            if types.next().is_none() { first } else { None }
        } else {
            None
        };
        let slot = if let Some(type_node) = cast_type {
            let site = self.add_site(expression, ResolutionSiteKind::UnaryExpression, scope);
            let identity = self.declared_type_identity_slot(site, type_node);
            let output = self.add_slot(site, ResolutionTypeSlotRole::ExpressionValue);
            crate::call_arguments::publish_jvm_expression_type(&mut self.facts, identity, output);
            output
        } else {
            match expression.kind() {
                "instance_expression" => self.construction_slot(expression, scope),
                "call_expression" => self.curried_construction_slot(expression, scope),
                kind => match scala_literal_type_name(kind, expression, self.source) {
                    Some(type_name) => self.literal_slot(expression, scope, type_name),
                    None => self.unsupported_expression_slot(expression, scope),
                },
            }
        };
        self.expression_slots_by_node.insert(value_node.id(), slot);
        slot
    }

    fn unsupported_expression_slot(
        &mut self,
        expression: Node<'source>,
        scope: ResolutionScopeId,
    ) -> ResolutionTypeSlotId {
        let site = self.add_site(expression, ResolutionSiteKind::UnsupportedExpression, scope);
        self.gap(site, ResolutionGapKind::InferredType);
        self.add_slot(site, ResolutionTypeSlotRole::ExpressionValue)
    }

    /// A literal's type is known from its syntax alone.
    fn literal_slot(
        &mut self,
        literal: Node<'source>,
        scope: ResolutionScopeId,
        type_name: &str,
    ) -> ResolutionTypeSlotId {
        let site = self.add_site(literal, ResolutionSiteKind::Literal, scope);
        let output = self.add_slot(site, ResolutionTypeSlotRole::ExpressionValue);
        let name = self.intern_synthetic(type_name);
        self.facts.intrinsic_type_seeds.push(
            brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeSeedFact::direct(
                output,
                name,
                brokk_bifrost_core::analyzer::resolution_facts::IntrinsicTypeKind::LanguageBuiltin,
            ),
        );
        output
    }

    /// `new T(...)` constructs a runtime value of the type `T` names. The
    /// constructor itself is not selected: the value type does not depend on
    /// which constructor runs. A template body (`new T { ... }`) declares an
    /// anonymous subtype. Its body owns members, but selection of the
    /// construction's result remains unsupported, as in the Java producer.
    fn construction_slot(
        &mut self,
        instance: Node<'source>,
        scope: ResolutionScopeId,
    ) -> ResolutionTypeSlotId {
        let constructed = non_comment_named_children(instance).next().filter(|_| {
            let mut cursor = instance.walk();
            !instance
                .named_children(&mut cursor)
                .any(|child| matches!(child.kind(), "template_body" | "early_defs"))
        });
        let identity = constructed
            .and_then(scala_callable_result_type_head)
            .and_then(|head| self.sites_by_node.get(&head.id()).copied())
            .and_then(|reference| {
                self.projected_slot(reference, BindingProjectionKind::TargetTypeIdentity)
            });
        let Some(identity) = identity else {
            return self.unsupported_expression_slot(instance, scope);
        };
        let site = self.add_site(instance, ResolutionSiteKind::Call, scope);
        let output = self.add_slot(site, ResolutionTypeSlotRole::ExpressionValue);
        self.facts
            .type_transfers
            .push(ResolutionTypeTransferFact::new(
                identity,
                output,
                ResolutionTypeTransferKind::Construction,
                LayerChange::NONE,
                ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
            ));
        output
    }

    /// A further argument list of `new T(first)(second)` is parsed as a call
    /// over the instance expression; it constructs the same value.
    fn curried_construction_slot(
        &mut self,
        call: Node<'source>,
        scope: ResolutionScopeId,
    ) -> ResolutionTypeSlotId {
        let mut function = call.child_by_field_name("function");
        while let Some(inner) = function.filter(|inner| inner.kind() == "call_expression") {
            function = inner.child_by_field_name("function");
        }
        match function.filter(|function| function.kind() == "instance_expression") {
            Some(instance) => self.expression_slot(instance, scope),
            None => self.unsupported_expression_slot(call, scope),
        }
    }

    /// The output slot of the first projection of `kind` on `reference`.
    fn projected_slot(
        &self,
        reference: ResolutionSiteId,
        kind: BindingProjectionKind,
    ) -> Option<ResolutionTypeSlotId> {
        self.facts
            .binding_projections
            .iter()
            .find(|projection| projection.reference == reference && projection.kind == kind)
            .map(|projection| projection.output)
    }

    fn identifier(
        &mut self,
        site: ResolutionSiteId,
        node: Node<'source>,
        role: ResolutionIdentifierRole,
        namespace: ResolutionNamespace,
        qualifier: Option<ResolutionTypeSlotId>,
    ) {
        if crate::recovered_name(node, self.source) {
            self.facts
                .add_unnamed_site(site, role, namespace, qualifier);
            self.gap(site, ResolutionGapKind::MalformedSyntax);
            return;
        }
        let spelling = node_text(node, self.source).trim();
        assert!(
            !spelling.is_empty(),
            "Scala identifier nodes have source text"
        );
        let name = self.intern_synthetic(spelling);
        self.facts.identifiers.push(PositionedIdentifierFact {
            site,
            name,
            role,
            namespace,
            qualifier,
        });
        let _ = role;
    }

    fn convention_gap_pending(&self, spelling: &str) -> bool {
        let missing = |name: &str| {
            self.name_ids.get(name).is_none_or(|id| {
                !self.convention_gaps.contains(&(
                    *id,
                    ResolutionNamespace::Callable,
                    ResolutionIdentifierRole::Reference,
                ))
            })
        };
        let encoded = scala_jvm_member_name(spelling);
        missing(spelling) || (encoded != spelling && missing(&encoded))
    }

    fn convention_boundary_gap(
        &mut self,
        anchor: Node<'source>,
        scope: ResolutionScopeId,
        spelling: &str,
    ) {
        // The reverse lookup frontier includes authored Scala names and JVM aliases.
        let encoded = scala_jvm_member_name(spelling);
        self.convention_boundary_gap_key(anchor, scope, spelling);
        if encoded != spelling {
            self.convention_boundary_gap_key(anchor, scope, &encoded);
        }
    }

    fn convention_boundary_gap_key(
        &mut self,
        anchor: Node<'source>,
        scope: ResolutionScopeId,
        spelling: &str,
    ) {
        let name = self.intern_synthetic(spelling);
        if !self.convention_gaps.insert((
            name,
            ResolutionNamespace::Callable,
            ResolutionIdentifierRole::Reference,
        )) {
            return;
        }
        let site = self.add_site(anchor, ResolutionSiteKind::UnsupportedRoute, scope);
        self.facts.gaps.push(ResolutionGapFact::convention_call(
            site,
            ResolutionGapKind::ConventionBoundary,
            name,
            ResolutionNamespace::Callable,
        ));
    }

    /// Unary conventions anchor on their operator token, not the operand.
    fn convention_member_reference(
        &mut self,
        anchor: Node<'source>,
        expression: Node<'source>,
        scope: ResolutionScopeId,
        name: &str,
        input: ResolutionTypeSlotId,
    ) {
        if anchor.is_missing()
            || anchor.is_error()
            || anchor.has_error()
            || expression.is_missing()
            || expression.is_error()
            || expression.has_error()
        {
            self.convention_boundary_gap(anchor, scope, name);
            return;
        }
        if self
            .call_ranges
            .contains(&(expression.start_byte(), expression.end_byte()))
        {
            self.convention_boundary_gap(anchor, scope, name);
            return;
        }
        let occurrence = self.collector.intern_node(anchor);
        let site = self.push_site(occurrence, ResolutionSiteKind::ConventionReference, scope);
        let name = self.intern_synthetic(name);
        self.facts.identifiers.push(PositionedIdentifierFact {
            site,
            name,
            role: ResolutionIdentifierRole::Reference,
            namespace: ResolutionNamespace::Callable,
            qualifier: Some(input),
        });
        self.facts
            .reference_owners
            .push(ResolutionReferenceOwnerFact {
                reference: site,
                owner: self.declaration_owner(self.scope(scope).owner),
            });
        // The qualifier already types the entire convention receiver; the
        // implied callee has no separate authored root prefix. Keep the
        // receiver origin explicit for downstream call and graph projection.
        self.facts.typed_receiver_prefix_absences.push(site);
        assert_eq!(expression.kind(), "prefix_expression");
        let mut cursor = expression.walk();
        let receiver_node = expression
            .named_children(&mut cursor)
            .filter(|child| !child.is_extra())
            .last()
            .expect("unary convention has an operand");
        self.facts
            .callable_receiver_origins
            .push(ResolutionCallableReceiverOriginFact {
                reference: site,
                origin: if is_this_identifier(receiver_node, self.source)
                    && self.this_type_body_scope(receiver_node).is_some()
                {
                    ResolutionCallableReceiverOrigin::CurrentInstance
                } else if expression_target_node(receiver_node).kind() == "super"
                    || is_super_identifier(expression_target_node(receiver_node), self.source)
                {
                    ResolutionCallableReceiverOrigin::Super
                } else {
                    ResolutionCallableReceiverOrigin::ExplicitExpression
                },
            });
        // A qualified convention reference also needs its seeded route:
        // lowering builds one only for identifiers carrying a binding
        // projection, and the callable-result projection requires a
        // call fact. The receiver output slot mirrors an ordinary
        // member call's receiver transfer.
        {
            let occurrence = self.collector.intern_node(expression);
            let call_site = self.push_site(occurrence, ResolutionSiteKind::Call, scope);
            let receiver = self.add_slot(call_site, ResolutionTypeSlotRole::Receiver);
            self.add_call_input_transfer(input, receiver, ResolutionTypeTransferKind::Receiver);
            let result = self.add_slot(call_site, ResolutionTypeSlotRole::CallResult);
            self.facts.binding_projections.push(BindingProjectionFact {
                reference: site,
                output: result,
                kind: BindingProjectionKind::TargetCallableResultType,
            });
            self.facts
                .call_argument_lists
                .push(ResolutionCallArgumentListFact {
                    call: call_site,
                    list_ordinal: 0,
                });
            self.facts.calls.push(ResolutionCallFact {
                call: call_site,
                callee: site,
                receiver: Some(receiver),
                result,
                extra_result_slots: Vec::new(),
                explicit_type_argument_count: 0,
            });
            self.facts
                .invocation_roles
                .push(ResolutionInvocationRoleFact {
                    site: call_site,
                    role: ResolutionInvocationRole::Direct,
                    receiver: Some(receiver),
                    result: Some(result),
                });
        }
        // A qualified convention reference publishes only a sink lexical
        // path, so nomination cannot reach it by path lead identity.
        // Requesting its lookup identity publishes the spelling inventory
        // row the lookup-identity candidate arm reads.
        self.facts.reference_lookup_requests.push(site);
    }

    /// The input slot typing a convention receiver expression: a call or
    /// construction result, a member value slot registered by the walk, the
    /// declared value type of the bound terminal, or the expression's own
    /// slot (a literal's syntax type). A plain call target registers no
    /// value slot in the walk, so its terminal takes the declared-value
    /// projection here, deduplicated against the walk's own projections.
    fn convention_receiver_slot(
        &mut self,
        node: Node<'source>,
        scope: ResolutionScopeId,
        index: &mut ScalaConventionReceiverIndex,
    ) -> ResolutionTypeSlotId {
        let expression = expression_target_node(node);
        if let Some(slot) = self.call_result_slots_by_node.get(&expression.id()) {
            return *slot;
        }
        let terminal = match expression.kind() {
            "generic_function" => expression
                .child_by_field_name("function")
                .map(expression_target_node),
            "field_expression" => expression.child_by_field_name("field"),
            "identifier" | "type_identifier" | "operator_identifier" => Some(expression),
            _ => None,
        };
        if let Some(terminal) = terminal
            && let Some(&site) = self.sites_by_node.get(&terminal.id())
        {
            if let Some(slot) = self.expression_slots_by_node.get(&terminal.id()) {
                return *slot;
            }
            if let Some(slot) = [
                BindingProjectionKind::TargetDeclaredValueType,
                BindingProjectionKind::TargetTypeOrDeclaredValueType,
                BindingProjectionKind::TargetCallableResultType,
            ]
            .into_iter()
            .find_map(|kind| index.projections.get(&(site, kind)).copied())
            {
                return slot;
            }
            let namespace = index.namespaces.get(&site).copied();
            // A plain call target stands in the Callable namespace, whose
            // projection contract carries no declared-value kind: its
            // receiver slot stays untyped, so confirmation reports the
            // convention Undecided instead of guessing a binding at
            // lowering time. Value and TypeOrValue terminals take their
            // declared-value projection.
            let (slot, kind) = match namespace {
                Some(ResolutionNamespace::Value) => (
                    self.projected_identity_slot(site, ResolutionNamespace::Value),
                    Some(BindingProjectionKind::TargetDeclaredValueType),
                ),
                Some(ResolutionNamespace::TypeOrValue) => (
                    self.projected_identity_slot(site, ResolutionNamespace::TypeOrValue),
                    Some(BindingProjectionKind::TargetTypeOrDeclaredValueType),
                ),
                _ => {
                    let slot = if let Some(&slot) = index.expression_slots.get(&site) {
                        slot
                    } else {
                        let slot = self.add_slot(site, ResolutionTypeSlotRole::ExpressionValue);
                        index.expression_slots.insert(site, slot);
                        slot
                    };
                    (slot, None)
                }
            };
            if let Some(kind) = kind {
                index.projections.entry((site, kind)).or_insert(slot);
                index.expression_slots.entry(site).or_insert(slot);
            }
            return slot;
        }
        self.expression_slot(expression, scope)
    }

    /// Lower the head and the intermediate segments of a qualified path. The
    /// head is an ordinary reference that shadows the package reading. Stable
    /// type paths and term paths admit both types and terms as owners; a type
    /// path keeps its lexical head lookup beside the terminal's root route. With
    /// `typed_members`, every intermediate segment is a member reference
    /// qualified by the segment before it, with its own root route, and the
    /// slot that qualifies the terminal is returned.
    fn lower_qualified_prefixes(
        &mut self,
        segments: &[Node<'source>],
        scope: ResolutionScopeId,
        owner: Option<ResolutionSiteId>,
        namespace: ResolutionNamespace,
        anchor: ResolutionRootImportAnchor,
        typed_members: bool,
    ) -> (ResolutionSiteId, Option<ResolutionTypeSlotId>) {
        // Route publication follows the original path role, before its owner
        // namespace is widened. A package-root row on a stable type-path head
        // would suppress lexical lookup of an enclosing object's binder.
        let publishes_root = namespace == ResolutionNamespace::TypeOrValue || !typed_members;
        let namespace = if namespace == ResolutionNamespace::Type && typed_members {
            ResolutionNamespace::TypeOrValue
        } else {
            namespace
        };
        let head_kind = if namespace == ResolutionNamespace::Type {
            ResolutionSiteKind::TypeReference
        } else {
            ResolutionSiteKind::ValueReference
        };
        let prefix = segments[0];
        let prefix_site = if let Some(&site) = self.qualified_type_prefixes.get(&prefix.id()) {
            site
        } else {
            let existing = self
                .sites_by_node
                .get(&prefix.id())
                .copied()
                .filter(|site| {
                    self.facts.identifiers.iter().any(|identifier| {
                        identifier.site == *site
                            && identifier.role == ResolutionIdentifierRole::Reference
                            && identifier.namespace == namespace
                            && identifier.qualifier.is_none()
                    }) && !self
                        .facts
                        .root_references
                        .iter()
                        .any(|root| root.reference == *site && !root.owner_continued)
                });
            let site = existing.unwrap_or_else(|| {
                if self.sites_by_node.contains_key(&prefix.id()) {
                    self.add_site_distinct(prefix, head_kind, scope)
                } else {
                    self.add_site(prefix, head_kind, scope)
                }
            });
            if existing.is_none() {
                self.identifier(
                    site,
                    prefix,
                    ResolutionIdentifierRole::Reference,
                    namespace,
                    None,
                );
                self.reference_identity_slot(site, owner, namespace);
            }
            // A head whose root reference is published below names its owner on
            // that route, so the head is not ambiguous here. Position still
            // decides the companion's type-or-value duality in the resolver.
            if !publishes_root
                && !self.facts.gaps.iter().any(|gap| {
                    gap.site == site && gap.kind == ResolutionGapKind::AmbiguousQualifiedType
                })
            {
                self.gap(site, ResolutionGapKind::AmbiguousQualifiedType);
            }
            self.qualified_type_prefixes.insert(prefix.id(), site);
            site
        };
        if publishes_root {
            self.record_qualified_type_root_reference(
                std::slice::from_ref(&prefix),
                prefix_site,
                scope,
                None,
                anchor == ResolutionRootImportAnchor::Lexical
                    && segments.len() > 1
                    && publishes_root,
                anchor,
            );
        }
        if !typed_members {
            return (prefix_site, None);
        }
        if !self
            .facts
            .binding_projections
            .iter()
            .any(|projection| projection.reference == prefix_site)
        {
            self.projected_identity_slot(prefix_site, namespace);
        }
        let mut qualifier = self
            .facts
            .binding_projections
            .iter()
            .find(|projection| projection.reference == prefix_site)
            .map(|projection| projection.output)
            .expect("a qualified path prefix has its projected slot");
        for (position, segment) in segments.iter().enumerate().take(segments.len() - 1).skip(1) {
            let site = self.add_site(*segment, ResolutionSiteKind::MemberReference, scope);
            let existing = self
                .facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.site == site
                        && identifier.role == ResolutionIdentifierRole::Reference
                })
                .map(|identifier| (identifier.namespace, identifier.qualifier));
            if let Some((existing_namespace, existing_qualifier)) = existing {
                assert_eq!(existing_namespace, namespace);
                existing_qualifier.expect("an existing qualified path segment has a receiver");
                if !self
                    .facts
                    .binding_projections
                    .iter()
                    .any(|projection| projection.reference == site)
                {
                    self.projected_identity_slot(site, namespace);
                }
                qualifier = self
                    .facts
                    .binding_projections
                    .iter()
                    .find(|projection| projection.reference == site)
                    .map(|projection| projection.output)
                    .expect("a previously lowered qualified member has its projected slot");
                self.record_qualified_type_root_reference(
                    &segments[..=position],
                    site,
                    scope,
                    Some(prefix_site),
                    false,
                    anchor,
                );
                continue;
            }
            self.identifier(
                site,
                *segment,
                ResolutionIdentifierRole::Reference,
                namespace,
                Some(qualifier),
            );
            let output = self.reference_identity_slot(site, owner, namespace);
            self.gap(site, ResolutionGapKind::AmbiguousQualifiedType);
            self.record_qualified_type_root_reference(
                &segments[..=position],
                site,
                scope,
                Some(prefix_site),
                false,
                anchor,
            );
            qualifier = output;
        }
        (prefix_site, Some(qualifier))
    }

    /// Publish the package interpretation of a qualified type path: a root
    /// reference whose route is every segment before the terminal.
    fn record_qualified_type_root_reference(
        &mut self,
        segments: &[Node<'source>],
        reference: ResolutionSiteId,
        scope: ResolutionScopeId,
        prefix_site: Option<ResolutionSiteId>,
        owner_continued: bool,
        anchor: ResolutionRootImportAnchor,
    ) {
        if segments
            .iter()
            .any(|segment| crate::recovered_name(*segment, self.source))
        {
            self.gap(reference, ResolutionGapKind::MalformedSyntax);
            return;
        }
        let route_segments = segments[..segments.len() - 1]
            .iter()
            .map(|segment| self.intern_synthetic(node_text(*segment, self.source)))
            .collect::<Vec<_>>();
        if let Some(existing) = self
            .facts
            .root_references
            .iter()
            .find(|existing| existing.reference == reference)
        {
            assert_eq!(existing.root_scope, self.package_scope_for(scope));
            assert_eq!(existing.anchor, anchor);
            assert_eq!(
                existing.prefix_reference,
                (anchor == ResolutionRootImportAnchor::Lexical)
                    .then_some(prefix_site)
                    .flatten()
            );
            assert_eq!(existing.owner_continued, owner_continued);
            let mut existing_segments = self
                .facts
                .root_reference_segments
                .iter()
                .filter(|segment| segment.reference == reference)
                .map(|segment| (segment.position, segment.name))
                .collect::<Vec<_>>();
            existing_segments.sort_unstable();
            let expected_segments = route_segments
                .iter()
                .copied()
                .enumerate()
                .map(|(position, name)| {
                    (
                        u32::try_from(position).expect("Scala qualified type path fits u32"),
                        name,
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(existing_segments, expected_segments);
            return;
        }
        let root = ResolutionRootReferenceFact {
            reference,
            root_scope: self.package_scope_for(scope),
            anchor,
            prefix_reference: (anchor == ResolutionRootImportAnchor::Lexical)
                .then_some(prefix_site)
                .flatten(),
            owner_continued,
        };
        self.facts.push_root_reference(root, route_segments);
    }

    fn add_site(
        &mut self,
        node: Node<'source>,
        kind: ResolutionSiteKind,
        scope: ResolutionScopeId,
    ) -> ResolutionSiteId {
        if kind == ResolutionSiteKind::Call {
            self.call_ranges
                .insert((node.start_byte(), node.end_byte()));
        }
        if let Some(site) = self.sites_by_node.get(&node.id()) {
            return *site;
        }
        let occurrence = self.collector.intern_node(node);
        let id = self.push_site(occurrence, kind, scope);
        self.sites_by_node.insert(node.id(), id);
        id
    }

    fn add_site_distinct(
        &mut self,
        node: Node<'source>,
        kind: ResolutionSiteKind,
        scope: ResolutionScopeId,
    ) -> ResolutionSiteId {
        let occurrence = self.collector.intern_node(node);
        let id = self.push_site(occurrence, kind, scope);
        self.sites_by_node.entry(node.id()).or_insert(id);
        id
    }

    fn push_site(
        &mut self,
        occurrence: SourceOccurrenceId,
        kind: ResolutionSiteKind,
        scope: ResolutionScopeId,
    ) -> ResolutionSiteId {
        let range = self.collector.occurrence(occurrence).range;
        if kind == ResolutionSiteKind::Call {
            self.call_ranges.insert((range.start_byte, range.end_byte));
        }
        let id = ResolutionSiteId::try_from_index(self.facts.sites.len())
            .expect("Scala resolution site count fits u32");
        self.facts.sites.push(ResolutionSiteFact {
            id,
            scope,
            kind,
            start_byte: range.start_byte,
            end_byte: range.end_byte,
        });
        self.site_occurrences.push(occurrence);
        id
    }

    fn add_slot(
        &mut self,
        site: ResolutionSiteId,
        role: ResolutionTypeSlotRole,
    ) -> ResolutionTypeSlotId {
        let id = ResolutionTypeSlotId::try_from_index(self.facts.type_slots.len())
            .expect("Scala type slot count fits u32");
        self.facts
            .type_slots
            .push(ResolutionTypeSlotFact { id, site, role });
        id
    }

    /// The receiver slot of one `super.member` selection. A second request for
    /// the same selection (the callee's qualifier and the call's receiver)
    /// reuses the slot, so both read one receiver type.
    fn super_receiver_slot(
        &mut self,
        receiver: Node<'source>,
        site: ResolutionSiteId,
    ) -> ResolutionTypeSlotId {
        if let Some(slot) = self.super_receiver_slots_by_node.get(&receiver.id()) {
            return *slot;
        }
        let slot = self.add_slot(site, ResolutionTypeSlotRole::Receiver);
        self.super_receiver_slots_by_node
            .insert(receiver.id(), slot);
        if let Some(owner) = self.enclosing_type_declaration_site(receiver) {
            self.super_receivers.push((owner, slot));
        } else {
            self.gap(site, ResolutionGapKind::InferredType);
        }
        slot
    }

    /// The innermost template whose parent linearization answers `super`.
    fn enclosing_type_declaration_site(&self, receiver: Node<'source>) -> Option<ResolutionSiteId> {
        let mut ancestor = receiver.parent();
        while let Some(node) = ancestor {
            if matches!(
                node.kind(),
                "class_definition"
                    | "trait_definition"
                    | "object_definition"
                    | "enum_definition"
                    | "instance_expression"
            ) && let Some(site) = self.declaration_sites.get(&node.id())
            {
                return Some(*site);
            }
            ancestor = node.parent();
        }
        None
    }

    fn add_call_input_transfer(
        &mut self,
        input: ResolutionTypeSlotId,
        output: ResolutionTypeSlotId,
        kind: ResolutionTypeTransferKind,
    ) {
        assert_ne!(input, output);
        assert!(matches!(
            kind,
            ResolutionTypeTransferKind::Receiver | ResolutionTypeTransferKind::Argument
        ));
        self.facts.type_transfers.push(ResolutionTypeTransferFact {
            input,
            output,
            kind,
            change: LayerChange::NONE,
            value_transform: ResolutionTypeTransferValueTransform::Preserve,
        });
    }

    /// An empty spelling (a MISSING token, empty backticks) is not a name.
    fn intern_name(&mut self, spelling: &str) -> Option<ResolutionNameId> {
        self.facts.intern_name(&mut self.name_ids, spelling)
    }

    /// A name the producer synthesizes (a literal, a `format!` of non-empty
    /// parts, or a declaration's own checked name) is non-empty by construction.
    fn intern_synthetic(&mut self, spelling: &str) -> ResolutionNameId {
        self.intern_name(spelling)
            .expect("synthetic resolution name is non-empty")
    }

    fn scope(&self, id: ResolutionScopeId) -> &ResolutionScopeFact {
        &self.facts.scopes[id.index()]
    }

    // A value binder without a field membership cannot own a reference in
    // the lowered graph. Preserve valid rows exactly, and walk the syntax
    // owner chain of invalid owners to the nearest accepted declaration. If no
    // declaration is known, omit the row: an explicit None means file root.
    /// The first and last finished identifier row of each site, built once per
    /// file. Every repair that reads a site's identifier row uses this instead
    /// of scanning the whole row list per fact.
    fn identifier_bounds_by_site(&self) -> IdentifierBounds {
        let mut bounds = IdentifierBounds::default();
        for (index, identifier) in self.facts.identifiers.iter().enumerate() {
            bounds
                .entry(identifier.site)
                .and_modify(|(_, last)| *last = index)
                .or_insert((index, index));
        }
        bounds
    }

    fn repair_value_reference_owners(&mut self) {
        let fields = self
            .facts
            .member_owners
            .iter()
            .filter(|member| member.kind == ResolutionMemberKind::Field)
            .map(|member| member.member)
            .collect::<HashSet<_>>();
        let declarations = self
            .facts
            .identifiers
            .iter()
            .filter(|identifier| identifier.role == ResolutionIdentifierRole::Declaration)
            .map(|identifier| identifier.site)
            .collect::<HashSet<_>>();
        let valid = |site: ResolutionSiteId| {
            declarations.contains(&site)
                && match self.facts.sites[site.index()].kind {
                    ResolutionSiteKind::ValueDeclaration => fields.contains(&site),
                    ResolutionSiteKind::TypeDeclaration
                    | ResolutionSiteKind::TypeAliasDeclaration
                    | ResolutionSiteKind::CallableDeclaration
                    | ResolutionSiteKind::ConstructorDeclaration => true,
                    _ => false,
                }
        };
        let mut replacements = HashMap::default();
        for row in &self.facts.reference_owners {
            let Some(owner) = row.owner else { continue };
            if self.facts.sites[owner.index()].kind != ResolutionSiteKind::ValueDeclaration
                || fields.contains(&owner)
            {
                continue;
            }
            replacements.entry(owner).or_insert_with(|| {
                let mut ancestor = self
                    .declaration_owner_parents
                    .get(&owner)
                    .copied()
                    .flatten();
                while let Some(site) = ancestor {
                    if valid(site) {
                        return Some(site);
                    }
                    ancestor = self.declaration_owner_parents.get(&site).copied().flatten();
                }
                None
            });
        }
        self.facts.reference_owners.retain_mut(|row| {
            if let Some(replacement) = row.owner.and_then(|owner| replacements.get(&owner)) {
                if let Some(owner) = replacement {
                    row.owner = Some(*owner);
                } else {
                    return false;
                }
            }
            true
        });
    }

    // A local write targets a bare value reference: a positioned value
    // reference whose identifier reads a value with no qualifier and is not a
    // named argument label, writing a slot that carries an expression or call
    // result. Any other target shape - a callable reference selected through an
    // applied lambda, a qualified receiver - keeps no write row, and the gap
    // says the write is unproven.
    fn repair_local_writes(&mut self, identifier_bounds: &IdentifierBounds) {
        let named_labels = self
            .facts
            .named_argument_labels
            .iter()
            .map(|label| label.reference)
            .collect::<HashSet<_>>();
        let mut unproven = Vec::new();
        self.facts.local_writes.retain(|write| {
            let target = write.target;
            let valid = self.facts.sites[target.index()].kind == ResolutionSiteKind::ValueReference
                && identifier_bounds
                    .get(&target)
                    .map(|(_, last)| &self.facts.identifiers[*last])
                    .is_some_and(|identifier| {
                        identifier.role == ResolutionIdentifierRole::Reference
                            && identifier.qualifier.is_none()
                            && matches!(
                                identifier.namespace,
                                ResolutionNamespace::Value | ResolutionNamespace::TypeOrValue
                            )
                    })
                && !named_labels.contains(&target)
                && matches!(
                    self.facts.type_slots[write.value.index()].role,
                    ResolutionTypeSlotRole::ExpressionValue | ResolutionTypeSlotRole::CallResult
                );
            if !valid {
                unproven.push(target);
            }
            valid
        });
        for site in unproven {
            self.gap(site, ResolutionGapKind::UnsupportedScopeOrBinder);
        }
    }

    // A receiver origin must agree with the reference's final identifier row:
    // its role, namespace, site kind and qualification. A later pass can
    // qualify a reference whose origin was published as implicit, so a row that
    // no longer matches is dropped rather than kept as a contradiction, and the
    // gap says the receiver is unproven. One row per reference is kept.
    fn repair_receiver_origins(&mut self, identifier_bounds: &IdentifierBounds) {
        let mut seen = HashSet::default();
        let mut unproven = Vec::new();
        self.facts.callable_receiver_origins.retain(|origin| {
            let reference = origin.reference;
            let valid = seen.insert(reference)
                && identifier_bounds
                    .get(&reference)
                    .map(|(first, _)| &self.facts.identifiers[*first])
                    .is_some_and(|identifier| {
                        identifier.role == ResolutionIdentifierRole::Reference
                            && origin.origin.is_reference_valid(
                                identifier.namespace,
                                self.facts.sites[reference.index()].kind,
                                identifier.qualifier.is_none(),
                            )
                    });
            if !valid {
                unproven.push(reference);
            }
            valid
        });
        for site in unproven {
            self.gap(site, ResolutionGapKind::UnsupportedImplicitReceiver);
        }
    }

    // A root export names a declaration that its root scope must place: one
    // binder in that scope whose hoisting is scope-wide, or a declared
    // additional definition namespace for its hoisting class. A declaration
    // that binds only from its own source position onward - a root-scope local
    // written after the fact - is not exported, and the gap says its root
    // availability is unproven. Rows derived from an export follow it.
    fn repair_root_exports(&mut self, identifier_bounds: &IdentifierBounds) {
        let additional = self
            .facts
            .additional_definition_namespaces
            .iter()
            .map(|fact| (fact.declaration, fact.namespace, fact.hoisting))
            .collect::<HashSet<_>>();
        let mut binders_by_declaration = HashMap::<ResolutionSiteId, Vec<_>>::default();
        for binder in &self.facts.binders {
            binders_by_declaration
                .entry(binder.declaration)
                .or_default()
                .push(binder);
        }
        let mut unproven = Vec::new();
        let validity = self
            .facts
            .root_exports
            .iter()
            .map(|export| {
                let site = &self.facts.sites[export.declaration.index()];
                let identifier = identifier_bounds
                    .get(&export.declaration)
                    .map(|(first, _)| &self.facts.identifiers[*first]);
                let route_owned = self
                    .facts
                    .route_owned_module_declarations
                    .contains(&export.declaration)
                    && site.kind == ResolutionSiteKind::ModuleDeclaration
                    && identifier.is_some_and(|identifier| {
                        identifier.namespace == ResolutionNamespace::Type
                            && export.namespace == ResolutionNamespace::Type
                    });
                let root_scope = self.scope(export.root_scope);
                let valid = match binders_by_declaration
                    .get(&export.declaration)
                    .map(Vec::as_slice)
                {
                    Some(binders) if route_owned => binders.is_empty(),
                    Some([binder]) => {
                        let namespace = identifier.map_or(export.namespace, |row| row.namespace);
                        binder.scope == export.root_scope
                            && (binder.hoisting == HoistingClass::ScopeWide
                                || additional.contains(&(
                                    binder.declaration,
                                    export.namespace,
                                    binder.hoisting,
                                )))
                            && (binder.hoisting == HoistingClass::SourceOrder
                                || binder.activation_start == root_scope.start_byte)
                            && binder.activation_end == root_scope.end_byte
                            && (scala_binder_namespace_matches_kind(binder.kind, namespace)
                                || additional.contains(&(
                                    binder.declaration,
                                    namespace,
                                    binder.hoisting,
                                )))
                    }
                    _ => false,
                };
                if !valid {
                    unproven.push(export.declaration);
                }
                valid
            })
            .collect::<Vec<_>>();
        let mut position = 0;
        self.facts.root_exports.retain(|_| {
            let valid = validity[position];
            position += 1;
            valid
        });
        if unproven.is_empty() {
            return;
        }
        let kept = self
            .facts
            .root_exports
            .iter()
            .map(|export| (export.root_scope, export.declaration))
            .collect::<HashSet<_>>();
        self.facts
            .package_members
            .retain(|member| kept.contains(&(member.root_scope, member.declaration)));
        self.facts
            .package_object_exports
            .retain(|export| kept.contains(&(export.package_scope, export.member)));
        for site in unproven {
            self.gap(site, ResolutionGapKind::UnsupportedScopeOrBinder);
        }
    }

    fn declaration_owner(&self, owner: Option<ResolutionSiteId>) -> Option<ResolutionSiteId> {
        owner.filter(|owner| {
            let site = self.facts.sites[owner.index()];
            matches!(
                site.kind,
                ResolutionSiteKind::TypeDeclaration
                    | ResolutionSiteKind::TypeAliasDeclaration
                    | ResolutionSiteKind::CallableDeclaration
                    | ResolutionSiteKind::ConstructorDeclaration
                    | ResolutionSiteKind::ValueDeclaration
            ) && self.facts.identifiers.iter().any(|identifier| {
                identifier.site == *owner
                    && identifier.role == ResolutionIdentifierRole::Declaration
            })
        })
    }

    fn gap(&mut self, site: ResolutionSiteId, kind: ResolutionGapKind) {
        if !self
            .facts
            .gaps
            .contains(&ResolutionGapFact::new(site, kind))
        {
            self.facts.gaps.push(ResolutionGapFact::new(site, kind));
        }
    }

    /// Mark every identifier-kind token under `node` as accounted for by
    /// listed non-reference roles. Used for import clauses, whose tokens are
    /// accounted by the route, reference, and gap facts import publishing
    /// emits; tokens that also carry a reference row keep it.
    fn mark_identifier_tokens_non_reference(&mut self, node: Node<'source>) {
        crate::closed_world::mark_identifier_tokens(
            node,
            &["identifier", "operator_identifier", "type_identifier"],
            &mut self.non_reference_tokens,
        );
    }

    /// Open this node's reference enumeration: an `UnsupportedRoute` gap
    /// plus its enumeration facet, deduplicated per site.
    fn enumeration_gap_at(&mut self, node: Node<'source>, scope: ResolutionScopeId) {
        let site = self.add_site(node, ResolutionSiteKind::UnsupportedRoute, scope);
        if self.enumeration_gap_sites.insert(site) {
            self.facts
                .reference_enumeration_gaps
                .push(ResolutionReferenceEnumerationGapFact {
                    site,
                    kind: ResolutionGapKind::UnsupportedRoute,
                });
        }
    }

    /// Disposition argument labels the walk left site-less. An
    /// annotation key (`@A(key = v)`) reads the annotation type's
    /// member `key`, but the element's namespace differs by declaring
    /// language (a Scala annotation-class constructor parameter is a
    /// value, a Java `@interface` element is a callable), so the key
    /// spelling carries deduplicated `ConventionBoundary` gaps in the
    /// Value and Callable namespaces and no confident member row.
    /// Positional annotation arguments spell no identifier; their
    /// ordinal row on the annotation type reference is deferred to
    /// the reverse-confirmation work that maps ordinals to elements.
    /// Ordinary named-argument labels whose call finishing did not
    /// publish, and parent-constructor (`extends`) labels, select a
    /// callee parameter — never a reverse target — so they are listed
    /// non-reference roles with no row (an unqualified value row
    /// could bind a same-named parameter of the enclosing class).
    fn finish_argument_labels(&mut self, root: Node<'source>) {
        let mut stack = vec![root];
        let mut assignments = Vec::new();
        while let Some(node) = stack.pop() {
            if node.kind() == "assignment_expression" && is_named_argument(node) {
                assignments.push(node);
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        let mut emitted: HashSet<(ResolutionNameId, ResolutionNamespace)> = HashSet::default();
        for assignment in assignments {
            let Some(label) = assignment.child_by_field_name("left") else {
                continue;
            };
            if self.sites_by_node.contains_key(&label.id())
                || crate::recovered_name(label, self.source)
            {
                continue;
            }
            // Every label reaching here is accounted without a row.
            self.non_reference_tokens.insert(label.id());
            let mut annotation = None;
            let mut current = assignment.parent();
            while let Some(parent) = current {
                match parent.kind() {
                    "annotation" => {
                        annotation = Some(parent);
                        break;
                    }
                    "extends_clause"
                    | "call_expression"
                    | "infix_expression"
                    | "instance_expression" => break,
                    _ => current = parent.parent(),
                }
            }
            let Some(annotation) = annotation else {
                continue;
            };
            // Recovery can leave an annotation whose type was never
            // published (the walk already recorded the malformed gap);
            // emit key gaps only when the type facts exist.
            let Some(terminal) = annotation
                .child_by_field_name("name")
                .and_then(terminal_identifier)
            else {
                continue;
            };
            if !self.sites_by_node.contains_key(&terminal.id()) {
                continue;
            }
            let spelling = node_text(label, self.source).trim();
            let Some(name_id) = self.intern_name(spelling) else {
                continue;
            };
            for namespace in [ResolutionNamespace::Value, ResolutionNamespace::Callable] {
                if emitted.insert((name_id, namespace)) {
                    let scope = self
                        .enclosing_resolution_scope(label)
                        .unwrap_or(self.root_scope);
                    let site = self.add_site(label, ResolutionSiteKind::UnsupportedRoute, scope);
                    // Fresh anchor site from this pass, deduplicated above
                    // by (name, namespace): push directly instead of
                    // the shared helper's linear scan over the gap list.
                    self.facts.gaps.push(ResolutionGapFact::convention_call(
                        site,
                        ResolutionGapKind::ConventionBoundary,
                        name_id,
                        namespace,
                    ));
                }
            }
        }
    }

    /// Convention rows for prefix operators: `-a` calls the operand
    /// type's `unary_-` member (likewise `!`, `~`, `+`). A signed numeric
    /// literal (`-1`) is a literal, not a call: the structural producer's
    /// signed-numeric classification suppresses the row. Other prefixes
    /// retain a boundary gap because implicit conversions may redirect them.
    fn finish_prefix_operators(&mut self, root: Node<'source>) {
        let mut stack = vec![(root, self.root_scope)];
        let mut prefixes = Vec::new();
        while let Some((node, parent_scope)) = stack.pop() {
            if scala_recovered_subtree(node, self.source) {
                continue;
            }
            let scope = self
                .scopes_by_node
                .get(&node.id())
                .copied()
                .unwrap_or(parent_scope);
            if node.kind() == "prefix_expression" {
                prefixes.push((node, scope));
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor).map(|child| (child, scope)));
        }
        // Snapshot file-wide facts once; new entries created below are added to
        // the same index so each operand lookup remains constant-time.
        let mut index = ScalaConventionReceiverIndex {
            projections: HashMap::default(),
            namespaces: HashMap::default(),
            expression_slots: HashMap::default(),
        };
        for projection in &self.facts.binding_projections {
            index
                .projections
                .entry((projection.reference, projection.kind))
                .or_insert(projection.output);
        }
        for identifier in &self.facts.identifiers {
            index
                .namespaces
                .entry(identifier.site)
                .or_insert(identifier.namespace);
        }
        for slot in &self.facts.type_slots {
            if slot.role == ResolutionTypeSlotRole::ExpressionValue {
                index.expression_slots.entry(slot.site).or_insert(slot.id);
            }
        }
        for (prefix, scope) in prefixes {
            // Comments are extras among the children; the operator is the
            // first non-extra child.
            let mut cursor = prefix.walk();
            let Some(operator) = prefix.children(&mut cursor).find(|child| !child.is_extra())
            else {
                continue;
            };
            let name = match operator.kind() {
                "-" => "unary_-",
                "!" => "unary_!",
                "~" => "unary_~",
                "+" => "unary_+",
                _ => continue,
            };
            if operator.is_missing() || operator.is_error() {
                continue;
            }
            if super::structural::is_signed_numeric_prefix(prefix) {
                continue;
            }
            let operand = (0..prefix.child_count())
                .filter_map(|index| prefix.child(index))
                .rfind(|child| child.is_named() && !child.is_extra());
            let Some(operand) = operand else {
                continue;
            };
            self.convention_boundary_gap(operator, scope, name);
            let mut write = prefix;
            while write
                .parent()
                .is_some_and(|parent| parent.kind() == "parenthesized_expression")
            {
                write = write.parent().expect("parent exists");
            }
            let is_write = write.parent().is_some_and(|parent| {
                (parent.kind() == "assignment_expression"
                    || (parent.kind() == "infix_expression"
                        && parent
                            .child_by_field_name("operator")
                            .is_some_and(|op| scala_assignment_operator(op, self.source))))
                    && parent.child_by_field_name("left") == Some(write)
            });
            if is_write
                || prefix.is_missing()
                || prefix.is_error()
                || prefix.has_error()
                || operand.is_missing()
                || operand.is_error()
                || operand.has_error()
            {
                continue;
            }
            if scala_literal_type_name(
                expression_target_node(operand).kind(),
                expression_target_node(operand),
                self.source,
            )
            .is_some()
            {
                continue;
            }
            let receiver = self.convention_receiver_slot(operand, scope, &mut index);
            self.convention_member_reference(operator, prefix, scope, name, receiver);
        }
    }

    /// Open every export clause's reference enumeration with ONE
    /// reference enumeration gap anchored at the clause site. Selector
    /// name-keyed gaps and export reference rows move to S4b/S5; in S4a
    /// every export clause uniformly fails closed (plain, braced,
    /// renamed, wildcard, and given exports alike) while
    /// `finish_exports`' own facts stay exactly master's. All
    /// export-clause identifier tokens are accounted by this gap.
    fn finish_export_references(&mut self, root: Node<'source>) {
        let mut stack = vec![root];
        let mut exports = Vec::new();
        while let Some(node) = stack.pop() {
            if node.kind() == "export_declaration" {
                exports.push(node);
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        // Seed by site once: a clause site could already carry an
        // enumeration gap from the walk, and membership stays O(1) for
        // every clause instead of scanning the growing gap list.
        let mut gap_sites: HashSet<ResolutionSiteId> = self
            .facts
            .reference_enumeration_gaps
            .iter()
            .map(|gap| gap.site)
            .collect();
        for export in exports {
            self.mark_identifier_tokens_non_reference(export);
            let scope = self
                .enclosing_resolution_scope(export)
                .unwrap_or(self.root_scope);
            let site = self.add_site(export, ResolutionSiteKind::UnsupportedRoute, scope);
            if gap_sites.insert(site) {
                self.enumeration_gap_sites.insert(site);
                self.facts
                    .reference_enumeration_gaps
                    .push(ResolutionReferenceEnumerationGapFact {
                        site,
                        kind: ResolutionGapKind::UnsupportedRoute,
                    });
            }
        }
    }

    fn validate(&self) {
        assert_eq!(self.site_occurrences.len(), self.facts.sites.len());
        assert!(self.facts.scopes.first().is_some_and(|scope| {
            scope.id == self.root_scope && scope.kind == ResolutionScopeKind::CompilationUnit
        }));
        self.facts.validate_package_relations();
    }
}

/// Whether the walk refuses `node`'s subtree as recovered syntax: the node
/// itself is an ERROR or MISSING node, or an identifier token whose spelling
/// was recovered. Mirrors the walk's recovery boundary so the shared audit
/// skips exactly the subtrees the walk never lowered.
fn scala_recovered_subtree(node: Node<'_>, source: &str) -> bool {
    node.is_error()
        || node.is_missing()
        || (matches!(
            node.kind(),
            "identifier" | "type_identifier" | "operator_identifier"
        ) && crate::recovered_name(node, source))
}

/// The closed-world accounting hooks for Scala. Every identifier-kind token
/// in the tree must be site-backed (a reference row, declaration name, or
/// binder), listed as a non-reference, or inside a pre-existing enumeration
/// gap; every node kind must be census-classified. Anything else receives a
/// reference enumeration gap from the shared audit, after the walk has
/// descended under it, so an unaccounted class opens the file instead of
/// silently certifying completeness.
impl<'collector, 'source> crate::closed_world::ClosedWorldAudit<'source>
    for ScalaResolutionBuilder<'collector, 'source>
{
    fn identifier_kinds(&self) -> &'static [&'static str] {
        &["identifier", "operator_identifier", "type_identifier"]
    }

    fn census_class(&self, kind: &str) -> crate::member_type_coverage::NodeKindClass {
        scala_node_kind_class(kind)
    }

    fn skip_recovered_subtree(&self, node: Node<'source>) -> bool {
        scala_recovered_subtree(node, self.source)
    }

    fn identifier_is_published(&self, node: Node<'source>) -> bool {
        // Only a real identifier fact accounts for a token here: gap
        // anchor sites (including finish passes' own sites) must never
        // count as published references. A declaration name token is
        // accounted by its declaration's identifier fact even though the
        // declaration site spans the whole declaration node, not the
        // token, so declaration names keep their own index.
        node.is_missing()
            || self.audit_declaration_names.contains(&node.id())
            || self
                .audit_identifier_ranges
                .get(&(node.start_byte(), node.end_byte()))
                .is_some_and(|name_ids| {
                    name_ids.iter().any(|name_id| {
                        self.facts.names[name_id.index()].spelling
                            == node_text(node, self.source).trim()
                    })
                })
    }

    fn identifier_is_listed_non_reference(&self, node: Node<'source>) -> bool {
        self.non_reference_tokens.contains(&node.id())
    }

    fn gap_already_covers(&self, start_byte: usize, end_byte: usize) -> bool {
        let index = self
            .audit_covered_ranges
            .partition_point(|&(low, _)| low <= start_byte);
        index > 0 && end_byte <= self.audit_covered_ranges[index - 1].1
    }

    fn enumeration_gap_scope(&self, node: Node<'source>) -> ResolutionScopeId {
        self.enclosing_resolution_scope(node)
            .unwrap_or(self.root_scope)
    }

    fn prepare_closed_world_audit(&mut self) {
        self.enumeration_gap_sites.extend(
            self.facts
                .reference_enumeration_gaps
                .iter()
                .map(|gap| gap.site),
        );
        // Merge the ranges of the gaps published so far into disjoint
        // intervals, so coverage is a binary search per node.
        let mut existing_gaps = self
            .facts
            .reference_enumeration_gaps
            .iter()
            .map(|gap| {
                let site = &self.facts.sites[gap.site.index()];
                (site.start_byte, site.end_byte)
            })
            .collect::<Vec<_>>();
        existing_gaps.sort_unstable();
        let mut covered_ranges: Vec<(usize, usize)> = Vec::new();
        for (low, high) in existing_gaps {
            if let Some(last) = covered_ranges.last_mut()
                && low <= last.1
            {
                last.1 = last.1.max(high);
            } else {
                covered_ranges.push((low, high));
            }
        }
        self.audit_covered_ranges = covered_ranges;
        self.audit_declaration_names = self
            .declaration_nodes
            .values()
            .filter_map(|node| declaration_name(*node))
            .map(|name| name.id())
            .collect();
        let mut identifier_ranges: HashMap<(usize, usize), Vec<ResolutionNameId>> =
            HashMap::default();
        for identifier in &self.facts.identifiers {
            let site = &self.facts.sites[identifier.site.index()];
            identifier_ranges
                .entry((site.start_byte, site.end_byte))
                .or_default()
                .push(identifier.name);
        }
        self.audit_identifier_ranges = identifier_ranges;
    }

    fn open_enumeration_gap(&mut self, node: Node<'source>, scope: ResolutionScopeId) {
        self.enumeration_gap_at(node, scope);
    }
}

pub(super) fn declaration_name(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("name")
        .or_else(|| match node.kind() {
            "class_definition" | "trait_definition" | "object_definition" | "enum_definition"
            | "full_enum_case" => {
                let mut cursor = node.walk();
                node.named_children(&mut cursor)
                    .find(|child| matches!(child.kind(), "identifier" | "type_identifier"))
            }
            _ => None,
        })
}

/// The name the Scala compiler gives an anonymous given: `given_` followed by
/// the names of its parent types joined with `_` (dotty's
/// `inventGivenOrExtensionName`). The first parent shape that the rule names
/// with a plain identifier part is supported; any other shape yields `None`.
fn scala_anonymous_given_name(node: Node<'_>, source: &str) -> Option<String> {
    let mut cursor = node.walk();
    let mut parents = node
        .children_by_field_name("return_type", &mut cursor)
        .filter(Node::is_named)
        .collect::<Vec<_>>();
    let mut cursor = node.walk();
    parents.extend(
        node.children_by_field_name("extra", &mut cursor)
            .filter(Node::is_named),
    );
    if parents.is_empty() {
        return None;
    }
    let parts = parents
        .into_iter()
        .map(|parent| scala_given_type_name(parent, source, true))
        .collect::<Option<Vec<_>>>()?;
    Some(format!("given_{}", parts.join("_")))
}

/// One type's contribution to a synthesized given name. `follow_args` is true
/// for a parent type and false inside its type arguments, where only the head
/// of an applied type counts.
fn scala_given_type_name(node: Node<'_>, source: &str, follow_args: bool) -> Option<String> {
    enum Work<'tree> {
        Visit(Node<'tree>, bool),
        Join(usize),
        Validate,
    }
    let mut work = vec![Work::Visit(node, follow_args)];
    let mut parts = Vec::<String>::new();
    while let Some(item) = work.pop() {
        match item {
            Work::Visit(node, follow_args) => {
                if node.is_error() || node.is_missing() {
                    return None;
                }
                work.push(Work::Validate);
                match node.kind() {
                    "type_identifier" => parts.push(node_text(node, source).to_owned()),
                    "stable_type_identifier" => {
                        let mut cursor = node.walk();
                        let last = node
                            .named_children(&mut cursor)
                            .filter(|child| child.kind() == "type_identifier")
                            .last()?;
                        parts.push(node_text(last, source).to_owned());
                    }
                    "generic_type" => {
                        let head = node.child_by_field_name("type")?;
                        if follow_args {
                            let arguments = node.child_by_field_name("type_arguments")?;
                            let arguments =
                                non_comment_named_children(arguments).collect::<Vec<_>>();
                            work.push(Work::Join(arguments.len() + 1));
                            work.extend(
                                arguments
                                    .into_iter()
                                    .rev()
                                    .map(|argument| Work::Visit(argument, false)),
                            );
                        }
                        work.push(Work::Visit(head, false));
                    }
                    "tuple_type" => {
                        let elements = non_comment_named_children(node).collect::<Vec<_>>();
                        work.push(Work::Join(elements.len()));
                        work.extend(
                            elements
                                .into_iter()
                                .rev()
                                .map(|element| Work::Visit(element, false)),
                        );
                    }
                    "infix_type" => {
                        parts.push(
                            node_text(node.child_by_field_name("operator")?, source).to_owned(),
                        );
                        if follow_args {
                            let left = node.child_by_field_name("left")?;
                            let right = node.child_by_field_name("right")?;
                            work.push(Work::Join(3));
                            work.push(Work::Visit(right, false));
                            work.push(Work::Visit(left, false));
                        }
                    }
                    _ => return None,
                }
            }
            Work::Join(count) => {
                let start = parts.len() - count;
                let part = parts[start..].join("_");
                parts.truncate(start);
                parts.push(part);
            }
            Work::Validate => {
                // A symbolic operator is encoded by the compiler, so only plain
                // identifier characters name a synthesized part exactly.
                let part = parts.last().expect("a visited type contributes one part");
                if part.is_empty() || !part.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    return None;
                }
            }
        }
    }
    assert_eq!(parts.len(), 1);
    parts.pop()
}

/// One type member an export clause forwards, with the clause's owner path.
struct ExportedType<'a, 'source> {
    member: ResolutionSiteId,
    exporter: ResolutionSiteId,
    scope: ResolutionScopeId,
    owner_path: &'a [Node<'source>],
    /// The identity slot of the exported owner, built on first use.
    owner_chain: &'a mut Option<ResolutionTypeSlotId>,
}

fn scala_export_selector_nodes<'tree>(node: Node<'tree>) -> Vec<Node<'tree>> {
    let mut cursor = node.walk();
    let children = node.named_children(&mut cursor).collect::<Vec<_>>();
    if let Some(selectors) = children
        .iter()
        .find(|child| child.kind() == "namespace_selectors")
    {
        let mut cursor = selectors.walk();
        return selectors.named_children(&mut cursor).collect();
    }
    if let Some(selector) = children.iter().find(|child| {
        matches!(
            child.kind(),
            "namespace_wildcard" | "as_renamed_identifier" | "arrow_renamed_identifier"
        )
    }) {
        return vec![*selector];
    }
    let mut cursor = node.walk();
    node.children_by_field_name("path", &mut cursor)
        .filter(Node::is_named)
        .last()
        .into_iter()
        .collect()
}

fn is_type_parameter_name(node: Node<'_>) -> bool {
    crate::type_parameters::is_name(node, brokk_bifrost_core::analyzer::Language::Scala)
}

fn scala_parameter_list_is_contextual(parameters: Node<'_>) -> bool {
    let mut cursor = parameters.walk();
    parameters
        .children(&mut cursor)
        .any(|child| matches!(child.kind(), "implicit" | "using"))
}

fn type_parameters(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    let mut result = Vec::new();
    for parameters in node.named_children(&mut cursor).filter(|child| {
        child.kind() == "type_parameters"
            && matches!(
                field_name_in_parent(node, *child),
                Some("type_parameters" | "parameters")
            )
    }) {
        let mut clause_cursor = parameters.walk();
        result.extend(
            parameters
                .named_children(&mut clause_cursor)
                .filter(|parameter| {
                    matches!(
                        parameter.kind(),
                        "covariant_type_parameter" | "contravariant_type_parameter"
                    ) || field_name_in_parent(parameters, *parameter) == Some("name")
                }),
        );
    }
    result
}

fn type_parameter_count(node: Node<'_>) -> u32 {
    type_parameters(node)
        .len()
        .try_into()
        .expect("Scala type parameter count fits u32")
}

fn has_contextual_parameter_marker(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|child| matches!(child.kind(), "implicit" | "using"))
}

fn has_field_descendant(root: Node<'_>, field: &str) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        if children
            .iter()
            .any(|child| field_name_in_parent(node, *child) == Some(field))
        {
            return true;
        }
        stack.extend(children);
    }
    false
}

/// The declaration role of the written type a binder carries in its own
/// declaration: a parameter that is not part of a callable signature (a class
/// or lambda parameter), or a val or var that names its binder directly. A
/// binder nested in a destructuring pattern is typed by the pattern as a whole
/// and has no type of its own.
fn declared_value_role(binder: Node<'_>, declaration: Node<'_>) -> Option<DeclarationTypeRole> {
    declaration.child_by_field_name("type")?;
    match declaration.kind() {
        "parameter" | "class_parameter" | "binding" => (declaration.child_by_field_name("name")
            == Some(binder))
        .then_some(DeclarationTypeRole::Parameter),
        "val_definition" | "var_definition" => {
            direct_value_binding(binder, declaration).then_some(DeclarationTypeRole::Value)
        }
        _ => None,
    }
}

fn binder_initializer<'tree>(binder: Node<'tree>, declaration: Node<'tree>) -> Option<Node<'tree>> {
    if !matches!(declaration.kind(), "val_definition" | "var_definition")
        || !direct_value_binding(binder, declaration)
    {
        return None;
    }
    declaration.child_by_field_name("value")
}

fn direct_value_binding(binder: Node<'_>, declaration: Node<'_>) -> bool {
    declaration
        .child_by_field_name("pattern")
        .is_some_and(|pattern| {
            pattern == binder
                || (pattern.kind() == "identifiers" && binder.parent() == Some(pattern))
        })
}

/// The lexical declaration kind of a binder that has no parser unit.
fn scala_lexical_binder_kind(binding: BindingKind, declaration: Node<'_>) -> DeclarationKind {
    match binding {
        // A type parameter is a parameter of its owner, as in Kotlin.
        BindingKind::TypeParameter => DeclarationKind::Parameter,
        BindingKind::Parameter if matches!(declaration.kind(), "lambda_expression" | "binding") => {
            DeclarationKind::LambdaParameter
        }
        BindingKind::Parameter => DeclarationKind::Parameter,
        BindingKind::ImportBinder => DeclarationKind::ImportAlias,
        BindingKind::PatternBinder => DeclarationKind::PatternVariable,
        BindingKind::LoopVariable => DeclarationKind::EnhancedForVariable,
        BindingKind::CatchOrResource => DeclarationKind::CatchParameter,
        BindingKind::Local => DeclarationKind::LocalVariable,
    }
}

fn binder_owner_node(node: Node<'_>) -> Node<'_> {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if matches!(
            parent.kind(),
            "parameter"
                | "class_parameter"
                | "binding"
                | "context_bound"
                | "lambda_expression"
                | "val_definition"
                | "var_definition"
                | "enumerator"
        ) {
            return parent;
        }
        current = parent;
    }
    node
}

fn is_member_value(node: Node<'_>) -> bool {
    let mut current = node.parent();
    while let Some(parent) = current {
        if matches!(parent.kind(), "val_definition" | "var_definition") {
            return parent.parent().is_some_and(|owner| {
                matches!(
                    owner.kind(),
                    "template_body" | "with_template_body" | "enum_body"
                )
            });
        }
        if matches!(
            parent.kind(),
            "block" | "indented_block" | "function_definition"
        ) {
            return false;
        }
        current = parent.parent();
    }
    false
}

fn has_opaque_modifier(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor).any(|child| {
        child.kind() == "opaque_modifier" || {
            let mut modifiers = child.walk();
            child.kind() == "modifiers"
                && child
                    .children(&mut modifiers)
                    .any(|modifier| modifier.kind() == "opaque_modifier")
        }
    })
}

fn is_type_declaration(kind: &str) -> bool {
    matches!(
        kind,
        "class_definition"
            | "trait_definition"
            | "object_definition"
            | "enum_definition"
            | "full_enum_case"
            | "package_object"
    )
}

/// The parents every case class and case object has without writing them, as
/// (type name, package route). Parentless templates receive `AnyRef` before
/// these compiler-added interfaces.
const SCALA_CASE_IMPLICIT_PARENTS: [(&str, &[&str]); 2] =
    [("Product", &["scala"]), ("Serializable", &["java", "io"])];

fn has_case_modifier(node: Node<'_>) -> bool {
    (0..node.child_count()).any(|index| {
        node.child(index)
            .is_some_and(|modifier| modifier.kind() == "case")
    }) || node
        .child_by_field_name("modifiers")
        .is_some_and(|modifiers| {
            (0..modifiers.child_count()).any(|index| {
                modifiers
                    .child(index)
                    .is_some_and(|modifier| modifier.kind() == "case")
            })
        })
}

fn scala_has_companion_object(node: Node<'_>, source: &str) -> bool {
    scala_companion_object(node, source).is_some()
}

/// The `object` beside `node` that has its name.
fn scala_companion_object<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let name = declaration_name(node)?;
    let parent = node.parent()?;
    let mut cursor = parent.walk();
    parent.named_children(&mut cursor).find(|sibling| {
        sibling.kind() == "object_definition"
            && declaration_name(*sibling).is_some_and(|sibling_name| {
                scala_identifier_spelling(node_text(sibling_name, source))
                    == scala_identifier_spelling(node_text(name, source))
            })
    })
}

fn pattern_invocation(node: Node<'_>) -> Option<(Node<'_>, ResolutionInvocationRole)> {
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "case_class_pattern" => {
                let target = parent.child_by_field_name("type")?;
                if terminal_identifier(target).is_some_and(|terminal| terminal.id() == node.id()) {
                    return Some((parent, ResolutionInvocationRole::Unapply));
                }
            }
            "infix_pattern" => {
                if parent
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.id() == node.id())
                {
                    return Some((parent, ResolutionInvocationRole::Unapply));
                }
            }
            "case_clause" | "catch_clause" | "val_definition" | "var_definition" => return None,
            _ => {}
        }
        current = parent;
    }
    None
}

/// The type a literal has by its syntax alone. A numeric literal that the
/// expected type could widen still has the type its spelling gives it; the
/// call that receives it decides whether that type applies.
fn scala_literal_type_name(kind: &str, literal: Node<'_>, source: &str) -> Option<&'static str> {
    let text = node_text(literal, source);
    Some(match kind {
        "integer_literal" if text.ends_with(['l', 'L']) => "scala.Long",
        "integer_literal" => "scala.Int",
        "floating_point_literal" if text.ends_with(['f', 'F']) => "scala.Float",
        "floating_point_literal" => "scala.Double",
        "boolean_literal" => "scala.Boolean",
        "character_literal" => "scala.Char",
        "string" => "java.lang.String",
        "null_literal" => "scala.Null",
        "unit" => "scala.Unit",
        _ => return None,
    })
}

fn scala_assignment_operator(operator: Node<'_>, source: &str) -> bool {
    let name = node_text(operator, source);
    operator.kind() == "operator_identifier"
        && name.ends_with('=')
        && !name.starts_with('=')
        && !matches!(name, "<=" | ">=" | "!=")
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    &source[node.byte_range()]
}

#[doc(hidden)]
pub fn scala_identifier_spelling(name: &str) -> &str {
    name.strip_prefix('`')
        .and_then(|name| name.strip_suffix('`'))
        .unwrap_or(name)
}

/// Encode the supported Scala operator spellings in a JVM member name.
pub fn scala_jvm_member_name(name: &str) -> String {
    let name = scala_identifier_spelling(name);
    let mut encoded = String::with_capacity(name.len());
    for character in name.chars() {
        match character {
            '~' => encoded.push_str("$tilde"),
            '=' => encoded.push_str("$eq"),
            '<' => encoded.push_str("$less"),
            '>' => encoded.push_str("$greater"),
            '!' => encoded.push_str("$bang"),
            '#' => encoded.push_str("$hash"),
            '%' => encoded.push_str("$percent"),
            '^' => encoded.push_str("$up"),
            '&' => encoded.push_str("$amp"),
            '|' => encoded.push_str("$bar"),
            '*' => encoded.push_str("$times"),
            '/' => encoded.push_str("$div"),
            '+' => encoded.push_str("$plus"),
            '-' => encoded.push_str("$minus"),
            ':' => encoded.push_str("$colon"),
            '\\' => encoded.push_str("$bslash"),
            '?' => encoded.push_str("$qmark"),
            '@' => encoded.push_str("$at"),
            character => encoded.push(character),
        }
    }
    encoded
}

fn scala_callable_parameter_count(callable: Node<'_>) -> u32 {
    let mut count = 0usize;
    let mut cursor = callable.walk();
    for parameters in callable
        .children_by_field_name("parameters", &mut cursor)
        .filter(|parameters| parameters.kind() == "parameters")
    {
        let mut cursor = parameters.walk();
        count += parameters
            .named_children(&mut cursor)
            .filter(|parameter| matches!(parameter.kind(), "parameter" | "class_parameter"))
            .count();
    }
    count
        .try_into()
        .expect("Scala JVM callable parameter count fits u32")
}

fn scala_case_class_has_repeated_parameter(node: Node<'_>) -> bool {
    super::declarations::scala_class_parameter_lists(node)
        .into_iter()
        .flat_map(|parameters| {
            let mut cursor = parameters.walk();
            parameters
                .named_children(&mut cursor)
                .filter(|parameter| matches!(parameter.kind(), "parameter" | "class_parameter"))
                .collect::<Vec<_>>()
        })
        .any(|parameter| {
            parameter
                .child_by_field_name("type")
                .is_some_and(crate::scala::graph::syntax::contains_repeated_parameter_type)
        })
}

fn scala_case_class_parameter_count(node: Node<'_>) -> u32 {
    let count = super::declarations::scala_class_parameter_lists(node)
        .into_iter()
        .map(|parameters| {
            let mut cursor = parameters.walk();
            parameters
                .named_children(&mut cursor)
                .filter(|parameter| matches!(parameter.kind(), "parameter" | "class_parameter"))
                .count()
        })
        .sum::<usize>();
    count
        .try_into()
        .expect("Scala case class JVM parameter count fits u32")
}

fn scala_enclosing_value_declaration(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node;
    loop {
        if matches!(
            current.kind(),
            "val_definition" | "var_definition" | "val_declaration" | "var_declaration"
        ) {
            return Some(current);
        }
        if matches!(
            current.kind(),
            "function_definition"
                | "function_declaration"
                | "class_definition"
                | "trait_definition"
                | "object_definition"
                | "enum_definition"
                | "lambda_expression"
        ) {
            return None;
        }
        current = current.parent()?;
    }
}

pub(super) fn import_clauses<'tree>(
    node: Node<'tree>,
) -> Vec<(Vec<Node<'tree>>, Vec<Node<'tree>>)> {
    let mut clauses = Vec::new();
    let mut path = Vec::new();
    let mut selectors = Vec::new();
    for index in 0..node.child_count() {
        let Some(child) = node.child(index) else {
            continue;
        };
        if child.kind() == "," {
            if !path.is_empty() || !selectors.is_empty() {
                clauses.push((std::mem::take(&mut path), std::mem::take(&mut selectors)));
            }
            continue;
        }
        if !child.is_named() {
            continue;
        }
        if field_name_in_parent(node, child) == Some("path") {
            path.push(child);
            continue;
        }
        selectors.extend(import_selector_nodes(child));
    }
    if !path.is_empty() || !selectors.is_empty() {
        clauses.push((path, selectors));
    }
    clauses
}

fn import_selector_nodes<'tree>(node: Node<'tree>) -> Vec<Node<'tree>> {
    if node.kind() == "namespace_selectors" {
        let mut cursor = node.walk();
        return node.named_children(&mut cursor).collect();
    }
    if matches!(
        node.kind(),
        "namespace_wildcard" | "as_renamed_identifier" | "arrow_renamed_identifier"
    ) {
        return vec![node];
    }
    let mut stack = vec![node];
    let mut selectors = Vec::new();
    while let Some(parent) = stack.pop() {
        let mut cursor = parent.walk();
        let children = parent.named_children(&mut cursor).collect::<Vec<_>>();
        for child in children.into_iter().rev() {
            if child.kind() == "namespace_selectors" {
                let mut cursor = child.walk();
                selectors.extend(child.named_children(&mut cursor));
            } else if matches!(
                child.kind(),
                "namespace_wildcard" | "as_renamed_identifier" | "arrow_renamed_identifier"
            ) {
                selectors.push(child);
            } else {
                stack.push(child);
            }
        }
    }
    selectors
}

fn has_package_scope_ancestor(node: Node<'_>) -> bool {
    let mut current = node.parent();
    while let Some(parent) = current {
        if parent.kind() == "package_object"
            || (parent.kind() == "package_clause" && parent.child_by_field_name("body").is_some())
        {
            return true;
        }
        current = parent.parent();
    }
    false
}

/// Resolve a canonical package region to its authored segment. Recovered
/// paths that cannot be represented by the same segments are unavailable.
pub(super) fn scala_package_boundary_node<'tree>(
    node: Node<'tree>,
    package_contexts: &crate::scala::graph::syntax::ScalaPackageContextIndex,
    package: &str,
) -> Option<Node<'tree>> {
    let mut root = node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let (start, end) = package_contexts.package_boundary_at(node.start_byte(), package)?;
    let segment = root.named_descendant_for_byte_range(start, end)?;
    (segment.start_byte() == start && segment.end_byte() == end).then_some(segment)
}

fn package_ancestor_nodes<'tree>(node: Node<'tree>) -> Vec<Node<'tree>> {
    let mut packages = Vec::new();
    let mut current = Some(node);
    while let Some(candidate) = current {
        if matches!(candidate.kind(), "package_clause" | "package_object") {
            packages.push(candidate);
        }
        current = candidate.parent();
    }
    packages.reverse();
    packages
}

fn package_name_nodes<'tree>(name: Node<'tree>) -> Vec<Node<'tree>> {
    let mut stack = vec![name];
    let mut identifiers = Vec::new();
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "identifier" | "operator_identifier") {
            identifiers.push(node);
            continue;
        }
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        stack.extend(children.into_iter().rev());
    }
    identifiers.sort_unstable_by_key(Node::start_byte);
    identifiers
}

fn nearest_ancestor<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    let mut current = Some(node);
    while let Some(candidate) = current {
        if candidate.kind() == kind {
            return Some(candidate);
        }
        current = candidate.parent();
    }
    None
}

fn nearest_path_chain(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if matches!(
            parent.kind(),
            "stable_identifier" | "stable_type_identifier" | "scoped_type_identifier"
        ) {
            return Some(parent);
        }
        if matches!(
            parent.kind(),
            "field_expression" | "call_expression" | "function_definition" | "block"
        ) {
            return None;
        }
        current = parent.parent();
    }
    None
}

fn scope_is_ancestor(
    scopes: &[ResolutionScopeFact],
    ancestor: ResolutionScopeId,
    mut descendant: ResolutionScopeId,
) -> bool {
    loop {
        if ancestor == descendant {
            return true;
        }
        let Some(parent) = scopes[descendant.index()].parent else {
            return false;
        };
        descendant = parent;
    }
}

/// `this` is an `identifier` node in this grammar, so it is told apart by its
/// spelling.
fn is_this_identifier(node: Node<'_>, source: &str) -> bool {
    node.kind() == "identifier" && node_text(node, source) == "this"
}

/// `super` is a keyword in this grammar's identifier position, not a value the
/// source declares. Only a `super.member` selection gives it a type.
fn is_super_identifier(node: Node<'_>, source: &str) -> bool {
    node.kind() == "identifier" && node_text(node, source) == "super"
}

fn is_this_or_super_identifier(node: Node<'_>, source: &str) -> bool {
    node.kind() == "identifier" && matches!(node_text(node, source), "this" | "super")
}

fn is_call_target(node: Node<'_>) -> bool {
    // Successive argument lists do not turn the constructed type into an
    // ordinary callable. Explicit creation publishes its own constructor ref.
    if super::graph::syntax::explicit_constructor_reference(node) {
        return false;
    }
    // SLS 6.12.3: `left op right` applies the member `op` of its receiver
    // operand, so the operator is the callee of the infix application.
    if is_infix_operator(node) {
        return true;
    }
    let mut child = node;
    while let Some(parent) = child.parent() {
        // The type an instance expression constructs is never a callee. With
        // early definitions the grammar wraps that expression in an
        // application whose arguments are its template body - `new { ... }
        // with pkg.Trait { ... }` - and the constructed type would otherwise
        // read as a call target with no call.
        if parent.kind() == "instance_expression"
            && !matches!(child.kind(), "early_defs" | "template_body")
        {
            return false;
        }
        if parent.kind() == "call_expression" {
            let is_function = parent
                .child_by_field_name("function")
                .is_some_and(|function| function.id() == child.id());
            let callable = if child.kind() == "generic_function" {
                child
                    .child_by_field_name("function")
                    .and_then(terminal_identifier)
            } else {
                terminal_identifier(child)
            };
            return is_function && callable.is_some_and(|terminal| terminal.id() == node.id());
        }
        if matches!(
            parent.kind(),
            "function_definition" | "block" | "template_body"
        ) {
            return false;
        }
        child = parent;
    }
    false
}

fn is_assignment_target(node: Node<'_>) -> bool {
    let mut expression = node;
    while let Some(parent) = expression.parent() {
        if parent.kind() == "field_expression"
            && parent.child_by_field_name("field") == Some(expression)
        {
            expression = parent;
            continue;
        }
        return parent.kind() == "assignment_expression"
            && !is_named_argument(parent)
            && parent.child_by_field_name("left") == Some(expression);
    }
    false
}

fn bare_reference_has_no_expected_type(node: Node<'_>, source: &str) -> bool {
    let mut expression = node;
    while let Some(parent) = expression.parent() {
        match parent.kind() {
            "parenthesized_expression" => expression = parent,
            "field_expression" if parent.child_by_field_name("field") == Some(expression) => {
                expression = parent;
            }
            "field_expression" => {
                return parent.child_by_field_name("value") == Some(expression);
            }
            "infix_expression" => {
                // SLS 2.13 6.12.3: a colon-ending infix operator is applied
                // on the right operand, so the left operand is an argument
                // and may receive its formal's expected type. The right
                // operand of a left-associative operator is likewise an
                // argument; neither earns a no-expected-type certificate.
                return parent.child_by_field_name("left") == Some(expression)
                    && super::graph::syntax::infix_operator(source, parent)
                        .is_some_and(|operator| !operator.ends_with(':'));
            }
            "val_definition" | "var_definition" => {
                return parent.child_by_field_name("value") == Some(expression)
                    && parent.child_by_field_name("type").is_none();
            }
            "block" | "indented_block" => {
                return expression.next_named_sibling().is_some();
            }
            "template_body" => return true,
            _ => return false,
        }
    }
    false
}

fn is_infix_operator(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "infix_expression"
            && parent
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.id() == node.id())
    })
}

/// The operand an expression-position member is selected on: the value of
/// `receiver.member`, or the receiver operand of `left member right`.
fn scala_member_receiver<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let parent = node.parent()?;
    match parent.kind() {
        "field_expression"
            if parent
                .child_by_field_name("field")
                .is_some_and(|field| field.id() == node.id()) =>
        {
            parent.child_by_field_name("value")
        }
        "infix_expression" if is_infix_operator(node) => {
            super::graph::syntax::infix_receiver_and_argument(source, parent)
                .map(|(receiver, _)| receiver)
        }
        // `rows toList`: the grammar spells neither operand in a field, so
        // the operator is the last identifier-kind named child and the
        // named child before it is the receiver (mirrors the structural
        // postfix reading).
        "postfix_expression" => {
            // The structural reading classifies the operator child; the
            // receiver is the non-extra named child before it.
            if postfix_operator_node(parent).map(|operator| operator.id()) != Some(node.id()) {
                return None;
            }
            let mut cursor = parent.walk();
            let named = parent
                .named_children(&mut cursor)
                .filter(|child| !child.is_extra())
                .collect::<Vec<_>>();
            let operator_index = named.iter().position(|child| child.id() == node.id())?;
            if operator_index > 0 {
                Some(named[operator_index - 1])
            } else {
                None
            }
        }
        _ => None,
    }
}

fn scala_callable_receiver_origin(
    node: Node<'_>,
    source: &str,
) -> ResolutionCallableReceiverOrigin {
    match scala_member_receiver(node, source) {
        None => ResolutionCallableReceiverOrigin::Implicit,
        Some(receiver) if contains_kind(receiver, "super") => {
            ResolutionCallableReceiverOrigin::Super
        }
        Some(_) => ResolutionCallableReceiverOrigin::ExplicitExpression,
    }
}

/// Whether a binder kind declares a definition in `namespace`, the shape a
/// root export's binder must have for that namespace.
fn scala_binder_namespace_matches_kind(
    kind: ResolutionBinderKind,
    namespace: ResolutionNamespace,
) -> bool {
    match kind {
        ResolutionBinderKind::Type => namespace == ResolutionNamespace::Type,
        ResolutionBinderKind::Callable => namespace == ResolutionNamespace::Callable,
        ResolutionBinderKind::Constructor => namespace == ResolutionNamespace::Constructor,
        ResolutionBinderKind::Field
        | ResolutionBinderKind::Local
        | ResolutionBinderKind::Parameter
        | ResolutionBinderKind::Pattern => namespace == ResolutionNamespace::Value,
        ResolutionBinderKind::Alias { .. } | ResolutionBinderKind::Import => {
            namespace != ResolutionNamespace::TypeOrValue
        }
        ResolutionBinderKind::Macro => namespace == ResolutionNamespace::Macro,
    }
}

fn scala_occurrence_namespace(
    node: Node<'_>,
    role: OccurrenceRole,
    source: &str,
) -> Option<ResolutionNamespace> {
    if is_call_target(node) {
        return Some(ResolutionNamespace::Callable);
    }
    if role == OccurrenceRole::PatternPosition
        && nearest_ancestor(node, "case_class_pattern")
            .and_then(|pattern| pattern.child_by_field_name("type"))
            .and_then(terminal_identifier)
            .is_some_and(|terminal| terminal.id() == node.id())
        && qualified_path_segments(node, source).is_none()
    {
        return Some(ResolutionNamespace::TypeOrValue);
    }
    Some(match role {
        OccurrenceRole::TypeOperand => ResolutionNamespace::Type,
        // A receiver names a value or an object (a type object whose members
        // are selected), exactly as a Java or Kotlin receiver does.
        OccurrenceRole::MemberPosition | OccurrenceRole::ReceiverPosition => {
            ResolutionNamespace::TypeOrValue
        }
        OccurrenceRole::ValueReference | OccurrenceRole::PatternPosition => {
            ResolutionNamespace::Value
        }
        _ => return None,
    })
}

/// Whether `node` is the selector of a type projection `Owner#Member`.
fn is_projected_selector(node: Node<'_>) -> bool {
    nearest_ancestor(node, "projected_type").is_some_and(|projected| {
        projected
            .child_by_field_name("selector")
            .is_some_and(|selector| selector.id() == node.id())
    })
}

/// The type a projection owner is written as, without the grouping forms the
/// grammar puts around it: a type application (`F[A]`) and a parenthesized
/// type, which Scala's grammar spells as a one-element `tuple_type`. A real
/// tuple has two or more elements and is returned unchanged, so `(A#B)#C` and
/// `F[A]#B` read their owner exactly as `A#B#C` does. A comment is an extra
/// node, never an element, so `(A#B /* c */)#C` is still one element.
fn unwrap_type_grouping(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        match node.kind() {
            "generic_type" => node = node.child_by_field_name("type")?,
            "tuple_type" => {
                let mut elements = named_children_iter(node).filter(|element| !element.is_extra());
                let only = elements.next()?;
                if elements.next().is_some() {
                    return Some(node);
                }
                node = only;
            }
            _ => return Some(node),
        }
    }
}

fn qualified_path_segments<'source>(
    terminal: Node<'source>,
    source: &'source str,
) -> Option<Vec<Node<'source>>> {
    if let Some(projected) = nearest_ancestor(terminal, "projected_type")
        && projected
            .child_by_field_name("selector")
            .is_some_and(|selector| selector.id() == terminal.id())
    {
        let owner_type = unwrap_type_grouping(projected.child_by_field_name("type")?)?;
        let owner_terminal = terminal_identifier(owner_type)?;
        let mut segments = if let Some(root) = scala_path_root(owner_terminal) {
            scala_path_segments(root)?
        } else {
            vec![owner_terminal]
        };
        if segments.last().map(Node::id) != Some(owner_terminal.id()) {
            return None;
        }
        segments.push(terminal);
        return Some(segments);
    }

    if let Some(root) = scala_path_root(terminal)
        && let Some(segments) = scala_path_segments(root)
        && segments.len() > 1
        && segments.last().is_some_and(|segment| *segment == terminal)
    {
        return Some(segments);
    }

    if !matches!(terminal.kind(), "identifier" | "type_identifier")
        || (terminal.kind() == "identifier"
            && !node_text(terminal, source)
                .chars()
                .next()
                .is_some_and(char::is_uppercase))
    {
        return None;
    }
    let mut expression = terminal.parent().filter(|parent| {
        parent.kind() == "field_expression" && parent.child_by_field_name("field") == Some(terminal)
    })?;
    let mut segments = Vec::new();
    loop {
        segments.push(expression.child_by_field_name("field")?);
        let value = expression.child_by_field_name("value")?;
        if value.kind() == "field_expression" {
            expression = value;
            continue;
        }
        if !matches!(value.kind(), "identifier" | "type_identifier") {
            return None;
        }
        segments.push(value);
        break;
    }
    segments.reverse();
    let is_intermediate_receiver = expression.parent().is_some_and(|parent| {
        parent.kind() == "field_expression"
            && parent
                .child_by_field_name("value")
                .is_some_and(|value| value.id() == expression.id())
    });
    // A two-segment selection `Owner.member` is a stable path when its head
    // names a singleton owner (an uppercase object name, such as the companion
    // of a sealed trait). Scala resolves the head as a value or a type, so the
    // selection stays on the TypeOrValue route and publishes its root reference.
    let head_names_singleton = segments.first().is_some_and(|head| {
        matches!(head.kind(), "identifier" | "type_identifier")
            && node_text(*head, source)
                .chars()
                .next()
                .is_some_and(char::is_uppercase)
    });
    (segments.last().is_some_and(|segment| *segment == terminal)
        && (segments.len() > 2 || is_intermediate_receiver || head_names_singleton))
        .then_some(segments)
}

fn qualified_path_segments_for_prefix(node: Node<'_>) -> Option<Vec<Node<'_>>> {
    let root = nearest_path_chain(node)?;
    let root = scala_path_root(root)?;
    let segments = scala_path_segments(root)?;
    (segments.len() > 1
        && segments[..segments.len() - 1]
            .iter()
            .any(|segment| segment.id() == node.id()))
    .then_some(segments)
}

fn scala_qualified_path_anchor(segments: &[Node<'_>], source: &str) -> ResolutionRootImportAnchor {
    if segments
        .first()
        .is_some_and(|segment| node_text(*segment, source) == "_root_")
    {
        ResolutionRootImportAnchor::Absolute
    } else {
        ResolutionRootImportAnchor::Lexical
    }
}

fn scala_path_root(node: Node<'_>) -> Option<Node<'_>> {
    let mut root = node;
    while let Some(parent) = root
        .parent()
        .filter(|parent| is_scala_path_kind(parent.kind()))
    {
        root = parent;
    }
    is_scala_path_kind(root.kind()).then_some(root)
}

fn scala_path_segments(root: Node<'_>) -> Option<Vec<Node<'_>>> {
    let mut segments = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "identifier" | "operator_identifier" | "type_identifier"
        ) {
            segments.push(node);
            continue;
        }
        if !is_scala_path_kind(node.kind()) {
            return None;
        }
        let children = non_comment_named_children(node).collect::<Vec<_>>();
        stack.extend(children.into_iter().rev());
    }
    Some(segments)
}

fn is_scala_path_kind(kind: &str) -> bool {
    matches!(
        kind,
        "stable_identifier" | "stable_type_identifier" | "scoped_type_identifier"
    )
}

fn terminal_identifier(root: Node<'_>) -> Option<Node<'_>> {
    let mut stack = vec![root];
    let mut last = None;
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "identifier" | "operator_identifier" | "type_identifier"
        ) {
            last = Some(node);
        }
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        stack.extend(children.into_iter().rev());
    }
    last
}

fn scala_callable_result_type_head(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node;
    loop {
        match current.kind() {
            "type_identifier" => return Some(current),
            "stable_type_identifier" | "scoped_type_identifier" | "projected_type" => {
                return terminal_identifier(current);
            }
            "generic_type" => current = current.child_by_field_name("type")?,
            "annotated_type" => {
                current = non_comment_named_children(current)
                    .find(|child| child.kind() != "annotation")?;
            }
            "repeated_parameter_type" | "by_name_type" | "lazy_parameter_type" => {
                current = non_comment_named_children(current).next()?;
            }
            _ => return None,
        }
    }
}

fn scala_intrinsic_declared_type_name(node: Node<'_>) -> Option<String> {
    let arity = match node.kind() {
        "function_type" => {
            non_comment_named_child_count(node.child_by_field_name("parameter_types")?)
        }
        "tuple_type" => non_comment_named_child_count(node),
        _ => return None,
    };
    let constructor = match node.kind() {
        "function_type" => "scala.Function",
        "tuple_type" => "scala.Tuple",
        _ => unreachable!(),
    };
    Some(format!("{constructor}{arity}"))
}

fn contains_kind(root: Node<'_>, kind: &str) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == kind {
            return true;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    false
}

fn is_named_argument(node: Node<'_>) -> bool {
    if node.kind() != "assignment_expression" {
        return false;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    parent.kind() == "arguments"
        && node
            .child_by_field_name("left")
            .is_some_and(|name| matches!(name.kind(), "identifier" | "operator_identifier"))
}

/// The base creation of a constructor's successive argument lists.
fn scala_constructor_instance(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "call_expression" {
        node = node.child_by_field_name("function")?;
    }
    (node.kind() == "instance_expression").then_some(node)
}

/// Does an enclosing call expression apply this application's value?
///
/// `f(a)(b)` puts the inner application directly in the outer call's function
/// field, and `(f(a))(b)` wraps it in parentheses. Both apply one source
/// callee, so the call site and call fact belong to the outer application.
/// Without this, the parenthesized spelling publishes two call facts that
/// share one callee reference, which the typed lowerer rejects.
fn application_is_curried_function(node: Node<'_>) -> bool {
    let mut expression = node;
    while let Some(parent) = expression.parent() {
        // A wrapper that keeps the chain in one application: parentheses, a
        // type-argument application of the callee, or an eta-expansion of the
        // next application. `f[T](a)(b)` and `(o()_)("")` apply one callee,
        // exactly as `f(a)(b)` does, so the outer application owns every list.
        // A type-argument application written on an application applies the
        // value that application returns, which is a separate call site.
        let wraps_application = match parent.kind() {
            "parenthesized_expression" => true,
            // `f[T](a)` applies type arguments to the callee and keeps one
            // application, but `f(a)[T]` applies them to the value `f(a)`
            // returns: a polymorphic function, not `f`'s own type arguments.
            "generic_function" => {
                field_name_in_parent(parent, expression) == Some("function")
                    && !applies_an_application(expression)
            }
            "method_value" => first_non_extra_named_child(parent)
                .is_some_and(|wrapped| wrapped.id() == expression.id()),
            _ => false,
        };
        if !wraps_application {
            return parent.kind() == "call_expression"
                && field_name_in_parent(parent, expression) == Some("function");
        }
        expression = parent;
    }
    false
}

/// Does this expression apply arguments or an operator, so that anything
/// written on it applies the value it returns rather than its callee?
///
/// `f(a)` and `a op b` apply; a callee such as `f`, `w.m` or `f[T]` does not.
/// Parentheses and a type-argument application of the callee are looked
/// through, so `(f(a))[T]` and `f(a)[T][U]` answer for `f(a)`.
fn applies_an_application(mut expression: Node<'_>) -> bool {
    loop {
        match expression.kind() {
            "call_expression" | "infix_expression" => return true,
            "parenthesized_expression" => {
                let inner = unwrap_parenthesized_expression(expression);
                if inner.id() == expression.id() {
                    return false;
                }
                expression = inner;
            }
            "generic_function" => match expression.child_by_field_name("function") {
                Some(function) => expression = function,
                None => return false,
            },
            _ => return false,
        }
    }
}

/// A type-argument application written on an application rather than on a
/// callee: `f(a)[T]` applies `[T]` to the value `f(a)` returns. Scala 3 admits
/// a method returning a polymorphic function, so this is a separate call site
/// on that returned value and never part of `f`'s own call.
fn type_application_applies_call_result(node: Node<'_>) -> bool {
    node.kind() == "generic_function"
        && node
            .child_by_field_name("function")
            .is_some_and(applies_an_application)
}

/// Only definitions directly owned by an extension group inherit its receiver.
/// A local def nested inside an extension method is an ordinary local callable.
fn enclosing_extension_definition(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        let parent = node.parent()?;
        match parent.kind() {
            "extension_definition" => return Some(parent),
            "block" | "indented_block" => node = parent,
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scala_expression_edges_match_pinned_grammar() {
        let nodes: Vec<serde_json::Value> =
            serde_json::from_str(brokk_tree_sitter_scala::NODE_TYPES).unwrap();
        let named = |kind: &str| {
            nodes
                .iter()
                .find(|n| n["named"] == true && n["type"] == kind)
                .unwrap()
        };
        let subtypes = |kind: &str| -> HashSet<&str> {
            named(kind)["subtypes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n["type"].as_str().unwrap())
                .collect()
        };
        let expressions = subtypes("expression");
        let patterns = subtypes("_pattern");
        let mut family: HashSet<&str> = expressions.difference(&patterns).copied().collect();
        family.extend([
            "expression",
            "do_while_expression",
            "indented_block",
            "indented_cases",
        ]);
        let mut kinds = expressions.clone();
        kinds.extend(["do_while_expression", "indented_block", "indented_cases"]);
        assert_eq!(kinds, SCALA_EXPRESSION_KINDS.iter().copied().collect());
        let mut fields = HashSet::default();
        let mut mixed = HashSet::default();
        let mut arguments = HashSet::default();
        let mut parents = HashSet::default();
        for node in nodes.iter().filter(|n| n["named"] == true) {
            let parent = node["type"].as_str().unwrap();
            if parent != "enumerator"
                && !patterns.contains(parent)
                && node["children"]["types"].as_array().is_some_and(|types| {
                    types
                        .iter()
                        .any(|t| t["named"] == true && t["type"] == "expression")
                })
            {
                parents.insert(parent);
            }
            let Some(entries) = node["fields"].as_object() else {
                continue;
            };
            for (field, value) in entries {
                let types: HashSet<&str> = value["types"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|t| t["named"] == true)
                    .map(|t| t["type"].as_str().unwrap())
                    .collect();
                if !types.is_empty() && types.is_subset(&family) {
                    fields.insert((parent, field.as_str()));
                }
                if types.contains("expression")
                    && types.contains("_definition")
                    && types
                        .iter()
                        .all(|t| *t == "_definition" || family.contains(t))
                {
                    mixed.insert((parent, field.as_str()));
                }
                if types.contains("arguments")
                    && types
                        .iter()
                        .all(|t| ["arguments", "block", "case_block", "colon_argument"].contains(t))
                {
                    arguments.insert((parent, field.as_str()));
                }
            }
        }
        assert_eq!(fields, SCALA_EXPRESSION_FIELDS.iter().copied().collect());
        assert_eq!(
            mixed,
            SCALA_MIXED_EXPRESSION_FIELDS.iter().copied().collect()
        );
        assert_eq!(
            arguments,
            SCALA_EXPRESSION_ARGUMENT_FIELDS.iter().copied().collect()
        );
        assert_eq!(
            parents,
            SCALA_UNFIELDED_EXPRESSION_PARENTS.iter().copied().collect()
        );
    }

    #[test]
    fn comprehension_boundaries_follow_enumerator_shape() {
        for (expression, expected) in [
            ("for (x <- xs) consume(x)", vec!["foreach"]),
            ("for (x <- xs; y <- xs) yield x", vec!["map", "flatMap"]),
            ("for (x <- xs; y = x) consume(y)", vec!["map", "foreach"]),
            (
                "for (x <- xs if x > 0) consume(x)",
                vec!["withFilter", "filter", "foreach"],
            ),
            (
                "for ((x, y) <- xs) consume(x)",
                vec!["withFilter", "filter", "foreach"],
            ),
            (
                "for (x: T <- xs) consume(x)",
                vec!["withFilter", "filter", "foreach"],
            ),
            (
                "for (x <- xs; y <- ) yield x",
                vec!["map", "flatMap", "withFilter", "filter", "foreach"],
            ),
        ] {
            let parsed = parse(&format!("object O {{ def f = {expression} }}"));
            let facts = &parsed.resolution_facts;
            for name in ["map", "flatMap", "withFilter", "filter", "foreach"] {
                let present = facts.gaps.iter().any(|gap| gap.kind == ResolutionGapKind::ConventionBoundary && matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name: actual, .. }) if facts.names[actual.index()].spelling == name));
                assert_eq!(present, expected.contains(&name), "{expression}: {name}");
            }
        }
    }

    /// Everything a resolution fact walk publishes that does not depend on
    /// byte offsets, so a source and its comment-free twin must agree.
    fn offset_free_shape(source: &str) -> String {
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let mut sites = facts
            .sites
            .iter()
            .map(|site| format!("{:?}", site.kind))
            .collect::<Vec<_>>();
        sites.sort();
        let mut identifiers = facts
            .identifiers
            .iter()
            .map(|identifier| {
                format!(
                    "{:?}:{}",
                    identifier.role,
                    facts.names[identifier.name.index()].spelling
                )
            })
            .collect::<Vec<_>>();
        identifiers.sort();
        let mut gaps = facts
            .gaps
            .iter()
            .map(|gap| format!("{:?}", gap.kind))
            .collect::<Vec<_>>();
        gaps.sort();
        let mut seeds = facts
            .intrinsic_type_seeds
            .iter()
            .map(|seed| facts.names[seed.name.index()].spelling.clone())
            .collect::<Vec<_>>();
        seeds.sort();
        format!(
            "sites={sites:?}\nidentifiers={identifiers:?}\ngaps={gaps:?}\nseeds={seeds:?}\n\
             call_lists={}\ncall_arguments={}\ntype_slots={}\ntransfers={}\nbinders={}",
            facts.call_argument_lists.len(),
            facts.call_arguments.len(),
            facts.type_slots.len(),
            facts.type_transfers.len(),
            facts.binders.len(),
        )
    }

    #[test]
    #[hardwon(
        "#23546: Scala resolution walks counted comment extras as call arguments, function and tuple type elements, given-name type arguments, path segments and constructed types"
    )]
    fn comment_extras_do_not_change_resolution_facts() {
        // Each source places `/*c*/ ` beside one walked list. Removing the
        // comments leaves the same program, so the published facts must match.
        for commented in [
            "object O { def f(a: Int, b: Int) = 1; def g = f(1, /*c*/ 2) }",
            "object O { def f(a: Int)(b: Int) = 1; def g = f(/*c*/ 1)(/*c*/ 2) }",
            "class C(a: Int, b: Int); object O { def g = new C(1, /*c*/ 2) }",
            "class C; object O { def g = new /*c*/ C() }",
            "class C; object O { def h(c: C) = 1; def g = h(new /*c*/ C()) }",
            "class C; object O { val x = new /*c*/ C; val y = new /*c*/ C() }",
            "class C; object O { def h(c: C) = 1; def g = h(new /*c*/ C) }",
            "class C; object O { val v: C /*c*/ @deprecated = ???; def f(x: C /*c*/ @deprecated): C /*c*/ @deprecated = x }",
            "object O { val h: (Int, /*c*/ String) => Int = ??? }",
            "object O { val t: (Int, /*c*/ String) = ??? }",
            "object O { given Ord[/*c*/ Int] = ???; given (Int, /*c*/ String) = ??? }",
            "object O { val v: a./*c*/ B = ???; def f(x: a./*c*/ B): Int = 1 }",
            "object O { def f(x: /*c*/ Int*): Int = 1; def g(x: => /*c*/ Int): Int = x }",
            "object O { def f(x: Int /*c*/ @deprecated): Int = x }",
            "trait T { self: /*c*/ (A, B) => ; def f = 1 }",
            "trait T { self: /*c*/ A with B => ; def f = 1 }",
        ] {
            let plain = commented.replace("/*c*/ ", "");
            assert_ne!(commented, plain);
            assert_eq!(
                offset_free_shape(commented),
                offset_free_shape(&plain),
                "{commented}"
            );
        }

        // The shared shape comparison must not pass because nothing was
        // published: the commented sources lower real arguments and seeds.
        let call = parse("object O { def f(a: Int, b: Int) = 1; def g = f(1, /*c*/ 2) }");
        assert_eq!(call.resolution_facts.call_arguments.len(), 2);
        let facts = parse("object O { val h: (Int, /*c*/ String) => Int = ???; val t: (Int, /*c*/ String) = ??? }")
            .resolution_facts;
        let seeds = facts
            .intrinsic_type_seeds
            .iter()
            .map(|seed| facts.names[seed.name.index()].spelling.as_str())
            .collect::<Vec<_>>();
        assert!(seeds.contains(&"scala.Function2"), "{seeds:?}");
        assert!(seeds.contains(&"scala.Tuple2"), "{seeds:?}");
        let facts =
            parse("object O { given Ord[/*c*/ Int] = ???; given (Int, /*c*/ String) = ??? }")
                .resolution_facts;
        let declared = facts
            .identifiers
            .iter()
            .filter(|identifier| identifier.role == ResolutionIdentifierRole::Declaration)
            .map(|identifier| facts.names[identifier.name.index()].spelling.as_str())
            .collect::<Vec<_>>();
        assert!(declared.contains(&"given_Ord_Int"), "{declared:?}");
        assert!(declared.contains(&"given_Int_String"), "{declared:?}");
    }

    #[test]
    #[hardwon(
        "#23546: a comment between a for-comprehension pattern and `<-` became the generator source, so the loop variable activated inside its own generator"
    )]
    fn comment_extras_do_not_move_enumerator_activation() {
        let source = "object O { def f(x: List[Int]) = for (x /*c*/ <- x) yield x }";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let generator_end = source.find("<- x").expect("generator") + "<- x".len();
        let loop_variable = facts
            .binders
            .iter()
            .find(|binder| {
                binder.kind == ResolutionBinderKind::Pattern
                    && facts.sites[binder.declaration.index()].start_byte
                        == source.find("(x /*c*/").unwrap() + 1
            })
            .expect("loop variable binder");
        assert_eq!(
            loop_variable.activation_start, generator_end,
            "the loop variable must activate after its generator source"
        );
    }

    #[test]
    fn member_type_census_classifies_every_scala_type_body_member() {
        crate::member_type_coverage::assert_census_covers_grammar(
            brokk_tree_sitter_scala::NODE_TYPES,
            &SCALA_MEMBER_TYPE_CENSUS,
        );
    }

    use brokk_bifrost_core::analyzer::model::ProjectFile;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportDemandTarget;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Parser;

    #[test]
    #[hardwon("#20905: this-qualified paths reused value members as type-or-value routes")]
    fn issue_20905_this_path() {
        let parsed = parse("object O { object a { val B = 1 }; this.a.B }");
        let facts = &parsed.resolution_facts;
        let find = |name: &str| {
            facts
                .identifiers
                .iter()
                .find(|i| {
                    i.role == ResolutionIdentifierRole::Reference
                        && facts.names[i.name.index()].spelling == name
                })
                .unwrap()
        };
        let a = find("a");
        let b = find("B");
        assert_eq!(a.namespace, ResolutionNamespace::Value);
        assert!(a.qualifier.is_none());
        assert!(b.qualifier.is_some());
        assert!(!facts.root_references.iter().any(|r| r.reference == b.site));
        assert!(
            !facts
                .reference_enumeration_gaps
                .iter()
                .any(|gap| gap.site == a.site || gap.site == b.site)
        );
    }

    #[test]
    #[hardwon("#20905: a this-qualified type path fell back to an unqualified type lookup")]
    fn issue_20905_this_qualified_type_path_is_never_unqualified() {
        // `this.a.T` and `this.T` have no receiver to qualify their terminal
        // and no this_scope member route in type position, so the producer must
        // leave them incomplete. An unqualified terminal would bind the
        // enclosing `C.T` or the method's own type parameter `T`.
        for source in [
            "class C { object a { type T = Int }; type T = String; type X = this.a.T }",
            "class C { type T = String; def f[T]: this.T = ??? }",
        ] {
            let parsed = parse(source);
            let facts = &parsed.resolution_facts;
            let terminal = source.rfind('T').expect("the path terminal");
            assert!(
                !facts.identifiers.iter().any(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Reference
                        && facts.sites[identifier.site.index()].start_byte == terminal
                }),
                "{source:?}: the path terminal must publish no unqualified reference"
            );
            assert!(
                facts.reference_enumeration_gaps.iter().any(|gap| {
                    facts.sites[gap.site.index()].start_byte == terminal
                        && gap.kind == ResolutionGapKind::UnsupportedRoute
                }),
                "{source:?}: the path terminal must leave its enumeration incomplete"
            );
        }
        // `C.this.a.T` keeps its whole route: the terminal stays qualified and
        // carries the ambiguity gap, so it cannot bind `C.T` either.
        let qualified =
            "class C { object a { type T = Int }; type T = String; type X = C.this.a.T }";
        let parsed = parse(qualified);
        let facts = &parsed.resolution_facts;
        let terminal = qualified.rfind('T').expect("the path terminal");
        let identifier = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && facts.sites[identifier.site.index()].start_byte == terminal
            })
            .expect("the qualified terminal keeps its reference");
        assert!(
            identifier.qualifier.is_some(),
            "C.this.a.T must keep its receiver"
        );
        assert!(
            facts.gaps.iter().any(|gap| {
                gap.site == identifier.site && gap.kind == ResolutionGapKind::AmbiguousQualifiedType
            }),
            "C.this.a.T must stay ambiguous"
        );
        // The value-position this_scope route is unchanged.
        let parsed = parse("object O { val x = 1; val y = this.x }");
        let facts = &parsed.resolution_facts;
        let x = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && facts.names[identifier.name.index()].spelling == "x"
            })
            .expect("this.x keeps its member reference");
        assert_eq!(x.namespace, ResolutionNamespace::Value);
        assert!(x.qualifier.is_none());
        assert!(
            !facts
                .reference_enumeration_gaps
                .iter()
                .any(|gap| gap.site == x.site)
        );
    }

    #[test]
    #[hardwon("#20905: nested projected type reused a terminal as a root")]
    fn issue_20905_nested_projection() {
        let parsed = parse("type X = A#B#C");
        let facts = &parsed.resolution_facts;
        assert!(
            facts
                .reference_enumeration_gaps
                .iter()
                .any(|gap| facts.sites[gap.site.index()].start_byte == 13)
        );
        assert!(
            facts
                .identifiers
                .iter()
                .any(|i| facts.names[i.name.index()].spelling == "B"
                    && i.role == ResolutionIdentifierRole::Reference)
        );
        // Scala 2 writes a parenthesized projection owner as a one-element
        // tuple_type. The outer selector must read as incomplete here too,
        // never as a `B.C` lookup that could select an unrelated lexical B.
        let parsed = parse("type X = (A#B)#C");
        let facts = &parsed.resolution_facts;
        assert!(
            facts
                .reference_enumeration_gaps
                .iter()
                .any(|gap| facts.sites[gap.site.index()].start_byte == 15),
            "the outer selector of (A#B)#C must leave its enumeration incomplete: {:?}",
            facts.reference_enumeration_gaps
        );
        assert!(
            facts
                .identifiers
                .iter()
                .any(|i| facts.names[i.name.index()].spelling == "B"
                    && i.role == ResolutionIdentifierRole::Reference)
        );
        // A comment inside the grouping parentheses is an extra node, never a
        // second tuple element, so the owner still reads as one element.
        for source in ["type X = (A#B /* c */)#C", "type X = (A#B // c\n)#C"] {
            let parsed = parse(source);
            let facts = &parsed.resolution_facts;
            let selector = source.rfind("#C").expect("outer projection") + 1;
            assert!(
                facts
                    .reference_enumeration_gaps
                    .iter()
                    .any(|gap| facts.sites[gap.site.index()].start_byte == selector),
                "{source:?}: the outer selector must leave its enumeration incomplete: {:?}",
                facts.reference_enumeration_gaps
            );
            assert!(
                facts
                    .identifiers
                    .iter()
                    .any(|i| facts.names[i.name.index()].spelling == "B"
                        && i.role == ResolutionIdentifierRole::Reference)
            );
        }
    }

    #[test]
    #[hardwon("#20905: wildcard and named imports reused incompatible root route roles")]
    fn issue_20905_import_roles() {
        let parsed = parse("import O.{_, a}");
        let facts = &parsed.resolution_facts;
        let roots = facts
            .root_references
            .iter()
            .filter(|r| {
                facts
                    .identifiers
                    .iter()
                    .any(|i| i.site == r.reference && facts.names[i.name.index()].spelling == "O")
            })
            .collect::<Vec<_>>();
        assert!(roots.iter().any(|r| !r.owner_continued));
        assert!(roots.iter().any(|r| r.owner_continued));
        assert!(!roots.iter().any(|root| {
            facts
                .reference_enumeration_gaps
                .iter()
                .any(|gap| gap.site == root.reference)
        }));
        assert_ne!(
            roots.iter().find(|r| r.owner_continued).unwrap().reference,
            roots.iter().find(|r| !r.owner_continued).unwrap().reference
        );
    }

    #[test]
    #[hardwon("#20905: anonymous type formals were counted without a site")]
    fn issue_20905_anonymous_formal() {
        let parsed = parse("def f[_, T] = 1");
        let facts = &parsed.resolution_facts;
        assert_eq!(facts.callable_signatures[0].type_parameter_count, 2);
        assert_eq!(facts.generic_formals.len(), 2);
        let anonymous = &facts.generic_formals[0];
        assert_eq!(anonymous.ordinal, 0);
        assert_eq!(facts.generic_formals[1].ordinal, 1);
        assert!(facts.identifiers.iter().any(|i| {
            i.site == anonymous.parameter
                && i.role == ResolutionIdentifierRole::Declaration
                && i.namespace == ResolutionNamespace::Type
                && facts.names[i.name.index()].spelling == "_"
        }));
        assert!(
            !facts
                .binders
                .iter()
                .any(|binder| binder.declaration == anonymous.parameter)
        );
        assert!(facts.gaps.iter().any(|g| g.site == anonymous.parameter));
    }

    // Shared typed lowering validates these file facts against contracts the
    // Scala producer must meet: a repeated parameter is last in its list, one
    // call per callee reference, a site inside its scope, a local write to a
    // bare value reference, a receiver origin that matches its reference's
    // qualification, a root-route qualifier with a receiver, a root export with
    // a scope-wide binder, and an unnamed package route without segments.
    // These regressions pin each contract on the shape that used to break it;
    // they cannot run the consumer itself, which sits above this crate.
    fn declared_spelling(
        facts: &FileResolutionFacts,
        site: ResolutionSiteId,
        role: ResolutionIdentifierRole,
    ) -> Option<&str> {
        facts
            .identifiers
            .iter()
            .find(|identifier| identifier.site == site && identifier.role == role)
            .map(|identifier| facts.names[identifier.name.index()].spelling.as_str())
    }

    #[test]
    #[hardwon("#20905: a repeated parameter that was not last in its list broke typed lowering")]
    fn issue_20905_repeated_parameter_is_last_in_its_list() {
        let parsed = parse("object T {\n  def m(a: Int*, b: Int): Array[Int] = a.toArray\n}");
        let facts = &parsed.resolution_facts;
        for repeated in facts
            .callable_parameters
            .iter()
            .filter(|parameter| parameter.repeated)
        {
            assert!(
                facts.callable_parameters.iter().all(|other| {
                    other.callable != repeated.callable
                        || other.list_ordinal != repeated.list_ordinal
                        || other.ordinal <= repeated.ordinal
                }),
                "repeated parameter must be last in its parameter list: {repeated:?}"
            );
        }
        // The unprovable claim is gone; the parameter and its gap remain.
        let a = facts
            .callable_parameters
            .iter()
            .find(|parameter| {
                declared_spelling(
                    facts,
                    parameter.parameter,
                    ResolutionIdentifierRole::Declaration,
                ) == Some("a")
            })
            .expect("parameter a");
        assert!(!a.repeated);
        assert!(facts.gaps.iter().any(|gap| {
            gap.site == a.parameter && gap.kind == ResolutionGapKind::UnsupportedCallApplicability
        }));
        assert!(facts.callable_parameters.iter().any(|parameter| {
            declared_spelling(
                facts,
                parameter.parameter,
                ResolutionIdentifierRole::Declaration,
            ) == Some("b")
        }));
    }

    #[test]
    #[hardwon("#20905: a curried chain with type arguments published two calls for one callee")]
    fn issue_20905_one_call_per_callee_reference() {
        // A type-argument application of the callee keeps one call, which owns
        // every argument list and type argument of the chain.
        let parsed = parse(
            "object T {\n  def f(): Int => String => Unit = ???\n  def g = f[Int]()(String)()\n}",
        );
        let facts = &parsed.resolution_facts;
        let callees = facts
            .calls
            .iter()
            .map(|call| call.callee)
            .collect::<HashSet<_>>();
        assert_eq!(
            callees.len(),
            facts.calls.len(),
            "one call-applicability obligation per callee reference: {:?}",
            facts.calls
        );
        // The one call owns every argument list and type argument of the chain.
        let call = facts
            .calls
            .iter()
            .find(|call| {
                declared_spelling(facts, call.callee, ResolutionIdentifierRole::Reference)
                    == Some("f")
            })
            .expect("call of f");
        assert_eq!(call.explicit_type_argument_count, 1);
        let lists = facts
            .call_argument_lists
            .iter()
            .filter(|list| list.call == call.call)
            .map(|list| list.list_ordinal)
            .collect::<HashSet<_>>();
        assert_eq!(lists, [0, 1, 2].into_iter().collect::<HashSet<_>>());
        let type_arguments = facts
            .call_type_arguments
            .iter()
            .filter(|argument| argument.call == call.call)
            .count();
        assert_eq!(type_arguments, 1);
        assert!(
            facts
                .call_type_arguments
                .iter()
                .all(|argument| facts.calls.iter().any(|call| call.call == argument.call)),
            "every call type argument names an emitted call"
        );
    }

    #[test]
    #[hardwon("#20905: a type application on a call result folded into the inner call")]
    fn issue_20905_type_application_of_a_call_result_is_its_own_site() {
        // Scala 3 admits a method returning a polymorphic function, so
        // `make()[Int](1)` applies `[Int]` and `(1)` to the value `make()`
        // returns. Folding them into `make`'s call gives `make` the wrong type
        // arguments and argument lists, so the inner application stays its own
        // call site and the outer application fails closed.
        for (source, callee, inner_text, outer_text) in [
            (
                "object T {\n  def make(): [A] => A => A = [A] => (a: A) => a\n  def g = make()[Int](1)\n}",
                "make",
                "make()",
                "make()[Int](1)",
            ),
            (
                "object T {\n  def f(x: Int): [A] => A => A = ???\n  def g = f(1)[String](\"x\")\n}",
                "f",
                "f(1)",
                "f(1)[String](\"x\")",
            ),
        ] {
            let parsed = parse(source);
            let facts = &parsed.resolution_facts;
            // The inner application resolves as an ordinary call of its callee,
            // with its own result slot and no type arguments of its own.
            let inner = facts
                .calls
                .iter()
                .find(|call| {
                    declared_spelling(facts, call.callee, ResolutionIdentifierRole::Reference)
                        == Some(callee)
                })
                .unwrap_or_else(|| panic!("inner call of {callee}: {:?}", facts.calls));
            let inner_site = &facts.sites[inner.call.index()];
            assert_eq!(
                &source[inner_site.start_byte..inner_site.end_byte],
                inner_text
            );
            assert_eq!(
                facts.type_slots[inner.result.index()].role,
                ResolutionTypeSlotRole::CallResult,
                "{callee}: the inner call owns a result slot"
            );
            assert_eq!(inner.explicit_type_argument_count, 0);
            // The outer application is a separate site on the returned value:
            // its callee is an expression value, so it resolves incomplete and
            // never publishes a call attributed to the inner callee.
            let outer = facts
                .sites
                .iter()
                .find(|site| {
                    site.kind == ResolutionSiteKind::Call
                        && &source[site.start_byte..site.end_byte] == outer_text
                })
                .unwrap_or_else(|| panic!("outer call site {outer_text}: {:?}", facts.sites));
            assert!(
                facts.gaps.iter().any(|gap| {
                    gap.site == outer.id
                        && gap.kind == ResolutionGapKind::UnsupportedCallApplicability
                }),
                "{outer_text}: the outer application must resolve incomplete"
            );
            assert!(
                !facts.calls.iter().any(|call| call.call == outer.id),
                "{outer_text}: the outer application must not publish a call"
            );
            let callees = facts
                .calls
                .iter()
                .map(|call| call.callee)
                .collect::<HashSet<_>>();
            assert_eq!(
                callees.len(),
                facts.calls.len(),
                "{outer_text}: one call-applicability obligation per callee reference: {:?}",
                facts.calls
            );
        }
    }

    #[test]
    #[hardwon("#20905: a synthetic case-class parameter scope did not contain its mirrored type")]
    fn issue_20905_site_is_contained_by_its_scope() {
        // A compiler-added member mirrors the constructor's parameters, whose
        // written types sit outside the member's own anchor token - and, for a
        // companion, outside the companion's body.
        for source in [
            "case class M[A](in: (A => Answer) => Answer)",
            "case class Search(tpe: Search.Value)\n\nobject Search {\n   type Value = String\n}",
            "object O {\n  case class Search(tpe: Search.Value)\n}\nobject Search {\n  type Value = String\n}",
            "case class RS(self: String) { def f = self }",
        ] {
            let parsed = parse(source);
            let facts = &parsed.resolution_facts;
            for site in &facts.sites {
                let scope = facts
                    .scopes
                    .iter()
                    .find(|scope| scope.id == site.scope)
                    .expect("site scope");
                assert!(
                    scope.start_byte <= site.start_byte && site.end_byte <= scope.end_byte,
                    "site must be contained by its scope: {site:?}, {scope:?}"
                );
            }
            for scope in &facts.scopes {
                let Some(parent) = scope.parent else {
                    continue;
                };
                let parent = facts
                    .scopes
                    .iter()
                    .find(|candidate| candidate.id == parent)
                    .expect("parent scope");
                assert!(
                    parent.start_byte <= scope.start_byte && scope.end_byte <= parent.end_byte,
                    "child scope must be contained by its parent: {scope:?}, {parent:?}"
                );
            }
        }
        // Every mirrored parameter still publishes its written type, placed
        // where the source writes it.
        let parsed = parse("case class M[A](in: (A => Answer) => Answer)");
        let facts = &parsed.resolution_facts;
        let mirrored = facts
            .callable_parameters
            .iter()
            .filter(|parameter| {
                declared_spelling(
                    facts,
                    parameter.parameter,
                    ResolutionIdentifierRole::Declaration,
                ) == Some("in")
            })
            .collect::<Vec<_>>();
        assert!(!mirrored.is_empty(), "mirrored parameters exist");
        for parameter in mirrored {
            let transfer = facts
                .type_transfers
                .iter()
                .find(|transfer| {
                    transfer.output == parameter.value_type
                        && transfer.kind == ResolutionTypeTransferKind::DeclaredType
                })
                .expect("declared type transfer");
            let identity = &facts.sites[facts.type_slots[transfer.input.index()].site.index()];
            assert_eq!(identity.kind, ResolutionSiteKind::TypeReference);
            assert!(
                identity.end_byte - identity.start_byte > 1,
                "the mirrored type keeps its written range: {identity:?}"
            );
        }
    }

    #[test]
    #[hardwon("#20905: a local write targeted a callable reference instead of a bare value")]
    fn issue_20905_local_write_target_is_a_bare_value_reference() {
        let parsed = parse("object T {\n  var member = 0\n  def foo() = (() => member = 1)()\n}");
        let facts = &parsed.resolution_facts;
        let named_labels = facts
            .named_argument_labels
            .iter()
            .map(|label| label.reference)
            .collect::<HashSet<_>>();
        for write in &facts.local_writes {
            assert_eq!(
                facts.sites[write.target.index()].kind,
                ResolutionSiteKind::ValueReference,
                "a local write target must be a bare value reference"
            );
            let identifier = facts
                .identifiers
                .iter()
                .rev()
                .find(|identifier| identifier.site == write.target)
                .expect("local write target identifier");
            assert_eq!(identifier.role, ResolutionIdentifierRole::Reference);
            assert!(identifier.qualifier.is_none(), "local write target is bare");
            assert!(matches!(
                identifier.namespace,
                ResolutionNamespace::Value | ResolutionNamespace::TypeOrValue
            ));
            assert!(!named_labels.contains(&write.target));
            assert!(matches!(
                facts.type_slots[write.value.index()].role,
                ResolutionTypeSlotRole::ExpressionValue | ResolutionTypeSlotRole::CallResult
            ));
        }
        // The unprovable write is gone, and says so where the write was made.
        let target = facts
            .gaps
            .iter()
            .find(|gap| gap.kind == ResolutionGapKind::UnsupportedScopeOrBinder)
            .map(|gap| gap.site)
            .expect("unproven write gap");
        assert_eq!(
            facts.sites[target.index()].kind,
            ResolutionSiteKind::CallableReference
        );
        // An ordinary assignment still publishes its write.
        let plain = parse("object T {\n  def foo() = {\n    var x = 0\n    x = 1\n  }\n}");
        let plain_facts = &plain.resolution_facts;
        assert!(plain_facts.local_writes.iter().any(|write| {
            declared_spelling(
                plain_facts,
                write.target,
                ResolutionIdentifierRole::Reference,
            ) == Some("x")
        }));
    }

    #[test]
    #[hardwon("#20905: a qualified member reference kept an implicit receiver origin")]
    fn issue_20905_receiver_origin_matches_its_reference() {
        let parsed = parse(
            "object O {\n  val compiler = new C\n  val x = new { override val global: compiler.type = compiler } with model.MemberLookup { def f = global }\n}",
        );
        let facts = &parsed.resolution_facts;
        let mut references = HashSet::default();
        for origin in &facts.callable_receiver_origins {
            let identifier = facts
                .identifiers
                .iter()
                .find(|identifier| identifier.site == origin.reference)
                .expect("receiver origin names an identifier");
            assert_eq!(identifier.role, ResolutionIdentifierRole::Reference);
            assert!(
                origin.origin.is_reference_valid(
                    identifier.namespace,
                    facts.sites[origin.reference.index()].kind,
                    identifier.qualifier.is_none(),
                ),
                "receiver origin must match its reference: {origin:?}, {identifier:?}"
            );
            assert!(
                references.insert(origin.reference),
                "one callable receiver origin per positioned reference: {origin:?}"
            );
        }
        // The trait in the `with` clause is the constructed type, not a
        // callee: it reads in the Type namespace and carries no receiver.
        let member = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && identifier.qualifier.is_some()
                    && facts.names[identifier.name.index()].spelling == "MemberLookup"
            })
            .expect("qualified MemberLookup reference");
        assert_eq!(member.namespace, ResolutionNamespace::Type);
        assert!(
            !facts
                .callable_receiver_origins
                .iter()
                .any(|origin| origin.reference == member.site)
        );
        // A qualified call keeps an explicit receiver; an unqualified call
        // keeps its implicit one.
        let qualified = parse("object O {\n  val x = a.b.c()\n}");
        let qualified_facts = &qualified.resolution_facts;
        assert!(
            qualified_facts
                .callable_receiver_origins
                .iter()
                .any(|origin| {
                    declared_spelling(
                        qualified_facts,
                        origin.reference,
                        ResolutionIdentifierRole::Reference,
                    ) == Some("c")
                        && origin.origin == ResolutionCallableReceiverOrigin::ExplicitExpression
                })
        );
        let plain = parse("object O {\n  def f = g(1)\n}");
        let plain_facts = &plain.resolution_facts;
        assert!(plain_facts.callable_receiver_origins.iter().any(|origin| {
            declared_spelling(
                plain_facts,
                origin.reference,
                ResolutionIdentifierRole::Reference,
            ) == Some("g")
                && origin.origin == ResolutionCallableReceiverOrigin::Implicit
        }));
    }

    #[test]
    #[hardwon("#20905: a constructed trait in a `with` clause read as a call target with no call")]
    fn issue_20905_callable_root_reference_is_a_callee() {
        // Lowering gives a root scope one call-target ladder, so every callable
        // root reference in that scope must be a call's callee.
        let parsed = parse(
            "object O {\n  val x = new { val a = 1 } with model.MemberLookup { def f = model.MemberLookup.create() }\n}",
        );
        let facts = &parsed.resolution_facts;
        let callees = facts
            .calls
            .iter()
            .map(|call| call.callee)
            .collect::<HashSet<_>>();
        for root in &facts.root_references {
            let identifier = facts
                .identifiers
                .iter()
                .find(|identifier| identifier.site == root.reference)
                .expect("root reference identifier");
            if identifier.namespace == ResolutionNamespace::Callable {
                assert!(
                    callees.contains(&root.reference),
                    "a callable root reference is a call target: {root:?}"
                );
            }
        }
        // The call-target route and the constructed type are both published.
        assert!(callees.iter().any(|callee| {
            declared_spelling(facts, *callee, ResolutionIdentifierRole::Reference) == Some("create")
        }));
        assert!(facts.root_references.iter().any(|root| {
            declared_spelling(facts, root.reference, ResolutionIdentifierRole::Reference)
                == Some("MemberLookup")
        }));
    }

    #[test]
    #[hardwon(
        "#20905: an absolute root route kept a qualifier its single segment could not receive"
    )]
    fn issue_20905_root_route_qualifier_has_a_receiver() {
        let parsed = parse("object T {\n  println(reify(_root_.foo1.B).eval)\n}");
        let facts = &parsed.resolution_facts;
        for root in &facts.root_references {
            let mut segments = facts
                .root_reference_segments
                .iter()
                .filter(|segment| segment.reference == root.reference)
                .collect::<Vec<_>>();
            segments.sort_by_key(|segment| segment.position);
            let qualified = facts
                .identifiers
                .iter()
                .find(|identifier| identifier.site == root.reference)
                .expect("root reference identifier")
                .qualifier
                .is_some();
            assert!(
                !qualified
                    || root.prefix_reference.is_some()
                    || (segments.len() >= 2
                        && segments.last().is_some_and(|segment| {
                            !matches!(
                                facts.names[segment.name.index()].spelling.as_str(),
                                "crate" | "self" | "super"
                            )
                        })),
                "a root route keeps a structured qualifier only with a receiver: {root:?}, {segments:?}"
            );
        }
        // The terminal keeps its route, without the qualifier it cannot express.
        let terminal = facts
            .root_references
            .iter()
            .find(|root| {
                declared_spelling(facts, root.reference, ResolutionIdentifierRole::Reference)
                    == Some("B")
            })
            .expect("root route to B");
        assert_eq!(
            facts
                .root_reference_segments
                .iter()
                .filter(|segment| segment.reference == terminal.reference)
                .map(|segment| facts.names[segment.name.index()].spelling.as_str())
                .collect::<Vec<_>>(),
            ["foo1"]
        );
        assert!(
            facts
                .identifiers
                .iter()
                .filter(|identifier| identifier.site == terminal.reference)
                .all(|identifier| identifier.qualifier.is_none())
        );
        assert!(facts.gaps.iter().any(|gap| {
            gap.site == terminal.reference && gap.kind == ResolutionGapKind::AmbiguousQualifiedType
        }));
    }

    #[test]
    #[hardwon("#20905: a root export named a declaration whose binder was not scope-wide")]
    fn issue_20905_root_export_needs_a_scope_wide_binder() {
        let parsed = parse(
            "
    val modelFactory = (
      new { override val global: compiler.type = compiler }
        with model.ModelFactory(compiler, settings)
        }
    )

    modelFactory.makeModel match {
      case Some(madeModel) =>
        if (settings.verbose.value)
",
        );
        let facts = &parsed.resolution_facts;
        for export in &facts.root_exports {
            let root_scope = facts
                .scopes
                .iter()
                .find(|scope| scope.id == export.root_scope)
                .expect("root export scope");
            let binders = facts
                .binders
                .iter()
                .filter(|binder| binder.declaration == export.declaration)
                .collect::<Vec<_>>();
            let namespace = facts
                .identifiers
                .iter()
                .find(|identifier| identifier.site == export.declaration)
                .map_or(export.namespace, |identifier| identifier.namespace);
            let declares = |binder: &ResolutionBinderFact, namespace: ResolutionNamespace| {
                facts.additional_definition_namespaces.iter().any(|fact| {
                    fact.declaration == binder.declaration
                        && fact.namespace == namespace
                        && fact.hoisting == binder.hoisting
                })
            };
            assert!(
                matches!(binders.as_slice(), [binder]
                    if binder.scope == export.root_scope
                        && (binder.hoisting == HoistingClass::ScopeWide
                            || declares(binder, export.namespace))
                        && (binder.hoisting == HoistingClass::SourceOrder
                            || binder.activation_start == root_scope.start_byte)
                        && binder.activation_end == root_scope.end_byte
                        && (scala_binder_namespace_matches_kind(binder.kind, namespace)
                            || declares(binder, namespace))),
                "root export needs one matching scope-wide binder: {export:?}, {binders:?}"
            );
        }
        // The unprovable export is dropped and reports a gap; the scope-wide
        // declaration in the same scope still exports.
        let unproven = facts
            .gaps
            .iter()
            .find(|gap| gap.kind == ResolutionGapKind::UnsupportedScopeOrBinder)
            .map(|gap| gap.site)
            .expect("unproven export gap");
        assert!(
            facts
                .identifiers
                .iter()
                .any(|identifier| identifier.site == unproven
                    && identifier.role == ResolutionIdentifierRole::Declaration)
        );
        assert!(facts.root_exports.iter().any(|export| {
            declared_spelling(
                facts,
                export.declaration,
                ResolutionIdentifierRole::Declaration,
            ) == Some("modelFactory")
        }));
    }

    #[test]
    #[hardwon("#20905: a package route without a declaration site still carried path segments")]
    fn issue_20905_unnamed_package_route_has_no_segments() {
        // The unterminated trait body leaves the clause without a declaration
        // site; the route must then claim no package path.
        let parsed = parse(
            "package base\ntrait CommentFactoryBase { this: MemberLookupBase =>\n  val global: Global\n  import global.{ runReporting, Symbol, NoSymbol }",
        );
        let facts = &parsed.resolution_facts;
        for package in &facts.packages {
            let segments = facts
                .package_segments
                .iter()
                .filter(|segment| segment.root_scope == package.root_scope)
                .count();
            assert!(
                package.declaration.is_some() || segments == 0,
                "unnamed package routes do not carry path segments: {package:?}"
            );
        }
        // The unnamed route is still published, with the syntax gap that says
        // why it has no declaration.
        assert!(
            facts
                .packages
                .iter()
                .any(|package| package.declaration.is_none())
        );
        assert!(
            facts
                .gaps
                .iter()
                .any(|gap| gap.kind == ResolutionGapKind::MalformedSyntax)
        );
        // A clause the parser completes keeps its declaration and its segments.
        let declared = parse("package base\ntrait T\n");
        let declared_facts = &declared.resolution_facts;
        assert!(
            declared_facts
                .packages
                .iter()
                .all(|package| package.declaration.is_some())
        );
        assert_eq!(
            declared_facts
                .package_segments
                .iter()
                .map(|segment| declared_facts.names[segment.name.index()].spelling.as_str())
                .collect::<Vec<_>>(),
            ["base"]
        );
    }

    /// The dotted package path of every package route, in route order. A route
    /// without a declaration (the default-package root) renders `<undeclared>`.
    fn package_routes(source: &str) -> Vec<String> {
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        facts
            .packages
            .iter()
            .map(|package| {
                let mut segments = facts
                    .package_segments
                    .iter()
                    .filter(|segment| segment.root_scope == package.root_scope)
                    .map(|segment| (segment.ordinal, segment.name))
                    .collect::<Vec<_>>();
                segments.sort_unstable_by_key(|(ordinal, _)| *ordinal);
                if package.declaration.is_none() {
                    assert!(segments.is_empty(), "undeclared routes carry no segments");
                    return "<undeclared>".to_owned();
                }
                segments
                    .iter()
                    .map(|(_, name)| facts.names[name.index()].spelling.as_str())
                    .collect::<Vec<_>>()
                    .join(".")
            })
            .collect()
    }

    #[test]
    #[hardwon(
        "#23487: a nested braced package route dropped the unbraced root package prefix, so `package x; package a { package b {} }` routed `b` as `a.b`"
    )]
    fn issue_23487_nested_braced_routes_keep_unbraced_root_prefix() {
        for (source, routes) in [
            (
                "package x\npackage a {\n  package b {\n    class Util\n  }\n}\n",
                vec!["x", "x.a", "x.a.b"],
            ),
            (
                "package x\npackage y\npackage a { package b { package c { class Util } } }\n",
                vec!["x.y", "x.y.a", "x.y.a.b", "x.y.a.b.c"],
            ),
            // Scala 3 indentation clauses parse as the same bodied clause.
            (
                "package x\npackage a:\n  package b:\n    class Util\n",
                vec!["x", "x.a", "x.a.b"],
            ),
            (
                "package x\npackage a { package object b { def f = 1 } }\n",
                vec!["x", "x.a", "x.a.b"],
            ),
            (
                "package x\npackage a { class A }\npackage b { class B }\n",
                vec!["x", "x.a", "x.b"],
            ),
            // Without an unbraced prefix the routes are the authored nesting
            // under the undeclared default-package root.
            (
                "package a { package b { class Util } }\n",
                vec!["<undeclared>", "a", "a.b"],
            ),
        ] {
            assert_eq!(package_routes(source), routes, "{source:?}");
        }
    }

    fn parse(source: &str) -> ParsedFile {
        let file = ProjectFile::new(
            std::env::current_dir().expect("test current directory"),
            "src/Resolution.scala",
        );
        let mut parser = Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("Scala grammar");
        let tree = parser.parse(source, None).expect("Scala syntax tree");
        crate::scala::declarations::parse_scala_file(&file, source, &tree)
    }

    #[test]
    #[hardwon("#6942: scala_given_type_name recursion depth followed source nesting")]
    fn scala_given_type_name_deep_tuples_are_stack_safe() {
        let depth = 3000;
        let source = format!("type Deep = {}Int{}", "(".repeat(depth), ")".repeat(depth));
        let mut parser = Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let ty = tree
            .root_node()
            .named_child(0)
            .unwrap()
            .child_by_field_name("type")
            .unwrap();
        let mut inner = ty;
        let mut wrappers = 0;
        while inner.kind() == "tuple_type" {
            wrappers += 1;
            inner = inner.named_child(0).unwrap();
        }
        assert_eq!(wrappers, depth);
        eprintln!("scala_given_type_name: parsed {wrappers} tuple wrappers");
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(128 * 1024)
                .spawn_scoped(scope, || {
                    assert_eq!(
                        scala_given_type_name(ty, &source, true).as_deref(),
                        Some("Int")
                    );
                })
                .unwrap()
                .join()
                .unwrap();
        });
    }

    #[test]
    #[hardwon("#5177: method-local case classes received global JVM aliases")]
    fn method_local_case_classes_publish_lexical_synthesized_companions() {
        let source = "object Example {\n\
            def first(): Unit = {\n\
              case class Same(value: Int)\n\
              Same(1)\n\
            }\n\
            def second(): Unit = {\n\
              case class Same(value: String)\n\
              Same(\"two\")\n\
            }\n\
            object NestedTemplate { case class Nested(value: Long) }\n\
          }\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let source_facts = parsed
            .source_facts
            .as_ref()
            .expect("Scala source facts are published");

        let declaration_named_at = |name: &str, prefix: &str| {
            facts
                .identifiers
                .iter()
                .find_map(|identifier| {
                    if identifier.role != ResolutionIdentifierRole::Declaration
                        || facts.names[identifier.name.index()].spelling != name
                    {
                        return None;
                    }
                    let site = facts.sites[identifier.site.index()];
                    (site.kind == ResolutionSiteKind::TypeDeclaration
                        && source[site.start_byte..site.end_byte].starts_with(prefix))
                    .then_some(identifier.site)
                })
                .unwrap_or_else(|| panic!("missing declaration `{name}` at `{prefix}`"))
        };
        let declaration_source = |site: ResolutionSiteId| {
            let declarations = source_facts
                .native_declaration_sources
                .iter()
                .filter_map(|(candidate, declaration)| (*candidate == site).then_some(*declaration))
                .collect::<Vec<_>>();
            assert_eq!(
                declarations.len(),
                1,
                "each native site has exactly one source declaration bridge: {site:?}"
            );
            declarations[0]
        };
        let companion_for = |class: ResolutionSiteId| {
            facts
                .singleton_relations
                .iter()
                .find(|relation| {
                    relation.kind == ResolutionSingletonRelationKind::Companion
                        && relation.enclosing_type == Some(class)
                })
                .unwrap_or_else(|| panic!("missing synthesized companion for {class:?}"))
                .declaration
        };

        let first = declaration_named_at("Same", "case class Same");
        let second_offset = source
            .match_indices("case class Same")
            .nth(1)
            .expect("second local class source")
            .0;
        let second = facts
            .identifiers
            .iter()
            .find_map(|identifier| {
                if identifier.role != ResolutionIdentifierRole::Declaration
                    || facts.names[identifier.name.index()].spelling != "Same"
                {
                    return None;
                }
                let site = facts.sites[identifier.site.index()];
                (site.kind == ResolutionSiteKind::TypeDeclaration
                    && site.start_byte >= second_offset
                    && source[site.start_byte..site.end_byte].starts_with("case class Same"))
                .then_some(identifier.site)
            })
            .expect("second local case class declaration");
        let local_classes = [first, second];
        let local_companions = local_classes.map(companion_for);

        assert_ne!(
            first, second,
            "same-spelled local classes have distinct sites"
        );
        assert_ne!(
            facts.sites[first.index()].scope,
            facts.sites[second.index()].scope,
            "same-spelled local classes retain distinct method scopes"
        );
        assert_ne!(
            local_companions[0], local_companions[1],
            "same-spelled local companions have distinct sites"
        );

        for (class, companion) in local_classes.into_iter().zip(local_companions) {
            let class_declaration = declaration_source(class);
            let companion_declaration = declaration_source(companion);
            let class_scope = facts.sites[class.index()].scope;
            let companion_scope = facts
                .scopes
                .iter()
                .find(|scope| {
                    scope.owner == Some(companion) && scope.kind == ResolutionScopeKind::TypeBody
                })
                .unwrap_or_else(|| panic!("missing synthesized companion scope for {companion:?}"));

            assert_ne!(class, companion, "the companion is not the class site");
            assert_ne!(
                class_declaration, companion_declaration,
                "the companion has its own source declaration identity"
            );
            assert_eq!(
                facts.sites[companion.index()].scope,
                class_scope,
                "the companion declaration site stays in the enclosing lexical scope"
            );
            assert_eq!(
                companion_scope.parent,
                Some(class_scope),
                "the companion scope remains under the class's lexical scope"
            );
            assert_eq!(
                source_facts
                    .occurrences
                    .lexical_declaration(class_declaration)
                    .map(|fact| fact.kind),
                Some(DeclarationKind::BlockLocalItem)
            );
            assert_eq!(
                source_facts
                    .occurrences
                    .lexical_declaration(companion_declaration)
                    .map(|fact| (fact.kind, fact.identifier.as_str())),
                Some((DeclarationKind::BlockLocalItem, "Same")),
                "a unitless companion is published as its real lexical declaration"
            );
            assert!(
                !parsed
                    .source_declaration_units
                    .iter()
                    .any(|(declaration, _)| *declaration == class_declaration
                        || *declaration == companion_declaration),
                "method-local class and companion must not be assigned global parser units"
            );
            assert!(
                !facts
                    .definition_units
                    .iter()
                    .any(|definition| definition.declaration == companion),
                "the unitless companion must not publish a synthetic CodeUnit"
            );

            for member_name in ["apply", "unapply"] {
                let member = facts
                    .member_owners
                    .iter()
                    .find(|member| {
                        member.owner == companion
                            && facts.identifiers.iter().any(|identifier| {
                                identifier.site == member.member
                                    && identifier.role == ResolutionIdentifierRole::Declaration
                                    && facts.names[identifier.name.index()].spelling == member_name
                            })
                    })
                    .unwrap_or_else(|| panic!("synthesized companion must own `{member_name}`"));
                assert_eq!(
                    facts.sites[member.member.index()].scope,
                    companion_scope.id,
                    "generated `{member_name}` is in the matching companion scope"
                );
                assert_eq!(
                    declaration_source(member.member),
                    class_declaration,
                    "generated `{member_name}` is located at the local class constructor source"
                );
                assert!(
                    !facts
                        .jvm_aliases
                        .iter()
                        .any(|alias| alias.declaration == member.member),
                    "method-local `{member_name}` has no fabricated JVM alias"
                );
                assert!(facts.gaps.iter().any(|gap| {
                    gap.site == member.member
                        && matches!(
                            gap.route(),
                            Some(ResolutionRouteGap::UnknownAlias {
                                owner: ResolutionRouteOwner::Declaration(owner),
                                name: Some(name),
                                kind: Some(ResolutionJvmAliasKind::Method),
                                ..
                            }) if owner == class && facts.names[name.index()].spelling == member_name
                        )
                }), "the missing `{member_name}` JVM alias retains its classified boundary");
            }
        }

        let nested_class = declaration_named_at("Nested", "case class Nested");
        let nested_class_declaration = declaration_source(nested_class);
        let nested_companion = companion_for(nested_class);
        let nested_companion_declaration = declaration_source(nested_companion);
        let nested_class_unit = parsed
            .source_declaration_units
            .iter()
            .find_map(|(declaration, unit)| {
                (*declaration == nested_class_declaration).then_some(unit)
            })
            .expect("nested-template class retains its indexed unit");
        assert!(nested_class_unit.is_class() && !nested_class_unit.is_synthetic());
        let nested_companion_unit = facts
            .definition_units
            .iter()
            .find_map(|definition| {
                (definition.declaration == nested_companion).then_some(&definition.unit)
            })
            .expect("ordinary nested-template companion retains its synthetic unit");
        assert!(nested_companion_unit.is_class() && nested_companion_unit.is_synthetic());
        assert!(
            parsed
                .source_declaration_units
                .iter()
                .any(
                    |(declaration, unit)| *declaration == nested_companion_declaration
                        && unit == nested_companion_unit
                )
        );
    }

    #[test]
    #[hardwon("#5177: operator-named case classes lost their indexed declaration and constructor")]
    fn operator_named_top_level_case_class_keeps_its_parser_units() {
        let parsed = parse(
            "package scala.collection.immutable\nfinal case class ::[+A](head: A, tail: List[A])\n",
        );
        let classes = parsed
            .source_declaration_units
            .iter()
            .filter(|(_, unit)| unit.short_name() == "::" && unit.is_class())
            .collect::<Vec<_>>();
        assert_eq!(classes.len(), 1, "operator case class units={classes:?}");
        let (class_declaration, class_unit) = classes[0];
        assert!(!class_unit.is_synthetic());

        let constructors = parsed
            .source_declaration_units
            .iter()
            .filter(|(_, unit)| {
                unit.short_name() == "::.::" && unit.is_function() && unit.is_synthetic()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            constructors.len(),
            1,
            "primary constructor units={constructors:?}"
        );
        assert_ne!(
            *class_declaration, constructors[0].0,
            "the primary constructor keeps its own source declaration identity"
        );

        let facts = &parsed.resolution_facts;
        let class_site = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == "::"
                    && facts.sites[identifier.site.index()].kind
                        == ResolutionSiteKind::TypeDeclaration
            })
            .expect("operator case class has a native type site")
            .site;
        let companion = facts
            .singleton_relations
            .iter()
            .find(|relation| {
                relation.kind == ResolutionSingletonRelationKind::Companion
                    && relation.enclosing_type == Some(class_site)
            })
            .expect("operator case class has its synthesized companion")
            .declaration;
        let companion_declaration = parsed
            .source_facts
            .as_ref()
            .expect("Scala source facts are published")
            .native_declaration_sources
            .iter()
            .find_map(|(site, declaration)| (*site == companion).then_some(*declaration))
            .expect("synthetic companion source mapping");
        let companion_unit = parsed
            .source_declaration_units
            .iter()
            .find_map(|(declaration, unit)| (*declaration == companion_declaration).then_some(unit))
            .expect("top-level synthesized companion keeps its synthetic parser unit");
        assert!(companion_unit.is_class() && companion_unit.is_synthetic());
        assert_eq!(
            companion_unit.short_name(),
            format!("{}$", class_unit.short_name())
        );
    }

    #[test]
    fn braced_package_case_class_keeps_its_jvm_companion_routes() {
        let parsed = parse("package demo.pkg { case class Point(value: Int) }\n");
        let facts = &parsed.resolution_facts;
        let companion = facts
            .singleton_relations
            .iter()
            .find(|relation| relation.kind == ResolutionSingletonRelationKind::Companion)
            .expect("the indexed case class has a companion")
            .declaration;
        for name in ["apply", "unapply"] {
            let member = facts
                .member_owners
                .iter()
                .find(|member| {
                    member.owner == companion
                        && facts.identifiers.iter().any(|identifier| {
                            identifier.site == member.member
                                && facts.names[identifier.name.index()].spelling == name
                        })
                })
                .expect("the companion owns its generated member");
            let alias = facts
                .jvm_aliases
                .iter()
                .find(|alias| alias.declaration == member.member)
                .unwrap_or_else(|| panic!("package-owned `{name}` retains its JVM alias"));
            let mut segments = facts
                .jvm_alias_owner_segments
                .iter()
                .filter(|segment| segment.alias == alias.id)
                .collect::<Vec<_>>();
            segments.sort_unstable_by_key(|segment| segment.ordinal);
            assert_eq!(
                segments
                    .iter()
                    .map(|segment| facts.names[segment.name.index()].spelling.as_str())
                    .collect::<Vec<_>>(),
                ["demo", "pkg", "Point$"],
                "a package boundary is not a local executable owner"
            );
        }
    }

    #[test]
    #[hardwon("#5177: initializer-local companions received global JVM aliases")]
    fn case_class_and_written_companion_in_initializer_block_have_no_jvm_route() {
        let source = "object Container {\n\
            {\n\
              case class LocalWithCompanion(value: Int)\n\
              object LocalWithCompanion\n\
              LocalWithCompanion(1).value\n\
            }\n\
          }\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let source_facts = parsed
            .source_facts
            .as_ref()
            .expect("Scala source facts are published");
        let declaration_named_at = |name: &str, prefix: &str| {
            facts
                .identifiers
                .iter()
                .find_map(|identifier| {
                    if identifier.role != ResolutionIdentifierRole::Declaration
                        || facts.names[identifier.name.index()].spelling != name
                    {
                        return None;
                    }
                    let site = facts.sites[identifier.site.index()];
                    (site.kind == ResolutionSiteKind::TypeDeclaration
                        && source[site.start_byte..site.end_byte].starts_with(prefix))
                    .then_some(identifier.site)
                })
                .unwrap_or_else(|| panic!("missing declaration `{name}` at `{prefix}`"))
        };
        let declaration_source = |site: ResolutionSiteId| {
            let declarations = source_facts
                .native_declaration_sources
                .iter()
                .filter_map(|(candidate, declaration)| (*candidate == site).then_some(*declaration))
                .collect::<Vec<_>>();
            assert_eq!(
                declarations.len(),
                1,
                "each native site has exactly one source declaration bridge: {site:?}"
            );
            declarations[0]
        };

        let class = declaration_named_at("LocalWithCompanion", "case class LocalWithCompanion");
        let companion = declaration_named_at("LocalWithCompanion", "object LocalWithCompanion");
        let class_declaration = declaration_source(class);
        let companion_declaration = declaration_source(companion);
        assert!(
            !parsed
                .source_declaration_units
                .iter()
                .any(|(declaration, _)| {
                    *declaration == class_declaration || *declaration == companion_declaration
                }),
            "initializer-block declarations remain unitless"
        );

        for member_name in ["apply", "unapply"] {
            let member = facts
                .member_owners
                .iter()
                .find(|member| {
                    member.owner == companion
                        && facts.identifiers.iter().any(|identifier| {
                            identifier.site == member.member
                                && identifier.role == ResolutionIdentifierRole::Declaration
                                && facts.names[identifier.name.index()].spelling == member_name
                        })
                })
                .unwrap_or_else(|| panic!("written local companion must own `{member_name}`"));
            assert_eq!(
                declaration_source(member.member),
                class_declaration,
                "generated `{member_name}` keeps the local constructor source mapping"
            );
            assert!(
                !facts
                    .jvm_aliases
                    .iter()
                    .any(|alias| alias.declaration == member.member),
                "initializer-block `{member_name}` has no fabricated JVM alias"
            );
            assert!(facts.gaps.iter().any(|gap| {
                gap.site == member.member
                    && matches!(
                        gap.route(),
                        Some(ResolutionRouteGap::UnknownAlias {
                            owner: ResolutionRouteOwner::Declaration(owner),
                            name: Some(name),
                            kind: Some(ResolutionJvmAliasKind::Method),
                            ..
                        }) if owner == class && facts.names[name.index()].spelling == member_name
                    )
            }), "the missing `{member_name}` JVM alias retains its classified boundary");
        }
    }

    #[test]
    #[hardwon(
        "#3499: secondary val/var declaration names had no inherited member or declared-type rows"
    )]
    fn multi_name_member_declarations_share_ascription_projections() {
        let parsed = parse(
            "package app\ntrait Members { val qualifier, other: String; var current, previous: String }\n",
        );
        let facts = &parsed.resolution_facts;
        let declaration = |name: &str| {
            facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Declaration
                        && facts.names[identifier.name.index()].spelling == name
                })
                .expect("each name has a declaration")
                .site
        };
        let owner = declaration("Members");
        for names in [["qualifier", "other"], ["current", "previous"]] {
            let mut inputs = Vec::new();
            for name in names {
                let site = declaration(name);
                let member = facts
                    .member_owners
                    .iter()
                    .find(|row| row.member == site)
                    .expect("each name has a member-owner row");
                assert_eq!(member.owner, owner);
                assert_eq!(member.kind, ResolutionMemberKind::Field);
                let slot = facts
                    .declaration_type_slots
                    .iter()
                    .find(|row| row.declaration == site)
                    .expect("each name has a declared-value slot");
                assert_eq!(slot.role, DeclarationTypeRole::Value);
                let transfer = facts
                    .type_transfers
                    .iter()
                    .find(|row| row.output == slot.slot)
                    .expect("each declared value takes its ascribed type");
                assert_eq!(transfer.kind, ResolutionTypeTransferKind::DeclaredType);
                inputs.push(transfer.input);
            }
            assert_eq!(
                inputs[0], inputs[1],
                "a multi-name declaration shares its ascription projection"
            );
            assert_eq!(
                facts.type_slots[inputs[0].index()].role,
                ResolutionTypeSlotRole::TargetTypeIdentity
            );
        }
    }

    #[test]
    #[hardwon("#21789: package qualifier navigation reused a different enclosing package site")]
    fn repeated_package_blocks_target_their_own_segment() {
        let source = "package a { package b; private[b] class C1 }\npackage a { package b; private[b] class C2 }";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let packages: Vec<_> = source
            .match_indices("package b")
            .map(|(i, _)| i + "package ".len())
            .collect();
        let qualifiers: Vec<_> = source
            .match_indices("private[b]")
            .map(|(i, _)| i + "private[".len())
            .collect();
        for (qualifier, package) in qualifiers.into_iter().zip(packages) {
            let row = facts
                .lexical_owner_references
                .iter()
                .find(|row| facts.sites[row.reference.index()].start_byte == qualifier)
                .expect("qualifier reference");
            let site = &facts.sites[row.declaration.expect("package target").index()];
            assert_eq!((site.start_byte, site.end_byte), (package, package + 1));
        }
    }

    #[test]
    fn nested_sequential_package_boundaries_are_published() {
        use brokk_bifrost_core::analyzer::source_facts::DeclarationAccessBoundary;
        for source in [
            "package a { package b; private[b] class C }",
            "package a { package b; package c { private[b] class D } }",
        ] {
            let parsed = parse(source);
            assert!(
                parsed
                    .resolution_facts
                    .declaration_access_boundaries
                    .iter()
                    .any(|fact| {
                        fact.boundary == DeclarationAccessBoundary::Package("a.b".to_string())
                    }),
                "{source}: {:?}",
                parsed.resolution_facts.declaration_access_boundaries
            );
        }
    }

    #[test]
    fn recovered_empty_qualifiers_do_not_publish_orphan_references() {
        let mut parser = Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("Scala grammar");
        for (source, has_qualifier) in [
            ("private[] class C", true),
            ("private[ class C", false),
            ("protected[] def f = 1", true),
        ] {
            let tree = parser.parse(source, None).unwrap();
            eprintln!("{source}: {}", tree.root_node().to_sexp());
            let parsed = parse(source);
            let facts = &parsed.resolution_facts;
            if has_qualifier {
                assert!(
                    facts.gaps.iter().any(|gap| matches!(
                        gap.route(),
                        Some(ResolutionRouteGap::UnknownAlias {
                            owner: ResolutionRouteOwner::DeclarationAccess(_),
                            ..
                        })
                    )),
                    "{source}: {:?}",
                    facts.gaps
                );
            }
            for owner in &facts.reference_owners {
                assert!(
                    facts
                        .identifiers
                        .iter()
                        .any(|id| id.site == owner.reference),
                    "{source}: {owner:?}"
                );
            }
        }
    }

    #[test]
    fn recovered_package_qualifiers_withhold_boundary_and_record_gap() {
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ResolutionRouteGap, ResolutionRouteOwner,
        };
        for source in [
            "package ${package}.x\nprivate[x] class W",
            "package ${package}.x\nclass W private[x] (v: Int)",
        ] {
            let parsed = parse(source);
            let facts = &parsed.resolution_facts;
            assert!(
                facts.declaration_access_boundaries.is_empty(),
                "{source}: {:?}",
                facts.declaration_access_boundaries
            );
            assert!(
                facts.gaps.iter().any(|gap| matches!(
                    gap.route(),
                    Some(ResolutionRouteGap::UnknownAlias {
                        owner: ResolutionRouteOwner::DeclarationAccess(_),
                        ..
                    })
                )),
                "{source}: {:?}",
                facts.gaps
            );
        }
    }

    #[test]
    fn recovered_inner_package_preserves_only_valid_outer_boundary() {
        use brokk_bifrost_core::analyzer::source_facts::DeclarationAccessBoundary;
        let mut parser = Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("Scala grammar");
        for (qualifier, expected) in [("a", true), ("b", false)] {
            let source = format!("package a {{ package b. {{ private[{qualifier}] class C }} }}");
            let tree = parser.parse(&source, None).expect("Scala tree");
            assert!(
                tree.root_node().has_error(),
                "{}",
                tree.root_node().to_sexp()
            );
            let parsed = parse(&source);
            let canonical = parsed
                .source_facts
                .as_ref()
                .expect("source facts")
                .scala
                .as_ref()
                .expect("Scala facts");
            let has_canonical = canonical.declarations.iter().any(|fact| {
                fact.access_boundary.as_ref().is_some_and(|boundary| {
                    matches!(boundary, DeclarationAccessBoundary::Package(_))
                })
            });
            let native = &parsed.resolution_facts;
            let has_native = native
                .declaration_access_boundaries
                .iter()
                .any(|fact| matches!(fact.boundary, DeclarationAccessBoundary::Package(_)));
            assert_eq!(
                has_canonical, expected,
                "{source}: {:?}",
                canonical.declarations
            );
            assert_eq!(
                has_native, expected,
                "{source}: {:?}",
                native.declaration_access_boundaries
            );
            if expected {
                assert!(
                    canonical
                        .declarations
                        .iter()
                        .any(|fact| fact.access_boundary
                            == Some(DeclarationAccessBoundary::Package("a".to_string())))
                );
                assert!(native.declaration_access_boundaries.iter().any(
                    |fact| fact.boundary == DeclarationAccessBoundary::Package("a".to_string())
                ));
            }
            assert!(
                native
                    .reference_enumeration_gaps
                    .iter()
                    .any(|gap| gap.kind == ResolutionGapKind::MalformedSyntax),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#2771: self-type headers poisoned member lookup with an unsupported binder gap")]
    fn self_type_aliases_are_template_scoped_and_reuse_ascribed_projections() {
        let parsed = parse(
            "trait Tokens\ntrait Named { self: Tokens => }\ntrait Anonymous { this: Tokens => }\ntrait Plain { self => }\n",
        );
        let facts = &parsed.resolution_facts;
        assert!(
            !facts
                .gaps
                .iter()
                .any(|gap| gap.kind == ResolutionGapKind::UnsupportedScopeOrBinder),
            "self-type headers have structured binder support: {:?}",
            facts.gaps
        );
        assert!(
            !facts
                .identifiers
                .iter()
                .any(|identifier| { facts.names[identifier.name.index()].spelling == "this" })
        );
        let aliases = facts
            .identifiers
            .iter()
            .filter(|identifier| {
                identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == "self"
            })
            .collect::<Vec<_>>();
        assert_eq!(aliases.len(), 2);
        for alias in aliases {
            let binder = facts
                .binders
                .iter()
                .find(|binder| binder.declaration == alias.site)
                .expect("self alias binder");
            let scope = &facts.scopes[binder.scope.index()];
            assert_eq!(scope.kind, ResolutionScopeKind::TypeBody);
            assert_eq!(binder.hoisting, HoistingClass::ScopeWide);
            assert_eq!(binder.activation_start, scope.start_byte);
            assert_eq!(binder.activation_end, scope.end_byte);
            let value = facts
                .declaration_type_slots
                .iter()
                .find(|value| value.declaration == alias.site)
                .expect("self alias value type");
            assert_eq!(value.role, DeclarationTypeRole::Value);
            if let Some(edge) = facts.supertypes.iter().find(|edge| {
                Some(edge.subtype) == scope.owner && edge.kind == ResolutionSupertypeKind::SelfType
            }) {
                assert_eq!(edge.kind, ResolutionSupertypeKind::SelfType);
                assert!(
                    facts.type_transfers.iter().any(|transfer| {
                        transfer.input == edge.supertype_slot && transfer.output == value.slot
                    }),
                    "self alias uses its parent's identity projection: {:?}",
                    facts.type_transfers
                );
            }
        }
    }

    #[test]
    fn self_type_bounds_publish_edges_without_becoming_nominal_subtypes() {
        let parsed = parse("trait Rules { this: Tokens with Audited => def run(): Unit = () }\n");
        let facts = &parsed.resolution_facts;
        let rules = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == "Rules"
            })
            .expect("Rules declaration");
        let mut edges = facts
            .supertypes
            .iter()
            .filter(|edge| {
                edge.subtype == rules.site && edge.kind == ResolutionSupertypeKind::SelfType
            })
            .collect::<Vec<_>>();
        edges.sort_by_key(|edge| edge.parent_ordinal);
        assert_eq!(edges.len(), 2, "self-type edges: {edges:?}");
        assert_eq!(edges[0].kind, ResolutionSupertypeKind::SelfType);
        assert_eq!(edges[1].kind, ResolutionSupertypeKind::SelfType);
        for (edge, expected_name) in edges.into_iter().zip(["Tokens", "Audited"]) {
            assert!(facts.identifiers.iter().any(|identifier| {
                identifier.site == edge.supertype_reference
                    && identifier.role == ResolutionIdentifierRole::Reference
                    && facts.names[identifier.name.index()].spelling == expected_name
            }));
            assert!(facts.binding_projections.iter().any(|projection| {
                projection.reference == edge.supertype_reference
                    && projection.output == edge.supertype_slot
                    && projection.kind == BindingProjectionKind::TargetTypeIdentity
            }));
            assert!(facts.gaps.iter().any(|gap| {
                gap.site == edge.supertype_reference
                    && gap.kind == ResolutionGapKind::UnsupportedHierarchyTraversal
            }));
        }
    }

    #[test]
    #[hardwon(
        "#3499: an uppercase selector republished its head as a second reference site on the same range, so a definition lookup there found two semantics"
    )]
    fn a_reference_range_has_one_reference_site() {
        let parsed = parse(
            "package demo\n\
             object DistF { case class Single(label: String); def single(label: String): String = label }\n\
             object Use {\n\
               val applied = DistF.Single(\"x\")\n\
               val lowered = DistF.single(\"y\")\n\
               val bare = DistF.Single\n\
               val typed: DistF.Single = null\n\
               val chained = DistF.Single(\"z\").label\n\
             }\n",
        );
        let facts = &parsed.resolution_facts;
        let mut sites_by_range =
            std::collections::BTreeMap::<(usize, usize), Vec<ResolutionSiteId>>::new();
        // A synthetic reference (the parents a case class has without writing
        // them) publishes no range, so it can share the declaration's range.
        for identifier in facts.identifiers.iter().filter(|identifier| {
            identifier.role == ResolutionIdentifierRole::Reference
                && facts.sites[identifier.site.index()].kind
                    != ResolutionSiteKind::SyntheticReference
        }) {
            let site = facts.sites[identifier.site.index()];
            sites_by_range
                .entry((site.start_byte, site.end_byte))
                .or_default()
                .push(identifier.site);
        }
        for (range, sites) in sites_by_range {
            assert_eq!(
                sites.len(),
                1,
                "reference range {range:?} has sites {sites:?}"
            );
        }
    }

    #[test]
    #[hardwon("4edcab5d2c90: synthesized Scala companions lacked binders and exports")]
    fn synthesized_companions_have_term_binders_and_exports() {
        let parsed = parse(
            "package demo\ncase class Point(x: Int)\nobject Point {}\ncase class Solo(v: Int)\n",
        );
        let facts = &parsed.resolution_facts;
        let companions = facts
            .singleton_relations
            .iter()
            .filter(|relation| relation.kind == ResolutionSingletonRelationKind::Companion)
            .collect::<Vec<_>>();
        assert_eq!(
            companions.len(),
            2,
            "an explicit companion is merged, not duplicated"
        );
        let definition = facts
            .definition_units
            .iter()
            .find(|definition| definition.unit.is_class() && definition.unit.is_synthetic())
            .expect("Solo has a synthetic companion identity");
        let companion = definition.declaration;
        let binder = facts
            .binders
            .iter()
            .find(|binder| binder.declaration == companion)
            .expect("a synthetic companion has its own binder");
        assert_eq!(binder.kind, ResolutionBinderKind::Type);
        let identifier = facts
            .identifiers
            .iter()
            .find(|identifier| identifier.site == companion)
            .expect("a synthetic companion has a name");
        assert_eq!(identifier.namespace, ResolutionNamespace::Value);
        assert!(facts.root_exports.iter().any(|export| {
            export.declaration == companion
                && export.namespace == ResolutionNamespace::Value
                && export.root_scope == binder.scope
        }));
        assert!(facts.declaration_visibilities.iter().any(|visibility| {
            visibility.declaration == companion
                && visibility.visibility == DeclaredVisibility::Public
        }));
    }

    #[test]
    fn a_case_class_publishes_the_members_the_compiler_adds() {
        let parsed = parse(
            "package demo\n\
             case class Point(x: Int, y: Int)\n\
             object Point { def apply(x: Int, y: Int): Point = new Point(x, y) }\n\
             case class Solo(v: Int)\n",
        );
        let facts = &parsed.resolution_facts;
        let members_of = |owner: ResolutionSiteId| {
            facts
                .member_owners
                .iter()
                .filter(|member| {
                    member.owner == owner && member.kind == ResolutionMemberKind::Method
                })
                .map(|member| {
                    let name = facts
                        .identifiers
                        .iter()
                        .find(|identifier| identifier.site == member.member)
                        .map(|identifier| facts.names[identifier.name.index()].spelling.as_str())
                        .expect("a member has its declaration identifier");
                    (name, *member)
                })
                .collect::<Vec<_>>()
        };
        let parameters_of = |callable: ResolutionSiteId| {
            facts
                .callable_parameter_semantics
                .iter()
                .filter(|parameter| parameter.callable == callable)
                .map(|parameter| {
                    (
                        facts.names[parameter.label.index()].spelling.as_str(),
                        parameter.has_default,
                    )
                })
                .collect::<Vec<_>>()
        };
        let companion = facts
            .singleton_relations
            .iter()
            .find(|relation| relation.kind == ResolutionSingletonRelationKind::Companion)
            .expect("Point has an explicit companion");
        let point_object = companion.declaration;
        let point_class = companion.enclosing_type.expect("the companion's class");

        // The written `apply` replaces the compiler's of the same parameter
        // count; the extractor and `copy` are still added.
        let object_members = members_of(point_object);
        assert_eq!(
            object_members
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>(),
            ["apply", "unapply"],
            "{object_members:?}"
        );
        let (_, unapply) = object_members[1];
        assert_eq!(parameters_of(unapply.member), [("x$0", false)]);
        assert_eq!(
            (unapply.access, unapply.qualifier_compatibility),
            (
                ResolutionMemberAccess::Type,
                ResolutionMemberQualifierCompatibility::RuntimeOrType
            )
        );
        let class_members = members_of(point_class);
        let copy = class_members
            .iter()
            .find(|(name, _)| *name == "copy")
            .expect("copy is a member of the case class")
            .1;
        assert_eq!(
            parameters_of(copy.member),
            [("x", true), ("y", true)],
            "copy takes every constructor parameter, each optional"
        );
        assert_eq!(copy.access, ResolutionMemberAccess::Instance);

        // With no written companion, generated companion members have a
        // distinct synthetic owner and the class retains only instance members.
        let solo = facts
            .sites
            .iter()
            .enumerate()
            .filter(|(_, site)| site.kind == ResolutionSiteKind::TypeDeclaration)
            .map(|(index, _)| ResolutionSiteId::new(u32::try_from(index).expect("site index")))
            .filter(|site| members_of(*site).iter().any(|(name, _)| *name == "copy"))
            .find(|site| *site != point_class)
            .expect("Solo owns its members");
        let companion = facts
            .singleton_relations
            .iter()
            .find(|relation| {
                relation.kind == ResolutionSingletonRelationKind::Companion
                    && relation.enclosing_type == Some(solo)
            })
            .expect("Solo has a synthesized companion relation");
        let companion_members = members_of(companion.declaration);
        let apply = companion_members
            .iter()
            .find(|(name, _)| *name == "apply")
            .expect("the synthesized companion has apply")
            .1;
        assert_eq!(parameters_of(apply.member), [("v", false)]);
        assert_eq!(
            (apply.access, apply.qualifier_compatibility),
            (
                ResolutionMemberAccess::Type,
                ResolutionMemberQualifierCompatibility::RuntimeOrType
            )
        );
        assert_ne!(companion.declaration, solo);
        for (name, expected) in [("apply", 1), ("unapply", 2)] {
            assert_eq!(
                facts
                    .jvm_aliases
                    .iter()
                    .filter(|alias| facts.names[alias.member_name.index()].spelling == name)
                    .count(),
                expected,
                "a JVM alias of the synthesized `{name}`: the written `apply` of Point replaces its synthesized one"
            );
        }
    }

    #[test]
    #[hardwon("4edcab5d2c90: Scala enum cases were absent from companion member facts")]
    fn enum_cases_belong_to_the_companion_and_methods_to_the_class() {
        for source in [
            "package demo\nenum Color { case Red, Green; case Custom(value: Int); def rgb: Int = 0 }\n",
            "package demo\nenum Color { case Red, Green; case Custom(value: Int); def rgb: Int = 0 }\nobject Color { val default: Int = 0 }\n",
        ] {
            let parsed = parse(source);
            let facts = &parsed.resolution_facts;
            let companions = facts
                .singleton_relations
                .iter()
                .filter(|relation| relation.kind == ResolutionSingletonRelationKind::Companion)
                .collect::<Vec<_>>();
            assert_eq!(companions.len(), 1, "{companions:?}");
            let companion = companions[0].declaration;
            let companion_scope = facts
                .scopes
                .iter()
                .find(|scope| scope.owner == Some(companion))
                .expect("the companion owns its member scope")
                .id;
            let class = companions[0]
                .enclosing_type
                .expect("enum companion's class");
            let imports = facts
                .root_imports
                .iter()
                .filter(|import| facts.scopes[import.root_scope.index()].owner == Some(class))
                .collect::<Vec<_>>();
            assert_eq!(imports.len(), 3);
            for import in imports {
                assert_eq!(import.anchor, ResolutionRootImportAnchor::Absolute);
                let path = facts
                    .root_import_segments
                    .iter()
                    .filter(|segment| segment.import_site == import.site)
                    .map(|segment| facts.names[segment.name.index()].spelling.as_str())
                    .collect::<Vec<_>>();
                assert_eq!(path, ["demo", "Color"]);
            }
            let named = |name| {
                facts
                    .identifiers
                    .iter()
                    .find(|identifier| {
                        identifier.role == ResolutionIdentifierRole::Declaration
                            && facts.names[identifier.name.index()].spelling == name
                    })
                    .expect("a declared member")
                    .site
            };
            for name in ["Red", "Green", "Custom"] {
                let case = named(name);
                let member = facts
                    .member_owners
                    .iter()
                    .find(|member| member.member == case)
                    .expect("each enum case has a member-owner fact");
                assert_eq!(member.owner, companion, "{member:?}");
                assert_eq!(member.access, ResolutionMemberAccess::Type);
                assert_eq!(facts.sites[case.index()].scope, companion_scope);
                assert!(facts.binders.iter().any(|binder| {
                    binder.declaration == case && binder.scope == companion_scope
                }));
                assert!(
                    facts
                        .definition_units
                        .iter()
                        .any(|unit| unit.declaration == case)
                );
            }
            assert_eq!(
                facts
                    .member_owners
                    .iter()
                    .find(|member| member.member == named("rgb"))
                    .expect("enum method")
                    .owner,
                class
            );
            assert!(
                facts
                    .binders
                    .iter()
                    .any(|binder| binder.declaration == companion)
            );
        }
        let parsed = parse("object Holder { def run: Int = { enum Local { case Entry }; 0 } }");
        let facts = &parsed.resolution_facts;
        let companion = facts
            .singleton_relations
            .iter()
            .find(|relation| relation.kind == ResolutionSingletonRelationKind::Companion)
            .expect("a local enum has a lexical companion")
            .declaration;
        assert!(
            facts
                .binders
                .iter()
                .any(|binder| binder.declaration == companion)
        );
        assert!(
            !facts
                .definition_units
                .iter()
                .any(|unit| unit.declaration == companion)
        );
        let parsed = parse("class Holder { enum Local { case Entry } }");
        assert!(parsed.resolution_facts.root_imports.is_empty());
        assert!(
            parsed
                .resolution_facts
                .reference_enumeration_gaps
                .iter()
                .any(|gap| { gap.kind == ResolutionGapKind::UnsupportedRoute }),
            "an instance-owned companion needs a bound-owner import route"
        );
    }

    #[test]
    #[hardwon(
        "8b8fb64b96ee: a case class without a written companion had no companion relation for synthesized extractor members"
    )]
    fn case_classes_without_companions_publish_synthesized_companion_relations() {
        let parsed = parse(
            "package demo\n\
             case class Solo(v: Int)\n\
             object Outer { case class Nested(v: Int) }\n",
        );
        let facts = &parsed.resolution_facts;
        for name in ["Solo", "Nested"] {
            let class = facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Declaration
                        && facts.names[identifier.name.index()].spelling == name
                })
                .unwrap_or_else(|| panic!("missing case class {name}"))
                .site;
            let relation = facts
                .singleton_relations
                .iter()
                .find(|relation| {
                    relation.kind == ResolutionSingletonRelationKind::Companion
                        && relation.enclosing_type == Some(class)
                })
                .unwrap_or_else(|| panic!("missing synthesized companion relation for {name}"));
            assert_ne!(
                relation.declaration, class,
                "{name} needs a distinct companion identity"
            );
            assert!(
                facts.member_owners.iter().any(|member| {
                    member.owner == relation.declaration
                        && facts.identifiers.iter().any(|identifier| {
                            identifier.site == member.member
                                && facts.names[identifier.name.index()].spelling == "unapply"
                        })
                }),
                "{name}'s synthesized companion must own its extractor"
            );
        }
    }

    #[test]
    #[hardwon(
        "4edcab5d2c90: qualified generic projection owners lost every segment before the leaf"
    )]
    fn qualified_projection_preserves_the_structured_owner_path() {
        let parsed = parse("package use\nobject Use { val x: app.Schema[Int]#Focused = null }\n");
        let facts = &parsed.resolution_facts;
        let selector = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && facts.names[identifier.name.index()].spelling == "Focused"
            })
            .expect("projection selector");
        let owner_path = facts
            .root_reference_segments
            .iter()
            .filter(|segment| segment.reference == selector.site)
            .map(|segment| facts.names[segment.name.index()].spelling.as_str())
            .collect::<Vec<_>>();
        assert_eq!(owner_path, ["app", "Schema"]);
    }

    #[test]
    #[hardwon(
        "#1860: native Scala members from sibling anonymous bodies shared an enclosing owner"
    )]
    fn anonymous_templates_own_their_body_but_not_construction_arguments() {
        let source = "trait Task\nobject Holders { val argument = 1; val first = new Task(argument) { def run = 1 }; val second = new Task(argument) { def run = 2 } }\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let methods = facts
            .identifiers
            .iter()
            .filter(|identifier| {
                identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == "run"
            })
            .collect::<Vec<_>>();
        assert_eq!(methods.len(), 2);
        let owners = methods
            .iter()
            .map(|method| {
                let scope = &facts.scopes[facts.sites[method.site.index()].scope.index()];
                assert_eq!(scope.kind, ResolutionScopeKind::TypeBody);
                let owner = scope.owner.expect("anonymous type body owner");
                assert_eq!(
                    facts.sites[owner.index()].kind,
                    ResolutionSiteKind::TypeDeclaration
                );
                assert!(
                    facts
                        .member_owners
                        .iter()
                        .any(|member| member.member == method.site && member.owner == owner)
                );
                assert!(
                    facts
                        .supertypes
                        .iter()
                        .any(|parent| parent.subtype == owner)
                );
                owner
            })
            .collect::<Vec<_>>();
        assert_ne!(owners[0], owners[1]);
        for argument in facts.identifiers.iter().filter(|identifier| {
            identifier.role == ResolutionIdentifierRole::Reference
                && facts.names[identifier.name.index()].spelling == "argument"
        }) {
            let scope = &facts.scopes[facts.sites[argument.site.index()].scope.index()];
            assert!(!scope.owner.is_some_and(|owner| owners.contains(&owner)));
        }
    }

    #[test]
    fn scala_parse_publishes_native_declarations_calls_imports_and_parents() {
        let parsed = parse(
            "package demo\n\
             import scala.collection.mutable\n\
             import java.util._\n\
             import scala.collection.{immutable => imm}\n\
             trait Parent\n\
             type Label = String\n\
             class Box extends Parent {\n\
               val label: String = \"x\"\n\
             def show(prefix: String): String = {\n\
                 def localMethod(value: String): String = value\n\
                 val local = prefix\n\
                 Renderer.print(local)\n\
                 local\n\
               }\n\
             }\n\
             object Renderer { def print(value: String): Unit = () }\n\
             package inner { class Nested }\n",
        );
        let facts = &parsed.resolution_facts;
        assert!(facts.scopes.len() >= 4, "scopes={:?}", facts.scopes);
        assert!(facts.packages.len() >= 2, "routes={:?}", facts.packages);
        assert!(!facts.package_members.is_empty());
        assert!(!facts.package_references.is_empty());
        let placement_site = facts.packages[0].placement_gap_site;
        assert!(!facts.gaps.iter().any(|gap| {
            gap.site == placement_site
                && matches!(
                    gap.kind,
                    ResolutionGapKind::UnsupportedPlacementBoundary
                        | ResolutionGapKind::UnsupportedRoute
                )
        }));
        assert!(
            facts
                .identifiers
                .iter()
                .any(|row| row.role == ResolutionIdentifierRole::Declaration
                    && facts.names[row.name.index()].spelling == "Box")
        );
        let declaration_named = |name: &str| {
            facts.identifiers.iter().find_map(|identifier| {
                (identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == name)
                    .then_some(identifier.site)
            })
        };
        let box_declaration = declaration_named("Box").expect("class declaration");
        let box_unit = facts
            .definition_units
            .iter()
            .find(|fact| fact.declaration == box_declaration)
            .expect("class definition unit");
        assert!(box_unit.unit.is_class(), "unit={:?}", box_unit.unit);
        assert!(!box_unit.unit.is_synthetic(), "unit={:?}", box_unit.unit);
        let show_declaration = declaration_named("show").expect("method declaration");
        let show_unit = facts
            .definition_units
            .iter()
            .find(|fact| fact.declaration == show_declaration)
            .expect("method definition unit");
        assert!(show_unit.unit.is_function(), "unit={:?}", show_unit.unit);
        assert!(!show_unit.unit.is_synthetic(), "unit={:?}", show_unit.unit);
        let alias = declaration_named("Label").expect("type alias declaration");
        assert!(facts.declaration_type_slots.iter().any(|slot| {
            slot.declaration == alias && slot.role == DeclarationTypeRole::Identity
        }));
        let local_method = declaration_named("localMethod").expect("local method declaration");
        assert!(
            facts
                .member_owners
                .iter()
                .all(|member| member.member != local_method)
        );
        let nested_type = declaration_named("Nested").expect("nested package type");
        assert!(facts.root_exports.iter().any(|export| {
            export.declaration == nested_type
                && facts.scopes[export.root_scope.index()].kind == ResolutionScopeKind::Package
        }));
        assert!(facts.package_members.iter().any(|member| {
            member.declaration == nested_type
                && facts.scopes[member.root_scope.index()].kind == ResolutionScopeKind::Package
        }));
        let renderer = declaration_named("Renderer").expect("Scala object declaration");
        assert!(facts.additional_definition_namespaces.iter().any(|row| {
            row.declaration == renderer
                && row.namespace == ResolutionNamespace::Value
                && row.hoisting == HoistingClass::ScopeWide
        }));
        assert!(facts.root_exports.iter().any(|export| {
            export.declaration == renderer && export.namespace == ResolutionNamespace::Value
        }));
        assert!(facts.package_members.iter().any(|member| {
            member.declaration == renderer && member.namespace == ResolutionNamespace::Value
        }));
        assert!(
            facts
                .binders
                .iter()
                .any(|row| row.kind == ResolutionBinderKind::Parameter)
        );
        assert!(
            facts
                .binders
                .iter()
                .any(|row| row.kind == ResolutionBinderKind::Local)
        );
        assert!(
            facts
                .member_owners
                .iter()
                .any(|row| row.kind == ResolutionMemberKind::Method)
        );
        // One spelled call; the field-access callee emits no convention
        // apply row (only a value-namespace callee selects apply).
        assert_eq!(facts.calls.len(), 1, "calls={:?}", facts.calls);
        assert_eq!(facts.call_argument_lists.len(), 1);
        assert_eq!(facts.invocation_roles.len(), 1);
        assert_eq!(
            facts.invocation_roles[0].role,
            ResolutionInvocationRole::Direct
        );
        assert!(facts.calls.iter().all(|call| {
            facts.binding_projections.iter().any(|projection| {
                projection.reference == call.callee
                    && projection.output == call.result
                    && projection.kind == BindingProjectionKind::TargetCallableResultType
            })
        }));
        assert_eq!(
            facts.call_arguments.len(),
            1,
            "args={:?}",
            facts.call_arguments
        );
        assert_eq!(
            facts.supertypes.len(),
            4,
            "supertypes={:?}",
            facts.supertypes
        );
        assert_eq!(facts.supertypes[0].parent_ordinal, 0);
        assert!(
            facts
                .root_import_kinds
                .iter()
                .any(|row| row.kind == ResolutionRootImportKind::Named)
        );
        assert!(
            facts
                .root_import_kinds
                .iter()
                .any(|row| row.kind == ResolutionRootImportKind::Glob)
        );
        assert!(facts.import_routes.len() >= 3);
        assert!(facts.import_selectors.iter().any(|selector| {
            selector.kind == ResolutionImportSelectorKind::Named
                && selector
                    .source_name
                    .is_some_and(|name| facts.names[name.index()].spelling == "immutable")
                && selector
                    .local_name
                    .is_some_and(|name| facts.names[name.index()].spelling == "imm")
        }));
        assert!(facts.identifiers.iter().all(|identifier| {
            identifier.role != ResolutionIdentifierRole::Declaration
                || facts.names[identifier.name.index()].spelling != "mutable"
        }));
        let immutable_alias_import = facts
            .import_selectors
            .iter()
            .find(|selector| {
                selector
                    .local_name
                    .is_some_and(|name| facts.names[name.index()].spelling == "imm")
            })
            .expect("renamed Scala import");
        assert!(facts.root_imports.iter().any(|import| {
            import.site == immutable_alias_import.site && import.position.is_some()
        }));
        assert_eq!(
            immutable_alias_import.kind,
            ResolutionImportSelectorKind::Named
        );
        assert_eq!(
            immutable_alias_import
                .source_name
                .map(|name| facts.names[name.index()].spelling.as_str()),
            Some("immutable")
        );
        assert!(facts.import_routes.iter().any(|route| {
            route.site == immutable_alias_import.site
                && route
                    .bound_name
                    .is_some_and(|name| facts.names[name.index()].spelling == "imm")
        }));
        for namespace in [
            ResolutionNamespace::Type,
            ResolutionNamespace::Value,
            ResolutionNamespace::Callable,
        ] {
            assert!(facts.root_import_demands.iter().any(|demand| {
                demand.import_site == immutable_alias_import.site
                    && demand.namespace == namespace
                    && facts.names[demand.name.index()].spelling == "immutable"
            }));
        }

        let import_segments = |kind: ResolutionRootImportKind| {
            let site = facts
                .root_import_kinds
                .iter()
                .find(|row| row.kind == kind)
                .expect("Scala import kind")
                .import_site;
            facts
                .root_import_segments
                .iter()
                .filter(|row| row.import_site == site)
                .map(|row| {
                    (
                        row.position,
                        facts.names[row.name.index()].spelling.as_str(),
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            import_segments(ResolutionRootImportKind::Named),
            vec![(0, "scala"), (1, "collection")]
        );
        assert_eq!(
            import_segments(ResolutionRootImportKind::Glob),
            vec![(0, "java"), (1, "util")]
        );
        assert!(
            facts
                .root_import_demand_targets
                .iter()
                .all(|target| { target.target == ResolutionRootImportDemandTarget::SameNameGlob })
        );
        assert!(facts.import_routes.iter().all(|route| {
            !facts.gaps.iter().any(|gap| {
                gap.site == route.site && gap.kind == ResolutionGapKind::UnsupportedRoute
            })
        }));
        let source = parsed.source_facts.as_ref().expect("Scala source facts");
        assert_eq!(source.native_site_occurrences.len(), facts.sites.len());
        assert!(!source.native_declaration_sources.is_empty());
    }

    #[test]
    #[hardwon("54074371bfc0: Scala callable signatures omitted written result types")]
    fn scala_resolution_publishes_written_callable_result_types() {
        let parsed = parse(
            "object ResultTypes {\n\
               def explicit(): String = \"x\"\n\
               def inferred() = \"x\"\n\
             }\n",
        );
        let facts = &parsed.resolution_facts;
        let declaration_named = |name: &str| {
            facts.identifiers.iter().find_map(|identifier| {
                (identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == name)
                    .then_some(identifier.site)
            })
        };
        let explicit = declaration_named("explicit").expect("explicit def");
        let signature = facts
            .callable_signatures
            .iter()
            .find(|signature| signature.callable == explicit)
            .expect("explicit def signature");
        let [result] = signature.result_types.as_slice() else {
            panic!("written result type is published: {signature:?}");
        };
        assert_eq!(result.ordinal, 0);
        assert!(facts.declaration_type_slots.iter().any(|slot| {
            slot.declaration == explicit
                && slot.slot == result.value_type
                && slot.role == DeclarationTypeRole::Return
        }));
        let transfer = facts
            .type_transfers
            .iter()
            .find(|transfer| transfer.output == result.value_type)
            .expect("declared return type transfer");
        assert_eq!(transfer.kind, ResolutionTypeTransferKind::DeclaredType);
        assert_eq!(
            transfer.value_transform,
            ResolutionTypeTransferValueTransform::ToRuntime { addressable: false }
        );
        assert!(facts.binding_projections.iter().any(|projection| {
            projection.output == transfer.input
                && projection.kind == BindingProjectionKind::TargetTypeIdentity
        }));

        let inferred = declaration_named("inferred").expect("inferred def");
        let signature = facts
            .callable_signatures
            .iter()
            .find(|signature| signature.callable == inferred)
            .expect("inferred def signature");
        assert!(signature.result_types.is_empty());
        assert!(!facts.declaration_type_slots.iter().any(|slot| {
            slot.declaration == inferred && slot.role == DeclarationTypeRole::Return
        }));
    }

    #[test]
    #[hardwon("54074371bfc0: Scala call input slots were disconnected from expression results")]
    fn scala_resolution_transfers_call_results_to_argument_and_receiver_slots() {
        let parsed = parse(
            "object Transfer {\n\
               class Box { def sink(value: Box): Unit = () }\n\
               def source(): Box = new Box()\n\
               def run(box: Box): Unit = box.sink(source())\n\
             }\n",
        );
        let facts = &parsed.resolution_facts;
        let reference_named = |name: &str| {
            facts.identifiers.iter().find_map(|identifier| {
                (identifier.role == ResolutionIdentifierRole::Reference
                    && facts.names[identifier.name.index()].spelling == name)
                    .then_some(identifier.site)
            })
        };
        let source_reference = reference_named("source").expect("nested source call");
        let source_call = facts
            .calls
            .iter()
            .find(|call| call.callee == source_reference)
            .expect("source call fact");
        let sink_reference = reference_named("sink").expect("member sink call");
        let sink_call = facts
            .calls
            .iter()
            .find(|call| call.callee == sink_reference)
            .expect("sink call fact");
        let argument = facts
            .call_arguments
            .iter()
            .find(|argument| argument.call == sink_call.call)
            .expect("sink argument fact");
        assert!(facts.type_transfers.iter().any(|transfer| {
            transfer.input == source_call.result
                && transfer.output == argument.value
                && transfer.kind == ResolutionTypeTransferKind::Argument
        }));

        let receiver = sink_call.receiver.expect("call-owned receiver slot");
        assert!(facts.type_transfers.iter().any(|transfer| {
            transfer.output == receiver && transfer.kind == ResolutionTypeTransferKind::Receiver
        }));
        assert_eq!(facts.type_slots[receiver.index()].site, sink_call.call);
    }

    #[test]
    #[hardwon("#7577: unresolved Scala cast targets did not publish an argument type slot")]
    fn scala_unresolved_cast_target_still_produces_argument_type() {
        let parsed = parse(
            "object Cast { def sink(value: Any): Unit = (); def run(o: Any): Unit = sink(o.asInstanceOf[Missing]) }",
        );
        let facts = &parsed.resolution_facts;
        let reference = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && facts.names[identifier.name.index()].spelling == "Missing"
            })
            .expect("unresolved target remains a type reference")
            .site;
        let identity = facts
            .binding_projections
            .iter()
            .find(|projection| {
                projection.reference == reference
                    && projection.kind == BindingProjectionKind::TargetTypeIdentity
            })
            .expect("target reference has an identity slot")
            .output;
        let declared = facts
            .type_transfers
            .iter()
            .find(|transfer| {
                transfer.input == identity
                    && transfer.kind == ResolutionTypeTransferKind::DeclaredType
            })
            .expect("cast publishes the target as a runtime value")
            .output;
        let expression = facts
            .type_transfers
            .iter()
            .find(|transfer| {
                transfer.input == declared
                    && transfer.kind == ResolutionTypeTransferKind::Contextual
            })
            .expect("cast publishes an expression value")
            .output;
        let [argument] = facts.call_arguments.as_slice() else {
            panic!("expected the sink argument: {:?}", facts.call_arguments);
        };
        assert!(facts.type_transfers.iter().any(|transfer| {
            transfer.input == expression
                && transfer.output == argument.value
                && transfer.kind == ResolutionTypeTransferKind::Argument
        }));
        let site = facts.type_slots[expression.index()].site;
        assert!(
            !facts
                .gaps
                .iter()
                .any(|gap| { gap.site == site && gap.kind == ResolutionGapKind::InferredType })
        );
    }

    #[test]
    #[hardwon(
        "5020e82c89c6: Scala explicit call type arguments were omitted from applicability obligations"
    )]
    fn scala_explicit_method_type_arguments_publish_call_slots() {
        let source = "package conformance\n\
            final class GenericWorker {\n\
              def identity[A](value: A): A = value\n\
            }\n\
            object GenericCaller {\n\
              def identity[A](value: A): A = value\n\
              def root(worker: GenericWorker): Int = {\n\
                val direct = identity[Int](7)\n\
                worker.identity[Int](7)\n\
              }\n\
            }\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let explicit_calls = facts
            .calls
            .iter()
            .filter(|call| call.explicit_type_argument_count == 1)
            .collect::<Vec<_>>();
        assert_eq!(explicit_calls.len(), 2, "calls={:?}", facts.calls);
        for call in explicit_calls {
            let arguments = facts
                .call_type_arguments
                .iter()
                .filter(|argument| argument.call == call.call)
                .collect::<Vec<_>>();
            let [argument] = arguments.as_slice() else {
                panic!("one type-argument slot for {call:?}");
            };
            assert_eq!(argument.ordinal, 0);
            let type_argument_transfer = facts
                .type_transfers
                .iter()
                .find(|transfer| {
                    transfer.output == argument.value
                        && transfer.kind == ResolutionTypeTransferKind::DeclaredType
                })
                .expect("explicit type argument has a declared-type transfer");
            assert!(facts.binding_projections.iter().any(|projection| {
                projection.output == type_argument_transfer.input
                    && projection.kind == BindingProjectionKind::TargetTypeIdentity
                    && facts.identifiers.iter().any(|identifier| {
                        identifier.site == projection.reference
                            && identifier.namespace == ResolutionNamespace::Type
                            && facts.names[identifier.name.index()].spelling == "Int"
                    })
            }));
        }
    }

    #[test]
    #[hardwon("5e43d5b1f088: bare Scala String call frontier lacked an external provider identity")]
    fn scala_external_provider_string_parameter_transfer_reaches_call_frontier() {
        let parsed = parse(
            "package dataflowbench\n\
             object DirectFlow {\n\
               def dfb_source(): String = {\n\
                 \"tainted\"\n\
               }\n\
               def dfb_sink(value: String): Unit = {}\n\
               def run(): Unit = {\n\
                 dfb_sink(dfb_source())\n\
               }\n\
             }\n",
        );
        let facts = &parsed.resolution_facts;
        let string_references = facts
            .identifiers
            .iter()
            .filter_map(|identifier| {
                (identifier.role == ResolutionIdentifierRole::Reference
                    && identifier.namespace == ResolutionNamespace::Type
                    && facts.names[identifier.name.index()].spelling == "String")
                    .then_some(identifier.site)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            string_references.len(),
            2,
            "source result and sink parameter"
        );
        for &reference in &string_references {
            assert!(
                facts
                    .package_references
                    .iter()
                    .any(|package_reference| package_reference.reference == reference)
            );
            assert!(facts.binding_projections.iter().any(|projection| {
                projection.reference == reference
                    && projection.kind == BindingProjectionKind::TargetTypeIdentity
            }));
        }
        let sink_declaration = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == "dfb_sink"
            })
            .expect("sink callable declaration");
        let parameter = facts
            .callable_parameters
            .iter()
            .find(|parameter| parameter.callable == sink_declaration.site)
            .expect("sink's typed parameter");
        assert!(
            facts.type_transfers.iter().any(|transfer| {
                transfer.output == parameter.value_type
                    && transfer.kind == ResolutionTypeTransferKind::DeclaredType
                    && string_references.iter().any(|reference| {
                        facts.binding_projections.iter().any(|projection| {
                            projection.reference == *reference
                                && projection.output == transfer.input
                        })
                    })
            }),
            "the written String type feeds the formal slot"
        );
        let reference_named = |name: &str| {
            facts.identifiers.iter().find_map(|identifier| {
                (identifier.role == ResolutionIdentifierRole::Reference
                    && facts.names[identifier.name.index()].spelling == name)
                    .then_some(identifier.site)
            })
        };
        let source_reference = reference_named("dfb_source").expect("nested source call");
        let source_call = facts
            .calls
            .iter()
            .find(|call| call.callee == source_reference)
            .expect("source call fact");
        let sink_reference = reference_named("dfb_sink").expect("bare sink call");
        let sink_call = facts
            .calls
            .iter()
            .find(|call| call.callee == sink_reference)
            .expect("sink call fact");
        let argument = facts
            .call_arguments
            .iter()
            .find(|argument| argument.call == sink_call.call)
            .expect("sink argument fact");
        assert!(facts.type_transfers.iter().any(|transfer| {
            transfer.input == source_call.result
                && transfer.output == argument.value
                && transfer.kind == ResolutionTypeTransferKind::Argument
        }));
        for callee in [source_reference, sink_reference] {
            assert!(facts.gaps.iter().any(|gap| {
                gap.site == callee && gap.kind == ResolutionGapKind::UnsupportedCallApplicability
            }));
        }
    }

    #[test]
    #[hardwon("0eab5b5eb9a4: Scala calls skipped Callable declaration candidates")]
    fn scala_function_value_call_publishes_callable_and_fallback_facts() {
        let parsed = parse(
            "package app\n\
             object Calls {\n\
               type Factory = Int\n\
               val Factory: Int => Int = value => value + 1\n\
               val result = Factory(0)\n\
               object Service { def run(): Int = 2 }\n\
               val memberResult = Service.run()\n\
             }\n",
        );
        let facts = &parsed.resolution_facts;
        let target = |name: &str| {
            let call = facts
                .calls
                .iter()
                .find(|call| {
                    facts.identifiers.iter().any(|identifier| {
                        identifier.site == call.callee
                            && identifier.role == ResolutionIdentifierRole::Reference
                            && facts.names[identifier.name.index()].spelling == name
                    })
                })
                .unwrap_or_else(|| panic!("missing call to {name}"));
            let callee = facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.site == call.callee
                        && identifier.role == ResolutionIdentifierRole::Reference
                })
                .expect("call target reference");
            (call, callee)
        };
        let (call, callee) = target("Factory");
        assert_eq!(callee.namespace, ResolutionNamespace::Callable);
        assert_eq!(
            facts.sites[call.callee.index()].kind,
            ResolutionSiteKind::CallableReference
        );
        assert_eq!(
            facts
                .callable_receiver_origins
                .iter()
                .find(|origin| origin.reference == call.callee)
                .map(|origin| origin.origin),
            Some(ResolutionCallableReceiverOrigin::Implicit)
        );
        assert!(facts.binding_projections.iter().any(|projection| {
            projection.reference == call.callee
                && projection.output == call.result
                && projection.kind == BindingProjectionKind::TargetCallableResultType
        }));
        let (member_call, member_callee) = target("run");
        assert_eq!(member_callee.namespace, ResolutionNamespace::Callable);
        assert_eq!(
            facts
                .callable_receiver_origins
                .iter()
                .find(|origin| origin.reference == member_call.callee)
                .map(|origin| origin.origin),
            Some(ResolutionCallableReceiverOrigin::ExplicitExpression)
        );
        assert!(facts.identifiers.iter().all(|identifier| {
            facts.names[identifier.name.index()].spelling != "Service"
                || identifier.namespace != ResolutionNamespace::Callable
        }));
        let roles = facts
            .invocation_roles
            .iter()
            .filter(|invocation| invocation.site == call.call)
            .map(|invocation| invocation.role)
            .collect::<Vec<_>>();
        assert_eq!(roles, [ResolutionInvocationRole::Direct]);
    }

    #[test]
    #[hardwon(
        "#5015: Scala reassignments and typed local initializers had no observed value facts"
    )]
    fn local_writes_keep_initializer_values_and_isolate_labels_and_members() {
        let source = r#"
class Box(var member: String)
object Writes {
  def consume(value: String): String = value
  def use(box: Box, items: Array[String]): Unit = {
    var typed, sibling: String = "first"
    var inferred = "second"
    var count = 0
    typed = inferred
    inferred = if (true) "then" else "else"
    consume(value = typed)
    new Box(member = typed)
    count += 1
    box.member = typed
    items(0) = inferred
    box.member += typed
    items(0) += inferred
  }
}
"#;
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let mut writes = facts.local_writes.iter().collect::<Vec<_>>();
        writes.sort_unstable_by_key(|write| facts.sites[write.target.index()].start_byte);
        let targets = writes
            .iter()
            .map(|write| {
                let identifier = facts
                    .identifiers
                    .iter()
                    .find(|identifier| identifier.site == write.target)
                    .expect("write keeps the positioned LHS reference");
                assert_eq!(identifier.role, ResolutionIdentifierRole::Reference);
                assert!(identifier.qualifier.is_none());
                facts.names[identifier.name.index()].spelling.as_str()
            })
            .collect::<Vec<_>>();
        assert_eq!(targets, ["typed", "inferred", "count"]);
        assert!(
            facts
                .binding_projections
                .iter()
                .any(|projection| projection.output == writes[0].value)
        );
        for write in &writes[1..] {
            let site = facts.type_slots[write.value.index()].site;
            assert!(
                facts.gaps.iter().any(|gap| gap.site == site),
                "{:?}",
                facts.gaps
            );
            assert!(
                !facts
                    .type_transfers
                    .iter()
                    .any(|transfer| transfer.output == write.value)
            );
        }
        for (name, kind) in [
            ("typed", ResolutionTypeTransferKind::DeclaredType),
            ("sibling", ResolutionTypeTransferKind::DeclaredType),
            ("inferred", ResolutionTypeTransferKind::Initialization),
            ("count", ResolutionTypeTransferKind::Initialization),
        ] {
            let binder = facts
                .binders
                .iter()
                .find(|binder| {
                    binder.kind == ResolutionBinderKind::Local
                        && facts.identifiers.iter().any(|identifier| {
                            identifier.site == binder.declaration
                                && facts.names[identifier.name.index()].spelling == name
                        })
                })
                .expect("local binder");
            let declared = facts
                .declaration_type_slots
                .iter()
                .find(|slot| slot.declaration == binder.declaration)
                .expect("declared value");
            assert!(
                facts
                    .type_transfers
                    .iter()
                    .any(|transfer| { transfer.output == declared.slot && transfer.kind == kind })
            );
            let observations = facts
                .type_transfers
                .iter()
                .filter(|transfer| {
                    let output = facts.type_slots[transfer.output.index()];
                    transfer.kind == ResolutionTypeTransferKind::Assignment
                        && output.site == binder.declaration
                        && output.role == ResolutionTypeSlotRole::AssignmentValue
                })
                .collect::<Vec<_>>();
            assert_eq!(observations.len(), 1, "{name}: {observations:?}");
            assert_ne!(observations[0].output, declared.slot);
        }
        for spelling in [
            "box.member = typed",
            "items(0) = inferred",
            "box.member += typed",
            "items(0) += inferred",
        ] {
            let gap = facts
                .gaps
                .iter()
                .find(|gap| {
                    let site = facts.sites[gap.site.index()];
                    gap.kind == ResolutionGapKind::UnsupportedExpression
                        && &source[site.start_byte..site.end_byte] == spelling
                })
                .expect("non-bare mutation remains explicitly unsupported");
            let mutation = facts.sites[gap.site.index()];
            assert_eq!(mutation.kind, ResolutionSiteKind::UnsupportedExpression);
            for slot in facts.type_slots.iter().filter(|slot| {
                slot.role == ResolutionTypeSlotRole::Receiver
                    && facts.sites[slot.site.index()].start_byte >= mutation.start_byte
                    && facts.sites[slot.site.index()].end_byte <= mutation.end_byte
            }) {
                assert_ne!(slot.site, gap.site, "{spelling}: {slot:?}");
                assert!(
                    !facts.gaps.iter().any(|gap| {
                        gap.site == slot.site
                            && gap.kind == ResolutionGapKind::UnsupportedExpression
                    }),
                    "{spelling}: {slot:?}"
                );
            }
            assert!(
                !facts
                    .identifiers
                    .iter()
                    .any(|identifier| identifier.site == gap.site),
                "mutation gap must not reuse a member reference"
            );
            for member in facts.sites.iter().filter(|site| {
                site.kind == ResolutionSiteKind::MemberReference
                    && site.start_byte >= mutation.start_byte
                    && site.end_byte <= mutation.end_byte
            }) {
                assert!(
                    !facts.gaps.iter().any(|gap| {
                        gap.site == member.id
                            && gap.kind == ResolutionGapKind::UnsupportedExpression
                    }),
                    "{spelling}: {member:?}"
                );
            }
        }
        for spelling in ["box.member += typed", "items(0) += inferred"] {
            let call = facts
                .sites
                .iter()
                .find(|site| {
                    site.kind == ResolutionSiteKind::Call
                        && &source[site.start_byte..site.end_byte] == spelling
                })
                .expect("compound mutation retains its infix call");
            let has_receiver = facts
                .type_slots
                .iter()
                .any(|slot| slot.site == call.id && slot.role == ResolutionTypeSlotRole::Receiver);
            let has_unsupported_call_gap = facts.gaps.iter().any(|gap| {
                gap.site == call.id && gap.kind == ResolutionGapKind::UnsupportedCallApplicability
            });
            assert!(
                has_receiver || has_unsupported_call_gap,
                "{spelling}: absent receiver must retain an explicit call-applicability gap"
            );
        }
    }

    #[test]
    fn scala_named_argument_labels_and_import_segments_have_positioned_references() {
        let source = "package app\n\
                     import scala.collection.mutable\n\
                     object Args {\n\
                       def consume(value: String): Unit = ()\n\
                       def use(): Unit = consume(value = \"x\")\n\
                     }\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let label = facts
            .named_argument_labels
            .first()
            .expect("named-argument label fact");
        assert_eq!(facts.names[label.label.index()].spelling, "value");
        assert_eq!(
            facts.sites[label.reference.index()].kind,
            ResolutionSiteKind::ValueReference
        );
        let identifier = facts
            .identifiers
            .iter()
            .find(|identifier| identifier.site == label.reference)
            .expect("label reference identity");
        assert_eq!(identifier.role, ResolutionIdentifierRole::Reference);
        let label_site = &facts.sites[label.reference.index()];
        assert_eq!(
            source.get(label_site.start_byte..label_site.end_byte),
            Some("value")
        );
        assert!(facts.call_arguments.iter().any(|argument| {
            argument.call == label.call
                && argument
                    .label
                    .is_some_and(|name| facts.names[name.index()].spelling == "value")
        }));

        for (name, offset) in [
            (
                "scala",
                source.find("import scala").expect("import path") + "import ".len(),
            ),
            (
                "collection",
                source.find("collection").expect("package segment"),
            ),
            ("mutable", source.find("mutable").expect("terminal segment")),
        ] {
            let reference = facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Reference
                        && facts.names[identifier.name.index()].spelling == name
                        && facts.sites[identifier.site.index()].start_byte == offset
                })
                .expect("positioned package path segment");
            assert_eq!(reference.namespace, ResolutionNamespace::TypeOrValue);
            let site = &facts.sites[reference.site.index()];
            assert_eq!(
                site.kind,
                if name == "scala" {
                    ResolutionSiteKind::ImportQualifierReference
                } else {
                    ResolutionSiteKind::MemberReference
                },
            );
            assert_eq!(source.get(site.start_byte..site.end_byte), Some(name));
        }
    }

    #[test]
    fn scala_import_paths_and_selector_sources_have_positioned_references() {
        let source = "package app\n\
                     import scala.collection.mutable\n\
                     import scala.collection.{immutable => imm}\n\
                     import java.util._\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        for (name, offset, namespace) in [
            (
                "scala",
                source.find("import scala").expect("first package root") + "import ".len(),
                ResolutionNamespace::TypeOrValue,
            ),
            (
                "collection",
                source.find("collection").expect("first package segment"),
                ResolutionNamespace::TypeOrValue,
            ),
            (
                "mutable",
                source.find("mutable").expect("direct import target"),
                ResolutionNamespace::TypeOrValue,
            ),
            (
                "immutable",
                source.find("immutable").expect("selector source"),
                ResolutionNamespace::TypeOrValue,
            ),
        ] {
            let reference = facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Reference
                        && identifier.namespace == namespace
                        && facts.names[identifier.name.index()].spelling == name
                        && facts.sites[identifier.site.index()].start_byte == offset
                })
                .unwrap_or_else(|| panic!("missing positioned import reference for {name}"));
            let site = &facts.sites[reference.site.index()];
            assert_eq!(
                site.kind,
                if name == "scala" {
                    ResolutionSiteKind::ImportQualifierReference
                } else {
                    ResolutionSiteKind::MemberReference
                },
            );
            assert_eq!(source.get(site.start_byte..site.end_byte), Some(name));
            assert!(
                facts
                    .reference_owners
                    .iter()
                    .any(|owner| owner.reference == reference.site)
            );
        }
        let selector = facts
            .import_selectors
            .iter()
            .find(|selector| {
                selector
                    .local_name
                    .is_some_and(|name| facts.names[name.index()].spelling == "imm")
            })
            .expect("renamed import selector");
        assert_eq!(selector.kind, ResolutionImportSelectorKind::Named);
        assert_eq!(
            selector
                .source_name
                .map(|name| facts.names[name.index()].spelling.as_str()),
            Some("immutable")
        );
        assert!(
            facts
                .root_imports
                .iter()
                .any(|import| import.site == selector.site && import.position.is_some())
        );
        assert!(facts.import_routes.iter().any(|route| {
            route.site == selector.site
                && route
                    .bound_name
                    .is_some_and(|name| facts.names[name.index()].spelling == "imm")
        }));
        for namespace in [
            ResolutionNamespace::Type,
            ResolutionNamespace::Value,
            ResolutionNamespace::Callable,
        ] {
            assert!(facts.root_import_demands.iter().any(|demand| {
                demand.import_site == selector.site
                    && demand.namespace == namespace
                    && facts.names[demand.name.index()].spelling == "immutable"
            }));
        }
        assert!(facts.import_routes.iter().all(|route| {
            !facts.gaps.iter().any(|gap| {
                gap.site == route.site && gap.kind == ResolutionGapKind::UnsupportedRoute
            })
        }));
    }

    #[test]
    fn scala_exported_type_selectors_publish_source_alias_members() {
        let source = "package library\n\
                     object Facade {\n\
                       object Core {\n\
                         class kept\n\
                         class hidden\n\
                         class original\n\
                       }\n\
                       export Core.{hidden as _, original as renamed, *}\n\
                     }\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let source_facts = parsed.source_facts.as_ref().expect("Scala source facts");
        let declaration = |name: &str, kind: ResolutionSiteKind| {
            facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Declaration
                        && facts.names[identifier.name.index()].spelling == name
                        && facts.sites[identifier.site.index()].kind == kind
                })
                .map(|identifier| identifier.site)
                .unwrap_or_else(|| panic!("missing {kind:?} declaration {name}"))
        };
        let original = declaration("original", ResolutionSiteKind::TypeDeclaration);
        let renamed = declaration("renamed", ResolutionSiteKind::TypeAliasDeclaration);
        let kept = declaration("kept", ResolutionSiteKind::TypeAliasDeclaration);
        let hidden_aliases = facts.identifiers.iter().filter(|identifier| {
            identifier.role == ResolutionIdentifierRole::Declaration
                && facts.names[identifier.name.index()].spelling == "hidden"
                && facts.sites[identifier.site.index()].kind
                    == ResolutionSiteKind::TypeAliasDeclaration
        });
        assert_eq!(hidden_aliases.count(), 0);

        let source_declaration = |site| {
            source_facts
                .native_declaration_sources
                .iter()
                .find_map(|(candidate, declaration)| (*candidate == site).then_some(*declaration))
                .expect("type alias has a source declaration bridge")
        };
        assert_eq!(source_declaration(renamed), source_declaration(original));
        assert!(
            !facts
                .definition_units
                .iter()
                .any(|unit| { unit.declaration == renamed || unit.declaration == kept })
        );

        let facade = declaration("Facade", ResolutionSiteKind::TypeDeclaration);
        for alias in [renamed, kept] {
            assert!(facts.member_owners.iter().any(|owner| {
                owner.member == alias
                    && owner.owner == facade
                    && owner.kind == ResolutionMemberKind::AssociatedType
            }));
            assert!(facts.type_transfers.iter().any(|transfer| {
                transfer.kind == ResolutionTypeTransferKind::TypeAlias
                    && transfer.output
                        == facts
                            .type_slots
                            .iter()
                            .find(|slot| {
                                slot.site == alias
                                    && slot.role == ResolutionTypeSlotRole::TargetTypeIdentity
                            })
                            .expect("alias identity slot")
                            .id
            }));
        }
        let export_start = source.find("export Core").expect("export declaration");
        assert!(!facts.gaps.iter().any(|gap| {
            gap.kind == ResolutionGapKind::UnsupportedRoute
                && facts.sites[gap.site.index()].start_byte == export_start
        }));
    }

    #[test]
    fn scala_exports_publish_jvm_forwarder_aliases() {
        let source = "package library\n\
                     object Facade {\n\
                       object Core {\n\
                         def run(value: Int): Int = value\n\
                         val value = 1\n\
                         var count = 0\n\
                       }\n\
                       export Core.{run as forwarded, value as copied, count as forwardedCount}\n\
                     }\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        for (member_name, kind, parameter_count) in [
            ("forwarded", ResolutionJvmAliasKind::Method, 1),
            ("copied", ResolutionJvmAliasKind::Getter, 0),
            ("forwardedCount", ResolutionJvmAliasKind::Getter, 0),
            ("forwardedCount_$eq", ResolutionJvmAliasKind::Setter, 1),
        ] {
            let name = facts
                .names
                .iter()
                .find(|name| name.spelling == member_name)
                .unwrap_or_else(|| {
                    panic!(
                        "missing JVM alias name {member_name}; names={:?}; members={:?}",
                        facts
                            .names
                            .iter()
                            .map(|name| name.spelling.as_str())
                            .collect::<Vec<_>>(),
                        facts
                            .member_owners
                            .iter()
                            .map(|owner| (owner.member, owner.owner))
                            .collect::<Vec<_>>()
                    )
                })
                .id;
            let alias = facts
                .jvm_aliases
                .iter()
                .find(|alias| alias.member_name == name && alias.kind == kind)
                .expect("export JVM alias fact");
            assert!(!alias.is_static);
            assert_eq!(alias.parameter_count, parameter_count);
            assert_eq!(alias.status, ResolutionJvmAliasStatus::SourceProven);
            let owner = facts
                .jvm_alias_owner_segments
                .iter()
                .filter(|segment| segment.alias == alias.id)
                .map(|segment| {
                    (
                        segment.ordinal,
                        facts.names[segment.name.index()].spelling.as_str(),
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(owner, [(0, "library"), (1, "Facade$")]);
        }
        let export_start = source.find("export Core").expect("export declaration");
        assert!(!facts.gaps.iter().any(|gap| {
            gap.kind == ResolutionGapKind::UnsupportedRoute
                && facts.sites[gap.site.index()].start_byte == export_start
        }));
    }

    #[test]
    #[hardwon("#5015: destructured locals omitted unknown incoming values before reassignment")]
    fn destructured_local_inputs_do_not_copy_the_tuple_or_gap_static_bindings() {
        let parsed = parse(
            "class Box\nobject Inputs {\n\
             var (field, fieldNumber) = (new Box, 0)\n\
             def use(parameter: Box): Unit = {\n\
             var (current, n) = ((new Box): Box, 0)\n\
             current = new Box\n\
             var direct: Box = new Box\n\
             var pending: Box\n}\n}\n",
        );
        let facts = &parsed.resolution_facts;
        for name in ["current", "n", "direct", "pending", "field", "parameter"] {
            let declaration = facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Declaration
                        && facts.names[identifier.name.index()].spelling == name
                })
                .expect("binding declaration")
                .site;
            let observations = facts
                .type_transfers
                .iter()
                .filter(|row| {
                    row.kind == ResolutionTypeTransferKind::Assignment
                        && facts.type_slots[row.output.index()].site == declaration
                })
                .collect::<Vec<_>>();
            assert!(!facts.gaps.iter().any(|gap| gap.site == declaration));
            if matches!(name, "current" | "n") {
                assert_eq!(observations.len(), 1, "{name}: {observations:?}");
                let input = observations[0].input;
                let incoming = facts.type_slots[input.index()].site;
                assert_ne!(incoming, declaration);
                assert_eq!(
                    facts.type_slots[observations[0].output.index()].role,
                    ResolutionTypeSlotRole::AssignmentValue
                );
                assert!(facts.gaps.contains(&ResolutionGapFact::new(
                    incoming,
                    ResolutionGapKind::InferredType
                )));
                assert!(!facts.type_transfers.iter().any(|row| row.output == input));
            } else if name == "direct" {
                assert_eq!(observations.len(), 1);
                let incoming = facts.type_slots[observations[0].input.index()].site;
                assert!(!facts.gaps.iter().any(|gap| gap.site == incoming));
            } else {
                assert!(observations.is_empty(), "{name}: {observations:?}");
            }
            if matches!(name, "direct" | "pending" | "parameter") {
                let declared = facts
                    .declaration_type_slots
                    .iter()
                    .find(|row| row.declaration == declaration)
                    .expect("written type keeps its declared slot");
                assert!(facts.type_transfers.iter().any(|row| {
                    row.output == declared.slot
                        && row.kind == ResolutionTypeTransferKind::DeclaredType
                }));
            }
        }
    }

    #[test]
    fn scala_named_givens_use_callable_routes_and_anonymous_gaps_stay_local() {
        let source = "package app\n\
                     object GivenOwner {\n\
                       given namedGiven: Int = 1\n\
                       given String = \"value\"\n\
                     }\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let named = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == "namedGiven"
            })
            .expect("named given declaration");
        assert_eq!(
            facts.sites[named.site.index()].kind,
            ResolutionSiteKind::CallableDeclaration
        );
        assert!(facts.declaration_type_slots.iter().any(|slot| {
            slot.declaration == named.site && slot.role == DeclarationTypeRole::EvaluatedValue
        }));
        assert!(facts.binders.iter().any(|binder| {
            binder.declaration == named.site && binder.kind == ResolutionBinderKind::Callable
        }));
        assert!(
            facts
                .definition_units
                .iter()
                .any(|unit| { unit.declaration == named.site && unit.unit.is_function() })
        );
        assert!(!facts.gaps.iter().any(|gap| {
            gap.site == named.site && gap.kind == ResolutionGapKind::UnsupportedRoute
        }));

        let owner = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == "GivenOwner"
            })
            .expect("enclosing top-level object");
        assert!(!facts.gaps.iter().any(|gap| {
            gap.site == owner.site && gap.kind == ResolutionGapKind::UnsupportedRoute
        }));

        // The anonymous given is declared under the name the compiler gives
        // it. Its omitted binder opens lookups of that name only, never the
        // fragment.
        let synthesized = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == "given_String"
            })
            .expect("anonymous given declaration");
        assert_eq!(
            facts.sites[synthesized.site.index()].kind,
            ResolutionSiteKind::CallableDeclaration
        );
        assert!(facts.binders.iter().any(|binder| {
            binder.declaration == synthesized.site && binder.kind == ResolutionBinderKind::Callable
        }));
        assert!(facts.gaps.iter().any(|gap| {
            gap.site == synthesized.site && gap.kind == ResolutionGapKind::UnsupportedScopeOrBinder
        }));
        assert!(
            facts
                .gaps
                .iter()
                .all(|gap| gap.kind != ResolutionGapKind::UnsupportedRoute)
        );
    }

    #[test]
    fn scala_anonymous_given_names_follow_the_compiler_rule() {
        let source = "object Givens {\n\
                        given Context = new Context {}\n\
                        given Ord[Int] with { def x = 1 }\n\
                        given Ord[List[Int]] = ???\n\
                        given [T](using Ord[T]): Ord[List[T]] = ???\n\
                        given (Int, String) = ???\n\
                        given a.b.Foo = ???\n\
                        given Foo(using x) with { }\n\
                        given A | B = ???\n\
                        given named: Ord[Int] = ???\n\
                      }\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let declared = facts
            .identifiers
            .iter()
            .filter(|identifier| {
                identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.sites[identifier.site.index()].kind
                        == ResolutionSiteKind::CallableDeclaration
            })
            .map(|identifier| facts.names[identifier.name.index()].spelling.as_str())
            .collect::<Vec<_>>();
        for expected in [
            "given_Context",
            "given_Ord_Int",
            "given_Ord_List",
            "given_Int_String",
            "given_Foo",
            "named",
        ] {
            assert!(declared.contains(&expected), "{expected} in {declared:?}");
        }
        // A symbolic infix operator is encoded by the compiler; the binder is
        // left unnamed and holds its whole scope open.
        let infix_start = source.find("given A | B").expect("infix given");
        let unnamed = facts
            .sites
            .iter()
            .find(|site| site.start_byte == infix_start)
            .expect("unnamed given site");
        assert_eq!(unnamed.kind, ResolutionSiteKind::UnsupportedDeclaration);
        assert!(facts.gaps.iter().any(|gap| {
            gap.site == unnamed.id && gap.kind == ResolutionGapKind::UnsupportedScopeOrBinder
        }));
    }

    #[test]
    fn scala_package_references_respect_lexical_import_scope_and_activation() {
        let parsed = parse(
            "package sample\n\
             object Consumer {\n\
               val before: Remote = null\n\
               import elsewhere.Remote\n\
               val after: Remote = null\n\
             }\n\
             object Other { val remote: Remote = null }\n",
        );
        let facts = &parsed.resolution_facts;
        let references = facts
            .identifiers
            .iter()
            .filter(|identifier| {
                let reference = &facts.sites[identifier.site.index()];
                identifier.role == ResolutionIdentifierRole::Reference
                    && facts.names[identifier.name.index()].spelling == "Remote"
                    && !facts.sites.iter().any(|site| {
                        site.kind == ResolutionSiteKind::ImportDeclaration
                            && site.start_byte <= reference.start_byte
                            && reference.end_byte <= site.end_byte
                    })
                    && facts.sites[identifier.site.index()].kind
                        == ResolutionSiteKind::TypeReference
            })
            .map(|identifier| identifier.site)
            .collect::<Vec<_>>();
        assert_eq!(references.len(), 3, "references={references:?}");
        let package_references = facts
            .package_references
            .iter()
            .map(|reference| reference.reference)
            .collect::<Vec<_>>();
        assert!(package_references.contains(&references[0]));
        assert!(!package_references.contains(&references[1]));
        assert!(package_references.contains(&references[2]));
    }

    #[test]
    #[hardwon(
        "#20740: multiple Scala type parameter clauses panicked during generic formal lowering"
    )]
    fn scala_resolution_multiple_type_parameter_clauses() {
        let parsed =
            parse(r#"object O { def f[A]()[B](x: B) = x; def use = f[Int]()[String]("hi") }"#);
        let facts = &parsed.resolution_facts;
        let declaration = |name: &str| {
            facts
                .identifiers
                .iter()
                .find(|id| {
                    id.role == ResolutionIdentifierRole::Declaration
                        && facts.names[id.name.index()].spelling == name
                })
                .unwrap()
                .site
        };
        let owner = declaration("f");
        let formals: Vec<_> = facts
            .generic_formals
            .iter()
            .filter(|formal| formal.owner == owner)
            .map(|formal| (formal.ordinal, formal.parameter))
            .collect();
        assert_eq!(formals, vec![(0, declaration("A")), (1, declaration("B"))]);
        assert_eq!(
            facts
                .callable_signatures
                .iter()
                .find(|s| s.callable == owner)
                .unwrap()
                .type_parameter_count,
            2
        );
        assert!(
            facts
                .identifiers
                .iter()
                .any(|id| id.role == ResolutionIdentifierRole::Reference
                    && facts.names[id.name.index()].spelling == "B")
        );
        assert!(
            facts
                .identifiers
                .iter()
                .any(|id| id.role == ResolutionIdentifierRole::Reference
                    && facts.names[id.name.index()].spelling == "f")
        );
    }

    #[test]
    fn scala_resolution_lowers_patterns_lambdas_type_parameters_and_shape_gaps() {
        let source = concat!(
            "package demo\n",
            "trait Bound\n",
            "trait Extra\n",
            "case class Pair(first: String, second: String)\n",
            "class Box[+A <: Bound] extends Bound with Extra { self: Extra =>\n",
            "  def combine(first: String)(last: String = \"x\"): String = first + last\n",
            "  def convert[T >: Bound <: Extra](left: T)(right: String = \"x\"): String = {\n",
            "    val matched = left match { case item if item.nonEmpty => item; case _ => \"fallback\" }\n",
            "    val extracted = left match { case Pair(first, second) => first; case _ => left }\n",
            "    val repeated = left match { case Pair(rest*) => rest; case _ => left }\n",
            "    val generated = for (value <- List(matched)) yield value\n",
            "    val render = (subject: T) => s\"$subject:${left}\"\n",
            "    val combined = combine(left)(last = \"y\")\n",
            "    render(generated.head)\n",
            "  }\n",
            "}\n",
            "object Box\n",
            "object Contextual {\n",
            "  import scala.concurrent.Future\n",
            "  def usingParam(using context: Bound): Unit = ()\n",
            "  def implicitParam(implicit context: Bound): Unit = ()\n",
            "}\n",
            "extension (value: Bound) { def extended: String = s\"$value\" }\n",
            "package inner { class Nested }\n",
            "package object legacy { val exported: Int = 1; object ExportedObject }\n",
        );
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let declaration_named = |name: &str| {
            facts.identifiers.iter().find_map(|identifier| {
                (identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == name)
                    .then_some(identifier.site)
            })
        };
        let references_named = |name: &str| {
            facts
                .identifiers
                .iter()
                .filter(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Reference
                        && facts.names[identifier.name.index()].spelling == name
                })
                .map(|identifier| identifier.site)
                .collect::<Vec<_>>()
        };
        let binder_named = |name: &str| {
            declaration_named(name).and_then(|declaration| {
                facts
                    .binders
                    .iter()
                    .find(|binder| binder.declaration == declaration)
            })
        };

        for name in ["A", "T"] {
            let binder = binder_named(name).expect("type parameter binder");
            assert_eq!(binder.kind, ResolutionBinderKind::Type, "name={name}");
            assert!(facts.declaration_type_slots.iter().any(|slot| {
                slot.declaration == binder.declaration && slot.role == DeclarationTypeRole::Identity
            }));
        }
        let convert = declaration_named("convert").expect("generic callable declaration");
        let generic_formals = facts
            .generic_formals
            .iter()
            .filter(|formal| formal.owner == convert)
            .collect::<Vec<_>>();
        assert_eq!(generic_formals.len(), 1);
        assert_eq!(generic_formals[0].ordinal, 0);
        assert_eq!(
            facts.names[facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.site == generic_formals[0].parameter
                        && identifier.role == ResolutionIdentifierRole::Declaration
                })
                .expect("generic formal has declaration name")
                .name
                .index()]
            .spelling,
            "T"
        );
        assert!(
            references_named("Bound").len() >= 3,
            "type bounds and annotations"
        );
        for name in ["item", "value"] {
            assert_eq!(
                binder_named(name).expect("pattern or for binder").kind,
                ResolutionBinderKind::Pattern,
                "name={name}"
            );
            assert!(!references_named(name).is_empty(), "binder use {name}");
        }
        assert_eq!(
            binder_named("subject").expect("lambda parameter").kind,
            ResolutionBinderKind::Parameter
        );
        let lambda_parameter = binder_named("subject").unwrap();
        assert_eq!(
            facts.scopes[lambda_parameter.scope.index()].kind,
            ResolutionScopeKind::Executable
        );
        assert!(
            !facts
                .callable_parameters
                .iter()
                .any(|parameter| parameter.parameter == lambda_parameter.declaration),
            "anonymous lambdas have lexical binders but no named-callable row"
        );
        assert!(!references_named("subject").is_empty());
        assert!(
            !references_named("left").is_empty(),
            "interpolation reference"
        );

        let convert = declaration_named("convert").expect("curried method");
        assert_eq!(
            facts
                .callable_signatures
                .iter()
                .find(|signature| signature.callable == convert)
                .expect("method signature")
                .type_parameter_count,
            1
        );
        assert!(
            facts
                .callable_parameter_lists
                .iter()
                .any(|list| { list.callable == convert && list.list_ordinal == 1 })
        );
        let combine = declaration_named("combine").expect("curried callable");
        assert!(
            facts
                .callable_parameter_lists
                .iter()
                .any(|list| { list.callable == combine && list.list_ordinal == 1 })
        );
        assert!(facts.callable_parameter_semantics.iter().any(|semantics| {
            semantics.callable == combine
                && facts.names[semantics.label.index()].spelling == "last"
                && semantics.list_ordinal == 1
                && semantics.has_default
        }));
        let combined_call = facts
            .calls
            .iter()
            .find(|call| {
                call.callee
                    == facts
                        .identifiers
                        .iter()
                        .find_map(|identifier| {
                            (identifier.role == ResolutionIdentifierRole::Reference
                                && facts.names[identifier.name.index()].spelling == "combine")
                                .then_some(identifier.site)
                        })
                        .expect("combine call reference")
            })
            .expect("curried combine call");
        let combined_lists = facts
            .call_argument_lists
            .iter()
            .filter(|list| list.call == combined_call.call)
            .collect::<Vec<_>>();
        assert_eq!(combined_lists.len(), 2, "curried lists={combined_lists:?}");
        assert!(facts.call_arguments.iter().any(|argument| {
            argument.call == combined_call.call
                && argument.list_ordinal == 1
                && argument
                    .label
                    .is_some_and(|label| facts.names[label.index()].spelling == "last")
        }));
        let box_type = declaration_named("Box").expect("class or companion declaration");
        let pair_type = declaration_named("Pair").expect("case class declaration");
        let pair_companion = facts
            .singleton_relations
            .iter()
            .find(|relation| {
                relation.kind == ResolutionSingletonRelationKind::Companion
                    && relation.enclosing_type == Some(pair_type)
            })
            .map(|relation| relation.declaration)
            .expect("a case class has a distinct companion");
        assert!(!facts.gaps.iter().any(|gap| {
            matches!(gap.route(), Some(ResolutionRouteGap::UnknownAlias { owner: ResolutionRouteOwner::Declaration(owner), .. }) if owner == pair_type)
        }));
        assert_ne!(pair_type, pair_companion);
        let visibility_of = |declaration| {
            facts
                .declaration_visibilities
                .iter()
                .find(|visibility| visibility.declaration == declaration)
                .expect("a class and its real companion declare visibility")
                .visibility
        };
        assert_eq!(visibility_of(pair_companion), visibility_of(pair_type));
        assert!(facts.additional_definition_namespaces.iter().all(|fact| {
            fact.declaration != pair_type
                || !matches!(
                    fact.namespace,
                    ResolutionNamespace::Value | ResolutionNamespace::Callable
                )
        }));
        assert!(facts.identifiers.iter().any(|identifier| {
            identifier.site == pair_companion
                && identifier.role == ResolutionIdentifierRole::Declaration
                && identifier.namespace == ResolutionNamespace::Value
        }));
        assert!(facts.additional_definition_namespaces.iter().any(|fact| {
            fact.declaration == pair_companion && fact.namespace == ResolutionNamespace::Value
        }));
        for (member, parameter_count) in [("apply", 2), ("unapply", 1)] {
            assert!(
                facts.jvm_aliases.iter().any(|alias| {
                    facts.member_owners.iter().any(|owner| {
                        owner.member == alias.declaration && owner.owner == pair_companion
                    }) && alias.kind == ResolutionJvmAliasKind::Method
                        && facts.names[alias.member_name.index()].spelling == member
                        && alias.parameter_count == parameter_count
                        && alias.status == ResolutionJvmAliasStatus::CompilerModeDependent
                }),
                "missing alias {member}/{parameter_count}; aliases={:#?}",
                facts.jvm_aliases
            );
        }
        assert!(
            facts
                .supertypes
                .iter()
                .any(|parent| { parent.subtype == box_type && parent.parent_ordinal == 0 })
        );
        assert!(
            facts
                .supertypes
                .iter()
                .any(|parent| { parent.subtype == box_type && parent.parent_ordinal == 1 })
        );
        assert!(facts.singleton_relations.iter().any(|relation| {
            relation.kind == ResolutionSingletonRelationKind::Companion
                && relation.enclosing_type == Some(box_type)
        }));
        let box_object = facts
            .jvm_aliases
            .iter()
            .find(|alias| {
                facts.identifiers.iter().any(|identifier| {
                    identifier.site == alias.declaration
                        && identifier.role == ResolutionIdentifierRole::Declaration
                        && facts.names[identifier.name.index()].spelling == "Box"
                }) && alias.kind == ResolutionJvmAliasKind::SingletonInstance
            })
            .expect("companion object module alias");
        assert_eq!(
            box_object.status,
            ResolutionJvmAliasStatus::CompilerModeDependent
        );
        assert!(!facts.root_exports.iter().any(|export| {
            export.declaration == box_object.declaration
                && export.namespace == ResolutionNamespace::Type
        }));
        assert!(facts.root_exports.iter().any(|export| {
            export.declaration == box_object.declaration
                && export.namespace == ResolutionNamespace::Value
        }));
        assert!(facts.singleton_relations.iter().any(|relation| {
            relation.declaration == box_object.declaration
                && relation.kind == ResolutionSingletonRelationKind::Companion
                && relation.enclosing_type == Some(box_type)
        }));
        assert!(!facts.gaps.iter().any(|gap| {
            gap.site == box_object.declaration && gap.kind == ResolutionGapKind::UnsupportedRoute
        }));
        assert!(facts.extension_receivers.iter().any(|receiver| {
            facts.identifiers.iter().any(|identifier| {
                identifier.site == receiver.callable
                    && identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == "extended"
            })
        }));
        assert!(facts.package_object_exports.iter().any(|export| {
            facts.identifiers.iter().any(|identifier| {
                identifier.site == export.member
                    && identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == "exported"
            })
        }));
        let exported_object = declaration_named("ExportedObject").expect("object member");
        assert!(!facts.package_members.iter().any(|member| {
            member.declaration == exported_object && member.namespace == ResolutionNamespace::Type
        }));
        assert!(facts.package_members.iter().any(|member| {
            member.declaration == exported_object && member.namespace == ResolutionNamespace::Value
        }));
        assert_eq!(
            facts
                .package_object_exports
                .iter()
                .filter(|export| export.member == exported_object)
                .count(),
            1
        );
        let package_object = declaration_named("legacy").expect("package object source identity");
        let package_alias = facts
            .jvm_aliases
            .iter()
            .find(|alias| {
                alias.declaration == package_object
                    && alias.kind == ResolutionJvmAliasKind::SingletonInstance
            })
            .expect("package object module alias");
        assert_eq!(
            package_alias.status,
            ResolutionJvmAliasStatus::CompilerModeDependent
        );
        let mut package_owner_segments = facts
            .jvm_alias_owner_segments
            .iter()
            .filter(|segment| segment.alias == package_alias.id)
            .collect::<Vec<_>>();
        package_owner_segments.sort_unstable_by_key(|segment| segment.ordinal);
        assert_eq!(
            package_owner_segments
                .iter()
                .map(|segment| facts.names[segment.name.index()].spelling.as_str())
                .collect::<Vec<_>>(),
            ["demo", "legacy", "package$"]
        );
        assert!(!facts.gaps.iter().any(|gap| {
            gap.site == package_object && gap.kind == ResolutionGapKind::UnsupportedRoute
        }));
        let source_facts = parsed.source_facts.as_ref().expect("Scala source facts");
        assert!(
            source_facts
                .native_declaration_sources
                .iter()
                .any(|(site, _)| *site == package_object)
        );
        // An extractor pattern's role belongs to its head reference, as a
        // call's belongs to its callee; the pattern keeps a site of its own.
        let extractor_roles = references_named("Pair")
            .into_iter()
            .filter(|head| facts.sites[head.index()].kind != ResolutionSiteKind::SyntheticReference)
            .map(|head| {
                facts
                    .invocation_roles
                    .iter()
                    .find(|invocation| invocation.site == head)
                    .map(|invocation| invocation.role)
            })
            .collect::<Vec<_>>();
        assert_eq!(
            extractor_roles,
            [
                Some(ResolutionInvocationRole::Unapply),
                Some(ResolutionInvocationRole::UnapplySeq)
            ]
        );
        assert!(
            facts
                .sites
                .iter()
                .any(|site| site.kind == ResolutionSiteKind::Pattern)
        );
        assert!(facts.invocation_roles.iter().all(|invocation| {
            facts.sites[invocation.site.index()].kind != ResolutionSiteKind::Pattern
        }));
        // A contextual list binds its named parameter like any other list: the
        // function scope keeps no scope-or-binder gap, and the parameter has a
        // declared type slot. Contextual parameters stay out of the callable's
        // explicit parameter lists, because a call does not write them.
        assert!(!facts.gaps.iter().any(|gap| {
            gap.kind == ResolutionGapKind::UnsupportedScopeOrBinder
                && facts.sites[gap.site.index()].kind == ResolutionSiteKind::UnsupportedDeclaration
                && {
                    let text = &source[facts.sites[gap.site.index()].start_byte
                        ..facts.sites[gap.site.index()].end_byte];
                    text.starts_with("(using") || text.starts_with("(implicit")
                }
        }));
        {
            let parameter = "context";
            let declared = facts
                .identifiers
                .iter()
                .filter(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Declaration
                        && facts.names[identifier.name.index()].spelling == parameter
                })
                .map(|identifier| identifier.site)
                .collect::<Vec<_>>();
            assert_eq!(declared.len(), 2, "usingParam and implicitParam");
            for site in declared {
                assert!(facts.declaration_type_slots.iter().any(|slot| {
                    slot.declaration == site && slot.role == DeclarationTypeRole::Parameter
                }));
            }
        }
        assert!(
            facts
                .import_routes
                .iter()
                .filter(|route| {
                    facts.scopes[route.root_scope.index()].kind == ResolutionScopeKind::TypeBody
                })
                .all(|route| {
                    !facts.gaps.iter().any(|gap| {
                        gap.site == route.site && gap.kind == ResolutionGapKind::UnsupportedRoute
                    })
                })
        );
        assert!(
            facts.packages.len() >= 3,
            "package routes={:?}",
            facts.packages
        );
        // `first + last` is the call `first.+(last)`: its operator is a
        // receiver-qualified callable reference, not a rejected call shape.
        let [operator] = references_named("+")[..] else {
            panic!("one `+` reference: {:?}", references_named("+"));
        };
        assert_eq!(
            facts.sites[operator.index()].kind,
            ResolutionSiteKind::CallableReference
        );
        assert!(
            facts
                .calls
                .iter()
                .any(|call| call.callee == operator && call.receiver.is_some()),
            "calls={:?}",
            facts.calls
        );
        assert!(!facts.gaps.iter().any(|gap| {
            gap.kind == ResolutionGapKind::UnsupportedCallApplicability
                && facts.sites[gap.site.index()].kind == ResolutionSiteKind::Call
        }));
    }

    #[test]
    #[hardwon(
        "#6763: an infix call on `this` gave the current instance an unsupported receiver input that `this.m(x)` does not get"
    )]
    fn scala_infix_call_on_this_is_a_current_instance_call_like_its_dotted_form() {
        for (body, form) in [("this + other", "infix"), ("this.+(other)", "dotted")] {
            let source =
                format!("class V {{ def +(o: V): V = o; def add(other: V): V = {body} }}\n");
            let parsed = parse(&source);
            let facts = &parsed.resolution_facts;
            let operator = facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Reference
                        && facts.names[identifier.name.index()].spelling == "+"
                })
                .unwrap_or_else(|| panic!("{form}: `+` reference"))
                .site;
            assert_eq!(
                facts
                    .callable_receiver_origins
                    .iter()
                    .find(|origin| origin.reference == operator)
                    .map(|origin| origin.origin),
                Some(ResolutionCallableReceiverOrigin::CurrentInstance),
                "{form}"
            );
            let call = facts
                .calls
                .iter()
                .find(|call| call.callee == operator)
                .unwrap_or_else(|| panic!("{form}: calls={:?}", facts.calls));
            assert_eq!(call.receiver, None, "{form}: {call:?}");
            assert!(
                !facts
                    .sites
                    .iter()
                    .any(|site| site.kind == ResolutionSiteKind::UnsupportedExpression),
                "{form}: sites={:?}",
                facts.sites
            );
        }
    }

    #[test]
    fn scala_projected_types_and_qualified_term_patterns_publish_root_routes() {
        let source = concat!(
            "package demo\n",
            "object Outer { case class Item(value: Int); type Alias = String }\n",
            "object Use {\n",
            "  def read(input: Any): Int = input match {\n",
            "    case Outer.Item(value) => value\n",
            "    case Item(value) => value\n",
            "    case _ => 0\n",
            "  }\n",
            "  val projected: Outer#Alias = \"\"\n",
            "}\n",
        );
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;

        let projected_alias = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && identifier.namespace == ResolutionNamespace::Type
                    && facts.names[identifier.name.index()].spelling == "Alias"
            })
            .expect("projected type reference");
        let route = facts
            .root_references
            .iter()
            .find(|route| route.reference == projected_alias.site)
            .expect("projected type source-owned route");
        assert_eq!(route.anchor, ResolutionRootImportAnchor::Lexical);
        let prefix = route.prefix_reference.expect("lexical Type prefix");
        assert!(facts.identifiers.iter().any(|identifier| {
            identifier.site == prefix
                && identifier.role == ResolutionIdentifierRole::Reference
                && identifier.namespace == ResolutionNamespace::Type
                && facts.names[identifier.name.index()].spelling == "Outer"
        }));
        let route_segments = facts
            .root_reference_segments
            .iter()
            .filter(|segment| segment.reference == projected_alias.site)
            .map(|segment| facts.names[segment.name.index()].spelling.as_str())
            .collect::<Vec<_>>();
        assert_eq!(route_segments, vec!["Outer"]);

        // A qualified extractor head is a type-or-value path: its terminal
        // names a type or a value, and its route continues from a
        // type-or-value prefix that may be a package, an object or a value.
        let pattern_item = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && identifier.namespace == ResolutionNamespace::TypeOrValue
                    && identifier.qualifier.is_some()
                    && facts.names[identifier.name.index()].spelling == "Item"
            })
            .expect("qualified extractor reference");
        let item_route = facts
            .root_references
            .iter()
            .find(|route| route.reference == pattern_item.site)
            .expect("qualified extractor head publishes its root route");
        let item_prefix = facts
            .identifiers
            .iter()
            .find(|identifier| Some(identifier.site) == item_route.prefix_reference)
            .expect("qualified extractor prefix");
        assert_eq!(item_prefix.namespace, ResolutionNamespace::TypeOrValue);
        assert_eq!(facts.names[item_prefix.name.index()].spelling, "Outer");
        let unqualified_item = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && identifier.namespace == ResolutionNamespace::TypeOrValue
                    && identifier.qualifier.is_none()
                    && facts.names[identifier.name.index()].spelling == "Item"
            })
            .expect("unqualified extractor reference retains both namespaces");
        assert!(
            !facts
                .root_references
                .iter()
                .any(|route| route.reference == unqualified_item.site)
        );
        let path_has_route_gap = |spelling: &str| {
            let start = source.find(spelling).expect("path fixture");
            let end = start + spelling.len();
            facts.gaps.iter().any(|gap| {
                let site = &facts.sites[gap.site.index()];
                gap.kind == ResolutionGapKind::UnsupportedRoute
                    && site.start_byte < end
                    && start < site.end_byte
            })
        };
        assert!(!path_has_route_gap("Outer.Item"));
        assert!(!path_has_route_gap("Outer#Alias"));
    }

    #[test]
    fn scala_nested_objects_publish_their_compiler_dependent_module_aliases() {
        let parsed = parse(
            "package example\n\
             object Outer {\n\
               object Inner\n\
               class Container { object Child }\n\
             }\n",
        );
        let facts = &parsed.resolution_facts;
        let declaration_named = |name: &str| {
            facts.identifiers.iter().find_map(|identifier| {
                (identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == name)
                    .then_some(identifier.site)
            })
        };
        let owner_segments = |name: &str| {
            let declaration = declaration_named(name).expect("object declaration");
            let alias = facts
                .jvm_aliases
                .iter()
                .find(|alias| {
                    alias.declaration == declaration
                        && alias.kind == ResolutionJvmAliasKind::SingletonInstance
                })
                .expect("singleton module alias");
            assert_eq!(facts.names[alias.member_name.index()].spelling, "MODULE$");
            assert_eq!(
                alias.status,
                ResolutionJvmAliasStatus::CompilerModeDependent
            );
            let mut segments = facts
                .jvm_alias_owner_segments
                .iter()
                .filter(|segment| segment.alias == alias.id)
                .collect::<Vec<_>>();
            segments.sort_unstable_by_key(|segment| segment.ordinal);
            segments
                .into_iter()
                .map(|segment| facts.names[segment.name.index()].spelling.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(owner_segments("Outer"), ["example", "Outer$"]);
        assert_eq!(owner_segments("Inner"), ["example", "Outer$Inner$"]);
        assert_eq!(
            owner_segments("Child"),
            ["example", "Outer$Container$Child$"]
        );
        for name in ["Inner", "Child"] {
            let declaration = declaration_named(name).expect("nested object declaration");
            assert!(!facts.gaps.iter().any(|gap| {
                gap.site == declaration && gap.kind == ResolutionGapKind::UnsupportedRoute
            }));
        }
    }

    #[test]
    fn scala_trait_source_routes_remain_complete_with_compiler_scoped_jvm_aliases() {
        let parsed = parse(
            "package example\n\
             trait Codec {\n\
               def read(input: Byte): Int\n\
               def write(value: Int): Int = value\n\
               def +(other: Codec): Codec = other\n\
               val version: Int = 1\n\
               var count: Int\n\
             }\n\
             object Outer {\n\
               trait Nested { def encode(value: Int): Int = value }\n\
               case class NestedCase(value: Int)\n\
             }\n",
        );
        let facts = &parsed.resolution_facts;
        let declaration_named = |name: &str| {
            facts.identifiers.iter().find_map(|identifier| {
                (identifier.role == ResolutionIdentifierRole::Declaration
                    && facts.names[identifier.name.index()].spelling == name)
                    .then_some(identifier.site)
            })
        };
        let alias_for = |declaration, kind| {
            facts
                .jvm_aliases
                .iter()
                .find(|alias| alias.declaration == declaration && alias.kind == kind)
                .expect("expected Scala trait JVM alias")
        };
        let owner_segments = |alias: &ResolutionJvmAliasFact| {
            let mut segments = facts
                .jvm_alias_owner_segments
                .iter()
                .filter(|segment| segment.alias == alias.id)
                .collect::<Vec<_>>();
            segments.sort_unstable_by_key(|segment| segment.ordinal);
            segments
                .into_iter()
                .map(|segment| facts.names[segment.name.index()].spelling.as_str())
                .collect::<Vec<_>>()
        };

        let codec = declaration_named("Codec").expect("trait declaration");
        assert!(
            !facts.gaps.iter().any(|gap| {
                gap.site == codec && gap.kind == ResolutionGapKind::UnsupportedRoute
            })
        );

        let read = declaration_named("read").expect("abstract trait method");
        let read_alias = alias_for(read, ResolutionJvmAliasKind::Method);
        assert_eq!(read_alias.status, ResolutionJvmAliasStatus::SourceProven);
        assert!(!read_alias.is_static);
        assert_eq!(read_alias.parameter_count, 1);
        assert_eq!(owner_segments(read_alias), ["example", "Codec"]);

        let write = declaration_named("write").expect("concrete trait method");
        let write_aliases = facts
            .jvm_aliases
            .iter()
            .filter(|alias| {
                alias.declaration == write && alias.kind == ResolutionJvmAliasKind::Method
            })
            .collect::<Vec<_>>();
        assert_eq!(write_aliases.len(), 2);
        let interface = write_aliases
            .iter()
            .find(|alias| !alias.is_static)
            .expect("interface method alias");
        assert_eq!(interface.status, ResolutionJvmAliasStatus::SourceProven);
        assert_eq!(interface.parameter_count, 1);
        assert_eq!(owner_segments(interface), ["example", "Codec"]);
        let legacy = write_aliases
            .iter()
            .find(|alias| alias.is_static)
            .expect("legacy implementation alias");
        assert_eq!(
            legacy.status,
            ResolutionJvmAliasStatus::CompilerModeDependent
        );
        assert_eq!(legacy.parameter_count, 2);
        assert_eq!(owner_segments(legacy), ["example", "Codec$class"]);

        let operator = declaration_named("+").expect("symbolic method declaration");
        let operator_alias = alias_for(operator, ResolutionJvmAliasKind::Method);
        assert_eq!(
            facts.names[operator_alias.member_name.index()].spelling,
            "$plus"
        );

        let version = declaration_named("version").expect("initialized trait val");
        assert!(facts.jvm_aliases.iter().any(|alias| {
            alias.declaration == version
                && alias.kind == ResolutionJvmAliasKind::Getter
                && alias.status == ResolutionJvmAliasStatus::SourceProven
                && owner_segments(alias) == ["example", "Codec"]
        }));
        assert!(facts.jvm_aliases.iter().any(|alias| {
            alias.declaration == codec
                && alias.kind == ResolutionJvmAliasKind::Method
                && facts.names[alias.member_name.index()].spelling == "$init$"
                && alias.status == ResolutionJvmAliasStatus::CompilerModeDependent
                && alias.parameter_count == 1
                && owner_segments(alias) == ["example", "Codec$class"]
        }));

        let nested = declaration_named("Nested").expect("nested trait declaration");
        assert!(
            !facts.gaps.iter().any(|gap| {
                gap.site == nested && gap.kind == ResolutionGapKind::UnsupportedRoute
            })
        );
        let encode = declaration_named("encode").expect("nested trait method");
        let encode_alias = alias_for(encode, ResolutionJvmAliasKind::Method);
        assert_eq!(owner_segments(encode_alias), ["example", "Outer$Nested"]);

        let nested_case = declaration_named("NestedCase").expect("nested case class");
        let nested_companion = facts
            .singleton_relations
            .iter()
            .find(|relation| {
                relation.kind == ResolutionSingletonRelationKind::Companion
                    && relation.enclosing_type == Some(nested_case)
            })
            .map(|relation| relation.declaration)
            .expect("a nested case class has a distinct companion");
        assert!(!facts.gaps.iter().any(|gap| {
            matches!(gap.route(), Some(ResolutionRouteGap::UnknownAlias { owner: ResolutionRouteOwner::Declaration(owner), .. }) if owner == nested_case)
        }));
        assert!(facts.additional_definition_namespaces.iter().any(|fact| {
            fact.declaration == nested_companion && fact.namespace == ResolutionNamespace::Value
        }));
        let nested_apply = facts
            .jvm_aliases
            .iter()
            .find(|alias| {
                facts.member_owners.iter().any(|owner| {
                    owner.member == alias.declaration && owner.owner == nested_companion
                }) && alias.kind == ResolutionJvmAliasKind::Method
                    && facts.names[alias.member_name.index()].spelling == "apply"
            })
            .expect("nested case class companion apply alias");
        assert_eq!(
            owner_segments(nested_apply),
            ["example", "Outer$NestedCase$"]
        );
    }
    #[test]
    #[hardwon(
        "#6792: right-associative infix arguments must not prune eta-compatible bare methods"
    )]
    fn right_associative_infix_argument_keeps_expected_type_open() {
        // SLS 2.13 6.12.3: `+:` is invoked on `sink`, with `choose` as
        // its by-name argument. The formal can supply a function expected
        // type, so the parameterized `choose` must remain available.
        let source = r#"object Infix {
  def choose: String = "value"
  def choose(x: Int): String = x.toString
  object sink {
    def +:(f: => (Int => String)): String = f(1)
  }
  val result = choose +: sink
}"#;
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let start = source.find("choose +: sink").expect("infix argument");
        let reference = facts
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && facts.sites[identifier.site.index()].start_byte == start
            })
            .expect("bare method reference")
            .site;
        assert!(facts.binding_projections.iter().any(|projection| {
            projection.reference == reference
                && projection.kind == BindingProjectionKind::BareTermBinding
        }));
        assert!(!facts.binding_projections.iter().any(|projection| {
            projection.reference == reference
                && projection.kind == BindingProjectionKind::BareTermBindingNoExpectedType
        }));
    }

    /// A MISSING, zero-width or empty-backtick name leaves a gap and no empty
    /// spelling (counterpart of Rust's `missing_names_leave_gaps_not_empty_spellings`,
    /// #4286).
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13682: a MISSING or empty-backtick Scala name panicked the producer on an empty spelling"
    )]
    fn missing_names_leave_gaps_not_empty_spellings() {
        let mut saw_missing = false;
        for source in [
            "val = 1",
            "import a.\nclass C",
            "export a.\nclass C",
            "export a.{b as }\nclass C",
            "object A { class B; def f = 1 }\nclass C { export A.{B as , f as } }",
            "object A { class B }\nexport A.{B as ``}",
            "def (x: Int) = 1",
            "type = Int",
            "enum E { case }",
            "val `` = 1",
            "class C { def `` = 1 }",
        ] {
            let mut parser = Parser::new();
            parser
                .set_language(&crate::scala::language::LANGUAGE.into())
                .expect("Scala grammar");
            let tree = parser.parse(source, None).expect("Scala tree");
            let sexp = tree.root_node().to_sexp();
            saw_missing |= sexp.contains("MISSING");
            let file = ProjectFile::new(
                std::env::current_dir().expect("test current directory"),
                "src/Resolution.scala",
            );
            let facts =
                crate::scala::declarations::parse_scala_file(&file, source, &tree).resolution_facts;
            assert!(
                facts.names.iter().all(|name| !name.spelling.is_empty()),
                "no empty spelling is interned for {source:?}"
            );
        }
        assert!(saw_missing, "recovery inserts a MISSING node in this table");
    }

    #[test]
    fn reference_census_classifies_every_scala_named_kind() {
        crate::member_type_coverage::assert_node_census_covers_grammar(
            brokk_tree_sitter_scala::NODE_TYPES,
            &SCALA_NODE_CENSUS,
        );
        use crate::member_type_coverage::NodeKindClass;
        // Real trees also carry `type_identifier` and `ERROR` nodes, which
        // NODE_TYPES does not list concretely; the wrapper dispositions
        // them around the grammar table.
        assert_eq!(
            scala_node_kind_class("type_identifier"),
            NodeKindClass::Lowered
        );
        assert_eq!(scala_node_kind_class("ERROR"), NodeKindClass::Unsupported);
        assert_eq!(
            scala_node_kind_class("class_definition"),
            NodeKindClass::Lowered
        );
        assert_eq!(
            scala_node_kind_class("integer_literal"),
            NodeKindClass::Leaf
        );
        // An absent kind is unclassified, which the audit turns into an
        // enumeration gap instead of silently descending past it.
        assert_eq!(
            scala_node_kind_class("s4a_unclassified_kind"),
            NodeKindClass::Absent
        );
    }

    #[test]
    fn annotation_named_keys_emit_boundary_gaps_without_member_rows() {
        let parsed = parse(
            "object O {\n  @A(key = 1, other = foo(2)) def f = 3\n  @B(\"pos\") def g = 4\n  @p.C(k = 1) def h = 5\n}\n",
        );
        let facts = &parsed.resolution_facts;
        let boundary_gaps = |name: &str| {
            facts
                .gaps
                .iter()
                .filter(|gap| {
                    gap.kind == ResolutionGapKind::ConventionBoundary
                        && matches!(
                            gap.route(),
                            Some(ResolutionRouteGap::ConventionCall {
                                name: gap_name,
                                ..
                            }) if facts.names[gap_name.index()].spelling == name
                        )
                })
                .count()
        };
        for key in ["key", "other", "k"] {
            assert!(
                !facts.identifiers.iter().any(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Reference
                        && facts.names[identifier.name.index()].spelling == key
                        && facts.sites[identifier.site.index()].kind
                            == ResolutionSiteKind::MemberReference
                }),
                "annotation key {key} publishes no member row (deferred to S4b/S5)"
            );
            assert_eq!(
                boundary_gaps(key),
                2,
                "annotation key {key} carries Value and Callable boundary gaps"
            );
        }
        // The annotation type references themselves are master's rows.
        for annotation_type in ["A", "B", "C"] {
            assert!(
                facts.identifiers.iter().any(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Reference
                        && facts.names[identifier.name.index()].spelling == annotation_type
                }),
                "annotation type {annotation_type} keeps its type reference row"
            );
        }
        assert!(
            facts.reference_enumeration_gaps.is_empty(),
            "clean annotation source opens no enumeration gap: {:?}",
            facts.reference_enumeration_gaps
        );
    }

    #[test]
    fn parent_constructor_named_labels_are_listed_non_references() {
        let source = "open class Parent(flag: Boolean)\n                      class Child(flag: Boolean) extends Parent(flag = true)\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let offset = source.find("flag = true").expect("extends named argument");
        assert!(
            !facts
                .identifiers
                .iter()
                .any(|identifier| { facts.sites[identifier.site.index()].start_byte == offset }),
            "extends-clause label publishes no value row that could bind the enclosing parameter"
        );
        assert!(
            facts.reference_enumeration_gaps.is_empty(),
            "extends named label is accounted as a listed non-reference: {:?}",
            facts.reference_enumeration_gaps
        );
    }

    #[test]
    fn export_clauses_open_one_enumeration_gap_per_clause() {
        // Every export-clause shape opens the file uniformly in S4a:
        // unbraced, braced, renamed, wildcard, and given exports each
        // carry a reference enumeration gap at the clause. Selector
        // name-keyed gaps move to S4b/S5.
        let source = "object A { val f = 1; val g = 2; class B; trait T; given int as g2 = 3 }\n\
                      object C { export A.f; export A.{g as gee, B as Bee}; export A.*; export A.given; export A.{f => _} }\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        assert!(
            !facts.reference_enumeration_gaps.is_empty(),
            "every export clause shape opens an enumeration gap: {:?}",
            facts.reference_enumeration_gaps
        );
        // One gap per export clause (five clauses in C), keyed by the
        // clause sites.
        let export_offsets: Vec<usize> = source
            .match_indices("export")
            .map(|(offset, _)| offset)
            .collect();
        assert_eq!(export_offsets.len(), 5);
        for offset in &export_offsets {
            assert!(
                facts
                    .reference_enumeration_gaps
                    .iter()
                    .any(|gap| { facts.sites[gap.site.index()].start_byte == *offset }),
                "export clause at {offset} carries its enumeration gap"
            );
        }
        assert_eq!(
            facts
                .reference_enumeration_gaps
                .iter()
                .filter(|gap| gap.kind == ResolutionGapKind::UnsupportedRoute
                    && export_offsets.contains(&facts.sites[gap.site.index()].start_byte))
                .count(),
            5,
            "exactly one enumeration gap per export clause"
        );
    }

    #[test]
    fn unpublished_call_labels_are_listed_non_references() {
        let source = "open class Parent(flag: Boolean)\n\
                      object O { val p = new Parent(flag = true) {} }\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        let offset = source
            .find("flag = true")
            .expect("anonymous subclass label");
        assert!(
            !facts
                .identifiers
                .iter()
                .any(|identifier| { facts.sites[identifier.site.index()].start_byte == offset }),
            "a label whose call cannot be published gets no value row"
        );
        assert!(
            facts.reference_enumeration_gaps.is_empty(),
            "unpublished label is a listed non-reference: {:?}",
            facts.reference_enumeration_gaps
        );
    }

    #[test]
    fn closed_world_accounting_leaves_a_clean_file_closed() {
        let source = "package a.b.c\n\
                      import x.{Foo => Bar}\n\
                      trait T { this: S => def m = this.n }\n\
                      trait U { self: S => def m = self.n }\n\
                      open class B { def m[T] = 1 }\n\
                      class C extends B {\n\
                        def this() = this()\n\
                        override def m[T] = super[T]()\n\
                        def n = this.m\n\
                        private[c] def hidden = 1\n\
                      }\n\
                      type F = [x, y] =>> x\n\
                      object O {\n\
                        val v: Foo[Zz = Int] = Bar\n\
                        @A(k = 1) def f = g(a = 1)\n\
                        def g(a: Int) = a\n\
                      }\n";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        assert!(
            facts.reference_enumeration_gaps.is_empty(),
            "every token is row-backed or a listed non-reference: {:?}",
            facts
                .reference_enumeration_gaps
                .iter()
                .map(|gap| facts.sites[gap.site.index()].start_byte)
                .collect::<Vec<_>>()
        );
        // Type-lambda binders are listed non-reference roles in S4a:
        // they publish no declaration row (declarations move to S4b/S5).
        for param in ["x", "y"] {
            assert!(
                !facts.identifiers.iter().any(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Declaration
                        && facts.names[identifier.name.index()].spelling == param
                }),
                "type lambda parameter {param} publishes no declaration in S4a"
            );
        }
        // A named type argument's label selects a type parameter (a binder,
        // never a reverse target), so it publishes no identifier row.
        assert!(
            !facts
                .identifiers
                .iter()
                .any(|identifier| facts.names[identifier.name.index()].spelling == "Zz"),
            "named type argument label is a listed non-reference"
        );
    }

    #[test]
    #[hardwon(
        "#20451: a Scala postfix operator published a member reference with no receiver qualifier"
    )]
    fn postfix_operator_is_qualified_by_its_receiver() {
        let parsed = parse("object O { def f(xs: List[Int]) = xs reverse }\n");
        let facts = &parsed.resolution_facts;
        let row = facts
            .identifiers
            .iter()
            .find(|identifier| facts.names[identifier.name.index()].spelling == "reverse")
            .expect("postfix operator reference");
        assert_eq!(
            facts.sites[row.site.index()].kind,
            ResolutionSiteKind::MemberReference
        );
        assert!(
            row.qualifier.is_some(),
            "postfix operator is qualified by its receiver operand"
        );
    }

    #[test]
    fn prefix_operators_emit_convention_rows() {
        let parsed =
            parse("object O { def f(a: Int) = -a; def g(a: Int) = -a; def h(b: Boolean) = !b }\n");
        let facts = &parsed.resolution_facts;
        // The operand keeps its master's value reference.
        assert!(
            facts.identifiers.iter().any(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && facts.names[identifier.name.index()].spelling == "a"
                    && facts.sites[identifier.site.index()].kind
                        == ResolutionSiteKind::ValueReference
            }),
            "prefix operand keeps its master's value reference"
        );
        for (name, expected) in [("unary_-", 2), ("unary_!", 1)] {
            let rows = facts
                .identifiers
                .iter()
                .filter(|identifier| {
                    facts.names[identifier.name.index()].spelling == name
                        && identifier.role == ResolutionIdentifierRole::Reference
                })
                .collect::<Vec<_>>();
            assert_eq!(rows.len(), expected, "convention rows for {name}");
            let row = rows[0];
            assert_eq!(row.role, ResolutionIdentifierRole::Reference);
            assert_eq!(row.namespace, ResolutionNamespace::Callable);
            assert!(row.qualifier.is_some(), "{name} row is receiver-qualified");
            assert!(
                facts.typed_receiver_prefix_absences.contains(&row.site),
                "{name} has no independent root prefix"
            );
            assert!(
                facts
                    .callable_receiver_origins
                    .iter()
                    .any(|origin| origin.reference == row.site
                        && origin.origin == ResolutionCallableReceiverOrigin::ExplicitExpression),
                "{name} has an explicit operand receiver"
            );
            assert_eq!(
                facts.sites[row.site.index()].kind,
                ResolutionSiteKind::ConventionReference,
                "{name} row carries its real anchor"
            );
            assert!(
                facts.gaps.iter().any(|gap| {
                    gap.kind == ResolutionGapKind::ConventionBoundary
                        && matches!(
                            gap.route(),
                            Some(ResolutionRouteGap::ConventionCall { name: gap_name, .. })
                            if facts.names[gap_name.index()].spelling == name
                        )
                }),
                "implicit conversion boundary for {name}"
            );
        }
        assert!(
            facts
                .calls
                .iter()
                .any(|call| facts.identifiers.iter().any(|identifier| {
                    identifier.site == call.callee
                        && facts.names[identifier.name.index()].spelling == "unary_-"
                })),
            "prefix convention carries a call fact"
        );
    }

    #[test]
    fn convention_gaps_cover_source_and_jvm_spellings() {
        for (expression, source, encoded) in [
            ("foo = 1", "foo_=", "foo_$eq"),
            ("c.foo = 1", "foo_=", "foo_$eq"),
            ("!c", "unary_!", "unary_$bang"),
            ("a += 1", "+", "$plus"),
        ] {
            let parsed = parse(&format!(
                "object O {{ def f(c: C, a: C) = {{ {expression} }} }}"
            ));
            let facts = &parsed.resolution_facts;
            for spelling in [source, encoded] {
                assert!(facts.gaps.iter().any(|gap| matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name, .. }) if facts.names[name.index()].spelling == spelling)), "{expression}: missing {spelling}");
            }
        }
    }

    #[test]
    fn malformed_indexed_writes_do_not_publish_update_calls() {
        for expression in ["c(0) = ", "c(,) = 1"] {
            let parsed = parse(&format!(
                "class C {{ def update(i: Int, v: Int): Unit = {{}} }}; object O {{ def f(c: C) = {{ {expression} }} }}"
            ));
            let facts = &parsed.resolution_facts;
            assert!(facts.gaps.iter().any(|gap| matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name, .. }) if facts.names[name.index()].spelling == "update")), "{expression}: no update boundary");
            assert!(
                !facts
                    .identifiers
                    .iter()
                    .any(|id| id.role == ResolutionIdentifierRole::Reference
                        && facts.names[id.name.index()].spelling == "update"
                        && facts.sites[id.site.index()].kind
                            == ResolutionSiteKind::ConventionReference),
                "{expression}: unexpected update reference"
            );
        }
    }

    #[test]
    fn many_unary_this_operands_keep_distinct_convention_calls() {
        let expressions = "-this; ".repeat(200);
        let parsed = parse(&format!(
            "class C {{ def unary_-(): C = this; def f = {{ {expressions} this }} }}"
        ));
        let facts = &parsed.resolution_facts;
        let count = facts
            .identifiers
            .iter()
            .filter(|id| {
                id.role == ResolutionIdentifierRole::Reference
                    && facts.names[id.name.index()].spelling == "unary_-"
                    && facts.sites[id.site.index()].kind == ResolutionSiteKind::ConventionReference
            })
            .count();
        assert_eq!(count, 200);
    }

    #[test]
    fn long_fluent_chain_keeps_convention_coverage() {
        let chain = format!("x{}", ".f()".repeat(300));
        let parsed = parse(&format!("object O {{ def f(x: C) = {chain} }}"));
        let facts = &parsed.resolution_facts;
        assert!(facts.gaps.iter().any(|gap| matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name, .. }) if facts.names[name.index()].spelling == "apply")));
    }

    #[test]
    fn update_conventions_with_comments_or_names_are_gap_only() {
        for args in ["/* i */ 0", "i = 0"] {
            let parsed = parse(&format!(
                "class C {{ def update(i: Int, v: Int): Unit = {{}} }}; object O {{ def f(c: C) = {{ c({args}) = 1 }} }}"
            ));
            let facts = &parsed.resolution_facts;
            assert!(facts.gaps.iter().any(|gap| matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name, .. }) if facts.names[name.index()].spelling == "update")));
            assert!(!facts.identifiers.iter().any(|id| id.role
                == ResolutionIdentifierRole::Reference
                && facts.names[id.name.index()].spelling == "update"
                && facts.sites[id.site.index()].kind == ResolutionSiteKind::ConventionReference));
        }
    }

    #[test]
    fn selected_operators_and_convention_members_open_gaps() {
        for (expression, expected) in [
            ("a.==(b)", "equals"),
            ("a.!=(b)", "equals"),
            ("a.== _", "equals"),
            ("a.+= (b)", "+"),
            ("a += b", "+"),
            ("a += _", "+"),
            ("a +=", "+"),
            ("a.+= _", "+"),
            ("a ==", "equals"),
            ("a.unary_-", "unary_-"),
            ("a.apply _", "apply"),
            ("a.update _", "update"),
            ("a.foo_= _", "foo_="),
        ] {
            let parsed = parse(&format!(
                "object O {{ def f(a: C, b: C) = {{ {expression} }} }}"
            ));
            let facts = &parsed.resolution_facts;
            assert!(facts.gaps.iter().any(|gap| matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name, .. }) if facts.names[name.index()].spelling == expected)), "{expression}: {expected}");
        }
    }

    #[test]
    fn unary_receiver_with_nested_super_is_explicit_expression() {
        let parsed = parse(
            "class Base { def value: Int = 1 }; class Child extends Base { def f = -super.value }",
        );
        let facts = &parsed.resolution_facts;
        let reference = facts
            .identifiers
            .iter()
            .find(|id| {
                id.role == ResolutionIdentifierRole::Reference
                    && facts.names[id.name.index()].spelling == "unary_-"
            })
            .expect("unary site");
        assert!(
            facts
                .callable_receiver_origins
                .iter()
                .any(|origin| origin.reference == reference.site
                    && origin.origin == ResolutionCallableReceiverOrigin::ExplicitExpression)
        );
    }

    #[test]
    fn signed_numeric_literals_emit_no_unary_row() {
        for source in [
            "object O { val f = -1 }\n",
            "object O { val f = - 1 }\n",
            "object O { val f = +2 }\n",
            "object O { val f = -1.5 }\n",
        ] {
            let parsed = parse(source);
            let facts = &parsed.resolution_facts;
            assert!(
                !facts.identifiers.iter().any(|identifier| {
                    facts.names[identifier.name.index()]
                        .spelling
                        .starts_with("unary_")
                }),
                "signed literal emits no unary row: {source:?}"
            );
            assert!(
                !facts
                    .gaps
                    .iter()
                    .any(|gap| { gap.kind == ResolutionGapKind::ConventionBoundary }),
                "signed literal emits no boundary gap: {source:?}"
            );
        }
    }

    #[test]
    fn value_conventions_emit_member_rows() {
        let synthetic_named = |facts: &ParsedFile, name: &str| {
            facts
                .resolution_facts
                .identifiers
                .iter()
                .filter(|identifier| {
                    facts.resolution_facts.names[identifier.name.index()].spelling == name
                        && facts.resolution_facts.sites[identifier.site.index()].kind
                            == ResolutionSiteKind::ConventionReference
                })
                .count()
        };
        // Value apply and index update.
        let parsed = parse(
            "class C { def apply(i: Int): Int = i; def update(i: Int, v: Int): Unit = {} }\n\
             object O { def f(c: C) = c(0); def g(c: C): Unit = c(0) = 1 }\n",
        );
        assert_eq!(
            synthetic_named(&parsed, "apply"),
            0,
            "duplicate call is represented by a boundary gap"
        );
        assert_eq!(
            synthetic_named(&parsed, "update"),
            0,
            "write keeps an update boundary"
        );
        // Equality and compound-assignment fallback.
        let parsed = parse(
            "class C { override def equals(o: Any): Boolean = true; def +(o: C): C = this }\n\
             object O { def f(a: C, b: C) = a == b; def g(a0: C, b: C) = { var a = a0; a += b; a } }\n",
        );
        assert_eq!(
            synthetic_named(&parsed, "equals"),
            0,
            "== has an existing call and opens a boundary gap"
        );
        assert_eq!(synthetic_named(&parsed, "+"), 0, "+= fallback is unproven");
        assert!(parsed.resolution_facts.gaps.iter().any(|gap| matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name, .. }) if parsed.resolution_facts.names[name.index()].spelling == "+")));
        // Qualified write applies the setter under its JVM-encoded name.
        let parsed =
            parse("class C { var foo: Int = 0 }\nobject O { def f(c: C): Unit = c.foo = 1 }\n");
        assert_eq!(
            synthetic_named(&parsed, "foo_$eq"),
            0,
            "setter remains gap-only"
        );
        assert!(parsed.resolution_facts.gaps.iter().any(|gap| matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name, .. }) if parsed.resolution_facts.names[name.index()].spelling == "foo_$eq")));
        // Backticked keywords and operators use the same JVM encoding as declarations.
        let parsed = parse(
            "class C { var `type`: Int = 0; var `a+b`: Int = 0 }\nobject O { def f(c: C): Unit = { c.`type` = 1; c.`a+b` = 2 } }\n",
        );
        for name in ["type_$eq", "a$plusb_$eq"] {
            assert_eq!(synthetic_named(&parsed, name), 0);
            assert!(parsed.resolution_facts.gaps.iter().any(|gap| matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name: gap_name, .. }) if parsed.resolution_facts.names[gap_name.index()].spelling == name)));
        }
        // Literal equality selects the built-in member: no convention row.
        let parsed = parse("object O { val f = 1 == 2 }\n");
        assert_eq!(
            synthetic_named(&parsed, "equals"),
            0,
            "literal == has no equals row"
        );
    }

    #[test]
    fn convention_gaps_default_to_coverage_without_positive_proof() {
        for (source, name, expected) in [
            (
                "object O { def foo_=(v: Int): Unit = (); def g = { foo = 1 } }",
                "foo_$eq",
                true,
            ),
            (
                "class C { def apply(i: Int) = i }; object O { def f: C = new C; def g = f(1) }",
                "apply",
                true,
            ),
            (
                "object O { def make(i: Int) = (j: Int) => j; def g = make(0)(1) }",
                "apply",
                true,
            ),
            (
                "class C(i: Int)(j: Int); object O { def g = new C(1)(2) }",
                "apply",
                true,
            ),
            (
                "object O { def g = { var foo = 0; foo = 1 } }",
                "foo_$eq",
                true,
            ),
            (
                "class Base { def foo_=(v: Int): Unit = () }; object O { def outer = { var foo = 0; new Base { def run = { foo = 1 } } } }",
                "foo_$eq",
                true,
            ),
            (
                "class O { var foo = 0; def g = { foo = 1 } }",
                "foo_$eq",
                true,
            ),
            (
                "class Callable { def apply(i: Int) = i }; class Base { val f = new Callable }; object Outer { def f(i: Int) = i; class Inner extends Base { def g = f(1) } }",
                "apply",
                true,
            ),
            (
                "object O { def f(i: Int) = i; def g = f(1) }",
                "apply",
                true,
            ),
        ] {
            let parsed = parse(source);
            let facts = &parsed.resolution_facts;
            let found = facts.gaps.iter().any(|gap| matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name: id, .. }) if facts.names[id.index()].spelling == name));
            assert_eq!(found, expected, "{source}");
        }
    }

    #[test]
    fn application_coverage_includes_reads_and_writes() {
        for expression in [
            "c(0) == 1",
            "c(0) != 1",
            "c(0) <= 1",
            "c(0) >= 1",
            "c(0) += 1",
            "c(0) = 1",
            "(c(0)) = 1",
        ] {
            let source = format!(
                "class Box {{ def apply(i: Int): Int = i; def update(i: Int, v: Int): Unit = {{}} }}\nobject O {{ def f(c: Box) = {{ {expression} }} }}\n"
            );
            let parsed = parse(&source);
            let facts = &parsed.resolution_facts;
            let apply_gap = facts.gaps.iter().any(|gap| {
                gap.kind == ResolutionGapKind::ConventionBoundary
                    && matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name, namespace: ResolutionNamespace::Callable }) if facts.names[name.index()].spelling == "apply")
            });
            assert!(apply_gap, "apply boundary for {expression}");
            assert!(
                !facts.calls.is_empty(),
                "production call path ran for {expression}"
            );
        }
    }

    #[test]
    fn apply_conventions_cover_term_binders() {
        for source in [
            "object Factory { def apply(i: Int): Int = i }; object O { val x = Factory(0) }",
            "class C { def apply(i: Int): Int = i }; object O { class Factory; val Factory = new C; val x = Factory(0) }",
        ] {
            let parsed = parse(source);
            let facts = &parsed.resolution_facts;
            assert!(facts.gaps.iter().any(|gap| gap.kind == ResolutionGapKind::ConventionBoundary && matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name, namespace: ResolutionNamespace::Callable }) if facts.names[name.index()].spelling == "apply")), "missing apply coverage for {source}");
            assert!(!facts.calls.is_empty(), "production call path ran");
        }
    }

    #[test]
    fn equals_prefixed_infix_does_not_open_assignment_fallback() {
        let parsed = parse(
            "class C { def =:=(other: C): Boolean = true }; object O { def f(a: C, b: C) = a =:= b }",
        );
        let facts = &parsed.resolution_facts;
        assert!(
            facts
                .identifiers
                .iter()
                .any(|id| facts.names[id.name.index()].spelling == "=:=")
        );
        assert!(!facts.gaps.iter().any(|gap| matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name, .. }) if facts.names[name.index()].spelling == "=:") ));
    }

    #[test]
    fn unary_literal_boundaries_cover_implicit_conversion() {
        let source = "class C { def unary_! : Boolean = true }; object O { implicit def convert(i: Int): C = new C; val x = !1; val y = !true; val z = ~1 }";
        let parsed = parse(source);
        let facts = &parsed.resolution_facts;
        assert!(facts.gaps.iter().any(|gap| gap.kind == ResolutionGapKind::ConventionBoundary && matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name, namespace: ResolutionNamespace::Callable }) if facts.names[name.index()].spelling == "unary_!")));
        assert!(facts.gaps.iter().any(|gap| matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name, .. }) if facts.names[name.index()].spelling == "unary_~")));
    }

    #[test]
    fn unary_literal_operators_open_boundaries() {
        for (expression, name, expect_gap) in [
            ("!true", "unary_!", true),
            ("!1", "unary_!", true),
            ("~1", "unary_~", true),
            ("~1L", "unary_~", true),
            ("~1.0", "unary_~", true),
            ("-true", "unary_-", true),
            ("+true", "unary_+", true),
        ] {
            let parsed = parse(&format!("object O {{ val x = {expression} }}"));
            let facts = &parsed.resolution_facts;
            let gap = facts.gaps.iter().any(|gap| gap.kind == ResolutionGapKind::ConventionBoundary && matches!(gap.route(), Some(ResolutionRouteGap::ConventionCall { name: actual, .. }) if facts.names[actual.index()].spelling == name));
            assert_eq!(gap, expect_gap, "{expression}");
        }
    }

    #[test]
    fn malformed_annotations_fail_closed_without_panicking() {
        for source in [
            "object O { @A(key = ) def f = 3 }\n",
            "object O { @(key = 1) def f = 3 }\n",
            "object O { @A(`` = 1) def f = 3 }\n",
            "object A { val f = 1 }\nobject C { export A.{f as } }\n",
        ] {
            let parsed = parse(source);
            assert!(
                !parsed
                    .resolution_facts
                    .reference_enumeration_gaps
                    .is_empty(),
                "malformed source opens its enumeration: {source:?}"
            );
        }
        // A recovered annotation type still emits its key boundary gaps.
        let parsed = parse("object O { @.A(k = 1) def f = 3 }\n");
        let facts = &parsed.resolution_facts;
        assert!(
            facts.gaps.iter().any(|gap| {
                gap.kind == ResolutionGapKind::ConventionBoundary
                    && matches!(
                        gap.route(),
                        Some(ResolutionRouteGap::ConventionCall { name, .. })
                        if facts.names[name.index()].spelling == "k"
                    )
            }),
            "recovered annotation still emits its key boundary gaps"
        );
        assert!(!facts.reference_enumeration_gaps.is_empty());
        // A MISSING anonymous token (unclosed annotation arguments) is not
        // visited by the named walk: no panic, and the recovered key row
        // above still publishes.
        let parsed = parse("object O { @A(key = 1 def f = 3 }\n");
        let facts = &parsed.resolution_facts;
        assert!(
            facts.gaps.iter().any(|gap| {
                gap.kind == ResolutionGapKind::ConventionBoundary
                    && matches!(
                        gap.route(),
                        Some(ResolutionRouteGap::ConventionCall { name, .. })
                        if facts.names[name.index()].spelling == "key"
                    )
            }),
            "unclosed annotation arguments still emit the key boundary gaps"
        );
    }

    #[test]
    fn catch_for_and_parameter_binders_publish_declarations() {
        let parsed = parse(
            "object O {\n\
             def a = try { 1 } catch { case exception: Exception => exception }\n\
             def b(xs: List[Int]) = for ((kk, vv) <- xs; yy <- List(1)) yield kk + vv + yy\n\
             def c(p: (Int, Int)) = { val (aa, bb) = p; aa + bb }\n\
             def d(using ord: Ordering[Int]) = ord\n\
             def e[T: Ordering as ord2] = ord2\n\
             def g = ((xx, yy) => xx + yy)(1, 2)\n\
             }\n",
        );
        let facts = &parsed.resolution_facts;
        for binder in [
            "exception",
            "kk",
            "vv",
            "yy",
            "aa",
            "bb",
            "ord",
            "ord2",
            "xx",
        ] {
            assert!(
                facts.identifiers.iter().any(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Declaration
                        && facts.names[identifier.name.index()].spelling == binder
                }),
                "binder {binder} publishes a declaration, not a value reference"
            );
        }
        assert!(
            facts.reference_enumeration_gaps.is_empty(),
            "binder battery opens no enumeration gap: {:?}",
            facts.reference_enumeration_gaps
        );
    }

    #[test]
    fn comments_do_not_displace_operator_or_label_positions() {
        let parsed = parse(
            "object O {\n\
             def f(a: Int, b: Int, xs: List[Int]) = {\n\
               val p = a /* plus */ + /* right */ b\n\
               val q = xs /* rev */ reverse\n\
               val r = /* neg */ -a\n\
               @A(/* before */ key /* mid */ = /* value */ 1) def g = p\n\
               p + q + r\n\
             }\n\
             }\n",
        );
        let facts = &parsed.resolution_facts;
        let qualified = |name: &str| {
            facts.identifiers.iter().any(|identifier| {
                facts.names[identifier.name.index()].spelling == name
                    && identifier.qualifier.is_some()
            })
        };
        assert!(qualified("+"), "infix operator stays receiver-qualified");
        assert!(
            qualified("reverse"),
            "postfix operator stays receiver-qualified past a comment"
        );
        assert!(
            facts.identifiers.iter().any(|identifier| {
                identifier.role == ResolutionIdentifierRole::Reference
                    && identifier.namespace == ResolutionNamespace::Callable
                    && identifier.qualifier.is_some()
                    && facts.names[identifier.name.index()].spelling == "unary_-"
            }),
            "prefix operator past a leading comment emits its convention row"
        );
        assert!(
            facts.gaps.iter().any(|gap| {
                gap.kind == ResolutionGapKind::ConventionBoundary
                    && matches!(
                        gap.route(),
                        Some(ResolutionRouteGap::ConventionCall { name, .. })
                        if facts.names[name.index()].spelling == "key"
                    )
            }),
            "annotation key past comments emits its boundary gap"
        );
        assert!(
            facts.reference_enumeration_gaps.is_empty(),
            "commented source opens no enumeration gap: {:?}",
            facts.reference_enumeration_gaps
        );
    }

    #[test]
    fn infix_operators_carry_call_obligations() {
        let parsed = parse("object O { def f(a: Int, b: Int) = a + b }\n");
        let facts = &parsed.resolution_facts;
        let callee = facts
            .identifiers
            .iter()
            .find(|identifier| facts.names[identifier.name.index()].spelling == "+")
            .expect("infix callee reference");
        let call = facts
            .calls
            .iter()
            .find(|call| call.callee == callee.site)
            .expect("infix call fact");
        assert!(
            call.receiver.is_some(),
            "infix call carries its receiver slot"
        );
        assert!(
            facts
                .invocation_roles
                .iter()
                .any(|role| role.site == call.call),
            "infix call carries an invocation role"
        );
        assert!(
            facts.gaps.iter().any(|gap| {
                gap.site == callee.site
                    && gap.kind == ResolutionGapKind::UnsupportedCallApplicability
            }),
            "infix callee carries the applicability marker"
        );
        assert!(
            facts
                .call_arguments
                .iter()
                .any(|argument| argument.call == call.call && argument.ordinal == 0),
            "infix call carries its right-operand argument"
        );
    }

    #[test]
    fn audit_anchor_site_alone_does_not_publish_a_token() {
        use crate::closed_world::ClosedWorldAudit as _;
        let source = "object O { @A(key = 1) def f = 3 }\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let mut key_node = None;
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            if node.kind() == "identifier" && node_text(node, source).trim() == "key" {
                key_node = Some(node);
                break;
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        let key_node = key_node.expect("annotation key token");
        let mut collector = PrimarySourceFactCollector::new(source);
        let root_scope = ResolutionScopeId::new(0);
        let root_occurrence = collector.intern_node(root);
        let root_range = collector.occurrence(root_occurrence).range;
        let mut builder = ScalaResolutionBuilder {
            source,
            collector: &mut collector,
            facts: FileResolutionFacts {
                scopes: vec![ResolutionScopeFact {
                    id: root_scope,
                    parent: None,
                    owner: None,
                    kind: ResolutionScopeKind::CompilationUnit,
                    inheritance: ResolutionScopeInheritance::Lexical,
                    start_byte: root_range.start_byte,
                    end_byte: root_range.end_byte,
                }],
                ..FileResolutionFacts::default()
            },
            scan_index: ResolutionScanIndex::default(),
            site_occurrences: Vec::new(),
            declaration_sources: Vec::new(),
            name_ids: HashMap::default(),
            sites_by_node: HashMap::default(),
            declaration_sites: HashMap::default(),
            declaration_nodes: HashMap::default(),
            declaration_owner_parents: HashMap::default(),
            package_declarations: HashMap::default(),
            scopes_by_node: HashMap::default(),
            package_objects: Vec::new(),
            member_type_bodies: Vec::new(),
            expression_slots_by_node: HashMap::default(),
            call_result_slots_by_node: HashMap::default(),
            call_ranges: HashSet::default(),
            qualified_type_prefixes: HashMap::default(),
            parameter_list_ordinals: HashMap::default(),
            scope_ranges: vec![node_range(root)],
            case_class_members: HashMap::default(),
            synthesized_companions: HashMap::default(),
            next_parameter_ordinal: HashMap::default(),
            pending_declared_value_types: Vec::new(),
            pending_function_types: Vec::new(),
            pending_type_aliases: Vec::new(),
            pending_initializers: Vec::new(),
            pending_initializer_values: Vec::new(),
            pending_writes: Vec::new(),
            super_receivers: Vec::new(),
            super_receiver_slots_by_node: HashMap::default(),
            current_instance_members: HashSet::default(),
            wildcard_imports: Vec::new(),
            non_reference_tokens: HashSet::default(),
            enumeration_gap_sites: HashSet::default(),
            convention_gaps: HashSet::default(),
            audit_covered_ranges: Vec::new(),
            audit_declaration_names: HashSet::default(),
            audit_identifier_ranges: HashMap::default(),
            root_scope,
            placement_site: ResolutionSiteId::new(0),
        };
        let anchor = builder.add_site(key_node, ResolutionSiteKind::UnsupportedRoute, root_scope);
        builder.prepare_closed_world_audit();
        assert!(
            !builder.identifier_is_published(key_node),
            "an anchor-only token is not accounted as published"
        );
        let name = builder.intern_name("key").expect("key name interns");
        builder.facts.identifiers.push(PositionedIdentifierFact {
            site: anchor,
            name,
            role: ResolutionIdentifierRole::Reference,
            namespace: ResolutionNamespace::Value,
            qualifier: None,
        });
        builder.prepare_closed_world_audit();
        assert!(
            builder.identifier_is_published(key_node),
            "a real identifier fact over the token range publishes it"
        );
    }
}
