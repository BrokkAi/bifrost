//! Exact semantic packs from explicit C++ include roots.

#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_analysis::analyzer::semantic_model::{identity, producer};

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string;

use brokk_bifrost_core::analyzer::canonical_hash::sha256_bytes;

use crate::analyzer::cpp::CppAnalyzer;

use brokk_bifrost_analysis::analyzer::reuse_verdict::{
    CarriesReuseVerdict, ExecutionCause, ReuseVerdict,
};

use brokk_bifrost_analysis::analyzer::semantic_model::ActivationSelector;

use producer::ArtifactProducerLimits;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredPayload;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredSemanticModelPack;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredShard;

use brokk_bifrost_analysis::analyzer::semantic_model::BoundedDependencyDiagnostics;

use producer::BoundedProducerDiagnostics;

use brokk_bifrost_analysis::analyzer::semantic_model::CatalogCoordinate;

use brokk_bifrost_analysis::analyzer::semantic_model::Compatibility;

use brokk_bifrost_analysis::analyzer::semantic_model::Completeness;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyArtifactRole;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryInformationalEvidence;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryProfile;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackAdapter;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnostic;
use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticFields;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticSeverity;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackProduction;

use brokk_bifrost_analysis::analyzer::semantic_model::ExactDependencyArtifact;

use brokk_bifrost_analysis::analyzer::semantic_model::ExplicitValueOperation;

use producer::ExternalArtifactKind;

use brokk_bifrost_analysis::analyzer::semantic_model::HierarchyFact;

use brokk_bifrost_analysis::analyzer::semantic_model::HierarchyKind;

use brokk_bifrost_analysis::analyzer::semantic_model::ImplicitOperation;

use brokk_bifrost_analysis::analyzer::semantic_model::Locator;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberFact;

use identity::MemberIdentity;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberKind;

use brokk_bifrost_analysis::analyzer::semantic_model::NameSelector;

use brokk_bifrost_analysis::analyzer::semantic_model::Parameter;

use brokk_bifrost_analysis::analyzer::semantic_model::ParameterPassingMode;

use brokk_bifrost_analysis::analyzer::semantic_model::Producer;

use brokk_bifrost_analysis::analyzer::semantic_model::Provenance;

use brokk_bifrost_analysis::analyzer::semantic_model::ReceiverFact;

use brokk_bifrost_analysis::analyzer::semantic_model::ResolvedDependency;

use brokk_bifrost_analysis::analyzer::semantic_model::ResolvedDependencyArtifact;

use brokk_bifrost_analysis::analyzer::semantic_model::Safety;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationEvidence;

use brokk_bifrost_analysis::analyzer::semantic_model::Signature;

use brokk_bifrost_analysis::analyzer::semantic_model::StructuredTypeExpression;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeCopySemantics;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeFact;

use identity::TypeIdentity;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeKind;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeMoveSemantics;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeRefReferenceKind;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeValueSemantics;

use brokk_bifrost_analysis::analyzer::semantic_model::Visibility;

use brokk_bifrost_analysis::analyzer::semantic_model::WildcardVariance;

use identity::member_declaration_id;

use identity::type_declaration_id;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCallApplication;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCallableDisposition;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCallableKey;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOriginKind;

use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;

use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;

use brokk_bifrost_analysis::analyzer::semantic::topology::DependencyScope;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::analyzer::model::{
    CppTemplateExpression, CppTemplateMetadata, CppTemplateParameterKind, CppTemplateTerm,
    StructuredTypeIdentity, StructuredTypeNodeId, StructuredTypeNodeView,
};
use brokk_bifrost_core::analyzer::project::{BinarySourceRejection, decode_source_bytes};
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_cpp::compile_context::CppCompileContexts;
use brokk_bifrost_cpp::compile_context::CppExternalIncludeResolution;
use brokk_bifrost_cpp::declarations::{CppComparableNode, CppComparableSlot, CppParameterType};
use brokk_bifrost_cpp::external_declarations::{
    CppCallableExplicitness, CppExternalDeclarationCompleteness, CppExternalDeclarationLimits,
    CppExternalMemberKind, CppExternalOwner, CppExternalTypeKind, CppExternalVisibility,
    external_include_paths, external_include_paths_from_root, extract_external_declarations,
};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, Default)]
pub struct CppDependencyPackAdapter;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BasicStringConstructorRole {
    Copy,
    Move,
    CharacterData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BasicStringAssignmentRole {
    Copy,
    Move,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BasicStringSelfReferenceRole {
    Copy,
    Move,
}

impl BasicStringAssignmentRole {
    fn operation(self) -> ImplicitOperation {
        match self {
            Self::Copy => ImplicitOperation::CopyAssignment,
            Self::Move => ImplicitOperation::MoveAssignment,
        }
    }
}

impl BasicStringConstructorRole {
    fn operation(self) -> ImplicitOperation {
        match self {
            Self::Copy => ImplicitOperation::CopyConstructor,
            Self::Move => ImplicitOperation::MoveConstructor,
            Self::CharacterData => ImplicitOperation::ValuePreservingConstructor,
        }
    }
}

/// Return the exact template parameter names of the standard library's primary
/// `std::basic_string` declaration. The names themselves are retained in the
/// pack, while the canonical identity and default relationships are proven by
/// the structured metadata terms.
fn exact_basic_string_template_parameters(
    name: &str,
    metadata: Option<&CppTemplateMetadata>,
) -> Option<Vec<String>> {
    if name != "std.basic_string" {
        return None;
    }
    let metadata = metadata?;
    if metadata.primary_name != "basic_string"
        || metadata.primary_fq_name != "std.basic_string"
        || metadata.alias_target.is_some()
        || !metadata.is_primary()
    {
        return None;
    }
    let [character, traits, allocator] = metadata.parameters.as_slice() else {
        return None;
    };
    if [character, traits, allocator]
        .into_iter()
        .any(|parameter| parameter.kind != CppTemplateParameterKind::Type || parameter.variadic)
        || character.default.is_some()
        || !template_default_relation(traits.default.as_ref(), "char_traits", &character.name)
        || !template_default_relation(allocator.default.as_ref(), "allocator", &character.name)
        || character.name == traits.name
        || character.name == allocator.name
        || traits.name == allocator.name
    {
        return None;
    }
    Some(
        metadata
            .parameters
            .iter()
            .map(|parameter| parameter.name.clone())
            .collect(),
    )
}

/// Match one default template argument without consulting its rendered source
/// text. The extractor's term is a `template_type` whose argument list has one
/// parameter reference; this proves the default relation independently of the
/// parameter spelling chosen by a particular standard-library implementation.
fn template_default_relation(
    expression: Option<&CppTemplateExpression>,
    expected_base: &str,
    parameter_name: &str,
) -> bool {
    let Some(CppTemplateTerm::Node { kind, children }) = expression.map(|value| &value.term) else {
        return false;
    };
    if kind != "template_type" {
        return false;
    }
    let [base, arguments] = children.as_slice() else {
        return false;
    };
    if !matches!(
        base,
        CppTemplateTerm::Atom { kind, text }
            if kind == "identifier" && text == expected_base
    ) {
        return false;
    }
    let CppTemplateTerm::Node {
        kind: argument_kind,
        children: argument_children,
    } = arguments
    else {
        return false;
    };
    let [open, parameter, close] = argument_children.as_slice() else {
        return false;
    };
    matches!(
        (open, parameter, close),
        (
            CppTemplateTerm::Atom { kind: open_kind, text: open_text },
            CppTemplateTerm::Parameter(name),
            CppTemplateTerm::Atom { kind: close_kind, text: close_text },
        ) if argument_kind == "template_argument_list"
            && open_kind == "<"
            && open_text == "<"
            && name == parameter_name
            && close_kind == ">"
            && close_text == ">"
    )
}

fn basic_string_constructor_role(
    owner_name: &str,
    type_parameters: &[String],
    member: &brokk_bifrost_cpp::external_declarations::CppExternalMember,
) -> Option<BasicStringConstructorRole> {
    if member.kind != CppExternalMemberKind::Function
        || member.owner.as_ref().and_then(CppExternalOwner::type_name) != Some(owner_name)
        || member.name != "basic_string"
        || member.return_type.is_some()
    {
        return None;
    }
    match member.parameter_types.as_deref()? {
        [CppParameterType::Structured(identity)] => {
            basic_string_self_reference_role(identity).map(|role| match role {
                BasicStringSelfReferenceRole::Copy => BasicStringConstructorRole::Copy,
                BasicStringSelfReferenceRole::Move => BasicStringConstructorRole::Move,
            })
        }
        [
            CppParameterType::Structured(character_data),
            CppParameterType::Structured(allocator),
        ] => {
            let [character_parameter, _, allocator_parameter] = type_parameters else {
                return None;
            };
            let Some(StructuredTypeNodeView::Pointer(character)) =
                character_data.view(character_data.root_id())
            else {
                return None;
            };
            let Some(StructuredTypeNodeView::Reference(allocator_type)) =
                allocator.view(allocator.root_id())
            else {
                return None;
            };
            let [
                CppComparableSlot::Shape(character_shape),
                CppComparableSlot::Shape(allocator_shape),
            ] = member.parameter_shapes.as_deref()?
            else {
                return None;
            };
            (member.explicitness == Some(CppCallableExplicitness::Implicit)
                && member.callable_arity
                    == Some(brokk_bifrost_core::analyzer::model::CallableArity::new(
                        1, 2, false,
                    ))
                && is_basic_string_type_parameter(character_data, character, character_parameter)
                && is_basic_string_type_parameter(allocator, allocator_type, allocator_parameter)
                && is_const_pointer_to_basic_string_type_parameter(
                    character_shape,
                    character_parameter,
                )
                && is_const_reference_to_basic_string_type_parameter(
                    allocator_shape,
                    allocator_parameter,
                ))
            .then_some(BasicStringConstructorRole::CharacterData)
        }
        _ => None,
    }
}

/// The exact `std::basic_string` members whose value operation the source
/// spells out.
///
/// Each role is decided by the declaration's structured shape -- its owner
/// template, its parameter and return identities, and its arity -- so a
/// same-named member of another class or a differently shaped overload of the
/// same name never acquires one.
fn basic_string_explicit_role(
    owner_name: &str,
    type_parameters: &[String],
    member: &brokk_bifrost_cpp::external_declarations::CppExternalMember,
) -> Option<ExplicitValueOperation> {
    if member.kind != CppExternalMemberKind::Function
        || member.owner.as_ref().and_then(CppExternalOwner::type_name) != Some(owner_name)
    {
        return None;
    }
    let [character_parameter, _, _] = type_parameters else {
        return None;
    };
    match member.name.as_str() {
        "assign" | "append" | "operator+=" => {
            let return_type = member.return_type.as_ref()?;
            let Some(StructuredTypeNodeView::Reference(returned)) =
                return_type.view(return_type.root_id())
            else {
                return None;
            };
            if !is_basic_string_self_type(return_type, returned) {
                return None;
            }
            let [CppParameterType::Structured(identity)] = member.parameter_types.as_deref()?
            else {
                return None;
            };
            let accepts_value = match identity.view(identity.root_id())? {
                StructuredTypeNodeView::Reference(inner) => {
                    is_basic_string_self_type(identity, inner)
                }
                StructuredTypeNodeView::Pointer(inner) => {
                    is_basic_string_type_parameter(identity, inner, character_parameter)
                }
                _ => false,
            };
            accepts_value.then(|| {
                if member.name == "assign" {
                    ExplicitValueOperation::ReceiverAssign
                } else {
                    ExplicitValueOperation::ReceiverExtend
                }
            })
        }
        "c_str" | "data" => {
            let return_type = member.return_type.as_ref()?;
            let Some(StructuredTypeNodeView::Pointer(pointee)) =
                return_type.view(return_type.root_id())
            else {
                return None;
            };
            (member.parameter_types.as_deref() == Some(&[])
                && is_basic_string_type_parameter(return_type, pointee, character_parameter))
            .then_some(ExplicitValueOperation::ReceiverProjection)
        }
        _ => None,
    }
}

/// Whether one namespace-scope declaration is the standard library's
/// `std::move`.
///
/// `std::move` performs no operation: it produces an expiring value that
/// denotes its argument's own object, and the operation the surrounding
/// context then selects is what a consumer needs. The identification is
/// structural -- the indexed declaration sits directly in namespace `std`,
/// takes exactly one forwarding-reference parameter with no defaulted or
/// repeated formals, and returns that parameter's type as an rvalue reference
/// directly or through `remove_reference<T>::type` -- so the three-argument
/// `<algorithm>` overload of the same name never qualifies.
fn canonical_expiring_cast_role(
    member: &brokk_bifrost_cpp::external_declarations::CppExternalMember,
) -> Option<ExplicitValueOperation> {
    if member.kind != CppExternalMemberKind::Function
        || member.name != "move"
        || !matches!(
            member.owner.as_ref(),
            Some(CppExternalOwner::Namespace(namespace)) if namespace == "std"
        )
        || !member.returns_forwarding_reference
        || member.callable_arity
            != Some(brokk_bifrost_core::analyzer::model::CallableArity::new(
                1, 1, false,
            ))
    {
        return None;
    }
    Some(ExplicitValueOperation::ArgumentExpiringCast)
}

fn is_const_pointer_to_basic_string_type_parameter(
    shape: &brokk_bifrost_cpp::declarations::CppComparableParameter,
    parameter: &str,
) -> bool {
    let CppComparableNode::Pointer {
        inner,
        konst: false,
        volatil: false,
    } = shape.node(shape.root())
    else {
        return false;
    };
    comparable_basic_string_type_parameter(shape, *inner, parameter, true)
}

fn is_const_reference_to_basic_string_type_parameter(
    shape: &brokk_bifrost_cpp::declarations::CppComparableParameter,
    parameter: &str,
) -> bool {
    let CppComparableNode::Reference { inner } = shape.node(shape.root()) else {
        return false;
    };
    comparable_basic_string_type_parameter(shape, *inner, parameter, true)
}

fn comparable_basic_string_type_parameter(
    shape: &brokk_bifrost_cpp::declarations::CppComparableParameter,
    node: usize,
    parameter: &str,
    expected_const: bool,
) -> bool {
    let CppComparableNode::Named {
        name,
        primitive: false,
        konst,
        volatil: false,
    } = shape.node(node)
    else {
        return false;
    };
    *konst == expected_const
        && name.lexical_scope() == ["std", "basic_string"]
        && name.path() == [parameter]
        && !name.is_absolute()
}

fn is_basic_string_type_parameter(
    identity: &StructuredTypeIdentity,
    node: StructuredTypeNodeId,
    parameter: &str,
) -> bool {
    let Some(StructuredTypeNodeView::Named(name)) = identity.view(node) else {
        return false;
    };
    name.lexical_scope() == ["std", "basic_string"]
        && name.path() == [parameter]
        && !name.is_absolute()
}

fn basic_string_assignment_role(
    owner_name: &str,
    member: &brokk_bifrost_cpp::external_declarations::CppExternalMember,
) -> Option<BasicStringAssignmentRole> {
    if member.kind != CppExternalMemberKind::Function
        || member.owner.as_ref().and_then(CppExternalOwner::type_name) != Some(owner_name)
        || member.name != "operator="
    {
        return None;
    }
    let return_type = member.return_type.as_ref()?;
    let Some(StructuredTypeNodeView::Reference(returned)) = return_type.view(return_type.root_id())
    else {
        return None;
    };
    if !is_basic_string_self_type(return_type, returned) {
        return None;
    }
    let [CppParameterType::Structured(identity)] = member.parameter_types.as_deref()? else {
        return None;
    };
    basic_string_self_reference_role(identity).map(|role| match role {
        BasicStringSelfReferenceRole::Copy => BasicStringAssignmentRole::Copy,
        BasicStringSelfReferenceRole::Move => BasicStringAssignmentRole::Move,
    })
}

fn basic_string_self_reference_role(
    identity: &StructuredTypeIdentity,
) -> Option<BasicStringSelfReferenceRole> {
    let (role, inner) = match identity.view(identity.root_id())? {
        StructuredTypeNodeView::Reference(inner) => (BasicStringSelfReferenceRole::Copy, inner),
        StructuredTypeNodeView::RvalueReference(inner) => {
            (BasicStringSelfReferenceRole::Move, inner)
        }
        _ => return None,
    };
    is_basic_string_self_type(identity, inner).then_some(role)
}

fn is_basic_string_self_type(
    identity: &StructuredTypeIdentity,
    node: StructuredTypeNodeId,
) -> bool {
    let Some(StructuredTypeNodeView::Named(name)) = identity.view(node) else {
        return false;
    };
    let path = name.path();
    let scope = name.lexical_scope();
    scope == ["std", "basic_string"]
        && ((path == ["basic_string"] && !name.is_absolute()) || (path == ["std", "basic_string"]))
}

/// Refine one C++ route with explicit include and activated-pack evidence.
///
/// A file-scope declaration never answers here. The name alone does not say
/// which header's declaration a call binds, or whether a macro replaces it, so
/// such a declaration is indexed for a call only through the resolver's exact
/// header-function proof ([`reached_header_file_scope_function`]); a call the
/// resolver did not bind stays declared-unindexed rather than reading as a
/// resolved external target (#3535).
pub(crate) fn external_boundary_evidence(
    analyzer: &CppAnalyzer,
    overlay: Option<&SemanticModelOverlay>,
    file: &ProjectFile,
    name: &str,
) -> (BoundaryStatus, Option<String>) {
    let Some(resolved_headers) = directly_reached_external_headers(analyzer, file) else {
        return (BoundaryStatus::ExternalUnknown, None);
    };
    let Some(resolved_headers) = resolved_headers.headers() else {
        return (BoundaryStatus::ExternalUnknown, None);
    };
    if resolved_headers.is_empty() {
        return (BoundaryStatus::ExternalUnknown, None);
    }

    let matches = overlay
        .into_iter()
        .flat_map(|overlay| {
            overlay
                .symbols_named_for(name, "cpp")
                .records
                .into_iter()
                .filter(|symbol| {
                    symbol.language == "cpp"
                        && !is_header_module(symbol)
                        && !is_file_scope_declaration(overlay, symbol)
                })
        })
        .filter(|symbol| symbol_is_in_headers(symbol, resolved_headers))
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [symbol] => (BoundaryStatus::ExternalIndexed, Some(symbol.id.clone())),
        [] => (BoundaryStatus::ExternalDeclaredUnindexed, None),
        _ => (BoundaryStatus::ExternalIndexed, None),
    }
}

/// Whether a direct external include publishes one exact owner/member pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CppExternalMemberResolution {
    Indexed,
    DeclaredUnindexed,
    Absent,
    Unknown,
}

/// Exact active-model identity corresponding to one structurally resolved C++
/// external type occurrence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CppExternalTypeModelResolution {
    Unique(String),
    Incomplete,
    Conflict,
}

fn exact_generated_cpp_symbols_in_headers(
    overlay: &SemanticModelOverlay,
    headers: &[ReachedExternalHeader],
    qualified_name: &str,
) -> Vec<Arc<SemanticModelSymbol>> {
    let mut records = overlay
        .symbols_named_for(qualified_name, "cpp")
        .records
        .into_iter()
        .filter(|symbol| {
            symbol.language == "cpp"
                && symbol.owner_id.is_none()
                && symbol.qualified_name == qualified_name
                && symbol_is_in_headers(symbol, headers)
                && symbol.provenance.origin == SemanticModelOriginKind::ExactGeneratedOutput
        })
        .collect::<Vec<_>>();
    records.sort_by(|left, right| left.id.cmp(&right.id));
    records
}

/// Resolve one parser-derived C++ type occurrence through a directly reached
/// generated header model.
///
/// Only an explicitly qualified structured name is admitted. The matched
/// alias, its declared target, exact artifact provenance, and complete header
/// closure must all agree. A rendered spelling or terminal name alone can
/// therefore never select a model owner.
pub(crate) fn external_structured_type_model_resolution(
    analyzer: &CppAnalyzer,
    overlay: Option<&SemanticModelOverlay>,
    file: &ProjectFile,
    identity: &StructuredTypeIdentity,
) -> CppExternalTypeModelResolution {
    let Some(headers) = directly_reached_external_headers(analyzer, file) else {
        return CppExternalTypeModelResolution::Incomplete;
    };
    let Some(headers) = headers.headers() else {
        return CppExternalTypeModelResolution::Incomplete;
    };
    let Some(overlay) = overlay else {
        return CppExternalTypeModelResolution::Incomplete;
    };
    let Some(name) = identity.nominal_name() else {
        return CppExternalTypeModelResolution::Incomplete;
    };
    if !name.lexical_scope().is_empty() || name.path().len() < 2 {
        return CppExternalTypeModelResolution::Incomplete;
    }
    let qualified_name = name.path().join(".");
    let records = exact_generated_cpp_symbols_in_headers(overlay, headers, &qualified_name);
    if records.len() > 1 || records.iter().any(|record| record.provenance.ambiguous) {
        return CppExternalTypeModelResolution::Conflict;
    }
    let [record] = records.as_slice() else {
        return CppExternalTypeModelResolution::Incomplete;
    };
    if record.provenance.completeness != SemanticModelCompleteness::Complete
        || record.kind != SemanticModelSymbolKind::TypeAlias
    {
        return CppExternalTypeModelResolution::Incomplete;
    }
    let Some(underlying) = record.underlying_type.as_ref() else {
        return CppExternalTypeModelResolution::Incomplete;
    };
    let [TypeRef::Declared { id, .. }] = underlying.referenced_types.as_slice() else {
        return CppExternalTypeModelResolution::Incomplete;
    };
    let target = overlay.symbols_with_id_for(id, "cpp");
    let [target] = target.records.as_slice() else {
        return CppExternalTypeModelResolution::Incomplete;
    };
    if target.owner_id.is_some()
        || target.language != "cpp"
        || target.provenance.pack_digest != record.provenance.pack_digest
        || target.provenance.origin != SemanticModelOriginKind::ExactGeneratedOutput
        || target.provenance.completeness != SemanticModelCompleteness::Complete
        || target.provenance.ambiguous
        || !symbol_is_in_headers(target, headers)
    {
        return CppExternalTypeModelResolution::Incomplete;
    }
    CppExternalTypeModelResolution::Unique(target.id.clone())
}

/// Resolve one written namespace path to the exact generated model namespace
/// that a reached external header declares.
///
/// This is the namespace counterpart of
/// [`external_structured_type_model_resolution`]: a C++ free function's owner
/// is the namespace it is written in, and a consumer that wants that
/// function's reviewed role needs the namespace's declaration id first. The
/// same fail-closed rules apply -- the header closure must be known, exactly
/// one complete, unambiguous, exactly-generated namespace record must match,
/// and it must come from a header this file actually reaches.
pub(crate) fn external_namespace_model_resolution(
    analyzer: &CppAnalyzer,
    overlay: Option<&SemanticModelOverlay>,
    file: &ProjectFile,
    namespace_path: &[String],
) -> Option<String> {
    if namespace_path.is_empty() {
        return None;
    }
    let headers = directly_reached_external_headers(analyzer, file)?;
    let headers = headers.headers()?;
    let overlay = overlay?;
    let qualified_name = namespace_path.join(".");
    let mut records = exact_generated_cpp_symbols_in_headers(overlay, headers, &qualified_name);
    records.retain(|symbol| {
        symbol.kind == SemanticModelSymbolKind::Module
            && !is_header_module(symbol)
            && !symbol.provenance.ambiguous
            && symbol.provenance.completeness == SemanticModelCompleteness::Complete
    });
    let [record] = records.as_slice() else {
        return None;
    };
    Some(record.id.clone())
}

pub(crate) fn external_member_resolution(
    analyzer: &CppAnalyzer,
    overlay: Option<&SemanticModelOverlay>,
    file: &ProjectFile,
    owner_name: &str,
    member_name: &str,
) -> CppExternalMemberResolution {
    let Some(headers) = directly_reached_external_headers(analyzer, file) else {
        return CppExternalMemberResolution::Unknown;
    };
    let Some(headers) = headers.headers() else {
        return CppExternalMemberResolution::Unknown;
    };
    let mut matching_owner = false;
    let mut partial_owner = false;
    if let Some(overlay) = overlay {
        for owner in overlay
            .symbols_named_for(owner_name, "cpp")
            .records
            .into_iter()
            .filter(|owner| {
                owner.language == "cpp"
                    && owner.owner_id.is_none()
                    && !is_header_module(owner)
                    && symbol_is_in_headers(owner, headers)
            })
        {
            matching_owner = true;
            partial_owner |= owner.provenance.completeness == SemanticModelCompleteness::Partial;
            if overlay
                .members_of_in_family(&owner.id, "cpp")
                .records
                .into_iter()
                .any(|member| {
                    member.name == member_name
                        && member.visibility == Visibility::Public
                        && symbol_is_in_headers(&member, headers)
                })
            {
                return CppExternalMemberResolution::Indexed;
            }
        }
    }
    if matching_owner && !partial_owner {
        CppExternalMemberResolution::Absent
    } else if headers.is_empty() {
        CppExternalMemberResolution::Unknown
    } else {
        CppExternalMemberResolution::DeclaredUnindexed
    }
}

fn directly_reached_external_headers(
    analyzer: &CppAnalyzer,
    file: &ProjectFile,
) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<ReachedExternalHeaders>>> {
    let cancellation = analyzer.active_query_cancellation();
    let keep_going = || {
        !cancellation
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
    };
    directly_reached_external_headers_while(analyzer, file, &keep_going)
}

fn directly_reached_external_headers_while(
    analyzer: &CppAnalyzer,
    file: &ProjectFile,
    keep_going: &impl Fn() -> bool,
) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<ReachedExternalHeaders>>> {
    use brokk_bifrost_analysis::analyzer::common::BudgetedKey;
    use brokk_bifrost_analysis::analyzer::workspace_authority::{
        AuthorityInputs, memo_attribution,
    };
    use brokk_bifrost_core::budgeted_value_cache::BudgetedValueAcquisition;
    use brokk_bifrost_core::retention_budget::{Accounted, SharedAllocation};

    analyzer.external_header_closures.read(
        &memo_attribution(analyzer),
        |cache| {
            let key = BudgetedKey::new(
                file.clone(),
                file.allocated_heap_bytes()
                    .saturating_add(std::mem::size_of::<BudgetedKey<ProjectFile>>()),
            );
            loop {
                let (acquisition, _) = cache.acquire_while(&key, keep_going);
                match acquisition {
                    BudgetedValueAcquisition::Cached { value } => {
                        return Some(Arc::clone(value.arc()));
                    }
                    BudgetedValueAcquisition::Cancelled => return None,
                    BudgetedValueAcquisition::Rejected => continue,
                    BudgetedValueAcquisition::Leader { permit } => {
                        let result =
                            brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(
                                analyzer,
                                || {
                                    build_directly_reached_external_headers(
                                        analyzer, file, keep_going,
                                    )
                                },
                            );
                        let (outcome, complete) = match result {
                            Ok(outcome) => (outcome, true),
                            Err(outcome) => (outcome, false),
                        };
                        let Some(outcome) = outcome else {
                            permit.publish_rejected();
                            return None;
                        };
                        let bytes = outcome.allocated_bytes();
                        let value = Arc::new(Accounted::charged_with_bytes(
                            analyzer.retention_budget(),
                            outcome,
                            bytes,
                        ));
                        if complete {
                            let published =
                                permit.publish_shared(SharedAllocation::new(Arc::clone(&value)));
                            return Some(Arc::clone(published.arc()));
                        } else {
                            permit.publish_rejected();
                            return Some(value);
                        }
                    }
                }
            }
        },
        |_| AuthorityInputs::Unnamed,
    )
}

fn build_directly_reached_external_headers(
    analyzer: &CppAnalyzer,
    file: &ProjectFile,
    keep_going: &impl Fn() -> bool,
) -> Option<ReachedExternalHeaders> {
    let reached = walk_directly_reached_external_headers(analyzer, file, keep_going);
    // Cancellation and the execution-dependent causes depend on this run, not
    // on the source, so they must not be cached as a permanent answer. A
    // stopped walk (`None`) and an unavailable closure carry that verdict by
    // their shape. The fill runs inside the cache's capture, so the verdict
    // joins it beside the ambient mark.
    match &reached {
        None => brokk_bifrost_analysis::analyzer::i_analyzer::join_execution_dependence(analyzer),
        Some(closure) if !closure.reuse_verdict().is_content() => {
            if let ReachedExternalHeaders::Unavailable(cause) = closure
                && let Some(note) = cause.execution_dependent_note()
            {
                brokk_bifrost_core::profiling::note_with(|| {
                    format!(
                        "policy.units unbounded origin={}:{} cause={note}",
                        file!(),
                        line!()
                    )
                });
            }
            brokk_bifrost_analysis::analyzer::i_analyzer::join_execution_dependence(analyzer);
        }
        Some(_) => {}
    }
    reached
}

/// The include closure of `file` through declared external roots, or `None`
/// when `keep_going` stopped the walk.
fn walk_directly_reached_external_headers(
    analyzer: &CppAnalyzer,
    file: &ProjectFile,
    keep_going: &impl Fn() -> bool,
) -> Option<ReachedExternalHeaders> {
    if !keep_going() {
        return None;
    }
    if brokk_bifrost_analysis::analyzer::dependency_support::host_external_root(
        analyzer.inner.project(),
    )
    .is_none()
    {
        brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
        return Some(ReachedExternalHeaders::Unavailable(UnavailableCause::Io(
            "external host root unavailable".to_owned(),
        )));
    }
    analyzer.record_external_header_closure_build();
    // Runs on a cache miss only, nested inside whatever request scope the
    // caller opened (issue #2414 step 3).
    let scope = AnalyzerQueryScope::new(analyzer);
    let Some(syntax) = analyzer.prepared_syntax(scope.token(), file) else {
        return Some(ReachedExternalHeaders::Unavailable(
            UnavailableCause::UnparsedSource,
        ));
    };
    const MAX_CLOSURE_HEADERS: usize = 10_000;
    const MAX_CLOSURE_BYTES: usize = 32 * 1024 * 1024;
    let mut resolved_headers = Vec::new();
    let mut pending = external_include_paths_from_root(syntax.source(), syntax.tree().root_node())
        .into_iter()
        .map(|(include, quoted)| (file.abs_path(), include, quoted))
        .collect::<Vec<_>>();
    let mut visited = brokk_bifrost_core::hash::HashSet::default();
    let mut bytes_read = 0usize;
    while let Some((including_file, include, quoted)) = pending.pop() {
        if !keep_going() {
            return None;
        }
        match analyzer.resolve_external_include(file, &including_file, &include, quoted) {
            CppExternalIncludeResolution::Declared { root, header } => {
                if !visited.insert(header.clone()) {
                    continue;
                }
                if visited.len() > MAX_CLOSURE_HEADERS {
                    return Some(ReachedExternalHeaders::Unavailable(
                        UnavailableCause::HeaderBudget,
                    ));
                }
                let Ok(relative_path) = header.strip_prefix(&root) else {
                    return Some(ReachedExternalHeaders::Unavailable(
                        UnavailableCause::HeaderOutsideRoot,
                    ));
                };
                resolved_headers.push(ReachedExternalHeader {
                    dependency_name: root_dependency_name(&root),
                    relative_path: relative_path.to_path_buf(),
                });
                let (header_source, raw_bytes) =
                    match read_external_header(analyzer.inner.project(), &header) {
                        Ok(value) => value,
                        Err(error) => {
                            return Some(ReachedExternalHeaders::Unavailable(
                                UnavailableCause::Io(error.to_string()),
                            ));
                        }
                    };
                bytes_read = bytes_read.saturating_add(raw_bytes);
                if bytes_read > MAX_CLOSURE_BYTES {
                    return Some(ReachedExternalHeaders::Unavailable(
                        UnavailableCause::ByteBudget,
                    ));
                }
                analyzer.record_external_header_parse();
                pending.extend(
                    external_include_paths(&header_source)
                        .into_iter()
                        .map(|(include, quoted)| (header.clone(), include, quoted)),
                );
            }
            CppExternalIncludeResolution::MissingCompileContext => {
                return Some(ReachedExternalHeaders::Unavailable(
                    UnavailableCause::MissingCompileContext,
                ));
            }
            CppExternalIncludeResolution::Conflicting => {
                return Some(ReachedExternalHeaders::Unavailable(
                    UnavailableCause::ConflictingInclude,
                ));
            }
            CppExternalIncludeResolution::Undeclared => {}
        }
    }
    resolved_headers.sort();
    resolved_headers.dedup();
    Some(ReachedExternalHeaders::Complete(resolved_headers))
}

#[derive(Debug)]
pub(crate) enum ReachedExternalHeaders {
    Complete(Vec<ReachedExternalHeader>),
    Unavailable(UnavailableCause),
}

impl ReachedExternalHeaders {
    fn allocated_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        let payload = match self {
            Self::Complete(headers) => allocation_size(
                headers
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ReachedExternalHeader>()),
            )
            .saturating_add(headers.iter().fold(0usize, |bytes, header| {
                bytes
                    .saturating_add(allocation_size(header.dependency_name.capacity()))
                    .saturating_add(allocation_size(header.relative_path.capacity()))
            })),
            Self::Unavailable(UnavailableCause::Io(error)) => allocation_size(error.capacity()),
            Self::Unavailable(_) => 0,
        };
        allocation_size(
            std::mem::size_of::<brokk_bifrost_core::retention_budget::Accounted<Self>>()
                + 2 * std::mem::size_of::<usize>(),
        )
        .saturating_add(payload)
    }
}

/// Why the include closure has no complete answer.
#[derive(Debug)]
pub(crate) enum UnavailableCause {
    /// The including file has no prepared syntax tree.
    UnparsedSource,
    /// A declared include root does not prefix the header it resolved.
    HeaderOutsideRoot,
    /// The include resolves differently across compile contexts.
    ConflictingInclude,
    /// The file has no compile context to resolve includes with.
    MissingCompileContext,
    /// The closure reached more headers than the walk reads.
    HeaderBudget,
    /// The closure read more header bytes than the walk allows.
    ByteBudget,
    /// A reached header could not be read.
    Io(String),
}

impl UnavailableCause {
    /// The profiling cause of an answer that depends on this execution rather
    /// than on the source, or `None` when the same inputs always give it.
    fn execution_dependent_note(&self) -> Option<String> {
        match self {
            Self::UnparsedSource
            | Self::HeaderOutsideRoot
            | Self::ConflictingInclude
            | Self::MissingCompileContext => None,
            Self::HeaderBudget => Some("budget:external_header_count".to_string()),
            Self::ByteBudget => Some("budget:external_header_bytes".to_string()),
            Self::Io(error) => Some(format!("provider:external_header_io detail={error}")),
        }
    }
}

impl CarriesReuseVerdict for ReachedExternalHeaders {
    fn reuse_verdict(&self) -> ReuseVerdict {
        match self {
            Self::Complete(_) => ReuseVerdict::Content,
            Self::Unavailable(cause) => match cause.execution_dependent_note() {
                Some(_) => ReuseVerdict::ExecutionDependent(ExecutionCause::Other),
                None => ReuseVerdict::Content,
            },
        }
    }
}

impl ReachedExternalHeaders {
    fn headers(&self) -> Option<&[ReachedExternalHeader]> {
        match self {
            Self::Complete(headers) => Some(headers),
            Self::Unavailable(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ReachedExternalHeader {
    dependency_name: String,
    relative_path: PathBuf,
}

fn symbol_is_in_headers(
    symbol: &brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol,
    headers: &[ReachedExternalHeader],
) -> bool {
    let Some(path) = symbol.locator_path.as_deref() else {
        return false;
    };
    let package = symbol
        .provenance
        .activation
        .matched_evidence
        .package
        .as_ref()
        .map(|package| package.name.as_str());
    headers.iter().any(|header| {
        package == Some(header.dependency_name.as_str()) && header.relative_path == Path::new(path)
    })
}

/// The declaration id of the module a header's file-scope declarations are
/// published under.
///
/// The id is keyed by the include root's dependency name, never by the
/// `cpp-headers` ecosystem namespaces and classes are keyed under, so a header
/// module can never share an id with a namespace of the same name, and one
/// relative header path under two include roots is two modules.
fn header_module_id(dependency_name: &str, header: &str) -> String {
    type_declaration_id(TypeIdentity {
        ecosystem: dependency_name,
        name: header,
    })
}

/// The module that owns every file-scope declaration of one header.
///
/// C and C++ declare a free function, a global object or a macro at file
/// scope, where no namespace or class owns it. The header that declares it is
/// the one structured owner such a declaration has, so the module is named by
/// the header's module identity -- `sys/socket` for `<sys/socket.h>` -- which
/// is also the owner a reviewed summary names through its target `path`
/// (#2610). `None` when the include path has no module identity.
fn header_module_fact(dependency_name: &str, header: &str) -> Option<TypeFact> {
    let name =
        brokk_bifrost_analysis::analyzer::semantic::module_identity_owner(Path::new(header))?;
    Some(TypeFact {
        type_parameter_kinds: Vec::new(),
        alias_target: None,
        tuple_fields: None,
        implemented_traits_complete: false,
        generic_trait_impls_complete: false,
        jvm_inventory: None,
        jvm_hierarchy_only: None,
        type_parameter_defaults: Vec::new(),
        implemented_traits: Vec::new(),
        generic_trait_impls: Vec::new(),
        runtime_bases: None,
        ambient_use: None,
        id: header_module_id(dependency_name, header),
        name: name.clone(),
        type_kind: TypeKind::Module,
        visibility: Visibility::Public,
        is_abstract: false,
        is_final: None,
        is_sealed: false,
        callable_surface_complete: false,
        has_explicit_type_terms: false,
        type_parameters: Vec::new(),
        type_parameter_constraints: Vec::new(),
        enclosing_type_parameters: Vec::new(),
        declaration_type_parameter_bounds: None,
        underlying_type: None,
        value_semantics: None,
        embedded_types: Vec::new(),
        hierarchy: Vec::new(),
        aliases: Vec::new(),
        extension_surfaces: Vec::new(),
        rust_stability: None,
        guard: None,
        locator: Locator::Artifact {
            path: header.to_owned(),
            symbol: name,
        },
    })
}

/// Whether `symbol` is the module of one header's file-scope declarations
/// rather than a namespace or type a qualified name can spell.
///
/// The answer is structural: the record's id is the header-module id of the
/// include root and header it was generated from.
fn is_header_module(symbol: &SemanticModelSymbol) -> bool {
    let (Some(package), Some(header)) = (
        symbol
            .provenance
            .activation
            .matched_evidence
            .package
            .as_ref(),
        symbol.locator_path.as_deref(),
    ) else {
        return false;
    };
    symbol.kind == SemanticModelSymbolKind::Module
        && symbol.owner_id.is_none()
        && symbol.id == header_module_id(&package.name, header)
}

/// Whether `symbol` is a file-scope declaration: a member of one header's
/// module.
fn is_file_scope_declaration(overlay: &SemanticModelOverlay, symbol: &SemanticModelSymbol) -> bool {
    symbol.owner_id.as_deref().is_some_and(|owner_id| {
        overlay
            .symbols_with_id_in_family(owner_id, "cpp")
            .records
            .iter()
            .any(|owner| is_header_module(owner))
    })
}

/// The one file-scope function a C call's reached headers declare under the
/// called name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CHeaderFunction {
    /// The activated declaration record the call binds.
    pub(crate) symbol_id: String,
    /// The declaring header's module identity, which owns the function.
    pub(crate) header_module: String,
}

/// The one namespace-qualified function a C++ call's reached headers declare.
///
/// Unlike a file-scope C declaration, a C++ standard-library function carries
/// its namespace as part of the declaration identity. Keep the generated
/// declaration id with that owner so the resolver can publish one exact
/// external-call proof instead of recovering the owner from rendered text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CppHeaderNamespaceFunction {
    /// The activated declaration record the call binds.
    pub(crate) symbol_id: String,
    /// The namespace that owns the function (`std` for `<cstdio>`).
    pub(crate) namespace: String,
}

/// Resolve a bare C call that no workspace declaration answers to the one
/// file-scope function its compile-database-scoped header closure declares.
///
/// The closure must be proven by the compile context, and the activated
/// generated header pack must publish exactly one file-scope declaration of
/// `name` across every reached header. A second one -- the same function
/// declared by another header, a macro that replaces the call, a global
/// object -- leaves the callee unproven, because the declaring header is part
/// of the identity. That declaration must be a function whose one declared
/// signature accepts the written arity. Nothing here reads the spelling beyond
/// the name the call writes.
pub(crate) fn reached_header_file_scope_function(
    analyzer: &CppAnalyzer,
    overlay: Option<&SemanticModelOverlay>,
    file: &ProjectFile,
    name: &str,
    written_arity: u32,
) -> Option<CHeaderFunction> {
    let closure = directly_reached_external_headers(analyzer, file)?;
    let headers = closure.headers()?;
    let overlay = overlay?;
    let declarations = overlay
        .symbols_named_for(name, "cpp")
        .records
        .into_iter()
        .filter(|symbol| {
            symbol.language == "cpp"
                && symbol.name == name
                && symbol_is_in_headers(symbol, headers)
                && is_file_scope_declaration(overlay, symbol)
        })
        .collect::<Vec<_>>();
    let [declaration] = declarations.as_slice() else {
        return None;
    };
    if declaration.kind != SemanticModelSymbolKind::Function
        || declaration.provenance.origin != SemanticModelOriginKind::ExactGeneratedOutput
    {
        return None;
    }
    let owner = overlay.symbols_with_id_in_family(declaration.owner_id.as_deref()?, "cpp");
    let [owner] = owner.records.as_slice() else {
        return None;
    };
    // The owner and member travel as one `<module>::<name>` call-site spelling,
    // so a header path that itself contains the C++ scope separator cannot be
    // named.
    if owner.qualified_name.contains("::") {
        return None;
    }
    let callable = overlay.callable_for_application(
        SemanticModelCallableKey::new("cpp", &owner.qualified_name, name, false, written_arity),
        &SemanticModelCallApplication::positional(written_arity),
    );
    match (callable.disposition, callable.records.as_slice()) {
        (SemanticModelCallableDisposition::Unique, [selected]) if selected.id == declaration.id => {
            Some(CHeaderFunction {
                symbol_id: declaration.id.clone(),
                header_module: owner.qualified_name.clone(),
            })
        }
        _ => None,
    }
}

/// Resolve a qualified C++ call that no workspace declaration answers to the
/// one namespace function its compile-database-scoped header closure declares.
///
/// The namespace and member are supplied by the tree-sitter qualified-name
/// structure. The generated header overlay must publish exactly one complete,
/// unambiguous function declaration for that owner and arity in a directly
/// reached header. A same-named workspace function is filtered by the caller
/// before this proof is requested.
pub(crate) fn reached_header_namespace_function(
    analyzer: &CppAnalyzer,
    overlay: Option<&SemanticModelOverlay>,
    file: &ProjectFile,
    namespace_path: &[String],
    name: &str,
    written_arity: u32,
) -> Option<CppHeaderNamespaceFunction> {
    if namespace_path.is_empty() || name.is_empty() {
        return None;
    }
    let closure = directly_reached_external_headers(analyzer, file)?;
    let headers = closure.headers()?;
    let overlay = overlay?;
    let namespace = namespace_path.join(".");
    let owners = overlay
        .symbols_named_for(&namespace, "cpp")
        .records
        .into_iter()
        .filter(|symbol| {
            symbol.language == "cpp"
                && symbol.owner_id.is_none()
                && symbol.kind == SemanticModelSymbolKind::Module
                && !is_header_module(symbol)
                && symbol.qualified_name == namespace
                && symbol.provenance.origin == SemanticModelOriginKind::ExactGeneratedOutput
                && !symbol.provenance.ambiguous
                && symbol.provenance.completeness == SemanticModelCompleteness::Complete
                && symbol_is_in_headers(symbol, headers)
        })
        .collect::<Vec<_>>();
    let [owner] = owners.as_slice() else {
        return None;
    };
    let declarations = overlay
        .members_of_for(&owner.id, "cpp")
        .records
        .into_iter()
        .filter(|symbol| {
            symbol.language == "cpp"
                && symbol.name == name
                && matches!(
                    symbol.kind,
                    SemanticModelSymbolKind::Function | SemanticModelSymbolKind::Method
                )
                && symbol.visibility == Visibility::Public
                && symbol.provenance.origin == SemanticModelOriginKind::ExactGeneratedOutput
                && !symbol.provenance.ambiguous
                && symbol.provenance.completeness == SemanticModelCompleteness::Complete
                && symbol_is_in_headers(symbol, headers)
        })
        .collect::<Vec<_>>();
    let [declaration] = declarations.as_slice() else {
        return None;
    };
    let callable = overlay.callable_for_application(
        // The C++ header producer represents namespace members as methods in
        // the declaration overlay. The call itself is still receiverless;
        // this key only selects the generated declaration family whose
        // structured owner is the namespace.
        SemanticModelCallableKey::new("cpp", &namespace, name, true, written_arity),
        &SemanticModelCallApplication::positional(written_arity),
    );
    match (callable.disposition, callable.records.as_slice()) {
        (SemanticModelCallableDisposition::Unique, [selected]) if selected.id == declaration.id => {
            Some(CppHeaderNamespaceFunction {
                symbol_id: declaration.id.clone(),
                namespace,
            })
        }
        _ => None,
    }
}

impl DependencyPackAdapter for CppDependencyPackAdapter {
    fn adapter_name(&self) -> &str {
        "bifrost-cpp-headers"
    }

    // #9447: header formal roles change produced dependency-pack facts.
    fn adapter_version(&self) -> &str {
        concat!(env!("CARGO_PKG_VERSION"), "+9447.formal-roles")
    }

    fn producer(&self) -> Producer {
        (Producer {
            name: self.adapter_name().to_owned(),
            version: self.adapter_version().to_owned(),
        })
        .with_dependency_revision()
    }

    fn can_produce(&self, dependency: &ResolvedDependency) -> bool {
        dependency.has_language_artifact("cpp", ExternalArtifactKind::CppHeaderSourceSet)
    }

    fn produce(
        &self,
        dependency: &ResolvedDependency,
        artifacts: &[ExactDependencyArtifact],
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
    ) -> DependencyPackProduction {
        let mut diagnostics = BoundedProducerDiagnostics::new(limits);
        let artifacts = artifacts
            .iter()
            .filter(|artifact| artifact.kind() == ExternalArtifactKind::CppHeaderSourceSet)
            .collect::<Vec<_>>();
        if artifacts.len() != 1 {
            diagnostics.error(
                "cpp.artifact_count",
                None,
                "C++ dependency production requires exactly one header source set",
            );
            let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
            return DependencyPackProduction {
                loss_report: Default::default(),
                pack: None,
                diagnostics,
                suppressed_diagnostics,
            };
        }
        let artifact = artifacts[0];
        let mut extracted_types = Vec::new();
        let mut extracted_members = Vec::new();
        let mut syntax_complete_headers = brokk_bifrost_core::hash::HashSet::default();
        let mut formal_roles_warned_headers = brokk_bifrost_core::hash::HashSet::default();
        let mut partial = false;
        for entry in artifact.source_entries() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                diagnostics.error(
                    "artifact.cancelled",
                    None,
                    "C++ header production was cancelled",
                );
                let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
                return DependencyPackProduction {
                    loss_report: Default::default(),
                    pack: None,
                    diagnostics,
                    suppressed_diagnostics,
                };
            }
            let Ok(source) = std::str::from_utf8(entry.bytes()) else {
                partial = true;
                diagnostics.warning(
                    "cpp.header_not_utf8",
                    Some(entry.relative_path().to_owned()),
                    "C++ header is not UTF-8",
                );
                continue;
            };
            let extracted = extract_external_declarations(
                artifact.path(),
                Path::new(entry.relative_path()),
                source,
                CppExternalDeclarationLimits {
                    max_records: limits.max_records.saturating_sub(
                        extracted_types
                            .len()
                            .saturating_add(extracted_members.len()),
                    ),
                },
            );
            partial |= extracted.completeness == CppExternalDeclarationCompleteness::Partial;
            if extracted.syntax_complete {
                syntax_complete_headers.insert(PathBuf::from(entry.relative_path()));
            }
            for diagnostic in extracted.diagnostics {
                if diagnostic.code == "cpp.external.formal_roles_unavailable" {
                    formal_roles_warned_headers.insert(PathBuf::from(entry.relative_path()));
                }
                diagnostics.warning(
                    diagnostic.code,
                    Some(entry.relative_path().to_owned()),
                    diagnostic.message,
                );
            }
            extracted_types.extend(extracted.types);
            extracted_members.extend(extracted.members);
            if extracted_types
                .len()
                .saturating_add(extracted_members.len())
                >= limits.max_records
            {
                partial = true;
                diagnostics.warning(
                    "cpp.external.record_limit",
                    Some(entry.relative_path().to_owned()),
                    format!(
                        "C++ header source set reached the declaration record limit {}",
                        limits.max_records
                    ),
                );
                break;
            }
        }

        // A partial pack alone does not revoke a same-header sibling's
        // callable-family closure. Revoke that header before any member is
        // emitted, even when the unavailable declaration comes later.
        for member in &extracted_members {
            if member.kind != CppExternalMemberKind::Function || member.parameter_types.is_some() {
                continue;
            }
            partial = true;
            syntax_complete_headers.remove(&member.source_path);
            if formal_roles_warned_headers.insert(member.source_path.clone()) {
                diagnostics.warning(
                    "cpp.external.formal_roles_unavailable",
                    Some(stable_path(&member.source_path)),
                    format!(
                        "external header `{}` has unavailable formal roles for `{}`",
                        member.source_path.display(),
                        member.qualified_name
                    ),
                );
            }
        }

        let member_owner_sources = extracted_members
            .iter()
            .filter_map(|member| {
                member
                    .owner
                    .as_ref()
                    .map(|owner| (owner.name().to_owned(), member.source_path.clone()))
            })
            .collect::<brokk_bifrost_core::hash::HashSet<_>>();
        extracted_types.sort_by(|left, right| {
            left.name.cmp(&right.name).then_with(|| {
                member_owner_sources
                    .contains(&(right.name.clone(), right.source_path.clone()))
                    .cmp(
                        &member_owner_sources
                            .contains(&(left.name.clone(), left.source_path.clone())),
                    )
            })
        });
        extracted_types.dedup_by(|left, right| left.name == right.name);
        let basic_string_type_parameters = extracted_types
            .iter()
            .filter_map(|record| {
                (record.kind == CppExternalTypeKind::Class)
                    .then(|| {
                        exact_basic_string_template_parameters(
                            &record.name,
                            record.template_metadata.as_ref(),
                        )
                    })
                    .flatten()
                    .map(|parameters| (record.name.clone(), parameters))
            })
            .collect::<HashMap<_, _>>();
        let mut constructor_candidates =
            HashMap::<(String, BasicStringConstructorRole), Vec<usize>>::default();
        let mut assignment_candidates =
            HashMap::<(String, BasicStringAssignmentRole), Vec<usize>>::default();
        for (index, member) in extracted_members.iter().enumerate() {
            for (owner_name, parameters) in &basic_string_type_parameters {
                if let Some(role) = basic_string_constructor_role(owner_name, parameters, member) {
                    constructor_candidates
                        .entry((owner_name.clone(), role))
                        .or_default()
                        .push(index);
                }
                if let Some(role) = basic_string_assignment_role(owner_name, member) {
                    assignment_candidates
                        .entry((owner_name.clone(), role))
                        .or_default()
                        .push(index);
                }
            }
        }
        // An explicitly written operation keeps the role on every declaration
        // that performs it: two overloads of `append` are two declarations of
        // one operation, not competing answers. The consumer requires every
        // same-name, same-arity member to agree before it binds one, which is
        // the uniqueness that matters when the source names the member.
        let explicit_roles_by_index = extracted_members
            .iter()
            .enumerate()
            .filter_map(|(index, member)| {
                basic_string_type_parameters
                    .iter()
                    .find_map(|(owner_name, parameters)| {
                        basic_string_explicit_role(owner_name, parameters, member)
                    })
                    .or_else(|| canonical_expiring_cast_role(member))
                    .map(|role| (index, role))
            })
            .collect::<HashMap<_, _>>();
        let unique_constructor_roles = constructor_candidates
            .into_iter()
            .filter_map(|((owner, role), indices)| {
                (indices.len() == 1).then_some((indices[0], owner, role))
            })
            .collect::<Vec<_>>();
        let unique_constructor_roles_by_index = unique_constructor_roles
            .iter()
            .map(|(index, _, role)| (*index, *role))
            .collect::<HashMap<_, _>>();
        let unique_assignment_roles_by_index = assignment_candidates
            .into_iter()
            .filter_map(|((_, role), indices)| (indices.len() == 1).then_some((indices[0], role)))
            .collect::<HashMap<_, _>>();
        let type_ids = extracted_types
            .iter()
            .map(|record| {
                (
                    record.name.clone(),
                    type_declaration_id(TypeIdentity {
                        ecosystem: "cpp-headers",
                        name: &record.name,
                    }),
                )
            })
            .collect::<HashMap<_, _>>();
        let basic_string_type_id = basic_string_type_parameters
            .contains_key("std.basic_string")
            .then(|| type_ids.get("std.basic_string"))
            .flatten()
            .map(String::as_str);
        let mut types = extracted_types
            .into_iter()
            .map(|record| TypeFact {
                type_parameter_kinds: Vec::new(),
                alias_target: None,
                tuple_fields: None,
                implemented_traits_complete: false,
                generic_trait_impls_complete: false,
                jvm_inventory: None,
                jvm_hierarchy_only: None,
                type_parameter_defaults: Vec::new(),
                implemented_traits: Vec::new(),
                generic_trait_impls: Vec::new(),
                runtime_bases: None,
                ambient_use: None,
                id: type_ids[&record.name].clone(),
                name: record.name.clone(),
                type_kind: match record.kind {
                    CppExternalTypeKind::Class => TypeKind::Class,
                    CppExternalTypeKind::Namespace => TypeKind::Module,
                    CppExternalTypeKind::TypeAlias => TypeKind::TypeAlias,
                },
                visibility: match record.visibility {
                    CppExternalVisibility::Public => Visibility::Public,
                    CppExternalVisibility::Protected => Visibility::Protected,
                    CppExternalVisibility::Private => Visibility::Private,
                },
                is_abstract: false,
                is_final: None,
                is_sealed: false,
                callable_surface_complete: false,
                has_explicit_type_terms: false,
                type_parameters: basic_string_type_parameters
                    .get(&record.name)
                    .cloned()
                    .unwrap_or_default(),
                type_parameter_constraints: Vec::new(),
                enclosing_type_parameters: Vec::new(),
                declaration_type_parameter_bounds: None,
                underlying_type: record
                    .underlying_type
                    .as_ref()
                    .and_then(|identity| pack_alias_type_ref(identity, basic_string_type_id))
                    .map(|target| StructuredTypeExpression {
                        display: "structured C++ alias target".to_owned(),
                        referenced_types: vec![target],
                    }),
                value_semantics: None,
                embedded_types: Vec::new(),
                hierarchy: record
                    .direct_bases
                    .into_iter()
                    .map(|name| HierarchyFact {
                        hierarchy_kind: HierarchyKind::Extends,
                        target: TypeRef::named(name),
                        declaration_ordinal: None,
                    })
                    .collect(),
                aliases: (record.source_name != record.name)
                    .then_some(record.source_name)
                    .into_iter()
                    .collect(),
                extension_surfaces: Vec::new(),
                rust_stability: None,
                guard: None,
                locator: Locator::Artifact {
                    path: stable_path(&record.source_path),
                    symbol: record.name,
                },
            })
            .collect::<Vec<_>>();

        let mut members = Vec::new();
        let mut header_modules = HashMap::<String, TypeFact>::default();
        let mut emitted_constructor_ids =
            HashMap::<(String, BasicStringConstructorRole), String>::default();
        for (record_index, record) in extracted_members.into_iter().enumerate() {
            // A namespace or class owns every scoped declaration. A file-scope
            // declaration -- a C function such as `connect`, a global object, a
            // macro -- has no such owner, and the header that declares it is
            // the one structured owner it has (#3535).
            let (owner_name, owner_id) = match record.owner.as_ref() {
                Some(owner) => {
                    let Some(owner_id) = type_ids.get(owner.name()) else {
                        partial = true;
                        diagnostics.warning(
                            "cpp.member_owner_missing",
                            Some(stable_path(&record.source_path)),
                            format!(
                                "C++ member `{}` has no emitted owner",
                                record.qualified_name
                            ),
                        );
                        continue;
                    };
                    (Some(owner.name()), owner_id.clone())
                }
                None => {
                    let header = stable_path(&record.source_path);
                    let module = dependency
                        .evidence
                        .package
                        .as_ref()
                        .and_then(|package| header_module_fact(&package.name, &header));
                    let Some(module) = module else {
                        partial = true;
                        diagnostics.warning(
                            "cpp.member_owner_unavailable",
                            Some(header),
                            format!(
                                "C++ declaration `{}` has no header module owner",
                                record.qualified_name
                            ),
                        );
                        continue;
                    };
                    let owner_id = module.id.clone();
                    header_modules.entry(header).or_insert(module);
                    (None, owner_id)
                }
            };
            // No structured parameter list means there is no canonical
            // function identity or signature to publish, including arity zero.
            if record.kind == CppExternalMemberKind::Function && record.parameter_types.is_none() {
                continue;
            }
            let parameters = record
                .parameter_types
                .unwrap_or_default()
                .into_iter()
                .map(|parameter| match parameter {
                    CppParameterType::Structured(identity) => {
                        (pack_type_ref(&identity).unwrap_or_else(unknown_type), false)
                    }
                    CppParameterType::Ellipsis => (unknown_type(), true),
                    CppParameterType::Unstructured => (unknown_type(), false),
                })
                .collect::<Vec<_>>();
            let parameter_names = record
                .parameter_names
                .unwrap_or_else(|| vec![None; parameters.len()]);
            debug_assert_eq!(
                parameter_names.len(),
                parameters.len(),
                "external declaration parameter names and types must stay positional"
            );
            let callable_arity = record.callable_arity;
            let parameter_types = parameters
                .iter()
                .map(|(r#type, _)| r#type.clone())
                .collect::<Vec<_>>();
            let parameter_variadics = parameters
                .iter()
                .map(|(_, variadic)| *variadic)
                .collect::<Vec<_>>();
            let return_type = record.return_type.as_ref().and_then(pack_type_ref);
            let constructor_role = unique_constructor_roles_by_index
                .get(&record_index)
                .copied();
            let assignment_role = unique_assignment_roles_by_index.get(&record_index).copied();
            let is_basic_string_constructor = owner_name
                .is_some_and(|owner| basic_string_type_parameters.contains_key(owner))
                && record.name == "basic_string";
            let file_scope = owner_name.is_none();
            let member_kind = match record.kind {
                CppExternalMemberKind::Function
                    if record.is_constructor || is_basic_string_constructor =>
                {
                    MemberKind::Constructor
                }
                CppExternalMemberKind::Function if file_scope => MemberKind::Function,
                CppExternalMemberKind::Function => MemberKind::Method,
                CppExternalMemberKind::Field => MemberKind::Field,
                CppExternalMemberKind::Macro => MemberKind::Macro,
            };
            let id = member_declaration_id(MemberIdentity {
                owner_id: &owner_id,
                kind: member_kind,
                is_static: file_scope,
                parameter_arity: parameter_types.len(),
                name: &record.name,
                generic_arity: 0,
                parameter_types: &parameter_types,
                parameter_variadics: &parameter_variadics,
                extension_receiver: None,
                method_type_parameters: &[],
                type_parameter_bounds: &[],
                return_type: return_type.as_ref(),
            });
            let signature = (record.kind == CppExternalMemberKind::Function).then(|| Signature {
                bounds: None,
                type_parameters: Vec::new(),
                parameters: parameters
                    .into_iter()
                    .enumerate()
                    .map(|(index, (r#type, variadic))| Parameter {
                        name: parameter_names.get(index).cloned().flatten(),
                        r#type,
                        optional: !variadic
                            && callable_arity.is_some_and(|arity| {
                                index >= arity.required() && index < arity.total()
                            }),
                        variadic,
                        // C and C++ bind every argument by position.
                        role: None,
                        passing_mode: ParameterPassingMode::PositionalOnly,
                    })
                    .collect(),
                returns: return_type,
            });
            // Every declaration of one name a header writes is extracted when
            // the header parsed without recovery, so its file-scope family is
            // whole even when conditional compilation leaves the pack partial:
            // every branch is extracted, and a same-named macro is published
            // beside the function, where it competes for the call.
            let callable_family_complete = file_scope
                && record.kind == CppExternalMemberKind::Function
                && !parameter_variadics.iter().any(|variadic| *variadic)
                && syntax_complete_headers.contains(&record.source_path);
            members.push(MemberFact {
                target_independent: None,
                inherent_impl_self_arguments: None,
                inherent_impl_bounds: None,
                implemented_trait: None,
                self_form: None,
                non_overridable: None,
                ambient_use: None,
                value_type: None,
                proxied_type: None,
                id: id.clone(),
                owner: owner_id,
                name: record.name,
                member_kind,
                visibility: match record.visibility {
                    CppExternalVisibility::Public => Visibility::Public,
                    CppExternalVisibility::Protected => Visibility::Protected,
                    CppExternalVisibility::Private => Visibility::Private,
                },
                is_static: file_scope,
                is_abstract: false,
                is_virtual: false,
                implicit_operation: constructor_role
                    .map(BasicStringConstructorRole::operation)
                    .or_else(|| assignment_role.map(BasicStringAssignmentRole::operation)),
                explicit_operation: explicit_roles_by_index.get(&record_index).copied(),
                callable_family_complete,
                exact_return_classes: Vec::new(),
                signature,
                receiver: (!file_scope).then_some(ReceiverFact { pointer: false }),
                extension_receiver: None,
                extension_receiver_constraints: Vec::new(),
                aliases: Vec::new(),
                rust_stability: None,
                guard: None,
                locator: Locator::Artifact {
                    path: stable_path(&record.source_path),
                    symbol: record.qualified_name,
                },
            });
            if let Some(role) = constructor_role {
                let owner_name =
                    owner_name.expect("a basic_string constructor role requires its class owner");
                emitted_constructor_ids.insert((owner_name.to_owned(), role), id.clone());
            }
        }
        members.sort_by(|left, right| left.id.cmp(&right.id));
        members.dedup_by(|left, right| left.id == right.id);
        let mut header_modules = header_modules.into_values().collect::<Vec<_>>();
        header_modules.sort_by(|left, right| left.id.cmp(&right.id));
        types.extend(header_modules);

        for type_fact in &mut types {
            let Some(parameters) = basic_string_type_parameters.get(&type_fact.name) else {
                continue;
            };
            type_fact.type_parameters = parameters.clone();
            let copy_member = emitted_constructor_ids
                .get(&(type_fact.name.clone(), BasicStringConstructorRole::Copy))
                .cloned();
            let move_member = emitted_constructor_ids
                .contains_key(&(type_fact.name.clone(), BasicStringConstructorRole::Move));
            if copy_member.is_some() || move_member {
                type_fact.value_semantics = Some(TypeValueSemantics {
                    copy: copy_member.map(|member| TypeCopySemantics::ViaMember { member }),
                    move_semantics: move_member.then_some(TypeMoveSemantics::Invalidating),
                    drop_glue: None,
                    drop_effects: None,
                    drop_review: None,
                    interior_mutability: None,
                    storage_exclusivity: None,
                });
            }
        }

        let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
        let completeness =
            if partial || !diagnostics.is_empty() || suppressed_diagnostics.total() != 0 {
                Completeness::Partial
            } else {
                Completeness::Complete
            };
        let selector = dependency
            .evidence
            .package
            .as_ref()
            .map(|coordinate| NameSelector {
                name: coordinate.name.clone(),
                version: coordinate
                    .version
                    .as_ref()
                    .map(|version| format!("={version}")),
            });
        DependencyPackProduction {
            loss_report: Default::default(),
            pack: Some(AuthoredSemanticModelPack {
                extraction: Some(brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtraction::source_set(brokk_bifrost_analysis::analyzer::semantic_model::ArtifactExtractionKind::CppHeaderSourceSet, artifact.sha256())),
schema_version:
                    brokk_bifrost_analysis::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION,
                pack_id: "bifrost.external.cpp-headers".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                producer: self.producer(),
                language: "cpp".to_owned(),
                ecosystem: "cpp-headers".to_owned(),
                compatibility: Compatibility {
                    bifrost: None,
                    toolchains: Vec::new(),
                },
                provenance: Provenance { rust_artifact_approximation: None,
                    source: format!("exact local C++ headers sha256:{}", artifact.sha256()),
                    revision: None,
                },
                license: "NOASSERTION".to_owned(),
                completeness,
                safety: Safety {
                    generated_code_only: false,
                    review_required: false,
                },
                carried_sources: Vec::new(),
                cpp_portability: None,
                python_correspondence: None,
                rust_external_reexports: Vec::new(),
        rust_external_reexports_truncated: false,
        rust_external_reexports_glob_incomplete: false,
                shards: vec![AuthoredShard {
                    id: "declarations.external".to_owned(),
                    activation: vec![ActivationSelector {
production_input_digest: None,
                        package: selector,
                        module: None,
                        toolchain: None,
                        targets: Vec::new(),
                        configurations: Vec::new(),
                        artifact_sha256: Some(artifact.sha256().to_owned()),
                    }],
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
                    macro_effects: None,
                }],
            }),
            diagnostics,
            suppressed_diagnostics,
        }
    }
}

pub fn resolve_cpp_semantic_pack_dependencies(
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
) -> DependencyDiscoveryOutcome {
    use brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads;

    // Include probing is host I/O and does not yet report every attempted path.
    refuse_external_discovery_reads();
    let contexts = CppCompileContexts::load(project);
    let mut dependencies = Vec::new();
    let mut diagnostics = BoundedDependencyDiagnostics::new(limits);
    let files = match project.analyzable_files(Language::Cpp) {
        Ok(files) => files,
        Err(error) => {
            diagnostics.push(header_discovery_failed(
                None,
                format!("cannot list C++ source files: {error}"),
            ));
            let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
            return DependencyDiscoveryOutcome {
                incomplete_reason: None,
                dependencies,
                diagnostics,
                suppressed_diagnostics,
                complete: false,
                cancelled: false,
                profile: DependencyDiscoveryProfile {
                    metadata_inputs_considered: 1,
                    dependencies_resolved: 0,
                    informational_evidence: Vec::new(),
                },
            };
        }
    };
    let coverage = contexts.missing_workspace_sources(project.root(), &files);
    let informational_evidence = (coverage.missing_workspace_source_count() > 0)
        .then(
            || DependencyDiscoveryInformationalEvidence::CppMissingWorkspaceSources {
                count: coverage.missing_workspace_source_count(),
                sample: coverage.missing_workspace_source_sample().to_vec(),
            },
        )
        .into_iter()
        .collect::<Vec<_>>();
    let header_sets = match discover_reachable_header_sets(
        project,
        &contexts,
        files,
        limits,
        cancellation,
        &mut diagnostics,
    ) {
        Ok(header_sets) => header_sets,
        Err(HeaderDiscoveryError::Cancelled) => {
            let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
            return DependencyDiscoveryOutcome {
                incomplete_reason: None,
                dependencies,
                diagnostics,
                suppressed_diagnostics,
                complete: false,
                cancelled: true,
                profile: DependencyDiscoveryProfile {
                    metadata_inputs_considered: 1,
                    dependencies_resolved: 0,
                    informational_evidence,
                },
            };
        }
        Err(HeaderDiscoveryError::Failed(message)) => {
            diagnostics.push(header_discovery_failed(None, message));
            Vec::new()
        }
    };
    let dependency_limit_hit = header_sets.len() > limits.max_dependencies;
    let undiscovered_dependencies = header_sets.len().saturating_sub(limits.max_dependencies);
    for (root, paths) in header_sets.into_iter().take(limits.max_dependencies) {
        let name = root_dependency_name(&root);
        dependencies.push(ResolvedDependency {
            id: name.clone(),
            evidence: SemanticModelActivationEvidence {
                authored_block: None,
                language: "cpp".to_owned(),
                ecosystem: "cpp-headers".to_owned(),
                package: Some(CatalogCoordinate {
                    name,
                    version: None,
                }),
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            },
            provenance: Vec::new(),
            artifacts: vec![ResolvedDependencyArtifact::source_set(
                DependencyArtifactRole::Declarations,
                ExternalArtifactKind::CppHeaderSourceSet,
                root,
                paths,
            )],
            scope: DependencyScope::Unknown,
            declared_by: None,
        });
    }
    if dependency_limit_hit {
        diagnostics.push(DependencyPackDiagnostic::new(
            DependencyPackDiagnosticFields {
                severity: DependencyPackDiagnosticSeverity::Error,
                code: "limit.dependencies".to_owned(),
                dependency_id: None,
                location: None,
                message: format!(
                    "C++ header discovery exceeded dependency limit {}",
                    limits.max_dependencies
                ),
            },
        ));
    }
    let (diagnostics, mut suppressed_diagnostics) = diagnostics.finish();
    // Dependencies dropped by the dependency limit are not diagnostics. They
    // join the non-error bucket so `errors` stays an exact count of dropped
    // error-severity diagnostics.
    suppressed_diagnostics.warnings = suppressed_diagnostics
        .warnings
        .saturating_add(undiscovered_dependencies);
    DependencyDiscoveryOutcome {
        incomplete_reason: None,
        profile: DependencyDiscoveryProfile {
            metadata_inputs_considered: 1,
            dependencies_resolved: dependencies.len(),
            informational_evidence,
        },
        complete: diagnostics.is_empty() && suppressed_diagnostics.total() == 0,
        dependencies,
        diagnostics,
        suppressed_diagnostics,
        cancelled: false,
    }
}

fn root_dependency_name(root: &Path) -> String {
    let identity = lower_hex_string(&sha256_bytes(root.to_string_lossy().as_bytes()));
    format!("cpp-include-root-{identity}")
}

fn discover_reachable_header_sets(
    project: &dyn Project,
    contexts: &CppCompileContexts,
    files: std::collections::BTreeSet<ProjectFile>,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut BoundedDependencyDiagnostics,
) -> Result<Vec<(PathBuf, Vec<PathBuf>)>, HeaderDiscoveryError> {
    if brokk_bifrost_analysis::analyzer::dependency_support::host_external_root(project).is_none() {
        brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
        return Err(HeaderDiscoveryError::Failed(
            "external host root unavailable".to_owned(),
        ));
    }
    // A literal include reaches an external root only through the compile
    // contexts of the translation unit that spells it: with no entry naming
    // that source, `resolve_external_include` answers `MissingCompileContext`
    // and the traversal below drops the pair. That is the resolution rule, not
    // a shortcut around one. Quoted includes additionally carry the absolute
    // path of the file that spells them so the including-file directory is
    // checked before compiler search roots at every depth. So the only sources
    // worth reading are the ones the database names.
    //
    // Reading and parsing all of them instead was serial startup latency
    // scaling with the workspace rather than with the header sets found: on
    // Godot, which ships no `compile_commands.json` at all, it read and parsed
    // 8,233 files in 31.5 seconds to discover nothing. Keep the span: it is
    // the only place that separates this cost from header-closure traversal.
    let workspace_file_count = files.len();
    let compiled_sources = files
        .into_iter()
        .filter(|file| !contexts.contexts_for(file).is_empty())
        .collect::<Vec<_>>();
    let mut pending = Vec::new();
    {
        let _scope = brokk_bifrost_core::profiling::scope_with(|| {
            format!(
                "cpp_headers.scan_workspace_sources[{} of {workspace_file_count} files]",
                compiled_sources.len()
            )
        });
        for file in compiled_sources {
            let source = match project
                .read_source(&file)
                .and_then(|source| reject_nul_source(source.as_bytes()).map(|()| source))
            {
                Ok(source) => source,
                Err(error) => {
                    diagnostics.push(header_discovery_failed(
                        Some(file.rel_path()),
                        format!("cannot read C++ source: {error}"),
                    ));
                    continue;
                }
            };
            pending.extend(
                external_include_paths(&source)
                    .into_iter()
                    .map(|(include, quoted)| (file.clone(), file.abs_path(), include, quoted)),
            );
        }
    }
    let mut paths_by_root: HashMap<PathBuf, brokk_bifrost_core::hash::HashSet<PathBuf>> =
        HashMap::default();
    let mut visited = brokk_bifrost_core::hash::HashSet::default();
    let mut bytes_read = 0u64;
    while let Some((source_file, including_file, include, quoted)) = pending.pop() {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(HeaderDiscoveryError::Cancelled);
        }
        let CppExternalIncludeResolution::Declared { root, header } =
            contexts.resolve_external_include(&source_file, &including_file, &include, quoted)
        else {
            continue;
        };
        if !visited.insert(header.clone()) {
            continue;
        }
        let relative = header
            .strip_prefix(&root)
            .expect("compile-context containment keeps headers below their root")
            .to_path_buf();
        if relative.components().count() > limits.max_source_path_depth {
            return Err(HeaderDiscoveryError::Failed(format!(
                "C++ header source set exceeded path-depth limit {}",
                limits.max_source_path_depth
            )));
        }
        // Read before recording: a header this run could not read is not a
        // member of the source set it publishes, so the artifact a producer
        // later materializes names no path that already failed here.
        let (source, raw_bytes) = match read_external_header(project, &header) {
            Ok(source) => source,
            Err(error) => {
                diagnostics.push(header_discovery_failed(
                    Some(&header),
                    format!("cannot read external C++ header: {error}"),
                ));
                continue;
            }
        };
        let root_paths = paths_by_root.entry(root).or_default();
        root_paths.insert(relative);
        if root_paths.len() > limits.max_source_files_per_artifact {
            return Err(HeaderDiscoveryError::Failed(format!(
                "C++ header source set exceeded file limit {}",
                limits.max_source_files_per_artifact
            )));
        }
        bytes_read = bytes_read.saturating_add(raw_bytes as u64);
        if bytes_read > limits.max_total_artifact_bytes {
            return Err(HeaderDiscoveryError::Failed(format!(
                "C++ header discovery exceeded byte limit {}",
                limits.max_total_artifact_bytes
            )));
        }
        pending.extend(
            external_include_paths(&source)
                .into_iter()
                .map(|(include, quoted)| (source_file.clone(), header.clone(), include, quoted)),
        );
    }
    let mut sets = paths_by_root
        .into_iter()
        .map(|(root, paths)| {
            let mut paths = paths.into_iter().collect::<Vec<_>>();
            paths.sort();
            (root, paths)
        })
        .collect::<Vec<_>>();
    sets.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(sets)
}

fn read_external_header(project: &dyn Project, path: &Path) -> std::io::Result<(String, usize)> {
    if brokk_bifrost_analysis::analyzer::dependency_support::host_external_root(project).is_none() {
        brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads();
        return Err(std::io::Error::other("external host root unavailable"));
    }
    let bytes = std::fs::read(path)?;
    brokk_bifrost_analysis::analyzer::dependency_support::report_external_discovery_read(
        brokk_bifrost_analysis::analyzer::semantic_model::ExternalDiscoveryRead::file(path, &bytes),
    );
    let raw_bytes = bytes.len();
    reject_nul_source(&bytes)?;
    decode_source_bytes(bytes).map(|source| (source, raw_bytes))
}

/// C++ declares no NUL payload kinds, so no source admission can prove a
/// NUL-bearing named source or header is text; discovery treats it as binary.
fn reject_nul_source(bytes: &[u8]) -> std::io::Result<()> {
    if bytes.contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            BinarySourceRejection,
        ));
    }
    Ok(())
}

fn header_discovery_failed(
    location: Option<&Path>,
    message: impl Into<String>,
) -> DependencyPackDiagnostic {
    DependencyPackDiagnostic::new(DependencyPackDiagnosticFields {
        severity: DependencyPackDiagnosticSeverity::Error,
        code: "cpp.header_discovery_failed".to_owned(),
        dependency_id: None,
        location: location.map(|path| path.to_string_lossy().into_owned()),
        message: message.into(),
    })
}

enum HeaderDiscoveryError {
    Cancelled,
    Failed(String),
}

/// The pack type reference for a type the header extractor could not reduce to
/// a structured identity, and for a `...` pack, which has no type at all.
///
/// An unbounded wildcard is the model's own way to say "some type": it keeps
/// the parameter's position, and therefore the callable's arity and identity,
/// without inventing a type name that no declaration spells.
fn unknown_type() -> TypeRef {
    TypeRef::Wildcard {
        variance: WildcardVariance::Any,
        bound: None,
    }
}

/// Translate a parser-derived structured type into a pack type reference.
///
/// The two models line up node for node except in one place: C++ cv-qualifiers
/// are not part of either model, so `const T&` is published as a reference to
/// `T`, exactly as the rustdoc producer publishes `&mut T` and the C# producer
/// publishes an `in` parameter. A nominal name is published as the path the
/// declaration writes, joined by `.` like every other name in a pack; the
/// structured name's lexical scope is deliberately not folded in, because a
/// pack name asserts an identity and prefixing an enclosing scope onto an
/// unqualified spelling would assert one the header never proved.
fn pack_type_ref(identity: &StructuredTypeIdentity) -> Option<TypeRef> {
    enum Work {
        Visit(StructuredTypeNodeId),
        Pointer,
        LvalueReference,
        RvalueReference,
        Array,
        Slice,
        Map,
        Generic { argument_count: usize },
    }

    // A structured arena may share one child among several parents, while a
    // pack type reference is a tree. Expanding sharing is bounded work here
    // rather than unbounded materialization: a type past the bound is reported
    // as unknown instead of being expanded.
    const MAX_TRANSLATION_STEPS: usize = 8_192;

    let mut work = vec![Work::Visit(identity.root_id())];
    let mut values: Vec<TypeRef> = Vec::new();
    let mut steps = 0usize;
    while let Some(next) = work.pop() {
        steps += 1;
        if steps > MAX_TRANSLATION_STEPS {
            return None;
        }
        match next {
            Work::Visit(id) => match identity.view(id)? {
                StructuredTypeNodeView::Named(name) => {
                    let name = name.path().join(".");
                    debug_assert!(
                        !name.is_empty() && !name.chars().any(char::is_whitespace),
                        "structured type name components are parser identifiers: {name:?}"
                    );
                    values.push(TypeRef::named(name));
                }
                StructuredTypeNodeView::Pointer(inner) => {
                    work.push(Work::Pointer);
                    work.push(Work::Visit(inner));
                }
                StructuredTypeNodeView::Reference(inner) => {
                    work.push(Work::LvalueReference);
                    work.push(Work::Visit(inner));
                }
                StructuredTypeNodeView::RvalueReference(inner) => {
                    work.push(Work::RvalueReference);
                    work.push(Work::Visit(inner));
                }
                // Go's empty-interface leaf has no C++ semantic-pack
                // counterpart. Keep this translator exact and fail closed.
                StructuredTypeNodeView::EmptyInterface => return None,
                StructuredTypeNodeView::Array(inner) => {
                    work.push(Work::Array);
                    work.push(Work::Visit(inner));
                }
                StructuredTypeNodeView::Slice(inner) => {
                    work.push(Work::Slice);
                    work.push(Work::Visit(inner));
                }
                StructuredTypeNodeView::Map { key, value } => {
                    work.push(Work::Map);
                    work.push(Work::Visit(value));
                    work.push(Work::Visit(key));
                }
                StructuredTypeNodeView::Generic { base, arguments } => {
                    work.push(Work::Generic {
                        argument_count: arguments.len(),
                    });
                    for argument in arguments.iter().rev() {
                        work.push(Work::Visit(*argument));
                    }
                    work.push(Work::Visit(base));
                }
            },
            Work::Pointer => {
                let element = Box::new(values.pop()?);
                values.push(TypeRef::Pointer { element });
            }
            Work::LvalueReference => {
                let element = Box::new(values.pop()?);
                values.push(TypeRef::ByRef {
                    element,
                    reference_kind: TypeRefReferenceKind::Lvalue,
                });
            }
            Work::RvalueReference => {
                let element = Box::new(values.pop()?);
                values.push(TypeRef::ByRef {
                    element,
                    reference_kind: TypeRefReferenceKind::Rvalue,
                });
            }
            Work::Array => {
                let element = Box::new(values.pop()?);
                values.push(TypeRef::Array { element });
            }
            Work::Slice => {
                let element = Box::new(values.pop()?);
                values.push(TypeRef::Slice { element });
            }
            Work::Map => {
                let value = Box::new(values.pop()?);
                let key = Box::new(values.pop()?);
                values.push(TypeRef::Map { key, value });
            }
            Work::Generic { argument_count } => {
                let start = values.len().checked_sub(argument_count)?;
                let arguments = values.split_off(start);
                let TypeRef::Named { name, nullable, .. } = values.pop()? else {
                    // Only a nominal type can carry pack type arguments.
                    return None;
                };
                values.push(TypeRef::Named {
                    name,
                    arguments,
                    nullable,
                });
            }
        }
    }
    (values.len() == 1).then(|| values.pop()).flatten()
}

/// Translate an alias target while retaining the declaration identity of the
/// canonical C++ standard-library `basic_string` primary.
///
/// `pack_type_ref` deliberately publishes nominal names because most external
/// references cannot be proven to name one of the declarations in this source
/// set. An alias target is different only when the parser-derived structured
/// identity proves that its base is the canonical `std::basic_string` name and
/// the extracted source set contains the exact, reviewed primary declaration.
/// In that case, using `TypeRef::Declared` lets consumers follow the alias to
/// the generated declaration without matching a rendered spelling. All other
/// targets retain the ordinary named reference (or remain unknown when their
/// structured shape cannot be translated).
fn pack_alias_type_ref(
    identity: &StructuredTypeIdentity,
    basic_string_id: Option<&str>,
) -> Option<TypeRef> {
    let packed = pack_type_ref(identity)?;
    let Some(basic_string_id) = basic_string_id else {
        return Some(packed);
    };
    let base = match identity.view(identity.root_id())? {
        StructuredTypeNodeView::Named(_) => identity.root_id(),
        StructuredTypeNodeView::Generic { base, .. } => base,
        _ => return Some(packed),
    };
    let Some(StructuredTypeNodeView::Named(name)) = identity.view(base) else {
        return Some(packed);
    };
    if !is_canonical_basic_string_name(name) {
        return Some(packed);
    }
    let TypeRef::Named {
        arguments,
        nullable,
        ..
    } = packed
    else {
        return Some(packed);
    };
    Some(TypeRef::Declared {
        id: basic_string_id.to_owned(),
        arguments,
        nullable,
    })
}

/// Whether a parser-derived name resolves to the canonical `std::basic_string`
/// declaration at the alias's lexical site.
///
/// The unqualified form is accepted only from the `std` namespace captured by
/// the extractor. The qualified form must be rooted at the global namespace;
/// a same-named type in another lexical scope therefore remains a `Named`
/// reference instead of acquiring a declaration id by display-name matching.
fn is_canonical_basic_string_name(
    name: &brokk_bifrost_core::analyzer::model::StructuredTypeName,
) -> bool {
    if name.path() == ["std", "basic_string"] {
        // A qualified spelling without a leading `::` is still accepted at
        // global scope: there is no enclosing namespace in which a shadowing
        // `std` declaration could be found. Nested scopes are intentionally
        // declined because this producer has no resolver for qualified-name
        // shadowing.
        return name.lexical_scope().is_empty();
    }
    name.lexical_scope() == ["std"] && name.path() == ["basic_string"]
}

fn stable_path(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(value) => value.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    fn complete_symbols(
        overlay: &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    ) -> Vec<std::sync::Arc<brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol>>
    {
        let (symbols, complete) = overlay.symbols();
        assert!(complete, "test requires complete symbol enumeration");
        symbols
    }

    use brokk_bifrost_analysis::analyzer::semantic_model::compiler;

    use crate::analyzer::cpp::external::*;

    use brokk_bifrost_analysis::analyzer::semantic::CallableTarget;

    use brokk_bifrost_analysis::analyzer::semantic::CallableTargetResolution;

    use brokk_bifrost_analysis::analyzer::semantic::ids::DeclarationSegmentKind;

    use brokk_bifrost_analysis::analyzer::semantic::ProcedureSemantics;

    use brokk_bifrost_analysis::analyzer::semantic::SemanticArtifact;

    use brokk_bifrost_analysis::analyzer::semantic::SemanticBudget;

    use brokk_bifrost_analysis::analyzer::semantic::SemanticCapability;

    use brokk_bifrost_analysis::analyzer::semantic::SemanticEffect;

    use brokk_bifrost_analysis::analyzer::semantic::SemanticGap;

    use brokk_bifrost_analysis::analyzer::semantic::SemanticGapImpact;

    use brokk_bifrost_analysis::analyzer::semantic::provider::SemanticOutcome;

    use brokk_bifrost_analysis::analyzer::semantic::provider::SemanticRequest;

    use brokk_bifrost_analysis::analyzer::semantic::TransferKind;

    use brokk_bifrost_analysis::analyzer::semantic::TransferOperation;

    use brokk_bifrost_analysis::analyzer::semantic::ValueFlowKind;

    use brokk_bifrost_analysis::analyzer::semantic::ValueId;

    use compiler::CompilerOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryEvidence;

    use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredPayload;

    use brokk_bifrost_analysis::analyzer::semantic_model::CatalogOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::ResolvedDependencyArtifactInput;

    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationControl;

    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRequest;

    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelControlAction;

    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelControlScope;

    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelPackSelector;

    use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelRuntimeLimits;

    use brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelRuntimeOutcome;

    use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;

    use compiler::compile_pack;

    use producer::read_exact_source_set;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::TraceCandidateRef;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::trace::resolve_definition_batch_with_trace;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_analysis::analyzer::workspace::DependencyPackEcosystem;

    use brokk_bifrost_analysis::analyzer::workspace::DependencyPackWorkspaceContext;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::project::Project;

    use brokk_bifrost_core::analyzer::project::TestProject;

    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    use brokk_bifrost_analysis::test_support::call_backed_transfer_sites;

    use brokk_bifrost_analysis::test_support::procedure_named as named_procedure;
    use brokk_bifrost_core::analyzer::ProjectFile;
    use brokk_bifrost_core::analyzer::model::CallableArity;
    use brokk_bifrost_core::analyzer::model::CppTemplateParameterMetadata;
    use brokk_bifrost_cpp::external_declarations::CppExternalDeclarationSet;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    fn extract_test_declarations(source: &str) -> CppExternalDeclarationSet {
        let temp = tempfile::tempdir().expect("temp root");
        extract_external_declarations(
            temp.path(),
            Path::new("basic_string"),
            source,
            CppExternalDeclarationLimits::default(),
        )
    }

    fn missing_generated_source_project(header: &str) -> (tempfile::TempDir, TestProject) {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "src/main.cpp")
            .write(format!("#include <{header}>\n"))
            .expect("present source");
        ProjectFile::new(root.clone(), format!("fake/include/{header}"))
            .write("class Widget {};\n")
            .expect("header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(
                serde_json::json!([
                    {
                        "directory": ".",
                        "file": "src/main.cpp",
                        "arguments": ["clang++", "-isystem", "fake/include", "-c", "src/main.cpp"]
                    },
                    {
                        "directory": ".",
                        "file": "generated/widget.cpp",
                        "arguments": ["clang++", "-c", "generated/widget.cpp"]
                    }
                ])
                .to_string(),
            )
            .expect("database");
        (temp, TestProject::new(root, Language::Cpp))
    }

    fn assert_missing_generated_source_evidence(discovery: &DependencyDiscoveryOutcome) {
        assert_eq!(
            &[
                DependencyDiscoveryInformationalEvidence::CppMissingWorkspaceSources {
                    count: 1,
                    sample: vec![PathBuf::from("generated/widget.cpp")],
                }
            ],
            discovery.profile.informational_evidence.as_slice()
        );
    }

    /// How many adjacent `Assignment` then call-backed `Transfer` event pairs
    /// of one transfer kind a procedure publishes.
    ///
    /// The adjacency, the shared source value, and the shared target value are
    /// the contract an identity consumer reads: the transfer overrides the
    /// assignment it follows at the same program point, and its operation
    /// names the exact lowered call occurrence that performs it.
    fn adjacent_call_backed_transfers(procedure: &ProcedureSemantics, kind: TransferKind) -> usize {
        procedure
            .points()
            .iter()
            .flat_map(|point| point.events.windows(2))
            .filter(|events| {
                matches!(
                    (&events[0].effect, &events[1].effect),
                    (
                        SemanticEffect::Assignment { target, value },
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Transfer(transfer),
                            source,
                            target: flow_target,
                        }
                    ) if transfer.kind == kind
                        && matches!(transfer.operation, TransferOperation::CallSite(_))
                        && source == value
                        && flow_target == target
                )
            })
            .count()
    }

    /// One call-backed transfer as a consumer reads it: which exact modeled
    /// operation performed it, and which two distinct value identities it
    /// relates.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct TransferWitness {
        owner: String,
        member: String,
        member_kind: DeclarationSegmentKind,
        source: ValueId,
        target: ValueId,
    }

    /// One call-backed transfer whose operation the source spelled.
    ///
    /// The written call is the witness: it names the member in the source, the
    /// object the operation ran on, and the arguments it was given, while the
    /// transfer names the two value identities. Its dispatch answer stays the
    /// ordinary one, because this model proves which operation runs, not which
    /// body a translation unit links.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct SpelledTransfer {
        source: ValueId,
        target: ValueId,
        receiver: Option<ValueId>,
        arguments: Vec<ValueId>,
    }

    fn spelled_transfers(
        procedure: &ProcedureSemantics,
        kind: TransferKind,
    ) -> Vec<SpelledTransfer> {
        call_backed_transfer_sites(procedure, kind)
            .into_iter()
            .map(|(source, target, call_site)| SpelledTransfer {
                source,
                target,
                receiver: call_site.receiver,
                arguments: call_site
                    .arguments
                    .iter()
                    .map(|argument| argument.value)
                    .collect(),
            })
            .collect()
    }

    /// Read every call-backed transfer of one kind whose call site proves one
    /// exact external declaration.
    ///
    /// This is the shape an *implicit* operation publishes: the source spelled
    /// no call, so the lowering minted one whose target is the declaration the
    /// model selected. An operation the source did spell keeps the ordinary
    /// dispatch answer its own call already had, and is read by
    /// [`spelled_transfers`] instead.
    fn transfer_witnesses(
        procedure: &ProcedureSemantics,
        kind: TransferKind,
    ) -> Vec<TransferWitness> {
        call_backed_transfer_sites(procedure, kind)
            .into_iter()
            .map(|(source, target, call_site)| {
                assert_eq!(
                    Some(target),
                    call_site.result,
                    "the transfer's destination is the call's result object: {call_site:#?}",
                );
                assert_eq!(
                    Some(target),
                    call_site.receiver,
                    "the transfer's destination is the object the operation runs on: {call_site:#?}",
                );
                assert_eq!(
                    vec![source],
                    call_site
                        .arguments
                        .iter()
                        .map(|argument| argument.value)
                        .collect::<Vec<_>>(),
                    "the transfer's origin is the operation's only argument: {call_site:#?}",
                );
                let CallableTargetResolution::Proven(CallableTarget::External(locator)) =
                    &call_site.declared_targets
                else {
                    panic!("an exact modeled transfer proves one external target: {call_site:#?}");
                };
                let [owner, member] = locator.declaration().segments() else {
                    panic!("an exact modeled transfer names an owner and a member: {locator:#?}");
                };
                assert_eq!(DeclarationSegmentKind::Type, owner.kind());
                TransferWitness {
                    owner: owner.name().expect("owner segment is named").to_owned(),
                    member: member.name().expect("member segment is named").to_owned(),
                    member_kind: member.kind(),
                    source,
                    target,
                }
            })
            .collect()
    }

    /// Whether a procedure still declines its by-value return transfer.
    fn retains_return_transfer_gap(procedure: &ProcedureSemantics) -> bool {
        procedure
            .gaps()
            .iter()
            .any(SemanticGap::is_return_transfer_gap)
    }

    fn template_default(base: &str, parameter: &str) -> CppTemplateExpression {
        CppTemplateExpression {
            text: format!("{base}<{parameter}>"),
            term: CppTemplateTerm::Node {
                kind: "template_type".to_owned(),
                children: vec![
                    CppTemplateTerm::Atom {
                        kind: "identifier".to_owned(),
                        text: base.to_owned(),
                    },
                    CppTemplateTerm::Node {
                        kind: "template_argument_list".to_owned(),
                        children: vec![
                            CppTemplateTerm::Atom {
                                kind: "<".to_owned(),
                                text: "<".to_owned(),
                            },
                            CppTemplateTerm::Parameter(parameter.to_owned()),
                            CppTemplateTerm::Atom {
                                kind: ">".to_owned(),
                                text: ">".to_owned(),
                            },
                        ],
                    },
                ],
            },
        }
    }

    fn basic_string_metadata() -> CppTemplateMetadata {
        CppTemplateMetadata {
            primary_name: "basic_string".to_owned(),
            primary_fq_name: "std.basic_string".to_owned(),
            parameters: vec![
                CppTemplateParameterMetadata {
                    name: "C".to_owned(),
                    kind: CppTemplateParameterKind::Type,
                    variadic: false,
                    default: None,
                },
                CppTemplateParameterMetadata {
                    name: "Traits".to_owned(),
                    kind: CppTemplateParameterKind::Type,
                    variadic: false,
                    default: Some(template_default("char_traits", "C")),
                },
                CppTemplateParameterMetadata {
                    name: "Alloc".to_owned(),
                    kind: CppTemplateParameterKind::Type,
                    variadic: false,
                    default: Some(template_default("allocator", "C")),
                },
            ],
            specialization_arguments: Vec::new(),
            alias_target: None,
        }
    }

    #[test]
    fn basic_string_model_rejects_structured_template_near_misses() {
        let exact = basic_string_metadata();
        assert_eq!(
            Some(vec![
                "C".to_owned(),
                "Traits".to_owned(),
                "Alloc".to_owned()
            ]),
            exact_basic_string_template_parameters("std.basic_string", Some(&exact))
        );
        assert_eq!(
            None,
            exact_basic_string_template_parameters("custom.basic_string", Some(&exact)),
            "a same-named custom template is not the standard owner"
        );

        let mut wrong_arity = exact.clone();
        wrong_arity.parameters.pop();
        assert_eq!(
            None,
            exact_basic_string_template_parameters("std.basic_string", Some(&wrong_arity))
        );

        let mut wrong_traits = exact.clone();
        wrong_traits.parameters[1].default = Some(template_default("custom_traits", "C"));
        assert_eq!(
            None,
            exact_basic_string_template_parameters("std.basic_string", Some(&wrong_traits))
        );

        let mut wrong_allocator_parameter = exact;
        wrong_allocator_parameter.parameters[2].default =
            Some(template_default("allocator", "Traits"));
        assert_eq!(
            None,
            exact_basic_string_template_parameters(
                "std.basic_string",
                Some(&wrong_allocator_parameter),
            )
        );
    }

    #[test]
    fn expiring_cast_role_requires_the_forwarded_parameters_exact_return_type() {
        for (declaration, expected) in [
            ("template<class T> T&& move(T&&);", true),
            (
                "template<class T> constexpr typename std::remove_reference<T>::type&& move(T&&) noexcept;",
                true,
            ),
            (
                "template<class T> typename std::remove_reference<T>::type&& move(T&&);",
                true,
            ),
            (
                "template<class T> typename remove_reference<T>::type&& move(T&&);",
                true,
            ),
            ("template<class T> int move(T&&);", false),
            ("template<class T> int&& move(T&&);", false),
            ("int&& move(int&&);", false),
            ("template<class T> T&& move(const T&&);", false),
            ("template<class T> T&& move(volatile T&&);", false),
            ("template<class T> const T&& move(T&&);", false),
            ("template<class T, class U> U&& move(T&&);", false),
            (
                "template<class T, class U> typename std::remove_reference<U>::type&& move(T&&);",
                false,
            ),
            (
                "template<class T> typename std::remove_reference<const T>::type&& move(T&&);",
                false,
            ),
            (
                "template<class T> typename other::remove_reference<T>::type&& move(T&&);",
                false,
            ),
        ] {
            let declarations =
                extract_test_declarations(&format!("namespace std {{ {declaration} }}"));
            let members = declarations
                .members
                .iter()
                .filter(|member| member.name == "move")
                .collect::<Vec<_>>();
            let [member] = members.as_slice() else {
                panic!("one declaration for {declaration}: {declarations:#?}");
            };
            assert_eq!(
                expected.then_some(ExplicitValueOperation::ArgumentExpiringCast),
                canonical_expiring_cast_role(member),
                "{declaration}: {member:#?}",
            );
        }
    }

    #[test]
    fn basic_string_character_data_role_requires_exact_defaulted_allocator_shape() {
        let declarations = extract_test_declarations(
            r#"
            namespace std {
            template <class C, class Traits, class Alloc> class basic_string {
            public:
                basic_string(const C*, const Alloc& = Alloc());
                basic_string(const C&, const Alloc& = Alloc());
            };
            }
            "#,
        );
        let parameters = vec!["C".to_owned(), "Traits".to_owned(), "Alloc".to_owned()];
        let constructors = declarations
            .members
            .iter()
            .filter(|member| {
                member.owner.as_ref().and_then(CppExternalOwner::type_name)
                    == Some("std.basic_string")
                    && member.name == "basic_string"
            })
            .collect::<Vec<_>>();

        assert_eq!(2, constructors.len(), "{declarations:#?}");
        assert_eq!(
            1,
            constructors
                .iter()
                .filter(|member| {
                    basic_string_constructor_role("std.basic_string", &parameters, member)
                        == Some(BasicStringConstructorRole::CharacterData)
                })
                .count(),
            "only the character pointer plus defaulted allocator constructor is implicit from one argument"
        );
        assert!(constructors.iter().all(|member| {
            basic_string_constructor_role("custom.basic_string", &parameters, member).is_none()
        }));

        let required_allocator = extract_test_declarations(
            r#"
            namespace std {
            template <class C, class Traits, class Alloc> class basic_string {
            public:
                basic_string(const C*, const Alloc&);
            };
            }
            "#,
        );
        let required_allocator = required_allocator
            .members
            .first()
            .unwrap_or_else(|| panic!("required allocator constructor: {required_allocator:#?}"));
        assert_eq!(
            None,
            basic_string_constructor_role("std.basic_string", &parameters, required_allocator),
            "a constructor requiring the allocator is not callable from one character-data argument"
        );

        for source in [
            "explicit basic_string(const C*, const Alloc& = Alloc());",
            "basic_string(C*, const Alloc& = Alloc());",
            "basic_string(const C*, Alloc& = Alloc());",
        ] {
            let near_miss = extract_test_declarations(&format!(
                "namespace std {{ template <class C, class Traits, class Alloc> class basic_string {{ public: {source} }}; }}"
            ));
            let near_miss = near_miss
                .members
                .first()
                .unwrap_or_else(|| panic!("near-miss constructor: {near_miss:#?}"));
            assert_eq!(
                None,
                basic_string_constructor_role("std.basic_string", &parameters, near_miss),
                "explicit or cv-mismatched constructors must not acquire the implicit preserving role: {near_miss:#?}"
            );
        }
    }

    #[test]
    fn basic_string_assignment_roles_require_unique_structured_self_parameters() {
        let declarations = extract_test_declarations(
            r#"
            namespace std {
            class basic_string {
            public:
                basic_string& operator=(const basic_string&);
                basic_string& operator=(basic_string&&);
                basic_string& operator=(const other_string&);
                basic_string& operator=(int);
            };
            class other_string {};
            }
            "#,
        );
        let assignments = declarations
            .members
            .iter()
            .filter(|member| {
                member.owner.as_ref().and_then(CppExternalOwner::type_name)
                    == Some("std.basic_string")
                    && member.name == "operator="
            })
            .collect::<Vec<_>>();
        assert_eq!(4, assignments.len(), "{declarations:#?}");
        assert_eq!(
            1,
            assignments
                .iter()
                .filter(|member| {
                    basic_string_assignment_role("std.basic_string", member)
                        == Some(BasicStringAssignmentRole::Copy)
                })
                .count(),
            "copy assignment must have one exact self-reference candidate"
        );
        assert_eq!(
            1,
            assignments
                .iter()
                .filter(|member| {
                    basic_string_assignment_role("std.basic_string", member)
                        == Some(BasicStringAssignmentRole::Move)
                })
                .count(),
            "move assignment must have one exact self-reference candidate"
        );
        assert!(
            assignments.iter().any(|member| {
                basic_string_assignment_role("std.basic_string", member).is_none()
            }),
            "non-self overloads must not acquire an implicit assignment role"
        );
        assert!(
            basic_string_assignment_role("custom.basic_string", assignments[0]).is_none(),
            "a same-shaped overload on a different owner is not canonical basic_string"
        );

        let wrong_return = extract_test_declarations(
            r#"
            namespace std {
            class basic_string {
            public:
                void operator=(const basic_string&);
            };
            }
            "#,
        );
        let wrong_return = wrong_return
            .members
            .iter()
            .find(|member| member.name == "operator=")
            .unwrap_or_else(|| panic!("wrong-return assignment: {wrong_return:#?}"));
        assert_eq!(
            None,
            basic_string_assignment_role("std.basic_string", wrong_return),
            "a wrong-return-type overload must not acquire an implicit assignment role"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "4829fbf1febe: quicksilver round 4 batch 2: header-pack owner records depended on HashMap iteration order"
    )]
    fn produced_header_pack_is_byte_identical_for_out_of_line_members() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "src/main.cpp")
            .write("#include <widget>\n")
            .expect("source");
        ProjectFile::new(root.clone(), "fake/include/widget")
            .write(concat!(
                "namespace ns { class Widget { public: void first(); void second(); };\n",
                "inline void Widget::first() {} inline void Widget::second() {} }\n",
            ))
            .expect("header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","fake/include","-c","src/main.cpp"]}]"#)
            .expect("database");
        let project = TestProject::new(root, Language::Cpp);
        let discovery = resolve_cpp_semantic_pack_dependencies(
            &project,
            &DependencyPackLimits::default(),
            None,
        );
        let [dependency] = discovery.dependencies.as_slice() else {
            panic!("one C++ include-root dependency: {discovery:#?}");
        };
        let ResolvedDependencyArtifactInput::SourceSet {
            root,
            relative_paths,
        } = &dependency.artifacts[0].input
        else {
            panic!("C++ dependency uses a source set");
        };
        let exact = read_exact_source_set(
            root,
            relative_paths,
            DependencyPackLimits::default().max_source_files_per_artifact,
            DependencyPackLimits::default().max_source_path_depth,
            &ArtifactProducerLimits::default(),
        )
        .expect("exact source set");
        let artifacts = [ExactDependencyArtifact::from_exact(
            DependencyArtifactRole::Declarations,
            ExternalArtifactKind::CppHeaderSourceSet,
            None,
            exact,
        )];
        let generate = || {
            let production = CppDependencyPackAdapter.produce(
                dependency,
                &artifacts,
                &ArtifactProducerLimits::default(),
                None,
            );
            let pack = production.pack.expect("C++ pack");
            let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
            else {
                panic!("declaration facts");
            };
            let widget = types
                .iter()
                .find(|fact| fact.name == "ns.Widget")
                .expect("Widget type");
            for name in ["first", "second"] {
                assert!(
                    members
                        .iter()
                        .any(|member| member.owner == widget.id && member.name == name),
                    "class owns {name}: {members:#?}"
                );
            }
            serde_json::to_vec(&pack).expect("serialized header pack")
        };
        assert_eq!(generate(), generate());
    }

    /// The pack type model carries a type's identity and shape, never a source
    /// spelling: a parameter written `const T&` must reach the pack as a
    /// reference to `T`, and the pack must validate.
    #[test]
    fn produced_header_pack_publishes_structured_parameter_types() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "src/main.cpp")
            .write("#include <vector>\n")
            .expect("source");
        ProjectFile::new(root.clone(), "fake/include/vector")
            .write(concat!(
                "namespace ns { class Widget; }\n",
                "namespace custom { class basic_string {}; using string = basic_string; }\n",
                "namespace std {\n",
                "template <class C, class Traits = char_traits<C>, class Alloc = allocator<C>>\n",
                "class basic_string {\n",
                "public:\n",
                "  basic_string(const basic_string&);\n",
                "  basic_string(basic_string&&);\n",
                "  basic_string(const C*, const Alloc& = Alloc());\n",
                "  basic_string& operator=(const basic_string&);\n",
                "  basic_string& operator=(basic_string&&);\n",
                "};\n",
                "using string = basic_string<char, char_traits<char>, allocator<char>>;\n",
                "template <typename T> class vector {\n",
                "public:\n",
                "  void push_back(const T& value);\n",
                "  void assign(const std::string& name, ns::Widget* widget);\n",
                "  void nest(const vector<int>& other);\n",
                "  void insert(int index);\n",
                "  void insert(const T& value);\n",
                "  void log(const char* format, ...);\n",
                "};\n",
                "}\n",
            ))
            .expect("header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","fake/include","-c","src/main.cpp"]}]"#)
            .expect("database");
        let project = TestProject::new(root, Language::Cpp);
        let discovery = resolve_cpp_semantic_pack_dependencies(
            &project,
            &DependencyPackLimits::default(),
            None,
        );
        let [dependency] = discovery.dependencies.as_slice() else {
            panic!("one C++ include-root dependency: {discovery:#?}");
        };
        let ResolvedDependencyArtifactInput::SourceSet {
            root,
            relative_paths,
        } = &dependency.artifacts[0].input
        else {
            panic!("C++ dependency uses a source set");
        };
        let exact = read_exact_source_set(
            root,
            relative_paths,
            DependencyPackLimits::default().max_source_files_per_artifact,
            DependencyPackLimits::default().max_source_path_depth,
            &ArtifactProducerLimits::default(),
        )
        .expect("exact source set");
        let production = CppDependencyPackAdapter.produce(
            dependency,
            &[ExactDependencyArtifact::from_exact(
                DependencyArtifactRole::Declarations,
                ExternalArtifactKind::CppHeaderSourceSet,
                None,
                exact,
            )],
            &ArtifactProducerLimits::default(),
            None,
        );
        let pack = production.pack.expect("C++ pack");
        if let Err(diagnostics) = compile_pack(&pack, &CompilerOptions::default()) {
            panic!("the produced pack must validate: {diagnostics:#?}");
        }
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("declaration facts");
        };
        let vector = types
            .iter()
            .find(|fact| fact.name == "std.vector")
            .expect("vector type");
        let basic_string = types
            .iter()
            .find(|fact| fact.name == "std.basic_string")
            .expect("basic_string type");
        assert_eq!(vec!["C", "Traits", "Alloc"], basic_string.type_parameters);
        let basic_string_members = members
            .iter()
            .filter(|fact| fact.owner == basic_string.id)
            .collect::<Vec<_>>();
        assert!(basic_string_members.iter().any(|member| {
            member.implicit_operation == Some(ImplicitOperation::CopyConstructor)
        }));
        assert!(basic_string_members.iter().any(|member| {
            member.implicit_operation == Some(ImplicitOperation::MoveConstructor)
        }));
        assert!(basic_string_members.iter().any(|member| {
            member.implicit_operation == Some(ImplicitOperation::ValuePreservingConstructor)
                && member.signature.as_ref().is_some_and(|signature| {
                    signature.parameters.len() == 2
                        && !signature.parameters[0].optional
                        && signature.parameters[1].optional
                })
        }));
        assert!(
            basic_string_members.iter().any(|member| {
                member.name == "operator="
                    && member.implicit_operation == Some(ImplicitOperation::CopyAssignment)
            }),
            "copy assignment role: {basic_string_members:#?}"
        );
        assert!(
            basic_string_members.iter().any(|member| {
                member.name == "operator="
                    && member.implicit_operation == Some(ImplicitOperation::MoveAssignment)
            }),
            "move assignment role: {basic_string_members:#?}"
        );
        assert!(matches!(
            &basic_string.value_semantics,
            Some(TypeValueSemantics {
                copy: Some(TypeCopySemantics::ViaMember { member }),
                move_semantics: Some(TypeMoveSemantics::Invalidating),
                drop_glue: None,
                drop_effects: None,
                drop_review: None,
                interior_mutability: None,
                storage_exclusivity: None,
            }) if basic_string_members.iter().any(|candidate| candidate.id == *member)
        ));
        let string_alias = types
            .iter()
            .find(|fact| fact.name == "std.string")
            .expect("string alias");
        assert_eq!(TypeKind::TypeAlias, string_alias.type_kind);
        let Some(underlying) = string_alias.underlying_type.as_ref() else {
            panic!("structured string alias target: {string_alias:#?}");
        };
        let [
            TypeRef::Declared {
                id,
                arguments,
                nullable,
            },
        ] = underlying.referenced_types.as_slice()
        else {
            panic!("one declared string alias target: {underlying:#?}");
        };
        assert_eq!(
            type_declaration_id(TypeIdentity {
                ecosystem: "cpp-headers",
                name: "std.basic_string",
            }),
            *id
        );
        assert!(!nullable);
        assert_eq!(3, arguments.len());
        let custom_string_alias = types
            .iter()
            .find(|fact| fact.name == "custom.string")
            .expect("custom string alias");
        assert!(matches!(
            custom_string_alias
                .underlying_type
                .as_ref()
                .and_then(|underlying| underlying.referenced_types.first()),
            Some(TypeRef::Named { name, .. }) if name == "basic_string"
        ));
        let parameters = |name: &str, arity: usize| {
            members
                .iter()
                .filter(|fact| fact.owner == vector.id && fact.name == name)
                .filter_map(|fact| fact.signature.as_ref())
                .find(|signature| signature.parameters.len() == arity)
                .unwrap_or_else(|| panic!("`{name}` with {arity} parameters: {members:#?}"))
                .parameters
                .clone()
        };
        let by_reference = |name: &str, element: TypeRef| Parameter {
            name: Some(name.to_owned()),
            r#type: TypeRef::ByRef {
                element: Box::new(element),
                reference_kind: TypeRefReferenceKind::Lvalue,
            },
            optional: false,
            variadic: false,
            role: None,
            passing_mode: ParameterPassingMode::PositionalOnly,
        };

        assert_eq!(
            vec![by_reference("value", TypeRef::named("T".to_owned()))],
            parameters("push_back", 1),
            "a `const T&` parameter is a reference to `T`, not the text `const T&`"
        );
        assert_eq!(
            vec![
                by_reference("name", TypeRef::named("std.string".to_owned())),
                Parameter {
                    name: Some("widget".to_owned()),
                    r#type: TypeRef::Pointer {
                        element: Box::new(TypeRef::named("ns.Widget".to_owned())),
                    },
                    optional: false,
                    variadic: false,
                    role: None,
                    passing_mode: ParameterPassingMode::PositionalOnly,
                },
            ],
            parameters("assign", 2),
            "qualification and pointer shape survive"
        );
        assert_eq!(
            vec![by_reference(
                "other",
                TypeRef::Named {
                    name: "vector".to_owned(),
                    arguments: vec![TypeRef::named("int".to_owned())],
                    nullable: false,
                }
            )],
            parameters("nest", 1),
            "type arguments survive"
        );
        assert_eq!(
            vec![
                Parameter {
                    name: Some("format".to_owned()),
                    r#type: TypeRef::Pointer {
                        element: Box::new(TypeRef::named("char".to_owned())),
                    },
                    optional: false,
                    variadic: false,
                    role: None,
                    passing_mode: ParameterPassingMode::PositionalOnly,
                },
                Parameter {
                    name: None,
                    r#type: TypeRef::Wildcard {
                        variance: WildcardVariance::Any,
                        bound: None,
                    },
                    optional: false,
                    variadic: true,
                    role: None,
                    passing_mode: ParameterPassingMode::PositionalOnly,
                },
            ],
            parameters("log", 2),
            "a `...` pack keeps its position without inventing a type name"
        );
        let log = members
            .iter()
            .find(|member| member.owner == vector.id && member.name == "log")
            .expect("variadic log member");
        assert!(!log.callable_family_complete);

        let insert_ids = members
            .iter()
            .filter(|fact| fact.owner == vector.id && fact.name == "insert")
            .map(|fact| fact.id.clone())
            .collect::<brokk_bifrost_core::hash::HashSet<_>>();
        assert_eq!(
            2,
            insert_ids.len(),
            "parameter types discriminate two `insert` overloads: {members:#?}"
        );
    }

    #[test]
    #[hardwon("#9447: unavailable C++ header formals were published as a zero-arity member")]
    fn unavailable_header_formals_keep_owner_and_valid_siblings_without_family_closure() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "src/main.cpp")
            .write("#include <widget.h>\n#include <only.h>\n")
            .expect("source");
        let header = concat!(
            "namespace ns { struct Widget {}; }\n",
            "int target(void);\n",
            "int target(void, ...);\n",
            "int after(void);\n",
        );
        ProjectFile::new(root.clone(), "fake/include/widget.h")
            .write(header)
            .expect("header");
        let unavailable_only = "int absent(void, ...);\n";
        ProjectFile::new(root.clone(), "fake/include/only.h")
            .write(unavailable_only)
            .expect("unavailable-only header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","fake/include","-c","src/main.cpp"]}]"#)
            .expect("database");

        let project = TestProject::new(root, Language::Cpp);
        let discovery = resolve_cpp_semantic_pack_dependencies(
            &project,
            &DependencyPackLimits::default(),
            None,
        );
        let [dependency] = discovery.dependencies.as_slice() else {
            panic!("one header source set: {discovery:#?}");
        };
        let ResolvedDependencyArtifactInput::SourceSet {
            root,
            relative_paths,
        } = &dependency.artifacts[0].input
        else {
            panic!("C++ dependency uses a source set");
        };
        let extracted = extract_external_declarations(
            root,
            Path::new("widget.h"),
            header,
            CppExternalDeclarationLimits::default(),
        );
        assert_eq!(
            CppExternalDeclarationCompleteness::Partial,
            extracted.completeness
        );
        assert!(!extracted.syntax_complete);
        assert!(
            extracted.members.iter().any(|member| {
                member.name == "target"
                    && member.kind == CppExternalMemberKind::Function
                    && member.parameter_types.is_none()
            }),
            "parser must retain the unavailable formal declaration: {extracted:#?}"
        );
        assert!(
            extracted.members.iter().any(|member| {
                member.name == "target" && member.parameter_types.as_deref() == Some(&[])
            }),
            "valid void remains affirmative zero: {extracted:#?}"
        );
        let only_extracted = extract_external_declarations(
            root,
            Path::new("only.h"),
            unavailable_only,
            CppExternalDeclarationLimits::default(),
        );
        assert!(
            only_extracted.members.iter().any(|member| {
                member.name == "absent"
                    && member.kind == CppExternalMemberKind::Function
                    && member.parameter_types.is_none()
            }),
            "unavailable-only header must retain its refused declaration: {only_extracted:#?}"
        );
        let exact = read_exact_source_set(
            root,
            relative_paths,
            DependencyPackLimits::default().max_source_files_per_artifact,
            DependencyPackLimits::default().max_source_path_depth,
            &ArtifactProducerLimits::default(),
        )
        .expect("exact source set");
        let production = CppDependencyPackAdapter.produce(
            dependency,
            &[ExactDependencyArtifact::from_exact(
                DependencyArtifactRole::Declarations,
                ExternalArtifactKind::CppHeaderSourceSet,
                None,
                exact,
            )],
            &ArtifactProducerLimits::default(),
            None,
        );
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| { diagnostic.code == "cpp.external.formal_roles_unavailable" }),
            "missing formal warning: {production:#?}"
        );
        let pack = production.pack.expect("partial C++ pack");
        assert_eq!(Completeness::Partial, pack.completeness);
        if let Err(diagnostics) = compile_pack(&pack, &CompilerOptions::default()) {
            panic!("partial pack must validate: {diagnostics:#?}");
        }
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("declaration facts");
        };
        assert!(
            types.iter().any(|fact| fact.name == "ns.Widget"),
            "{types:#?}"
        );
        let header_module = types
            .iter()
            .find(|fact| {
                fact.id
                    == header_module_id(
                        &dependency.evidence.package.as_ref().expect("package").name,
                        "widget.h",
                    )
            })
            .expect("retained header module");
        assert!(
            types.iter().any(|fact| {
                fact.id
                    == header_module_id(
                        &dependency.evidence.package.as_ref().expect("package").name,
                        "only.h",
                    )
            }),
            "an unavailable-only declaration retains its header owner: {types:#?}"
        );
        assert!(
            members.iter().all(|member| member.name != "absent"),
            "unavailable-only function cannot become a zero-arity member: {members:#?}"
        );
        let target = members
            .iter()
            .filter(|member| member.name == "target")
            .collect::<Vec<_>>();
        let [target] = target.as_slice() else {
            panic!("only the valid target survives: {members:#?}");
        };
        assert_eq!(header_module.id, target.owner);
        assert!(
            target
                .signature
                .as_ref()
                .is_some_and(|signature| signature.parameters.is_empty())
        );
        assert!(!target.callable_family_complete);
        let after = members
            .iter()
            .find(|member| member.name == "after")
            .expect("later valid sibling survives");
        assert_eq!(header_module.id, after.owner);
        assert!(
            after
                .signature
                .as_ref()
                .is_some_and(|signature| signature.parameters.is_empty())
        );
        assert!(!after.callable_family_complete);
    }

    /// Every discovered header set, flattened to what a caller can observe:
    /// the dependency id, the include root relative to the workspace, and the
    /// header paths under it.
    fn discovered_header_sets(
        discovery: &DependencyDiscoveryOutcome,
        root: &Path,
    ) -> Vec<(String, String, Vec<String>)> {
        discovery
            .dependencies
            .iter()
            .map(|dependency| {
                let ResolvedDependencyArtifactInput::SourceSet {
                    root: set_root,
                    relative_paths,
                } = &dependency.artifacts[0].input
                else {
                    panic!("C++ dependency uses a source set");
                };
                (
                    dependency.id.clone(),
                    set_root
                        .strip_prefix(root)
                        .expect("an include root lies under the workspace")
                        .to_string_lossy()
                        .replace('\\', "/"),
                    relative_paths
                        .iter()
                        .map(|path| path.to_string_lossy().replace('\\', "/"))
                        .collect(),
                )
            })
            .collect()
    }

    /// A literal include resolves to an external root only through the compile
    /// contexts of the translation unit that spells it
    /// (`CppCompileContexts::resolve_external_include` answers
    /// `MissingCompileContext` when the database names no entry for that source),
    /// and discovery keeps only `Declared` results. A workspace source the
    /// database does not name therefore contributes nothing at any depth --
    /// including through a header that does exist under a root some *other*
    /// source declares. Quoted includes also preserve the including header's
    /// path so its directory is searched before compiler roots.
    ///
    /// This is the property that lets discovery skip reading and parsing those
    /// sources at all. It is checked here as behavior, on a fixture where the
    /// unnamed source's include would otherwise resolve.
    #[test]
    fn discovery_ignores_sources_the_compile_database_does_not_name() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "src/main.cpp")
            .write("#include <widget.h>\nint main() { return 0; }\n")
            .expect("named source");
        // Not in the database. `secret.h` exists under the same include root
        // main.cpp declares, so only the missing compile context keeps it out.
        ProjectFile::new(root.clone(), "src/unlisted.cpp")
            .write("#include <secret.h>\nint unlisted() { return 0; }\n")
            .expect("unnamed source");
        ProjectFile::new(root.clone(), "fake/include/widget.h")
            .write("#include <detail/inner.h>\nclass Widget {};\n")
            .expect("entry header");
        ProjectFile::new(root.clone(), "fake/include/detail/inner.h")
            .write("class Inner {};\n")
            .expect("nested header");
        ProjectFile::new(root.clone(), "fake/include/secret.h")
            .write("class Secret {};\n")
            .expect("unreached header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","fake/include","-c","src/main.cpp"]}]"#)
            .expect("database");
        let project = TestProject::new(root.clone(), Language::Cpp);

        let discovery = resolve_cpp_semantic_pack_dependencies(
            &project,
            &DependencyPackLimits::default(),
            None,
        );

        assert!(discovery.complete, "{discovery:#?}");
        assert!(discovery.diagnostics.is_empty(), "{discovery:#?}");
        let sets = discovered_header_sets(&discovery, &root);
        let [(_, set_root, paths)] = sets.as_slice() else {
            panic!("one C++ include-root dependency: {sets:#?}");
        };
        assert_eq!("fake/include", set_root);
        assert_eq!(
            &["detail/inner.h".to_string(), "widget.h".to_string()],
            paths.as_slice(),
            "only the named source's transitive closure is discovered"
        );
    }

    #[test]
    fn missing_in_workspace_database_source_is_informational_only() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "src/main.cpp")
            .write("int main() { return 0; }\n")
            .expect("present source");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(
                r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-c","src/main.cpp"]},{"directory":".","file":"generated/widget.cpp","arguments":["clang++","-c","generated/widget.cpp"]}]"#,
            )
            .expect("database");
        let project = TestProject::new(root, Language::Cpp);

        let discovery = resolve_cpp_semantic_pack_dependencies(
            &project,
            &DependencyPackLimits::default(),
            None,
        );

        assert!(discovery.complete, "{discovery:#?}");
        assert!(discovery.diagnostics.is_empty(), "{discovery:#?}");
        assert!(discovery.dependencies.is_empty(), "{discovery:#?}");
        assert_eq!(
            &[
                DependencyDiscoveryInformationalEvidence::CppMissingWorkspaceSources {
                    count: 1,
                    sample: vec![PathBuf::from("generated/widget.cpp")],
                }
            ],
            discovery.profile.informational_evidence.as_slice()
        );
        let retained = DependencyDiscoveryEvidence::from_outcome(&discovery);
        assert!(!retained.truncated());
        assert_eq!(
            discovery.profile.informational_evidence,
            retained.informational_evidence()
        );
    }

    #[test]
    fn outside_workspace_database_source_produces_no_information() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        let outside = tempfile::tempdir().expect("outside root");
        let outside_source = outside.path().join("generated.cpp");
        ProjectFile::new(root.clone(), "src/main.cpp")
            .write("int main() { return 0; }\n")
            .expect("present source");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(
                serde_json::json!([{
                    "directory": ".",
                    "file": outside_source,
                    "arguments": ["clang++", "-c", "generated.cpp"]
                }])
                .to_string(),
            )
            .expect("database");
        let project = TestProject::new(root, Language::Cpp);

        let discovery = resolve_cpp_semantic_pack_dependencies(
            &project,
            &DependencyPackLimits::default(),
            None,
        );

        assert!(discovery.complete, "{discovery:#?}");
        assert!(discovery.diagnostics.is_empty(), "{discovery:#?}");
        assert!(discovery.profile.informational_evidence.is_empty());
    }
    #[test]
    fn discovery_uses_project_decoding_for_named_sources() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        std::fs::create_dir_all(root.join("src")).expect("source directory");
        let mut source = b"#include <widget.h>\n// legacy byte: ".to_vec();
        source.push(0xff);
        source.extend_from_slice(b"\n");
        std::fs::write(root.join("src/main.cpp"), source).expect("legacy-encoded source");
        ProjectFile::new(root.clone(), "fake/include/widget.h")
            .write("class Widget {};\n")
            .expect("header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","fake/include","-c","src/main.cpp"]}]"#)
            .expect("database");
        let project = TestProject::new(root.clone(), Language::Cpp);

        let discovery = resolve_cpp_semantic_pack_dependencies(
            &project,
            &DependencyPackLimits::default(),
            None,
        );

        assert!(discovery.complete, "{discovery:#?}");
        assert_eq!(
            vec![(
                root_dependency_name(&root.join("fake/include")),
                "fake/include".to_owned(),
                vec!["widget.h".to_owned()],
            )],
            discovered_header_sets(&discovery, &root)
        );
    }
    #[test]
    fn discovery_decodes_legacy_external_headers_lossily() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "src/main.cpp")
            .write("#include <widget.h>\n")
            .expect("source");
        std::fs::create_dir_all(root.join("fake/include/detail"))
            .expect("external include directory");
        let mut header = b"#include <detail/inner.h>\n// legacy byte: ".to_vec();
        header.push(0xff);
        header.extend_from_slice(b"\nclass Widget {};\n");
        let raw_byte_limit = (header.len() + "class Inner {};\n".len()) as u64;
        std::fs::write(root.join("fake/include/widget.h"), header).expect("legacy-encoded header");
        ProjectFile::new(root.clone(), "fake/include/detail/inner.h")
            .write("class Inner {};\n")
            .expect("nested header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","fake/include","-c","src/main.cpp"]}]"#)
            .expect("database");
        let project = TestProject::new(root.clone(), Language::Cpp);

        let limits = DependencyPackLimits {
            max_total_artifact_bytes: raw_byte_limit,
            ..DependencyPackLimits::default()
        };
        let discovery = resolve_cpp_semantic_pack_dependencies(&project, &limits, None);

        assert!(discovery.complete, "{discovery:#?}");
        assert_eq!(
            vec![(
                root_dependency_name(&root.join("fake/include")),
                "fake/include".to_owned(),
                vec!["detail/inner.h".to_owned(), "widget.h".to_owned()],
            )],
            discovered_header_sets(&discovery, &root)
        );
    }
    /// The same hole with no diagnostic cap in play, which is the shape a real
    /// workspace hits: the readable sibling contributes its whole include
    /// closure, the bad file surfaces exactly one error diagnostic charged to
    /// it, and nothing is suppressed.
    ///
    /// The last assertion is the one with a policy behind it. Discovery
    /// completeness is a fact about the dependency set rather than a gate on
    /// preparing it (#2887), so the header sets this run did resolve are still
    /// prepared and activated; what the incompleteness buys is
    /// `DependencyDiscoveryEvidence::truncated`, which keeps a name the
    /// unreadable file would have answered unproven rather than proved absent.
    /// That is why the answer has to survive the hole instead of being thrown
    /// away by an early return (#2750): after #2887 the resolved sets are what
    /// the workspace actually gets.
    #[test]
    #[hardwon("#2750: one unreadable compile-database source discarded readable sibling results")]
    fn an_unreadable_named_source_leaves_the_other_sources_discovered() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "src/good.cpp")
            .write("#include <widget.h>\nint good() { return 0; }\n")
            .expect("readable source");
        std::fs::write(root.join("src/binary.cpp"), b"int bad() {\0}\n")
            .expect("NUL-bearing source");
        ProjectFile::new(root.clone(), "fake/include/widget.h")
            .write("#include <detail/inner.h>\nclass Widget {};\n")
            .expect("entry header");
        ProjectFile::new(root.clone(), "fake/include/detail/inner.h")
            .write("class Inner {};\n")
            .expect("nested header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/good.cpp","arguments":["clang++","-isystem","fake/include","-c","src/good.cpp"]},{"directory":".","file":"src/binary.cpp","arguments":["clang++","-isystem","fake/include","-c","src/binary.cpp"]}]"#)
            .expect("database");
        let project = TestProject::new(root.clone(), Language::Cpp);

        let discovery = resolve_cpp_semantic_pack_dependencies(
            &project,
            &DependencyPackLimits::default(),
            None,
        );

        assert_eq!(
            vec![(
                root_dependency_name(&root.join("fake/include")),
                "fake/include".to_owned(),
                vec!["detail/inner.h".to_owned(), "widget.h".to_owned()],
            )],
            discovered_header_sets(&discovery, &root),
            "the readable source still yields its whole include closure"
        );
        let [diagnostic] = discovery.diagnostics.as_slice() else {
            panic!("exactly one read failure: {discovery:#?}");
        };
        assert_eq!("cpp.header_discovery_failed", diagnostic.code);
        assert_eq!(
            DependencyPackDiagnosticSeverity::Error,
            diagnostic.severity,
            "{diagnostic:#?}"
        );
        assert_eq!(
            Some(Path::new("src/binary.cpp")),
            diagnostic.location.as_deref().map(Path::new),
            "the diagnostic is charged to the file it happened on"
        );
        assert_eq!(
            0,
            discovery.suppressed_diagnostics.total(),
            "{discovery:#?}"
        );
        assert!(
            !discovery.complete,
            "a read hole keeps the run incomplete: {discovery:#?}"
        );
    }

    /// An external header the traversal cannot read is dropped before its
    /// source set records it, so no artifact a producer later materializes
    /// names a path that already failed to read here. The readable header
    /// beside it stays a member of that set (#2750).
    #[test]
    #[hardwon("#2750: a failed header read left an unusable path in the published source set")]
    fn an_unreadable_external_header_is_not_recorded_into_its_source_set() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "src/main.cpp")
            .write("#include <widget.h>\n#include <broken.h>\n")
            .expect("source");
        ProjectFile::new(root.clone(), "fake/include/widget.h")
            .write("class Widget {};\n")
            .expect("readable header");
        std::fs::write(root.join("fake/include/broken.h"), b"class Broken {\0};\n")
            .expect("NUL-bearing header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","fake/include","-c","src/main.cpp"]}]"#)
            .expect("database");
        let project = TestProject::new(root.clone(), Language::Cpp);

        let discovery = resolve_cpp_semantic_pack_dependencies(
            &project,
            &DependencyPackLimits::default(),
            None,
        );

        assert_eq!(
            vec![(
                root_dependency_name(&root.join("fake/include")),
                "fake/include".to_owned(),
                vec!["widget.h".to_owned()],
            )],
            discovered_header_sets(&discovery, &root),
            "the unreadable header is not a member of the published set"
        );
        let [diagnostic] = discovery.diagnostics.as_slice() else {
            panic!("exactly one read failure: {discovery:#?}");
        };
        assert_eq!("cpp.header_discovery_failed", diagnostic.code);
        assert!(
            Path::new(
                diagnostic
                    .location
                    .as_deref()
                    .expect("the diagnostic names the header")
            )
            .ends_with("fake/include/broken.h"),
            "{diagnostic:#?}"
        );
        assert!(!discovery.complete, "{discovery:#?}");
    }
    #[test]
    fn activated_header_pack_indexes_a_direct_external_member_route() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        let source =
            "#include <vector>\nvoid add(std::vector<int>& values) { values.push_back(1); }\n";
        let file = ProjectFile::new(root.clone(), "src/main.cpp");
        file.write(source).expect("source");
        ProjectFile::new(root.clone(), "fake/include/vector")
            .write("#include <bits/vector_impl>\n")
            .expect("entry header");
        ProjectFile::new(root.clone(), "fake/include/bits/vector_impl")
            .write("namespace std { template <typename T> class vector { public: void push_back(const T&); }; }")
            .expect("declaration header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","fake/include","-c","src/main.cpp"]}]"#)
            .expect("database");
        let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
                .expect("ephemeral workspace should build");
        let cancellation = CancellationToken::new();
        let start = source.find("push_back").expect("member start");
        let request = || DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + "push_back".len()),
        };
        let [(_, unindexed_trace)] = resolve_definition_batch_with_trace(
            workspace.analyzer(),
            vec![request()],
            file.clone(),
            Arc::from(source),
            &cancellation,
        )
        .try_into()
        .expect("one unindexed lookup");
        assert!(
            unindexed_trace.candidates.iter().any(|candidate| {
                candidate.boundary == BoundaryStatus::ExternalDeclaredUnindexed
            }),
            "{unindexed_trace:#?}"
        );

        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
            .expect("ephemeral catalog");
        let activation = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION"))
                .expect("crate version"),
            evidence: Vec::new(),
            controls: vec![SemanticModelActivationControl {
                scope: SemanticModelControlScope::Workspace,
                action: SemanticModelControlAction::Enable,
                selector: SemanticModelPackSelector {
                    pack_id: "bifrost.external.cpp-headers".to_owned(),
                    version: None,
                    manifest_digest: None,
                },
            }],
            limits: SemanticModelRuntimeLimits::default(),
        };
        let outcome = workspace.activate_dependency_packs(
            &AnalyzerConfig::default(),
            &[DependencyPackEcosystem::Cpp],
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &activation,
                limits: DependencyPackLimits::default(),
                cancellation: &cancellation,
            },
        );
        assert!(outcome.complete(), "{outcome:#?}");
        assert!(matches!(
            outcome.runtime,
            Some(SemanticModelRuntimeOutcome::Ready { .. })
        ));
        let overlay = workspace
            .analyzer()
            .semantic_model_overlay_read()
            .published()
            .expect("C++ overlay");
        let cpp =
            brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<CppAnalyzer>(
                workspace.analyzer(),
            )
            .expect("C++ analyzer");
        assert!(
            external_member_resolution(cpp, Some(&overlay), &file, "std::vector", "push_back")
                == CppExternalMemberResolution::Indexed,
            "outcome={outcome:#?}\nsymbols={:#?}",
            complete_symbols(&overlay)
        );
        assert_eq!(
            CppExternalMemberResolution::Indexed,
            external_member_resolution(cpp, Some(&overlay), &file, "std.vector", "push_back")
        );
        assert_eq!(
            CppExternalMemberResolution::Absent,
            external_member_resolution(cpp, Some(&overlay), &file, "std.vector", "push_bak")
        );
        assert_eq!(
            crate::analyzer::cpp::ExternalHeaderClosureWorkCounts {
                builds: 1,
                external_header_parses: 2,
            },
            cpp.external_header_closure_work_counts_for_test(),
            "all external member and boundary lookups share one closure"
        );

        let [(lookup, trace)] = resolve_definition_batch_with_trace(
            workspace.analyzer(),
            vec![request()],
            file,
            Arc::from(source),
            &cancellation,
        )
        .try_into()
        .expect("one lookup");
        assert!(
            trace.candidates.iter().any(|candidate| {
                matches!(
                    &candidate.candidate,
                    TraceCandidateRef::ExternalRoute { name } if name == "push_back"
                ) && candidate.boundary == BoundaryStatus::ExternalIndexed
                    && candidate.external_target.is_some()
            }),
            "lookup={lookup:#?}\ntrace={trace:#?}"
        );
        assert_eq!(
            crate::analyzer::cpp::ExternalHeaderClosureWorkCounts {
                builds: 1,
                external_header_parses: 2,
            },
            cpp.external_header_closure_work_counts_for_test(),
            "a later forward batch reuses the published closure"
        );
    }

    /// The canonical declarations this suite's fake `<string>` header
    /// publishes: the primary `std::basic_string` template with its exact
    /// copy, move, and character-data constructors and assignment operators,
    /// plus the ordinary `std::string` alias.
    const CANONICAL_BASIC_STRING_HEADER: &str = concat!(
        "namespace std {\n",
        "template <class T> T&& move(T&& value) noexcept;\n",
        "template <class It, class Out> Out move(It first, It last, Out result);\n",
        "template <class C, class Traits = char_traits<C>, class Alloc = allocator<C>>\n",
        "class basic_string { public: basic_string(); basic_string(const basic_string&); basic_string(basic_string&&); basic_string(const C*, const Alloc& = Alloc()); basic_string& operator=(const basic_string&); basic_string& operator=(basic_string&&); basic_string& assign(const basic_string&); basic_string& append(const basic_string&); basic_string& operator+=(const basic_string&); const C* c_str() const; };\n",
        "using string = basic_string<char, char_traits<char>, allocator<char>>;\n",
        "}\n",
    );

    /// Materialize one C++ translation unit with the generated C++ header
    /// pack activated over the supplied `<string>` declarations.
    fn materialize_with_cpp_header_pack(header: &str, source: &str) -> Arc<SemanticArtifact> {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        let file = ProjectFile::new(root.clone(), "src/main.cpp");
        file.write(source).expect("source");
        ProjectFile::new(root.clone(), "fake/include/string")
            .write(header)
            .expect("header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","fake/include","-c","src/main.cpp"]}]"#)
            .expect("database");
        let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
                .expect("ephemeral workspace should build");
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
            .expect("ephemeral catalog");
        let cancellation = CancellationToken::new();
        let activation = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION"))
                .expect("crate version"),
            evidence: Vec::new(),
            controls: vec![SemanticModelActivationControl {
                scope: SemanticModelControlScope::Workspace,
                action: SemanticModelControlAction::Enable,
                selector: SemanticModelPackSelector {
                    pack_id: "bifrost.external.cpp-headers".to_owned(),
                    version: None,
                    manifest_digest: None,
                },
            }],
            limits: SemanticModelRuntimeLimits::default(),
        };
        let outcome = workspace.activate_dependency_packs(
            &AnalyzerConfig::default(),
            &[DependencyPackEcosystem::Cpp],
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &activation,
                limits: DependencyPackLimits::default(),
                cancellation: &cancellation,
            },
        );
        assert!(outcome.complete(), "{outcome:#?}");

        let activation_read = SemanticModelInput::capture(workspace.analyzer());
        let _scope =
            AnalyzerQueryScope::with_semantic_model_input(workspace.analyzer(), activation_read);
        let mut budget = SemanticBudget::default();
        let SemanticOutcome::Complete {
            value: artifact, ..
        } = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("C++ semantic materialization")
        else {
            panic!("C++ semantic materialization must complete");
        };
        artifact
    }

    fn materialize_with_basic_string_pack(source: &str) -> Arc<SemanticArtifact> {
        materialize_with_cpp_header_pack(CANONICAL_BASIC_STRING_HEADER, source)
    }
    /// Replay of the shape that opens every frozen DataFlowBench v0.6.0 C++
    /// case (tag `8b70fd39d4c8777af40adadd70c6d91467a7299e`): a `dfb_source`
    /// returning `std::string` built from narrow character data, followed by
    /// relays that return a `const std::string &` parameter by value.
    ///
    /// A returned name that is an lvalue reference binding or a `const`
    /// by-value parameter is never an implicitly movable entity and is never
    /// elidable, so the copy constructor is the one selected operation. An
    /// rvalue-reference binding, a reference return, and a class this pack
    /// does not model all stay on their existing answers.
    #[test]
    fn reference_bound_basic_string_returns_select_the_exact_copy_constructor() {
        let artifact = materialize_with_basic_string_pack(concat!(
            "#include <string>\n",
            "struct Payload { };\n",
            "std::string dfb_source() {\n",
            "  return \"tainted\";\n",
            "}\n",
            "std::string relay_const_ref(const std::string &value) {\n",
            "  return value;\n",
            "}\n",
            "std::string relay_mutable_ref(std::string &value) {\n",
            "  return value;\n",
            "}\n",
            "std::string relay_reference_local(const std::string &value) {\n",
            "  const std::string &alias = value;\n",
            "  return alias;\n",
            "}\n",
            "std::string relay_by_value(std::string value) {\n",
            "  return value;\n",
            "}\n",
            "std::string relay_rvalue_ref(std::string &&value) {\n",
            "  return value;\n",
            "}\n",
            "const std::string &borrow(const std::string &value) {\n",
            "  return value;\n",
            "}\n",
            "Payload relay_unmodeled(const Payload &value) {\n",
            "  return value;\n",
            "}\n",
            "template <class T> T relay_template(const T &value) {\n",
            "  return value;\n",
            "}\n",
            "auto relay_deduced(const std::string &value) {\n",
            "  return value;\n",
            "}\n",
            "struct Tag { operator std::string() const; };\n",
            "std::string from_user_conversion(const Tag &tag) {\n",
            "  return tag;\n",
            "}\n",
        ));

        let dfb_source = named_procedure(&artifact, "dfb_source");
        assert!(
            !retains_return_transfer_gap(dfb_source),
            "the frozen front-door source no longer declines its return transfer: {dfb_source:#?}",
        );

        let const_ref = named_procedure(&artifact, "relay_const_ref");
        let const_ref_copies = transfer_witnesses(const_ref, TransferKind::Copy);
        let [const_ref_witness] = const_ref_copies.as_slice() else {
            panic!("a const-reference relay publishes exactly one copy: {const_ref:#?}");
        };
        assert_eq!(
            DeclarationSegmentKind::Constructor,
            const_ref_witness.member_kind
        );
        assert_ne!(
            const_ref_witness.source, const_ref_witness.target,
            "a copy relates two distinct value identities: {const_ref_witness:#?}",
        );
        assert!(
            !retains_return_transfer_gap(const_ref),
            "an exact copy-constructed return keeps no return-transfer gap: {const_ref:#?}",
        );
        assert_eq!(
            1,
            const_ref
                .points()
                .iter()
                .flat_map(|point| &point.events)
                .filter(|event| matches!(
                    event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Return,
                        ..
                    }
                ))
                .count(),
            "the copied object feeds the procedure's normal return port: {const_ref:#?}",
        );

        let mutable_ref = named_procedure(&artifact, "relay_mutable_ref");
        assert_eq!(
            vec![const_ref_witness.member.clone()],
            transfer_witnesses(mutable_ref, TransferKind::Copy)
                .into_iter()
                .map(|witness| witness.member)
                .collect::<Vec<_>>(),
            "a non-const lvalue reference selects the same copy constructor: {mutable_ref:#?}",
        );

        let reference_local = named_procedure(&artifact, "relay_reference_local");
        assert_eq!(
            vec![const_ref_witness.member.clone()],
            transfer_witnesses(reference_local, TransferKind::Copy)
                .into_iter()
                .map(|witness| witness.member)
                .collect::<Vec<_>>(),
            "binding a reference local stays aliasing while its by-value return copies: \
             {reference_local:#?}",
        );
        assert_eq!(
            1,
            reference_local
                .points()
                .iter()
                .flat_map(|point| &point.events)
                .filter(|event| matches!(
                    event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Transfer(_),
                        ..
                    }
                ))
                .count(),
            "the alias declaration itself is not a transfer: {reference_local:#?}",
        );

        let by_value = named_procedure(&artifact, "relay_by_value");
        let by_value_moves = transfer_witnesses(
            by_value,
            TransferKind::Move {
                invalidation:
                    brokk_bifrost_analysis::analyzer::semantic::MoveInvalidation::Invalidated,
            },
        );
        let [by_value_witness] = by_value_moves.as_slice() else {
            panic!("a non-const by-value parameter return still moves: {by_value:#?}");
        };
        assert_eq!(
            const_ref_witness.owner, by_value_witness.owner,
            "both operations belong to the same exact modeled owner",
        );
        assert_ne!(
            const_ref_witness.member, by_value_witness.member,
            "copy and move are two distinct declared operations, not one relaxed transfer",
        );

        for (name, keeps_gap) in [
            // C++20 made an rvalue-reference binding implicitly movable while
            // C++17 did not, so its selected operation is not decided here.
            ("relay_rvalue_ref", true),
            // A reference return names the operand's own object, so nothing
            // is constructed and nothing is declined.
            ("borrow", false),
            // A class the activated pack does not model publishes no exact
            // operation to select.
            ("relay_unmodeled", true),
            // An unresolved template return type and a deduced return type
            // both leave the destination type unknown.
            ("relay_template", true),
            ("relay_deduced", true),
            // A user-defined conversion is a different operation on a
            // different owner; it cannot inherit the modeled copy.
            ("from_user_conversion", true),
        ] {
            let procedure = named_procedure(&artifact, name);
            assert!(
                !procedure.points().iter().any(|point| {
                    point.events.iter().any(|event| {
                        matches!(
                            event.effect,
                            SemanticEffect::ValueFlow {
                                kind: ValueFlowKind::Transfer(_),
                                ..
                            }
                        )
                    })
                }),
                "`{name}` must not acquire a modeled transfer: {procedure:#?}",
            );
            assert_eq!(
                keeps_gap,
                retains_return_transfer_gap(procedure),
                "`{name}` must keep its existing return-transfer answer: {procedure:#?}",
            );
        }
    }

    /// Selection is per operation, not per type. A header whose
    /// `std::basic_string` declares a move constructor but no copy
    /// constructor proves a by-value return of a non-const by-value
    /// parameter, and declines the reference-bound return that would need the
    /// copy constructor the header never declares.
    #[test]
    #[hardwon("01094c946373: a move-only basic_string selected an undeclared copy operation")]
    fn basic_string_returns_select_only_the_operations_the_header_declares() {
        let artifact = materialize_with_cpp_header_pack(
            concat!(
                "namespace std {\n",
                "template <class C, class Traits = char_traits<C>, class Alloc = allocator<C>>\n",
                "class basic_string { public: basic_string(); basic_string(basic_string&&); basic_string& operator=(basic_string&&); };\n",
                "using string = basic_string<char, char_traits<char>, allocator<char>>;\n",
                "}\n",
            ),
            concat!(
                "#include <string>\n",
                "std::string relay_const_ref(const std::string &value) {\n",
                "  return value;\n",
                "}\n",
                "std::string relay_by_value(std::string value) {\n",
                "  return value;\n",
                "}\n",
            ),
        );

        let by_value = named_procedure(&artifact, "relay_by_value");
        assert_eq!(
            1,
            adjacent_call_backed_transfers(
                by_value,
                TransferKind::Move {
                    invalidation:
                        brokk_bifrost_analysis::analyzer::semantic::MoveInvalidation::Invalidated,
                },
            ),
            "the declared move constructor still selects exactly: {by_value:#?}",
        );

        let const_ref = named_procedure(&artifact, "relay_const_ref");
        assert!(
            const_ref.points().iter().all(|point| {
                point.events.iter().all(|event| {
                    !matches!(
                        event.effect,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Transfer(_),
                            ..
                        }
                    )
                })
            }),
            "an undeclared copy constructor cannot be borrowed from the move constructor: \
             {const_ref:#?}",
        );
        assert!(
            retains_return_transfer_gap(const_ref),
            "the unselectable copy keeps typed return incompleteness: {const_ref:#?}",
        );
    }

    /// The operations a `std::basic_string` call site spells are bound through
    /// the receiver's exact modeled owner and the model's reviewed role, and
    /// the expiring-value cast is bound through the exact namespace the
    /// reached headers declare it in.
    ///
    /// Each publishes the fact its semantics require: `assign` replaces the
    /// receiver's value and is therefore an identity-separating copy into the
    /// receiver's own storage; `append` and `operator+=` add to what the
    /// receiver already holds and therefore publish dependence without
    /// replacing it; `c_str` exposes the receiver's own character storage and
    /// therefore publishes a backing-store relation rather than a copy.
    #[test]
    fn spelled_basic_string_operations_bind_through_their_reviewed_roles() {
        let artifact = materialize_with_basic_string_pack(concat!(
            "#include <string>\n",
            "void mutated(std::string sink, std::string source) {\n",
            "  sink.assign(source);\n",
            "  sink.append(source);\n",
            "  sink += source;\n",
            "}\n",
            "const char* projected(std::string source) {\n",
            "  return source.c_str();\n",
            "}\n",
            "std::string moved(std::string source) {\n",
            "  std::string taken = std::move(source);\n",
            "  std::string assigned;\n",
            "  assigned = std::move(taken);\n",
            "  return assigned;\n",
            "}\n",
        ));

        let mutated = named_procedure(&artifact, "mutated");
        let assign_copies = spelled_transfers(mutated, TransferKind::Copy);
        let [assign_witness] = assign_copies.as_slice() else {
            panic!("`assign` replaces the receiver's value exactly once: {mutated:#?}");
        };
        assert_ne!(
            assign_witness.source, assign_witness.target,
            "the receiver's storage stays distinct from the argument's: {assign_witness:#?}",
        );
        assert_eq!(
            vec![assign_witness.source],
            assign_witness.arguments,
            "the replaced-in value is the operation's written argument: {assign_witness:#?}",
        );
        assert!(
            assign_witness
                .receiver
                .is_some_and(|receiver| receiver != assign_witness.target),
            "a spelled operation runs on the object the source read, while the fact names the binding it wrote: {assign_witness:#?}",
        );
        assert_eq!(
            2,
            mutated
                .points()
                .iter()
                .flat_map(|point| &point.events)
                .filter(|event| matches!(
                    event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        ..
                    }
                ))
                .count(),
            "`append` and `operator+=` add to the receiver without replacing it: {mutated:#?}",
        );

        let projected = named_procedure(&artifact, "projected");
        assert!(
            projected.points().iter().any(|point| {
                point.events.iter().any(|event| {
                    matches!(
                        event.effect,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::BackingStore {
                                offset: brokk_bifrost_analysis::analyzer::semantic::BackingStoreOffset::Zero,
                            },
                            ..
                        }
                    )
                })
            }),
            "a read projection names the receiver's own character storage: {projected:#?}",
        );

        let moved = named_procedure(&artifact, "moved");
        let moves = transfer_witnesses(
            moved,
            TransferKind::Move {
                invalidation:
                    brokk_bifrost_analysis::analyzer::semantic::MoveInvalidation::Invalidated,
            },
        );
        assert_eq!(
            2,
            moves.len(),
            "an expiring operand selects the move constructor and the move assignment: {moved:#?}",
        );
        assert_eq!(
            2,
            moves
                .iter()
                .map(|witness| witness.member.clone())
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            "move construction and move assignment are two distinct declarations: {moves:?}",
        );
    }

    /// None of the spelled operations may be reached by a member's name. A
    /// same-named class in a user namespace publishes no role, a cast written
    /// in another namespace is not the standard library's, and the
    /// `<algorithm>` overload of the same name has another arity and another
    /// meaning.
    #[test]
    fn spelled_basic_string_operations_reject_same_named_near_misses() {
        let artifact = materialize_with_basic_string_pack(concat!(
            "#include <string>\n",
            "namespace decoy {\n",
            "class basic_string { public: basic_string(const basic_string&); basic_string& assign(const basic_string&); basic_string& append(const basic_string&); const char* c_str() const; };\n",
            "template <class T> T&& move(T&& value);\n",
            "}\n",
            "void decoy_members(decoy::basic_string sink, decoy::basic_string source) {\n",
            "  sink.assign(source);\n",
            "  sink.append(source);\n",
            "}\n",
            "std::string decoy_cast(std::string source) {\n",
            "  std::string taken = decoy::move(source);\n",
            "  return taken;\n",
            "}\n",
            "std::string range_overload(std::string first, std::string last, std::string out) {\n",
            "  std::string taken = std::move(first, last, out);\n",
            "  return taken;\n",
            "}\n",
        ));

        for name in ["decoy_members", "decoy_cast", "range_overload"] {
            let procedure = named_procedure(&artifact, name);
            assert!(
                !procedure.points().iter().any(|point| {
                    point.events.iter().any(|event| {
                        matches!(
                            event.effect,
                            SemanticEffect::ValueFlow {
                                kind: ValueFlowKind::Transfer(_)
                                    | ValueFlowKind::BackingStore { .. }
                                    | ValueFlowKind::LanguageDefined,
                                ..
                            }
                        )
                    })
                }),
                "`{name}` must reach no modeled operation by spelling alone: {procedure:#?}",
            );
        }
    }

    #[test]
    fn interrupted_external_header_closure_is_not_published() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        let file = ProjectFile::new(root.clone(), "src/main.cpp");
        file.write("#include <one.hpp>\n").expect("source");
        ProjectFile::new(root.clone(), "fake/include/one.hpp")
            .write("#include <two.hpp>\nclass One {};\n")
            .expect("first header");
        ProjectFile::new(root.clone(), "fake/include/two.hpp")
            .write("class Two {};\n")
            .expect("second header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","fake/include","-c","src/main.cpp"]}]"#)
            .expect("database");
        let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Cpp));
        let analyzer = CppAnalyzer::new(project);
        // The budgeted cache probes cancellation while acquiring the flight,
        // before the leader's build starts. Let acquisition and the start of
        // the walk through, then interrupt after the first external header is
        // parsed, so this covers interrupted build work regardless of how many
        // probes acquisition makes.
        let interrupted = directly_reached_external_headers_while(&analyzer, &file, &|| {
            let counts = analyzer.external_header_closure_work_counts_for_test();
            counts.builds == 0 || counts.external_header_parses == 0
        });
        assert!(interrupted.is_none(), "interrupted work is not an answer");
        let interrupted_counts = analyzer.external_header_closure_work_counts_for_test();
        assert_eq!(1, interrupted_counts.builds);

        let complete = directly_reached_external_headers_while(&analyzer, &file, &|| true)
            .expect("fresh query rebuilds");
        let Some(headers) = complete.headers() else {
            panic!("complete closure");
        };
        assert_eq!(2, headers.len());
        let complete_counts = analyzer.external_header_closure_work_counts_for_test();
        assert_eq!(2, complete_counts.builds);
        assert_eq!(
            interrupted_counts.external_header_parses + 2,
            complete_counts.external_header_parses
        );

        let cached = directly_reached_external_headers_while(&analyzer, &file, &|| true)
            .expect("cached closure");
        assert_eq!(2, cached.headers().expect("complete cached closure").len());
        assert_eq!(
            complete_counts,
            analyzer.external_header_closure_work_counts_for_test(),
            "completed work is published exactly once"
        );
        use brokk_bifrost_core::retention_budget::SelfCharged;
        let charge = complete.allocation_charge().bytes();
        assert!(charge > 0);
        analyzer.external_header_closures.read(
            &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(&analyzer),
            |cache| cache.invalidate_all(),
            |_| brokk_bifrost_analysis::analyzer::workspace_authority::AuthorityInputs::Unnamed,
        );
        let held = analyzer.retention_budget().accounted_bytes();
        assert!(held >= charge);
        drop(cached);
        drop(complete);
        assert_eq!(analyzer.retention_budget().accounted_bytes(), held - charge);
    }
    #[test]
    fn conflicting_compile_context_is_cached_without_claiming_one_header() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        let file = ProjectFile::new(root.clone(), "src/main.cpp");
        file.write("#include <shared.hpp>\n").expect("source");
        ProjectFile::new(root.clone(), "first/include/shared.hpp")
            .write("class First {};\n")
            .expect("first header");
        ProjectFile::new(root.clone(), "second/include/shared.hpp")
            .write("class Second {};\n")
            .expect("second header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(
                r#"[
                    {"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","first/include","-c","src/main.cpp"]},
                    {"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","second/include","-c","src/main.cpp"]}
                ]"#,
            )
            .expect("database");
        let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Cpp));
        let analyzer = CppAnalyzer::new(project);

        for _ in 0..2 {
            let outcome = directly_reached_external_headers_while(&analyzer, &file, &|| true)
                .expect("stable conflicting outcome");
            assert!(outcome.headers().is_none());
        }
        assert_eq!(
            crate::analyzer::cpp::ExternalHeaderClosureWorkCounts {
                builds: 1,
                external_header_parses: 0,
            },
            analyzer.external_header_closure_work_counts_for_test()
        );
    }

    #[test]
    fn analyzer_update_discards_external_header_closure_state() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        use std::collections::BTreeSet;

        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        let file = ProjectFile::new(root.clone(), "src/main.cpp");
        file.write("#include <one.hpp>\n").expect("source");
        ProjectFile::new(root.clone(), "fake/include/one.hpp")
            .write("class One {};\n")
            .expect("first header");
        ProjectFile::new(root.clone(), "fake/include/two.hpp")
            .write("class Two {};\n")
            .expect("second header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","fake/include","-c","src/main.cpp"]}]"#)
            .expect("database");
        let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Cpp));
        let analyzer = CppAnalyzer::new(project);
        let first = directly_reached_external_headers_while(&analyzer, &file, &|| true)
            .expect("first closure");
        assert_eq!(1, first.headers().expect("complete first closure").len());

        file.write("#include <one.hpp>\n#include <two.hpp>\n")
            .expect("updated source");
        let updated = analyzer.update(&BTreeSet::from([file.clone()]));
        let second = directly_reached_external_headers_while(&updated, &file, &|| true)
            .expect("updated closure");
        assert_eq!(2, second.headers().expect("complete updated closure").len());
        assert_eq!(
            crate::analyzer::cpp::ExternalHeaderClosureWorkCounts {
                builds: 1,
                external_header_parses: 2,
            },
            updated.external_header_closure_work_counts_for_test()
        );
    }

    /// #3535: a C call binds the one file-scope function its reached system
    /// header declares, keyed by that declaring header.
    ///
    /// POSIX `connect` is declared at global scope: no namespace or class owns
    /// it. Each layer is pinned at the point that decides it.
    ///
    /// 1. Extraction states the declaration exactly and gives it no owner.
    /// 2. Without the generated header pack nothing proves the callee: the call
    ///    keeps its declared-unindexed boundary and publishes no identity, so
    ///    the spelling `connect` alone never binds a summary.
    /// 3. The generated header pack publishes the declaration under the module
    ///    of its declaring header (`sys/socket`) as a receiverless function,
    ///    and drops nothing as `cpp.member_owner_unavailable`.
    /// 4. The call then binds that one declaration. The trace selects it as the
    ///    external target, and the call-target lookup publishes the exact
    ///    receiverless proof and the resolver-owned identity
    ///    `(cpp, sys/socket, connect)` -- the key a reviewed summary on path
    ///    `sys/socket.h`, symbol `connect` is indexed under.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3535: C calls lost file-scope declarations from reached external headers"
    )]
    fn a_c_call_binds_the_file_scope_function_its_reached_header_declares() {
        let project_temp = tempfile::tempdir().expect("project root");
        let root = project_temp.path().canonicalize().expect("canonical root");
        // The system headers live outside the workspace. That is what makes
        // the angle include an external boundary instead of a workspace file:
        // an include root inside the project would be indexed like any other
        // workspace header and resolve as an ordinary local declaration.
        let system_temp = tempfile::tempdir().expect("system root");
        let system_root = system_temp
            .path()
            .canonicalize()
            .expect("canonical system root");
        let source = "#include <sys/socket.h>\n\nint audit_connect(int fd) {\n    return connect(fd, 0, 0);\n}\n";
        let file = ProjectFile::new(root.clone(), "src/audit_client.c");
        file.write(source).expect("source");
        let header_source = "struct sockaddr;\ntypedef unsigned int socklen_t;\nextern int connect(int fd, const struct sockaddr *address, socklen_t length);\nstruct audit_socket {\n    int socket_fd;\n};\n";
        ProjectFile::new(system_root.clone(), "sys/socket.h")
            .write(header_source)
            .expect("external header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(
                serde_json::json!([{
                    "directory": ".",
                    "file": "src/audit_client.c",
                    "arguments": [
                        "clang",
                        "-isystem",
                        system_root,
                        "-c",
                        "src/audit_client.c"
                    ]
                }])
                .to_string(),
            )
            .expect("database");

        // 1. The declaration is extracted exactly, and it has no owner.
        let declarations = extract_external_declarations(
            &system_root,
            Path::new("sys/socket.h"),
            header_source,
            CppExternalDeclarationLimits::default(),
        );
        assert!(declarations.syntax_complete, "{declarations:#?}");
        let connect = declarations
            .members
            .iter()
            .filter(|member| member.name == "connect")
            .collect::<Vec<_>>();
        let [connect] = connect.as_slice() else {
            panic!("exactly one connect declaration: {declarations:#?}");
        };
        assert_eq!(CppExternalMemberKind::Function, connect.kind);
        assert_eq!(
            None, connect.owner,
            "a C free function is declared at global scope: {connect:#?}"
        );
        assert_eq!(
            Some(CallableArity::exact(3)),
            connect.callable_arity,
            "the declaration's own arity is structured: {connect:#?}"
        );
        assert_eq!(Path::new("sys/socket.h"), connect.source_path);

        let project: Arc<dyn Project> = Arc::new(TestProject::new(root.clone(), Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
                .expect("ephemeral workspace should build");
        let cancellation = CancellationToken::new();
        let cpp =
            brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<CppAnalyzer>(
                workspace.analyzer(),
            )
            .expect("C++ analyzer");
        let closure = directly_reached_external_headers(cpp, &file).expect("header closure");
        let headers = closure
            .headers()
            .expect("the compile context proves the external root");
        assert!(
            headers
                .iter()
                .any(|header| header.relative_path == Path::new("sys/socket.h")),
            "the call site reaches the declaring header: {headers:#?}"
        );

        let start = source.find("connect(fd").expect("call site");
        let request = || DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + "connect".len()),
        };
        let call_target = || {
            let scope = AnalyzerQueryScope::new(workspace.analyzer());
            let [outcome] =
                brokk_bifrost_analysis::analyzer::usages::get_definition::resolve_call_target_batch_with_source(
                    workspace.analyzer(),
                    scope.token(),
                    vec![request()],
                    file.clone(),
                    Arc::from(source),
                    Some(&cancellation),
                )
                .try_into()
                .expect("one call-target outcome");
            outcome
        };

        // 2. No activated declaration surface: the boundary stays unproven.
        let unproven = call_target();
        assert_eq!(
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus::UnresolvableImportBoundary,
            unproven.outcome.status,
            "{unproven:#?}"
        );
        assert!(
            unproven.exact_external_call.is_none() && unproven.external_callee_identity.is_none(),
            "the spelling alone proves no callee: {unproven:#?}"
        );

        // 3. The generated header pack publishes the file-scope declaration
        //    under its header's module.
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
            .expect("ephemeral catalog");
        let activation = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION"))
                .expect("crate version"),
            evidence: Vec::new(),
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let outcome = workspace.activate_dependency_packs(
            &AnalyzerConfig::default(),
            &[DependencyPackEcosystem::Cpp],
            DependencyPackWorkspaceContext {
                catalog: &catalog,
                persistence: None,
                activation: &activation,
                limits: DependencyPackLimits::default(),
                cancellation: &cancellation,
            },
        );
        let preparation = outcome
            .ecosystems
            .first()
            .and_then(|ecosystem| ecosystem.preparation.as_ref())
            .unwrap_or_else(|| panic!("the Cpp ecosystem prepares a pack: {outcome:#?}"));
        assert!(
            preparation.complete,
            "no declaration of the reached header is dropped: {preparation:#?}"
        );
        let overlay = workspace
            .analyzer()
            .semantic_model_overlay_read()
            .published()
            .expect("C++ overlay");
        let published = overlay
            .symbols_named_for("connect", "cpp")
            .records
            .into_iter()
            .filter(|symbol| symbol.language == "cpp" && symbol_is_in_headers(symbol, headers))
            .collect::<Vec<_>>();
        let [published] = published.as_slice() else {
            panic!(
                "the header pack publishes one connect: {:#?}",
                complete_symbols(&overlay)
            );
        };
        assert_eq!(SemanticModelSymbolKind::Function, published.kind);
        assert!(!published.has_receiver(), "{published:#?}");
        assert_eq!("sys/socket.connect", published.qualified_name);
        let owner =
            overlay.symbols_with_id_in_family(published.owner_id.as_deref().expect("owned"), "cpp");
        let [owner] = owner.records.as_slice() else {
            panic!("one header module owns connect: {owner:#?}");
        };
        assert!(is_header_module(owner), "{owner:#?}");
        assert_eq!("sys/socket", owner.qualified_name);
        // The header module is the declaration's owner, not a scope a C++
        // qualified name can spell.
        assert_eq!(
            None,
            external_namespace_model_resolution(
                cpp,
                Some(&overlay),
                &file,
                &["sys/socket".to_owned()]
            )
        );

        // 4. The call binds that one declaration. The name alone still names
        //    nothing: only the resolver's proof indexes a file-scope record.
        assert_eq!(
            (BoundaryStatus::ExternalDeclaredUnindexed, None),
            external_boundary_evidence(cpp, Some(&overlay), &file, "connect"),
        );
        let bound = call_target();
        let proof = bound
            .exact_external_call
            .as_ref()
            .unwrap_or_else(|| panic!("the reached header proves the callee: {bound:#?}"));
        assert_eq!("sys/socket::connect", proof.canonical_callee());
        assert_eq!(3, proof.parameter_count());
        assert!(!proof.has_receiver());
        let identity = bound
            .external_callee_identity
            .as_ref()
            .expect("the resolver-owned identity travels with the proof");
        assert_eq!(
            (Language::Cpp, "sys/socket", "connect"),
            (identity.language(), identity.owner_fqn(), identity.member())
        );
        assert_eq!(
            Some("sys/socket::connect"),
            bound.outcome.resolved_reference_target()
        );
        let [(lookup, trace)] = resolve_definition_batch_with_trace(
            workspace.analyzer(),
            vec![request()],
            file.clone(),
            Arc::from(source),
            &cancellation,
        )
        .try_into()
        .expect("one traced lookup");
        assert!(
            trace.candidates.iter().any(|candidate| {
                matches!(
                    &candidate.candidate,
                    TraceCandidateRef::ExternalRoute { name } if name == "connect"
                ) && candidate.boundary == BoundaryStatus::ExternalIndexed
                    && candidate.external_target.as_deref() == Some(published.id.as_str())
            }),
            "lookup={lookup:#?}\ntrace={trace:#?}"
        );
    }

    #[test]
    fn discovers_and_produces_vector_type_and_member_facts() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "src/main.cpp")
            .write("#include <vector>\n")
            .expect("source");
        ProjectFile::new(root.clone(), "fake/include/vector")
            .write("namespace std { template <typename T> class vector { public: void push_back(const T&); }; }")
            .expect("header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","fake/include","-c","src/main.cpp"]}]"#)
            .expect("database");
        let project = TestProject::new(root, Language::Cpp);
        let discovery = resolve_cpp_semantic_pack_dependencies(
            &project,
            &DependencyPackLimits::default(),
            None,
        );
        assert!(discovery.complete, "{discovery:#?}");
        let [dependency] = discovery.dependencies.as_slice() else {
            panic!("one C++ include-root dependency: {discovery:#?}");
        };
        let ResolvedDependencyArtifactInput::SourceSet {
            root,
            relative_paths,
        } = &dependency.artifacts[0].input
        else {
            panic!("C++ dependency uses a source set");
        };
        let exact = read_exact_source_set(
            root,
            relative_paths,
            DependencyPackLimits::default().max_source_files_per_artifact,
            DependencyPackLimits::default().max_source_path_depth,
            &ArtifactProducerLimits::default(),
        )
        .expect("exact source set");
        let artifact = ExactDependencyArtifact::from_exact(
            DependencyArtifactRole::Declarations,
            ExternalArtifactKind::CppHeaderSourceSet,
            None,
            exact,
        );
        let production = CppDependencyPackAdapter.produce(
            dependency,
            &[artifact],
            &ArtifactProducerLimits::default(),
            None,
        );
        let pack = production.pack.expect("C++ pack");
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("declaration facts");
        };
        let vector = types
            .iter()
            .find(|fact| fact.name == "std.vector")
            .expect("vector type");
        assert!(
            members
                .iter()
                .any(|fact| fact.owner == vector.id && fact.name == "push_back")
        );
    }

    #[test]
    fn cancellation_retains_missing_source_information_without_changing_termination() {
        let (_temp, project) = missing_generated_source_project("widget.h");
        let cancellation = CancellationToken::new();
        cancellation.cancel();

        let discovery = resolve_cpp_semantic_pack_dependencies(
            &project,
            &DependencyPackLimits::default(),
            Some(&cancellation),
        );

        assert!(discovery.cancelled, "{discovery:#?}");
        assert!(!discovery.complete, "{discovery:#?}");
        assert_missing_generated_source_evidence(&discovery);
    }

    #[test]
    fn discovery_failure_retains_missing_source_information() {
        let (_temp, project) = missing_generated_source_project("nested/widget.h");
        let limits = DependencyPackLimits {
            max_source_path_depth: 1,
            ..DependencyPackLimits::default()
        };

        let discovery = resolve_cpp_semantic_pack_dependencies(&project, &limits, None);

        assert!(!discovery.complete, "{discovery:#?}");
        assert!(!discovery.cancelled, "{discovery:#?}");
        assert!(
            discovery
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "cpp.header_discovery_failed"),
            "{discovery:#?}"
        );
        assert_missing_generated_source_evidence(&discovery);
    }

    #[test]
    fn discovery_uses_project_source() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        let source = ProjectFile::new(root.clone(), "src/main.cpp");
        source
            .write("#include <widget.h>\nint main() { return 0; }\n")
            .expect("project source");
        ProjectFile::new(root.clone(), "fake/include/widget.h")
            .write("class Widget {};\n")
            .expect("header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","fake/include","-c","src/main.cpp"]}]"#)
            .expect("database");
        let project = TestProject::new(root.clone(), Language::Cpp);

        let discovery = resolve_cpp_semantic_pack_dependencies(
            &project,
            &DependencyPackLimits::default(),
            None,
        );

        assert!(discovery.complete, "{discovery:#?}");
        assert_eq!(
            vec![(
                root_dependency_name(&root.join("fake/include")),
                "fake/include".to_owned(),
                vec!["widget.h".to_owned()],
            )],
            discovered_header_sets(&discovery, &root)
        );
    }

    #[test]
    fn unreadable_named_sources_are_bounded_without_losing_readable_siblings() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        std::fs::create_dir_all(root.join("src")).expect("source directory");
        std::fs::write(root.join("src/bad_one.cpp"), b"int bad_one() {\0}\n")
            .expect("first NUL-bearing source");
        std::fs::write(root.join("src/bad_two.cpp"), b"int bad_two() {\0}\n")
            .expect("second NUL-bearing source");
        ProjectFile::new(root.clone(), "src/good.cpp")
            .write("#include <widget.h>\n")
            .expect("readable source");
        ProjectFile::new(root.clone(), "fake/include/widget.h")
            .write("class Widget {};\n")
            .expect("header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(
                r#"[
                    {"directory":".","file":"src/bad_one.cpp","arguments":["clang++","-isystem","fake/include","-c","src/bad_one.cpp"]},
                    {"directory":".","file":"src/bad_two.cpp","arguments":["clang++","-isystem","fake/include","-c","src/bad_two.cpp"]},
                    {"directory":".","file":"src/good.cpp","arguments":["clang++","-isystem","fake/include","-c","src/good.cpp"]}
                ]"#,
            )
            .expect("database");
        let project = TestProject::new(root.clone(), Language::Cpp);
        let limits = DependencyPackLimits {
            max_diagnostics: 1,
            ..DependencyPackLimits::default()
        };

        let discovery = resolve_cpp_semantic_pack_dependencies(&project, &limits, None);

        assert!(!discovery.complete, "{discovery:#?}");
        assert_eq!(1, discovery.diagnostics.len(), "{discovery:#?}");
        assert_eq!(
            1,
            discovery.suppressed_diagnostics.total(),
            "{discovery:#?}"
        );
        let diagnostic = &discovery.diagnostics[0];
        assert_eq!("cpp.header_discovery_failed", diagnostic.code);
        assert_eq!(
            Some(Path::new("src/bad_one.cpp")),
            diagnostic.location.as_deref().map(Path::new)
        );
        assert_eq!(
            vec![(
                root_dependency_name(&root.join("fake/include")),
                "fake/include".to_owned(),
                vec!["widget.h".to_owned()],
            )],
            discovered_header_sets(&discovery, &root),
            "the readable source still contributes its include root"
        );
    }

    #[test]
    fn dependency_limit_makes_discovery_incomplete() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "src/main.cpp")
            .write("#include <one.hpp>\n#include <two.hpp>\nint main() {}\n")
            .expect("source");
        ProjectFile::new(root.clone(), "first/include/one.hpp")
            .write("class One {};\n")
            .expect("first header");
        ProjectFile::new(root.clone(), "second/include/two.hpp")
            .write("class Two {};\n")
            .expect("second header");
        ProjectFile::new(root.clone(), "compile_commands.json")
            .write(r#"[{"directory":".","file":"src/main.cpp","arguments":["clang++","-isystem","first/include","-isystem","second/include","-c","src/main.cpp"]}]"#)
            .expect("database");
        let project = TestProject::new(root, Language::Cpp);
        let limits = DependencyPackLimits {
            max_dependencies: 1,
            ..DependencyPackLimits::default()
        };

        let discovery = resolve_cpp_semantic_pack_dependencies(&project, &limits, None);

        assert!(!discovery.complete, "{discovery:#?}");
        assert_eq!(1, discovery.dependencies.len());
        assert_eq!(1, discovery.suppressed_diagnostics.total());
        assert!(
            discovery
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.dependencies"),
            "{discovery:#?}"
        );
    }

    #[test]
    fn activated_basic_string_pack_lowers_exact_copy_and_move_operations() {
        let source = concat!(
            "#include <string>\n",
            "std::string copy(std::string source) {\n",
            "  std::string copied = source;\n",
            "  std::string assigned;\n",
            "  assigned = source;\n",
            "  return copied;\n",
            "}\n",
            "std::string relay(std::string source) {\n",
            "  return source;\n",
            "}\n",
            "std::string relay_local(std::string source) {\n",
            "  std::string local = source;\n",
            "  return local;\n",
            "}\n",
            "std::string relay_const(const std::string source) {\n",
            "  return source;\n",
            "}\n",
            "std::string from_literal() {\n",
            "  return \"tainted\";\n",
            "}\n",
            "std::string from_wide_literal() {\n",
            "  return L\"tainted\";\n",
            "}\n",
        );
        let artifact = materialize_with_basic_string_pack(source);

        let copy = named_procedure(&artifact, "copy");
        assert_eq!(
            2,
            adjacent_call_backed_transfers(copy, TransferKind::Copy),
            "exact copy construction and assignment must publish adjacent call-backed transfers: {copy:#?}",
        );

        let relay = named_procedure(&artifact, "relay");
        assert_eq!(
            1,
            adjacent_call_backed_transfers(
                relay,
                TransferKind::Move {
                    invalidation:
                        brokk_bifrost_analysis::analyzer::semantic::MoveInvalidation::Invalidated,
                },
            ),
            "a by-value basic_string parameter return must publish one adjacent call-backed invalidating move: {relay:#?}",
        );
        assert_eq!(
            1,
            relay
                .points()
                .iter()
                .flat_map(|point| &point.events)
                .filter(|event| matches!(
                    event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Return,
                        ..
                    }
                ))
                .count(),
            "the moved value must feed the procedure's normal return port: {relay:#?}",
        );
        assert!(
            !retains_return_transfer_gap(relay),
            "an exact parameter move return must not retain a return-transfer gap: {relay:#?}",
        );

        let relay_local = named_procedure(&artifact, "relay_local");
        assert_eq!(
            1,
            adjacent_call_backed_transfers(relay_local, TransferKind::Copy),
            "named-local copy initialization remains an exact copy transfer: {relay_local:#?}",
        );
        assert!(
            retains_return_transfer_gap(relay_local),
            "returning a named local must retain its typed return-transfer gap: {relay_local:#?}",
        );

        let relay_const = named_procedure(&artifact, "relay_const");
        assert!(
            !relay_const
                .points()
                .iter()
                .any(|point| point.events.iter().any(|event| {
                    matches!(
                        event.effect,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Transfer(
                                brokk_bifrost_analysis::analyzer::semantic::ValueTransfer {
                                    kind: TransferKind::Move { .. },
                                    ..
                                }
                            ),
                            ..
                        }
                    )
                })),
            "a const by-value parameter cannot select the move constructor: {relay_const:#?}",
        );
        assert_eq!(
            1,
            adjacent_call_backed_transfers(relay_const, TransferKind::Copy),
            "a const by-value parameter return selects the copy constructor: {relay_const:#?}",
        );
        assert!(
            !relay_const.gaps().iter().any(|gap| {
                gap.capability == SemanticCapability::Values
                    && gap.impacts.contains(SemanticGapImpact::ReturnTransfer)
            }),
            "an exact copy-constructed return must not retain a return-transfer gap: {relay_const:#?}",
        );

        let from_literal = named_procedure(&artifact, "from_literal");
        assert_eq!(
            1,
            adjacent_call_backed_transfers(
                from_literal,
                TransferKind::Conversion {
                    preservation:
                        brokk_bifrost_analysis::analyzer::semantic::ValuePreservation::Preserving,
                },
            ),
            "narrow character data must use the exact value-preserving constructor: {from_literal:#?}",
        );
        assert!(
            !retains_return_transfer_gap(from_literal),
            "an exact character-data return must not retain a return-transfer gap: {from_literal:#?}",
        );
        assert_eq!(
            1,
            from_literal
                .points()
                .iter()
                .flat_map(|point| &point.events)
                .filter(|event| matches!(
                    event.effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Return,
                        ..
                    }
                ))
                .count(),
            "the exact character-data construction must feed the normal return port: {from_literal:#?}",
        );

        let from_wide_literal = named_procedure(&artifact, "from_wide_literal");
        assert!(
            !from_wide_literal
                .points()
                .iter()
                .any(|point| point.events.iter().any(|event| {
                    matches!(
                        event.effect,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::Transfer(_),
                            ..
                        }
                    )
                })),
            "a wide literal must not acquire the narrow character-data constructor: {from_wide_literal:#?}",
        );
        assert!(
            retains_return_transfer_gap(from_wide_literal),
            "the rejected wide-literal return must retain typed incompleteness: {from_wide_literal:#?}",
        );
    }

    #[test]
    fn unavailable_compile_context_is_cached_without_claiming_headers() {
        let temp = tempfile::tempdir().expect("temp root");
        let root = temp.path().canonicalize().expect("canonical root");
        let file = ProjectFile::new(root.clone(), "src/main.cpp");
        file.write("#include <missing.hpp>\n").expect("source");
        let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Cpp));
        let analyzer = CppAnalyzer::new(project);

        for _ in 0..2 {
            let outcome = directly_reached_external_headers_while(&analyzer, &file, &|| true)
                .expect("stable unavailable outcome");
            assert!(outcome.headers().is_none());
        }
        assert_eq!(
            crate::analyzer::cpp::ExternalHeaderClosureWorkCounts {
                builds: 1,
                external_header_parses: 0,
            },
            analyzer.external_header_closure_work_counts_for_test()
        );
    }
}
