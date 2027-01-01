pub(crate) use brokk_bifrost_jvm::java::primitives::{primitive_for_name, primitive_widens};

use crate::analyzer::java::JavaAnalyzer;

use crate::analyzer::java::imports::JavaTypeResolution;

use crate::analyzer::jvm::external::JvmExternalDeclarationSource;

use crate::analyzer::java::unshadowed::{UseSite, enclosing_class_units_at};
use crate::analyzer::jvm::external::JvmExternalType;
use crate::analyzer::jvm::external::QueryGapRecorder;
use brokk_bifrost_jvm::java::graph_support::JavaTypeName;

use brokk_bifrost_analysis::analyzer::semantic_model::overlay::jvm_external::JvmExternalTypeKind;

use crate::analyzer::jvm::java_array_dimension_count;

use brokk_bifrost_analysis::analyzer::lexical_definitions::LexicalBindingResolution;

use brokk_bifrost_analysis::analyzer::lexical_definitions::formal_parameter_slots_for_owner_with_nodes;

use brokk_bifrost_analysis::analyzer::lexical_definitions::parameter_owner_for_range;

use brokk_bifrost_analysis::analyzer::lexical_definitions::resolve_lexical_binding;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::semantic::LengthDelimitedDigest;
use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;
use brokk_bifrost_analysis::analyzer::semantic_model::universal_root_name_for_language;

use brokk_bifrost_analysis::analyzer::usages::call_conversion::ArgumentTypeConversion;

use brokk_bifrost_analysis::analyzer::usages::call_conversion::CallArgumentConversionProver;

use brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionKind;

use brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionUnknown;

use brokk_bifrost_analysis::analyzer::usages::call_conversion::ExternalConversionIdentity;

use brokk_bifrost_analysis::analyzer::usages::call_conversion::ExternalConversionProvenance;

use brokk_bifrost_jvm::java::conversion::{JavaConversion, primitive_to_named_reference};
use brokk_bifrost_jvm::java::primitives::JavaPrimitive;

use brokk_bifrost_analysis::analyzer::usages::call_conversion::ModelArgumentApplicability;

use brokk_bifrost_analysis::analyzer::usages::call_conversion::ResolvedConversionType;

use crate::analyzer::usages::get_definition::java::JavaResolutionSession;

use crate::analyzer::usages::get_definition::java::JavaSourceInvocationReturn;

use crate::analyzer::usages::get_definition::java::java_external_constructor;

use crate::analyzer::usages::get_definition::java::java_external_field_type;
use crate::analyzer::usages::get_definition::java::{
    JavaConstructorSelection, java_constructor_selection, java_modeled_constructor_exists,
};

use crate::analyzer::usages::get_definition::java::java_external_invocation_return_type;

use crate::analyzer::usages::get_definition::java::{
    a2_java_source_invocation_return_declaration, java_source_invocation_return_declaration,
};

use crate::analyzer::usages::get_definition::java::java_type_text_with_context;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;

use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::tree_walk::root_node as root_of;
use brokk_bifrost_core::analyzer::tree_walk::unwrap_parenthesized_expression;
use brokk_bifrost_jvm::java::declarations::{
    explicit_java_source_visibility, java_modifier_keywords, node_text,
};
use brokk_bifrost_jvm::java::graph::return_type::java_type_name_components;
use brokk_bifrost_jvm::java::graph_support::{
    java_has_anonymous_class_body, java_object_creation_enclosing_expression,
    java_type_parameter_in_scope,
};
use tree_sitter::Node;

/// Prove a selected Java constructor result is the exact external class of a
/// selected Java workspace formal. Mixed-JVM formals stay Open: this hook may
/// only interpret Java grammar. Same-pack equality is a bounded supported
/// subset, not evidence that a different pack is invalid. Supertype/interface
/// widening stays Open until a selected-relation witness exists for it.
pub(super) fn modeled_result_formal_identity(
    workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
    origin: &brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::heap::ModeledFreshCallResultOrigin,
    target: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
    target_ordinal: u32,
    request: &mut brokk_bifrost_analysis::analyzer::semantic::SemanticRequest<'_>,
    reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
) -> Result<
    brokk_bifrost_analysis::analyzer::languages::SelectedIdentityConversion,
    brokk_bifrost_analysis::analyzer::semantic::SemanticProviderError,
> {
    use brokk_bifrost_analysis::analyzer::languages::SelectedIdentityConversion as Conversion;
    use brokk_bifrost_analysis::analyzer::semantic::{
        FormalMultiplicity, SemanticBudgetDimension, SemanticValueKind, SemanticWork,
    };
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelCallableKey, SemanticModelSymbolKind,
    };
    use brokk_bifrost_core::analyzer::model::LanguageDialect;

    let unknown = || Ok(Conversion::Unknown);
    let java_language = LanguageDialect::Standard(Language::Java);
    if request.stop_observed()
        || origin.call.procedure().artifact().key().language() != java_language
        || target.artifact().key().language() != java_language
        || !origin.proves_complete_fresh_result()
        || origin.target.has_receiver()
        || origin.target.selected_jdk_artifact().is_some()
    {
        // JDK selection carries an artifact SHA, while Java's external type
        // identity carries a ClassFile/SourceJar path. No resolver-owned
        // path-to-selected-artifact receipt is projected here yet.
        return unknown();
    }
    let mut formals = target.semantics().values().iter().filter(|value| {
        matches!(value.kind, SemanticValueKind::Parameter {
            ordinal, multiplicity: FormalMultiplicity::One, ..
        } if ordinal == target_ordinal)
    });
    if formals.next().is_none() || formals.next().is_some() {
        return unknown();
    }
    let analyzer = workspace.analyzer();
    let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) else {
        return unknown();
    };
    let project = analyzer.project();
    let Some(source_file) = project.file_by_rel_path(std::path::Path::new(
        origin.call.procedure().artifact().key().path().as_str(),
    )) else {
        return unknown();
    };
    let Some(formal_file) = project.file_by_rel_path(std::path::Path::new(
        target.artifact().key().path().as_str(),
    )) else {
        return unknown();
    };
    let Some(source) = workspace
        .held_program_semantics_artifact_source(&source_file, request)?
        .held_or_refused()?
    else {
        return unknown();
    };
    let Some(formal_source) = workspace
        .held_program_semantics_artifact_source(&formal_file, request)?
        .held_or_refused()?
    else {
        return unknown();
    };
    if source.key() != origin.call.procedure().artifact().key()
        || formal_source.key() != target.artifact().key()
    {
        return unknown();
    }
    let source_work = SemanticWork {
        nested_entries: source
            .source()
            .len()
            .saturating_add(formal_source.source().len()),
        ..Default::default()
    };
    if request.budget.check_admission(source_work).is_err() {
        request
            .budget
            .note_external_stop(SemanticBudgetDimension::NestedEntries);
        return unknown();
    }
    request.budget.charge_work(source_work);
    let _model_scope = match AnalyzerQueryScope::pin_selected_model_snapshot(analyzer) {
        Ok(scope) => scope,
        Err(_) => {
            reuse.join_in(
                brokk_bifrost_analysis::analyzer::i_analyzer::execution_dependent(analyzer),
            );
            return unknown();
        }
    };
    let scope = AnalyzerQueryScope::new(analyzer);
    let (Some(source_syntax), Some(formal_syntax)) = (
        java.inner.prepared_syntax(scope.token(), &source_file),
        java.inner.prepared_syntax(scope.token(), &formal_file),
    ) else {
        return unknown();
    };
    if source_syntax.source() != source.source()
        || formal_syntax.source() != formal_source.source()
        || source_syntax.tree().root_node().has_error()
        || formal_syntax.tree().root_node().has_error()
    {
        return unknown();
    }
    let call_range =
        brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::exact_call_range(
            &origin.call,
        )?;
    let Some(call_node) = source_syntax
        .tree()
        .root_node()
        .named_descendant_for_byte_range(call_range.start_byte, call_range.end_byte)
    else {
        return unknown();
    };
    if call_node.kind() != "object_creation_expression"
        || call_node.start_byte() != call_range.start_byte
        || call_node.end_byte() != call_range.end_byte
    {
        return unknown();
    }
    let definitions = AnalyzerDefinitionLookup::new(java, Language::Java);
    let cancellation = java.active_query_cancellation();
    let session = JavaResolutionSession::bounded(
        &definitions,
        ReceiverAnalysisBudget::default(),
        cancellation.as_ref(),
    )
    .with_type_names(&crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled());
    let selected = java_external_constructor(
        java,
        scope.token(),
        java,
        &session,
        &source_file,
        source.source(),
        call_node,
    );
    let BoundedResolution::Complete {
        value: Some((owner, member, arity)),
        work,
    } = session.finish(selected)
    else {
        return unknown();
    };
    let resolution_work = SemanticWork {
        nested_entries: work
            .scope_nodes
            .saturating_add(work.setup_nodes)
            .saturating_add(work.summary_expansions)
            .saturating_add(work.resolution_rounds),
        ..Default::default()
    };
    if request.budget.check_admission(resolution_work).is_err() {
        request
            .budget
            .note_external_stop(SemanticBudgetDimension::NestedEntries);
        return unknown();
    }
    request.budget.charge_work(resolution_work);
    if owner != origin.target.owner_fqn()
        || member != origin.target.member()
        || arity != origin.target.arity()
        || origin.target.has_receiver()
    {
        return unknown();
    }
    let model_read = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
    let Some(overlay) = model_read.as_ref() else {
        return unknown();
    };
    let selected_callable = overlay.callable_for_target(SemanticModelCallableKey::new(
        "java", &owner, &member, false, arity,
    ));
    let Some(constructor) = selected_callable.unique() else {
        return unknown();
    };
    let Some(type_node) = call_node.child_by_field_name("type") else {
        return unknown();
    };
    let Ok(ResolvedConversionType::External {
        identity: origin_identity,
    }) = resolve_type_node(
        java,
        scope.token(),
        model_read.clone(),
        &source_file,
        type_node,
        source.source(),
        &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
    )
    else {
        return unknown();
    };
    let Some(owner_declaration) = origin_identity.model_declaration(overlay) else {
        return unknown();
    };
    if !origin_identity.declaration_is_class()
        || owner_declaration.declaration_is_abstract
        || constructor.kind != SemanticModelSymbolKind::Constructor
        || constructor.has_receiver()
        || owner_declaration.provenance.pack_digest != origin.summary.shard.manifest.semantic_sha256
        || owner_declaration.provenance.pack_id != origin.summary.shard.manifest.pack_id
        || constructor.owner_id.as_deref() != Some(owner_declaration.id.as_str())
        || constructor.provenance.pack_id != origin.summary.shard.manifest.pack_id
        || constructor.provenance.pack_digest != origin.summary.shard.manifest.semantic_sha256
    {
        return unknown();
    }
    if let Some(descriptor) = origin.target.selected_external_descriptor.as_ref() {
        let Some(snapshot) = analyzer.active_semantic_model_snapshot() else {
            return unknown();
        };
        // An open owner read cannot prove the descriptor, so it stays unknown.
        let Ok(Some((provider, record))) =
            brokk_bifrost_analysis::analyzer::store::active_models::selected_external_descriptor(
                snapshot.active_models(),
                descriptor,
                "java",
            )
        else {
            return unknown();
        };
        if provider != constructor.provenance.pack_digest
            || record != constructor.provenance.record_id
            || descriptor.owner.owner_fqn.as_ref() != owner
            || descriptor.owner.provider_id.as_ref() != brokk_bifrost_analysis::analyzer::store::jvm_external_publication::jvm_external_provider_id(&provider)
        {
            return unknown();
        }
    }
    let span = target.semantics().locator().anchor().span();
    let formal_range =
        brokk_bifrost_analysis::analyzer::semantic::type_flow::analyzer_range_for_span(span);
    let Some(formal_owner) = parameter_owner_for_range(
        Language::Java,
        formal_syntax.tree().root_node(),
        &formal_range,
    ) else {
        return unknown();
    };
    let Some(slots) = formal_parameter_slots_for_owner_with_nodes(
        Language::Java,
        formal_owner,
        formal_source.source(),
    ) else {
        return unknown();
    };
    let Some((slot, formal)) = slots
        .into_iter()
        .filter(|(slot, _)| !slot.receiver)
        .nth(target_ordinal as usize)
    else {
        return unknown();
    };
    if slot.variadic.is_some() {
        return unknown();
    }
    let Ok(JavaConversionType::Value(ResolvedConversionType::External {
        identity: formal_identity,
    })) = resolve_formal_type(
        java,
        scope.token(),
        model_read.clone(),
        &formal_file,
        formal,
        formal_source.source(),
        &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
    )
    else {
        return unknown();
    };
    Ok(
        if !request.stop_observed()
            && formal_identity.declaration_is_class()
            && formal_identity.model_declaration(overlay).is_some()
            && origin_identity == formal_identity
        {
            Conversion::Identity
        } else {
            Conversion::Unknown
        },
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TypeResolutionFailure {
    Unresolved,
    AmbiguousBinding,
    GenericSubstitution,
    UnsupportedConversion,
    ProviderStopped,
    BudgetExhausted,
    Cancelled,
}

impl TypeResolutionFailure {
    fn source(self) -> ConversionUnknown {
        match self {
            Self::Unresolved => ConversionUnknown::UnresolvedSourceType,
            Self::AmbiguousBinding => ConversionUnknown::AmbiguousBinding,
            Self::GenericSubstitution => ConversionUnknown::GenericSubstitution,
            Self::UnsupportedConversion => ConversionUnknown::UnsupportedConversion,
            Self::ProviderStopped => ConversionUnknown::IncompleteHierarchy,
            Self::BudgetExhausted => ConversionUnknown::BudgetExhausted,
            Self::Cancelled => ConversionUnknown::Cancelled,
        }
    }

    fn target(self) -> ConversionUnknown {
        match self {
            Self::Unresolved => ConversionUnknown::UnresolvedTargetType,
            Self::AmbiguousBinding => ConversionUnknown::AmbiguousBinding,
            Self::GenericSubstitution => ConversionUnknown::GenericSubstitution,
            Self::UnsupportedConversion => ConversionUnknown::UnsupportedConversion,
            Self::ProviderStopped => ConversionUnknown::IncompleteHierarchy,
            Self::BudgetExhausted => ConversionUnknown::BudgetExhausted,
            Self::Cancelled => ConversionUnknown::Cancelled,
        }
    }
}

/// The Java view of one conversion side. Arrays are modeled structurally from
/// tree-sitter declaration shapes and model `TypeRef` terms. The shared
/// conversion fact records the element pair with its proven kind; this layer
/// owns array identity so a lexical `String[]` actual applies only to an
/// `Array(String)` model formal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JavaConversionType {
    Value(ResolvedConversionType),
    Array(Box<JavaConversionType>),
}

pub(crate) const JAVA_EXPRESSION_DEPTH_LIMIT: usize = 8;
const JAVA_ARRAY_RANK_LIMIT: usize = 32;

/// The doubt a Scala or Kotlin type adds to a proof that typed Java names
/// through `log`: any peer class matching a consulted name means the Java-only
/// answer may name the wrong type. `analyzer` must be the workspace analyzer so
/// the peer analyzers are found (`peer_types::decide` resolves them from it).
fn peer_doubt(
    analyzer: &dyn IAnalyzer,
    log: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Option<ConversionUnknown> {
    let lookup = AnalyzerDefinitionLookup::new(analyzer, Language::Java);
    match crate::analyzer::jvm::peer_types::decide(log, analyzer, &lookup) {
        Ok(found) if found.is_empty() => None,
        Ok(_) => Some(ConversionUnknown::AmbiguousBinding),
        Err(()) => Some(ConversionUnknown::IncompleteHierarchy),
    }
}

/// Run one Java-only typing proof under a request log and fail it closed when
/// a peer type matches a name the proof consulted. A proof that already failed
/// keeps its own reason.
fn peer_checked<T>(
    analyzer: &dyn IAnalyzer,
    prove: impl FnOnce(
        &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
    ) -> Result<T, ConversionUnknown>,
) -> Result<T, ConversionUnknown> {
    let log = crate::analyzer::jvm::peer_types::JavaTypeNameLog::default();
    log.activate(analyzer);
    let proved = prove(&log)?;
    peer_doubt(analyzer, &log).map_or(Ok(proved), Err)
}

/// Prove the conversion for one Java actual/formal pair.
///
/// The caller supplies the exact expression and formal declaration nodes from
/// their parser snapshots. This adapter deliberately has no fallback based on
/// rendered signatures or source spelling: a type is accepted only when the
/// workspace declaration index or the activated external declaration surface
/// proves it.
#[allow(clippy::too_many_arguments)] // Mirrors the language prover inputs, including its source cache.
pub(crate) fn prove_argument(
    sources: &brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionContext<'_>,
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    actual: Node<'_>,
    source: &str,
    formal_file: &ProjectFile,
    formal: Node<'_>,
    formal_source: &str,
) -> Result<ArgumentTypeConversion, ConversionUnknown> {
    peer_checked(analyzer, |type_names| {
        prove_argument_typed(
            sources,
            analyzer,
            file,
            actual,
            source,
            formal_file,
            formal,
            formal_source,
            type_names,
        )
    })
}

#[allow(clippy::too_many_arguments)] // Same inputs as `prove_argument` plus the request's name log.
fn prove_argument_typed(
    sources: &brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionContext<'_>,
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    actual: Node<'_>,
    source: &str,
    formal_file: &ProjectFile,
    formal: Node<'_>,
    formal_source: &str,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<ArgumentTypeConversion, ConversionUnknown> {
    if file.language() != Language::Java || formal_file.language() != Language::Java {
        return Err(ConversionUnknown::UnsupportedLanguage);
    }

    let java =
        resolve_analyzer::<JavaAnalyzer>(analyzer).ok_or(ConversionUnknown::UnsupportedLanguage)?;
    let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
    let scope = AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
    let token = scope.token();

    let target = if sources.fixed_array_invocation.is_some() && formal.kind() == "spread_parameter"
    {
        let type_node = brokk_bifrost_jvm::java::declarations::spread_parameter_type_node(formal)
            .ok_or(ConversionUnknown::UnresolvedTargetType)?;
        let (element, rank) = java_type_node_shape(type_node)?;
        let rank = rank
            .checked_add(1)
            .filter(|rank| *rank <= JAVA_ARRAY_RANK_LIMIT)
            .ok_or(ConversionUnknown::BudgetExhausted)?;
        let element = resolve_type_node(
            java,
            token,
            packs.clone(),
            formal_file,
            element,
            formal_source,
            type_names,
        )
        .map_err(TypeResolutionFailure::target)?;
        array_java_type(element, rank)
    } else {
        resolve_formal_type(
            java,
            token,
            packs.clone(),
            formal_file,
            formal,
            formal_source,
            type_names,
        )?
    };
    // Native selection has certified the implicit array formal. Render its
    // conversion with the same selected static-type classifier used by model
    // formals, including null and covariant arrays.
    #[cfg(any(test, feature = "test-support"))]
    if sources.fixed_array_invocation.is_some() && formal.kind() == "spread_parameter" {
        let target = java_conversion_type_ref(target)
            .ok_or(ConversionUnknown::UnresolvedTargetType)?
            .ty;
        return match native_argument_applicability(analyzer, java, file, actual, source, &target) {
            ModelArgumentApplicability::Applicable(conversion) => Ok(*conversion),
            ModelArgumentApplicability::Inapplicable => {
                Err(ConversionUnknown::UnsupportedConversion)
            }
            ModelArgumentApplicability::Unknown(reason) => Err(reason),
        };
    }
    let source_type = resolve_actual_type_bounded(
        Some(sources),
        java,
        token,
        packs.clone(),
        file,
        actual,
        source,
        JAVA_EXPRESSION_DEPTH_LIMIT,
        type_names,
    )?;

    classify_java_conversion_with_hierarchy(java, packs.as_deref(), source_type, target)
}

pub use brokk_bifrost_analysis::analyzer::usages::call_conversion::JavaLocalAssignmentEvidence;

/// One query-owned parser snapshot used to prove local assignment conversions.
/// The caller binds this source to its immutable semantic artifact and charges
/// source retention and conversion work before requesting proofs.
pub struct JavaLocalAssignmentConversionProver<'a> {
    analyzer: &'a dyn IAnalyzer,
    file: ProjectFile,
    source: String,
    tree: tree_sitter::Tree,
    source_digest: StableDigest,
}

impl brokk_bifrost_analysis::analyzer::usages::call_conversion::LocalAssignmentConversionProver
    for JavaLocalAssignmentConversionProver<'_>
{
    fn prove(
        &self,
        assignment: brokk_bifrost_core::analyzer::model::Range,
        target_binding: brokk_bifrost_core::analyzer::model::Range,
    ) -> Result<JavaLocalAssignmentEvidence, ConversionUnknown> {
        JavaLocalAssignmentConversionProver::prove(self, assignment, target_binding)
    }
}

impl<'a> JavaLocalAssignmentConversionProver<'a> {
    pub fn new(
        analyzer: &'a dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
    ) -> Result<Self, ConversionUnknown> {
        if file.language() != Language::Java {
            return Err(ConversionUnknown::UnsupportedLanguage);
        }
        if !analyzer.indexed_source_matches(file, source) {
            return Err(ConversionUnknown::UnresolvedSourceType);
        }
        let tree = parse_tree_for_language(file, Language::Java, source)
            .ok_or(ConversionUnknown::UnsupportedExpression)?;
        Ok(Self {
            analyzer,
            file: file.clone(),
            source: source.to_owned(),
            tree,
            source_digest: StableDigest::sha256(source.as_bytes()),
        })
    }

    pub fn prove(
        &self,
        assignment: brokk_bifrost_core::analyzer::model::Range,
        target_binding: brokk_bifrost_core::analyzer::model::Range,
    ) -> Result<JavaLocalAssignmentEvidence, ConversionUnknown> {
        let root = self.tree.root_node();
        let mut node = root
            .named_descendant_for_byte_range(assignment.start_byte, assignment.end_byte)
            .ok_or(ConversionUnknown::UnsupportedExpression)?;
        if node.start_byte() != assignment.start_byte || node.end_byte() != assignment.end_byte {
            return Err(ConversionUnknown::UnsupportedExpression);
        }
        // An event can be anchored on the initializer or its containing write.
        // Ascend only through transparent syntax, never a call or another write.
        while !matches!(node.kind(), "variable_declarator" | "assignment_expression") {
            let parent = node
                .parent()
                .ok_or(ConversionUnknown::UnsupportedExpression)?;
            if parent.child_by_field_name("value") != Some(node)
                && parent.child_by_field_name("right") != Some(node)
                && parent.kind() != "parenthesized_expression"
            {
                return Err(ConversionUnknown::UnsupportedExpression);
            }
            node = parent;
        }
        if node.has_error() || node.is_missing() {
            return Err(ConversionUnknown::UnsupportedExpression);
        }
        let (name, actual, declaration) = if node.kind() == "variable_declarator" {
            if node
                .parent()
                .is_none_or(|parent| parent.kind() != "local_variable_declaration")
            {
                return Err(ConversionUnknown::UnsupportedExpression);
            }
            (
                node.child_by_field_name("name")
                    .ok_or(ConversionUnknown::UnresolvedTargetType)?,
                node.child_by_field_name("value")
                    .ok_or(ConversionUnknown::UnresolvedSourceType)?,
                node,
            )
        } else {
            let operator = node
                .child_by_field_name("operator")
                .ok_or(ConversionUnknown::UnsupportedExpression)?;
            if operator.kind() != "=" {
                return Err(ConversionUnknown::UnsupportedConversion);
            }
            let name = node
                .child_by_field_name("left")
                .ok_or(ConversionUnknown::UnresolvedTargetType)?;
            if name.kind() != "identifier" {
                return Err(ConversionUnknown::UnsupportedExpression);
            }
            let binding = resolve_lexical_binding(
                Language::Java,
                root,
                &self.source,
                name.start_byte(),
                name.end_byte(),
                node_text(name, &self.source),
            )
            .ok_or(ConversionUnknown::UnresolvedTargetType)?;
            let LexicalBindingResolution::OtherLocal(binding) = binding else {
                return Err(ConversionUnknown::UnsupportedExpression);
            };
            if binding.name_range.start_byte >= name.start_byte() {
                return Err(ConversionUnknown::AmbiguousBinding);
            }
            let declaration = root
                .named_descendant_for_byte_range(
                    binding.declaration_range.start_byte,
                    binding.declaration_range.end_byte,
                )
                .ok_or(ConversionUnknown::UnresolvedTargetType)?;
            (
                name,
                node.child_by_field_name("right")
                    .ok_or(ConversionUnknown::UnresolvedSourceType)?,
                declaration,
            )
        };
        if name.kind() != "identifier"
            || declaration.kind() != "variable_declarator"
            || declaration
                .parent()
                .is_none_or(|parent| parent.kind() != "local_variable_declaration")
        {
            return Err(ConversionUnknown::UnsupportedExpression);
        }
        let declared_name = declaration
            .child_by_field_name("name")
            .ok_or(ConversionUnknown::UnresolvedTargetType)?;
        let target_matches = [declared_name, declaration].into_iter().any(|candidate| {
            candidate.start_byte() == target_binding.start_byte
                && candidate.end_byte() == target_binding.end_byte
        });
        if !target_matches {
            return Err(ConversionUnknown::AmbiguousBinding);
        }
        // Cross-lambda/class copies require capture semantics, not lexical name lookup.
        fn owner(mut node: Node<'_>) -> Option<usize> {
            loop {
                if matches!(
                    node.kind(),
                    "method_declaration"
                        | "constructor_declaration"
                        | "lambda_expression"
                        | "static_initializer"
                ) {
                    return Some(node.id());
                }
                node = node.parent()?;
            }
        }
        if owner(node).is_none() || owner(node) != owner(declaration) {
            return Err(ConversionUnknown::UnsupportedExpression);
        }
        let mut source_node = actual;
        while source_node.kind() == "parenthesized_expression" {
            source_node = source_node
                .named_child(0)
                .ok_or(ConversionUnknown::UnsupportedExpression)?;
        }
        if source_node.kind() == "identifier" {
            let binding = resolve_lexical_binding(
                Language::Java,
                root,
                &self.source,
                source_node.start_byte(),
                source_node.end_byte(),
                node_text(source_node, &self.source),
            )
            .ok_or(ConversionUnknown::UnresolvedSourceType)?;
            let (LexicalBindingResolution::Parameter(binding)
            | LexicalBindingResolution::OtherLocal(binding)) = binding;
            if binding.name_range.start_byte >= source_node.start_byte() {
                return Err(ConversionUnknown::AmbiguousBinding);
            }
            let source_declaration = root
                .named_descendant_for_byte_range(
                    binding.declaration_range.start_byte,
                    binding.declaration_range.end_byte,
                )
                .ok_or(ConversionUnknown::UnresolvedSourceType)?;
            if owner(source_declaration) != owner(node) {
                return Err(ConversionUnknown::UnsupportedExpression);
            }
        }
        let java = resolve_analyzer::<JavaAnalyzer>(self.analyzer)
            .ok_or(ConversionUnknown::UnsupportedLanguage)?;
        if java
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
        {
            return Err(ConversionUnknown::Cancelled);
        }
        let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(self.analyzer);
        let scope =
            AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
        let token = scope.token();
        let type_node =
            declared_type_node(declaration).ok_or(ConversionUnknown::UnresolvedTargetType)?;
        if declaration_declares_array(declaration, type_node) {
            return Err(ConversionUnknown::UnsupportedConversion);
        }
        let target = resolve_type_node(
            java,
            token,
            packs.clone(),
            &self.file,
            type_node,
            &self.source,
            &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
        )
        .map_err(TypeResolutionFailure::target)?;
        let source = resolve_actual_type(
            java,
            token,
            packs.clone(),
            &self.file,
            actual,
            &self.source,
            &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
        )?;
        if matches!(source, JavaConversionType::Array(_)) {
            return Err(ConversionUnknown::UnsupportedConversion);
        }
        let conversion = classify_java_conversion_with_hierarchy(
            java,
            packs.as_deref(),
            source,
            JavaConversionType::Value(target),
        )?;
        if java
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
        {
            return Err(ConversionUnknown::Cancelled);
        }
        if let Some(hierarchy) = &conversion.hierarchy
            && let Some(reason) = hierarchy.incomplete.first()
        {
            use brokk_bifrost_analysis::analyzer::semantic_model::JavaHierarchyIncomplete;
            return Err(match reason {
                JavaHierarchyIncomplete::Cancelled => ConversionUnknown::Cancelled,
                JavaHierarchyIncomplete::BudgetExhausted => ConversionUnknown::FixedLimit,
                JavaHierarchyIncomplete::Ambiguous => ConversionUnknown::AmbiguousBinding,
                JavaHierarchyIncomplete::GenericSubstitution => {
                    ConversionUnknown::GenericSubstitution
                }
                JavaHierarchyIncomplete::MissingHierarchy => ConversionUnknown::IncompleteHierarchy,
            });
        }
        Ok(JavaLocalAssignmentEvidence {
            assignment,
            target_binding,
            source_range: brokk_bifrost_core::analyzer::model::Range {
                start_byte: actual.start_byte(),
                end_byte: actual.end_byte(),
                start_line: actual.start_position().row + 1,
                end_line: actual.end_position().row + 1,
            },
            source_digest: self.source_digest,
            conversion,
        })
    }
}

/// The declared return type of the one source method a call selects.
///
/// `None` means the bounded source lookup selected no source callable, so an
/// independent external resolver may still type the call. A selected source
/// callable answers here: its declared, non-generic, non-array return type,
/// or a typed refusal. Ambiguity is never handed to the external fallback.
/// Only zero-argument calls are typed (see
/// `java_source_invocation_return_declaration`), so the walk reads one
/// declaration and never types the callee's own arguments.
#[allow(clippy::too_many_arguments)]
fn resolve_source_invocation_type(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    expression: Node<'_>,
    source: &str,
    remaining: usize,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Option<Result<JavaConversionType, ConversionUnknown>> {
    let _model_scope =
        AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
    let definitions = AnalyzerDefinitionLookup::new(java, Language::Java);
    let cancellation = java.active_query_cancellation();
    let session = JavaResolutionSession::bounded(
        &definitions,
        ReceiverAnalysisBudget::default(),
        cancellation.as_ref(),
    )
    .with_type_names(type_names);
    session.set_expression_budget(remaining);
    let selected =
        java_source_invocation_return_declaration(java, token, &session, file, source, expression);
    let (declaration, range) = match session.finish(selected) {
        BoundedResolution::Complete {
            value: JavaSourceInvocationReturn::Source { declaration, range },
            ..
        } => (declaration, range),
        BoundedResolution::Complete {
            value: JavaSourceInvocationReturn::NoSourceDeclaration,
            ..
        } => return None,
        BoundedResolution::Complete {
            value: JavaSourceInvocationReturn::Ambiguous,
            ..
        } => return Some(Err(ConversionUnknown::AmbiguousBinding)),
        BoundedResolution::Complete {
            value: JavaSourceInvocationReturn::UnprovenApplicability,
            ..
        } => return Some(Err(ConversionUnknown::UnsupportedConversion)),
        BoundedResolution::Complete {
            value: JavaSourceInvocationReturn::Incomplete,
            ..
        } => return Some(Err(ConversionUnknown::UnresolvedSourceType)),
        BoundedResolution::Exceeded { .. } => return Some(Err(ConversionUnknown::BudgetExhausted)),
        BoundedResolution::Unavailable { .. } => {
            return Some(Err(ConversionUnknown::UnresolvedSourceType));
        }
        BoundedResolution::Cancelled { .. } => return Some(Err(ConversionUnknown::Cancelled)),
    };
    Some((|| {
        // Preserve source identity and inspect the selected declaration's
        // type node; no displayed return signature participates.
        let declaration_file = declaration.source();
        let other_source;
        let other_tree;
        let (declaration_source, declaration_root) = if declaration_file == file {
            (source, root_of(expression))
        } else {
            other_source = java
                .indexed_source(declaration_file)
                .ok_or(ConversionUnknown::UnresolvedSourceType)?;
            other_tree = parse_tree_for_language(declaration_file, Language::Java, &other_source)
                .ok_or(ConversionUnknown::UnresolvedSourceType)?;
            (other_source.as_str(), other_tree.root_node())
        };
        let method = parameter_owner_for_range(Language::Java, declaration_root, &range)
            .ok_or(ConversionUnknown::UnresolvedSourceType)?;
        if method.kind() != "method_declaration"
            || method.has_error()
            || method.child_by_field_name("type_parameters").is_some()
        {
            return Err(ConversionUnknown::GenericSubstitution);
        }
        let result_type = method
            .child_by_field_name("type")
            .ok_or(ConversionUnknown::UnresolvedSourceType)?;
        if declaration_declares_array(method, result_type) {
            return Err(ConversionUnknown::UnsupportedConversion);
        }
        // A return type that names the declaring class's type parameter has no
        // class of its own without the receiver's type argument.
        if brokk_bifrost_jvm::java::graph_support::java_type_parameter_in_scope(
            result_type,
            declaration_source,
            node_text(result_type, declaration_source),
        )
        .is_some()
        {
            return Err(ConversionUnknown::GenericSubstitution);
        }
        resolve_type_node(
            java,
            token,
            packs,
            declaration_file,
            result_type,
            declaration_source,
            type_names,
        )
        .map(JavaConversionType::Value)
        .map_err(TypeResolutionFailure::source)
    })())
}

/// The declared return type of the one source method a call selects.
///
/// `None` means the bounded source lookup selected no source callable, so an
/// independent external resolver may still type the call. A selected source
/// callable answers here: its declared, non-generic, non-array return type,
/// or a typed refusal. Ambiguity is never handed to the external fallback.
/// The call may carry arguments when its receiver names a complete indexed
/// overload set and every actual is proven convertible to its formal.
pub(crate) fn a2_resolve_source_invocation_type(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    expression: Node<'_>,
    source: &str,
) -> Option<Result<JavaConversionType, ConversionUnknown>> {
    a2_resolve_source_invocation_type_bounded(
        java,
        token,
        packs,
        file,
        expression,
        source,
        JAVA_EXPRESSION_DEPTH_LIMIT,
    )
}

#[allow(clippy::too_many_arguments)]
fn a2_resolve_source_invocation_type_bounded(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    expression: Node<'_>,
    source: &str,
    remaining: usize,
) -> Option<Result<JavaConversionType, ConversionUnknown>> {
    let _model_scope =
        AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
    let (declaration, range) = match a2_source_invocation_declaration_bounded(
        java, token, file, source, expression, remaining,
    )? {
        Ok(selected) => selected,
        Err(reason) => return Some(Err(reason)),
    };
    Some((|| {
        // Preserve source identity and inspect the selected declaration's
        // type node; no displayed return signature participates.
        let declaration_file = declaration.source();
        let other_source;
        let other_tree;
        let (declaration_source, declaration_root) = if declaration_file == file {
            (source, root_of(expression))
        } else {
            other_source = java
                .indexed_source(declaration_file)
                .ok_or(ConversionUnknown::UnresolvedSourceType)?;
            other_tree = parse_tree_for_language(declaration_file, Language::Java, &other_source)
                .ok_or(ConversionUnknown::UnresolvedSourceType)?;
            (other_source.as_str(), other_tree.root_node())
        };
        let method = parameter_owner_for_range(Language::Java, declaration_root, &range)
            .ok_or(ConversionUnknown::UnresolvedSourceType)?;
        if method.kind() != "method_declaration"
            || method.has_error()
            || method.child_by_field_name("type_parameters").is_some()
        {
            return Err(ConversionUnknown::GenericSubstitution);
        }
        let result_type = method
            .child_by_field_name("type")
            .ok_or(ConversionUnknown::UnresolvedSourceType)?;
        if declaration_declares_array(method, result_type) {
            return Err(ConversionUnknown::UnsupportedConversion);
        }
        // A return type that names the declaring class's type parameter has no
        // class of its own without the receiver's type argument.
        if brokk_bifrost_jvm::java::graph_support::java_type_parameter_in_scope(
            result_type,
            declaration_source,
            node_text(result_type, declaration_source),
        )
        .is_some()
        {
            return Err(ConversionUnknown::GenericSubstitution);
        }
        resolve_type_node(
            java,
            token,
            packs,
            declaration_file,
            result_type,
            declaration_source,
            &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
        )
        .map(JavaConversionType::Value)
        .map_err(TypeResolutionFailure::source)
    })())
}

/// The source declaration one invocation selects, with the same bounded
/// resolver and typed refusals [`resolve_source_invocation_type`] exposes.
pub(super) fn a2_source_invocation_declaration(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    expression: Node<'_>,
) -> Option<Result<(CodeUnit, brokk_bifrost_core::analyzer::model::Range), ConversionUnknown>> {
    a2_source_invocation_declaration_bounded(
        java,
        token,
        file,
        source,
        expression,
        JAVA_EXPRESSION_DEPTH_LIMIT,
    )
}

fn a2_source_invocation_declaration_bounded(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    expression: Node<'_>,
    remaining: usize,
) -> Option<Result<(CodeUnit, brokk_bifrost_core::analyzer::model::Range), ConversionUnknown>> {
    let definitions = AnalyzerDefinitionLookup::new(java, Language::Java);
    let cancellation = java.active_query_cancellation();
    let session = JavaResolutionSession::bounded(
        &definitions,
        ReceiverAnalysisBudget::default(),
        cancellation.as_ref(),
    )
    .with_type_names(&crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled());
    session.set_expression_budget(remaining);
    let selected = a2_java_source_invocation_return_declaration(
        java, token, &session, file, source, expression,
    );
    Some(match session.finish(selected) {
        BoundedResolution::Complete {
            value: JavaSourceInvocationReturn::Source { declaration, range },
            ..
        } => {
            let checked = source_method_arguments_applicable(
                java,
                token,
                file,
                source,
                expression,
                &declaration,
                &range,
                remaining,
            );
            checked.map(|()| (declaration, range))
        }
        BoundedResolution::Complete {
            value: JavaSourceInvocationReturn::NoSourceDeclaration,
            ..
        } => return None,
        BoundedResolution::Complete {
            value: JavaSourceInvocationReturn::Ambiguous,
            ..
        } => Err(ConversionUnknown::AmbiguousBinding),
        BoundedResolution::Complete {
            value: JavaSourceInvocationReturn::UnprovenApplicability,
            ..
        } => Err(ConversionUnknown::UnsupportedConversion),
        BoundedResolution::Complete {
            value: JavaSourceInvocationReturn::Incomplete,
            ..
        } => Err(ConversionUnknown::UnresolvedSourceType),
        BoundedResolution::Exceeded { .. } => Err(ConversionUnknown::BudgetExhausted),
        BoundedResolution::Unavailable { .. } => Err(ConversionUnknown::UnresolvedSourceType),
        BoundedResolution::Cancelled { .. } => Err(ConversionUnknown::Cancelled),
    })
}

#[allow(clippy::too_many_arguments)]
fn source_method_arguments_applicable(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    call: Node<'_>,
    declaration: &CodeUnit,
    range: &brokk_bifrost_core::analyzer::model::Range,
    remaining: usize,
) -> Result<(), ConversionUnknown> {
    let actuals = crate::analyzer::usages::get_definition::java::java_invocation_arguments(call)
        .ok_or(ConversionUnknown::UnresolvedSignature)?;
    if actuals.is_empty() {
        return Ok(());
    }
    let remaining = remaining
        .checked_sub(1)
        .ok_or(ConversionUnknown::BudgetExhausted)?;
    let formal_source = java
        .indexed_source(declaration.source())
        .ok_or(ConversionUnknown::UnresolvedSignature)?;
    let tree = parse_tree_for_language(declaration.source(), Language::Java, &formal_source)
        .ok_or(ConversionUnknown::UnresolvedSignature)?;
    let method = parameter_owner_for_range(Language::Java, tree.root_node(), range)
        .ok_or(ConversionUnknown::UnresolvedSignature)?;
    let formals =
        formal_parameter_slots_for_owner_with_nodes(Language::Java, method, &formal_source)
            .ok_or(ConversionUnknown::UnresolvedSignature)?
            .into_iter()
            .filter(|(slot, _)| !slot.receiver)
            .collect::<Vec<_>>();
    let variadic = formals
        .last()
        .is_some_and(|(slot, _)| slot.variadic.is_some());
    if formals.is_empty()
        || (!variadic && actuals.len() != formals.len())
        || (variadic && actuals.len() < formals.len() - 1)
    {
        return Err(ConversionUnknown::UnsupportedConversion);
    }
    let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(java);
    for (index, actual) in actuals.into_iter().enumerate() {
        if java
            .active_query_cancellation()
            .is_some_and(|c| c.is_cancelled())
        {
            return Err(ConversionUnknown::Cancelled);
        }
        let formal = formals[index.min(formals.len() - 1)].1;
        let mut literal = actual;
        let mut literal_remaining = remaining;
        while literal.kind() == "parenthesized_expression" {
            literal_remaining = literal_remaining
                .checked_sub(1)
                .ok_or(ConversionUnknown::BudgetExhausted)?;
            literal = literal
                .named_child(0)
                .ok_or(ConversionUnknown::UnsupportedExpression)?;
        }
        if actual.has_error() || actual.is_missing() || literal.has_error() || literal.is_missing()
        {
            return Err(ConversionUnknown::UnsupportedExpression);
        }
        let actual_type = if let Some(primitive) = numeric_literal_type(literal, source) {
            Ok(JavaConversionType::Value(
                ResolvedConversionType::JavaPrimitive(primitive),
            ))
        } else {
            match resolve_actual_type_bounded(
                None,
                java,
                token,
                packs.clone(),
                file,
                actual,
                source,
                remaining,
                &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
            ) {
                Err(
                    ConversionUnknown::UnresolvedSourceType
                    | ConversionUnknown::UnsupportedExpression,
                ) => resolve_plain_own_field_type(
                    java,
                    token,
                    packs.clone(),
                    file,
                    literal,
                    source,
                    &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
                )
                .unwrap_or(Err(ConversionUnknown::UnresolvedSourceType)),
                result => result,
            }
        };
        let formal_type = resolve_formal_type(
            java,
            token,
            packs.clone(),
            declaration.source(),
            formal,
            &formal_source,
            &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
        );
        if literal.kind() == "null_literal" {
            if matches!(&actual_type, Err(ConversionUnknown::Cancelled))
                || matches!(&formal_type, Err(ConversionUnknown::Cancelled))
            {
                return Err(ConversionUnknown::Cancelled);
            }
            if matches!(&actual_type, Err(ConversionUnknown::BudgetExhausted))
                || matches!(&formal_type, Err(ConversionUnknown::BudgetExhausted))
            {
                return Err(ConversionUnknown::BudgetExhausted);
            }
            let is_reference = match &formal_type {
                Ok(JavaConversionType::Array(_)) => true,
                Ok(JavaConversionType::Value(
                    ResolvedConversionType::Declaration(_)
                    | ResolvedConversionType::External { .. },
                )) => true,
                Err(ConversionUnknown::UnresolvedTargetType) => [
                    JavaPrimitive::Boolean,
                    JavaPrimitive::Byte,
                    JavaPrimitive::Short,
                    JavaPrimitive::Char,
                    JavaPrimitive::Int,
                    JavaPrimitive::Long,
                    JavaPrimitive::Float,
                    JavaPrimitive::Double,
                ]
                .into_iter()
                .any(|primitive| {
                    a2_implicit_java_lang_formal_conversion(
                        java,
                        token,
                        packs.clone(),
                        declaration.source(),
                        formal,
                        &formal_source,
                        primitive,
                    )
                    .is_some()
                }),
                _ => false,
            };
            if !is_reference {
                return Err(ConversionUnknown::UnsupportedConversion);
            }
            continue;
        }
        let applicable = match (actual_type, formal_type) {
            (
                Err(reason @ (ConversionUnknown::Cancelled | ConversionUnknown::BudgetExhausted)),
                _,
            )
            | (
                _,
                Err(reason @ (ConversionUnknown::Cancelled | ConversionUnknown::BudgetExhausted)),
            ) => return Err(reason),
            (
                Ok(JavaConversionType::Value(ResolvedConversionType::Declaration(actual))),
                Ok(JavaConversionType::Value(ResolvedConversionType::Declaration(formal))),
            ) => crate::analyzer::java::residual_conversion::workspace_reference_widening(
                java, &actual, &formal,
            ),
            (Ok(actual), Ok(formal)) => matches!(
                classify_java_conversion_applicability(java, packs.as_deref(), actual, formal),
                ModelArgumentApplicability::Applicable(_)
            ),
            (
                Ok(JavaConversionType::Value(ResolvedConversionType::JavaPrimitive(p))),
                Err(ConversionUnknown::UnresolvedTargetType),
            ) => {
                matches!(a2_implicit_java_lang_formal_conversion(java, token, packs.clone(), declaration.source(), formal, &formal_source, p), Some(c) if c != JavaConversion::Inapplicable)
            }
            _ => unresolved_string_argument_matches(
                java,
                token,
                &packs,
                file,
                actual,
                source,
                declaration.source(),
                formal,
                &formal_source,
            ),
        };
        if !applicable {
            return Err(ConversionUnknown::UnsupportedConversion);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn unresolved_string_argument_matches(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: &crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    actual: Node<'_>,
    source: &str,
    formal_file: &ProjectFile,
    formal: Node<'_>,
    formal_source: &str,
) -> bool {
    let implicit_string = |file: &ProjectFile, ty: Node<'_>, source: &str| {
        ty.kind() == "type_identifier"
            && node_text(ty, source) == "String"
            && java_type_parameter_in_scope(ty, source, "String").is_none()
            && JavaTypeName::from_components(vec!["String".to_owned()]).is_some_and(|name| {
                java.names_only_through_implicit_java_lang(
                    token,
                    packs.clone(),
                    file,
                    &name,
                    &UseSite {
                        token,
                        source,
                        node: ty,
                    },
                    &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
                )
            })
    };
    let Some(formal_type) = declared_type_node(formal) else {
        return false;
    };
    if !matches!(declared_java_type_shape(formal, formal_type), Ok((_, 0)))
        || !implicit_string(formal_file, formal_type, formal_source)
    {
        return false;
    }
    let actual = unwrap_parenthesized_expression(actual);
    if matches!(actual.kind(), "string_literal" | "text_block") {
        return true;
    }
    if actual.kind() != "identifier" {
        return false;
    }
    let Some(binding) = resolve_lexical_binding(
        Language::Java,
        root_of(actual),
        source,
        actual.start_byte(),
        actual.end_byte(),
        node_text(actual, source),
    ) else {
        return false;
    };
    let range = match binding {
        LexicalBindingResolution::Parameter(b) | LexicalBindingResolution::OtherLocal(b) => {
            b.declaration_range
        }
    };
    let Some(decl) =
        root_of(actual).named_descendant_for_byte_range(range.start_byte, range.end_byte)
    else {
        return false;
    };
    let decl = decl
        .parent()
        .filter(|p| {
            p.kind() == "variable_declarator" && p.child_by_field_name("name") == Some(decl)
        })
        .unwrap_or(decl);
    let Some(ty) = declared_type_node(decl) else {
        return false;
    };
    matches!(declared_java_type_shape(decl, ty), Ok((_, 0))) && implicit_string(file, ty, source)
}

pub(super) fn source_receiver_is_type(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    receiver: Node<'_>,
) -> bool {
    let definitions = AnalyzerDefinitionLookup::new(java, Language::Java);
    let cancellation = java.active_query_cancellation();
    let session = JavaResolutionSession::bounded(
        &definitions,
        ReceiverAnalysisBudget::default(),
        cancellation.as_ref(),
    )
    .with_type_names(&crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled());
    let is_type = crate::analyzer::usages::get_definition::java::java_receiver_is_type_qualifier(
        java, token, java, &session, file, source, receiver,
    );
    matches!(
        session.finish(is_type),
        BoundedResolution::Complete { value: true, .. }
    )
}

pub(super) fn source_field_is_own(
    java: &JavaAnalyzer,
    file: &ProjectFile,
    source: &str,
    operand: Node<'_>,
    declarator: Node<'_>,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> bool {
    let definitions = AnalyzerDefinitionLookup::new(java, Language::Java);
    let cancellation = java.active_query_cancellation();
    let session = JavaResolutionSession::bounded(
        &definitions,
        ReceiverAnalysisBudget::default(),
        cancellation.as_ref(),
    )
    .with_type_names(type_names);
    let own = crate::analyzer::usages::get_definition::java::java_field_is_own(
        java, &session, file, source, operand, declarator,
    );
    matches!(
        session.finish(own),
        BoundedResolution::Complete { value: true, .. }
    )
}

/// Whether an unresolved target conversion is still provably an identity or
/// reference widening by Java's own scoping rules (#14261).
///
/// Without an external JDK surface [`resolve_source_invocation_type`] cannot
/// resolve `String`, `Object` or another `java.lang` type, and the shared
/// classifier cannot compare the two sides. Two structured cases remain
/// provable:
///
/// * both the selected return type and the target are the same simple name,
///   and `names_only_through_implicit_java_lang` proves each is bound only by
///   the implicit `java.lang.*` import (no import, same-package type, type
///   parameter or enclosing member shadows it), so both denote
///   `java.lang.<name>`;
/// * the selected return type is a bare type variable whose erasure is a
///   reference type and the target is `Object`, the erasure of every type
///   variable's bound and a supertype of every reference type.
#[allow(clippy::too_many_arguments)] // The call site, target node and both exact sources are distinct inputs.
pub(crate) fn source_invocation_return_matches_unresolved_java_lang_target(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    expression: Node<'_>,
    source: &str,
    target: Node<'_>,
    target_source: &str,
) -> bool {
    let _model_scope =
        AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
    let Some(Ok((declaration, range))) =
        a2_source_invocation_declaration(java, token, file, source, expression)
    else {
        return false;
    };
    if target.kind() != "type_identifier" {
        return false;
    }
    let declaration_file = declaration.source();
    let other_source;
    let other_tree;
    let (declaration_source, declaration_root) = if declaration_file == file {
        (source, root_of(expression))
    } else {
        let Some(source) = java.indexed_source(declaration_file) else {
            return false;
        };
        other_source = source;
        let Some(tree) = parse_tree_for_language(declaration_file, Language::Java, &other_source)
        else {
            return false;
        };
        other_tree = tree;
        (other_source.as_str(), other_tree.root_node())
    };
    let Some(method) = parameter_owner_for_range(Language::Java, declaration_root, &range) else {
        return false;
    };
    if method.kind() != "method_declaration" || method.has_error() {
        return false;
    }
    let Some(result_type) = method.child_by_field_name("type") else {
        return false;
    };
    if result_type.kind() != "type_identifier" {
        return false;
    }
    let result_text = node_text(result_type, declaration_source);
    let target_text = node_text(target, target_source);
    let unshadowed = |node: Node<'_>, node_source: &str, site_file: &ProjectFile| {
        let Some(components) = java_type_name_components(node, node_source) else {
            return false;
        };
        let Some(name) = JavaTypeName::from_components(components) else {
            return false;
        };
        java.names_only_through_implicit_java_lang(
            token,
            packs.clone(),
            site_file,
            &name,
            &UseSite {
                token,
                source: node_source,
                node,
            },
            &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
        )
    };
    if java_type_parameter_in_scope(result_type, declaration_source, result_text).is_some() {
        return target_text == "Object" && unshadowed(target, target_source, file);
    }
    target_text == result_text
        && unshadowed(target, target_source, file)
        && unshadowed(result_type, declaration_source, declaration_file)
}

/// Read the static primitive type of one exact call argument for Java overload
/// selection. Overload selection needs only the argument's type (JLS 15.12.2),
/// so a numeric literal's type and a primitive cast's target type count here.
/// The conversion prover deliberately does not accept them as a bounded
/// source-type proof for value transfer. Other expression kinds remain
/// undecided rather than being treated as an incompatible argument.
pub(crate) fn primitive_actual_type(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    actual: Node<'_>,
    source: &str,
    remaining: usize,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Option<JavaPrimitive> {
    if let Some(primitive) = primitive_actual_type_from_syntax(actual, source) {
        return Some(primitive);
    }
    // Entering recursive expression typing spends one step; syntax-only
    // answers above need no recursive budget.
    let remaining = remaining.checked_sub(1)?;
    let java = resolve_analyzer::<JavaAnalyzer>(analyzer)?;
    let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
    let scope = AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
    let resolved = resolve_actual_type_bounded(
        None,
        java,
        scope.token(),
        packs,
        file,
        actual,
        source,
        remaining,
        type_names,
    )
    .ok()?;
    match resolved {
        JavaConversionType::Value(ResolvedConversionType::JavaPrimitive(primitive)) => {
            Some(primitive)
        }
        _ => None,
    }
}

/// Read only primitive types proved directly by one Java expression node.
/// Native call evidence uses this bounded syntax proof without consulting the
/// incumbent definition resolver for expressions it cannot type structurally.
pub(crate) fn primitive_actual_type_from_syntax(
    actual: Node<'_>,
    source: &str,
) -> Option<JavaPrimitive> {
    if let Some(primitive) = primitive_literal_type_from_syntax(actual, source) {
        return Some(primitive);
    }
    let expression = unwrap_parenthesized_expression(actual);
    if expression.kind() == "cast_expression" {
        let target = expression.child_by_field_name("type")?;
        expression.child_by_field_name("value")?;
        return matches!(
            target.kind(),
            "integral_type" | "floating_point_type" | "boolean_type"
        )
        .then(|| primitive_type(target))
        .flatten();
    }
    None
}

/// How one declared Java formal takes a primitive actual during strict
/// invocation (JLS 15.12.2.2). A primitive actual reaches a reference formal,
/// including an array, a varargs slot or a type variable, only by boxing,
/// which strict invocation does not allow. A reference formal therefore needs
/// no type resolution to be excluded from the strict phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JavaFormalShape {
    Primitive(JavaPrimitive),
    Reference,
}

/// Parse one Java declaring file for [`formal_shapes`]. Callers parse each
/// file once and read every candidate it declares from the same tree.
pub(crate) fn parse_declaring_file(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> Option<(String, tree_sitter::Tree)> {
    if file.language() != Language::Java {
        return None;
    }
    let source = analyzer.indexed_source(file)?;
    let tree = parse_tree_for_language(file, Language::Java, &source)?;
    Some((source, tree))
}

/// Read one indexed method's ordinary formals as strict-invocation shapes from
/// its declaring file's tree. Recovered syntax and a type spelled in a form
/// this reader does not classify leave the whole list undecided.
pub(crate) fn formal_shapes(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    root: Node<'_>,
    source: &str,
) -> Option<Vec<JavaFormalShape>> {
    let ranges = analyzer.ranges_of(target);
    let [range] = ranges.as_slice() else {
        return None;
    };
    let owner = parameter_owner_for_range(Language::Java, root, range)?;
    if owner.has_error() || owner.is_missing() {
        return None;
    }
    let slots = formal_parameter_slots_for_owner_with_nodes(Language::Java, owner, source)?;
    slots
        .into_iter()
        .filter(|(slot, _)| !slot.receiver)
        .map(|(slot, formal)| {
            if slot.variadic.is_some() {
                return Some(JavaFormalShape::Reference);
            }
            let type_node = declared_type_node(formal)?;
            if declaration_declares_array(formal, type_node) {
                return Some(JavaFormalShape::Reference);
            }
            match type_node.kind() {
                "integral_type" | "floating_point_type" | "boolean_type" => {
                    primitive_type(type_node).map(JavaFormalShape::Primitive)
                }
                "type_identifier" | "scoped_type_identifier" | "generic_type" => {
                    Some(JavaFormalShape::Reference)
                }
                _ => None,
            }
        })
        .collect()
}

/// Structured source formals for the shared invocation selector. A missing
/// type or bound remains open instead of manufacturing an erased type.
pub(crate) struct JavaSourceFormals {
    pub(crate) parameters: Vec<TypeRef>,
    pub(crate) workspace_types: Vec<CodeUnit>,
    pub(crate) method_type_parameters: Vec<String>,
    pub(crate) unbounded_method_variables: Vec<String>,
    pub(crate) variadic: bool,
}

pub(crate) fn source_invocation_formals(
    analyzer: &dyn IAnalyzer,
    candidate: &CodeUnit,
    root: Node<'_>,
    source: &str,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Option<JavaSourceFormals> {
    let java = resolve_analyzer::<JavaAnalyzer>(analyzer)?;
    let ranges = analyzer.ranges_of(candidate);
    let [range] = ranges.as_slice() else {
        return None;
    };
    let owner = parameter_owner_for_range(Language::Java, root, range)?;
    if owner.has_error() || owner.is_missing() {
        return None;
    }
    let method_parameters =
        brokk_bifrost_jvm::java::graph_support::java_declared_type_parameters(owner);
    let mut names = Vec::new();
    let mut unbounded = Vec::new();
    for parameter in method_parameters {
        let name =
            brokk_bifrost_jvm::java::graph_support::java_type_parameter_name(parameter, source)?
                .to_owned();
        let mut cursor = parameter.walk();
        if !parameter
            .named_children(&mut cursor)
            .any(|child| child.kind() == "type_bound")
        {
            unbounded.push(name.clone());
        }
        names.push(name);
    }
    let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
    let scope = AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
    if unbounded.len() != names.len() {
        unbounded.clear();
    }
    let slots = formal_parameter_slots_for_owner_with_nodes(Language::Java, owner, source)?;
    let mut parameters = Vec::new();
    let mut workspace_types = Vec::new();
    let mut variadic = false;
    for (slot, formal) in slots.into_iter().filter(|(slot, _)| !slot.receiver) {
        let type_node = if slot.variadic.is_some() {
            variadic = true;
            brokk_bifrost_jvm::java::declarations::spread_parameter_type_node(formal)?
        } else {
            declared_type_node(formal)?
        };
        let (element, mut rank) = if slot.variadic.is_some() {
            java_type_node_shape(type_node).ok()?
        } else {
            declared_java_type_shape(formal, type_node).ok()?
        };
        if slot.variadic.is_some() {
            rank = rank.checked_add(1)?;
        }
        if rank > JAVA_ARRAY_RANK_LIMIT {
            return None;
        }
        let mut ty = source_invocation_type(
            java,
            scope.token(),
            packs.clone(),
            candidate.source(),
            element,
            source,
            &names,
            8,
            &mut workspace_types,
            type_names,
        )?;
        for _ in 0..rank {
            ty = TypeRef::Array {
                element: Box::new(ty),
            };
        }
        parameters.push(ty);
    }
    Some(JavaSourceFormals {
        parameters,
        workspace_types,
        method_type_parameters: names,
        unbounded_method_variables: unbounded,
        variadic,
    })
}

#[allow(clippy::too_many_arguments)] // This bounded AST reader carries the selected source context.
fn source_invocation_type(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    node: Node<'_>,
    source: &str,
    method_variables: &[String],
    remaining: usize,
    workspace_types: &mut Vec<CodeUnit>,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Option<TypeRef> {
    let remaining = remaining.checked_sub(1)?;
    if node.has_error() || node.is_missing() {
        return None;
    }
    if let Some(primitive) = primitive_type(node) {
        return Some(primitive_type_ref(primitive));
    }
    if node.kind() == "type_identifier" {
        let text = node_text(node, source);
        if method_variables.iter().any(|variable| variable == text) {
            return Some(TypeRef::TypeParameter {
                name: text.to_owned(),
            });
        }
    }
    if let Some(parts) = java_type_name_components(node, source)
        && parts
            .first()
            .is_some_and(|head| java_type_parameter_in_scope(node, source, head).is_none())
        && let Some(name) = JavaTypeName::from_components(parts)
    {
        type_names.record(file, &name, false, || {
            brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider::import_info_of(
                java, token, file,
            )
        });
    }
    if node.kind() == "generic_type" {
        let mut cursor = node.walk();
        let base = node
            .named_children(&mut cursor)
            .find(|child| !child.is_extra() && child.kind() != "type_arguments")?;
        let mut outer = source_invocation_type(
            java,
            token,
            packs.clone(),
            file,
            base,
            source,
            method_variables,
            remaining,
            workspace_types,
            type_names,
        )?;
        let arguments = brokk_bifrost_jvm::java::graph_support::java_type_argument_nodes(node)
            .into_iter()
            .filter(|argument| !argument.is_extra())
            .map(|argument| {
                source_invocation_type(
                    java,
                    token,
                    packs.clone(),
                    file,
                    argument,
                    source,
                    method_variables,
                    remaining,
                    workspace_types,
                    type_names,
                )
            })
            .collect::<Option<Vec<_>>>()?;
        if arguments.is_empty() {
            return None;
        }
        match &mut outer {
            TypeRef::Named {
                arguments: target, ..
            }
            | TypeRef::Declared {
                arguments: target, ..
            } => *target = arguments,
            _ => return None,
        }
        return Some(outer);
    }
    let resolved = match resolve_type_node(java, token, packs, file, node, source, type_names) {
        Ok(resolved) => resolved,
        Err(TypeResolutionFailure::GenericSubstitution) => {
            resolve_workspace_generic_reference(java, token, file, node, source, type_names).ok()?
        }
        Err(_) => return None,
    };
    if let ResolvedConversionType::Declaration(unit) = &resolved {
        workspace_types.push(unit.clone());
    }
    Some(java_conversion_type_ref(JavaConversionType::Value(resolved))?.ty)
}

pub(crate) static CALL_ARGUMENT_CONVERSION_PROVER: JavaCallArgumentConversionProver =
    JavaCallArgumentConversionProver;

pub(crate) struct JavaCallArgumentConversionProver;

impl CallArgumentConversionProver for JavaCallArgumentConversionProver {
    fn prove_argument(
        &self,
        analyzer: &dyn IAnalyzer,
        sources: &brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionContext<
            '_,
        >,
        file: &ProjectFile,
        actual: Node<'_>,
        source: &str,
        formal_file: &ProjectFile,
        formal: Node<'_>,
        formal_source: &str,
    ) -> Result<ArgumentTypeConversion, ConversionUnknown> {
        prove_argument(
            sources,
            analyzer,
            file,
            actual,
            source,
            formal_file,
            formal,
            formal_source,
        )
    }

    fn prove_model_argument(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        actual: Node<'_>,
        source: &str,
        formal_type: &TypeRef,
    ) -> Result<ArgumentTypeConversion, ConversionUnknown> {
        // A published proof types the actual for value transfer, which a
        // cast's target type does not establish.
        match java_model_argument_applicability(
            analyzer,
            file,
            actual,
            source,
            formal_type,
            |java, token, packs, file, actual, source, type_names| {
                resolve_actual_type(java, token, packs, file, actual, source, type_names)
            },
        ) {
            ModelArgumentApplicability::Applicable(conversion) => Ok(*conversion),
            ModelArgumentApplicability::Inapplicable => {
                Err(ConversionUnknown::UnsupportedConversion)
            }
            ModelArgumentApplicability::Unknown(reason) => Err(reason),
        }
    }

    fn select_model_invocation(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        actuals: &[Node<'_>],
        source: &str,
        signatures: &[brokk_bifrost_analysis::analyzer::semantic_model::Signature],
    ) -> Option<
        Result<
            brokk_bifrost_analysis::analyzer::usages::call_conversion::ModelInvocationSelection,
            ConversionUnknown,
        >,
    > {
        #[cfg(any(test, feature = "test-support"))]
        if std::env::var_os("BIFROST_TRIAL_NATIVE_JAVA").is_some() {
            return Some((|| {
                let java = resolve_analyzer::<JavaAnalyzer>(analyzer)
                    .ok_or(ConversionUnknown::UnsupportedLanguage)?;
                let actuals = actuals
                    .iter()
                    .map(|actual| {
                        crate::analyzer::java::native_points::java_native_model_argument_type(
                            analyzer, file, *actual, source,
                        )
                        .unwrap_or(TypeRef::Unknown)
                    })
                    .collect::<Vec<_>>();
                let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
                let surface = match java.selected_jdk_identity_for_file(analyzer, file).as_ref() {
                    Some(digest) => java.external_declarations_for_jdk_identity(packs, digest),
                    None => java.external_declarations(packs),
                }
                .map_err(|_| ConversionUnknown::IncompleteHierarchy)?;
                crate::analyzer::jvm::external::select_java_external_model_invocation(
                    &actuals, signatures, &surface,
                )
                .ok_or(ConversionUnknown::SignatureApplicability)
            })());
        }
        // The incumbent path and the other JVM languages keep their existing
        // conversion contracts during this Java-only invocation rollout.
        let _ = (analyzer, file, actuals, source, signatures);
        None
    }

    fn fixed_arity_invocation_precedes_variable_arity(&self) -> bool {
        true
    }

    /// JLS 15.12.2.5 for the non-generic fixed-arity overloads a model
    /// declares: a method is more specific than another when each of its
    /// formals is a subtype of the other's formal at the same position. The
    /// shared selector already applies the phases, so a variable-arity peer
    /// never competes with a fixed-arity applicable method here.
    fn model_signature_more_specific(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        arity: u32,
        specific: &brokk_bifrost_analysis::analyzer::semantic_model::Signature,
        other: &brokk_bifrost_analysis::analyzer::semantic_model::Signature,
    ) -> bool {
        let arity = usize::try_from(arity).expect("call arity must fit usize");
        if file.language() != Language::Java
            || specific.parameters.len() != arity
            || specific.parameters.iter().any(|formal| formal.variadic)
            || !specific.type_parameters.is_empty()
            || !other.type_parameters.is_empty()
            || other.parameters.iter().any(|formal| formal.variadic)
            || other.parameters.len() != arity
        {
            return false;
        }
        let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) else {
            return false;
        };
        let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
        let scope =
            AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
        let token = scope.token();
        let mut differs = false;
        for (specific_formal, other_formal) in specific.parameters.iter().zip(&other.parameters) {
            if specific_formal.r#type == other_formal.r#type {
                continue;
            }
            let resolve = |type_ref| {
                resolve_model_type_ref(
                    java,
                    token,
                    packs.clone(),
                    file,
                    type_ref,
                    None,
                    &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
                )
            };
            let (Ok(sub), Ok(sup)) = (
                resolve(&specific_formal.r#type),
                resolve(&other_formal.r#type),
            ) else {
                return false;
            };
            if !java_subtype(java, packs.as_deref(), sub, sup) {
                return false;
            }
            differs = true;
        }
        differs
    }

    fn model_argument_applicability(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        actual: Node<'_>,
        source: &str,
        formal_type: &TypeRef,
    ) -> ModelArgumentApplicability {
        java_model_argument_applicability(
            analyzer,
            file,
            actual,
            source,
            formal_type,
            resolve_selection_actual_type,
        )
    }
}

/// Applicability of one actual to one model formal, with the actual typed by
/// `actual_type`: selection typing for overload selection, value-transfer
/// typing for a published conversion proof.
fn java_model_argument_applicability(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    actual: Node<'_>,
    source: &str,
    formal_type: &TypeRef,
    actual_type: JavaActualTyping,
) -> ModelArgumentApplicability {
    let type_names = crate::analyzer::jvm::peer_types::JavaTypeNameLog::default();
    type_names.activate(analyzer);
    let answer = java_model_argument_applicability_typed(
        analyzer,
        file,
        actual,
        source,
        formal_type,
        actual_type,
        &type_names,
    );
    // Both a proof and a rejection name a Java type; an unknown names none.
    if matches!(answer, ModelArgumentApplicability::Unknown(_)) {
        return answer;
    }
    peer_doubt(analyzer, &type_names).map_or(answer, ModelArgumentApplicability::Unknown)
}

fn java_model_argument_applicability_typed(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    actual: Node<'_>,
    source: &str,
    formal_type: &TypeRef,
    actual_type: JavaActualTyping,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> ModelArgumentApplicability {
    if file.language() != Language::Java {
        return ModelArgumentApplicability::Unknown(ConversionUnknown::UnsupportedLanguage);
    }
    let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) else {
        return ModelArgumentApplicability::Unknown(ConversionUnknown::UnsupportedLanguage);
    };
    #[cfg(any(test, feature = "test-support"))]
    if std::env::var_os("BIFROST_TRIAL_NATIVE_JAVA").is_some() {
        return native_argument_applicability(analyzer, java, file, actual, source, formal_type);
    }
    let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
    let scope = AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
    let token = scope.token();
    let source_type =
        match actual_type(java, token, packs.clone(), file, actual, source, type_names) {
            Ok(source_type) => source_type,
            Err(reason) => return ModelArgumentApplicability::Unknown(reason),
        };
    // An array's only supertypes are Object, Cloneable, Serializable and
    // covariant arrays (JLS 4.10.3), none of them parameterized, so an array
    // never converts to a parameterized formal such as Iterable<T>.
    if matches!(source_type, JavaConversionType::Array(_))
        && matches!(formal_type, TypeRef::Named { arguments, .. } if !arguments.is_empty())
    {
        return ModelArgumentApplicability::Inapplicable;
    }
    let target = match resolve_model_type_ref(
        java,
        token,
        packs.clone(),
        file,
        formal_type,
        actual
            .parent()
            .and_then(|arguments| arguments.parent())
            .map(|call| (call, source)),
        type_names,
    ) {
        Ok(target) => target,
        Err(reason) => return ModelArgumentApplicability::Unknown(reason),
    };
    classify_java_conversion_applicability(java, packs.as_deref(), source_type, target)
}

type JavaActualTyping = fn(
    &JavaAnalyzer,
    brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    crate::analyzer::jvm::external::ConsumedJvmModels,
    &ProjectFile,
    Node<'_>,
    &str,
    &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<JavaConversionType, ConversionUnknown>;

/// The static type of one actual for overload selection, which needs only
/// the actual's type (JLS 15.12.2). A cast's static type is its target type
/// (JLS 15.16), whatever its operand's type is, so it counts here as it does
/// for primitive casts in [`primitive_actual_type`]. Like those, it is not a
/// bounded source-type proof for value transfer: [`resolve_actual_type`]
/// keeps a cast unsupported. An intersection cast names several types and
/// stays unsupported.
fn resolve_selection_actual_type(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    actual: Node<'_>,
    source: &str,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<JavaConversionType, ConversionUnknown> {
    let expression = unwrap_parenthesized_expression(actual);
    if expression.kind() != "cast_expression" || expression.has_error() {
        return resolve_actual_type(java, token, packs, file, actual, source, type_names);
    }
    let mut cursor = expression.walk();
    let mut types = expression.children_by_field_name("type", &mut cursor);
    let (Some(type_node), None) = (types.next(), types.next()) else {
        return Err(ConversionUnknown::UnsupportedExpression);
    };
    let (element, dimensions) = java_type_node_shape(type_node)?;
    if dimensions > JAVA_ARRAY_RANK_LIMIT {
        return Err(ConversionUnknown::BudgetExhausted);
    }
    let element = resolve_type_node(java, token, packs, file, element, source, type_names)
        .map_err(TypeResolutionFailure::source)?;
    Ok(array_java_type(element, dimensions))
}

fn resolve_formal_type(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    formal: Node<'_>,
    source: &str,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<JavaConversionType, ConversionUnknown> {
    if !matches!(
        formal.kind(),
        "formal_parameter" | "receiver_parameter" | "catch_formal_parameter"
    ) {
        return Err(ConversionUnknown::UnresolvedSignature);
    }
    let type_node = declared_type_node(formal).ok_or(ConversionUnknown::UnresolvedSignature)?;
    let (element_type_node, array_dimensions) = declared_java_type_shape(formal, type_node)
        .map_err(|reason| match reason {
            ConversionUnknown::UnresolvedSourceType => ConversionUnknown::UnresolvedTargetType,
            other => other,
        })?;
    let element = resolve_type_node(
        java,
        token,
        packs,
        file,
        element_type_node,
        source,
        type_names,
    )
    .map_err(TypeResolutionFailure::target)?;
    Ok(array_java_type(element, array_dimensions))
}

/// Read static types through the incumbent's existing structured conversion
/// resolver. Exact external return selection needs no conversion proof, but
/// unknown, generic or unindexed declarations must remain unknown.
pub(crate) fn legacy_static_argument_type(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    actual: Node<'_>,
    source: &str,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Option<TypeRef> {
    legacy_static_argument_with_provenance(analyzer, file, actual, source, type_names)
        .map(|actual| actual.ty)
}

/// The incumbent resolver erases generic arguments. Preserve that fact for
/// invocation selection instead of representing it as a proven raw type.
pub(crate) fn legacy_static_argument_with_provenance(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    actual: Node<'_>,
    source: &str,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Option<crate::analyzer::java::invocation::JavaTypedActual> {
    if let Some(intrinsic) = intrinsic_argument_type(actual, source) {
        return Some(crate::analyzer::java::invocation::JavaTypedActual::from_type_ref(intrinsic));
    }
    let java = resolve_analyzer::<JavaAnalyzer>(analyzer)?;
    let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
    let scope = AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
    let expression = unwrap_parenthesized_expression(actual);
    if expression.kind() == "class_literal" {
        return java_class_literal_actual(
            java,
            scope.token(),
            packs,
            file,
            expression,
            source,
            type_names,
        )
        .ok();
    }
    match resolve_actual_type(
        java,
        scope.token(),
        packs.clone(),
        file,
        actual,
        source,
        type_names,
    ) {
        Ok(ty) => java_conversion_type_ref(ty),
        Err(ConversionUnknown::GenericSubstitution) if expression.kind() == "identifier" => {
            let declaration =
                resolve_lexical_actual_declaration(None, java, file, expression, source).ok()?;
            let type_node = declared_type_node(declaration)?;
            let (element, rank) = declared_java_type_shape(declaration, type_node).ok()?;
            if element.kind() == "generic_type" {
                let mut workspace_types = Vec::new();
                let mut ty = source_invocation_type(
                    java,
                    scope.token(),
                    packs,
                    file,
                    element,
                    source,
                    &[],
                    8,
                    &mut workspace_types,
                    type_names,
                )?;
                for _ in 0..rank {
                    ty = TypeRef::Array {
                        element: Box::new(ty),
                    };
                }
                let mut actual =
                    crate::analyzer::java::invocation::JavaTypedActual::from_type_ref(ty);
                actual.workspace_types = workspace_types;
                return Some(actual);
            }
            // A bare use of a uniquely identified generic workspace class is raw.
            if rank != 0 {
                return None;
            }
            let ResolvedConversionType::Declaration(unit) = resolve_workspace_generic_reference(
                java,
                scope.token(),
                file,
                element,
                source,
                type_names,
            )
            .ok()?
            else {
                return None;
            };
            let metadata = java.signature_metadata(&unit);
            let first = metadata.first()?;
            if !first.type_parameters_recorded()
                || first.type_parameters().is_empty()
                || !metadata.iter().all(|entry| {
                    entry.type_parameters_recorded()
                        && entry.type_parameters() == first.type_parameters()
                })
            {
                return None;
            }
            Some(crate::analyzer::java::invocation::JavaTypedActual {
                ty: TypeRef::Declared {
                    id: unit.declaration_id().as_str().to_owned(),
                    arguments: Vec::new(),
                    nullable: false,
                },
                arguments: crate::analyzer::java::invocation::JavaArgumentProvenance::Raw,
                workspace_types: vec![unit],
            })
        }
        Err(_) => None,
    }
}

/// A class literal always produces Class of the written type. An unresolved
/// written type is not evidence for the raw Class type.
fn java_class_literal_actual(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    literal: Node<'_>,
    source: &str,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<crate::analyzer::java::invocation::JavaTypedActual, ConversionUnknown> {
    if literal.has_error() || literal.is_missing() {
        return Err(ConversionUnknown::UnsupportedExpression);
    }
    let mut cursor = literal.walk();
    let mut children = literal
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra());
    let written = children
        .next()
        .ok_or(ConversionUnknown::UnresolvedSourceType)?;
    if children.next().is_some() {
        return Err(ConversionUnknown::UnsupportedExpression);
    }
    let (element, rank) = java_type_node_shape(written)?;
    if rank > JAVA_ARRAY_RANK_LIMIT {
        return Err(ConversionUnknown::BudgetExhausted);
    }
    let mut workspace_types = Vec::new();
    let mut argument = if element.kind() == "void_type" {
        if rank != 0 {
            return Err(ConversionUnknown::UnsupportedExpression);
        }
        TypeRef::named("java.lang.Void")
    } else if let Some(primitive) = primitive_type(element) {
        if rank == 0 {
            TypeRef::named(brokk_bifrost_jvm::java::conversion::wrapper_name(primitive))
        } else {
            primitive_type_ref(primitive)
        }
    } else {
        let resolved =
            match resolve_type_node(java, token, packs, file, element, source, type_names) {
                Ok(resolved) => resolved,
                Err(TypeResolutionFailure::GenericSubstitution) => {
                    resolve_workspace_generic_reference(
                        java, token, file, element, source, type_names,
                    )?
                }
                Err(reason) => return Err(reason.source()),
            };
        if let ResolvedConversionType::Declaration(unit) = &resolved {
            workspace_types.push(unit.clone());
        }
        java_conversion_type_ref(JavaConversionType::Value(resolved))
            .ok_or(ConversionUnknown::UnresolvedSourceType)?
            .ty
    };
    for _ in 0..rank {
        argument = TypeRef::Array {
            element: Box::new(argument),
        };
    }
    Ok(crate::analyzer::java::invocation::JavaTypedActual {
        ty: TypeRef::Named {
            name: "java.lang.Class".into(),
            arguments: vec![argument],
            nullable: false,
        },
        arguments: crate::analyzer::java::invocation::JavaArgumentProvenance::Parameterized,
        workspace_types,
    })
}

fn resolve_workspace_generic_reference(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    file: &ProjectFile,
    node: Node<'_>,
    source: &str,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<ResolvedConversionType, ConversionUnknown> {
    if has_generic_shape(node) {
        return Err(ConversionUnknown::GenericSubstitution);
    }
    let names =
        java_type_name_components(node, source).ok_or(ConversionUnknown::UnresolvedSourceType)?;
    if names.len() == 1 && java_type_parameter_in_scope(node, source, &names[0]).is_some() {
        return Err(ConversionUnknown::GenericSubstitution);
    }
    let lookup = AnalyzerDefinitionLookup::new(java, Language::Java);
    let cancellation = java.active_query_cancellation();
    let session = JavaResolutionSession::bounded(
        &lookup,
        ReceiverAnalysisBudget::default(),
        cancellation.as_ref(),
    )
    .with_type_names(type_names);
    let unit = java_type_text_with_context(
        java,
        token,
        java,
        &session,
        file,
        source,
        &names.join("."),
        node,
    );
    let unit = match session.finish(unit) {
        BoundedResolution::Complete {
            value: Some(unit), ..
        } => unit,
        BoundedResolution::Cancelled { .. } => return Err(ConversionUnknown::Cancelled),
        BoundedResolution::Exceeded { .. } => return Err(ConversionUnknown::BudgetExhausted),
        _ => return Err(ConversionUnknown::UnresolvedSourceType),
    };
    validate_workspace_type_identity(java, &unit).map_err(TypeResolutionFailure::source)?;
    Ok(ResolvedConversionType::Declaration(unit))
}

fn java_conversion_type_ref(
    mut ty: JavaConversionType,
) -> Option<crate::analyzer::java::invocation::JavaTypedActual> {
    let mut rank = 0;
    while let JavaConversionType::Array(element) = ty {
        rank += 1;
        ty = *element;
    }
    let JavaConversionType::Value(value) = ty else {
        unreachable!("array traversal ends at its value type")
    };
    let workspace_types = match &value {
        ResolvedConversionType::Declaration(unit) => vec![unit.clone()],
        _ => Vec::new(),
    };
    let mut term = match value {
        ResolvedConversionType::JavaPrimitive(primitive) => primitive_type_ref(primitive),
        ResolvedConversionType::Declaration(unit) => TypeRef::Declared {
            id: unit.declaration_id().as_str().to_owned(),
            arguments: Vec::new(),
            nullable: false,
        },
        ResolvedConversionType::External { identity } => TypeRef::named(identity.fqn()),
        _ => return None,
    };
    for _ in 0..rank {
        term = TypeRef::Array {
            element: Box::new(term),
        };
    }
    let mut actual = crate::analyzer::java::invocation::JavaTypedActual::from_type_ref(term);
    actual.workspace_types = workspace_types;
    Some(actual)
}

/// Java intrinsic expression types do not require an indexed platform class.
/// The declaration/slot resolver supplies every other static type.
pub(crate) fn intrinsic_argument_type(mut expression: Node<'_>, source: &str) -> Option<TypeRef> {
    if expression.has_error() || expression.is_missing() {
        return None;
    }
    while expression.kind() == "parenthesized_expression" {
        expression = expression.named_child(0)?;
    }
    if let Some(primitive) = primitive_actual_type_from_syntax(expression, source) {
        return Some(primitive_type_ref(primitive));
    }
    match expression.kind() {
        "string_literal" | "text_block" => Some(TypeRef::named("java.lang.String")),
        "null_literal" => Some(TypeRef::named("<null>")),
        _ => None,
    }
}

pub(crate) fn primitive_type_ref(
    primitive: brokk_bifrost_jvm::java::primitives::JavaPrimitive,
) -> TypeRef {
    use brokk_bifrost_jvm::java::primitives::JavaPrimitive;
    let name = match primitive {
        JavaPrimitive::Boolean => "boolean",
        JavaPrimitive::Byte => "byte",
        JavaPrimitive::Short => "short",
        JavaPrimitive::Char => "char",
        JavaPrimitive::Int => "int",
        JavaPrimitive::Long => "long",
        JavaPrimitive::Float => "float",
        JavaPrimitive::Double => "double",
    };
    TypeRef::Named {
        name: name.into(),
        arguments: Vec::new(),
        nullable: false,
    }
}

fn resolve_actual_type(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    actual: Node<'_>,
    source: &str,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<JavaConversionType, ConversionUnknown> {
    resolve_actual_type_bounded(
        None,
        java,
        token,
        packs,
        file,
        actual,
        source,
        JAVA_EXPRESSION_DEPTH_LIMIT,
        type_names,
    )
}

// Constructor nesting spends this bound before descending. Unlike an
// unrestricted AST walk, this recursion has a fixed maximum depth of eight.
#[allow(clippy::too_many_arguments)] // Forward the exact source cache through bounded typing.
fn resolve_actual_type_bounded(
    sources: Option<
        &brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionContext<'_>,
    >,
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    actual: Node<'_>,
    source: &str,
    remaining: usize,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<JavaConversionType, ConversionUnknown> {
    if java
        .active_query_cancellation()
        .is_some_and(|cancellation| cancellation.is_cancelled())
    {
        return Err(ConversionUnknown::Cancelled);
    }
    if actual.has_error() || actual.is_missing() {
        return Err(ConversionUnknown::UnsupportedExpression);
    }
    let mut remaining = remaining;
    let mut expression = actual;
    while expression.kind() == "parenthesized_expression" {
        remaining = remaining
            .checked_sub(1)
            .ok_or(ConversionUnknown::BudgetExhausted)?;
        expression = expression
            .named_child(0)
            .ok_or(ConversionUnknown::UnsupportedExpression)?;
        if expression.has_error() || expression.is_missing() {
            return Err(ConversionUnknown::UnsupportedExpression);
        }
    }

    if let Some(primitive) = primitive_literal(expression) {
        return Ok(JavaConversionType::Value(
            ResolvedConversionType::JavaPrimitive(primitive),
        ));
    }

    match expression.kind() {
        "identifier" => {
            match resolve_lexical_actual_type(
                sources,
                java,
                token,
                packs.clone(),
                file,
                expression,
                source,
                type_names,
            ) {
                Err(
                    ConversionUnknown::UnresolvedSourceType
                    | ConversionUnknown::UnsupportedExpression,
                ) => resolve_plain_own_field_type(
                    java, token, packs, file, expression, source, type_names,
                )
                .unwrap_or(Err(ConversionUnknown::UnresolvedSourceType)),
                result => result,
            }
        }
        "method_invocation" => {
            // A source callable answers first; only a call that selects no
            // source declaration may be typed by the external resolver.
            if let Some(typed) = resolve_source_invocation_type(
                java,
                token,
                packs.clone(),
                file,
                expression,
                source,
                remaining,
                type_names,
            ) {
                return typed;
            }
            // The caller may be a multi-language analyzer whose query owns
            // the activated overlay. Freeze it on the Java delegate too.
            let _model_scope =
                AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
            let definitions = AnalyzerDefinitionLookup::new(java, Language::Java);
            let cancellation = java.active_query_cancellation();
            let session = JavaResolutionSession::bounded(
                &definitions,
                ReceiverAnalysisBudget::default(),
                cancellation.as_ref(),
            )
            .with_type_names(type_names);
            let returned = java_external_invocation_return_type(
                java, token, &session, file, source, expression,
            );
            match session.finish(returned) {
                BoundedResolution::Complete {
                    value: Some(returned),
                    ..
                } => resolve_model_type_ref(
                    java,
                    token,
                    packs,
                    file,
                    &returned,
                    Some((expression, source)),
                    type_names,
                )
                .map_err(|reason| match reason {
                    ConversionUnknown::UnresolvedTargetType => {
                        ConversionUnknown::UnresolvedSourceType
                    }
                    other => other,
                }),
                BoundedResolution::Exceeded { .. } => Err(ConversionUnknown::BudgetExhausted),
                BoundedResolution::Unavailable { .. } => {
                    Err(ConversionUnknown::UnresolvedSourceType)
                }
                BoundedResolution::Cancelled { .. } => Err(ConversionUnknown::Cancelled),
                BoundedResolution::Complete { value: None, .. } => {
                    Err(ConversionUnknown::UnresolvedSourceType)
                }
            }
        }
        // A static or instance read of an external field, such as
        // `java.util.Locale.US`, has the field's declared type (#12136). A
        // field access the external surface does not type stays unsupported.
        "field_access" => {
            let _model_scope =
                AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
            let definitions = AnalyzerDefinitionLookup::new(java, Language::Java);
            let cancellation = java.active_query_cancellation();
            let session = JavaResolutionSession::bounded(
                &definitions,
                ReceiverAnalysisBudget::default(),
                cancellation.as_ref(),
            )
            .with_type_names(type_names);
            let declared =
                java_external_field_type(java, token, &session, file, source, expression);
            match session.finish(declared) {
                BoundedResolution::Complete {
                    value: Some(declared),
                    ..
                } => resolve_model_type_ref(java, token, packs, file, &declared, None, type_names)
                    .map_err(|reason| match reason {
                        ConversionUnknown::UnresolvedTargetType => {
                            ConversionUnknown::UnresolvedSourceType
                        }
                        other => other,
                    }),
                BoundedResolution::Complete { value: None, .. }
                | BoundedResolution::Unavailable { .. } => {
                    Err(ConversionUnknown::UnsupportedExpression)
                }
                BoundedResolution::Exceeded { .. } => Err(ConversionUnknown::BudgetExhausted),
                BoundedResolution::Cancelled { .. } => Err(ConversionUnknown::Cancelled),
            }
        }
        "object_creation_expression" => {
            if expression
                .child_by_field_name("type")
                .is_none_or(has_parameterized_qualifier)
            {
                return Err(ConversionUnknown::GenericSubstitution);
            }
            use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCallableKey;
            let nested_remaining = remaining
                .checked_sub(1)
                .ok_or(ConversionUnknown::BudgetExhausted)?;
            match java_source_creation(
                sources,
                java,
                token,
                packs.clone(),
                file,
                expression,
                source,
                nested_remaining,
                type_names,
            ) {
                JavaSourceCreation::Applicable(owner) => {
                    return workspace_type_identity(java, owner)
                        .map(JavaConversionType::Value)
                        .map_err(TypeResolutionFailure::source);
                }
                // An erroneous creation has no value type (JLS 15.9.3).
                JavaSourceCreation::Refused => return Err(ConversionUnknown::UnresolvedSourceType),
                JavaSourceCreation::Open(reason) => return Err(reason),
                JavaSourceCreation::NotSource => {}
            }
            let overlay = packs
                .packs()
                .clone()
                .ok_or(ConversionUnknown::UnresolvedSourceType)?;
            let _model_scope =
                AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
            let definitions = AnalyzerDefinitionLookup::new(java, Language::Java);
            let cancellation = java.active_query_cancellation();
            let session = JavaResolutionSession::bounded(
                &definitions,
                ReceiverAnalysisBudget::default(),
                cancellation.as_ref(),
            )
            .with_type_names(type_names);
            let selected =
                java_external_constructor(java, token, java, &session, file, source, expression);
            let (owner, member, arity) = match session.finish(selected) {
                BoundedResolution::Complete {
                    value: Some(selected),
                    ..
                } => selected,
                BoundedResolution::Complete { value: None, .. } => {
                    return Err(ConversionUnknown::UnresolvedSourceType);
                }
                BoundedResolution::Exceeded { .. } => {
                    return Err(ConversionUnknown::BudgetExhausted);
                }
                BoundedResolution::Unavailable { .. } => {
                    return Err(ConversionUnknown::UnresolvedSourceType);
                }
                BoundedResolution::Cancelled { .. } => return Err(ConversionUnknown::Cancelled),
            };
            let matched = overlay.callable_for_target(SemanticModelCallableKey::new(
                "java", &owner, &member, false, arity,
            ));
            let [symbol] = matched.records.as_slice() else {
                return Err(ConversionUnknown::AmbiguousBinding);
            };
            let signature = symbol
                .structured_signature
                .as_ref()
                .ok_or(ConversionUnknown::UnresolvedSignature)?;
            let arguments = expression
                .child_by_field_name("arguments")
                .ok_or(ConversionUnknown::UnsupportedExpression)?;
            let mut cursor = arguments.walk();
            let actuals = arguments.named_children(&mut cursor).collect::<Vec<_>>();
            if actuals.len() != signature.parameters.len() {
                return Err(ConversionUnknown::SignatureApplicability);
            }
            for (actual, formal) in actuals.into_iter().zip(&signature.parameters) {
                let source_type = resolve_actual_type_bounded(
                    sources,
                    java,
                    token,
                    packs.clone(),
                    file,
                    actual,
                    source,
                    nested_remaining,
                    type_names,
                )?;
                let target_type = resolve_model_type_ref(
                    java,
                    token,
                    packs.clone(),
                    file,
                    &formal.r#type,
                    None,
                    type_names,
                )?;
                classify_java_conversion_with_hierarchy(
                    java,
                    packs.as_deref(),
                    source_type,
                    target_type,
                )?;
            }
            resolve_external_spelling(
                java,
                packs,
                file,
                &owner,
                ConversionUnknown::UnresolvedSourceType,
            )
            .map(JavaConversionType::Value)
        }
        "string_literal" => resolve_external_spelling(
            java,
            packs,
            file,
            "java.lang.String",
            ConversionUnknown::UnresolvedSourceType,
        )
        .map(JavaConversionType::Value),
        "text_block" => resolve_external_spelling(
            java,
            packs,
            file,
            "java.lang.String",
            ConversionUnknown::UnresolvedSourceType,
        )
        .map(JavaConversionType::Value),
        "binary_expression" => {
            let nested_remaining = remaining
                .checked_sub(1)
                .ok_or(ConversionUnknown::BudgetExhausted)?;
            resolve_java_binary_expression(
                sources,
                java,
                token,
                packs,
                file,
                expression,
                source,
                nested_remaining,
                type_names,
            )
        }
        "array_creation_expression" => {
            let nested_remaining = remaining
                .checked_sub(1)
                .ok_or(ConversionUnknown::BudgetExhausted)?;
            resolve_java_array_creation_expression(
                sources,
                java,
                token,
                packs,
                file,
                expression,
                source,
                nested_remaining,
                type_names,
            )
        }
        _ => Err(ConversionUnknown::UnsupportedExpression),
    }
}

fn resolve_plain_own_field_type(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    expression: Node<'_>,
    source: &str,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Option<Result<JavaConversionType, ConversionUnknown>> {
    let declarator =
        crate::analyzer::java::residual_conversion::own_plain_field_operand(expression, source)?;
    if !source_field_is_own(java, file, source, expression, declarator, type_names) {
        return None;
    }
    let ty = declarator.parent()?.child_by_field_name("type")?;
    Some(
        resolve_type_node(java, token, packs, file, ty, source, type_names)
            .map(JavaConversionType::Value)
            .map_err(TypeResolutionFailure::source),
    )
}

/// What a creation of a workspace class proves about its value (#10089).
///
/// A creation's value can type a receiver or an outer actual only when the
/// creation's own constructor call has an applicable target. The external
/// route applies the same rule through its exact constructor proof. A
/// declared constructor applies when every actual converts to its formal by a
/// proven conversion (JLS 15.9.3). The call is refused when no constructor
/// takes its arity, or when every arity candidate rejects an actual by a
/// proven inapplicable conversion. Any other answer stays open.
pub(crate) enum JavaSourceCreation {
    /// The creation is qualified, generic or anonymous, or its type is not a
    /// workspace class. The caller keeps its existing route.
    NotSource,
    /// Exactly one constructor applies; the value has the owner's type.
    Applicable(CodeUnit),
    Refused,
    Open(ConversionUnknown),
}

#[allow(clippy::too_many_arguments)] // Forward the exact source cache through bounded typing.
pub(crate) fn java_source_creation(
    sources: Option<
        &brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionContext<'_>,
    >,
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    creation: Node<'_>,
    source: &str,
    remaining: usize,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> JavaSourceCreation {
    assert_eq!(creation.kind(), "object_creation_expression");
    let Some(type_node) = creation.child_by_field_name("type") else {
        return JavaSourceCreation::NotSource;
    };
    if creation.has_error()
        || type_node.kind() == "generic_type"
        || java_object_creation_enclosing_expression(creation, type_node).is_some()
        || java_has_anonymous_class_body(creation)
    {
        return JavaSourceCreation::NotSource;
    }
    let Some(arguments) = creation.child_by_field_name("arguments") else {
        return JavaSourceCreation::NotSource;
    };
    let mut cursor = arguments.walk();
    let actuals = arguments
        .named_children(&mut cursor)
        .filter(|argument| !argument.is_extra())
        .collect::<Vec<_>>();
    let _model_scope =
        AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
    let definitions = AnalyzerDefinitionLookup::new(java, Language::Java);
    let cancellation = java.active_query_cancellation();
    let session = JavaResolutionSession::bounded(
        &definitions,
        ReceiverAnalysisBudget::default(),
        cancellation.as_ref(),
    )
    .with_type_names(type_names);
    let Some(components) =
        java_type_name_components(type_node, source).filter(|_| !has_generic_shape(type_node))
    else {
        return JavaSourceCreation::NotSource;
    };
    let selected = java_type_text_with_context(
        java,
        token,
        java,
        &session,
        file,
        source,
        &components.join("."),
        type_node,
    )
    .map(|owner| {
        let arity = Some(actuals.len());
        let selection = java_constructor_selection(java, java, &session, &owner, arity);
        // Arity selection reads a model only when no declared constructor
        // takes the arity, so a modeled constructor may still apply. `None` is
        // a model whose member list is open.
        let modeled = if matches!(selection, JavaConstructorSelection::Declared(_)) {
            java_modeled_constructor_exists(java, &session, &owner, arity)
        } else {
            Some(false)
        };
        (owner, selection, modeled)
    });
    let (owner, selection, modeled) = match session.finish(selected) {
        BoundedResolution::Complete {
            value: Some(selected),
            ..
        } => selected,
        BoundedResolution::Complete { value: None, .. } => return JavaSourceCreation::NotSource,
        BoundedResolution::Exceeded { .. } => {
            return JavaSourceCreation::Open(ConversionUnknown::BudgetExhausted);
        }
        BoundedResolution::Unavailable { .. } => {
            return JavaSourceCreation::Open(ConversionUnknown::UnresolvedSourceType);
        }
        BoundedResolution::Cancelled { .. } => {
            return JavaSourceCreation::Open(ConversionUnknown::Cancelled);
        }
    };
    // A creation without a class body must name a class that is neither
    // abstract nor an interface, enum or annotation type (JLS 15.9.1);
    // otherwise it is erroneous and has no value.
    let instantiable = java
        .inner()
        .prepared_syntax(token, owner.source())
        .and_then(|declaring| {
            let declaration = declaring
                .declaration_node(&owner)
                .filter(|declaration| !declaration.has_error())?;
            match declaration.kind() {
                "class_declaration" => {
                    Some(!java_modifier_keywords(declaration).any(|keyword| keyword == "abstract"))
                }
                "record_declaration" => Some(true),
                "interface_declaration" | "enum_declaration" | "annotation_type_declaration" => {
                    Some(false)
                }
                _ => None,
            }
        });
    match instantiable {
        Some(true) => {}
        Some(false) => return JavaSourceCreation::Refused,
        None => return JavaSourceCreation::Open(ConversionUnknown::UnresolvedSourceType),
    }
    let constructors = match selection {
        JavaConstructorSelection::Declared(constructors) => constructors,
        JavaConstructorSelection::Implicit if actuals.is_empty() => {
            return JavaSourceCreation::Applicable(owner);
        }
        // A record's canonical constructor takes formals this reader does not
        // prove, and a modeled constructor has no source formals.
        JavaConstructorSelection::Implicit
        | JavaConstructorSelection::Modeled
        | JavaConstructorSelection::Unavailable
        | JavaConstructorSelection::ModelUnavailable => {
            return JavaSourceCreation::Open(ConversionUnknown::UnresolvedSignature);
        }
        JavaConstructorSelection::NoneApplicable => return JavaSourceCreation::Refused,
    };
    let mut actual_types = Vec::with_capacity(actuals.len());
    for actual in &actuals {
        // Operand typing adds the numeric literal's own type (JLS 3.10), which
        // a creation's constructor applicability needs.
        match resolve_java_expression_operand_bounded(
            sources,
            java,
            token,
            packs.clone(),
            file,
            *actual,
            source,
            remaining,
            type_names,
        ) {
            Err(reason @ (ConversionUnknown::Cancelled | ConversionUnknown::BudgetExhausted)) => {
                return JavaSourceCreation::Open(reason);
            }
            actual_type => actual_types.push(actual_type),
        }
    }
    let mut applicable = 0usize;
    let mut open = None;
    'constructors: for constructor in &constructors {
        let Some(declaring) = java.inner().prepared_syntax(token, constructor.source()) else {
            open.get_or_insert(ConversionUnknown::UnresolvedSignature);
            continue;
        };
        let formal_source = declaring.source();
        let slots = declaring
            .declaration_node(constructor)
            .and_then(|declaration| {
                formal_parameter_slots_for_owner_with_nodes(
                    Language::Java,
                    declaration,
                    formal_source,
                )
            });
        let Some(formals) = slots.map(|slots| {
            slots
                .into_iter()
                .filter(|(slot, _)| !slot.receiver)
                .collect::<Vec<_>>()
        }) else {
            open.get_or_insert(ConversionUnknown::UnresolvedSignature);
            continue;
        };
        // Variable-arity applicability expands the actual list (JLS 15.12.2.4).
        if formals.len() != actuals.len() || formals.iter().any(|(slot, _)| slot.variadic.is_some())
        {
            open.get_or_insert(ConversionUnknown::UnsupportedConversion);
            continue;
        }
        // JLS 15.9.3 selects among the accessible constructors only. Only a
        // proven access lets a constructor apply; an unreadable one stays open.
        match java_constructor_access(
            java,
            file,
            creation,
            constructor,
            declaring.declaration_node(constructor),
        ) {
            JavaConstructorAccess::Accessible => {}
            JavaConstructorAccess::Inaccessible => continue,
            JavaConstructorAccess::Undecided => {
                open.get_or_insert(ConversionUnknown::UnresolvedSignature);
                continue;
            }
        }
        let mut constructor_open = None;
        for (actual, (_, formal)) in actual_types.iter().zip(&formals) {
            let applicability = match (
                actual.clone(),
                resolve_formal_type(
                    java,
                    token,
                    packs.clone(),
                    constructor.source(),
                    *formal,
                    formal_source,
                    type_names,
                ),
            ) {
                (Ok(actual), Ok(formal)) => {
                    classify_java_conversion_applicability(java, packs.as_deref(), actual, formal)
                }
                // No declaration of the formal's type is available, but the
                // formal may still be named by Java's own import rules.
                (
                    Ok(JavaConversionType::Value(ResolvedConversionType::JavaPrimitive(primitive))),
                    Err(ConversionUnknown::UnresolvedTargetType),
                ) => match implicit_java_lang_formal_conversion(
                    java,
                    token,
                    packs.clone(),
                    constructor.source(),
                    *formal,
                    formal_source,
                    primitive,
                    type_names,
                ) {
                    Some(JavaConversion::Inapplicable) => ModelArgumentApplicability::Inapplicable,
                    Some(_) => continue,
                    None => {
                        ModelArgumentApplicability::Unknown(ConversionUnknown::UnresolvedTargetType)
                    }
                },
                (Err(reason), _) | (_, Err(reason)) => ModelArgumentApplicability::Unknown(reason),
            };
            match applicability {
                ModelArgumentApplicability::Applicable(_) => {}
                ModelArgumentApplicability::Inapplicable => continue 'constructors,
                ModelArgumentApplicability::Unknown(
                    reason @ (ConversionUnknown::Cancelled | ConversionUnknown::BudgetExhausted),
                ) => return JavaSourceCreation::Open(reason),
                ModelArgumentApplicability::Unknown(reason) => {
                    constructor_open.get_or_insert(reason);
                }
            }
        }
        match constructor_open {
            Some(reason) => {
                open.get_or_insert(reason);
            }
            None => applicable += 1,
        }
    }
    match (applicable, open) {
        (0, None) if modeled != Some(false) => {
            JavaSourceCreation::Open(ConversionUnknown::UnresolvedSignature)
        }
        (0, None) => JavaSourceCreation::Refused,
        // A modeled constructor of the same arity, or an open model, may also
        // apply or be more specific, so one source candidate is not unique.
        (1, None) if modeled == Some(false) => JavaSourceCreation::Applicable(owner),
        (_, None) => JavaSourceCreation::Open(ConversionUnknown::AmbiguousBinding),
        (_, Some(reason)) => JavaSourceCreation::Open(reason),
    }
}

/// The conversion of a primitive actual to a formal whose declaration is not
/// available, when its type is a plain simple name that only Java's implicit
/// `java.lang.*` import can bind (JLS 6.4.1, 7.3). The formal is then
/// `java.lang.<name>` by that rule, and the shared classifier decides the
/// names it knows: the primitive's wrapper and `Object` apply, `String` never
/// does. Any other name, and any formal another import could bind, is `None`.
#[allow(clippy::too_many_arguments)]
fn a2_implicit_java_lang_formal_conversion(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    formal: Node<'_>,
    source: &str,
    primitive: JavaPrimitive,
) -> Option<JavaConversion> {
    let type_node = declared_type_node(formal)?;
    if !matches!(declared_java_type_shape(formal, type_node), Ok((_, 0))) {
        return None;
    }
    implicit_java_lang_formal_conversion(
        java,
        token,
        packs,
        file,
        formal,
        source,
        primitive,
        &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
    )
}

#[allow(clippy::too_many_arguments)]
fn implicit_java_lang_formal_conversion(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    formal: Node<'_>,
    source: &str,
    primitive: JavaPrimitive,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Option<JavaConversion> {
    let type_node = declared_type_node(formal)?;
    if type_node.kind() != "type_identifier" {
        return None;
    }
    let components = java_type_name_components(type_node, source)?;
    let name = JavaTypeName::from_components(components)?;
    java.names_only_through_implicit_java_lang(
        token,
        packs,
        file,
        &name,
        &UseSite {
            token,
            source,
            node: type_node,
        },
        type_names,
    )
    .then(|| primitive_to_named_reference(primitive, &format!("java.lang.{}", name.first())))
    .flatten()
}

/// Whether a creation site may invoke a declared constructor (JLS 6.6.1, 6.6.2).
enum JavaConstructorAccess {
    Accessible,
    Inaccessible,
    /// The modifiers, package or enclosing declarations cannot be read.
    Undecided,
}

/// Classify a declared constructor's access from `creation`, which lies in
/// `file`. A public constructor is accessible. A package-private or protected
/// one is accessible inside its package: `java_source_creation` excludes an
/// anonymous creation, the only `new` that reaches a protected constructor from
/// another package. A private one is accessible inside the top-level type
/// declaration that contains it. An enum or other non-class owner, an
/// unreadable declaration and a mirrored copy of the owner stay undecided.
fn java_constructor_access(
    java: &JavaAnalyzer,
    file: &ProjectFile,
    creation: Node<'_>,
    constructor: &CodeUnit,
    declaration: Option<Node<'_>>,
) -> JavaConstructorAccess {
    use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
    let Some(declaration) = declaration.filter(|declaration| {
        !declaration.has_error()
            && matches!(
                declaration.kind(),
                "constructor_declaration" | "compact_constructor_declaration"
            )
            && declaration
                .parent()
                .is_some_and(|body| body.kind() == "class_body")
    }) else {
        return JavaConstructorAccess::Undecided;
    };
    match explicit_java_source_visibility(declaration) {
        Some(DeclaredVisibility::Public) => JavaConstructorAccess::Accessible,
        Some(DeclaredVisibility::Private) => {
            let outermost = |units: Vec<CodeUnit>| units.into_iter().next_back();
            let site = outermost(enclosing_class_units_at(java, file, creation.start_byte()));
            let owner = outermost(
                brokk_bifrost_core::analyzer::usages::common::enclosing_owner_chain(
                    constructor.clone(),
                    |unit| java.parent_of(unit),
                )
                .filter(CodeUnit::is_class)
                .collect(),
            );
            match (site, owner) {
                (Some(site), Some(owner)) if site == owner => JavaConstructorAccess::Accessible,
                (Some(site), Some(owner)) if site.fq_name() == owner.fq_name() => {
                    JavaConstructorAccess::Undecided
                }
                (Some(_), Some(_)) => JavaConstructorAccess::Inaccessible,
                _ => JavaConstructorAccess::Undecided,
            }
        }
        // Protected constructors are accessible in their own package as well.
        Some(DeclaredVisibility::Protected) | None => {
            let package = |file: &ProjectFile| java.package_name_of(file).unwrap_or_default();
            if package(file) == package(constructor.source()) {
                JavaConstructorAccess::Accessible
            } else {
                JavaConstructorAccess::Inaccessible
            }
        }
        Some(_) => JavaConstructorAccess::Undecided,
    }
}

/// Whether a creation's own constructor call is proven to have no applicable
/// target, so that the creation has no value type (#10089).
pub(crate) fn java_source_creation_refused(
    java: &JavaAnalyzer,
    file: &ProjectFile,
    source: &str,
    creation: Node<'_>,
) -> bool {
    let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(java);
    let scope = AnalyzerQueryScope::with_semantic_model_input(java, packs.model_input().clone());
    matches!(
        java_source_creation(
            None,
            java,
            scope.token(),
            packs,
            file,
            creation,
            source,
            JAVA_EXPRESSION_DEPTH_LIMIT,
            &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
        ),
        JavaSourceCreation::Refused
    )
}

#[allow(clippy::too_many_arguments)] // Forward the exact source cache through bounded typing.
fn resolve_java_binary_expression(
    sources: Option<
        &brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionContext<'_>,
    >,
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    expression: Node<'_>,
    source: &str,
    remaining: usize,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<JavaConversionType, ConversionUnknown> {
    let operator = expression
        .child_by_field_name("operator")
        .ok_or(ConversionUnknown::UnsupportedExpression)?;
    if node_text(operator, source) != "+" {
        return Err(ConversionUnknown::UnsupportedExpression);
    }
    let left = expression
        .child_by_field_name("left")
        .ok_or(ConversionUnknown::UnsupportedExpression)?;
    let right = expression
        .child_by_field_name("right")
        .ok_or(ConversionUnknown::UnsupportedExpression)?;
    let left_type = resolve_java_expression_operand_bounded(
        sources,
        java,
        token,
        packs.clone(),
        file,
        left,
        source,
        remaining,
        type_names,
    )?;
    let right_type = resolve_java_expression_operand_bounded(
        sources,
        java,
        token,
        packs.clone(),
        file,
        right,
        source,
        remaining,
        type_names,
    )?;
    let string_type = exact_java_string_type(&left_type)
        .or_else(|| exact_java_string_type(&right_type))
        .ok_or(ConversionUnknown::UnsupportedExpression)?;
    Ok(JavaConversionType::Value(string_type))
}

#[allow(clippy::too_many_arguments)] // Forward the exact source cache through bounded typing.
fn resolve_java_expression_operand_bounded(
    sources: Option<
        &brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionContext<'_>,
    >,
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    expression: Node<'_>,
    source: &str,
    remaining: usize,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<JavaConversionType, ConversionUnknown> {
    match resolve_actual_type_bounded(
        sources, java, token, packs, file, expression, source, remaining, type_names,
    ) {
        Ok(resolved) => Ok(resolved),
        Err(ConversionUnknown::UnsupportedExpression)
            if !expression.has_error() && !expression.is_missing() =>
        {
            primitive_literal_type_from_syntax(expression, source)
                .map(|primitive| {
                    JavaConversionType::Value(ResolvedConversionType::JavaPrimitive(primitive))
                })
                .ok_or(ConversionUnknown::UnsupportedExpression)
        }
        Err(reason) => Err(reason),
    }
}

fn primitive_literal_type_from_syntax(expression: Node<'_>, source: &str) -> Option<JavaPrimitive> {
    let expression = unwrap_parenthesized_expression(expression);
    primitive_literal(expression).or_else(|| numeric_literal_type(expression, source))
}

fn exact_java_string_type(ty: &JavaConversionType) -> Option<ResolvedConversionType> {
    let JavaConversionType::Value(ResolvedConversionType::External { identity }) = ty else {
        return None;
    };
    (identity.declaration_is_class() && identity.fqn() == "java.lang.String").then(|| {
        ResolvedConversionType::External {
            identity: identity.clone(),
        }
    })
}

#[allow(clippy::too_many_arguments)] // Forward the exact source cache through bounded typing.
fn resolve_java_array_creation_expression(
    sources: Option<
        &brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionContext<'_>,
    >,
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    expression: Node<'_>,
    source: &str,
    remaining: usize,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<JavaConversionType, ConversionUnknown> {
    let type_node = expression
        .child_by_field_name("type")
        .ok_or(ConversionUnknown::UnsupportedExpression)?;
    let component = resolve_type_node(
        java,
        token,
        packs.clone(),
        file,
        type_node,
        source,
        type_names,
    )
    .map_err(TypeResolutionFailure::source)?;
    let mut cursor = expression.walk();
    let dimensions = expression
        .children_by_field_name("dimensions", &mut cursor)
        .collect::<Vec<_>>();
    if dimensions.is_empty() {
        return Err(ConversionUnknown::UnsupportedExpression);
    }
    let mut rank = 0usize;
    for dimension in dimensions {
        match dimension.kind() {
            "dimensions" => {
                rank = rank
                    .checked_add(java_array_dimension_count_bounded(dimension)?)
                    .ok_or(ConversionUnknown::BudgetExhausted)?;
            }
            "dimensions_expr" => {
                rank = rank
                    .checked_add(1)
                    .ok_or(ConversionUnknown::BudgetExhausted)?;
                if rank > JAVA_ARRAY_RANK_LIMIT {
                    return Err(ConversionUnknown::BudgetExhausted);
                }
                let mut dimension_cursor = dimension.walk();
                let value = dimension
                    .named_children(&mut dimension_cursor)
                    .filter(|child| !matches!(child.kind(), "annotation" | "marker_annotation"))
                    .last()
                    .ok_or(ConversionUnknown::UnsupportedExpression)?;
                prove_java_array_dimension_expression(
                    sources,
                    java,
                    token,
                    packs.clone(),
                    file,
                    value,
                    source,
                    remaining,
                    type_names,
                )?;
            }
            _ => return Err(ConversionUnknown::UnsupportedExpression),
        }
        if rank > JAVA_ARRAY_RANK_LIMIT {
            return Err(ConversionUnknown::BudgetExhausted);
        }
    }
    if rank == 0 {
        return Err(ConversionUnknown::UnsupportedExpression);
    }
    if let Some(initializer) = expression.child_by_field_name("value") {
        let expected = array_java_type(component.clone(), rank);
        if initializer.kind() != "array_initializer"
            || initializer.has_error()
            || initializer.is_missing()
        {
            return Err(ConversionUnknown::UnsupportedExpression);
        }
        let mut pending = vec![(initializer, remaining, expected)];
        while let Some((current, depth, expected)) = pending.pop() {
            if java
                .active_query_cancellation()
                .is_some_and(|cancellation| cancellation.is_cancelled())
            {
                return Err(ConversionUnknown::Cancelled);
            }
            let child_depth = depth
                .checked_sub(1)
                .ok_or(ConversionUnknown::BudgetExhausted)?;
            let JavaConversionType::Array(expected_element) = expected else {
                return Err(ConversionUnknown::UnsupportedConversion);
            };
            let mut cursor = current.walk();
            for value in current.named_children(&mut cursor) {
                if value.kind() == "array_initializer" {
                    let JavaConversionType::Array(nested_element) = expected_element.as_ref()
                    else {
                        return Err(ConversionUnknown::UnsupportedConversion);
                    };
                    pending.push((
                        value,
                        child_depth,
                        JavaConversionType::Array(nested_element.clone()),
                    ));
                } else {
                    let actual = resolve_java_expression_operand_bounded(
                        sources,
                        java,
                        token,
                        packs.clone(),
                        file,
                        value,
                        source,
                        child_depth,
                        type_names,
                    )?;
                    classify_java_conversion_with_hierarchy(
                        java,
                        packs.as_deref(),
                        actual,
                        expected_element.as_ref().clone(),
                    )?;
                }
            }
        }
    }
    Ok(array_java_type(component, rank))
}

#[allow(clippy::too_many_arguments)] // Forward the exact source cache through bounded typing.
fn prove_java_array_dimension_expression(
    sources: Option<
        &brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionContext<'_>,
    >,
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    expression: Node<'_>,
    source: &str,
    remaining: usize,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<(), ConversionUnknown> {
    let resolved = resolve_java_expression_operand_bounded(
        sources, java, token, packs, file, expression, source, remaining, type_names,
    )?;
    match resolved {
        JavaConversionType::Value(ResolvedConversionType::JavaPrimitive(
            JavaPrimitive::Byte | JavaPrimitive::Short | JavaPrimitive::Char | JavaPrimitive::Int,
        )) => Ok(()),
        _ => Err(ConversionUnknown::UnsupportedConversion),
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_lexical_actual_type(
    sources: Option<
        &brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionContext<'_>,
    >,
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    actual: Node<'_>,
    source: &str,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<JavaConversionType, ConversionUnknown> {
    let declaration = resolve_lexical_actual_declaration(sources, java, file, actual, source)?;
    let type_node =
        declared_type_node(declaration).ok_or(ConversionUnknown::UnresolvedSourceType)?;
    let (element_type_node, array_dimensions) = declared_java_type_shape(declaration, type_node)?;
    let element = resolve_type_node(
        java,
        token,
        packs,
        file,
        element_type_node,
        source,
        type_names,
    )
    .map_err(TypeResolutionFailure::source)?;
    Ok(array_java_type(element, array_dimensions))
}

fn resolve_lexical_actual_declaration<'tree>(
    sources: Option<
        &brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionContext<'_>,
    >,
    java: &JavaAnalyzer,
    file: &ProjectFile,
    actual: Node<'tree>,
    source: &str,
) -> Result<Node<'tree>, ConversionUnknown> {
    let identifier = node_text(actual, source);
    if identifier.is_empty() {
        return Err(ConversionUnknown::UnresolvedSourceType);
    }
    let root = root_of(actual);
    let binding = if let Some(sources) = sources {
        sources.lexical_binding(java, file, actual, source, identifier)
    } else {
        resolve_lexical_binding(
            Language::Java,
            root,
            source,
            actual.start_byte(),
            actual.end_byte(),
            identifier,
        )
    }
    .ok_or(ConversionUnknown::UnresolvedSourceType)?;
    let declaration_range = match binding {
        LexicalBindingResolution::Parameter(definition)
        | LexicalBindingResolution::OtherLocal(definition) => definition.declaration_range,
    };
    let declaration = root
        .descendant_for_byte_range(declaration_range.start_byte, declaration_range.end_byte)
        .or_else(|| {
            root.named_descendant_for_byte_range(
                declaration_range.start_byte,
                declaration_range.end_byte,
            )
        })
        .ok_or(ConversionUnknown::UnresolvedSourceType)?;
    // A declarator with no initializer (`String bar;`) spans exactly its name,
    // so the range lookup lands on the name identifier. The declarator owns the
    // declaration: its parent writes the type and it writes any `[]` (#12136).
    let declaration = match declaration.parent() {
        Some(declarator)
            if declarator.kind() == "variable_declarator"
                && declarator.child_by_field_name("name") == Some(declaration) =>
        {
            declarator
        }
        _ => declaration,
    };
    Ok(declaration)
}

fn java_array_dimension_count_bounded(dimensions: Node<'_>) -> Result<usize, ConversionUnknown> {
    let mut cursor = dimensions.walk();
    let has_dimension = dimensions
        .children(&mut cursor)
        .any(|child| child.kind() == "[");
    if !has_dimension {
        return Err(ConversionUnknown::UnsupportedExpression);
    }
    let count = java_array_dimension_count(dimensions);
    (count <= JAVA_ARRAY_RANK_LIMIT)
        .then_some(count)
        .ok_or(ConversionUnknown::BudgetExhausted)
}

/// The declared element type and array dimension count, read structurally
/// from tree-sitter `array_type` element/dimensions fields and declarator
/// dimension fields. No rendered-spelling parsing.
pub(crate) fn declared_java_type_shape<'a>(
    declaration: Node<'a>,
    type_node: Node<'a>,
) -> Result<(Node<'a>, usize), ConversionUnknown> {
    if declaration.kind() == "spread_parameter" {
        return Err(ConversionUnknown::UnsupportedConversion);
    }
    let (element, mut dimensions) = java_type_node_shape(type_node)?;
    let declaration_dimensions = declaration
        .child_by_field_name("dimensions")
        .map_or(Ok(0), java_array_dimension_count_bounded)?;
    dimensions = dimensions
        .checked_add(declaration_dimensions)
        .ok_or(ConversionUnknown::BudgetExhausted)?;
    if dimensions > JAVA_ARRAY_RANK_LIMIT {
        return Err(ConversionUnknown::BudgetExhausted);
    }
    Ok((element, dimensions))
}

/// The element type and array dimension count of one written type node, read
/// from tree-sitter `array_type` element/dimensions fields.
pub(crate) fn java_type_node_shape(
    type_node: Node<'_>,
) -> Result<(Node<'_>, usize), ConversionUnknown> {
    let mut element = type_node;
    let mut dimensions = 0usize;
    while element.kind() == "array_type" {
        let array_dimensions = element
            .child_by_field_name("dimensions")
            .map_or(Ok(0), java_array_dimension_count_bounded)?;
        dimensions = dimensions
            .checked_add(array_dimensions)
            .ok_or(ConversionUnknown::BudgetExhausted)?;
        element = element
            .child_by_field_name("element")
            .ok_or(ConversionUnknown::UnresolvedSourceType)?;
    }
    Ok((element, dimensions))
}

fn array_java_type(element: ResolvedConversionType, dimensions: usize) -> JavaConversionType {
    debug_assert!(dimensions <= JAVA_ARRAY_RANK_LIMIT);
    let mut java_type = JavaConversionType::Value(element);
    for _ in 0..dimensions {
        java_type = JavaConversionType::Array(Box::new(java_type));
    }
    java_type
}

pub(crate) fn resolve_type_node(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    type_node: Node<'_>,
    source: &str,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<ResolvedConversionType, TypeResolutionFailure> {
    if has_generic_shape(type_node) {
        return Err(TypeResolutionFailure::GenericSubstitution);
    }

    if let Some(primitive) = primitive_type(type_node) {
        return Ok(ResolvedConversionType::JavaPrimitive(primitive));
    }
    if matches!(
        type_node.kind(),
        "array_type" | "annotated_type" | "void_type"
    ) {
        return Err(TypeResolutionFailure::UnsupportedConversion);
    }

    let components =
        java_type_name_components(type_node, source).ok_or(TypeResolutionFailure::Unresolved)?;
    if components.len() == 1
        && java_type_parameter_in_scope(type_node, source, &components[0]).is_some()
    {
        return Err(TypeResolutionFailure::GenericSubstitution);
    }

    // Reuse the resolver's lexical/local/member type scope. File-level imports
    // alone cannot resolve a member type such as App.Payload from App.take.
    let definitions = AnalyzerDefinitionLookup::new(java, Language::Java);
    let cancellation = java.active_query_cancellation();
    let session = JavaResolutionSession::bounded(
        &definitions,
        ReceiverAnalysisBudget::default(),
        cancellation.as_ref(),
    )
    .with_type_names(type_names);
    let resolved = java_type_text_with_context(
        java,
        token,
        java,
        &session,
        file,
        source,
        &components.join("."),
        type_node,
    );
    match session.finish(resolved) {
        BoundedResolution::Complete {
            value: Some(unit), ..
        } => return workspace_type_identity(java, unit),
        BoundedResolution::Complete { value: None, .. } => {}
        BoundedResolution::Exceeded { .. } => return Err(TypeResolutionFailure::BudgetExhausted),
        BoundedResolution::Unavailable { .. } => return Err(TypeResolutionFailure::Unresolved),
        BoundedResolution::Cancelled { .. } => return Err(TypeResolutionFailure::Cancelled),
    }

    let name =
        JavaTypeName::from_components(components).ok_or(TypeResolutionFailure::Unresolved)?;
    resolve_named_type_fallback(
        java,
        token,
        packs,
        file,
        &name,
        Some(&UseSite {
            token,
            source,
            node: type_node,
        }),
        type_names,
    )
}

fn resolve_named_type_fallback(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    name: &JavaTypeName,
    site: Option<&UseSite<'_>>,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<ResolvedConversionType, TypeResolutionFailure> {
    type_names.record(file, name, false, || {
        brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider::import_info_of(
            java, token, file,
        )
    });
    if java
        .resolve_type_name_candidates_in_file(token, file, &name.render())
        .len()
        > 1
    {
        return Err(TypeResolutionFailure::AmbiguousBinding);
    }

    match java
        .resolve_type_name_at(token, packs.clone(), file, name, None, site, type_names)
        .map_err(|_| TypeResolutionFailure::ProviderStopped)?
    {
        Some(JavaTypeResolution::Source(unit)) => workspace_type_identity(java, unit),
        Some(JavaTypeResolution::External(external)) => {
            let (identity, stopped) =
                brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(
                    java,
                    || external_identity(java, packs.as_deref(), &external),
                );
            if stopped {
                return Err(TypeResolutionFailure::ProviderStopped);
            }
            let identity = identity.ok_or(TypeResolutionFailure::Unresolved)?;
            Ok(ResolvedConversionType::External { identity })
        }
        None => Err(TypeResolutionFailure::Unresolved),
    }
}

fn resolve_external_spelling(
    java: &JavaAnalyzer,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    spelling: &str,
    unknown: ConversionUnknown,
) -> Result<ResolvedConversionType, ConversionUnknown> {
    let access_package = java.package_name_of(file).unwrap_or_default();
    let surface = java
        .external_declarations(packs.clone())
        .map_err(|_| ConversionUnknown::IncompleteHierarchy)?;
    let recorder = QueryGapRecorder::new(java);
    let declaration = surface.or_record_miss(
        &recorder,
        surface.resolve_qualified_name(&recorder, spelling, &access_package),
    );
    let (external, stopped) =
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(java, || {
            declaration.and_then(|external| external_identity(java, packs.as_deref(), &external))
        });
    if stopped {
        return Err(ConversionUnknown::IncompleteHierarchy);
    }
    external
        .map(|identity| ResolvedConversionType::External { identity })
        .ok_or(unknown)
}

/// Resolve the model's structured type term by canonical pack name.
/// The field is a structured `TypeRef`, not
/// a rendered signature; generic terms remain explicitly unresolved and
/// arrays are walked structurally to their element terms.
fn resolve_model_type_ref(
    java: &JavaAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    file: &ProjectFile,
    type_ref: &TypeRef,
    invocation: Option<(Node<'_>, &str)>,
    type_names: &crate::analyzer::jvm::peer_types::JavaTypeNameLog,
) -> Result<JavaConversionType, ConversionUnknown> {
    let mut element = type_ref;
    let mut dimensions = 0usize;
    while let TypeRef::Array { element: inner } = element {
        dimensions = dimensions
            .checked_add(1)
            .ok_or(ConversionUnknown::BudgetExhausted)?;
        if dimensions > JAVA_ARRAY_RANK_LIMIT {
            return Err(ConversionUnknown::BudgetExhausted);
        }
        element = inner;
    }
    let TypeRef::Named {
        name, arguments, ..
    } = element
    else {
        return Err(ConversionUnknown::UnsupportedConversion);
    };
    let definitions = AnalyzerDefinitionLookup::new(java, Language::Java);
    let cancellation = java.active_query_cancellation();
    let session = JavaResolutionSession::bounded(
        &definitions,
        ReceiverAnalysisBudget::default(),
        cancellation.as_ref(),
    )
    .with_type_names(type_names);
    let witness = invocation.and_then(|(call, source)| {
        crate::analyzer::usages::get_definition::java::java_external_signature_type_witness(
            java, token, &session, file, source, call, element,
        )
    });
    let witness = match session.finish(witness) {
        BoundedResolution::Complete { value, .. } => value,
        BoundedResolution::Exceeded { .. } => return Err(ConversionUnknown::BudgetExhausted),
        BoundedResolution::Cancelled { .. } => return Err(ConversionUnknown::Cancelled),
        BoundedResolution::Unavailable { .. } => None,
    };
    let mut resolved = resolve_model_named_type(java, packs, name, arguments, witness.as_ref())?;
    for _ in 0..dimensions {
        resolved = JavaConversionType::Array(Box::new(resolved));
    }
    Ok(resolved)
}

fn resolve_model_named_type(
    java: &JavaAnalyzer,
    packs: crate::analyzer::jvm::external::ConsumedJvmModels,
    name: &str,
    arguments: &[TypeRef],
    witness: Option<&crate::analyzer::jvm::external::UnshadowedJdkOwner>,
) -> Result<JavaConversionType, ConversionUnknown> {
    if !arguments.is_empty() {
        return Err(ConversionUnknown::GenericSubstitution);
    }
    if let Some(primitive) = primitive_for_name(name) {
        return Ok(JavaConversionType::Value(
            ResolvedConversionType::JavaPrimitive(primitive),
        ));
    }
    let external = java
        .external_declarations(packs.clone())
        .map_err(|_| ConversionUnknown::IncompleteHierarchy)?;
    let declaration = external
        .resolve_model_signature_type(&QueryGapRecorder::new(java), name, witness)
        .ok_or(ConversionUnknown::UnresolvedTargetType)?;
    let (identity, stopped) =
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(java, || {
            external_identity(java, packs.as_deref(), &declaration)
        });
    if stopped {
        return Err(ConversionUnknown::IncompleteHierarchy);
    }
    let identity = identity.ok_or(ConversionUnknown::UnresolvedTargetType)?;
    Ok(JavaConversionType::Value(
        ResolvedConversionType::External { identity },
    ))
}

/// Classify one conversion between structured Java types. Identical array
/// shapes recurse to their element pair, so the recorded fact carries the
/// element identities with the proven kind; a shape mismatch stays a typed
/// rejection and never falls back to element compatibility.
pub(crate) fn classify_java_conversion_with_hierarchy(
    java: &JavaAnalyzer,
    overlay: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    >,
    source: JavaConversionType,
    target: JavaConversionType,
) -> Result<ArgumentTypeConversion, ConversionUnknown> {
    match classify_java_conversion_applicability(java, overlay, source, target) {
        ModelArgumentApplicability::Applicable(conversion) => Ok(*conversion),
        ModelArgumentApplicability::Inapplicable => Err(ConversionUnknown::UnsupportedConversion),
        ModelArgumentApplicability::Unknown(reason) => Err(reason),
    }
}

fn classify_java_conversion_applicability(
    java: &JavaAnalyzer,
    overlay: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    >,
    source: JavaConversionType,
    target: JavaConversionType,
) -> ModelArgumentApplicability {
    if java
        .active_query_cancellation()
        .is_some_and(|cancellation| cancellation.is_cancelled())
    {
        return ModelArgumentApplicability::Unknown(ConversionUnknown::Cancelled);
    }
    let result = classify_java_conversion(source.clone(), target.clone());
    match result {
        Ok(conversion) => return ModelArgumentApplicability::Applicable(Box::new(conversion)),
        Err(ConversionUnknown::UnsupportedConversion) => {}
        Err(reason) => return ModelArgumentApplicability::Unknown(reason),
    }

    if proven_primitive_inapplicability(&source, &target)
        || proven_array_scalar_inapplicability(&source, &target)
        || proven_reference_primitive_inapplicability(&source, &target)
    {
        return ModelArgumentApplicability::Inapplicable;
    }

    // Object is a supertype of every class and interface type (JLS 4.10.2),
    // whether or not a declaration writes the implicit `extends Object` (JLS
    // 8.1.4). Source-derived JDK declarations leave it out, so no hierarchy
    // walk reaches Object and `String -> Object` stayed open, which left
    // print(String) undecided against print(Object) (#12136).
    if let (
        JavaConversionType::Value(
            source @ (ResolvedConversionType::External { .. }
            | ResolvedConversionType::Declaration(_)),
        ),
        JavaConversionType::Value(
            target @ ResolvedConversionType::External {
                identity: target_identity,
            },
        ),
    ) = (&source, &target)
        && Some(target_identity.fqn()) == universal_root_name_for_language("java")
    {
        return ModelArgumentApplicability::Applicable(Box::new(ArgumentTypeConversion {
            source: source.clone(),
            target: target.clone(),
            kind: ConversionKind::JavaReferenceWidening,
            hierarchy: None,
        }));
    }

    let (
        JavaConversionType::Value(ResolvedConversionType::External {
            identity: source_identity,
        }),
        JavaConversionType::Value(ResolvedConversionType::External {
            identity: target_identity,
        }),
    ) = (&source, &target)
    else {
        return ModelArgumentApplicability::Unknown(ConversionUnknown::UnsupportedConversion);
    };
    let Some(overlay) = overlay else {
        return ModelArgumentApplicability::Unknown(ConversionUnknown::IncompleteHierarchy);
    };
    let Some(source_symbol) = source_identity.model_declaration(overlay) else {
        return ModelArgumentApplicability::Unknown(ConversionUnknown::IncompleteHierarchy);
    };
    let Some(target_symbol) = target_identity.model_declaration(overlay) else {
        return ModelArgumentApplicability::Unknown(ConversionUnknown::IncompleteHierarchy);
    };
    let cancellation = java.active_query_cancellation();
    // #11912: this fixed per-query allowance has over seven times the measured
    // maximum owner closure (34 across 50,785 local class headers). Its stop is
    // a deterministic limit; cancellation remains request-dependent.
    let mut hierarchy =
        overlay.java_reference_widening(&source_symbol, &target_symbol, 256, cancellation.as_ref());
    use brokk_bifrost_analysis::analyzer::semantic_model::JavaHierarchyIncomplete;
    // Both sides name no type arguments: every resolver feeding this
    // classifier rejects a parameterized shape first. Nominal erasure then
    // decides subtyping, so a parameterized supertype on the walk, such as
    // String's `Comparable<String>`, cannot leave `String -> File` open (#10000).
    // The owner's JVM supertype inventory is also the supertype authority: an
    // authored edge list that omits an inventoried supertype must not prove a
    // non-conversion, so an erased witness overrides it (#9981). An erased
    // walk that exhausts certified supertype sets without a witness proves the
    // non-conversion, as `java.util.Locale -> String` must for
    // printf(Locale, String, Object...) to beat printf(String, Object...)
    // (#12136).
    if hierarchy.witness.is_none()
        && let Some(snapshot) = java.active_semantic_model_snapshot()
    {
        let erased = overlay.java_erased_reference_widening(
            snapshot.active_models(),
            &source_symbol,
            &target_symbol,
            256,
            cancellation.as_ref(),
        );
        if erased.witness.is_some()
            || erased.incomplete.is_empty()
            || hierarchy
                .incomplete
                .contains(&JavaHierarchyIncomplete::GenericSubstitution)
        {
            hierarchy = erased;
        }
    }
    let terminal = [
        JavaHierarchyIncomplete::Cancelled,
        JavaHierarchyIncomplete::BudgetExhausted,
    ]
    .into_iter()
    .find(|reason| hierarchy.incomplete.contains(reason));
    if let Some(reason) = terminal {
        return ModelArgumentApplicability::Unknown(match reason {
            JavaHierarchyIncomplete::Cancelled => ConversionUnknown::Cancelled,
            JavaHierarchyIncomplete::BudgetExhausted => ConversionUnknown::FixedLimit,
            _ => unreachable!("only cancellation and budget are terminal"),
        });
    }
    if hierarchy.witness.is_some() {
        let JavaConversionType::Value(source) = source else {
            unreachable!()
        };
        let JavaConversionType::Value(target) = target else {
            unreachable!()
        };
        return ModelArgumentApplicability::Applicable(Box::new(ArgumentTypeConversion {
            source,
            target,
            kind: ConversionKind::JavaReferenceWidening,
            hierarchy: Some(hierarchy),
        }));
    }
    hierarchy
        .incomplete
        .first()
        .map_or(ModelArgumentApplicability::Inapplicable, |reason| {
            ModelArgumentApplicability::Unknown(match reason {
                JavaHierarchyIncomplete::MissingHierarchy => ConversionUnknown::IncompleteHierarchy,
                JavaHierarchyIncomplete::Ambiguous => ConversionUnknown::AmbiguousBinding,
                JavaHierarchyIncomplete::GenericSubstitution => {
                    ConversionUnknown::GenericSubstitution
                }
                JavaHierarchyIncomplete::BudgetExhausted => ConversionUnknown::FixedLimit,
                JavaHierarchyIncomplete::Cancelled => ConversionUnknown::Cancelled,
            })
        })
}

/// Proven Java subtyping (JLS 4.10) between two resolved erased types:
/// identity, primitive subtyping (the widening primitive relation), reference
/// widening through the declared hierarchy, and array covariance. Anything the
/// resolvers cannot establish is not a subtype here.
fn java_subtype(
    java: &JavaAnalyzer,
    overlay: Option<
        &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
    >,
    mut sub: JavaConversionType,
    mut sup: JavaConversionType,
) -> bool {
    let mut element_of_array = false;
    while let (JavaConversionType::Array(sub_element), JavaConversionType::Array(sup_element)) =
        (&sub, &sup)
    {
        let (sub_element, sup_element) = ((**sub_element).clone(), (**sup_element).clone());
        sub = sub_element;
        sup = sup_element;
        element_of_array = true;
    }
    match (&sub, &sup) {
        (
            JavaConversionType::Array(_),
            JavaConversionType::Value(ResolvedConversionType::External { identity }),
        ) => {
            matches!(
                identity.fqn(),
                "java.lang.Object" | "java.lang.Cloneable" | "java.io.Serializable"
            )
        }
        (
            JavaConversionType::Value(ResolvedConversionType::JavaPrimitive(sub)),
            JavaConversionType::Value(ResolvedConversionType::JavaPrimitive(sup)),
        ) if element_of_array => sub == sup,
        (JavaConversionType::Value(_), JavaConversionType::Value(_)) => matches!(
            classify_java_conversion_applicability(java, overlay, sub, sup),
            ModelArgumentApplicability::Applicable(conversion)
                if matches!(
                    conversion.kind,
                    ConversionKind::JavaIdentity
                        | ConversionKind::JavaPrimitiveWidening
                        | ConversionKind::JavaReferenceWidening
                )
        ),
        _ => false,
    }
}

/// A reference actual converts to a primitive formal only by unboxing one of
/// the eight wrapper classes (JLS 5.3), so any other erased reference type is
/// a proven rejection.
fn proven_reference_primitive_inapplicability(
    source: &JavaConversionType,
    target: &JavaConversionType,
) -> bool {
    let JavaConversionType::Value(ResolvedConversionType::JavaPrimitive(_)) = target else {
        return false;
    };
    match source {
        JavaConversionType::Value(ResolvedConversionType::External { identity }) => {
            wrapper_for(identity.fqn()).is_none()
        }
        JavaConversionType::Value(ResolvedConversionType::Declaration(unit)) => {
            wrapper_for(&unit.fq_name()).is_none()
        }
        _ => false,
    }
}

fn proven_primitive_inapplicability(
    source: &JavaConversionType,
    target: &JavaConversionType,
) -> bool {
    matches!(
        (source, target),
        (
            JavaConversionType::Value(ResolvedConversionType::JavaPrimitive(source)),
            JavaConversionType::Value(ResolvedConversionType::JavaPrimitive(target)),
        ) if source != target && !primitive_widens(*source, *target)
    )
}

fn proven_array_scalar_inapplicability(
    source: &JavaConversionType,
    target: &JavaConversionType,
) -> bool {
    match (source, target) {
        (
            JavaConversionType::Value(
                ResolvedConversionType::JavaPrimitive(_)
                | ResolvedConversionType::Declaration(_)
                | ResolvedConversionType::External { .. },
            ),
            JavaConversionType::Array(_),
        ) => true,
        (
            JavaConversionType::Array(_),
            JavaConversionType::Value(ResolvedConversionType::JavaPrimitive(_)),
        ) => true,
        (
            JavaConversionType::Array(_),
            JavaConversionType::Value(ResolvedConversionType::External { identity }),
        ) => !matches!(
            identity.fqn(),
            "java.lang.Object" | "java.lang.Cloneable" | "java.io.Serializable"
        ),
        _ => false,
    }
}

fn classify_java_conversion(
    source: JavaConversionType,
    target: JavaConversionType,
) -> Result<ArgumentTypeConversion, ConversionUnknown> {
    match (source, target) {
        (JavaConversionType::Array(source_element), JavaConversionType::Array(target_element))
            if source_element == target_element =>
        {
            classify_java_conversion(*source_element, *target_element)
        }
        (JavaConversionType::Value(source), JavaConversionType::Value(target)) => {
            classify_conversion(source, target)
        }
        _ => Err(ConversionUnknown::UnsupportedConversion),
    }
}

fn classify_conversion(
    source: ResolvedConversionType,
    target: ResolvedConversionType,
) -> Result<ArgumentTypeConversion, ConversionUnknown> {
    let kind = match (&source, &target) {
        (
            ResolvedConversionType::JavaPrimitive(source),
            ResolvedConversionType::JavaPrimitive(target),
        ) if source == target => ConversionKind::JavaIdentity,
        (
            ResolvedConversionType::JavaPrimitive(source),
            ResolvedConversionType::JavaPrimitive(target),
        ) if primitive_widens(*source, *target) => ConversionKind::JavaPrimitiveWidening,
        (
            ResolvedConversionType::JavaPrimitive(source),
            ResolvedConversionType::External { identity },
        ) if java_wrapper_for(identity) == Some(*source) => ConversionKind::JavaBoxing,
        (
            ResolvedConversionType::External { identity },
            ResolvedConversionType::JavaPrimitive(target),
        ) if java_wrapper_for(identity) == Some(*target) => ConversionKind::JavaUnboxing,
        (
            ResolvedConversionType::Declaration(source),
            ResolvedConversionType::Declaration(target),
        ) if source == target => ConversionKind::JavaIdentity,
        (
            ResolvedConversionType::External { identity: source },
            ResolvedConversionType::External { identity: target },
        ) if source == target => ConversionKind::JavaIdentity,
        _ => return Err(ConversionUnknown::UnsupportedConversion),
    };
    Ok(ArgumentTypeConversion {
        hierarchy: None,
        source,
        target,
        kind,
    })
}

fn external_identity(
    java: &JavaAnalyzer,
    packs: Option<&brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
    external: &JvmExternalType,
) -> Option<ExternalConversionIdentity> {
    let external_surface_identity = crate::analyzer::jvm::external::external_identity_or_unprepared(
        java.external_declaration_index(),
        Language::Java,
    );
    let active_model_set_identity =
        packs.map(|overlay| StableDigest::sha256(overlay.active_model_set_hash().as_bytes()));
    let provenance = match external.source() {
        JvmExternalDeclarationSource::SourceJar {
            artifact_path,
            source_path,
        } => ExternalConversionProvenance::SourceJar {
            artifact_path: artifact_path.clone(),
            source_path: source_path.clone(),
        },
        JvmExternalDeclarationSource::ClassFile {
            artifact_path,
            class_entry,
        } => ExternalConversionProvenance::ClassFile {
            artifact_path: artifact_path.clone(),
            class_entry: class_entry.clone(),
        },
        JvmExternalDeclarationSource::SemanticPack {
            pack_id,
            declaration_id,
            ..
        } => ExternalConversionProvenance::SemanticPack {
            pack_id: pack_id.clone(),
            declaration_id: declaration_id.clone(),
        },
    };
    ExternalConversionIdentity::from_provenance(
        external.fqn(),
        provenance,
        external.kind() == JvmExternalTypeKind::Class,
        external_surface_identity,
        active_model_set_identity,
    )
}

fn workspace_declaration_is_generic(java: &JavaAnalyzer, unit: &CodeUnit) -> bool {
    let mut owner = Some(unit.clone());
    while let Some(unit) = owner {
        if java.signature_metadata(&unit).iter().any(|metadata| {
            metadata.type_parameters_recorded() && !metadata.type_parameters().is_empty()
        }) {
            return true;
        }
        owner = java.parent_of(&unit);
    }
    false
}

fn validate_workspace_type_identity(
    java: &JavaAnalyzer,
    unit: &CodeUnit,
) -> Result<(), TypeResolutionFailure> {
    // Best-effort lookup alone cannot certify a unique declaration.
    let candidates: Vec<_> = java
        .get_definitions(&unit.fq_name())
        .into_iter()
        .filter(|candidate| candidate.is_class() && candidate.fq_name() == unit.fq_name())
        .collect();
    if candidates.as_slice() != std::slice::from_ref(unit) || java.ranges_of(unit).len() != 1 {
        return Err(TypeResolutionFailure::AmbiguousBinding);
    }
    Ok(())
}

fn workspace_type_identity(
    java: &JavaAnalyzer,
    unit: CodeUnit,
) -> Result<ResolvedConversionType, TypeResolutionFailure> {
    validate_workspace_type_identity(java, &unit)?;
    if workspace_declaration_is_generic(java, &unit) {
        return Err(TypeResolutionFailure::GenericSubstitution);
    }
    Ok(ResolvedConversionType::Declaration(unit))
}

pub(crate) fn declaration_declares_array(declaration: Node<'_>, type_node: Node<'_>) -> bool {
    if declaration.kind() == "spread_parameter" {
        return true;
    }
    if crate::analyzer::java::java_type_syntax_is_array(type_node) {
        return true;
    }

    let mut current = Some(declaration);
    while let Some(node) = current {
        if node.child_by_field_name("dimensions").is_some() {
            return true;
        }
        if matches!(
            node.kind(),
            "local_variable_declaration"
                | "field_declaration"
                | "constant_declaration"
                | "formal_parameter"
                | "receiver_parameter"
                | "catch_formal_parameter"
                | "resource"
                | "enhanced_for_statement"
                | "type_pattern"
        ) {
            break;
        }
        current = node.parent();
    }
    false
}

fn wrapper_for(identity: &str) -> Option<JavaPrimitive> {
    match identity {
        "java.lang.Boolean" => Some(JavaPrimitive::Boolean),
        "java.lang.Byte" => Some(JavaPrimitive::Byte),
        "java.lang.Short" => Some(JavaPrimitive::Short),
        "java.lang.Character" => Some(JavaPrimitive::Char),
        "java.lang.Integer" => Some(JavaPrimitive::Int),
        "java.lang.Long" => Some(JavaPrimitive::Long),
        "java.lang.Float" => Some(JavaPrimitive::Float),
        "java.lang.Double" => Some(JavaPrimitive::Double),
        _ => None,
    }
}

fn java_wrapper_for(identity: &ExternalConversionIdentity) -> Option<JavaPrimitive> {
    identity
        .declaration_is_class()
        .then(|| wrapper_for(identity.fqn()))
        .flatten()
}

fn primitive_literal(node: Node<'_>) -> Option<JavaPrimitive> {
    match node.kind() {
        "true" | "false" | "boolean_literal" => Some(JavaPrimitive::Boolean),
        "character_literal" => Some(JavaPrimitive::Char),
        _ => None,
    }
}

/// The static type of one numeric literal token (JLS 3.10.1, 3.10.2), fixed by
/// its kind and the type suffix that is part of the token.
fn numeric_literal_type(node: Node<'_>, source: &str) -> Option<JavaPrimitive> {
    let suffix = || source.get(node.byte_range())?.chars().next_back();
    match node.kind() {
        "decimal_integer_literal"
        | "hex_integer_literal"
        | "octal_integer_literal"
        | "binary_integer_literal" => Some(if matches!(suffix()?, 'l' | 'L') {
            JavaPrimitive::Long
        } else {
            JavaPrimitive::Int
        }),
        "decimal_floating_point_literal" | "hex_floating_point_literal" => {
            Some(if matches!(suffix()?, 'f' | 'F') {
                JavaPrimitive::Float
            } else {
                JavaPrimitive::Double
            })
        }
        _ => None,
    }
}

pub(crate) fn primitive_type(node: Node<'_>) -> Option<JavaPrimitive> {
    let direct = match node.kind() {
        "boolean" | "boolean_type" => Some(JavaPrimitive::Boolean),
        "byte" | "byte_type" => Some(JavaPrimitive::Byte),
        "short" | "short_type" => Some(JavaPrimitive::Short),
        "char" | "char_type" => Some(JavaPrimitive::Char),
        "int" | "int_type" => Some(JavaPrimitive::Int),
        "long" | "long_type" => Some(JavaPrimitive::Long),
        "float" | "float_type" => Some(JavaPrimitive::Float),
        "double" | "double_type" => Some(JavaPrimitive::Double),
        _ => None,
    };
    if direct.is_some() {
        return direct;
    }

    let mut cursor = node.walk();
    node.children(&mut cursor)
        .find_map(|child| match child.kind() {
            "boolean" => Some(JavaPrimitive::Boolean),
            "byte" => Some(JavaPrimitive::Byte),
            "short" => Some(JavaPrimitive::Short),
            "char" => Some(JavaPrimitive::Char),
            "int" => Some(JavaPrimitive::Int),
            "long" => Some(JavaPrimitive::Long),
            "float" => Some(JavaPrimitive::Float),
            "double" => Some(JavaPrimitive::Double),
            _ => None,
        })
}

// A parameterized enclosing type cannot be represented by the nominal
// CodeUnit lookup used for actual and formal types.
fn has_parameterized_qualifier(node: Node<'_>) -> bool {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.kind() == "scoped_type_identifier" && has_generic_shape(current) {
            return true;
        }
        let mut cursor = current.walk();
        stack.extend(current.named_children(&mut cursor));
    }
    false
}

fn has_generic_shape(node: Node<'_>) -> bool {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if matches!(
            current.kind(),
            "generic_type" | "type_arguments" | "wildcard" | "type_parameter"
        ) {
            return true;
        }
        let mut cursor = current.walk();
        stack.extend(current.named_children(&mut cursor));
    }
    false
}

pub(crate) fn declared_type_node(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node;
    loop {
        if let Some(type_node) = current.child_by_field_name("type") {
            return Some(type_node);
        }
        let parent = current.parent()?;
        if !matches!(
            parent.kind(),
            "local_variable_declaration"
                | "field_declaration"
                | "constant_declaration"
                | "formal_parameter"
                | "receiver_parameter"
                | "catch_formal_parameter"
                | "resource"
                | "enhanced_for_statement"
                | "type_pattern"
        ) {
            return None;
        }
        current = parent;
    }
}

#[cfg(any(test, feature = "test-support"))]
fn native_argument_applicability(
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    file: &ProjectFile,
    actual: Node<'_>,
    source: &str,
    formal_type: &TypeRef,
) -> ModelArgumentApplicability {
    use crate::analyzer::jvm::external::JavaExternalConversion;

    use crate::analyzer::jvm::external::java_external_conversion_in;

    use crate::analyzer::jvm::external::java_external_same_static_type;

    use crate::analyzer::jvm::external::normalize_jvm_model_type_ref;
    let Some(actual_type) = crate::analyzer::java::native_points::java_native_model_argument_type(
        analyzer, file, actual, source,
    ) else {
        return ModelArgumentApplicability::Unknown(ConversionUnknown::UnresolvedSourceType);
    };
    let packs = crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer);
    let formal_type = normalize_jvm_model_type_ref(packs.as_deref(), formal_type);
    let selected = java.selected_jdk_home_for_file(file).ok().and_then(|home| {
        analyzer
            .active_semantic_model_snapshot()?
            .jdk_artifact_for_home(home)
            .cloned()
    });
    let surface = match java.selected_jdk_identity_for_file(analyzer, file).as_ref() {
        Some(digest) => java.external_declarations_for_jdk_identity(packs.clone(), digest),
        None => java.external_declarations(packs.clone()),
    };
    let Ok(surface) = surface else {
        return ModelArgumentApplicability::Unknown(ConversionUnknown::IncompleteHierarchy);
    };
    let surface = surface.with_active_models(
        analyzer
            .active_semantic_model_snapshot()
            .map(|snapshot| std::sync::Arc::clone(snapshot.active_models())),
    );
    let kind = match java_external_conversion_in(&actual_type, &formal_type, Some(&surface)) {
        JavaExternalConversion::Inapplicable => return ModelArgumentApplicability::Inapplicable,
        JavaExternalConversion::Unknown(cause) => {
            return ModelArgumentApplicability::Unknown(cause);
        }
        JavaExternalConversion::Strict
            if java_external_same_static_type(&actual_type, &formal_type) =>
        {
            ConversionKind::JavaIdentity
        }
        JavaExternalConversion::Strict if matches!((&actual_type, &formal_type), (TypeRef::Named { name: left, .. }, TypeRef::Named { name: right, .. }) if primitive_for_name(left).is_some() && primitive_for_name(right).is_some()) => {
            ConversionKind::JavaPrimitiveWidening
        }
        JavaExternalConversion::Strict => ConversionKind::JavaReferenceWidening,
        JavaExternalConversion::Loose if matches!(&actual_type, TypeRef::Named { name, .. } if primitive_for_name(name).is_some()) => {
            ConversionKind::JavaBoxing
        }
        JavaExternalConversion::Loose => ConversionKind::JavaUnboxing,
    };
    let Some(scope_identity) = analyzer
        .workspace_content_identities()
        .and_then(|identities| {
            identities.scope(|language| {
                matches!(
                    language,
                    Language::Java | Language::Kotlin | Language::Scala
                )
            })
        })
    else {
        return ModelArgumentApplicability::Unknown(ConversionUnknown::UnresolvedSourceType);
    };
    let mut scope_digest = LengthDelimitedDigest::new(b"bifrost.java.native-static-type-scope.v1");
    scope_digest.push(scope_identity.as_bytes());
    match selected
        .as_ref()
        .and_then(|evidence| evidence.single_raw_sha256())
        .as_deref()
    {
        Some(artifact) => scope_digest.push(artifact.as_bytes()),
        None => scope_digest.push(b"no-selected-jdk-artifact"),
    }
    let scope_identity = scope_digest.finish();
    let identity = |term: TypeRef| {
        if let TypeRef::Named {
            name, arguments, ..
        } = &term
            && arguments.is_empty()
            && let Some(primitive) = primitive_for_name(name)
        {
            // Preserve the shared scalar domain so widening still records
            // precision-changing int/long-to-floating-point transfers.
            return ResolvedConversionType::JavaPrimitive(primitive);
        }
        let fqn = match &term {
            TypeRef::Named { name, .. } => name.clone(),
            TypeRef::Declared { id, .. } => id.clone(),
            TypeRef::Array { .. } => "<array>".to_owned(),
            _ => unreachable!("conversion admitted only ground static type terms"),
        };
        ResolvedConversionType::External {
            identity: ExternalConversionIdentity::from_provenance(
                fqn,
                ExternalConversionProvenance::NativeStaticType {
                    term,
                    scope_identity,
                },
                false,
                crate::analyzer::jvm::external::external_identity_or_unprepared(
                    java.external_declaration_index(),
                    Language::Java,
                ),
                packs.as_ref().map(|overlay| {
                    StableDigest::sha256(overlay.active_model_set_hash().as_bytes())
                }),
            )
            .expect("native static evidence has no model-declaration provenance prerequisite"),
        }
    };
    let ((source, target), stopped) =
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(
            analyzer,
            || (identity(actual_type), identity(formal_type)),
        );
    if stopped {
        return ModelArgumentApplicability::Unknown(ConversionUnknown::IncompleteHierarchy);
    }
    ModelArgumentApplicability::Applicable(Box::new(ArgumentTypeConversion {
        source,
        target,
        kind,
        hierarchy: None,
    }))
}

#[cfg(test)]
mod tests {

    use crate::analyzer::java::call_conversion::*;

    #[test]
    fn stopped_wildcard_argument_type_never_binds_a_fallback() {
        use crate::analyzer::jvm::external::{ConsumedJvmModels, with_external_data_stop_for_test};
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryScope};
        let source = "import dep.*; class Use { void accept(Mode m) {} }";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("dep/Mode.java", "package dep; public class Mode {}")
            .file("Use.java", source)
            .build();
        let java = JavaAnalyzer::from_project(project.project().clone());
        let file = project.file("Use.java");
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
        let start = source.find("Mode m").unwrap();
        let node = tree
            .root_node()
            .descendant_for_byte_range(start, start + 4)
            .unwrap();
        assert_eq!(node.kind(), "type_identifier");
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&java);
        let packs = ConsumedJvmModels::read(&java);
        assert!(
            resolve_type_node(
                &java,
                scope.token(),
                packs.clone(),
                &file,
                node,
                source,
                &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
            )
            .is_ok()
        );
        let stopped = with_external_data_stop_for_test(|| {
            resolve_type_node(
                &java,
                scope.token(),
                packs,
                &file,
                node,
                source,
                &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
            )
        });
        assert!(
            matches!(stopped, Err(TypeResolutionFailure::Unresolved)),
            "{stopped:?}"
        );
    }

    #[test]
    fn pattern_variable_never_falls_back_to_shadowed_field() {
        use brokk_bifrost_core::analyzer::exception_handling::collect_nodes_by_kind;
        let source = "class App { int value; void run(Object o) { if (o instanceof String value) take(value); take(value); } void take(Object v) {} }";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let file = project.file("App.java");
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
        let args = collect_nodes_by_kind(tree.root_node(), "argument_list");
        let actual = args[0].named_child(0).unwrap();
        let resolved = legacy_static_argument_with_provenance(
            &analyzer,
            &file,
            actual,
            source,
            &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
        );
        assert!(!resolved.is_some_and(|ty| ty.ty == primitive_type_ref(JavaPrimitive::Int)));
        let field = legacy_static_argument_with_provenance(
            &analyzer,
            &file,
            args[1].named_child(0).unwrap(),
            source,
            &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
        )
        .expect("own field must resolve");
        assert_eq!(field.ty, primitive_type_ref(JavaPrimitive::Int));
    }

    #[test]
    fn lexical_generic_actuals_keep_written_arguments_and_raw_use() {
        use crate::analyzer::java::invocation::JavaArgumentProvenance;
        use brokk_bifrost_core::analyzer::exception_handling::collect_nodes_by_kind;
        let source = "class Foo {} class Box<T> {} class App { void run(Box<Foo> p, Box raw) { consume(p); consume(raw); } void consume(Object x) {} }";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let file = project.file("App.java");
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
        let arguments = collect_nodes_by_kind(tree.root_node(), "argument_list");
        assert_eq!(arguments.len(), 2);
        let typed = |index: usize| {
            legacy_static_argument_with_provenance(
                &analyzer,
                &file,
                arguments[index].named_child(0).unwrap(),
                source,
                &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
            )
            .expect("typed lexical argument")
        };
        let parameterized = typed(0);
        assert_eq!(
            parameterized.arguments,
            JavaArgumentProvenance::Parameterized
        );
        assert!(
            matches!(parameterized.ty, TypeRef::Declared { arguments, .. } if matches!(&arguments[..], [TypeRef::Declared { .. }]))
        );
        let raw = typed(1);
        assert_eq!(raw.arguments, JavaArgumentProvenance::Raw);
        assert!(matches!(raw.ty, TypeRef::Declared { arguments, .. } if arguments.is_empty()));
    }

    #[test]
    fn source_formals_preserve_workspace_generic_method_parameter() {
        let source = "class Box<T> {} class App { <T> void take(Box<T> value) {} }";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let candidate = analyzer
            .all_declarations()
            .find(|unit| unit.is_function() && unit.identifier() == "take")
            .expect("method");
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
        let formals = source_invocation_formals(
            &analyzer,
            &candidate,
            tree.root_node(),
            source,
            &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
        )
        .expect("structured generic formal");
        assert_eq!(formals.unbounded_method_variables, ["T"]);
        assert!(
            matches!(&formals.parameters[..], [TypeRef::Declared { arguments, .. }] if matches!(&arguments[..], [TypeRef::TypeParameter { name }] if name == "T"))
        );
    }

    #[test]
    fn class_literal_types_box_primitives_and_keep_array_elements() {
        use brokk_bifrost_core::analyzer::exception_handling::collect_nodes_by_kind;
        let source = "class Foo {} class G<T> {} class App { Object[] v = { int.class, void.class, int[].class, Foo.class, Foo[].class, G.class, Missing.class }; }";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let file = project.file("App.java");
        let tree = brokk_bifrost_jvm::java::declarations::parse_tree(source).unwrap();
        assert!(!tree.root_node().has_error());
        let literals = collect_nodes_by_kind(tree.root_node(), "class_literal");
        assert_eq!(literals.len(), 7);
        let argument = |index| {
            let value = legacy_static_argument_with_provenance(
                &analyzer,
                &file,
                literals[index],
                source,
                &crate::analyzer::jvm::peer_types::JavaTypeNameLog::disabled(),
            )?;
            match value.ty {
                TypeRef::Named {
                    name, arguments, ..
                } if name == "java.lang.Class" => arguments.into_iter().next(),
                _ => None,
            }
        };
        assert_eq!(argument(0), Some(TypeRef::named("java.lang.Integer")));
        assert_eq!(argument(1), Some(TypeRef::named("java.lang.Void")));
        assert_eq!(
            argument(2),
            Some(TypeRef::Array {
                element: Box::new(TypeRef::named("int"))
            })
        );
        assert!(matches!(argument(3), Some(TypeRef::Declared { .. })));
        assert!(
            matches!(argument(4), Some(TypeRef::Array { element }) if matches!(*element, TypeRef::Declared { .. }))
        );
        assert!(
            matches!(argument(5), Some(TypeRef::Declared { arguments, .. }) if arguments.is_empty())
        );
        assert_eq!(argument(6), None);
    }

    #[test]
    fn fixed_model_hierarchy_limit_covers_positive_and_negative_queries() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::SemanticPackCatalog;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay;
        use brokk_bifrost_analysis::analyzer::semantic_model::runtime::{
            SemanticModelResolutionOutcome, resolve_active_semantic_models,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogCoordinate, CatalogOptions, SemanticModelActivationEvidence,
            SemanticModelActivationRequest, SemanticModelRuntimeLimits, SessionPackSource,
            SessionPackSourceKind,
        };
        use brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::{
            CompilerOptions, compile_source,
        };
        use brokk_bifrost_semantic_model::analyzer::semantic_model::source::SourceFormat;
        use std::sync::Arc;

        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("App.java", "class App {}\n")
            .build();
        let java = JavaAnalyzer::from_project(fixture.project().clone());
        // The graph independently establishes C0 <: C257 and C0 !<: Unrelated.
        // Both questions need more than the fixed 256 visits; C0 <: C1 does not.
        let names = (0..258)
            .map(|n| format!("limit.C{n}"))
            .chain(std::iter::once("limit.Unrelated".to_owned()))
            .collect::<Vec<_>>();
        let types = names.iter().enumerate().map(|(index, name)| {
            let hierarchy = if index < 257 {
                vec![serde_json::json!({"hierarchy_kind": "extends", "target": TypeRef::named(names[index + 1].clone())})]
            } else { Vec::new() };
            serde_json::json!({
                "id": name.to_ascii_lowercase(), "name": name, "type_kind": "class", "visibility": "public",
                "is_abstract": false, "is_sealed": false, "has_explicit_type_terms": false,
                "type_parameters": [], "type_parameter_constraints": [], "embedded_types": [],
                "hierarchy": hierarchy, "aliases": [], "extension_surfaces": [],
                "jvm_inventory": {"callables_complete": true, "values_complete": true, "types_complete": true,
                    "supertypes_complete": true, "supertypes": hierarchy, "nested_types": [], "additional_members": []},
                "locator": {"kind": "artifact", "path": format!("{}.class", name.replace('.', "/")), "symbol": name}
            })
        }).collect::<Vec<_>>();
        let document = serde_json::json!({
            "schema_version": 2, "pack_id": "test.11912", "version": "1.0.0",
            "producer": {"name": "bifrost-test", "version": "1.0.0"},
            "language": "java", "ecosystem": "jdk",
            "compatibility": {"bifrost": ">=0.8.0, <1.0.0", "toolchains": [{"name": "jdk", "requirement": ">=17.0.0"}]},
            "provenance": {"source": "test:inline", "revision": "11912"},
            "license": "Apache-2.0", "completeness": "complete",
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{"id": "decls", "activation": [{"toolchain": {"name": "jdk", "version": ">=17.0.0"}, "targets": ["jvm"], "configurations": []}],
                "payload": {"kind": "declaration_facts", "types": types, "members": [], "relations": []}}]
        });
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&document).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        catalog
            .register_session_pack(
                &pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:11912-query-limit".into(),
                },
            )
            .unwrap();
        let request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                language: "java".into(),
                ecosystem: "jdk".into(),
                package: None,
                module: None,
                toolchain: Some(CatalogCoordinate {
                    name: "jdk".into(),
                    version: Some(semver::Version::new(21, 0, 0)),
                }),
                target: Some("jvm".into()),
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }],
            controls: Vec::new(),
            limits: SemanticModelRuntimeLimits::default(),
        };
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let active = match resolve_active_semantic_models(&catalog, &request, &cancellation) {
            SemanticModelResolutionOutcome::Ready(active) => Arc::new(active),
            other => panic!("fixture activation: {other:?}"),
        };
        let overlay = Arc::new(
            SemanticModelOverlay::build(
                &java,
                &active,
                &cancellation,
                64 << 20,
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap(),
        );
        let read =
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead::for_test(
                Some(
                    brokk_bifrost_analysis::test_support::test_snapshot_from_overlay(
                        Arc::clone(&active),
                        Arc::clone(&overlay),
                    ),
                ),
                brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayStatus::Ready,
            );
        let _models = AnalyzerQueryScope::with_semantic_model_activation_read(&java, read);
        let ty = |name: &str| {
            JavaConversionType::Value(ResolvedConversionType::External {
                identity: ExternalConversionIdentity::from_provenance(
                    name,
                    ExternalConversionProvenance::SemanticPack {
                        pack_id: "test.11912".into(),
                        declaration_id: name.to_ascii_lowercase(),
                    },
                    true,
                    StableDigest::sha256(b"11912-query-fixture"),
                    Some(StableDigest::sha256(
                        overlay.active_model_set_hash().as_bytes(),
                    )),
                )
                .unwrap(),
            })
        };
        assert!(matches!(
            classify_java_conversion_applicability(
                &java,
                Some(&overlay),
                ty("limit.C0"),
                ty("limit.C1")
            ),
            ModelArgumentApplicability::Applicable(_)
        ));
        for target in ["limit.C257", "limit.Unrelated"] {
            match classify_java_conversion_applicability(
                &java,
                Some(&overlay),
                ty("limit.C0"),
                ty(target),
            ) {
                ModelArgumentApplicability::Unknown(reason) => {
                    assert_eq!(reason, ConversionUnknown::FixedLimit, "target {target}");
                    assert_eq!(DerivationExecutionCause::from_reason(reason.label()), None);
                }
                _ => panic!("a capped positive or negative question must stay unknown: {target}"),
            }
        }
        assert!(matches!(
            classify_java_conversion_applicability(
                &java,
                Some(&overlay),
                ty("limit.C257"),
                ty("limit.Unrelated")
            ),
            ModelArgumentApplicability::Inapplicable
        ));
        cancellation.cancel();
        let _cancelled = AnalyzerQueryScope::with_cancellation(&java, &cancellation);
        assert!(matches!(
            classify_java_conversion_applicability(
                &java,
                Some(&overlay),
                ty("limit.C0"),
                ty("limit.C1")
            ),
            ModelArgumentApplicability::Unknown(ConversionUnknown::Cancelled)
        ));
        assert_eq!(
            DerivationExecutionCause::from_reason(ConversionUnknown::Cancelled.label()),
            Some(DerivationExecutionCause::Cancelled)
        );
    }

    #[test]
    fn local_assignment_primitive_identity_is_not_reference_identity() {
        let source = "class App { void run(int input) { int value = input; int alias = value; } }";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let prover =
            JavaLocalAssignmentConversionProver::new(&analyzer, &project.file("App.java"), source)
                .unwrap();
        let start = source.find("alias = value").unwrap();
        let write = brokk_bifrost_core::analyzer::model::Range {
            start_byte: start,
            end_byte: start + "alias = value".len(),
            start_line: 1,
            end_line: 1,
        };
        let target = brokk_bifrost_core::analyzer::model::Range {
            end_byte: start + "alias".len(),
            ..write
        };
        let proof = prover
            .prove(write, target)
            .expect("primitive conversion is classified");
        assert_eq!(proof.conversion.kind, ConversionKind::JavaIdentity);
        assert!(!proof.preserves_reference_identity(), "{proof:?}");
    }
    #[test]
    fn local_assignment_unknown_cast_generic_and_field_write_remain_open() {
        for (source, written) in [
            (
                "class App { void run(App input) { App value = (App) input; } }",
                "value = (App) input",
            ),
            (
                "class App<T> { void run(T input) { T value = input; } }",
                "value = input",
            ),
            (
                "class App { App field; void run(App input) { field = input; } }",
                "field = input",
            ),
        ] {
            let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
                .file("App.java", source)
                .build();
            let analyzer = JavaAnalyzer::from_project(project.project().clone());
            let prover = JavaLocalAssignmentConversionProver::new(
                &analyzer,
                &project.file("App.java"),
                source,
            )
            .unwrap();
            let start = source.find(written).unwrap();
            let write = brokk_bifrost_core::analyzer::model::Range {
                start_byte: start,
                end_byte: start + written.len(),
                start_line: 1,
                end_line: 1,
            };
            let name_len = 5;
            let target = brokk_bifrost_core::analyzer::model::Range {
                end_byte: start + name_len,
                ..write
            };
            assert!(
                prover.prove(write, target).is_err(),
                "unsupported shape: {source}"
            );
        }
    }
    #[test]
    fn local_assignment_rejects_a_stale_source_snapshot() {
        let source = "class App { void run(App input) { App value = input; } }";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let changed = source.replace("App value", "Object value");
        assert!(matches!(
            JavaLocalAssignmentConversionProver::new(
                &analyzer,
                &project.file("App.java"),
                &changed
            ),
            Err(ConversionUnknown::UnresolvedSourceType)
        ));
    }
    #[test]
    fn local_assignment_source_call_with_unproven_arguments_stays_unknown() {
        let source = "class App { static native App acquire(App input); void run(App input) { App value = acquire(input); } }";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let prover =
            JavaLocalAssignmentConversionProver::new(&analyzer, &project.file("App.java"), source)
                .unwrap();
        let start = source.find("value = acquire(input)").unwrap();
        let write = brokk_bifrost_core::analyzer::model::Range {
            start_byte: start,
            end_byte: start + "value = acquire(input)".len(),
            start_line: 1,
            end_line: 1,
        };
        let target = brokk_bifrost_core::analyzer::model::Range {
            end_byte: start + "value".len(),
            ..write
        };
        assert!(
            prover.prove(write, target).is_err(),
            "a selected return declaration alone does not prove argument applicability"
        );
    }
    #[test]
    fn local_assignment_boxing_certificate_never_claims_reference_identity() {
        let primitive = ResolvedConversionType::JavaPrimitive(JavaPrimitive::Int);
        let wrapper = ResolvedConversionType::External {
            identity: external("java.lang.Integer", true),
        };
        for (source, target, expected) in [
            (
                primitive.clone(),
                wrapper.clone(),
                ConversionKind::JavaBoxing,
            ),
            (wrapper, primitive, ConversionKind::JavaUnboxing),
        ] {
            let conversion = classify_conversion(source, target).expect("exact wrapper conversion");
            assert_eq!(conversion.kind, expected);
            let range = brokk_bifrost_core::analyzer::model::Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
            };
            let certificate = JavaLocalAssignmentEvidence {
                assignment: range,
                target_binding: range,
                source_range: range,
                source_digest: StableDigest::sha256(b"test"),
                conversion,
            };
            assert!(
                !certificate.preserves_reference_identity(),
                "{certificate:?}"
            );
        }
    }

    fn parse_java(source: &str) -> tree_sitter::Tree {
        brokk_bifrost_jvm::java::declarations::parse_tree(source).expect("java source parses")
    }

    fn first_kind<'tree>(root: tree_sitter::Node<'tree>, kind: &str) -> tree_sitter::Node<'tree> {
        brokk_bifrost_analysis::analyzer::test_support::first_named_node_matching_reverse_preorder(
            root,
            |node| node.kind() == kind,
        )
        .unwrap_or_else(|| panic!("no {kind} node in test source"))
    }

    fn external(fqn: &str, declaration_is_class: bool) -> ExternalConversionIdentity {
        ExternalConversionIdentity::from_provenance(
            fqn,
            ExternalConversionProvenance::SemanticPack {
                pack_id: "test-pack".to_owned(),
                declaration_id: fqn.to_owned(),
            },
            declaration_is_class,
            StableDigest::sha256(b"test-surface"),
            Some(StableDigest::sha256(b"test-models")),
        )
        .expect("semantic-pack identities require active model evidence")
    }

    #[test]
    fn local_assignment_captured_target_is_not_procedure_local() {
        let source = "class App { void run(App input) { App value = input; Runnable later = () -> { value = input; }; } }";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let prover =
            JavaLocalAssignmentConversionProver::new(&analyzer, &project.file("App.java"), source)
                .unwrap();
        let first = source.find("value = input").unwrap();
        let last = source.rfind("value = input").unwrap();
        let write = brokk_bifrost_core::analyzer::model::Range {
            start_byte: last,
            end_byte: last + "value = input".len(),
            start_line: 1,
            end_line: 1,
        };
        let target = brokk_bifrost_core::analyzer::model::Range {
            start_byte: first,
            end_byte: first + "value".len(),
            start_line: 1,
            end_line: 1,
        };
        assert!(matches!(
            prover.prove(write, target),
            Err(ConversionUnknown::UnsupportedExpression)
        ));
    }
    #[test]
    fn local_assignment_captured_source_needs_capture_evidence() {
        let source =
            "class App { void run(App input) { Runnable later = () -> { App value = input; }; } }";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file("App.java", source)
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let prover =
            JavaLocalAssignmentConversionProver::new(&analyzer, &project.file("App.java"), source)
                .unwrap();
        let start = source.find("value = input").unwrap();
        let write = brokk_bifrost_core::analyzer::model::Range {
            start_byte: start,
            end_byte: start + "value = input".len(),
            start_line: 1,
            end_line: 1,
        };
        let target = brokk_bifrost_core::analyzer::model::Range {
            end_byte: start + "value".len(),
            ..write
        };
        assert!(matches!(
            prover.prove(write, target),
            Err(ConversionUnknown::UnsupportedExpression)
        ));
    }
    #[test]
    fn wrapper_interpretation_requires_resolver_class_evidence() {
        assert_eq!(
            java_wrapper_for(&external("java.lang.Integer", true)),
            Some(JavaPrimitive::Int)
        );
        assert_eq!(
            java_wrapper_for(&external("java.lang.Integer", false)),
            None,
            "a matching name without class evidence is not a wrapper"
        );
        assert_eq!(
            java_wrapper_for(&external("example.Integer", true)),
            None,
            "a user type with a similar short name is not a wrapper"
        );
    }

    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon("#3312: Java array parameter dimensions were discarded when binding model overloads")]
    fn lexical_array_shapes_are_read_structurally() {
        let tree = parse_java("class A { void f(String[] args) {} }");
        let root = tree.root_node();
        let formal = first_kind(root, "formal_parameter");
        let type_node = declared_type_node(formal).expect("formal declares a type");
        let (element, dimensions) =
            declared_java_type_shape(formal, type_node).expect("array shape resolves");
        assert_eq!(element.kind(), "type_identifier");
        assert_eq!(dimensions, 1);
    }

    #[test]
    #[hardwon(
        "#3312: C-style array dimensions on a parameter declarator were omitted from overload shape"
    )]
    fn c_style_declarator_dimensions_are_structural() {
        let tree = parse_java("class A { void f(String args[]) {} }");
        let root = tree.root_node();
        let formal = first_kind(root, "formal_parameter");
        let type_node = declared_type_node(formal).expect("formal declares a type");
        let (element, dimensions) =
            declared_java_type_shape(formal, type_node).expect("array shape resolves");
        assert_eq!(element.kind(), "type_identifier");
        assert_eq!(dimensions, 1);
    }

    #[test]
    #[hardwon("#3312: Nested Java array dimensions were flattened during overload matching")]
    fn nested_array_dimensions_count_each_axis() {
        let tree = parse_java("class A { void m() { String[][] grid = null; } }");
        let root = tree.root_node();
        let declarator = first_kind(root, "variable_declarator");
        let type_node = declared_type_node(declarator).expect("declarator declares a type");
        let (element, dimensions) =
            declared_java_type_shape(declarator, type_node).expect("array shape resolves");
        assert_eq!(element.kind(), "type_identifier");
        assert_eq!(dimensions, 2);
    }

    #[test]
    #[hardwon("#4271: Type annotations inside Java array dimensions inflated the dimension count")]
    fn annotated_array_dimensions_count_bracket_tokens() {
        let tree = parse_java("class A { void m() { String @A [] @B [] grid = null; } }");
        let root = tree.root_node();
        let declarator = first_kind(root, "variable_declarator");
        let type_node = declared_type_node(declarator).expect("declarator declares a type");
        let dimensions_node = type_node
            .child_by_field_name("dimensions")
            .expect("array type has dimensions");
        assert_eq!(dimensions_node.child_count(), 6);
        let (element, dimensions) =
            declared_java_type_shape(declarator, type_node).expect("array shape resolves");
        assert_eq!(element.kind(), "type_identifier");
        assert_eq!(dimensions, 2);
    }

    #[test]
    #[hardwon(
        "#3312: Scalar Java declarations were falsely assigned an array dimension during overload matching"
    )]
    fn non_array_declarations_have_zero_dimensions() {
        let tree = parse_java("class A { void f(String command) {} }");
        let root = tree.root_node();
        let formal = first_kind(root, "formal_parameter");
        let type_node = declared_type_node(formal).expect("formal declares a type");
        let (element, dimensions) =
            declared_java_type_shape(formal, type_node).expect("shape resolves");
        assert_eq!(element.kind(), "type_identifier");
        assert_eq!(dimensions, 0);
    }

    #[test]
    #[hardwon(
        "#3312: Java varargs were incorrectly treated as supported array arguments for overload binding"
    )]
    fn spread_parameters_stay_typed_unsupported() {
        let tree = parse_java("class A { void f(String... args) {} }");
        let root = tree.root_node();
        let spread = first_kind(root, "spread_parameter");
        // A spread_parameter carries no `type` field; its first named child
        // is the element type.
        let type_node = spread.named_child(0).expect("spread declares a type");
        let error = declared_java_type_shape(spread, type_node)
            .expect_err("spread parameters stay unsupported");
        assert_eq!(error, ConversionUnknown::UnsupportedConversion);
    }

    #[test]
    #[hardwon("#3312: Array dimensions were lost between source declarations and model types")]
    fn array_java_type_wraps_one_layer_per_dimension() {
        let element = ResolvedConversionType::External {
            identity: external("java.lang.String", true),
        };
        let shape = array_java_type(element.clone(), 2);
        assert_eq!(
            shape,
            JavaConversionType::Array(Box::new(JavaConversionType::Array(Box::new(
                JavaConversionType::Value(element.clone())
            ))))
        );
        assert_eq!(
            array_java_type(element.clone(), 0),
            JavaConversionType::Value(element)
        );
    }

    #[test]
    #[hardwon("#3312: Equal array types failed to preserve exact element-identity conversion")]
    fn identical_array_shapes_prove_element_identity() {
        let string = ResolvedConversionType::External {
            identity: external("java.lang.String", true),
        };
        let array = JavaConversionType::Array(Box::new(JavaConversionType::Value(string.clone())));
        let conversion =
            classify_java_conversion(array.clone(), array).expect("identical arrays convert");
        assert_eq!(conversion.kind, ConversionKind::JavaIdentity);
        assert_eq!(conversion.source, string);
        assert_eq!(conversion.target, string);
    }

    #[test]
    #[hardwon("#3312: Array arguments incorrectly matched scalar model formals")]
    fn array_actual_rejects_non_array_model_formal() {
        let string = ResolvedConversionType::External {
            identity: external("java.lang.String", true),
        };
        let array = JavaConversionType::Array(Box::new(JavaConversionType::Value(string.clone())));
        let value = JavaConversionType::Value(string);
        let error = classify_java_conversion(array, value)
            .expect_err("an array actual never applies to a non-array formal");
        assert_eq!(error, ConversionUnknown::UnsupportedConversion);
    }

    #[test]
    #[hardwon("#3312: Mismatched array dimensions incorrectly fell back to element compatibility")]
    fn array_shape_mismatch_is_typed_unsupported() {
        let string = ResolvedConversionType::External {
            identity: external("java.lang.String", true),
        };
        let one_dimension =
            JavaConversionType::Array(Box::new(JavaConversionType::Value(string.clone())));
        let two_dimensions = JavaConversionType::Array(Box::new(one_dimension.clone()));
        let error = classify_java_conversion(two_dimensions, one_dimension)
            .expect_err("shape mismatches never fall back to element compatibility");
        assert_eq!(error, ConversionUnknown::UnsupportedConversion);
    }

    #[test]
    #[hardwon("#3312: Java primitive widening was lost while classifying value types")]
    fn value_widening_survives_the_java_type_layer() {
        let conversion = classify_java_conversion(
            JavaConversionType::Value(ResolvedConversionType::JavaPrimitive(JavaPrimitive::Int)),
            JavaConversionType::Value(ResolvedConversionType::JavaPrimitive(JavaPrimitive::Long)),
        )
        .expect("int to long widens");
        assert_eq!(conversion.kind, ConversionKind::JavaPrimitiveWidening);
    }

    #[test]
    #[hardwon(
        "f2e97970bb6c: Regression from the Java widening fix: int[] cannot use scalar int-to-long widening to match long[]"
    )]
    fn array_elements_do_not_borrow_scalar_primitive_widening() {
        let int_array =
            array_java_type(ResolvedConversionType::JavaPrimitive(JavaPrimitive::Int), 1);
        let long_array = array_java_type(
            ResolvedConversionType::JavaPrimitive(JavaPrimitive::Long),
            1,
        );
        assert_eq!(
            classify_java_conversion(int_array, long_array),
            Err(ConversionUnknown::UnsupportedConversion)
        );
    }
}
