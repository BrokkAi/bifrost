use crate::analyzer::usages::get_definition::ruby;
use brokk_bifrost_analysis::analyzer::usages::get_definition::*;
use brokk_bifrost_analysis::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use brokk_bifrost_analysis::analyzer::usages::reference_site::{
    ResolvedReferenceSite, smallest_named_node_covering,
};
use brokk_bifrost_analysis::analyzer::{
    CodeUnit, IAnalyzer, Language, ProjectFile, Range, resolve_analyzer,
};
use brokk_bifrost_core::analyzer::definition_lookup::sort_units;
use brokk_bifrost_core::analyzer::usages::local_inference::{
    LocalInferenceConfig, LocalInferenceEngine,
};
use brokk_bifrost_core::analyzer::usages::resolution_session::{
    BoundedResolution, ResolutionSession,
};
use brokk_bifrost_core::{
    cancellation::CancellationToken,
    hash::{HashMap, HashSet},
};
use brokk_bifrost_ruby::graph::RubyGraphSource;
use brokk_bifrost_ruby::graph::extractor::{
    ruby_enclosing_receiver, ruby_field_reference_owner_and_scope, ruby_method_node_for_ranges,
    ruby_receiver_type, ruby_seed_assignment, ruby_seed_parameter_shadows, ruby_type_owner,
};
use brokk_bifrost_ruby::graph::resolver::{
    ReceiverMode as RubyReceiverMode, ReceiverType as RubyReceiverType, RubyRequireClosure,
    RubySemanticIndex, ruby_field_target as ruby_field_target_from_code_unit,
};
use brokk_bifrost_ruby::graph::syntax::{
    block_positional_parameters as ruby_block_positional_parameters,
    is_call_method_identifier as ruby_is_call_method_identifier,
    is_declaration_constant as ruby_is_declaration_constant,
    is_declaration_identifier as ruby_is_declaration_identifier,
    is_dynamic_dispatch_method as ruby_is_dynamic_dispatch_method,
    is_plain_assignment_left_variable as ruby_is_plain_assignment_left_variable,
    method_yield_sites as ruby_method_yield_sites, node_text as ruby_node_text,
    symbol_or_string_value as ruby_symbol_or_string_value,
    yield_argument_for_block_parameter as ruby_yield_argument_for_block_parameter,
};
use brokk_bifrost_ruby::syntax::{
    RubyWriterPosition, ruby_call_receiver, ruby_callee_spelling, ruby_callee_token,
    ruby_element_arguments, ruby_writer_position,
};
use std::sync::Arc;
use tree_sitter::{Node, Tree};

/// The method a Ruby call site calls, from the name token it writes: `attr`
/// in `r.attr = v` calls `attr=`, and the bracket of `r[i]` calls `[]`.
fn ruby_called_member(call: Option<Node<'_>>, token: Node<'_>, source: &str) -> String {
    let written = ruby_node_text(token, source);
    call.map_or_else(
        || written.to_owned(),
        |call| ruby_callee_spelling(call).callee_name(written),
    )
}

/// The call a resolved focus names: the `call` whose method is `callee`, or
/// the element reference itself when the focus is its opening bracket (the
/// smallest named node covering a bracket is the reference).
fn ruby_call_for_focus(callee: Node<'_>) -> Option<Node<'_>> {
    if callee.kind() == "element_reference" {
        return Some(callee);
    }
    let call = callee.parent()?;
    (call.kind() == "call"
        && ruby_callee_token(call).is_some_and(|method| method.id() == callee.id()))
    .then_some(call)
}

use crate::analyzer::RubyAnalyzer;

use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup;

use brokk_bifrost_core::analyzer::definition_lookup::BoundedDefinitionLookup;

use brokk_bifrost_core::analyzer::model::{DispatchExtensibility, RubyMethodDispatchMode};

use brokk_bifrost_analysis::analyzer::lexical_definitions::formal_parameter_slots_for_owner_bounded;

use crate::analyzer::ruby::constant_identity::RubyOverlayConstants;

use brokk_bifrost_ruby::declarations::RubyFieldScope;

use brokk_bifrost_ruby::declarations::RubyNamePath;

use brokk_bifrost_ruby::declarations::ruby_field_short_name;

use brokk_bifrost_analysis::analyzer::semantic::oracle::dispatch::ResolverOwnedExternalCalleeIdentity;
use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelCallApplication;
use brokk_bifrost_ruby::syntax::ruby_semantic_identifier_range;

use brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows;

use brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed;
use brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed_as;

use brokk_bifrost_analysis::analyzer::usages::target_kind::TypeLookupTargetKind;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::usages::reference_site::node_range as ruby_node_range;
use brokk_bifrost_ruby::graph::resolver::{
    RubyMethodFind, RubyMethodLookupMode, ruby_dispatch_matches_lookup_mode,
};
use brokk_bifrost_ruby::graph::scope::{RubyScopeFrame, RubyScopeStack};
use brokk_bifrost_ruby::hierarchy::ruby_core_name_shadowable;
use brokk_bifrost_ruby::mixins::{
    RubyConstantPath, RubySuperclass, ruby_forward_superclass_targets,
};

mod instance_fields;
use crate::analyzer::ruby::workspace_signatures::{
    RbsClassType, RbsTypeName, RubySignatureDeclaration, RubyWorkspaceSignatureAnswer,
};
use brokk_bifrost_ruby::declarations::parse_ruby_tree;
use brokk_bifrost_ruby::graph_support::RubySource;
use brokk_bifrost_ruby::local_bindings::{
    LocalBindingBudget, UnboundedLocalBindingBudget, collect_local_write,
};

pub(crate) struct RubyDefinitionProvider<'a> {
    ruby: &'a RubyAnalyzer,
    session: &'a ResolutionSession,
    overlay:
        Option<&'a brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
}

impl<'a> RubyDefinitionProvider<'a> {
    pub(crate) fn new(ruby: &'a RubyAnalyzer, session: &'a ResolutionSession) -> Self {
        Self {
            ruby,
            session,
            overlay: None,
        }
    }

    pub(crate) fn members_for_owner_name(&self, owner_fqn: &str, name: &str) -> Vec<CodeUnit> {
        brokk_bifrost_analysis::analyzer::usages::get_definition::query_limited_definition_units(
            self.session,
            |limit| {
                self.ruby
                    .member_candidates_for_owner_limited(owner_fqn, name, limit, || {
                        self.session.observe_cancellation()
                    })
            },
        )
    }

    fn ranges(&self, unit: &CodeUnit) -> Vec<Range> {
        self.session
            .query_limited_rows(|limit| self.ruby.ranges_limited(unit, limit))
    }

    fn parent(&self, unit: &CodeUnit) -> Option<CodeUnit> {
        if !self.scope_step() {
            return None;
        }
        let fq_name = unit.fq_name();
        let owner_fqn = fq_name.strip_suffix(unit.identifier())?.strip_suffix('.')?;
        if owner_fqn.is_empty() {
            return None;
        }
        let mut owners = self
            .fqn(owner_fqn)
            .into_iter()
            .filter(|owner| owner.is_class() || owner.is_module())
            .collect::<Vec<_>>();
        sort_units(&mut owners);
        owners.dedup();
        let [owner] = owners.as_slice() else {
            return None;
        };
        self.members_for_owner_name(owner_fqn, unit.identifier())
            .iter()
            .any(|candidate| candidate == unit)
            .then(|| owner.clone())
    }

    fn method_dispatch_mode(&self, unit: &CodeUnit) -> Option<RubyMethodDispatchMode> {
        let modes = self
            .session
            .query_limited_rows(|limit| self.ruby.method_dispatch_modes_limited(unit, limit));
        let [mode] = modes.as_slice() else {
            return None;
        };
        Some(*mode)
    }

    fn scope_step(&self) -> bool {
        self.session.scope_step()
    }

    /// The workspace RBS declarations of `member` of `owner`, or `None` when
    /// the scope budget is spent.
    fn workspace_signature(
        &self,
        owner: &str,
        member: &str,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<RubyWorkspaceSignatureAnswer>>>
    {
        self.scope_step().then(|| {
            self.ruby
                .workspace_signature(owner, member, &|| self.session.observe_cancellation())
        })
    }

    fn visible_files_from(
        &self,
        semantic: &RubySemanticIndex<
            '_,
            brokk_bifrost_analysis::analyzer::workspace_authority::AnalyzerMemoAttribution<'_>,
        >,
        file: &ProjectFile,
    ) -> Option<HashSet<ProjectFile>> {
        let files = self.session.query_limited_rows(|limit| {
            let closure = semantic.visible_files_from_bounded(file, limit);
            if closure.partial {
                // This provider's answers are evidence for proofs: a closed
                // method table, an exact external call, a type-flow seed. A
                // closure that stopped at an unindexed require target omits
                // files, so it is the provider's own incompleteness and ends
                // the session as unavailable.
                return LimitedQueryRows::incomplete(Vec::new(), closure.rows.inspected);
            }
            closure.rows
        });
        (!files.is_empty()).then(|| files.into_iter().collect())
    }
}

/// Reuse the bounded owner/member resolver question and its completeness
/// verdict. Preserve empty, single-domain and dual-domain complete answers.
pub(crate) fn workspace_member_domains(
    analyzer: &dyn IAnalyzer,
    owner: &str,
    member: &str,
    cancellation: Option<&CancellationToken>,
) -> Option<brokk_bifrost_analysis::analyzer::semantic_model::RubyWorkspaceMemberDomains> {
    use brokk_bifrost_analysis::analyzer::semantic_model::RubyWorkspaceMemberDomains;
    let ruby = resolve_analyzer::<RubyAnalyzer>(analyzer)?;
    let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), cancellation);
    let provider = RubyDefinitionProvider::new(ruby, &session);
    let workspace_owner = brokk_bifrost_core::analyzer::fq_name::joined_segments(owner, "::")
        .collect::<Vec<_>>()
        .join("$");
    let domain = (|| {
        let mut domains = 0;
        for unit in provider.members_for_owner_name(&workspace_owner, member) {
            if !unit.is_function() {
                continue;
            }
            domains |= match provider.method_dispatch_mode(&unit)? {
                RubyMethodDispatchMode::Instance => 1,
                RubyMethodDispatchMode::Singleton => 2,
                RubyMethodDispatchMode::ModuleFunction => 3,
            };
        }
        Some(match domains {
            0 => RubyWorkspaceMemberDomains::Empty,
            1 => RubyWorkspaceMemberDomains::Instance,
            2 => RubyWorkspaceMemberDomains::Singleton,
            3 => RubyWorkspaceMemberDomains::Both,
            _ => unreachable!("only the two Ruby domain bits are set"),
        })
    })();
    let answer = session.finish(domain);
    analyzer.join_reuse_verdict(
        brokk_bifrost_analysis::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(
            &session,
        ),
    );
    match answer {
        BoundedResolution::Complete { value, .. } => value,
        _ => None,
    }
}

/// A module_function is reachable through both method tables. Only a
/// single, completely read resolver mode can identify a source domain.
pub(crate) fn workspace_member_dispatch_domain(
    analyzer: &dyn IAnalyzer,
    member: &CodeUnit,
    cancellation: Option<&CancellationToken>,
) -> Option<bool> {
    let ruby = resolve_analyzer::<RubyAnalyzer>(analyzer)?;
    let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), cancellation);
    let provider = RubyDefinitionProvider::new(ruby, &session);
    let domain = match provider.method_dispatch_mode(member) {
        Some(RubyMethodDispatchMode::Instance) => Some(false),
        Some(RubyMethodDispatchMode::Singleton) => Some(true),
        Some(RubyMethodDispatchMode::ModuleFunction) | None => None,
    };
    let answer = session.finish(domain);
    analyzer.join_reuse_verdict(
        brokk_bifrost_analysis::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(
            &session,
        ),
    );
    match answer {
        BoundedResolution::Complete { value, .. } => value,
        _ => None,
    }
}

impl BoundedDefinitionLookup for RubyDefinitionProvider<'_> {
    fn fqn(&self, fqn: &str) -> Vec<CodeUnit> {
        let mut units = self.session.query_limited_rows(|limit| {
            self.ruby
                .declaration_candidates_by_fqn_limited(fqn, limit, || {
                    self.session.observe_cancellation()
                })
        });
        sort_units(&mut units);
        units.dedup();
        units
    }

    fn fqn_in_language(&self, fqn: &str, language: Language) -> Vec<CodeUnit> {
        if language == Language::Ruby {
            self.fqn(fqn)
        } else {
            if self.session.observe_cancellation() {
                self.session.mark_unavailable("ruby_cross_language_lookup");
            }
            Vec::new()
        }
    }

    fn members_for_owner_name(
        &self,
        owner_fqn: &str,
        _normalized_owner_fqn: &str,
        name: &str,
    ) -> Vec<CodeUnit> {
        RubyDefinitionProvider::members_for_owner_name(self, owner_fqn, name)
    }

    fn file_identifier(&self, file: &ProjectFile, ident: &str) -> Vec<CodeUnit> {
        let units = self
            .session
            .query_limited_rows(|limit| {
                self.ruby
                    .declaration_candidates_by_identifier_limited(ident, limit, || {
                        self.session.observe_cancellation()
                    })
            })
            .into_iter()
            .filter(|unit| unit.source() == file)
            .collect::<Vec<_>>();
        brokk_bifrost_core::analyzer::definition_lookup::sort_dedup_units(units)
    }

    fn fqn_direct_children(&self, fqn: &str) -> Vec<CodeUnit> {
        brokk_bifrost_analysis::analyzer::usages::get_definition::fqn_direct_children(
            self.fqn(fqn),
            |owner| {
                self.session
                    .query_limited_rows(|limit| self.ruby.direct_children_limited(owner, limit))
            },
            || self.session.observe_cancellation(),
        )
    }

    fn package_exists(&self, _package: &str) -> bool {
        false
    }

    fn package_exists_in_language(&self, _package: &str, language: Language) -> bool {
        if language != Language::Ruby && self.session.observe_cancellation() {
            self.session.mark_unavailable("ruby_cross_language_lookup");
        }
        false
    }

    fn fqn_prefix_exists(&self, _prefix: &str) -> bool {
        false
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RubyTypeLookupResolution {
    pub(crate) fqn: String,
    pub(crate) target_kind: TypeLookupTargetKind,
}

pub(crate) enum RubyBoundedPreflight<'a> {
    Ready {
        ruby: &'a RubyAnalyzer,
        tree: &'a Tree,
    },
    AnalyzerUnavailable,
    ParseFailed,
    SourceFactsUnavailable,
}

pub(crate) fn ruby_bounded_preflight<'a>(
    analyzer: &'a dyn IAnalyzer,
    tree: Option<&'a Tree>,
    session: &ResolutionSession,
) -> RubyBoundedPreflight<'a> {
    let Some(ruby) = resolve_analyzer::<RubyAnalyzer>(analyzer) else {
        return RubyBoundedPreflight::AnalyzerUnavailable;
    };
    let Some(tree) = tree else {
        return RubyBoundedPreflight::ParseFailed;
    };
    if !session.observe_cancellation() || !ruby.canonical_sources_ready() {
        return RubyBoundedPreflight::SourceFactsUnavailable;
    }
    RubyBoundedPreflight::Ready { ruby, tree }
}

fn ruby_unshadowed_external_type<'a>(
    ruby: &RubyAnalyzer,
    session: &ResolutionSession,
    constants: RubyOverlayConstants<'a>,
    qualified_name: &str,
) -> Option<Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbol>> {
    let result = constants.unique_type(qualified_name)?;
    let workspace_owners = session.query_limited_rows(|limit| {
        ruby.declaration_candidates_by_identifier_limited(&result.name, limit, || {
            session.observe_cancellation()
        })
    });
    if workspace_owners
        .iter()
        .any(|unit| unit.fq_segment_texts().join("::") == result.qualified_name)
    {
        return None;
    }
    Some(result)
}

pub(crate) fn resolve_ruby_bounded(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
    budget: ReceiverAnalysisBudget,
    cancellation: Option<&CancellationToken>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    let session = ResolutionSession::bounded(budget, cancellation);
    let (ruby, tree) = match ruby_bounded_preflight(analyzer, tree, &session) {
        RubyBoundedPreflight::Ready { ruby, tree } => (ruby, tree),
        RubyBoundedPreflight::AnalyzerUnavailable => {
            return session.finish(no_definition(
                "ruby_analyzer_unavailable",
                "Ruby analyzer is unavailable",
            ));
        }
        RubyBoundedPreflight::ParseFailed => {
            return session.finish(no_definition(
                "ruby_parse_failed",
                "Ruby source could not be parsed",
            ));
        }
        RubyBoundedPreflight::SourceFactsUnavailable => {
            return session.finish(no_definition(
                "ruby_source_facts_unavailable",
                "Canonical Ruby source facts are unavailable",
            ));
        }
    };
    let provider = RubyDefinitionProvider::new(ruby, &session);
    let outcome = resolve_ruby_bounded_in_session(&provider, file, source, tree.root_node(), site);
    session.finish(outcome)
}

pub(crate) fn ruby_site_for_focus(
    mut site: ResolvedReferenceSite,
    tree: &Tree,
    source: &str,
) -> ResolvedReferenceSite {
    let Some(node) =
        smallest_named_node_covering(tree.root_node(), site.focus_start_byte, site.focus_end_byte)
    else {
        return site;
    };
    match ruby_reference_node(node, source) {
        Some(RubyReferenceNode::Constant(constant)) => {
            site.text = ruby_node_text(constant, source)
                .trim_start_matches("::")
                .to_owned();
            site.range = ruby_node_range(constant);
            site.focus_start_byte = constant.start_byte();
            site.focus_end_byte = constant.end_byte();
        }
        Some(RubyReferenceNode::Method {
            call: Some(call),
            method,
        }) => {
            let receiver = ruby_call_receiver(call);
            let (owner, instance_receiver) = receiver.map_or((None, false), |receiver| {
                if matches!(receiver.kind(), "constant" | "scope_resolution") {
                    return (
                        Some(
                            ruby_node_text(receiver, source)
                                .trim_start_matches("::")
                                .to_owned(),
                        ),
                        false,
                    );
                }
                if receiver.kind() == "call"
                    && receiver
                        .child_by_field_name("method")
                        .is_some_and(|method| ruby_node_text(method, source) == "new")
                    && let Some(constructor_owner) = receiver.child_by_field_name("receiver")
                    && matches!(constructor_owner.kind(), "constant" | "scope_resolution")
                {
                    return (
                        Some(
                            ruby_node_text(constructor_owner, source)
                                .trim_start_matches("::")
                                .to_owned(),
                        ),
                        true,
                    );
                }
                (None, false)
            });
            let member = ruby_called_member(Some(call), method, source);
            site.text = owner.map_or_else(
                || member.clone(),
                |owner| {
                    if instance_receiver {
                        format!("{owner}#{member}")
                    } else {
                        format!("{owner}.{member}")
                    }
                },
            );
            site.range = ruby_node_range(method);
            site.focus_start_byte = method.start_byte();
            site.focus_end_byte = method.end_byte();
        }
        _ => {}
    }
    site
}

fn resolve_ruby_bounded_in_session(
    provider: &RubyDefinitionProvider<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    site: &ResolvedReferenceSite,
) -> DefinitionLookupOutcome {
    let Some(node) = ruby_smallest_named_node_covering_bounded(
        provider,
        root,
        site.focus_start_byte,
        site.focus_end_byte,
    ) else {
        return no_definition(
            "no_indexed_definition",
            format!(
                "`{}` did not resolve to an indexed Ruby definition",
                site.text
            ),
        );
    };
    match ruby_reference_node(node, source) {
        Some(RubyReferenceNode::Constant(constant)) => {
            if ruby_is_declaration_constant(constant) {
                return no_definition(
                    "declaration_or_import_site",
                    format!("`{}` is not a Ruby reference site", site.text),
                );
            }
            let context = BoundedRubyLookupContext::build(
                provider,
                file,
                source,
                root,
                site.focus_start_byte,
            );
            let Some(receiver) = context.constant_receiver_type(constant) else {
                return no_definition(
                    "no_indexed_definition",
                    format!(
                        "`{}` did not resolve to an exact indexed Ruby constant",
                        site.text
                    ),
                );
            };
            candidates_outcome(provider.fqn(&receiver.owner_fq_name))
        }
        Some(RubyReferenceNode::Method { call, method }) => {
            let context = BoundedRubyLookupContext::build(
                provider,
                file,
                source,
                root,
                site.focus_start_byte,
            );
            ruby_bounded_method_outcome(provider, &context, call, method, source)
        }
        Some(RubyReferenceNode::Identifier(identifier)) => {
            if ruby_is_declaration_identifier(identifier) {
                return no_definition(
                    "declaration_or_import_site",
                    format!("`{}` is not a Ruby reference site", site.text),
                );
            }
            let context = BoundedRubyLookupContext::build(
                provider,
                file,
                source,
                root,
                site.focus_start_byte,
            );
            if context
                .local_receiver_type(ruby_node_text(identifier, source))
                .is_some()
            {
                return no_definition(
                    "local_variable_reference",
                    format!("`{}` is a local Ruby value", site.text),
                );
            }
            ruby_bounded_method_outcome(provider, &context, None, identifier, source)
        }
        Some(RubyReferenceNode::AutoloadSymbol(_)) => no_definition(
            "ruby_autoload_scope_unproven",
            "bounded Ruby lookup does not expand project-wide autoload conventions",
        ),
        Some(RubyReferenceNode::Variable(_)) => no_definition(
            "unsupported_ruby_receiver",
            "bounded Ruby field lookup requires heap/member refinement",
        ),
        None => no_definition(
            "unsupported_ruby_reference_shape",
            format!(
                "`{}` is a Ruby `{}` reference shape that bounded get_definition does not resolve",
                site.text,
                node.kind()
            ),
        ),
    }
}

pub(crate) fn ruby_type_lookup_resolution_bounded(
    provider: &RubyDefinitionProvider<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    site: &ResolvedReferenceSite,
) -> Option<RubyTypeLookupResolution> {
    let node = ruby_smallest_named_node_covering_bounded(
        provider,
        root,
        site.focus_start_byte,
        site.focus_end_byte,
    )?;
    let context =
        BoundedRubyLookupContext::build(provider, file, source, root, site.focus_start_byte);
    let receiver = context.expression_receiver_type(node)?;
    let target_kind = if receiver.mode == RubyReceiverMode::Class
        && matches!(node.kind(), "constant" | "scope_resolution")
    {
        TypeLookupTargetKind::TypeReference
    } else {
        TypeLookupTargetKind::ValueExpression
    };
    Some(RubyTypeLookupResolution {
        fqn: receiver.owner_fq_name,
        target_kind,
    })
}

/// Retain an activated declaration's result identity for class-set propagation.
/// This proves the result of this expression, never the types of its callers'
/// parameters or a closed Ruby dispatch universe.
pub(crate) fn ruby_modeled_result_class_bounded(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    call: Node<'_>,
    budget: ReceiverAnalysisBudget,
    cancellation: Option<&CancellationToken>,
) -> BoundedResolution<Option<brokk_bifrost_analysis::analyzer::semantic::type_flow::ClassIdentity>>
{
    let session = ResolutionSession::bounded(budget, cancellation);
    let result = (|| {
        let ruby = resolve_analyzer::<RubyAnalyzer>(analyzer)?;
        let overlay = analyzer.semantic_model_overlay_read().published()?;
        let mut provider = RubyDefinitionProvider::new(ruby, &session);
        provider.overlay = Some(&overlay);
        let context = BoundedRubyLookupContext::build(
            &provider,
            file,
            source,
            tree.root_node(),
            call.start_byte(),
        );
        let receiver = context.call_result_receiver_type(call, 0)?;
        if receiver.mode != RubyReceiverMode::Instance
            || !provider.fqn(&receiver.owner_fq_name).is_empty()
        {
            return None;
        }
        let constants = RubyOverlayConstants::new(Some(&overlay));
        let result =
            ruby_unshadowed_external_type(ruby, &session, constants, &receiver.owner_fq_name)?;
        brokk_bifrost_analysis::analyzer::semantic::type_flow::external_class_identity(
            Some(&overlay),
            Language::Ruby,
            &result.qualified_name,
            Some(&result.id),
            &mut brokk_bifrost_analysis::analyzer::semantic::type_flow::ExternalClassCache::default(
            ),
        )
    })();
    session.finish(result)
}

fn ruby_bounded_method_outcome(
    provider: &RubyDefinitionProvider<'_>,
    context: &BoundedRubyLookupContext<'_, '_>,
    call: Option<Node<'_>>,
    method: Node<'_>,
    source: &str,
) -> DefinitionLookupOutcome {
    if call.is_some_and(|call| ruby_is_dynamic_dispatch(call, source)) {
        return no_definition(
            "unsupported_ruby_dynamic_dispatch",
            "Ruby send/public_send dispatch remains explicitly unsupported",
        );
    }
    let member = ruby_called_member(call, method, source);
    let member = member.as_str();
    if member.is_empty() {
        return no_definition("no_reference_text", "Ruby method reference is blank");
    }
    let receiver = match call.and_then(ruby_call_receiver) {
        Some(receiver) => context.expression_receiver_type(receiver),
        None => context.enclosing_receiver(),
    };
    let Some(receiver) = receiver else {
        return no_definition(
            "unsupported_ruby_receiver",
            format!("receiver for Ruby method `{member}` is not structurally resolved"),
        );
    };
    let Some(candidates) = ruby_bounded_method_candidates(provider, context, &receiver, member)
    else {
        return no_definition(
            "ruby_resolution_budget_exhausted",
            "Ruby visible-file resolution exceeded its bounded scope",
        );
    };
    if candidates.is_empty() {
        return no_definition(
            "ruby_inherited_or_dynamic_dispatch_unproven",
            format!(
                "Ruby method `{member}` has no exact direct declaration on `{}`; mixins, inheritance, refinements, monkeypatching, and method_missing remain open",
                receiver.owner_fq_name
            ),
        );
    }
    candidates_outcome(candidates)
}

fn ruby_bounded_method_candidates(
    provider: &RubyDefinitionProvider<'_>,
    context: &BoundedRubyLookupContext<'_, '_>,
    receiver: &RubyReceiverType,
    member: &str,
) -> Option<Vec<CodeUnit>> {
    let bounded_definitions = AnalyzerDefinitionLookup::new(provider.ruby, Language::Ruby);
    let definitions = |consume: &mut dyn FnMut(&dyn BoundedDefinitionLookup)| {
        consume(&bounded_definitions);
    };
    let scope = AnalyzerQueryScope::new(provider.ruby);
    let attribution =
        brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(provider.ruby);
    let semantic = RubySemanticIndex::build_for_lookup(
        RubyGraphSource {
            attribution: &attribution,
            token: scope.token(),
            index: provider.ruby,
            definitions: &definitions,
        },
        provider.ruby,
    );
    let mut visible_files = provider.visible_files_from(&semantic, context.file)?;
    // Exact indexed owner declarations remain candidates without an explicit
    // require edge. Admit only their bounded source set alongside the require
    // closure; the semantic index still selects dispatch mode and precedence.
    // Otherwise the visibility filter would erase direct-owner evidence that
    // the bounded declaration lookup has already established.
    visible_files.extend(
        provider
            .members_for_owner_name(&receiver.owner_fq_name, member)
            .into_iter()
            .map(|unit| unit.source().clone()),
    );
    if receiver.mode == RubyReceiverMode::Class && member == "new" {
        visible_files.extend(
            provider
                .fqn(&receiver.owner_fq_name)
                .into_iter()
                .filter(CodeUnit::is_class)
                .map(|unit| unit.source().clone()),
        );
    }
    let mut candidates =
        semantic.resolve_method_candidates(provider, &visible_files, receiver, member);
    if candidates.is_empty() {
        candidates = ruby_default_constructor_candidates(
            provider,
            &semantic,
            &visible_files,
            receiver,
            member,
        );
    }
    Some(candidates)
}

fn ruby_dispatch_mode_matches(
    declaration: RubyMethodDispatchMode,
    receiver: RubyReceiverMode,
) -> bool {
    let mode = match receiver {
        RubyReceiverMode::Instance | RubyReceiverMode::TopLevel => {
            RubyMethodLookupMode::InstanceMethod
        }
        RubyReceiverMode::Class => RubyMethodLookupMode::SingletonMethod,
    };
    ruby_dispatch_matches_lookup_mode(declaration, mode)
}

fn ruby_default_constructor_candidates(
    support: &dyn BoundedDefinitionLookup,
    semantic: &RubySemanticIndex<
        '_,
        brokk_bifrost_analysis::analyzer::workspace_authority::AnalyzerMemoAttribution<'_>,
    >,
    visible_files: &HashSet<ProjectFile>,
    receiver: &RubyReceiverType,
    member: &str,
) -> Vec<CodeUnit> {
    if member != "new" || receiver.mode != RubyReceiverMode::Class {
        return Vec::new();
    }
    let mut candidates = support
        .fqn(&receiver.owner_fq_name)
        .into_iter()
        .filter(|unit| {
            unit.is_class()
                && unit.fq_name() == receiver.owner_fq_name
                && visible_files.contains(unit.source())
        })
        .collect::<Vec<_>>();
    let initializer_receiver = RubyReceiverType {
        owner_fq_name: receiver.owner_fq_name.clone(),
        mode: RubyReceiverMode::Instance,
    };
    let inherited_initializers = semantic
        .resolve_method_candidates(support, visible_files, &initializer_receiver, "initialize")
        .into_iter()
        .filter(|initializer| {
            initializer
                .fq_name()
                .strip_suffix(initializer.identifier())
                .and_then(|owner| owner.strip_suffix('.'))
                .is_some_and(|owner| owner != receiver.owner_fq_name)
        })
        .collect::<Vec<_>>();
    if !inherited_initializers.is_empty() {
        return inherited_initializers;
    }
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

// Completed controls share one transfer walk. Only locals written inside the
// control are snapshotted; all other lexical and receiver context stays put.
trait RubyCompletedLocals {
    fn step(&self) -> bool;
    fn source(&self) -> &str;
    fn local(&self, name: &str) -> Option<RubyReceiverType>;
    fn set_local(&mut self, name: &str, value: Option<RubyReceiverType>);
    fn assign(&mut self, node: Node<'_>);
}

struct RubyWriteBudget<'a, C>(&'a C);

impl<C: RubyCompletedLocals> LocalBindingBudget for RubyWriteBudget<'_, C> {
    type Error = ();

    fn enter_node(&mut self) -> Result<(), Self::Error> {
        self.0.step().then_some(()).ok_or(())
    }

    fn before_insert(&mut self) -> Result<(), Self::Error> {
        self.enter_node()
    }

    fn charge_name(&mut self, _name: &str) -> Result<(), Self::Error> {
        self.enter_node()
    }
}

fn ruby_completed_writes(
    context: &impl RubyCompletedLocals,
    root: Node<'_>,
) -> Option<(Vec<String>, bool)> {
    let mut names = HashSet::default();
    let mut abrupt = false;
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if !context.step() {
            return None;
        }
        if matches!(
            node.kind(),
            "method" | "singleton_method" | "class" | "module" | "singleton_class" | "lambda"
        ) {
            continue;
        }
        abrupt |= matches!(node.kind(), "return" | "break" | "next" | "redo" | "retry");
        let Ok(writes) = collect_local_write(context.source(), node, &mut RubyWriteBudget(context))
        else {
            return None;
        };
        for (name, _) in writes.activations() {
            if !context.step() {
                return None;
            }
            names.insert(name.to_owned());
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if !context.step() {
                return None;
            }
            pending.push(child);
        }
    }
    Some((names.into_iter().collect(), abrupt))
}

fn ruby_invalidate_completed(context: &mut impl RubyCompletedLocals, root: Node<'_>) -> bool {
    let Some((names, _)) = ruby_completed_writes(context, root) else {
        return false;
    };
    for name in names {
        if !context.step() {
            return false;
        }
        context.set_local(&name, None);
    }
    true
}

fn ruby_local_snapshot(
    context: &impl RubyCompletedLocals,
    names: &[String],
) -> Option<Vec<Option<RubyReceiverType>>> {
    let mut values = Vec::with_capacity(names.len());
    for name in names {
        if !context.step() {
            return None;
        }
        values.push(context.local(name));
    }
    Some(values)
}

fn ruby_restore_locals(
    context: &mut impl RubyCompletedLocals,
    names: &[String],
    values: &[Option<RubyReceiverType>],
) -> bool {
    assert_eq!(names.len(), values.len());
    for (name, value) in names.iter().zip(values) {
        if !context.step() {
            return false;
        }
        context.set_local(name, value.clone());
    }
    true
}

fn ruby_transfer_completed(context: &mut impl RubyCompletedLocals, root: Node<'_>) {
    let Some((names, abrupt)) = ruby_completed_writes(context, root) else {
        return;
    };
    if names.is_empty() {
        return;
    }
    if abrupt || root.has_error() {
        // This local analysis does not prove abrupt-edge reachability. Do not
        // let an assignment following an exit establish a receiver at the join.
        for name in names {
            if !context.step() {
                return;
            }
            context.set_local(&name, None);
        }
        return;
    }
    enum Frame<'tree> {
        Eval(Node<'tree>),
        Child(Node<'tree>, usize),
        Split(Vec<Option<Node<'tree>>>),
        Case(Node<'tree>),
        Branch {
            arms: Vec<Option<Node<'tree>>>,
            next: usize,
            incoming: Vec<Option<RubyReceiverType>>,
            merged: Option<Vec<Option<RubyReceiverType>>>,
        },
    }
    let mut pending = vec![Frame::Eval(root)];
    while let Some(frame) = pending.pop() {
        if !context.step() {
            return;
        }
        match frame {
            Frame::Eval(node) => match node.kind() {
                "assignment" => {
                    if let Some(right) = node.child_by_field_name("right")
                        && !ruby_invalidate_completed(context, right)
                    {
                        return;
                    }
                    if node
                        .child_by_field_name("left")
                        .is_some_and(|left| left.kind() == "identifier")
                    {
                        context.assign(node);
                    } else if !ruby_invalidate_completed(context, node) {
                        return;
                    }
                }
                "if" | "unless" | "elsif" => {
                    pending.push(Frame::Split(vec![
                        node.child_by_field_name("consequence"),
                        node.child_by_field_name("alternative"),
                    ]));
                    if let Some(condition) = node.child_by_field_name("condition") {
                        pending.push(Frame::Eval(condition));
                    }
                }
                "if_modifier" | "unless_modifier" => {
                    pending.push(Frame::Split(vec![node.child_by_field_name("body"), None]));
                    if let Some(condition) = node.child_by_field_name("condition") {
                        pending.push(Frame::Eval(condition));
                    }
                }
                "case" => {
                    pending.push(Frame::Case(node));
                    if let Some(value) = node.child_by_field_name("value") {
                        pending.push(Frame::Eval(value));
                    }
                }
                "begin" | "body_statement" => {
                    let mut has_handlers = false;
                    let mut cursor = node.walk();
                    for child in node.named_children(&mut cursor) {
                        if !context.step() {
                            return;
                        }
                        has_handlers |= matches!(child.kind(), "rescue" | "else" | "ensure");
                    }
                    if has_handlers {
                        if !ruby_invalidate_completed(context, node) {
                            return;
                        }
                    } else {
                        pending.push(Frame::Child(node, 0));
                    }
                }
                "then" | "else" | "parenthesized_statements" => {
                    pending.push(Frame::Child(node, 0));
                }
                _ => {
                    // Loops, deferred calls/blocks, pattern matching and other
                    // unsupported expressions cannot establish a reaching value.
                    if !ruby_invalidate_completed(context, node) {
                        return;
                    }
                }
            },
            Frame::Child(node, index) => {
                if index < node.named_child_count() {
                    pending.push(Frame::Child(node, index + 1));
                    if let Some(child) = node.named_child(index) {
                        pending.push(Frame::Eval(child));
                    }
                }
            }
            Frame::Case(node) => {
                let mut arms = Vec::new();
                let mut has_else = false;
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if !context.step() {
                        return;
                    }
                    match child.kind() {
                        "when" => {
                            // Patterns are evaluated in order and may stop at a
                            // match. Conservatively forget their possible writes
                            // before branching, rather than execute them eagerly.
                            let mut patterns = child.walk();
                            for pattern in child.children_by_field_name("pattern", &mut patterns) {
                                if !context.step() || !ruby_invalidate_completed(context, pattern) {
                                    return;
                                }
                            }
                            arms.push(child.child_by_field_name("body"));
                        }
                        "else" => {
                            has_else = true;
                            arms.push(Some(child));
                        }
                        _ => {}
                    }
                }
                if !has_else {
                    arms.push(None);
                }
                pending.push(Frame::Split(arms));
            }
            Frame::Split(arms) => {
                let Some(incoming) = ruby_local_snapshot(context, &names) else {
                    return;
                };
                pending.push(Frame::Branch {
                    arms,
                    next: 0,
                    incoming,
                    merged: None,
                });
            }
            Frame::Branch {
                arms,
                next,
                incoming,
                mut merged,
            } => {
                if next > 0 {
                    let Some(values) = ruby_local_snapshot(context, &names) else {
                        return;
                    };
                    if let Some(merged) = merged.as_mut() {
                        for (agreed, value) in merged.iter_mut().zip(values) {
                            if !context.step() {
                                return;
                            }
                            if !matches!((&*agreed, &value), (Some(left), Some(right))
                                if left.owner_fq_name == right.owner_fq_name && left.mode == right.mode)
                            {
                                *agreed = None;
                            }
                        }
                    } else {
                        merged = Some(values);
                    }
                }
                if next == arms.len() {
                    let values = merged.expect("a control join has at least one path");
                    if !ruby_restore_locals(context, &names, &values) {
                        return;
                    }
                } else {
                    if !ruby_restore_locals(context, &names, &incoming) {
                        return;
                    }
                    let arm = arms[next];
                    pending.push(Frame::Branch {
                        arms,
                        next: next + 1,
                        incoming,
                        merged,
                    });
                    if let Some(arm) = arm {
                        pending.push(Frame::Eval(arm));
                    }
                }
            }
        }
    }
}

struct RubyInstanceFields {
    owner: String,
    types: HashMap<Box<str>, Option<RubyReceiverType>>,
}

/// What a Sorbet signature type or a workspace RBS type proves about a
/// value: its class, and for an array its elements' class.
#[derive(PartialEq, Eq)]
struct RubySignatureType {
    receiver: RubyReceiverType,
    element: Option<RubyReceiverType>,
}

struct BoundedRubyLookupContext<'a, 'tree> {
    provider: &'a RubyDefinitionProvider<'a>,
    file: &'a ProjectFile,
    source: &'a str,
    root: Node<'tree>,
    scope: RubyScopeStack<()>,
    local_scopes: Vec<HashMap<Box<str>, Option<RubyReceiverType>>>,
    instance_fields: Option<RubyInstanceFields>,
    focus_start: usize,
    inference_depth: usize,
}

impl<'a, 'tree> BoundedRubyLookupContext<'a, 'tree> {
    fn new(
        provider: &'a RubyDefinitionProvider<'a>,
        file: &'a ProjectFile,
        source: &'a str,
        root: Node<'tree>,
        focus_start: usize,
    ) -> Self {
        Self {
            provider,
            file,
            source,
            root,
            scope: RubyScopeStack::default(),
            local_scopes: vec![HashMap::default()],
            instance_fields: None,
            focus_start,
            inference_depth: 0,
        }
    }

    fn build(
        provider: &'a RubyDefinitionProvider<'a>,
        file: &'a ProjectFile,
        source: &'a str,
        root: Node<'tree>,
        focus_start: usize,
    ) -> Self {
        let mut context = Self::new(provider, file, source, root, focus_start);
        context.walk_to_focus(root);
        context
    }

    fn walk_to_focus(&mut self, root: Node<'_>) {
        let mut stack = vec![BoundedRubyFrame::Enter(root)];
        let mut reached_focus = false;
        while let Some(frame) = stack.pop() {
            if reached_focus || !self.provider.scope_step() {
                break;
            }
            match frame {
                BoundedRubyFrame::Enter(node) => match self.enter(node) {
                    BoundedRubyWalkAction::Descend => {
                        stack.push(BoundedRubyFrame::NextChild { node, index: 0 });
                    }
                    BoundedRubyWalkAction::DescendWithExit => {
                        stack.push(BoundedRubyFrame::Exit);
                        stack.push(BoundedRubyFrame::NextChild { node, index: 0 });
                    }
                    BoundedRubyWalkAction::Skip => {
                        reached_focus = node.start_byte() >= self.focus_start;
                    }
                },
                BoundedRubyFrame::NextChild { node, index } => {
                    if index < node.named_child_count() {
                        stack.push(BoundedRubyFrame::NextChild {
                            node,
                            index: index + 1,
                        });
                        if let Some(child) = node.named_child(index) {
                            stack.push(BoundedRubyFrame::Enter(child));
                        }
                    }
                }
                BoundedRubyFrame::Exit => self.exit(),
            }
        }
    }

    fn enter(&mut self, node: Node<'_>) -> BoundedRubyWalkAction {
        if node.start_byte() >= self.focus_start {
            return BoundedRubyWalkAction::Skip;
        }
        if node.end_byte() <= self.focus_start {
            ruby_transfer_completed(self, node);
            return BoundedRubyWalkAction::Skip;
        }
        match node.kind() {
            "class" | "module" => {
                let owner = node
                    .child_by_field_name("name")
                    .and_then(|name| self.resolve_constant_owner(name));
                self.scope.enter_type(owner, ());
                return BoundedRubyWalkAction::DescendWithExit;
            }
            "method" | "singleton_method" => {
                self.scope.enter_method(node, ());
                self.local_scopes.push(HashMap::default());
                self.seed_parameter_shadows(node);
                self.seed_signature_parameters(node);
                return BoundedRubyWalkAction::DescendWithExit;
            }
            "singleton_class" => {
                self.scope.enter_singleton_class(());
                self.local_scopes.push(HashMap::default());
                return BoundedRubyWalkAction::DescendWithExit;
            }
            "block" | "do_block" => {
                let inherited = self.local_scopes.last().cloned().unwrap_or_default();
                self.local_scopes.push(inherited);
                self.seed_parameter_shadows(node);
                self.scope.enter_block();
                return BoundedRubyWalkAction::DescendWithExit;
            }
            "assignment" => self.seed_assignment(node),
            "for" => self.seed_for_loop(node),
            _ => {}
        }
        BoundedRubyWalkAction::Descend
    }

    fn exit(&mut self) {
        // A type body keeps the enclosing local bindings in this bounded
        // walk; every other scope pushed one.
        if !matches!(self.scope.exit(), RubyScopeFrame::Type { .. }) {
            self.local_scopes.pop();
        }
    }

    fn seed_parameter_shadows(&mut self, callable: Node<'_>) {
        let provider = self.provider;
        let layout =
            formal_parameter_slots_for_owner_bounded(Language::Ruby, callable, self.source, || {
                provider.scope_step()
            })
            .unwrap_or_default();
        let Some(locals) = self.local_scopes.last_mut() else {
            return;
        };
        for slot in layout.slots {
            for name in slot.names {
                locals.insert(name.into_boxed_str(), None);
            }
        }
    }

    fn seed_assignment(&mut self, node: Node<'_>) {
        let Some(left) = node.child_by_field_name("left") else {
            return;
        };
        if left.kind() != "identifier" {
            if self.provider.overlay.is_some() {
                ruby_invalidate_completed(self, node);
            }
            return;
        }
        let name = ruby_node_text(left, self.source);
        if name.is_empty() {
            return;
        }
        // Ruby introduces the LHS binding before evaluating its RHS.
        if let Some(locals) = self.local_scopes.last_mut() {
            locals.entry(name.into()).or_insert(None);
        }
        let value = node
            .child_by_field_name("right")
            .and_then(|right| self.expression_receiver_type(right));
        if let Some(locals) = self.local_scopes.last_mut() {
            locals.insert(name.into(), value);
        }
    }

    fn local_receiver_type(&self, name: &str) -> Option<RubyReceiverType> {
        self.local_scopes
            .last()
            .and_then(|locals| locals.get(name))
            .cloned()
            .flatten()
    }

    fn enclosing_receiver(&self) -> Option<RubyReceiverType> {
        ruby_enclosing_receiver(self.scope.lexical(), self.scope.method_mode())
    }

    fn constant_receiver_type(&self, node: Node<'_>) -> Option<RubyReceiverType> {
        self.resolve_constant_owner(node)
            .or_else(|| self.modeled_constant_owner(node))
            .map(|owner_fq_name| RubyReceiverType {
                owner_fq_name,
                mode: RubyReceiverMode::Class,
            })
    }

    fn modeled_constant_owner(&self, node: Node<'_>) -> Option<String> {
        let constants = RubyOverlayConstants::new(Some(self.provider.overlay?));
        let path = self.constant_name_path(node)?;
        if self.workspace_shadows_path(&path) {
            return None;
        }
        constants
            .unique_type(&path.segments.join("::"))
            .map(|owner| owner.qualified_name.clone())
    }

    /// A workspace declaration of any prefix can shadow an external path,
    /// even when the declaring file is not required by this file.
    fn workspace_shadows_path(&self, path: &RubyNamePath) -> bool {
        self.workspace_shadows_path_in(path, self.scope.lexical())
    }

    /// [`Self::workspace_shadows_path`] with an explicit lexical chain of
    /// `$`-joined owners, for a path written somewhere other than the walk's
    /// position.
    fn workspace_shadows_path_in(&self, path: &RubyNamePath, lexical_chain: &[String]) -> bool {
        for end in 1..=path.segments.len() {
            let relative = path.segments[..end].join("$");
            if !self.provider.fqn(&relative).is_empty() {
                return true;
            }
            if !path.absolute {
                for lexical in lexical_chain {
                    if !self
                        .provider
                        .fqn(&format!("{lexical}${relative}"))
                        .is_empty()
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// #12887: what a Sorbet signature type proves: the class it admits, and
    /// for `T::Array[E]` the class of its elements. Only types that name an
    /// external class qualify: `T::Hash[K, V]`, `T::Array[E]`, or a constant
    /// an activated model declares. A workspace class, a module, `T.nilable`
    /// or any other form types nothing. A declared type admits subclasses
    /// too; the model's `covers_overrides` claim is what answers for them.
    fn signature_type(&self, node: Node<'_>) -> Option<RubySignatureType> {
        let receiver = self.signature_class(node)?;
        let element = if receiver.owner_fq_name == "Array" && node.kind() == "element_reference" {
            ruby_type_arguments(node)
                .first()
                .and_then(|element| self.signature_class(*element))
        } else {
            None
        };
        Some(RubySignatureType { receiver, element })
    }

    /// The class one Sorbet type admits, without looking inside its type
    /// arguments.
    fn signature_class(&self, node: Node<'_>) -> Option<RubyReceiverType> {
        if !self.provider.scope_step() {
            return None;
        }
        let owner = match node.kind() {
            "element_reference" => {
                let path = self.constant_name_path(node.child_by_field_name("object")?)?;
                if self.workspace_shadows_path(&path) {
                    return None;
                }
                match (path.segments.as_slice(), ruby_type_arguments(node).len()) {
                    ([t, array], 1) if t == "T" && array == "Array" => "Array".to_owned(),
                    ([t, hash], 2) if t == "T" && hash == "Hash" => "Hash".to_owned(),
                    _ => return None,
                }
            }
            "constant" | "scope_resolution" => {
                let constants = RubyOverlayConstants::new(Some(self.provider.overlay?));
                let path = self.constant_name_path(node)?;
                if self.workspace_shadows_path(&path) {
                    return None;
                }
                let owner = constants.unique_type(&path.segments.join("::"))?;
                if owner.kind
                    != brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbolKind::Class
                {
                    return None;
                }
                owner.qualified_name.clone()
            }
            _ => return None,
        };
        Some(RubyReceiverType {
            owner_fq_name: owner,
            mode: RubyReceiverMode::Instance,
        })
    }

    /// The type declared for `method`'s required positional parameter
    /// `name`, when nothing in the method writes `name`. Such a parameter
    /// holds the caller's value at every read, which is what a declaration
    /// describes. Two sources declare parameter types: an inline Sorbet
    /// `sig { params(name: Type) }` directly before `method`, and the
    /// workspace's RBS signature files (#12967). When both declare the
    /// parameter, the type holds only if they agree; a disagreement means
    /// one claim is wrong.
    fn signature_parameter_type(&self, method: Node<'_>, name: &str) -> Option<RubySignatureType> {
        let parameters = method.child_by_field_name("parameters")?;
        let mut cursor = parameters.walk();
        if !parameters.named_children(&mut cursor).any(|parameter| {
            parameter.kind() == "identifier" && ruby_node_text(parameter, self.source) == name
        }) {
            return None;
        }
        let sorbet = self.sorbet_parameter_type(method, name);
        let rbs = self.rbs_parameter_type(method, name);
        if sorbet.is_none() && rbs.is_none() {
            return None;
        }
        if ruby_writes_local(self, method, name)? {
            return None;
        }
        match (sorbet, rbs) {
            (Some(declared), None) | (None, Some(declared)) => declared,
            (Some(sorbet), Some(rbs)) => sorbet.filter(|sorbet| Some(sorbet) == rbs.as_ref()),
            (None, None) => None,
        }
    }

    /// `Some` when an inline Sorbet signature declares the parameter `name`,
    /// holding the type when it is one the typer uses.
    fn sorbet_parameter_type(
        &self,
        method: Node<'_>,
        name: &str,
    ) -> Option<Option<RubySignatureType>> {
        let declared = ruby_sorbet_signature_params(method, self.source)?;
        if !self.signature_call_unshadowed(method) {
            return None;
        }
        let mut cursor = declared.walk();
        let value = declared.named_children(&mut cursor).find_map(|pair| {
            let key = pair.child_by_field_name("key")?;
            (pair.kind() == "pair"
                && key.kind() == "hash_key_symbol"
                && ruby_node_text(key, self.source) == name)
                .then(|| pair.child_by_field_name("value"))
                .flatten()
        })?;
        Some(self.signature_type(value))
    }

    /// `Some` when the workspace's RBS files declare `method` on its owner's
    /// side, holding the type of the parameter `name` when the declaration
    /// types it in a way the typer uses (#12967).
    ///
    /// Parameters match by position among the leading required positionals:
    /// Ruby binds those to the first arguments, so index i is the same slot
    /// on both sides, while RBS parameter names are documentary. Keywords and
    /// blocks do not shift positions. The method must have exactly one RBS
    /// overload, since the typer cannot select one per call, and both sides
    /// the same number of leading required positionals. A top-level method,
    /// a method in a block, and a method whose owner the walk did not
    /// resolve are not matched.
    fn rbs_parameter_type(
        &self,
        method: Node<'_>,
        name: &str,
    ) -> Option<Option<RubySignatureType>> {
        if !self.scope.method_in_resolved_type_body() {
            return None;
        }
        let receiver = self.enclosing_receiver()?;
        let singleton = match receiver.mode {
            RubyReceiverMode::Instance => false,
            RubyReceiverMode::Class => true,
            RubyReceiverMode::TopLevel => return None,
        };
        // `def other.name` defines on another object.
        if method.kind() == "singleton_method"
            && method
                .child_by_field_name("object")
                .is_none_or(|object| object.kind() != "self")
        {
            return None;
        }
        // `class << other` defines on another object, and `def self.m` in
        // `class << self` defines on the singleton class's own singleton.
        if let Some(singleton_class) =
            ruby_enclosing_scope_node(method).filter(|owner| owner.kind() == "singleton_class")
            && (method.kind() == "singleton_method"
                || singleton_class
                    .child_by_field_name("value")
                    .is_none_or(|value| value.kind() != "self"))
        {
            return None;
        }
        let member = ruby_node_text(method.child_by_field_name("name")?, self.source);
        let owner = receiver.owner_fq_name.replace('$', "::");
        let Some(answer) = self.provider.workspace_signature(&owner, member) else {
            // Out of budget: the declaration may exist, so it may disagree.
            return Some(None);
        };
        let declared = match answer.declaration(singleton) {
            RubySignatureDeclaration::None => return None,
            RubySignatureDeclaration::Ambiguous => return Some(None),
            RubySignatureDeclaration::One(declared) => declared,
        };
        if declared.overload_count != 1 {
            return Some(None);
        }
        let parameters = method.child_by_field_name("parameters");
        let mut cursor = parameters.map(|parameters| parameters.walk());
        let leading = parameters
            .zip(cursor.as_mut())
            .map(|(parameters, cursor)| {
                parameters
                    .named_children(cursor)
                    .filter(|parameter| parameter.kind() != "comment")
                    .take_while(|parameter| {
                        matches!(parameter.kind(), "identifier" | "destructured_parameter")
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if u32::try_from(leading.len()).ok() != Some(declared.leading_required) {
            return Some(None);
        }
        let Some(index) = leading.iter().position(|parameter| {
            parameter.kind() == "identifier" && ruby_node_text(*parameter, self.source) == name
        }) else {
            return Some(None);
        };
        Some(
            declared
                .positionals
                .get(index)
                .and_then(Option::as_ref)
                .and_then(|class| self.rbs_type(class, &declared.owner)),
        )
    }

    /// What an RBS class type proves, under the rules of
    /// [`Self::signature_type`]: only a class an activated model declares,
    /// and no workspace declaration may shadow the name, read relative to
    /// the RBS declaration's namespace. `Array[E]` also types its elements.
    fn rbs_type(&self, class: &RbsClassType, owner: &[Box<str>]) -> Option<RubySignatureType> {
        let lexical = (1..=owner.len())
            .map(|end| owner[..end].join("$"))
            .collect::<Vec<_>>();
        let receiver = self.rbs_class(&class.name, &lexical)?;
        let element = if receiver.owner_fq_name == "Array" && class.argument_count == 1 {
            class
                .element
                .as_ref()
                .and_then(|element| self.rbs_class(element, &lexical))
        } else {
            None
        };
        Some(RubySignatureType { receiver, element })
    }

    fn rbs_class(&self, name: &RbsTypeName, lexical: &[String]) -> Option<RubyReceiverType> {
        if !self.provider.scope_step() {
            return None;
        }
        let constants = RubyOverlayConstants::new(Some(self.provider.overlay?));
        let path = RubyNamePath {
            segments: name
                .segments
                .iter()
                .map(|segment| segment.to_string())
                .collect(),
            absolute: name.absolute,
        };
        if self.workspace_shadows_path_in(&path, lexical) {
            return None;
        }
        let written = path.segments.join("::");
        // RBS resolves a relative name in the enclosing namespaces first, so
        // a model class nested there would be the one named.
        if !path.absolute
            && lexical.iter().any(|namespace| {
                constants.publishes_type(&format!("{}::{written}", namespace.replace('$', "::")))
            })
        {
            return None;
        }
        let owner = constants.unique_type(&written)?;
        if owner.kind
            != brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelSymbolKind::Class
        {
            return None;
        }
        Some(RubyReceiverType {
            owner_fq_name: owner.qualified_name.clone(),
            mode: RubyReceiverMode::Instance,
        })
    }

    /// `sig` is an ordinary bare call in the body that declares `method`. It
    /// is Sorbet's only while the workspace declares no `sig`, and no
    /// `method_missing`, that the call could select instead, and the
    /// enclosing type bodies define no method dynamically (the guard the
    /// Kernel#system proof uses). A method in a `class << self` body is not
    /// followed.
    fn signature_call_unshadowed(&self, method: Node<'_>) -> bool {
        if method
            .parent()
            .and_then(|body| body.parent())
            .is_some_and(|owner| owner.kind() == "singleton_class")
            || ruby_has_dynamic_bare_dispatch(self.root, self.scope.lexical(), method, self.source)
        {
            return false;
        }
        let Some(receiver) = ruby_enclosing_receiver(self.scope.lexical(), None) else {
            return false;
        };
        ["sig", "method_missing"].into_iter().all(|member| {
            ruby_bare_method_candidates(self.provider, self, &receiver, member)
                .is_some_and(|candidates| candidates.is_empty())
        })
    }

    fn seed_signature_parameters(&mut self, method: Node<'_>) {
        let Some(parameters) = method.child_by_field_name("parameters") else {
            return;
        };
        let mut cursor = parameters.walk();
        let names = parameters
            .named_children(&mut cursor)
            .filter(|parameter| parameter.kind() == "identifier")
            .map(|parameter| ruby_node_text(parameter, self.source))
            .collect::<Vec<_>>();
        for name in names {
            if let Some(declared) = self.signature_parameter_type(method, name) {
                self.set_local(name, Some(declared.receiver));
            }
        }
    }

    /// #12887: `for name in collection` whose body holds the focus. Every
    /// local the loop writes is unknown at the loop head, since a later
    /// iteration can reach the focus after any of those writes. When the
    /// body never writes the loop variable, so `redo` cannot carry another
    /// value to the focus, the variable holds an element of the collection,
    /// which a Sorbet signature types when the collection is a
    /// signature-typed parameter.
    ///
    /// The element class assumes the collection's `each` yields its
    /// elements. An Array subclass can override `each`; Ruby lowering does
    /// not emit the iteration protocol call (an Unsupported gap at the loop
    /// head), so effects already take that assumption for every `for` loop.
    /// #12971 emits the call, after which this element type must also
    /// require that dispatch to close.
    fn seed_for_loop(&mut self, node: Node<'_>) {
        let (Some(pattern), Some(value), Some(body)) = (
            node.child_by_field_name("pattern"),
            node.child_by_field_name("value"),
            node.child_by_field_name("body"),
        ) else {
            return;
        };
        if body.start_byte() > self.focus_start {
            return;
        }
        let element = ruby_first_named_child(value)
            .filter(|collection| collection.kind() == "identifier")
            .and_then(|collection| {
                let name = ruby_node_text(collection, self.source);
                let method = ruby_parameter_owner(collection, name, self.source)?;
                self.signature_parameter_type(method, name)
            })
            .and_then(|collection| collection.element)
            .filter(|_| {
                pattern.kind() == "identifier"
                    && ruby_writes_local(self, body, ruby_node_text(pattern, self.source))
                        == Some(false)
            });
        if !ruby_invalidate_completed(self, node) {
            return;
        }
        if pattern.kind() == "identifier" {
            self.set_local(ruby_node_text(pattern, self.source), element);
        }
    }

    fn expression_receiver_type(&self, node: Node<'_>) -> Option<RubyReceiverType> {
        self.expression_receiver_type_at_depth(node, self.inference_depth)
    }

    fn expression_receiver_type_at_depth(
        &self,
        mut node: Node<'_>,
        depth: usize,
    ) -> Option<RubyReceiverType> {
        if depth >= 12 || !self.provider.scope_step() {
            return None;
        }
        if let Some(hypothesized) = ruby_hypothesized_receiver(self.file, self.source, node) {
            return Some(hypothesized);
        }
        while matches!(node.kind(), "parenthesized_statements") {
            if !self.provider.scope_step() {
                return None;
            }
            if node.named_child_count() != 1 {
                return None;
            }
            node = ruby_first_named_child(node)?;
        }
        match node.kind() {
            "string" | "string_content" => Some(RubyReceiverType {
                owner_fq_name: "String".to_owned(),
                mode: RubyReceiverMode::Instance,
            }),
            // Literals construct the core class itself, as Ruby type flow
            // seeds them; a workspace `Hash` or `Array` still shadows the
            // model where the caller checks the owner.
            "hash" => Some(RubyReceiverType {
                owner_fq_name: "Hash".to_owned(),
                mode: RubyReceiverMode::Instance,
            }),
            "array" => Some(RubyReceiverType {
                owner_fq_name: "Array".to_owned(),
                mode: RubyReceiverMode::Instance,
            }),
            "constant" | "scope_resolution" => self.constant_receiver_type(node),
            "self" => self.enclosing_receiver(),
            "identifier" => {
                let name = ruby_node_text(node, self.source);
                if self
                    .local_scopes
                    .last()
                    .is_some_and(|locals| locals.contains_key(name))
                {
                    self.local_receiver_type(name)
                } else {
                    let receiver = self.enclosing_receiver()?;
                    self.workspace_method_result(&receiver, name, depth + 1)
                }
            }
            "instance_variable" => {
                let fields = self.instance_fields.as_ref()?;
                let receiver = self.enclosing_receiver()?;
                if receiver.mode != RubyReceiverMode::Instance
                    || receiver.owner_fq_name != fields.owner
                {
                    return None;
                }
                fields
                    .types
                    .get(ruby_node_text(node, self.source))
                    .cloned()
                    .flatten()
            }
            "call" => self.call_result_receiver_type(node, depth + 1),
            _ => None,
        }
    }

    fn call_result_receiver_type(&self, call: Node<'_>, depth: usize) -> Option<RubyReceiverType> {
        if depth >= 12 || !self.provider.scope_step() || call.child_by_field_name("block").is_some()
        {
            return None;
        }
        let method = call.child_by_field_name("method")?;
        let method_name = ruby_node_text(method, self.source);
        if method_name.is_empty() || matches!(method_name, "send" | "public_send") {
            return None;
        }
        let receiver = match call.child_by_field_name("receiver") {
            Some(receiver) => self.expression_receiver_type_at_depth(receiver, depth + 1)?,
            None => self.enclosing_receiver()?,
        };
        let constants = RubyOverlayConstants::new(self.provider.overlay);
        if let Some(owner) = constants.unique_type(&receiver.owner_fq_name)
            && self.provider.fqn(&receiver.owner_fq_name).is_empty()
        {
            let member = constants.callable(
                &owner,
                method_name,
                &ruby_written_application(call, self.source)?,
                receiver.mode,
            )?;
            let result = constants.declared_result(&member)?;
            return Some(RubyReceiverType {
                owner_fq_name: result.qualified_name.clone(),
                mode: RubyReceiverMode::Instance,
            });
        }
        if method_name == "new" {
            return (receiver.mode == RubyReceiverMode::Class).then_some(RubyReceiverType {
                owner_fq_name: receiver.owner_fq_name,
                mode: RubyReceiverMode::Instance,
            });
        }
        self.workspace_method_result(&receiver, method_name, depth + 1)
    }

    fn workspace_method_result(
        &self,
        receiver: &RubyReceiverType,
        method_name: &str,
        depth: usize,
    ) -> Option<RubyReceiverType> {
        if depth >= 12 || !self.provider.scope_step() {
            return None;
        }
        let mut candidates =
            ruby_bounded_method_candidates(self.provider, self, receiver, method_name)?;
        candidates.retain(|unit| {
            unit.is_function()
                && self
                    .provider
                    .method_dispatch_mode(unit)
                    .is_some_and(|mode| ruby_dispatch_mode_matches(mode, receiver.mode))
        });
        sort_units(&mut candidates);
        candidates.dedup();
        let method = (candidates.len() == 1).then(|| candidates.remove(0))?;
        self.factory_method_return_receiver_type(&method, receiver, depth + 1)
    }

    fn factory_method_return_receiver_type(
        &self,
        method: &CodeUnit,
        invocation_receiver: &RubyReceiverType,
        depth: usize,
    ) -> Option<RubyReceiverType> {
        if depth >= 12 || method.source() != self.file || !self.provider.scope_step() {
            return None;
        }
        let owner = self.provider.parent(method)?;
        if owner.fq_name() != invocation_receiver.owner_fq_name {
            return None;
        }
        let ranges = self.provider.ranges(method);
        let range = (ranges.len() == 1).then(|| ranges[0])?;
        let method_node = self.method_node_for_range(&range)?;
        if method_node.has_error() {
            return None;
        }
        let body = method_node.child_by_field_name("body")?;
        let tail = self.tail_expression(method_node)?;
        // A tail value is not a return summary when another exit can bypass it.
        // Keep unsupported control-flow returns open instead of picking a branch.
        let mut pending = vec![body];
        while let Some(node) = pending.pop() {
            if !self.provider.scope_step() {
                return None;
            }
            if matches!(
                node.kind(),
                "method" | "singleton_method" | "class" | "module" | "lambda"
            ) {
                continue;
            }
            if matches!(
                node.kind(),
                "return" | "break" | "next" | "redo" | "retry" | "rescue" | "ensure"
            ) && !(node == tail && node.kind() == "return")
            {
                return None;
            }
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !self.provider.scope_step() {
                    return None;
                }
                pending.push(child);
            }
        }
        // Evaluate in the factory's lexical/local scope, never the caller's.
        let mut context = Self::new(
            self.provider,
            self.file,
            self.source,
            self.root,
            tail.start_byte(),
        );
        context.inference_depth = depth;
        context.walk_to_focus(self.root);
        if context
            .enclosing_receiver()
            .as_ref()
            .is_none_or(|receiver| {
                receiver.owner_fq_name != invocation_receiver.owner_fq_name
                    || receiver.mode != invocation_receiver.mode
            })
        {
            return None;
        }
        let mut expression = tail;
        if expression.kind() == "assignment" {
            let left = expression.child_by_field_name("left")?;
            if left.kind() != "identifier" {
                return None;
            }
            context.seed_assignment(expression);
            return context.local_receiver_type(ruby_node_text(left, self.source));
        } else if expression.kind() == "return" {
            let arguments = ruby_first_named_child(expression)?;
            expression = if arguments.kind() == "argument_list" {
                if arguments.named_child_count() != 1 {
                    return None;
                }
                ruby_first_named_child(arguments)?
            } else {
                arguments
            };
        }
        context.expression_receiver_type_at_depth(expression, depth + 1)
    }

    fn method_node_for_range(&self, range: &Range) -> Option<Node<'tree>> {
        let mut node = self.root;
        loop {
            if !self.provider.scope_step() {
                return None;
            }
            if range.start_byte == node.start_byte()
                && range.end_byte == node.end_byte()
                && matches!(node.kind(), "method" | "singleton_method")
            {
                return Some(node);
            }
            let mut next = None;
            for index in 0..node.named_child_count() {
                if !self.provider.scope_step() {
                    return None;
                }
                let child = node.named_child(index)?;
                if child.start_byte() <= range.start_byte && range.end_byte <= child.end_byte() {
                    next = Some(child);
                    break;
                }
            }
            node = next?;
        }
    }

    fn tail_expression(&self, method: Node<'tree>) -> Option<Node<'tree>> {
        let body = method.child_by_field_name("body")?;
        let mut tail = None;
        for index in 0..body.named_child_count() {
            if !self.provider.scope_step() {
                return None;
            }
            tail = body.named_child(index);
        }
        tail
    }

    fn resolve_constant_owner(&self, node: Node<'_>) -> Option<String> {
        let path = self.constant_name_path(node)?;
        if path.segments.is_empty() {
            return None;
        }
        let relative = path.segments.join("$");
        let mut candidates = Vec::new();
        if !path.absolute {
            candidates.extend(
                self.scope
                    .lexical()
                    .iter()
                    .rev()
                    .map(|owner| format!("{owner}${relative}")),
            );
        }
        candidates.push(relative);
        candidates.into_iter().find(|candidate| {
            self.provider
                .fqn(candidate)
                .into_iter()
                .any(|unit| unit.fq_name() == *candidate && (unit.is_class() || unit.is_module()))
        })
    }

    /// Interpret a Ruby constant path from tree-sitter fields while charging
    /// every visited path node to this bounded lookup. Ruby nests
    /// `scope_resolution` nodes to the left, so an explicit stack preserves
    /// source order without an unmetered recursive descent.
    fn constant_name_path(&self, node: Node<'_>) -> Option<RubyNamePath> {
        let mut stack = vec![node];
        let mut segments = Vec::new();
        let mut absolute = false;
        while let Some(current) = stack.pop() {
            if !self.provider.scope_step() {
                return None;
            }
            match current.kind() {
                "scope_resolution" => {
                    let name = current.child_by_field_name("name")?;
                    stack.push(name);
                    if let Some(scope) = current.child_by_field_name("scope") {
                        stack.push(scope);
                    } else {
                        absolute = true;
                    }
                }
                "constant" => {
                    let segment = ruby_node_text(current, self.source);
                    if segment.is_empty() {
                        return None;
                    }
                    segments.push(segment.to_string());
                }
                _ => return None,
            }
        }
        Some(RubyNamePath { segments, absolute })
    }
}

impl RubyCompletedLocals for BoundedRubyLookupContext<'_, '_> {
    fn step(&self) -> bool {
        self.provider.scope_step()
    }

    fn source(&self) -> &str {
        self.source
    }

    fn local(&self, name: &str) -> Option<RubyReceiverType> {
        self.local_receiver_type(name)
    }

    fn set_local(&mut self, name: &str, value: Option<RubyReceiverType>) {
        self.local_scopes
            .last_mut()
            .expect("Ruby lookup always has a local scope")
            .insert(name.into(), value);
    }

    fn assign(&mut self, node: Node<'_>) {
        self.seed_assignment(node);
    }
}

enum BoundedRubyFrame<'tree> {
    Enter(Node<'tree>),
    NextChild { node: Node<'tree>, index: usize },
    Exit,
}

enum BoundedRubyWalkAction {
    Descend,
    DescendWithExit,
    Skip,
}

fn ruby_smallest_named_node_covering_bounded<'tree>(
    provider: &RubyDefinitionProvider<'_>,
    node: Node<'tree>,
    start: usize,
    end: usize,
) -> Option<Node<'tree>> {
    if start > end || start < node.start_byte() || end > node.end_byte() {
        return None;
    }
    brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering_with_scope(
        node,
        start,
        end,
        || provider.scope_step(),
    )
}

fn ruby_first_named_child(node: Node<'_>) -> Option<Node<'_>> {
    brokk_bifrost_core::analyzer::structural::adapter_helpers::first_named_child(node)
}

/// The bracketed arguments of a generic type written as an element
/// reference, such as `K` and `V` in `T::Hash[K, V]`.
fn ruby_type_arguments(node: Node<'_>) -> Vec<Node<'_>> {
    let object = node.child_by_field_name("object");
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| Some(*child) != object)
        .collect()
}

/// The `params(...)` argument list of the inline Sorbet signature written as
/// the statement directly before `method`:
/// `sig { params(name: Type, ...).returns(Type) }` or `.void`, in brace or
/// `do` form, optionally with `override`, `overridable`, `final` or
/// `checked(:always)`. A receiver on `sig` is not this shape.
fn ruby_sorbet_signature_params<'tree>(method: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let mut previous = method.prev_named_sibling();
    while let Some(node) = previous
        && node.kind() == "comment"
    {
        previous = node.prev_named_sibling();
    }
    let sig = previous?;
    if sig.kind() != "call"
        || sig.has_error()
        || sig.child_by_field_name("receiver").is_some()
        || sig.child_by_field_name("arguments").is_some()
        || ruby_node_text(sig.child_by_field_name("method")?, source) != "sig"
    {
        return None;
    }
    let body = sig
        .child_by_field_name("block")?
        .child_by_field_name("body")?;
    if body.named_child_count() != 1 {
        return None;
    }
    // A declared signature is trusted as a contract the way a Python
    // parameter annotation is; Sorbet's runtime check covers only the outer
    // class anyway. A modifier that makes the contract advisory types
    // nothing: `checked(:never)`, `checked(:tests)` and `on_failure` let a
    // mismatched argument through by design, and `bind`, `type_parameters`
    // and `abstract` change what the declared types mean.
    let mut params = None;
    let mut current = Some(body.named_child(0)?);
    while let Some(call) = current {
        if call.kind() != "call" {
            return None;
        }
        let arguments = call.child_by_field_name("arguments");
        match ruby_node_text(call.child_by_field_name("method")?, source) {
            "params" if params.is_none() => params = Some(arguments?),
            "returns" | "void" | "override" | "overridable" | "final" => {}
            "checked"
                if arguments.is_some_and(|arguments| {
                    arguments.named_child_count() == 1
                        && arguments.named_child(0).is_some_and(|argument| {
                            argument.kind() == "simple_symbol"
                                && ruby_node_text(argument, source) == ":always"
                        })
                }) => {}
            _ => return None,
        }
        current = call.child_by_field_name("receiver");
    }
    params
}

/// Whether anything in `scope` (a method or a loop body), including its
/// blocks and lambdas, writes the local `name`. `None` when the scan ran out
/// of budget.
fn ruby_writes_local(
    context: &impl RubyCompletedLocals,
    scope: Node<'_>,
    name: &str,
) -> Option<bool> {
    let mut pending = vec![scope];
    while let Some(node) = pending.pop() {
        if !context.step() {
            return None;
        }
        if node != scope
            && matches!(
                node.kind(),
                "method" | "singleton_method" | "class" | "module" | "singleton_class"
            )
        {
            continue;
        }
        let writes =
            collect_local_write(context.source(), node, &mut RubyWriteBudget(context)).ok()?;
        if writes.activations().any(|(written, _)| written == name) {
            return Some(true);
        }
        push_named_children_reversed_as(node, &mut pending, |child| child);
    }
    Some(false)
}

/// The nearest class, module, singleton class, method or program node that
/// encloses `node`, through any intervening statements such as `if` or
/// `begin`.
fn ruby_enclosing_scope_node(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node.parent();
    while let Some(candidate) = current {
        if matches!(
            candidate.kind(),
            "class" | "module" | "singleton_class" | "method" | "singleton_method" | "program"
        ) {
            return Some(candidate);
        }
        current = candidate.parent();
    }
    None
}

/// The method whose parameter `name` the read `identifier` names: the nearest
/// enclosing method, when no block or lambda in between declares a parameter
/// of the same name.
fn ruby_parameter_owner<'tree>(
    identifier: Node<'tree>,
    name: &str,
    source: &str,
) -> Option<Node<'tree>> {
    let mut current = identifier.parent();
    while let Some(node) = current {
        match node.kind() {
            "method" | "singleton_method" => return Some(node),
            "class" | "module" | "singleton_class" | "program" => return None,
            "block" | "do_block" | "lambda" => {
                let mut declared = node
                    .child_by_field_name("parameters")
                    .into_iter()
                    .collect::<Vec<_>>();
                while let Some(parameter) = declared.pop() {
                    if parameter.kind() == "identifier" && ruby_node_text(parameter, source) == name
                    {
                        return None;
                    }
                    push_named_children_reversed_as(parameter, &mut declared, |child| child);
                }
            }
            _ => {}
        }
        current = node.parent();
    }
    None
}

pub(crate) fn resolve_ruby(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
) -> DefinitionLookupOutcome {
    let Some(ruby) = resolve_analyzer::<RubyAnalyzer>(analyzer) else {
        return no_definition("ruby_analyzer_unavailable", "Ruby analyzer is unavailable");
    };
    let Some(tree) = tree else {
        return no_definition("ruby_parse_failed", "Ruby source could not be parsed");
    };
    if !ruby.canonical_sources_ready() {
        return no_definition(
            "ruby_source_facts_unavailable",
            "Canonical Ruby source facts are unavailable",
        );
    }
    let root = tree.root_node();
    let Some(node) = smallest_named_node_covering(root, site.focus_start_byte, site.focus_end_byte)
    else {
        return no_definition(
            "no_indexed_definition",
            format!(
                "`{}` did not resolve to an indexed Ruby definition",
                site.text
            ),
        );
    };

    let bounded_definitions = AnalyzerDefinitionLookup::new(analyzer, Language::None);
    let definitions = |consume: &mut dyn FnMut(&dyn BoundedDefinitionLookup)| {
        consume(&bounded_definitions);
    };
    let scope = AnalyzerQueryScope::new(analyzer);
    let attribution =
        brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(analyzer);
    let semantic = RubySemanticIndex::build_for_lookup(
        RubyGraphSource {
            attribution: &attribution,
            token: scope.token(),
            index: analyzer,
            definitions: &definitions,
        },
        ruby,
    );
    // A partial closure still resolves what the indexed files declare. The
    // unindexed require target it stopped at is on the request's read
    // completion, so the answer is reported incomplete and names that file.
    let Some(RubyRequireClosure {
        files: visible_files,
        ..
    }) = semantic.visible_files_from(file)
    else {
        return no_definition(
            "ruby_source_facts_unavailable",
            "Canonical Ruby load closure is unavailable",
        );
    };
    let context = RubyLookupContext::build(
        &semantic,
        file,
        source,
        &visible_files,
        root,
        site.focus_start_byte,
    );

    match ruby_reference_node(node, source) {
        Some(RubyReferenceNode::Constant(constant)) => {
            if ruby_is_declaration_constant(constant) {
                return no_definition(
                    "declaration_or_import_site",
                    format!("`{}` is not a Ruby reference site", site.text),
                );
            }
            ruby_constant_outcome(&semantic, file, &visible_files, &context, constant, source)
        }
        Some(RubyReferenceNode::AutoloadSymbol(symbol)) => {
            ruby_autoload_symbol_outcome(&semantic, file, &visible_files, &context, symbol, source)
        }
        Some(RubyReferenceNode::Method { call, method }) => ruby_method_outcome(
            support,
            &semantic,
            &visible_files,
            &context,
            call,
            method,
            source,
        ),
        Some(RubyReferenceNode::Identifier(identifier)) => {
            if ruby_is_declaration_identifier(identifier) {
                return no_definition(
                    "declaration_or_import_site",
                    format!("`{}` is not a Ruby reference site", site.text),
                );
            }
            if context
                .locals
                .is_shadowed(ruby_node_text(identifier, source))
            {
                return no_definition(
                    "local_variable_reference",
                    format!("`{}` is a local Ruby value", site.text),
                );
            }
            ruby_method_outcome(
                support,
                &semantic,
                &visible_files,
                &context,
                None,
                identifier,
                source,
            )
        }
        Some(RubyReferenceNode::Variable(variable)) => {
            ruby_field_outcome(analyzer, support, &semantic, &context, variable, source)
        }
        None => no_definition(
            "unsupported_ruby_reference_shape",
            format!(
                "`{}` is a Ruby `{}` reference shape that get_definition does not resolve yet",
                site.text,
                node.kind()
            ),
        ),
    }
}

enum RubyReferenceNode<'tree> {
    Constant(Node<'tree>),
    AutoloadSymbol(Node<'tree>),
    Method {
        call: Option<Node<'tree>>,
        method: Node<'tree>,
    },
    Identifier(Node<'tree>),
    Variable(Node<'tree>),
}

fn ruby_reference_node<'tree>(node: Node<'tree>, source: &str) -> Option<RubyReferenceNode<'tree>> {
    match node.kind() {
        "constant" => Some(RubyReferenceNode::Constant(ruby_focused_constant_path(
            node,
        ))),
        "simple_symbol"
            if brokk_bifrost_ruby::imports::is_ruby_autoload_symbol_argument(node, source) =>
        {
            Some(RubyReferenceNode::AutoloadSymbol(node))
        }
        "scope_resolution" => Some(RubyReferenceNode::Constant(node)),
        "instance_variable" | "class_variable" => Some(RubyReferenceNode::Variable(node)),
        "identifier" => {
            if ruby_is_call_method_identifier(node) {
                return Some(RubyReferenceNode::Method {
                    call: node.parent(),
                    method: node,
                });
            }
            Some(RubyReferenceNode::Identifier(node))
        }
        "call" | "element_reference" => {
            ruby_callee_token(node).map(|method| RubyReferenceNode::Method {
                call: Some(node),
                method,
            })
        }
        _ => {
            let parent = node.parent()?;
            match parent.kind() {
                "call" if parent.child_by_field_name("method") == Some(node) => {
                    Some(RubyReferenceNode::Method {
                        call: Some(parent),
                        method: node,
                    })
                }
                _ => None,
            }
        }
    }
}

/// Resolve a constant path *up to and including* the focused segment: clicking
/// `Foo` in `Foo::Bar::Baz` targets `Foo`, `Bar` targets `Foo::Bar`, and `Baz`
/// targets the whole path. tree-sitter nests `scope_resolution` to the left, so a
/// segment's enclosing path is its parent `scope_resolution` exactly when the
/// segment is that node's terminal `name` (a left `scope` segment resolves to just
/// the constant). This also covers assignment-LHS chains, whose leftmost scope
/// segment naturally resolves to itself.
fn ruby_focused_constant_path(node: Node<'_>) -> Node<'_> {
    if let Some(parent) = node.parent()
        && parent.kind() == "scope_resolution"
        && parent.child_by_field_name("name") == Some(node)
    {
        parent
    } else {
        node
    }
}

fn ruby_constant_outcome(
    semantic: &RubySemanticIndex<
        '_,
        brokk_bifrost_analysis::analyzer::workspace_authority::AnalyzerMemoAttribution<'_>,
    >,
    file: &ProjectFile,
    visible_files: &HashSet<ProjectFile>,
    context: &RubyLookupContext,
    node: Node<'_>,
    source: &str,
) -> DefinitionLookupOutcome {
    let raw = ruby_node_text(node, source);
    if let Some(unit) =
        semantic.resolve_constant(file, visible_files, context.scope.lexical(), node, source)
    {
        return candidates_outcome(vec![unit]);
    }
    // `ruby_constant_path_leaves_the_workspace` fuses the qualified-path shape
    // with the workspace-declaration check, so its negation is the
    // workspace-internal gate.
    gated_boundary(
        || !ruby_constant_path_leaves_the_workspace(semantic, context, node, source),
        format!("`{raw}` appears to cross a Ruby gem boundary not indexed in this workspace"),
        UnindexedClaim::external_boundary(raw, ClaimSubjectRole::Any),
        "no_indexed_definition",
        format!("`{raw}` did not resolve to an indexed Ruby definition"),
    )
}

/// Whether an unresolved constant reference routes out of the workspace.
///
/// Only an explicitly qualified path whose owner is itself written as constants
/// (`Widget::Config`) can say so, which is the same candidate shape Ruby's
/// proof-gated diagnostics judge. Ruby's top-level constant surface includes the
/// core library, everything `Object` inherits, and whatever every loaded gem
/// defined as a side effect, none of which Bifrost publishes, so a bare constant
/// that misses proves nothing about where the name lives (#1624). An owner that
/// is an arbitrary expression (`registry.current::Config`) names its namespace
/// only while the program runs, so nothing static can place it either.
///
/// The owner is then checked against the workspace's own declarations
/// regardless of which files this one can reach. That is the #1089
/// workspace-namespace gate: a project file may declare `Widget` without this
/// file requiring it, and an unreached workspace declaration is a plain miss,
/// never a route out of the workspace.
fn ruby_constant_path_leaves_the_workspace(
    semantic: &RubySemanticIndex<
        '_,
        brokk_bifrost_analysis::analyzer::workspace_authority::AnalyzerMemoAttribution<'_>,
    >,
    context: &RubyLookupContext<'_, '_>,
    node: Node<'_>,
    source: &str,
) -> bool {
    let Some(owner) = node
        .child_by_field_name("scope")
        .filter(|owner| matches!(owner.kind(), "constant" | "scope_resolution"))
    else {
        return false;
    };
    !semantic.declares_constant_anywhere(context.scope.lexical(), owner, source)
}

fn ruby_autoload_symbol_outcome(
    semantic: &RubySemanticIndex<
        '_,
        brokk_bifrost_analysis::analyzer::workspace_authority::AnalyzerMemoAttribution<'_>,
    >,
    file: &ProjectFile,
    visible_files: &HashSet<ProjectFile>,
    context: &RubyLookupContext,
    node: Node<'_>,
    source: &str,
) -> DefinitionLookupOutcome {
    let raw = ruby_node_text(node, source);
    let Some(name) = brokk_bifrost_ruby::imports::ruby_symbol_name(node, source) else {
        return no_definition(
            "unsupported_ruby_reference_shape",
            format!("`{raw}` is not a Ruby autoload constant symbol"),
        );
    };
    let Some(unit) =
        semantic.resolve_constant_name(file, visible_files, context.scope.lexical(), &name)
    else {
        return no_definition(
            "no_indexed_definition",
            format!("`{raw}` did not resolve to an indexed Ruby definition"),
        );
    };
    candidates_outcome(vec![unit])
}

fn ruby_field_outcome(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    semantic: &RubySemanticIndex<
        '_,
        brokk_bifrost_analysis::analyzer::workspace_authority::AnalyzerMemoAttribution<'_>,
    >,
    context: &RubyLookupContext,
    node: Node<'_>,
    source: &str,
) -> DefinitionLookupOutcome {
    let raw = ruby_node_text(node, source);
    let Some((owner, scope)) = ruby_field_reference_owner_and_scope(
        context.scope.lexical(),
        context.scope.method_mode(),
        node,
    ) else {
        return no_definition(
            "unsupported_ruby_receiver",
            format!("receiver for Ruby field `{raw}` is not resolved"),
        );
    };

    let owners: Vec<String> = match scope {
        RubyFieldScope::ClassVariable => std::iter::once(owner.clone())
            .chain(semantic.forward_ancestor_lookup_order(
                support,
                &context.visible_files.iter().cloned().collect::<Vec<_>>(),
                &owner,
            ))
            .collect(),
        RubyFieldScope::Instance | RubyFieldScope::SingletonClass => vec![owner],
    };

    let mut candidates = Vec::new();
    for owner in owners {
        let segments: Vec<String> = owner
            // fqname-M4: `owner` is a `&str` owner name from an import/reference chain, not a CodeUnit; ruby joins its whole type chain with `$`
            .split('$')
            .filter(|segment| !segment.is_empty())
            .map(str::to_string)
            .collect();
        if let Some(fqn) = ruby_field_short_name(&segments, node, source, scope) {
            candidates.extend(support.fqn(&fqn));
        }
    }
    candidates.retain(|unit| {
        unit.is_field()
            && unit.identifier() == raw
            && context.visible_files.contains(unit.source())
            && ruby_field_target_from_code_unit(unit).is_some_and(|target| target.scope == scope)
    });
    sort_units(&mut candidates);
    candidates.dedup();

    if candidates
        .iter()
        .any(|candidate| ruby_is_indexed_field_declaration_site(analyzer, candidate, node))
    {
        return no_definition(
            "declaration_or_import_site",
            format!("`{raw}` is not a Ruby reference site"),
        );
    }

    if candidates.is_empty() {
        return no_definition(
            "no_indexed_definition",
            format!("Ruby field `{raw}` did not resolve to an indexed definition"),
        );
    }
    candidates_outcome(candidates)
}

fn ruby_is_indexed_field_declaration_site(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    node: Node<'_>,
) -> bool {
    if !ruby_is_plain_assignment_left_variable(node) {
        return false;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    analyzer
        .ranges(target)
        .iter()
        .any(|range| range.start_byte == parent.start_byte() && range.end_byte == parent.end_byte())
}

fn ruby_method_outcome(
    support: &dyn BoundedDefinitionLookup,
    semantic: &RubySemanticIndex<
        '_,
        brokk_bifrost_analysis::analyzer::workspace_authority::AnalyzerMemoAttribution<'_>,
    >,
    visible_files: &HashSet<ProjectFile>,
    context: &RubyLookupContext,
    call: Option<Node<'_>>,
    method: Node<'_>,
    source: &str,
) -> DefinitionLookupOutcome {
    if call.is_some_and(|call| ruby_is_dynamic_dispatch(call, source)) {
        return no_definition(
            "unsupported_ruby_dynamic_dispatch",
            "Ruby dynamic dispatch is not resolved by get_definition",
        );
    }

    let member = ruby_called_member(call, method, source);
    let member = member.as_str();
    if member.is_empty() {
        return no_definition("no_reference_text", "Ruby method reference is blank");
    }

    let receiver_node = call.and_then(ruby_call_receiver);
    let receiver = match receiver_node {
        Some(receiver) => context.receiver_type(receiver),
        None => context.enclosing_receiver(),
    };
    let Some(receiver) = receiver else {
        return ruby_unresolved_receiver_outcome(semantic, context, receiver_node, member, source);
    };

    let bare = receiver_node.is_none();
    // The traced entry points report where the winning group was found
    // (#1477). An untraced lookup takes the plain ones and records nothing.
    let mut find = None;
    let mut candidates = match (bare, trace::recording()) {
        (true, true) => semantic.resolve_bare_method_candidates_traced(
            support,
            visible_files,
            &receiver,
            member,
            &mut find,
        ),
        (true, false) => {
            semantic.resolve_bare_method_candidates(support, visible_files, &receiver, member)
        }
        (false, true) => semantic.resolve_method_candidates_traced(
            support,
            visible_files,
            &receiver,
            member,
            &mut find,
        ),
        (false, false) => {
            semantic.resolve_method_candidates(support, visible_files, &receiver, member)
        }
    };
    if candidates.is_empty() {
        candidates = ruby_default_constructor_candidates(
            support,
            semantic,
            visible_files,
            &receiver,
            member,
        );
    }

    if candidates.is_empty() {
        return no_definition(
            "no_indexed_definition",
            format!("Ruby method `{member}` did not resolve to an indexed definition"),
        );
    }
    if let Some(find) = find {
        ruby_stage_member_attribution(
            semantic,
            support,
            visible_files,
            &receiver,
            &find,
            &candidates,
        );
    }
    candidates_outcome(candidates)
}

/// A method call whose receiver is written as a constant path names its owner
/// as a class or module (`ENV.fetch`, `Widget::Config.fetch`). When workspace
/// receiver typing answered nothing above, the receiver path is not one of the
/// workspace's declarations; this helper decides whether the call's owner is
/// nevertheless a workspace name.
///
/// [`RubySemanticIndex::declares_constant_anywhere`] is the same
/// visibility-blind workspace gate the constant-reference boundary uses
/// (#1089): a project file that declares the path without being required still
/// makes this a workspace-internal miss, and the report stays
/// `unsupported_ruby_receiver`. Only once no workspace file declares the path
/// does the written constant become the structured fact that places the
/// method's owner outside the indexed workspace (#3466). The published
/// identity is the call's own `<receiver>.<member>` spelling -- the same one
/// `call_bindings` reports for the call site.
fn ruby_unresolved_receiver_outcome(
    semantic: &RubySemanticIndex<
        '_,
        brokk_bifrost_analysis::analyzer::workspace_authority::AnalyzerMemoAttribution<'_>,
    >,
    context: &RubyLookupContext<'_, '_>,
    receiver: Option<Node<'_>>,
    member: &str,
    source: &str,
) -> DefinitionLookupOutcome {
    let unresolved = || {
        no_definition(
            "unsupported_ruby_receiver",
            format!("receiver for Ruby method `{member}` is not resolved"),
        )
    };
    let Some(receiver) =
        receiver.filter(|receiver| matches!(receiver.kind(), "constant" | "scope_resolution"))
    else {
        return unresolved();
    };
    if semantic.declares_constant_anywhere(context.scope.lexical(), receiver, source) {
        return unresolved();
    }
    let receiver_text = ruby_node_text(receiver, source);
    if receiver_text.is_empty() {
        return unresolved();
    }
    let reference = format!("{receiver_text}.{member}");
    trace::record_named_boundary(reference.clone());
    // gated upstream: `declares_constant_anywhere` answered the workspace
    // half above, over every file, before this boundary is published.
    boundary_unchecked(
        format!(
            "`{reference}` is a member of `{receiver_text}`, a Ruby class or module declared outside the indexed workspace"
        ),
        UnindexedClaim::external_boundary(receiver_text, ClaimSubjectRole::Any),
    )
}

/// Bind external constant and constructed-instance receivers to the activated
/// declaration model. The bounded AST context propagates constructor results
/// through local assignments; workspace declarations always take precedence.
pub(crate) fn exact_ruby_external_call(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    site: &ResolvedReferenceSite,
    cancellation: Option<&CancellationToken>,
) -> Option<(ExactExternalCallProof, ResolverOwnedExternalCalleeIdentity)> {
    let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), cancellation);
    let proof = exact_ruby_external_call_in_session(
        analyzer,
        file,
        source,
        tree,
        site,
        &session,
        cancellation,
    );
    // The proof cannot carry a verdict; the session's joins the current
    // captures, where its ambient marks went.
    analyzer.join_reuse_verdict(
        brokk_bifrost_analysis::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(
            &session,
        ),
    );
    proof
}

fn exact_ruby_external_call_in_session(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    site: &ResolvedReferenceSite,
    session: &ResolutionSession,
    cancellation: Option<&CancellationToken>,
) -> Option<(ExactExternalCallProof, ResolverOwnedExternalCalleeIdentity)> {
    let ruby = resolve_analyzer::<RubyAnalyzer>(analyzer)?;
    let overlay = analyzer.semantic_model_overlay_read().published();
    let mut provider = RubyDefinitionProvider::new(ruby, session);
    provider.overlay = overlay.as_deref();
    let root = tree.root_node();
    let callee = ruby_smallest_named_node_covering_bounded(
        &provider,
        root,
        site.focus_start_byte,
        site.focus_end_byte,
    )?;
    if !matches!(callee.kind(), "identifier" | "element_reference") {
        return None;
    }
    let call = ruby_call_for_focus(callee)?;
    if call
        .child_by_field_name("method")
        .is_some_and(|method| ruby_is_dynamic_dispatch_method(method, source))
    {
        return None;
    }
    let context =
        BoundedRubyLookupContext::build(&provider, file, source, root, site.focus_start_byte);
    let receiver_node = ruby_call_receiver(call);
    let member_name = ruby_called_member(Some(call), ruby_callee_token(call)?, source);
    let member_name = member_name.as_str();
    let application = ruby_written_application(call, source)?;
    let parameter_count = ruby_written_arity(&application)?;

    if receiver_node.is_none() && member_name == "system" {
        if !ruby_bare_core_method_is_proven(&provider, &context, call, source) {
            return None;
        }
        // A singleton self may see a singleton method as well as Kernel's
        // instance method; this fallback does not prove their lookup order.
        if context.enclosing_receiver()?.mode == RubyReceiverMode::Class {
            return None;
        }
        let constants = RubyOverlayConstants::new(overlay.as_deref());
        let owner = ruby_unshadowed_external_type(ruby, session, constants, "Kernel")?;
        let member =
            constants.callable(&owner, "system", &application, RubyReceiverMode::Instance)?;
        let proof = ExactExternalCallProof::for_ruby_unshadowed_external(
            &owner.qualified_name,
            &member.name,
            parameter_count,
            false,
        );
        let identity = ResolverOwnedExternalCalleeIdentity::new(
            Language::Ruby,
            owner.qualified_name.clone(),
            member.name.clone(),
        )
        .with_ruby_member_domain(false);
        return match session.finish((proof, identity)) {
            BoundedResolution::Complete { value, .. } => Some(value),
            _ => None,
        };
    }

    let receiver_node = receiver_node?;
    let receiver = context
        .expression_receiver_type(receiver_node)
        .or_else(|| {
            let types = context.infer_instance_fields();
            if !types.values().any(Option::is_some) {
                return None;
            }
            let owner = context.enclosing_receiver()?.owner_fq_name;
            // Replay local assignments with the class postcondition available, so
            // aliases of an instance field retain the same declared model type.
            // Ordinary build() remains field-free, including census RHS contexts.
            let mut seeded =
                BoundedRubyLookupContext::new(&provider, file, source, root, site.focus_start_byte);
            seeded.instance_fields = Some(RubyInstanceFields { owner, types });
            seeded.walk_to_focus(root);
            seeded.expression_receiver_type(receiver_node)
        })?;
    if !provider.fqn(&receiver.owner_fq_name).is_empty() {
        return None;
    }
    let constants = RubyOverlayConstants::new(overlay.as_deref());
    // The declared result can name a different class from the constructor's
    // owner, so check this result identity independently.
    let owner = ruby_unshadowed_external_type(ruby, session, constants, &receiver.owner_fq_name)?;
    let member = constants.callable(&owner, member_name, &application, receiver.mode)?;
    // #9336: the model answers for the singleton method only while the
    // workspace leaves it alone. The caller's file carries the #3494
    // method-table rules, including refinements active at the call. The
    // workspace declares nothing for an external constant, so a rewrite can
    // also sit in any other file; the memoized workspace scan reads those.
    if receiver.mode == RubyReceiverMode::Class
        && (!ruby_caller_file_keeps_method_table(&provider, file, root, call, source, member_name)
            || !ruby.external_singleton_mutation_free(&owner.qualified_name, member_name, &|| {
                cancellation.is_none_or(|cancellation| !cancellation.is_cancelled())
            }))
    {
        return None;
    }
    let proof = ExactExternalCallProof::for_ruby_unshadowed_external(
        &owner.qualified_name,
        &member.name,
        parameter_count,
        receiver.mode == RubyReceiverMode::Class,
    );
    let identity = ResolverOwnedExternalCalleeIdentity::new(
        Language::Ruby,
        owner.qualified_name.clone(),
        member.name.clone(),
    )
    .with_ruby_member_domain(receiver.mode == RubyReceiverMode::Class);
    match session.finish((proof, identity)) {
        BoundedResolution::Complete { value, .. } => Some(value),
        _ => None,
    }
}

/// Bare Ruby calls use the enclosing receiver and can fall through to Kernel.
/// The fallback is deliberately narrower than the ordinary method resolver:
/// unknown class ancestry, workspace dynamic hooks, or a lexical refinement
/// means that `system` may select something other than Kernel#system.
fn ruby_bare_core_method_is_proven(
    provider: &RubyDefinitionProvider<'_>,
    context: &BoundedRubyLookupContext<'_, '_>,
    call: Node<'_>,
    source: &str,
) -> bool {
    if ruby_has_active_refinement(context.root, call, source)
        || ruby_has_dynamic_bare_dispatch(context.root, context.scope.lexical(), call, source)
        || ruby_has_unknown_receiver_ancestry(provider, context, call, source)
    {
        return false;
    }
    let Some(receiver) = context.enclosing_receiver() else {
        return false;
    };
    let Some(system_candidates) =
        ruby_bare_method_candidates(provider, context, &receiver, "system")
    else {
        return false;
    };
    if !system_candidates.is_empty() {
        return false;
    }
    let Some(method_missing_candidates) =
        ruby_bare_method_candidates(provider, context, &receiver, "method_missing")
    else {
        return false;
    };
    method_missing_candidates.is_empty()
}

fn ruby_bare_method_candidates(
    provider: &RubyDefinitionProvider<'_>,
    context: &BoundedRubyLookupContext<'_, '_>,
    receiver: &RubyReceiverType,
    member: &str,
) -> Option<Vec<CodeUnit>> {
    let mut candidates = ruby_bounded_method_candidates(provider, context, receiver, member)?;
    if receiver.mode != RubyReceiverMode::TopLevel {
        return Some(candidates);
    }

    // The normal Ruby graph keeps a top-level bare call separate from the
    // Object/Kernel ancestry. A workspace can still reopen either owner and
    // change the implicit-self lookup, so inspect those structured owners
    // before accepting the builtin fall-through.
    let object = RubyReceiverType {
        owner_fq_name: "Object".to_owned(),
        mode: RubyReceiverMode::Instance,
    };
    let object_candidates = ruby_bounded_method_candidates(provider, context, &object, member)?;
    candidates.extend(object_candidates);
    for owner in ["BasicObject", "Kernel"] {
        candidates.extend(
            provider
                .members_for_owner_name(owner, member)
                .into_iter()
                .filter(|unit| {
                    unit.is_function()
                        && matches!(
                            provider.method_dispatch_mode(unit),
                            Some(
                                RubyMethodDispatchMode::Instance
                                    | RubyMethodDispatchMode::ModuleFunction
                            )
                        )
                }),
        );
    }
    sort_units(&mut candidates);
    candidates.dedup();
    Some(candidates)
}

fn ruby_has_active_refinement(root: Node<'_>, call: Node<'_>, source: &str) -> bool {
    let mut ancestor = call;
    while let Some(parent) = ancestor.parent() {
        if parent.kind() == "call"
            && parent
                .child_by_field_name("method")
                .is_some_and(|method| ruby_node_text(method, source) == "refine")
        {
            return true;
        }
        ancestor = parent;
    }

    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if node.start_byte() >= call.start_byte() {
            continue;
        }
        if node.kind() == "call"
            && node.end_byte() <= call.start_byte()
            && node
                .child_by_field_name("method")
                .is_some_and(|method| ruby_node_text(method, source) == "using")
        {
            return true;
        }
        push_named_children_reversed(node, &mut pending);
    }
    false
}

fn ruby_has_dynamic_bare_dispatch(
    root: Node<'_>,
    lexical_stack: &[String],
    call: Node<'_>,
    source: &str,
) -> bool {
    let mut enclosing_types = Vec::new();
    let mut ancestor = call;
    while let Some(parent) = ancestor.parent() {
        if matches!(parent.kind(), "class" | "module" | "singleton_class") {
            enclosing_types.push(parent);
        }
        ancestor = parent;
    }
    if enclosing_types.is_empty() && lexical_stack.is_empty() {
        return ruby_type_contains_dynamic_dispatch(root, source);
    }
    enclosing_types
        .into_iter()
        .any(|owner| ruby_type_contains_dynamic_dispatch(owner, source))
}

fn ruby_type_contains_dynamic_dispatch(root: Node<'_>, source: &str) -> bool {
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if node != root && matches!(node.kind(), "class" | "module" | "singleton_class") {
            continue;
        }
        if matches!(node.kind(), "method" | "singleton_method")
            && node
                .child_by_field_name("name")
                .is_some_and(|name| ruby_node_text(name, source) == "method_missing")
        {
            return true;
        }
        if node.kind() == "call"
            && node.child_by_field_name("method").is_some_and(|method| {
                matches!(
                    ruby_node_text(method, source),
                    "define_method" | "define_singleton_method"
                )
            })
        {
            return true;
        }
        push_named_children_reversed(node, &mut pending);
    }
    false
}

fn ruby_has_unknown_receiver_ancestry(
    provider: &RubyDefinitionProvider<'_>,
    context: &BoundedRubyLookupContext<'_, '_>,
    call: Node<'_>,
    source: &str,
) -> bool {
    let mut enclosing_types = Vec::new();
    let mut ancestor = call;
    while let Some(parent) = ancestor.parent() {
        if parent.kind() == "class" {
            enclosing_types.push(parent);
        }
        ancestor = parent;
    }
    for owner in enclosing_types {
        if owner.kind() == "singleton_class" {
            return true;
        }
        let Some(owner_name) = owner
            .child_by_field_name("name")
            .and_then(|name| context.resolve_constant_owner(name))
        else {
            return true;
        };
        if ruby_owner_ancestry_is_unknown(provider, context.file, &owner_name) {
            return true;
        }
        if let Some(superclass) = owner.child_by_field_name("superclass")
            && !ruby_known_core_ancestor(superclass, context)
            && context.resolve_constant_owner(superclass).is_none()
        {
            return true;
        }
        let mut pending = vec![owner];
        while let Some(node) = pending.pop() {
            if node != owner && matches!(node.kind(), "class" | "module" | "singleton_class") {
                continue;
            }
            if node.kind() == "call"
                && node.child_by_field_name("method").is_some_and(|method| {
                    matches!(
                        ruby_node_text(method, source),
                        "include" | "prepend" | "extend"
                    )
                })
            {
                let Some(arguments) = node.child_by_field_name("arguments") else {
                    return true;
                };
                let Some(argument) = arguments.named_child(0) else {
                    return true;
                };
                if context.resolve_constant_owner(argument).is_none() {
                    return true;
                }
            }
            push_named_children_reversed(node, &mut pending);
        }
    }
    false
}

fn ruby_owner_ancestry_is_unknown(
    provider: &RubyDefinitionProvider<'_>,
    file: &ProjectFile,
    owner: &str,
) -> bool {
    ruby_closed_ancestry(provider, file, owner).is_none()
}

/// The workspace declarations of `owner` and of every ancestor it can reach
/// through a superclass, `include`, `prepend` or `extend`, when each of them is
/// declared exactly once and every written ancestor resolves. `None` means some
/// part of the method-resolution order is unknown: an unresolved or core
/// superclass other than the few Ruby always supplies, an unresolved mixin, or
/// an owner the workspace declares more than once (a reopened class).
///
/// Mixins bind per owner, from the declaring owner's own declarations and the
/// files `file` can see, by lexical constant lookup alone (#20160). The
/// analyzer's workspace mixin graph would answer the same question by
/// hydrating every Ruby file, which a warm per-call query must not do (#677).
fn ruby_closed_ancestry(
    provider: &RubyDefinitionProvider<'_>,
    file: &ProjectFile,
    owner: &str,
) -> Option<Vec<CodeUnit>> {
    let bounded_definitions = AnalyzerDefinitionLookup::new(provider.ruby, Language::Ruby);
    let definitions = |consume: &mut dyn FnMut(&dyn BoundedDefinitionLookup)| {
        consume(&bounded_definitions);
    };
    let scope = AnalyzerQueryScope::new(provider.ruby);
    let attribution =
        brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(provider.ruby);
    let semantic = RubySemanticIndex::build_for_lookup(
        RubyGraphSource {
            attribution: &attribution,
            token: scope.token(),
            index: provider.ruby,
            definitions: &definitions,
        },
        provider.ruby,
    );
    let mut visible_files = provider.visible_files_from(&semantic, file)?;
    let mut pending = vec![owner.to_owned()];
    let mut visited = HashSet::default();
    let mut ancestry = Vec::new();
    while let Some(owner) = pending.pop() {
        if !provider.scope_step() {
            return None;
        }
        if !visited.insert(owner.clone()) {
            continue;
        }
        let mut declarations = provider
            .fqn(&owner)
            .into_iter()
            .filter(|unit| unit.is_class() || unit.is_module())
            .collect::<Vec<_>>();
        sort_units(&mut declarations);
        declarations.dedup();
        let [declaration] = declarations.as_slice() else {
            return None;
        };
        ancestry.push(declaration.clone());
        // An ancestor written in the owner's own body is visible from it even
        // when the caller's load closure does not name the owner's file.
        visible_files.insert(declaration.source().clone());
        let visible = visible_files.iter().cloned().collect::<Vec<_>>();
        // A class reopened in one file keeps each block's superclass clause.
        // They must all name one class (Ruby raises a superclass mismatch
        // otherwise); `None` is the core root.
        let mut superclass: Option<Option<String>> = None;
        for clause in ruby_forward_superclass_targets(provider.ruby, declaration) {
            let target = match &clause {
                // A core name is the core class only when no workspace class,
                // module or constant of that name could shadow it; otherwise
                // which one it names is not proven, so the ancestry is not
                // closed.
                RubySuperclass::Path(path) if ruby_known_core_superclass(path) => {
                    if ruby_core_name_shadowable(provider.ruby, path) {
                        return None;
                    }
                    None
                }
                RubySuperclass::Path(path) => Some(semantic.resolve_forward_owner_path(
                    provider,
                    &visible,
                    path,
                    Some(&owner),
                )?),
                // The ancestry an expression superclass computes is not closed.
                RubySuperclass::Expression(_) => return None,
            };
            if superclass.get_or_insert_with(|| target.clone()) != &target {
                return None;
            }
        }
        pending.extend(superclass.flatten());
        pending.extend(semantic.forward_mixin_targets(provider, &visible, &owner)?);
    }
    Some(ancestry)
}

fn ruby_known_core_superclass(path: &RubyConstantPath) -> bool {
    matches!(
        path.segments.as_slice(),
        [name] if matches!(name.as_str(), "Object" | "BasicObject" | "Kernel" | "String")
    )
}

fn ruby_known_core_ancestor(node: Node<'_>, context: &BoundedRubyLookupContext<'_, '_>) -> bool {
    let Some(path) = context.constant_name_path(node) else {
        return false;
    };
    path.segments.len() == 1
        && matches!(
            path.segments[0].as_str(),
            "Object" | "BasicObject" | "Kernel" | "String"
        )
        && !path.absolute
}

/// Hook methods Ruby calls on a class or module when its method table or its
/// ancestry changes, or when a lookup misses. A declaration in the receiver's
/// ancestry that defines one can add, replace or answer methods at run time.
const RUBY_DISPATCH_HOOKS: &[&str] = &[
    "method_missing",
    "respond_to_missing?",
    "method_added",
    "method_removed",
    "method_undefined",
    "singleton_method_added",
    "singleton_method_removed",
    "singleton_method_undefined",
    "inherited",
    "included",
    "extended",
    "prepended",
    "append_features",
    "prepend_features",
    "extend_object",
    "new",
    "allocate",
];

/// Calls that run code against another `self`, select a method by a run-time
/// name, or open a refinement. Any of them in the analysis scope can rewrite
/// the receiver's method table in ways the declaration index does not record.
const RUBY_METHOD_TABLE_EVALUATORS: &[&str] = &[
    "instance_eval",
    "instance_exec",
    "class_eval",
    "class_exec",
    "module_eval",
    "module_exec",
    "send",
    "__send__",
    "public_send",
    "method_missing",
    "singleton_class",
    "refine",
    "using",
    "included",
    "prepended",
    "class_methods",
    "concerning",
];

/// Calls that define, alias, delegate or remove a method by name. They keep a
/// receiver open only when they can name the called member: a literal name
/// equal to it, or a name the source does not write as a literal.
const RUBY_METHOD_TABLE_DEFINERS: &[&str] = &[
    "define_method",
    "define_singleton_method",
    "alias_method",
    "remove_method",
    "undef_method",
    "attr",
    "attr_reader",
    "attr_writer",
    "attr_accessor",
    "delegate",
    "def_delegator",
    "def_delegators",
    "def_instance_delegator",
    "def_instance_delegators",
];

/// Whether a resolved Ruby member call selects from a receiver whose identity
/// and method table are both closed, so the resolver's candidates are every
/// body the call can run (#3494).
///
/// Ruby dispatch is open by default: any receiver value's class can be a
/// subclass, any class can be reopened, and the method table can be rewritten
/// at run time. This proof closes one call only when each of those openings
/// is discharged by structure inside a stated analysis scope:
///
/// * Receiver identity is exact. The receiver is a constant path naming one
///   workspace class or module (singleton dispatch), a `Const.new(...)`
///   expression on such a class, or a local whose every write in its scope is
///   `Const.new(...)` of that same class and that is assigned on every path to
///   the call. `self`, parameters, instance variables and factory results keep
///   the call open: their class can be any subclass.
/// * The method-resolution order is closed. The owner and every ancestor are
///   declared exactly once in the workspace, every written superclass and
///   mixin resolves, no activated semantic model also publishes one of them
///   (a gem reopening it), and none defines a dispatch hook, `new` or
///   `allocate`.
/// * Every retained candidate is a method of one of those declarations.
/// * Nothing in the analysis scope can rewrite the method table. The scope is
///   the caller's file plus every file declaring an owner in the ancestry.
///   Each must parse cleanly, carry no recorded run-time boundary (dynamic
///   `require`/`load`, `eval`, `class_eval`, `const_set`, `autoload`, ...),
///   write no evaluator call, no `alias`/`undef`, no `class << value` other
///   than `class << self`, and no definer that can name the member. Mixins
///   must be written with constant arguments in a class body, not inside a
///   method. A refinement active at the call keeps it open.
///
/// Mutation spelled outside that scope -- `Owner.class_eval` in an unrelated
/// file -- is not seen. That is the stated limit of the proof, not an
/// oversight: an unbounded workspace scan per call is not an option, and the
/// files that declare the owner and call it are where Ruby code rewrites a
/// class in practice. A constant that only an activated model declares has no
/// declaring file, so its singleton calls read every workspace file once per
/// snapshot instead (see [`ruby_file_keeps_external_singleton`]).
pub(crate) fn ruby_member_selection_closed(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    site: &ResolvedReferenceSite,
    targets: &[CodeUnit],
    cancellation: Option<&CancellationToken>,
) -> bool {
    if targets.is_empty() {
        return false;
    }
    let Some(ruby) = resolve_analyzer::<RubyAnalyzer>(analyzer) else {
        return false;
    };
    let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), cancellation);
    let closed = ruby_member_selection_closed_in_session(
        analyzer, ruby, file, source, tree, site, targets, &session,
    );
    brokk_bifrost_analysis::analyzer::i_analyzer::join_session_verdict(analyzer, &session);
    closed
}

#[allow(clippy::too_many_arguments)]
fn ruby_member_selection_closed_in_session(
    analyzer: &dyn IAnalyzer,
    ruby: &RubyAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    site: &ResolvedReferenceSite,
    targets: &[CodeUnit],
    session: &ResolutionSession,
) -> bool {
    let overlay = analyzer.semantic_model_overlay_read().published();
    let mut provider = RubyDefinitionProvider::new(ruby, session);
    provider.overlay = overlay.as_deref();
    let root = tree.root_node();
    let Some(callee) = ruby_smallest_named_node_covering_bounded(
        &provider,
        root,
        site.focus_start_byte,
        site.focus_end_byte,
    ) else {
        return false;
    };
    let Some(call) = ruby_call_for_focus(callee) else {
        return false;
    };
    let Some(receiver_node) = ruby_call_receiver(call) else {
        return false;
    };
    let Some(token) = ruby_callee_token(call) else {
        return false;
    };
    // The method table must keep the member the call selects: `cap=` for
    // `r.cap = v`, not the written `cap`.
    let member = ruby_called_member(Some(call), token, source);
    let member = member.as_str();
    let context =
        BoundedRubyLookupContext::build(&provider, file, source, root, site.focus_start_byte);
    let Some(receiver) = ruby_exact_receiver(&context, call, receiver_node) else {
        return false;
    };
    let Some(ancestry) = ruby_closed_ancestry(&provider, file, &receiver.owner_fq_name) else {
        return false;
    };
    let constants = RubyOverlayConstants::new(overlay.as_deref());
    // The owner's own constant must name only the class or module itself: a
    // second binding of the same name makes the receiver a different object.
    if provider
        .fqn(&receiver.owner_fq_name)
        .iter()
        .any(|unit| !unit.is_class() && !unit.is_module())
    {
        return false;
    }
    for declaration in &ancestry {
        // Ruby fq names join constant segments with `$`; an activated gem pack
        // keys its types by the `::`-joined constant path.
        if constants.publishes_type(&declaration.fq_name().replace('$', "::")) {
            return false;
        }
        let owner = declaration.fq_name();
        if RUBY_DISPATCH_HOOKS
            .iter()
            .any(|hook| !provider.members_for_owner_name(&owner, hook).is_empty())
        {
            return false;
        }
    }
    // `Owner.new` runs `Class#new`, which no ancestry declaration overrides
    // (the hook check above), and then the `initialize` lookup selects on the
    // new instance. The resolver answers that call with the inherited
    // initializers, or with the owner class itself when its own `initialize`
    // (or none) is the one selected.
    let constructs = receiver.mode == RubyReceiverMode::Class && member == "new";
    if !targets.iter().all(|target| {
        if target.is_function() {
            provider
                .parent(target)
                .is_some_and(|owner| ancestry.contains(&owner))
                && (!constructs || target.identifier() == "initialize")
        } else {
            constructs && target.is_class() && target.fq_name() == receiver.owner_fq_name
        }
    }) {
        return false;
    }
    let mut scope_files = vec![file.clone()];
    for declaration in &ancestry {
        if !scope_files.contains(declaration.source()) {
            scope_files.push(declaration.source().clone());
        }
    }
    scope_files.iter().all(|scope_file| {
        if scope_file == file {
            return ruby_caller_file_keeps_method_table(
                &provider, file, root, call, source, member,
            );
        }
        let Some(facts) = ruby.source_facts(scope_file) else {
            return false;
        };
        if facts.has_parse_errors || facts.runtime_boundary.is_some() {
            return false;
        }
        let Some(scope_source) = analyzer.indexed_source(scope_file) else {
            return false;
        };
        let Some(scope_tree) = parse_ruby_tree(&scope_source) else {
            return false;
        };
        ruby_scope_file_keeps_method_table(&provider, scope_tree.root_node(), &scope_source, member)
    })
}

/// The exact class or module a member call selects on, or `None` when the
/// receiver's run-time class can be anything other than the one written.
fn ruby_exact_receiver(
    context: &BoundedRubyLookupContext<'_, '_>,
    call: Node<'_>,
    receiver: Node<'_>,
) -> Option<RubyReceiverType> {
    match receiver.kind() {
        "constant" | "scope_resolution" => {
            context
                .resolve_constant_owner(receiver)
                .map(|owner_fq_name| RubyReceiverType {
                    owner_fq_name,
                    mode: RubyReceiverMode::Class,
                })
        }
        "call" => {
            ruby_exact_constructed_owner(context, receiver).map(|owner_fq_name| RubyReceiverType {
                owner_fq_name,
                mode: RubyReceiverMode::Instance,
            })
        }
        "identifier" => {
            let name = ruby_node_text(receiver, context.source);
            let typed = context.local_receiver_type(name)?;
            if typed.mode != RubyReceiverMode::Instance
                || !ruby_local_writes_are_exact_constructions(
                    context,
                    call,
                    name,
                    &typed.owner_fq_name,
                )
            {
                return None;
            }
            Some(typed)
        }
        _ => None,
    }
}

/// The workspace class a `Const.new(...)` expression constructs.
fn ruby_exact_constructed_owner(
    context: &BoundedRubyLookupContext<'_, '_>,
    call: Node<'_>,
) -> Option<String> {
    if call.kind() != "call"
        || call
            .child_by_field_name("method")
            .is_none_or(|method| ruby_node_text(method, context.source) != "new")
    {
        return None;
    }
    let receiver = call
        .child_by_field_name("receiver")
        .filter(|receiver| matches!(receiver.kind(), "constant" | "scope_resolution"))?;
    let owner = context.resolve_constant_owner(receiver)?;
    context
        .provider
        .fqn(&owner)
        .iter()
        .all(CodeUnit::is_class)
        .then_some(owner)
}

/// Whether every write of local `name` in the scope that encloses `call` is a
/// plain assignment of `Const.new(...)` constructing `owner`. Parameters,
/// compound and destructuring assignments, loop, rescue and pattern bindings
/// all keep the local's class open.
fn ruby_local_writes_are_exact_constructions(
    context: &BoundedRubyLookupContext<'_, '_>,
    call: Node<'_>,
    name: &str,
    owner: &str,
) -> bool {
    let mut scope = call;
    while let Some(parent) = scope.parent() {
        scope = parent;
        if matches!(
            scope.kind(),
            "method" | "singleton_method" | "class" | "module" | "singleton_class"
        ) {
            break;
        }
    }
    let mut pending = vec![scope];
    while let Some(node) = pending.pop() {
        if !context.provider.scope_step() {
            return false;
        }
        if node != scope
            && matches!(
                node.kind(),
                "method" | "singleton_method" | "class" | "module" | "singleton_class"
            )
        {
            continue;
        }
        match node.kind() {
            "method_parameters" | "block_parameters" | "lambda_parameters" => {
                let mut names = vec![node];
                while let Some(parameter) = names.pop() {
                    if parameter.kind() == "identifier"
                        && ruby_node_text(parameter, context.source) == name
                    {
                        return false;
                    }
                    push_named_children_reversed_as(parameter, &mut names, |child| child);
                }
            }
            "assignment"
            | "operator_assignment"
            | "for"
            | "rescue"
            | "match_pattern"
            | "test_pattern"
            | "in_clause" => {
                let Ok(written) =
                    collect_local_write(context.source, node, &mut UnboundedLocalBindingBudget);
                if written.activations().any(|(written, _)| written == name) {
                    let exact = node.kind() == "assignment"
                        && node
                            .child_by_field_name("left")
                            .is_some_and(|left| left.kind() == "identifier")
                        && node.child_by_field_name("right").is_some_and(|right| {
                            ruby_exact_constructed_owner(context, right).as_deref() == Some(owner)
                        });
                    if !exact {
                        return false;
                    }
                }
            }
            _ => {}
        }
        push_named_children_reversed_as(node, &mut pending, |child| child);
    }
    true
}

/// Whether the file that writes `call` keeps the method table `call` selects
/// from: it parses, has no runtime load or evaluation boundary, activates no
/// refinement around the call, and rewrites no method named `member`.
fn ruby_caller_file_keeps_method_table(
    provider: &RubyDefinitionProvider<'_>,
    file: &ProjectFile,
    root: Node<'_>,
    call: Node<'_>,
    source: &str,
    member: &str,
) -> bool {
    provider
        .ruby
        .source_facts(file)
        .is_some_and(|facts| !facts.has_parse_errors && facts.runtime_boundary.is_none())
        && !ruby_has_active_refinement(root, call, source)
        && ruby_scope_file_keeps_method_table(provider, root, source, member)
}

/// Whether one file in the analysis scope leaves the called member's method
/// table as the declaration index records it. See
/// [`ruby_member_selection_closed`] for the rules.
fn ruby_scope_file_keeps_method_table(
    provider: &RubyDefinitionProvider<'_>,
    root: Node<'_>,
    source: &str,
    member: &str,
) -> bool {
    let mut pending = vec![(root, false)];
    while let Some((node, in_method)) = pending.pop() {
        if !provider.scope_step() {
            return false;
        }
        match node.kind() {
            "alias" | "undef" => return false,
            "singleton_class"
                if node
                    .child_by_field_name("value")
                    .is_none_or(|value| value.kind() != "self") =>
            {
                return false;
            }
            "call" => {
                let method = node
                    .child_by_field_name("method")
                    .map_or("", |method| ruby_node_text(method, source));
                if RUBY_METHOD_TABLE_EVALUATORS.contains(&method) {
                    return false;
                }
                if matches!(method, "include" | "prepend" | "extend")
                    && (in_method
                        || node.child_by_field_name("receiver").is_some()
                        || node
                            .child_by_field_name("arguments")
                            .is_none_or(|arguments| {
                                arguments.named_child_count() == 0
                                    || (0..arguments.named_child_count()).any(|index| {
                                        arguments.named_child(index).is_none_or(|argument| {
                                            !matches!(
                                                argument.kind(),
                                                "constant" | "scope_resolution"
                                            )
                                        })
                                    })
                            }))
                {
                    return false;
                }
                if RUBY_METHOD_TABLE_DEFINERS.contains(&method)
                    && !ruby_definer_names_avoid(node, source, member)
                {
                    return false;
                }
            }
            _ => {}
        }
        let in_method = in_method || matches!(node.kind(), "method" | "singleton_method");
        push_named_children_reversed_as(node, &mut pending, |child| (child, in_method));
    }
    true
}

/// Whether a method-defining call provably names only members other than
/// `member`: every name argument is a literal symbol or string, and none of
/// them, nor a writer derived from one, is `member`. Keyword arguments (the
/// `to:` of a delegation) do not name a defined method.
fn ruby_definer_names_avoid(call: Node<'_>, source: &str, member: &str) -> bool {
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return false;
    };
    (0..arguments.named_child_count()).all(|index| {
        let Some(argument) = arguments.named_child(index) else {
            return false;
        };
        if argument.kind() == "pair" {
            return true;
        }
        // `attr_writer :total` defines `total=`, which a call can also name.
        ruby_symbol_or_string_value(argument, source)
            .is_some_and(|name| name != member && member.strip_suffix('=') != Some(&name))
    })
}

/// Calls on a constant, beyond the evaluators, that change its singleton
/// method lookup or hand the constant itself to a block.
const RUBY_SINGLETON_TABLE_WRITERS: &[&str] = &[
    "extend",
    "prepend",
    "include",
    "module_function",
    "private_class_method",
    "public_class_method",
    "tap",
    "then",
    "yield_self",
    "itself",
];

/// Calls that run source text, or read, write or remove a constant by name.
const RUBY_REFLECTIVE_REWRITERS: &[&str] = &[
    "eval",
    "instance_eval",
    "class_eval",
    "module_eval",
    "const_get",
    "const_set",
    "remove_const",
];

/// Whether one workspace file leaves the singleton method `member` of the
/// external constant `owner` (its `::`-joined model path) as the activated
/// model declares it (#9336).
///
/// The workspace declares nothing for an external constant, so a rewrite can
/// sit in any file (`config/initializers/patch.rb`). This reads every
/// reference to the constant, and every call that could reach it without one:
///
/// * A reference may receive an ordinary call, name the object of a
///   `def Owner.other`, be the name or superclass of a declaration (a
///   workspace declaration of the constant already takes precedence over the
///   model), or be a constant argument of `include`/`extend`/`prepend`. It
///   may not receive an evaluator, a writer from
///   [`RUBY_SINGLETON_TABLE_WRITERS`] or a definer that can name `member`,
///   open `class << Owner` or `def Owner.member`, and it may not escape as a
///   value (an assignment, an argument, a constant reassignment).
/// * Source-text evaluation (`eval`, a string `class_eval`) keeps it open
///   anywhere, as do `const_set`/`remove_const` of a run-time name and
///   `const_get`/`const_set`/`remove_const` or a `send` of one of them that
///   names the constant literally.
///
/// A relative reference matches every constant path it can end; that only
/// keeps more calls open. Reflection that computes a constant name at run
/// time and reads it (`Object.const_get(name)`), or a method name it sends
/// (`receiver.send(name)`), is not followed. A file over `max_nodes` keeps
/// the member open.
pub(crate) fn ruby_file_keeps_external_singleton(
    root: Node<'_>,
    source: &str,
    owner: &str,
    member: &str,
    max_nodes: usize,
) -> bool {
    let names_owner = |path: &str, absolute: bool| {
        owner
            .strip_suffix(path)
            .is_some_and(|prefix| prefix.is_empty() || (!absolute && prefix.ends_with("::")))
    };
    let mut pending = vec![root];
    let mut visited = 0usize;
    while let Some(node) = pending.pop() {
        visited += 1;
        if visited > max_nodes {
            return false;
        }
        match node.kind() {
            "call" => {
                let method = node
                    .child_by_field_name("method")
                    .map_or("", |method| ruby_node_text(method, source));
                let arguments = node.child_by_field_name("arguments");
                let first_name = arguments
                    .and_then(|arguments| arguments.named_child(0))
                    .and_then(|argument| ruby_symbol_or_string_value(argument, source));
                let reflective = match method {
                    "eval" => true,
                    // A block body is ordinary code this walk reads; an
                    // argument is source text it cannot.
                    "instance_eval" | "class_eval" | "module_eval" => arguments.is_some(),
                    "const_get" => first_name.is_some_and(|name| {
                        names_owner(name.trim_start_matches("::"), name.starts_with("::"))
                    }),
                    "const_set" | "remove_const" => first_name.is_none_or(|name| {
                        names_owner(name.trim_start_matches("::"), name.starts_with("::"))
                    }),
                    "send" | "__send__" | "public_send" => first_name
                        .is_some_and(|name| RUBY_REFLECTIVE_REWRITERS.contains(&name.as_str())),
                    _ => false,
                };
                if reflective {
                    return false;
                }
            }
            "constant" | "scope_resolution"
                if node
                    .parent()
                    .is_none_or(|parent| parent.kind() != "scope_resolution") =>
            {
                let path = brokk_bifrost_ruby::declarations::extract_name_path(node, source);
                if names_owner(&path.segments.join("::"), path.absolute)
                    && !ruby_reference_keeps_singleton(node, source, member)
                {
                    return false;
                }
            }
            _ => {}
        }
        push_named_children_reversed_as(node, &mut pending, |child| child);
    }
    true
}

/// Whether one reference to an external constant leaves its singleton method
/// `member` alone. See [`ruby_file_keeps_external_singleton`] for the rules.
fn ruby_reference_keeps_singleton(reference: Node<'_>, source: &str, member: &str) -> bool {
    let Some(parent) = reference.parent() else {
        return false;
    };
    let is_field = |field| {
        parent
            .child_by_field_name(field)
            .is_some_and(|child| child.id() == reference.id())
    };
    match parent.kind() {
        "call" if is_field("receiver") => {
            let method = parent
                .child_by_field_name("method")
                .map_or("", |method| ruby_node_text(method, source));
            if RUBY_METHOD_TABLE_DEFINERS.contains(&method) {
                return ruby_definer_names_avoid(parent, source, member);
            }
            !RUBY_METHOD_TABLE_EVALUATORS.contains(&method)
                && !RUBY_SINGLETON_TABLE_WRITERS.contains(&method)
        }
        "singleton_method" if is_field("object") => parent
            .child_by_field_name("name")
            .is_some_and(|name| ruby_node_text(name, source) != member),
        "class" | "module" if is_field("name") => true,
        // `Owner[k]` and `Owner[k] = v` call `[]` and `[]=` on the singleton;
        // neither rewrites its method table.
        "element_reference" if is_field("object") => true,
        "superclass" => true,
        "argument_list" => parent.parent().is_some_and(|call| {
            call.kind() == "call"
                && call.child_by_field_name("receiver").is_none()
                && call.child_by_field_name("method").is_some_and(|method| {
                    matches!(
                        ruby_node_text(method, source),
                        "include" | "extend" | "prepend"
                    )
                })
        }),
        _ => false,
    }
}

/// The written application of one call: how many positional actuals it
/// passes and the labels of its keyword actuals, in written order (#11368).
///
/// A splat, double splat, block argument or forwarded argument does not prove a
/// written application, and neither does a `pair` whose key is not a symbol
/// label (`"name" => value`). Keep those calls open instead of counting a
/// group as one argument.
fn ruby_written_application(call: Node<'_>, source: &str) -> Option<SemanticModelCallApplication> {
    // A literal block is passed separately from positional and keyword actuals.
    // Its presence can still change the result type, so callers inferring a
    // receiver from a call must reject it before using this application.
    // A writer passes its assigned value as the last positional argument. A
    // destructured target's value has no source expression to count.
    let value: usize = match ruby_writer_position(call) {
        RubyWriterPosition::Reader => 0,
        RubyWriterPosition::PlainAssignment => 1,
        RubyWriterPosition::DestructuredAssignment => return None,
    };
    let arguments = if call.kind() == "element_reference" {
        ruby_element_arguments(call)
    } else {
        let Some(arguments) = call.child_by_field_name("arguments") else {
            return Some(SemanticModelCallApplication::structured(
                value,
                Vec::new(),
                false,
            ));
        };
        let mut cursor = arguments.walk();
        arguments.named_children(&mut cursor).collect()
    };
    let mut positional = value;
    let mut keywords = Vec::new();
    for argument in arguments {
        if argument.is_extra() {
            continue;
        }
        match argument.kind() {
            "splat_argument" | "hash_splat_argument" | "block_argument" | "forward_argument" => {
                return None;
            }
            "pair" => {
                let key = argument
                    .child_by_field_name("key")
                    .filter(|key| matches!(key.kind(), "simple_symbol" | "hash_key_symbol"))?;
                let range = ruby_semantic_identifier_range(key, source);
                let label = source
                    .get(range.start_byte..range.end_byte)
                    .filter(|label| !label.is_empty())?;
                keywords.push(label.to_owned());
            }
            _ => positional += 1,
        }
    }
    Some(SemanticModelCallApplication::structured(
        positional, keywords, false,
    ))
}

/// The proof arity of a written application: every written actual, keyword
/// actuals included, as other languages count a call with named actuals.
fn ruby_written_arity(application: &SemanticModelCallApplication) -> Option<u32> {
    let (positional, keywords, _) = application.written()?;
    u32::try_from(positional + keywords.len()).ok()
}

/// The route the Ruby method walk took from the receiver's own owner to the
/// owner it found the winning group on (#1477).
///
/// `forward_ancestor_lookup_order` flattens its walk to a lookup order that no
/// longer says which owner reached which. This repeats that walk over the same
/// direct-ancestor edges, in the same order and with the same visited-set
/// deduplication, and retains the first-discovery parent. It decides nothing:
/// the production lookup consumed its own order unchanged.
#[derive(Default)]
struct RubyOwnerRoutes {
    parents: HashMap<String, String>,
}

impl RubyOwnerRoutes {
    fn build(
        semantic: &RubySemanticIndex<
            '_,
            brokk_bifrost_analysis::analyzer::workspace_authority::AnalyzerMemoAttribution<'_>,
        >,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &[ProjectFile],
        base: &str,
    ) -> Self {
        let mut routes = Self::default();
        let mut visited: HashSet<String> = HashSet::default();
        visited.insert(base.to_owned());
        let mut stack: Vec<(String, String)> = semantic
            .direct_ancestor_owners(support, visible_files, base)
            .into_iter()
            .rev()
            .map(|ancestor| (ancestor, base.to_owned()))
            .collect();
        while let Some((owner, parent)) = stack.pop() {
            if !visited.insert(owner.clone()) {
                continue;
            }
            routes.parents.insert(owner.clone(), parent);
            let mut next = semantic.direct_ancestor_owners(support, visible_files, &owner);
            next.reverse();
            stack.extend(next.into_iter().map(|ancestor| (ancestor, owner.clone())));
        }
        routes
    }

    /// The owner chain from `base` to `owner`, `base` first. `None` when the
    /// walk never reached `owner`, which leaves the candidates unattributed
    /// rather than attributed to a route this seam cannot name.
    fn chain(&self, base: &str, owner: &str) -> Option<Vec<String>> {
        let mut chain = vec![owner.to_owned()];
        while chain.last().is_some_and(|last| last != base) {
            let parent = self
                .parents
                .get(chain.last().expect("chain is never empty"))?;
            chain.push(parent.clone());
        }
        chain.reverse();
        Some(chain)
    }
}

/// Stage the attribution for the group the Ruby method lookup returned.
///
/// The lookup returns the first non-empty group it reaches, so one owner, one
/// hop distance and one bucket describe every candidate in it.
fn ruby_stage_member_attribution(
    semantic: &RubySemanticIndex<
        '_,
        brokk_bifrost_analysis::analyzer::workspace_authority::AnalyzerMemoAttribution<'_>,
    >,
    support: &dyn BoundedDefinitionLookup,
    visible_files: &HashSet<ProjectFile>,
    receiver: &RubyReceiverType,
    find: &RubyMethodFind,
    winners: &[CodeUnit],
) {
    use brokk_bifrost_core::analyzer::structural::resolution::HierarchyRelation;

    use brokk_bifrost_core::analyzer::structural::resolution::MemberDispatchTier;

    use brokk_bifrost_core::analyzer::structural::callable::ApplicabilityVerdict;
    use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;

    let visible: Vec<ProjectFile> = visible_files.iter().cloned().collect();
    let routes = RubyOwnerRoutes::build(semantic, support, &visible, &receiver.owner_fq_name);
    let Some(mut chain) = routes.chain(&receiver.owner_fq_name, &find.reached_from) else {
        return;
    };
    // A mixin is one further edge off the ancestor the walk had reached.
    if find.mixin.is_some() {
        chain.push(find.owner.clone());
    }
    let mut units = Vec::with_capacity(chain.len());
    for name in &chain {
        let Some(unit) = semantic.owner_unit(support, &visible, name) else {
            return;
        };
        units.push(unit);
    }
    let owner = units
        .last()
        .expect("the chain always names its owner")
        .clone();
    let mixin_hop = find.mixin.is_some().then(|| units.len() - 2);
    let route: Vec<trace::HierarchyHopRecord> = units
        .windows(2)
        .enumerate()
        .map(|(hop, pair)| trace::HierarchyHopRecord {
            hop,
            from: pair[0].clone(),
            to: pair[1].clone(),
            // A superclass edge is an extension. The hierarchy vocabulary has
            // no mixin edge, so a composed-in module takes the
            // undifferentiated one rather than claiming to be something else.
            relation: if mixin_hop == Some(hop) {
                HierarchyRelation::Supertype
            } else {
                HierarchyRelation::Extends
            },
        })
        .collect();
    let depth = route.len();
    // A module composed in through include/prepend/extend is Ruby's
    // trait/interface seam whichever side it was reached from; a class-side
    // lookup that found the method on the class itself is the companion seam.
    let dispatch_tier = match find.mixin {
        Some(_) => MemberDispatchTier::TraitOrInterface,
        None if find.class_side => MemberDispatchTier::StaticOrCompanion,
        None if depth == 0 => MemberDispatchTier::InherentOrDirect,
        None => MemberDispatchTier::InheritedOrPromoted,
    };
    trace::stage_tier(
        if depth == 0 {
            PrecedenceTier::OwnMember
        } else {
            PrecedenceTier::InheritedMember
        },
        winners.iter().map(CodeUnit::fq_name).collect(),
    );
    trace::stage_member_context(
        winners
            .iter()
            .map(|unit| {
                (
                    unit.fq_name(),
                    trace::MemberEnrichment {
                        owner: owner.clone(),
                        hierarchy_depth: depth,
                        dispatch_tier,
                        // The Ruby method lookup selects by owner, name and
                        // dispatch mode and never inspects the call shape, so
                        // the callable axis (#1478) stays unclaimed.
                        applicability: ApplicabilityVerdict::Unknown,
                        route: route.clone(),
                    },
                )
            })
            .collect(),
    );
}

/// How many callees deep a block parameter's type may follow `yield`s: a
/// callee's yielded value can itself be a block parameter typed by its own
/// callee's `yield`.
const RUBY_YIELD_DEPTH: usize = 4;

struct RubyLookupContext<'s, 'a> {
    semantic: &'s RubySemanticIndex<
        'a,
        brokk_bifrost_analysis::analyzer::workspace_authority::AnalyzerMemoAttribution<'a>,
    >,
    file: &'s ProjectFile,
    source: &'s str,
    visible_files: &'s HashSet<ProjectFile>,
    locals: LocalInferenceEngine<String>,
    scope: RubyScopeStack<LocalInferenceEngine<String>>,
    focus_start: usize,
    yield_depth: usize,
}

impl<'s, 'a> RubyLookupContext<'s, 'a> {
    fn build(
        semantic: &'s RubySemanticIndex<
            'a,
            brokk_bifrost_analysis::analyzer::workspace_authority::AnalyzerMemoAttribution<'a>,
        >,
        file: &'s ProjectFile,
        source: &'s str,
        visible_files: &'s HashSet<ProjectFile>,
        root: Node<'_>,
        focus_start: usize,
    ) -> Self {
        Self::build_at_yield_depth(semantic, file, source, visible_files, root, focus_start, 0)
    }

    fn build_at_yield_depth(
        semantic: &'s RubySemanticIndex<
            'a,
            brokk_bifrost_analysis::analyzer::workspace_authority::AnalyzerMemoAttribution<'a>,
        >,
        file: &'s ProjectFile,
        source: &'s str,
        visible_files: &'s HashSet<ProjectFile>,
        root: Node<'_>,
        focus_start: usize,
        yield_depth: usize,
    ) -> Self {
        let mut context = Self {
            semantic,
            file,
            source,
            visible_files,
            locals: LocalInferenceEngine::new(LocalInferenceConfig::default()),
            scope: RubyScopeStack::default(),
            focus_start,
            yield_depth,
        };
        context.walk_to_focus(root);
        context
    }

    fn walk_to_focus(&mut self, root: Node<'_>) {
        let mut stack = vec![RubyFrame::Enter(root)];
        let mut reached_focus = false;
        while let Some(frame) = stack.pop() {
            if reached_focus {
                break;
            }
            match frame {
                RubyFrame::Enter(node) => match self.enter(node) {
                    RubyWalkAction::Descend => {
                        push_named_children_reversed_as(node, &mut stack, |child| {
                            RubyFrame::Enter(child)
                        });
                    }
                    RubyWalkAction::DescendWithExit => {
                        stack.push(RubyFrame::Exit);
                        push_named_children_reversed_as(node, &mut stack, |child| {
                            RubyFrame::Enter(child)
                        });
                    }
                    RubyWalkAction::Skip => {
                        reached_focus = node.start_byte() >= self.focus_start;
                    }
                },
                RubyFrame::Exit => self.exit(),
            }
        }
    }

    fn enter(&mut self, node: Node<'_>) -> RubyWalkAction {
        if node.start_byte() >= self.focus_start {
            return RubyWalkAction::Skip;
        }
        if node.end_byte() <= self.focus_start {
            ruby_transfer_completed(self, node);
            return RubyWalkAction::Skip;
        }

        match node.kind() {
            "class" | "module" => {
                let owner = self.type_owner(node);
                self.scope
                    .enter_type(owner, std::mem::take(&mut self.locals));
                return RubyWalkAction::DescendWithExit;
            }
            "method" | "singleton_method" => {
                let locals = std::mem::take(&mut self.locals);
                self.seed_parameter_shadows(node);
                self.scope.enter_method(node, locals);
                return RubyWalkAction::DescendWithExit;
            }
            "singleton_class" => {
                let locals = std::mem::take(&mut self.locals);
                self.scope.enter_singleton_class(locals);
                return RubyWalkAction::DescendWithExit;
            }
            "block" | "do_block" => {
                let yielded = self.yielded_block_parameter_owners(node);
                self.locals.enter_scope();
                ruby_seed_parameter_shadows(&mut self.locals, node, self.source);
                for (name, owner) in yielded {
                    self.locals.seed_symbol(name, owner);
                }
                self.scope.enter_block();
                return RubyWalkAction::DescendWithExit;
            }
            "assignment" => self.seed_assignment(node),
            _ => {}
        }
        RubyWalkAction::Descend
    }

    /// The instance class of each positional parameter of `block` that every
    /// `yield` of the one method the block is passed to binds to the same
    /// workspace class. Each yielded argument is typed in the callee's own
    /// scope, at its `yield`. A parameter with any untyped, disagreeing or
    /// unfixed yielded value, or a callee whose block can be called another
    /// way, stays an unknown local.
    fn yielded_block_parameter_owners(&self, block: Node<'_>) -> Vec<(String, String)> {
        if self.yield_depth >= RUBY_YIELD_DEPTH {
            return Vec::new();
        }
        let Some(call) = block.parent().filter(|call| {
            call.kind() == "call" && call.child_by_field_name("block") == Some(block)
        }) else {
            return Vec::new();
        };
        let Some(parameters) = ruby_block_positional_parameters(block) else {
            return Vec::new();
        };
        if parameters.is_empty() || ruby_is_dynamic_dispatch(call, self.source) {
            return Vec::new();
        }
        let Some(method) = call.child_by_field_name("method") else {
            return Vec::new();
        };
        let member = ruby_node_text(method, self.source);
        let receiver_node = call.child_by_field_name("receiver");
        let Some(receiver) = (match receiver_node {
            Some(receiver) => self.receiver_type(receiver),
            None => self.enclosing_receiver(),
        }) else {
            return Vec::new();
        };
        let candidates = self.semantic.graph.with_definitions(|support| {
            if receiver_node.is_some() {
                self.semantic.resolve_method_candidates(
                    support,
                    self.visible_files,
                    &receiver,
                    member,
                )
            } else {
                self.semantic.resolve_bare_method_candidates(
                    support,
                    self.visible_files,
                    &receiver,
                    member,
                )
            }
        });
        let [callee] = candidates.as_slice() else {
            return Vec::new();
        };
        if !callee.is_function() {
            return Vec::new();
        }
        let Some(callee_source) = self.semantic.graph.index.indexed_source(callee.source()) else {
            return Vec::new();
        };
        let Some(callee_tree) = parse_ruby_tree(&callee_source) else {
            return Vec::new();
        };
        let callee_root = callee_tree.root_node();
        let Some(callee_method) =
            ruby_method_node_for_ranges(callee_root, &self.semantic.graph.index.ranges(callee))
                .filter(|method| !method.has_error())
        else {
            return Vec::new();
        };
        let Some(yields) = ruby_method_yield_sites(callee_method) else {
            return Vec::new();
        };
        let Some(RubyRequireClosure {
            files: callee_visible,
            ..
        }) = self.semantic.visible_files_from(callee.source())
        else {
            return Vec::new();
        };
        let yield_contexts = yields
            .iter()
            .map(|site| {
                RubyLookupContext::build_at_yield_depth(
                    self.semantic,
                    callee.source(),
                    &callee_source,
                    &callee_visible,
                    callee_root,
                    site.start_byte(),
                    self.yield_depth + 1,
                )
            })
            .collect::<Vec<_>>();
        let count = parameters.len();
        parameters
            .iter()
            .enumerate()
            .filter_map(|(index, parameter)| {
                let mut owners = yields.iter().zip(&yield_contexts).map(|(site, context)| {
                    let argument = ruby_yield_argument_for_block_parameter(*site, count, index)?;
                    context
                        .receiver_type(argument)
                        .filter(|receiver| receiver.mode == RubyReceiverMode::Instance)
                        .map(|receiver| receiver.owner_fq_name)
                });
                let first = owners.next()??;
                owners
                    .all(|owner| owner.as_deref() == Some(first.as_str()))
                    .then(|| (ruby_node_text(*parameter, self.source).to_owned(), first))
            })
            .collect()
    }

    fn exit(&mut self) {
        match self.scope.exit().into_saved() {
            Some(enclosing) => self.locals = enclosing,
            None => self.locals.exit_scope(),
        }
    }

    fn type_owner(&self, node: Node<'_>) -> Option<String> {
        ruby_type_owner(
            self.semantic,
            self.file,
            self.visible_files,
            self.scope.lexical(),
            node,
            self.source,
        )
    }

    fn receiver_type(&self, node: Node<'_>) -> Option<RubyReceiverType> {
        if let Some(hypothesized) = ruby_hypothesized_receiver(self.file, self.source, node) {
            return Some(hypothesized);
        }
        ruby_receiver_type(
            self.semantic,
            self.file,
            self.visible_files,
            self.scope.lexical(),
            &self.locals,
            self.scope.method_mode(),
            node,
            self.source,
        )
    }

    fn enclosing_receiver(&self) -> Option<RubyReceiverType> {
        ruby_enclosing_receiver(self.scope.lexical(), self.scope.method_mode())
    }

    fn seed_assignment(&mut self, node: Node<'_>) {
        ruby_seed_assignment(
            self.semantic,
            self.file,
            self.visible_files,
            self.scope.lexical(),
            self.scope.method_mode(),
            &mut self.locals,
            node,
            self.source,
        );
    }

    fn seed_parameter_shadows(&mut self, node: Node<'_>) {
        ruby_seed_parameter_shadows(&mut self.locals, node, self.source);
    }
}

impl RubyCompletedLocals for RubyLookupContext<'_, '_> {
    fn step(&self) -> bool {
        true
    }

    fn source(&self) -> &str {
        self.source
    }

    fn local(&self, name: &str) -> Option<RubyReceiverType> {
        let targets = self.locals.resolve_symbol_ref(name)?.as_precise()?;
        if targets.len() != 1 {
            return None;
        }
        Some(RubyReceiverType {
            owner_fq_name: targets.iter().next()?.clone(),
            mode: RubyReceiverMode::Instance,
        })
    }

    fn set_local(&mut self, name: &str, value: Option<RubyReceiverType>) {
        match value {
            Some(receiver) if receiver.mode == RubyReceiverMode::Instance => {
                self.locals
                    .seed_symbol(name.to_owned(), receiver.owner_fq_name);
            }
            _ => self.locals.declare_shadow(name.to_owned()),
        }
    }

    fn assign(&mut self, node: Node<'_>) {
        self.seed_assignment(node);
    }
}

enum RubyFrame<'tree> {
    Enter(Node<'tree>),
    Exit,
}

enum RubyWalkAction {
    Descend,
    DescendWithExit,
    Skip,
}

fn ruby_is_dynamic_dispatch(call: Node<'_>, source: &str) -> bool {
    let Some(method) = call.child_by_field_name("method") else {
        return false;
    };
    if !ruby_is_dynamic_dispatch_method(method, source) {
        return false;
    }
    let Some(arguments) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = arguments.walk();
    arguments
        .named_children(&mut cursor)
        .any(|arg| ruby_symbol_or_string_value(arg, source).is_some())
}

use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::ruby_bare_call_identifier;

pub(crate) fn ruby_call_reference_candidate(node: Node<'_>) -> bool {
    if ruby_bare_call_identifier(node) {
        return true;
    }
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "call" if parent.child_by_field_name("method") == Some(current) => return true,
            "scope_resolution" if parent.child_by_field_name("name") == Some(current) => {
                current = parent;
            }
            _ => return false,
        }
    }
    false
}

/// #12968: the instance class a receiver hypothesis assigns to `node` while
/// the oracle resolves the call `node` is the written receiver of. A
/// hypothesis types only that receiver expression; every rule that guards a
/// written receiver of the same class still applies to it.
fn ruby_hypothesized_receiver(
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> Option<RubyReceiverType> {
    let call = node.parent()?;
    if ruby_call_receiver(call).is_none_or(|receiver| receiver.id() != node.id()) {
        return None;
    }
    let class = brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::receiver_hypothesis(
        file,
        call.start_byte(),
        call.end_byte(),
    )?;
    // The caller proved the object's class, not its singleton method table.
    // The callee keeps that table only while it never rewrites it.
    let name = (node.kind() == "identifier").then(|| ruby_node_text(node, source))?;
    let method = ruby_parameter_owner(node, name, source)?;
    if !ruby_declares_parameter(method, name, source)
        || !ruby_local_singleton_kept(method, name, source, Some(node))
    {
        return None;
    }
    Some(RubyReceiverType {
        owner_fq_name: class.into(),
        mode: RubyReceiverMode::Instance,
    })
}

/// The innermost method body, or the whole program, that scopes the local
/// variable `node` reads.
fn ruby_local_scope(node: Node<'_>) -> Node<'_> {
    let mut scope = node;
    while let Some(parent) = scope.parent() {
        scope = parent;
        if matches!(
            scope.kind(),
            "method" | "singleton_method" | "class" | "module"
        ) {
            break;
        }
    }
    scope
}

/// #12968: whether the local `name` provably keeps its object's singleton
/// method table throughout `scope`. A class proven for the object says
/// nothing about that table, which any code holding the object can rewrite
/// (`def name.[]`, `class << name`, `extend`, an alias, a method returning
/// `self`). So every occurrence of `name` must be harmless: its declaration,
/// the target of a plain assignment, the receiver of an element read, or
/// `except`, the one occurrence being judged. Any other use, including a
/// parenthesized one, refuses. Nested method, class and module bodies are
/// other scopes.
fn ruby_local_singleton_kept(
    scope: Node<'_>,
    name: &str,
    source: &str,
    except: Option<Node<'_>>,
) -> bool {
    let mut pending = vec![scope];
    while let Some(node) = pending.pop() {
        match node.kind() {
            "identifier" if ruby_node_text(node, source) == name => {
                let harmless = except.is_some_and(|except| except.id() == node.id())
                    || node.parent().is_some_and(|parent| {
                        parent.kind().ends_with("parameters")
                            || (parent.kind() == "assignment"
                                && parent
                                    .child_by_field_name("left")
                                    .is_some_and(|left| left.id() == node.id()))
                            || (parent.kind() == "element_reference"
                                && parent
                                    .child_by_field_name("object")
                                    .is_some_and(|object| object.id() == node.id()))
                    });
                if !harmless {
                    return false;
                }
            }
            // A nested body is another scope, but the object a singleton
            // method is defined on (`def name.[]`) is read in this one.
            "method" | "singleton_method" | "class" | "module" if node.id() != scope.id() => {
                pending.extend(node.child_by_field_name("object"));
                continue;
            }
            _ => {}
        }
        push_named_children_reversed_as(node, &mut pending, |child| child);
    }
    true
}

/// #12968: the constructor calls an argument expression's freshness rests
/// on, or `None` when it is not provably a freshly built object whose
/// singleton method table nothing has rewritten. A proven class says nothing
/// about that table, so only these qualify: a literal (no constructor), a
/// block-free `Const.new(...)` (a default block, as `Hash.new` takes, can
/// rewrite the instance later), or a local that every assignment in its scope
/// binds to one and that its scope never rewrites or hands elsewhere. A
/// factory call or any other expression may return an object some other code
/// already rewrote. The caller still proves each constructor returns its
/// receiver's class.
fn ruby_argument_singleton_fresh<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<Vec<Node<'tree>>> {
    let fresh = |node: Node<'tree>, constructors: &mut Vec<Node<'tree>>| {
        let node = ruby_unwrapped_expression(node);
        match node.kind() {
            "array" | "hash" | "string" => true,
            "call" => {
                let constructs = node
                    .child_by_field_name("method")
                    .is_some_and(|method| ruby_node_text(method, source) == "new")
                    && node
                        .child_by_field_name("receiver")
                        .is_some_and(|receiver| {
                            matches!(receiver.kind(), "constant" | "scope_resolution")
                        })
                    && node.child_by_field_name("block").is_none()
                    && node
                        .child_by_field_name("arguments")
                        .is_none_or(|arguments| {
                            let mut cursor = arguments.walk();
                            arguments
                                .named_children(&mut cursor)
                                .all(|argument| argument.kind() != "block_argument")
                        });
                if constructs {
                    constructors.push(node);
                }
                constructs
            }
            _ => false,
        }
    };
    let mut constructors = Vec::new();
    let Some(identifier) = ruby_unwrapped_identifier(node) else {
        return fresh(node, &mut constructors).then_some(constructors);
    };
    let name = ruby_node_text(identifier, source);
    let scope = ruby_local_scope(identifier);
    if !ruby_local_singleton_kept(scope, name, source, Some(identifier)) {
        return None;
    }
    let mut assigned = false;
    let mut pending = vec![scope];
    while let Some(node) = pending.pop() {
        match node.kind() {
            "assignment"
                if node.child_by_field_name("left").is_some_and(|left| {
                    left.kind() == "identifier" && ruby_node_text(left, source) == name
                }) =>
            {
                if !node
                    .child_by_field_name("right")
                    .is_some_and(|right| fresh(right, &mut constructors))
                {
                    return None;
                }
                assigned = true;
            }
            "method" | "singleton_method" | "class" | "module" if node.id() != scope.id() => {
                continue;
            }
            _ => {}
        }
        push_named_children_reversed_as(node, &mut pending, |child| child);
    }
    assigned.then_some(constructors)
}

/// An expression with its enclosing single-statement parentheses removed.
fn ruby_unwrapped_expression(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_statements" && node.named_child_count() == 1 {
        match node.named_child(0) {
            Some(inner) => node = inner,
            None => break,
        }
    }
    node
}

/// Whether `method` declares a plain positional parameter named `name`. A
/// receiver or forwarded argument qualifies for a caller's class only as the
/// parameter itself: an alias is a second name the singleton-table guard
/// would not follow, and the guard refuses the assignment that makes one.
fn ruby_declares_parameter(method: Node<'_>, name: &str, source: &str) -> bool {
    method
        .child_by_field_name("parameters")
        .is_some_and(|parameters| {
            let mut cursor = parameters.walk();
            parameters.named_children(&mut cursor).any(|parameter| {
                parameter.kind() == "identifier" && ruby_node_text(parameter, source) == name
            })
        })
}

/// The identifier an argument expression names once parentheses are
/// removed, if it names one.
fn ruby_unwrapped_identifier(node: Node<'_>) -> Option<Node<'_>> {
    let node = ruby_unwrapped_expression(node);
    (node.kind() == "identifier").then_some(node)
}

/// #12968: whether the argument exactly spanning `span`, the unchanged value
/// of one of the caller's parameters, still has the singleton method table
/// the caller's own caller proved a class for. Forwarding a parameter whose
/// table the forwarding method may rewrite would carry a stale class on.
pub(crate) fn argument_forwards_receiver_class(
    source: &str,
    tree: &Tree,
    span: std::ops::Range<usize>,
) -> bool {
    smallest_named_node_covering(tree.root_node(), span.start, span.end)
        .filter(|node| node.start_byte() == span.start && node.end_byte() == span.end)
        .and_then(ruby_unwrapped_identifier)
        .is_some_and(|identifier| {
            let name = ruby_node_text(identifier, source);
            ruby_parameter_owner(identifier, name, source).is_some_and(|method| {
                ruby_declares_parameter(method, name, source)
                    && ruby_local_singleton_kept(method, name, source, Some(identifier))
            })
        })
}

/// #12968: the class of the instance the expression exactly spanning `span`
/// evaluates to, as the bounded receiver typer proves it at that point: the
/// same answer the typer would give if the expression were written as a
/// call's receiver there. A class object, or an expression the typer cannot
/// type, proves nothing.
pub(crate) fn receiver_class_of_expression(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    span: std::ops::Range<usize>,
    cancellation: Option<&CancellationToken>,
) -> Option<Box<str>> {
    let ruby = resolve_analyzer::<RubyAnalyzer>(analyzer)?;
    let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), cancellation);
    let overlay = analyzer.semantic_model_overlay_read().published();
    let mut provider = RubyDefinitionProvider::new(ruby, &session);
    provider.overlay = overlay.as_deref();
    let root = tree.root_node();
    let class = ruby_smallest_named_node_covering_bounded(&provider, root, span.start, span.end)
        .filter(|node| node.start_byte() == span.start && node.end_byte() == span.end)
        .and_then(|node| {
            let constructors = ruby_argument_singleton_fresh(node, source)?;
            let context =
                BoundedRubyLookupContext::build(&provider, file, source, root, span.start);
            // The typer assumes `Const.new` builds a `Const`. A modeled
            // external class keeps that promise while the workspace leaves its
            // `new` alone, the guard the external-call path applies to a
            // constructor call. A workspace class proves nothing: `new`,
            // `allocate` and `initialize` (and anything it calls) can install
            // singleton methods no bounded check rules out, and a
            // workspace-class hypothesis could never close a call anyway.
            let constructors_kept = constructors.iter().all(|constructor| {
                constructor
                    .child_by_field_name("receiver")
                    .and_then(|receiver| context.constant_receiver_type(receiver))
                    .is_some_and(|receiver| {
                        provider.fqn(&receiver.owner_fq_name).is_empty()
                            && ruby_caller_file_keeps_method_table(
                                &provider,
                                file,
                                root,
                                *constructor,
                                source,
                                "new",
                            )
                            && ruby.external_singleton_mutation_free(
                                &receiver.owner_fq_name,
                                "new",
                                &|| {
                                    cancellation
                                        .is_none_or(|cancellation| !cancellation.is_cancelled())
                                },
                            )
                    })
            });
            if !constructors_kept {
                return None;
            }
            context.expression_receiver_type(node)
        })
        .filter(|receiver| {
            receiver.mode == RubyReceiverMode::Instance
                && provider.fqn(&receiver.owner_fq_name).is_empty()
        })
        .map(|receiver| receiver.owner_fq_name.into_boxed_str());
    let class = match session.finish(class) {
        BoundedResolution::Complete { value, .. } => value,
        _ => None,
    };
    // The class cannot carry a verdict; the session's joins the current
    // captures, where its ambient marks went.
    analyzer.join_reuse_verdict(
        brokk_bifrost_analysis::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(
            &session,
        ),
    );
    class
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_definition_dispatch<'a>(
    analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<
        'a,
        '_,
    >,
    request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
    source: &std::sync::Arc<str>,
    tree: &Option<tree_sitter::Tree>,
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    _operation: Option<brokk_bifrost_analysis::navigation::NavigationOperation>,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    _go_session: Option<
        &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
    >,
) -> std::ops::ControlFlow<
    brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
    brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
> {
    let mut evidence = CallEvidence::default();
    let outcome = {
        let mut outcome = ruby::resolve_ruby(
            analyzer,
            context.bounded_support(),
            &request.file,
            source,
            tree.as_ref(),
            site,
        );
        if matches!(
            outcome.status,
            DefinitionLookupStatus::NoDefinition
                | DefinitionLookupStatus::UnresolvableImportBoundary
        ) && let Some((proof, identity)) = tree.as_ref().and_then(|tree| {
            ruby::exact_ruby_external_call(
                analyzer,
                &request.file,
                source.as_ref(),
                tree,
                site,
                cancellation,
            )
        }) {
            outcome = boundary_unchecked(
                format!(
                    "`{}` is declared by the activated Ruby model",
                    proof.canonical_callee()
                ),
                UnindexedClaim::external_boundary(identity.owner_fqn(), ClaimSubjectRole::Any),
            );
            let mut reference = outcome.reference.take().unwrap_or_else(|| site.clone());
            reference.text = proof.canonical_callee().to_owned();
            outcome.reference = Some(reference);
            evidence.call_application = proof.call_application();
            evidence.dispatch_extensibility = proof.dispatch_extensibility();
            evidence.exact_external_call = Some(proof);
            evidence.external_callee_identity = Some(identity);
        }
        // #3494: a resolved member call on an exact receiver whose method
        // table is closed selects only the resolver's candidates. Publishing
        // that as a closed bound-receiver selection lets the shared exact
        // member discharge answer the call's dynamic-dispatch gap.
        if outcome.status == DefinitionLookupStatus::Resolved
            && tree.as_ref().is_some_and(|tree| {
                ruby::ruby_member_selection_closed(
                    analyzer,
                    &request.file,
                    source.as_ref(),
                    tree,
                    site,
                    &outcome.definitions,
                    cancellation,
                )
            })
        {
            evidence.call_application = CallApplicationKind::BoundReceiver;
            evidence.dispatch_extensibility = Some(DispatchExtensibility::Closed);
        }
        outcome
    };
    std::ops::ControlFlow::Continue(DefinitionResolution {
        outcome,
        evidence,
        call_binding_discharge_digests: Vec::new(),
    })
}

#[cfg(test)]
mod bounded_tests {
    use brokk_bifrost_analysis::CodeUnitIndex;

    use crate::analyzer::usages::get_definition::ruby::*;

    use brokk_bifrost_ruby::declarations::parse_ruby_tree;

    use brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer;

    use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;

    use brokk_bifrost_core::path_utils::rel_path_string;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_test_macros::hardwon;

    fn ruby_site(
        source: &str,
        file: &ProjectFile,
        needle: &str,
        member: &str,
    ) -> ResolvedReferenceSite {
        let expression_start = source.find(needle).expect("Ruby expression");
        let member_start =
            expression_start + needle.rfind(member).expect("Ruby member within expression");
        let line = source[..member_start]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count();
        brokk_bifrost_analysis::test_support::resolved_reference_site(
            rel_path_string(file),
            member.to_string(),
            Range {
                start_byte: member_start,
                end_byte: member_start + member.len(),
                start_line: line,
                end_line: line,
            },
        )
    }

    #[test]
    #[hardwon(
        "#4271: a class-body call must resolve a singleton method through the implicit class receiver"
    )]
    fn class_body_call_resolves_singleton_method_in_lookup_and_graph() {
        let source = "class Widget\n  def self.helper; end\n  helper\nend\n";
        let fixture =
            AnalyzerFixture::new_for_language(Language::Ruby, &[("class_body.rb", source)]);
        let analyzer = fixture.analyzer.analyzer();
        let file = analyzer
            .analyzed_files()
            .into_iter()
            .next()
            .expect("fixture Ruby file");
        let tree = parse_ruby_tree(source).expect("Ruby tree");
        let site = ruby_site(source, &file, "helper\nend", "helper");
        let support = AnalyzerDefinitionLookup::new(analyzer, Language::None);

        let legacy = resolve_ruby(analyzer, &support, &file, source, Some(&tree), &site);
        let lookup_resolved = legacy.status == DefinitionLookupStatus::Resolved
            && legacy
                .definitions
                .iter()
                .any(|unit| unit.fq_name() == "Widget.helper");

        let ruby = resolve_analyzer::<RubyAnalyzer>(analyzer).expect("Ruby analyzer");
        let target = ruby
            .get_definitions("Widget.helper")
            .into_iter()
            .find(CodeUnit::is_function)
            .expect("class-side helper");
        let candidates = analyzer.analyzed_files().into_iter().collect();
        let usages = crate::analyzer::usages::ruby_graph::RubyUsageGraphStrategy::new()
            .find_graph_usages(analyzer, &[target], &UsageScanScope::new(&candidates), 100);
        let graph_resolved = matches!(
            &usages,
            brokk_bifrost_core::analyzer::usages::outcome::GraphUsageOutcome::Resolved(
                brokk_bifrost_core::analyzer::usages::model::FuzzyResult::Success { hits_by_overload, .. }
            ) if hits_by_overload.values().any(|hits| !hits.is_empty())
        );
        assert!(
            lookup_resolved && graph_resolved,
            "legacy lookup: {legacy:#?}; graph extraction: {usages:#?}"
        );
    }

    #[test]
    #[hardwon(
        "#3529: Ruby conditional-flow fixture requires receiver alternatives to agree before publishing one method target"
    )]
    fn completed_conditional_locals_require_agreeing_receivers() {
        for (alternative, expected) in [("Service.new", true), ("Other.new", false)] {
            let source = format!(
                "class Service\n def run; end\nend\nclass Other\n def run; end\nend\n\
                 def invoke(flag)\n if flag\n service = Service.new\n else\n service = {alternative}\n end\n service.run\nend\n"
            );
            let fixture =
                AnalyzerFixture::new_for_language(Language::Ruby, &[("conditional.rb", &source)]);
            let file = ProjectFile::new(fixture.project_root(), "conditional.rb");
            let tree = parse_ruby_tree(&source).expect("Ruby tree");
            let site = ruby_site(&source, &file, "service.run", "run");
            let outcome = resolve_ruby_bounded(
                fixture.analyzer.analyzer(),
                &file,
                &source,
                Some(&tree),
                &site,
                ReceiverAnalysisBudget::default(),
                None,
            );
            let BoundedResolution::Complete { value, .. } = outcome else {
                panic!("conditional lookup should complete: {outcome:#?}");
            };
            assert_eq!(
                value.status == DefinitionLookupStatus::Resolved,
                expected,
                "{source}: {value:#?}"
            );
            let support =
                AnalyzerDefinitionLookup::new(fixture.analyzer.analyzer(), Language::None);
            let legacy = resolve_ruby(
                fixture.analyzer.analyzer(),
                &support,
                &file,
                &source,
                Some(&tree),
                &site,
            );
            assert_eq!(
                legacy.status == DefinitionLookupStatus::Resolved,
                expected,
                "legacy lookup: {source}: {legacy:#?}"
            );
            if expected {
                assert!(
                    matches!(value.definitions.as_slice(), [definition]
                    if definition.fq_name() == "Service.run"),
                    "{value:#?}"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#3529: Checks a completed conditional-flow join does not erase an earlier traversal-budget stop"
    )]
    fn completed_conditional_join_preserves_budget_exhaustion() {
        let source = format!(
            "class Service\n def run; end\nend\ndef invoke(flag)\n{}service.run\nend\n",
            "if flag\n service = Service.new\nelse\n service = Service.new\nend\n".repeat(32)
        );
        let fixture =
            AnalyzerFixture::new_for_language(Language::Ruby, &[("bounded_join.rb", &source)]);
        let file = ProjectFile::new(fixture.project_root(), "bounded_join.rb");
        let tree = parse_ruby_tree(&source).expect("Ruby tree");
        let site = ruby_site(&source, &file, "service.run", "run");
        // Scope work never refuses (#13216); a cancellation is the stop.
        let cancellation = CancellationToken::cancel_after_checks_for_test(128);
        let outcome = resolve_ruby_bounded(
            fixture.analyzer.analyzer(),
            &file,
            &source,
            Some(&tree),
            &site,
            ReceiverAnalysisBudget::default(),
            Some(&cancellation),
        );
        assert!(
            matches!(outcome, BoundedResolution::Cancelled { .. }),
            "{outcome:#?}"
        );
    }

    fn parenthesized_receiver_outcome(
        depth: usize,
        budget: ReceiverAnalysisBudget,
        cancellation: Option<&CancellationToken>,
    ) -> BoundedResolution<bool> {
        let expression = format!("{}Service{}", "(".repeat(depth), ")".repeat(depth));
        let source = format!("class Service\nend\n{expression}\n");
        let fixture = AnalyzerFixture::new_for_language(
            Language::Ruby,
            &[("parenthesized_receiver.rb", &source)],
        );
        let file = ProjectFile::new(fixture.project_root(), "parenthesized_receiver.rb");
        let tree = parse_ruby_tree(&source).expect("Ruby tree");
        let expression_node = tree
            .root_node()
            .named_child(tree.root_node().named_child_count().saturating_sub(1))
            .expect("parenthesized receiver expression");
        let session = ResolutionSession::bounded(budget, cancellation);
        let ruby =
            resolve_analyzer::<RubyAnalyzer>(fixture.analyzer.analyzer()).expect("Ruby analyzer");
        let support = RubyDefinitionProvider::new(ruby, &session);
        let context = BoundedRubyLookupContext::build(
            &support,
            &file,
            &source,
            tree.root_node(),
            expression_node.start_byte(),
        );
        let resolved = context.expression_receiver_type(expression_node).is_some();
        session.finish(resolved)
    }

    #[test]
    fn bounded_factory_return_uses_exact_limited_parent_owner() {
        let source = r#"
    module Outer
      class Factory
        class Product
          def run
          end
        end

        def self.make
          Product.new
        end
      end
    end

    module Unrelated
      class Factory
        class Product
          def run
          end
        end
      end
    end

    def invoke
      Outer::Factory.make.run
    end
    "#
        .to_string();
        let fixture =
            AnalyzerFixture::new_for_language(Language::Ruby, &[("nested_factory.rb", &source)]);
        let file = ProjectFile::new(fixture.project_root(), "nested_factory.rb");
        let tree = parse_ruby_tree(&source).expect("Ruby tree");
        let ruby =
            resolve_analyzer::<RubyAnalyzer>(fixture.analyzer.analyzer()).expect("Ruby analyzer");
        let methods = ruby.get_definitions("Outer$Factory.make");
        let [method] = methods.as_slice() else {
            panic!("expected nested factory method: {methods:#?}");
        };
        assert_eq!(method.fq_name(), "Outer$Factory.make");
        assert_eq!(method.identifier(), "make");
        let owners = ruby.get_definitions("Outer$Factory");
        assert!(
            owners
                .iter()
                .any(|owner| owner.fq_name() == "Outer$Factory"),
            "expected nested factory owner: {owners:#?}"
        );
        let parent_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let parent_provider = RubyDefinitionProvider::new(ruby, &parent_session);
        let parent = parent_provider.parent(method);
        let parent_outcome = parent_session.finish(parent);
        let BoundedResolution::Complete {
            value: Some(parent),
            ..
        } = parent_outcome
        else {
            panic!("bounded nested factory parent was not proven: {parent_outcome:#?}");
        };
        assert_eq!(parent.fq_name(), "Outer$Factory");
        let call_start = source
            .rfind("Outer::Factory.make.run")
            .expect("nested factory call");
        let member_start = call_start + "Outer::Factory.make.".len();
        let line = source[..member_start]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count();
        let site = ResolvedReferenceSite {
            path: rel_path_string(&file),
            text: "run".to_string(),
            range: Range {
                start_byte: member_start,
                end_byte: member_start + "run".len(),
                start_line: line,
                end_line: line,
            },
            focus_start_byte: member_start,
            focus_end_byte: member_start + "run".len(),
        };

        let outcome = resolve_ruby_bounded(
            fixture.analyzer.analyzer(),
            &file,
            &source,
            Some(&tree),
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        );
        let BoundedResolution::Complete { value, .. } = outcome else {
            panic!("nested Ruby factory lookup should complete: {outcome:#?}");
        };
        assert!(
            matches!(
                value.definitions.as_slice(),
                [definition] if definition.fq_name() == "Outer$Factory$Product.run"
            ),
            "{value:#?}"
        );
    }

    #[test]
    fn parenthesized_receiver_unwrap_is_fully_budgeted_and_cancellable() {
        let BoundedResolution::Complete {
            value: true,
            work: shallow_work,
        } = parenthesized_receiver_outcome(1, ReceiverAnalysisBudget::default(), None)
        else {
            panic!("shallow parenthesized Ruby receiver should resolve");
        };
        let BoundedResolution::Complete {
            value: true,
            work: deep_work,
        } = parenthesized_receiver_outcome(256, ReceiverAnalysisBudget::default(), None)
        else {
            panic!("deep parenthesized Ruby receiver should resolve iteratively");
        };
        assert!(
            deep_work.scope_nodes >= shallow_work.scope_nodes + 255,
            "each parenthesis transition must be charged: shallow={shallow_work:?}, deep={deep_work:?}"
        );

        let cancellation =
            CancellationToken::cancel_after_checks_for_test(shallow_work.scope_nodes + 16);
        assert!(matches!(
            parenthesized_receiver_outcome(
                256,
                ReceiverAnalysisBudget::default(),
                Some(&cancellation),
            ),
            BoundedResolution::Cancelled { .. }
        ));
    }

    #[test]
    fn bounded_constant_path_walk_is_iterative_and_budgeted() {
        let expected = (0..128)
            .map(|index| format!("Namespace{index}"))
            .collect::<Vec<_>>();
        let source = format!("{}\n", expected.join("::"));
        let fixture =
            AnalyzerFixture::new_for_language(Language::Ruby, &[("deep_constant.rb", &source)]);
        let file = ProjectFile::new(fixture.project_root(), "deep_constant.rb");
        let tree = parse_ruby_tree(&source).expect("Ruby tree");
        let path_node = tree
            .root_node()
            .named_child(0)
            .expect("qualified constant expression");
        assert_eq!(path_node.kind(), "scope_resolution");
        let ruby =
            resolve_analyzer::<RubyAnalyzer>(fixture.analyzer.analyzer()).expect("Ruby analyzer");

        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        let support = RubyDefinitionProvider::new(ruby, &session);
        let context =
            BoundedRubyLookupContext::build(&support, &file, &source, tree.root_node(), 0);
        let path = context
            .constant_name_path(path_node)
            .expect("deep path should fit the ordinary receiver budget");
        assert_eq!(path.segments, expected);
        assert!(!path.absolute);
        assert!(matches!(
            session.finish(()),
            BoundedResolution::Complete { .. }
        ));

        let cancellation = CancellationToken::cancel_after_checks_for_test(32);
        let session =
            ResolutionSession::bounded(ReceiverAnalysisBudget::default(), Some(&cancellation));
        let support = RubyDefinitionProvider::new(ruby, &session);
        let context =
            BoundedRubyLookupContext::build(&support, &file, &source, tree.root_node(), 0);
        assert!(context.constant_name_path(path_node).is_none());
        assert!(matches!(
            session.finish(()),
            BoundedResolution::Cancelled { .. }
        ));
    }
}
