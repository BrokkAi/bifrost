//! The analyzer-resident products Ruby's language logic resolves through.
//!
//! `RubyAnalyzer` owns memoized query state, which stays in
//! `brokk-bifrost-analysis` because
//! `IAnalyzer::update`/`update_all` rebuild the analyzer wholesale through
//! `Self::from_inner`. What crosses the crate line is the *decision* that fills
//! each cell -- the builders in [`crate::imports`], [`crate::mixins`] and
//! [`crate::hierarchy`] -- plus this trait, which is how a free function reaches
//! back for a memoized product without naming the analyzer type.
//!
//! Two members are load-bearing beyond their signature:
//!
//! * [`RubySource::forward_owner_relation_facts`] is the one accessor with no
//!   landed precedent. Its body reads `TreeSitterAnalyzer::fetch_file_state`,
//!   whose `Arc<FileState>` is crate-private to analysis, so it stays there and
//!   hands the decoded facts across (the Py-2 `collect_bounded` precedent).
//! * [`RubySource::all_files`] is `TreeSitterAnalyzer::all_files`, i.e. the
//!   analyzed *live* file set. `CodeUnitIndex::analyzed_files` is a different
//!   query, so this is spelled out rather than inferred from the supertrait.

use crate::mixins::RubyOwnerRelationFact;
use brokk_bifrost_core::analyzer::capabilities::{ImportAnalysisProvider, TypeHierarchyProvider};
use brokk_bifrost_core::analyzer::model::RubyMethodDispatchMode;
use brokk_bifrost_core::analyzer::type_relations::{TypeRelation, TypeRelationKind};
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, ProjectFile};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::sync::Arc;

/// A single canonical load candidate and its available workspace authority.
#[derive(Clone, Debug)]
pub enum RequiredFileCandidate {
    Indexed(ProjectFile),
    UnindexedPresent(ProjectFile),
    Unavailable(ProjectFile),
    ProvenAbsent,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RequiredFileCandidate {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + match self {
                Self::Indexed(file) | Self::UnindexedPresent(file) | Self::Unavailable(file) => {
                    file.retained_bytes()
                        .saturating_sub(std::mem::size_of::<ProjectFile>())
                }
                Self::ProvenAbsent => 0,
            }
    }
}

pub trait RubySource: CodeUnitIndex + TypeHierarchyProvider + ImportAnalysisProvider {
    fn retention_budget(&self) -> &brokk_bifrost_core::retention_budget::RetentionBudget;
    /// Probe one structurally selected load candidate, including absent paths.
    fn required_file_exists(&self, file: &ProjectFile) -> bool;

    /// Classify a single-candidate load without treating unknown as absent.
    fn required_file_candidate(&self, file: &ProjectFile) -> RequiredFileCandidate;

    /// Whether a load target that exists lies outside the indexed workspace,
    /// reporting it as unavailable structure when it does.
    ///
    /// The require closure does not follow an edge to such a file, so the
    /// report made here is what keeps an answer built from the remaining files
    /// incomplete. The default indexes every existing candidate.
    fn reports_unindexed_load_target(&self, _file: &ProjectFile) -> bool {
        false
    }

    /// Replay the unavailable candidate's typed cause on the current query.
    fn report_unavailable_load_target(&self, file: &ProjectFile) {
        self.reports_unindexed_load_target(file);
    }

    /// The analyzed live file set (`TreeSitterAnalyzer::all_files`).
    fn all_files(&self) -> Vec<ProjectFile>;

    /// Source inventory before publication filtering. Missing files must stay
    /// in readiness/autoload censuses; None means the inventory is unavailable.
    fn source_files(&self) -> Option<Vec<ProjectFile>>;

    /// Workspace-wide `autoload :Const, "path"` edges, keyed by the `$`-joined
    /// constant name. Built by [`crate::imports::build_autoload_constant_files`].
    #[allow(clippy::type_complexity)]
    fn autoload_constant_files(
        &self,
    ) -> Option<
        std::sync::Arc<
            brokk_bifrost_core::retention_budget::Accounted<HashMap<String, HashSet<ProjectFile>>>,
        >,
    >;

    /// Complete canonical load syntax; None means unavailable and must not be
    /// cached as an empty set or reconstructed from source bytes.
    fn source_facts(
        &self,
        file: &ProjectFile,
    ) -> Option<brokk_bifrost_core::analyzer::ruby_facts::RubyFileSourceInfo>;

    /// Whether `Gemfile`/`Gemfile.lock` declare rails or zeitwerk. Built by
    /// [`crate::imports::detect_zeitwerk_autoload_conventions`].
    fn has_zeitwerk_autoload_conventions(&self) -> bool;

    fn zeitwerk_autoload_files(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<ProjectFile>>>;

    fn zeitwerk_consumer_files(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<ProjectFile>>>;

    fn zeitwerk_autoload_code_units(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>>;

    /// `required_files` inverted over the whole workspace, memoized through the
    /// analyzer's budgeted memo.
    fn reverse_import_index(
        &self,
    ) -> Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
        >,
    >;

    /// The resolved `include`/`prepend`/`extend` graph. Built by
    /// [`crate::mixins::ruby_collect_mixin_relations`].
    fn mixin_relations(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<TypeRelation>>>;

    /// Built by [`build_ruby_semantic_facts`].
    fn semantic_facts(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<RubySemanticFacts>>;

    /// Class, module and constant declarations indexed by trailing
    /// identifier. Built by
    /// [`crate::hierarchy::build_ruby_constants_by_identifier`].
    fn constants_by_identifier(
        &self,
    ) -> std::sync::Arc<
        brokk_bifrost_core::retention_budget::Accounted<HashMap<String, Vec<CodeUnit>>>,
    >;

    /// The persisted per-method dispatch mode, defaulting to `Instance`.
    fn method_dispatch_mode(&self, unit: &CodeUnit) -> RubyMethodDispatchMode;

    /// The decoded superclass and mixin relations declared by `owner`, read out
    /// of the analyzer's persisted per-file state. See this module's note.
    fn forward_owner_relation_facts(&self, owner: &CodeUnit) -> Vec<RubyOwnerRelationFact>;
}

/// The workspace-wide ancestry and mixin projection every proven method or
/// constant resolution reads. Populated only for a target-scoped scan; the
/// target-free lookup path resolves the same questions forward, per owner.
pub struct RubySemanticFacts {
    pub ancestors: HashMap<String, HashSet<String>>,
    pub mixin_included_owners: HashMap<String, Vec<String>>,
    pub mixin_prepended_owners: HashMap<String, Vec<String>>,
    pub mixin_class_owners: HashMap<String, Vec<String>>,
}

pub fn build_ruby_semantic_facts(ruby: &dyn RubySource) -> RubySemanticFacts {
    let mut ancestors = HashMap::default();
    let mut mixin_included_owners: HashMap<String, Vec<String>> = HashMap::default();
    let mut mixin_prepended_owners: HashMap<String, Vec<String>> = HashMap::default();
    let mut mixin_class_owners: HashMap<String, Vec<String>> = HashMap::default();

    for unit in ruby
        .all_declarations()
        .filter(|unit| unit.is_class() || unit.is_module())
    {
        let direct = ruby
            .get_direct_ancestors(&unit)
            .definite()
            .to_vec()
            .into_iter()
            .map(|ancestor| ancestor.fq_name())
            .collect();
        ancestors.insert(unit.fq_name(), direct);
    }

    for relation in ruby.mixin_relations().iter() {
        let entry = match relation.kind {
            TypeRelationKind::MixinInclude => &mut mixin_included_owners,
            TypeRelationKind::MixinPrepend => &mut mixin_prepended_owners,
            TypeRelationKind::MixinExtend => &mut mixin_class_owners,
            _ => continue,
        };
        push_ordered_mixin(entry, relation.from.fq_name(), relation.to.fq_name());
    }

    RubySemanticFacts {
        ancestors,
        mixin_included_owners,
        mixin_prepended_owners,
        mixin_class_owners,
    }
}

fn push_ordered_mixin(index: &mut HashMap<String, Vec<String>>, from: String, to: String) {
    let owners = index.entry(from).or_default();
    if !owners.contains(&to) {
        owners.push(to);
    }
}
