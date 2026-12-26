use crate::declarations::{RubyFieldScope, RubyNamePath, extract_name_path, ruby_node_text};
use crate::graph::RubyGraphSource;
use crate::graph::syntax::is_declaration_constant;
use crate::graph_support::RubySource;
use crate::imports::{is_ruby_autoload_symbol_argument, ruby_symbol_name};
use crate::mixins::{
    RubyConstantPath, RubySuperclass, resolve_ruby_constant_path, ruby_forward_mixin_specs,
    ruby_forward_superclass_targets,
};
use brokk_bifrost_core::analyzer::memo_attribution::{
    MemoAttribution, MemoCapability, ReplayingMemo, ReplayingMemoEntry,
};
use brokk_bifrost_core::analyzer::model::RubyMethodDispatchMode;
use brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows;
use brokk_bifrost_core::analyzer::type_relations::TypeRelationKind;
use brokk_bifrost_core::analyzer::{BoundedDefinitionLookup, CodeUnit, ProjectFile};
#[cfg(test)]
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_core::request_memo::RequestMemo;
#[cfg(test)]
use brokk_bifrost_core::retention_budget::RetentionBudget;
use brokk_bifrost_core::retention_budget::{BudgetedValue, RetainedBytes};
use std::hash::Hash;
use std::sync::Arc;
use tree_sitter::Node;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RubyTargetKind {
    TypeOrConstant,
    Method,
    Field(RubyFieldScope),
}

pub struct RubyTargetSpec {
    pub target: CodeUnit,
    pub kind: RubyTargetKind,
    pub member_name: String,
    pub field_owner: Option<String>,
}

pub struct RubyFieldTarget {
    pub owner: String,
    pub scope: RubyFieldScope,
    pub member: String,
}

pub struct RubyConstantReference {
    pub unit: CodeUnit,
    pub is_autoload_symbol: bool,
}

/// The class, module and constant declarations by identifier. A scan holds one
/// per scan: the owner may refuse to retain it, and each fetch then rebuilds it
/// from every Ruby declaration.
pub type RubyConstantsByIdentifier = Arc<
    brokk_bifrost_core::retention_budget::Accounted<
        brokk_bifrost_core::hash::HashMap<String, Vec<CodeUnit>>,
    >,
>;

/// Lazily shares one constants index for the duration of a scan.
///
/// The index is built outside the lock and published by whichever file gets
/// there first: the fill may run on the rayon pool, and a worker blocked in
/// `get_or_init` while that fill waits for it could deadlock.
#[derive(Default)]
pub struct SharedConstantsIndex(std::sync::OnceLock<RubyConstantsByIdentifier>);

impl SharedConstantsIndex {
    pub fn get(
        &self,
        build: impl FnOnce() -> RubyConstantsByIdentifier,
    ) -> &RubyConstantsByIdentifier {
        if let Some(index) = self.0.get() {
            return index;
        }
        let index = build();
        self.0.get_or_init(|| index)
    }
}

/// What a constant reference node denotes. A file's load closure only bounds
/// what it provably sees (Ruby constants are process-global), so a reference
/// the closure does not resolve may still name a workspace constant. Nothing
/// the reference writes before its terminal name bounds that: a scope can be
/// an alias, an inherited or included namespace, a multiple assignment or a
/// `const_set` the declaration index does not see (#22088).
pub enum RubyConstantOutcome {
    /// Resolved through the load closure: a proven reference to `unit`.
    Resolved(RubyConstantReference),
    /// Unresolved: every workspace class, module and constant named
    /// `terminal` is a candidate, never an absence. Look them up with
    /// [`RubySemanticIndex::constants_by_identifier`].
    MayDenote {
        terminal: String,
        is_autoload_symbol: bool,
    },
    /// Excluded syntax: not a constant reference.
    NoMatch,
}

impl RubyTargetSpec {
    pub fn from_target<A: MemoAttribution>(
        graph: &RubyGraphSource<'_, A>,
        ruby: &dyn RubySource,
        target: &CodeUnit,
    ) -> Option<Self> {
        if target.is_field()
            && let Some(field) = ruby_field_target(target)
        {
            return Some(Self {
                target: target.clone(),
                kind: RubyTargetKind::Field(field.scope),
                member_name: field.member,
                field_owner: Some(field.owner),
            });
        }
        if target.is_class() || target.is_module() || target.is_field() {
            return Some(Self {
                target: target.clone(),
                kind: RubyTargetKind::TypeOrConstant,
                member_name: target.identifier().to_string(),
                field_owner: None,
            });
        }
        if target.is_function() {
            let class_side_declaration = matches!(
                ruby.method_dispatch_mode(target),
                RubyMethodDispatchMode::Singleton | RubyMethodDispatchMode::ModuleFunction
            );
            if graph.index.parent_of(target).is_none() && class_side_declaration {
                return None;
            }
            return Some(Self {
                target: target.clone(),
                kind: RubyTargetKind::Method,
                member_name: target.identifier().to_string(),
                field_owner: None,
            });
        }
        None
    }
}

pub fn ruby_field_target(target: &CodeUnit) -> Option<RubyFieldTarget> {
    let member = target.identifier();
    // fqname-M4: `owner` below is compared against a package-less class-name
    // reference-text `owner` parsed at a field-reference site (see
    // `field_reference_matches_target`); `fq.parent()`/`default_parent_fq_name`
    // would render the package-qualified owner, a different string that would
    // never match there.
    let short_name = target.short_name();
    if member.starts_with("@@") {
        let owner = short_name.strip_suffix(&format!(".{member}"))?;
        return (!owner.is_empty()).then(|| RubyFieldTarget {
            owner: owner.to_string(),
            scope: RubyFieldScope::ClassVariable,
            member: member.to_string(),
        });
    }
    if member.starts_with('@') {
        let singleton_suffix = format!(".$singleton.{member}");
        if let Some(owner) = short_name.strip_suffix(&singleton_suffix) {
            return (!owner.is_empty()).then(|| RubyFieldTarget {
                owner: owner.to_string(),
                scope: RubyFieldScope::SingletonClass,
                member: member.to_string(),
            });
        }
        let owner = short_name.strip_suffix(&format!(".{member}"))?;
        return (!owner.is_empty()).then(|| RubyFieldTarget {
            owner: owner.to_string(),
            scope: RubyFieldScope::Instance,
            member: member.to_string(),
        });
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReceiverMode {
    Instance,
    Class,
    TopLevel,
}

#[derive(Clone, Copy)]
pub enum ExplicitReceiverLookup {
    Bare,
    ReceiverOnly,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ReceiverType {
    pub owner_fq_name: String,
    pub mode: ReceiverMode,
}

struct MemoEntry<V, R> {
    entry: Arc<ReplayingMemoEntry<V, R>>,
    bytes: usize,
}
impl<V, R> RetainedBytes for MemoEntry<V, R> {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(self.bytes)
    }
}
type ResolutionMemo<K, V, R> = ReplayingMemo<RequestMemo<K, MemoEntry<V, R>>>;

/// The region name for one memo and receipt key type. A `RetentionBudget`
/// pins each region name to one key and value type for the owner's life,
/// and the memo values carry `MemoAttribution::Key`, so indexes built with
/// different receipt types against one owner need distinct names. Each
/// (memo, key type) pair leaks one short string once; the registry index
/// keeps names unique even when two types share a `type_name`.
fn memo_region_name<K: 'static>(memo: &'static str) -> &'static str {
    static NAMES: std::sync::OnceLock<
        std::sync::Mutex<
            brokk_bifrost_core::hash::HashMap<(&'static str, std::any::TypeId), &'static str>,
        >,
    > = std::sync::OnceLock::new();
    let mut names = NAMES
        .get_or_init(Default::default)
        .lock()
        .expect("Ruby memo region names poisoned");
    let index = names.len();
    names
        .entry((memo, std::any::TypeId::of::<K>()))
        .or_insert_with(|| {
            Box::leak(format!("{memo}:{}#{index}", std::any::type_name::<K>()).into_boxed_str())
        })
}

fn read_memo<K, V, A, E>(
    memo: &ResolutionMemo<K, V, A::Key>,
    attribution: &MemoCapability<A>,
    key: &K,
    build: impl FnOnce() -> Result<V, E>,
) -> Result<V, E>
where
    K: Clone + Eq + Hash + Send + Sync + RetainedBytes + 'static,
    V: Clone + Send + Sync + RetainedBytes + 'static,
    A: MemoAttribution,
{
    // Keep the region guard pinned until the replayed value has been cloned.
    let mut guard: Option<BudgetedValue<MemoEntry<V, A::Key>>> = None;
    let value = memo.read(attribution, |cache, capture| {
        if let Some(hit) = cache.get(key) {
            let entry = Arc::clone(&hit.entry);
            guard = Some(hit);
            return Ok(entry);
        }
        let entry = capture.try_build(build)?;
        if entry
            .retainable_in(brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Unit)
        {
            let bytes = brokk_bifrost_core::allocation_size::allocation_size(
                std::mem::size_of::<ReplayingMemoEntry<V, A::Key>>()
                    + 2 * std::mem::size_of::<usize>(),
            )
            .saturating_add(
                entry
                    .value()
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<V>()),
            )
            .saturating_add(entry.allocated_read_bytes(A::key_retained_bytes));
            let entry = Arc::new(entry);
            guard = Some(cache.insert(
                key.clone(),
                MemoEntry {
                    entry: Arc::clone(&entry),
                    bytes,
                },
            ));
            Ok(entry)
        } else {
            brokk_bifrost_core::profile_count!("memo.not_retained.unit", 1);
            Ok(Arc::new(entry))
        }
    })?;
    let result = (*value).clone();
    drop(value);
    drop(guard);
    Ok(result)
}

pub struct RubySemanticIndex<'a, A: MemoAttribution> {
    pub graph: RubyGraphSource<'a, A>,
    pub ruby: &'a dyn RubySource,
    target: Option<CodeUnit>,
    direct_requires:
        ResolutionMemo<ProjectFile, Vec<crate::graph_support::RequiredFileCandidate>, A::Key>,
    forward_owner_facts: ResolutionMemo<String, RubyForwardOwnerFacts, A::Key>,
    factory_return_cache: ResolutionMemo<FactoryInferenceKey, Option<String>, A::Key>,
}

/// The files one Ruby file can see through its require closure.
pub struct RubyRequireClosure {
    pub files: HashSet<ProjectFile>,
    /// Whether a require edge in the closure named a file outside the indexed
    /// workspace. The declarations of that file, and of whatever it requires,
    /// are missing from `files`, and the source has reported the file as
    /// unavailable structure. A name resolved from a partial closure is a
    /// candidate, never a proof: the missing file can reopen a class, redefine
    /// a method or declare a nearer constant. An absence proves nothing either.
    pub partial: bool,
}

impl RubyRequireClosure {
    /// The files, for a caller whose answer is a proof or an inference another
    /// answer builds on: `None` when the closure is partial.
    pub fn whole(self) -> Option<HashSet<ProjectFile>> {
        (!self.partial).then_some(self.files)
    }
}

/// [`RubyRequireClosure`] as a limited batch, for a caller that charges the
/// walk against a budget.
pub struct BoundedRubyRequireClosure {
    pub rows: LimitedQueryRows<ProjectFile>,
    /// See [`RubyRequireClosure::partial`].
    pub partial: bool,
}

#[derive(Clone, Default)]
struct RubyForwardOwnerFacts {
    ancestors: Vec<String>,
    included: Vec<String>,
    prepended: Vec<String>,
    extended: Vec<String>,
}

impl RetainedBytes for RubyForwardOwnerFacts {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + [
                &self.ancestors,
                &self.included,
                &self.prepended,
                &self.extended,
            ]
            .into_iter()
            .map(|v| {
                v.retained_bytes()
                    .saturating_sub(std::mem::size_of::<Vec<String>>())
            })
            .sum::<usize>()
    }
}
impl<'a, A: MemoAttribution> RubySemanticIndex<'a, A> {
    pub fn build(
        graph: RubyGraphSource<'a, A>,
        ruby: &'a dyn RubySource,
        spec: &RubyTargetSpec,
    ) -> Self {
        Self::build_with_target(graph, ruby, Some(spec.target.clone()))
    }

    pub fn build_for_lookup(graph: RubyGraphSource<'a, A>, ruby: &'a dyn RubySource) -> Self {
        Self::build_with_target(graph, ruby, None)
    }

    fn build_with_target(
        graph: RubyGraphSource<'a, A>,
        ruby: &'a dyn RubySource,
        target: Option<CodeUnit>,
    ) -> Self {
        Self {
            graph,
            ruby,
            target,
            direct_requires: ReplayingMemo::new(RequestMemo::new(
                ruby.retention_budget(),
                memo_region_name::<A::Key>("ruby.direct_requires"),
            )),
            forward_owner_facts: ReplayingMemo::new(RequestMemo::new(
                ruby.retention_budget(),
                memo_region_name::<A::Key>("ruby.forward_owner_facts"),
            )),
            factory_return_cache: ReplayingMemo::new(RequestMemo::new(
                ruby.retention_budget(),
                memo_region_name::<A::Key>("ruby.factory_return"),
            )),
        }
    }

    pub(super) fn factory_return(
        &self,
        key: FactoryInferenceKey,
        build: impl FnOnce() -> Option<String>,
    ) -> Option<String> {
        read_memo(
            &self.factory_return_cache,
            self.graph.attribution,
            &key,
            || Ok::<_, std::convert::Infallible>(build()),
        )
        .expect("factory return build is infallible")
    }

    /// The files `file` can see: itself, the indexed project files it requires,
    /// transitively, and the Zeitwerk autoload tree when it is a consumer.
    ///
    /// `None` when `file`, or an indexed file in its closure, has no load facts.
    /// A require target outside the indexed workspace is a boundary instead:
    /// see [`RubyRequireClosure::partial`].
    pub fn visible_files_from(&self, file: &ProjectFile) -> Option<RubyRequireClosure> {
        let mut files = HashSet::default();
        files.insert(file.clone());
        if let Some(zeitwerk_files) =
            crate::imports::ruby_zeitwerk_visible_files_for(self.ruby, file)
        {
            files.extend(zeitwerk_files.iter().cloned());
        }
        let mut partial = false;
        let mut stack = self.indexed_required_files(file, &mut partial)?;
        while let Some(next) = stack.pop() {
            if !files.insert(next.clone()) {
                continue;
            }
            stack.extend(self.indexed_required_files(&next, &mut partial)?);
        }
        Some(RubyRequireClosure { files, partial })
    }

    /// Follows only explicit project-local `require` edges and stops when the
    /// dependency closure is too broad for a latency-sensitive caller.
    ///
    /// The batch is incomplete, with no rows, when the closure holds more than
    /// `max_files` or when an indexed file in it has no load facts. Either way
    /// it reports the files visited before the walk stopped, so a caller that
    /// charges inspected rows pays for the walk and not for its limit. A
    /// require target outside the indexed workspace does not stop the walk:
    /// the batch stays complete and [`BoundedRubyRequireClosure::partial`] is
    /// set.
    ///
    /// Diagnostics use this instead of the navigation-oriented visibility
    /// closure. Callers that want convention-derived Zeitwerk visibility must
    /// continue using [`Self::visible_files_from`].
    pub fn visible_files_from_bounded(
        &self,
        file: &ProjectFile,
        max_files: usize,
    ) -> BoundedRubyRequireClosure {
        let mut visible = HashSet::default();
        let mut partial = false;
        let mut stack = vec![file.clone()];
        while let Some(next) = stack.pop() {
            if !visible.insert(next.clone()) {
                continue;
            }
            let required = (visible.len() <= max_files)
                .then(|| self.indexed_required_files(&next, &mut partial))
                .flatten();
            let Some(required) = required else {
                return BoundedRubyRequireClosure {
                    rows: LimitedQueryRows::incomplete(Vec::new(), visible.len()),
                    partial,
                };
            };
            stack.extend(required);
        }
        let inspected = visible.len();
        BoundedRubyRequireClosure {
            rows: LimitedQueryRows::complete(visible.into_iter().collect(), inspected),
            partial,
        }
    }

    /// The require targets of `file` that the workspace indexed, or `None` when
    /// `file` has no load facts.
    ///
    /// Ruby resolves a load target by probing the disk, so an edge can name a
    /// file this analyzer generation never indexed: one outside the selected
    /// sources of a scoped session, an ignored file, a non-Ruby file. Such an
    /// edge is not followed and sets `partial`; the source reports the target
    /// as unavailable structure. Its facts are not produced on demand.
    ///
    /// An indexed file without load facts is a different case and still fails
    /// the walk: a parse refusal or a store error is not a boundary.
    fn indexed_required_files(
        &self,
        file: &ProjectFile,
        partial: &mut bool,
    ) -> Option<Vec<ProjectFile>> {
        use crate::graph_support::RequiredFileCandidate;
        let candidates = read_memo(&self.direct_requires, self.graph.attribution, file, || {
            crate::imports::ruby_required_file_candidates_checked(self.ruby, self.graph.token, file)
                .ok_or(())
        })
        .ok()?;
        let mut files = Vec::new();
        // Replay the path-specific cause for every query, including memo hits.
        for candidate in candidates {
            match candidate {
                RequiredFileCandidate::Indexed(target) => {
                    let unindexed = self.ruby.reports_unindexed_load_target(&target);
                    *partial |= unindexed;
                    if !unindexed {
                        files.push(target);
                    }
                }
                RequiredFileCandidate::UnindexedPresent(target) => {
                    self.ruby.reports_unindexed_load_target(&target);
                    *partial = true;
                }
                RequiredFileCandidate::Unavailable(target) => {
                    self.ruby.report_unavailable_load_target(&target);
                    *partial = true;
                }
                RequiredFileCandidate::ProvenAbsent => {}
            }
        }
        Some(files)
    }

    pub fn resolve_constant(
        &self,
        file: &ProjectFile,
        visible_files: &HashSet<ProjectFile>,
        lexical_stack: &[String],
        node: Node<'_>,
        source: &str,
    ) -> Option<CodeUnit> {
        let path = extract_name_path(node, source);
        self.resolve_constant_path(file, visible_files, lexical_stack, &path, true, None)
    }

    /// [`Self::resolve_constant`] for a constant written in the superclass
    /// clause of the class `class_fq_name` defines. Ruby evaluates the clause
    /// before the class constant exists, so the class never binds as a name
    /// in it (`module Admin; class Base < Base`), as in the persisted
    /// superclass relation.
    pub fn resolve_superclass_constant(
        &self,
        file: &ProjectFile,
        visible_files: &HashSet<ProjectFile>,
        lexical_stack: &[String],
        node: Node<'_>,
        source: &str,
        class_fq_name: &str,
    ) -> Option<CodeUnit> {
        let path = extract_name_path(node, source);
        self.resolve_constant_path(
            file,
            visible_files,
            lexical_stack,
            &path,
            true,
            Some(class_fq_name),
        )
    }

    /// Resolves only indexed declarations in the supplied project-local
    /// visibility closure. This avoids initializing the workspace-wide
    /// `autoload` index for conservative, latency-sensitive diagnostics.
    pub fn resolve_project_local_constant(
        &self,
        file: &ProjectFile,
        visible_files: &HashSet<ProjectFile>,
        lexical_stack: &[String],
        node: Node<'_>,
        source: &str,
    ) -> Option<CodeUnit> {
        let path = extract_name_path(node, source);
        self.resolve_constant_path(file, visible_files, lexical_stack, &path, false, None)
    }

    /// Whether the workspace declares the constant path `node` spells anywhere
    /// at all, ignoring which files the referencing file can reach.
    ///
    /// [`Self::resolve_constant`] answers the navigation question -- can this
    /// file reach the declaration -- and a cross-workspace boundary claim must
    /// not be built on it. A project file that declares the constant without
    /// being required is still a workspace declaration, and reporting the
    /// reference as leaving the workspace would be false. This is the weaker,
    /// visibility-blind question such a claim has to ask first.
    pub fn declares_constant_anywhere(
        &self,
        lexical_stack: &[String],
        node: Node<'_>,
        source: &str,
    ) -> bool {
        let path = extract_name_path(node, source);
        let Some(candidates) =
            constant_lookup_candidates(lexical_stack, &path.segments, path.absolute)
        else {
            return false;
        };
        candidates
            .iter()
            .any(|candidate| self.graph.index.definitions(candidate).next().is_some())
    }

    pub fn resolve_constant_name(
        &self,
        file: &ProjectFile,
        visible_files: &HashSet<ProjectFile>,
        lexical_stack: &[String],
        name: &str,
    ) -> Option<CodeUnit> {
        self.resolve_constant_path(
            file,
            visible_files,
            lexical_stack,
            &RubyNamePath {
                segments: vec![name.to_string()],
                absolute: false,
            },
            true,
            None,
        )
    }

    fn resolve_constant_path(
        &self,
        file: &ProjectFile,
        visible_files: &HashSet<ProjectFile>,
        lexical_stack: &[String],
        path: &RubyNamePath,
        include_autoload: bool,
        unbound: Option<&str>,
    ) -> Option<CodeUnit> {
        let candidates = constant_lookup_candidates(lexical_stack, &path.segments, path.absolute)?;

        candidates.into_iter().find_map(|candidate| {
            if unbound == Some(candidate.as_str()) {
                return None;
            }
            let autoload_files = if include_autoload {
                crate::imports::ruby_autoload_visible_files_for_constant(self.ruby, &candidate)?
            } else {
                HashSet::default()
            };
            self.graph.index.definitions(&candidate).find(|unit| {
                visible_files.contains(unit.source())
                    || unit.source() == file
                    || autoload_files.contains(unit.source())
            })
        })
    }

    /// Class, module and constant declarations by identifier: the candidates
    /// of a [`RubyConstantOutcome::MayDenote`] are the bucket of its terminal.
    pub fn constants_by_identifier(&self) -> RubyConstantsByIdentifier {
        self.ruby.constants_by_identifier()
    }

    pub fn target_matches_constant(&self, unit: &CodeUnit) -> bool {
        self.target
            .as_ref()
            .is_some_and(|target| unit == target || unit.fq_name() == target.fq_name())
    }

    pub fn resolve_method_candidates(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &HashSet<ProjectFile>,
        receiver: &ReceiverType,
        member: &str,
    ) -> Vec<CodeUnit> {
        self.method_candidates(support, visible_files, receiver, member, None)
    }

    /// [`Self::resolve_method_candidates`], reporting where the group it
    /// returns was found (#1477).
    ///
    /// The lookup returns the first non-empty group it reaches, so one owner
    /// and one edge describe every candidate in that group. A caller that does
    /// not ask keeps the plain entry point and pays nothing.
    pub fn resolve_method_candidates_traced(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &HashSet<ProjectFile>,
        receiver: &ReceiverType,
        member: &str,
        find: &mut Option<RubyMethodFind>,
    ) -> Vec<CodeUnit> {
        self.method_candidates(support, visible_files, receiver, member, Some(find))
    }

    fn method_candidates(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &HashSet<ProjectFile>,
        receiver: &ReceiverType,
        member: &str,
        mut find: Option<&mut Option<RubyMethodFind>>,
    ) -> Vec<CodeUnit> {
        let visible_files: Vec<ProjectFile> = visible_files.iter().cloned().collect();
        let mut seen = HashSet::default();
        let mut push_owner = |owner: &str, mode: RubyMethodLookupMode, out: &mut Vec<CodeUnit>| {
            for unit in support.members_for_owner_name(owner, owner, member) {
                if unit.is_function()
                    && visible_files.contains(unit.source())
                    && ruby_method_lookup_mode_matches(self.ruby, &unit, mode)
                    && seen.insert(unit.clone())
                {
                    out.push(unit);
                }
            }
        };

        match receiver.mode {
            ReceiverMode::TopLevel => {
                self.resolve_top_level_method_candidates(support, &visible_files, member)
            }
            ReceiverMode::Instance => {
                for owner in self.forward_receiver_owner_lookup_order(
                    support,
                    &visible_files,
                    &receiver.owner_fq_name,
                ) {
                    let mut prepended = Vec::new();
                    let mut prepended_from = None;
                    for mixin in self
                        .mixin_owners(
                            support,
                            &visible_files,
                            &owner,
                            TypeRelationKind::MixinPrepend,
                        )
                        .into_iter()
                        .rev()
                    {
                        push_owner(&mixin, RubyMethodLookupMode::InstanceMethod, &mut prepended);
                        if !prepended.is_empty() {
                            prepended_from = Some(mixin);
                            break;
                        }
                    }
                    if !prepended.is_empty() {
                        record_find(
                            &mut find,
                            &owner,
                            prepended_from,
                            Some(TypeRelationKind::MixinPrepend),
                            false,
                        );
                        return prepended;
                    }

                    let mut direct = Vec::new();
                    push_owner(&owner, RubyMethodLookupMode::InstanceMethod, &mut direct);
                    if !direct.is_empty() {
                        record_find(&mut find, &owner, None, None, false);
                        return direct;
                    }

                    let mut included = Vec::new();
                    let mut included_from = None;
                    for mixin in self
                        .mixin_owners(
                            support,
                            &visible_files,
                            &owner,
                            TypeRelationKind::MixinInclude,
                        )
                        .into_iter()
                        .rev()
                    {
                        push_owner(&mixin, RubyMethodLookupMode::InstanceMethod, &mut included);
                        if !included.is_empty() {
                            included_from = Some(mixin);
                            break;
                        }
                    }
                    if !included.is_empty() {
                        record_find(
                            &mut find,
                            &owner,
                            included_from,
                            Some(TypeRelationKind::MixinInclude),
                            false,
                        );
                        return included;
                    }
                }
                Vec::new()
            }
            ReceiverMode::Class => {
                for owner in self.forward_receiver_owner_lookup_order(
                    support,
                    &visible_files,
                    &receiver.owner_fq_name,
                ) {
                    let mut direct = Vec::new();
                    push_owner(&owner, RubyMethodLookupMode::SingletonMethod, &mut direct);
                    if !direct.is_empty() {
                        record_find(&mut find, &owner, None, None, true);
                        return direct;
                    }

                    let mut extended = Vec::new();
                    let mut extended_from = None;
                    for mixin in self
                        .mixin_owners(
                            support,
                            &visible_files,
                            &owner,
                            TypeRelationKind::MixinExtend,
                        )
                        .into_iter()
                        .rev()
                    {
                        push_owner(&mixin, RubyMethodLookupMode::InstanceMethod, &mut extended);
                        if !extended.is_empty() {
                            extended_from = Some(mixin);
                            break;
                        }
                    }
                    if !extended.is_empty() {
                        record_find(
                            &mut find,
                            &owner,
                            extended_from,
                            Some(TypeRelationKind::MixinExtend),
                            true,
                        );
                        return extended;
                    }
                }
                Vec::new()
            }
        }
    }

    pub fn resolve_bare_method_candidates(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &HashSet<ProjectFile>,
        receiver: &ReceiverType,
        member: &str,
    ) -> Vec<CodeUnit> {
        self.bare_method_candidates(support, visible_files, receiver, member, None)
    }

    /// [`Self::resolve_bare_method_candidates`], reporting where the group it
    /// returns was found (#1477).
    ///
    /// A bare name that falls through to the top-level scope reports no find:
    /// a top-level method belongs to no owner, so there is nothing to
    /// attribute it to.
    pub fn resolve_bare_method_candidates_traced(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &HashSet<ProjectFile>,
        receiver: &ReceiverType,
        member: &str,
        find: &mut Option<RubyMethodFind>,
    ) -> Vec<CodeUnit> {
        self.bare_method_candidates(support, visible_files, receiver, member, Some(find))
    }

    fn bare_method_candidates(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &HashSet<ProjectFile>,
        receiver: &ReceiverType,
        member: &str,
        find: Option<&mut Option<RubyMethodFind>>,
    ) -> Vec<CodeUnit> {
        let candidates = self.method_candidates(support, visible_files, receiver, member, find);
        if !candidates.is_empty() || receiver.mode == ReceiverMode::TopLevel {
            return candidates;
        }
        let visible_files: Vec<ProjectFile> = visible_files.iter().cloned().collect();
        self.resolve_top_level_method_candidates(support, &visible_files, member)
    }

    /// The direct ancestors of `owner`: the exact edges
    /// [`Self::forward_ancestor_lookup_order`] walks, before it flattens them
    /// into a lookup order that no longer says which owner reached which.
    pub fn direct_ancestor_owners(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &[ProjectFile],
        owner: &str,
    ) -> Vec<String> {
        self.forward_owner_facts(support, visible_files, owner)
            .ancestors
    }

    /// The class or module declaration `owner` names, as the lookup resolves
    /// it: an indexed class or module of that exact fq name, visible from the
    /// referencing file.
    pub fn owner_unit(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &[ProjectFile],
        owner: &str,
    ) -> Option<CodeUnit> {
        support.fqn(owner).into_iter().find(|unit| {
            (unit.is_class() || unit.is_module())
                && unit.fq_name() == owner
                && visible_files.contains(unit.source())
        })
    }

    fn resolve_top_level_method_candidates(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &[ProjectFile],
        member: &str,
    ) -> Vec<CodeUnit> {
        support
            .file_identifier_in_files(visible_files, member)
            .into_iter()
            .filter(|unit| {
                unit.is_function()
                    && unit.identifier() == member
                    && self.graph.index.parent_of(unit).is_none()
                    && !ruby_method_lookup_mode_matches(
                        self.ruby,
                        unit,
                        RubyMethodLookupMode::SingletonMethod,
                    )
            })
            .collect()
    }

    fn mixin_owners(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &[ProjectFile],
        owner: &str,
        kind: TypeRelationKind,
    ) -> Vec<String> {
        let facts = self.forward_owner_facts(support, visible_files, owner);
        match kind {
            TypeRelationKind::MixinInclude => facts.included,
            TypeRelationKind::MixinPrepend => facts.prepended,
            TypeRelationKind::MixinExtend => facts.extended,
            _ => Vec::new(),
        }
    }

    pub fn forward_ancestor_lookup_order(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &[ProjectFile],
        owner: &str,
    ) -> Vec<String> {
        let mut out = Vec::new();
        let mut visited = HashSet::default();
        let mut stack = self
            .forward_owner_facts(support, visible_files, owner)
            .ancestors;
        stack.reverse();
        while let Some(candidate) = stack.pop() {
            if !visited.insert(candidate.clone()) {
                continue;
            }
            out.push(candidate.clone());
            let mut next = self
                .forward_owner_facts(support, visible_files, &candidate)
                .ancestors;
            next.reverse();
            stack.extend(next);
        }
        out
    }

    fn forward_receiver_owner_lookup_order(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &[ProjectFile],
        owner: &str,
    ) -> Vec<String> {
        let mut owners = vec![owner.to_string()];
        owners.extend(self.forward_ancestor_lookup_order(support, visible_files, owner));
        owners
    }

    fn forward_owner_facts(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &[ProjectFile],
        owner: &str,
    ) -> RubyForwardOwnerFacts {
        read_memo(
            &self.forward_owner_facts,
            self.graph.attribution,
            &owner.to_string(),
            || {
                let owner_units = support
                    .fqn(owner)
                    .into_iter()
                    .filter(|unit| {
                        (unit.is_class() || unit.is_module())
                            && unit.fq_name() == owner
                            && visible_files.contains(unit.source())
                    })
                    .collect::<Vec<_>>();
                let specs = owner_units
                    .iter()
                    .flat_map(|unit| ruby_forward_mixin_specs(self.ruby, unit))
                    .collect::<Vec<_>>();
                let mut facts = RubyForwardOwnerFacts::default();
                for spec in specs {
                    let Some(target) =
                        self.resolve_forward_owner_path(support, visible_files, &spec.path, None)
                    else {
                        continue;
                    };
                    match spec.kind {
                        TypeRelationKind::MixinInclude => facts.included.push(target),
                        TypeRelationKind::MixinPrepend => facts.prepended.push(target),
                        TypeRelationKind::MixinExtend => facts.extended.push(target),
                        _ => {}
                    }
                }
                // An expression superclass names no declaration.
                for path in owner_units
                    .iter()
                    .flat_map(|unit| ruby_forward_superclass_targets(self.ruby, unit))
                    .filter_map(|superclass| match superclass {
                        RubySuperclass::Path(path) => Some(path),
                        RubySuperclass::Expression(_) => None,
                    })
                {
                    if let Some(target) =
                        self.resolve_forward_owner_path(support, visible_files, &path, Some(owner))
                    {
                        facts.ancestors.push(target);
                    }
                }
                // Ruby ignores a repeated `include`, `prepend` or
                // `extend` of a module, so its first position stands.
                // A class reopened under another nesting can write one
                // module twice through different paths, not adjacently.
                for targets in [
                    &mut facts.ancestors,
                    &mut facts.included,
                    &mut facts.prepended,
                    &mut facts.extended,
                ] {
                    let mut seen = HashSet::default();
                    targets.retain(|target| seen.insert(target.clone()));
                }

                Ok::<_, std::convert::Infallible>(facts)
            },
        )
        .expect("owner fact build is infallible")
    }

    /// The `include`/`prepend`/`extend` targets every visible declaration of
    /// `owner` writes, each bound by Ruby's lexical constant lookup alone.
    /// `None` when any written mixin does not bind to exactly one visible
    /// class or module. A closure proof cannot rest on method lookup's
    /// best-effort same-identifier fallback (#20229): a same-named module in an
    /// unrelated namespace is not the module Ruby binds, and an unbound name
    /// leaves the ancestry open. Unlike the analyzer's workspace mixin graph,
    /// this reads only `owner`'s declarations, so a warm per-call query stays
    /// bounded by the ancestry it asks about.
    pub fn forward_mixin_targets(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &[ProjectFile],
        owner: &str,
    ) -> Option<Vec<String>> {
        let mut owner_units = support
            .fqn(owner)
            .into_iter()
            .filter(|unit| {
                (unit.is_class() || unit.is_module())
                    && unit.fq_name() == owner
                    && visible_files.contains(unit.source())
            })
            .collect::<Vec<_>>();
        owner_units.sort();
        owner_units.dedup();
        owner_units
            .iter()
            .flat_map(|unit| ruby_forward_mixin_specs(self.ruby, unit))
            .map(|spec| {
                resolve_ruby_constant_path(
                    &spec.path,
                    |name| {
                        let mut found = support.fqn(name);
                        found.retain(|unit| visible_files.contains(unit.source()));
                        found
                    },
                    |_| Vec::new(),
                )
                .resolved()
                .map(|unit| unit.fq_name())
            })
            .collect()
    }

    /// Resolve one superclass or mixin path an owner writes, among the visible
    /// files, the way method lookup resolves it. `superclass_of` names the
    /// class whose superclass `path` is: Ruby evaluates a superclass before
    /// the class constant exists, so the class never binds as its own
    /// superclass and the lookup continues outward past it.
    pub fn resolve_forward_owner_path(
        &self,
        support: &dyn BoundedDefinitionLookup,
        visible_files: &[ProjectFile],
        path: &RubyConstantPath,
        superclass_of: Option<&str>,
    ) -> Option<String> {
        let admissible = |unit: &CodeUnit| {
            visible_files.contains(unit.source())
                && superclass_of.is_none_or(|owner| unit.fq_name() != owner)
        };
        resolve_ruby_constant_path(
            path,
            |name| {
                let mut found = support.fqn(name);
                found.retain(|unit| admissible(unit));
                found
            },
            |identifier| {
                let mut found = support.file_identifier_in_files(visible_files, identifier);
                found.retain(|unit| admissible(unit));
                found
            },
        )
        .resolved()
        .map(|unit| unit.fq_name())
    }
}

/// Where a method lookup found the group of candidates it returned (#1477).
///
/// The lookup walks the receiver's ancestor order and returns the first
/// non-empty group it reaches, so exactly one owner and one edge describe
/// every candidate in that group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RubyMethodFind {
    /// The owner in the receiver's ancestor lookup order the group was
    /// reached from.
    pub reached_from: String,
    /// The owner that declares the group: `reached_from` itself, or the module
    /// `mixin` names.
    pub owner: String,
    /// The mixin edge from `reached_from` to `owner`, absent when the group
    /// was declared by `reached_from` itself.
    pub mixin: Option<TypeRelationKind>,
    /// Whether the lookup was on the owner's class side.
    pub class_side: bool,
}

/// Record one find, when the caller asked for one. Every argument is a fact
/// the branch that calls this has just decided; nothing here re-derives one.
fn record_find(
    find: &mut Option<&mut Option<RubyMethodFind>>,
    reached_from: &str,
    mixin_owner: Option<String>,
    mixin: Option<TypeRelationKind>,
    class_side: bool,
) {
    let Some(slot) = find.as_deref_mut() else {
        return;
    };
    debug_assert_eq!(
        mixin_owner.is_some(),
        mixin.is_some(),
        "a mixin edge and the module it reaches are recorded together"
    );
    *slot = Some(RubyMethodFind {
        owner: mixin_owner.unwrap_or_else(|| reached_from.to_owned()),
        reached_from: reached_from.to_owned(),
        mixin,
        class_side,
    });
}

#[derive(Clone, Copy)]
pub enum RubyMethodLookupMode {
    InstanceMethod,
    SingletonMethod,
}

pub fn ruby_dispatch_matches_lookup_mode(
    declaration: RubyMethodDispatchMode,
    mode: RubyMethodLookupMode,
) -> bool {
    matches!(
        (declaration, mode),
        (
            RubyMethodDispatchMode::Instance,
            RubyMethodLookupMode::InstanceMethod
        ) | (
            RubyMethodDispatchMode::Singleton,
            RubyMethodLookupMode::SingletonMethod
        ) | (RubyMethodDispatchMode::ModuleFunction, _)
    )
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub struct FactoryInferenceKey {
    pub method: CodeUnit,
    pub invocation_owner_fq_name: String,
}

impl RetainedBytes for FactoryInferenceKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .method
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<CodeUnit>())
            + self
                .invocation_owner_fq_name
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<String>())
    }
}
pub struct FactoryInferenceFrame {
    pub method: CodeUnit,
    pub invocation_owner_fq_name: String,
}

pub enum FactoryMethodOutcome {
    Owner(String),
    Chain(Vec<FactoryInferenceFrame>),
    Unknown,
}

pub fn ruby_method_lookup_mode_matches(
    ruby: &dyn RubySource,
    unit: &CodeUnit,
    mode: RubyMethodLookupMode,
) -> bool {
    ruby_dispatch_matches_lookup_mode(ruby.method_dispatch_mode(unit), mode)
}

fn constant_lookup_candidates(
    lexical_stack: &[String],
    segments: &[String],
    absolute: bool,
) -> Option<Vec<String>> {
    if segments.is_empty() {
        return None;
    }

    let (constant_name, owner_segments) = segments.split_last().expect("nonempty path");
    let name = segments.join("$");
    let mut candidates = Vec::new();
    if !absolute {
        for owner in lexical_stack.iter().rev() {
            candidates.push(format!("{owner}${name}"));
            let field_owner = if owner_segments.is_empty() {
                owner.clone()
            } else {
                format!("{owner}${}", owner_segments.join("$"))
            };
            candidates.push(format!("{field_owner}.{constant_name}"));
        }
    }
    candidates.push(name);
    if !owner_segments.is_empty() {
        candidates.push(format!("{}.{constant_name}", owner_segments.join("$")));
    }

    Some(candidates)
}

/// The terminal name of a constant reference: `Widget` in `Widget`,
/// `A::B::Widget`, `::Widget` and `self::Widget`.
fn constant_terminal_name<'s>(node: Node<'_>, source: &'s str) -> Option<&'s str> {
    let name = if node.kind() == "scope_resolution" {
        node.child_by_field_name("name")?
    } else {
        node
    };
    Some(ruby_node_text(name, source).trim())
}

fn may_denote_terminal(node: Node<'_>, source: &str) -> RubyConstantOutcome {
    match constant_terminal_name(node, source) {
        Some(terminal) => RubyConstantOutcome::MayDenote {
            terminal: terminal.to_owned(),
            is_autoload_symbol: false,
        },
        None => RubyConstantOutcome::NoMatch,
    }
}

pub fn resolve_constant_reference<A: MemoAttribution>(
    semantic: &RubySemanticIndex<'_, A>,
    file: &ProjectFile,
    visible_files: &HashSet<ProjectFile>,
    lexical_stack: &[String],
    node: Node<'_>,
    source: &str,
) -> RubyConstantOutcome {
    use RubyConstantOutcome::{MayDenote, NoMatch, Resolved};
    if is_ruby_autoload_symbol_argument(node, source) {
        let Some(name) = ruby_symbol_name(node, source) else {
            return NoMatch;
        };
        return match semantic.resolve_constant_name(file, visible_files, lexical_stack, &name) {
            Some(unit) => Resolved(RubyConstantReference {
                unit,
                is_autoload_symbol: true,
            }),
            None => MayDenote {
                terminal: name,
                is_autoload_symbol: true,
            },
        };
    }
    if !matches!(node.kind(), "constant" | "scope_resolution") || is_declaration_constant(node) {
        return NoMatch;
    }
    // The name of `A::B` or `::B` belongs to its parent path, which resolves
    // it in the path's scope. Resolved alone it would bind lexically, so
    // `::Base` inside `module Outer` would also reference `Outer::Base`.
    if node.kind() == "constant"
        && node.parent().is_some_and(|parent| {
            parent.kind() == "scope_resolution" && parent.child_by_field_name("name") == Some(node)
        })
    {
        return NoMatch;
    }
    let mut current = node;
    let mut superclass_of = None;
    let mut type_scopes = 0;
    while let Some(parent) = current.parent() {
        if parent.kind() == "superclass" && superclass_of.is_none() {
            superclass_of = parent.parent();
        }
        if matches!(parent.kind(), "class" | "module") {
            type_scopes += 1;
        }
        current = parent;
    }
    let Some(class) = superclass_of else {
        return match semantic.resolve_constant(file, visible_files, lexical_stack, node, source) {
            Some(unit) => Resolved(RubyConstantReference {
                unit,
                is_autoload_symbol: false,
            }),
            None => may_denote_terminal(node, source),
        };
    };
    // Both graph walks visit the superclass before entering the class and
    // again during ordinary descent. The superclass belongs to the outer cref.
    // Recovery can leave a superclass outside any class, so the stack can be
    // empty here.
    let lexical_stack = match lexical_stack.split_last() {
        Some((_, outer)) if lexical_stack.len() == type_scopes => outer,
        _ => lexical_stack,
    };
    let Some(class_name) = class.child_by_field_name("name") else {
        return NoMatch;
    };
    let name = extract_name_path(class_name, source);
    let mut class_segments = match lexical_stack.last() {
        Some(scope) if !name.absolute => vec![scope.clone()],
        _ => Vec::new(),
    };
    class_segments.extend(name.segments);
    let class_fq_name = class_segments.join("$");
    match semantic.resolve_superclass_constant(
        file,
        visible_files,
        lexical_stack,
        node,
        source,
        &class_fq_name,
    ) {
        Some(unit) => Resolved(RubyConstantReference {
            unit,
            is_autoload_symbol: false,
        }),
        None => may_denote_terminal(node, source),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_memos_with_different_receipt_types_share_an_owner() {
        let budget = RetentionBudget::new(1 << 20);
        let unit: RequestMemo<ProjectFile, MemoEntry<Vec<ProjectFile>, ()>> =
            RequestMemo::new(&budget, memo_region_name::<()>("ruby.direct_requires"));
        drop(unit);
        let other: RequestMemo<ProjectFile, MemoEntry<Vec<ProjectFile>, u32>> =
            RequestMemo::new(&budget, memo_region_name::<u32>("ruby.direct_requires"));
        drop(other);
        assert_eq!(
            memo_region_name::<()>("ruby.direct_requires"),
            memo_region_name::<()>("ruby.direct_requires")
        );
    }
    use brokk_bifrost_core::analyzer::capabilities::{
        HierarchyOpenReason, ImportAnalysisProvider, TypeHierarchyProvider,
    };
    use brokk_bifrost_core::analyzer::model::Range;
    use brokk_bifrost_core::analyzer::parsed_file::ParsedFile;
    use brokk_bifrost_core::analyzer::project::Project;
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    use brokk_bifrost_core::analyzer::ruby_facts::RubyFileSourceInfo;
    use brokk_bifrost_core::analyzer::{CodeUnitIndex, Language};
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::BTreeSet;
    use std::sync::Arc;

    // The parser and the persisted relation reader evolve independently. The
    // fixture reads the actual parser projection, including reopenings; unused
    // services panic so a new dependency cannot silently pass with fake data.
    struct Fixture {
        budget: RetentionBudget,
        files: Vec<(ProjectFile, ParsedFile)>,
        autoload: HashMap<String, HashSet<ProjectFile>>,
        empty: HashSet<ProjectFile>,
    }

    impl Default for Fixture {
        fn default() -> Self {
            Self {
                budget: RetentionBudget::new(u64::MAX),
                files: Vec::new(),
                autoload: HashMap::default(),
                empty: HashSet::default(),
            }
        }
    }
    impl Fixture {
        fn add(&mut self, name: &str, source: &str) -> ProjectFile {
            let file = ProjectFile::new(std::env::temp_dir().join("ruby-resolution"), name);
            let tree = crate::declarations::parse_ruby_tree(source).unwrap();
            assert!(!tree.root_node().has_error(), "{source}");
            let parsed = crate::adapter::parse_ruby_file(&file, source, &tree);
            self.files.push((file.clone(), parsed));
            file
        }
        fn parsed(&self, file: &ProjectFile) -> &ParsedFile {
            &self.files.iter().find(|(path, _)| path == file).unwrap().1
        }
    }

    impl CodeUnitIndex for Fixture {
        fn project(&self) -> &dyn Project {
            unimplemented!()
        }
        fn languages(&self) -> BTreeSet<Language> {
            [Language::Ruby].into_iter().collect()
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            Box::new(
                self.files
                    .iter()
                    .flat_map(|(_, parsed)| parsed.declarations().iter().cloned()),
            )
        }
        fn definitions(&self, name: &str) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            let name = name.to_string();
            Box::new(
                self.all_declarations()
                    .filter(move |unit| unit.fq_name() == name),
            )
        }
        fn parent_of(&self, unit: &CodeUnit) -> Option<CodeUnit> {
            self.parsed(unit.source())
                .children
                .iter()
                .find(|(_, children)| children.contains(unit))
                .map(|(owner, _)| owner.clone())
        }
        fn search_definitions(&self, _: &str, _: bool) -> BTreeSet<CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit(&self, _: &ProjectFile, _: &Range) -> Option<CodeUnit> {
            None
        }
        fn enclosing_code_unit_for_lines(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
        ) -> Option<CodeUnit> {
            None
        }
        fn get_skeleton(&self, _: &CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_skeleton_header(&self, _: &CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_sources(&self, _: &CodeUnit, _: bool) -> BTreeSet<String> {
            unimplemented!()
        }
    }
    impl TypeHierarchyProvider for Fixture {
        fn get_direct_ancestors(
            &self,
            unit: &CodeUnit,
        ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
            crate::hierarchy::ruby_direct_ancestors(self, unit).answer()
        }
        fn get_direct_descendants(
            &self,
            _: &CodeUnit,
        ) -> brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer {
            unimplemented!()
        }
    }
    impl ImportAnalysisProvider for Fixture {
        fn imported_code_units_of(
            &self,
            _: &ProjectFile,
        ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>> {
            brokk_bifrost_core::analyzer::capabilities::uncharged_imported_code_units(
                || -> HashSet<CodeUnit> { unimplemented!() },
            )
        }
        fn referencing_files_of(&self, _: &ProjectFile) -> HashSet<ProjectFile> {
            unimplemented!()
        }
    }
    impl RubySource for Fixture {
        fn retention_budget(&self) -> &RetentionBudget {
            &self.budget
        }
        fn required_file_exists(&self, file: &ProjectFile) -> bool {
            self.files.iter().any(|(candidate, _)| candidate == file)
        }

        fn required_file_candidate(
            &self,
            file: &ProjectFile,
        ) -> crate::graph_support::RequiredFileCandidate {
            if self.required_file_exists(file) {
                crate::graph_support::RequiredFileCandidate::Indexed(file.clone())
            } else {
                crate::graph_support::RequiredFileCandidate::ProvenAbsent
            }
        }

        fn all_files(&self) -> Vec<ProjectFile> {
            self.files.iter().map(|(file, _)| file.clone()).collect()
        }
        fn source_files(&self) -> Option<Vec<ProjectFile>> {
            Some(self.all_files())
        }
        fn source_facts(&self, _: &ProjectFile) -> Option<RubyFileSourceInfo> {
            Some(RubyFileSourceInfo {
                loads: Vec::new(),
                source_bytes: 0,
                has_parse_errors: false,
                runtime_boundary: None,
            })
        }
        fn autoload_constant_files(
            &self,
        ) -> Option<
            std::sync::Arc<
                brokk_bifrost_core::retention_budget::Accounted<
                    HashMap<String, HashSet<ProjectFile>>,
                >,
            >,
        > {
            Some(std::sync::Arc::new(
                brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                    &brokk_bifrost_core::retention_budget::RetentionBudget::new(u64::MAX),
                    self.autoload.clone(),
                    0,
                ),
            ))
        }
        fn has_zeitwerk_autoload_conventions(&self) -> bool {
            false
        }
        fn zeitwerk_autoload_files(
            &self,
        ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<ProjectFile>>>
        {
            std::sync::Arc::new(
                brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                    &brokk_bifrost_core::retention_budget::RetentionBudget::new(u64::MAX),
                    self.empty.clone(),
                    0,
                ),
            )
        }
        fn zeitwerk_consumer_files(
            &self,
        ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<ProjectFile>>>
        {
            std::sync::Arc::new(
                brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                    &brokk_bifrost_core::retention_budget::RetentionBudget::new(u64::MAX),
                    self.empty.clone(),
                    0,
                ),
            )
        }
        fn zeitwerk_autoload_code_units(
            &self,
        ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<HashSet<CodeUnit>>>
        {
            unimplemented!()
        }
        fn reverse_import_index(
            &self,
        ) -> Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>,
            >,
        > {
            unimplemented!()
        }
        fn mixin_relations(
            &self,
        ) -> std::sync::Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                Vec<brokk_bifrost_core::analyzer::type_relations::TypeRelation>,
            >,
        > {
            unimplemented!()
        }
        fn semantic_facts(
            &self,
        ) -> std::sync::Arc<
            brokk_bifrost_core::retention_budget::Accounted<
                crate::graph_support::RubySemanticFacts,
            >,
        > {
            unimplemented!()
        }
        fn constants_by_identifier(
            &self,
        ) -> std::sync::Arc<
            brokk_bifrost_core::retention_budget::Accounted<HashMap<String, Vec<CodeUnit>>>,
        > {
            std::sync::Arc::new(
                brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                    &brokk_bifrost_core::retention_budget::RetentionBudget::new(u64::MAX),
                    crate::hierarchy::build_ruby_constants_by_identifier(self),
                    0,
                ),
            )
        }
        fn method_dispatch_mode(&self, unit: &CodeUnit) -> RubyMethodDispatchMode {
            self.parsed(unit.source())
                .ruby_method_dispatch_modes
                .get(unit)
                .copied()
                .unwrap_or(RubyMethodDispatchMode::Instance)
        }
        fn forward_owner_relation_facts(
            &self,
            unit: &CodeUnit,
        ) -> Vec<crate::mixins::RubyOwnerRelationFact> {
            let parsed = self.parsed(unit.source());
            parsed
                .raw_supertypes
                .get(unit)
                .into_iter()
                .flatten()
                .zip(
                    parsed
                        .supertype_lookup_paths
                        .get(unit)
                        .into_iter()
                        .flatten(),
                )
                .filter_map(|(raw, encoded)| crate::mixins::decode_owner_relation(encoded, raw))
                .collect()
        }
    }
    impl BoundedDefinitionLookup for Fixture {
        fn fqn(&self, name: &str) -> Vec<CodeUnit> {
            self.definitions(name).collect()
        }
        fn fqn_in_language(&self, name: &str, _: Language) -> Vec<CodeUnit> {
            self.fqn(name)
        }
        fn file_identifier(&self, file: &ProjectFile, name: &str) -> Vec<CodeUnit> {
            self.parsed(file)
                .declarations()
                .iter()
                .filter(|unit| unit.identifier() == name)
                .cloned()
                .collect()
        }
        fn members_for_owner_name(&self, owner: &str, _: &str, name: &str) -> Vec<CodeUnit> {
            self.fqn(&format!("{owner}.{name}"))
        }
        fn fqn_direct_children(&self, _: &str) -> Vec<CodeUnit> {
            unimplemented!()
        }
        fn package_exists(&self, _: &str) -> bool {
            unimplemented!()
        }
        fn package_exists_in_language(&self, _: &str, _: Language) -> bool {
            unimplemented!()
        }
        fn fqn_prefix_exists(&self, _: &str) -> bool {
            unimplemented!()
        }
    }

    // No storage is involved in this grammar/reader fixture. The scope still
    // bounds the lifetime of every graph view, like the production scope.
    impl QueryScope for Fixture {}

    use brokk_bifrost_core::analyzer::memo_attribution::MemoCapability;

    struct TestAttribution;
    impl MemoAttribution for TestAttribution {
        type Key = ();
        fn key_retained_bytes(_: &()) -> usize {
            0
        }
        fn is_capturing(&self) -> bool {
            false
        }
        fn capture_identity(
            &self,
        ) -> Option<brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity> {
            None
        }
        #[track_caller]
        fn record_unattributed(&self) {
            panic!("fixture has no captures")
        }
        fn capture<T>(
            &self,
            build: impl FnOnce() -> T,
        ) -> (
            T,
            brokk_bifrost_core::analyzer::memo_attribution::CapturedMemoReads<()>,
            Option<brokk_bifrost_core::analyzer::memo_attribution::CaptureIdentity>,
        ) {
            (
                build(),
                brokk_bifrost_core::analyzer::memo_attribution::CapturedMemoReads::flat(
                    Arc::from([]),
                    false,
                    brokk_bifrost_core::analyzer::memo_attribution::ReadChannels::default(),
                    None,
                    None,
                ),
                None,
            )
        }
        fn capture_authority<T>(
            &self,
            build: impl FnOnce() -> T,
        ) -> (
            T,
            brokk_bifrost_core::analyzer::memo_attribution::CapturedMemoReads<()>,
        ) {
            let (value, reads, _) = self.capture(build);
            (value, reads)
        }
        fn replay(
            &self,
            _: &brokk_bifrost_core::analyzer::memo_attribution::CapturedMemoReads<()>,
        ) {
            panic!("fixture has no captures")
        }
    }
    fn with_semantic(
        fixture: &Fixture,
        read: impl FnOnce(&RubySemanticIndex<'_, TestAttribution>),
    ) {
        let definitions =
            |consumer: &mut dyn FnMut(&dyn BoundedDefinitionLookup)| consumer(fixture);
        let attribution = MemoCapability::new(TestAttribution);
        let graph = RubyGraphSource {
            attribution: &attribution,
            token: fixture.token(),
            index: fixture,
            definitions: &definitions,
        };
        read(&RubySemanticIndex::build_for_lookup(graph, fixture));
    }

    #[test]
    fn all_ruby_request_memos_preserve_results_when_retention_is_refused() {
        fn run(retain: bool) -> (Vec<ProjectFile>, Vec<String>, Option<String>) {
            let mut fixture = Fixture::default();
            if !retain {
                fixture.budget = RetentionBudget::retain_nothing();
            }
            let file = fixture.add("memo.rb", "class Owner; def make; end; end");
            let method = fixture.all_declarations().next().unwrap();
            let key = FactoryInferenceKey {
                method,
                invocation_owner_fq_name: "Owner".to_string(),
            };
            let mut result = None;
            with_semantic(&fixture, |index| {
                for _ in 0..2 {
                    let mut partial = false;
                    let requires = index.indexed_required_files(&file, &mut partial).unwrap();
                    assert!(!partial);
                    let owners = index
                        .forward_owner_facts(&fixture, std::slice::from_ref(&file), "Owner")
                        .ancestors;
                    let factory = index.factory_return(key.clone(), || Some("Owner".to_string()));
                    let current = (requires, owners, factory);
                    if let Some(previous) = &result {
                        assert_eq!(previous, &current);
                    }
                    result = Some(current);
                }
            });
            result.unwrap()
        }
        assert_eq!(run(true), run(false));
    }

    #[test]
    fn request_memo_charges_replays_and_retires() {
        use brokk_bifrost_core::analyzer::memo_attribution::{
            CaptureIdentity, CapturedMemoReads, ReadChannels,
        };
        use std::cell::Cell;
        struct Recording<'a>(&'a Cell<usize>);
        impl MemoAttribution for Recording<'_> {
            type Key = ();
            fn key_retained_bytes(_: &()) -> usize {
                0
            }
            fn is_capturing(&self) -> bool {
                true
            }
            fn capture_identity(&self) -> Option<CaptureIdentity> {
                Some(CaptureIdentity(1))
            }
            fn record_unattributed(&self) {
                panic!("unexpected detached read")
            }
            fn capture<T>(
                &self,
                build: impl FnOnce() -> T,
            ) -> (T, CapturedMemoReads<()>, Option<CaptureIdentity>) {
                let value = build();
                let reads = CapturedMemoReads::flat(
                    Arc::from([()]),
                    false,
                    ReadChannels::default(),
                    None,
                    None,
                );
                self.replay(&reads);
                (value, reads, Some(CaptureIdentity(1)))
            }
            fn replay(&self, reads: &CapturedMemoReads<()>) {
                assert_eq!(reads.named_read_count(), 1);
                self.0.set(self.0.get() + 1);
            }
            fn capture_authority<T>(
                &self,
                build: impl FnOnce() -> T,
            ) -> (T, CapturedMemoReads<()>) {
                let (v, r, _) = self.capture(build);
                (v, r)
            }
        }
        for capacity in [u64::MAX, 0] {
            let budget = if capacity == 0 {
                RetentionBudget::retain_nothing()
            } else {
                RetentionBudget::new(capacity)
            };
            let baseline = budget.accounted_bytes();
            let replayed = Cell::new(0);
            let builds = Cell::new(0);
            let attr = MemoCapability::new(Recording(&replayed));
            let run = || {
                let memo = ReplayingMemo::new(RequestMemo::new(&budget, "ruby.test"));
                for _ in 0..2 {
                    let result = read_memo(&memo, &attr, &"key".to_string(), || {
                        builds.set(builds.get() + 1);
                        Ok::<_, ()>("value".to_string())
                    })
                    .unwrap();
                    assert_eq!(result, "value");
                }
                assert_eq!(replayed.get(), 2);
                assert_eq!(builds.get(), if capacity == 0 { 2 } else { 1 });
                if capacity != 0 {
                    assert!(budget.accounted_bytes() > baseline);
                }
            };
            run();
            assert_eq!(budget.accounted_bytes(), baseline);
            if capacity != 0 {
                let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let memo = ReplayingMemo::new(RequestMemo::new(&budget, "ruby.unwind"));
                    read_memo(&memo, &attr, &"key".to_string(), || {
                        Ok::<_, ()>("value".to_string())
                    })
                    .unwrap();
                    assert!(budget.accounted_bytes() > baseline);
                    panic!("exercise unwind");
                }));
                assert!(unwind.is_err());
                assert_eq!(budget.accounted_bytes(), baseline);
            }
        }
    }

    #[test]
    #[hardwon(
        "826c41013fe0: quicksilver round 10 on brokk-bifrost-ruby: lexical scalar constants must precede root classes"
    )]
    fn lexical_constant_and_qualified_prefix_resolution() {
        let mut fixture = Fixture::default();
        let file = fixture.add(
            "names.rb",
            "class Token; end; module Outer; Token = 7; end; module Left; class Same; end; end",
        );
        with_semantic(&fixture, |semantic| {
            let visible = [file.clone()].into_iter().collect();
            assert_eq!(
                semantic
                    .resolve_constant_name(&file, &visible, &["Outer".into()], "Token")
                    .unwrap()
                    .fq_name(),
                "Outer.Token"
            );
            let tree = crate::declarations::parse_ruby_tree("::Token").unwrap();
            assert_eq!(
                semantic
                    .resolve_constant(
                        &file,
                        &visible,
                        &["Outer".into()],
                        tree.root_node().named_child(0).unwrap(),
                        "::Token"
                    )
                    .unwrap()
                    .fq_name(),
                "Token"
            );
            assert_eq!(
                semantic.resolve_forward_owner_path(
                    &fixture,
                    &[file],
                    &RubyConstantPath {
                        segments: vec!["Missing".into(), "Same".into()],
                        absolute: false,
                        nesting: vec!["Client".into()],
                    },
                    None
                ),
                None
            );
            assert_eq!(
                crate::hierarchy::ruby_resolve_supertype(
                    &fixture,
                    &fixture.fqn("Token").pop().unwrap(),
                    &RubyConstantPath {
                        segments: vec!["Missing".into(), "Same".into()],
                        absolute: false,
                        nesting: Vec::new(),
                    }
                ),
                crate::mixins::RubyConstantResolution::Unresolved
            );
        });
    }

    #[test]
    #[hardwon(
        "826c41013fe0: quicksilver round 10 on brokk-bifrost-ruby: superclass usages must not resolve again inside the new class scope"
    )]
    fn superclass_reference_uses_enclosing_scope_only() {
        let source = "module Outer; class Base; end; class Child < Base; class Base; end; end; end";
        let mut fixture = Fixture::default();
        let file = fixture.add("superclass.rb", source);
        with_semantic(&fixture, |semantic| {
            let visible = [file.clone()].into_iter().collect();
            let tree = crate::declarations::parse_ruby_tree(source).unwrap();
            let mut stack = vec![tree.root_node()];
            let mut visited = 0;
            while let Some(node) = stack.pop() {
                if node.kind() == "class" && node.child_by_field_name("superclass").is_some() {
                    crate::graph::syntax::for_each_ruby_superclass_constant(node, |constant| {
                        if constant.kind() == "constant" {
                            visited += 1;
                            for lexical in [
                                vec!["Outer".into()],
                                vec!["Outer".into(), "Outer$Child".into()],
                            ] {
                                let RubyConstantOutcome::Resolved(reference) =
                                    resolve_constant_reference(
                                        semantic, &file, &visible, &lexical, constant, source,
                                    )
                                else {
                                    panic!("superclass constant must resolve");
                                };
                                assert_eq!(reference.unit.fq_name(), "Outer$Base");
                            }
                        }
                    });
                }
                brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(
                    node, &mut stack,
                );
            }
            assert_eq!(visited, 1);
        });
    }

    #[test]
    #[hardwon(
        "#7287: in review, a module included again from a reopened block under another nesting kept a second, later position"
    )]
    fn reopened_mixins_keep_first_position() {
        let mut fixture = Fixture::default();
        fixture.add(
            "mixins.rb",
            "module A; end; module B; end\n\
             module Outer\n\
               class C\n\
                 include ::A\n\
                 include ::B\n\
               end\n\
             end\n\
             class Outer::C\n\
               include ::A\n\
             end",
        );
        with_semantic(&fixture, |semantic| {
            let files = fixture.all_files();
            // Ruby ignores the second `include ::A`, so B stays above A.
            assert_eq!(
                semantic.mixin_owners(&fixture, &files, "Outer$C", TypeRelationKind::MixinInclude),
                ["A", "B"]
            );
        });
    }

    #[test]
    #[hardwon(
        "826c41013fe0: quicksilver round 10 on brokk-bifrost-ruby: absolute and relative superclasses must retain distinct facts"
    )]
    fn superclass_facts_preserve_absolute_lookup() {
        let mut fixture = Fixture::default();
        fixture.add(
            "parents.rb",
            "class Base; end; class Error; end; module Helper; end\n\
             module Outer\n\
               class Base; end; module Helper; end\n\
               class Relative < Base; include Helper; end\n\
               class Absolute < ::Base; include ::Helper; end\n\
               class Error < Error; end\n\
               class Open < Missing; end\n\
             end",
        );
        with_semantic(&fixture, |semantic| {
            let files = fixture.all_files();
            for (owner, superclass, mixin) in [
                ("Outer$Relative", "Outer$Base", "Outer$Helper"),
                ("Outer$Absolute", "Base", "Helper"),
            ] {
                assert_eq!(
                    semantic.forward_ancestor_lookup_order(&fixture, &files, owner),
                    [superclass]
                );
                assert_eq!(
                    semantic.forward_mixin_targets(&fixture, &files, owner),
                    Some(vec![mixin.to_string()])
                );
                let unit = fixture.fqn(owner).pop().unwrap();
                let answer = fixture.get_direct_ancestors(&unit);
                assert!(answer.is_complete(), "{answer:?}");
                assert_eq!(
                    answer
                        .edges
                        .iter()
                        .map(CodeUnit::fq_name)
                        .collect::<Vec<_>>(),
                    [superclass]
                );
            }
            // A superclass is evaluated before its class constant exists, so
            // the first `class Error < Error` names the enclosing scope's one.
            assert_eq!(
                semantic.forward_ancestor_lookup_order(&fixture, &files, "Outer$Error"),
                ["Error"]
            );
            let open = fixture.get_direct_ancestors(&fixture.fqn("Outer$Open").pop().unwrap());
            assert!(open.edges.is_empty(), "{open:?}");
            assert_eq!(
                open.open
                    .iter()
                    .map(HierarchyOpenReason::description)
                    .collect::<Vec<_>>(),
                ["ancestor_external_unindexed: Missing"]
            );
        });
    }

    #[test]
    #[hardwon("#19883: ambiguous superclass clauses lost the core root alternative")]
    fn ambiguous_superclass_preserves_core_root() {
        use brokk_bifrost_core::analyzer::capabilities::build_direct_descendant_index_from_candidates;

        let mut fixture = Fixture::default();
        fixture.add(
            "roots.rb",
            "class Base; end; class Other; end\n\
             if condition; class Mixed < Base; end; else; class Mixed < ::Object; end; end\n\
             class Mixed < ::BasicObject; end; class Mixed < ::Object; end\n\
             class RootOnly < ::Object; end\n\
             class RootOnly < ::BasicObject; end\n\
             if condition; class Two < Base; end; else; class Two < Other; end; end",
        );
        let unit = |name| fixture.fqn(name).pop().unwrap();
        let mixed = unit("Mixed");
        let answer = fixture.get_direct_ancestors(&mixed);
        assert!(answer.edges.is_empty());
        assert_eq!(answer.ambiguous, vec![vec![unit("Base")]]);
        assert_eq!(
            answer.open,
            ["::Object", "::BasicObject"].map(|name| {
                HierarchyOpenReason::ExternalUnindexedAncestor {
                    name: name.into(),
                    declared_by: mixed.clone(),
                    may_name_indexed: false,
                }
            })
        );
        let root = fixture.get_direct_ancestors(&unit("RootOnly"));
        assert!(root.is_complete() && root.edges.is_empty(), "{root:?}");
        let two = fixture.get_direct_ancestors(&unit("Two"));
        assert!(two.edges.is_empty() && two.open.is_empty(), "{two:?}");
        let mut alternatives = two.ambiguous[0].clone();
        alternatives.sort();
        let mut expected = vec![unit("Base"), unit("Other")];
        expected.sort();
        assert_eq!(alternatives, expected);
        let index = build_direct_descendant_index_from_candidates(
            fixture.all_declarations().collect(),
            |candidate| Some(fixture.get_direct_ancestors(candidate)),
            &|| true,
        )
        .unwrap();
        assert!(index.open_candidates().contains(&mixed));
    }

    #[test]
    fn project_local_visibility_excludes_autoload() {
        let mut fixture = Fixture::default();
        let file = fixture.add("consumer.rb", "module Widget; end");
        let lazy = fixture.add("lazy.rb", "module Widget; class Lazy; end; end");
        fixture
            .autoload
            .insert("Widget$Lazy".into(), [lazy].into_iter().collect());
        with_semantic(&fixture, |semantic| {
            let tree = crate::declarations::parse_ruby_tree("Widget::Lazy").unwrap();
            let node = tree.root_node().named_child(0).unwrap();
            let visible = [file.clone()].into_iter().collect();
            assert!(
                semantic
                    .resolve_constant(&file, &visible, &[], node, "Widget::Lazy")
                    .is_some()
            );
            assert!(
                semantic
                    .resolve_project_local_constant(&file, &visible, &[], node, "Widget::Lazy")
                    .is_none()
            );
        });
    }

    #[test]
    #[hardwon(
        "826c41013fe0: quicksilver round 10 on brokk-bifrost-ruby: same-FQN reopenings share owner identity and relations"
    )]
    fn reopening_relation_reader_and_dispatch() {
        let mut fixture = Fixture::default();
        let first = fixture.add(
            "first.rb",
            "module M; def first; end; end; class Client; include M; end",
        );
        fixture.add(
            "second.rb",
            "module Helper; def extra; end; end; module M; include Helper; def second; end; end",
        );
        with_semantic(&fixture, |semantic| {
            let files = fixture.all_files();
            assert_eq!(
                semantic.resolve_forward_owner_path(
                    &fixture,
                    &files,
                    &RubyConstantPath {
                        segments: vec!["M".into()],
                        absolute: false,
                        nesting: vec!["Client".into()],
                    },
                    None
                ),
                Some("M".into())
            );
            let visible = files.into_iter().collect();
            let receiver = ReceiverType {
                owner_fq_name: "Client".into(),
                mode: ReceiverMode::Instance,
            };
            for (member, owner) in [("first", "M"), ("second", "M"), ("extra", "Helper")] {
                let mut find = None;
                let lookup_receiver = if member == "extra" {
                    ReceiverType {
                        owner_fq_name: "M".into(),
                        mode: ReceiverMode::Instance,
                    }
                } else {
                    receiver.clone()
                };
                let found = semantic.resolve_bare_method_candidates_traced(
                    &fixture,
                    &visible,
                    &lookup_receiver,
                    member,
                    &mut find,
                );
                assert_eq!(
                    found.iter().map(CodeUnit::fq_name).collect::<Vec<_>>(),
                    [format!("{owner}.{member}")]
                );
                assert_eq!(find.unwrap().owner, owner);
            }
            let target = fixture.fqn("M").pop().unwrap();
            let spec = RubyTargetSpec::from_target(&semantic.graph, &fixture, &target).unwrap();
            let for_target = RubySemanticIndex::build(semantic.graph, &fixture, &spec);
            for unit in fixture.fqn("M") {
                assert!(for_target.target_matches_constant(&unit));
            }
            assert!(
                semantic.declares_constant_anywhere(
                    &[],
                    crate::declarations::parse_ruby_tree("M")
                        .unwrap()
                        .root_node()
                        .named_child(0)
                        .unwrap(),
                    "M"
                )
            );
            assert!(
                !semantic.declares_constant_anywhere(
                    &[],
                    crate::declarations::parse_ruby_tree("NeverDefined")
                        .unwrap()
                        .root_node()
                        .named_child(0)
                        .unwrap(),
                    "NeverDefined"
                )
            );
            assert!(semantic.visible_files_from_bounded(&first, 1).rows.complete);
            assert!(!semantic.visible_files_from_bounded(&first, 0).rows.complete);
        });
    }
}
