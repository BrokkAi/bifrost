//! Grammar-blind assembly of structural fact rows.
//!
//! A language-owned walk supplies one event for each parsed node. This
//! collector owns only the durable model assembly: preorder ids and parent
//! bounds, embedded facts, role admission, and the final exact AST-node-key
//! resolution. Parsing, grammar lookup, and language-specific traversal state
//! remain outside this crate.

use super::callable::CallSiteContext;
use super::facts::{NormalizedNode, RoleTarget, Span, StructuralFactRows};
use super::kinds::{COVERAGE_ROLES, NormalizedKind, Role, RoleCoverage, RoleCoverageGap};
use super::occurrences::OccurrenceRole;
use super::spec::{
    PendingRoleTarget, PendingRoleTargetKind, RoleSink, RoleSinkParts, RoleSinkStop, StructuralSpec,
};
use crate::analyzer::source_facts::PrimarySourceFactCollector;
use crate::analyzer::tree_walk::{ParentIndex, node_range};
use crate::cancellation::CancellationToken;
use crate::compact_graph::CompactRowsBuilder;
use crate::hash::HashMap;
use tree_sitter::Node;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuralFactCollectorStop {
    Exceeded,
    Cancelled,
    IndexOverflow,
    MissingPreprocessor,
    Memory(crate::execution_memory_budget::MemoryBudgetExceeded),
}

fn structural_fact_id(index: usize) -> Result<u32, StructuralFactCollectorStop> {
    // The row also stores an exclusive subtree end, so even the next count
    // (not just this row's index) must be representable.
    let count = index
        .checked_add(1)
        .and_then(|count| u32::try_from(count).ok())
        .ok_or(StructuralFactCollectorStop::IndexOverflow)?;
    Ok(count - 1)
}

fn push_admitted<T>(
    admission: &mut Option<&mut dyn super::admission::StructuralAdmission>,
    values: &mut Vec<T>,
    value: T,
) -> Result<(), StructuralFactCollectorStop> {
    if let Some(admission) = admission {
        super::admission::try_push(values, value, *admission)
            .map_err(StructuralFactCollectorStop::Memory)
    } else {
        values.push(value);
        Ok(())
    }
}

#[cfg(all(test, target_pointer_width = "64"))]
#[test]
fn structural_fact_id_leaves_room_for_exclusive_subtree_end() {
    assert!(matches!(
        structural_fact_id(u32::MAX as usize - 1),
        Ok(value) if value == u32::MAX - 1
    ));
    assert!(matches!(
        structural_fact_id(u32::MAX as usize),
        Err(StructuralFactCollectorStop::IndexOverflow)
    ));
}

enum PendingOccurrenceTarget {
    AstNode(usize),
    Fact(u32),
}

struct PendingOccurrence {
    target: PendingOccurrenceTarget,
    role: OccurrenceRole,
}

/// Assembles structural fact rows from events supplied by a language-owned
/// parser walk.
pub struct StructuralFactCollector<'a, 'tree> {
    spec: &'a dyn StructuralSpec,
    hooks: Option<&'a dyn super::spec::StructuralFileHooks<'tree>>,
    preprocessor: Option<&'a dyn crate::analyzer::prepared_syntax::SourcePreprocessor>,
    source: &'a str,
    context: &'a CallSiteContext,
    /// AST parents for the tree being walked.
    ///
    /// Specs ask what encloses a node on essentially every fact, and
    /// `Node::parent` re-descends from the root each time, which is quadratic
    /// over a large file: on goqu's vendored 248k-line `sqlite3-binding.c` that
    /// was 97% of process CPU and timed out 100 probes. The driver that already
    /// visits every node supplies the index instead, either whole with
    /// [`ParentIndex::new`] or edge by edge with [`Self::record_children`].
    parents: ParentIndex<'tree>,
    max_work_items: usize,
    cancellation: Option<&'a CancellationToken>,
    nodes: Vec<NormalizedNode>,
    node_ranges: Vec<Span>,
    fact_by_ast_node: HashMap<usize, u32>,
    pending_roles: Vec<Vec<PendingRoleTarget>>,
    pending_occurrence_roles: Vec<PendingOccurrence>,
    coverage: Vec<(u32, Role, RoleCoverage, Option<Span>)>,
    role_count: usize,
    admission: Option<&'a mut dyn super::admission::StructuralAdmission>,
}

impl<'a, 'tree> StructuralFactCollector<'a, 'tree> {
    pub fn new(
        spec: &'a dyn StructuralSpec,
        source: &'a str,
        context: &'a CallSiteContext,
        parents: ParentIndex<'tree>,
        max_work_items: usize,
        cancellation: Option<&'a CancellationToken>,
    ) -> Self {
        Self {
            spec,
            hooks: None,
            preprocessor: None,
            source,
            context,
            parents,
            max_work_items,
            cancellation,
            nodes: Vec::new(),
            node_ranges: Vec::new(),
            fact_by_ast_node: HashMap::default(),
            pending_roles: Vec::new(),
            pending_occurrence_roles: Vec::new(),
            coverage: Vec::new(),
            role_count: 0,
            admission: None,
        }
    }

    /// Attach a construction owner, which must outlive this collector and its
    /// assembled rows. The supplied parent index must initially be empty.
    pub fn with_admission(
        mut self,
        admission: &'a mut dyn super::admission::StructuralAdmission,
    ) -> Self {
        self.admission = Some(admission);
        self
    }

    pub fn with_file_hooks(
        mut self,
        hooks: Option<&'a dyn super::spec::StructuralFileHooks<'tree>>,
    ) -> Self {
        self.hooks = hooks;
        self
    }

    /// Reuse the source-local preprocessing already held by a prepared tree.
    pub fn with_preprocessor(
        mut self,
        preprocessor: Option<&'a dyn crate::analyzer::prepared_syntax::SourcePreprocessor>,
    ) -> Self {
        self.preprocessor = preprocessor;
        self
    }

    fn check_preprocessor(&self) -> Result<(), StructuralFactCollectorStop> {
        if self.admission.is_some()
            && self.spec.requires_preprocessor()
            && self.preprocessor.is_none()
        {
            Err(StructuralFactCollectorStop::MissingPreprocessor)
        } else {
            Ok(())
        }
    }

    /// Normalize an ordinary parser event with the language-owned kind table
    /// and role hooks. Canonical producers and query-time extraction share it.
    pub fn enter_syntax(
        &mut self,
        node: Node<'tree>,
        enclosing: Option<u32>,
        kinds: &super::spec::CompiledKinds,
        source_facts: &mut PrimarySourceFactCollector<'_>,
    ) -> Result<Option<u32>, StructuralFactCollectorStop> {
        if let Some(admission) = &mut self.admission {
            self.parents
                .try_record_children(node, *admission)
                .map_err(StructuralFactCollectorStop::Memory)?;
        } else {
            self.record_children(node);
        }
        let spec = self.spec;
        let Some(kind) = node
            .is_named()
            .then(|| kinds.kind_of(&node))
            .flatten()
            .filter(|kind| spec.should_extract(node, *kind))
        else {
            return Ok(enclosing);
        };
        let kind = spec.refine_kind_with_parents(
            node,
            kind,
            enclosing.map(|id| self.normalized_kind(id)),
            self.source,
            self.context,
            self.parents(),
        );
        let fact_id = self.enter(node, kind, enclosing, source_facts)?;
        let mut sink = self.role_sink(source_facts);
        spec.extract(node, kind, &mut sink);
        let parts = sink.into_parts();
        self.accept_roles(fact_id, parts)?;
        Ok(Some(fact_id))
    }

    /// Iteratively extract one syntax subtree, replacing opaque children with
    /// the admitted forest. This algorithm is also used inside Rust's primary
    /// producer, without replaying declaration or native-resolution events.
    pub fn collect_syntax(
        &mut self,
        root: Node<'tree>,
        enclosing: Option<u32>,
        forest: &'tree super::spec::EmbeddedSyntaxForest,
        kinds: &super::spec::CompiledKinds,
        source_facts: &mut PrimarySourceFactCollector<'_>,
    ) -> Result<(), StructuralFactCollectorStop> {
        if self.is_cancelled() {
            return Err(StructuralFactCollectorStop::Cancelled);
        }
        self.check_preprocessor()?;
        let mut stack = Vec::new();
        push_admitted(&mut self.admission, &mut stack, (root, enclosing))?;
        while let Some((node, enclosing)) = stack.pop() {
            if self.is_cancelled() {
                return Err(StructuralFactCollectorStop::Cancelled);
            }
            let parent = self.enter_syntax(node, enclosing, kinds, source_facts)?;
            if let Some(children) = forest.children(node.id()) {
                for child in children.rev() {
                    if let Some(admission) = &mut self.admission {
                        self.parents
                            .try_record_parent(child, node, *admission)
                            .map_err(StructuralFactCollectorStop::Memory)?;
                    } else {
                        self.record_embedded_parent(child, node);
                    }
                    push_admitted(&mut self.admission, &mut stack, (child, parent))?;
                }
            } else {
                let first = stack.len();
                for child in crate::analyzer::tree_walk::named_children_iter(node) {
                    push_admitted(&mut self.admission, &mut stack, (child, parent))?;
                }
                stack[first..].reverse();
            }
        }
        let stack_bytes = crate::allocation_size::conservative_heap_bytes(
            stack
                .capacity()
                .saturating_mul(std::mem::size_of::<(Node<'tree>, Option<u32>)>()),
        );
        drop(stack);
        if let Some(admission) = &mut self.admission {
            admission.release(stack_bytes);
        }
        Ok(())
    }

    pub fn node_index(&self) -> &HashMap<usize, u32> {
        &self.fact_by_ast_node
    }

    /// Return the normalized kind already admitted for an enclosing fact.
    pub fn normalized_kind(&self, fact_id: u32) -> NormalizedKind {
        self.nodes[fact_id as usize].kind
    }

    /// Look up the fact id for an exact primary parser node key. This remains
    /// available throughout the language-owned walk for native consumers that
    /// need to link their site to the same canonical structural occurrence.
    pub fn fact_id_for_node(&self, node: Node<'_>) -> Option<u32> {
        self.fact_by_ast_node.get(&node.id()).copied()
    }

    fn is_cancelled(&self) -> bool {
        crate::cancellation::optional_is_cancelled(self.cancellation)
    }

    fn admit(&self) -> Result<(), StructuralFactCollectorStop> {
        if self.is_cancelled() {
            return Err(StructuralFactCollectorStop::Cancelled);
        }
        if self.nodes.len().saturating_add(self.role_count) >= self.max_work_items {
            return Err(StructuralFactCollectorStop::Exceeded);
        }
        Ok(())
    }

    /// Admit one normalized parser event and return its preorder fact id.
    ///
    /// `enclosing_normalized_id` is supplied by the language-owned walk. The
    /// collector does not inspect parser ancestry or decide which grammar
    /// nodes are normalized. Embedded facts are the one exception: the
    /// language spec supplies their exact source ranges and this collector
    /// inserts them directly below the admitted event.
    pub fn enter(
        &mut self,
        node: Node<'tree>,
        normalized_kind: NormalizedKind,
        enclosing_normalized_id: Option<u32>,
        source_facts: &mut PrimarySourceFactCollector<'_>,
    ) -> Result<u32, StructuralFactCollectorStop> {
        self.admit()?;
        debug_assert!(
            self.spec.emits_kind(normalized_kind),
            "{} emits unlisted structural kind {:?}",
            self.spec.language().config_label(),
            normalized_kind
        );
        let range = node_range(node);
        assert!(
            range.end_byte <= self.source.len()
                && self.source.is_char_boundary(range.start_byte)
                && self.source.is_char_boundary(range.end_byte),
            "normalized node range {:?} must be within UTF-8 source bounds",
            range
        );

        let fact_id = structural_fact_id(self.nodes.len())?;
        let occurrence = if let Some(admission) = &mut self.admission {
            source_facts
                .try_intern_node_with_admission(
                    node,
                    crate::analyzer::source_facts::SourceOccurrenceProvenance::PrimaryNode,
                    *admission,
                )
                .map_err(StructuralFactCollectorStop::Memory)?
        } else {
            source_facts.try_intern_node(node)
        }
        .ok_or(StructuralFactCollectorStop::IndexOverflow)?;
        let boolean_value = if normalized_kind == NormalizedKind::BooleanLiteral {
            let value = self.spec.boolean_literal_value(node);
            assert!(
                !self.spec.supports_boolean_literal_value() || value.is_some(),
                "{} structural adapter declares boolean-literal value support but grammar node {} has no exact value",
                self.spec.language().config_label(),
                node.grammar_name()
            );
            value
        } else {
            None
        };
        let parenthesized = if normalized_kind == NormalizedKind::StringLiteral {
            let value = self.spec.string_literal_parenthesized(node);
            assert!(
                !self.spec.supports_string_literal_parenthesized() || value.is_some(),
                "{} structural adapter declares string-literal parenthesization support but grammar node {} has no exact value",
                self.spec.language().config_label(),
                node.grammar_name()
            );
            value
        } else {
            None
        };
        let is_async = normalized_kind
            .satisfies(NormalizedKind::Callable)
            .then(|| self.spec.async_callable_value(node))
            .flatten();
        let string_value = if normalized_kind == NormalizedKind::StringLiteral {
            let value = self
                .spec
                .try_string_literal_value(
                    node,
                    self.source,
                    self.admission
                        .as_mut()
                        .map(|a| &mut **a as &mut dyn super::admission::StructuralAdmission),
                )
                .map_err(StructuralFactCollectorStop::Memory)?;
            let requires_string_value = self.spec.supports_string_literal_value()
                && matches!(node.kind(), "string_literal" | "raw_string_literal");
            let value_may_be_absent = if value.is_none() && requires_string_value {
                self.spec
                    .try_string_literal_value_may_be_absent(
                        node,
                        self.source,
                        self.admission
                            .as_mut()
                            .map(|a| &mut **a as &mut dyn super::admission::StructuralAdmission),
                    )
                    .map_err(StructuralFactCollectorStop::Memory)?
            } else {
                false
            };
            assert!(
                value.is_some() || !requires_string_value || value_may_be_absent,
                "{} structural adapter declares string-literal value support but grammar node {} has no exact value",
                self.spec.language().config_label(),
                node.grammar_name()
            );
            value
        } else {
            None
        };
        let assignment_shape = (normalized_kind == NormalizedKind::Assignment)
            .then(|| self.spec.assignment_shape(node))
            .flatten();
        let integer_literal_value = if normalized_kind == NormalizedKind::NumericLiteral {
            self.spec
                .try_integer_literal_value(
                    node,
                    self.source,
                    self.admission.as_mut().map(|owner| {
                        &mut **owner as &mut dyn super::admission::StructuralAdmission
                    }),
                )
                .map_err(StructuralFactCollectorStop::Memory)?
        } else {
            None
        };
        let duplicate_key = if normalized_kind == NormalizedKind::ObjectProperty {
            self.spec
                .try_duplicate_dictionary_key(
                    node,
                    self.source,
                    self.admission.as_mut().map(|owner| {
                        &mut **owner as &mut dyn super::admission::StructuralAdmission
                    }),
                )
                .map_err(StructuralFactCollectorStop::Memory)?
        } else {
            None
        };
        let (call_site, unsafe_context) = if normalized_kind.satisfies(NormalizedKind::Call) {
            let mut work = 0usize;
            // Keep the reserved node admission available after the syntax walk.
            let remaining = self
                .max_work_items
                .saturating_sub(self.nodes.len() + self.role_count + 1);
            let cancellation = self.cancellation;
            let mut charge = |amount| {
                if crate::cancellation::optional_is_cancelled(cancellation) {
                    return Err(StructuralFactCollectorStop::Cancelled);
                }
                work = work.saturating_add(amount);
                if work > remaining {
                    return Err(StructuralFactCollectorStop::Exceeded);
                }
                Ok(())
            };
            let admission = self
                .admission
                .as_mut()
                .map(|owner| &mut **owner as &mut dyn super::admission::StructuralAdmission);
            let provenance = match self.hooks {
                Some(hooks) => {
                    hooks.callee_provenance(node, self.source, &mut charge, admission)?
                }
                None => self
                    .spec
                    .callee_provenance(node, self.source, &mut charge, admission)?,
            };
            let unsafe_context = self.spec.unsafe_context_value(node, &mut charge)?;
            self.max_work_items -= work;
            let site = self.spec.call_site_facts(node, self.source, self.context);
            let call_site = match provenance {
                Some(provenance) => {
                    let mut site = site.unwrap_or_else(super::callable::CallSiteFacts::unrefined);
                    site.callee_provenance = Some(provenance);
                    Some(site)
                }
                None => site,
            };
            (call_site, unsafe_context)
        } else {
            (None, None)
        };
        let secondary_kind = self.spec.secondary_kind(node, normalized_kind);
        if let Some(extra) = secondary_kind {
            debug_assert!(
                self.spec.emits_kind(extra),
                "{} emits unlisted secondary structural kind {:?}",
                self.spec.language().config_label(),
                extra
            );
            assert!(
                !normalized_kind.satisfies(extra) && !extra.satisfies(normalized_kind),
                "{} secondary structural kind {:?} overlaps primary kind {:?}",
                self.spec.language().config_label(),
                extra,
                normalized_kind
            );
        }
        push_admitted(
            &mut self.admission,
            &mut self.node_ranges,
            Span {
                start_byte: range.start_byte,
                end_byte: range.end_byte,
            },
        )?;
        let construct = self.spec.generator_construct_with_context(
            node,
            normalized_kind,
            self.source,
            self.context,
        );
        if let (Some(admission), Some(construct)) = (&mut self.admission, construct) {
            super::admission::reserve_array::<u8>(construct.len(), *admission)
                .map_err(StructuralFactCollectorStop::Memory)?;
        }
        let declaration_attributes = self
            .spec
            .declaration_attributes(
                node,
                self.source,
                self.admission
                    .as_mut()
                    .map(|a| &mut **a as &mut dyn super::admission::StructuralAdmission),
            )
            .map_err(StructuralFactCollectorStop::Memory)?;
        push_admitted(
            &mut self.admission,
            &mut self.nodes,
            NormalizedNode {
                kind: normalized_kind,
                secondary_kind,
                occurrence,
                boolean_value,
                parenthesized,
                assignment_shape,
                integer_literal_value,
                duplicate_key,
                is_async,
                unsafe_context,
                declaration_attributes,
                string_value,
                construct: construct.map(str::to_owned),
                parent: enclosing_normalized_id,
                name: None,
                extra_names: Vec::new(),
                subtree_end: fact_id + 1,
                call_site,
            },
        )?;
        push_admitted(&mut self.admission, &mut self.pending_roles, Vec::new())?;
        let previous = if let Some(admission) = &mut self.admission {
            super::admission::try_insert(&mut self.fact_by_ast_node, node.id(), fact_id, *admission)
                .map_err(StructuralFactCollectorStop::Memory)?
        } else {
            self.fact_by_ast_node.insert(node.id(), fact_id)
        };
        assert!(
            previous.is_none(),
            "one AST node must produce at most one normalized fact"
        );

        let (embedded_facts, embedded_construct_bytes) = {
            let mut sink = super::spec::EmbeddedLeafSink::new(
                self.admission
                    .as_deref_mut()
                    .map(|admission| admission as &mut dyn super::admission::StructuralAdmission),
            );
            self.spec
                .embedded_leaf_facts(
                    node,
                    normalized_kind,
                    self.source,
                    self.cancellation,
                    &mut sink,
                )
                .map_err(StructuralFactCollectorStop::Memory)?;
            sink.finish_with_charges()
        };
        let embedded_result = (|| -> Result<(), StructuralFactCollectorStop> {
            if self.is_cancelled() {
                return Err(StructuralFactCollectorStop::Cancelled);
            }
            let embedded_base = u32::try_from(self.nodes.len())
                .map_err(|_| StructuralFactCollectorStop::IndexOverflow)?;
            for (embedded_index, embedded) in embedded_facts.iter().enumerate() {
                debug_assert!(
                    self.spec.emits_kind(embedded.kind),
                    "{} emits unlisted embedded structural kind {:?}",
                    self.spec.language().config_label(),
                    embedded.kind
                );
                assert!(
                    range.start_byte <= embedded.range.start_byte
                        && embedded.range.end_byte <= range.end_byte,
                    "embedded fact range {:?} must be contained by anchor {:?}",
                    embedded.range,
                    range
                );
                assert!(
                    self.source.is_char_boundary(embedded.range.start_byte)
                        && self.source.is_char_boundary(embedded.range.end_byte),
                    "embedded fact range {:?} must use UTF-8 boundaries",
                    embedded.range
                );
                if let Some(parent) = embedded.parent {
                    assert!(
                        parent < embedded_index,
                        "embedded fact {embedded_index} must refer to an earlier local parent {parent}"
                    );
                    let parent_fact = &embedded_facts[parent];
                    assert!(
                        parent_fact.range.start_byte <= embedded.range.start_byte
                            && embedded.range.end_byte <= parent_fact.range.end_byte,
                        "embedded fact range {:?} must be contained by embedded parent {:?}",
                        embedded.range,
                        parent_fact.range
                    );
                }
                self.admit()?;
                let embedded_id = structural_fact_id(self.nodes.len())?;
                let occurrence = if let Some(admission) = &mut self.admission {
                    source_facts
                        .try_intern_range_with_admission(
                            embedded.range,
                            crate::analyzer::source_facts::SourceOccurrenceProvenance::Embedded,
                            *admission,
                        )
                        .map_err(StructuralFactCollectorStop::Memory)?
                } else {
                    source_facts.try_intern_embedded(embedded.range)
                }
                .ok_or(StructuralFactCollectorStop::IndexOverflow)?;
                if let (Some(admission), Some(construct)) =
                    (&mut self.admission, &embedded.construct)
                {
                    super::admission::reserve_array::<u8>(construct.len(), *admission)
                        .map_err(StructuralFactCollectorStop::Memory)?;
                }
                push_admitted(
                    &mut self.admission,
                    &mut self.node_ranges,
                    Span {
                        start_byte: embedded.range.start_byte,
                        end_byte: embedded.range.end_byte,
                    },
                )?;
                push_admitted(
                    &mut self.admission,
                    &mut self.nodes,
                    NormalizedNode {
                        kind: embedded.kind,
                        secondary_kind: None,
                        occurrence,
                        boolean_value: None,
                        parenthesized: None,
                        assignment_shape: None,
                        integer_literal_value: None,
                        duplicate_key: None,
                        is_async: None,
                        unsafe_context: None,
                        declaration_attributes: None,
                        string_value: None,
                        construct: embedded.construct.clone(),
                        parent: Some(match embedded.parent {
                            Some(parent) => embedded_base
                                .checked_add(
                                    u32::try_from(parent)
                                        .map_err(|_| StructuralFactCollectorStop::IndexOverflow)?,
                                )
                                .ok_or(StructuralFactCollectorStop::IndexOverflow)?,
                            None => fact_id,
                        }),
                        name: None,
                        extra_names: Vec::new(),
                        subtree_end: embedded_id + 1,
                        call_site: None,
                    },
                )?;
                push_admitted(&mut self.admission, &mut self.pending_roles, Vec::new())?;
                if let Some(role) = embedded.occurrence_role {
                    push_admitted(
                        &mut self.admission,
                        &mut self.pending_occurrence_roles,
                        PendingOccurrence {
                            target: PendingOccurrenceTarget::Fact(embedded_id),
                            role,
                        },
                    )?;
                }
            }
            for (embedded_index, embedded) in embedded_facts.iter().enumerate().rev() {
                let embedded_id = embedded_base
                    .checked_add(
                        u32::try_from(embedded_index)
                            .map_err(|_| StructuralFactCollectorStop::IndexOverflow)?,
                    )
                    .ok_or(StructuralFactCollectorStop::IndexOverflow)?;
                let parent_id = match embedded.parent {
                    Some(parent) => embedded_base
                        .checked_add(
                            u32::try_from(parent)
                                .map_err(|_| StructuralFactCollectorStop::IndexOverflow)?,
                        )
                        .ok_or(StructuralFactCollectorStop::IndexOverflow)?,
                    None => fact_id,
                };
                self.nodes[parent_id as usize].subtree_end = self.nodes[parent_id as usize]
                    .subtree_end
                    .max(self.nodes[embedded_id as usize].subtree_end);
            }
            Ok(())
        })();
        let embedded_bytes = crate::allocation_size::conservative_heap_bytes(
            embedded_facts
                .capacity()
                .saturating_mul(std::mem::size_of::<super::spec::EmbeddedLeafFact>()),
        );
        drop(embedded_facts);
        if let Some(admission) = &mut self.admission {
            admission.release(embedded_bytes);
            admission.release(embedded_construct_bytes);
        }
        embedded_result?;
        let spec = self.spec;
        let mut sink = self.role_sink(source_facts);
        if normalized_kind.satisfies(NormalizedKind::Loop) && !node.has_error() {
            sink.loop_roles(spec, node);
        }
        let (_, _, roles, _, _, stop) = sink.into_parts();
        match stop {
            Some(RoleSinkStop::Exceeded) => return Err(StructuralFactCollectorStop::Exceeded),
            Some(RoleSinkStop::Cancelled) => return Err(StructuralFactCollectorStop::Cancelled),
            Some(RoleSinkStop::IndexOverflow) => {
                return Err(StructuralFactCollectorStop::IndexOverflow);
            }
            Some(RoleSinkStop::Memory(error)) => {
                return Err(StructuralFactCollectorStop::Memory(error));
            }
            None => {}
        }
        self.role_count = self.role_count.saturating_add(roles.len());
        self.extend_pending_roles(fact_id, roles)?;

        Ok(fact_id)
    }

    fn extend_pending_roles(
        &mut self,
        fact_id: u32,
        roles: Vec<PendingRoleTarget>,
    ) -> Result<(), StructuralFactCollectorStop> {
        let pending = &mut self.pending_roles[fact_id as usize];
        if pending.is_empty() {
            let previous = std::mem::replace(pending, roles);
            if let Some(admission) = &mut self.admission {
                let bytes = super::admission::vec_bytes::<PendingRoleTarget>(previous.capacity())
                    .map_err(StructuralFactCollectorStop::Memory)?;
                drop(previous);
                admission.release(bytes);
            }
            return Ok(());
        }
        if let Some(admission) = &mut self.admission {
            let bytes = super::admission::vec_bytes::<PendingRoleTarget>(roles.capacity())
                .map_err(StructuralFactCollectorStop::Memory)?;
            if !roles.is_empty() {
                super::admission::reserve_vec(pending, roles.len(), *admission)
                    .map_err(StructuralFactCollectorStop::Memory)?;
            }
            pending.extend(roles);
            admission.release(bytes);
        } else {
            pending.extend(roles);
        }
        Ok(())
    }

    /// Create the temporary role sink for the fact most recently admitted.
    /// Role edges share the node admission budget and are checked before each
    /// role allocation by the sink.
    pub fn role_sink<'borrow, 'source>(
        &'borrow mut self,
        source_facts: &'borrow mut PrimarySourceFactCollector<'source>,
    ) -> RoleSink<'borrow>
    where
        'a: 'borrow,
        'tree: 'borrow,
    {
        let sink = RoleSink::new(
            self.source,
            source_facts,
            self.max_work_items
                .saturating_sub(self.nodes.len().saturating_add(self.role_count)),
            self.cancellation,
            &self.parents,
        )
        .with_call_site_context(self.context);
        if let Some(admission) = &mut self.admission {
            sink.with_admission(*admission)
        } else {
            sink
        }
    }

    /// Record `node`'s visible children in the walk's parent index.
    ///
    /// A driver that enters every parser node fills the index as it goes and
    /// pays no second whole-tree pass; one that walks only part of the tree
    /// passes a complete [`ParentIndex::new`] to [`Self::new`] instead.
    pub fn record_children(&mut self, node: Node<'tree>) {
        self.parents.record_children(node);
    }

    /// Bridge a fragment root back to its original opaque container, so
    /// lexical ancestry does not escape through the synthetic parser wrapper.
    pub fn record_embedded_parent(&mut self, child: Node<'tree>, parent: Node<'tree>) {
        self.parents.record_parent(child, parent);
    }

    /// Return the parent index maintained by this structural walk.
    pub fn parents(&self) -> &ParentIndex<'tree> {
        &self.parents
    }

    /// Finish role extraction for `fact_id`, retaining exact AST node keys for
    /// resolution when the complete walk is finalized.
    pub fn accept_roles(
        &mut self,
        fact_id: u32,
        sink: RoleSinkParts,
    ) -> Result<(), StructuralFactCollectorStop> {
        if self.is_cancelled() {
            return Err(StructuralFactCollectorStop::Cancelled);
        }
        let (name, extra_names, roles, occurrence_roles, coverage, stop) = sink;
        match stop {
            Some(RoleSinkStop::Exceeded) => return Err(StructuralFactCollectorStop::Exceeded),
            Some(RoleSinkStop::Cancelled) => return Err(StructuralFactCollectorStop::Cancelled),
            Some(RoleSinkStop::IndexOverflow) => {
                return Err(StructuralFactCollectorStop::IndexOverflow);
            }
            Some(RoleSinkStop::Memory(error)) => {
                return Err(StructuralFactCollectorStop::Memory(error));
            }
            None => {}
        }
        let fact = &mut self.nodes[fact_id as usize];
        fact.name = name;
        fact.extra_names = extra_names;
        self.role_count = self.role_count.saturating_add(roles.len());
        assert!(
            self.nodes.len().saturating_add(self.role_count) <= self.max_work_items,
            "role admission must remain within the combined structural budget"
        );
        self.extend_pending_roles(fact_id, roles)?;
        let kind = self.nodes[fact_id as usize].kind;
        let secondary_kind = self.nodes[fact_id as usize].secondary_kind;
        let coverage_start = self.coverage.len();
        let coverage_bytes = crate::allocation_size::conservative_heap_bytes(
            coverage.capacity().saturating_mul(std::mem::size_of::<(
                Role,
                RoleCoverage,
                Option<Span>,
            )>()),
        );
        for (role, outcome, container) in coverage {
            debug_assert!(role.valid_for_fact_kinds(kind, secondary_kind));
            debug_assert!(
                self.spec
                    .role_coverage_certified_for_fact(kind, secondary_kind, role)
            );
            debug_assert!(
                !self.coverage[coverage_start..]
                    .iter()
                    .any(|&(owner, existing, _, _)| owner == fact_id && existing == role)
            );
            push_admitted(
                &mut self.admission,
                &mut self.coverage,
                (fact_id, role, outcome, container),
            )?;
        }
        if let Some(admission) = &mut self.admission {
            admission.release(coverage_bytes);
        }
        for &role in COVERAGE_ROLES {
            debug_assert_eq!(
                self.coverage[coverage_start..]
                    .iter()
                    .filter(|&&(owner, existing, _, _)| owner == fact_id && existing == role)
                    .count(),
                usize::from(
                    self.spec
                        .role_coverage_certified_for_fact(kind, secondary_kind, role)
                ),
                "certified {:?} owner {:?} must have exactly one coverage outcome",
                role,
                kind
            );
        }
        let occurrence_bytes = crate::allocation_size::conservative_heap_bytes(
            occurrence_roles
                .capacity()
                .saturating_mul(std::mem::size_of::<super::spec::PendingOccurrenceRole>()),
        );
        for pending in occurrence_roles {
            push_admitted(
                &mut self.admission,
                &mut self.pending_occurrence_roles,
                PendingOccurrence {
                    target: PendingOccurrenceTarget::AstNode(pending.target_node),
                    role: pending.role,
                },
            )?;
        }
        if let Some(admission) = &mut self.admission {
            admission.release(occurrence_bytes);
        }
        Ok(())
    }

    /// Finalize parent subtree bounds, resolve all temporary AST node keys, and
    /// record the regions error recovery produced in the tree under `root`.
    ///
    /// `root` is the root of the tree the walk visited. Recovered regions are
    /// read from the tree rather than from the walk's events because an
    /// `ERROR` region is exactly where the walk may have admitted no fact.
    pub fn finish(
        mut self,
        root: Node<'_>,
    ) -> Result<StructuralFactRows, StructuralFactCollectorStop> {
        if self.is_cancelled() {
            return Err(StructuralFactCollectorStop::Cancelled);
        }
        self.check_preprocessor()?;
        let mut recovered_regions = Vec::new();
        crate::analyzer::tree_walk::try_walk_tree_preorder(root, true, |node| {
            use crate::analyzer::tree_walk::WalkControl;
            if !node.has_error() {
                return Ok(WalkControl::SkipChildren);
            }
            if node.is_error() || node.is_missing() {
                let span = Span {
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte().max(node.start_byte()),
                };
                assert!(
                    span.end_byte <= self.source.len(),
                    "recovered region {:?} ends past the {}-byte source",
                    span,
                    self.source.len()
                );
                push_admitted(&mut self.admission, &mut recovered_regions, span)?;
                if node.is_error() {
                    return Ok(WalkControl::SkipChildren);
                }
            }
            Ok(WalkControl::Continue)
        })?;
        let StructuralFactCollector {
            spec,
            source,
            preprocessor,
            mut nodes,
            node_ranges,
            fact_by_ast_node,
            pending_roles,
            pending_occurrence_roles,
            mut coverage,
            role_count,
            cancellation,
            mut admission,
            parents,
            ..
        } = self;
        let parent_bytes = parents.admitted_heap_bytes();
        drop(parents);
        if let Some(admission) = &mut admission {
            admission.release(parent_bytes);
        }
        for fact_id in (0..nodes.len()).rev() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(StructuralFactCollectorStop::Cancelled);
            }
            if let Some(parent) = nodes[fact_id].parent {
                let subtree_end = nodes[fact_id].subtree_end;
                let parent = &mut nodes[parent as usize];
                parent.subtree_end = parent.subtree_end.max(subtree_end);
            }
        }

        let fallback_preprocessor = if admission.is_none()
            && preprocessor.is_none()
            && coverage.iter().any(|entry| entry.3.is_some())
        {
            spec.preprocess(source)
        } else {
            None
        };
        if coverage.iter().any(|entry| entry.3.is_some())
            && let Some(preprocessor) = preprocessor.or(fallback_preprocessor.as_deref())
        {
            let mut frame = admission
                .as_mut()
                .map(|a| super::admission::AdmissionFrame::new(&mut **a));
            let regions = if let Some(frame) = &mut frame {
                preprocessor
                    .try_conditional_regions(source, frame)
                    .map_err(StructuralFactCollectorStop::Memory)?
            } else {
                preprocessor.conditional_regions(source)
            };
            // Activation uses source text alone; unknown symbols remain uncertain.
            // A later configuration can only decide more regions, so this
            // persisted gap can only err toward incomplete.
            for (_, _, outcome, container) in &mut coverage {
                if container
                    .is_some_and(|span| regions.has_uncertain_text(span.start_byte..span.end_byte))
                {
                    outcome.add_gap(RoleCoverageGap::ConditionalRegion);
                }
            }
        }
        let old_coverage_bytes = crate::allocation_size::conservative_heap_bytes(
            coverage.capacity().saturating_mul(std::mem::size_of::<(
                u32,
                Role,
                RoleCoverage,
                Option<Span>,
            )>()),
        );
        let mut compact_coverage = Vec::new();
        for (owner, role, outcome, _) in coverage {
            push_admitted(
                &mut admission,
                &mut compact_coverage,
                (owner, role, outcome),
            )?;
        }
        if let Some(admission) = &mut admission {
            admission.release(old_coverage_bytes);
        }
        let mut coverage = compact_coverage;
        coverage.sort_unstable_by_key(|&(owner, role, _)| (owner, role));
        // Span targets can refer to expressions parsed in an embedded forest.
        // Nodes are in preorder, so the first exact match is the outermost.
        let mut span_targets: HashMap<(usize, usize), Option<u32>> = HashMap::default();
        for pending in pending_roles.iter().flatten() {
            if let PendingRoleTargetKind::Span(span) = pending.target {
                let key = (span.start_byte, span.end_byte);
                if let Some(admission) = &mut admission {
                    super::admission::try_insert(&mut span_targets, key, None, *admission)
                        .map_err(StructuralFactCollectorStop::Memory)?;
                } else {
                    span_targets.insert(key, None);
                }
            }
        }
        if !span_targets.is_empty() {
            for (id, range) in node_ranges.iter().enumerate() {
                if let Some(target) = span_targets.get_mut(&(range.start_byte, range.end_byte)) {
                    target.get_or_insert(
                        u32::try_from(id)
                            .map_err(|_| StructuralFactCollectorStop::IndexOverflow)?,
                    );
                }
            }
        }
        if let Some(admission) = &mut admission {
            let rows = nodes.len().checked_add(1).ok_or({
                StructuralFactCollectorStop::Memory(
                    crate::execution_memory_budget::MemoryBudgetExceeded {
                        scope: crate::execution_memory_budget::MemoryBudgetScope::Request,
                        attempted_bytes: usize::MAX,
                        live_bytes: 0,
                        capacity_bytes: usize::MAX,
                    },
                )
            })?;
            super::admission::reserve_array::<u32>(rows, *admission)
                .map_err(StructuralFactCollectorStop::Memory)?;
            super::admission::reserve_array::<RoleTarget>(role_count, *admission)
                .map_err(StructuralFactCollectorStop::Memory)?;
        }
        let pending_roles_bytes = crate::allocation_size::conservative_heap_bytes(
            pending_roles
                .capacity()
                .saturating_mul(std::mem::size_of::<Vec<PendingRoleTarget>>()),
        );
        let mut roles = CompactRowsBuilder::with_capacity(nodes.len(), role_count);
        for (owner, pending) in pending_roles.into_iter().enumerate() {
            let pending_bytes = crate::allocation_size::conservative_heap_bytes(
                pending
                    .capacity()
                    .saturating_mul(std::mem::size_of::<PendingRoleTarget>()),
            );
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(StructuralFactCollectorStop::Cancelled);
            }
            for pending in pending {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return Err(StructuralFactCollectorStop::Cancelled);
                }
                assert!(pending.canonical_operator.is_none() || pending.role == Role::Operator);
                roles.values_mut().push(RoleTarget {
                    canonical_operator: pending.canonical_operator,
                    role: pending.role,
                    mode: pending.mode,
                    keyword: pending.keyword,
                    node: match pending.target {
                        PendingRoleTargetKind::Node(node) => fact_by_ast_node.get(&node).copied(),
                        PendingRoleTargetKind::Span(span) => {
                            span_targets[&(span.start_byte, span.end_byte)]
                        }
                    },
                    occurrence: pending.occurrence,
                    name: pending.name,
                });
                if pending.role.has_coverage()
                    && roles
                        .values_mut()
                        .last()
                        .is_some_and(|target| target.node.is_none())
                    && let Ok(index) = coverage.binary_search_by_key(
                        &(
                            u32::try_from(owner)
                                .map_err(|_| StructuralFactCollectorStop::IndexOverflow)?,
                            pending.role,
                        ),
                        |&(covered_owner, covered_role, _)| (covered_owner, covered_role),
                    )
                {
                    coverage[index].2.add_gap(RoleCoverageGap::MissingTarget);
                }
            }
            if let Some(admission) = &mut admission {
                admission.release(pending_bytes);
            }
            roles.finish_row();
        }
        if let Some(admission) = &mut admission {
            admission.release(pending_roles_bytes);
        }

        if let Some(admission) = &mut admission {
            super::admission::reserve_array::<(u32, OccurrenceRole)>(
                pending_occurrence_roles.len(),
                *admission,
            )
            .map_err(StructuralFactCollectorStop::Memory)?;
        }
        let pending_occurrence_bytes = crate::allocation_size::conservative_heap_bytes(
            pending_occurrence_roles
                .capacity()
                .saturating_mul(std::mem::size_of::<PendingOccurrence>()),
        );
        let mut occurrence_roles = Vec::with_capacity(pending_occurrence_roles.len());
        for pending in pending_occurrence_roles {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(StructuralFactCollectorStop::Cancelled);
            }
            let node = match pending.target {
                PendingOccurrenceTarget::AstNode(ast_node) => {
                    let node = fact_by_ast_node.get(&ast_node).copied();
                    debug_assert!(
                        node.is_some(),
                        "occurrence role {:?} emitted for non-fact AST node {ast_node}",
                        pending.role
                    );
                    node
                }
                PendingOccurrenceTarget::Fact(fact_id) => Some(fact_id),
            };
            if let Some(node) = node {
                occurrence_roles.push((node, pending.role));
            }
        }
        if let Some(admission) = &mut admission {
            admission.release(pending_occurrence_bytes);
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(StructuralFactCollectorStop::Cancelled);
        }
        occurrence_roles.sort_unstable();
        occurrence_roles.dedup();
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(StructuralFactCollectorStop::Cancelled);
        }
        if let Some(admission) = &mut admission {
            let rows = nodes.len().checked_add(1).ok_or({
                StructuralFactCollectorStop::Memory(
                    crate::execution_memory_budget::MemoryBudgetExceeded {
                        scope: crate::execution_memory_budget::MemoryBudgetScope::Request,
                        attempted_bytes: usize::MAX,
                        live_bytes: 0,
                        capacity_bytes: usize::MAX,
                    },
                )
            })?;
            super::admission::reserve_array::<u32>(rows, *admission)
                .map_err(StructuralFactCollectorStop::Memory)?;
            super::admission::reserve_array::<OccurrenceRole>(occurrence_roles.len(), *admission)
                .map_err(StructuralFactCollectorStop::Memory)?;
        }
        let mut occurrence_rows =
            CompactRowsBuilder::with_capacity(nodes.len(), occurrence_roles.len());
        let mut next = 0usize;
        let node_count =
            u32::try_from(nodes.len()).map_err(|_| StructuralFactCollectorStop::IndexOverflow)?;
        for fact_id in 0..node_count {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(StructuralFactCollectorStop::Cancelled);
            }
            while occurrence_roles
                .get(next)
                .is_some_and(|&(node, _)| node == fact_id)
            {
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return Err(StructuralFactCollectorStop::Cancelled);
                }
                occurrence_rows.values_mut().push(occurrence_roles[next].1);
                next += 1;
            }
            occurrence_rows.finish_row();
        }
        debug_assert_eq!(next, occurrence_roles.len());

        Ok(StructuralFactRows::new(
            nodes,
            roles.finish(),
            occurrence_rows.finish(),
            recovered_regions,
        )
        .with_coverage(coverage))
    }
}

#[cfg(test)]
mod kind_role_collector_tests {
    use super::super::kinds::KindRoleSupport;
    use super::*;
    use crate::analyzer::Language;

    struct CapabilitySpec(bool);
    impl StructuralSpec for CapabilitySpec {
        fn language(&self) -> Language {
            Language::Rust
        }
        fn kind_table(&self) -> &'static [(&'static str, NormalizedKind)] {
            &[
                ("function_item", NormalizedKind::Function),
                ("array_expression", NormalizedKind::CollectionLiteral),
            ]
        }
        fn kind_role_capabilities(
            &self,
        ) -> Option<&'static super::super::spec::KindRoleCapabilityTable> {
            use super::super::spec::KindRoleCapabilityTable;
            if self.0 {
                Some(
                    const {
                        &KindRoleCapabilityTable::new(&[(
                            NormalizedKind::Function,
                            Role::Parameters,
                            KindRoleSupport::CheckedPerFact,
                        )])
                    },
                )
            } else {
                Some(
                    const {
                        &KindRoleCapabilityTable::new(&[(
                            NormalizedKind::CollectionLiteral,
                            Role::Element,
                            KindRoleSupport::EmittedWithoutCoverage,
                        )])
                    },
                )
            }
        }
        fn occurrence_role_support(&self) -> &super::super::occurrences::OccurrenceRoleSupport {
            unimplemented!()
        }
        fn lexical_environment_support(
            &self,
        ) -> &super::super::resolution::LexicalEnvironmentSupport {
            unimplemented!()
        }
        fn materialization_support(
            &self,
        ) -> &super::super::materialization::DeclarationMaterializationSupport {
            unimplemented!()
        }
        fn reference_edge_support(&self) -> &super::super::edges::ReferenceEdgeSupport {
            unimplemented!()
        }
        fn identity_route_support(&self) -> &super::super::routes::IdentityRouteSupport {
            unimplemented!()
        }
        fn extract(&self, _: Node<'_>, _: NormalizedKind, _: &mut RoleSink<'_>) {}
    }

    struct SecondarySpec;
    impl StructuralSpec for SecondarySpec {
        fn language(&self) -> Language {
            Language::Rust
        }
        fn kind_table(&self) -> &'static [(&'static str, NormalizedKind)] {
            &[
                ("assignment_expression", NormalizedKind::Assignment),
                ("declaration", NormalizedKind::Declaration),
            ]
        }
        fn secondary_kind(&self, _: Node<'_>, _: NormalizedKind) -> Option<NormalizedKind> {
            Some(NormalizedKind::Declaration)
        }
        fn kind_role_capabilities(
            &self,
        ) -> Option<&'static super::super::spec::KindRoleCapabilityTable> {
            Some(
                const {
                    &super::super::spec::KindRoleCapabilityTable::new(&[(
                        NormalizedKind::Declaration,
                        Role::Members,
                        KindRoleSupport::CheckedPerFact,
                    )])
                },
            )
        }
        fn occurrence_role_support(&self) -> &super::super::occurrences::OccurrenceRoleSupport {
            unimplemented!()
        }
        fn lexical_environment_support(
            &self,
        ) -> &super::super::resolution::LexicalEnvironmentSupport {
            unimplemented!()
        }
        fn materialization_support(
            &self,
        ) -> &super::super::materialization::DeclarationMaterializationSupport {
            unimplemented!()
        }
        fn reference_edge_support(&self) -> &super::super::edges::ReferenceEdgeSupport {
            unimplemented!()
        }
        fn identity_route_support(&self) -> &super::super::routes::IdentityRouteSupport {
            unimplemented!()
        }
        fn extract(&self, _: Node<'_>, _: NormalizedKind, _: &mut RoleSink<'_>) {}
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21741: secondary-kind coverage must be validated on the complete fact"
    )]
    fn checked_secondary_kind_coverage_is_persisted() {
        let source = "x = 1";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let mut source_facts = PrimarySourceFactCollector::new(source);
        let context = CallSiteContext::default();
        let mut collector = StructuralFactCollector::new(
            &SecondarySpec,
            source,
            &context,
            ParentIndex::new(root),
            100,
            None,
        );
        let fact = collector
            .enter(root, NormalizedKind::Assignment, None, &mut source_facts)
            .unwrap();
        collector
            .accept_roles(
                fact,
                (
                    None,
                    vec![],
                    vec![],
                    vec![],
                    vec![(Role::Members, RoleCoverage::Complete, None)],
                    None,
                ),
            )
            .unwrap();
        assert_eq!(
            collector.finish(root).unwrap().coverage(),
            &[(0, Role::Members, RoleCoverage::Complete)]
        );
    }

    fn collect(function: bool, coverage: bool) -> StructuralFactRows {
        let source = "fn f() {}";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let spec = CapabilitySpec(function);
        let context = CallSiteContext::default();
        let mut source_facts = PrimarySourceFactCollector::new(source);
        let mut collector = StructuralFactCollector::new(
            &spec,
            source,
            &context,
            ParentIndex::new(root),
            100,
            None,
        );
        let kind = if function {
            NormalizedKind::Function
        } else {
            NormalizedKind::CollectionLiteral
        };
        let fact = collector
            .enter(root, kind, None, &mut source_facts)
            .unwrap();
        let rows = if coverage {
            vec![(Role::Parameters, RoleCoverage::Complete, None)]
        } else {
            vec![]
        };
        collector
            .accept_roles(fact, (None, vec![], vec![], vec![], rows, None))
            .unwrap();
        collector.finish(root).unwrap()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21741: coverage requires every applicable fact kind")]
    fn checked_coverage_requires_all_applicable_kinds() {
        use super::super::spec::KindRoleCapabilityTable;
        let table = KindRoleCapabilityTable::new(&[(
            NormalizedKind::ListLiteral,
            Role::Element,
            KindRoleSupport::CheckedPerFact,
        )]);
        assert!(table.role_coverage_certified_for_fact(
            NormalizedKind::ListLiteral,
            None,
            Role::Element
        ));
        assert!(!table.role_coverage_certified_for_fact(
            NormalizedKind::ListLiteral,
            Some(NormalizedKind::CollectionLiteral),
            Role::Element
        ));
        assert!(!table.role_coverage_certified_for_fact(
            NormalizedKind::Assignment,
            Some(NormalizedKind::Declaration),
            Role::Element
        ));
        assert!(!table.role_coverage_certified_for_fact(NormalizedKind::Call, None, Role::Arg));
    }

    #[test]
    fn checked_coverage_is_persisted() {
        assert_eq!(
            collect(true, true).coverage(),
            &[(0, Role::Parameters, RoleCoverage::Complete)]
        );
    }
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "must have exactly one coverage outcome")]
    fn missing_checked_coverage_panics() {
        collect(true, false);
    }
    #[test]
    fn emitted_without_coverage_needs_no_row() {
        assert!(collect(false, false).coverage().is_empty());
    }
}
