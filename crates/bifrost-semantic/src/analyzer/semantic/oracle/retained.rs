use std::collections::HashSet;
use std::sync::Arc;

use crate::analyzer::semantic::ir::ProcedureHandle;

use crate::analyzer::semantic::ir::SemanticArtifact;

use crate::analyzer::semantic::oracle::model::AbstractLocation;

use crate::analyzer::semantic::oracle::model::AbstractObject;

use crate::analyzer::semantic::oracle::model::AccessPath;

use crate::analyzer::semantic::oracle::model::AccessPathAtPoint;

use crate::analyzer::semantic::oracle::model::AccessPathRoot;

use crate::analyzer::semantic::oracle::model::AccessSelector;

use crate::analyzer::semantic::oracle::model::AliasQuery;

use crate::analyzer::semantic::oracle::model::CallResultHandle;

use crate::analyzer::semantic::oracle::model::FreshObjectPublicationQuery;

use crate::analyzer::semantic::oracle::model::IndexSelector;

use crate::analyzer::semantic::oracle::model::MemoryStoreHandle;

use crate::analyzer::semantic::oracle::model::OracleCallContext;

use crate::analyzer::semantic::oracle::model::StoreAtPoint;

use crate::analyzer::semantic::oracle::model::ValueAtPoint;

use crate::analyzer::semantic::oracle::relation::OracleRelationHandle;

use crate::analyzer::semantic::oracle::relation::OracleRelationOwner;

use crate::analyzer::semantic::oracle::relation::OracleRelationRecord;

use crate::analyzer::semantic::oracle::relation::OracleRelationSubject;

use crate::analyzer::semantic::oracle::value_flow::ValueFlowEndpoint;

use crate::analyzer::semantic::oracle::value_flow::ValueFlowRelation;

impl AccessPathRoot {
    /// Visit every exact semantic artifact allocation retained by this root.
    ///
    /// A call-result root owns whole relation arenas through each relation
    /// handle, not only the selected records. The traversal therefore visits
    /// every arena owner and record once per exact arena allocation. It uses
    /// pointer identity to break shared-arena cycles and an explicit stack so
    /// deeply nested heap relations cannot consume the Rust call stack.
    pub fn for_each_retained_artifact(&self, visit: impl FnMut(&Arc<SemanticArtifact>)) {
        visit_retained_artifacts(RetainedNode::AccessRoot(self), visit);
    }

    /// Visit the semantic artifacts that name this root's identity: the
    /// same traversal as `for_each_retained_artifact`, without the relation
    /// arenas a call-result root retains as audit provenance (dispatch
    /// provenance, binding relation and return relations).
    ///
    /// Call-result equality excludes that provenance, so identities hashed
    /// from this walk agree for equal roots. Every artifact visited here is
    /// also visited, in the same relative order, by
    /// `for_each_retained_artifact`.
    pub fn for_each_identity_artifact(&self, mut visit: impl FnMut(&Arc<SemanticArtifact>)) {
        visit_retained_graph_roots(
            [RetainedNode::AccessRoot(self)],
            RetainedScope::Identity,
            |allocation| match allocation {
                RetainedAllocation::Artifact(artifact) => visit(artifact),
                #[cfg(feature = "test-support")]
                RetainedAllocation::Relation(_) => {
                    unreachable!("identity traversal never enters relation arenas")
                }
            },
        );
    }
}

impl AbstractLocation {
    /// Visit every exact semantic artifact allocation retained by this
    /// location's object identity, path root, and selectors.
    ///
    /// The object identity and path root are both visited even though the
    /// constructor requires them to name the same object. Call-result
    /// equality deliberately excludes audit provenance, so equal roots can
    /// retain distinct relation arenas.
    pub fn for_each_retained_artifact(&self, visit: impl FnMut(&Arc<SemanticArtifact>)) {
        visit_retained_artifacts(RetainedNode::Location(self), visit);
    }
}

#[doc(hidden)]
pub enum RetainedNode<'a> {
    Procedure(&'a ProcedureHandle),
    CallContext(&'a OracleCallContext),
    CallResult(&'a CallResultHandle),
    AccessRoot(&'a AccessPathRoot),
    AccessPath(&'a AccessPath),
    AccessAtPoint(&'a AccessPathAtPoint),
    Object(&'a AbstractObject),
    Location(&'a AbstractLocation),
    ValueAtPoint(&'a ValueAtPoint),
    Alias(&'a AliasQuery),
    PublicationQuery(&'a FreshObjectPublicationQuery),
    MemoryStore(&'a MemoryStoreHandle),
    StoreAtPoint(&'a StoreAtPoint),
    Relation(&'a OracleRelationHandle),
    RelationOwner(&'a OracleRelationOwner),
    RelationRecord(&'a OracleRelationRecord),
    ValueFlow(&'a ValueFlowRelation),
    ValueFlowEndpoint(&'a ValueFlowEndpoint),
}

/// Which retained edges one traversal follows. `Identity` stops at the
/// audit-provenance relation arenas of a call result; `All` follows them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RetainedScope {
    All,
    Identity,
}

enum RetainedAllocation<'a> {
    Artifact(&'a Arc<SemanticArtifact>),
    #[cfg(feature = "test-support")]
    Relation(&'a OracleRelationHandle),
}

#[doc(hidden)]
pub fn visit_retained_artifacts<'a>(
    root: RetainedNode<'a>,
    mut visit: impl FnMut(&Arc<SemanticArtifact>),
) {
    visit_retained_graph(root, |allocation| match allocation {
        RetainedAllocation::Artifact(artifact) => visit(artifact),
        #[cfg(feature = "test-support")]
        RetainedAllocation::Relation(_) => {}
    });
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn visit_retained_allocations<'a>(
    root: RetainedNode<'a>,
    census: &mut brokk_bifrost_core::retention_census::RetentionCensus<'_>,
    family: &'static str,
) {
    visit_retained_allocations_from_roots([root], census, family);
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn visit_retained_allocations_from_roots<'a>(
    roots: impl IntoIterator<Item = RetainedNode<'a>>,
    census: &mut brokk_bifrost_core::retention_census::RetentionCensus<'_>,
    family: &'static str,
) {
    visit_retained_graph_roots(roots, RetainedScope::All, |allocation| match allocation {
        RetainedAllocation::Artifact(artifact) => {
            artifact.retention_census_for_test(census, family)
        }
        RetainedAllocation::Relation(relation) => {
            relation.record_arena_allocation_for_test(census, family);
            census.record_unknown(
                family,
                brokk_bifrost_core::retention_census::FamilyLifetime::Persistent,
                brokk_bifrost_core::retention_census::UnknownKind::Coverage,
                "oracle_relation_arena_estimate_omits_nested_owner_payloads_and_arc_control_block",
            );
        }
    });
}

fn visit_retained_graph<'a>(root: RetainedNode<'a>, visit: impl FnMut(RetainedAllocation<'_>)) {
    visit_retained_graph_roots([root], RetainedScope::All, visit);
}

fn visit_retained_graph_roots<'a>(
    roots: impl IntoIterator<Item = RetainedNode<'a>>,
    scope: RetainedScope,
    mut visit: impl FnMut(RetainedAllocation<'_>),
) {
    let mut stack = roots.into_iter().collect::<Vec<_>>();
    let mut visited_relation_arenas = HashSet::new();

    while let Some(node) = stack.pop() {
        match node {
            RetainedNode::Procedure(procedure) => {
                visit(RetainedAllocation::Artifact(procedure.artifact()))
            }
            RetainedNode::CallContext(context) => {
                for call in context.calls().iter().rev() {
                    stack.push(RetainedNode::Procedure(call.procedure()));
                }
            }
            RetainedNode::CallResult(result) => {
                if scope == RetainedScope::All {
                    for relation in result.return_relations().iter().rev() {
                        stack.push(RetainedNode::ValueFlow(relation));
                    }
                    stack.push(RetainedNode::Relation(result.binding_relation()));
                    for relation in result.dispatch_provenance().iter().rev() {
                        stack.push(RetainedNode::Relation(relation));
                    }
                }
                stack.push(RetainedNode::CallContext(result.callee_context()));
                stack.push(RetainedNode::CallContext(result.caller_context()));
                stack.push(RetainedNode::Procedure(result.callee()));
                stack.push(RetainedNode::Procedure(result.result().procedure()));
                stack.push(RetainedNode::Procedure(result.call().procedure()));
            }
            RetainedNode::AccessRoot(root) => match root {
                AccessPathRoot::Value(value) => {
                    stack.push(RetainedNode::Procedure(value.procedure()));
                }
                AccessPathRoot::CallResult(result) => {
                    stack.push(RetainedNode::CallResult(result));
                }
                AccessPathRoot::ProcedurePort(port) | AccessPathRoot::CaptureSlot(port) => {
                    stack.push(RetainedNode::Procedure(port.procedure()));
                }
                AccessPathRoot::Allocation(allocation) => {
                    stack.push(RetainedNode::Procedure(allocation.procedure()));
                }
                AccessPathRoot::LexicalCell(location) => {
                    stack.push(RetainedNode::Procedure(location.procedure()));
                }
                AccessPathRoot::Static(locator)
                | AccessPathRoot::TypeSummary(locator)
                | AccessPathRoot::ModuleObject(locator)
                | AccessPathRoot::External(locator) => {
                    visit(RetainedAllocation::Artifact(locator.scope()))
                }
                AccessPathRoot::RuntimeObject(_) => {}
                AccessPathRoot::FieldPath { base, .. } => {
                    stack.push(RetainedNode::AccessRoot(base));
                }
                AccessPathRoot::CallSubstitution {
                    procedure, context, ..
                } => {
                    stack.push(RetainedNode::CallContext(context));
                    stack.push(RetainedNode::Procedure(procedure));
                }
            },
            RetainedNode::AccessPath(path) => {
                for selector in path.selectors().iter().rev() {
                    match selector {
                        AccessSelector::Field(field) => {
                            visit(RetainedAllocation::Artifact(field.scope()))
                        }
                        AccessSelector::Property(_) => {}
                        AccessSelector::Index(IndexSelector::Exact(index)) => {
                            stack.push(RetainedNode::Procedure(index.procedure()));
                        }
                        AccessSelector::Index(IndexSelector::Constant(_))
                        | AccessSelector::Index(IndexSelector::Any) => {}
                    }
                }
                stack.push(RetainedNode::AccessRoot(path.root()));
            }
            RetainedNode::AccessAtPoint(access) => {
                stack.push(RetainedNode::CallContext(access.context()));
                stack.push(RetainedNode::Procedure(access.point().procedure()));
                stack.push(RetainedNode::AccessPath(access.path()));
            }
            RetainedNode::Object(object) => {
                stack.push(RetainedNode::AccessRoot(object.identity()));
            }
            RetainedNode::Location(location) => {
                stack.push(RetainedNode::AccessPath(location.path()));
                stack.push(RetainedNode::Object(location.object()));
            }
            RetainedNode::ValueAtPoint(value) => {
                stack.push(RetainedNode::CallContext(value.context()));
                stack.push(RetainedNode::Procedure(value.point().procedure()));
                stack.push(RetainedNode::Procedure(value.value().procedure()));
            }
            RetainedNode::Alias(query) => {
                stack.push(RetainedNode::AccessAtPoint(query.right()));
                stack.push(RetainedNode::AccessAtPoint(query.left()));
            }
            RetainedNode::PublicationQuery(query) => {
                stack.push(RetainedNode::CallContext(query.context()));
                stack.push(RetainedNode::Procedure(query.observation().procedure()));
                stack.push(RetainedNode::Procedure(query.ownership_start().procedure()));
                stack.push(RetainedNode::Object(query.object()));
            }
            RetainedNode::MemoryStore(store) => {
                stack.push(RetainedNode::Procedure(store.value().procedure()));
                stack.push(RetainedNode::Procedure(store.location().procedure()));
                stack.push(RetainedNode::Procedure(store.point().procedure()));
            }
            RetainedNode::StoreAtPoint(store) => {
                if let Some(base) = store.base() {
                    stack.push(RetainedNode::ValueAtPoint(base));
                }
                stack.push(RetainedNode::ValueAtPoint(store.value()));
                stack.push(RetainedNode::AccessAtPoint(store.target()));
                stack.push(RetainedNode::MemoryStore(store.store()));
            }
            RetainedNode::Relation(relation) => {
                if !visited_relation_arenas.insert(relation.arena_identity()) {
                    continue;
                }
                #[cfg(feature = "test-support")]
                visit(RetainedAllocation::Relation(relation));
                let arena = relation.arena();
                for record in arena.records().iter().rev() {
                    stack.push(RetainedNode::RelationRecord(record));
                }
                stack.push(RetainedNode::RelationOwner(arena.owner()));
            }
            RetainedNode::RelationOwner(owner) => match owner {
                OracleRelationOwner::Dispatch(call) => {
                    stack.push(RetainedNode::Procedure(call.procedure()));
                }
                OracleRelationOwner::ProcedureValueFlow { procedure, context } => {
                    stack.push(RetainedNode::CallContext(context));
                    stack.push(RetainedNode::Procedure(procedure));
                }
                OracleRelationOwner::CallBinding {
                    call,
                    callee,
                    context,
                } => {
                    stack.push(RetainedNode::CallContext(context));
                    stack.push(RetainedNode::Procedure(callee));
                    stack.push(RetainedNode::Procedure(call.procedure()));
                }
                OracleRelationOwner::PointsTo(value) => {
                    stack.push(RetainedNode::ValueAtPoint(value));
                }
                OracleRelationOwner::Locations(access) => {
                    stack.push(RetainedNode::AccessAtPoint(access));
                }
                OracleRelationOwner::Alias(query) => {
                    stack.push(RetainedNode::Alias(query));
                }
                OracleRelationOwner::FreshObjectPublications(query) => {
                    stack.push(RetainedNode::PublicationQuery(query));
                }
                OracleRelationOwner::StrongUpdate(store) => {
                    stack.push(RetainedNode::StoreAtPoint(store));
                }
            },
            RetainedNode::RelationRecord(record) => {
                if let Some(OracleRelationSubject::DispatchCandidate(candidate)) = record.subject()
                {
                    stack.push(RetainedNode::Procedure(candidate));
                }
                for evidence in record.evidence().iter().rev() {
                    stack.push(RetainedNode::Procedure(evidence.procedure()));
                }
            }
            RetainedNode::ValueFlow(relation) => {
                stack.push(RetainedNode::ValueFlowEndpoint(&relation.target));
                stack.push(RetainedNode::ValueFlowEndpoint(&relation.source));
                stack.push(RetainedNode::Relation(&relation.id));
                stack.push(RetainedNode::Procedure(relation.point().procedure()));
            }
            RetainedNode::ValueFlowEndpoint(endpoint) => match endpoint {
                ValueFlowEndpoint::Value(value) => {
                    stack.push(RetainedNode::Procedure(value.procedure()));
                }
                ValueFlowEndpoint::Port(port) => {
                    stack.push(RetainedNode::Procedure(port.procedure()));
                }
                ValueFlowEndpoint::Location(location) => {
                    stack.push(RetainedNode::Location(location));
                }
            },
        }
    }
}
