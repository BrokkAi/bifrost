//! Query-only selected payload effects. Blob IR never contains these proofs.
//!
//! Paths are ordinary ValueFlowEndpoint locations built from the shared typed
//! PatternProjectionStep vocabulary by the language's selected-model proof.

use crate::analyzer::semantic::{
    ProgramPointId, StableDigest, ValueFlowEndpoint, ValueFlowRelationKind,
};

/// One proven replacement for all raw relations of an exact existing event.
/// An empty relation list is a proved payload-independent result, not a refusal.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SelectedPayloadEvent {
    pub point: ProgramPointId,
    pub event: u32,
    pub relations: Box<[SelectedPayloadRelation]>,
    pub constructor_path:
        Option<brokk_bifrost_semantic_api::analyzer::semantic_model::SummaryEndpointPath>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SelectedPayloadRelation {
    pub kind: ValueFlowRelationKind,
    pub source: ValueFlowEndpoint,
    pub target: ValueFlowEndpoint,
}

/// One procedure's selected interpretation. The identity covers enum owner,
/// defining pack digest, variant declaration IDs and payload signatures. A
/// refused event has no replacement: its raw relations remain the only ones.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SelectedPayloadProjection {
    pub identity: Option<StableDigest>,
    pub replacements: Box<[SelectedPayloadEvent]>,
    pub limitations: Box<[Box<str>]>,
}

impl SelectedPayloadProjection {
    /// Fingerprint all retained content for request-local owner reacquisition.
    #[doc(hidden)]
    pub fn resident_fingerprint(&self) -> StableDigest {
        crate::analyzer::semantic::semantic_value_fingerprint(
            b"payload-projection-resident-v1",
            self,
        )
    }

    /// Keep control allocations whose addresses occur in the fingerprint.
    /// Weak references prevent address reuse without retaining their contents.
    #[doc(hidden)]
    pub fn resident_owners(
        &self,
        procedure_artifact: &std::sync::Arc<crate::analyzer::semantic::SemanticArtifact>,
    ) -> (
        Vec<std::sync::Weak<crate::analyzer::semantic::SemanticArtifact>>,
        Vec<std::sync::Weak<crate::analyzer::semantic::OracleRelationArena>>,
        Vec<StableDigest>,
    ) {
        use crate::analyzer::semantic::service::{ArtifactRetentionVisitor, RetentionCensusSink};
        use crate::analyzer::semantic::{
            OracleRelationArena, OracleRelationHandle, SemanticArtifact,
        };
        use std::sync::{Arc, Weak};

        #[derive(Default)]
        struct Owners {
            allocations: std::collections::HashSet<usize>,
            seen_artifacts: std::collections::HashSet<usize>,
            seen_arenas: std::collections::HashSet<usize>,
            artifacts: Vec<Weak<SemanticArtifact>>,
            arenas: Vec<Weak<OracleRelationArena>>,
            provenance: Vec<StableDigest>,
            relations: Vec<OracleRelationHandle>,
        }
        impl RetentionCensusSink for Owners {
            fn allocation(&mut self, identity: usize, _: usize) -> bool {
                self.allocations.insert(identity)
            }
            fn visit_credited_allocation(&mut self, identity: usize) -> bool {
                self.allocations.insert(identity)
            }
            fn exclusive(&mut self, _: usize) {}
            fn reserve_scratch(&mut self, _: usize) -> bool {
                true
            }
            fn release_scratch(&mut self, _: usize) {}
            fn is_refused(&self) -> bool {
                false
            }
            fn refuse(&mut self) {
                panic!("projection owner traversal overflow")
            }
            fn weak_allocation(&mut self, _: usize, _: usize) {}
        }
        impl ArtifactRetentionVisitor for Owners {
            fn artifact(&mut self, artifact: &Arc<SemanticArtifact>) {
                if self.seen_artifacts.insert(Arc::as_ptr(artifact) as usize) {
                    self.artifacts.push(Arc::downgrade(artifact));
                }
            }
            fn relation(&mut self, relation: &OracleRelationHandle) {
                let arena = relation.weak_arena();
                if self.seen_arenas.insert(arena.as_ptr() as usize) {
                    self.arenas.push(arena);
                    self.relations.push(relation.clone());
                }
            }
            fn call_result(&mut self, result: &crate::analyzer::semantic::CallResultHandle) {
                // CallResultHandle's own Hash deliberately omits its audit
                // relations. Include their ordered content for this receipt.
                self.provenance
                    .push(crate::analyzer::semantic::semantic_value_fingerprint(
                        b"payload-projection-call-result-provenance-v1",
                        &(
                            result.dispatch_provenance(),
                            result.binding_relation(),
                            result.return_relations(),
                        ),
                    ));
            }
        }

        let mut owners = Owners::default();
        // The first artifact is the procedure's instance-scoped lookup key.
        owners.artifact(procedure_artifact);
        for event in &self.replacements {
            for relation in &event.relations {
                relation.source.retained_artifacts(&mut owners);
                relation.target.retained_artifacts(&mut owners);
            }
        }
        while let Some(relation) = owners.relations.pop() {
            relation.collect_retained_artifacts(&mut owners);
        }
        (owners.artifacts, owners.arenas, owners.provenance)
    }

    /// Rows retained by this interpretation, separate from proof scan work.
    pub fn retained_census(&self) -> crate::analyzer::semantic::SemanticWork {
        crate::analyzer::semantic::SemanticWork {
            nested_entries: self
                .replacements
                .len()
                .saturating_add(self.limitations.len())
                .saturating_add(
                    self.replacements
                        .iter()
                        .map(|row| row.relations.len())
                        .sum::<usize>(),
                ),
            ..Default::default()
        }
    }

    pub fn affected(&self) -> bool {
        self.identity.is_some()
    }

    fn constructor_event(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
    ) -> Option<&SelectedPayloadEvent> {
        let row = call.procedure().semantics().call_site(call.id())?;
        let crate::analyzer::semantic::ControlContinuation::Target(point) = row.normal_continuation
        else {
            return None;
        };
        let event = self.replacements.partition_point(|row| row.point < point);
        self.replacements
            .get(event)
            .filter(|row| row.point == point && row.constructor_path.is_some())
    }
    pub fn constructor_path(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
    ) -> Option<&brokk_bifrost_semantic_api::analyzer::semantic_model::SummaryEndpointPath> {
        self.constructor_event(call)?.constructor_path.as_ref()
    }
    pub fn constructor_output(
        &self,
        call: &crate::analyzer::semantic::CallSiteHandle,
    ) -> Option<ValueFlowEndpoint> {
        Some(
            self.constructor_event(call)?
                .relations
                .first()?
                .target
                .clone(),
        )
    }

    pub fn projects_call(&self, call: &crate::analyzer::semantic::CallSiteHandle) -> bool {
        let procedure = call.procedure();
        let row = procedure
            .semantics()
            .call_site(call.id())
            .expect("a live call");
        let crate::analyzer::semantic::ControlContinuation::Target(point) = row.normal_continuation
        else {
            return false;
        };
        procedure
            .semantics()
            .point(point)
            .expect("a live continuation")
            .events
            .iter()
            .enumerate()
            .any(|(index, row)| {
                matches!(row.effect, crate::analyzer::semantic::SemanticEffect::CallContinuation {
                call_site, kind: crate::analyzer::semantic::CallContinuationKind::Normal,
            } if call_site == call.id())
                    && self
                        .replacement_at(point, u32::try_from(index).expect("event count fits u32"))
                        .is_some()
            })
    }

    pub fn replacement_at(
        &self,
        point: ProgramPointId,
        event: u32,
    ) -> Option<&SelectedPayloadEvent> {
        self.replacements
            .binary_search_by_key(&(point, event), |row| (row.point, row.event))
            .ok()
            .map(|index| &self.replacements[index])
    }
}

#[cfg(test)]
mod resident_fingerprint_tests {
    use super::*;

    #[test]
    fn includes_constructor_path_even_when_identity_is_absent() {
        let mut projection = SelectedPayloadProjection {
            replacements: vec![SelectedPayloadEvent {
                point: ProgramPointId::new(1),
                event: 2,
                relations: Box::new([]),
                constructor_path: None,
            }]
            .into_boxed_slice(),
            ..Default::default()
        };
        let original = projection.resident_fingerprint();
        projection.replacements[0].constructor_path = Some(Box::new([]));
        assert_eq!(projection.identity, None);
        assert_ne!(projection.resident_fingerprint(), original);
    }

    #[test]
    fn projection_owner_evidence_rejects_a_different_artifact_allocation() {
        use crate::analyzer::semantic::service::{
            SemanticAdapterIdentity, semantic_artifact_key_from_content,
        };
        use crate::analyzer::semantic::{ContentIdentity, DependencyFingerprint, SemanticArtifact};
        use brokk_bifrost_core::analyzer::model::{Language, LanguageDialect, ProjectFile};
        use std::sync::Arc;

        let file = ProjectFile::new(std::env::temp_dir(), "projection.rs");
        let key = semantic_artifact_key_from_content(
            &file,
            LanguageDialect::Standard(Language::Rust),
            ContentIdentity::hash_bytes(b"source"),
            None,
            SemanticAdapterIdentity::for_adapter(
                "test",
                b"1",
                b"",
                DependencyFingerprint::hash_bytes(b""),
            ),
        )
        .unwrap();
        let first =
            Arc::new(SemanticArtifact::try_new(key.clone(), Default::default(), vec![]).unwrap());
        let second = Arc::new(SemanticArtifact::try_new(key, Default::default(), vec![]).unwrap());
        let projection = SelectedPayloadProjection::default();
        let (first_owners, first_arenas, first_provenance) = projection.resident_owners(&first);
        let (second_owners, second_arenas, second_provenance) = projection.resident_owners(&second);
        assert_eq!(first_owners.len(), 1);
        assert_eq!(second_owners.len(), 1);
        assert!(!first_owners[0].ptr_eq(&second_owners[0]));
        assert!(first_arenas.is_empty() && second_arenas.is_empty());
        assert!(first_provenance.is_empty() && second_provenance.is_empty());
    }
}
