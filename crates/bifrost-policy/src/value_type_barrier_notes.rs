//! Analyzer-backed construction for bounded value-type barrier notes.

use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
use brokk_bifrost_analysis::analyzer::semantic::{SemanticValueKind, ValueTypeBarrierDecision};
use brokk_bifrost_flow_lib::taint::compose::ValueTypeBarrierCheck;

pub use brokk_bifrost_policy_api::{ValueTypeBarrierNote, ValueTypeBarrierNotes};

pub(crate) trait ValueTypeBarrierNoteExt: Sized {
    fn from_output_check(
        workspace: &WorkspaceAnalyzer,
        check: &brokk_bifrost_flow_lib::taint::output_product::OutputBarrierCheckRow,
    ) -> Result<Self, String>;
    fn from_check(
        workspace: &WorkspaceAnalyzer,
        check: &ValueTypeBarrierCheck,
    ) -> Result<Self, String>;
}

impl ValueTypeBarrierNoteExt for ValueTypeBarrierNote {
    fn from_output_check(
        workspace: &WorkspaceAnalyzer,
        check: &brokk_bifrost_flow_lib::taint::output_product::OutputBarrierCheckRow,
    ) -> Result<Self, String> {
        let brokk_bifrost_flow_lib::taint::output_product::OutputBarrierDecisionRow::Undecided(
            reason,
        ) = check.decision
        else {
            return Err("a barrier note requires an undecided proof".into());
        };
        let locator = check
            .value_location
            .clone()
            .decode()
            .map_err(|error| format!("{error:?}"))?;
        Self::try_new(
            check.id.clone(),
            check.predicate,
            reason,
            crate::semantic_identity::policy_location(workspace, &locator)?,
            check.mapping_kind.clone(),
            check.procedure.clone(),
            check.value_id,
            check.phase.clone(),
            check.name.clone(),
        )
        .map_err(|error| error.to_string())
    }

    fn from_check(
        workspace: &WorkspaceAnalyzer,
        check: &ValueTypeBarrierCheck,
    ) -> Result<Self, String> {
        let ValueTypeBarrierDecision::Undecided(reason) = check.decision else {
            return Err("a barrier note requires an undecided proof".into());
        };
        let procedure = check.observation.point().procedure();
        let semantics = procedure.semantics();
        let value = semantics
            .value(check.observation.value())
            .expect("a barrier observation's value is live");
        let mapping = semantics
            .source_mapping(value.source)
            .expect("a live value has a source mapping");
        let span = semantics
            .source_mapping(semantics.source())
            .expect("a procedure has a source mapping")
            .locator
            .anchor()
            .span();
        Self::try_new(
            check.id.to_string(),
            check.predicate,
            reason,
            crate::semantic_identity::policy_location(workspace, &mapping.locator)?,
            mapping.kind.label().into(),
            format!(
                "{:?} [{}..{}]",
                procedure.id(),
                span.start_byte(),
                span.end_byte()
            ),
            value.id.get(),
            match check.observation.phase() {
                brokk_bifrost_analysis::analyzer::semantic::ObservationPhase::BeforeEffects => {
                    "before_effects"
                }
                brokk_bifrost_analysis::analyzer::semantic::ObservationPhase::AfterEffects => {
                    "after_effects"
                }
            }
            .into(),
            match &value.kind {
                SemanticValueKind::Parameter {
                    name: Some(name), ..
                } if name.len() <= 256 => Some(name.to_string()),
                _ => None,
            },
        )
        .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
const MAX_NOTES: usize = 64;
#[cfg(test)]
const MAX_NOTE_BYTES: usize = 16 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn barrier_note_wire_enforces_bounds_and_retains_value_identity() {
        let wire = serde_json::json!({
            "entries": [{
                "barrier_id": "boolean",
                "predicate": "intrinsic_bool",
                "reason": "unknown_type",
                "location": {"path": "src/main.rs", "byte_span": null, "region": null},
                "mapping_kind": "enclosing",
                "procedure": "ProcedureId(1) [0..100]",
                "value_id": 3,
                "phase": "after_effects",
                "name": null
            }],
            "truncated": false,
            "omitted_lower_bound": 0
        });
        let notes: ValueTypeBarrierNotes =
            serde_json::from_value(wire.clone()).expect("valid notes");
        assert_eq!(serde_json::to_value(&notes).expect("serialize notes"), wire);
        let message = notes.entries()[0].message();
        assert!(message.contains("src/main.rs:1:1"), "{message}");
        assert!(message.contains("value 3"), "{message}");
        assert!(message.contains("enclosing location"), "{message}");
        let mut oversized = wire.clone();
        oversized["entries"] =
            serde_json::Value::Array(vec![wire["entries"][0].clone(); MAX_NOTES + 1]);
        assert!(serde_json::from_value::<ValueTypeBarrierNotes>(oversized).is_err());
        let wire_entry = wire["entries"][0].clone();
        let mut invalid = wire;
        invalid["truncated"] = true.into();
        assert!(serde_json::from_value::<ValueTypeBarrierNotes>(invalid).is_err());
        let mut bounded = ValueTypeBarrierNotes::default();
        for value in 0..128 {
            let mut note = wire_entry.clone();
            note["value_id"] = value.into();
            bounded.push(serde_json::from_value(note).expect("valid note"));
        }
        bounded.validate().expect("bounded notes remain valid");
        assert!(bounded.retained_size() <= MAX_NOTE_BYTES);
        assert_eq!(bounded.omitted_lower_bound(), 1);
    }
}
