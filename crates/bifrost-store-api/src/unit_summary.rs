//! Storage-neutral answers about per-unit resolution summaries.

/// The answer to an exact live-summary read at a selected snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitLive {
    Present { output_digest: [u8; 32] },
    Absent,
}

pub fn code_unit_kind_to_i64(kind: brokk_bifrost_core::analyzer::model::CodeUnitType) -> i64 {
    match kind {
        brokk_bifrost_core::analyzer::model::CodeUnitType::Class => 0,
        brokk_bifrost_core::analyzer::model::CodeUnitType::Function => 1,
        brokk_bifrost_core::analyzer::model::CodeUnitType::Field => 2,
        brokk_bifrost_core::analyzer::model::CodeUnitType::Module => 3,
        brokk_bifrost_core::analyzer::model::CodeUnitType::Macro => 4,
        brokk_bifrost_core::analyzer::model::CodeUnitType::FileScope => 5,
    }
}
