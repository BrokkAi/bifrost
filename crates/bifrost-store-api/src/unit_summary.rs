//! Storage-neutral answers about per-unit resolution summaries.

/// The answer to an exact live-summary read at a selected snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitLive {
    Present { output_digest: [u8; 32] },
    Absent,
}
