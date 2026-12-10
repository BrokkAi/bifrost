/// Whether an observation sees the state immediately before or after all
/// semantic effects attached to one program point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObservationPhase {
    BeforeEffects,
    AfterEffects,
}
