use crate::analyzer::semantic::{
    AccessPathTail, CallSiteId, MemoryLocationId, ProcedureId, SemanticLocator, ValueId,
};
use brokk_bifrost_core::analyzer::dense_id::define_dense_id;

define_dense_id! {
    /// Index of one port within its procedure's port table.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct PortId {
        new: pub,
        get: pub,
        index: pub,
        try_from_index: pub,
    }
}

/// Which side of an exact call's receiver mutation a slot port observes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallSlotPhase {
    Before,
    After,
}

/// One port of a procedure. A `Heap` port is an access path rooted at an
/// formal input or normal-return output of the same procedure.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PartialFlowPort {
    Receiver,
    Parameter {
        ordinal: u32,
    },
    NormalReturn,
    IndexedNormalReturn {
        ordinal: u32,
    },
    ExceptionalReturn,
    CallReceiver {
        call: CallSiteId,
    },
    CallArgument {
        call: CallSiteId,
        ordinal: u32,
    },
    /// A receiver slot at a particular call boundary. Before and after are
    /// distinct ports: the query applies the call's policy to each transfer
    /// between them, rather than embedding it in a stored partial flow.
    CallReceiverSlot {
        call: CallSiteId,
        slot: u32,
        phase: CallSlotPhase,
    },
    /// `ordinal` is `None` for the singular `result` of a call.
    CallResult {
        call: CallSiteId,
        ordinal: Option<u32>,
    },
    CallThrown {
        call: CallSiteId,
    },
    Capture {
        slot: MemoryLocationId,
    },
    Heap {
        root: Box<PartialFlowPort>,
        selectors: Box<[HeapSelector]>,
        tail: AccessPathTail,
    },
    /// The captured value of a closure binding, as it enters the closure's
    /// capture slot `destination` in procedure `target`.
    CaptureOut {
        target: ProcedureId,
        destination: MemoryLocationId,
    },
}

/// One selector of a `Heap` port. Mirrors [`AccessSelector`] with the
/// procedure-local scope made explicit: a field is a durable locator, and an
/// exact index names a value of the same procedure.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HeapSelector {
    Field(SemanticLocator),
    Property(Box<str>),
    /// The decimal text of the index; the row stores the text id.
    ConstantIndex(Box<str>),
    ExactIndex(ValueId),
    AnyIndex,
}

impl PartialFlowPort {
    /// Whether this port can be the root of a `Heap` port.
    #[doc(hidden)]
    pub fn is_heap_root(&self) -> bool {
        matches!(
            self,
            Self::Receiver
                | Self::Parameter { .. }
                | Self::Capture { .. }
                | Self::CallReceiver { .. }
                | Self::CallArgument { .. }
                | Self::NormalReturn
                | Self::IndexedNormalReturn { .. }
                | Self::CallResult { .. }
        )
    }
}
