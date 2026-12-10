use brokk_bifrost_analysis::analyzer::semantic::LengthDelimitedDigest;
use brokk_bifrost_core::execution_memory_budget::{
    ExecutionMemoryBudget, MemoryBudgetExceeded, MemoryReservation,
};
use std::sync::Arc;
/// Request-local endpoint keys supplied by a guarded relational consumer.
/// Source is always bound. An absent target map denotes all live targets.
#[derive(Debug)]
pub struct ControlReachesDemand {
    sources: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    targets: Option<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>>,
    reservation: MemoryReservation,
}

impl ControlReachesDemand {
    #[doc(hidden)]
    pub fn sources_for(&self, path: &str) -> [Option<&std::collections::BTreeSet<String>>; 2] {
        [self.sources.get(""), self.sources.get(path)]
    }
    #[doc(hidden)]
    pub fn targets_for(
        &self,
        path: &str,
    ) -> Option<[Option<&std::collections::BTreeSet<String>>; 2]> {
        self.targets
            .as_ref()
            .map(|targets| [targets.get(""), targets.get(path)])
    }
    pub fn new(
        bind_targets: bool,
        memory: Arc<ExecutionMemoryBudget>,
    ) -> Result<Self, MemoryBudgetExceeded> {
        let mut reservation = MemoryReservation::new(memory);
        reservation.reserve(brokk_bifrost_core::allocation_size::allocation_size(
            std::mem::size_of::<Self>() + 16,
        ))?;
        Ok(Self {
            sources: Default::default(),
            targets: bind_targets.then(Default::default),
            reservation,
        })
    }

    /// A globally compared stable wire ID. The empty key cannot name a file.
    pub fn insert_global(&mut self, target: bool, point: &str) -> Result<(), MemoryBudgetExceeded> {
        self.insert(target, "", point)
    }

    pub fn insert(
        &mut self,
        target: bool,
        path: &str,
        point: &str,
    ) -> Result<(), MemoryBudgetExceeded> {
        let axis = if target {
            self.targets.as_mut().expect("the target axis is bound")
        } else {
            &mut self.sources
        };
        if axis.get(path).is_some_and(|points| points.contains(point)) {
            return Ok(());
        }
        // Reserve owned text and a conservative B-tree node allowance before
        // allocating. Charge each key independently, including split space.
        self.reservation.reserve(point.len().saturating_add(512))?;
        if !axis.contains_key(path) {
            self.reservation.reserve(path.len().saturating_add(1024))?;
            axis.insert(path.into(), Default::default());
        }
        axis.get_mut(path)
            .expect("path is present")
            .insert(point.into());
        Ok(())
    }

    /// Canonical per-file continuation input, including the unbound target tag.
    pub fn file_digest(
        &self,
        path: &str,
    ) -> brokk_bifrost_analysis::analyzer::semantic::StableDigest {
        let mut digest = LengthDelimitedDigest::new(b"bifrost.rql.control-reaches.demand.v1");
        digest.push(path.as_bytes());
        for axis in [Some(&self.sources), self.targets.as_ref()] {
            match axis {
                Some(axis) => {
                    digest.push(b"bound");
                    for scope in ["", path] {
                        let points = axis.get(scope);
                        digest.push(&points.map_or(0, |points| points.len() as u64).to_le_bytes());
                        for point in points.into_iter().flatten() {
                            digest.push(point.as_bytes());
                        }
                    }
                }
                None => digest.push(b"unbound"),
            }
        }
        digest.finish()
    }
}
