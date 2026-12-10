//! Storage-neutral cumulative writer accounting.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct WriterAttribution {
    #[doc(hidden)]
    pub busy_nanos: u64,
    #[doc(hidden)]
    pub idle_nanos: u64,
    #[doc(hidden)]
    pub jobs: u64,
}

impl WriterAttribution {
    #[doc(hidden)]
    pub fn since(self, earlier: Self) -> Self {
        Self {
            busy_nanos: self.busy_nanos.saturating_sub(earlier.busy_nanos),
            idle_nanos: self.idle_nanos.saturating_sub(earlier.idle_nanos),
            jobs: self.jobs.saturating_sub(earlier.jobs),
        }
    }
}
