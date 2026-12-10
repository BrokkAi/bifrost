//! Fail-closed invariants of the binding relation (specification section 0).
//!
//! These are the "class I" preconditions of the canonical rule matrix: no
//! input may break them, and a broken proof must never become a wrong
//! definite answer. One outcome implements every check:
//!
//! - in a build with `test` or the `test-support` feature, panic immediately
//!   with the invariant name and the complete violation list, so a fixture or
//!   corpus run finds the defect;
//! - in production, write the list to stderr, count it, and publish an
//!   `OpenBoundary` gap naming the invariant on every own module of the crate.
//!   The crate keeps a summary and every dependent sees an open context; the
//!   derivation never aborts, which would make every dependent unavailable.
//!
//! Qualification runs on `brokk_bifrost_store` and Tokio must report the
//! per-invariant counts; any non-zero count blocks the P2c cutover until it is
//! reviewed.

use std::sync::atomic::{AtomicU64, Ordering};

/// The six fail-closed invariants of the specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum BindingInvariant {
    AncestorChain,
    SeedUniqueness,
    ClassIForeignSymbolPreconditions,
    NamedImportAfterGlobAdmission,
    LexicalParentUnique,
    SuperParentUnique,
}

impl BindingInvariant {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) const ALL: [Self; 6] = [
        Self::AncestorChain,
        Self::SeedUniqueness,
        Self::ClassIForeignSymbolPreconditions,
        Self::NamedImportAfterGlobAdmission,
        Self::LexicalParentUnique,
        Self::SuperParentUnique,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::AncestorChain => "ancestor_chain",
            Self::SeedUniqueness => "seed_uniqueness",
            Self::ClassIForeignSymbolPreconditions => "class_i_foreign_symbol_preconditions",
            Self::NamedImportAfterGlobAdmission => "named_import_after_glob_admission",
            Self::LexicalParentUnique => "lexical_parent_unique",
            Self::SuperParentUnique => "super_parent_unique",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::AncestorChain => 0,
            Self::SeedUniqueness => 1,
            Self::ClassIForeignSymbolPreconditions => 2,
            Self::NamedImportAfterGlobAdmission => 3,
            Self::LexicalParentUnique => 4,
            Self::SuperParentUnique => 5,
        }
    }
}

#[doc(hidden)]
pub(crate) static BINDING_INVARIANT_VIOLATIONS: AtomicU64 = AtomicU64::new(0);

#[doc(hidden)]
pub(crate) static BINDING_INVARIANT_VIOLATIONS_BY_KIND: [AtomicU64; 6] =
    [const { AtomicU64::new(0) }; 6];

/// The total number of fail-closed violations observed in this process.
#[cfg(test)]
pub fn binding_invariant_violations() -> u64 {
    BINDING_INVARIANT_VIOLATIONS.load(Ordering::Relaxed)
}

/// The number of violations of one invariant in this process, for the
/// qualification report.
#[cfg(test)]
pub fn binding_invariant_violations_of(invariant: BindingInvariant) -> u64 {
    BINDING_INVARIANT_VIOLATIONS_BY_KIND[invariant.index()].load(Ordering::Relaxed)
}

/// A violation found before it is published: the invariant and the complete
/// list of rows that broke it.
pub(crate) struct InvariantViolation {
    pub(crate) invariant: BindingInvariant,
    pub(crate) details: Vec<String>,
}

impl InvariantViolation {
    pub(crate) fn new(invariant: BindingInvariant, details: Vec<String>) -> Self {
        assert!(
            !details.is_empty(),
            "an invariant violation names at least one row: {}",
            invariant.name()
        );
        Self { invariant, details }
    }

    fn message(&self) -> String {
        format!(
            "binding invariant {} violated: {:?}",
            self.invariant.name(),
            self.details
        )
    }
}

/// What a production caller provides so the contract can publish its
/// `OpenBoundary` gaps without depending on the solver's gap type.
pub(crate) trait InvariantGapSink {
    /// Every own module of the crate being derived.
    fn own_modules(&self) -> &[String];
    /// Append one `OpenBoundary` gap for `module_path`.
    fn publish_open_boundary_gap(
        &mut self,
        module_path: &str,
        invariant: BindingInvariant,
        details: &[String],
    );
}

thread_local! {
    static INVARIANT_COUNTING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Start a counting qualification run. Test builds normally panic on the first
/// violation; this mode records every violation per invariant instead.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn begin_invariant_counting() {
    for counter in &BINDING_INVARIANT_VIOLATIONS_BY_KIND {
        counter.store(0, Ordering::Relaxed);
    }
    BINDING_INVARIANT_VIOLATIONS.store(0, Ordering::Relaxed);
    INVARIANT_COUNTING.with(|counting| counting.set(true));
}

/// Stop counting and return the six per-invariant counts.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn take_invariant_counts() -> [u64; 6] {
    INVARIANT_COUNTING.with(|counting| counting.set(false));
    std::array::from_fn(|index| BINDING_INVARIANT_VIOLATIONS_BY_KIND[index].load(Ordering::Relaxed))
}

/// The single fail-closed outcome for all six invariants.
pub(crate) fn fail_closed<S: InvariantGapSink>(sink: &mut S, violation: InvariantViolation) {
    #[cfg(any(test, feature = "test-support"))]
    {
        if INVARIANT_COUNTING.with(|counting| counting.get()) {
            let _ = sink;
            BINDING_INVARIANT_VIOLATIONS.fetch_add(1, Ordering::Relaxed);
            BINDING_INVARIANT_VIOLATIONS_BY_KIND[violation.invariant.index()]
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let _ = sink;
        panic!("{}", violation.message());
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        report(sink, violation);
    }
}

/// The production half, separately callable so a test can pin the reporting
/// contract without the test-build panic.
#[cfg_attr(any(test, feature = "test-support"), allow(dead_code))]
pub(crate) fn report<S: InvariantGapSink>(sink: &mut S, violation: InvariantViolation) {
    let message = violation.message();
    eprintln!("{message}");
    BINDING_INVARIANT_VIOLATIONS.fetch_add(1, Ordering::Relaxed);
    BINDING_INVARIANT_VIOLATIONS_BY_KIND[violation.invariant.index()]
        .fetch_add(1, Ordering::Relaxed);
    for module_path in sink.own_modules().to_vec() {
        sink.publish_open_boundary_gap(&module_path, violation.invariant, &violation.details);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Sink {
        modules: Vec<String>,
        gaps: Vec<(String, BindingInvariant, Vec<String>)>,
    }

    impl InvariantGapSink for Sink {
        fn own_modules(&self) -> &[String] {
            &self.modules
        }

        fn publish_open_boundary_gap(
            &mut self,
            module_path: &str,
            invariant: BindingInvariant,
            details: &[String],
        ) {
            self.gaps
                .push((module_path.to_owned(), invariant, details.to_vec()));
        }
    }

    #[test]
    #[should_panic(expected = "seed_uniqueness")]
    fn test_builds_panic_on_the_first_violation() {
        let mut sink = Sink::default();
        fail_closed(
            &mut sink,
            InvariantViolation::new(BindingInvariant::SeedUniqueness, vec!["row".to_owned()]),
        );
    }

    #[test]
    fn production_report_publishes_a_gap_on_every_own_module_and_counts_it() {
        let mut sink = Sink {
            modules: vec!["crate".to_owned(), "crate::inner".to_owned()],
            gaps: Vec::new(),
        };
        let before = binding_invariant_violations_of(BindingInvariant::SuperParentUnique);
        report(
            &mut sink,
            InvariantViolation::new(
                BindingInvariant::SuperParentUnique,
                vec!["crate::a has two parents".to_owned()],
            ),
        );
        assert_eq!(sink.gaps.len(), 2);
        assert_eq!(sink.gaps[0].0, "crate");
        assert_eq!(sink.gaps[1].0, "crate::inner");
        assert_eq!(sink.gaps[0].1, BindingInvariant::SuperParentUnique);
        assert_eq!(
            binding_invariant_violations_of(BindingInvariant::SuperParentUnique),
            before + 1
        );
        assert!(binding_invariant_violations() > 0);
    }
}
