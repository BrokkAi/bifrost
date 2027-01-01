use brokk_bifrost_core::analyzer::usages::accumulator::UsageAccumulator;
use brokk_bifrost_core::analyzer::usages::common::{
    SNIPPET_CONTEXT_LINES, classify_recursive_hit, usage_hit,
};
use brokk_bifrost_core::analyzer::usages::inverted_edges::{FileEdgeScanInput, PerFileEdges};
use brokk_bifrost_core::analyzer::usages::model::ReferenceSpelling;
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::text_utils::{find_line_index_for_offset, snippet_around_line};

/// Shared Java/Kotlin hit recording after their language-specific context lookup.
pub(crate) struct HitRecorder<'a> {
    file: &'a ProjectFile,
    source: &'a str,
    line_starts: &'a [usize],
    target: &'a CodeUnit,
}

impl<'a> HitRecorder<'a> {
    pub(crate) fn new(
        file: &'a ProjectFile,
        source: &'a str,
        line_starts: &'a [usize],
        target: &'a CodeUnit,
    ) -> Self {
        Self {
            file,
            source,
            line_starts,
            target,
        }
    }

    /// Keep class self-references as ordinary hits and reclassify callable recursion.
    pub(crate) fn record_proven(
        &self,
        usages: &mut UsageAccumulator,
        node: tree_sitter::Node<'_>,
        enclosing: CodeUnit,
        knowledge: &dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge,
    ) {
        self.record_proven_with_spelling(
            usages,
            node,
            enclosing,
            knowledge,
            ReferenceSpelling::Spelled,
        );
    }

    pub(crate) fn record_proven_with_spelling(
        &self,
        usages: &mut UsageAccumulator,
        node: tree_sitter::Node<'_>,
        enclosing: CodeUnit,
        knowledge: &dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge,
        spelling: ReferenceSpelling,
    ) {
        let start = node.start_byte();
        let end = node.end_byte();
        let line_idx = find_line_index_for_offset(self.line_starts, start);
        let hit = usage_hit(
            self.file,
            line_idx,
            start,
            end,
            enclosing,
            snippet_around_line(
                self.source,
                self.line_starts,
                line_idx,
                SNIPPET_CONTEXT_LINES,
            ),
        )
        .with_spelling(spelling);
        let hit = if self.target.is_class() {
            Some(hit)
        } else {
            classify_recursive_hit(hit, self.target, Some(node), knowledge)
        };
        if let Some(hit) = hit {
            usages.insert_hit(hit);
        }
    }

    pub(crate) fn record_unproven(
        &self,
        usages: &mut UsageAccumulator,
        start: usize,
        end: usize,
        enclosing: Option<CodeUnit>,
    ) {
        self.record_unproven_with_spelling(
            usages,
            start,
            end,
            enclosing,
            ReferenceSpelling::Spelled,
        );
    }

    pub(crate) fn record_unproven_with_spelling(
        &self,
        usages: &mut UsageAccumulator,
        start: usize,
        end: usize,
        enclosing: Option<CodeUnit>,
        spelling: ReferenceSpelling,
    ) {
        let Some(enclosing) = enclosing else {
            return;
        };
        if enclosing == *self.target {
            return;
        }
        let line_idx = find_line_index_for_offset(self.line_starts, start);
        let hit = usage_hit(
            self.file,
            line_idx,
            start,
            end,
            enclosing,
            snippet_around_line(
                self.source,
                self.line_starts,
                line_idx,
                SNIPPET_CONTEXT_LINES,
            ),
        );
        usages.insert_unproven_hit(hit.with_spelling(spelling));
    }
}

/// What the deciding type tier made of one written type name.
///
/// The frontier answers exhaustively over the workspace, so a tier either
/// binds one declaration, binds several that no rule orders, or binds none.
/// A caller that must not lose a reference (usage scans) reads `Ambiguous`
/// as "any of these"; one that needs a single type reads it as unresolved.
pub enum UsageTypeResolution {
    Unique(CodeUnit),
    /// Distinct competing bindings of the deciding tier, one per viable
    /// declaration; physical copies of one fq name are one binding.
    Ambiguous(Vec<CodeUnit>),
    Missing,
}

impl UsageTypeResolution {
    /// One tier's candidates: all one fq name is one binding, distinct names
    /// are ambiguous, and none is missing.
    pub(crate) fn from_candidates(candidates: Vec<CodeUnit>) -> Self {
        let Some(first) = candidates.first() else {
            return Self::Missing;
        };
        if candidates
            .iter()
            .all(|candidate| candidate.fq() == first.fq())
        {
            Self::Unique(first.clone())
        } else {
            Self::Ambiguous(candidates)
        }
    }

    pub fn into_unique(self) -> Option<CodeUnit> {
        match self {
            Self::Unique(unit) => Some(unit),
            Self::Ambiguous(_) | Self::Missing => None,
        }
    }
}

/// Record each candidate of an ambiguous type name as an unproven edge over
/// `start..end`, so a class whose only reference is ambiguous is never reported
/// dead (#22061, #22063).
pub(crate) fn record_unproven_type_candidates<'a>(
    edges: &mut PerFileEdges,
    input: &FileEdgeScanInput<'_>,
    candidates: impl IntoIterator<Item = &'a CodeUnit>,
    start: usize,
    end: usize,
) {
    for candidate in candidates {
        edges.record_unproven(input, candidate.fq_name(), start, end);
    }
}

/// A tied head cannot become a proven reference by losing all but one
/// candidate along the suffix. Each language supplies its own path lookup.
pub(crate) fn extend_ambiguous_heads<I: IntoIterator<Item = CodeUnit>>(
    heads: Vec<CodeUnit>,
    rest: &[String],
    mut extend: impl FnMut(&CodeUnit, &[String]) -> I,
) -> UsageTypeResolution {
    let candidates = if rest.is_empty() {
        heads
    } else {
        heads.iter().flat_map(|head| extend(head, rest)).collect()
    };
    if candidates.is_empty() {
        UsageTypeResolution::Missing
    } else {
        UsageTypeResolution::Ambiguous(candidates)
    }
}
