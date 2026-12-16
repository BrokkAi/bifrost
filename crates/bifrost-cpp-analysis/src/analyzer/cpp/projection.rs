//! Resolution-time selection between a header's two readings (issue #1970).
//!
//! `Language::Cpp` serves C and C++ with one grammar, and a header has no
//! compilation language of its own. Extraction therefore stores two readings
//! of a header blob when they disagree -- the `cpp` row-set and, under the
//! `cpp:c` storage language key, the C row-set where a tag declared inside an
//! aggregate member list has file scope (C17 6.2.1). See
//! [`crate::analyzer::cpp::adapter::CppAdapter::parse_file_with_projections`].
//!
//! What lives here is the *reading selector*: which of the two a given
//! reference sees, which extra identities the workspace index therefore
//! carries, and how the two identities of one declaration site are paired so
//! inverse results can be unioned across them.
//!
//! Site equivalence is keyed on `(source file, declaration byte range)` and
//! never on a name: the two readings of one `struct` keyword span exactly the
//! same bytes, and nothing else in either reading does.

use crate::analyzer::cpp::*;

use crate::analyzer::cpp::adapter::CPP_C_STORAGE_LANGUAGE_KEY;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FileState;
use brokk_bifrost_core::analyzer::Range;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_cpp::graph::resolver::is_c_source_file;

/// The identity of one declaration site: a file and the byte span the
/// declaration occupies. Two units carrying this same pair under the two
/// readings of one blob are one declaration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CppDeclarationSite {
    file: ProjectFile,
    start_byte: usize,
    end_byte: usize,
}

impl CppDeclarationSite {
    fn of(unit: &CodeUnit, ranges: &HashMap<CodeUnit, Vec<Range>>) -> Option<Self> {
        let range = ranges.get(unit)?.first()?;
        Some(Self {
            file: unit.source().clone(),
            start_byte: range.start_byte,
            end_byte: range.end_byte,
        })
    }
}

/// One header's C reading, reduced to what resolution asks of it.
///
/// Absent (`None` from [`CppAnalyzer::c_reading`]) means the store holds no
/// `cpp:c` rows for the blob, which by the adapter's contract means the C
/// reading *is* the C++ reading and every question about it is answered from
/// the file's own row-set.
pub(crate) struct CppCReading {
    /// Every declaration the C reading mints.
    pub(crate) declarations: BTreeSet<CodeUnit>,
    /// Declaration ranges under the C reading. A C-only unit is not in the
    /// `cpp` row-set, so the store cannot answer for it.
    pub(crate) ranges: HashMap<CodeUnit, Vec<Range>>,
    pub(crate) body_normalized_token_counts: HashMap<(CodeUnit, Range), u32>,
    /// Child edges under the C reading (a file-scope tag is a child of the
    /// module, not of the aggregate that lexically contains it).
    pub(crate) children: HashMap<CodeUnit, Vec<CodeUnit>>,
    /// The C reading's top-level declarations.
    pub(crate) top_level_declarations: Vec<CodeUnit>,
    /// Units the C reading mints that the C++ reading does not.
    pub(crate) c_only: Vec<CodeUnit>,
    /// Units the C++ reading mints that the C reading does not.
    pub(crate) cpp_only: Vec<CodeUnit>,
    /// For each unit of either reading that a unit of the other reading shares
    /// a declaration site with, that other unit.
    pub(crate) site_equivalents: HashMap<CodeUnit, Vec<CodeUnit>>,
}

impl CppCReading {
    pub(super) fn allocated_bytes(&self) -> usize {
        let mut bytes = self.declarations.iter().fold(0usize, |bytes, unit| {
            bytes
                .saturating_add(unit.allocated_bytes())
                .saturating_add(128)
        });
        for units in [&self.top_level_declarations, &self.c_only, &self.cpp_only] {
            bytes = bytes.saturating_add(brokk_bifrost_core::hash::allocated_vec_slot_bytes(units));
            for unit in units {
                bytes = bytes.saturating_add(unit.allocated_bytes());
            }
        }
        bytes = bytes.saturating_add(brokk_bifrost_cpp::allocated_cpp_table_bytes::<(
            CodeUnit,
            Vec<Range>,
        )>(self.ranges.capacity()));
        for (unit, ranges) in &self.ranges {
            bytes = bytes
                .saturating_add(unit.allocated_bytes())
                .saturating_add(brokk_bifrost_core::hash::allocated_vec_slot_bytes(ranges));
        }
        bytes = bytes.saturating_add(brokk_bifrost_cpp::allocated_cpp_table_bytes::<(
            (CodeUnit, Range),
            u32,
        )>(self.body_normalized_token_counts.capacity()));
        for (unit, _) in self.body_normalized_token_counts.keys() {
            bytes = bytes.saturating_add(unit.allocated_bytes());
        }
        for map in [&self.children, &self.site_equivalents] {
            bytes = bytes.saturating_add(brokk_bifrost_cpp::allocated_cpp_table_bytes::<(
                CodeUnit,
                Vec<CodeUnit>,
            )>(map.capacity()));
            for (unit, values) in map {
                bytes = bytes
                    .saturating_add(unit.allocated_bytes())
                    .saturating_add(brokk_bifrost_core::hash::allocated_vec_slot_bytes(values));
                for value in values {
                    bytes = bytes.saturating_add(value.allocated_bytes());
                }
            }
        }
        bytes
    }
    fn build(c_state: &FileState, cpp_state: &FileState) -> Self {
        let c_only: Vec<CodeUnit> = c_state
            .declarations
            .iter()
            .filter(|unit| !cpp_state.declarations.contains(*unit))
            .cloned()
            .collect();
        let cpp_only: Vec<CodeUnit> = cpp_state
            .declarations
            .iter()
            .filter(|unit| !c_state.declarations.contains(*unit))
            .cloned()
            .collect();

        let mut by_site: HashMap<CppDeclarationSite, (Vec<CodeUnit>, Vec<CodeUnit>)> =
            HashMap::default();
        for unit in &c_only {
            if let Some(site) = CppDeclarationSite::of(unit, &c_state.ranges) {
                by_site.entry(site).or_default().0.push(unit.clone());
            }
        }
        for unit in &cpp_only {
            if let Some(site) = CppDeclarationSite::of(unit, &cpp_state.ranges) {
                by_site.entry(site).or_default().1.push(unit.clone());
            }
        }
        let mut site_equivalents: HashMap<CodeUnit, Vec<CodeUnit>> = HashMap::default();
        for (c_units, cpp_units) in by_site.into_values() {
            for unit in &c_units {
                site_equivalents
                    .entry(unit.clone())
                    .or_default()
                    .extend(cpp_units.iter().cloned());
            }
            for unit in &cpp_units {
                site_equivalents
                    .entry(unit.clone())
                    .or_default()
                    .extend(c_units.iter().cloned());
            }
        }
        site_equivalents.retain(|_, equivalents| !equivalents.is_empty());

        Self {
            declarations: c_state.declarations.iter().cloned().collect(),
            ranges: c_state.ranges.clone(),
            body_normalized_token_counts: c_state.body_normalized_token_counts.clone(),
            children: (*c_state.children).clone(),
            top_level_declarations: c_state.top_level_declarations.clone(),
            c_only,
            cpp_only,
            site_equivalents,
        }
    }
}

impl CppAnalyzer {
    /// Publish each header's distinct C reading through the ordinary
    /// `workspace_files` relation under `cpp:c`.
    ///
    /// The attribution is workspace-dependent, while the parsed row-set is
    /// content-addressed. This is therefore snapshot work, not extraction
    /// work: every analyzer generation replaces the complete sparse set after
    /// include attribution is known. All relational name views then inherit
    /// the same liveness and generation predicates without a C++-specific SQL
    /// branch or a Rust-side workspace index.
    pub(crate) fn sync_published_c_reading_workspace(&self) {
        let scope = AnalyzerQueryScope::new(self);
        let files = self.c_reading_workspace_files(scope.token());
        if let Err(error) = self
            .inner
            .sync_content_reading_workspace_files(CPP_C_STORAGE_LANGUAGE_KEY, &files)
        {
            self.inner.record_store_error(
                error.context("publishing C header readings in the workspace snapshot"),
            );
        }
    }

    /// Exactly the files the `cpp:c` mount publishes: every C translation unit,
    /// plus -- when the workspace has one at all -- every header some
    /// translation unit provably compiles as C.
    ///
    /// The second half is one boolean per file, so it asks
    /// [`CppAnalyzer::files_compiled_as_c`] for the boolean.
    /// `header_language_attribution` answers the same question, but through the
    /// per-file reaching-translation-unit sets, and materializing those cost
    /// 1,887,205 memberships and 10.2 seconds on every warm Godot startup to
    /// produce 8,356 booleans. The two must agree file for file; the mixed-workspace regression
    /// `predicate_agrees_with_the_transitive_index_over_a_mixed_workspace` checks this.
    pub(crate) fn c_reading_workspace_files(&self, token: QueryToken<'_>) -> Vec<ProjectFile> {
        let analyzed_files = self.inner.analyzed_files();
        let has_c_translation_unit = analyzed_files.iter().any(is_c_source_file);
        let candidates = if has_c_translation_unit {
            analyzed_files
                .iter()
                .filter(|file| !is_c_source_file(file) && !imports::is_cpp_translation_unit(file))
                .cloned()
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let compiled_as_c = self.files_compiled_as_c(token, &candidates);
        analyzed_files
            .into_iter()
            .filter(|file| is_c_source_file(file) || compiled_as_c.contains(file))
            .collect()
    }

    /// The C reading of `file`'s blob, or `None` when the two readings agree
    /// (no `cpp:c` rows were stored) or `file` is not a header this analyzer
    /// serves.
    ///
    /// Memoized per analyzer generation: the answer is a pure function of the
    /// blob, and the memo is what keeps a store hydration off the per-query
    /// path. A translation unit never has a second reading -- its own
    /// extension settles its dialect -- so it is refused without touching the
    /// store.
    pub(crate) fn c_reading(
        &self,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<CppCReading>>> {
        if imports::is_cpp_translation_unit(file) {
            return None;
        }
        self.c_readings_by_file.read(
            &memo_attribution(self),
            |memo| {
                use brokk_bifrost_core::retention_budget::SelfCharged;
                if let Some(hit) = memo.get(file) {
                    return (**hit).clone();
                }
                let result = brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(
                    self,
                    || {
                        let c_state = self
                            .inner
                            .projection_file_state(file, CPP_C_STORAGE_LANGUAGE_KEY)?;
                        let cpp_state = self.inner.fetch_file_state(file)?;
                        Some(CppCReading::build(&c_state, &cpp_state))
                    },
                );
                let (reading, complete) = match result {
                    Ok(value) => (value, true),
                    Err(value) => (value, false),
                };
                let reading = reading.map(|value| {
                    let bytes = value.allocated_bytes().saturating_add(128);
                    Arc::new(
                        brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                            memo.budget(),
                            value,
                            bytes,
                        ),
                    )
                });
                if complete
                    && reading
                        .as_ref()
                        .is_none_or(|value| value.allocation_charge().is_charged())
                {
                    memo.insert(file.clone(), reading.clone());
                }
                reading
            },
            |_| AuthorityInputs::SourceOf(&[Language::Cpp]),
        )
    }

    /// Whether a reference written in the header `file` reads its visible
    /// declarations with C semantics: every translation unit that provably
    /// compiles this header compiles it as C.
    ///
    /// `Mixed` is deliberately false: per the ExecPlan's decision log, forward
    /// resolution from a header both languages include reports the C++
    /// identity, and forward/inverse agreement is restored by the
    /// site-equivalence union instead. A translation unit answers false here
    /// because its own extension already settles the question -- the two
    /// halves meet in
    /// [`brokk_bifrost_cpp::graph::resolver::reference_uses_c_semantics`].
    pub(crate) fn header_uses_c_semantics(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> bool {
        !is_c_source_file(file)
            && !imports::is_cpp_translation_unit(file)
            && self.header_language_attribution(token, file) == HeaderLanguageAttribution::C
    }

    /// The declarations of `file` as the reading named by `c_semantics` sees
    /// them.
    ///
    /// This is the one place candidate enumeration chooses a reading. Every
    /// include-activation, guard-compatibility, block-scope and ambiguity rule
    /// downstream runs unchanged on whichever set comes back.
    pub(crate) fn declarations_in_reading(
        &self,
        file: &ProjectFile,
        c_semantics: bool,
    ) -> BTreeSet<CodeUnit> {
        if !c_semantics {
            return CodeUnitIndex::declarations(self, file);
        }
        match self.c_reading(file) {
            Some(reading) => reading.declarations.clone(),
            None => CodeUnitIndex::declarations(self, file),
        }
    }

    /// The C reading of `file`, but only where the workspace index actually
    /// publishes its identities.
    ///
    /// Extraction is content-pure, so a `cpp:c` row-set exists for ANY header
    /// declaring a tag inside an aggregate -- including in a workspace no C
    /// translation unit touches. Publishing those identities there would put a
    /// phantom file-scope tag in every symbol listing and let a bare `struct
    /// Inner` in a `.cpp` file match it. Only a header some translation unit
    /// provably compiles as C (`C` or `Mixed`) publishes its second identity;
    /// `Cpp` and `Unknown` keep the single C++ reading they always had.
    ///
    /// [`Self::declarations_in_reading`] deliberately does NOT go through this
    /// gate: it is asked for the C reading only when the reference's own root
    /// compiles as C, which already implies this attribution.
    fn published_c_reading(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<CppCReading>>> {
        if is_c_source_file(file)
            || matches!(
                self.header_language_attribution(token, file),
                HeaderLanguageAttribution::Cpp | HeaderLanguageAttribution::Unknown
            )
        {
            return None;
        }
        self.c_reading(file)
    }

    /// The units of the other reading that share `code_unit`'s declaration
    /// site, empty when the two readings agree about it or when only one of
    /// them is published (see [`Self::published_c_reading`]).
    ///
    /// Matched on `(source file, declaration byte range)`. A caller unions
    /// inverse results across these so a query against either identity of one
    /// declaration reports every reference found under both.
    pub(crate) fn site_equivalent_units(
        &self,
        token: QueryToken<'_>,
        code_unit: &CodeUnit,
    ) -> Vec<CodeUnit> {
        let Some(reading) = self.published_c_reading(token, code_unit.source()) else {
            return Vec::new();
        };
        reading
            .site_equivalents
            .get(code_unit)
            .cloned()
            .unwrap_or_default()
    }

    /// Declaration ranges for a unit the C reading mints and the `cpp` row-set
    /// therefore has none for. `None` leaves the store's answer alone.
    pub(crate) fn c_reading_ranges(
        &self,
        token: QueryToken<'_>,
        code_unit: &CodeUnit,
    ) -> Option<Vec<Range>> {
        let reading = self.published_c_reading(token, code_unit.source())?;
        reading.ranges.get(code_unit).cloned()
    }

    pub(crate) fn c_reading_ranges_with_body_normalized_token_counts(
        &self,
        token: QueryToken<'_>,
        code_unit: &CodeUnit,
    ) -> Option<Vec<(Range, Option<u32>)>> {
        let reading = self.published_c_reading(token, code_unit.source())?;
        Some(
            reading
                .ranges
                .get(code_unit)?
                .iter()
                .map(|range| {
                    (
                        *range,
                        reading
                            .body_normalized_token_counts
                            .get(&(code_unit.clone(), *range))
                            .copied(),
                    )
                })
                .collect(),
        )
    }

    /// The published C reading's declarations that no C++ identity shares a
    /// declaration site with.
    ///
    /// A location query enumerates the `cpp` row-set, so a unit only the C
    /// reading mints is addressable at no location at all. Where both
    /// readings name one site, the C++ identity is the addressable one by
    /// this module's reading-selector decision and
    /// [`Self::site_equivalent_units`] already unions inverse results across
    /// the pair, so offering the second identity there would only make the
    /// site ambiguous. What is left is a site the C++ walk mints nothing for
    /// -- the members of an anonymous aggregate and their generated receiver
    /// -- which is reachable under no other identity (#3287).
    pub(crate) fn c_reading_only_site_declarations(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Vec<CodeUnit> {
        let Some(reading) = self.published_c_reading(token, file) else {
            return Vec::new();
        };
        reading
            .c_only
            .iter()
            .filter(|unit| !reading.site_equivalents.contains_key(*unit))
            .cloned()
            .collect()
    }

    /// The C reading's child edges for `code_unit`, for the same reason.
    pub(crate) fn c_reading_children(
        &self,
        token: QueryToken<'_>,
        code_unit: &CodeUnit,
    ) -> Option<Vec<CodeUnit>> {
        let reading = self.published_c_reading(token, code_unit.source())?;
        reading.children.get(code_unit).cloned()
    }

    /// The C reading's syntactic owner of `code_unit`.
    pub(crate) fn c_reading_parent(
        &self,
        token: QueryToken<'_>,
        code_unit: &CodeUnit,
    ) -> Option<CodeUnit> {
        let reading = self.published_c_reading(token, code_unit.source())?;
        reading.children.iter().find_map(|(parent, children)| {
            children
                .iter()
                .any(|child| child == code_unit)
                .then(|| parent.clone())
        })
    }
}
