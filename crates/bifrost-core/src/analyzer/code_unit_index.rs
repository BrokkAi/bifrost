//! The read-only index over a project's declarations.
//!
//! [`CodeUnitIndex`] is the half of the analyzer contract that answers from the
//! declaration index alone: enumerating declarations, resolving names to them,
//! rendering their sources, skeletons and signatures, navigating parent/child
//! structure, and answering which declaration encloses a source location.
//! Every signature here closes over this crate's model
//! types, which is what lets it sit below `brokk-bifrost-analysis` and lets
//! generic index consumers (`capabilities`, `pool_memo`) live here too.
//!
//! `IAnalyzer` in `brokk-bifrost-analysis` extends this trait and retains
//! everything that needs a grammar, a store, the usages framework or the
//! language registry -- including the batched symbol search, whose request type
//! owns compiled `regex` values.

use crate::analyzer::fq_name::{FqName, segment_interner};
use crate::analyzer::model::{
    CodeUnit, Language, ProjectFile, Range, SignatureMetadata, SummaryFileProjection,
};
use crate::analyzer::project::Project;
use crate::analyzer::query_batch::LimitedQueryRows;
use crate::hash::HashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Return the unique candidate with the narrowest range enclosing the requested
/// line span, or None if no candidate qualifies or the narrowest span is tied.
/// When a candidate has multiple enclosing ranges, its first one is used.
pub fn narrowest_enclosing_by_lines<T, R>(
    candidates: impl IntoIterator<Item = (T, R)>,
    start_line: usize,
    end_line: usize,
) -> Option<T>
where
    R: IntoIterator<Item = Range>,
{
    let mut best: Option<(usize, Option<T>)> = None;
    for (candidate, ranges) in candidates {
        let Some(range) = ranges
            .into_iter()
            .find(|range| range.start_line <= start_line && range.end_line >= end_line)
        else {
            continue;
        };
        let span = range.end_line - range.start_line;
        match &mut best {
            None => best = Some((span, Some(candidate))),
            Some((smallest, _)) if span < *smallest => best = Some((span, Some(candidate))),
            Some((smallest, unique)) if span == *smallest => *unique = None,
            _ => {}
        }
    }
    best.and_then(|(_, candidate)| candidate)
}

/// Return the candidate with the narrowest range enclosing the requested byte
/// span. When a candidate has multiple enclosing ranges, its narrowest one is
/// used; the earliest candidate wins a tie.
pub fn narrowest_enclosing_by_bytes<T, R>(
    candidates: impl IntoIterator<Item = (T, R)>,
    start_byte: usize,
    end_byte: usize,
) -> Option<T>
where
    R: IntoIterator<Item = Range>,
{
    narrowest_enclosing_by_bytes_preferring(candidates, start_byte, end_byte, |_| false)
}

/// Return the candidate with the narrowest range enclosing the requested byte
/// span, preferring candidates for which `prefer` returns true when several
/// share the narrowest range. When several candidates are equally narrow and
/// equally preferred, the earliest candidate wins.
pub fn narrowest_enclosing_by_bytes_preferring<T, R, F>(
    candidates: impl IntoIterator<Item = (T, R)>,
    start_byte: usize,
    end_byte: usize,
    prefer: F,
) -> Option<T>
where
    R: IntoIterator<Item = Range>,
    F: Fn(&T) -> bool,
{
    assert!(
        start_byte <= end_byte,
        "enclosing byte span end ({end_byte}) precedes start ({start_byte})"
    );
    candidates
        .into_iter()
        .filter_map(|(candidate, ranges)| {
            let span = ranges
                .into_iter()
                .filter(|range| range.start_byte <= start_byte && range.end_byte >= end_byte)
                .map(|range| range.end_byte - range.start_byte)
                .min()?;
            Some((span, !prefer(&candidate), candidate))
        })
        .min_by_key(|(span, not_preferred, _)| (*span, *not_preferred))
        .map(|(_, _, candidate)| candidate)
}

/// Keep declarations whose fully qualified name matches `fq_name` exactly.
pub fn declarations_with_fq_name(
    candidates: impl IntoIterator<Item = CodeUnit>,
    fq_name: &str,
) -> Vec<CodeUnit> {
    candidates
        .into_iter()
        .filter(|candidate| candidate.fq_name() == fq_name)
        .collect()
}

/// Return the stable, case-insensitive fields used to break definition ties.
pub fn definition_tie_break_key(code_unit: &CodeUnit) -> (String, String, String, String) {
    (
        code_unit.source().to_string().to_ascii_lowercase(),
        code_unit.fq_name().to_ascii_lowercase(),
        code_unit.signature().unwrap_or("").to_ascii_lowercase(),
        format!("{:?}", code_unit.kind()),
    )
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileDeclarationsInventory {
    pub units: Vec<CodeUnit>,
    pub refused: Vec<crate::analyzer::query_batch::KnownNonIndexedFile>,
}

impl FileDeclarationsInventory {
    pub fn into_complete_units(
        self,
    ) -> Result<Vec<CodeUnit>, crate::analyzer::query_read_incomplete::QueryReadIncomplete> {
        if let Some(file) = self.refused.first() {
            return Err(
                crate::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceGap(
                    format!("source admission refused for `{}`", file.path().display()).into(),
                ),
            );
        }
        Ok(self.units)
    }
}

pub trait CodeUnitIndex: Send + Sync {
    fn project(&self) -> &dyn Project;

    fn languages(&self) -> BTreeSet<Language>;

    /// An explicit workspace language restriction, if one was requested.
    fn requested_languages(&self) -> Option<&BTreeSet<Language>> {
        None
    }

    fn analyzed_files(&self) -> Vec<ProjectFile> {
        Vec::new()
    }

    fn get_analyzed_files(&self) -> BTreeSet<ProjectFile> {
        self.analyzed_files().into_iter().collect()
    }

    /// This analyzer's own files for one language, in path order.
    ///
    /// The default filters and sorts `analyzed_files`, which is right for an
    /// analyzer that only ever holds one language. A multi-language analyzer
    /// overrides this to go straight to the delegate that owns `language`
    /// instead: the default's `analyzed_files` already fans out across every
    /// delegate and sorts the combined result, so filtering it back down to
    /// one language re-pays that whole-workspace, every-language fan-out and
    /// sort for an answer only one delegate's own (already sorted) file list
    /// could give directly. A usage query that calls this once per candidate
    /// declaration -- once per ambiguous target's every overload, on a
    /// workspace with heavy same-name duplication -- turns that into
    /// thousands of repeats of the same whole-workspace scan (issue #1738's
    /// shape, one call site further out).
    fn analyzed_files_for_language(&self, language: Language) -> Vec<ProjectFile> {
        let mut files: Vec<ProjectFile> = self
            .analyzed_files()
            .into_iter()
            .filter(|file| crate::analyzer::common::language_for_file(file) == language)
            .collect();
        files.sort();
        files
    }

    /// The analyzed files of `languages`, in path order.
    ///
    /// An empty set is the whole workspace. The default asks each language's
    /// own listing, which for a persisted multi-language analyzer costs one
    /// fenced store read per language. A multi-language analyzer overrides
    /// this to answer the whole set from one batched listing read, so a warm
    /// multi-language query keeps one transaction (#16598 review).
    fn analyzed_files_for_languages(&self, languages: &[Language]) -> Vec<ProjectFile> {
        if languages.is_empty() {
            return self.analyzed_files();
        }
        let mut files: Vec<ProjectFile> = languages
            .iter()
            .flat_map(|language| self.analyzed_files_for_language(*language))
            .collect();
        files.sort();
        files.dedup();
        files
    }

    /// Whether `file` is one this analyzer has indexed. The default scans
    /// `analyzed_files`; concrete analyzers override with an O(1) lookup so
    /// incremental callers don't pay O(repo) per changed file.
    fn is_analyzed(&self, file: &ProjectFile) -> bool {
        self.analyzed_files()
            .iter()
            .any(|candidate| candidate == file)
    }

    /// The subset of `candidates` this analyzer has indexed, in path order.
    ///
    /// The membership rule is exactly [`CodeUnitIndex::is_analyzed`]'s, but a
    /// caller holding a whole match set must not pay one store round trip per
    /// file: persisted analyzers override this to check ownership and liveness
    /// per candidate and then confirm the survivors in a single store query.
    ///
    /// This exists so that resolving a directory or glob target costs work
    /// proportional to what the target matched instead of to the workspace.
    /// Before it, the glob leg of `resolve_file_patterns` enumerated
    /// `analyzed_files` -- a whole-workspace filesystem scan plus a
    /// whole-workspace store query, once per language, once per request -- to
    /// answer a pattern that matched three files (issue #1738).
    ///
    /// The default materializes the analyzed set once, which is what every
    /// caller effectively did before and is still right for an analyzer with
    /// no store behind it.
    fn retain_analyzed(&self, candidates: &[ProjectFile]) -> Vec<ProjectFile> {
        let analyzed = self.get_analyzed_files();
        let mut retained: Vec<_> = candidates
            .iter()
            .filter(|candidate| analyzed.contains(*candidate))
            .cloned()
            .collect();
        retained.sort();
        retained
    }

    fn is_empty(&self) -> bool {
        self.all_declarations().next().is_none()
    }

    fn top_level_declarations(&self, _file: &ProjectFile) -> Vec<CodeUnit> {
        Vec::new()
    }

    fn get_top_level_declarations(&self, file: &ProjectFile) -> Vec<CodeUnit> {
        self.top_level_declarations(file)
    }

    fn declarations(&self, _file: &ProjectFile) -> BTreeSet<CodeUnit> {
        BTreeSet::new()
    }

    /// Whether `unit` is one of [`CodeUnitIndex::declarations`] of `file`.
    ///
    /// The same question as `declarations(file).contains(unit)`, which builds
    /// and sorts the whole file's set to answer it. An index that holds a
    /// file's declarations in a hash set answers it without the copy.
    fn declares(&self, file: &ProjectFile, unit: &CodeUnit) -> bool {
        self.declarations(file).contains(unit)
    }

    /// The units of [`CodeUnitIndex::declarations`] of `file` whose identifier
    /// is `identifier`, in no particular order.
    ///
    /// The same answer as filtering `declarations(file)`, which builds and
    /// sorts the whole file's set first. An index that holds a file's
    /// declarations answers it by walking them once without the copy.
    fn declarations_named(&self, file: &ProjectFile, identifier: &str) -> Vec<CodeUnit> {
        self.declarations(file)
            .into_iter()
            .filter(|unit| unit.identifier() == identifier)
            .collect()
    }

    fn get_declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
        self.declarations(file)
    }

    /// [`CodeUnitIndex::declarations`] asked for a whole file set at once.
    ///
    /// Same rule, same answer per file; only the number of store round trips
    /// differs. A whole-workspace pass must not pay one file-state hydration
    /// per file: the Go hierarchy build asked per file three times over (once
    /// per declared type, once per alias, once per method owner), which on a
    /// 17,000-file workspace was most of its single-threaded time (#1748).
    /// The default answers file by file, which is exactly right for an
    /// in-memory index; a persisted analyzer overrides it with a bulk
    /// hydration.
    fn declarations_of_files(
        &self,
        files: &[ProjectFile],
    ) -> crate::hash::HashMap<ProjectFile, BTreeSet<CodeUnit>> {
        files
            .iter()
            .map(|file| (file.clone(), self.declarations(file)))
            .collect()
    }

    /// The per-file [`ClassRangeIndex`] over this index's class-like
    /// declarations.
    ///
    /// Building the index clones the file's whole declaration set and issues
    /// one range lookup per class, and its result is a pure function of the
    /// index state for `file`. The interactive definition resolvers ask the
    /// enclosing-class question once per reference site, so the unified
    /// reference engine's bulk shape — resolving every occurrence of a file —
    /// rebuilt the index once per occurrence, in several languages inside
    /// per-import or per-preceding-binding loops (issue #2679; the Rust
    /// analogue was public issue #11). Analyzers with a request-scoped read
    /// cache override this to build at most once per file per request; the
    /// default is the plain uncached build.
    fn class_range_index(
        &self,
        file: &ProjectFile,
    ) -> Arc<crate::analyzer::usages::inverted_edges::ClassRangeIndex> {
        Arc::new(crate::analyzer::usages::inverted_edges::ClassRangeIndex::build(self, file))
    }

    /// Declarations for a source-location query. Persisted analyzers can
    /// override this when the working-tree source needs a compatible range
    /// projection without changing ordinary snapshot queries.
    fn location_declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
        self.get_declarations(file)
    }

    /// Whether every declaration `file` publishes is a reading of a completed
    /// parse (#3501). Default `Complete`: an analyzer that never records a
    /// partial parse has none to report.
    fn parse_completeness(&self, _file: &ProjectFile) -> crate::analyzer::model::ParseCompleteness {
        crate::analyzer::model::ParseCompleteness::Complete
    }

    /// Declaration-materialization provenance recorded for `file` by its
    /// language walk (issue #1476). Default empty: an analyzer that records
    /// nothing has no records, and the materialization support tables decide
    /// whether that absence means anything.
    fn materialization_records(
        &self,
        _file: &ProjectFile,
    ) -> Vec<crate::analyzer::structural::materialization::MaterializationRecord> {
        Vec::new()
    }

    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_>;

    /// Enumerate only selected language delegates before observing inventory gaps.
    fn all_declarations_for_languages(
        &self,
        languages: &[Language],
    ) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        let languages = languages.to_vec();
        Box::new(
            self.all_declarations()
                .filter(move |unit| languages.contains(&unit.source().language())),
        )
    }

    /// The declaration inventory restricted to exact indexed files. Implementations
    /// must preserve the dependencies of those files and fail closed on unreadable
    /// selected products. No current-source fallback is permitted.
    fn declarations_for_files_answer(
        &self,
        files: &[ProjectFile],
    ) -> crate::analyzer::query_read_incomplete::LookupOutcome<FileDeclarationsInventory> {
        use crate::analyzer::query_batch::KnownNonIndexedReason;
        let requested: HashMap<&std::path::Path, &ProjectFile> =
            files.iter().map(|file| (file.rel_path(), file)).collect();
        let mut refused = self
            .known_refused_sources()
            .into_iter()
            .filter_map(|(_, entry)| {
                let KnownNonIndexedReason::SourceAdmissionRefused { blob_oid, .. } = entry.reason()
                else {
                    return None;
                };
                let file = requested.get(entry.path())?;
                (self.indexed_blob_oid(file) == Some(*blob_oid)).then_some(entry)
            })
            .collect::<Vec<_>>();
        refused.sort();
        refused.dedup();
        crate::analyzer::query_read_incomplete::LookupOutcome::Found(FileDeclarationsInventory {
            units: self
                .all_declarations()
                .filter(|unit| {
                    requested
                        .get(unit.source().rel_path())
                        .is_some_and(|file| *file == unit.source())
                })
                .collect(),
            refused,
        })
    }

    fn get_all_declarations(&self) -> Vec<CodeUnit> {
        self.all_declarations().collect()
    }

    fn all_declarations_with_primary_ranges(&self) -> Vec<(CodeUnit, Option<Range>)> {
        self.all_declarations()
            .map(|unit| {
                let range = self
                    .ranges(&unit)
                    .into_iter()
                    .min_by_key(|range| (range.start_line, range.start_byte));
                (unit, range)
            })
            .collect()
    }

    /// A compact, self-contained view for rendering one file summary. The
    /// default lets callers retain the existing method-by-method behavior.
    fn summary_file_projection(&self, _file: &ProjectFile) -> Option<Arc<SummaryFileProjection>> {
        None
    }

    /// Every declaration whose fully-qualified name equals `unit`'s, `unit`
    /// itself included when the index still holds it.
    ///
    /// [`Self::definitions`] answers a different question -- which definition
    /// a name resolves to -- and keeps at most one module out of the group,
    /// because one definition is what a lookup wants. A module is declared
    /// once per file that declares it (a Java or Go package, a C++ namespace),
    /// so rendering a module target needs the whole group, not the
    /// representative.
    ///
    /// Takes the declaration rather than a rendered name so an implementation
    /// can seek on its structured identity: a persisted index overrides this
    /// with a seek on `unit`'s terminal identifier and compares whole names.
    /// The default scan is what an index holding its units in memory can do,
    /// and it is what a persisted index must not do: hydrating every
    /// declaration in the workspace to answer one name cost 1.7 s per module
    /// selector on a 360k-declaration workspace (#2880).
    fn declarations_sharing_name(&self, unit: &CodeUnit) -> Vec<CodeUnit> {
        let fq_name = unit.fq_name();
        declarations_with_fq_name(self.all_declarations(), &fq_name)
    }

    fn definitions(&self, _fq_name: &str) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        Box::new(std::iter::empty())
    }

    /// Hint that the caller will soon ask [`Self::definitions`] for every name.
    ///
    /// Persisted indexes can override this to fill a request-scoped memo with
    /// one batched read. The hint is never a correctness boundary: indexes
    /// without a bulk path do nothing, and callers still issue the ordinary
    /// definition lookups that own fallback and identity filtering.
    fn prefetch_definitions(&self, _fq_names: &[String]) {}

    fn get_definitions(&self, fq_name: &str) -> Vec<CodeUnit> {
        self.definitions(fq_name).collect()
    }

    /// Exact definitions for a name whose segment boundaries and kinds are
    /// already known. Persisted analyzers override this to keep the structured
    /// identity intact through their relational query. The default preserves
    /// compatibility for indexes that only implement the rendered lookup.
    fn definitions_by_structured_name(
        &self,
        fq_name: &FqName,
        language: Language,
    ) -> Vec<CodeUnit> {
        self.get_definitions(&fq_name.display_native(language, segment_interner()))
    }

    /// Candidate declarations whose persisted short names match a qualified
    /// lookup input. Implementations return an empty set when they cannot
    /// answer this cheaply; callers retain their broader lookup path then.
    fn lookup_candidates_by_short_name(&self, _symbol: &str) -> BTreeSet<CodeUnit> {
        BTreeSet::new()
    }

    /// Candidate declarations *or definition-lookup-only units* (#1088: a
    /// spelling the fq lookup path resolves must be visible here too, or
    /// bare-name ambiguity silently drops it) whose persisted terminal
    /// identifier (the leaf display name, e.g. `bar` for `pkg.Foo.bar`)
    /// equals `identifier`. Backed by the partial
    /// `idx_code_units_lang_identifier` index. Implementations that
    /// cannot answer cheaply return an empty set; callers retain their
    /// broader lookup path.
    fn lookup_candidates_by_identifier(&self, _identifier: &str) -> BTreeSet<CodeUnit> {
        BTreeSet::new()
    }

    /// Identifier candidates restricted to the source language, using the
    /// same `language_for_file` identity as declaration-side procedure keys.
    /// Composite indexes route this question before doing identifier work.
    fn lookup_candidates_by_identifier_for_language(
        &self,
        language: Language,
        identifier: &str,
    ) -> BTreeSet<CodeUnit> {
        self.lookup_candidates_by_identifier(identifier)
            .into_iter()
            .filter(|unit| crate::analyzer::common::language_for_file(unit.source()) == language)
            .collect()
    }

    /// Identifier candidates for a set of identifiers at once, restricted to the
    /// language that names the declaration (`declaration_language_for_file`:
    /// an unclaimed header adopted by C++ is a C++ declaration), which is the
    /// identity a usage graph's catalog uses. This differs from
    /// [`Self::lookup_candidates_by_identifier_for_language`], whose
    /// `language_for_file` identity matches declaration-side procedure keys.
    /// Persisted analyzers override it to answer the whole set with one indexed
    /// query per bounded chunk; the default asks one identifier at a time. A
    /// cancelled call returns what it had found, and the caller reads
    /// cancellation from its own token. Identifiers without a candidate are
    /// absent from the result.
    ///
    /// The answer is the graph inventory's declaration set, not general
    /// relational definitions: an analyzer that composes extra declarations
    /// from macros or overlays forwards this to its persisted inventory, which
    /// is what the closed usage graph admits.
    fn lookup_candidates_by_identifiers_for_language(
        &self,
        language: Language,
        identifiers: &crate::hash::HashSet<String>,
        cancellation: Option<&crate::CancellationToken>,
    ) -> HashMap<String, BTreeSet<CodeUnit>> {
        let mut ordered = identifiers.iter().collect::<Vec<_>>();
        ordered.sort_unstable();
        let mut grouped = HashMap::default();
        for identifier in ordered {
            if cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
                break;
            }
            let candidates = self
                .lookup_candidates_by_identifier(identifier)
                .into_iter()
                .filter(|unit| {
                    crate::analyzer::common::declaration_language_for_file(unit.source())
                        == language
                })
                .collect::<BTreeSet<_>>();
            if !candidates.is_empty() {
                grouped.insert(identifier.clone(), candidates);
            }
        }
        grouped
    }

    fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit>;

    /// `search_definitions` for one language's suffix `pattern`, the shape
    /// `symbol_lookup::suffix_search_pattern` builds: every fully-qualified
    /// name the pattern can match *ends* at the query path's tail, on a
    /// separator boundary. `terminal_identifiers`, from
    /// `symbol_lookup::suffix_terminal_identifiers`, is every way one persisted
    /// `identifier` value can spell that tail.
    ///
    /// That lets a persisted store answer with an index seek on
    /// `code_units.identifier` instead of regex-scanning every declaration of
    /// the language (#1688), and lets a multi-language workspace route to
    /// `language`'s delegate alone instead of fanning the query out to every
    /// delegate (#1430, #1419). Callers must still filter candidates by
    /// language; implementations that cannot exploit the hints fall back to a
    /// plain `search_definitions`.
    fn search_definitions_by_suffix_pattern(
        &self,
        pattern: &str,
        _terminal_identifiers: &[String],
        _language: Language,
    ) -> BTreeSet<CodeUnit> {
        self.search_definitions(pattern, false)
    }

    /// Whether the indexed lookup methods cover every persisted declaration.
    ///
    /// A complete index makes a qualified miss conclusive. Callers can then
    /// avoid a whole-table regex scan. In-memory or third-party analyzers keep
    /// the default and retain their broader fallback paths.
    fn has_complete_symbol_lookup_index(&self) -> bool {
        false
    }

    /// Cold-start substring search that runs against the persisted FTS5
    /// symbol index, without requiring `AnalyzerState` to be fully built.
    /// Implementations that have no persistence layer (or whose storage
    /// open failed) should fall back to `search_definitions(pattern, true)`,
    /// which preserves the legacy in-memory behavior.
    fn search_definitions_persisted(&self, pattern: &str) -> BTreeSet<CodeUnit> {
        self.search_definitions(pattern, true)
    }

    fn direct_children(&self, _code_unit: &CodeUnit) -> Vec<CodeUnit> {
        Vec::new()
    }

    fn get_direct_children(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        self.direct_children(code_unit)
    }

    /// Return only children declared in the same source file as `code_unit`.
    ///
    /// This differs from [`CodeUnitIndex::direct_children`] for analyzers whose
    /// logical hierarchy crosses file boundaries. Java package modules are the
    /// motivating case: their ordinary children include classes from every file
    /// in the package, while source-local traversals such as semantic chunking
    /// must not expand the whole package merely to discard foreign files.
    fn direct_children_in_file(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        self.direct_children(code_unit)
            .into_iter()
            .filter(|child| child.source() == code_unit.source())
            .collect()
    }

    /// Children for a location declaration walk, using the same source view
    /// as `location_declarations` when the analyzer provides one.
    fn location_children_in_file(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        self.direct_children_in_file(code_unit)
    }

    fn get_members_in_class(&self, class_unit: &CodeUnit) -> Vec<CodeUnit> {
        if !class_unit.is_class() && !class_unit.is_module() {
            return Vec::new();
        }

        self.direct_children(class_unit)
            .into_iter()
            .filter(|child| child.is_class() || child.is_function() || child.is_field())
            .collect()
    }

    fn parent_of(&self, code_unit: &CodeUnit) -> Option<CodeUnit> {
        let parent_name = code_unit
            .fq()
            .parent()
            .filter(|parent| !parent.is_empty())?;
        let language = crate::analyzer::common::language_for_file(code_unit.source());
        self.definitions_by_structured_name(&parent_name, language)
            .into_iter()
            .next()
    }

    fn ranges(&self, _code_unit: &CodeUnit) -> Vec<Range> {
        Vec::new()
    }

    /// Physical declaration ranges and their optional indexed body counts.
    fn ranges_with_body_normalized_token_counts(
        &self,
        code_unit: &CodeUnit,
    ) -> Vec<(Range, Option<u32>)> {
        self.ranges(code_unit)
            .into_iter()
            .map(|range| (range, None))
            .collect()
    }

    /// The innermost declaration whose range encloses `range`, or `None` when
    /// no indexed declaration covers it.
    fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit>;

    /// [`CodeUnitIndex::enclosing_code_unit`] over a line span, for callers
    /// holding only 1-based line positions. Callers with a node or byte span
    /// must use [`CodeUnitIndex::enclosing_code_unit`]. Returns `None` when
    /// no declaration covers the span or the narrowest candidates are tied.
    fn enclosing_code_unit_for_lines(
        &self,
        file: &ProjectFile,
        start_line: usize,
        end_line: usize,
    ) -> Option<CodeUnit>;

    fn ranges_of(&self, code_unit: &CodeUnit) -> Vec<Range> {
        self.ranges(code_unit)
    }

    /// Ranges for a source-location query. Persisted analyzers can override
    /// this when the working-tree source needs a compatible range projection.
    fn location_ranges(&self, code_unit: &CodeUnit) -> Vec<Range> {
        self.ranges_of(code_unit)
    }

    /// Returns at most `max_ranges` declaration ranges, the provider rows
    /// inspected, and whether more work remained (including cancellation).
    /// Production analyzers override this so bounded semantic queries never
    /// clone an unbounded stored range set.
    #[doc(hidden)]
    fn ranges_with_limit(
        &self,
        code_unit: &CodeUnit,
        max_ranges: usize,
        cancellation: &crate::CancellationToken,
    ) -> (Vec<Range>, usize, bool) {
        if max_ranges == 0 || cancellation.is_cancelled() {
            return (Vec::new(), 0, true);
        }
        let mut ranges = self.ranges(code_unit);
        let inspected = ranges.len().min(max_ranges);
        let incomplete = ranges.len() > max_ranges || cancellation.is_cancelled();
        ranges.truncate(max_ranges);
        (ranges, inspected, incomplete)
    }

    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String>;

    fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String>;

    fn get_skeletons(&self, file: &ProjectFile) -> BTreeMap<CodeUnit, String> {
        let mut skeletons = BTreeMap::new();
        for symbol in self.top_level_declarations(file) {
            if let Some(skeleton) = self.get_skeleton(&symbol) {
                skeletons.insert(symbol, skeleton);
            }
        }
        skeletons
    }

    fn get_source(&self, code_unit: &CodeUnit, include_comments: bool) -> Option<String> {
        let sources = self.get_sources(code_unit, include_comments);
        if sources.is_empty() {
            None
        } else {
            Some(sources.into_iter().collect::<Vec<_>>().join("\n\n"))
        }
    }

    fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String>;

    fn signatures(&self, _code_unit: &CodeUnit) -> Vec<String> {
        Vec::new()
    }

    fn signatures_of(&self, code_unit: &CodeUnit) -> Vec<String> {
        self.signatures(code_unit)
    }

    fn signature_metadata(&self, _code_unit: &CodeUnit) -> Vec<SignatureMetadata> {
        Vec::new()
    }

    fn signature_metadata_of(&self, code_unit: &CodeUnit) -> Vec<SignatureMetadata> {
        self.signature_metadata(code_unit)
    }

    /// Source text retained by the analyzer generation that produced this
    /// file's declarations and byte ranges. The text is owned because a
    /// persisted analyzer may hydrate it on demand rather than retain a
    /// workspace-sized source map. Another source may supply these bytes only
    /// after verification against the generation's blob identity. Missing
    /// verified bytes return None and record typed query incompleteness.
    fn indexed_source(&self, _file: &ProjectFile) -> Option<String> {
        None
    }

    /// Parse source already read by the caller. Each language defines one
    /// stable ID per ParseSpec; identical IDs must denote identical specs.
    fn shared_usage_parse(
        &self,
        _file: &ProjectFile,
        source: std::borrow::Cow<'_, str>,
        _spec_id: &'static str,
        spec: crate::analyzer::usages::parsed_tree::ParseSpec<'_>,
        cancellation: &crate::cancellation::CancellationToken,
    ) -> Result<
        std::sync::Arc<dyn crate::analyzer::usages::parsed_tree::ParsedTreeHandle>,
        crate::analyzer::usages::parsed_tree::UsageParseFailure,
    > {
        if cancellation.is_cancelled() {
            return Err(crate::analyzer::usages::parsed_tree::UsageParseFailure::Cancelled);
        }
        let parsed = crate::analyzer::usages::parsed_tree::parse_tree_sitter_source_result(
            source.into_owned(),
            spec,
        )?;
        Ok(std::sync::Arc::new(parsed))
    }

    /// Whether this generation's adapters own a candidate path. Uses the same
    /// ownership rule as indexed membership, including adopted include files.
    /// Does not require that a recognized-language path is already indexed.
    /// The conservative default treats every candidate as owned: this fence
    /// must never pass silently when an implementation has not defined
    /// ownership, because doing so could hide new or changed source files.
    fn owns_source_file(&self, _file: &ProjectFile) -> bool {
        true
    }

    /// Immutable indexed membership of this resident analyzer generation.
    /// Never enumerates live disk. A complete result never hydrates store rows;
    /// deterministic source-admission refusals are projected from
    /// [`Self::known_refused_sources`] into `known_non_indexed`. It cannot
    /// certify absence; consumers must fail closed on `complete == false`,
    /// whose reasons must never be empty.
    fn indexed_source_files(&self) -> crate::analyzer::query_batch::QueryBatch<ProjectFile> {
        // An unsupported provider has no certified inventory domain.
        crate::analyzer::query_batch::QueryBatch::incomplete_inventory(
            Vec::new(),
            0,
            vec![crate::analyzer::query_batch::QueryIncompleteReason::unknown_inventory()],
        )
    }

    /// Sources refused by deterministic source admission in this analyzer
    /// generation, paired with the refusing analyzer's language (which may
    /// differ from extension-based detection, e.g. C++ include fragments).
    ///
    /// The default derives from [`Self::indexed_source_files`] so implementors
    /// that do not override cannot silently fail open by reporting no refusals.
    fn known_refused_sources(
        &self,
    ) -> Vec<(
        crate::analyzer::model::Language,
        crate::analyzer::query_batch::KnownNonIndexedFile,
    )> {
        use crate::analyzer::model::Language;
        use crate::analyzer::query_batch::KnownNonIndexedReason;

        self.indexed_source_files()
            .known_non_indexed
            .into_iter()
            .filter(|entry| {
                matches!(
                    entry.reason(),
                    KnownNonIndexedReason::SourceAdmissionRefused { .. }
                )
            })
            .map(|entry| (Language::from_path(entry.path()), entry))
            .collect()
    }

    /// Raw Git blob identity of the bytes indexed for this file generation.
    /// This must not hash current disk contents or decoded source text.
    fn indexed_blob_oid(&self, _file: &ProjectFile) -> Option<git2::Oid> {
        None
    }

    /// Whether the supplied on-disk source still matches this analyzer
    /// generation. Persisted analyzers compare blob identities so freshness
    /// checks do not need to hydrate stale source text.
    fn indexed_source_matches(&self, file: &ProjectFile, source: &str) -> bool {
        self.indexed_source(file)
            .is_some_and(|indexed| indexed == source)
    }

    /// Applies language-specific rendering to an extracted source fragment.
    /// `declaration_start` is the byte offset of the declaration inside the
    /// fragment, after any attached comments. The default preserves the
    /// indexed text unchanged.
    fn render_source_fragment(
        &self,
        _code_unit: &CodeUnit,
        source: String,
        _declaration_start: usize,
    ) -> String {
        source
    }
}

/// The fully-qualified name of `code_unit`'s owner (the unit with its final
/// name segment removed), or `None` if it has no owner (a top-level or
/// synthetic file-scope unit).
///
/// The owner is a pure segment pop on the unit's structured [`FqName`], rendered
/// in its native spelling -- the boundaries were recorded at construction and are
/// never re-guessed from the joined string. Every unit that reaches here carries
/// a populated `fq`: freshly-extracted units populate it at emission (M1),
/// FileState- and candidate-row-loaded cache units rebuild it from the persisted
/// segments (M3/M4). The M2-era legacy separator-scan fallback (which split the
/// joined name on the rightmost of `.`/`$`/`::`/`->`) is deleted; an empty `fq`
/// now genuinely means "no owner" rather than "not yet migrated".
///
/// [`FqName`]: crate::analyzer::fq_name::FqName
pub fn default_parent_fq_name(code_unit: &CodeUnit) -> Option<String> {
    let parent = code_unit
        .fq()
        .parent()
        .filter(|parent| !parent.is_empty())?;
    let interner = crate::analyzer::fq_name::segment_interner();
    let language = crate::analyzer::common::language_for_file(code_unit.source());
    Some(parent.display_native(language, interner))
}

/// The file-level namespace every spelling of a namespace-per-file query must
/// answer with: the qualifier the extractor recorded for the file when it is
/// non-empty, otherwise the namespace carried by the first TOP-LEVEL
/// declaration in source order.
///
/// Only top-level declarations are eligible, because they are the one
/// declaration sequence that keeps source order everywhere this rule is
/// evaluated -- the hydrated file state's vector, the
/// [`CodeUnitIndex::top_level_declarations`] projection and the persisted
/// `top_level_ordinal` column. Scanning every declaration instead ordered the
/// scan by `CodeUnit`'s `Ord`, so a file holding two namespaces answered with
/// whichever namespace happened to sort first; C#'s bounded and unbounded
/// `namespace_of_file` spellings then disagreed while sharing one memo cell,
/// which made the memoized answer depend on which spelling ran first (#1726).
/// The hydrated vector also contains a synthetic `FileScope` carrier, which
/// is not persisted as a declaration. Exclude it before applying the budget
/// so fresh and persisted scans inspect the same declaration sequence (#4607).
///
/// `limit` caps the declarations inspected and counts the recorded-qualifier
/// probe as one of them. `usize::MAX` is the unbounded spelling: the cap can
/// never be reached, so that batch is always complete.
pub fn file_namespace_from_top_level_declarations<'a, I>(
    recorded_qualifier: &str,
    top_level_declarations: I,
    limit: usize,
) -> LimitedQueryRows<String>
where
    I: IntoIterator<Item = &'a CodeUnit>,
{
    if limit == 0 {
        return LimitedQueryRows::incomplete(Vec::new(), 0);
    }
    if !recorded_qualifier.is_empty() {
        return LimitedQueryRows::complete(vec![recorded_qualifier.to_string()], 1);
    }
    let mut inspected = 1usize;
    for unit in top_level_declarations {
        // Every hydrated and freshly parsed `FileState::top_level_declarations`
        // carries a synthetic file-scope wrapper spanning the whole file
        // (`synthesize_file_scope` / `ParsedFile::add_file_scope`), but
        // `should_persist_code_unit` keeps it out of the store, so the
        // persisted twin `first_declaration_content_qualifier_for_key_limited`
        // never sees it. Counting it here charged the bounded namespace query
        // one unit more on the in-memory branches than on the store branch,
        // which made `work.fact_nodes` depend on whether the file's state was
        // hydrated (#4755). The wrapper is not a source declaration, so skip
        // it on every branch and keep the two spellings' budget identical.
        if unit.is_file_scope() {
            continue;
        }
        if inspected == limit {
            return LimitedQueryRows::incomplete(Vec::new(), inspected);
        }
        inspected += 1;
        if !unit.package_name().is_empty() {
            return LimitedQueryRows::complete(vec![unit.package_name().to_string()], inspected);
        }
    }
    LimitedQueryRows::complete(vec![String::new()], inspected)
}

#[cfg(test)]
mod file_namespace_tests {
    use super::file_namespace_from_top_level_declarations;
    use crate::analyzer::model::{CodeUnit, CodeUnitType, ProjectFile};
    use brokk_bifrost_test_macros::hardwon;

    fn source() -> ProjectFile {
        ProjectFile::new(
            std::env::current_dir().expect("test working directory"),
            "Probe.cs",
        )
    }

    #[test]
    #[hardwon(
        "#4607: a transient FileScope inflated fresh namespace work compared with persisted declarations"
    )]
    fn global_declaration_has_the_same_budget_with_or_without_its_file_scope() {
        let declaration = CodeUnit::new(source(), CodeUnitType::Class, "", "Probe");
        let scope = CodeUnit::file_scope(source());
        for hydrated in [[&declaration, &scope], [&scope, &declaration]] {
            for limit in [0, 1, 2, usize::MAX] {
                let persisted =
                    file_namespace_from_top_level_declarations("", [&declaration], limit);
                let fresh = file_namespace_from_top_level_declarations("", hydrated, limit);
                assert_eq!(fresh.rows, persisted.rows, "limit={limit}");
                assert_eq!(fresh.complete, persisted.complete, "limit={limit}");
                assert_eq!(fresh.inspected, persisted.inspected, "limit={limit}");
            }
        }
        let answer = file_namespace_from_top_level_declarations("", [&declaration, &scope], 2);
        assert!(answer.complete);
        assert_eq!(answer.rows, [String::new()]);
        assert_eq!(answer.inspected, 2);
    }

    #[test]
    #[hardwon(
        "#4607: excluding FileScope must still charge real empty declarations and retain source order"
    )]
    fn real_empty_declarations_still_consume_the_namespace_budget() {
        let empty = CodeUnit::new(source(), CodeUnitType::Class, "", "Probe");
        let zeta = CodeUnit::new(source(), CodeUnitType::Class, "Zeta", "First");
        let alpha = CodeUnit::new(source(), CodeUnitType::Class, "Alpha", "Later");
        let scope = CodeUnit::file_scope(source());
        let units = [&scope, &empty, &zeta, &alpha];
        let truncated = file_namespace_from_top_level_declarations("", units, 2);
        assert!(!truncated.complete);
        assert!(truncated.rows.is_empty());
        assert_eq!(truncated.inspected, 2);
        let answer = file_namespace_from_top_level_declarations("", units, 3);
        assert!(answer.complete);
        assert_eq!(answer.rows, ["Zeta"]);
        assert_eq!(answer.inspected, 3);
    }

    #[test]
    #[hardwon("#4607: a synthetic file scope is not an authored namespace declaration")]
    fn file_scope_alone_does_not_consume_a_declaration_probe() {
        let scope = CodeUnit::file_scope(source());
        let answer = file_namespace_from_top_level_declarations("", [&scope], 1);
        assert!(answer.complete);
        assert_eq!(answer.rows, [String::new()]);
        assert_eq!(answer.inspected, 1);
    }
}

#[cfg(test)]
mod parent_of_tests {
    use brokk_bifrost_test_macros::hardwon;

    use super::default_parent_fq_name;
    use crate::analyzer::fq_name::{FqName, SegmentId, SegmentKind, segment_interner};
    use crate::analyzer::model::{CodeUnit, CodeUnitType, ProjectFile};

    fn structured_unit(
        rel: &str,
        kind: CodeUnitType,
        package_name: &str,
        short_name: &str,
        package_segment_count: usize,
        segments: &[(&str, SegmentKind)],
    ) -> CodeUnit {
        let root = std::env::current_dir().expect("test working directory should be available");
        let source = ProjectFile::new(root, rel);
        let interner = segment_interner();
        let mut fq = FqName::new();
        for &(text, seg_kind) in segments {
            let id: SegmentId = interner.intern(text, seg_kind);
            fq.push(id);
        }
        let unit = CodeUnit::from_fq(source, kind, fq, package_segment_count, None, false);
        assert_eq!(unit.package_name(), package_name);
        assert_eq!(unit.short_name(), short_name);
        unit
    }

    fn assert_structured_parent(
        rel: &str,
        kind: CodeUnitType,
        package_name: &str,
        short_name: &str,
        package_segment_count: usize,
        segments: &[(&str, SegmentKind)],
        expected_parent: Option<&str>,
    ) {
        let unit = structured_unit(
            rel,
            kind,
            package_name,
            short_name,
            package_segment_count,
            segments,
        );
        let popped = default_parent_fq_name(&unit);
        assert_eq!(
            popped.as_deref(),
            expected_parent,
            "segment-pop owner name mismatch for {short_name:?}"
        );
    }

    #[test]
    #[hardwon(
        "#1555: mixed C++ namespace and member separators must follow recorded FQName segments"
    )]
    fn cpp_namespace_head_owner_uses_structured_segments() {
        // `::` between namespaces, `.` down the owner/member tail — the mixed
        // separator the plan calls out. Both arms drop the trailing member.
        assert_structured_parent(
            "a.cpp",
            CodeUnitType::Function,
            "ns1::ns2",
            "Outer.method",
            2,
            &[
                ("ns1", SegmentKind::Package),
                ("ns2", SegmentKind::Package),
                ("Outer", SegmentKind::Type),
                ("method", SegmentKind::Member),
            ],
            Some("ns1::ns2.Outer"),
        );
    }

    #[test]
    #[hardwon("#1555: popping a C++ namespace component must preserve the package prefix boundary")]
    fn cpp_namespace_component_owner_uses_structured_segments() {
        // Popping into the `::`-joined namespace head: both arms agree because
        // `::` is in the parent-of separator set (unlike the shrinking-scope
        // walk, which deliberately never descends it).
        assert_structured_parent(
            "a.cpp",
            CodeUnitType::Class,
            "ns1::ns2",
            "Outer",
            2,
            &[
                ("ns1", SegmentKind::Package),
                ("ns2", SegmentKind::Package),
                ("Outer", SegmentKind::Type),
            ],
            Some("ns1::ns2"),
        );
    }

    #[test]
    #[hardwon("#1555: dotted package names must remain distinct from declaration segments")]
    fn dotted_package_owner_uses_structured_segments() {
        assert_structured_parent(
            "a.py",
            CodeUnitType::Function,
            "pkg.mod",
            "Cls.method",
            2,
            &[
                ("pkg", SegmentKind::Package),
                ("mod", SegmentKind::Package),
                ("Cls", SegmentKind::Type),
                ("method", SegmentKind::Member),
            ],
            Some("pkg.mod.Cls"),
        );
    }

    #[test]
    #[hardwon("#1555: dollar-nested types must pop one structured owner segment at a time")]
    fn dollar_nested_owner_uses_structured_segments() {
        // A `$`-joined nested type: dropping the member, then dropping the
        // nested type, agrees between the segment pop and the `$`/`.` scan.
        assert_structured_parent(
            "a.py",
            CodeUnitType::Field,
            "",
            "Owner$Inner.member",
            0,
            &[
                ("Owner", SegmentKind::Type),
                ("Inner", SegmentKind::Nested),
                ("member", SegmentKind::Member),
            ],
            Some("Owner$Inner"),
        );
        assert_structured_parent(
            "a.py",
            CodeUnitType::Class,
            "",
            "Owner$Inner",
            0,
            &[("Owner", SegmentKind::Type), ("Inner", SegmentKind::Nested)],
            Some("Owner"),
        );
    }

    #[test]
    #[hardwon("#1555: dots inside Go import path segments must not be treated as owner boundaries")]
    fn go_import_path_member_owner_uses_structured_segments() {
        // Path components carry literal dots (`github.com`) and `/` joins; both
        // arms drop only the trailing member, so the embedded dot never splits.
        assert_structured_parent(
            "a.go",
            CodeUnitType::Function,
            "github.com/foo/bar",
            "Baz.method",
            3,
            &[
                ("github.com", SegmentKind::Path),
                ("foo", SegmentKind::Path),
                ("bar", SegmentKind::Path),
                ("Baz", SegmentKind::Type),
                ("method", SegmentKind::Member),
            ],
            Some("github.com/foo/bar.Baz"),
        );
    }

    #[test]
    #[hardwon("#1555: a top-level structured FQName must have no parent owner")]
    fn single_segment_has_no_owner() {
        assert_structured_parent(
            "a.py",
            CodeUnitType::Class,
            "",
            "Solo",
            0,
            &[("Solo", SegmentKind::Type)],
            None,
        );
    }
}

#[cfg(test)]
mod narrowest_enclosing_properties {
    use super::{narrowest_enclosing_by_bytes, narrowest_enclosing_by_lines};
    use crate::analyzer::model::Range;
    use brokk_bifrost_test_macros::hardwon;
    use proptest::prelude::*;

    fn lines(start_line: usize, length: usize, byte_length: usize) -> Range {
        Range {
            start_byte: 0,
            end_byte: byte_length,
            start_line,
            end_line: start_line + length,
        }
    }

    fn bytes(start_byte: usize, length: usize) -> Range {
        Range {
            start_byte,
            end_byte: start_byte + length,
            start_line: 1,
            end_line: 1,
        }
    }

    #[test]
    #[hardwon(
        "#7237: same-line enclosing lookup must select innermost byte range regardless of declaration order"
    )]
    fn same_line_byte_ranges_prefer_innermost_candidate_regardless_of_order() {
        let candidates = vec![
            ("class", vec![bytes(0, 120)]),
            ("field", vec![bytes(15, 25)]),
            ("first", vec![bytes(42, 30)]),
            ("second", vec![bytes(74, 30)]),
            ("multi", vec![bytes(0, 120), bytes(110, 8)]),
        ];

        assert_eq!(
            narrowest_enclosing_by_bytes(candidates.clone(), 4, 9),
            Some("class")
        );
        assert_eq!(
            narrowest_enclosing_by_bytes(candidates.clone(), 20, 30),
            Some("field")
        );
        assert_eq!(
            narrowest_enclosing_by_bytes(candidates.clone(), 50, 59),
            Some("first")
        );
        assert_eq!(
            narrowest_enclosing_by_bytes(candidates.clone(), 80, 89),
            Some("second")
        );
        assert_eq!(
            narrowest_enclosing_by_bytes(candidates, 112, 116),
            Some("multi")
        );
    }

    #[test]
    #[hardwon("#12545: line-only lookup cannot distinguish a same-line class and member")]
    fn same_line_line_lookup_reports_ambiguity() {
        let candidates = [
            ("class", vec![bytes(0, 120)]),
            ("member", vec![bytes(10, 30)]),
        ];
        assert_eq!(narrowest_enclosing_by_lines(candidates, 1, 1), None);
    }

    #[test]
    #[should_panic(expected = "precedes start")]
    fn narrowest_enclosing_by_bytes_rejects_inverted_span() {
        let _ = narrowest_enclosing_by_bytes([("outer", vec![bytes(0, 50)])], 20, 10);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// Brute-force reference: a candidate qualifies through the first of its
        /// ranges that covers the whole query line span; the qualifying
        /// candidate with the fewest lines wins only when unique.
        #[test]
        fn picks_the_candidate_with_the_fewest_enclosing_lines(
            candidates in proptest::collection::vec(
                proptest::collection::vec((0usize..20, 0usize..15, 0usize..100), 0..4),
                0..8,
            ),
            query in (0usize..25, 0usize..6),
        ) {
            let (query_start, query_length) = query;
            let query_end = query_start + query_length;
            let input: Vec<(usize, Vec<Range>)> = candidates
                .iter()
                .enumerate()
                .map(|(id, ranges)| {
                    (id, ranges.iter().map(|&(s, l, b)| lines(s, l, b)).collect())
                })
                .collect();

            let qualified: Vec<_> = candidates.iter().enumerate().filter_map(|(id, ranges)| {
                ranges.iter().find(|&&(start, length, _)| start <= query_start && start + length >= query_end)
                    .map(|&(_, length, _)| (id, length))
            }).collect();
            let minimum = qualified.iter().map(|&(_, length)| length).min();
            let winners: Vec<_> = qualified.iter().filter(|&&(_, length)| Some(length) == minimum).collect();
            let expected = if winners.len() == 1 { Some(winners[0].0) } else { None };
            prop_assert_eq!(narrowest_enclosing_by_lines(input, query_start, query_end), expected);
        }

        /// Brute-force reference: a candidate qualifies through its narrowest
        /// enclosing byte range even when all candidates share line 1; the
        /// earliest candidate wins an equal-byte-span tie.
        #[test]
        fn picks_the_candidate_with_the_fewest_enclosing_bytes(
            candidates in proptest::collection::vec(
                proptest::collection::vec((0usize..200, 0usize..120), 0..4),
                0..8,
            ),
            query in (0usize..240, 0usize..30),
        ) {
            let (query_start, query_length) = query;
            let query_end = query_start + query_length;
            let input: Vec<(usize, Vec<Range>)> = candidates
                .iter()
                .enumerate()
                .map(|(id, ranges)| {
                    (id, ranges.iter().map(|&(s, l)| bytes(s, l)).collect())
                })
                .collect();

            let mut best: Option<(usize, usize)> = None;
            for (id, ranges) in candidates.iter().enumerate() {
                let candidate_min = ranges
                    .iter()
                    .copied()
                    .filter(|&(start, length)| start <= query_start && start + length >= query_end)
                    .map(|(_, length)| length)
                    .min();
                if let Some(length) = candidate_min
                    && best.is_none_or(|(_, fewest)| length < fewest)
                {
                    best = Some((id, length));
                }
            }

            prop_assert_eq!(
                narrowest_enclosing_by_bytes(input, query_start, query_end),
                best.map(|(id, _)| id)
            );
        }
    }
}
