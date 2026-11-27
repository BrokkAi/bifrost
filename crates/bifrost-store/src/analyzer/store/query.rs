use std::cell::RefCell;
use std::path::Path;
use std::sync::Arc;

use git2::Oid;

use crate::CancellationToken;
use crate::analyzer::store::StoreLanguageAdapter;
use crate::analyzer::store::liveness::{LiveSnapshot, Liveness};
use crate::analyzer::store::{
    HydratedCandidateRow, LimitedQueryRows, Result, SearchCandidateKey, SearchCandidateNameRow,
    StoreError,
};
use crate::analyzer::{CodeUnit, ProjectFile};
use crate::gitblob::ParseVariant;
use crate::hash::{HashMap, HashSet};

pub(super) const SELECTED_PARSE_VARIANTS_SQL: &str = "SELECT requested.key,
    (SELECT files.parse_variant FROM workspace_files AS files
              WHERE files.lang = ?1 AND files.generation = ?2
                AND files.rel_path = requested.value)
    FROM json_each(?3) AS requested";

impl super::AnalyzerStore {
    /// Select only this request's paths from the revisioned source view.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn selected_parse_variants_for_paths(
        &self,
        snapshot: &super::WorkspaceSnapshotId,
        paths: &[String],
    ) -> Result<Vec<Option<ParseVariant>>> {
        let conn = self.read_conn_for_workspace(
            &[(snapshot.lang.clone(), snapshot.clone())]
                .into_iter()
                .collect(),
        )?;
        let encoded = serde_json::to_string(paths).expect("path strings serialize");
        let mut statement = conn.prepare_cached(SELECTED_PARSE_VARIANTS_SQL)?;
        let rows = statement.query_map(
            rusqlite::params![snapshot.lang, snapshot.generation.0, encoded],
            |row| {
                Ok((
                    row.get::<_, usize>(0)?,
                    row.get::<_, Option<ParseVariant>>(1)?,
                ))
            },
        )?;
        let mut variants = vec![None; paths.len()];
        for row in rows {
            let (ordinal, variant) = row?;
            variants[ordinal] = variant;
        }
        Ok(variants)
    }
}

pub struct QueryResolver<'a, A: StoreLanguageAdapter> {
    adapter: &'a A,
    project_root: &'a Path,
    snapshot: Arc<LiveSnapshot>,
    variant_for_file: &'a dyn Fn(&ProjectFile) -> Option<ParseVariant>,
    // One resolver's lookup scope only; discarded with the resolver, including unreadable paths.
    variants: RefCell<HashMap<ProjectFile, Option<ParseVariant>>>,
}

impl<'a, A: StoreLanguageAdapter> QueryResolver<'a, A> {
    pub fn from_snapshot(
        adapter: &'a A,
        project_root: &'a Path,
        snapshot: Arc<LiveSnapshot>,
        variant_for_file: &'a dyn Fn(&ProjectFile) -> Option<ParseVariant>,
    ) -> Self {
        Self {
            adapter,
            project_root,
            snapshot,
            variant_for_file,
            variants: RefCell::new(HashMap::default()),
        }
    }

    pub fn from_liveness(
        adapter: &'a A,
        project_root: &'a Path,
        liveness: &'a Liveness,
        variant_for_file: &'a dyn Fn(&ProjectFile) -> Option<ParseVariant>,
    ) -> Result<Self> {
        let snapshot = liveness.snapshot().map_err(StoreError::new)?;
        Ok(Self::from_snapshot(
            adapter,
            project_root,
            snapshot,
            variant_for_file,
        ))
    }

    pub fn resolve_rows(
        &self,
        rows: impl IntoIterator<Item = HydratedCandidateRow>,
    ) -> Vec<CodeUnit> {
        self.resolve_rows_with_payload(rows.into_iter().map(|row| (row, ())))
            .into_iter()
            .map(|(unit, ())| unit)
            .collect()
    }

    pub fn resolve_rows_with_payload<T>(
        &self,
        rows: impl IntoIterator<Item = (HydratedCandidateRow, T)>,
    ) -> Vec<(CodeUnit, T)>
    where
        T: Clone,
    {
        self.resolve_rows_with_payload_while(rows, || true).rows
    }

    #[doc(hidden)]
    pub fn resolve_rows_with_payload_cancellable<T>(
        &self,
        rows: impl IntoIterator<Item = (HydratedCandidateRow, T)>,
        cancellation: Option<&CancellationToken>,
    ) -> LimitedQueryRows<(CodeUnit, T)>
    where
        T: Clone,
    {
        match cancellation {
            Some(cancellation) => {
                self.resolve_rows_with_payload_while(rows, || !cancellation.is_cancelled())
            }
            None => self.resolve_rows_with_payload_while(rows, || true),
        }
    }

    fn resolve_rows_with_payload_while<T>(
        &self,
        rows: impl IntoIterator<Item = (HydratedCandidateRow, T)>,
        mut continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<(CodeUnit, T)>
    where
        T: Clone,
    {
        let rows: Vec<_> = rows.into_iter().collect();
        let mut inspected = 0usize;
        let mut files = HashSet::default();
        // The live paths a row resolves to depend on its full blob key and
        // the selected variant of each mount, and a workspace holds tens of declarations per
        // blob -- so this is memoized for the same reason the name-projection
        // pass memoizes its own (issue #1199). Deriving it per row instead cost
        // a `Vec`, a rebase, and an allocated storage-language key per path per
        // row, twice over, which issue #1928 measured as malloc/free and path
        // re-parsing dominating a chromium probe phase.
        let mut paths_by_row: HashMap<super::BlobKey, Vec<ProjectFile>> = HashMap::default();
        for (row, _) in &rows {
            if !continue_query() {
                return LimitedQueryRows::incomplete(Vec::new(), inspected);
            }
            inspected = inspected.saturating_add(1);
            if self.snapshot.contains_oid(row.blob_oid) {
                files.extend(
                    self.paths_for_row_memoized(row, &mut paths_by_row)
                        .iter()
                        .cloned(),
                );
            }
        }

        if !continue_query() {
            return LimitedQueryRows::incomplete(Vec::new(), inspected);
        }
        let stale: HashSet<_> = self.snapshot.validate(files.iter()).into_iter().collect();
        if !continue_query() {
            return LimitedQueryRows::incomplete(Vec::new(), inspected);
        }

        let mut out = Vec::new();
        for (row, payload) in &rows {
            if !continue_query() {
                return LimitedQueryRows::incomplete(out, inspected);
            }
            inspected = inspected.saturating_add(1);
            for file in self.paths_for_row_memoized(row, &mut paths_by_row) {
                if !continue_query() {
                    return LimitedQueryRows::incomplete(out, inspected);
                }
                if !stale.contains(file) {
                    out.push((self.code_unit_for_row(row, file), payload.clone()));
                }
            }
        }

        LimitedQueryRows::complete(out, inspected)
    }

    /// Decide which persisted declarations a `search_symbols` pattern batch can
    /// match, using only the cheap name projection.
    ///
    /// A unit's fully-qualified name is `package_name` plus its short name, and
    /// `package_name` is hydrated from the persisted content qualifier together
    /// with the live path the blob is mounted at. Both inputs are constant per
    /// `(blob, variant, language)` and per `(blob, variant, language, qualifier)` respectively, so
    /// they are memoized: a workspace with tens of thousands of declarations
    /// spread over a few hundred files hydrates a few hundred package prefixes
    /// instead of one per declaration (issue #1199).
    ///
    /// Liveness is intentionally *not* applied here. This pass only narrows the
    /// key set; the full hydration pass re-applies stat validation and the
    /// authoritative match predicate, so this must stay a superset and must not
    /// become the place where a candidate is finally accepted.
    #[doc(hidden)]
    pub fn match_candidate_names_cancellable(
        &self,
        langs: &[String],
        rows: &[SearchCandidateNameRow],
        mut package_names_for_file: impl FnMut(
            &ProjectFile,
            &SearchCandidateNameRow,
        ) -> Result<Vec<String>>,
        mut keep: impl FnMut(&str, &str) -> bool,
        cancellation: Option<&CancellationToken>,
    ) -> Result<LimitedQueryRows<SearchCandidateKey>> {
        let mut paths: HashMap<(Oid, ParseVariant, usize), Vec<ProjectFile>> = HashMap::default();
        type PackageNameKey<'a> = (
            Oid,
            ParseVariant,
            usize,
            &'a str,
            Option<brokk_bifrost_core::analyzer::PackageAnchor>,
        );
        let mut packages: HashMap<PackageNameKey<'_>, Vec<String>> = HashMap::default();
        let mut out = Vec::new();
        let mut inspected = 0usize;
        for row in rows {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Ok(LimitedQueryRows::incomplete(out, inspected));
            }
            inspected = inspected.saturating_add(1);
            let Some(lang) = langs.get(row.lang_index) else {
                continue;
            };
            let files = paths
                .entry((row.blob_oid, row.variant, row.lang_index))
                .or_insert_with(|| {
                    self.paths_for_oid(row.blob_oid)
                        .into_iter()
                        .filter(|file| {
                            self.variant_for_path(file) == Some(row.variant)
                                && self.snapshot.is_mounted_under(
                                    file,
                                    self.adapter.storage_language_key_for_file(file),
                                    lang,
                                )
                        })
                        .collect()
                });
            if files.is_empty() {
                continue;
            }
            let package_names = match packages.entry((
                row.blob_oid,
                row.variant,
                row.lang_index,
                row.content_qualifier.as_str(),
                row.rust_anchor,
            )) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let mut names = Vec::new();
                    for file in files.iter() {
                        names.extend(package_names_for_file(file, row)?);
                    }
                    entry.insert(names)
                }
            };
            if package_names.iter().any(|package_name| {
                keep(
                    package_name,
                    row.rust_tail.as_deref().unwrap_or(&row.short_name),
                )
            }) {
                out.push(SearchCandidateKey {
                    lang_index: row.lang_index,
                    blob_oid: row.blob_oid,
                    variant: row.variant,
                    unit_key: row.unit_key,
                });
            }
        }
        Ok(LimitedQueryRows::complete(out, inspected))
    }

    fn paths_for_oid(&self, oid: Oid) -> Vec<ProjectFile> {
        self.snapshot
            .paths_for_oid(oid)
            .iter()
            .cloned()
            .filter_map(|file| self.rebase_to_project_root(&file))
            .collect()
    }

    // A resolver belongs to one lookup. The memo dies with that request,
    // including paths whose rows have several candidate variants.
    fn variant_for_path(&self, file: &ProjectFile) -> Option<ParseVariant> {
        if let Some(variant) = self.variants.borrow().get(file).copied() {
            return variant;
        }
        let variant = (self.variant_for_file)(file);
        self.variants.borrow_mut().insert(file.clone(), variant);
        variant
    }

    fn paths_for_row(&self, row: &HydratedCandidateRow) -> Vec<ProjectFile> {
        self.paths_for_oid(row.blob_oid)
            .into_iter()
            .filter(|file| {
                self.variant_for_path(file) == Some(row.variant)
                    && self.snapshot.is_mounted_under(
                        file,
                        self.adapter.storage_language_key_for_file(file),
                        &row.lang,
                    )
            })
            .collect()
    }

    /// [`Self::paths_for_row`] answered once per full blob key.
    fn paths_for_row_memoized<'m>(
        &self,
        row: &HydratedCandidateRow,
        memo: &'m mut HashMap<super::BlobKey, Vec<ProjectFile>>,
    ) -> &'m [ProjectFile] {
        memo.entry(super::BlobKey {
            oid: row.blob_oid,
            lang: row.lang.clone(),
            variant: row.variant,
        })
        .or_insert_with(|| self.paths_for_row(row))
    }

    fn rebase_to_project_root(&self, file: &ProjectFile) -> Option<ProjectFile> {
        crate::analyzer::resolution::file_paths::rebase_project_file_to_root(
            file,
            self.project_root,
        )
    }

    fn code_unit_for_row(&self, row: &HydratedCandidateRow, file: &ProjectFile) -> CodeUnit {
        let (fq, package_segment_count) = crate::analyzer::store::hydrate_unit_fq(
            self.adapter,
            row.fq.as_ref(),
            &row.content_qualifier,
            file,
        )
        .expect("candidate row must contain a valid structured FqName");
        crate::analyzer::store::code_unit_from_hydrated_row(row, file, fq, package_segment_count)
    }
}
