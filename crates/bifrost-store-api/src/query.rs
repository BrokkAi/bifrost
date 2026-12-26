use crate::{
    blob_declaration::{SearchCandidateKey, SearchCandidateNameRow},
    declaration_candidates::{HydratedCandidateRow, code_unit_from_hydrated_row, hydrate_unit_fq},
    error::Result,
    language_adapter::StoreLanguageAdapter,
    liveness::LiveSnapshot,
};
use brokk_bifrost_core::{
    CancellationToken,
    analyzer::{CodeUnit, ProjectFile, query_batch::LimitedQueryRows},
    gitblob::{BlobKey, ParseVariant},
    hash::{HashMap, HashSet},
};
use git2::Oid;
use std::{cell::RefCell, path::Path, sync::Arc};
pub struct QueryResolver<'a, A: StoreLanguageAdapter + ?Sized> {
    adapter: &'a A,
    project_root: &'a Path,
    snapshot: Arc<LiveSnapshot>,
    variant_for_file: &'a dyn Fn(&ProjectFile) -> Option<ParseVariant>,
    // One resolver's lookup scope only; discarded with the resolver, including unreadable paths.
    variants: RefCell<HashMap<ProjectFile, Option<ParseVariant>>>,
}

impl<'a, A: StoreLanguageAdapter + ?Sized> QueryResolver<'a, A> {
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

    pub fn resolve_rows_with_payload_observing<T>(
        &self,
        rows: impl IntoIterator<Item = (HydratedCandidateRow, T)>,
        on_unresolved: impl FnMut(&ProjectFile),
    ) -> Result<Vec<(CodeUnit, T)>>
    where
        T: Clone,
    {
        Ok(self
            .resolve_rows_with_payload_while_observing(rows, || true, on_unresolved)?
            .rows)
    }

    #[doc(hidden)]
    pub fn resolve_rows_with_payload_cancellable<T>(
        &self,
        rows: impl IntoIterator<Item = (HydratedCandidateRow, T)>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<LimitedQueryRows<(CodeUnit, T)>>
    where
        T: Clone,
    {
        match cancellation {
            Some(cancellation) => self.resolve_rows_with_payload_while_observing(
                rows,
                || !cancellation.is_cancelled(),
                |_| {},
            ),
            None => self.resolve_rows_with_payload_while_observing(rows, || true, |_| {}),
        }
    }

    fn resolve_rows_with_payload_while_observing<T>(
        &self,
        rows: impl IntoIterator<Item = (HydratedCandidateRow, T)>,
        mut continue_query: impl FnMut() -> bool,
        mut on_unresolved: impl FnMut(&ProjectFile),
    ) -> Result<LimitedQueryRows<(CodeUnit, T)>>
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
        let mut paths_by_row: HashMap<BlobKey, Vec<ProjectFile>> = HashMap::default();
        for (row, _) in &rows {
            if !continue_query() {
                return Ok(LimitedQueryRows::incomplete(Vec::new(), inspected));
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
            return Ok(LimitedQueryRows::incomplete(Vec::new(), inspected));
        }
        let stale: HashSet<_> = self.snapshot.validate(files.iter()).into_iter().collect();
        if !continue_query() {
            return Ok(LimitedQueryRows::incomplete(Vec::new(), inspected));
        }

        let mut out = Vec::new();
        let mut complete = true;
        let mut unresolved: Option<HashSet<ProjectFile>> = None;
        for (row, payload) in &rows {
            if !continue_query() {
                return Ok(LimitedQueryRows::incomplete(out, inspected));
            }
            inspected = inspected.saturating_add(1);
            for file in self.paths_for_row_memoized(row, &mut paths_by_row) {
                if !continue_query() {
                    return Ok(LimitedQueryRows::incomplete(out, inspected));
                }
                if !stale.contains(file) {
                    let unit = match self.code_unit_for_row(row, file) {
                        Ok(unit) => unit,
                        Err(error) if error.is_unresolved_anchor() => {
                            complete = false;
                            if unresolved
                                .get_or_insert_with(HashSet::default)
                                .insert(file.clone())
                            {
                                on_unresolved(file);
                            }
                            continue;
                        }
                        Err(error) => return Err(error),
                    };
                    out.push((unit, payload.clone()));
                }
            }
        }

        Ok(if complete {
            LimitedQueryRows::complete(out, inspected)
        } else {
            LimitedQueryRows::incomplete(out, inspected)
        })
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
        let mut packages: HashMap<PackageNameKey<'_>, (Vec<String>, bool)> = HashMap::default();
        let mut out = Vec::new();
        let mut inspected = 0usize;
        let mut complete = true;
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
                    let mut had_unresolved = false;
                    for file in files.iter() {
                        match package_names_for_file(file, row) {
                            Ok(found) => names.extend(found),
                            Err(error) if error.is_unresolved_anchor() => had_unresolved = true,
                            Err(error) => return Err(error),
                        }
                    }
                    entry.insert((names, had_unresolved))
                }
            };
            complete &= !package_names.1;
            if package_names.0.iter().any(|package_name| {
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
        Ok(if complete {
            LimitedQueryRows::complete(out, inspected)
        } else {
            LimitedQueryRows::incomplete(out, inspected)
        })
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
        memo: &'m mut HashMap<BlobKey, Vec<ProjectFile>>,
    ) -> &'m [ProjectFile] {
        memo.entry(BlobKey {
            oid: row.blob_oid,
            lang: row.lang.clone(),
            variant: row.variant,
        })
        .or_insert_with(|| self.paths_for_row(row))
    }

    fn rebase_to_project_root(&self, file: &ProjectFile) -> Option<ProjectFile> {
        rebase_project_file_to_root(file, self.project_root)
    }

    fn code_unit_for_row(
        &self,
        row: &HydratedCandidateRow,
        file: &ProjectFile,
    ) -> Result<CodeUnit> {
        let (fq, package_segment_count) =
            hydrate_unit_fq(self.adapter, row.fq.as_ref(), &row.content_qualifier, file)?;
        Ok(code_unit_from_hydrated_row(
            row,
            file,
            fq,
            package_segment_count,
        ))
    }
}

pub fn rebase_project_file_to_root(file: &ProjectFile, root: &Path) -> Option<ProjectFile> {
    if file.root() == root {
        return Some(file.clone());
    }
    let abs_path = file.abs_path();
    let rel = if let Ok(rel) = abs_path.strip_prefix(root) {
        rel.to_path_buf()
    } else {
        let canonical_abs = abs_path.canonicalize().ok()?;
        let canonical_root = root.canonicalize().ok()?;
        canonical_abs
            .strip_prefix(canonical_root)
            .ok()?
            .to_path_buf()
    };
    Some(ProjectFile::new(root.to_path_buf(), rel))
}
