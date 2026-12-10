//! Language-neutral construction and weighing of the analyzers' bounded memo
//! caches. Every language adapter sizes its caches from a byte budget, so the
//! builder and the weighers for the common value shapes live here rather than
//! in any one language module.
//!
//! In core rather than in `brokk-bifrost-analysis` because the language crates
//! size their own caches too: the builder is generic over `moka` and the
//! weighers name only `CodeUnit` and `ProjectFile`, so nothing here needs an
//! `IAnalyzer`, a store, a grammar or a language module.

use crate::analyzer::usages::model::{ExportEntry, ExportIndex, ReexportStar};
use crate::analyzer::{CodeUnit, ProjectFile};
use crate::hash::HashSet;
use crate::retention_budget::RetainedBytes;
use moka::sync::Cache;
use std::mem::size_of;
use std::sync::Arc;

impl RetainedBytes for crate::analyzer::model::ImportInfo {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + self.raw_snippet.retained_bytes()
            + self.identifier.retained_bytes()
            + self.alias.retained_bytes()
            + self.path.as_ref().map_or(0, |path| {
                path.segments.retained_bytes()
                    + path.lexical_prefixes.retained_bytes()
                    + crate::allocation_size::allocation_size(
                        path.lexical_scopes.capacity()
                            * size_of::<crate::analyzer::model::StructuredImportScope>(),
                    )
            })
    }
}

impl RetainedBytes for crate::analyzer::usages::model::ImportBinding {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + self.module_specifier.retained_bytes()
            + self.namespace_imported_module.retained_bytes()
            + self.imported_name.retained_bytes()
    }
}

pub fn weight_source_text<V>(key: &Arc<str>, _value: &V) -> u32 {
    key.len().min(u32::MAX as usize) as u32
}

pub fn build_weighted_cache<K, V>(
    budget_bytes: u64,
    weigher: impl Fn(&K, &V) -> u32 + Send + Sync + 'static,
) -> Cache<K, V>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    Cache::builder()
        .max_capacity(budget_bytes.max(1))
        .weigher(weigher)
        .build()
}

pub fn weight_project_file_set(_key: &ProjectFile, value: &Arc<HashSet<ProjectFile>>) -> u32 {
    let size = value
        .iter()
        .map(|item| item.rel_path().to_string_lossy().len() + size_of::<ProjectFile>())
        .sum::<usize>()
        + size_of::<HashSet<ProjectFile>>();
    size.min(u32::MAX as usize) as u32
}

pub fn weight_export_index(_key: &ProjectFile, value: &Arc<ExportIndex>) -> u32 {
    export_index_bytes(value).min(u32::MAX as usize) as u32
}

fn export_index_bytes(value: &ExportIndex) -> usize {
    let exports_size = value
        .exports_by_name
        .iter()
        .map(|(name, entry)| {
            name.len()
                + match entry {
                    ExportEntry::Local { local_name } => local_name.len(),
                    ExportEntry::ReexportedNamed {
                        module_specifier,
                        imported_name,
                    } => module_specifier.len() + imported_name.len(),
                    ExportEntry::ReexportedModule { module_specifier } => module_specifier.len(),
                    ExportEntry::Default { local_name } => {
                        local_name.as_deref().map_or(0, str::len)
                    }
                }
                + size_of::<ExportEntry>()
        })
        .sum::<usize>();
    let reexport_stars_size = value
        .reexport_stars
        .iter()
        .map(|star| star.module_specifier.len() + size_of::<ReexportStar>())
        .sum::<usize>();
    exports_size + reexport_stars_size + size_of::<ExportIndex>()
}

pub fn weight_code_unit_set(_key: &ProjectFile, value: &Arc<HashSet<CodeUnit>>) -> u32 {
    weight_code_unit_set_ref(value)
}

pub fn weight_code_unit_set_ref(value: &HashSet<CodeUnit>) -> u32 {
    let size = value
        .iter()
        .map(|item| item.fq_name().len() + size_of::<CodeUnit>())
        .sum::<usize>()
        + size_of::<HashSet<CodeUnit>>();
    size.min(u32::MAX as usize) as u32
}

pub fn weight_code_unit_vec_by_unit(_key: &CodeUnit, value: &Arc<Vec<CodeUnit>>) -> u32 {
    weight_bytes(
        (size_of::<Vec<CodeUnit>>() + value.iter().map(estimate_code_unit).sum::<usize>()) as u128,
    )
}

// Retention-budget estimates for the common analyzer value shapes, so a cache
// moving onto a budget region keys and stores these types directly. Each uses
// the same estimate as the weigher above for the same shape.
impl RetainedBytes for ProjectFile {
    fn retained_bytes(&self) -> usize {
        // The root is interned and shared by every file of the project.
        size_of::<Self>() + self.allocated_heap_bytes()
    }
}
impl RetainedBytes for CodeUnit {
    fn retained_bytes(&self) -> usize {
        self.allocated_bytes()
    }
}
impl RetainedBytes for ExportIndex {
    fn retained_bytes(&self) -> usize {
        allocated_export_index_bytes(self)
    }
}
impl<T: RetainedBytes, S> RetainedBytes for std::collections::HashSet<T, S> {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + crate::hash::allocated_table_slot_bytes::<T>(self.capacity())
            + self
                .iter()
                .map(|item| item.retained_bytes().saturating_sub(size_of::<T>()))
                .sum::<usize>()
    }
}
impl<K: RetainedBytes, V: RetainedBytes, S> RetainedBytes for std::collections::HashMap<K, V, S> {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + crate::hash::allocated_table_slot_bytes::<(K, V)>(self.capacity())
            + self
                .iter()
                .map(|(key, value)| {
                    key.retained_bytes().saturating_sub(size_of::<K>())
                        + value.retained_bytes().saturating_sub(size_of::<V>())
                })
                .sum::<usize>()
    }
}

fn estimate_code_unit(code_unit: &CodeUnit) -> usize {
    size_of::<CodeUnit>()
        + code_unit.fq_name().len()
        + code_unit.signature().map_or(0, str::len)
        + code_unit.source().rel_path().to_string_lossy().len()
}

pub fn weight_bytes(bytes: impl Into<u128>) -> u32 {
    let bytes = bytes.into();
    bytes.clamp(1, u128::from(u32::MAX)) as u32
}

fn allocated_export_index_bytes(value: &ExportIndex) -> usize {
    use crate::allocation_size::allocation_size;
    size_of::<ExportIndex>()
        + crate::hash::allocated_table_slot_bytes::<(String, ExportEntry)>(
            value.exports_by_name.capacity(),
        )
        + value
            .exports_by_name
            .iter()
            .map(|(name, entry)| {
                allocation_size(name.capacity())
                    + match entry {
                        ExportEntry::Local { local_name } => allocation_size(local_name.capacity()),
                        ExportEntry::ReexportedNamed {
                            module_specifier,
                            imported_name,
                        } => {
                            allocation_size(module_specifier.capacity())
                                + allocation_size(imported_name.capacity())
                        }
                        ExportEntry::ReexportedModule { module_specifier } => {
                            allocation_size(module_specifier.capacity())
                        }
                        ExportEntry::Default { local_name } => local_name
                            .as_ref()
                            .map_or(0, |name| allocation_size(name.capacity())),
                    }
            })
            .sum::<usize>()
        + crate::hash::allocated_vec_slot_bytes(&value.reexport_stars)
        + value
            .reexport_stars
            .iter()
            .map(|star| allocation_size(star.module_specifier.capacity()))
            .sum::<usize>()
}

fn retained_heap<T: RetainedBytes>(value: &T) -> usize {
    value.retained_bytes().saturating_sub(size_of::<T>())
}

// CppTemplateTerm and CppTemplateExpression are weighed beside their
// definitions in model.rs (iterative term walk).
impl RetainedBytes for crate::analyzer::model::CppTemplateParameterMetadata {
    fn retained_bytes(&self) -> usize {
        let Self {
            name,
            kind: _,
            variadic: _,
            default,
        } = self;
        size_of::<Self>() + retained_heap(name) + retained_heap(default)
    }
}
impl RetainedBytes for crate::analyzer::model::CppTemplateAliasTargetMetadata {
    fn retained_bytes(&self) -> usize {
        let Self {
            components,
            global: _,
            arguments,
        } = self;
        size_of::<Self>() + retained_heap(components) + retained_heap(arguments)
    }
}
impl RetainedBytes for crate::analyzer::model::CppTemplateMetadata {
    fn retained_bytes(&self) -> usize {
        let Self {
            primary_name,
            primary_fq_name,
            parameters,
            specialization_arguments,
            alias_target,
        } = self;
        size_of::<Self>()
            + retained_heap(primary_name)
            + retained_heap(primary_fq_name)
            + retained_heap(parameters)
            + retained_heap(specialization_arguments)
            + retained_heap(alias_target)
    }
}
