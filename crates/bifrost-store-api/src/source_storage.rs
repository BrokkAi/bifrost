//! SQL-free contracts for generation-selected language source facts.

use crate::{error::Result, snapshot::GenerationId};
use brokk_bifrost_core::analyzer::java_facts::JavaSourceFacts;
use brokk_bifrost_core::analyzer::python_facts::PythonSourceFacts;
use brokk_bifrost_core::analyzer::ruby_facts::RubyFileSourceInfo;
use brokk_bifrost_core::analyzer::source_facts::{SourceDeclarationId, SourceFactRows};
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::HashMap;
use git2::Oid;

/// Python facts decoded from one complete source publication.
pub struct StoredPythonSourceFacts {
    pub occurrences: SourceFactRows,
    pub facts: PythonSourceFacts,
}

/// Java facts and their mounted declaration units.
pub struct StoredJavaSourceFacts {
    pub source: SourceFactRows,
    pub facts: JavaSourceFacts,
    pub declaration_units: HashMap<SourceDeclarationId, Vec<CodeUnit>>,
}

pub trait RubySourceStorage {
    fn ruby_source_facts(&self, oid: Oid, generation: GenerationId) -> Result<RubyFileSourceInfo>;
}
#[doc(hidden)]
pub trait PythonSourceStorage {
    fn python_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredPythonSourceFacts>>;
}

#[doc(hidden)]
pub trait JavaSourceStorage {
    fn java_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn crate::language_adapter::StoreLanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredJavaSourceFacts>>;
}

/// Go facts and their mounted declaration units.
pub struct StoredGoSourceFacts {
    pub source: SourceFactRows,
    pub facts: brokk_bifrost_core::analyzer::go_facts::GoSourceFacts,
    pub declaration_units: HashMap<SourceDeclarationId, Vec<CodeUnit>>,
}

#[doc(hidden)]
pub trait GoSourceStorage {
    fn go_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn crate::language_adapter::StoreLanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredGoSourceFacts>>;
}

/// Php facts and their mounted declaration units.
pub struct StoredPhpSourceFacts {
    pub source: SourceFactRows,
    pub imports: Vec<brokk_bifrost_core::analyzer::parsed_file::SourceImportFact>,
    pub facts: brokk_bifrost_core::analyzer::php_facts::PhpSourceFacts,
    pub declaration_units: HashMap<SourceDeclarationId, Vec<CodeUnit>>,
}

#[doc(hidden)]
pub trait PhpSourceStorage {
    fn php_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn crate::language_adapter::StoreLanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredPhpSourceFacts>>;
}

/// Scala facts and their mounted declaration units.
pub struct StoredScalaSourceFacts {
    pub source: SourceFactRows,
    pub facts: brokk_bifrost_core::analyzer::scala_facts::ScalaSourceFacts,
    pub declaration_units: HashMap<SourceDeclarationId, Vec<CodeUnit>>,
}

#[doc(hidden)]
pub trait ScalaSourceStorage {
    fn scala_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn crate::language_adapter::StoreLanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredScalaSourceFacts>>;
}

/// JavaScript/TypeScript facts, imports and their mounted declaration units.
pub struct StoredJsTsSourceFacts {
    pub source: SourceFactRows,
    pub imports: Vec<brokk_bifrost_core::analyzer::parsed_file::SourceImportFact>,
    pub facts: brokk_bifrost_core::analyzer::js_ts_facts::JsTsSourceFacts,
    pub declaration_units: HashMap<SourceDeclarationId, Vec<CodeUnit>>,
}

#[doc(hidden)]
pub trait JsTsSourceStorage {
    fn js_ts_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn crate::language_adapter::StoreLanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredJsTsSourceFacts>>;
}

/// C++ facts and their mounted declaration units.
pub struct StoredCppSourceFacts {
    pub source: SourceFactRows,
    pub facts: brokk_bifrost_core::analyzer::cpp_facts::CppSourceFacts,
    pub declaration_units: HashMap<SourceDeclarationId, Vec<CodeUnit>>,
}

#[doc(hidden)]
pub trait CppSourceStorage {
    fn cpp_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        lang: &str,
        adapter: &dyn crate::language_adapter::StoreLanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredCppSourceFacts>>;
}

/// Rust items, types, imports and declarations with their mounted declaration units.
///
/// Every field is a core type, so the Rust analysis crate converts this DTO into its
/// hierarchy facts by moving fields.
pub struct StoredRustSourceFacts {
    pub items: brokk_bifrost_core::analyzer::rust_facts::RustItemSourceFacts,
    pub types: Vec<brokk_bifrost_core::analyzer::rust_facts::RustTypeSourceFact>,
    pub declarations: Vec<brokk_bifrost_core::analyzer::source_facts::SourceDeclaration>,
    pub lexical_identifiers: Vec<(SourceDeclarationId, String)>,
    /// Byte spans indexed by retained declaration identity.
    pub declaration_spans: Vec<(usize, usize)>,
    pub declaration_units: Vec<(SourceDeclarationId, CodeUnit)>,
    pub module_names: HashMap<SourceDeclarationId, String>,
    pub imports: Vec<brokk_bifrost_core::analyzer::parsed_file::SourceImportFact>,
    /// Exact impl syntax coordinates, keyed by declaration identity.
    pub impl_spans: HashMap<SourceDeclarationId, (usize, usize)>,
}

#[doc(hidden)]
pub trait RustSourceStorage {
    /// Read item-macro byte spans from the complete published Rust source census.
    /// An unpublished census or cancellation returns `None`; malformed data is an error.
    fn rust_unread_item_macro_spans(
        &self,
        oid: Oid,
        generation: GenerationId,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<Vec<(usize, usize)>>>;

    /// Hydrate source-owned items, types, imports, and declarations together
    /// with their mounted CodeUnit links for one current published blob.
    /// The item marker is part of the publication witness: a
    /// complete legacy Rust blob without schema54's marker is an error, never
    /// an empty item inventory.
    fn rust_hierarchy_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &dyn crate::language_adapter::StoreLanguageAdapter,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredRustSourceFacts>>;
}
