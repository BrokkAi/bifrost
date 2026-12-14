//! `KotlinAnalyzer`'s two public type-name queries.
//!
//! Kotlin's resolution ladder -- enclosing and inherited scopes, explicit
//! imports, the file's own package, star imports and the platform defaults --
//! moved to [`brokk_bifrost_jvm::kotlin::types`]. What is left is the pair of
//! `pub` methods LSP and the definition route call, plus the reach into
//! [`JvmExternalDeclarationIndex`], which imports `semantic_model` and cannot
//! cross the crate line; the crate asks it two `bool` questions through
//! `KotlinSource` instead of holding a `JvmExternalType`.

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_jvm::kotlin::types::{
    kotlin_type_name_is_known_in_file, resolve_kotlin_type_name_in_file,
};

use crate::analyzer::kotlin::KotlinAnalyzer;

impl KotlinAnalyzer {
    /// The workspace declaration a spelled type name denotes, if any.
    ///
    /// Returns `None` for a name that only exists in a dependency jar:
    /// external types are not workspace declarations and must never be
    /// fabricated as `CodeUnit`s. Use [`Self::is_known_type_name_in_file`] to
    /// ask the weaker question "does this name exist at all".
    pub fn resolve_type_name_in_file(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        raw_name: &str,
    ) -> Result<Option<CodeUnit>, brokk_bifrost_jvm::ExternalDataStop> {
        resolve_kotlin_type_name_in_file(self, token, file, raw_name)
    }

    /// Whether a spelled type name resolves to anything the analyzer knows:
    /// a workspace declaration or a type from the shared JVM dependency realm.
    pub fn is_known_type_name_in_file(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
        raw_name: &str,
    ) -> Result<bool, brokk_bifrost_jvm::ExternalDataStop> {
        kotlin_type_name_is_known_in_file(self, token, file, raw_name)
    }
}
