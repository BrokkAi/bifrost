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
pub trait JavaSourceStorage<A> {
    fn java_source_facts(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &A,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<StoredJavaSourceFacts>>;
}
