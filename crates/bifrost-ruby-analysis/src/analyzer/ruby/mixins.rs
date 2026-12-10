//! Ruby's mixin and ancestry facts: the analyzer-bound half.
//!
//! Everything but the accessor below is [`brokk_bifrost_ruby::mixins`]. What
//! stays here is the *read* of the analyzer's persisted per-file state:
//! `fetch_file_state` is `pub(crate)` on `TreeSitterAnalyzer` and returns an
//! `Arc<FileState>`, a crate-private struct whose `declarations`,
//! `raw_supertypes` and `supertype_lookup_paths` fields this reads directly. No
//! landed language crate names either symbol, and there is no
//! `ForwardQueryProvider` method for it, so the decoded
//! [`RubyOwnerRelationFact`]s cross the crate line instead (the Py-2
//! `collect_bounded` precedent) and no `FileState` is exposed.

use crate::analyzer::ruby::RubyAnalyzer;
use brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::type_relations::TypeRelation;
use brokk_bifrost_ruby::mixins::{
    RubyOwnerRelationFact, decode_owner_relation, ruby_collect_mixin_relations,
};

impl RubyAnalyzer {
    pub(crate) fn mixin_relations(
        &self,
    ) -> std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<TypeRelation>>> {
        self.observe_authority_inputs();
        self.mixin_relations.read(
            &memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell(
                    self,
                    memo,
                    || ruby_collect_mixin_relations(self),
                )
            },
            |_| self.authority_inputs(),
        )
    }

    pub(crate) fn forward_owner_relation_facts(
        &self,
        owner: &CodeUnit,
    ) -> Vec<RubyOwnerRelationFact> {
        let Some(state) = self.inner.fetch_file_state(owner.source()) else {
            return Vec::new();
        };
        if !state.declarations.contains(owner) {
            return Vec::new();
        }
        state
            .raw_supertypes
            .get(owner)
            .into_iter()
            .flatten()
            .zip(
                state
                    .supertype_lookup_paths
                    .get(owner)
                    .into_iter()
                    .flatten(),
            )
            .filter_map(|(raw, encoded)| decode_owner_relation(encoded, raw))
            .collect()
    }
}

#[cfg(test)]
mod tests {

    use crate::analyzer::ruby::mixins::*;

    use brokk_bifrost_core::analyzer::type_relations::TypeRelationKind;

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

    use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;

    fn analyzer_with_files(files: &[(&str, &str)]) -> (AnalyzerFixture, RubyAnalyzer) {
        let fixture = AnalyzerFixture::new_for_language(Language::Ruby, files);
        let analyzer = RubyAnalyzer::from_project(fixture.test_project().clone());
        (fixture, analyzer)
    }

    #[test]
    fn mixin_relations_distinguish_include_prepend_and_extend() {
        let (_project, analyzer) = analyzer_with_files(&[
            (
                "mixins/findable.rb",
                "module Findable\n  def find; end\nend\n",
            ),
            (
                "mixins/rankable.rb",
                "module Rankable\n  def rank; end\nend\n",
            ),
            (
                "mixins/outer/shared.rb",
                "module Outer\n  module Shared\n    def shared; end\n  end\nend\n",
            ),
            (
                "app/repository.rb",
                r#"
require_relative "../mixins/findable"
require_relative "../mixins/rankable"
require_relative "../mixins/outer/shared"

class Repository
  include Findable
  prepend Rankable
  extend Outer::Shared
end
"#,
            ),
        ]);
        let relations = analyzer.mixin_relations();
        let repository_file =
            ProjectFile::new(analyzer.project().root().to_path_buf(), "app/repository.rb");
        let imported: Vec<_> = analyzer
            .imported_code_units_of(&repository_file)
            .iter()
            .map(|unit| unit.fq_name())
            .collect();
        assert!(
            imported.iter().any(|name| name == "Findable")
                && imported.iter().any(|name| name == "Rankable")
                && imported.iter().any(|name| name == "Outer"),
            "expected mixins to be visible through require_relative imports, got {imported:?}"
        );

        assert!(relations.iter().any(|relation| {
            relation.from.identifier() == "Repository"
                && relation.to.identifier() == "Findable"
                && relation.kind == TypeRelationKind::MixinInclude
        }));
        assert!(relations.iter().any(|relation| {
            relation.from.identifier() == "Repository"
                && relation.to.identifier() == "Rankable"
                && relation.kind == TypeRelationKind::MixinPrepend
        }));
        assert!(relations.iter().any(|relation| {
            relation.from.identifier() == "Repository"
                && relation.to.short_name() == "Outer$Shared"
                && relation.kind == TypeRelationKind::MixinExtend
        }));
    }

    #[test]
    fn update_all_rebuilds_mixin_relations_from_disk() {
        let (project, analyzer) = analyzer_with_files(&[
            (
                "mixins/findable.rb",
                "module Findable\n  def find; end\nend\n",
            ),
            (
                "app/repository.rb",
                r#"
require_relative "../mixins/findable"

class Repository
  include Findable
end
"#,
            ),
        ]);

        assert!(analyzer.mixin_relations().iter().any(|relation| {
            relation.from.identifier() == "Repository"
                && relation.to.identifier() == "Findable"
                && relation.kind == TypeRelationKind::MixinInclude
        }));

        let file = |rel| ProjectFile::new(project.test_project().root_path().to_path_buf(), rel);
        std::fs::remove_file(file("mixins/findable.rb").abs_path()).unwrap();
        file("mixins/searchable.rb")
            .write("module Searchable\n  def search; end\nend\n")
            .unwrap();
        file("app/repository.rb")
            .write(
                r#"
require_relative "../mixins/searchable"

class Repository
  include Searchable
end
"#,
            )
            .unwrap();

        let updated = analyzer.update_all();
        let relations = updated.mixin_relations();
        assert!(!relations.iter().any(|relation| {
            relation.from.identifier() == "Repository" && relation.to.identifier() == "Findable"
        }));
        assert!(relations.iter().any(|relation| {
            relation.from.identifier() == "Repository"
                && relation.to.identifier() == "Searchable"
                && relation.kind == TypeRelationKind::MixinInclude
        }));
    }

    #[test]
    fn unqualified_mixin_uses_import_visibility_over_global_same_name() {
        let (_project, analyzer) = analyzer_with_files(&[
            ("unloaded/shared.rb", "module Shared\nend\n"),
            ("visible/shared.rb", "module Shared\nend\n"),
            (
                "app/repository.rb",
                r#"
require_relative "../visible/shared"

class Repository
  include Shared
end
"#,
            ),
            (
                "app/other.rb",
                r#"
class OtherRepository
  include Shared
end
"#,
            ),
        ]);

        let relations = analyzer.mixin_relations();
        let visible_shared = std::path::Path::new("visible").join("shared.rb");
        let unloaded_shared = std::path::Path::new("unloaded").join("shared.rb");
        assert!(relations.iter().any(|relation| {
            relation.from.identifier() == "Repository"
                && relation.to.source().rel_path() == visible_shared.as_path()
                && relation.kind == TypeRelationKind::MixinInclude
        }));
        assert!(!relations.iter().any(|relation| {
            relation.from.identifier() == "Repository"
                && relation.to.source().rel_path() == unloaded_shared.as_path()
        }));
        assert!(!relations.iter().any(|relation| {
            relation.from.identifier() == "OtherRepository" && relation.to.identifier() == "Shared"
        }));
    }

    #[test]
    fn receiver_calls_do_not_create_mixin_relations() {
        let (_project, analyzer) = analyzer_with_files(&[(
            "app.rb",
            r#"
module Auditable
end

class Other
end

class Repository
  Other.include Auditable
end
"#,
        )]);

        assert!(!analyzer.mixin_relations().iter().any(|relation| {
            relation.from.identifier() == "Repository" && relation.to.identifier() == "Auditable"
        }));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7287: persisted mixin facts dropped `::` and the lexical nesting, so a nested module resolved to the top-level one"
    )]
    fn mixin_targets_follow_ruby_constant_lookup() {
        let (_project, analyzer) = analyzer_with_files(&[(
            "app.rb",
            r#"
module Helper; end
module Tracing; end
module Logging; end
module Outer
  module Helper; end
  module Tracing; end
  module Logging; end
  class Relative
    include Helper
    prepend Tracing
    extend Logging
  end
  class Absolute
    include ::Helper
    prepend ::Tracing
    extend ::Logging
  end
  class Reopened
    include Helper
  end
end
class Outer::Reopened
  prepend Tracing
end
class Outer::Compact
  include Helper
end
"#,
        )]);
        let mut relations: Vec<String> = analyzer
            .mixin_relations()
            .iter()
            .map(|relation| {
                format!(
                    "{} {:?} {}",
                    relation.from.fq_name(),
                    relation.kind,
                    relation.to.fq_name()
                )
            })
            .collect();
        relations.sort();
        // A compact `class Outer::X` body is not nested in `Outer`, so its
        // relative names skip `Outer`; a reopened class keeps both blocks'.
        assert_eq!(
            relations,
            [
                "Outer$Absolute MixinExtend Logging",
                "Outer$Absolute MixinInclude Helper",
                "Outer$Absolute MixinPrepend Tracing",
                "Outer$Compact MixinInclude Helper",
                "Outer$Relative MixinExtend Outer$Logging",
                "Outer$Relative MixinInclude Outer$Helper",
                "Outer$Relative MixinPrepend Outer$Tracing",
                "Outer$Reopened MixinInclude Outer$Helper",
                "Outer$Reopened MixinPrepend Tracing",
            ]
        );
    }
}
