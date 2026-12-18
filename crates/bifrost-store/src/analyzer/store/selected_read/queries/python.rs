//! Recorded Python selected queries.
use super::super::{NonEmpty, SelectedDependency};
use crate::analyzer::Language;
use brokk_bifrost_semantic::analyzer::semantic::derivation::{
    DerivationKindId, DerivationQuestion,
};
use rusqlite::params;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct PythonAdmittedSpellingsKey {
    pub summary: i64,
    pub path: String,
    pub unit: [u8; 32],
}

pub(crate) const PYTHON_ADMITTED_SPELLINGS_SQL: &str = "SELECT spelling.module_name FROM resolution_unit_summary_members AS member INDEXED BY resolution_unit_summary_members_path CROSS JOIN resolution_unit_summary_placements AS placement INDEXED BY resolution_unit_summary_placements_member ON placement.summary_id=member.summary_id AND placement.member_ordinal=member.member_ordinal CROSS JOIN python_unit_summary_providers AS provider ON provider.summary_id=placement.summary_id AND provider.container_path=placement.container_path CROSS JOIN python_unit_summary_spellings AS spelling INDEXED BY python_unit_summary_spellings_target ON spelling.summary_id=provider.summary_id AND spelling.target_container=provider.container_path WHERE member.rel_path=?2 AND member.summary_id=?1 AND spelling.admitted=1";

selected_queries! {
    selection PythonAdmittedSpellings {
        params: PythonAdmittedSpellingsKey, answer: Vec<String>, sql: PYTHON_ADMITTED_SPELLINGS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &PythonAdmittedSpellingsKey| {
            let mut rows: Vec<String> = statement.query_map(params![key.summary, key.path], |row| row.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            rows.sort();
            rows.dedup();
            Ok(rows)
        },
        bytes: |rows: &Vec<String>| rows.iter().map(String::len).sum(),
        params_bytes: |key: &PythonAdmittedSpellingsKey| std::mem::size_of::<PythonAdmittedSpellingsKey>() + key.path.len(),
        contract: |key: &PythonAdmittedSpellingsKey, _: &Vec<String>| NonEmpty {
            first: SelectedDependency::Derivation { kind: DerivationKindId("derivation:unit_summary:v1"), question: Box::new(DerivationQuestion { language: Some(Language::Python), subject: Some(key.unit), rel_path: None, name: None }) },
            rest: vec![SelectedDependency::Scope { languages: vec![Language::Python].into_boxed_slice() }],
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: admitted spelling lookup seeks selected summary indexes"
    )]
    fn pinned_query_plans_python_admitted_spellings_in_both_statistics_states() {
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        for state in PlannerStatisticsState::BOTH {
            let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().expect("store lock");
            state.install(&conn);
            let query = crate::analyzer::store::planner_statistics::pinned_plans::pinned(
                "python_admitted_spellings",
            );
            let plan = crate::analyzer::store::planner_statistics::pinned_plans::explain_pin(
                &conn, &query,
            );
            for index in [
                "resolution_unit_summary_members_path",
                "resolution_unit_summary_placements_member",
                "python_unit_summary_spellings_target",
            ] {
                assert!(
                    plan.iter()
                        .any(|line| line.contains(index) && line.contains("SEARCH")),
                    "{state:?}: {plan:?}"
                );
            }
            assert!(
                !plan
                    .iter()
                    .any(|line| line.contains("SCAN ") || line.contains("USE TEMP B-TREE")),
                "{state:?}: {plan:?}"
            );
        }
    }
}
