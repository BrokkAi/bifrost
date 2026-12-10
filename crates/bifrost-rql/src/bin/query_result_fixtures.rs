// This bin's unit-test executable links analysis, resolution, semantic and
// flow-lib objects that reference the language-registry and flow-backend seams.
// MSVC fails the link on those references even when no test reaches them
// (LNK2019), so link the dev-dependencies that define them.
#[cfg(test)]
use brokk_bifrost_flow as _;
#[cfg(test)]
use brokk_bifrost_language_registry as _;

fn main() {
    let fixtures = brokk_bifrost_rql::code_query_result_fixtures_json();
    println!(
        "{}",
        serde_json::to_string_pretty(&fixtures)
            .expect("the canonical query result fixtures are serializable")
    );
}
