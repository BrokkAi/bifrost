#[cfg(test)]
mod index_tests {

    use brokk_bifrost_test_macros::hardwon;

    // Two route-precedence cases kept inline so this public test carries its own
    // sources: a glob conflict reached from both a named import and a glob, and
    // globs whose conflicts mix private and public visibility.
    const GLOB_CONFLICT: &[(&str, &str)] = &[
        (
            "Cargo.toml",
            r#"[package]
name="out_line_glob_conflict"
version="0.0.0"
edition="2021"
[workspace]
"#,
        ),
        (
            "src/lib.rs",
            r#"pub mod a;
pub mod b;
pub use a::*;
pub use b::*;
pub use x::T;
pub fn probe() { let _ = x::T; let _ = T; let _ = crate::T; }
"#,
        ),
        (
            "src/a.rs",
            r#"// Distinct a module source.
pub mod x { pub struct T; }
"#,
        ),
        (
            "src/b.rs",
            r#"// Distinct b module source.
pub mod x { pub struct T; }
"#,
        ),
    ];

    const MIXED_VISIBILITY_GLOB_ORDER: &[(&str, &str)] = &[
        (
            "Cargo.toml",
            r#"[package]
name = "mixed_visibility_glob_order"
version = "0.1.0"
edition = "2021"
"#,
        ),
        (
            "src/lib.rs",
            r#"mod a { pub struct T; }
mod b { pub struct T; }
mod private_first { use crate::a::*; pub use crate::b::*; }
mod public_first { pub use crate::b::*; use crate::a::*; }
mod visible { pub struct T; }
mod left { use crate::private_first::*; use crate::visible::*; pub fn probe(_: T) { let _ = T; } }
mod right { use crate::public_first::*; use crate::visible::*; pub fn probe(_: T) { let _ = T; } }
mod lone { use crate::private_first::*; pub fn probe(_: T) { let _ = T; } }
mod named { use crate::private_first::T as Alias; pub fn probe(_: Alias) { let _ = Alias; } }
// rustc controls: left compiles to visible::T; right reports E0659.
// Without visible::T, private-first glob lookup reports E0425; a named
// private_first::T import reports E0659/E0603. Import resolution order is
// not modeled: partially visible conflict groups report UnsupportedSemantic.
mod downstream { use crate::lone::*; use crate::visible::*; pub fn probe(_: T) { let _ = T; } }
mod shared { use crate::private_first::*; use crate::a::*; pub fn probe(_: T) { let _ = T; } }
"#,
        ),
    ];

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn snapshot(files: &[(&str, &str)]) -> Vec<String> {
        use crate::inline_project::InlineTestProject;
        let mut project = InlineTestProject::new();
        for (name, contents) in files {
            project = project.file(*name, *contents);
        }
        let project = project.build();
        let analyzer = project
            .workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
        crate::engine_tests::prepare_rust_resolution(&analyzer);
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        )
        .read_conn()
        .unwrap();
        let mut output = Vec::new();
        for sql in [
        "SELECT json_array(context.crate_name,owner.module_path,binding.namespace,binding.name,binding.origin,binding.visibility,binding.restricted_module_path,hex(binding.target_unit_key),binding.target_module_path,binding.target_name)
         FROM rust_resolution_unit_summary_binding_alternatives binding JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id,owner_handle)
         JOIN rust_resolution_unit_summary_contexts context USING(summary_id) JOIN resolution_unit_summary_versions version USING(summary_id)
         WHERE version.lang='rust' AND version.valid_until IS NULL ORDER BY 1",
        "SELECT json_array(module_path,binder_scope,namespace,bound_name,target_module_path,target_name) FROM rust_resolution_unit_summary_import_routes JOIN resolution_unit_summary_versions USING(summary_id) WHERE lang='rust' AND valid_until IS NULL ORDER BY 1",
        "SELECT json_array(module_path,route_key,target_module_path,target_name) FROM rust_placement_root_routes ORDER BY 1",
        "SELECT json_array(gap_kind,subject,json(detail)) FROM rust_resolution_unit_summary_gaps JOIN resolution_unit_summary_versions USING(summary_id) WHERE lang='rust' AND valid_until IS NULL ORDER BY 1",
    ] {
        output.extend(conn.prepare(sql).unwrap().query_map([], |row| row.get::<_,String>(0))
            .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap());
    }
        output
    }

    #[test]
    #[hardwon("#5780: a covering index changed the kept Rust import/export targets")]
    fn native_derivation_preserves_canonical_bindings_routes_and_evidence() {
        for (case, files) in [
            ("glob-conflict", GLOB_CONFLICT),
            ("mixed-visibility-glob-order", MIXED_VISIBILITY_GLOB_ORDER),
        ] {
            let expected = snapshot(files);
            assert!(
                expected
                    .iter()
                    .any(|row| row.contains("InconsistentPrecedence")),
                "the fixture must exercise actual ambiguity: {case}: {expected:?}"
            );
            if case == "mixed-visibility-glob-order" {
                assert!(
                    expected
                        .iter()
                        .any(|row| row.contains("UnsupportedGlobConflictVisibility")),
                    "the fixture must retain mixed-visibility evidence: {expected:?}"
                );
            }
            assert_eq!(expected, snapshot(files), "{case}");
        }
    }
}
