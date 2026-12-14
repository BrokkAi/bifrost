// #13019 step 1, engine coordinator, 2026-11-14: conservatively scan our
// sources, including match arms. Core owns a public vocabulary, so privacy of
// the Rust helper is a convention, not compiler enforcement. New infrastructure
// consumers must deliberately extend this exact source-line allowlist in review.
#[test]
fn certified_numeric_gap_emitters_are_audited() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let allowed: &[(&str, &str)] = &[
        (
            "crates/bifrost-core/src/analyzer/resolution_facts.rs",
            "UnsuffixedIntegerLiteral => \"unsuffixed_integer_literal\",",
        ),
        (
            "crates/bifrost-core/src/analyzer/resolution_facts.rs",
            "UnsuffixedFloatLiteral => \"unsuffixed_float_literal\",",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "UnsuffixedIntegerLiteral => \"unsuffixed_integer_literal\",",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "UnsuffixedFloatLiteral => \"unsuffixed_float_literal\",",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "ResolutionGapKind::UnsuffixedIntegerLiteral => {",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "ResolutionGapOriginKind::UnsuffixedIntegerLiteral",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "ResolutionGapKind::UnsuffixedFloatLiteral => {",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "ResolutionGapOriginKind::UnsuffixedFloatLiteral",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "ResolutionGapOriginKind::UnsuffixedIntegerLiteral => {",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "Self::Extracted(ResolutionGapKind::UnsuffixedIntegerLiteral)",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "ResolutionGapOriginKind::UnsuffixedFloatLiteral => {",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "Self::Extracted(ResolutionGapKind::UnsuffixedFloatLiteral)",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "ResolutionGapOrigin::Extracted(ResolutionGapKind::UnsuffixedIntegerLiteral),",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "ResolutionGapOrigin::Extracted(ResolutionGapKind::UnsuffixedFloatLiteral),",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "| ResolutionGapKind::UnsuffixedIntegerLiteral",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "| ResolutionGapKind::UnsuffixedFloatLiteral => true,",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "ResolutionGapOrigin::Extracted(ResolutionGapKind::UnsuffixedIntegerLiteral),",
        ),
        (
            "crates/bifrost-core/src/analyzer/structural/resolution.rs",
            "ResolutionGapOrigin::Extracted(ResolutionGapKind::UnsuffixedFloatLiteral),",
        ),
        (
            "crates/bifrost-rust/src/resolution.rs",
            "[(\"1\", ResolutionGapKind::UnsuffixedIntegerLiteral)]",
        ),
        (
            "crates/bifrost-rust/src/resolution.rs",
            "Some(ResolutionGapKind::UnsuffixedIntegerLiteral),",
        ),
        (
            "crates/bifrost-rust/src/resolution.rs",
            "Some(ResolutionGapKind::UnsuffixedFloatLiteral),",
        ),
        (
            "crates/bifrost-rust/src/resolution.rs",
            "Some(ResolutionGapKind::UnsuffixedIntegerLiteral),",
        ),
        (
            "crates/bifrost-rust/src/resolution.rs",
            "Some(ResolutionGapKind::UnsuffixedIntegerLiteral)",
        ),
        (
            "crates/bifrost-rust/src/resolution.rs",
            "Some(ResolutionGapKind::UnsuffixedFloatLiteral)",
        ),
        (
            "crates/bifrost-resolution-api/src/resolution/typed_facts.rs",
            "ResolutionGapKind::UnsuffixedIntegerLiteral => 26,",
        ),
        (
            "crates/bifrost-resolution-api/src/resolution/typed_facts.rs",
            "ResolutionGapKind::UnsuffixedFloatLiteral => 27,",
        ),
        (
            "crates/bifrost-resolution-api/src/resolution/lexical_identity.rs",
            "ResolutionGapKind::UnsuffixedIntegerLiteral => b\"extracted:unsuffixed-integer-literal\",",
        ),
        (
            "crates/bifrost-resolution-api/src/resolution/lexical_identity.rs",
            "ResolutionGapKind::UnsuffixedFloatLiteral => b\"extracted:unsuffixed-float-literal\",",
        ),
        (
            "crates/bifrost-store/src/analyzer/store/resolution_prepare/resolution_rows.rs",
            "| ResolutionGapOriginKind::UnsuffixedIntegerLiteral",
        ),
        (
            "crates/bifrost-store/src/analyzer/store/resolution_prepare/resolution_rows.rs",
            "| ResolutionGapOriginKind::UnsuffixedFloatLiteral",
        ),
        (
            "crates/bifrost-rust/src/resolution.rs",
            "[(\"0\", ResolutionGapKind::UnsuffixedIntegerLiteral)],",
        ),
        (
            "crates/bifrost-rust/src/resolution.rs",
            "[(\"0\", ResolutionGapKind::UnsuffixedIntegerLiteral)],",
        ),
        (
            "crates/bifrost-rust/src/resolution.rs",
            "(\"0\", ResolutionGapKind::UnsuffixedIntegerLiteral),",
        ),
        // The name-keyed gap reader classifies every persisted origin; it reads
        // no numeric-literal gap and emits none.
        (
            "crates/bifrost-store/src/analyzer/store/resolution_operation/jvm_gap_reader.rs",
            "| ResolutionGapOriginKind::UnsuffixedIntegerLiteral",
        ),
        (
            "crates/bifrost-store/src/analyzer/store/resolution_operation/jvm_gap_reader.rs",
            "| ResolutionGapOriginKind::UnsuffixedFloatLiteral",
        ),
        // Request-stable stopped-proof classification enumerates every gap
        // kind; it decides reuse of a recorded reason and emits no gap.
        (
            "crates/bifrost-analysis/src/analyzer/request_stability.rs",
            "| ResolutionGapKind::UnsuffixedIntegerLiteral",
        ),
        (
            "crates/bifrost-analysis/src/analyzer/request_stability.rs",
            "| ResolutionGapKind::UnsuffixedFloatLiteral => true,",
        ),
    ];
    let mut observed = Vec::new();
    let mut pending = vec![root.clone()];
    while let Some(path) = pending.pop() {
        for entry in std::fs::read_dir(path).expect("workspace source directory") {
            let entry = entry.expect("source entry");
            let path = entry.path();
            if entry.file_type().expect("source entry kind").is_dir() {
                if !matches!(
                    path.file_name().and_then(|name| name.to_str()),
                    Some(".git" | ".mj" | "target" | "node_modules")
                ) {
                    pending.push(path);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let relative = path
                    .strip_prefix(&root)
                    .expect("workspace source")
                    .to_string_lossy()
                    .replace('\\', "/");
                // Tests may name the vocabulary to pin it, including this test.
                if relative.contains("/tests/") || relative.starts_with("tests/") {
                    continue;
                }
                for line in std::fs::read_to_string(&path).expect("Rust source").lines() {
                    if line.contains("UnsuffixedIntegerLiteral")
                        || line.contains("UnsuffixedFloatLiteral")
                    {
                        observed.push((relative.clone(), line.trim().to_owned()));
                    }
                }
            }
        }
    }
    observed.sort();
    let mut expected = allowed
        .iter()
        .map(|(path, line)| (path.to_string(), line.to_string()))
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(
        observed, expected,
        "certified numeric gap references changed; audit every occurrence"
    );
}
