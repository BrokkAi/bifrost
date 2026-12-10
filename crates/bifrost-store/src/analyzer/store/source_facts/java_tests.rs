#[doc(hidden)]
pub const SOURCE: &str = r#"package example;
import java.util.List;
class Types<T extends Number & Comparable<T>> {
    T value;
    List<?> unknownArgument() { return null; }
    T[][] arrays() { return null; }
    Runnable anonymous() { return new Runnable() { public void run() {} }; }
    void local() { class Local<U extends T> {} }
}
"#;

#[doc(hidden)]
pub fn assert_invalid_manifest_inputs(
    original: brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts,
) {
    use super::java_publication::SOURCE_STORAGE;
    use brokk_bifrost_core::analyzer::java_facts::{
        JavaAnonymousReturnFact, JavaAnonymousReturnStatus,
    };
    use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
    use brokk_bifrost_core::cancellation::CancellationToken;
    assert!(
        original
            .java
            .as_ref()
            .unwrap()
            .valid_links(&original.occurrences)
    );
    for case in 0..4 {
        let mut source = original.clone();
        let facts = source.java.as_mut().unwrap();
        match case {
            0 => facts
                .declaration_owners
                .push((SourceDeclarationId::new(99999), SourceDeclarationId::new(0))),
            1 => facts.anonymous_returns.push(JavaAnonymousReturnFact {
                callable: SourceDeclarationId::new(0),
                status: JavaAnonymousReturnStatus::AllAnonymous,
                returns: vec![],
            }),
            2 => facts.anonymous_returns.push(JavaAnonymousReturnFact {
                callable: SourceDeclarationId::new(99999),
                status: JavaAnonymousReturnStatus::Unknown,
                returns: vec![],
            }),
            _ => {
                let local = facts.local_types.first_mut().expect("local class fixture");
                // Its name token is inside the declaration, so using it as
                // the lexical scope cannot contain the full declaration.
                local.lexical_scope = source
                    .occurrences
                    .declaration(local.declaration)
                    .name
                    .expect("local class name");
            }
        }
        let offending_payload = format!("{facts:?}");
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_java_declaration_manifests(blob_id INTEGER)")
            .unwrap();
        let tx = conn.transaction().unwrap();
        let error =
            (SOURCE_STORAGE.insert)(&tx, 73, &source, &CancellationToken::new()).unwrap_err();
        assert!(error.is_corrupt(), "case {case}: {error}");
        assert!(error.to_string().contains(&offending_payload), "{error}");
        assert!(
            error.to_string().contains(
                "Java source manifest for blob 73 has invalid ordered syntax or ownership"
            ),
            "{error}"
        );
        let manifests: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM source_java_declaration_manifests",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(manifests, 0);
    }
}
