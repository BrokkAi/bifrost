pub use brokk_bifrost_semantic_api::analyzer::semantic::ids::*;

/// The schema is the semantic IR schema lever (#11570), one change name per
/// line in `levers/semantic-ir-schema.tokens`. Every cached semantic artifact
/// and every wire id derived from one rotates exactly once when a line is
/// added; that is a mechanical consequence of extending the IR, not a signal
/// that anything else changed. The golden harness and the code-query tutorial
/// pages elide the ids and digests that embed it (#5016).
pub fn semantic_ir_schema_label() -> &'static str {
    brokk_bifrost_core::lever_label!("semantic-ir-schema", "semantic-ir-schema.tokens")
}

/// The label a head one schema change older had, for tests that show a new
/// token moves every identity derived from the schema.
#[doc(hidden)]
pub fn semantic_ir_schema_label_before_last_token() -> String {
    brokk_bifrost_core::lever_tokens::lever_label_before_last_token(
        "semantic-ir-schema",
        brokk_bifrost_core::lever_file!("semantic-ir-schema.tokens"),
    )
}

pub trait SemanticIrVersionCurrent {
    fn current() -> Self;
}

impl SemanticIrVersionCurrent for SemanticIrVersion {
    /// The contract-owned fingerprint shared by every language adapter that
    /// emits the current semantic IR schema.
    fn current() -> Self {
        let mut digest = LengthDelimitedDigest::new(SEMANTIC_IR_SCHEMA_DOMAIN);
        digest.push(semantic_ir_schema_label().as_bytes());
        Self::from_digest(digest.finish())
    }
}
