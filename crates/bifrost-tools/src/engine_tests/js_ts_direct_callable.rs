#[cfg(test)]
mod js_ts_direct_callable_tests {

    use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::test_support::assert_declared_local_dispatch_is_used;

    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_test_macros::hardwon;

    /// #17243: an adapter-proven callable written in place is a local call like
    /// any other, so dispatch materializes the target instead of asking the
    /// source resolver to rediscover a function-expression callee it cannot
    /// name. Before the fix the call stayed unresolved and the body was never
    /// entered.
    #[test]
    #[hardwon("#17243: an immediately invoked function expression was never entered")]
    fn direct_js_ts_callable_syntax_uses_declared_local_dispatch() {
        assert_declared_local_dispatch_is_used(
            Language::TypeScript,
            "call.ts",
            "export function caller() { (() => 1)(); }\n",
        );
    }
}
