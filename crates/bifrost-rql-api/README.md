# brokk-bifrost-rql-api

RQL syntax and query contracts, independent of query execution. This crate
owns the typed query IR, JSON and S-expression decoding, source diagnostics,
schema help, capability requirements, partition classification, the row
schema vocabulary, and the result, evidence, provenance, coverage, diagnostic
and selector-row types with their text presentation. It also owns unit row
contracts, pure limit arithmetic, and request-local leaf state. The
`test-support` feature exposes shared execution probes. Query execution and the
executor-internal result envelope stay in `brokk-bifrost-rql`.

Use `brokk_bifrost_rql_api::CodeQuery::from_sexp` to decode a query, or
`brokk_bifrost_rql_api::sexp::parse_sexp_document` to parse a document.
The execution crate re-exports the existing paths with the same type identity.
