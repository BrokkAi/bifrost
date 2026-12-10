# Bifrost Store API

Storage-neutral contracts shared by the Bifrost analyzer and store: workspace
snapshot identities, file-set digests, selected-resolution read outcomes and
overlay masks, the read ledger, per-unit summary answers, the store error
type, and the resolution vocabulary (reference, trace, lexical definition and
modeled external package records). It also owns temporary allocation censuses,
composition cache identities, index-entry digest and persisted-lookup DTOs,
and Python runtime publication identities. The crate has no database dependency.

The `resolution` module owns immutable resolution algebra, completion evidence,
runtime identity keys, universe entry contracts, and the diagnostic hook contract.
`selection` also owns operation outcomes and standalone typing DTOs. Store keeps
compatibility re-exports and the language-specific binding-origin ranking hook.

`structural_vocabulary` owns persisted structural fact DTOs and bounded read
outcomes. `python_unit_summaries` owns summary authority, observation, coverage
and reconciliation receipt DTOs; language version selection and SQL stay in store.

`model_catalog` owns SQL-free catalog values, checked named bindings, owned rows,
column conversion errors, and the `CatalogRowReader` contract. Readers translate
values and errors at their database boundary through `row_error`; shared scalar
and visitor helpers release reader locks before decoding. Store retains the
active-model and JSON decoding extension trait.

`source_storage` exposes generation-selected Ruby, Python, Java, Go, PHP, Scala, JavaScript/TypeScript, C++, and Rust source facts
using core DTOs. SQL publication and decoding live in `brokk-bifrost-store`.
Java, Go, PHP, Scala, JavaScript/TypeScript, C++, and Rust unit hydration is parameterized by the store adapter without coupling this
crate to SQL or a language crate.

`ruby_signatures` holds the core-only RBS signature DTOs and the
`RubySignatureStorage` contract. The caller supplies the producer identity, so
the lever file stays in the language crate; SQL lives in `brokk-bifrost-store`.
