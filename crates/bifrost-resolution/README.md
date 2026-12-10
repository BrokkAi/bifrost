# Bifrost Resolution

The storage-independent resolution engine of Bifrost: compositional name and
member resolution over immutable file-local facts, fact lowering, the
selected-context and demand machinery, and the language hooks the engine
consults. It has no database dependency.

This crate is a compilation boundary. Both `brokk-bifrost-store` and
`brokk-bifrost-analysis` consume the resolution engine, so it must sit below
both of them, while `brokk-bifrost-store-api` stays a small contract crate
that builds quickly. `brokk-bifrost-store` re-exports the engine as
`analyzer::resolution` so downstream paths do not change.
