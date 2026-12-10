# Bifrost Flow Library

The reusable flow-analysis library layer of Bifrost. It sits between the
flow contract types in `brokk-bifrost-flow-api` and the dataflow, value-flow,
taint, and typestate engines in `brokk-bifrost-flow`, and holds the
engine-independent algorithms that the query and policy layers share.

Binaries invoking `FlowEngine` or `FlowWorkspaceState::new()` must link
`brokk-bifrost-flow`, which provides `__brokk_bifrost_flow_backend_v1`. This
uses the same link-time registry convention as
`__brokk_bifrost_language_supports_v1`.
