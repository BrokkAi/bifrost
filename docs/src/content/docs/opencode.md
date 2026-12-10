---
title: OpenCode
description: Configure and validate the Bifrost MCP tools in OpenCode.
---

OpenCode's MCP client can start `bifrost --mcp` for Bifrost's analyzer tools,
such as `get_summaries`, `query_code`, and location-based navigation through
`get_definitions_by_location` and `scan_usages_by_location`. Bifrost does not
ship a language server, so do not add it to OpenCode's `lsp` configuration.

For OpenCode's underlying host conventions, see the official
[tools](https://opencode.ai/docs/tools/) and
[MCP server](https://opencode.ai/docs/mcp-servers/) documentation.

## Configure MCP

Install the Bifrost CLI. See [Install](/install/).

Add a project-local `opencode.json` at the root of the repository you want
Bifrost to analyze. Use absolute paths for the executable and for the project
root:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "bifrost": {
      "type": "local",
      "command": [
        "/absolute/path/to/bifrost",
        "--root",
        "/absolute/path/to/project",
        "--mcp",
        "symbol|extended"
      ],
      "enabled": true,
      "timeout": 300000
    }
  }
}
```

On Windows, use forward slashes in these JSON paths or escape each backslash.
If you already have an OpenCode configuration, merge the `mcp.bifrost` member
into the existing object instead of replacing the file or its other servers.

Use absolute paths for both the Bifrost binary and project root. OpenCode's
default MCP discovery timeout is five seconds; the longer timeout above allows
Bifrost to initialize and index a larger workspace on its first connection.

Quit and restart OpenCode after adding or changing MCP configuration. Then
verify the server connection from the project root:

```bash
opencode mcp list
```

The output should list `bifrost` as connected.

## Validate the Setup

Start OpenCode from the configured project root and use a prompt that requires
an actual Bifrost MCP result:

```text
Call the Bifrost get_summaries MCP tool on src/main.rs and report only the declared symbol names returned by that tool.
```

Replace `src/main.rs` with a source file that exists in the target repository.
A successful smoke shows a `bifrost_get_summaries` tool call before the answer.
Avoid prompts that only
ask about `README.md` or documentation files; those can pass through ordinary
file reading without proving that the analyzer-backed MCP server ran.

Apply the shared
[host-integration evidence contract](/mcp/#validate-host-integration): retain
the Bifrost tool event and structured result for a known workspace declaration,
verify its project-relative source path, and reject file-reading fallbacks.

## Can My Agent Run RQL?

The configuration above uses `symbol|extended`, so a fresh OpenCode session
should advertise Bifrost's `query_code` tool. Ask OpenCode to call it with the
inline canonical JSON fields:

```json
{"match":{"kind":"declaration"},"limit":1}
```

To validate saved RQL, add a workspace file named `bifrost-smoke.rql`:

```lisp
(limit 1 (declaration))
```

Then ask OpenCode to call Bifrost `query_code` with exactly:

```json
{"query_file":"bifrost-smoke.rql"}
```

The inline call is canonical JSON. MCP accepts RQL only from a workspace
`.rql` file through `query_file`. See
[MCP query and RQL availability](/mcp/#query-and-rql-availability) for the full
surface matrix and [Agent Result Safety](/agent-result-safety/) before making
completeness claims.
