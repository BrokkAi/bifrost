---
title: MCP Tools Reference
description: Every Bifrost MCP tool, its arguments, outputs, limits, and the server flags and environment variables that control the MCP surface.
---

This page lists every tool that the Bifrost MCP server can advertise. It also
lists the launch flags, environment variables, limits, and protocol metadata
of the server. For setup, workspace binding, and validation steps, see
[MCP Server](/mcp/).

The running binary can print the same information:

- `bifrost --help` lists every toolset and its tools.
- `bifrost --help <tool>` prints one tool's description and input schema.
- An MCP client's `tools/list` request returns the exact tools, input schemas,
  output schemas, and annotations of the running server.

In the argument tables, "Required" means the input schema lists the argument
in `required`. "-" means no default or no bound. Byte limits count UTF-8
bytes.

## MCP server configuration

### Launch flags

| Flag | Value | Default | Meaning |
| --- | --- | --- | --- |
| `--mcp TOOLSETS` | Toolset expression (see below) | `searchtools` when `bifrost` runs with no arguments | Run an MCP server over stdio with the named toolsets. |
| `--root DIR` | Directory | Current directory, only for the no-argument command | Bind the server to one fixed workspace. With `--mcp` and no `--root`, the server starts unbound and waits for client roots or Codex sandbox metadata. |
| `--workspace NAME=PATH` | Name and directory; repeatable | - | Start a named multi-workspace server. Requires `--mcp`. Cannot be combined with `--root` or `--diff-snapshot-object-dir`. See [Named workspaces](/mcp/#named-workspaces). |
| `--no-line-numbers` | - | Line numbers on | Remove line-number prefixes from the text content of results. It also changes the `symbol` toolset to its reference-mode tools. `structuredContent` does not change. |
| `--diff-snapshot-object-dir DIR` | Existing Git `objects` directory | - | Let diff tools resolve commits and trees that exist only in this object store. Bifrost resolves the path to an absolute directory at startup and rejects a missing path or a file. |
| `--server MODE` | Same as `--mcp` | - | Deprecated alias for `--mcp`. It prints a deprecation warning. `--server lsp` fails. |

`bifrost` with no arguments is the compatibility command. It analyzes the
current directory with the `searchtools` toolset. `bifrost --lsp` fails: Bifrost
does not ship a language server. Use the [`lsp` toolset](#lsp-toolset) instead.

### Toolset expression

`--mcp` takes one or more toolset names separated by `|`, for example
`symbol|extended`. Bifrost trims spaces around each name.

| Name | Expands to |
| --- | --- |
| `symbol` | Symbol navigation tools |
| `workspace` | `refresh`, `update_paths`, `update_to_revision`, `activate_workspace`, `get_active_workspace` |
| `diff` | Diff-review tools |
| `extended` | Structural query, policy, and file-ranking tools |
| `text` | Raw file reading and text search |
| `slopcop` | Code-quality reports |
| `lsp` | The single `lsp` tool; selected by name only |
| `core` | `symbol\|workspace\|diff` |
| `searchtools` | `symbol\|workspace\|diff\|extended\|text\|slopcop` |

Rules:

- The server advertises tools in the order of the expression. A tool that two
  names select appears once, at its first position.
- An empty segment, such as `symbol||text`, is an error.
- An unknown name is an error: `Unsupported server mode: <name>`.
- `lsp` is not part of `core` or `searchtools`; name it explicitly, for example
  `--mcp lsp`.
- `cli` is rejected. `classify_test_files` is available only through
  `bifrost --tool classify_test_files` and the Rust and Python APIs.

### Environment variables

| Variable | Values | Default | Meaning |
| --- | --- | --- | --- |
| `BIFROST_MCP_REQUEST_BUDGET_SECS` | Positive integer (seconds) | Not set | Wall-clock budget for every tool call, including `run_policy` and the workspace tools. A value that is not a positive integer stops the server with a panic at the first tool call. |
| `BIFROST_MCP_TASK_TTL_MS` | Integer of 1 or more (milliseconds) | `600000` (ten minutes) | Work deadline of an MCP Task. The advertised `ttlMs` adds one second for recording the final result. An invalid value prints a warning and uses the default. |
| `BIFROST_MCP_FILE_WATCHER` | `on` or `off` | `on` | With `off`, the server does not watch the workspace for file changes. Call `update_to_revision` in Git-backed workspaces, `update_paths` with every created, changed and deleted path, or `refresh`, to pick up edits. Every `update_paths` call, including an empty one, re-lists the workspace; between calls, answers are for the listing as of the last call, so a file created or deleted since then (a `pom.xml`, for example) is not seen until the next call. Any other value is a startup error. |
| `BIFROST_MCP_LOG` | `off`, `error`, `warn`, `info`, `debug`, `trace` | `warn` | How much of the MCP transport's diagnostic log reaches stderr. Any other value is a startup error. |

The `bifrost` binary does not read `BIFROST_WORKSPACE_ROOT`. The packaged
agent-plugin launcher reads it and passes it to Bifrost as `--root`. For the
environment variables that affect analysis and caching in every mode, see
[Environment Variables](/reference/environment/).

### Request budget and limits

Analyzer-backed MCP calls do not wait for initial workspace preparation.
While preparation runs, synchronous calls (including `search_symbols` and
`run_policy`) return `isError: true` with no `structuredContent` and
`_meta["io.bifrost/incomplete"]` containing status `inconclusive`, completion
`{type: "inconclusive", reasons: ["workspace_not_ready"]}`, stage
`workspace_readiness`, the current `phase`, `partial: false`, and
`workspace_preparation: "continues"`. This is not a deadline expiry and does
not cancel the shared build. Check `get_active_workspace` or retry; named
workspace mode exposes only retry. A failed build reports its real error.

`get_active_workspace` also reports the full `retiring_workspaces` list, with
`root`, `generation`, and the teardown `phase` for every retained workspace.
Each service permits the installed session plus one replacement in flight.
A further activation returns `workspace_not_ready` at stage
`workspace_activation` without changing the active root or generation; retry
when retirement drains. Revocation is always permitted. Existing semantic warm
and build cancellation tokens are cancelled on retirement. Index and usage
warms retain their slot until they finish; cancellable teardown is tracked by
#13507.

The probe never waits for the connection, session, or lifecycle locks. An unbound
probe may await its own client roots reply, with no server guard held during
that round trip; it rechecks the binding after the reply and returns `busy` if
the binding changes during observation. On platforms where a queued writer
prevents a read attempt, or while the lifecycle lock is busy, it returns an
inconclusive tool result with reason `busy` and stage `workspace_activation`.
Retry the probe; writer preference depends on the platform. These activation
results include the full `retiring_workspaces` list in incomplete metadata.

`get_active_workspace` is a non-blocking readiness probe. `analyzer_ready`
means the analyzer has been installed. `workspace_build` reports `status`
(`running`, `completed`, or `failed`), `generation`, optional `phase`, and an
`error` on failure. Before installation, usage and semantic readiness are
false and the semantic overlay is pending. `activate_workspace` binds and
starts preparation, returning success without waiting. Re-activating the same
workspace after preparation failed starts a fresh generation; ordinary probes
retain failures, and activation never restarts a building or ready workspace. A cold `refresh` or
`update_paths` returns not-ready without applying the operation; retry it.
Once warm, both operations complete their publication fences before success.

This contract concerns initial analyzer construction only. Later snapshot
settling, usage catch-up, and semantic warm-up retain their correctness waits.
Durable Tasks return a handle immediately and their workers may wait for
initial preparation.

Bifrost picks one budget for each tool call when it accepts the call. The
budget covers readiness observation, the wait for an analyzer slot, and execution. Readiness observation does not wait for an unfinished build. The first matching row applies:

| Condition | Budget |
| --- | --- |
| `BIFROST_MCP_REQUEST_BUDGET_SECS` is set | That many seconds, except `list_policies` |
| Tool is `run_policy` | 240 seconds |
| Tool is `refresh`, `update_paths`, `update_to_revision`, `activate_workspace`, `get_active_workspace`, or `list_policies` | No budget |
| Any other call | 60 seconds |

`list_policies` bypasses the request budget, including a configured budget.

When the host deadline expires, the call returns a normal tool result with
`isError: true`, one text content line naming the stage and current phase, and
no `structuredContent`. Its `_meta["io.bifrost/incomplete"]` is:

```json
{
  "status": "inconclusive",
  "completion": {"type": "inconclusive", "reasons": ["deadline_exceeded"]},
  "stage": "analyzer_admission",
  "phase": "waiting for analyzer admission",
  "partial": false
}
```

The deadline stage is `workspace_readiness`, `analyzer_admission`, or
`execution`. Scheduling a readiness observation or installing a finished build
honors the same deadline and cancellation; an unfinished build instead returns
the immediate not-ready response above. Readiness deadlines include
`workspace_preparation: "continues"` and never cancel shared preparation.
A host deadline result reports no partial answer. Families that deliver their own partial before the
host deadline keep that result unchanged. A `run_policy` call asks its analyzer to stop early, by 5
seconds or a quarter of its budget, whichever is less. This lets it return the
canonical report with its termination state instead of a bare timeout.
`scan_usages_by_location` and `scan_usages_by_reference` use the same early
stop and return partial results with `incomplete_reason: "time_budget"`.

| Limit | Value |
| --- | --- |
| Concurrent analyzer executions | 4 |
| Calls waiting for an analyzer slot | 32; further calls are refused |
| Running MCP Tasks | 32; further task requests are refused |
| Server instructions and each tool description | 2,000 characters |
| Wait for a client's `roots/list` answer | 5 seconds |

`list_policies` never waits for an analyzer slot. In single-workspace mode,
the workspace tools (`refresh`, `update_paths`, `update_to_revision`, `activate_workspace`, `get_active_workspace`)
also skip the analyzer slot and run one at a time. In named-workspace mode,
`refresh`, `update_paths`, and `update_to_revision` wait for a slot like other tools.

### MCP Tasks

Bifrost supports the MCP Tasks extension, `io.modelcontextprotocol/tasks`, in
single-workspace mode. A named-workspace server does not advertise it. Only
`run_policy` can run as a task, and only when the client uses protocol version
`2026-07-28` and declares the tasks capability. Other calls run synchronously.
A task uses `BIFROST_MCP_TASK_TTL_MS` (default ten minutes) as its readiness,
admission, and execution deadline. Its advertised `ttlMs` adds one second of
grace for recording the final result. The final result stays readable for one
more advertised TTL period. If the workspace is still preparing when the readiness window ends, the task completes with the synchronous `workspace_not_ready` result; resubmit it. Expiry during admission or execution fails the task. The suggested poll interval is one
second. Tasks end when the process ends. See [Tasks](/mcp/#tasks) for the
protocol details.

### Published metadata

| Item | Value |
| --- | --- |
| Server name | `bifrost`, with the binary version in `serverInfo.version` |
| Build identity | `initialize` result `_meta["io.bifrost/build-identity"]`: the exact source identity of the binary, as printed by `bifrost --build-identity` |
| Capabilities | `tools`, `resources`, and the `io.modelcontextprotocol/tasks` extension (single-workspace mode only). Bifrost does not advertise `tools.listChanged`, because the tool list is fixed for the life of the process. |
| Instructions | Routing text for the selected toolsets. A named-workspace server adds a sentence that tells the agent to set `workspace`. |
| Resources | One resource: `bifrost://agent-guidance/agents.md` (`text/markdown`), the text shown on [Agent Instructions](/agents/) |
| Annotations | Every tool has `readOnlyHint: true`, except `refresh`, `update_paths`, `update_to_revision`, and `activate_workspace`, which have `readOnlyHint: false`. Every tool has `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false`. |
| Output schemas | JSON Schema 2020-12 `outputSchema` for `query_code`, `query_code_diagnostics`, `search_symbols`, `get_definitions_by_location`, `get_symbol_locations`, `get_symbol_ancestors`, `get_active_workspace`, `update_paths`, `update_to_revision`, `list_function_sources`, `analyze_diff`, `score_diff`, `blast_radius`, `cyclomatic_complexity`, `missing_tests`, `list_policies`, `report_test_assertion_smells`, `report_structural_clone_smells`, `compute_cyclomatic_complexity`, and `compute_cognitive_complexity`. Other tools return `structuredContent` without a published schema. |
| Cache hints (`2026-07-28` clients) | `tools/list` is `private` for five minutes. The agent-guidance resource is `public` for one hour. Tool results are not cacheable. |

## Result conventions

Every tool result has a `structuredContent` JSON object and a text content
block. The text block is a rendered preview for the model. Read
`structuredContent` when a program consumes the result. A failed call returns
a JSON-RPC error or a result with `isError: true`, and the message says what
failed. Invalid arguments use JSON-RPC code `-32602`. A call to an unbound
server fails with a message that explains how to bind a workspace.

- Paths in arguments can be project-relative or absolute inside the active
  workspace. An absolute path outside the workspace is an error.
- A path selector names a file, a directory (every file beneath it), or a
  glob.
- Lines and columns are 1-based. Columns count Unicode code points. End
  positions are exclusive.
- `path#symbol` names the declaration `symbol` in the file `path`. See
  [File names and path#symbol selectors](/mcp/#file-names-and-pathsymbol-selectors).
- Before you claim "all" or "none" from a result, read the completeness fields
  listed for each tool. [Agent Result Safety](/agent-result-safety/) explains
  the safe wording for each state.

## Named-workspace mode

With `--workspace NAME=PATH`, every tool except `list_policies` has one more
required argument:

| Argument | Type | Required | Meaning |
| --- | --- | --- | --- |
| `workspace` | string, one of the configured names | Yes | The named workspace that contains the code for this call. |

`activate_workspace` and `get_active_workspace` are not advertised in this
mode.

## symbol toolset

With line numbers on (the default), the toolset has nine tools:
`search_symbols`, `get_symbol_sources`, `get_summaries`,
`scan_usages_by_location`, `get_declarations_by_location`,
`get_definitions_by_location`, `get_type_by_location`, `rename_symbol`, and
`usage_graph`.

With `--no-line-numbers`, it has seven tools. `scan_usages_by_reference` and
`get_definitions_by_reference` replace `scan_usages_by_location`,
`get_declarations_by_location`, `get_definitions_by_location`, and
`get_type_by_location`. No declaration-by-reference or type-by-reference tool
exists.

### search_symbols

Find declarations (classes, functions, methods, fields, modules, macros) by
name.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `patterns` | array of strings | Yes | - | Up to 64 items; 4,096 bytes each; 65,536 bytes in total | Case-insensitive regular expressions matched against symbol names. A pattern with `*` or `?` that is not a valid regular expression, such as `*Name*`, is matched as a glob. |
| `include_tests` | boolean | No | `false` | - | Include test symbols. A symbol counts as a test when it is a test declaration or lives under a test-tree path. |
| `limit` | integer | No | `20` | 1 or more | Maximum number of matching symbols to return. |

Output: `patterns`, `files` (one entry per file with `path`, `loc`, and
`classes`, `functions`, `fields`, `modules`, `macros`; each hit has `symbol`,
`signature`, `line`, `is_type_alias`), `total_files`, `model_symbols`,
`total_model_symbols`, and `note`.

Completeness: `truncated` is true when `limit` cut the result or a required
semantic-model read is still pending. Before the first overlay is published,
a search that reads models while packs activate is truncated and its note
identifies `SemanticModelsPending`. If a published overlay is retained while a new
activation runs, the answer uses the previous activation's overlay. Wait for
`get_active_workspace` to report `semantic_packs_ready: true` before relying
on the final selection. `too_many_matches` (`total_candidates`, `cap`) replaces results when a
pattern matches too many symbols to rank. `invalid_patterns` lists patterns
that are neither a valid regular expression nor a glob; they matched nothing.
`session_subset` appears only when the session covers a named subset of files.

### get_symbol_sources

Return the exact source of known symbols. A file path or glob returns a flat
outline of that file's top-level symbols.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `symbols` | array of strings | Yes | - | Up to 64 items; 4,096 bytes each; 65,536 bytes in total | Fully qualified or short symbol names, or project-relative file paths or globs. |

Output: `sources` (each with `label`, `path`, `start_line`, `end_line`,
`text`), `not_found`, and `ambiguous` (at most 25 candidates per name; the
note gives the true count).

Completeness: `complete` is false when a lookup was cancelled, an analyzer
read recorded incompleteness, a returned declaration lies inside a construct
its file's parse never closed, or a file's source could not be read.
`incomplete` lists each affected target with its `reason` and, when known, a
`detail`. The reasons are `cancelled`, `read_incomplete`,
`inside_unclosed_construct`, and `source_unavailable`. A file target whose
source cannot be read is listed with `source_unavailable` instead of in
`not_found`, and the other matched files are still returned. A glob that matches
more than 10 files is skipped and listed in `too_broad` (`target`, `matched`,
`cap`, `matched_kind`, `sample`, `note`). `ambiguous_paths` lists path inputs
that match more than one file.

### get_summaries

Summarize files, classes, and modules, or list the contents of a directory or
package.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `targets` | array of strings | Yes | - | - | Mixed targets. A directory lists its immediate child directories and Git-visible files. A language package or namespace lists its direct child packages and top-level types. A file, glob, class, or module returns ranged summaries. A real directory wins over a package with the same name. |

Output: `summaries`, `listings` (each with `target`, `kind` of `directory` or
`package`, `entries`, `total_entries`, `truncated`), `not_found`,
`ambiguous`, `degraded`, and `degradation`.

A target in the analyzer-owned namespace (see `get_file_contents`) is listed in
`not_found` with `analyzer_owned` set to its class, and with a note naming it,
instead of a "no symbol matched" note.

Completeness: the response has a 4,096-byte budget. When summaries exceed it,
Bifrost returns `compact_symbols` instead and sets `degraded: true` with
`degradation.reason: "response_budget_exceeded"`. A listing that exceeds it
keeps `total_entries` and sets `truncated: true`. A glob that matches more
than 20 files is skipped and listed in `too_broad`. A `compact_symbols` outline
carries the same `complete` and `incomplete_reason` as the result it replaces.

### scan_usages_by_location

Find references, call sites, callers, and related tests for declarations
selected by position. Line-number mode only.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `targets` | array of objects | Yes | - | 1 or more | Declarations to scan. |
| `targets[].path` | string | Yes | - | Not empty | Project-relative file that contains the declaration. |
| `targets[].line` | integer | Yes | - | 1 or more | Line that contains the declaration name. |
| `targets[].column` | integer | No | - | 1 or more | Column inside the declaration name. |
| `targets[].symbol` | string | No | - | Not empty | Exact declaration selector, for overlapping declarations. Use the selector that `search_symbols` returned. |
| `include_tests` | boolean | No | `false` | - | Include call sites in test files. |
| `include_same_owner` | boolean | No | `false` | - | List same-owner sites (self or this receiver, own-type static calls) in `same_owner_files`. When false, they are only counted in `same_owner_sites`. |
| `paths` | array of strings | No | - | - | Files, directories, or globs that limit where Bifrost searches. |

Output: `results` (one entry per target), `scope` (`include_tests`,
`whole_workspace`, `paths`, `unmatched_paths`, `session_subset`), and
`summary` (`requested`, `resolved`, `total_hits`, `partial`, and a count for
each status). Each result has `status`, `symbol`, `fq_name`,
`definition_path`, `definition_line`, `total_hits`, `unproven_hits`, `files`
(proven hits), `unproven_files`, `same_owner_sites`, and `rendering`. An
unproven hit can carry `reason_kind`, which names why it is not proven; for
example, `unknown_activation` marks a Rust site whose `cfg` cannot be decided
for the selected configuration. Sites whose `cfg` is proven inactive are not
reported. `dynamic_dispatch` marks a Go site that uses an interface method the
target implements: the site may run the target or another implementation.

`status` is one of:

| Status | Meaning |
| --- | --- |
| `found` | At least one external usage site was found. |
| `verified_absent` | The scan completed with no caveats and found no usage. Only this status supports "no usages". |
| `no_external_usages` | No external usage, but same-owner sites exist. |
| `unverified_absent` | No usage was found, but the scan has caveats or stopped early. `absence_caveats` lists `unproven_matches`, `candidate_files_truncated`, `reference_only_siblings`, or `scan_incomplete`. |
| `not_found` | The location does not select a declaration. |
| `ambiguous` | The input matched more than one declaration. `candidates` lists them, or `too_many_candidates` (`total_candidates`, `cap`) gives the count. |
| `too_many_callsites` | More than 1,000 call sites; `total_callsites` and `limit` give the counts. |
| `failure` | The scan failed; `message` says why. |

Completeness: `complete: false` (omitted when true) and `incomplete_reason`
mark a result that stopped early. Reasons: `cancelled`, `time_budget`,
`candidate_files`, `source_bytes`, `source_unavailable`, `semantic_analysis`,
`callsites`, `response_budget`, `resolution_candidates`, `unmatched_paths`.
`summary.partial` is true when any result is incomplete. The response has an
8,192-byte budget. Results with more than 10 hits show line rows, and results
with more than 100 hits show per-file counts (`rendering`: `full`, `lines`,
`summary`).

### scan_usages_by_reference

The same scan as `scan_usages_by_location`, but selected by symbol name.
Reference mode (`--no-line-numbers`) only.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `symbols` | array of strings | Yes | - | 1 or more; each must contain a non-space character | Fully qualified names from `search_symbols` are preferred. A short name can resolve fuzzily or be ambiguous. |
| `include_tests` | boolean | No | `false` | - | Include call sites in test files. |
| `include_same_owner` | boolean | No | `false` | - | As for `scan_usages_by_location`. |
| `paths` | array of strings | No | - | - | As for `scan_usages_by_location`. |

Output and completeness fields are the same as for
`scan_usages_by_location`.

### get_declarations_by_location

Resolve reference sites to their declarations or contracts, such as a C++
prototype, an interface method, or a Rust trait item. Line-number mode only.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `references` | array of objects | Yes | - | Up to 100 | Reference sites. |
| `references[].path` | string | Yes | - | - | Project-relative file that contains the reference. |
| `references[].line` | integer | Yes | - | 1 or more | Line of the reference. |
| `references[].column` | integer | No | - | 1 or more | Column inside the reference token. |

Output: `results`, one per reference, each with `query`, `reference`
(`path`, `target`), `operation: "declaration"`, `status`, `declarations`
(each with `name`, `fqn`, `kind`, `language`, `signature`, `path`,
`start_line`, `start_column`, `end_line`, `end_column`), and `diagnostics`.

Completeness: read `status`. The values are the same as for
[get_definitions_by_location](#get_definitions_by_location), except that an
empty selection reports `no_declaration`. Declaration results have no
`complete` or `incomplete_reason` field.

### get_definitions_by_location

Resolve reference sites to definitions: concrete bodies or implementation
items. Line-number mode only. Arguments are the same as for
`get_declarations_by_location`.

Output: `results`, each with `query`, `reference`, `operation: "definition"`,
`status`, `definitions` (same fields as `declarations`, plus
`canonical_selector` and `occurrence_role` when known), `diagnostics`,
`complete`, and `incomplete_reason`.

`status` is one of `resolved`, `ambiguous`, `no_definition` (or
`no_declaration` for declarations), `not_found` (a diagnostic of kind
`path_not_found` for an absent file, or `path_analyzer_owned`, naming the
class, for a file in the analyzer-owned namespace), `invalid_location`,
`unsupported_language`, `unresolvable_import_boundary`, `unavailable`,
`incomplete`, `cancelled`, or `exceeded_budget`. Bifrost can add new
inconclusive values, so treat any value other than `resolved` as "no single
answer". Only `resolved` with `complete` absent or true supports a definite
target. `complete` is omitted when true. `incomplete_reason` is one
of `cancelled`, `time_budget`, `resolution_budget`, `analysis_failure`, `semantic_models_pending`,
`structure_unavailable`, or `navigation_targets`. A diagnostic can carry a
`claim` about indexing, with `subjects`, `role`, and a `kind`:
`external_boundary` (the subject is outside the indexed workspace),
`resolved_external` (the name resolved to an external declaration), or
`unindexed_owner` (the name may be declared by an owner the workspace does not
index).

### get_definitions_by_reference

Resolve references by copied source context instead of positions. Reference
mode (`--no-line-numbers`) only.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `references` | array of objects | Yes | - | - | Reference sites. |
| `references[].symbol` | string | Yes | - | - | Fully qualified symbol whose source contains the reference. |
| `references[].context` | string | Yes | - | - | Exact source text copied from around the reference. |
| `references[].target` | string | Yes | - | - | The single token to resolve inside `context`. For a qualified expression, use the member or name token. |

If the token occurs more than once in `context` and the occurrences resolve
differently, the result is `ambiguous`.

### get_type_by_location

Resolve expressions or identifiers to the workspace type definitions known for
them. Line-number mode only. Arguments are the same as for
`get_declarations_by_location` (up to 100 references, with a `path` to the
file that contains the expression or identifier).

Output: `results`, each with `query`, `reference`, `status`, `types` (each
with `fqn`, and `kind`, `language`, and `definitions` when known), and
`diagnostics`. `status` is one of `resolved`, `ambiguous`, `no_type`,
`not_found`, `invalid_location`, `unsupported_language`, `unavailable`,
`incomplete`, `cancelled`, or `exceeded_budget`. Only `resolved` gives a
definite type.

### rename_symbol

Return the edit set for renaming one symbol. It does not change files.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `path` | string | Yes | - | Not empty | Project-relative file that contains the declaration or a reference. |
| `line` | integer | Yes | - | 1 or more | Line of the identifier. |
| `column` | integer | Yes | - | 1 or more | Column inside the identifier. |
| `new_name` | string | Yes | - | 1 to 256 bytes | New identifier. It must be valid in the symbol's language. |

Output: `query`, `status`, `target` (`symbol`, `kind`, `path`), `old_name`,
`edits` (per file: `path` and `edits` with `start_line`, `start_column`,
`end_line`, `end_column`, `old_text`, `new_text`), and `diagnostics`.

`status` is `ok` when the edit set is safe to apply. Any other status rejects
the rename and returns no edits, and the diagnostic of the same kind says why.
Common values are `ambiguous`, `incomplete_analysis`, `invalid_location`,
`invalid_name`, `low_confidence`, `not_found`, `overlapping_edits`,
`read_failed`, `stale_location`, `too_many_callsites`, and `unsupported`. A
definition lookup that does not resolve passes its own status through, such
as `no_definition`, `cancelled`, or `exceeded_budget`. The set is open: treat
any value other than `ok` as a refusal. Scala backtick identifiers are refused
as `unsupported` pending backtick equivalence support (#18786). Kotlin
backtick identifiers are likewise refused pending support (#18829).

### usage_graph

Build a caller-to-callee reference graph.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `paths` | array of strings | No | The whole workspace is rooted | - | Files, directories, or globs whose declarations are graph roots. |
| `depth` | integer | No | `1` | 1 or more | Outbound hops expanded from the roots. Without `paths`, depth 1 is the complete workspace graph. |
| `include_tests` | boolean | No | `false` | - | Include references in test files. |

Output: `nodes` (`id`, `fqn`, `kind`, `language`, `path`, `start_line`),
`edges` (`from`, `from_id`, `to`, `to_id`, `language`, `weight`, and `sites`
with one `{path, line}` per reference), and `session_subset` when relevant.

`withheld_references` lists possible references whose edges were not drawn.
Each row includes a nonempty `reasons` list of `{code, message}` entries.
Codes are `forward_resolution_incomplete`, `forward_admission_incomplete`,
`forward_metadata_incomplete`, and `axis_unsupported`. They share labels with
`EdgeIncompleteReason`; graph-level forward incompleteness is reported under
`selected_reference_graph_incomplete`, so a row code often does not appear in
`incomplete_reasons`. Rows merge at line granularity, so two sites on the same
line can share a reason list. `withheld_references_complete` is true when every
withheld reference the analyzed sources produced could be named. It covers only
the sources the graph analyzed: files that were skipped or refused add no rows.
The two flags are independent: a site cap can clear
`withheld_references_complete` while `complete` stays true, and a refused file
can clear `complete` while `withheld_references_complete` stays true. An empty
list is evidence of absence only when both are true.

Selected configurations: when the workspace has Go files,
`build_configurations` lists the Go build configuration that the analysis
selected (`language`, `goos`, `goarch`, `cgo_enabled`, `tags`). When the
workspace has C# files, `csharp_compilations` lists each selected C#
compilation: `project_path` (null for files that no project owns),
`configuration`, `target_framework` (null when no restore recorded one),
`defined_symbols`, `closed`, and `open_reason` when the symbol set is open.
Each list is omitted when it is empty.

`paths` chooses declaration roots, and `depth` expands outbound
caller-to-callee hops from those roots. The graph still resolves referenced
files as needed, so a narrow path or depth does not make resolution cost
proportional to a changed line range. `usage_graph` is not an inbound fan-in
query; use `scan_usages_by_location` for caller questions.

Roots and nodes are non-synthetic class and callable declarations, plus a
Java module descriptor's file scope. Fields and other declarations are not
graph nodes, so references to them never appear as edges and `complete` makes
no claim about them. Use `scan_usages_by_location` for a field. Unless
`include_tests` is true, test files supply no outgoing references, and a test
file selected by `paths` supplies no roots; without `paths`, test-file
declarations can still appear as nodes. Check `incomplete_reasons` and
`file_notes` for files the graph left out.

Scope: optional `scope_obligations` lists `{code, message}` assumptions relative
to which the graph is complete. These are not incompleteness reasons. Python
reports selected-environment openness, dynamic receiver mutation, and unplaced
source paths here while retaining their authored declarations and references.

Completeness: `complete` is false when any part of the graph is missing.
`incomplete_reasons` lists each gap as `{code, message}`, including
`unmatched_paths` for a selector that matched nothing, and
`csharp_selected_configuration_unavailable` when the workspace has C# files
but their selected configurations cannot be read. `truncated_symbols`
lists symbols with more than 1,000 call sites (`fqn`, `total_callsites`,
`limit`); their inbound edges are omitted.

## workspace toolset

| Tool | Arguments | Output |
| --- | --- | --- |
| `refresh` | None | `analyzed_files`, `declarations`, `languages`. Returns not-ready without executing during initial preparation; retry it. When ready, rebuilds the code index from scratch. Normal calls already apply file changes that the watcher detects. |
| `update_paths` | `paths` (required array of nonempty strings): workspace-relative changed files or directories, including created and deleted paths and ignore files. A directory name triggers a full refresh, including analyzer-owned ignored configuration inputs. An empty array names no edits. | `applied_paths`: sorted, deduplicated, normalized workspace-relative names the fence applied, which are the requested names plus concrete watcher-delivered names combined into the same update. A directory stays one name and is never expanded, and deleted names are kept. The list is an at-least set of applied scopes, not parsed coverage, and is empty when neither the request nor the applied watcher delta supplies a path scope. Computing it reads no analyzer state. Returns not-ready without executing during initial preparation; retry it. Success fences **at least these paths** before subsequent requests; the array never declares that only these paths changed. **List every changed path**: with the file watcher off (`BIFROST_MCP_FILE_WATCHER=off`, manual update mode) nothing else detects an omitted edit to a file's content, so an incomplete list gives stale answers. In that mode any `update_paths` call, including an empty one, also re-lists the workspace and diffs it against the previous listing, and between calls answers are for the listing as of the last call: a file created or deleted since then is not seen until the next call, and a `run_policy` that needs a build manifest the listing names but the disk no longer holds refuses its JVM answers with a reason that asks for `update_paths`. **Git-backed callers should use `update_to_revision` instead** so Bifrost derives the exact diff from Git. With the watcher on, watcher delivery and receipt validation also pick up changes the array omits. Ignore edits rebuild membership through the listing's recorded inputs. Background analysis readiness is reported by normal query tools. If retained ignore state failed, is unavailable, or has an unconfirmed input receipt, the call returns an error directing the client to `refresh` for a full rebuild. No path-count or byte cap is imposed by this tool. |
| `update_to_revision` | `to` (required 40-character lowercase hexadecimal Git commit SHA); `worktree` (optional boolean, default `false`) | `ok`, `revision`, `previous_revision`, `worktree`, `dirty_paths`, `changed_paths`. Moves a Git-backed workspace analyzer to the checked-out commit `to` by diffing the previously published commit's tree against `to` and revalidating analyzer-owned configuration inputs, transformed-path visible bytes, and tracked symlink targets. Returns not-ready during initial preparation. Refuses with `isError: true` and typed `_meta["io.bifrost/incomplete"]` (`completion.reasons` and `retryable`) without changing the published snapshot when the checkout cannot be certified cleanly (`worktree_dirty`, `head_mismatch`, `recorded_revision_unknown`, `revision_not_found`, `configuration_changed`, `submodule_present`, `selective_checkout`, `status_unknown`, `dirty_set_too_large`, `update_not_certified`, `worktree_changed`, `git_error`). Note: Git status and stat checks cannot detect a concurrent in-place edit that restores identical size, mtime, ctime, and inode within the filesystem timestamp tick. |
| `activate_workspace` | `workspace_path` (string, required): absolute path | Same fields as `get_active_workspace`. Binds and starts preparation without waiting. Switches the active root, normalized to the enclosing Git root when one exists. It cannot bind a server that has no workspace yet; start the server with `--root` or let the client supply roots. Unavailable when client roots or Codex sandbox metadata control the workspace. |
| `get_active_workspace` | None | `analyzer_ready`; `workspace_build` (`status`, `generation`, optional `phase` and `error`); `workspace_path`; `retiring_workspaces` (`root`, `generation`, `phase`); `usage_index_ready` (false while background usage analysis is catching up, so usage tools would wait); `semantic_packs_ready` (false while semantic packs are still resolving); `session_subset` when the session covers a named subset of files. |

If an ignore-input receipt is unconfirmed only because a recorded file or
directory timestamp is too recent, `update_paths` waits once for the two-second
filesystem timestamp window plus a 100 ms margin during a read-only preflight.
It checks again, then publishes one update with a freshly acquired listing and
receipt. File fences stat retained inputs and ancestor candidates. Directory fences and
queued full refreshes also discover candidates under the applicable Git ignore
rules, pruning ignored subtrees while retaining tracked descendants. The
preflight does not change the snapshot or dependency proofs.
A second refusal, another cause,
or a future timestamp requiring a longer wait still returns an error. Set
`BIFROST_MCP_LOG=info` to see the fence's actual `waited_ms` in stderr diagnostics.

## diff toolset

The five endpoint comparison tools take the same endpoint arguments:

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `base` | string | No | See below | Not empty | Commit-ish or tree-ish before the change. |
| `target` | string | No | Live working tree | Not empty | Commit-ish or tree-ish after the change. A tree-only target needs an explicit `base`. |

With neither endpoint, Bifrost compares the merge base of `HEAD` and the
default branch (from `refs/remotes/origin/HEAD`, or `HEAD` when that is
missing) with the live working tree. With only a commit `target`, `base` is
its first parent; a root commit has none, so that call fails. When a spelling
can be a commit or a tree, Bifrost uses the commit. When both endpoints are
commits or trees, the live working tree, index, and `.gitattributes` are not
read. Every output has `endpoints` with `base` and `target` as full commit
hashes, `tree:<oid>`, or `worktree` for the live working tree.

### list_function_sources

Inventory callable declaration ranges from the current indexed workspace.
This tool takes workspace selectors instead of Git comparison endpoints:

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `paths` | string array | No | All files | Exact workspace-relative files to inventory. An empty array selects none. |
| `include_tests` | boolean | No | `true` | Include callable ranges in test regions or test-like paths. |

The structured-only response has `records` and `summary`. Every record contains
`declaration_id`, `site_id`, `fq_name`, `name`, `kind`, `signature`, `language`,
`rel_path`, `blob_oid`, `start_line`, `end_line`, `start_byte`, `end_byte`,
`is_test`, and `source`. The raw indexed file bytes determine `blob_oid` using
Git's blob hash. Coordinates refer to the declaration range before attached
comments: lines are one-based, and bytes are zero-based with an exclusive end.
`source` preserves indexed text and includes attached leading comments. There
is one record per range; overloads and multiple declaration sites remain separate.
`body_normalized_token_count` estimates callable body size from syntax tokens.
It excludes the signature, outer block delimiters, comments, whitespace-only
leaves, comma and semicolon tokens, and optional leading TypeScript union and
intersection operators. Plain literals count once. For interpolated strings,
the count includes embedded syntax and ignores surrounding text and quotes.
Nested functions contribute to the enclosing body. Changes to syntax such as
adding grouping parentheses can change the count. Counts are approximate across
languages. The value is null for bodyless declarations, syntax recovery and
unsupported languages. Currently Go, Python, JavaScript, TypeScript, Java, Kotlin, Scala, Rust, C, C++ and C# are supported.
`summary.file_count` counts files contributing records, `record_count` counts
records, and `skipped_files` lists `rel_path` and `reason` when indexed source
or blob identity is unavailable.

The inventory follows the analyzer's callable declarations. Rust block-local
functions currently have native analysis facts but no declaration projection,
so they are included within their enclosing function's source rather than
returned as separate records.

For Rust, `fq_name` and `is_test` come from a walk of each Cargo target's
module tree over indexed source, so the inventory answers without preparing
Rust resolution. A file whose mount the walk cannot decide has no records and
is reported incomplete: an undecided `cfg`, a module with two candidate files,
or a file mounted by `#[path]` or `include!` from a file no Cargo target
compiles. `is_test` is null when the walk cannot decide whether a file is test
code.

### analyze_diff

Report the semantic effects of a diff.

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `base`, `target` | string | No | See above | Endpoints. |
| `include_tests` | boolean | No | `true` | Include symbols and call edges from test files. |
| `call_edges` | `changed_lines`, `changed_files`, or `omit` | No | `changed_lines` | Select changed reference start-line call facts, retain the full changed-file inventory, or omit call-edge analysis. |

Output: `file_changes` (`path`, `status`, `insertions`, `deletions`,
`is_binary`, `is_parseable`, `is_test`), `patch_symbols` (`edited`,
`introduced`, `deleted`, `moved`, `signature_changes`), `dependency_symbols`,
`import_changes`, `large_callsite_symbols`, and
`unattributed_call_edge_changes`. Every symbol has `is_test`. Edited and moved
records carry `added_calls` and `removed_calls`; introduced records carry
`calls`; deleted records carry `called`.

Call facts are selected by reference start-line inventory when `call_edges` is
`changed_lines`; they are not whole-function or whole-caller relationship
changes. Unchanged sites and import-only rebinding outside the selected lines
are intentionally omitted. A selected-line addition requires a complete base
scope, and a selected-line removal requires a complete target scope; a
directional delta without that opposite-side completeness is not precise.
`changed_files` retains the incumbent full-file call inventory and may return
best-effort deltas when `call_analysis` is incomplete. `omit` leaves all
call-edge arrays present and empty, while `import_changes` remains available.
The response always includes
`call_analysis` with `scope`, `status` (`complete`, `incomplete`, or `omitted`),
and optional `base`/`target` endpoint records containing `complete` and
`incomplete_reasons` (`code` and `message`). In `changed_lines` scope, gaps at
individual reference sites are grouped per file and status, with the exact site
count and at most ten sample lines. Completeness is relative to the
requested scope; an omitted site outside `changed_lines` is not an analysis
failure. `base` and `target` are absent when the requested scope is `omit`.

Language coverage remains part of completeness. For example, Python currently
reports `forward_reference_incomplete` with an uncovered `PatternPosition`
role. Empty selected deltas under that result do not prove that calls were
unchanged. Check the endpoint reasons before using a negative result.

For Go, `changed_lines` resolves each selected call against every Go file of the
endpoint, not only the changed files. Each endpoint is complete when every
selected call names a proven target: a function, a concrete or promoted method,
a generic function, a built-in, a type conversion, or a function literal called
in place. The endpoint is incomplete, and lists the affected lines, when a
selected call is one of these:

- A call into the standard library or a third-party module that no installed
  semantic pack models. Both endpoints use the installed packs. While a pack is
  still being installed, the reason `semantic_models_pending` says so.
  `analyze_diff` does not read the catalog that the legacy
  `BIFROST_SEMANTIC_PACK_CATALOG` selects: with it set, Go endpoints use no pack
  and are incomplete with the reason `semantic_models_unavailable`.
- A call through a variable, field, parameter, or other computed function value.
- An interface method call, whose receiver decides the target at run time.
- A call into a package that more than one directory provides.

A committed endpoint does not follow a directory symbolic link, so a package
that is reached only through one is not resolved there. No Go endpoint is
complete when the server cannot run `go`, which selects the files of a build.

In a diff that changes Go and another language, the calls of Go and the calls of
the other languages are compared separately. A gap in one of the two withholds
none of the other's changes, but `status` is `incomplete` for the whole diff.

These answers need two commits. When the target is the working tree and the diff
adds or edits a Go line, each endpoint with a changed Go line is incomplete and
no Go call change is reported. Commit the change and pass that commit as
`target`.

The selected scope compares exact declaration IDs. It reports
`ambiguous_diff_attribution` when the patch-symbol name group cannot represent
distinct declarations, and `unknown_declaration_correspondence` when a moved
record supplies only a candidate correspondence. Similar bodies and Git rename
buckets do not prove that two exact endpoints are the same declaration.
Affected attribution is omitted with incomplete endpoint metadata.

Selection bounds reference target resolution, while endpoint parsing,
occurrence classification, and dependency materialization still read whole
files. `omit` uses the lighter symbol-image path and skips call resolution.

For `score_diff`, `blast_radius`, and `missing_tests` with a worktree target,
the tools refuse if the selected source differs from the analyzer. The refusal
names affected paths; call `update_paths` and retry. Configuration inputs and files
outside the patch are not covered by this check.

### blast_radius

Suggest test files reached through the file-dependency graph from changed
files.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `base`, `target` | string | No | See above | - | Endpoints. |
| `max_scopes` | integer | No | `100` | 1 to 1000 | Maximum file or directory scopes to return. Above this, Bifrost groups reached files into directory scopes. |

Output: `changed_callables` (`before`, `after`, `changes` with `edited`,
`introduced`, `deleted`, `moved`, `signature_changed`; each symbol has
`in_test_context`), `test_scopes` (`path`, `kind` of `file` or `directory`,
`reached_file_count`, `covered_analyzable_file_count`, minimum and maximum
dependency distance, `sample_reached_files`), and `analysis`.

Completeness, in `analysis` (which also has `mode: "file_imports"`):
`graph_completion` (`complete` or `incomplete`);
`incomplete_reasons` (`target_graph_cancelled`, `base_graph_cancelled`,
`compilation_scope_unresolved`, `unresolved_changed_paths`,
`unresolved_base_paths`); `paths_outside_file_graph` (changed paths the graph
cannot model, such as build or data files); `unresolved_changed_paths`;
`base_recovery` (`not_needed`, `complete`, `cancelled`);
`reached_test_file_count` (exact, even when scopes are grouped);
`analyzer_changed_test_paths`; and `unavailable_removed_test_count`. Zero
reached tests is not proof that no test applies when
`paths_outside_file_graph` is not empty.

### cyclomatic_complexity

Compare cyclomatic complexity of functions that the diff introduces or edits.

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `base`, `target` | string | No | See above | Endpoints. |
| `include_tests` | boolean | No | `false` | Include functions in test code. |

Output: `summary` (`introduced`, `edited`, `increased`, `decreased`,
`unchanged`), `functions` (`change` of `introduced` or `edited`, `before`,
`after` with `complexity`, and `delta`), and `analysis`
(`paths_outside_analysis`, `unresolved_changed_paths`). Deleted functions and
pure moves are omitted.

### missing_tests

Find introduced or changed production functions with no structured call path
from test code.

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `base`, `target` | string | No | See above | Endpoints. |

Output: `missing_functions` (searches that finished with no path from tests),
`indeterminate_functions` (searches that did not finish; each has
`incomplete_reasons`), and `analysis` (`mode`, `file_graph_completion`,
`exact_usage_completion`, `candidate_function_count`,
`reached_function_count`, `missing_function_count`,
`indeterminate_function_count`, `paths_outside_file_graph`,
`unresolved_changed_paths`, `incomplete_reasons`).

Incomplete reasons: `target_graph_cancelled`, `compilation_scope_unresolved`,
`unresolved_changed_path`, `changed_function_unresolved`, `usage_cancelled`,
`usage_time_budget`, `usage_candidate_files`, `usage_source_bytes`,
`usage_callsites`, `usage_response_budget`, `usage_resolution_candidates`,
`usage_target_not_found`, `usage_target_ambiguous`, `usage_analysis_failure`,
`usage_analysis_incomplete`, `unproven_references`,
`usage_site_without_enclosing_declaration`, `unresolved_changed_target`,
`open_binding_frontier`, `unsupported_binding_boundary`,
`unproven_binding_edge`, `reference_graph_cancelled`,
`reference_graph_stale`. Only `missing_functions` supports "no test reaches
this function", and only as static evidence, not runtime coverage.

### score_diff

Return raw maintenance-cost features for a diff, with no weights and no single
score.

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `base`, `target` | string | No | See above | Endpoints. |

Output: `geometry` (symbol and file counts, insertions, deletions,
`edit_clusters`, mean and maximum directory distance), `coordination`
(external caller sites per signature change, added and removed call weight,
`unattributed_call_edge_changes`, `dispatch_extensible_edited_symbols`),
`verification` (`changed_production_symbols`,
`without_direct_test_reference`, `untested_fraction`, `unresolved_symbols`),
`baseline` (cognitive complexity before, after, delta, and maximum after), and
`excluded` (binary and unparseable files). `verification.unresolved_symbols`
lists symbols whose reference scan did not finish. Test symbols and edges are
always included. The first call builds an analyzer for the whole target
revision. Its internal call-edge facts retain the full changed-file semantics
used by the maintenance features; incomplete full-file features remain
best-effort rather than being blanket-suppressed, and an incomplete call graph
on either endpoint adds an `incomplete` entry, since an edge missing from that
graph can read as an added or removed call.

## extended toolset

### query_code

Run a structural query written as canonical JSON `CodeQuery`, or a saved
`.rql` or `.json` file.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `query_file` | string | No | - | File up to 64 KiB | Workspace-relative `.rql` or `.json` file. When present, no other argument is allowed. |
| `schema_version` | string | No | `"1"` | `"1"` only | Query schema version. |
| `match`, `occurrences`, `scopes`, `bindings`, `paths` | object | One seed or one set operation is required | - | - | Query seed. Exactly one seed kind, or one of `union`, `intersect`, `except`. |
| `union`, `intersect`, `except` | array of query plans | See above | - | 2 to 16 branches | Combine typed branches. |
| `inside`, `inside_decl`, `not_inside` | object | No | - | - | Containment constraints on `match`. |
| `languages` | array of strings | No | All | Up to 32 | Language filter. |
| `where` | array of globs, or array of glob groups | No | Whole workspace | Up to 128 entries; 1,024 bytes per glob | Path scope. A flat list is OR; a list of lists is AND between groups and OR within a group. An entry with no glob syntax is a path prefix that selects the path and every path under it; a trailing `/` is ignored. |
| `steps` | array of step objects | No | - | Up to 16 | Typed transformations. |
| `limit` | integer | No | `100` | 1 to 1000 | Maximum terminal results after deduplication. |
| `result_detail` | `compact` or `full` | No | `compact` | - | `full` adds match IDs, column ranges, decorator ranges, capture ranges, and per-row provenance in structuredContent. Compact omits provenance but retains `provenance_truncated` when true. |
| `execution_mode` | `results`, `explain`, `profile` | No | `results` | - | Return results, explain the plan without running it, or run it with an operator profile. |

The full vocabulary of seeds, patterns, kinds, roles, and steps is on
[CodeQuery Reference](/reference/code-query/). The `steps` description in
`tools/list` also lists every step this build accepts. MCP does not accept
inline RQL text.

Output: `results` (each with `result_type`, `path`, `start_line`, `end_line`,
`kind`, `language`, and other fields for the result type), `truncated`, and the
first page of `diagnostics` (`code`, `impact`, `language`, `message`), up to
15 records. `diagnostic_summary` groups the full normalized inventory by
typed cause, incompleteness, impact, query step, branch, and scope, with exact
counts; scope is null when the producer does not know it. It shows at most 100
groups, ordered by count descending and then by group key.
`diagnostic_summary_groups` reports the exact `total` and `omitted` group
counts. `diagnostic_groups` describes consecutive runs of records on this
page: each entry carries the group key and the page-local `start` and `len`.
The runs cover every record and let a client reconstruct omitted group counts
across all pages, including groups that span pages.
`diagnostic_inventory` reports `status` (`more` or `complete`) and
`total_records`. `diagnostic_page` gives `next_cursor`, `remaining`, and
`unavailable_reason`; a null cursor means no next page is available.
`answer_completion` describes the whole query answer, including diagnostics
on later pages. `truncated` retains its result-row meaning. Compaction changes
only the rendered text block: `structuredContent`, including every diagnostic
record and every inventory field, is unchanged. In that text, the diagnostics
rendered on that page whose messages share at least 512 bytes of leading and
trailing text in common print the shared prefix and suffix once, then one
framed block per diagnostic carrying its own distinct text, so no reason or
site is dropped. Each block states its label and its own length in UTF-8 bytes
and ends with a newline, so a reader takes the block by that byte count rather
than by looking for the next label, even when a block holds newlines or text
shaped like another block. For a diagnostic in such a factored group, shared
prefix + that diagnostic's block text + shared suffix rebuilds the whole
message byte for byte; a diagnostic that is not factored keeps its plain
line. Grouping covers only the diagnostics rendered on that page; a later
page returns its diagnostic records as structured JSON, so a page never
factors a diagnostic it does not show. The `profile` result
has the same paging fields; `explain` is planning-only and has no diagnostic
inventory.
MCP profile envelopes use format `bifrost_code_query_profile/v3`; the CLI profile
remains `bifrost_code_query_profile/v2`. See
[Explain and Profile CodeQuery](/code-query-explain-profile/) for the other
execution modes.

### query_code_diagnostics

Retrieve the next page of a frozen `query_code` diagnostic inventory without
rerunning the query. On named-workspace servers, pass the same `workspace`
argument used for the query on every continuation call.

| Argument | Type | Required | Meaning |
| --- | --- | --- | --- |
| `cursor` | string | Yes | `diagnostic_page.next_cursor` from the query or a previous page. |
| `workspace` | string | Named-workspace servers | The same configured workspace name used for the query. |

Output: `diagnostics` and `diagnostic_groups` runs for this page,
`diagnostic_inventory`, `diagnostic_page`, and the same `answer_completion`
as the original answer. Continuation pages do not repeat the summary and have
no `results` field. A complete final page has a null `next_cursor` and zero
`remaining`.

Cursors belong to the connection and workspace generation that produced them
and die when the session closes or the server restarts. Eviction under the
shared retention budget makes a cursor stale. Invalid calls report a typed
`error.data.reason`: `malformed_cursor`, `forged_cursor`,
`cross_session_cursor`, `stale_cursor`, or `revoked_cursor` when workspace
authorization or generation changed. If the initial inventory cannot be
retained, its status is still `more` with exact counts and no cursor;
`unavailable_reason` is `inventory_exceeds_registry_budget` or
`retention_budget_refused`. The remaining records cannot be retrieved in that
case.

### list_policies

Return the built-in policy catalog. It takes no arguments and does not build
an analyzer.

Output: `schema_version` and `packs`. Each pack has `id`, `name`, `version`,
`description`, `schema_version`, and `policies`. Each policy has `id`,
`path`, `category`, `activation` (`default` or `opt-in`),
`supported_languages`, `required_capabilities`, `authored_hash`,
`resolved_semantic_hash`, `severity_rationale`, and `remediation`.
`bifrost --list-policies` prints the same catalog. See
[Policies Reference](/reference/policies/).

### run_policy

Evaluate built-in policies and workspace `.rqlp` files against the active
workspace snapshot.

| Argument | Type | Required | Default | Bounds | CLI flag | Meaning |
| --- | --- | --- | --- | --- | --- | --- |
| `policy_packs` | array of strings | One selector or `policy_files` is required | - | 1 to 1,024 items; 256 bytes each; no duplicates | `--policy-pack` | Built-in pack IDs. |
| `policy_categories` | array of strings | As above | - | As above | `--policy-category` | Built-in categories. |
| `policy_ids` | array of strings | As above | - | As above | `--policy-id` | Built-in policy IDs. The only way to select an opt-in policy. |
| `policy_files` | array of strings | As above | - | 1 to 1,024 items; 1,024 bytes each; no duplicates | `--policy-file` | Workspace-relative `.rqlp` files, evaluated in the same batch. |
| `sources` | array of strings | No | Whole workspace | No count limit | `--sources` (repeatable) | Files, directories, or globs selecting a scoped workspace, using the CLI's path normalization. Paths outside the workspace are refused. |
| `selected_roots` | array of strings | No | Whole workspace (absent differs from `[]`) | Workspace-relative file paths; 1 to 1,024 bytes each | - | Selects files on the active resident workspace. A run reports file-anchored findings only when their primary path is selected. Omitting the field reports whole-workspace results. An empty array selects no file anchors. Cannot be combined with `sources`, `diff_base`, or `diff_scoped`. Per-run streaming is unavailable for these requests. Read the final response for the complete report. |
| `inline_suppression_prefix` | string | No | `bifrost` | 1 to 32 ASCII letters, digits, underscores or hyphens | `--inline-suppression-prefix` | Prefix before `: ignore` in inline suppression comments. |
| `evaluation_date` | string `YYYY-MM-DD` | Yes | - | - | `--evaluation-date` | UTC date for suppression expiry. |
| `fail_on` | `never`, `finding`, `note`, `warning`, `error` | No | `warning` | - | `--fail-on` | Finding threshold for `status`. `finding` includes unrated findings. |
| `suppression_file` | string | No | `.bifrost/suppressions.json`, `.bifrost/suppressions.private.json`, and `.bifrost/suppressions.local.json`, read in that order | 1 to 1,024 bytes | `--suppressions-file` | Accepted-finding file. When set, it replaces all three default files. |
| `baseline_file` | string | No | `.bifrost/baseline.json` | 1 to 1,024 bytes | `--baseline-file` | Bulk-acceptance baseline file. |
| `scope_file` | string | No | `.bifrost/policy-scope.json` | 1 to 1,024 bytes | `--scope-file` | Directory-scope file. |
| `diff_base` | string | No | - | 1 to 256 bytes | `--diff-base` | Git revision. Bifrost also evaluates that revision, labels each finding new or persisting, and only new findings count toward `fail_on`. |
| `incremental` | boolean | No | `true` | - | `--no-incremental` sets false | Reuse verified policy units from the analyzer cache. Findings and status are the same either way. |
| `policy_cost_hints` | object | No | Empty | At most 1,024 entries; non-empty keys, non-negative integer milliseconds | `--policy-cost-hints <path>` (JSON file) | Parallel batches start unknown policies first, then hinted policies from longest to shortest; hints never change the report. |
| `policy_deadlines_ms` | object | No | Empty | At most 1,024 entries; non-empty keys, integer milliseconds of at least 1 | `--policy-deadlines-ms <path>` (JSON file) | The most time the call may spend on each listed policy: preparing it and evaluating it, not counting time it waits for a worker. A policy that reaches its limit ends `inconclusive` with reason `rule_deadline_exceeded`, the exit status is 2, and `execution.timed_out_policy_ids` lists it; the other policies continue. The request budget still bounds the whole call. |
| `stream_runs` | boolean | No | `false` | Needs a `progressToken` | - | Send each policy's run when that policy finishes, before the result, as a `notifications/progress` whose `_meta["io.bifrost/policy-run"]` is `{policy_id, progress, run}`. `progress` is `completed`, `interrupted`, `timed_out` or `pending`. A streamed run is not yet reviewed: suppressions, the scope file, the baseline and the `diff_base` classification appear only in the final report, which stays authoritative. Delivery is best effort. A call run as an MCP task streams nothing. |
| `include_stage_timings` | boolean | No | `false` | - | `--policy-timings` (CLI reports per-policy time instead) | Add a `stage_timings` field with wall-clock time per stage. |

Source selections use the same isolated workspace projection as the CLI; they
never filter an already computed whole-workspace report. The stdio transport
has no finite request-size limit, and `sources` adds no separate item bound.

Use `/` separators in `selected_roots` paths on Unix. Selecting a source
excluded by `.gitignore` or `.bifrostignore` returns invalid params.

A file-anchored run reports `scope.kind: "selected-roots"` and lists its
effective selection in `seed_files`. Evaluation can read the whole workspace,
including operands and dependencies outside those files. When the engine can
prove that no file-anchored finding can belong to the selection, it may finish
a match or relational assertion run without evaluating the policy. Ordinary
assertions use normal evaluation, which can run generated row queries. Input and static diagnostics remain,
including guard notes, metadata, pack and selection diagnostics. Notes that
would arise only from evaluating workspace rows, such as vacuity and coverage
notes, are not produced, nor are evaluation stops. Consequently, on unchanged
inputs a run that previously stopped at an evaluation budget may instead report
a complete selected result. As with file-local selected evaluation, an unresolved
call in an unexamined file outside the selection cannot trigger an authored
fail-closed verdict. The policy’s on-unknown setting still applies to any
retained input or static incompleteness. When the proof is unavailable, diagnostics and
completion reflect the full evaluation even when the selection contains no
findings.
A whole-program or file-set finding retains workspace scope, including when the
report attaches it to a representative file. When a policy combines file-set
and ordinary assertions, its workspace scope includes a `widened` reason
explaining that only the file-set conclusions cover the workspace. Ordinary
findings are restricted to the paths in the request’s `selected_roots`.

Selector rules: values within one selector array form a union. Different
selector arrays intersect: a built-in policy runs only when it matches every
array you supplied. A combination that matches no policy is an invalid-params
error. An opt-in policy runs only when `policy_ids` names it. Unknown pack,
category, or ID values are invalid-params errors. No other property is
allowed.

Output: `status` (`clean`, `inconclusive`, `finding`, `unreliable`), `exit_status` (`0`, `1`,
`2`), `report` (the schema-27 policy report), `request_correlation_id`
(`sha256:` of the JSON-RPC request ID), and `stage_timings` when requested.
An advisory inconclusive run gives `status: inconclusive` and `exit_status: 0`
when no finding gates the report.
The report's `evaluation.budget.batch_remaining_ms` records the caller's
remaining request deadline: MCP returns a non-negative integer or `null`,
while the CLI returns `null`. This runtime context can differ even between
MCP calls. When comparing MCP and CLI reports, normalize only this field;
`stage_timings` is a separate envelope sibling, outside the report.
Each run in `report.runs` has a `completion` state; see
[Agent Result Safety](/agent-result-safety/). With no budget configured, a
synchronous call has 240 seconds. Run it as an MCP Task for a longer window.

### explain_policy

Explain one policy's result. It returns no status and no exit code.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `policy_packs`, `policy_categories`, `policy_ids`, `policy_files` | array of strings | One is required | - | Exactly 1 item each | The selection must resolve to exactly one policy. |
| `finding_id` | string | Exactly one of `finding_id`, `candidate`, `near_misses` | - | 64 lowercase hex characters | Why this retained finding exists. |
| `candidate` | object | As above | - | - | Why this source position produced no finding. Fields: `path` (1 to 1,024 bytes, required), `byte_start` (required), `byte_end` (exclusive; omit for a point). |
| `near_misses` | object | As above | - | - | Which subjects came closest. Set exactly one of `candidates` (1 to 64 positions, same shape as `candidate`) or `enumerate_from_policy_seed: true`. `max_candidates` (1 to 64, default 16) and `max_executions` (1 to 64, default 16) bound the work. |
| `workspace_generation` | string | No | - | 64 lowercase hex characters | Refuse instead of answering if the workspace has changed since this generation. |

Output: a `bifrost_policy_explanation/v2` document for `finding_id` and
`candidate`, or a `bifrost_policy_near_miss/v1` document for `near_misses`.
Every node has an outcome of `satisfied`, `failed`, or `unknown`; `unknown`
is never evidence of absence. Every answer includes `workspace_generation`
and `semantic_models`, the state of the workspace's semantic-model activation
when the answer was computed: `ready`, `no_models`, `pending` (with a `stage`
of `activating_installed_packs`, `activating_configured_packs`,
`acquisition_pending`, or `selected_not_published`, the last meaning the
analyzer selected models and has not published them), `partial`, or
`unavailable`. Anything other than `ready` or `no_models` makes the root and
every failed node `unknown`, and a leading `coverage_obligation` node states
the cause and the action to take. Positive findings and source facts keep their
outcome. The same field appears on a near-miss ranking, whose entries are all
`unknown` in that case.
`finding_id` works for match, taint, typestate, assertion, and flow policies;
`candidate` and `near_misses` work for match and assertion policies. See
[Static-Analysis Policies](/static-analysis-policies/).

### flow_query

Ask a flow or reachability question between program points that you select by
file and position. The MCP server and `bifrost --tool flow_query --args '<json>'`
run the same code and return the same answer. The tool never waits for workspace
preparation: while the workspace is still preparing it returns the typed
not-ready result at once, and a running query stops at the request deadline with
a typed deadline result. There is no budget or cap argument; each engine runs
with its own defaults.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `question` | string | Yes | - | `value_flow`, `control_path`, `call_path` | The question to answer. |
| `from` | array of points | Yes | - | At least 1 | Origin points. |
| `to` | array of points | Yes | - | At least 1 | Destination points. |

A point is an object with `path` (workspace-relative, required) and a position:
either `line` with `column` (both 1-based; columns count characters) or
`byte_offset`. An optional `role` is `value` (the default), `call`, `binding`,
`argument` (with `argument_index`), `receiver`, or `return`. The role chooses
which kind of syntax node the position may select and when the value is
observed: a produced value (an expression, a call's result, a return, a binding)
is observed after its effects, and an argument or receiver is observed before the
call. A position selects the innermost node of the right kind. If that node does
not map to exactly one program point, the answer is `unsupported` with the reason
(see below); the tool never picks the nearest point. Today only some language
lowerings record the syntax identity a selection needs: C# invocations, Java
formal parameters, and Rust calls, initialized bindings, formal parameters,
returns, field operations and runtime leaf values, in addition to `await`.
Argument indices name written argument positions, excluding the receiver. The
selected argument or receiver is shown as its own source site and observed at
the call before effects. Call results use the shared result-observation phase,
normally the normal continuation after effects. Multiple physical executions,
including a field read-modify-write, remain ambiguous; an unattested site never
selects a nearby operation.

The questions:

| `question` | Points | What it asks | Engine |
| --- | --- | --- | --- |
| `value_flow` | One `from` and one or more `to` candidates, or several `from` candidates and one `to` | Does the value at `from` reach `to`? One answer per `from`/`to` pair. | The composition search, which follows callers, so `to` may be in a caller of `from`'s procedure. Served for languages with a certified caller inventory (Rust, Go). |
| `control_path` | One and one | Is there a control path from `from` to `to`? Both points must be in one procedure; points in different procedures are `unsupported` (interprocedural control reachability is #13528). | Shortest path over the procedure's control-flow graph. |
| `call_path` | One and one | Can the callable that owns `from` reach the call at `to` through certified static calls? | RQL `call_reachability`. |

Output, for an answered question: `kind: "answered"`, the `question`, the
`engine` that answered (`composition_search`, `cfg_shortest_path`,
`call_reachability`), the `granularity`, and `results`, one entry per pair. Each
entry has `from` and `to` (the selected sites), `answer`, `witness` when
reached, and `completeness`.

- `answer` is `reached`, `not_reached` or `incomplete`. `not_reached` is
  reported only from a search that finished completely. An `incomplete` answer
  always carries at least one engine reason.
- `completeness` is `{"kind": "complete"}`, or `{"kind": "incomplete",
  "reasons": [...]}`. The typed reasons include engine outcomes passed through
  with their causes: composition search incompleteness, CFG algorithm
  stops with their counts, call-path coverage gaps and the call reachability
  query's diagnostics. For a reached value-flow answer, completeness describes
  the selected witness: a certain witness is complete; otherwise it carries a
  `witness_hop` reason with `proven` and `complete` flags and, when an
  uncertain step is retained, its zero-based `hop` index. Other reasons can
  supply context from the witness's procedures. Negative and incomplete
  answers describe the full search. An absent path is not proof when the answer is `incomplete`; see
  [Agent Result Safety](/agent-result-safety/).
- `witness` is the engine's own evidence, never a path reconstructed by the
  tool: `{"kind": "steps", "steps": [...]}`, or `{"kind": "witness_unavailable",
  "cause": ...}` with the engine's typed cause when it kept no path. Each step
  has a `site` in the same shape as a code-query site (`kind`, `path`, byte
  range, line and column range, `text`), a `step` kind that names the engine's
  hop, control edge or call, the hop's `proof` where the engine records one
  (`proven`, `complete`), the `summary` a model hop used, the `edge_in` kind for
  control paths, and the `static_call` edge for call paths. A `static_call`
  edge whose call is written in a closure nested in its caller also has
  `via_closure`, the closure's byte, line and column range in the same file.
  That step is a may-reach: the engine does not establish that the closure is
  invoked.
- `granularity` is `point` for value flow and control paths. It is `callable`
  for `call_path`: the answer says that the origin's callable reaches the call,
  and says nothing about order from the selected position (#13528).

For a question outside what the tool answers, the result is `kind:
"unsupported"` with a typed `reason`: `point_refused` (the point's `refusal` is
`no_node_at_position`, `ambiguous`, `unsupported_node`, `file_not_analyzed` or
`procedure_unavailable`), `point_count`, `control_path_across_procedures`,
`composition_language`, `composition_no_rows`, `composition_exclusion`,
`no_observable_value`, `ambiguous_operands`, `plan_refused` or `call_path_endpoints`. It is never an
empty answer.

### get_symbol_locations

Return file paths and line ranges for known symbols.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `symbols` | array of strings | Yes | - | Up to 64 items; 4,096 bytes each; 65,536 bytes in total | Symbol names, or file paths or globs. |

Output: `locations` (`symbol`, `path`, `start_line`, `end_line`, `loc`) and
`not_found`.

### get_symbol_ancestors

Partial hierarchy answers retain definite ancestors and add `complete: false`,
`incomplete_reasons` with stable reason labels and endpoint names when known,
and `alternatives` with one
list per ambiguous edge. Complete answers omit these fields.

Return ancestor classes of known classes, nearest parent first. Arguments are
the same as for `get_symbol_locations`.

Output: `ancestors` (per input: `symbol` and its `ancestors`), `not_found`,
and `ambiguous`.

### most_relevant_files

Rank files related to seed files by imports, Git history, and file structure.

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `seed_file_paths` | array of strings | Yes | - | - | Seed files. |
| `seed_weights` | array of numbers | No | `1.0` per seed | Same length as `seed_file_paths`; each greater than 0 | Weight per seed, by index. |
| `ranking_mode` | `cascade`, `history_imports`, `usage_graph`, `usage_graph_exact` | No | `cascade` | - | `cascade` uses tiers of test and source mirrors, shared basenames, Git co-edits, directory membership, and import adjacency. `history_imports` ranks by Git history, then imports. `usage_graph` runs PageRank on the file graph. `usage_graph_exact` ranks by the symbol-level call graph. |
| `recency_half_life` | number or `null` | No | `250` | Greater than 0 | Git recency half-life in commits. `null` weights all commits equally. |
| `limit` | integer | No | `20` | 0 or more | Maximum files to return. |

Output: `files` (`path`, and `test` of `test`, `test_support`, `production`,
or `ambiguous`), `not_found`, `ranking_mode_used`, and `complete`. When a
graph mode is cancelled or runs out of time, `complete` is false and the
ranking falls back to history and imports.

### file_graph

Return the indexed workspace's fast file-to-file dependency graph in one
call. This is the coarse direct file graph (imports and structured direct
file dependencies), not the exact symbol-level `usage_graph`.

Omit `paths` for the whole indexed workspace. Otherwise pass a non-empty
array of non-empty strings. Use exact workspace-relative keys from
`files` or directory names.
For example, `{"paths":["src/","main.py"]}` selects files under `src` and
`main.py`. A trailing slash selects only descendants. Without it, the exact
key also matches. Use `.` for all files. Relative keys are literal, with no
glob expansion or basename lookup. Absolute paths are rejected.

Only selected files appear in `files`. All their outgoing edges are included,
even when the target is outside the selection. An unmatched selector makes
the result incomplete while preserving valid matches. Workspace-wide
coverage gaps still apply to scoped calls.

Output: `files`, `edges` (`from`, `to`), `complete`, and `incomplete`
when non-empty. `files` includes isolates with no edges, so a zero-edge
file stays distinguishable from an unread or excluded file.

Edges run from the dependent or importing file to the imported or
dependency target and are sorted and deduplicated with no self-edges.
Coverage is language-specific: Rust edges cover `use` imports and explicit
external `mod` declarations such as `mod child;`, not path-only qualified
references without `use`. A Go import links the importing file to every
file of the imported package, and files in the same Go package have no
edges between them. Check `complete` and `incomplete` before treating a
missing edge as proof of absence.

## text toolset

These tools read files directly. `.bifrostignore` does not hide files from
them.

### get_file_contents

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `file_paths` | array of strings | Yes | - | - | Project-relative or absolute paths, or Git history paths such as `HEAD~2:src/main.rs`. |

Output: `files` (`path`, `content`, `total_lines`, `truncated`, and
`head_lines` and `tail_lines` when truncated), `not_found`,
`ambiguous_paths` when a path matches more than one file, and
`analyzer_owned_paths` (see below), and `complete`. `complete` is always
present; it is `false`, with a note in `incomplete_reasons`, when a read
behind the answer failed or was refused. A file longer
than 50 lines returns only its first 25 and last 25 lines, with an omission
marker between them. Lines longer than 2,048 bytes are cut. Use
`get_symbol_sources` or `search_file_contents` to read the middle of a long
file.

Analyzer-owned paths: Bifrost reserves git metadata (any `.git` component),
generated state (the cache directory, configured pack catalogs, open-pack
cache directories) and store files (the legacy `.bifrost/bifrost_cache.db`
files and the stores this process has open). These are never read as workspace
source. An input in that namespace, including a `rev:path` spelling such as
`HEAD:.git/config`, is returned in `analyzer_owned_paths` as
`{"input": ..., "class": "git_metadata" | "generated_state" | "store_file"}`
and never in `not_found`. Ownership is a property of the namespace, so a path
is refused whether or not it exists. The array is omitted when empty. The class
is the first match in the order git metadata, generated state, store file, so
a store file inside the cache directory reports `generated_state`. A bare file
name that exists only inside an owned directory is not recognized and stays in
`not_found`.

### search_file_contents

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `patterns` | array of strings | Yes | - | - | Regular expressions. A line matches when any pattern matches. |
| `file_path` | string | No | Whole workspace | - | File, directory, or glob that limits the search. |
| `context_lines` | integer | No | `2` | 0 or more; values above 20 are treated as 20 | Lines of context before and after each match. |
| `case_insensitive` | boolean | No | `false` | - | Ignore case. |

Output: `matches` (per file: `path`, `truncated`, and `matches` with `line`,
`text`, `before`, `after`), `truncated`, `invalid_patterns`,
`unmatched_paths`, `ambiguous_paths`, and `analyzer_owned_paths`. The last
three appear only when not empty. A `file_path` that names an analyzer-owned
path (see `get_file_contents`) is returned in `analyzer_owned_paths` with its
class and selects no files; a glob cannot name one, and matches only
workspace files.

Limits: 50 matches per file, 500 matches in total, files up to 5 MiB and
200,000 lines, and binary files are skipped. `truncated` is true when a limit
removed matches.

### find_files_containing

| Argument | Type | Required | Default | Bounds | Meaning |
| --- | --- | --- | --- | --- | --- |
| `patterns` | array of strings | Yes | - | - | Regular expressions. A file matches when any pattern matches. |
| `limit` | integer | No | `50` | 1 or more | Maximum files to return. |
| `case_insensitive` | boolean | No | `false` | - | Ignore case. |

Output: `files` (paths), `truncated`, and `invalid_patterns`. Binary files
and files that `.gitignore` excludes are skipped.

## lsp toolset

One tool, `lsp`, that copies the input schema and result text of Claude Code
2.1.330's built-in LSP tool and answers from Bifrost's analyzer. It returns
text only: one MCP text content block, no `structuredContent`, and no published
output schema, because some MCP clients show structured content to the model in
place of the text. `--no-line-numbers` does not remove it.

### lsp

| Argument | Type | Required | Meaning |
| --- | --- | --- | --- |
| `operation` | string | Yes | `goToDefinition`, `findReferences`, `hover`, `documentSymbol`, `workspaceSymbol`, `goToImplementation`, `prepareCallHierarchy`, `incomingCalls`, or `outgoingCalls`. |
| `filePath` | string | Yes | Absolute or relative path to a file in the workspace. |
| `line` | integer | Yes | 1-based line, at least 1. Required for every operation, including the two that ignore it. |
| `character` | integer | Yes | 1-based column in Unicode code points, at least 1. Not LSP's 0-based UTF-16 unit. |
| `query` | string | No | `workspaceSymbol` only: a case-insensitive literal substring of a symbol name. An empty or missing query finds nothing. |

Locations print as `path:line:column`, 1-based, with workspace-relative `/`
paths. Claude Code's result texts are reproduced; this table says what Bifrost
puts behind each.

| Operation | What answers it |
| --- | --- |
| `goToDefinition` | The definition lookup of `get_definitions_by_location`. A position on a declaration's own name answers with that declaration. Several targets print as `Found N definitions:`. |
| `findReferences` | The usage scan of `scan_usages_by_location`, unrendered: every site, the declaration's own name first, including import, re-export and declared-contract sites. Sites Bifrost could not prove follow in a separate block headed `Also K unconfirmed candidate references`; the scan keeps at most a sample of them, K is the true total, and `(showing S)` and a note say when the list is a sample. A local variable or parameter is not scanned and the result says so. |
| `hover` | The analyzer's declaration header in a fenced block, then kind, qualified name and definition site, then `Type:` when the type lookup has one. An incomplete, ambiguous or unfinished type lookup is labelled and noted instead of dropped. No documentation text. |
| `documentSymbol` | The file's declarations nested by containment, as `name (Kind) - Line n`. |
| `workspaceSymbol` | Declarations whose name contains `query`, in the language of `filePath` only, best matches first, at most 100. |
| `goToImplementation` | For a type, its transitive subtypes from the type hierarchy; for a member, the members that override or implement it. Prints like `goToDefinition`. |
| `prepareCallHierarchy` | The callable declarations at the position. |
| `incomingCalls` | The usage sites of the first prepared item that the analyzer proved are calls, grouped by the enclosing declaration. A function passed or stored as a value, an import and an override declaration are not callers. Where a language does not classify a site as a call or not, the site is not listed and a `Note: incomplete (call_classification_undecided)` names it. |
| `outgoingCalls` | The references to callables in the first prepared item's own body that the analyzer proved are calls. A function passed or stored as a value is not listed. Undecided classifications are named in a `Note: incomplete (call_classification_undecided)`. |

Symbol kinds are LSP's names (`Struct`, `Interface`, `Method`, `Field`, ...)
mapped from Bifrost's coarser declaration kinds.

Input errors are MCP tool errors with the built-in texts: `File does not exist:
<filePath>`, `Path is not a file: <filePath>`, and `Invalid input: <detail>`. A
file Bifrost does not analyze answers `No LSP server available for file type:
<.ext>`. When the position is not on an identifier, an empty answer is followed
by `Note: no symbol at L:C. Identifiers on line L: name (column), ...`.

Anything Bifrost cannot prove complete ends with one or more `Note:` lines:
ambiguous definitions, an incomplete scan (with its reason), absence that is
not verified, an unsupported language for a relation, or a cut-short hierarchy.
[Agent Result Safety](/agent-result-safety/#the-lsp-tool) says how to word a
claim from such a result.

## slopcop toolset

These tools return a Markdown `report` (the two complexity tools also return structured rows, described below). Every tool except
`analyze_git_hotspots` also returns a `truncated` flag, which is true when a
count limit such as `max_findings` or `max_files` removed output.
`analyze_git_hotspots` states truncation inside the report text.
For the integer knobs below, a value of 0 or less (or less than 0, where the
table says so) uses the default.

Read completion. Every report below except `report_test_assertion_smells` and
`report_structural_clone_smells` (which report completion in their own way)
returns `complete`, which is always present. It is `false`, with an `incomplete_reason`, when a read behind the
report failed or was refused, for example a Rust file whose module placement
is ambiguous, so a function or declaration the walk could not see is not read
as one without a finding. `incomplete_reason` is one of `cancelled`,
`time_budget`, `structure_unavailable`, `semantic_evidence_unavailable`,
`semantic_models_pending`, `artifact_unavailable`, `semantic_evidence_gap`,
`store_failure`, `internal_invariant` or `source_unavailable` (the labels of
`get_summaries`), and is omitted when the report is complete. An incomplete
report text ends with an `Incomplete:` line. A report that lists nothing is a
clean answer only when `complete` is true. `report_test_assertion_smells` and
`report_structural_clone_smells` report the same fact inside
`structured.completion`: `analysis_complete` is false and `incomplete_reason`
names the label.

### compute_cyclomatic_complexity and compute_cognitive_complexity

Both tools take the same arguments and return the same result shape. They
differ in the scorer, the default `threshold`, and the `report` line format.

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `file_paths` | array of strings | No | `[]` | Files, directories or globs, with the selector rules of `usage_graph.paths`. Omitted or empty selects every analyzed file in the workspace. There is no cap on the number of paths or files. |
| `threshold` | integer | No | `10` (cyclomatic), `15` (cognitive) | Flag functions whose score exceeds this value. A value of 0 or less uses the default. |
| `include_tests` | boolean | No | `false` | Keep functions classified as tests, in both `functions` and `report`. |
| `include_all` | boolean | No | `false` | List every analyzed function in `functions`, not only those above `threshold`. |
| `limit` | integer | No | unlimited | Maximum `functions` rows per call, at least 1. `limit: 0` is an invalid-parameters error. |
| `offset` | integer | No | `0` | Matching rows to skip. |

The cyclomatic score is 1 plus each `if`, `while`, `for`, `switch`, `case`,
`catch`, `&&`, `||`, and `?` in the function's own source. Overloads of one name
in a file are scored separately. A body larger than 1,000,000 bytes is not
scanned and scores 1; the file is then listed in `skipped_files` as
`oversized_source` and the result is incomplete. The cognitive scorer supports
Java, Kotlin, Python, Rust, Ruby, Go, C and C++, JavaScript and JSX,
TypeScript and TSX, PHP, Scala, and C#.

Result fields:

- `functions`: one row per listed function, ordered by score (highest first),
  then `path`, `start_line` (rows without one last) and `declaration_id`, so
  repeated calls on one snapshot page consistently. A row has `declaration_id`,
  `fqn`, `name`, `path`, `language`, `kind`, `signature` (when known),
  `start_line` and `end_line` (one-based, from the declaration's primary range;
  `null` when unavailable), `score`, `exceeds_threshold`, and `is_test`.
- `summary`: `files_analyzed`, `functions_analyzed`, `functions_over_threshold`,
  `test_functions_excluded` and `functions_matching`. These count the whole
  selection, not the page.
- `page`: `offset`, `returned`, `total` (equal to `summary.functions_matching`),
  `next_offset` and `truncated`. `page.truncated` is true exactly when
  `next_offset` is present (more pages follow); pass it as `offset` to read the
  next page. Pages are computed
  per call, so a workspace change between calls can shift rows.
- `scope`: `whole_workspace`, and when `file_paths` were given, the resolved
  `paths`, `unmatched_paths` (selectors that name no file or directory, and
  globs that match no workspace file), `indeterminate_paths` (selectors whose
  workspace path could not be classified), `refused_paths` (relative selectors that
  resolve outside the workspace, for example through an escaping symlink, or
  name an analyzer-owned path such as
  `.git/config`, shown with an `(analyzer-owned <class> path)` suffix; they are
  not read) and `invalid_paths` (blank selectors and uncompilable globs). A
  selector that selects nothing makes the result incomplete
  (`incomplete_reason: source_unavailable`), also when other selectors in the
  same call matched and were scored. An absolute path equal to the workspace
  root selects the whole workspace, like `.`. An absolute path outside the
  active workspace is not a selector: the call fails with invalid parameters, as
  for `usage_graph.paths`.
- `report`: Markdown list of functions over the threshold, at most 500 lines,
  in path and line order (the first 500 in that order when it is cut). The
  top-level `truncated` is true when the report hit that limit or `functions`
  omits any matching row (`page.returned < page.total`), including the rows
  before a non-zero `offset` on the last page. It can be true when
  `page.truncated` is false.
- `skipped_files`: `{path, reason}` for files not fully scored. `reason` is
  `unsupported_language` (a non-code or unsupported-language file named in
  `file_paths`; directory and glob selectors skip non-code files silently),
  `no_analyzer` (a supported-language file that the selection covers, whether
  named, matched by a glob or directory, or in the whole workspace, but that is
  not in the analyzer index; files the workspace ignores are not listed),
  `source_unavailable`, `not_computed` (the scorer returned no score for a
  declared function; test functions excluded by `include_tests: false` are not
  counted) or `oversized_source`. Every reason other
  than `unsupported_language` makes the result incomplete.
- `complete` is always present and `incomplete_reason` follows the slopcop
  conventions above. A test-region read that fails while tests are excluded
  keeps the function with `is_test: null` and reports the result incomplete.

`declaration_id` is `CodeUnit::declaration_id()`, the same `decl:v1:` value as
`usage_graph` node `id` and `list_function_sources` `declaration_id`, so rows
join to graph nodes. Synthetic declarations are not listed, as in
`usage_graph`. Two cases do not join: `usage_graph` merges a C++ or C#
declaration and its definition into one node whose `id` is the first of them
by path and line, while a row carries the id of the exact declaration it
scored; and Java files outside any named module root are not `usage_graph`
nodes but are listed here.

A function is a test when its file is test-like (test directory or file name
convention, or a Rust module reachable only from test-gated code) or the
declaration lies in a structurally detected test region (for example
`#[cfg(test)]`). Excluded test functions are counted in
`summary.test_functions_excluded`.

### report_comment_density_for_code_unit

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `fq_name` | string | Yes | - | Fully qualified name of one symbol. |
| `max_lines` | integer | No | `120` | Maximum output lines. |

### report_comment_density_for_files

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `file_paths` | array of strings | Yes | - | Files to analyze. |
| `max_top_level_rows` | integer | No | `60` | Maximum declaration rows across all files. |
| `max_files` | integer | No | `25` | Maximum files. |

### report_exception_handling_smells

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `file_paths` | array of strings | Yes | - | Files to analyze. |
| `min_score` | integer | No | `4` | Minimum score to report. |
| `max_findings` | integer | No | `80` | Maximum findings. |
| `generic_throwable_weight` | integer | No | `5` | Weight for catching `Throwable`. A value below 0 uses the default. |
| `generic_exception_weight` | integer | No | `3` | Weight for catching `Exception`. A value below 0 uses the default. |
| `generic_runtime_exception_weight` | integer | No | `2` | Weight for catching `RuntimeException`. A value below 0 uses the default. |
| `empty_body_weight` | integer | No | `5` | Weight for an empty handler. A value below 0 uses the default. |
| `comment_only_body_weight` | integer | No | `4` | Weight for a handler with only comments. A value below 0 uses the default. |
| `small_body_weight` | integer | No | `2` | Weight for a small handler. A value below 0 uses the default. |
| `log_only_body_weight` | integer | No | `2` | Weight for a handler that only logs. A value below 0 uses the default. |
| `small_body_max_statements` | integer | No | `2` | Most statements in a small handler. A value below 0 uses the default. |
| `meaningful_body_credit_per_statement` | integer | No | `1` | Credit subtracted per handler statement. A value below 0 uses the default. |
| `meaningful_body_statement_threshold` | integer | No | `6` | Most statements that earn credit. A value below 0 uses the default. |

Supports Java, Go, C++, JavaScript and JSX, TypeScript and TSX, Python, Rust,
PHP, Scala, C#, Ruby, and Kotlin. C is not supported.

### analyze_git_hotspots

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `since_days` | integer | No | `7` | Window start, in days before now, when `since_iso` is empty. |
| `since_iso` | string | No | - | ISO-8601 start instant. Overrides `since_days`. |
| `until_iso` | string | No | No end | ISO-8601 end instant (exclusive). |
| `max_commits` | integer | No | `500` | Maximum commits to read; at most 5,000. |
| `max_files` | integer | No | `75` | Maximum files to return, by churn; at most 500. |

### report_test_assertion_smells

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `file_paths` | array of strings | Yes | - | Files to analyze. |
| `min_score` | integer | No | `4` | Minimum score to report. |
| `max_findings` | integer | No | `80` | Maximum findings. |
| `no_assertion_weight` | integer | No | `5` | Weight for a test with no assertions. A value below 0 uses the default. |
| `tautological_assertion_weight` | integer | No | `6` | Weight for a self-comparison. A value below 0 uses the default. |
| `constant_truth_weight` | integer | No | `4` | Weight for an assertion such as `assertTrue(true)`. A value below 0 uses the default. |
| `constant_equality_weight` | integer | No | `4` | Weight for an assertion such as `assertEquals(1, 1)`. A value below 0 uses the default. |
| `nullness_only_weight` | integer | No | `2` | Weight for null checks only. A value below 0 uses the default. |
| `shallow_assertion_only_weight` | integer | No | `2` | Weight for a test whose assertions are all shallow. A value below 0 uses the default. |
| `overspecified_literal_weight` | integer | No | `2` | Weight for an exact large literal in an assertion. A value below 0 uses the default. |
| `anonymous_test_double_weight` | integer | No | `3` | Weight for an inline anonymous test double. A value below 0 uses the default. |
| `repeated_anonymous_test_double_weight` | integer | No | `5` | Weight for repeated anonymous test doubles in one file. A value below 0 uses the default. |
| `large_literal_length_threshold` | integer | No | `120` | Literal length that counts as large. A value below 0 uses the default. |
| `meaningful_assertion_credit` | integer | No | `1` | Credit subtracted per meaningful assertion. A value below 0 uses the default. |
| `meaningful_assertion_credit_cap` | integer | No | `4` | Most assertions that earn credit. A value below 0 uses the default. |

This tool also returns `structured` (published `outputSchema`): `schema_id`
`bifrost.quality.findings`, `schema_version`, `finding_kind:
"test_assertion"`, `findings`, `parameters`, `completion`
(`input_complete`, `analysis_complete`, `retention_complete`), and
`truncation` (`requested_max_findings`, `applied_max_findings`,
`retained_findings`, `omitted_findings`). The report is complete only when
all three completion flags are true and `omitted_findings` is 0.

### report_structural_clone_smells

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `file_paths` | array of strings | Yes | - | Files to analyze. |
| `min_score` | integer | No | `60` | Minimum score to report. |
| `max_findings` | integer | No | `80` | Maximum findings. |
| `min_normalized_tokens` | integer | No | `12` | Minimum normalized tokens for a clone candidate. |
| `shingle_size` | integer | No | `2` | Token shingle size. |
| `min_shared_shingles` | integer | No | `3` | Minimum shared shingles before Bifrost compares candidates. |
| `ast_similarity_percent` | integer | No | `70` | Minimum syntax-tree similarity. |

This tool returns the same `structured` object as
`report_test_assertion_smells`, with `finding_kind: "structural_clone"`.

### report_long_method_and_god_object_smells

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `file_paths` | array of strings | Yes | - | Files to analyze. |
| `max_findings` | integer | No | `20` | Maximum findings. |
| `max_files` | integer | No | `25` | Maximum files. |
| `long_method_span_lines` | integer | No | `80` | Function length that counts as long. |
| `god_object_span_lines` | integer | No | `300` | Type length that counts as a god object. |
| `god_object_functions` | integer | No | `15` | Function count that counts as a god object. |
| `god_object_direct_children` | integer | No | `20` | Direct member count that counts as a god object. |
| `helper_sprawl_functions` | integer | No | `10` | Function count that counts as helper sprawl. |
| `helper_sprawl_workflow_lines` | integer | No | `60` | Workflow size that triggers helper-sprawl scoring. |
| `high_complexity_threshold` | integer | No | `10` | Cyclomatic complexity that counts as high. |

Completeness: `complete` and `incomplete_reason` are as for
[compute_cyclomatic_complexity](#compute_cyclomatic_complexity-and-compute_cognitive_complexity).

### report_dead_code_and_unused_abstraction_smells

Find likely dead Rust declarations and abstractions with only one caller.

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `file_paths` | array of strings | Yes | - | Files to scan. Pass `[]` to discover candidates across the workspace, up to `max_input_files`. |
| `fq_names` | array of strings | No | - | Fully qualified Rust symbols to check. |
| `min_score` | integer | No | `8` | Minimum score to report. |
| `max_findings` | integer | No | `40` | Maximum findings. |
| `max_input_files` | integer | No | `25` | Maximum files to scan for candidates. |
| `max_candidate_symbols` | integer | No | `200` | Maximum candidate symbols. |
| `max_usage_candidate_files` | integer | No | `1000` | Maximum candidate files per usage query. |
| `max_usages_per_symbol` | integer | No | `1` | Usage hits before a symbol is skipped as inconclusive; at most 1. |

Ambiguous results and limit hits are reported as skipped evidence, not as
findings. `complete` and `incomplete_reason` are as for
[compute_cyclomatic_complexity](#compute_cyclomatic_complexity-and-compute_cognitive_complexity); `truncated`
and `completion` (the source inventory) keep reporting the caps and the
inventory.

### report_secret_like_code

Scan non-test text files on the current or default branch, and Git history,
for strings that look like secrets. Findings are redacted.

| Argument | Type | Required | Default | Meaning |
| --- | --- | --- | --- | --- |
| `max_findings` | integer | No | `100` | Maximum findings. |
| `max_commits` | integer | No | `2000` | Maximum commits to read from `HEAD`. |
| `include_history_only` | boolean | No | `false` | Include findings that exist only in history. |
| `include_low_confidence` | boolean | No | `false` | Include short credential-like assignments. |

Output: `report`, `truncated`, `findings`, and `diagnostics`.
