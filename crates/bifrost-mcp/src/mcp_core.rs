use crate::mcp_common::{
    json_schema_object, mutating_tool_descriptor, summaries_schema, symbol_names_schema,
    tool_descriptor,
};
use crate::searchtools::{SEARCH_SYMBOL_MAX_PATTERN_BYTES, SEARCH_SYMBOL_MAX_PATTERNS};
use serde_json::{Value, json};

pub(crate) fn symbol_tool_descriptors(render_line_numbers: bool) -> Vec<Value> {
    let navigation_descriptors = if render_line_numbers {
        vec![
            get_declarations_by_location_descriptor(),
            get_definitions_by_location_descriptor(),
        ]
    } else {
        vec![get_definitions_by_reference_descriptor()]
    };
    let scan_descriptor = if render_line_numbers {
        scan_usages_by_location_descriptor()
    } else {
        scan_usages_by_reference_descriptor()
    };
    let scan_tool_name = if render_line_numbers {
        "scan_usages_by_location"
    } else {
        "scan_usages_by_reference"
    };
    let search_symbols_description = format!(
        "Find classes, functions, methods, fields, modules, and other indexed declarations by name. Use this first for broad or partial symbol discovery, then pass fully qualified results to get_symbol_sources or {scan_tool_name}. Patterns are case-insensitive regex; a pattern carrying `*`/`?` wildcards that is not valid as a regex (for example `*Name*`) is matched as a glob instead, and a pattern that is neither is reported under invalid_patterns without matching anything. Patterns that match too many symbols to rank return a too_many_matches count instead of results; re-run with more specific patterns."
    );

    let mut descriptors = vec![
        tool_descriptor(
            "search_symbols",
            &search_symbols_description,
            json!({
                "type": "object",
                "properties": {
                    "patterns": {
                        "type": "array",
                        "maxItems": SEARCH_SYMBOL_MAX_PATTERNS,
                        "items": {
                            "type": "string",
                            "maxLength": SEARCH_SYMBOL_MAX_PATTERN_BYTES
                        },
                        "description": "Search patterns to match against indexed symbol names: case-insensitive regex, with `*`/`?` wildcard patterns that are not valid regex (for example `*Name*`) matched as globs. A literal qualified name matches the declaration whatever separator its language stores, so `App\\Models\\User`, `Outer$Inner`, `ns::C`, `pkg/Thing` and `Outer+Inner` each reach their `.`-joined spelling, with or without a leading `::` or `\\`."
                    },
                    "include_tests": {
                        "type": "boolean",
                        "default": false,
                        "description": "Whether to include test symbols. When false (default), test symbols are filtered out per declaration: a symbol is treated as a test only when it is itself a test (e.g. a `#[test]`/`#[cfg(test)]`-gated declaration) or lives under a test-tree path. Production symbols in a file that also contains inline tests still surface."
                    },
                    "limit": {
                        "type": "integer",
                        "default": 20,
                        "minimum": 1,
                        "description": "Maximum number of matching symbol results to return."
                    }
                },
                "required": ["patterns"]
            }),
        ),
        tool_descriptor(
            "get_symbol_sources",
            "Read exact source blocks for known symbols after search_symbols. File paths/globs return flat top-level symbol outlines as a secondary file-backed view; use get_summaries for broader structure. A glob that matches more files than the per-target limit is skipped and reported under too_broad with a sample of the match; narrow it or list explicit files.",
            symbol_names_schema(),
        ),
        tool_descriptor(
            "get_summaries",
            "Summarize code or navigate containers. Use a narrow directory target like an `ls` to list its immediate child directories and git-visible files (tracked or unignored), including non-source files; gitignored files are excluded. Do not pass `/`, the repository root, or a broad source tree in a large repository; narrow the target to the package or source directory that matters. Use an OO namespace or language package/import target like a semantic `ls` to list direct child packages and top-level types declared in that exact package. Real filesystem directories win name collisions, and mixed target kinds are accepted in one call. Literal files, globs, classes, and modules return ranged summaries. Oversized ordinary summaries degrade to compact_symbols; oversized listings retain a total count and set truncated. A glob target that matches more files than the per-target limit is skipped and reported under too_broad with a sample of the match; narrow it or list explicit files. Examples: [\"src/auth\"], [\"com.example.auth\"], [\"github.com/cli/cli/v2/internal/skills/discovery\"], [\"src/auth/**/*.rs\", \"MyClass\"].",
            summaries_schema(),
        ),
        scan_descriptor,
    ];
    descriptors.extend(navigation_descriptors);
    if render_line_numbers {
        descriptors.push(get_type_by_location_descriptor());
    }
    descriptors.push(rename_symbol_descriptor());
    descriptors.push(tool_descriptor(
        "usage_graph",
        "Build a rooted caller->callee reference graph. With paths, declarations in those files are roots and depth bounds outbound expansion; without paths, the whole workspace is rooted and depth 1 is the complete workspace graph. Roots and nodes are non-synthetic classes and callables plus Java module descriptors (the module-info.java file scope) only. Fields are never nodes, so complete makes no claim about field references; use scan_usages_by_location for a field. Unless include_tests is true, test files supply no outgoing references and a test file selected by paths supplies no roots; without paths, test-file declarations can still appear as nodes. Check incomplete_reasons and file_notes for files the graph left out. This is a batch analysis, not a normal file-localization lookup. Each edge carries its reference locations as a `sites` array of {path, line} (1-based), so you can map call sites without re-scanning; the site count equals the edge weight. Optional scope_obligations lists {code, message} assumptions relative to which the graph is complete; these are not incompleteness. Edges reuse scan-usage resolution; symbols whose call sites exceed the enumeration guardrail are listed under truncated_symbols with their inbound edges omitted.",
        json!({
            "type": "object",
            "properties": {
                "include_same_owner": {
                    "type": "boolean",
                    "default": false,
                    "description": "Include proven same-owner calls between distinct declarations in native graphs. Self-loops remain excluded."
                },
                "include_tests": {
                    "type": "boolean",
                    "default": false,
                    "description": "Include references that live in detected test files."
                },
                "paths": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional project-relative files, directories, or glob patterns whose declarations are graph roots. A directory contributes every file under it. A selector that names no workspace file or directory is reported in incomplete_reasons. Omit to root the graph at the whole workspace; the tool description lists which declarations become roots."
                },
                "depth": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 1,
                    "description": "Maximum outbound caller-to-callee hops expanded from the roots."
                }
            }
        }),
    ));
    descriptors
}

fn rename_symbol_descriptor() -> Value {
    tool_descriptor(
        "rename_symbol",
        "Return the safe, non-mutating edit set for renaming one resolved workspace symbol from an exact line and character column. The tool rejects ambiguous, unsupported, invalid, truncated, or low-confidence renames instead of applying changes.",
        json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Project-relative source file path containing the declaration or reference to rename."
                },
                "line": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "1-based line containing the selected identifier."
                },
                "column": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "1-based character column inside the selected identifier."
                },
                "new_name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": crate::symbol_rename::MAX_RENAME_IDENTIFIER_BYTES,
                    "description": "Replacement identifier. It must be valid for the target symbol's language."
                }
            },
            "required": ["path", "line", "column", "new_name"]
        }),
    )
}

fn get_type_by_location_descriptor() -> Value {
    tool_descriptor(
        "get_type_by_location",
        "Resolve source reference sites to the workspace type definitions known for those expressions or identifiers from exact line/column locations.",
        location_references_schema(
            "Project-relative source file path containing the expression or identifier.",
            Some(crate::searchtools::TYPE_LOOKUP_MAX_REFERENCES),
        ),
    )
}

fn get_definitions_by_location_descriptor() -> Value {
    tool_descriptor(
        "get_definitions_by_location",
        "Resolve source reference sites back to workspace definition metadata from exact line/column locations. Use when line numbers are visible and you need usage-to-definition navigation without building the whole usage_graph.",
        location_references_schema(
            "Project-relative source file path containing the reference.",
            Some(crate::searchtools::DEFINITION_LOOKUP_MAX_REFERENCES),
        ),
    )
}

fn get_declarations_by_location_descriptor() -> Value {
    tool_descriptor(
        "get_declarations_by_location",
        "Resolve source reference sites to their workspace declarations or contracts from exact line/column locations. Use this to navigate to a prototype, interface member, trait member, or other declaring location independently of a concrete definition body.",
        location_references_schema(
            "Project-relative source file path containing the reference.",
            Some(crate::searchtools::DEFINITION_LOOKUP_MAX_REFERENCES),
        ),
    )
}

fn location_references_schema(path_description: &str, max_items: Option<usize>) -> Value {
    let mut references = json!({
        "type": "array",
        "items": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": path_description
                },
                "line": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "1-based line containing the reference."
                },
                "column": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "1-based character column containing the reference token."
                }
            },
            "required": ["path", "line"]
        }
    });
    if let Some(max_items) = max_items
        && let Some(object) = references.as_object_mut()
    {
        object.insert("maxItems".to_string(), json!(max_items));
    }
    json!({
        "type": "object",
        "properties": {
            "references": references
        },
        "required": ["references"]
    })
}

fn scan_usages_by_reference_descriptor() -> Value {
    let mut properties = json!({
        "symbols": {
            "type": "array",
            "minItems": 1,
            "items": { "type": "string", "pattern": "\\S" },
            "description": "Fully qualified symbols from search_symbols are preferred; short names may resolve fuzzily or become ambiguous. A short name that hundreds of declarations answer is reported as ambiguous with `too_many_candidates` (the true count and the cap) and no candidate list -- qualify it and re-call."
        }
    })
    .as_object()
    .expect("reference properties are an object")
    .clone();
    properties.extend(usage_scope_properties());
    tool_descriptor(
        "scan_usages_by_reference",
        "Find references, call sites, callers, and related tests for known workspace symbols. Use search_symbols first for partial names. Each result reports its effective scope, status, completeness, resolved declaration, and proven or unproven usage sites.",
        json!({
            "type": "object",
            "properties": properties,
            "required": ["symbols"]
        }),
    )
}

fn scan_usages_by_location_descriptor() -> Value {
    let mut properties = json!({
        "targets": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Project-relative source path containing the declaration."
                    },
                    "line": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "1-based line containing the declaration name."
                    },
                    "column": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional 1-based character column inside the declaration name."
                    },
                    "symbol": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional exact declaration selector that disambiguates overlapping declarations at this location. Use the selector returned by search_symbols when available."
                    }
                },
                "required": ["path", "line"]
            }
        }
    })
    .as_object()
    .expect("location properties are an object")
    .clone();
    properties.extend(usage_scope_properties());
    tool_descriptor(
        "scan_usages_by_location",
        "Find references, call sites, callers, and related tests for declarations selected by project-relative path and 1-based line/column. The location normally identifies a declaration name; an exact `symbol` selector may additionally select a module across its file range.",
        json!({
            "type": "object",
            "properties": properties,
            "required": ["targets"]
        }),
    )
}

fn usage_scope_properties() -> serde_json::Map<String, Value> {
    json!({
        "include_tests": {
            "type": "boolean",
            "default": false,
            "description": "Include call sites in test files."
        },
        "include_same_owner": {
            "type": "boolean",
            "default": false,
            "description": "List the same-owner usage sites (self/this receiver and own-type static calls) that are excluded from external usage counts. When false these sites are only counted as `same_owner_sites`; a zero-external result with same-owner sites reports status `no_external_usages`, never `verified_absent`."
        },
        "paths": {
            "type": "array",
            "items": { "type": "string" },
            "description": "Optional project-relative files, directories, or globs used to narrow where usages are searched. A directory selects every file under it. A selector that names no workspace file or directory is listed in scope.unmatched_paths and makes the result incomplete, so absence is reported as unverified_absent."
        }
    })
    .as_object()
    .expect("usage scope properties are an object")
    .clone()
}

fn get_definitions_by_reference_descriptor() -> Value {
    tool_descriptor(
        "get_definitions_by_reference",
        "Resolve source reference sites back to workspace definition metadata from copied source context and a target token. Use when line numbers are hidden or unreliable. If repeated target occurrences in the context resolve differently, the result is ambiguous.",
        json!({
            "type": "object",
            "properties": {
                "references": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "symbol": {
                                "type": "string",
                                "description": "Fully qualified workspace symbol whose source contains the reference context."
                            },
                            "context": {
                                "type": "string",
                                "description": "Exact source text copied from the file around the reference."
                            },
                            "target": {
                                "type": "string",
                                "description": "Exact single reference token to resolve inside the context; for qualified expressions, use the member or name token rather than the whole expression."
                            }
                        },
                        "required": ["symbol", "context", "target"]
                    }
                }
            },
            "required": ["references"]
        }),
    )
}

pub(crate) fn workspace_tool_descriptors() -> Vec<Value> {
    vec![
        mutating_tool_descriptor(
            "refresh",
            "Force a full rebuild of the code index. During initial preparation, returns workspace_not_ready without executing; retry it. Once ready, completes the rebuild and publication before reporting success. Normal tool calls already apply watcher-detected file changes automatically, so use this only when you want to blow away cached analyzer state and rescan the entire workspace.",
            json_schema_object(&[]),
        ),
        mutating_tool_descriptor(
            "update_paths",
            "Fence at least these changed workspace-relative files or directories before subsequent requests. List every changed path, including created, changed and deleted paths and edited ignore files: with the file watcher off (manual update mode) nothing else detects an omitted edit to a file's content, so an incomplete list gives stale answers. Every call, including one with an empty list, also re-lists the workspace, and between calls manual-mode answers describe the workspace as of the last call: a file created or deleted since then, such as a `pom.xml`, is not seen until the next call. Git-backed callers should use `update_to_revision` instead so Bifrost derives the exact diff from Git. A directory name triggers a full refresh. With the watcher on, other changes remain automatically detected by watchers and receipt validation; this list is not exhaustive. Success publishes the named edits and returns applied_paths: the sorted, normalized names applied (the request plus watcher-delivered names; directories stay one name, deleted names are kept), an at-least list that is empty when no path scopes were supplied. Background analysis readiness is reported by normal query tools.",
            json!({
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Every workspace-relative changed path, including created paths and deletions. An omitted path's content is not re-read unless the file watcher reports it, giving stale answers. Git-backed callers should use `update_to_revision`. An empty list fences no named edits."
                    }
                },
                "required": ["paths"]
            }),
        ),
        mutating_tool_descriptor(
            "update_to_revision",
            "Move the active Git-backed workspace analyzer to the checked-out target commit `to` by computing the exact changed set from Git against the previously published revision. Refuses with a typed `io.bifrost/workspace-incomplete` error (`reason` and `retryable`) whenever the checkout cannot be certified cleanly (for example dirty tree in plain mode, HEAD mismatch, submodules, sparse/selective checkout, configuration change, or concurrent worktree edits), leaving the previous snapshot unchanged. Note: Git status and stat checks cannot detect a concurrent in-place edit that restores identical size, modification time, change time, and inode within the filesystem timestamp tick.",
            json!({
                "type": "object",
                "properties": {
                    "to": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{40}$",
                        "description": "Full 40-character lowercase hexadecimal Git commit SHA currently checked out at HEAD."
                    },
                    "worktree": {
                        "type": "boolean",
                        "default": false,
                        "description": "When false (default, plain mode), refuses if the workspace scope has any dirty or untracked non-ignored paths."
                    }
                },
                "required": ["to"]
            }),
        ),
        crate::mcp_common::readiness_exempt(mutating_tool_descriptor(
            "activate_workspace",
            "Bind the active workspace root and start preparation without waiting; success may report analyzer_ready false. Each service retains the installed workspace plus one replacement in flight; if retiring work fills both slots, returns workspace_not_ready at workspace_activation without changing the binding. Retry after retirement drains. Re-activating a workspace whose preparation failed starts preparation again; building or ready workspaces are not restarted. Switch the active workspace root for later tools; a workspace is already active at startup, so use this only to move to a different repo, checkout, or worktree.",
            json!({
                "type": "object",
                "properties": {
                    "workspace_path": {
                        "type": "string",
                        "description": "Absolute path to the desired workspace directory."
                    }
                },
                "required": ["workspace_path"]
            }),
        )),
        crate::mcp_common::readiness_exempt(tool_descriptor(
            "get_active_workspace",
            "Observe initial preparation without waiting; a contended session or lifecycle lock returns busy at workspace_activation, so retry. retiring_workspaces lists every retained root, generation and teardown phase. analyzer_ready reports installation, and workspace_build reports status, generation, optional phase and failure error. Return the current active workspace root, including after any prior workspace switch; use this to confirm which repository later tools will inspect. Also reports usage_index_ready: other tools block until any background usage-analysis catch-up finishes, so call this first if you would rather do something else than wait. semantic_packs_ready reports whether pack warm-up has settled; semantic_model_overlay reports whether models are active (ready, partially usable with reasons, unavailable with a reason, no_models when nothing is selected, or pending).",
            json_schema_object(&[]),
        )),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    use brokk_bifrost_test_macros::hardwon;

    #[hardwon(
        "65900d29e44d: Commit 65900d29e44d moved scan deadline policy to the frontend; schema input must not retain analysis-owned deadlines"
    )]
    #[test]
    fn scan_usage_schemas_leave_deadline_policy_to_the_frontend() {
        for render_line_numbers in [true, false] {
            let descriptors = symbol_tool_descriptors(render_line_numbers);
            let tool_name = if render_line_numbers {
                "scan_usages_by_location"
            } else {
                "scan_usages_by_reference"
            };
            let descriptor = descriptors
                .iter()
                .find(|descriptor| descriptor["name"] == tool_name)
                .unwrap_or_else(|| panic!("missing descriptor for {tool_name}"));
            assert!(
                descriptor["inputSchema"]["properties"]
                    .get("max_duration_secs")
                    .is_none(),
                "{descriptor}"
            );
        }
    }
}
