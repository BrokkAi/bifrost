use crate::mcp_common::tool_descriptor;
use serde_json::{Value, json};

pub(crate) fn text_tool_descriptors() -> Vec<Value> {
    vec![
        tool_descriptor(
            "get_file_contents",
            "Return the text contents of one or more files in the workspace, given project-relative paths, absolute paths inside the active workspace, or git history paths in <commit-ish>:<path> form whose path part resolves inside the active workspace. Very long lines are truncated, and files larger than the line sample cap are returned as a head/tail sample. A path in the analyzer-owned namespace (git metadata, generated analyzer state, store files) is never read, whether or not it exists; it is returned in analyzer_owned_paths with its class instead of in not_found.",
            json!({
                "type": "object",
                "properties": {
                    "file_paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Project-relative paths of files to read, absolute paths inside the active workspace, or git history paths such as HEAD~2:src/main.rs. In git history form, the path part may be project-relative, an absolute path inside the active workspace, or a ~/ path that resolves inside it."
                    }
                },
                "required": ["file_paths"]
            }),
        ),
        tool_descriptor(
            "search_file_contents",
            "Search file contents with regular expressions, returning matching lines with surrounding context. Optionally restrict the search to a file, a directory, or a glob inside the active workspace.",
            json!({
                "type": "object",
                "properties": {
                    "patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Regular expressions to search for in file contents."
                    },
                    "file_path": {
                        "type": "string",
                        "description": "Optional file, directory, or glob restricting the search, project-relative or absolute inside the active workspace. A directory searches every file under it; a selector that names no workspace file or directory is returned in unmatched_paths instead of silently searching nothing, and one that names an analyzer-owned path (git metadata, generated analyzer state, store files) is returned in analyzer_owned_paths with its class."
                    },
                    "context_lines": {
                        "type": "integer",
                        "default": 2,
                        "minimum": 0,
                        "description": "Number of context lines to include before and after each match."
                    },
                    "case_insensitive": {
                        "type": "boolean",
                        "default": false,
                        "description": "Whether to ignore case when matching."
                    }
                },
                "required": ["patterns"]
            }),
        ),
        tool_descriptor(
            "find_files_containing",
            "Find files whose contents match any of the given regular expressions. Binary files and files outside the workspace's gitignore-respecting walk are skipped.",
            json!({
                "type": "object",
                "properties": {
                    "patterns": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Regular expressions to match against file contents."
                    },
                    "limit": {
                        "type": "integer",
                        "default": 50,
                        "minimum": 1,
                        "description": "Maximum number of matching files to return."
                    },
                    "case_insensitive": {
                        "type": "boolean",
                        "default": false,
                        "description": "Whether to ignore case when matching."
                    }
                },
                "required": ["patterns"]
            }),
        ),
    ]
}
