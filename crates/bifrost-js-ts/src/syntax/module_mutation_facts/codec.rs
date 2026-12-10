//! Position-free workspace projection. Positions reconstructed here are only
//! event ordinals and must never be used for source-local mutation_at queries.
use super::*;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Projection {
    version: u32,
    coverage: Coverage,
    names: Vec<String>,
    scopes: Vec<Scope>,
    paths: Vec<PathNode>,
    events: Vec<EventKind>,
}

pub fn encode_projection(document: &Document) -> Result<String, serde_json::Error> {
    serde_json::to_string(&Projection {
        version: 1,
        coverage: document.coverage,
        names: document.names.values.clone(),
        scopes: document.scopes.clone(),
        paths: document.paths.clone(),
        events: document
            .events
            .iter()
            .map(|event| event.kind.clone())
            .collect(),
    })
}

/// Decode untrusted persisted input, validating every reference before folding.
pub fn decode_projection(json: &str) -> Result<Document, String> {
    let projection: Projection = serde_json::from_str(json).map_err(|e| e.to_string())?;
    if projection.version != 1 {
        return Err("unknown mutation fact version".into());
    }
    let mut names = Names::default();
    for (index, name) in projection.names.iter().enumerate() {
        if index > u32::MAX as usize || names.get(name).is_some() {
            return Err("duplicate or excessive mutation fact names".into());
        }
        names.intern(name);
    }
    let name_ok = |id: NameId| (id as usize) < projection.names.len();
    let access_ok = |access: &Access| match access {
        Access::Named(name) => name_ok(*name),
        _ => true,
    };
    let mut bindings = 0usize;
    let mut patterns = 0usize;
    for event in &projection.events {
        match event {
            EventKind::Binding { id, .. } => {
                if *id as usize != bindings {
                    return Err("non-dense binding ID".into());
                }
                bindings += 1;
            }
            EventKind::Pattern { id, .. } => {
                if *id as usize != patterns {
                    return Err("non-dense pattern ID".into());
                }
                patterns += 1;
            }
            _ => {}
        }
    }
    let scope_ok = |id: ScopeId| (id as usize) < projection.scopes.len();
    let binding_ok = |id: BindingId| (id as usize) < bindings;
    let pattern_ok = |id: PatternId| (id as usize) < patterns;
    let path_ok = |id: PathId| (id as usize) < projection.paths.len();
    for (index, path) in projection.paths.iter().enumerate() {
        let valid = match path {
            PathNode::Member { parent, access } => (*parent as usize) < index && access_ok(access),
            PathNode::Root(Root::Identifier {
                name,
                scope,
                exact_import,
            }) => {
                name_ok(*name) && scope.is_none_or(scope_ok) && exact_import.is_none_or(binding_ok)
            }
            PathNode::Root(Root::Require { specifier }) => name_ok(*specifier),
            PathNode::Root(Root::Other) => true,
        };
        if !valid {
            return Err("invalid path parent or root reference".into());
        }
    }
    for event in &projection.events {
        let valid = match event {
            EventKind::ModuleLoad {
                binding_ids,
                context,
                specifier,
                ..
            } => {
                name_ok(*specifier)
                    && binding_ids.iter().copied().all(binding_ok)
                    && match context {
                        LoadContext::PatternValue(id) => pattern_ok(*id),
                        _ => true,
                    }
            }
            EventKind::Binding {
                scope,
                name,
                specifier,
                imported_name,
                ..
            } => {
                scope.is_none_or(scope_ok)
                    && name_ok(*name)
                    && name_ok(*specifier)
                    && imported_name.is_none_or(name_ok)
            }
            EventKind::Pattern { path, entries, .. } => {
                path_ok(*path)
                    && entries.iter().all(|entry| {
                        access_ok(&entry.key)
                            && match &entry.destination {
                                PatternDestination::Bound { scope, name } => {
                                    scope_ok(*scope) && name_ok(*name)
                                }
                                _ => true,
                            }
                    })
            }
            EventKind::Write {
                path,
                fallback_root,
                fallback_access,
                ..
            } => {
                path_ok(*path)
                    && fallback_root.is_none_or(path_ok)
                    && fallback_access.as_ref().is_none_or(access_ok)
            }
            EventKind::Use { path, context, .. } => {
                path_ok(*path)
                    && match context {
                        UseContext::PatternValue(id) => pattern_ok(*id),
                        _ => true,
                    }
            }
            EventKind::ModulePresence { specifier } => name_ok(*specifier),
            EventKind::EscapedIdentifier => true,
        };
        if !valid {
            return Err("invalid mutation fact reference".into());
        }
    }
    Ok(Document {
        coverage: projection.coverage,
        names,
        scopes: projection.scopes,
        paths: projection.paths,
        events: projection
            .events
            .into_iter()
            .enumerate()
            .map(|(ordinal, kind)| Event {
                position: Position {
                    range: Range {
                        start_byte: ordinal,
                        end_byte: ordinal,
                        start_line: 0,
                        end_line: 0,
                    },
                    statement_start: None,
                },
                kind,
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18394: missing nullable codec keys must not erase exact import evidence"
    )]
    fn nullable_fields_require_explicit_null() {
        let mut names = Names::default();
        names.intern("name");
        let position = Position {
            range: Range {
                start_byte: 0,
                end_byte: 0,
                start_line: 0,
                end_line: 0,
            },
            statement_start: None,
        };
        let document = Document {
            coverage: Coverage::Complete,
            names,
            scopes: vec![],
            paths: vec![PathNode::Root(Root::Identifier {
                name: 0,
                scope: None,
                exact_import: None,
            })],
            events: vec![
                Event {
                    position,
                    kind: EventKind::Binding {
                        id: 0,
                        name: 0,
                        scope: None,
                        specifier: 0,
                        kind: BindingKind::Namespace,
                        origin: BindingOrigin::Import,
                        imported_name: None,
                    },
                },
                Event {
                    position,
                    kind: EventKind::Write {
                        path: 0,
                        path_ok: true,
                        fallback_root: None,
                        fallback_access: None,
                    },
                },
            ],
        };
        let encoded = encode_projection(&document).unwrap();
        assert!(
            decode_projection(&encoded).is_ok(),
            "explicit null must decode"
        );
        let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        for (array, index, variant, field) in [
            ("paths", 0, "a", "d"),
            ("paths", 0, "a", "e"),
            ("events", 0, "c", "d"),
            ("events", 0, "c", "r"),
            ("events", 1, "e", "z"),
            ("events", 1, "e", "A"),
        ] {
            let mut damaged = value.clone();
            let object = if array == "paths" {
                damaged[array][index][variant]["a"].as_object_mut().unwrap()
            } else {
                damaged[array][index][variant].as_object_mut().unwrap()
            };
            assert_eq!(object.remove(field), Some(serde_json::Value::Null));
            assert!(
                decode_projection(&damaged.to_string()).is_err(),
                "missing {array}.{variant}.{field} must fail"
            );
        }
    }
}
