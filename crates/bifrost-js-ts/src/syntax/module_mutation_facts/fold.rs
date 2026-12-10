use std::collections::VecDeque;

use brokk_bifrost_core::hash::{HashMap, HashSet};

use super::{
    Access, BindingId, BindingKind, BindingOrigin, Coverage, Document, EventKind, FoldOutcome,
    LoadContext, NameId, PathId, PathNode, PatternDestination, PatternId, Position, Root, ScopeId,
    UseContext,
};
use crate::syntax::{
    JsTsModuleMemberMutation, JsTsModuleMemberWrites, ModuleRefusalOrder, join_module_refusal,
    mutation_start_byte,
};

const FOLD_WORK_LIMIT: usize = 200_000;
// Charge the same deterministic total that is reported to the caller.
macro_rules! charge_fold {
    ($work:ident, $amount:expr) => {{
        $work = $work.saturating_add($amount);
        if $work > FOLD_WORK_LIMIT {
            return FoldOutcome {
                writes: refusal(JsTsModuleMemberMutation::Budget),
                work_units: $work,
            };
        }
    }};
}

type Alias = (NameId, ScopeId);
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Member {
    Named(NameId),
    Any,
}
type Edge = (Option<Alias>, Member, Position);

#[derive(Default)]
struct Writes {
    every_member: Option<JsTsModuleMemberMutation>,
    every_order: Option<ModuleRefusalOrder>,
    named: HashMap<NameId, brokk_bifrost_core::analyzer::Range>,
    named_order: HashMap<NameId, ModuleRefusalOrder>,
}
impl Writes {
    fn finish(self, document: &Document) -> JsTsModuleMemberWrites {
        JsTsModuleMemberWrites {
            every_member: self.every_member,
            every_order: self.every_order,
            named: self
                .named
                .into_iter()
                .map(|(id, range)| (document.names.text(id).to_owned(), range))
                .collect(),
            named_order: self
                .named_order
                .into_iter()
                .map(|(id, order)| (document.names.text(id).to_owned(), order))
                .collect(),
        }
    }
}

#[derive(Clone, Copy)]
struct Binding {
    specifier: NameId,
    kind: BindingKind,
    imported_name: Option<NameId>,
}

struct Inputs<'a> {
    owner: Option<NameId>,
    bindings: Vec<Binding>,
    scoped: HashSet<(NameId, Option<ScopeId>)>,
    document: &'a Document,
    roots: Vec<usize>,
    first_paths: Vec<Option<usize>>,
}

impl<'a> Inputs<'a> {
    fn new(document: &'a Document, owner: &'a str) -> Self {
        let owner = document.names.get(owner);
        let mut bindings = Vec::new();
        let mut scoped = HashSet::default();
        let mut roots = Vec::with_capacity(document.paths.len());
        let mut first_paths = Vec::with_capacity(document.paths.len());
        for (index, path) in document.paths.iter().enumerate() {
            match path {
                PathNode::Root(_) => {
                    roots.push(index);
                    first_paths.push(None);
                }
                PathNode::Member { parent, .. } => {
                    let parent = *parent as usize;
                    let root = *roots.get(parent).expect("path parents precede children");
                    let first = first_paths
                        .get(parent)
                        .copied()
                        .expect("path parents precede children")
                        .or(Some(index));
                    roots.push(root);
                    first_paths.push(first);
                }
            }
        }
        for event in &document.events {
            if let EventKind::Binding {
                id,
                name,
                scope,
                specifier,
                kind,
                origin,
                imported_name,
            } = &event.kind
            {
                assert_eq!(*id as usize, bindings.len(), "binding IDs are dense");
                if Some(*specifier) == owner
                    && matches!(
                        origin,
                        BindingOrigin::ScopedRequire | BindingOrigin::ImportEquals
                    )
                {
                    if let Some(scope) = scope {
                        scoped.insert((*name, Some(*scope)));
                    }
                    if *origin == BindingOrigin::ImportEquals {
                        scoped.insert((*name, None));
                    }
                }
                bindings.push(Binding {
                    specifier: *specifier,
                    kind: *kind,
                    imported_name: *imported_name,
                });
            }
        }
        Self {
            owner,
            bindings,
            scoped,
            document,
            roots,
            first_paths,
        }
    }

    fn root(&self, path: PathId) -> &'a Root {
        let index = *self.roots.get(path as usize).expect("valid path ID");
        let PathNode::Root(root) = &self.document.paths[index] else {
            unreachable!("root index points to a root")
        };
        root
    }

    fn first(&self, path: PathId) -> Option<&'a Access> {
        let index = *self.first_paths.get(path as usize).expect("valid path ID");
        let PathNode::Member { access, .. } = &self.document.paths[index?] else {
            unreachable!("access index points to a member")
        };
        Some(access)
    }

    fn binding(&self, id: BindingId) -> Binding {
        *self
            .bindings
            .get(id as usize)
            .expect("valid imported binding ID")
    }

    fn object(&self, root: &Root) -> bool {
        match root {
            Root::Require { specifier } => Some(*specifier) == self.owner,
            Root::Identifier {
                name,
                scope,
                exact_import,
            } => {
                let imported = exact_import.is_some_and(|id| {
                    let binding = self.binding(id);
                    Some(binding.specifier) == self.owner
                        && matches!(
                            binding.kind,
                            BindingKind::Namespace | BindingKind::Default | BindingKind::CommonJs
                        )
                });
                imported || self.scoped.contains(&(*name, *scope))
            }
            Root::Other => false,
        }
    }
}

fn refusal(mutation: JsTsModuleMemberMutation) -> JsTsModuleMemberWrites {
    JsTsModuleMemberWrites {
        every_member: Some(mutation),
        named: HashMap::default(),
        every_order: Some(ModuleRefusalOrder::Always(mutation)),
        named_order: HashMap::default(),
    }
}

fn written(access: &Access) -> Option<Member> {
    match access {
        Access::Named(name) => Some(Member::Named(*name)),
        Access::Dynamic | Access::Unsupported => Some(Member::Any),
        Access::Index(_) => None,
    }
}

fn pattern_member(access: &Access) -> Member {
    match access {
        Access::Named(name) => Member::Named(*name),
        Access::Index(_) | Access::Dynamic | Access::Unsupported => Member::Any,
    }
}

fn object_escape_free(
    context: UseContext,
    tracked: &HashSet<PatternId>,
    patterns: &HashMap<PatternId, (bool, bool)>,
) -> bool {
    match context {
        UseContext::Declaration | UseContext::Import | UseContext::MemberObject => true,
        UseContext::PatternValue(id) => {
            tracked.contains(&id)
                && patterns
                    .get(&id)
                    .is_some_and(|(exported, shape)| !exported && *shape)
        }
        _ => false,
    }
}

fn base_escape_free(context: UseContext) -> bool {
    matches!(
        context,
        UseContext::Declaration | UseContext::Import | UseContext::MemberObject
    )
}

fn order(position: Position, mutation: JsTsModuleMemberMutation) -> ModuleRefusalOrder {
    position
        .statement_start
        .map_or(ModuleRefusalOrder::Always(mutation), |start| {
            ModuleRefusalOrder::Statement(start, mutation)
        })
}

fn record_every(
    writes: &mut Writes,
    mutation: JsTsModuleMemberMutation,
    position: Position,
    ordered: bool,
) {
    if writes
        .every_member
        .is_none_or(|old| mutation_start_byte(mutation) < mutation_start_byte(old))
    {
        writes.every_member = Some(mutation);
    }
    if ordered {
        join_module_refusal(&mut writes.every_order, order(position, mutation));
    }
}

fn record_named(writes: &mut Writes, name: NameId, position: Position, ordered: bool) {
    let range = position.range;
    writes
        .named
        .entry(name)
        .and_modify(|old| {
            if range.start_byte < old.start_byte {
                *old = range;
            }
        })
        .or_insert(range);
    if ordered {
        let mut existing = writes.named_order.get(&name).copied();
        join_module_refusal(
            &mut existing,
            order(position, JsTsModuleMemberMutation::Write(range)),
        );
        writes
            .named_order
            .insert(name, existing.expect("recorded order"));
    }
}

fn record_member(
    writes: &mut Writes,
    member: Member,
    position: Position,
    ordered: bool,
    any_is_write: bool,
) {
    match member {
        Member::Named(name) => record_named(writes, name, position, ordered),
        Member::Any => {
            let mutation = if any_is_write {
                JsTsModuleMemberMutation::Write(position.range)
            } else {
                JsTsModuleMemberMutation::Escape(position.range)
            };
            record_every(writes, mutation, position, ordered);
        }
    }
}

fn load_escapes(
    kind: super::ModuleLoadKind,
    context: LoadContext,
    tracked: &HashSet<PatternId>,
    patterns: &HashMap<PatternId, (bool, bool)>,
    nested: bool,
) -> bool {
    use super::ModuleLoadKind;
    match kind {
        ModuleLoadKind::StaticImport => false,
        ModuleLoadKind::RequireUntracked | ModuleLoadKind::DynamicImport => true,
        ModuleLoadKind::RequireTracked => match context {
            LoadContext::CommonlyFollowed => false,
            LoadContext::Spread => nested,
            LoadContext::PatternValue(id) => {
                nested && !object_escape_free(UseContext::PatternValue(id), tracked, patterns)
            }
            LoadContext::Other => true,
        },
    }
}

/// Fold the base mutation proof for one owner under the deterministic cap.
pub fn fold_base(document: &Document, owner: &str) -> FoldOutcome {
    if document.coverage == Coverage::FixedCap {
        return FoldOutcome {
            writes: refusal(JsTsModuleMemberMutation::Budget),
            work_units: 0,
        };
    }
    let mut work = 0usize;
    charge_fold!(
        work,
        document
            .events
            .len()
            .saturating_mul(2)
            .saturating_add(document.paths.len())
    );
    let inputs = Inputs::new(document, owner);
    let owner = inputs.owner;
    let mut writes = Writes::default();
    let empty_tracked = HashSet::default();
    let empty_patterns = HashMap::default();
    for event in &document.events {
        let position = event.position;
        match &event.kind {
            EventKind::ModuleLoad {
                kind,
                specifier,
                context,
                ..
            } if Some(*specifier) == owner
                && load_escapes(*kind, *context, &empty_tracked, &empty_patterns, false) =>
            {
                record_every(
                    &mut writes,
                    JsTsModuleMemberMutation::Escape(position.range),
                    position,
                    true,
                );
            }
            EventKind::Write {
                path,
                path_ok,
                fallback_root,
                fallback_access,
            } => {
                let member = if *path_ok {
                    inputs
                        .object(inputs.root(*path))
                        .then(|| inputs.first(*path).and_then(written))
                        .flatten()
                } else {
                    fallback_root
                        .as_ref()
                        .filter(|root| inputs.object(inputs.root(**root)))
                        .and(fallback_access.as_ref())
                        .and_then(written)
                };
                if let Some(member) = member {
                    record_member(&mut writes, member, position, true, true);
                }
            }
            EventKind::Use {
                path,
                context,
                object_identifier: true,
                ..
            } if inputs.object(inputs.root(*path)) && !base_escape_free(*context) => {
                record_every(
                    &mut writes,
                    JsTsModuleMemberMutation::Escape(position.range),
                    position,
                    true,
                );
            }
            _ => {}
        }
    }
    FoldOutcome {
        writes: writes.finish(document),
        work_units: work,
    }
}

fn source_key(root: &Root) -> Option<Alias> {
    match root {
        Root::Identifier {
            name,
            scope: Some(scope),
            ..
        } => Some((*name, *scope)),
        _ => None,
    }
}

fn note_escape(slot: &mut Option<Position>, position: Position) {
    if slot.is_none_or(|old| position.range.start_byte < old.range.start_byte) {
        *slot = Some(position);
    }
}

fn named_alias(
    inputs: &Inputs<'_>,
    root: &Root,
    members: &HashMap<Alias, Member>,
) -> Option<Member> {
    let Root::Identifier {
        name,
        scope,
        exact_import,
    } = root
    else {
        return None;
    };
    if let Some(member) = scope.and_then(|scope| members.get(&(*name, scope))) {
        return Some(*member);
    }
    let binding = inputs.binding((*exact_import)?);
    (binding.kind == BindingKind::Named && Some(binding.specifier) == inputs.owner)
        .then(|| binding.imported_name.map(Member::Named))
        .flatten()
}

/// Fold the nested mutation proof for one owner under the deterministic cap.
pub fn fold_nested(document: &Document, owner: &str) -> FoldOutcome {
    if document.coverage == Coverage::FixedCap {
        return FoldOutcome {
            writes: refusal(JsTsModuleMemberMutation::Budget),
            work_units: 0,
        };
    }
    // Building the binding index and scanning the seed events both visit the document.
    let mut work = 0usize;
    charge_fold!(
        work,
        document
            .events
            .len()
            .saturating_mul(2)
            .saturating_add(document.paths.len())
    );
    let inputs = Inputs::new(document, owner);
    let owner = inputs.owner;
    let mut presence = false;
    let mut escaped = None;
    let mut queue = VecDeque::new();
    let mut patterns = HashMap::default();
    for event in &document.events {
        match &event.kind {
            EventKind::ModulePresence { specifier } if Some(*specifier) == owner => presence = true,
            EventKind::EscapedIdentifier => note_escape(&mut escaped, event.position),
            EventKind::Binding {
                name,
                scope,
                specifier,
                kind,
                origin,
                imported_name,
                ..
            } if Some(*specifier) == owner => {
                presence = true;
                let Some(scope) = scope else { continue };
                let state = match origin {
                    BindingOrigin::ScopedRequire | BindingOrigin::ImportEquals => None,
                    _ => match kind {
                        BindingKind::Namespace | BindingKind::Default | BindingKind::CommonJs => {
                            None
                        }
                        BindingKind::Named => {
                            Some((*imported_name).map_or(Member::Any, Member::Named))
                        }
                        BindingKind::Glob => continue,
                    },
                };
                queue.push_back(((*name, *scope), state));
            }
            EventKind::Pattern {
                id,
                exported,
                escape_free_shape,
                ..
            } => {
                assert!(
                    patterns
                        .insert(*id, (*exported, *escape_free_shape))
                        .is_none(),
                    "pattern IDs are unique"
                );
            }
            _ => {}
        }
    }
    if presence && let Some(position) = escaped {
        return FoldOutcome {
            writes: refusal(JsTsModuleMemberMutation::Escape(position.range)),
            work_units: work,
        };
    }
    let mut edges: HashMap<Alias, Vec<Edge>> = HashMap::default();
    let mut tracked_candidates: Vec<(PatternId, Option<Alias>, bool)> = Vec::new();
    let mut earliest_escape = None;
    for event in &document.events {
        charge_fold!(work, 1);
        let EventKind::Pattern {
            id,
            path,
            path_ok,
            exported,
            unsupported,
            entries,
            ..
        } = &event.kind
        else {
            continue;
        };
        if !path_ok {
            continue;
        }
        let source = inputs.root(*path);
        let key = source_key(source);
        let direct = matches!(source, Root::Require { specifier } if Some(*specifier) == owner);
        if key.is_none() && !direct {
            continue;
        }
        if *exported && direct {
            note_escape(&mut earliest_escape, event.position);
        }
        if *unsupported {
            if direct {
                note_escape(&mut earliest_escape, event.position);
            } else if let Some(key) = key {
                edges
                    .entry(key)
                    .or_default()
                    .push((None, Member::Any, event.position));
            }
            continue;
        }
        let first = inputs.first(*path).map(pattern_member);
        let mut fully_registered = true;
        for entry in entries {
            charge_fold!(work, 1);
            let destination = match &entry.destination {
                PatternDestination::MissingBinder => {
                    fully_registered = false;
                    if direct {
                        note_escape(&mut earliest_escape, event.position);
                    } else if let Some(key) = key {
                        edges
                            .entry(key)
                            .or_default()
                            .push((None, Member::Any, event.position));
                    }
                    continue;
                }
                PatternDestination::MissingScope => {
                    if direct {
                        note_escape(&mut earliest_escape, event.position);
                    } else {
                        fully_registered = false;
                    }
                    continue;
                }
                PatternDestination::Bound { name, scope } => (*name, *scope),
            };
            let member = first.unwrap_or_else(|| pattern_member(&entry.key));
            if direct {
                queue.push_back((destination, Some(member)));
            } else if let Some(key) = key {
                edges
                    .entry(key)
                    .or_default()
                    .push((Some(destination), member, event.position));
            }
        }
        if fully_registered {
            tracked_candidates.push((*id, key, direct));
        }
    }
    let mut seen = HashSet::default();
    let mut states: HashMap<Alias, Vec<Option<Member>>> = HashMap::default();
    while let Some((key, state)) = queue.pop_front() {
        charge_fold!(work, 1);
        if !seen.insert((key, state)) {
            continue;
        }
        states.entry(key).or_default().push(state);
        if let Some(outgoing) = edges.get(&key) {
            for (destination, property, position) in outgoing {
                charge_fold!(work, 1);
                let Some(destination) = destination else {
                    note_escape(&mut earliest_escape, *position);
                    continue;
                };
                queue.push_back((*destination, Some(state.unwrap_or(*property))));
            }
        }
    }
    if let Some(position) = earliest_escape {
        return FoldOutcome {
            writes: refusal(JsTsModuleMemberMutation::Escape(position.range)),
            work_units: work,
        };
    }
    charge_fold!(work, tracked_candidates.len());
    let tracked: HashSet<PatternId> = tracked_candidates
        .into_iter()
        .filter_map(|(id, key, direct)| {
            (direct || key.as_ref().is_some_and(|key| states.contains_key(key))).then_some(id)
        })
        .collect();
    let mut members: HashMap<Alias, Member> = HashMap::default();
    for (key, values) in states {
        for member in values.into_iter().flatten() {
            charge_fold!(work, 1);
            members
                .entry(key)
                .and_modify(|old| {
                    if *old != member {
                        *old = Member::Any;
                    }
                })
                .or_insert(member);
        }
    }
    let mut writes = Writes::default();
    for event in &document.events {
        charge_fold!(work, 1);
        let position = event.position;
        match &event.kind {
            EventKind::ModuleLoad {
                kind,
                specifier,
                context,
                ..
            } if Some(*specifier) == owner
                && load_escapes(*kind, *context, &tracked, &patterns, true) =>
            {
                record_every(
                    &mut writes,
                    JsTsModuleMemberMutation::Escape(position.range),
                    position,
                    false,
                );
            }
            EventKind::Write {
                path,
                path_ok,
                fallback_root,
                fallback_access,
            } => {
                let member = if *path_ok {
                    named_alias(&inputs, inputs.root(*path), &members)
                        .and_then(|alias| inputs.first(*path).is_some().then_some(alias))
                        .or_else(|| {
                            inputs
                                .object(inputs.root(*path))
                                .then(|| inputs.first(*path).and_then(written))
                                .flatten()
                        })
                } else {
                    fallback_root
                        .as_ref()
                        .filter(|root| inputs.object(inputs.root(**root)))
                        .and(fallback_access.as_ref())
                        .and_then(written)
                };
                if let Some(member) = member {
                    record_member(&mut writes, member, position, false, true);
                }
            }
            EventKind::Use {
                path,
                path_ok,
                context,
                object_identifier,
                named_identifier,
            } => {
                let safe = object_escape_free(*context, &tracked, &patterns);
                if !object_identifier
                    && !named_identifier
                    && *path_ok
                    && !safe
                    && *context != UseContext::DirectCallee
                {
                    let member = named_alias(&inputs, inputs.root(*path), &members).or_else(|| {
                        inputs
                            .object(inputs.root(*path))
                            .then(|| inputs.first(*path).and_then(written))
                            .flatten()
                    });
                    if inputs.first(*path).is_some()
                        && let Some(member) = member
                    {
                        record_member(&mut writes, member, position, false, false);
                    }
                }
                if *named_identifier
                    && !safe
                    && !matches!(
                        context,
                        UseContext::ImportSpecifier
                            | UseContext::PatternOther
                            | UseContext::DirectCallee
                            | UseContext::AssignmentTarget
                    )
                    && let Some(member) = named_alias(&inputs, inputs.root(*path), &members)
                {
                    record_member(&mut writes, member, position, false, false);
                }
                if *object_identifier && inputs.object(inputs.root(*path)) && !safe {
                    record_every(
                        &mut writes,
                        JsTsModuleMemberMutation::Escape(position.range),
                        position,
                        false,
                    );
                }
            }
            _ => {}
        }
    }
    FoldOutcome {
        writes: writes.finish(document),
        work_units: work,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax::module_mutation_facts::{Event, Scope, ScopeEnvironment};
    use brokk_bifrost_core::analyzer::Range;

    fn event(byte: usize, kind: EventKind) -> Event {
        Event {
            position: Position {
                range: Range {
                    start_byte: byte,
                    end_byte: byte + 1,
                    start_line: 1,
                    end_line: 1,
                },
                statement_start: Some(byte),
            },
            kind,
        }
    }

    fn id(name: &str) -> NameId {
        ["ns", "a", "b", "pkg", "first", "second", "again"]
            .iter()
            .position(|n| *n == name)
            .unwrap() as NameId
    }

    fn root(name: &str) -> Root {
        Root::Identifier {
            name: id(name),
            scope: Some(0),
            exact_import: None,
        }
    }

    fn root_id(name: &str) -> PathId {
        match name {
            "ns" => 0,
            "a" => 1,
            "b" => 2,
            _ => unreachable!(),
        }
    }

    fn pattern(pattern_id: PatternId, source: &str, key: &str, destination: &str) -> Event {
        event(
            pattern_id as usize + 1,
            EventKind::Pattern {
                id: pattern_id,
                path: root_id(source),
                path_ok: true,
                escaped_path: false,
                exported: false,
                unsupported: false,
                escape_free_shape: true,
                entries: vec![super::super::PatternEntry {
                    key: Access::Named(id(key)),
                    key_plain: true,
                    value_plain: true,
                    destination: PatternDestination::Bound {
                        name: id(destination),
                        scope: 0,
                    },
                }],
            },
        )
    }

    fn binding() -> Event {
        event(
            0,
            EventKind::Binding {
                id: 0,
                name: id("ns"),
                scope: Some(0),
                specifier: id("pkg"),
                kind: BindingKind::Namespace,
                origin: BindingOrigin::Import,
                imported_name: None,
            },
        )
    }

    fn document(events: Vec<Event>) -> Document {
        Document {
            coverage: Coverage::Complete,
            names: {
                let mut names = super::super::Names::default();
                for name in ["ns", "a", "b", "pkg", "first", "second", "again"] {
                    names.intern(name);
                }
                names
            },
            scopes: vec![Scope {
                environment: ScopeEnvironment::Ordinary,
                complete: true,
            }],
            paths: vec![
                PathNode::Root(root("ns")),
                PathNode::Root(root("a")),
                PathNode::Root(root("b")),
            ],
            events,
        }
    }

    #[test]
    fn nested_pattern_graph_preserves_first_member_through_cycles() {
        let doc = document(vec![
            binding(),
            pattern(0, "ns", "first", "a"),
            pattern(1, "a", "second", "b"),
            pattern(2, "b", "again", "a"),
            event(
                30,
                EventKind::Use {
                    path: root_id("b"),
                    path_ok: true,
                    context: UseContext::Value,
                    object_identifier: true,
                    named_identifier: true,
                },
            ),
        ]);
        let nested = fold_nested(&doc, "pkg").writes;
        assert!(
            matches!(nested.mutation("first"), Some(JsTsModuleMemberMutation::Write(range)) if range.start_byte == 30)
        );
        assert_eq!(nested.mutation("second"), None);
        assert_eq!(fold_base(&doc, "pkg").writes.mutation("first"), None);
        assert_eq!(fold_nested(&doc, "other").writes.mutation("first"), None);
    }

    #[test]
    fn fixed_cap_refuses_every_owner_and_member() {
        let mut doc = document(vec![binding()]);
        doc.coverage = Coverage::FixedCap;
        for owner in ["pkg", "other"] {
            assert_eq!(
                fold_base(&doc, owner).writes.mutation("x"),
                Some(JsTsModuleMemberMutation::Budget)
            );
            assert_eq!(
                fold_nested(&doc, owner).writes.mutation("x"),
                Some(JsTsModuleMemberMutation::Budget)
            );
        }
    }

    #[test]
    fn shared_path_prefix_uses_the_root_access() {
        let mut doc = document(vec![binding()]);
        doc.paths = vec![
            PathNode::Root(Root::Identifier {
                name: id("ns"),
                scope: Some(0),
                exact_import: Some(0),
            }),
            PathNode::Member {
                parent: 0,
                access: Access::Named(id("first")),
            },
            PathNode::Member {
                parent: 1,
                access: Access::Named(id("second")),
            },
        ];
        doc.events.push(event(
            30,
            EventKind::Write {
                path: 2,
                path_ok: true,
                fallback_root: None,
                fallback_access: None,
            },
        ));
        assert!(matches!(
            fold_base(&doc, "pkg").writes.mutation("first"),
            Some(JsTsModuleMemberMutation::Write(_))
        ));
        assert_eq!(fold_base(&doc, "pkg").writes.mutation("second"), None);
    }

    #[test]
    fn duplicate_graph_work_is_bounded_before_deduplication() {
        let mut doc = document(vec![binding()]);
        let mut p = pattern(0, "ns", "first", "a");
        let EventKind::Pattern { entries, .. } = &mut p.kind else {
            unreachable!()
        };
        entries.resize(FOLD_WORK_LIMIT / 2 + 1, entries[0].clone());
        doc.events.push(p);
        let result = fold_nested(&doc, "pkg");
        assert_eq!(
            result.writes.mutation("x"),
            Some(JsTsModuleMemberMutation::Budget)
        );
        assert!(result.work_units >= FOLD_WORK_LIMIT);
        assert_eq!(fold_nested(&doc, "other").writes.mutation("x"), None);
    }

    #[test]
    fn nested_conflicting_aliases_refuse_every_member() {
        let doc = document(vec![
            binding(),
            pattern(0, "ns", "first", "a"),
            pattern(1, "ns", "second", "a"),
            event(
                30,
                EventKind::Use {
                    path: root_id("a"),
                    path_ok: true,
                    context: UseContext::Value,
                    object_identifier: true,
                    named_identifier: true,
                },
            ),
        ]);
        let writes = fold_nested(&doc, "pkg").writes;
        assert!(
            matches!(writes.mutation("unrelated"), Some(JsTsModuleMemberMutation::Escape(range)) if range.start_byte == 30)
        );
    }
}
