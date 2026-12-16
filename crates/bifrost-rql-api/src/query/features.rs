use super::ir::{CodeQuerySeed, Pattern};
use brokk_bifrost_core::analyzer::structural::kinds::{NormalizedKind, Role};

impl CodeQuerySeed {
    pub fn referenced_kinds(&self) -> Vec<NormalizedKind> {
        let mut kinds = Vec::new();
        self.walk_patterns(|pattern, _, _| {
            kinds.extend(pattern.kinds.iter().copied());
            kinds.extend(pattern.not_kinds.iter().copied());
        });
        kinds.sort_unstable();
        kinds.dedup();
        kinds
    }

    pub fn used_roles(&self) -> Vec<Role> {
        let mut roles = Vec::new();
        self.walk_patterns(|_, role, _| {
            if let Some(role) = role {
                roles.push(role);
            }
        });
        roles.sort_unstable();
        roles.dedup();
        roles
    }

    /// Visit every authored pattern and its role in executor feature order.
    #[doc(hidden)]
    pub fn walk_patterns(&self, mut visit: impl FnMut(&Pattern, Option<Role>, &[NormalizedKind])) {
        self.walk_patterns_with_owners(|pattern, role, kinds, _, _, _, _| {
            visit(pattern, role, kinds)
        });
    }

    pub(crate) fn walk_patterns_with_owners(
        &self,
        mut visit: impl FnMut(
            &Pattern,
            Option<Role>,
            &[NormalizedKind],
            &[NormalizedKind],
            &[NormalizedKind],
            bool,
            bool,
        ),
    ) {
        for (root, negated) in [
            (Some(&self.root), false),
            (self.inside.as_ref(), false),
            (self.inside_decl.as_ref(), false),
            (self.inside_iteration.as_ref(), false),
            (self.not_inside.as_ref(), true),
        ] {
            if let Some(root) = root {
                walk_patterns(root, negated, &mut visit);
            }
        }
    }
}

#[derive(Clone, Default)]
struct KindContext {
    kinds: Vec<NormalizedKind>,
    excluded: Vec<NormalizedKind>,
}

struct Pending<'a> {
    pattern: &'a Pattern,
    role: Option<Role>,
    context: KindContext,
    owner: KindContext,
    negated: bool,
}

impl<'a> Pending<'a> {
    fn same_node(pattern: &'a Pattern, context: &KindContext, negated: bool) -> Self {
        Self {
            pattern,
            role: None,
            context: context.clone(),
            owner: KindContext::default(),
            negated,
        }
    }

    fn reset_node(
        pattern: &'a Pattern,
        role: Option<Role>,
        owner: &KindContext,
        negated: bool,
    ) -> Self {
        Self {
            pattern,
            role,
            context: KindContext::default(),
            owner: owner.clone(),
            negated,
        }
    }
}

fn walk_patterns(
    pattern: &Pattern,
    negated: bool,
    visit: &mut impl FnMut(
        &Pattern,
        Option<Role>,
        &[NormalizedKind],
        &[NormalizedKind],
        &[NormalizedKind],
        bool,
        bool,
    ),
) {
    let empty = KindContext::default();
    let mut pending = vec![Pending::same_node(pattern, &empty, negated)];
    while let Some(Pending {
        pattern,
        role,
        mut context,
        owner,
        negated,
    }) = pending.pop()
    {
        if !pattern.kinds.is_empty() {
            context.kinds.clone_from(&pattern.kinds);
        }
        context.excluded.extend_from_slice(&pattern.not_kinds);
        visit(
            pattern,
            role,
            &context.kinds,
            &owner.kinds,
            &owner.excluded,
            negated,
            role.is_some(),
        );
        if let Some(child) = &pattern.not {
            pending.push(Pending::same_node(child, &context, true));
        }
        for child in pattern.all.iter().chain(pattern.any.iter()) {
            pending.push(Pending::same_node(child, &context, negated));
        }
        for child in [
            pattern.has.as_deref(),
            pattern.each.as_deref(),
            pattern.local_value.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            pending.push(Pending::reset_node(child, None, &empty, negated));
        }
        if let Some(child) = pattern.not_has.as_deref() {
            pending.push(Pending::reset_node(child, None, &empty, true));
        }
        if let Some(count) = &pattern.count {
            visit(
                pattern,
                Some(count.role),
                &context.kinds,
                &context.kinds,
                &context.excluded,
                negated,
                false,
            );
            pending.push(Pending::reset_node(&count.pattern, None, &empty, negated));
        }
        for &role in Role::single_target_roles() {
            if let Some(child) = pattern.single_role_pattern(role) {
                pending.push(Pending::reset_node(child, Some(role), &context, negated));
            }
        }
        for &role in Role::list_target_roles() {
            for child in pattern.list_role_patterns(role) {
                pending.push(Pending::reset_node(child, Some(role), &context, negated));
            }
        }
        for (_, child) in &pattern.kwargs {
            pending.push(Pending::reset_node(
                child,
                Some(Role::Kwarg),
                &context,
                negated,
            ));
        }
    }
}
