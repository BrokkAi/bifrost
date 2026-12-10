use super::parser::ParserContext;
use super::*;

impl RegexParser<'_> {
    pub(super) fn sequence_first_set_admitted(
        &self,
        sequence: usize,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Option<CharacterSet>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        let mut result = CharacterSet { ranges: Vec::new() };
        let mut consumed = false;
        for fact in self
            .facts
            .iter()
            .filter(|fact| fact.parent == Some(sequence))
        {
            if fact.kind == NormalizedKind::RegexAlternation {
                if !consumed {
                    return Ok(None);
                }
                consumed = false;
                continue;
            }
            if consumed || fact.kind == NormalizedKind::RegexAnchor {
                continue;
            }
            match fact.kind {
                NormalizedKind::RegexLiteral
                | NormalizedKind::RegexWildcard
                | NormalizedKind::RegexCharacterClass
                | NormalizedKind::RegexEscape
                | NormalizedKind::RegexGroup => {
                    let Some(set) = &fact.first_set else {
                        return Ok(None);
                    };
                    result.union_with_admission(set, admission)?;
                    consumed = true;
                }
                _ => {}
            }
        }
        Ok(consumed.then_some(result))
    }

    pub(super) fn compute_minimum_widths(&mut self) {
        for id in (0..self.facts.len()).rev() {
            match self.facts[id].kind {
                NormalizedKind::RegexSequence => {
                    self.facts[id].minimum_width = self.sequence_minimum_width(id);
                }
                NormalizedKind::RegexGroup => {
                    let sequence = self.facts.iter().position(|fact| {
                        fact.kind == NormalizedKind::RegexSequence && fact.parent == Some(id)
                    });
                    self.facts[id].minimum_width = if self.facts[id]
                        .construct
                        .as_deref()
                        .is_some_and(|construct| {
                            construct.starts_with("look") || construct == "comment"
                        }) {
                        Some(0)
                    } else {
                        sequence.and_then(|sequence| self.facts[sequence].minimum_width)
                    };
                    let minimum = self
                        .facts
                        .iter()
                        .find(|fact| {
                            fact.parent == Some(id) && fact.kind == NormalizedKind::RegexQuantifier
                        })
                        .and_then(|fact| fact.quantifier)
                        .map_or(1, |quantifier| quantifier.minimum);
                    self.facts[id].minimum_width = self.facts[id]
                        .minimum_width
                        .and_then(|width| width.checked_mul(minimum));
                }
                _ => {}
            }
        }
    }

    pub(super) fn sequence_minimum_width(&self, sequence: usize) -> Option<u32> {
        let mut minimum = u32::MAX;
        let mut width = Some(0u32);
        for fact in self
            .facts
            .iter()
            .filter(|fact| fact.parent == Some(sequence))
        {
            if fact.kind == NormalizedKind::RegexAlternation {
                minimum = minimum.min(width.take()?);
                width = Some(0);
                continue;
            }
            width = width?.checked_add(fact.minimum_width?);
        }
        Some(minimum.min(width?))
    }

    pub(super) fn classify_unmatchable_anchors(
        &mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::try_push;
        if self.incomplete.is_some() || self.flags.multiline {
            return Ok(());
        }
        for sequence in 0..self.facts.len() {
            if self.facts[sequence].kind != NormalizedKind::RegexSequence {
                continue;
            }
            let mut children = Vec::new();
            for (id, fact) in self.facts.iter().enumerate() {
                if fact.parent == Some(sequence) {
                    try_push(&mut children, id, context.admission)?;
                }
            }
            let mut branch_start = 0;
            while branch_start <= children.len() {
                let branch_end = children[branch_start..]
                    .iter()
                    .position(|id| self.facts[*id].kind == NormalizedKind::RegexAlternation)
                    .map_or(children.len(), |offset| branch_start + offset);
                let branch = &children[branch_start..branch_end];
                branch_start = branch_end + 1;
                let mut prefix_width = Some(0u32);
                for (index, &id) in branch.iter().enumerate() {
                    let fact = &self.facts[id];
                    if fact.kind == NormalizedKind::RegexAnchor
                        && fact.construct.as_deref() == Some("^")
                        && (prefix_width.is_some_and(|width| width > 0)
                            || branch[..index].iter().any(|&prefix| {
                                self.facts[prefix].construct.as_deref()
                                    == Some("lookbehind-positive")
                                    && self.facts.iter().any(|body| {
                                        body.kind == NormalizedKind::RegexSequence
                                            && body.parent == Some(prefix)
                                            && body.minimum_width.is_some_and(|width| width > 0)
                                    })
                            }))
                    {
                        context.push_risk(
                            &mut self.pending_risks,
                            NormalizedKind::RegexRiskUnmatchableCaret,
                            id,
                            fact.start,
                            fact.end,
                            "caret-after-consuming-term",
                        )?;
                    } else if fact.kind == NormalizedKind::RegexAnchor
                        && fact.construct.as_deref() == Some("$")
                    {
                        let mut suffix_width = Some(0u32);
                        for &suffix_id in &branch[index + 1..] {
                            suffix_width = suffix_width.and_then(|width| {
                                self.facts[suffix_id]
                                    .minimum_width
                                    .and_then(|suffix| width.checked_add(suffix))
                            });
                        }
                        if (suffix_width.is_some_and(|width| width > 0)
                            && !self
                                .may_match_final_line_terminator(&branch[index + 1..], context)?)
                            || branch[index + 1..].iter().any(|&suffix| {
                                self.facts[suffix].construct.as_deref()
                                    == Some("lookahead-positive")
                                    && self.facts.iter().any(|body| {
                                        body.kind == NormalizedKind::RegexSequence
                                            && body.parent == Some(suffix)
                                            && body.minimum_width.is_some_and(|width| width > 0)
                                    })
                            })
                        {
                            context.push_risk(
                                &mut self.pending_risks,
                                NormalizedKind::RegexRiskUnmatchableDollar,
                                id,
                                fact.start,
                                fact.end,
                                "dollar-before-consuming-term",
                            )?;
                        }
                    }
                    prefix_width =
                        prefix_width.and_then(|width| width.checked_add(fact.minimum_width?));
                }
            }
        }
        Ok(())
    }

    /// Whether the terms after a `$` can match exactly one of the dialect's
    /// final line terminators, which `$` without MULTILINE may precede. This
    /// over-approximates: a term other than a single-character atom matches
    /// any string of its minimum width or longer that starts in its first set,
    /// and a term after the enclosing sequence is not considered.
    fn may_match_final_line_terminator(
        &self,
        suffix: &[usize],
        context: &mut ParserContext<'_>,
    ) -> Result<bool, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::reserve_vec;
        for terminator in self.syntax.final_line_terminators(self.flags) {
            let mut chars = Vec::new();
            reserve_vec(&mut chars, terminator.chars().count(), context.admission)?;
            chars.extend(terminator.chars());
            let terminator = chars;
            // `reachable[p]`: the terms so far can match `terminator[..p]`.
            let mut reachable = Vec::new();
            reserve_vec(&mut reachable, terminator.len() + 1, context.admission)?;
            reachable.resize(terminator.len() + 1, false);
            reachable[0] = true;
            for &id in suffix {
                let fact = &self.facts[id];
                if fact.kind == NormalizedKind::RegexAnchor
                    || (fact.kind == NormalizedKind::RegexGroup
                        && fact.construct.as_deref().is_some_and(|construct| {
                            construct == "comment" || construct.starts_with("look")
                        }))
                {
                    // Zero-width terms consume nothing.
                    continue;
                }
                let Some(minimum_width) = fact.minimum_width else {
                    return Ok(true);
                };
                let single_character = matches!(
                    fact.kind,
                    NormalizedKind::RegexLiteral
                        | NormalizedKind::RegexEscape
                        | NormalizedKind::RegexCharacterClass
                        | NormalizedKind::RegexWildcard
                );
                let maximum_width = if single_character {
                    self.facts
                        .iter()
                        .find(|quantifier| {
                            quantifier.kind == NormalizedKind::RegexQuantifier
                                && quantifier.parent == Some(id)
                        })
                        .map_or(Some(1), |quantifier| {
                            quantifier
                                .quantifier
                                .and_then(|quantifier| quantifier.maximum)
                        })
                } else {
                    None
                };
                let mut next = Vec::new();
                reserve_vec(&mut next, reachable.len(), context.admission)?;
                next.resize(reachable.len(), false);
                for from in (0..reachable.len()).filter(|&from| reachable[from]) {
                    for to in from + minimum_width as usize..reachable.len() {
                        if maximum_width.is_some_and(|maximum| to - from > maximum as usize) {
                            break;
                        }
                        let consumed = &terminator[from..to];
                        let accepted = match &fact.first_set {
                            Some(set) if single_character => {
                                consumed.iter().all(|&character| set.contains(character))
                            }
                            Some(set) => consumed
                                .first()
                                .is_none_or(|&character| set.contains(character)),
                            None => true,
                        };
                        if accepted {
                            next[to] = true;
                        }
                    }
                }
                reachable = next;
            }
            if reachable[terminator.len()] {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn classify_hostname(
        &mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::{
            reserve_vec, try_insert, try_insert_set, try_push,
        };
        if self.incomplete.is_some() {
            return Ok(());
        }

        // Recognize hostname-LIKE values, not the intent of the regex's caller.
        // A wildcard is projected to a separator only while recognizing this
        // shape. Escaped dots and singleton dot classes consume the same shape
        // character but are not risks. The accepted path must contain the dot;
        // a suffix in another alternative cannot supply its hostname context.
        #[derive(Clone, Copy)]
        enum Token {
            Character(char),
            WildcardDot(usize),
            StartAnchor,
            EndAnchor,
        }
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        enum LabelEnd {
            AlphaOne,
            AlphaMany,
            Alphanumeric,
            Hyphen,
        }
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        enum Shape {
            Start,
            Prefix(&'static str),
            FirstLabel,
            NextLabel,
            Label(bool, LabelEnd),
            Slash,
            End,
        }
        impl Shape {
            fn accepts(self) -> bool {
                matches!(
                    self,
                    Self::Label(true, LabelEnd::AlphaMany) | Self::Slash | Self::End
                )
            }

            fn advance(self, token: Token) -> [Option<Self>; 3] {
                let character = match token {
                    Token::StartAnchor => {
                        return if self == Self::Start {
                            [Some(self), None, None]
                        } else {
                            [None; 3]
                        };
                    }
                    Token::EndAnchor => {
                        return if self.accepts() {
                            [Some(Self::End), None, None]
                        } else {
                            [None; 3]
                        };
                    }
                    Token::Character(character) => character,
                    Token::WildcardDot(_) => '.',
                };
                let first = if character.is_ascii_alphabetic() {
                    Some(LabelEnd::AlphaOne)
                } else if character.is_ascii_digit() {
                    Some(LabelEnd::Alphanumeric)
                } else {
                    None
                };
                match self {
                    Self::Start => [
                        first.map(|end| Self::Label(false, end)),
                        (character == 'h').then_some(Self::Prefix("ttp://")),
                        (character == 'h').then_some(Self::Prefix("ttps://")),
                    ],
                    Self::Prefix(rest) => {
                        if rest.starts_with(character) {
                            let rest = &rest[character.len_utf8()..];
                            [
                                Some(if rest.is_empty() {
                                    Self::FirstLabel
                                } else {
                                    Self::Prefix(rest)
                                }),
                                None,
                                None,
                            ]
                        } else {
                            [None; 3]
                        }
                    }
                    Self::FirstLabel | Self::NextLabel => [
                        first.map(|end| Self::Label(self == Self::NextLabel, end)),
                        None,
                        None,
                    ],
                    Self::Label(separated, end) => {
                        let next = if character.is_ascii_alphabetic() {
                            Some(Self::Label(
                                separated,
                                match end {
                                    LabelEnd::AlphaOne | LabelEnd::AlphaMany => LabelEnd::AlphaMany,
                                    LabelEnd::Alphanumeric | LabelEnd::Hyphen => {
                                        LabelEnd::Alphanumeric
                                    }
                                },
                            ))
                        } else if character.is_ascii_digit() {
                            Some(Self::Label(separated, LabelEnd::Alphanumeric))
                        } else if character == '-' {
                            Some(Self::Label(separated, LabelEnd::Hyphen))
                        } else if character == '.' && end != LabelEnd::Hyphen {
                            Some(Self::NextLabel)
                        } else if character == '/' && self.accepts() {
                            Some(Self::Slash)
                        } else {
                            None
                        };
                        [next, None, None]
                    }
                    Self::Slash | Self::End => [None; 3],
                }
            }
        }

        // Two boundaries per existing fact form an acyclic graph. Groups and
        // alternatives reuse their fact boundaries rather than expanding the
        // Cartesian product of label choices. Both the graph and its product
        // with the fixed-size Shape state set are bounded by MAX_PATTERN_FACTS.
        let mut children = Vec::<Vec<usize>>::new();
        reserve_vec(&mut children, self.facts.len(), context.admission)?;
        children.resize_with(self.facts.len(), Vec::new);
        for (id, fact) in self.facts.iter().enumerate() {
            if let Some(parent) = fact.parent {
                try_push(&mut children[parent], id, context.admission)?;
            }
        }
        let mut edges = Vec::<Vec<(usize, Option<Token>)>>::new();
        reserve_vec(&mut edges, self.facts.len() * 2, context.admission)?;
        edges.resize_with(self.facts.len() * 2, Vec::new);
        for (id, fact) in self.facts.iter().enumerate() {
            if children[id]
                .iter()
                .any(|&child| self.facts[child].kind == NormalizedKind::RegexQuantifier)
            {
                continue;
            }
            let start = id * 2;
            let end = start + 1;
            match fact.kind {
                NormalizedKind::RegexPattern | NormalizedKind::RegexGroup
                    if fact.kind == NormalizedKind::RegexPattern
                        || matches!(
                            fact.construct.as_deref(),
                            Some("capturing" | "named-capturing" | "noncapturing" | "scoped-flags")
                        ) =>
                {
                    for &sequence in &children[id] {
                        if self.facts[sequence].kind == NormalizedKind::RegexSequence {
                            try_push(&mut edges[start], (sequence * 2, None), context.admission)?;
                            try_push(&mut edges[sequence * 2 + 1], (end, None), context.admission)?;
                        }
                    }
                }
                NormalizedKind::RegexSequence => {
                    for branch in children[id]
                        .split(|child| self.facts[*child].kind == NormalizedKind::RegexAlternation)
                    {
                        let mut previous = start;
                        for &child in branch {
                            try_push(&mut edges[previous], (child * 2, None), context.admission)?;
                            previous = child * 2 + 1;
                        }
                        try_push(&mut edges[previous], (end, None), context.admission)?;
                    }
                }
                _ => {
                    let token = match fact.kind {
                        NormalizedKind::RegexWildcard
                            if fact.construct.as_deref() == Some("dot") =>
                        {
                            Some(Token::WildcardDot(id))
                        }
                        NormalizedKind::RegexAnchor => match fact.construct.as_deref() {
                            Some("^" | "boundary:A") => Some(Token::StartAnchor),
                            Some("$" | "boundary:Z" | "boundary:z") => Some(Token::EndAnchor),
                            _ => None,
                        },
                        NormalizedKind::RegexLiteral => {
                            fact.construct.as_deref().and_then(|value| {
                                let mut chars = value.chars();
                                let first = chars.next()?;
                                chars.next().is_none().then_some(Token::Character(first))
                            })
                        }
                        NormalizedKind::RegexEscape => fact.escaped_literal.map(Token::Character),
                        NormalizedKind::RegexCharacterClass => fact
                            .first_set
                            .as_ref()
                            .and_then(single_character)
                            .map(Token::Character),
                        _ => None,
                    };
                    if let Some(token) = token {
                        try_push(&mut edges[start], (end, Some(token)), context.admission)?;
                    }
                }
            }
        }
        let start = (0, Shape::Start);
        let mut reverse = crate::hash::HashMap::<_, Vec<(_, Option<usize>)>>::default();
        try_insert(&mut reverse, start, Vec::new(), context.admission)?;
        let mut pending = VecDeque::new();
        super::nfa::try_deque_push(&mut pending, start, context.admission)?;
        while let Some((boundary, shape)) = pending.pop_front() {
            for &(target, token) in &edges[boundary] {
                let next_shapes =
                    token.map_or_else(|| [Some(shape), None, None], |token| shape.advance(token));
                let risk = match token {
                    Some(Token::WildcardDot(id)) => Some(id),
                    _ => None,
                };
                for next_shape in next_shapes.into_iter().flatten() {
                    let next = (target, next_shape);
                    let newly_seen = !reverse.contains_key(&next);
                    if newly_seen {
                        try_insert(&mut reverse, next, Vec::new(), context.admission)?;
                    }
                    try_push(
                        reverse.get_mut(&next).expect("shape was inserted"),
                        ((boundary, shape), risk),
                        context.admission,
                    )?;
                    if newly_seen {
                        super::nfa::try_deque_push(&mut pending, next, context.admission)?;
                    }
                }
            }
        }
        let mut pending = Vec::new();
        for &node in reverse.keys() {
            if node.0 == 1 && node.1.accepts() {
                try_push(&mut pending, node, context.admission)?;
            }
        }
        let mut visited = crate::hash::HashSet::default();
        let mut risks = crate::hash::HashSet::default();
        while let Some(node) = pending.pop() {
            if !try_insert_set(&mut visited, node, context.admission)? {
                continue;
            }
            for &(previous, risk) in &reverse[&node] {
                if let Some(risk) = risk {
                    try_insert_set(&mut risks, risk, context.admission)?;
                }
                try_push(&mut pending, previous, context.admission)?;
            }
        }
        let mut sorted_risks = Vec::new();
        reserve_vec(&mut sorted_risks, risks.len(), context.admission)?;
        sorted_risks.extend(risks);
        sorted_risks.sort_unstable();
        for dot in sorted_risks {
            let fact = &self.facts[dot];
            context.push_risk(
                &mut self.pending_risks,
                NormalizedKind::RegexRiskHostname,
                dot,
                fact.start,
                fact.end,
                "unescaped-dot-in-hostname-like-pattern",
            )?;
        }
        Ok(())
    }

    pub(super) fn classify_polynomial_redos(
        &mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::try_push;
        if self.incomplete.is_some() || !self.flags.complete {
            return Ok(());
        }
        for sequence in 0..self.facts.len() {
            if self.facts[sequence].kind != NormalizedKind::RegexSequence {
                continue;
            }
            let mut children = Vec::new();
            for (id, fact) in self.facts.iter().enumerate() {
                if fact.parent == Some(sequence) {
                    try_push(&mut children, id, context.admission)?;
                }
            }
            let mut branch_start = 0;
            while branch_start <= children.len() {
                let branch_end = children[branch_start..]
                    .iter()
                    .position(|id| self.facts[*id].kind == NormalizedKind::RegexAlternation)
                    .map_or(children.len(), |offset| branch_start + offset);
                let branch = &children[branch_start..branch_end];
                branch_start = branch_end + 1;
                let Some(&terminal_anchor) = branch.last() else {
                    continue;
                };
                let terminal = &self.facts[terminal_anchor];
                if terminal.kind != NormalizedKind::RegexAnchor
                    || terminal.construct.as_deref() != Some("$")
                {
                    continue;
                }

                let mut repeated = Vec::new();
                for (position, &atom) in branch[..branch.len() - 1].iter().enumerate() {
                    if !matches!(
                        self.facts[atom].kind,
                        NormalizedKind::RegexLiteral
                            | NormalizedKind::RegexEscape
                            | NormalizedKind::RegexCharacterClass
                            | NormalizedKind::RegexWildcard
                    ) || self.facts[atom].minimum_width != Some(1)
                    {
                        continue;
                    }
                    let Some((quantifier_id, quantifier)) =
                        self.facts.iter().enumerate().find_map(|(id, fact)| {
                            (fact.kind == NormalizedKind::RegexQuantifier
                                && fact.parent == Some(atom))
                            .then_some((id, fact.quantifier?))
                        })
                    else {
                        continue;
                    };
                    if quantifier.minimum == 1
                        && quantifier.maximum.is_none()
                        && !quantifier.possessive
                    {
                        try_push(
                            &mut repeated,
                            (position, atom, quantifier_id),
                            context.admission,
                        )?;
                    }
                }
                if !self.syntax.case_folding_is_complete(self.flags) && !repeated.is_empty() {
                    self.mark_incomplete_admitted(
                        self.facts[sequence].start,
                        self.facts[sequence].end,
                        "redos-unicode-casefold-bound",
                        context.admission,
                    )?;
                    continue;
                }

                let anchored_at_start = branch
                    .iter()
                    .take_while(|&&id| {
                        (self.facts[id].kind == NormalizedKind::RegexAnchor
                            && self.facts[id].construct.as_deref() == Some("^"))
                            || (self.facts[id].kind == NormalizedKind::RegexGroup
                                && self.facts[id].construct.as_deref() == Some("comment"))
                    })
                    .any(|&id| {
                        self.facts[id].kind == NormalizedKind::RegexAnchor
                            && self.facts[id].construct.as_deref() == Some("^")
                    });
                let mut risky_quantifier = None;
                let mut overlapping_repeated_runs = false;
                'pairs: for left in 0..repeated.len() {
                    for right in left + 1..repeated.len() {
                        let (left_position, left_atom, _) = &repeated[left];
                        let (right_position, right_atom, right_quantifier) = &repeated[right];
                        if !polynomial_atoms_overlap(
                            &self.facts[*left_atom],
                            &self.facts[*right_atom],
                        ) {
                            continue;
                        }
                        let separable =
                            branch[left_position + 1..*right_position]
                                .iter()
                                .all(|&separator| {
                                    if !matches!(
                                        self.facts[separator].kind,
                                        NormalizedKind::RegexLiteral
                                            | NormalizedKind::RegexEscape
                                            | NormalizedKind::RegexCharacterClass
                                            | NormalizedKind::RegexWildcard
                                    ) {
                                        return false;
                                    }
                                    let Some(quantifier) = self
                                        .facts
                                        .iter()
                                        .find(|fact| {
                                            fact.kind == NormalizedKind::RegexQuantifier
                                                && fact.parent == Some(separator)
                                        })
                                        .and_then(|fact| fact.quantifier)
                                    else {
                                        return false;
                                    };
                                    quantifier.minimum == 0
                                        && quantifier.maximum == Some(1)
                                        && !quantifier.possessive
                                });
                        if separable {
                            risky_quantifier = Some(*right_quantifier);
                            overlapping_repeated_runs = true;
                            break 'pairs;
                        }
                    }
                }

                if risky_quantifier.is_none() && self.scans_from_each_offset {
                    risky_quantifier = (!anchored_at_start)
                        .then(|| repeated.first().map(|(_, _, quantifier_id)| *quantifier_id))
                        .flatten();
                }

                if let Some(quantifier) = risky_quantifier {
                    context.push_risk(
                        &mut self.pending_risks,
                        NormalizedKind::RegexRiskPolynomial,
                        quantifier,
                        self.facts[quantifier].start,
                        self.facts[quantifier].end,
                        if overlapping_repeated_runs {
                            "overlapping-repeated-runs"
                        } else {
                            "unanchored-repeated-run-before-end-anchor"
                        },
                    )?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn has_rejecting_suffix(&self, repeated_group: usize) -> bool {
        let mut member = repeated_group;
        loop {
            let Some(sequence) = self.facts[member].parent else {
                return false;
            };
            if self.facts[sequence].kind != NormalizedKind::RegexSequence {
                return false;
            }
            let mut after_member = false;
            for (id, fact) in self.facts.iter().enumerate() {
                if fact.parent != Some(sequence) {
                    continue;
                }
                if id == member {
                    after_member = true;
                    continue;
                }
                if !after_member {
                    continue;
                }
                if fact.kind == NormalizedKind::RegexAlternation {
                    break;
                }
                if fact.kind == NormalizedKind::RegexAnchor
                    && matches!(
                        fact.construct.as_deref(),
                        Some("$" | "boundary:Z" | "boundary:z")
                    )
                {
                    return true;
                }
                if fact.kind == NormalizedKind::RegexGroup
                    && fact.construct.as_deref() == Some("lookahead-positive")
                    && self.facts.iter().any(|body| {
                        body.kind == NormalizedKind::RegexSequence
                            && body.parent == Some(id)
                            && body.minimum_width.is_some_and(|width| width > 0)
                    })
                {
                    return true;
                }
                if fact.minimum_width.is_some_and(|width| width > 0) {
                    return true;
                }
            }
            let Some(owner) = self.facts[sequence].parent else {
                return false;
            };
            if self.facts[owner].kind != NormalizedKind::RegexGroup {
                return false;
            }
            member = owner;
        }
    }

    pub(super) fn suffix_is_covered_by_repeated_body(&self, repeated_group: usize) -> bool {
        let Some(body_set) = self.facts[repeated_group].first_set.as_ref() else {
            return false;
        };
        let mut member = repeated_group;
        loop {
            let Some(sequence) = self.facts[member].parent else {
                return false;
            };
            if self.facts[sequence].kind != NormalizedKind::RegexSequence {
                return false;
            }
            let mut after_member = false;
            let mut found_suffix = false;
            for (id, fact) in self.facts.iter().enumerate() {
                if fact.parent != Some(sequence) {
                    continue;
                }
                if fact.kind == NormalizedKind::RegexAlternation {
                    break;
                }
                if id == member {
                    after_member = true;
                    continue;
                }
                if !after_member {
                    continue;
                }
                if fact.kind == NormalizedKind::RegexAnchor {
                    return false;
                }
                if fact.minimum_width.is_some_and(|width| width > 0) {
                    found_suffix = true;
                    if fact.first_set.as_ref() != Some(body_set) {
                        return false;
                    }
                }
            }
            if found_suffix {
                return true;
            }
            let Some(owner) = self.facts[sequence].parent else {
                return false;
            };
            if self.facts[owner].kind != NormalizedKind::RegexGroup {
                return false;
            }
            member = owner;
        }
    }

    pub(super) fn classify_redos(
        &mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::try_push;
        if self.incomplete.is_some() {
            return Ok(());
        }
        let mut repeated_groups = Vec::new();
        for group in 0..self.facts.len() {
            if self.facts[group].kind != NormalizedKind::RegexGroup {
                continue;
            }
            let Some(sequence) = self.facts.iter().position(|fact| {
                fact.kind == NormalizedKind::RegexSequence && fact.parent == Some(group)
            }) else {
                continue;
            };
            let Some(outer_quantifier) = self.facts.iter().position(|fact| {
                fact.kind == NormalizedKind::RegexQuantifier && fact.parent == Some(group)
            }) else {
                continue;
            };
            let Some(quantifier) = self.facts[outer_quantifier].quantifier else {
                continue;
            };
            if quantifier.maximum.is_some() {
                continue;
            }
            if quantifier.possessive {
                continue;
            }
            try_push(
                &mut repeated_groups,
                (group, sequence, outer_quantifier),
                context.admission,
            )?;
        }
        if repeated_groups.len() > MAX_REDOSE_GROUPS {
            self.mark_incomplete_admitted(
                0,
                self.chars.len(),
                "redos-group-budget",
                context.admission,
            )?;
            return Ok(());
        }
        let mut relation_budget = MAX_NFA_PRODUCT_PAIRS;
        for (group, sequence, outer_quantifier) in repeated_groups {
            let mut risk_found = false;
            let branch_count = self
                .facts
                .iter()
                .filter(|fact| {
                    fact.kind == NormalizedKind::RegexAlternation && fact.parent == Some(sequence)
                })
                .count()
                + 1;
            if branch_count > 1 {
                if branch_count > MAX_REDOSE_ALTERNATIVES {
                    self.mark_incomplete_admitted(
                        self.facts[group].start,
                        self.facts[group].end,
                        "redos-alternative-budget",
                        context.admission,
                    )?;
                    continue;
                }
                if !self.syntax.case_folding_is_complete(self.flags) {
                    self.mark_incomplete_admitted(
                        self.facts[group].start,
                        self.facts[group].end,
                        "redos-unicode-casefold-bound",
                        context.admission,
                    )?;
                }
                let mut branches = Vec::new();
                let mut branch_error = None;
                for branch in 0..branch_count {
                    match RegexNfa::compile_admitted(
                        &self.facts,
                        sequence,
                        Some(branch),
                        context.admission,
                    )? {
                        Ok(nfa) => try_push(&mut branches, nfa, context.admission)?,
                        Err(error) => {
                            branch_error = Some(error);
                            break;
                        }
                    }
                }
                let repeated = match RegexNfa::compile_admitted(
                    &self.facts,
                    sequence,
                    None,
                    context.admission,
                )? {
                    Ok(nfa) => nfa.positive_closure_admitted(context.admission)?,
                    Err(error) => Err(error),
                };
                match (branch_error, repeated) {
                    (None, Ok(repeated)) => {
                        let mut overlap = false;
                        let mut budget_exceeded = false;
                        'pairs: for left in 0..branches.len() {
                            for right in left + 1..branches.len() {
                                match branches[left].intersects_on_nonempty_string_admitted(
                                    &branches[right],
                                    &mut relation_budget,
                                    context.admission,
                                )? {
                                    Ok(true) => {
                                        overlap = true;
                                        break 'pairs;
                                    }
                                    Ok(false) => {}
                                    Err(NfaError::Budget) => {
                                        budget_exceeded = true;
                                        break 'pairs;
                                    }
                                    Err(NfaError::Unsupported) => unreachable!(
                                        "product comparison only rejects bounded automata"
                                    ),
                                }
                                match branches[left].has_repartitioned_prefix_admitted(
                                    &branches[right],
                                    &repeated,
                                    &mut relation_budget,
                                    context.admission,
                                )? {
                                    Ok(true) => {
                                        overlap = true;
                                        break 'pairs;
                                    }
                                    Ok(false) => {}
                                    Err(NfaError::Budget) => {
                                        budget_exceeded = true;
                                        break 'pairs;
                                    }
                                    Err(NfaError::Unsupported) => unreachable!(
                                        "prefix comparison only rejects bounded automata"
                                    ),
                                }
                                match branches[right].has_repartitioned_prefix_admitted(
                                    &branches[left],
                                    &repeated,
                                    &mut relation_budget,
                                    context.admission,
                                )? {
                                    Ok(true) => {
                                        overlap = true;
                                        break 'pairs;
                                    }
                                    Ok(false) => {}
                                    Err(NfaError::Budget) => {
                                        budget_exceeded = true;
                                        break 'pairs;
                                    }
                                    Err(NfaError::Unsupported) => unreachable!(
                                        "prefix comparison only rejects bounded automata"
                                    ),
                                }
                            }
                        }
                        if overlap && self.has_rejecting_suffix(group) {
                            risk_found = true;
                            context.push_risk(
                                &mut self.pending_risks,
                                NormalizedKind::RegexRiskExponential,
                                outer_quantifier,
                                self.facts[outer_quantifier].start,
                                self.facts[outer_quantifier].end,
                                "overlapping-repeated-alternatives",
                            )?;
                        }
                        if budget_exceeded {
                            self.mark_incomplete_admitted(
                                self.facts[group].start,
                                self.facts[group].end,
                                "redos-nfa-product-budget",
                                context.admission,
                            )?;
                        }
                    }
                    (Some(error), _) | (None, Err(error)) => self.mark_incomplete_admitted(
                        self.facts[group].start,
                        self.facts[group].end,
                        match error {
                            NfaError::Unsupported => "redos-nfa-unsupported",
                            NfaError::Budget => "redos-nfa-state-budget",
                        },
                        context.admission,
                    )?,
                }
            }
            let has_backtracking_child = (0..self.facts.len()).any(|candidate| {
                candidate != outer_quantifier
                    && self.is_descendant(candidate, group)
                    && matches!(
                        self.facts[candidate].kind,
                        NormalizedKind::RegexAlternation | NormalizedKind::RegexQuantifier
                    )
            });
            if has_backtracking_child && !risk_found {
                if !self.syntax.case_folding_is_complete(self.flags) {
                    self.mark_incomplete_admitted(
                        self.facts[group].start,
                        self.facts[group].end,
                        "redos-unicode-casefold-bound",
                        context.admission,
                    )?;
                }
                let result = match RegexNfa::compile_admitted(
                    &self.facts,
                    group,
                    None,
                    context.admission,
                )? {
                    Ok(nfa) => {
                        nfa.has_pumpable_fork_admitted(&mut relation_budget, context.admission)?
                    }
                    Err(error) => Err(error),
                };
                match result {
                    Ok(true)
                        if self.has_rejecting_suffix(group)
                            && !self.suffix_is_covered_by_repeated_body(group) =>
                    {
                        context.push_risk(
                            &mut self.pending_risks,
                            NormalizedKind::RegexRiskExponential,
                            outer_quantifier,
                            self.facts[outer_quantifier].start,
                            self.facts[outer_quantifier].end,
                            "overlapping-nfa-cycles",
                        )?;
                    }
                    Ok(_) => {}
                    Err(error) => self.mark_incomplete_admitted(
                        self.facts[group].start,
                        self.facts[group].end,
                        match error {
                            NfaError::Unsupported => "redos-nfa-unsupported",
                            NfaError::Budget => "redos-nfa-product-budget",
                        },
                        context.admission,
                    )?,
                }
            }
        }
        Ok(())
    }

    pub(super) fn is_descendant(&self, mut fact: usize, ancestor: usize) -> bool {
        while let Some(parent) = self.facts[fact].parent {
            if parent == ancestor {
                return true;
            }
            fact = parent;
        }
        false
    }

    pub(super) fn append_pending_facts(
        &mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        for (kind, parent, start, end, reason) in std::mem::take(&mut self.pending_risks) {
            if self.facts.len() >= MAX_PATTERN_FACTS - 1 {
                self.exceeded = true;
                break;
            }
            self.add_fact_admitted(
                kind,
                (start, end),
                Some(parent),
                Some(reason),
                None,
                context.admission,
            )?;
        }
        if let Some((start, end, reason)) = self.incomplete.take() {
            self.add_fact_admitted(
                NormalizedKind::RegexIncomplete,
                (start, end),
                Some(0),
                Some(reason),
                None,
                context.admission,
            )?;
        }
        Ok(())
    }
}
