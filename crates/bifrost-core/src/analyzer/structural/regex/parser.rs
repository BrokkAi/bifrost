use super::*;

fn chars_to_owned(
    chars: &[char],
    admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
) -> Result<String, crate::execution_memory_budget::MemoryBudgetExceeded> {
    use crate::analyzer::structural::admission::{AdmissionFrame, reserve_array};
    use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
    let overflow = || MemoryBudgetExceeded {
        scope: MemoryBudgetScope::Request,
        attempted_bytes: usize::MAX,
        live_bytes: 0,
        capacity_bytes: usize::MAX,
    };
    let bytes = chars
        .iter()
        .try_fold(0usize, |total, value| total.checked_add(value.len_utf8()))
        .ok_or_else(overflow)?;
    let mut frame = AdmissionFrame::new(admission);
    reserve_array::<u8>(bytes, &mut frame)?;
    let mut result = String::new();
    result.try_reserve_exact(bytes).map_err(|_| overflow())?;
    assert_eq!(result.capacity(), bytes, "unexpected regex string growth");
    result.extend(chars);
    frame.finish();
    Ok(result)
}

pub(super) struct ParserContext<'a> {
    pub(super) admission: &'a mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    pub(super) admitted_hooks: bool,
}

impl ParserContext<'_> {
    pub(super) fn owned(
        &mut self,
        text: &str,
    ) -> Result<String, crate::execution_memory_budget::MemoryBudgetExceeded> {
        Ok(
            crate::analyzer::structural::admission::try_box_str(text, self.admission)?
                .into_string(),
        )
    }
    fn formatted(
        &mut self,
        args: std::fmt::Arguments<'_>,
    ) -> Result<String, crate::execution_memory_budget::MemoryBudgetExceeded> {
        struct Buffer {
            bytes: [u8; 128],
            len: usize,
        }
        impl std::fmt::Write for Buffer {
            fn write_str(&mut self, text: &str) -> std::fmt::Result {
                let end = self.len.checked_add(text.len()).ok_or(std::fmt::Error)?;
                if end > self.bytes.len() {
                    return Err(std::fmt::Error);
                }
                self.bytes[self.len..end].copy_from_slice(text.as_bytes());
                self.len = end;
                Ok(())
            }
        }
        let mut buffer = Buffer {
            bytes: [0; 128],
            len: 0,
        };
        std::fmt::write(&mut buffer, args).expect("bounded regex metadata fits");
        self.owned(
            std::str::from_utf8(&buffer.bytes[..buffer.len]).expect("format output is UTF-8"),
        )
    }
    fn group_prefix(
        &mut self,
        syntax: &dyn RegexSyntax,
        chars: &[char],
        start: usize,
    ) -> Result<GroupPrefix, crate::execution_memory_budget::MemoryBudgetExceeded> {
        if self.admitted_hooks {
            syntax.group_prefix_admitted(chars, start, self.admission)
        } else {
            Ok(syntax.group_prefix(chars, start))
        }
    }
    fn escape(
        &mut self,
        syntax: &dyn RegexSyntax,
        chars: &[char],
        start: usize,
        in_class: bool,
        flags: RegexFlags,
        groups: &CaptureGroups,
    ) -> Result<Option<EscapeValue>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        if self.admitted_hooks {
            syntax.escape_admitted(chars, start, in_class, flags, groups, self.admission)
        } else {
            Ok(syntax.escape(chars, start, in_class, flags, groups))
        }
    }
    fn class_atom(
        &mut self,
        syntax: &dyn RegexSyntax,
        chars: &[char],
        start: usize,
        flags: RegexFlags,
    ) -> Result<Option<ClassAtom>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        if self.admitted_hooks {
            syntax.class_atom_admitted(chars, start, flags, self.admission)
        } else {
            Ok(syntax.class_atom(chars, start, flags))
        }
    }
    fn wildcard(
        &mut self,
        syntax: &dyn RegexSyntax,
        flags: RegexFlags,
    ) -> Result<CharacterSet, crate::execution_memory_budget::MemoryBudgetExceeded> {
        if self.admitted_hooks {
            syntax.wildcard_admitted(flags, self.admission)
        } else {
            Ok(syntax.wildcard(flags))
        }
    }
    fn fold_case(
        &mut self,
        syntax: &dyn RegexSyntax,
        set: CharacterSet,
        flags: RegexFlags,
    ) -> Result<CharacterSet, crate::execution_memory_budget::MemoryBudgetExceeded> {
        if self.admitted_hooks {
            syntax.fold_case_admitted(set, flags, self.admission)
        } else {
            Ok(syntax.fold_case(set, flags))
        }
    }
    pub(super) fn push_risk(
        &mut self,
        risks: &mut Vec<PendingRisk>,
        kind: NormalizedKind,
        parent: usize,
        start: usize,
        end: usize,
        reason: &str,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        let reason = self.owned(reason)?;
        crate::analyzer::structural::admission::try_push(
            risks,
            (kind, parent, start, end, reason),
            self.admission,
        )
    }
}

pub struct RegexParser<'a> {
    pub(super) value: &'a str,
    pub(super) syntax: &'a dyn RegexSyntax,
    pub(super) flags: RegexFlags,
    pub(super) scans_from_each_offset: bool,
    pub(super) chars: Vec<char>,
    pub(super) index: usize,
    pub(super) facts: Vec<Fact>,
    pub(super) frames: Vec<BranchFrame>,
    pub(super) captures_opened: usize,
    pub(super) pending_risks: Vec<(NormalizedKind, usize, usize, usize, String)>,
    pub(super) incomplete: Option<(usize, usize, String)>,
    pub(super) exceeded: bool,
}

impl<'a> RegexParser<'a> {
    /// Parse a pattern under one construction frame. On success the backing
    /// of the returned facts, constructs and first sets transfers to the
    /// caller; all parser and analysis scratch is released.
    pub fn parse_value_admitted(
        value: &'a str,
        flags: RegexFlags,
        scans_from_each_offset: bool,
        syntax: &'a dyn RegexSyntax,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Vec<Fact>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        use crate::analyzer::structural::admission::{AdmissionFrame, vec_bytes};
        use crate::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};
        let overflow = || MemoryBudgetExceeded {
            scope: MemoryBudgetScope::Request,
            attempted_bytes: usize::MAX,
            live_bytes: 0,
            capacity_bytes: usize::MAX,
        };
        let mut frame = AdmissionFrame::new(admission);
        let parser = Self::new_with_admitted_chars(
            value,
            flags,
            scans_from_each_offset,
            syntax,
            &mut frame,
        )?;
        let mut context = ParserContext {
            admission: &mut frame,
            admitted_hooks: true,
        };
        let facts = parser.parse_inner(&mut context)?;
        let mut bytes = vec_bytes::<Fact>(facts.capacity())?;
        for fact in &facts {
            if let Some(construct) = &fact.construct {
                bytes = bytes
                    .checked_add(vec_bytes::<u8>(construct.capacity())?)
                    .ok_or_else(overflow)?;
            }
            if let Some(set) = &fact.first_set {
                bytes = bytes
                    .checked_add(vec_bytes::<(u32, u32)>(set.ranges.capacity())?)
                    .ok_or_else(overflow)?;
            }
        }
        frame.transfer(bytes);
        Ok(facts)
    }

    /// Admit the decoded character buffer before constructing it. The caller
    /// owns this charge for at least as long as the parser. This only admits
    /// construction of the character buffer; parsing requires separate
    /// admission of facts and analysis scratch.
    pub fn new_with_admitted_chars(
        value: &'a str,
        flags: RegexFlags,
        scans_from_each_offset: bool,
        syntax: &'a dyn RegexSyntax,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Self, crate::execution_memory_budget::MemoryBudgetExceeded> {
        let mut chars = Vec::new();
        crate::analyzer::structural::admission::reserve_vec(
            &mut chars,
            value.chars().count(),
            admission,
        )?;
        chars.extend(value.chars());
        Ok(Self::with_chars(
            value,
            flags,
            scans_from_each_offset,
            syntax,
            chars,
        ))
    }

    pub fn new(
        value: &'a str,
        flags: RegexFlags,
        scans_from_each_offset: bool,
        syntax: &'a dyn RegexSyntax,
    ) -> Self {
        Self::with_chars(
            value,
            flags,
            scans_from_each_offset,
            syntax,
            value.chars().collect(),
        )
    }

    fn with_chars(
        value: &'a str,
        flags: RegexFlags,
        scans_from_each_offset: bool,
        syntax: &'a dyn RegexSyntax,
        chars: Vec<char>,
    ) -> Self {
        Self {
            value,
            syntax,
            flags,
            scans_from_each_offset,
            chars,
            index: 0,
            facts: Vec::new(),
            frames: Vec::new(),
            captures_opened: 0,
            pending_risks: Vec::new(),
            incomplete: None,
            exceeded: false,
        }
    }

    pub fn parse(self) -> Vec<Fact> {
        let mut admission = crate::analyzer::structural::admission::NoopStructuralAdmission;
        let mut context = ParserContext {
            admission: &mut admission,
            admitted_hooks: false,
        };
        self.parse_inner(&mut context)
            .expect("unbounded regex parse admission succeeds")
    }

    fn parse_inner(
        mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<Vec<Fact>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        let length = self.chars.len();
        if !self.flags.complete {
            self.mark_incomplete_admitted(0, length, "unsupported-regex-flags", context.admission)?;
        }
        let construct = context.owned(self.value)?;
        let pattern = self.add_fact_admitted(
            NormalizedKind::RegexPattern,
            (0, length),
            None,
            Some(construct),
            None,
            context.admission,
        )?;
        let sequence = self.add_fact_admitted(
            NormalizedKind::RegexSequence,
            (0, length),
            Some(pattern),
            None,
            None,
            context.admission,
        )?;
        crate::analyzer::structural::admission::try_push(
            &mut self.frames,
            BranchFrame {
                owner: pattern,
                sequence,
                group_start: None,
                last_atom: None,
                restore_flags: None,
                capture: None,
            },
            context.admission,
        )?;

        while self.index < length {
            if self.exceeded {
                break;
            }
            if self.flags.verbose {
                if self.syntax.verbose_whitespace(self.chars[self.index]) {
                    self.index += 1;
                    continue;
                }
                if self.chars[self.index] == '#' {
                    while self.index < length
                        && !self
                            .syntax
                            .verbose_comment_terminator(self.chars[self.index])
                    {
                        self.index += 1;
                    }
                    continue;
                }
            }
            if self.facts.len() >= MAX_PATTERN_FACTS - 2 {
                self.exceeded = true;
                break;
            }
            match self.chars[self.index] {
                '(' => self.open_group(context),
                ')' => self.close_group(context),
                '|' => self.alternation(context),
                '[' => self.character_class(context),
                '\\' => self.escape(false, context),
                '.' => self.wildcard(context),
                '^' | '$' => self.anchor(context),
                '*' | '+' | '?' => self.quantifier(context),
                '{' if self.braced_quantifier_end().is_some() => self.quantifier(context),
                _ => self.literal(context),
            }?;
        }

        if self.frames.len() > 1 {
            let start = self
                .frames
                .last()
                .and_then(|frame| frame.group_start)
                .unwrap_or(length);
            self.mark_incomplete_admitted(start, length, "unclosed-group", context.admission)?;
            for frame in self.frames.iter().skip(1) {
                self.facts[frame.owner].end = length;
                self.facts[frame.sequence].end = length;
            }
        }
        if self.exceeded {
            return self.budget_result(context);
        }
        self.compute_minimum_widths();
        self.classify_unmatchable_anchors(context)?;
        self.classify_hostname(context)?;
        let mut analysis = RegexAnalysis {
            value: self.value,
            flags: self.flags,
            chars: &self.chars,
            facts: &self.facts,
            pending_risks: &mut self.pending_risks,
            incomplete: &mut self.incomplete,
        };
        if context.admitted_hooks {
            self.syntax
                .analyze_admitted(&mut analysis, context.admission)?;
        } else {
            self.syntax.analyze(&mut analysis);
        }
        self.classify_polynomial_redos(context)?;
        self.classify_redos(context)?;
        self.append_pending_facts(context)?;
        if self.exceeded {
            return self.budget_result(context);
        }
        Ok(self.facts)
    }

    pub(super) fn budget_result(
        &self,
        context: &mut ParserContext<'_>,
    ) -> Result<Vec<Fact>, crate::execution_memory_budget::MemoryBudgetExceeded> {
        let length = self.chars.len();
        let mut result = Vec::new();
        for fact in &self.facts[..2] {
            let construct = fact
                .construct
                .as_ref()
                .map(|value| context.owned(value))
                .transpose()?;
            let first_set = fact
                .first_set
                .as_ref()
                .map(|set| set.clone_with_admission(context.admission))
                .transpose()?;
            crate::analyzer::structural::admission::try_push(
                &mut result,
                Fact {
                    kind: fact.kind,
                    start: fact.start,
                    end: fact.end,
                    parent: fact.parent,
                    construct,
                    first_set,
                    escaped_literal: fact.escaped_literal,
                    quantifier: fact.quantifier,
                    minimum_width: fact.minimum_width,
                },
                context.admission,
            )?;
        }
        let reason = context.owned("regex-fact-budget")?;
        crate::analyzer::structural::admission::try_push(
            &mut result,
            Fact {
                kind: NormalizedKind::RegexIncomplete,
                start: 0,
                end: length,
                parent: Some(0),
                construct: Some(reason),
                first_set: None,
                escaped_literal: None,
                quantifier: None,
                minimum_width: None,
            },
            context.admission,
        )?;
        Ok(result)
    }

    pub(super) fn add_fact_admitted(
        &mut self,
        kind: NormalizedKind,
        range: (usize, usize),
        parent: Option<usize>,
        construct: Option<String>,
        first_set: Option<CharacterSet>,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<usize, crate::execution_memory_budget::MemoryBudgetExceeded> {
        let (start, end) = range;
        let id = self.facts.len();
        assert!(
            id < MAX_PATTERN_FACTS,
            "regex fact budget checked before insertion"
        );
        let minimum_width = match kind {
            NormalizedKind::RegexLiteral
            | NormalizedKind::RegexWildcard
            | NormalizedKind::RegexCharacterClass
            | NormalizedKind::RegexCharacterRange
            | NormalizedKind::RegexEscape => Some(1),
            NormalizedKind::RegexAnchor => Some(0),
            _ => None,
        };
        crate::analyzer::structural::admission::try_push(
            &mut self.facts,
            Fact {
                kind,
                start,
                end,
                parent,
                construct,
                first_set,
                escaped_literal: None,
                quantifier: None,
                minimum_width,
            },
            admission,
        )?;
        Ok(id)
    }

    pub(super) fn mark_incomplete_admitted(
        &mut self,
        start: usize,
        end: usize,
        reason: &str,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        if self.incomplete.is_none() {
            let reason = crate::analyzer::structural::admission::try_box_str(reason, admission)?;
            self.incomplete = Some((start, end, reason.into_string()));
        }
        Ok(())
    }

    fn current_sequence(&self) -> usize {
        self.frames
            .last()
            .expect("regex parser always has an outer frame")
            .sequence
    }

    fn record_atom(&mut self, fact: usize) {
        self.frames
            .last_mut()
            .expect("regex parser always has an outer frame")
            .last_atom = Some(fact);
    }

    fn add_atom_admitted(
        &mut self,
        kind: NormalizedKind,
        start: usize,
        end: usize,
        construct: Option<String>,
        first_set: Option<CharacterSet>,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<usize, crate::execution_memory_budget::MemoryBudgetExceeded> {
        let fact = self.add_fact_admitted(
            kind,
            (start, end),
            Some(self.current_sequence()),
            construct,
            first_set,
            admission,
        )?;
        self.record_atom(fact);
        Ok(fact)
    }

    fn open_group(
        &mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        let start = self.index;
        let mut content_start = start + 1;
        let mut group_type = "capturing";
        let mut missing_special_group_end = None;
        let mut restore_flags = None;
        if self.chars.get(content_start) == Some(&'?') {
            match context.group_prefix(self.syntax, &self.chars, content_start)? {
                GroupPrefix::Noncapturing => {
                    group_type = "noncapturing";
                    content_start += 2;
                }
                GroupPrefix::Named { name_offset } => {
                    group_type = "named-capturing";
                    let mut close = content_start + name_offset;
                    while close < self.chars.len() && self.chars[close] != '>' {
                        close += 1;
                    }
                    if close == self.chars.len() {
                        self.mark_incomplete_admitted(
                            start,
                            self.chars.len(),
                            "unclosed-group-name",
                            context.admission,
                        )?;
                        self.index = self.chars.len();
                        return Ok(());
                    }
                    content_start = close + 1;
                }
                GroupPrefix::Comment => {
                    let mut close = content_start + 2;
                    while close < self.chars.len() && self.chars[close] != ')' {
                        close += 1;
                    }
                    if close == self.chars.len() {
                        self.mark_incomplete_admitted(
                            start,
                            close,
                            "unclosed-comment-group",
                            context.admission,
                        )?;
                        self.index = close;
                        return Ok(());
                    }
                    let construct = context.owned("comment")?;
                    let group = self.add_fact_admitted(
                        NormalizedKind::RegexGroup,
                        (start, close + 1),
                        Some(self.current_sequence()),
                        Some(construct),
                        None,
                        context.admission,
                    )?;
                    self.facts[group].minimum_width = Some(0);
                    self.index = close + 1;
                    self.record_atom(group);
                    return Ok(());
                }
                GroupPrefix::LookaheadPositive => {
                    group_type = "lookahead-positive";
                    content_start += 2;
                }
                GroupPrefix::LookaheadNegative => {
                    group_type = "lookahead-negative";
                    content_start += 2;
                }
                GroupPrefix::LookbehindPositive => {
                    group_type = "lookbehind-positive";
                    content_start += 3;
                }
                GroupPrefix::LookbehindNegative => {
                    group_type = "lookbehind-negative";
                    content_start += 3;
                }
                GroupPrefix::Flags => {
                    let flags_start = content_start + 1;
                    let Some((delimiter, flags)) =
                        self.syntax
                            .inline_flags(&self.chars, flags_start, self.flags)
                    else {
                        self.mark_incomplete_admitted(
                            start,
                            (start + 3).min(self.chars.len()),
                            "invalid-inline-flags",
                            context.admission,
                        )?;
                        self.index = (start + 3).min(self.chars.len());
                        return Ok(());
                    };
                    debug_assert!(flags.complete == self.flags.complete);
                    match self.chars[delimiter] {
                        ')' => {
                            self.flags = flags;
                            self.index = delimiter + 1;
                            return Ok(());
                        }
                        ':' => {
                            group_type = "scoped-flags";
                            restore_flags = Some(self.flags);
                            self.flags = flags;
                            content_start = delimiter + 1;
                        }
                        _ => unreachable!("inline flags stop at a group delimiter"),
                    }
                }
                _ => {
                    self.mark_incomplete_admitted(
                        start,
                        (start + 3).min(self.chars.len()),
                        "unsupported-special-group",
                        context.admission,
                    )?;
                    content_start += 1;
                }
            }
        } else {
            missing_special_group_end =
                self.syntax.incomplete_group_end(&self.chars, content_start);
        }
        if self.frames.len() >= MAX_GROUP_DEPTH {
            self.mark_incomplete_admitted(
                start,
                (start + 1).min(self.chars.len()),
                "regex-group-depth-budget",
                context.admission,
            )?;
            self.exceeded = true;
            return Ok(());
        }
        let capture = matches!(group_type, "capturing" | "named-capturing").then(|| {
            self.captures_opened += 1;
            self.captures_opened
        });
        let owner = self.current_sequence();
        let construct = context.owned(group_type)?;
        let group = self.add_fact_admitted(
            NormalizedKind::RegexGroup,
            (start, self.chars.len()),
            Some(owner),
            Some(construct),
            None,
            context.admission,
        )?;
        if let Some(end) = missing_special_group_end {
            context.push_risk(
                &mut self.pending_risks,
                NormalizedKind::RegexRiskIncompleteSpecialGroup,
                group,
                start,
                end,
                "named-group-missing-question-mark",
            )?;
        }
        let sequence = self.add_fact_admitted(
            NormalizedKind::RegexSequence,
            (content_start, self.chars.len()),
            Some(group),
            None,
            None,
            context.admission,
        )?;
        crate::analyzer::structural::admission::try_push(
            &mut self.frames,
            BranchFrame {
                owner: group,
                sequence,
                group_start: Some(start),
                last_atom: None,
                restore_flags,
                capture,
            },
            context.admission,
        )?;
        self.index = content_start;
        Ok(())
    }

    fn close_group(
        &mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        if self.frames.len() == 1 {
            self.mark_incomplete_admitted(
                self.index,
                self.index + 1,
                "unmatched-close-parenthesis",
                context.admission,
            )?;
            self.index += 1;
            return Ok(());
        }
        let close = self.index;
        self.index += 1;
        let frame = self
            .frames
            .pop()
            .expect("a nested regex group frame exists");
        self.facts[frame.sequence].end = close;
        self.facts[frame.owner].end = self.index;
        self.facts[frame.owner].first_set =
            self.sequence_first_set_admitted(frame.sequence, context.admission)?;
        self.facts[frame.sequence].minimum_width = self.sequence_minimum_width(frame.sequence);
        self.facts[frame.owner].minimum_width = if matches!(
            self.facts[frame.owner].construct.as_deref(),
            Some(
                "lookahead-positive"
                    | "lookahead-negative"
                    | "lookbehind-positive"
                    | "lookbehind-negative"
            )
        ) {
            Some(0)
        } else {
            self.facts[frame.sequence].minimum_width
        };
        if self.facts[frame.owner]
            .construct
            .as_deref()
            .is_some_and(|construct| construct.starts_with("look"))
        {
            self.facts[frame.owner].first_set = None;
        }
        if let Some(flags) = frame.restore_flags {
            self.flags = flags;
        }
        self.record_atom(frame.owner);
        Ok(())
    }

    fn alternation(
        &mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        let start = self.index;
        self.index += 1;
        let sequence = self.current_sequence();
        self.add_fact_admitted(
            NormalizedKind::RegexAlternation,
            (start, self.index),
            Some(sequence),
            None,
            None,
            context.admission,
        )?;
        let frame = self.frames.last_mut().expect("outer regex frame exists");
        frame.last_atom = None;
        // A dollar assertion at the end of a branch does not constrain the
        // next branch. Anchors are classified after the complete tree exists.
        // (The branch boundary itself is represented by the alternation fact.)
        Ok(())
    }

    fn literal(
        &mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        let start = self.index;
        let value = self.chars[self.index];
        self.index += 1;
        let set = CharacterSet::one_with_admission(value, context.admission)?;
        let set = context.fold_case(self.syntax, set, self.flags)?;
        let construct = context.owned(value.encode_utf8(&mut [0; 4]))?;
        self.add_atom_admitted(
            NormalizedKind::RegexLiteral,
            start,
            self.index,
            Some(construct),
            Some(set),
            context.admission,
        )?;
        Ok(())
    }

    fn wildcard(
        &mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        let start = self.index;
        self.index += 1;
        let set = context.wildcard(self.syntax, self.flags)?;
        let construct = context.owned("dot")?;
        self.add_atom_admitted(
            NormalizedKind::RegexWildcard,
            start,
            self.index,
            Some(construct),
            Some(set),
            context.admission,
        )?;
        Ok(())
    }

    fn anchor(
        &mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        let start = self.index;
        let value = self.chars[self.index];
        self.index += 1;
        let construct = context.owned(value.encode_utf8(&mut [0; 4]))?;
        self.add_fact_admitted(
            NormalizedKind::RegexAnchor,
            (start, self.index),
            Some(self.current_sequence()),
            Some(construct),
            None,
            context.admission,
        )?;
        self.frames
            .last_mut()
            .expect("outer regex frame exists")
            .last_atom = None;
        Ok(())
    }

    fn quantifier(
        &mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        let start = self.index;
        let Some(atom) = self.frames.last().and_then(|frame| frame.last_atom) else {
            self.mark_incomplete_admitted(
                start,
                (start + 1).min(self.chars.len()),
                "quantifier-without-atom",
                context.admission,
            )?;
            self.index += 1;
            return Ok(());
        };
        if self
            .facts
            .iter()
            .any(|fact| fact.parent == Some(atom) && fact.kind == NormalizedKind::RegexQuantifier)
        {
            self.mark_incomplete_admitted(
                start,
                (start + 1).min(self.chars.len()),
                "nested-quantifier",
                context.admission,
            )?;
            self.index += 1;
            return Ok(());
        }
        let mut quantifier = match self.chars[self.index] {
            '*' => {
                self.index += 1;
                Quantifier {
                    minimum: 0,
                    maximum: None,
                    possessive: false,
                }
            }
            '+' => {
                self.index += 1;
                Quantifier {
                    minimum: 1,
                    maximum: None,
                    possessive: false,
                }
            }
            '?' => {
                self.index += 1;
                Quantifier {
                    minimum: 0,
                    maximum: Some(1),
                    possessive: false,
                }
            }
            '{' => match self.braced_quantifier_end() {
                Some((end, quantifier)) => {
                    self.index = end;
                    quantifier
                }
                None => {
                    self.mark_incomplete_admitted(
                        start,
                        (start + 1).min(self.chars.len()),
                        "malformed-braced-quantifier",
                        context.admission,
                    )?;
                    self.index += 1;
                    return Ok(());
                }
            },
            _ => unreachable!("quantifier dispatch uses a quantifier character"),
        };
        if matches!(self.chars.get(self.index), Some('?') | Some('+')) {
            quantifier.possessive = self.chars[self.index] == '+';
            if quantifier.possessive && !self.syntax.supports_possessive_quantifiers() {
                self.mark_incomplete_admitted(
                    start,
                    self.index + 1,
                    "unsupported-possessive-quantifier",
                    context.admission,
                )?;
            }
            self.index += 1;
        }
        let end = self.index;
        let construct = if let Some(maximum) = quantifier.maximum {
            context.formatted(format_args!(
                "min={},max={},possessive={}",
                quantifier.minimum, maximum, quantifier.possessive
            ))?
        } else {
            context.formatted(format_args!(
                "min={},max=*,possessive={}",
                quantifier.minimum, quantifier.possessive
            ))?
        };
        let fact = self.add_fact_admitted(
            NormalizedKind::RegexQuantifier,
            (start, end),
            Some(atom),
            Some(construct),
            None,
            context.admission,
        )?;
        self.facts[fact].quantifier = Some(quantifier);
        self.facts[atom].minimum_width = self.facts[atom]
            .minimum_width
            .and_then(|width| width.checked_mul(quantifier.minimum));
        self.facts[atom].end = end;
        Ok(())
    }

    fn braced_quantifier_end(&self) -> Option<(usize, Quantifier)> {
        let mut index = self.index + 1;
        let number_start = index;
        let mut minimum = 0u32;
        while let Some(digit @ '0'..='9') = self.chars.get(index).copied() {
            minimum = minimum
                .checked_mul(10)?
                .checked_add(digit as u32 - '0' as u32)?;
            index += 1;
        }
        if index == number_start {
            return None;
        }
        let mut maximum = Some(minimum);
        if self.chars.get(index) == Some(&',') {
            index += 1;
            let upper_start = index;
            let mut upper = 0u32;
            while let Some(digit @ '0'..='9') = self.chars.get(index).copied() {
                upper = upper
                    .checked_mul(10)?
                    .checked_add(digit as u32 - '0' as u32)?;
                index += 1;
            }
            maximum = if upper_start == index {
                None
            } else {
                Some(upper)
            };
        }
        if self.chars.get(index) != Some(&'}') || maximum.is_some_and(|maximum| maximum < minimum) {
            return None;
        }
        Some((
            index + 1,
            Quantifier {
                minimum,
                maximum,
                possessive: false,
            },
        ))
    }

    fn escape(
        &mut self,
        in_class: bool,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        let start = self.index;
        let mut open = Vec::new();
        for capture in self.frames.iter().filter_map(|frame| frame.capture) {
            crate::analyzer::structural::admission::try_push(
                &mut open,
                capture,
                context.admission,
            )?;
        }
        let groups = CaptureGroups {
            opened: self.captures_opened,
            open,
        };
        let Some(escape) = context.escape(
            self.syntax,
            &self.chars,
            start,
            in_class,
            self.flags,
            &groups,
        )?
        else {
            self.mark_incomplete_admitted(
                start,
                (start + 2).min(self.chars.len()),
                "unsupported-escape",
                context.admission,
            )?;
            self.index = (start + 2).min(self.chars.len());
            return Ok(());
        };
        self.index = escape.end;
        if let Some(reason) = escape.incomplete {
            self.mark_incomplete_admitted(start, self.index, reason, context.admission)?;
        }
        let kind = if escape.anchor && !in_class {
            NormalizedKind::RegexAnchor
        } else {
            NormalizedKind::RegexEscape
        };
        let escaped_literal = escape.first_set.as_ref().and_then(single_character);
        let first_set = match escape.first_set {
            Some(set) => Some(context.fold_case(self.syntax, set, self.flags)?),
            None => None,
        };
        let fact = self.add_fact_admitted(
            kind,
            (start, self.index),
            Some(self.current_sequence()),
            escape.construct,
            first_set,
            context.admission,
        )?;
        self.facts[fact].escaped_literal = escaped_literal;
        if escape.anchor && !in_class {
            self.frames
                .last_mut()
                .expect("outer regex frame exists")
                .last_atom = None;
        } else {
            self.record_atom(fact);
        }
        if escape.backspace && in_class {
            context.push_risk(
                &mut self.pending_risks,
                NormalizedKind::RegexRiskBackspaceEscape,
                fact,
                start,
                self.index,
                "backspace-in-character-class",
            )?;
        }
        Ok(())
    }

    fn character_class(
        &mut self,
        context: &mut ParserContext<'_>,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        let start = self.index;
        self.index += 1;
        let class = self.add_fact_admitted(
            NormalizedKind::RegexCharacterClass,
            (start, self.chars.len()),
            Some(self.current_sequence()),
            None,
            None,
            context.admission,
        )?;
        let negated = self.chars.get(self.index) == Some(&'^');
        if negated {
            self.index += 1;
        }
        let mut members = CharacterSet { ranges: Vec::new() };
        let mut members_known = true;
        let mut saw_member = false;
        let mut closed = false;
        let mut explicit_members = crate::hash::HashSet::<String>::default();
        let mut range_members = Vec::<(usize, CharacterSet, u32)>::new();
        let mut category_members = Vec::new();
        while self.index < self.chars.len() {
            if self.facts.len() >= MAX_PATTERN_FACTS - 2 {
                self.exceeded = true;
                break;
            }
            if self.chars[self.index] == ']' && saw_member {
                self.index += 1;
                closed = true;
                break;
            }
            let Some(left) =
                context.class_atom(self.syntax, &self.chars, self.index, self.flags)?
            else {
                self.mark_incomplete_admitted(
                    self.index,
                    (self.index + 1).min(self.chars.len()),
                    "unsupported-class-escape",
                    context.admission,
                )?;
                self.index += 1;
                members_known = false;
                continue;
            };
            self.index = left.end;
            if let Some(reason) = left.incomplete {
                self.mark_incomplete_admitted(left.start, left.end, reason, context.admission)?;
                members_known = false;
            }
            let has_range = self.chars.get(self.index) == Some(&'-')
                && self
                    .chars
                    .get(self.index + 1)
                    .is_some_and(|next| *next != ']');
            if has_range {
                let dash = self.index;
                self.index += 1;
                let Some(right) =
                    context.class_atom(self.syntax, &self.chars, self.index, self.flags)?
                else {
                    self.mark_incomplete_admitted(
                        dash,
                        dash + 1,
                        "unsupported-class-range",
                        context.admission,
                    )?;
                    members_known = false;
                    continue;
                };
                self.index = right.end;
                if let Some(reason) = right.incomplete {
                    self.mark_incomplete_admitted(
                        right.start,
                        right.end,
                        reason,
                        context.admission,
                    )?;
                    members_known = false;
                }
                let Some((left_value, right_value)) = left.value.zip(right.value) else {
                    self.mark_incomplete_admitted(
                        left.start,
                        right.end,
                        "non-literal-class-range",
                        context.admission,
                    )?;
                    members_known = false;
                    continue;
                };
                if left_value > right_value {
                    let construct = context.formatted(format_args!(
                        "U+{:04X}-U+{:04X}",
                        left_value as u32, right_value as u32
                    ))?;
                    let range_fact = self.add_fact_admitted(
                        NormalizedKind::RegexCharacterRange,
                        (left.start, right.end),
                        Some(class),
                        Some(construct),
                        Some(CharacterSet { ranges: Vec::new() }),
                        context.admission,
                    )?;
                    context.push_risk(
                        &mut self.pending_risks,
                        NormalizedKind::RegexRiskRange,
                        range_fact,
                        left.start,
                        right.end,
                        "empty-descending-range",
                    )?;
                    self.mark_incomplete_admitted(
                        left.start,
                        right.end,
                        "descending-class-range",
                        context.admission,
                    )?;
                    members_known = false;
                    saw_member = true;
                    continue;
                }
                let range_set = CharacterSet::from_ranges_with_admission(
                    &[(left_value as u32, right_value as u32)],
                    context.admission,
                )?;
                let range_set = context.fold_case(self.syntax, range_set, self.flags)?;
                let compatibility_set = if context.admitted_hooks {
                    super::charset::codeql_range_character_set_admitted(
                        left_value,
                        right_value,
                        context.admission,
                    )?
                } else {
                    codeql_range_character_set(left_value, right_value)
                };
                let construct = context.formatted(format_args!(
                    "U+{:04X}-U+{:04X}",
                    left_value as u32, right_value as u32
                ))?;
                let stored_set = range_set.clone_with_admission(context.admission)?;
                let range_fact = self.add_fact_admitted(
                    NormalizedKind::RegexCharacterRange,
                    (left.start, right.end),
                    Some(class),
                    Some(construct),
                    Some(stored_set),
                    context.admission,
                )?;
                if let Some((previous_fact, _, previous_width)) = range_members
                    .iter()
                    .find(|(_, previous, _)| previous.intersects(&compatibility_set))
                {
                    let current_width = compatibility_set
                        .ranges
                        .iter()
                        .map(|(start, end)| end.saturating_sub(*start))
                        .max()
                        .unwrap_or_default();
                    let previous_start = self.facts[*previous_fact].start;
                    let selected_fact = if current_width > *previous_width
                        || (current_width == *previous_width && left.start < previous_start)
                    {
                        range_fact
                    } else {
                        *previous_fact
                    };
                    context.push_risk(
                        &mut self.pending_risks,
                        NormalizedKind::RegexRiskRange,
                        selected_fact,
                        self.facts[selected_fact].start,
                        self.facts[selected_fact].end,
                        "overlapping-class-range",
                    )?;
                }
                if category_members
                    .iter()
                    .any(|previous: &CharacterSet| previous.intersects(&compatibility_set))
                {
                    context.push_risk(
                        &mut self.pending_risks,
                        NormalizedKind::RegexRiskRange,
                        range_fact,
                        left.start,
                        right.end,
                        "range-overlaps-character-class-escape",
                    )?;
                }
                let compatibility_width = compatibility_set
                    .ranges
                    .iter()
                    .map(|(start, end)| end.saturating_sub(*start))
                    .max()
                    .unwrap_or_default();
                crate::analyzer::structural::admission::try_push(
                    &mut range_members,
                    (range_fact, compatibility_set, compatibility_width),
                    context.admission,
                )?;
                members.union_with_admission(&range_set, context.admission)?;
                saw_member = true;
                if is_overly_broad_range(left_value, right_value) {
                    context.push_risk(
                        &mut self.pending_risks,
                        NormalizedKind::RegexRiskRange,
                        range_fact,
                        left.start,
                        right.end,
                        "ascii-punctuation-between-letter-ranges",
                    )?;
                }
            } else {
                let semantic_set = match left.set.as_ref() {
                    Some(set) => {
                        let copy = set.clone_with_admission(context.admission)?;
                        Some(context.fold_case(self.syntax, copy, self.flags)?)
                    }
                    None => None,
                };
                let is_category = left
                    .construct
                    .as_deref()
                    .is_some_and(|construct| construct.starts_with("category:"));
                let stored_set = semantic_set
                    .as_ref()
                    .map(|set| set.clone_with_admission(context.admission))
                    .transpose()?;
                let member_fact = self.add_fact_admitted(
                    left.kind,
                    (left.start, left.end),
                    Some(class),
                    left.construct,
                    stored_set,
                    context.admission,
                )?;
                if let Some(set) = &semantic_set {
                    if left.value.is_some() {
                        let syntax =
                            chars_to_owned(&self.chars[left.start..left.end], context.admission)?;
                        if !crate::analyzer::structural::admission::try_insert_set(
                            &mut explicit_members,
                            syntax,
                            context.admission,
                        )? {
                            context.push_risk(
                                &mut self.pending_risks,
                                NormalizedKind::RegexRiskDuplicateClassCharacter,
                                member_fact,
                                left.start,
                                left.end,
                                "duplicate-class-member",
                            )?;
                        }
                    }
                    if is_category {
                        if range_members
                            .iter()
                            .any(|(_, range, _)| range.intersects(set))
                        {
                            context.push_risk(
                                &mut self.pending_risks,
                                NormalizedKind::RegexRiskRange,
                                member_fact,
                                left.start,
                                left.end,
                                "range-overlaps-character-class-escape",
                            )?;
                        }
                        let copy = set.clone_with_admission(context.admission)?;
                        crate::analyzer::structural::admission::try_push(
                            &mut category_members,
                            copy,
                            context.admission,
                        )?;
                    }
                    members.union_with_admission(set, context.admission)?;
                } else {
                    members_known = false;
                }
                saw_member = true;
                if left.backspace {
                    context.push_risk(
                        &mut self.pending_risks,
                        NormalizedKind::RegexRiskBackspaceEscape,
                        member_fact,
                        left.start,
                        left.end,
                        "backspace-in-character-class",
                    )?;
                }
            }
        }
        self.facts[class].end = self.index;
        if !closed {
            self.mark_incomplete_admitted(
                start,
                self.index,
                "unclosed-character-class",
                context.admission,
            )?;
        }
        if !saw_member {
            self.mark_incomplete_admitted(
                start,
                self.index,
                "empty-character-class",
                context.admission,
            )?;
        }
        if negated && members_known {
            members = members.complement_with_admission(context.admission)?;
        }
        self.facts[class].first_set = members_known.then_some(members);
        self.record_atom(class);
        Ok(())
    }
}
