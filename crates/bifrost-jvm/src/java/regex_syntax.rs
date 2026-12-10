//! Java Pattern value grammar. Unrepresented languages explicitly abstain.
use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
use brokk_bifrost_core::analyzer::structural::regex::{
    CaptureGroups, CharacterSet, ClassAtom, EscapeValue, GroupPrefix, RegexAnalysis, RegexFlags,
    RegexSyntax, single_character,
};

#[derive(Default)]
pub(super) struct JavaRegexSyntax {
    pub refusal: std::cell::Cell<Option<&'static str>>,
    // One parser traversal owns these names; none survive to another literal.
    named_groups: std::cell::RefCell<brokk_bifrost_core::hash::HashSet<Vec<char>>>,
}
const UNIX_LINES: u32 = 1;
const UNICODE_CASE: u32 = 2;
const UNICODE_CLASSES: u32 = 4;

fn admitted_format(
    args: std::fmt::Arguments<'_>,
    admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
) -> Result<String, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
    use brokk_bifrost_core::analyzer::structural::admission::{AdmissionFrame, reserve_array};
    use std::fmt::Write;
    struct Count(usize);
    impl Write for Count {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0 = self.0.checked_add(s.len()).ok_or(std::fmt::Error)?;
            Ok(())
        }
    }
    let mut count = Count(0);
    count
        .write_fmt(args)
        .expect("formatted regex construct fits address space");
    let mut frame = AdmissionFrame::new(admission);
    reserve_array::<u8>(count.0, &mut frame)?;
    let mut value = String::with_capacity(count.0);
    value
        .write_fmt(args)
        .expect("formatting into string succeeds");
    assert_eq!(value.capacity(), count.0);
    frame.finish();
    Ok(value)
}

fn admitted_chars(
    chars: &[char],
    admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
) -> Result<String, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
    use brokk_bifrost_core::analyzer::structural::admission::{AdmissionFrame, reserve_array};
    let length = chars.iter().map(|c| c.len_utf8()).sum();
    let mut frame = AdmissionFrame::new(admission);
    reserve_array::<u8>(length, &mut frame)?;
    let mut result = String::with_capacity(length);
    result.extend(chars.iter());
    assert_eq!(result.capacity(), length);
    frame.finish();
    Ok(result)
}

fn admitted_category(
    code: char,
    admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
) -> Result<Option<CharacterSet>, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
{
    let ranges: &[(u32, u32)] = match code.to_ascii_lowercase() {
        'd' => &[(48, 57)],
        's' => &[(9, 13), (32, 32)],
        'w' => &[(48, 57), (65, 90), (95, 95), (97, 122)],
        _ => return Ok(None),
    };
    let set = CharacterSet::from_ranges_with_admission(ranges, admission)?;
    Ok(Some(if code.is_ascii_uppercase() {
        set.complement_with_admission(admission)?
    } else {
        set
    }))
}

fn admitted_property(
    name: &str,
    admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
) -> Result<Option<CharacterSet>, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
{
    let ranges: &[(u32, u32)] = match name {
        "Lower" => &[(97, 122)],
        "Upper" => &[(65, 90)],
        "ASCII" => &[(0, 127)],
        "Alpha" => &[(65, 90), (97, 122)],
        "Digit" => &[(48, 57)],
        "Alnum" => &[(48, 57), (65, 90), (97, 122)],
        "Punct" => &[(33, 47), (58, 64), (91, 96), (123, 126)],
        "Graph" => &[(33, 126)],
        "Print" => &[(32, 126)],
        "Blank" => &[(9, 9), (32, 32)],
        "Cntrl" => &[(0, 31), (127, 127)],
        "XDigit" => &[(48, 57), (65, 70), (97, 102)],
        "Space" => &[(9, 13), (32, 32)],
        _ => return Ok(None),
    };
    Ok(Some(CharacterSet::from_ranges_with_admission(
        ranges, admission,
    )?))
}

impl RegexSyntax for JavaRegexSyntax {
    fn group_prefix(&self, chars: &[char], start: usize) -> GroupPrefix {
        let mut admission =
            brokk_bifrost_core::analyzer::structural::admission::NoopStructuralAdmission;
        self.group_prefix_admitted(chars, start, &mut admission)
            .expect("unbounded admission")
    }
    fn incomplete_group_end(&self, chars: &[char], start: usize) -> Option<usize> {
        if chars.get(start) != Some(&'<') {
            return None;
        }
        let mut close = start + 1;
        while chars.get(close).is_some_and(|c| c.is_ascii_alphanumeric()) {
            close += 1;
        }
        (chars.get(start + 1).is_some_and(char::is_ascii_alphabetic)
            && chars.get(close) == Some(&'>'))
        .then_some(close + 1)
    }
    fn inline_flags(
        &self,
        chars: &[char],
        start: usize,
        mut flags: RegexFlags,
    ) -> Option<(usize, RegexFlags)> {
        let mut enabled = true;
        let mut i = start;
        while let Some(&code) = chars.get(i) {
            match code {
                ':' | ')' => {
                    // Java restores flag-only groups at the enclosing group's
                    // end; the shared parser currently restores scoped groups
                    // only. Admit flag-only syntax solely at pattern offset 0.
                    if code == ')' && start != 2 {
                        self.refusal
                            .set(Some("java-flag-only-group-position-not-modeled"));
                        return None;
                    }
                    if flags.verbose && flags.dialect_flags & UNIX_LINES != 0 {
                        self.refusal
                            .set(Some("java-comments-unix-lines-not-modeled"));
                        return None;
                    }
                    flags.ascii = flags.dialect_flags & UNICODE_CLASSES == 0;
                    if !self.case_folding_is_complete(flags) {
                        self.refusal
                            .set(Some("java-unicode-case-folding-not-modeled"));
                        return None;
                    }
                    return (i > start).then_some((i, flags));
                }
                '-' if enabled => enabled = false,
                'i' => flags.ignorecase = enabled,
                'm' => {
                    flags.multiline = enabled;
                    if enabled {
                        self.refusal.set(Some("java-multiline-anchors-not-modeled"));
                        return None;
                    }
                }
                's' => flags.dotall = enabled,
                'x' => flags.verbose = enabled,
                'd' | 'u' | 'U' => {
                    let bit = match code {
                        'd' => UNIX_LINES,
                        'u' => UNICODE_CASE,
                        _ => UNICODE_CASE | UNICODE_CLASSES,
                    };
                    if enabled {
                        flags.dialect_flags |= bit;
                    } else {
                        flags.dialect_flags &= !bit;
                    }
                }
                _ => return None,
            }
            i += 1;
        }
        None
    }
    fn escape(
        &self,
        chars: &[char],
        start: usize,
        in_class: bool,
        flags: RegexFlags,
        groups: &CaptureGroups,
    ) -> Option<EscapeValue> {
        self.escape_admitted(
            chars,
            start,
            in_class,
            flags,
            groups,
            &mut brokk_bifrost_core::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded admission")
    }
    fn class_atom(&self, chars: &[char], start: usize, flags: RegexFlags) -> Option<ClassAtom> {
        self.class_atom_admitted(
            chars,
            start,
            flags,
            &mut brokk_bifrost_core::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded admission")
    }
    fn wildcard(&self, flags: RegexFlags) -> CharacterSet {
        self.wildcard_admitted(
            flags,
            &mut brokk_bifrost_core::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded admission")
    }
    fn fold_case(&self, set: CharacterSet, flags: RegexFlags) -> CharacterSet {
        self.fold_case_admitted(
            set,
            flags,
            &mut brokk_bifrost_core::analyzer::structural::admission::NoopStructuralAdmission,
        )
        .expect("unbounded admission")
    }
    fn case_folding_is_complete(&self, flags: RegexFlags) -> bool {
        !flags.ignorecase || flags.dialect_flags & UNICODE_CASE == 0
    }
    fn verbose_whitespace(&self, character: char) -> bool {
        matches!(character, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c')
    }
    fn verbose_comment_terminator(&self, character: char) -> bool {
        matches!(character, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
    }
    fn supports_possessive_quantifiers(&self) -> bool {
        true
    }
    fn final_line_terminators(&self, flags: RegexFlags) -> &'static [&'static str] {
        if flags.dialect_flags & UNIX_LINES != 0 {
            &["\n"]
        } else {
            &["\n", "\r\n", "\r", "\u{85}", "\u{2028}", "\u{2029}"]
        }
    }
    fn group_prefix_admitted(
        &self,
        chars: &[char],
        start: usize,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<GroupPrefix, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    {
        JavaRegexSyntax::group_prefix_admitted(self, chars, start, admission)
    }
    fn escape_admitted(
        &self,
        chars: &[char],
        start: usize,
        in_class: bool,
        flags: RegexFlags,
        groups: &CaptureGroups,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<
        Option<EscapeValue>,
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
    > {
        JavaRegexSyntax::escape_admitted(self, chars, start, in_class, flags, groups, admission)
    }
    fn class_atom_admitted(
        &self,
        chars: &[char],
        start: usize,
        flags: RegexFlags,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Option<ClassAtom>, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    {
        JavaRegexSyntax::class_atom_admitted(self, chars, start, flags, admission)
    }
    fn wildcard_admitted(
        &self,
        flags: RegexFlags,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<CharacterSet, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    {
        JavaRegexSyntax::wildcard_admitted(self, flags, admission)
    }
    fn fold_case_admitted(
        &self,
        set: CharacterSet,
        flags: RegexFlags,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<CharacterSet, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    {
        JavaRegexSyntax::fold_case_admitted(self, set, flags, admission)
    }
    fn analyze_admitted(
        &self,
        context: &mut RegexAnalysis<'_>,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<(), brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
        JavaRegexSyntax::analyze_admitted(self, context, admission)
    }
    fn analyze(&self, context: &mut RegexAnalysis<'_>) {
        self.analyze_checks(context);
        if let Some(reason) = self.refusal.get() {
            context.mark_incomplete(0, context.chars.len(), reason);
        }
    }
}

impl JavaRegexSyntax {
    fn analyze_checks(&self, context: &RegexAnalysis<'_>) {
        for fact in context.facts {
            if fact.quantifier.is_some_and(|quantifier| {
                quantifier.minimum > i32::MAX as u32
                    || quantifier
                        .maximum
                        .is_some_and(|maximum| maximum > i32::MAX as u32)
            }) {
                self.refusal
                    .set(Some("java-counted-repetition-not-modeled"));
            }
            // These are AST-selected regex-value literal atoms, not Java
            // source searches. Java rejects a literal opening brace outside
            // classes; the shared parser uses literal braces for malformed or
            // COMMENTS-whitespace counted repetitions with Python semantics.
            if fact.kind == NormalizedKind::RegexLiteral
                && fact.construct.as_deref() == Some("{")
                && !fact.parent.is_some_and(|parent| {
                    context.facts[parent].kind == NormalizedKind::RegexCharacterClass
                })
            {
                self.refusal
                    .set(Some("java-counted-repetition-not-modeled"));
            }
        }
        // The common risk algorithms model LF-only assertions and ASCII word
        // boundaries. Java's Unicode boundaries/multi-terminator anchors need
        // dedicated semantics before they can contribute exact risk facts.
        if context.facts.iter().any(|f| {
            f.kind == NormalizedKind::RegexAnchor
                && (matches!(
                    f.construct.as_deref(),
                    Some("boundary:b" | "boundary:B" | "boundary:Z")
                ) || (context.flags.dialect_flags & UNIX_LINES == 0 && context.flags.multiline))
        }) {
            self.refusal
                .set(Some("java-boundary-semantics-not-modeled"));
        }
    }

    pub(super) fn group_prefix_admitted(
        &self,
        chars: &[char],
        start: usize,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<GroupPrefix, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    {
        use brokk_bifrost_core::analyzer::structural::admission::{
            AdmissionFrame, try_insert_set, try_push,
        };
        let mut frame = AdmissionFrame::new(admission);
        let prefix = match (chars.get(start + 1), chars.get(start + 2)) {
            (Some(':'), _) => GroupPrefix::Noncapturing,
            (Some('='), _) => GroupPrefix::LookaheadPositive,
            (Some('!'), _) => GroupPrefix::LookaheadNegative,
            (Some('<'), Some('=')) => GroupPrefix::LookbehindPositive,
            (Some('<'), Some('!')) => GroupPrefix::LookbehindNegative,
            (Some('<'), _) => {
                let mut name = Vec::new();
                for ch in chars[start + 2..].iter().copied().take_while(|c| *c != '>') {
                    try_push(&mut name, ch, &mut frame)?;
                }
                if !name.first().is_some_and(char::is_ascii_alphabetic)
                    || !name.iter().all(char::is_ascii_alphanumeric)
                {
                    self.refusal.set(Some("java-invalid-group-name"));
                }
                if !try_insert_set(&mut self.named_groups.borrow_mut(), name, &mut frame)? {
                    self.refusal.set(Some("java-duplicate-group-name"));
                }
                GroupPrefix::Named { name_offset: 2 }
            }
            (Some('i' | 'm' | 's' | 'x' | 'u' | 'd' | 'U' | '-'), _) => GroupPrefix::Flags,
            // Atomic groups require backtracking semantics absent in the NFA.
            _ => GroupPrefix::Unsupported,
        };
        if matches!(prefix, GroupPrefix::Unsupported) {
            self.refusal.set(Some("java-special-group-not-modeled"));
        }
        frame.finish();
        Ok(prefix)
    }

    pub(super) fn escape_admitted(
        &self,
        chars: &[char],
        start: usize,
        in_class: bool,
        flags: RegexFlags,
        _groups: &CaptureGroups,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<
        Option<EscapeValue>,
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
    > {
        let result = self.parse_escape_admitted(chars, start, in_class, flags, admission)?;
        if let Some(reason) = result.as_ref().and_then(|value| value.incomplete) {
            self.refusal.set(Some(reason));
        } else if result.is_none() {
            self.refusal.set(Some("java-unsupported-regex-escape"));
        }
        Ok(result)
    }

    pub(super) fn class_atom_admitted(
        &self,
        chars: &[char],
        start: usize,
        flags: RegexFlags,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Option<ClassAtom>, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    {
        let Some(&value) = chars.get(start) else {
            return Ok(None);
        };
        if value == '[' || (value == '&' && chars.get(start + 1) == Some(&'&')) {
            self.refusal
                .set(Some("java-class-set-operation-not-modeled"));
            return Ok(Some(ClassAtom {
                start,
                end: start + 1,
                value: None,
                set: None,
                kind: NormalizedKind::RegexLiteral,
                construct: None,
                backspace: false,
                incomplete: Some("java-class-set-operation-not-modeled"),
            }));
        }
        if value == '\\' {
            let Some(escape) = self.escape_admitted(
                chars,
                start,
                true,
                flags,
                &CaptureGroups::default(),
                admission,
            )?
            else {
                return Ok(None);
            };
            return Ok(Some(ClassAtom {
                start,
                end: escape.end,
                value: escape.first_set.as_ref().and_then(single_character),
                set: escape.first_set,
                kind: NormalizedKind::RegexEscape,
                construct: escape.construct,
                backspace: false,
                incomplete: escape.incomplete,
            }));
        }
        let incomplete = (flags.verbose && (self.verbose_whitespace(value) || value == '#'))
            .then_some("java-comments-in-class-not-modeled");
        if let Some(reason) = incomplete {
            self.refusal.set(Some(reason));
        }
        let mut frame =
            brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame::new(admission);
        let set = CharacterSet::one_with_admission(value, &mut frame)?;
        let construct = admitted_format(format_args!("{value}"), &mut frame)?;
        frame.finish();
        Ok(Some(ClassAtom {
            start,
            end: start + 1,
            value: Some(value),
            set: Some(set),
            kind: NormalizedKind::RegexLiteral,
            construct: Some(construct),
            backspace: false,
            incomplete,
        }))
    }

    pub(super) fn wildcard_admitted(
        &self,
        flags: RegexFlags,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<CharacterSet, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    {
        if flags.dotall {
            CharacterSet::from_ranges_with_admission(&[(0, 0x10ffff)], admission)
        } else if flags.dialect_flags & UNIX_LINES != 0 {
            CharacterSet::any_except_newline_with_admission(admission)
        } else {
            CharacterSet::from_ranges_with_admission(
                &[(10, 10), (13, 13), (0x85, 0x85), (0x2028, 0x2029)],
                admission,
            )?
            .complement_with_admission(admission)
        }
    }

    pub(super) fn fold_case_admitted(
        &self,
        mut set: CharacterSet,
        flags: RegexFlags,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<CharacterSet, brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>
    {
        if flags.ignorecase && flags.dialect_flags & UNICODE_CASE != 0 {
            self.refusal
                .set(Some("java-unicode-case-folding-not-modeled"));
        }
        if flags.ignorecase {
            set.add_ascii_case_variants_with_admission(admission)?;
        }
        Ok(set)
    }

    pub(super) fn analyze_admitted(
        &self,
        context: &mut RegexAnalysis<'_>,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<(), brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
        // Analysis only allocates its first incomplete reason. Pre-admit the
        // exact reason selected after checking on an isolated output slot.
        self.analyze_checks(context);
        if context.incomplete.is_none()
            && let Some(reason) = self.refusal.get()
        {
            let value = admitted_format(format_args!("{reason}"), admission)?;
            *context.incomplete = Some((0, context.chars.len(), value));
        }
        Ok(())
    }

    fn parse_escape_admitted(
        &self,
        chars: &[char],
        start: usize,
        in_class: bool,
        flags: RegexFlags,
        admission: &mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<
        Option<EscapeValue>,
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
    > {
        enum Failure {
            Missing,
            Budget(brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded),
        }
        impl From<brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> for Failure {
            fn from(
                value: brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
            ) -> Self {
                Self::Budget(value)
            }
        }
        let mut frame =
            brokk_bifrost_core::analyzer::structural::admission::AdmissionFrame::new(admission);
        let result = (|| -> Result<EscapeValue, Failure> {
            let escaped = *chars.get(start + 1).ok_or(Failure::Missing)?;
            let mut end = start + 2;
            let mut set = None;
            let mut anchor = false;
            let mut incomplete = None;
            let construct = match escaped {
                'A' | 'Z' | 'z' | 'b' | 'B' | 'G' if !in_class => {
                    anchor = true;
                    if escaped == 'G' {
                        incomplete = Some("java-previous-match-boundary");
                    }
                    Some(admitted_format(
                        format_args!("boundary:{escaped}"),
                        &mut frame,
                    )?)
                }
                'd' | 'D' | 'w' | 'W' | 's' | 'S' => {
                    if flags.dialect_flags & UNICODE_CLASSES != 0 {
                        incomplete = Some("java-unicode-category-not-modeled");
                    } else {
                        set = admitted_category(escaped, &mut frame)?;
                    }
                    Some(admitted_format(
                        format_args!("category:{escaped}"),
                        &mut frame,
                    )?)
                }
                'p' | 'P' => {
                    if chars.get(end) != Some(&'{') {
                        return Err(Failure::Missing);
                    }
                    let begin = end + 1;
                    end = begin;
                    while chars.get(end).is_some_and(|c| *c != '}') {
                        end += 1;
                    }
                    if chars.get(end) != Some(&'}') {
                        return Err(Failure::Missing);
                    }
                    let name = admitted_chars(&chars[begin..end], &mut frame)?;
                    end += 1;
                    set = admitted_property(&name, &mut frame)?;
                    if flags.dialect_flags & UNICODE_CLASSES != 0 || set.is_none() {
                        incomplete = Some("java-unicode-property-not-modeled");
                    }
                    if escaped == 'P' {
                        if flags.ignorecase {
                            incomplete = Some("java-negated-property-casefold-not-modeled");
                            set = None;
                        } else {
                            set = match set {
                                Some(set) => Some(set.complement_with_admission(&mut frame)?),
                                None => None,
                            };
                        }
                    }
                    Some(admitted_format(
                        format_args!("property:{escaped}:{name}"),
                        &mut frame,
                    )?)
                }
                'h' | 'H' => {
                    let horizontal = CharacterSet::from_ranges_with_admission(
                        &[
                            (9, 9),
                            (32, 32),
                            (160, 160),
                            (0x1680, 0x1680),
                            (0x180e, 0x180e),
                            (0x2000, 0x200a),
                            (0x202f, 0x202f),
                            (0x205f, 0x205f),
                            (0x3000, 0x3000),
                        ],
                        &mut frame,
                    )?;
                    set = Some(if escaped == 'H' {
                        horizontal.complement_with_admission(&mut frame)?
                    } else {
                        horizontal
                    });
                    Some(admitted_format(
                        format_args!("category:{escaped}"),
                        &mut frame,
                    )?)
                }
                'v' | 'V' => {
                    let vertical = CharacterSet::from_ranges_with_admission(
                        &[(10, 13), (0x85, 0x85), (0x2028, 0x2029)],
                        &mut frame,
                    )?;
                    set = Some(if escaped == 'V' {
                        vertical.complement_with_admission(&mut frame)?
                    } else {
                        vertical
                    });
                    Some(admitted_format(
                        format_args!("category:{escaped}"),
                        &mut frame,
                    )?)
                }
                'R' | 'X' => {
                    incomplete = Some("java-variable-width-escape-not-modeled");
                    Some(admitted_format(
                        format_args!("escape:{escaped}"),
                        &mut frame,
                    )?)
                }
                'Q' | 'E' => {
                    incomplete = Some("java-quoted-sequence-not-modeled");
                    Some(admitted_format(format_args!("java-quoting"), &mut frame)?)
                }
                'k' | '1'..='9' => {
                    incomplete = Some("java-backreference-not-modeled");
                    Some(admitted_format(format_args!("backreference"), &mut frame)?)
                }
                'x' | 'u' => {
                    let braced = escaped == 'x' && chars.get(end) == Some(&'{');
                    let mut scalar = 0u32;
                    let digits = if braced {
                        end += 1;
                        6
                    } else if escaped == 'u' {
                        4
                    } else {
                        2
                    };
                    let mut count = 0;
                    while count < digits && chars.get(end).is_some_and(|c| c.is_ascii_hexdigit()) {
                        scalar = scalar * 16 + chars[end].to_digit(16).ok_or(Failure::Missing)?;
                        end += 1;
                        count += 1;
                    }
                    if braced {
                        if count == 0 || chars.get(end) != Some(&'}') {
                            return Err(Failure::Missing);
                        }
                        end += 1;
                    } else if count != digits {
                        return Err(Failure::Missing);
                    }
                    set = Some(CharacterSet::one_with_admission(
                        char::from_u32(scalar).ok_or(Failure::Missing)?,
                        &mut frame,
                    )?);
                    Some(admitted_format(format_args!("U+{scalar:04X}"), &mut frame)?)
                }
                '0' => {
                    let mut scalar = 0u32;
                    let first = *chars.get(end).ok_or(Failure::Missing)?;
                    if !matches!(first, '0'..='7') {
                        return Err(Failure::Missing);
                    }
                    let digits = if first <= '3' { 3 } else { 2 };
                    for _ in 0..digits {
                        let Some(digit @ '0'..='7') = chars.get(end) else {
                            break;
                        };
                        scalar = scalar * 8 + digit.to_digit(8).ok_or(Failure::Missing)?;
                        end += 1;
                    }
                    set = Some(CharacterSet::one_with_admission(
                        char::from_u32(scalar).ok_or(Failure::Missing)?,
                        &mut frame,
                    )?);
                    Some(admitted_format(format_args!("U+{scalar:04X}"), &mut frame)?)
                }
                't' | 'n' | 'r' | 'f' | 'a' | 'e' => {
                    let ch = match escaped {
                        't' => '\t',
                        'n' => '\n',
                        'r' => '\r',
                        'f' => '\x0c',
                        'a' => '\x07',
                        _ => '\x1b',
                    };
                    set = Some(CharacterSet::one_with_admission(ch, &mut frame)?);
                    Some(admitted_format(
                        format_args!("U+{:04X}", ch as u32),
                        &mut frame,
                    )?)
                }
                other if other.is_ascii_alphabetic() => {
                    incomplete = Some("java-unsupported-regex-escape");
                    Some(admitted_format(
                        format_args!("unknown:{other}"),
                        &mut frame,
                    )?)
                }
                other => {
                    set = Some(CharacterSet::one_with_admission(other, &mut frame)?);
                    Some(admitted_format(format_args!("{other}"), &mut frame)?)
                }
            };
            Ok(EscapeValue {
                end,
                anchor,
                construct,
                first_set: set,
                incomplete,
                backspace: false,
            })
        })();
        match result {
            Ok(value) => {
                frame.finish();
                Ok(Some(value))
            }
            Err(Failure::Missing) => Ok(None),
            Err(Failure::Budget(error)) => Err(error),
        }
    }
}
