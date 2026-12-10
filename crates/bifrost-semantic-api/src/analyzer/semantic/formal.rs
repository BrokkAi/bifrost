/// The positional or keyword domain accepted or produced at a call boundary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArgumentDomain {
    Positional,
    Keyword,
    PositionalOrKeyword,
    LanguageDefined(Box<str>),
}

impl ArgumentDomain {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Positional => "positional",
            Self::Keyword => "keyword",
            Self::PositionalOrKeyword => "positional_or_keyword",
            Self::LanguageDefined(_) => "language_defined",
        }
    }

    #[doc(hidden)]
    pub const fn accepts_positional(&self) -> bool {
        matches!(self, Self::Positional | Self::PositionalOrKeyword)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
pub enum FormalMultiplicity {
    #[default]
    One,
    Rest(ArgumentDomain),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum FormalParameterPassingMode {
    PositionalOnly,
    #[default]
    PositionalOrNamed,
    NamedOnly,
}

impl FormalParameterPassingMode {
    pub const fn accepts_positional(self) -> bool {
        self.argument_domain().accepts_positional()
    }

    pub const fn accepts_named(self) -> bool {
        matches!(self, Self::PositionalOrNamed | Self::NamedOnly)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::PositionalOnly => "positional_only",
            Self::PositionalOrNamed => "positional_or_named",
            Self::NamedOnly => "named_only",
        }
    }

    const fn argument_domain(self) -> &'static ArgumentDomain {
        match self {
            Self::PositionalOnly => &ArgumentDomain::Positional,
            Self::PositionalOrNamed => &ArgumentDomain::PositionalOrKeyword,
            Self::NamedOnly => &ArgumentDomain::Keyword,
        }
    }
}

impl FormalMultiplicity {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::One => "one",
            Self::Rest(_) => "rest",
        }
    }

    pub const fn is_rest(&self) -> bool {
        matches!(self, Self::Rest(_))
    }
}
