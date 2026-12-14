//! Bounded JVM binary decoding and archive preflight.

use class_file::ClassFile;
use constant_pool::ConstantPool;
use std::io::{Read, Seek, SeekFrom};

mod reader;
pub use reader::{Error as ClassFileError, attributes, class_file, constant_pool, fields, methods};
pub(crate) use zip;

pub const MAX_ARCHIVE_ENTRIES: usize = 10_000;
pub const MAX_CLASS_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_TOTAL_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_CENTRAL_DIRECTORY_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipDirectoryStatus {
    Valid,
    Invalid,
    Exceeded,
}

pub fn zip_directory_status(bytes: &[u8]) -> ZipDirectoryStatus {
    zip_directory_status_with_limits(bytes, MAX_ARCHIVE_ENTRIES, MAX_CENTRAL_DIRECTORY_BYTES)
}

pub fn zip_directory_status_with_limits(
    bytes: &[u8],
    max_entries: usize,
    max_directory_bytes: u64,
) -> ZipDirectoryStatus {
    let Some((entries, directory_bytes)) = zip_directory_metadata(bytes) else {
        return ZipDirectoryStatus::Invalid;
    };
    if entries <= max_entries as u64 && directory_bytes <= max_directory_bytes {
        ZipDirectoryStatus::Valid
    } else {
        ZipDirectoryStatus::Exceeded
    }
}

/// Number of central-directory entries declared by the ZIP end record.
/// Compare with ZipArchive's retained entry count to detect collapsed names.
pub fn zip_directory_declared_entries(bytes: &[u8]) -> Option<usize> {
    let (entries, _) = zip_directory_metadata(bytes)?;
    usize::try_from(entries).ok()
}

fn zip_directory_metadata(bytes: &[u8]) -> Option<(u64, u64)> {
    zip_directory_metadata_seekable(&mut std::io::Cursor::new(bytes), || false)
        .map(|(entries, size, _)| (entries, size))
}

fn zip64_record_metadata(
    record: &[u8],
    offset: u64,
    locator: u64,
    classic_entries: u16,
    classic_size: u32,
    classic_offset: u32,
) -> Option<(u64, u64)> {
    if record.get(..4) != Some(b"PK\x06\x06") {
        return None;
    }
    let record_size = little_u64(record, 4)?;
    if record_size < 44
        || offset.checked_add(12)?.checked_add(record_size)? != locator
        || little_u32(record, 16)? != 0
        || little_u32(record, 20)? != 0
        || little_u64(record, 24)? != little_u64(record, 32)?
    {
        return None;
    }
    let entries = little_u64(record, 32)?;
    let size = little_u64(record, 40)?;
    if classic_entries != u16::MAX && u64::from(classic_entries) != entries
        || classic_size != u32::MAX && u64::from(classic_size) != size
        || classic_offset != u32::MAX && u64::from(classic_offset) != little_u64(record, 48)?
    {
        return None;
    }
    Some((entries, size))
}

// Refuse multiple plausible end records: the ZIP decoder can retry an
// earlier candidate after a later candidate fails to parse.
fn unique_zip_eocd(bytes: &[u8]) -> Option<usize> {
    let start = bytes.len().saturating_sub(u16::MAX as usize + 22);
    let mut found = None;
    for offset in start..bytes.len().saturating_sub(3) {
        if bytes.get(offset..offset + 4) != Some(b"PK\x05\x06") {
            continue;
        }
        let Some(end) = little_u16(bytes, offset + 20).and_then(|comment_len| {
            offset
                .checked_add(22)?
                .checked_add(usize::from(comment_len))
        }) else {
            continue;
        };
        if end <= bytes.len() {
            // The decoder accepts a shorter comment and may retry earlier
            // records; multiple plausible records cannot identify its choice.
            if found.is_some() {
                return None;
            }
            found = Some((offset, end));
        }
    }
    found.and_then(|(offset, end)| (end == bytes.len()).then_some(offset))
}

/// Bounded seekable EOCD/ZIP64 preflight. The reader is restored on every
/// result, and restoration failure makes the result unknown.
fn zip_directory_metadata_seekable<R: Read + Seek>(
    reader: &mut R,
    mut cancelled: impl FnMut() -> bool,
) -> Option<(u64, u64, u64)> {
    let original_position = reader.stream_position().ok()?;
    let metadata = (|| {
        if cancelled() {
            return None;
        }
        let len = reader.seek(SeekFrom::End(0)).ok()?;
        let tail_len = len.min(u16::MAX as u64 + 22) as usize;
        reader.seek(SeekFrom::Start(len - tail_len as u64)).ok()?;
        let mut tail = vec![0; tail_len];
        if cancelled() || reader.read_exact(&mut tail).is_err() || cancelled() {
            return None;
        }
        let eocd = unique_zip_eocd(&tail)?;
        let eocd_offset = len.checked_sub(tail_len as u64)?.checked_add(eocd as u64)?;
        if little_u16(&tail, eocd + 4)? != 0
            || little_u16(&tail, eocd + 6)? != 0
            || little_u16(&tail, eocd + 8)? != little_u16(&tail, eocd + 10)?
        {
            return None;
        }
        let entries = little_u16(&tail, eocd + 10)?;
        let directory_bytes = little_u32(&tail, eocd + 12)?;
        let directory_offset = little_u32(&tail, eocd + 16)?;
        let required =
            entries == u16::MAX || directory_bytes == u32::MAX || directory_offset == u32::MAX;
        let classic = Some((u64::from(entries), u64::from(directory_bytes), eocd_offset));
        // Optional ZIP64 footers are emitted by common writers even when the
        // legacy fields fit. A signature in a normal central-directory tail
        // is not a locator unless it points to a ZIP64 end record.
        let Some(locator_offset) = eocd_offset.checked_sub(20) else {
            return if required { None } else { classic };
        };
        if cancelled() || reader.seek(SeekFrom::Start(locator_offset)).is_err() {
            return None;
        }
        let mut locator = [0u8; 20];
        if reader.read_exact(&mut locator).is_err() || cancelled() {
            return None;
        }
        if &locator[..4] != b"PK\x06\x07" {
            return if required { None } else { classic };
        }
        let relative_offset = little_u64(&locator, 8)?;
        reader.seek(SeekFrom::Start(0)).ok()?;
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic).ok()?;
        let mut found = None;
        for shift in [0u64, 4] {
            if shift == 4 && &magic != b"JM\x01\x00" {
                continue;
            }
            let Some(offset) = relative_offset.checked_add(shift) else {
                continue;
            };
            if offset
                .checked_add(56)
                .is_none_or(|end| end > locator_offset)
                || cancelled()
            {
                continue;
            }
            if reader.seek(SeekFrom::Start(offset)).is_err() {
                return None;
            }
            let mut record = [0u8; 56];
            if reader.read_exact(&mut record).is_err() || cancelled() {
                return None;
            }
            if &record[..4] != b"PK\x06\x06" {
                continue;
            }
            if little_u32(&locator, 4)? != 0 || little_u32(&locator, 16)? != 1 {
                return None;
            }
            let (count, size) = zip64_record_metadata(
                &record,
                offset,
                locator_offset,
                entries,
                directory_bytes,
                directory_offset,
            )?;
            if found.is_some() {
                return None;
            }
            found = Some((count, size, offset));
        }
        if found.is_none() && !required {
            return classic;
        }
        if cancelled() {
            return None;
        }
        found
    })();
    if reader.seek(SeekFrom::Start(original_position)).is_err() {
        return None;
    }
    metadata
}

pub fn zip_directory_status_seekable<R: Read + Seek>(
    reader: &mut R,
    max_entries: usize,
    max_directory_bytes: u64,
    cancelled: impl FnMut() -> bool,
) -> ZipDirectoryStatus {
    let Some((entries, directory_bytes, _)) = zip_directory_metadata_seekable(reader, cancelled)
    else {
        return ZipDirectoryStatus::Invalid;
    };
    if entries <= max_entries as u64 && directory_bytes <= max_directory_bytes {
        ZipDirectoryStatus::Valid
    } else {
        ZipDirectoryStatus::Exceeded
    }
}

/// Validate every raw directory header before a ZIP decoder allocates its index.
/// A later `zip_directory_matches_seekable` call binds the decoder's retained
/// count and directory start to this same raw span.
pub fn zip_raw_directory_matches_seekable<R: Read + Seek>(
    reader: &mut R,
    max_entries: usize,
    max_directory_bytes: u64,
    mut cancelled: impl FnMut() -> bool,
) -> bool {
    let Some((declared, size, end)) = zip_directory_metadata_seekable(reader, &mut cancelled)
    else {
        return false;
    };
    let (Some(start), Ok(count)) = (end.checked_sub(size), usize::try_from(declared)) else {
        return false;
    };
    zip_directory_matches_seekable(
        reader,
        start,
        count,
        max_entries,
        max_directory_bytes,
        cancelled,
    )
}

/// Verify the whole bounded central-directory span, not just the entry count
/// accepted by the decoder. The start must come from that same ZipArchive.
pub fn zip_directory_matches_seekable<R: Read + Seek>(
    reader: &mut R,
    actual_start: u64,
    retained_entries: usize,
    max_entries: usize,
    max_directory_bytes: u64,
    mut cancelled: impl FnMut() -> bool,
) -> bool {
    let Some((declared, size, directory_end)) =
        zip_directory_metadata_seekable(reader, &mut cancelled)
    else {
        return false;
    };
    if declared > max_entries as u64
        || size > max_directory_bytes
        || usize::try_from(declared).ok() != Some(retained_entries)
        || actual_start.checked_add(size) != Some(directory_end)
    {
        return false;
    }
    let Ok(original_position) = reader.stream_position() else {
        return false;
    };
    let valid = (|| {
        if reader.seek(SeekFrom::Start(actual_start)).is_err() {
            return false;
        }
        let mut buffered = std::io::BufReader::with_capacity(64 * 1024, &mut *reader);
        let mut offset = actual_start;
        let mut count = 0u64;
        let mut discard = [0u8; 8192];
        while offset < directory_end {
            if cancelled()
                || count >= declared
                || offset.checked_add(46).is_none_or(|end| end > directory_end)
            {
                return false;
            }
            let mut header = [0u8; 46];
            if buffered.read_exact(&mut header).is_err()
                || cancelled()
                || &header[..4] != b"PK\x01\x02"
            {
                return false;
            }
            let Some(name) = little_u16(&header, 28) else {
                return false;
            };
            let Some(extra) = little_u16(&header, 30) else {
                return false;
            };
            let Some(comment) = little_u16(&header, 32) else {
                return false;
            };
            let length = 46u64 + u64::from(name) + u64::from(extra) + u64::from(comment);
            let Some(next) = offset.checked_add(length) else {
                return false;
            };
            if next > directory_end {
                return false;
            }
            let mut remaining = length - 46;
            while remaining > 0 {
                let take = remaining.min(discard.len() as u64) as usize;
                if cancelled() || buffered.read_exact(&mut discard[..take]).is_err() {
                    return false;
                }
                remaining -= take as u64;
            }
            offset = next;
            count += 1;
        }
        offset == directory_end && count == declared && !cancelled()
    })();
    reader.seek(SeekFrom::Start(original_position)).is_ok() && valid
}

pub fn zip_directory_matches(
    bytes: &[u8],
    actual_start: u64,
    retained_entries: usize,
    max_entries: usize,
    max_directory_bytes: u64,
) -> bool {
    zip_directory_matches_seekable(
        &mut std::io::Cursor::new(bytes),
        actual_start,
        retained_entries,
        max_entries,
        max_directory_bytes,
        || false,
    )
}

fn little_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let cursor = offset;
    Some(u16::from_le_bytes(
        bytes.get(cursor..cursor.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn little_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let cursor = offset;
    Some(u32::from_le_bytes(
        bytes.get(cursor..cursor.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn little_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let cursor = offset;
    Some(u64::from_le_bytes(
        bytes.get(cursor..cursor.checked_add(8)?)?.try_into().ok()?,
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TypeRef {
    Named {
        name: String,
        arguments: Vec<TypeRef>,
        nullable: bool,
    },
    TypeParameter {
        name: String,
    },
    Array {
        element: Box<TypeRef>,
    },
    Wildcard {
        variance: WildcardVariance,
        bound: Option<Box<TypeRef>>,
    },
}
impl TypeRef {
    fn named(name: String) -> Self {
        Self::Named {
            name,
            arguments: Vec::new(),
            nullable: false,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WildcardVariance {
    Any,
    Extends,
    Super,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HierarchyFact {
    pub hierarchy_kind: HierarchyKind,
    pub target: TypeRef,
    pub declaration_ordinal: Option<u32>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HierarchyKind {
    Extends,
    Implements,
}

pub(crate) type ParsedMethodSignature = (
    Vec<String>,
    Vec<Vec<TypeRef>>,
    Vec<TypeRef>,
    Option<TypeRef>,
);

pub(crate) struct SignatureCursor<'a> {
    bytes: &'a [u8],
    position: usize,
    max_depth: usize,
}

impl<'a> SignatureCursor<'a> {
    pub(crate) fn new(bytes: &'a [u8], max_depth: usize) -> Self {
        Self {
            bytes,
            position: 0,
            max_depth,
        }
    }

    pub(crate) fn at_end(&self) -> bool {
        self.position == self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn take(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.position += 1;
        Some(byte)
    }

    fn consume(&mut self, expected: u8) -> bool {
        if self.peek() != Some(expected) {
            return false;
        }
        self.position += 1;
        true
    }

    pub(crate) fn parse_class_signature(&mut self) -> Option<(Vec<String>, Vec<HierarchyFact>)> {
        let (parameters, mut hierarchy, _) = self.parse_class_signature_with_binary_names()?;
        if hierarchy.first().is_some_and(|edge| matches!(&edge.target, TypeRef::Named { name, .. } if name == "java.lang.Object")) {
            hierarchy.remove(0);
        }
        Some((parameters, hierarchy))
    }

    /// Parse every class-signature parent, including the implicit Object
    /// superclass of interfaces, and retain its exact erased JVM name.
    pub(crate) fn parse_class_signature_with_binary_names(
        &mut self,
    ) -> Option<(Vec<String>, Vec<HierarchyFact>, Vec<String>)> {
        let (parameters, _) = self.parse_type_parameters(0)?;
        let mut hierarchy = Vec::new();
        let mut binary_names = Vec::new();
        loop {
            if !self.consume(b'L') {
                return None;
            }
            let (target, binary_name) = self.parse_class_type_with_binary_name(1)?;
            hierarchy.push(HierarchyFact {
                hierarchy_kind: if hierarchy.is_empty() {
                    HierarchyKind::Extends
                } else {
                    HierarchyKind::Implements
                },
                target,
                declaration_ordinal: None,
            });
            binary_names.push(binary_name);
            if self.at_end() {
                break;
            }
        }
        Some((parameters, hierarchy, binary_names))
    }

    pub(crate) fn parse_method_signature(&mut self) -> Option<ParsedMethodSignature> {
        let (type_parameters, bounds) = self.parse_type_parameters(0)?;
        let (parameters, returns) = self.parse_method_descriptor()?;
        while self.consume(b'^') {
            self.parse_type(0)?;
        }
        Some((type_parameters, bounds, parameters, returns))
    }

    pub(crate) fn parse_method_descriptor(&mut self) -> Option<(Vec<TypeRef>, Option<TypeRef>)> {
        if !self.consume(b'(') {
            return None;
        }
        let mut parameters = Vec::new();
        while self.peek()? != b')' {
            parameters.push(self.parse_type(0)?);
        }
        self.take();
        let returns = if self.consume(b'V') {
            None
        } else {
            Some(self.parse_type(0)?)
        };
        Some((parameters, returns))
    }

    /// Every conjunct a type parameter declares, in declared order, including
    /// an explicit `java.lang.Object` conjunct and an implicit one written by
    /// javac for an unbounded parameter.
    ///
    /// The bounds are returned verbatim. Deciding whether an `Object` conjunct
    /// is redundant belongs to the shared `drop_sole_object_bound` helper, so
    /// that a leading `Object` in `Object & I` survives and stays distinct
    /// from `I` alone (#19009).
    fn parse_type_parameters(&mut self, depth: usize) -> Option<(Vec<String>, Vec<Vec<TypeRef>>)> {
        if !self.consume(b'<') {
            return Some((Vec::new(), Vec::new()));
        }
        if depth >= self.max_depth {
            return None;
        }
        let mut parameters = Vec::new();
        let mut bounds = Vec::new();
        while self.peek()? != b'>' {
            let start = self.position;
            while self.peek()? != b':' {
                self.position += 1;
            }
            let name = std::str::from_utf8(self.bytes.get(start..self.position)?)
                .ok()?
                .to_owned();
            if name.is_empty() {
                return None;
            }
            parameters.push(name);
            self.take();
            let mut parameter_bounds = Vec::new();
            if self.peek()? != b':' {
                parameter_bounds.push(self.parse_type(depth + 1)?);
            }
            while self.consume(b':') {
                parameter_bounds.push(self.parse_type(depth + 1)?);
            }
            bounds.push(parameter_bounds);
        }
        self.take();
        Some((parameters, bounds))
    }

    pub(crate) fn parse_type(&mut self, depth: usize) -> Option<TypeRef> {
        if depth >= self.max_depth {
            return None;
        }
        match self.take()? {
            b'B' => Some(TypeRef::named("byte".to_owned())),
            b'C' => Some(TypeRef::named("char".to_owned())),
            b'D' => Some(TypeRef::named("double".to_owned())),
            b'F' => Some(TypeRef::named("float".to_owned())),
            b'I' => Some(TypeRef::named("int".to_owned())),
            b'J' => Some(TypeRef::named("long".to_owned())),
            b'S' => Some(TypeRef::named("short".to_owned())),
            b'Z' => Some(TypeRef::named("boolean".to_owned())),
            b'[' => Some(TypeRef::Array {
                element: Box::new(self.parse_type(depth + 1)?),
            }),
            b'T' => {
                let name = self.parse_identifier_until(b';')?;
                Some(TypeRef::TypeParameter { name })
            }
            b'L' => self.parse_class_type(depth + 1),
            _ => None,
        }
    }

    fn parse_class_type(&mut self, depth: usize) -> Option<TypeRef> {
        self.parse_class_type_with_binary_name(depth)
            .map(|(ty, _)| ty)
    }

    fn parse_class_type_with_binary_name(&mut self, depth: usize) -> Option<(TypeRef, String)> {
        if depth >= self.max_depth {
            return None;
        }
        let mut name = String::new();
        let mut binary_name = String::new();
        let mut arguments = Vec::new();
        loop {
            match self.peek()? {
                b';' => {
                    self.take();
                    break;
                }
                b'<' => {
                    self.take();
                    while self.peek()? != b'>' {
                        match self.peek()? {
                            b'*' => {
                                self.take();
                                arguments.push(TypeRef::Wildcard {
                                    variance: WildcardVariance::Any,
                                    bound: None,
                                });
                            }
                            b'+' => {
                                self.take();
                                arguments.push(TypeRef::Wildcard {
                                    variance: WildcardVariance::Extends,
                                    bound: Some(Box::new(self.parse_type(depth + 1)?)),
                                });
                            }
                            b'-' => {
                                self.take();
                                arguments.push(TypeRef::Wildcard {
                                    variance: WildcardVariance::Super,
                                    bound: Some(Box::new(self.parse_type(depth + 1)?)),
                                });
                            }
                            _ => arguments.push(self.parse_type(depth + 1)?),
                        }
                    }
                    self.take();
                }
                b'/' | b'.' => {
                    let separator = self.take()?;
                    name.push('.');
                    binary_name.push(if separator == b'/' { '/' } else { '$' });
                }
                b'$' => {
                    self.take();
                    name.push('$');
                    binary_name.push('$');
                }
                byte if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') => {
                    self.take();
                    name.push(byte as char);
                    binary_name.push(byte as char);
                }
                _ => return None,
            }
        }
        (!name.is_empty()).then_some((
            TypeRef::Named {
                name,
                arguments,
                nullable: false,
            },
            binary_name,
        ))
    }

    fn parse_identifier_until(&mut self, delimiter: u8) -> Option<String> {
        let start = self.position;
        while self.peek()? != delimiter {
            self.position += 1;
        }
        let value = std::str::from_utf8(self.bytes.get(start..self.position)?)
            .ok()?
            .to_owned();
        self.take();
        (!value.is_empty()).then_some(value)
    }
}

/// Limits for reading a verified class archive. Record and signature budgets
/// are enforced by the consumer while converting each decoded class.
#[derive(Debug, Clone, Copy)]
pub struct ClassArchiveLimits {
    pub max_entries: usize,
    pub max_directory_bytes: u64,
    pub max_entry_bytes: u64,
    pub max_decoded_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveEntryFailure {
    LimitExceeded,
    ReadFailed,
}

/// Read an archive entry while charging the declared decoded size to its budget.
pub fn read_bounded_archive_entry(
    entry: impl Read,
    declared_size: u64,
    max_entry_bytes: u64,
    max_total_bytes: u64,
    total_bytes: &mut u64,
) -> Result<Vec<u8>, ArchiveEntryFailure> {
    let next_total = total_bytes.saturating_add(declared_size);
    if declared_size > max_entry_bytes || next_total > max_total_bytes {
        return Err(ArchiveEntryFailure::LimitExceeded);
    }
    *total_bytes = next_total;
    let mut bytes = Vec::with_capacity(declared_size as usize);
    // Always probe for one extra byte, even at the archive budget limit, so a
    // stream longer than its declared size cannot be accepted as complete.
    let read = entry
        .take(declared_size.saturating_add(1))
        .read_to_end(&mut bytes);
    // Charge the probe byte too. If it exceeds the budget, subsequent entries
    // are refused before they read any bytes.
    *total_bytes = total_bytes.saturating_add((bytes.len() as u64).saturating_sub(declared_size));
    if read.is_err() || bytes.len() as u64 != declared_size {
        return Err(ArchiveEntryFailure::ReadFailed);
    }
    Ok(bytes)
}

/// The complete bounded listing is supplied with the Listing event so the
/// caller can establish multi-release selection before publishing a record.
/// Entry names are released immediately afterward; subsequent events and the
/// final summary retain only the listing's completeness state.
#[derive(Debug)]
pub struct ClassArchiveListing {
    pub entries: Vec<Option<String>>,
    pub incomplete: bool,
}

pub struct RawClassEntry {
    pub name: String,
    pub bytes: Vec<u8>,
    pub class: class_file::ClassFile,
}

/// Classification of ACC_MODULE for an archive entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleClassStatus {
    Ordinary,
    Descriptor,
    Invalid,
}

pub fn is_module_descriptor_entry(entry: &str) -> bool {
    if let Some(suffix) = entry.strip_prefix("META-INF/versions/") {
        return suffix.split_once('/').is_some_and(|(release, path)| {
            is_valid_versioned_release(release) && path == "module-info.class"
        });
    }
    entry.ends_with("module-info.class")
}

pub(crate) fn is_valid_versioned_release(release: &str) -> bool {
    release
        .parse::<u32>()
        .ok()
        .is_some_and(|n| n >= 9 && release == n.to_string())
}

pub fn module_class_status(entry: &str, class: &ClassFile) -> ModuleClassStatus {
    if !class
        .access_flags()
        .contains(class_file::ClassFlags::ACC_MODULE)
    {
        ModuleClassStatus::Ordinary
    } else if is_module_descriptor_entry(entry) {
        ModuleClassStatus::Descriptor
    } else {
        ModuleClassStatus::Invalid
    }
}

#[derive(Debug)]
pub enum InvalidClassReason {
    Decode(ClassFileError),
    ModuleFlag,
    IdentityMismatch,
}

#[derive(Debug)]
pub enum ClassArchiveIssue {
    Entry {
        index: usize,
    },
    EntryName {
        index: usize,
        message: String,
    },
    VersionedClass {
        name: String,
    },
    EntryLimit {
        name: String,
    },
    EntryRead {
        name: String,
    },
    InvalidClass {
        name: String,
        reason: InvalidClassReason,
    },
    SelectionUnknown {
        name: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassArchiveFailure {
    Cancelled,
    InvalidArchive,
    DirectoryLimit,
}

#[derive(Debug)]
pub struct ClassArchiveSummary {
    pub listing: ClassArchiveListing,
    pub issue_count: usize,
    #[allow(dead_code)] // Consumed by the future in-crate inventory factory.
    pub(crate) decoded_bytes: u64,
}

/// Ordered callbacks let the consumer establish selection before any entry is read.
pub enum ClassArchiveEvent {
    Listing,
    Candidate { name: String },
    Issue(ClassArchiveIssue),
    Class(RawClassEntry),
}

/// Walk the bounded archive in the same order as the Java producer. Returning
/// false for Candidate reports unknown selection and avoids reading that entry.
pub fn visit_class_archive(
    bytes: &[u8],
    limits: ClassArchiveLimits,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    mut visit: impl FnMut(&ClassArchiveListing, ClassArchiveEvent) -> bool,
) -> Result<ClassArchiveSummary, ClassArchiveFailure> {
    use std::io::Cursor;
    let cancelled = || cancellation.is_some_and(|token| token.is_cancelled());
    if cancelled() {
        return Err(ClassArchiveFailure::Cancelled);
    }
    match zip_directory_status_seekable(
        &mut Cursor::new(bytes),
        limits.max_entries,
        limits.max_directory_bytes,
        cancelled,
    ) {
        ZipDirectoryStatus::Invalid if cancelled() => return Err(ClassArchiveFailure::Cancelled),
        ZipDirectoryStatus::Invalid => return Err(ClassArchiveFailure::InvalidArchive),
        ZipDirectoryStatus::Exceeded => return Err(ClassArchiveFailure::DirectoryLimit),
        ZipDirectoryStatus::Valid => {}
    }
    if !zip_raw_directory_matches_seekable(
        &mut Cursor::new(bytes),
        limits.max_entries,
        limits.max_directory_bytes,
        cancelled,
    ) {
        return Err(if cancelled() {
            ClassArchiveFailure::Cancelled
        } else {
            ClassArchiveFailure::InvalidArchive
        });
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|_| ClassArchiveFailure::InvalidArchive)?;
    if !zip_directory_matches_seekable(
        &mut Cursor::new(bytes),
        archive.central_directory_start(),
        archive.len(),
        limits.max_entries,
        limits.max_directory_bytes,
        cancelled,
    ) {
        return Err(if cancelled() {
            ClassArchiveFailure::Cancelled
        } else {
            ClassArchiveFailure::InvalidArchive
        });
    }
    visit_open_class_archive(&mut archive, limits, cancellation, |listing, event, _| {
        visit(listing, event)
    })
}

/// Visit an archive whose bounded directory and retained entries were already
/// validated. Class events borrow the same archive for enclosing-scope reads;
/// other events occur while an entry may be borrowed and receive no archive.
pub fn visit_open_class_archive<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    limits: ClassArchiveLimits,
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    mut visit: impl FnMut(
        &ClassArchiveListing,
        ClassArchiveEvent,
        Option<&mut zip::ZipArchive<R>>,
    ) -> bool,
) -> Result<ClassArchiveSummary, ClassArchiveFailure> {
    let cancelled = || cancellation.is_some_and(|token| token.is_cancelled());
    if cancelled() {
        return Err(ClassArchiveFailure::Cancelled);
    }
    let mut listing = ClassArchiveListing {
        entries: Vec::with_capacity(archive.len()),
        incomplete: false,
    };
    for index in 0..archive.len() {
        if cancelled() {
            return Err(ClassArchiveFailure::Cancelled);
        }
        let name = archive
            .by_index(index)
            .ok()
            .and_then(|entry| entry.name().ok().map(|name| name.into_owned()));
        listing.incomplete |= name.is_none();
        listing.entries.push(name);
    }
    // The callback can cancel during the last entry, so inspect the token
    // after every callback rather than relying only on the next loop turn.
    macro_rules! notify {
        ($event:expr, $archive:expr $(,)?) => {{
            let accepted = visit(&listing, $event, $archive);
            if cancelled() {
                return Err(ClassArchiveFailure::Cancelled);
            }
            accepted
        }};
    }
    notify!(ClassArchiveEvent::Listing, None);
    drop(std::mem::take(&mut listing.entries));
    let mut issue_count = 0usize;
    let mut total_bytes = 0;
    for index in 0..archive.len() {
        if cancelled() {
            return Err(ClassArchiveFailure::Cancelled);
        }
        let entry = match archive.by_index(index) {
            Ok(entry) => entry,
            Err(_) => {
                listing.incomplete = true;
                let issue = ClassArchiveIssue::Entry { index };
                notify!(ClassArchiveEvent::Issue(issue), None);
                issue_count += 1;
                continue;
            }
        };
        let name = match entry.name() {
            Ok(name) => name.into_owned(),
            Err(error) => {
                listing.incomplete = true;
                let issue = ClassArchiveIssue::EntryName {
                    index,
                    message: error.to_string(),
                };
                notify!(ClassArchiveEvent::Issue(issue), None);
                issue_count += 1;
                continue;
            }
        };
        if is_module_descriptor_entry(&name) {
            continue;
        }
        if name.starts_with("META-INF/versions/") && name.ends_with(".class") {
            let issue = ClassArchiveIssue::VersionedClass { name };
            notify!(ClassArchiveEvent::Issue(issue), None);
            issue_count += 1;
            continue;
        }
        if !name.ends_with(".class") {
            continue;
        }
        if !notify!(ClassArchiveEvent::Candidate { name: name.clone() }, None) {
            let issue = ClassArchiveIssue::SelectionUnknown { name };
            notify!(ClassArchiveEvent::Issue(issue), None);
            issue_count += 1;
            continue;
        }
        let size = entry.size();
        let data = match read_bounded_archive_entry(
            entry,
            size,
            limits.max_entry_bytes,
            limits.max_decoded_bytes,
            &mut total_bytes,
        ) {
            Ok(data) => data,
            Err(ArchiveEntryFailure::LimitExceeded) => {
                let issue = ClassArchiveIssue::EntryLimit { name };
                notify!(ClassArchiveEvent::Issue(issue), None);
                issue_count += 1;
                continue;
            }
            Err(ArchiveEntryFailure::ReadFailed) => {
                let issue = ClassArchiveIssue::EntryRead { name };
                notify!(ClassArchiveEvent::Issue(issue), None);
                issue_count += 1;
                continue;
            }
        };
        let decoded = class_file::parse(&data)
            .map_err(InvalidClassReason::Decode)
            .and_then(|class| match module_class_status(&name, &class) {
                ModuleClassStatus::Descriptor => Ok(None),
                ModuleClassStatus::Invalid => Err(InvalidClassReason::ModuleFlag),
                ModuleClassStatus::Ordinary
                    if class_entry_matches_decoded(&name, &class, false) =>
                {
                    Ok(Some(class))
                }
                ModuleClassStatus::Ordinary => Err(InvalidClassReason::IdentityMismatch),
            });
        let class = match decoded {
            Ok(Some(class)) => class,
            Ok(None) => continue,
            Err(reason) => {
                let issue = ClassArchiveIssue::InvalidClass { name, reason };
                notify!(ClassArchiveEvent::Issue(issue), None);
                issue_count += 1;
                continue;
            }
        };
        notify!(
            ClassArchiveEvent::Class(RawClassEntry {
                name,
                bytes: data,
                class,
            }),
            Some(archive),
        );
    }
    if cancelled() {
        return Err(ClassArchiveFailure::Cancelled);
    }
    Ok(ClassArchiveSummary {
        listing,
        issue_count,
        decoded_bytes: total_bytes,
    })
}

pub fn utf8_at(class_file: &ClassFile, index: u16) -> Option<&str> {
    let ConstantPool::Utf8 { value } = class_file.constant_pool().get(index as usize)? else {
        return None;
    };
    value.as_deref()
}

pub fn class_name_at(class_file: &ClassFile, index: u16) -> Option<String> {
    let ConstantPool::Class { name_index } = class_file.constant_pool().get(index as usize)? else {
        return None;
    };
    utf8_at(class_file, *name_index).map(str::to_owned)
}

pub fn class_entry_matches_binary(entry: &str, bytes: &[u8], jmod: bool) -> bool {
    let Ok(class) = class_file::parse(bytes) else {
        return false;
    };
    class_entry_matches_decoded(entry, &class, jmod)
}

pub(crate) fn class_entry_matches_decoded(entry: &str, class: &ClassFile, jmod: bool) -> bool {
    let Some(binary) = class_name_at(class, class.this_class()) else {
        return false;
    };
    if binary.contains(['.', ';', '[', '\\', '\0']) || binary.split('/').any(str::is_empty) {
        return false;
    }
    let Some(entry) = (if jmod {
        entry.strip_prefix("classes/")
    } else if entry.starts_with("META-INF/versions/") {
        None
    } else {
        Some(entry)
    }) else {
        return false;
    };
    entry.strip_suffix(".class") == Some(binary.as_str())
}

#[cfg(test)]
mod archive_budget_tests {
    use super::{ArchiveEntryFailure, read_bounded_archive_entry};
    use brokk_bifrost_test_macros::hardwon;
    use std::io::Cursor;

    #[test]
    #[hardwon("#12428: a class entry with a false size escaped the decoded archive budget")]
    fn false_declared_size_is_rejected_and_charged() {
        let mut total = 0;
        assert_eq!(
            read_bounded_archive_entry(Cursor::new(b"abc"), 1, 8, 2, &mut total),
            Err(ArchiveEntryFailure::ReadFailed)
        );
        assert_eq!(total, 2);
        assert_eq!(
            read_bounded_archive_entry(Cursor::new(b"x"), 1, 8, 2, &mut total),
            Err(ArchiveEntryFailure::LimitExceeded)
        );
        let mut total = 0;
        assert_eq!(
            read_bounded_archive_entry(Cursor::new(b"abc"), 1, 8, 1, &mut total),
            Err(ArchiveEntryFailure::ReadFailed)
        );
        assert_eq!(total, 2);
        assert_eq!(
            read_bounded_archive_entry(Cursor::new(b"x"), 1, 8, 1, &mut total),
            Err(ArchiveEntryFailure::LimitExceeded)
        );
        let mut total = 0;
        assert_eq!(
            read_bounded_archive_entry(Cursor::new(b"x"), 2, 8, 8, &mut total),
            Err(ArchiveEntryFailure::ReadFailed)
        );
    }
}
