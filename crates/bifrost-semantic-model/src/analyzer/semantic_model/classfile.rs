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
        .map(|(entries, size, _, _, _)| (entries, size))
}

fn zip64_record_metadata(
    record: &[u8],
    offset: u64,
    locator: u64,
    classic_entries: u16,
    classic_size: u32,
    classic_offset: u32,
) -> Option<(u64, u64, u64)> {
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
    Some((entries, size, little_u64(record, 48)?))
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
) -> Option<(u64, u64, u64, u64, Option<u64>)> {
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
        let classic = Some((
            u64::from(entries),
            u64::from(directory_bytes),
            eocd_offset,
            u64::from(directory_offset),
            None,
        ));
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
            let (count, size, advertised_offset) = zip64_record_metadata(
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
            found = Some((count, size, offset, advertised_offset, Some(shift)));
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
    let Some((entries, directory_bytes, _, _, _)) =
        zip_directory_metadata_seekable(reader, cancelled)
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
    let Some((declared, size, end, _, _)) = zip_directory_metadata_seekable(reader, &mut cancelled)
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

struct CentralHeader {
    name: u16,
    extra: u16,
    comment: u16,
}
fn central_header(header: &[u8]) -> Option<CentralHeader> {
    if header.get(..4)? != b"PK\x01\x02" {
        return None;
    }
    Some(CentralHeader {
        name: little_u16(header, 28)?,
        extra: little_u16(header, 30)?,
        comment: little_u16(header, 32)?,
    })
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
    let Some((declared, size, directory_end, _, _)) =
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
            if buffered.read_exact(&mut header).is_err() || cancelled() {
                return false;
            }
            let Some(h) = central_header(&header) else {
                return false;
            };
            let length = 46u64 + u64::from(h.name) + u64::from(h.extra) + u64::from(h.comment);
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

/// Limits for the independent raw central-directory census.
#[derive(Debug, Clone, Copy)]
pub struct ZipCensusLimits {
    pub entries: usize,
    pub directory_bytes: u64,
}
impl Default for ZipCensusLimits {
    fn default() -> Self {
        Self {
            entries: 100_000,
            directory_bytes: MAX_CENTRAL_DIRECTORY_BYTES,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipCensusUnknown {
    Invalid,
    Limit,
    Cancelled,
    Encoding,
    UnsupportedExtra,
    Duplicate,
}
#[derive(Debug, Clone)]
pub struct ZipCensusEntry<'a> {
    pub name: &'a [u8],
    pub name_offset: usize,
    pub flags: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
}
struct RawZipCensus<'a> {
    pub directory_start: u64,
    pub archive_offset: u64,
    pub entries: Vec<ZipCensusEntry<'a>>,
}
fn raw_zip_census<'a>(
    bytes: &'a [u8],
    limits: ZipCensusLimits,
    mut cancelled: impl FnMut() -> bool,
) -> Result<RawZipCensus<'a>, ZipCensusUnknown> {
    use ZipCensusUnknown as U;
    let mut was_cancelled = false;
    let metadata = zip_directory_metadata_seekable(&mut std::io::Cursor::new(bytes), || {
        let stop = cancelled();
        was_cancelled |= stop;
        stop
    });
    if was_cancelled {
        return Err(U::Cancelled);
    }
    let (count, size, end, advertised_offset, locator_origin) = metadata.ok_or(U::Invalid)?;
    if count > limits.entries as u64 || size > limits.directory_bytes {
        return Err(U::Limit);
    }
    let end = usize::try_from(end).map_err(|_| U::Invalid)?;
    let size = usize::try_from(size).map_err(|_| U::Invalid)?;
    let start = end.checked_sub(size).ok_or(U::Invalid)?;
    let archive_offset = (start as u64)
        .checked_sub(advertised_offset)
        .ok_or(U::Invalid)?;
    // ZIP64 supplies a second relative offset: both must identify the same origin.
    if locator_origin.is_some_and(|origin| origin != archive_offset) {
        return Err(U::Invalid);
    }
    // zip's default discovery can scan from the advertised offset even when
    // an optional ZIP64 footer is present. Refuse any earlier candidate.
    if archive_offset != 0 && count != 0 {
        // The directory byte cap also bounds the prefix inspected by this scan.
        if archive_offset > limits.directory_bytes {
            return Err(U::Limit);
        }
        let first = usize::try_from(advertised_offset).map_err(|_| U::Invalid)?;
        for i in first..start {
            if i % 8192 == 0 && cancelled() {
                return Err(U::Cancelled);
            }
            if bytes.get(i..i.saturating_add(4)) == Some(b"PK\x01\x02") {
                return Err(U::Invalid);
            }
        }
    }
    // Do not interpret ZIP64 extensible records: rejecting even well-formed
    // ones is conservative, and rules out malformed variable-length data.
    if bytes.get(end..end.saturating_add(4)) == Some(b"PK\x06\x06")
        && little_u64(bytes, end + 4) != Some(44)
    {
        return Err(U::UnsupportedExtra);
    }
    let count = usize::try_from(count).map_err(|_| U::Limit)?;
    if count > size / 46 {
        return Err(U::Invalid);
    }
    count
        .checked_mul(std::mem::size_of::<ZipCensusEntry<'_>>())
        .ok_or(U::Limit)?;
    let mut entries = Vec::new();
    entries.try_reserve_exact(count).map_err(|_| U::Limit)?;
    let mut offset = start;
    while offset < end {
        if cancelled() {
            return Err(U::Cancelled);
        }
        if entries.len() >= count {
            return Err(U::Invalid);
        }
        let header = bytes
            .get(offset..offset.checked_add(46).ok_or(U::Invalid)?)
            .ok_or(U::Invalid)?;
        let h = central_header(header).ok_or(U::Invalid)?;
        let name_offset = offset.checked_add(46).ok_or(U::Invalid)?;
        let extra_offset = name_offset.checked_add(h.name as usize).ok_or(U::Invalid)?;
        let comment_offset = extra_offset
            .checked_add(h.extra as usize)
            .ok_or(U::Invalid)?;
        let next = comment_offset
            .checked_add(h.comment as usize)
            .ok_or(U::Invalid)?;
        if next > end {
            return Err(U::Invalid);
        }
        let name = &bytes[name_offset..extra_offset];
        let flags = little_u16(header, 8).ok_or(U::Invalid)?;
        if flags & (1 << 11) != 0 {
            if std::str::from_utf8(name).is_err() {
                return Err(U::Encoding);
            }
        } else if !name.is_ascii() {
            return Err(U::Encoding);
        }
        let mut uncompressed = u64::from(little_u32(header, 24).ok_or(U::Invalid)?);
        let mut compressed = u64::from(little_u32(header, 20).ok_or(U::Invalid)?);
        let mut local = u64::from(little_u32(header, 42).ok_or(U::Invalid)?);
        let disk = little_u16(header, 34).ok_or(U::Invalid)?;
        let mut pos = extra_offset;
        let mut zip64 = false;
        while pos < comment_offset {
            let id = little_u16(bytes, pos).ok_or(U::Invalid)?;
            let len = usize::from(
                little_u16(bytes, pos.checked_add(2).ok_or(U::Invalid)?).ok_or(U::Invalid)?,
            );
            pos = pos.checked_add(4).ok_or(U::Invalid)?;
            let field_end = pos
                .checked_add(len)
                .filter(|&v| v <= comment_offset)
                .ok_or(U::Invalid)?;
            match id {
                0x0001 => {
                    if zip64 {
                        return Err(U::Invalid);
                    }
                    zip64 = true;
                    let field = &bytes[pos..field_end];
                    let mut at = 0usize;
                    for value in [&mut uncompressed, &mut compressed, &mut local] {
                        if *value == u32::MAX as u64 {
                            *value = little_u64(field, at).ok_or(U::Invalid)?;
                            at += 8;
                        }
                    }
                    if disk == u16::MAX {
                        if little_u32(field, at) != Some(0) {
                            return Err(U::Invalid);
                        }
                        at += 4;
                    } else if disk != 0 {
                        return Err(U::Invalid);
                    }
                    if at == 0 || at != field.len() {
                        return Err(U::Invalid);
                    }
                }
                // Accept either central mtime-only data or the complete
                // local-form payload, with flags matching the chosen length.
                0x5455 => {
                    let flags = *bytes.get(pos).filter(|_| len != 0).ok_or(U::Invalid)?;
                    let central_len = 1 + 4 * usize::from(flags & 1);
                    let full_len = 1 + 4 * (flags & 7).count_ones() as usize;
                    if flags & !7 != 0 || (len != central_len && len != full_len) {
                        return Err(U::Invalid);
                    }
                }
                // zip's NTFS parser requires the fixed tag and 24-byte value.
                0x000a => {
                    let field = &bytes[pos..field_end];
                    if len != 32
                        || little_u16(field, 4) != Some(1)
                        || little_u16(field, 6) != Some(24)
                    {
                        return Err(U::Invalid);
                    }
                }
                // zip retains JAR magic as an opaque custom field.
                0xcafe => {}
                _ => return Err(U::UnsupportedExtra),
            }
            pos = field_end;
        }
        if (uncompressed == u32::MAX as u64
            || compressed == u32::MAX as u64
            || local == u32::MAX as u64
            || disk == u16::MAX)
            && !zip64
        {
            return Err(U::Invalid);
        }
        if disk != 0 && disk != u16::MAX {
            return Err(U::Invalid);
        }
        if local
            .checked_add(archive_offset)
            .is_none_or(|absolute| absolute >= start as u64)
        {
            return Err(U::Invalid);
        }
        entries.push(ZipCensusEntry {
            name,
            name_offset,
            flags,
            compressed_size: compressed,
            uncompressed_size: uncompressed,
            local_header_offset: local,
        });
        offset = next;
    }
    if entries.len() != count {
        return Err(U::Invalid);
    }
    // All accepted spellings decode injectively (ASCII or valid UTF-8), and
    // Unicode rewriting extras are refused, so raw equality catches zip's
    // decoded-name collisions too. Sort in place to avoid an extra index.
    entries.sort_unstable_by(|a, b| a.name.cmp(b.name));
    if entries.windows(2).any(|pair| pair[0].name == pair[1].name) {
        return Err(U::Duplicate);
    }
    entries.sort_unstable_by_key(|entry| entry.name_offset);
    if cancelled() {
        return Err(U::Cancelled);
    }
    Ok(RawZipCensus {
        directory_start: start as u64,
        archive_offset,
        entries,
    })
}

/// A complete raw census paired with the decoder that agreed with it.
pub struct ZipCensus<'a> {
    pub archive_offset: u64,
    pub entries: Vec<ZipCensusEntry<'a>>,
    pub archive: zip::ZipArchive<std::io::Cursor<&'a [u8]>>,
}

/// Bytes before EOF that zip 9.0.5 may search for end records: 64 KiB plus
/// the signature plus an upper bound on its in-memory EOCD structure.
const ZIP_EOCD_RETRY_WINDOW: usize = (1 << 16) + 4 + 1024;

/// Prepare an archive only after raw validation and per-entry decoder agreement.
pub fn zip_strict_census<'a>(
    bytes: &'a [u8],
    limits: ZipCensusLimits,
    mut cancelled: impl FnMut() -> bool,
) -> Result<ZipCensus<'a>, ZipCensusUnknown> {
    use ZipCensusUnknown as U;
    let raw = raw_zip_census(bytes, limits, &mut cancelled)?;
    if cancelled() {
        return Err(U::Cancelled);
    }
    // zip 9.0.5 read/zip_archive.rs:191-196 bounds its backwards EOCD
    // finder by the in-memory EOCD structure, signature and 64 KiB. Its
    // retry loop may consider every signature in that window, even one that
    // cannot terminate at EOF. Scan a window at least that large without
    // depending on zip's unstable layout: a wider scan only adds Unknowns.
    let window = ZIP_EOCD_RETRY_WINDOW;
    let selected = unique_zip_eocd(bytes).ok_or(U::Invalid)?;
    let first = bytes.len().saturating_sub(window);
    for (i, candidate) in bytes[first..].windows(4).enumerate() {
        if i % 8192 == 0 && cancelled() {
            return Err(U::Cancelled);
        }
        if candidate == b"PK\x05\x06" && first + i != selected {
            return Err(U::Invalid);
        }
    }
    // Known avoids zip's unbounded CDFH/EOCD64 signature-position caches;
    // neither known-offset branch falls back to those scans.
    let config = zip::read::Config {
        archive_offset: zip::read::ArchiveOffset::Known(raw.archive_offset),
    };
    let archive = zip::ZipArchive::with_config(config, std::io::Cursor::new(bytes))
        .map_err(|_| U::Invalid)?;
    if cancelled() {
        return Err(U::Cancelled);
    }
    if archive.len() != raw.entries.len() || archive.offset() != raw.archive_offset {
        return Err(U::Invalid);
    }
    if archive.central_directory_start() != raw.directory_start {
        return Err(U::Invalid);
    }
    for (i, entry) in raw.entries.iter().enumerate() {
        if cancelled() {
            return Err(U::Cancelled);
        }
        let file = archive.by_index_data(i).map_err(|_| U::Invalid)?;
        if file.name_raw() != entry.name
            || file.name().map_err(|_| U::Invalid)?.as_bytes() != entry.name
            || file.compressed_size() != entry.compressed_size
            || file.size() != entry.uncompressed_size
            || file.central_header_start() != (entry.name_offset - 46) as u64
            || Some(file.header_start())
                != raw.archive_offset.checked_add(entry.local_header_offset)
        {
            return Err(U::Invalid);
        }
    }
    if cancelled() {
        return Err(U::Cancelled);
    }
    Ok(ZipCensus {
        archive_offset: raw.archive_offset,
        entries: raw.entries,
        archive,
    })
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

/// An erased JVM internal name and the dollar separators introduced by generic
/// signature `.` suffixes. Literal `$` bytes copied from class-name segments
/// are never included in `generic_inner_dollars`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawClassName {
    erased: String,
    generic_inner_dollars: Vec<usize>,
}

impl RawClassName {
    fn new(erased: String, generic_inner_dollars: Vec<usize>) -> Self {
        let mut previous = None;
        for &offset in &generic_inner_dollars {
            assert_eq!(erased.as_bytes().get(offset), Some(&b'$'));
            if let Some(previous) = previous {
                assert!(previous < offset);
            }
            previous = Some(offset);
        }
        Self {
            erased,
            generic_inner_dollars,
        }
    }

    pub fn erased_name(&self) -> &str {
        &self.erased
    }

    pub fn generic_inner_dollar_offsets(&self) -> &[usize] {
        &self.generic_inner_dollars
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawSignatureType {
    Class {
        name: RawClassName,
        arguments: Vec<RawSignatureType>,
    },
    Array {
        element: Box<RawSignatureType>,
    },
    Wildcard {
        bound: Option<Box<RawSignatureType>>,
    },
    Other,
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

type ParsedClassSignature<H> = (Vec<String>, Vec<H>, Vec<String>);
type ParsedRawClassSignature = (Vec<String>, Vec<(HierarchyFact, RawSignatureType)>);
type ParsedTypeParameters<T> = (Vec<String>, Vec<Vec<T>>);
type ParsedMethodDescriptor<T> = (Vec<T>, Option<T>);
type ParsedMethodSignatureFor<T> = (Vec<String>, Vec<Vec<T>>, Vec<T>, Option<T>);
pub(crate) type ParsedMethodSignature = ParsedMethodSignatureFor<TypeRef>;
type ParsedRawType = (TypeRef, RawSignatureType);
type ParsedRawMethodSignature = ParsedMethodSignatureFor<ParsedRawType>;

trait SignatureSink {
    type Type;
    type Class;
    type Hierarchy;
    type GenericInnerDollars;

    fn new_generic_inner_dollars() -> Self::GenericInnerDollars;
    fn record_generic_inner_dollar(offsets: &mut Self::GenericInnerDollars, offset: usize);
    fn primitive(name: &'static str) -> Self::Type;
    fn type_parameter(name: String) -> Self::Type;
    fn array(element: Self::Type) -> Self::Type;
    fn wildcard(variance: WildcardVariance, bound: Option<Self::Type>) -> Self::Type;
    fn named_class(
        name: String,
        binary_name: String,
        generic_inner_dollars: Self::GenericInnerDollars,
        arguments: Vec<Self::Type>,
    ) -> Self::Class;
    fn into_type(class: Self::Class) -> Self::Type;
    fn into_class_signature_type(class: Self::Class) -> (Self::Type, Option<String>);
    fn hierarchy(kind: HierarchyKind, target: Self::Type) -> Self::Hierarchy;
}

struct RenderedSignatureSink;

impl SignatureSink for RenderedSignatureSink {
    type Type = TypeRef;
    type Class = (TypeRef, String);
    type Hierarchy = HierarchyFact;
    type GenericInnerDollars = ();

    fn new_generic_inner_dollars() -> Self::GenericInnerDollars {}

    fn record_generic_inner_dollar(_offsets: &mut Self::GenericInnerDollars, _offset: usize) {}

    fn primitive(name: &'static str) -> Self::Type {
        TypeRef::named(name.to_owned())
    }

    fn type_parameter(name: String) -> Self::Type {
        TypeRef::TypeParameter { name }
    }

    fn array(element: Self::Type) -> Self::Type {
        TypeRef::Array {
            element: Box::new(element),
        }
    }

    fn wildcard(variance: WildcardVariance, bound: Option<Self::Type>) -> Self::Type {
        TypeRef::Wildcard {
            variance,
            bound: bound.map(Box::new),
        }
    }

    fn named_class(
        name: String,
        binary_name: String,
        (): Self::GenericInnerDollars,
        arguments: Vec<Self::Type>,
    ) -> Self::Class {
        (
            TypeRef::Named {
                name,
                arguments,
                nullable: false,
            },
            binary_name,
        )
    }

    fn into_type(class: Self::Class) -> Self::Type {
        class.0
    }

    fn into_class_signature_type(class: Self::Class) -> (Self::Type, Option<String>) {
        (class.0, Some(class.1))
    }

    fn hierarchy(kind: HierarchyKind, target: Self::Type) -> Self::Hierarchy {
        HierarchyFact {
            hierarchy_kind: kind,
            target,
            declaration_ordinal: None,
        }
    }
}

struct PairedSignatureSink;

impl SignatureSink for PairedSignatureSink {
    type Type = ParsedRawType;
    type Class = ParsedRawType;
    type Hierarchy = (HierarchyFact, RawSignatureType);
    type GenericInnerDollars = Vec<usize>;

    fn new_generic_inner_dollars() -> Self::GenericInnerDollars {
        Vec::new()
    }

    fn record_generic_inner_dollar(offsets: &mut Self::GenericInnerDollars, offset: usize) {
        offsets.push(offset);
    }

    fn primitive(name: &'static str) -> Self::Type {
        (
            RenderedSignatureSink::primitive(name),
            RawSignatureType::Other,
        )
    }

    fn type_parameter(name: String) -> Self::Type {
        (
            RenderedSignatureSink::type_parameter(name),
            RawSignatureType::Other,
        )
    }

    fn array(element: Self::Type) -> Self::Type {
        let (rendered, raw) = element;
        (
            RenderedSignatureSink::array(rendered),
            RawSignatureType::Array {
                element: Box::new(raw),
            },
        )
    }

    fn wildcard(variance: WildcardVariance, bound: Option<Self::Type>) -> Self::Type {
        let (rendered_bound, raw_bound) = match bound {
            Some((rendered, raw)) => (Some(Box::new(rendered)), Some(Box::new(raw))),
            None => (None, None),
        };
        (
            TypeRef::Wildcard {
                variance,
                bound: rendered_bound,
            },
            RawSignatureType::Wildcard { bound: raw_bound },
        )
    }

    fn named_class(
        name: String,
        binary_name: String,
        generic_inner_dollars: Self::GenericInnerDollars,
        arguments: Vec<Self::Type>,
    ) -> Self::Class {
        let (rendered_arguments, raw_arguments) = arguments.into_iter().unzip();
        (
            TypeRef::Named {
                name,
                arguments: rendered_arguments,
                nullable: false,
            },
            RawSignatureType::Class {
                name: RawClassName::new(binary_name, generic_inner_dollars),
                arguments: raw_arguments,
            },
        )
    }

    fn into_type(class: Self::Class) -> Self::Type {
        class
    }

    fn into_class_signature_type(class: Self::Class) -> (Self::Type, Option<String>) {
        (class, None)
    }

    fn hierarchy(kind: HierarchyKind, target: Self::Type) -> Self::Hierarchy {
        let (rendered, raw) = target;
        (RenderedSignatureSink::hierarchy(kind, rendered), raw)
    }
}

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
        self.parse_class_signature_with_sink::<RenderedSignatureSink>()
    }

    pub(crate) fn parse_class_signature_with_raw(&mut self) -> Option<ParsedRawClassSignature> {
        let (parameters, hierarchy, _) =
            self.parse_class_signature_with_sink::<PairedSignatureSink>()?;
        Some((parameters, hierarchy))
    }

    fn parse_class_signature_with_sink<S: SignatureSink>(
        &mut self,
    ) -> Option<ParsedClassSignature<S::Hierarchy>> {
        let (parameters, _) = self.parse_type_parameters_with::<S>(0)?;
        let mut hierarchy = Vec::new();
        let mut binary_names = Vec::new();
        loop {
            if !self.consume(b'L') {
                return None;
            }
            let class = self.parse_class_type_with::<S>(1)?;
            let (target, binary_name) = S::into_class_signature_type(class);
            hierarchy.push(S::hierarchy(
                if hierarchy.is_empty() {
                    HierarchyKind::Extends
                } else {
                    HierarchyKind::Implements
                },
                target,
            ));
            if let Some(binary_name) = binary_name {
                binary_names.push(binary_name);
            }
            if self.at_end() {
                break;
            }
        }
        Some((parameters, hierarchy, binary_names))
    }

    pub(crate) fn parse_method_signature(&mut self) -> Option<ParsedMethodSignature> {
        self.parse_method_signature_with_sink::<RenderedSignatureSink>()
    }

    pub(crate) fn parse_method_signature_with_raw(&mut self) -> Option<ParsedRawMethodSignature> {
        self.parse_method_signature_with_sink::<PairedSignatureSink>()
    }

    fn parse_method_signature_with_sink<S: SignatureSink>(
        &mut self,
    ) -> Option<ParsedMethodSignatureFor<S::Type>> {
        let (type_parameters, bounds) = self.parse_type_parameters_with::<S>(0)?;
        let (parameters, returns) = self.parse_method_descriptor_with::<S>()?;
        while self.consume(b'^') {
            self.parse_type_with::<S>(0)?;
        }
        Some((type_parameters, bounds, parameters, returns))
    }

    pub(crate) fn parse_method_descriptor(&mut self) -> Option<(Vec<TypeRef>, Option<TypeRef>)> {
        self.parse_method_descriptor_with::<RenderedSignatureSink>()
    }

    pub(crate) fn parse_method_descriptor_with_raw(
        &mut self,
    ) -> Option<ParsedMethodDescriptor<ParsedRawType>> {
        self.parse_method_descriptor_with::<PairedSignatureSink>()
    }

    fn parse_method_descriptor_with<S: SignatureSink>(
        &mut self,
    ) -> Option<ParsedMethodDescriptor<S::Type>> {
        if !self.consume(b'(') {
            return None;
        }
        let mut parameters = Vec::new();
        while self.peek()? != b')' {
            parameters.push(self.parse_type_with::<S>(0)?);
        }
        self.take();
        let returns = if self.consume(b'V') {
            None
        } else {
            Some(self.parse_type_with::<S>(0)?)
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
    fn parse_type_parameters_with<S: SignatureSink>(
        &mut self,
        depth: usize,
    ) -> Option<ParsedTypeParameters<S::Type>> {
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
                parameter_bounds.push(self.parse_type_with::<S>(depth + 1)?);
            }
            while self.consume(b':') {
                parameter_bounds.push(self.parse_type_with::<S>(depth + 1)?);
            }
            bounds.push(parameter_bounds);
        }
        self.take();
        Some((parameters, bounds))
    }

    pub(crate) fn parse_type(&mut self, depth: usize) -> Option<TypeRef> {
        self.parse_type_with::<RenderedSignatureSink>(depth)
    }

    pub(crate) fn parse_type_with_raw(&mut self, depth: usize) -> Option<ParsedRawType> {
        self.parse_type_with::<PairedSignatureSink>(depth)
    }

    fn parse_type_with<S: SignatureSink>(&mut self, depth: usize) -> Option<S::Type> {
        if depth >= self.max_depth {
            return None;
        }
        match self.take()? {
            b'B' => Some(S::primitive("byte")),
            b'C' => Some(S::primitive("char")),
            b'D' => Some(S::primitive("double")),
            b'F' => Some(S::primitive("float")),
            b'I' => Some(S::primitive("int")),
            b'J' => Some(S::primitive("long")),
            b'S' => Some(S::primitive("short")),
            b'Z' => Some(S::primitive("boolean")),
            b'[' => Some(S::array(self.parse_type_with::<S>(depth + 1)?)),
            b'T' => {
                let name = self.parse_identifier_until(b';')?;
                Some(S::type_parameter(name))
            }
            b'L' => self.parse_class_type_with::<S>(depth + 1).map(S::into_type),
            _ => None,
        }
    }

    fn parse_class_type_with<S: SignatureSink>(&mut self, depth: usize) -> Option<S::Class> {
        if depth >= self.max_depth {
            return None;
        }
        let mut name = String::new();
        let mut binary_name = String::new();
        let mut generic_inner_dollars = S::new_generic_inner_dollars();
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
                                arguments.push(S::wildcard(WildcardVariance::Any, None));
                            }
                            b'+' => {
                                self.take();
                                arguments.push(S::wildcard(
                                    WildcardVariance::Extends,
                                    Some(self.parse_type_with::<S>(depth + 1)?),
                                ));
                            }
                            b'-' => {
                                self.take();
                                arguments.push(S::wildcard(
                                    WildcardVariance::Super,
                                    Some(self.parse_type_with::<S>(depth + 1)?),
                                ));
                            }
                            _ => arguments.push(self.parse_type_with::<S>(depth + 1)?),
                        }
                    }
                    self.take();
                }
                b'/' | b'.' => {
                    let separator = self.take()?;
                    name.push('.');
                    let offset = binary_name.len();
                    binary_name.push(if separator == b'/' { '/' } else { '$' });
                    if separator == b'.' {
                        S::record_generic_inner_dollar(&mut generic_inner_dollars, offset);
                    }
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
        (!name.is_empty()).then_some(S::named_class(
            name,
            binary_name,
            generic_inner_dollars,
            arguments,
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
    class_name_at_ref(class_file, index).map(str::to_owned)
}

pub fn class_name_at_ref(class_file: &ClassFile, index: u16) -> Option<&str> {
    let ConstantPool::Class { name_index } = class_file.constant_pool().get(index as usize)? else {
        return None;
    };
    utf8_at(class_file, *name_index)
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
mod raw_signature_tests {
    use super::{RawSignatureType, SignatureCursor, TypeRef};

    const MAX_DEPTH: usize = 64;

    fn parse_raw(bytes: &[u8]) -> (TypeRef, RawSignatureType) {
        let mut cursor = SignatureCursor::new(bytes, MAX_DEPTH);
        let parsed = cursor.parse_type_with_raw(0).unwrap();
        assert!(cursor.at_end());
        parsed
    }

    fn assert_class<'a>(
        raw: &'a RawSignatureType,
        erased: &str,
        generic_inner_dollars: &[usize],
    ) -> &'a [RawSignatureType] {
        let RawSignatureType::Class { name, arguments } = raw else {
            panic!("expected class, got {raw:?}");
        };
        assert_eq!(name.erased_name(), erased);
        assert_eq!(name.generic_inner_dollar_offsets(), generic_inner_dollars);
        arguments
    }

    fn assert_rendered_class<'a>(rendered: &'a TypeRef, name: &str) -> &'a [TypeRef] {
        let TypeRef::Named {
            name: actual,
            arguments,
            nullable,
        } = rendered
        else {
            panic!("expected rendered class, got {rendered:?}");
        };
        assert_eq!(actual, name);
        assert!(!nullable);
        arguments
    }

    #[test]
    fn raw_signature_name_preserves_package_literal_dollar_and_generic_inner_boundaries() {
        let generic = parse_raw(b"Lp/Outer<TT;>.Inner;");
        assert_eq!(
            assert_rendered_class(&generic.0, "p.Outer.Inner"),
            &[TypeRef::TypeParameter {
                name: "T".to_owned()
            }]
        );
        assert_eq!(
            assert_class(&generic.1, "p/Outer$Inner", &[7]),
            &[RawSignatureType::Other]
        );

        let literal = parse_raw(b"Lp/Outer$Inner;");
        assert_rendered_class(&literal.0, "p.Outer$Inner");
        assert_class(&literal.1, "p/Outer$Inner", &[]);

        let package = parse_raw(b"Lp/Outer/Inner;");
        assert_rendered_class(&package.0, "p.Outer.Inner");
        assert_class(&package.1, "p/Outer/Inner", &[]);

        assert_ne!(generic.1, literal.1);
        assert_ne!(generic.1, package.1);
        assert_ne!(literal.1, package.1);

        let mixed = parse_raw(b"Lp/Outer$A<TT;>.B$C;");
        assert_rendered_class(&mixed.0, "p.Outer$A.B$C");
        assert_class(&mixed.1, "p/Outer$A$B$C", &[9]);

        let all_literal = parse_raw(b"Lp/Outer$A$B$C;");
        assert_rendered_class(&all_literal.0, "p.Outer$A$B$C");
        assert_class(&all_literal.1, "p/Outer$A$B$C", &[]);

        let multiple_generic = parse_raw(b"Lp/Outer<TT;>.A$B.C;");
        assert_rendered_class(&multiple_generic.0, "p.Outer.A$B.C");
        assert_class(&multiple_generic.1, "p/Outer$A$B$C", &[7, 11]);
        assert_ne!(mixed.1, all_literal.1);
        assert_ne!(mixed.1, multiple_generic.1);
        assert_ne!(all_literal.1, multiple_generic.1);
    }

    #[test]
    fn raw_signature_arrays_and_wildcards_keep_nested_binary_identity() {
        let (rendered, raw) = parse_raw(b"[[Lp/Outer<TT;>.Inner;");
        let TypeRef::Array { element } = &rendered else {
            panic!("expected rendered array, got {rendered:?}");
        };
        assert!(matches!(element.as_ref(), TypeRef::Array { .. }));
        let RawSignatureType::Array { element } = &raw else {
            panic!("expected raw array, got {raw:?}");
        };
        let RawSignatureType::Array { element } = element.as_ref() else {
            panic!("expected nested raw array, got {element:?}");
        };
        assert_class(element, "p/Outer$Inner", &[7]);

        let (rendered, raw) = parse_raw(b"Lp/List<+Lp/Outer<TT;>.Inner;>;");
        assert_rendered_class(&rendered, "p.List");
        let arguments = assert_class(&raw, "p/List", &[]);
        let [RawSignatureType::Wildcard { bound: Some(bound) }] = arguments else {
            panic!("expected bounded wildcard, got {arguments:?}");
        };
        assert_class(bound, "p/Outer$Inner", &[7]);
    }

    #[test]
    fn raw_signature_arguments_parameters_bounds_and_returns_keep_binary_identity() {
        let bytes = b"<T:Lp/Outer<TT;>.Inner;>(Lp/Outer$Inner;[Lp/Outer/Inner;)Lp/Outer$A<TT;>.B$C;^Lp/List<-Lp/Outer<TT;>.Inner;>;";
        let mut cursor = SignatureCursor::new(bytes, MAX_DEPTH);
        let (parameters, bounds, arguments, returns) =
            cursor.parse_method_signature_with_raw().unwrap();
        assert!(cursor.at_end());
        assert_eq!(parameters, ["T"]);
        assert_eq!(bounds.len(), 1);
        assert_eq!(bounds[0].len(), 1);
        assert_class(&bounds[0][0].1, "p/Outer$Inner", &[7]);
        assert_eq!(arguments.len(), 2);
        assert_class(&arguments[0].1, "p/Outer$Inner", &[]);
        let RawSignatureType::Array { element } = &arguments[1].1 else {
            panic!("expected raw array, got {:?}", arguments[1].1);
        };
        assert_class(element, "p/Outer/Inner", &[]);
        let returns = returns.unwrap();
        assert_rendered_class(&returns.0, "p.Outer$A.B$C");
        assert_class(&returns.1, "p/Outer$A$B$C", &[9]);

        let mut cursor = SignatureCursor::new(
            b"(Lp/Outer$Inner;[Lp/Outer/Inner;)Lp/Outer$Inner;",
            MAX_DEPTH,
        );
        let (arguments, returns) = cursor.parse_method_descriptor_with_raw().unwrap();
        assert!(cursor.at_end());
        assert_class(&arguments[0].1, "p/Outer$Inner", &[]);
        let RawSignatureType::Array { element } = &arguments[1].1 else {
            panic!("expected raw array, got {:?}", arguments[1].1);
        };
        assert_class(element, "p/Outer/Inner", &[]);
        assert_class(&returns.unwrap().1, "p/Outer$Inner", &[]);
    }

    #[test]
    fn raw_signature_projection_leaves_legacy_rendered_results_unchanged() {
        for bytes in [
            &b"I"[..],
            &b"TT;"[..],
            &b"[[Lp/Outer<TT;>.Inner;"[..],
            &b"Lp/List<+Lp/Outer$Inner;-Lp/Outer/Inner;>;"[..],
        ] {
            let mut rendered = SignatureCursor::new(bytes, MAX_DEPTH);
            let old = rendered.parse_type(0);
            let mut paired = SignatureCursor::new(bytes, MAX_DEPTH);
            let new = paired.parse_type_with_raw(0).map(|value| value.0);
            assert_eq!(old, new);
            assert_eq!(rendered.at_end(), paired.at_end());
        }

        let bytes =
            b"<T:Lp/Outer<TT;>.Inner;>Ljava/lang/Object;Lp/Outer<TT;>.Inner;Lp/Outer$Inner;";
        let mut rendered = SignatureCursor::new(bytes, MAX_DEPTH);
        let (old_parameters, old_hierarchy, old_names) =
            rendered.parse_class_signature_with_binary_names().unwrap();
        assert!(rendered.at_end());
        let mut paired = SignatureCursor::new(bytes, MAX_DEPTH);
        let (new_parameters, new_hierarchy) = paired.parse_class_signature_with_raw().unwrap();
        assert!(paired.at_end());
        assert_eq!(old_parameters, new_parameters);
        assert_eq!(
            old_hierarchy,
            new_hierarchy
                .iter()
                .map(|(hierarchy, _)| hierarchy.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            old_names,
            new_hierarchy
                .iter()
                .map(|(_, raw)| {
                    let RawSignatureType::Class { name, .. } = raw else {
                        panic!("expected raw parent class, got {raw:?}");
                    };
                    name.erased_name().to_owned()
                })
                .collect::<Vec<_>>()
        );

        let bytes = b"<T:Lp/Outer<TT;>.Inner;>(Lp/Outer$Inner;[Lp/Outer/Inner;)Lp/Outer<TT;>.Inner;^Lp/Outer$Inner;";
        let mut rendered = SignatureCursor::new(bytes, MAX_DEPTH);
        let old = rendered.parse_method_signature().unwrap();
        assert!(rendered.at_end());
        let mut paired = SignatureCursor::new(bytes, MAX_DEPTH);
        let (parameters, bounds, arguments, returns) =
            paired.parse_method_signature_with_raw().unwrap();
        assert!(paired.at_end());
        assert_eq!(old.0, parameters);
        assert_eq!(
            old.1,
            bounds
                .iter()
                .map(|bounds| {
                    bounds
                        .iter()
                        .map(|value| value.0.clone())
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        );
        assert_eq!(
            old.2,
            arguments
                .iter()
                .map(|value| value.0.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(old.3, returns.map(|value| value.0));

        for bytes in [
            &b"L;"[..],
            &b"Lp/Outer"[..],
            &b"["[..],
            &b"T;"[..],
            &b"Lp/Outer<>;"[..],
        ] {
            let mut rendered = SignatureCursor::new(bytes, MAX_DEPTH);
            let old = rendered.parse_type(0);
            let mut paired = SignatureCursor::new(bytes, MAX_DEPTH);
            let new = paired.parse_type_with_raw(0);
            assert_eq!(old.is_none(), new.is_none());
            assert_eq!(rendered.at_end(), paired.at_end());
        }

        let mut rendered = SignatureCursor::new(b"[[I", 2);
        let old = rendered.parse_type(0);
        let mut paired = SignatureCursor::new(b"[[I", 2);
        let new = paired.parse_type_with_raw(0);
        assert!(old.is_none());
        assert!(new.is_none());
        assert_eq!(rendered.at_end(), paired.at_end());
    }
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

#[cfg(test)]
mod raw_walker_tests {
    use super::*;

    fn archive(rows: &[(&[u8], u16, &[u8])]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for &(name, flags, extra) in rows {
            let mut header = [0u8; 46];
            header[..4].copy_from_slice(b"PK\x01\x02");
            header[8..10].copy_from_slice(&flags.to_le_bytes());
            header[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
            header[30..32].copy_from_slice(&(extra.len() as u16).to_le_bytes());
            bytes.extend(header);
            bytes.extend(name);
            bytes.extend(extra);
        }
        let size = bytes.len() as u32;
        let mut end = [0u8; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        end[8..10].copy_from_slice(&(rows.len() as u16).to_le_bytes());
        end[10..12].copy_from_slice(&(rows.len() as u16).to_le_bytes());
        end[12..16].copy_from_slice(&size.to_le_bytes());
        bytes.extend(end);
        bytes
    }

    #[test]
    fn existing_walker_accepts_uninterpreted_names_and_extras() {
        for bytes in [
            archive(&[(b"\x80", 0, &[])]),
            archive(&[(b"a", 0, &[0x75, 0x70, 0, 0])]),
            archive(&[(b"a", 0, &[]), (b"a", 0, &[])]),
            archive(&[(b"\xff", 0x800, &[])]),
            archive(&[(b"a", 0, &[0x34, 0x12, 0, 0])]),
            archive(&[(b"a", 0, &[1, 0, 0, 0])]),
        ] {
            let count = zip_directory_declared_entries(&bytes).unwrap();
            assert!(zip_directory_matches(
                &bytes,
                0,
                count,
                10_000,
                MAX_CENTRAL_DIRECTORY_BYTES
            ));
            assert!(!zip_directory_matches(
                &bytes,
                0,
                count + 1,
                10_000,
                MAX_CENTRAL_DIRECTORY_BYTES
            ));
        }
    }
    fn large_archive() -> (Vec<u8>, usize) {
        let names: Vec<_> = (0..10_297).map(|i| format!("{i}.class")).collect();
        let mut bytes = Vec::new();
        let mut offsets = Vec::new();
        for name in &names {
            offsets.push(bytes.len() as u32);
            let mut local = [0u8; 30];
            local[..4].copy_from_slice(b"PK\x03\x04");
            local[4..6].copy_from_slice(&20u16.to_le_bytes());
            local[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
            bytes.extend(local);
            bytes.extend(name.as_bytes());
        }
        let directory_start = bytes.len();
        for (name, offset) in names.iter().zip(offsets) {
            let mut header = [0u8; 46];
            header[..4].copy_from_slice(b"PK\x01\x02");
            header[4..6].copy_from_slice(&20u16.to_le_bytes());
            header[6..8].copy_from_slice(&20u16.to_le_bytes());
            header[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
            header[42..46].copy_from_slice(&offset.to_le_bytes());
            bytes.extend(header);
            bytes.extend(name.as_bytes());
        }
        let size = (bytes.len() - directory_start) as u32;
        let mut end = [0u8; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        end[8..10].copy_from_slice(&10_297u16.to_le_bytes());
        end[10..12].copy_from_slice(&10_297u16.to_le_bytes());
        end[12..16].copy_from_slice(&size.to_le_bytes());
        end[16..20].copy_from_slice(&(directory_start as u32).to_le_bytes());
        bytes.extend(end);
        (bytes, directory_start)
    }
    fn zip64_extensible_archive() -> Vec<u8> {
        let mut bytes = archive(&[(b"a", 0, &[])]);
        bytes.truncate(bytes.len() - 22);
        let directory_size = bytes.len() as u64;
        let record_offset = bytes.len() as u64;
        bytes.extend(b"PK\x06\x06");
        bytes.extend(45u64.to_le_bytes());
        bytes.extend([0u8; 12]);
        bytes.extend(1u64.to_le_bytes());
        bytes.extend(1u64.to_le_bytes());
        bytes.extend(directory_size.to_le_bytes());
        bytes.extend(0u64.to_le_bytes());
        bytes.push(0xff); // incomplete extensible field
        bytes.extend(b"PK\x06\x07");
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(record_offset.to_le_bytes());
        bytes.extend(1u32.to_le_bytes());
        let mut end = [0u8; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        end[8..10].copy_from_slice(&1u16.to_le_bytes());
        end[10..12].copy_from_slice(&1u16.to_le_bytes());
        end[12..16].copy_from_slice(&(directory_size as u32).to_le_bytes());
        bytes.extend(end);
        bytes
    }
    #[test]
    fn existing_walker_zip64_and_large_fixtures() {
        let bytes = zip64_extensible_archive();
        assert!(zip_directory_matches(
            &bytes,
            0,
            1,
            MAX_ARCHIVE_ENTRIES,
            MAX_CENTRAL_DIRECTORY_BYTES
        ));
        let (bytes, start) = large_archive();
        assert_eq!(zip_directory_status(&bytes), ZipDirectoryStatus::Exceeded);
        assert!(!zip_directory_matches(
            &bytes,
            start as u64,
            10_297,
            MAX_ARCHIVE_ENTRIES,
            MAX_CENTRAL_DIRECTORY_BYTES
        ));
        assert!(zip_directory_matches(
            &bytes,
            start as u64,
            10_297,
            10_297,
            MAX_CENTRAL_DIRECTORY_BYTES
        ));
    }
}

#[cfg(test)]
mod strict_zip_census_tests {
    use super::*;

    #[test]
    fn eocd_retry_window_covers_zip_search() {
        // zip read/zip_archive.rs:191-196 searches its in-memory EOCD size
        // plus the signature plus 64 KiB; re-audit if a zip upgrade grows it.
        assert!(
            (1 << 16)
                + 4
                + std::mem::size_of::<zip::unstable::format::blocks::Zip32CentralDirectoryEnd>()
                <= ZIP_EOCD_RETRY_WINDOW
        );
    }

    fn archive(rows: &[(&[u8], u16, &[u8])]) -> (Vec<u8>, usize) {
        let mut bytes = Vec::new();
        let mut offsets = Vec::new();
        for &(name, flags, _) in rows {
            offsets.push(bytes.len() as u32);
            let mut local = [0; 30];
            local[..4].copy_from_slice(b"PK\x03\x04");
            local[4..6].copy_from_slice(&20u16.to_le_bytes());
            local[6..8].copy_from_slice(&flags.to_le_bytes());
            local[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
            bytes.extend(local);
            bytes.extend(name);
        }
        let start = bytes.len();
        for (&(name, flags, extra), local) in rows.iter().zip(offsets) {
            let mut h = [0; 46];
            h[..4].copy_from_slice(b"PK\x01\x02");
            h[4..6].copy_from_slice(&20u16.to_le_bytes());
            h[6..8].copy_from_slice(&20u16.to_le_bytes());
            h[8..10].copy_from_slice(&flags.to_le_bytes());
            h[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
            h[30..32].copy_from_slice(&(extra.len() as u16).to_le_bytes());
            h[42..46].copy_from_slice(&local.to_le_bytes());
            bytes.extend(h);
            bytes.extend(name);
            bytes.extend(extra);
        }
        let size = (bytes.len() - start) as u32;
        let mut eocd = [0; 22];
        eocd[..4].copy_from_slice(b"PK\x05\x06");
        eocd[8..10].copy_from_slice(&(rows.len() as u16).to_le_bytes());
        eocd[10..12].copy_from_slice(&(rows.len() as u16).to_le_bytes());
        eocd[12..16].copy_from_slice(&size.to_le_bytes());
        eocd[16..20].copy_from_slice(&(start as u32).to_le_bytes());
        bytes.extend(eocd);
        (bytes, start)
    }
    fn extra(id: u16, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(id.to_le_bytes());
        b.extend((payload.len() as u16).to_le_bytes());
        b.extend(payload);
        b
    }
    #[test]
    fn census_encoding_extras_duplicates_and_limits() {
        let good = archive(&[(b"a", 0, &[]), (b"b", 0, &[])]).0;
        assert_eq!(
            zip_strict_census(&good, ZipCensusLimits::default(), || false)
                .unwrap()
                .entries
                .len(),
            2
        );
        for (bytes, reason) in [
            (
                archive(&[(b"a", 0, &[]), (b"\xff", 0x800, &[])]).0,
                ZipCensusUnknown::Encoding,
            ),
            (archive(&[(b"\x80", 0, &[])]).0, ZipCensusUnknown::Encoding),
            (
                archive(&[(b"a", 0, &extra(0x7075, &[]))]).0,
                ZipCensusUnknown::UnsupportedExtra,
            ),
            (
                archive(&[(b"a", 0, &extra(0x1234, &[]))]).0,
                ZipCensusUnknown::UnsupportedExtra,
            ),
            (
                archive(&[(b"a", 0, &[]), (b"a", 0, &[])]).0,
                ZipCensusUnknown::Duplicate,
            ),
            (
                archive(&[(b"a", 0, &extra(1, &[]))]).0,
                ZipCensusUnknown::Invalid,
            ),
        ] {
            assert!(
                matches!(zip_strict_census(&bytes, ZipCensusLimits::default(), || false), Err(e) if e == reason)
            );
        }
        for limits in [
            ZipCensusLimits {
                entries: 1,
                directory_bytes: u64::MAX,
            },
            ZipCensusLimits {
                entries: 10,
                directory_bytes: 1,
            },
        ] {
            assert!(matches!(
                zip_strict_census(&good, limits, || false),
                Err(ZipCensusUnknown::Limit)
            ));
        }
        let mut calls = 0;
        assert!(matches!(
            zip_strict_census(&good, ZipCensusLimits::default(), || {
                calls += 1;
                calls == 7
            }),
            Err(ZipCensusUnknown::Cancelled)
        ));
        let mut raw_calls = 0;
        raw_zip_census(&good, ZipCensusLimits::default(), || {
            raw_calls += 1;
            false
        })
        .unwrap();
        let mut calls = 0;
        assert!(matches!(
            zip_strict_census(&good, ZipCensusLimits::default(), || {
                calls += 1;
                calls == raw_calls + 4
            }),
            Err(ZipCensusUnknown::Cancelled)
        ));
    }
    #[test]
    fn census_timestamp_and_jar_extras() {
        let mut ntfs = [0; 32];
        ntfs[4..6].copy_from_slice(&1u16.to_le_bytes());
        ntfs[6..8].copy_from_slice(&24u16.to_le_bytes());
        for field in [
            extra(0x5455, &[1, 0, 0, 0, 0]),
            extra(0x5455, &[0]),
            extra(0x5455, &[7, 0, 0, 0, 0]),
            extra(0x5455, &[7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            extra(0x000a, &ntfs),
            extra(0xcafe, &[]),
        ] {
            let bytes = archive(&[(b"a", 0, &field)]).0;
            assert!(zip_strict_census(&bytes, ZipCensusLimits::default(), || false).is_ok());
        }
        for field in [
            extra(0x5455, &[]),
            extra(0x5455, &[1]),
            extra(0x5455, &[1, 0, 0, 0, 0, 0, 0, 0, 0]),
            extra(0x5455, &[8]),
            extra(0x5455, &[0, 0]),
            extra(0x000a, &[]),
            extra(0x000a, &[0; 31]),
            extra(0x000a, &[0; 32]),
        ] {
            let bytes = archive(&[(b"a", 0, &field)]).0;
            assert!(matches!(
                zip_strict_census(&bytes, ZipCensusLimits::default(), || false),
                Err(ZipCensusUnknown::Invalid)
            ));
        }
    }
    #[test]
    fn census_large_archive_keeps_admission_limit() {
        let names: Vec<_> = (0..10_297).map(|i| format!("{i}.class")).collect();
        let rows: Vec<_> = names.iter().map(|s| (s.as_bytes(), 0, &[][..])).collect();
        let (bytes, _) = archive(&rows);
        let census = zip_strict_census(&bytes, ZipCensusLimits::default(), || false).unwrap();
        assert_eq!(census.entries.len(), 10_297);
        assert_eq!(census.archive.len(), 10_297);
        assert_eq!(zip_directory_status(&bytes), ZipDirectoryStatus::Exceeded);
    }
    #[test]
    fn census_rejects_ambiguous_directory_and_validates_prefix() {
        let (bytes, start) = archive(&[(b"a", 0, &[])]);
        let mut prefix = b"JM\x01\x00".to_vec();
        prefix.extend(&bytes);
        assert_eq!(
            zip_strict_census(&prefix, ZipCensusLimits::default(), || false)
                .unwrap()
                .archive_offset,
            4
        );
        let mut bad = bytes.clone();
        let eocd = bad.len() - 22;
        bad[eocd + 16..eocd + 20].copy_from_slice(&u32::MAX.wrapping_sub(1).to_le_bytes());
        assert!(matches!(
            zip_strict_census(&bad, ZipCensusLimits::default(), || false),
            Err(ZipCensusUnknown::Invalid)
        ));
        let mut ambiguous = bytes[..start].to_vec();
        ambiguous.extend(&bytes[start..bytes.len() - 22]);
        ambiguous.extend(&bytes);
        let selected = zip::ZipArchive::new(std::io::Cursor::new(&ambiguous)).unwrap();
        assert_eq!(selected.central_directory_start(), start as u64);
        assert!(matches!(
            zip_strict_census(&ambiguous, ZipCensusLimits::default(), || false),
            Err(ZipCensusUnknown::Invalid)
        ));
    }
    #[test]
    fn census_bounds_prefixed_signature_scan() {
        let (bytes, _) = archive(&[(b"a", 0, &[])]);
        let limits = ZipCensusLimits {
            entries: 1,
            directory_bytes: 4096,
        };
        let mut at_limit = vec![0; 4096];
        at_limit.extend(&bytes);
        let census = zip_strict_census(&at_limit, limits, || false).unwrap();
        assert_eq!(census.archive_offset, 4096);
        assert_eq!(census.entries.len(), 1);

        let mut over_limit = vec![0; 4097];
        // If the scan runs, this candidate produces Invalid instead of Limit.
        over_limit[4093..4097].copy_from_slice(b"PK\x01\x02");
        over_limit.extend(&bytes);
        assert!(matches!(
            zip_strict_census(&over_limit, limits, || false),
            Err(ZipCensusUnknown::Limit)
        ));
    }
    #[test]
    fn census_zip64_origins_and_decoder_failures() {
        let (mut bytes, start) = archive(&[(b"a", 0, &[])]);
        bytes.truncate(bytes.len() - 22);
        let record_offset = bytes.len() as u64;
        bytes.extend(b"PK\x06\x06");
        bytes.extend(44u64.to_le_bytes());
        bytes.extend([0u8; 12]);
        bytes.extend(1u64.to_le_bytes());
        bytes.extend(1u64.to_le_bytes());
        bytes.extend(47u64.to_le_bytes());
        bytes.extend((start as u64).to_le_bytes());
        bytes.extend(b"PK\x06\x07");
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(record_offset.to_le_bytes());
        bytes.extend(1u32.to_le_bytes());
        let mut end = [0u8; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        end[8..10].copy_from_slice(&1u16.to_le_bytes());
        end[10..12].copy_from_slice(&1u16.to_le_bytes());
        end[12..16].copy_from_slice(&47u32.to_le_bytes());
        end[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend(end);
        assert!(zip_strict_census(&bytes, ZipCensusLimits::default(), || false).is_ok());
        let mut prefixed = b"JM\x01\x00".to_vec();
        prefixed.extend(&bytes);
        assert_eq!(
            zip_strict_census(&prefixed, ZipCensusLimits::default(), || false)
                .unwrap()
                .archive_offset,
            4
        );
        let mut conflicting = bytes.clone();
        let pos = record_offset as usize + 48;
        conflicting[pos..pos + 8].copy_from_slice(&((start - 1) as u64).to_le_bytes());
        assert!(matches!(
            zip_strict_census(&conflicting, ZipCensusLimits::default(), || false),
            Err(ZipCensusUnknown::Invalid)
        ));
        let mut malformed = bytes;
        malformed[record_offset as usize + 4..record_offset as usize + 12]
            .copy_from_slice(&43u64.to_le_bytes());
        assert!(matches!(
            zip_strict_census(&malformed, ZipCensusLimits::default(), || false),
            Err(ZipCensusUnknown::Invalid)
        ));
        let corrupt = b"not a zip";
        assert!(zip::ZipArchive::new(std::io::Cursor::new(corrupt)).is_err());
        assert!(matches!(
            zip_strict_census(corrupt, ZipCensusLimits::default(), || false),
            Err(ZipCensusUnknown::Invalid)
        ));
    }
    #[test]
    fn census_uses_known_origin_with_many_member_signatures() {
        let (mut bytes, start) = archive(&[(b"member", 0, &[])]);
        let payload = b"PK\x01\x02".repeat(100_000);
        let size = payload.len() as u32;
        // CRC-32 of 100,000 repetitions of the central-header signature.
        let crc = 0x0e99_68bbu32;
        bytes[14..18].copy_from_slice(&crc.to_le_bytes());
        bytes[18..22].copy_from_slice(&size.to_le_bytes());
        bytes[22..26].copy_from_slice(&size.to_le_bytes());
        bytes.splice(start..start, payload);
        let directory = start + size as usize;
        bytes[directory + 16..directory + 20].copy_from_slice(&crc.to_le_bytes());
        bytes[directory + 20..directory + 24].copy_from_slice(&size.to_le_bytes());
        bytes[directory + 24..directory + 28].copy_from_slice(&size.to_le_bytes());
        let eocd = bytes.len() - 22;
        bytes[eocd + 16..eocd + 20].copy_from_slice(&(directory as u32).to_le_bytes());
        let mut census = zip_strict_census(&bytes, ZipCensusLimits::default(), || false).unwrap();
        assert_eq!(census.archive_offset, 0);
        assert_eq!(census.entries[0].uncompressed_size, u64::from(size));
        assert_eq!(census.archive.central_directory_start(), directory as u64);
        let mut member = census.archive.by_index(0).unwrap();
        let mut decoded = Vec::new();
        member.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded.len(), size as usize);
    }
    #[test]
    fn census_rejects_eocd_in_extended_zip_search_window() {
        let (mut bytes, start) = archive(&[(b"a", 0, &[])]);
        bytes[start + 32..start + 34].copy_from_slice(&4u16.to_le_bytes());
        let old_end = bytes.len() - 22;
        bytes.splice(old_end..old_end, b"PK\x05\x06".iter().copied());
        let eocd = old_end + 4;
        let size = (eocd - start) as u32;
        bytes[eocd + 12..eocd + 16].copy_from_slice(&size.to_le_bytes());
        bytes[eocd + 20..eocd + 22].copy_from_slice(&u16::MAX.to_le_bytes());
        bytes.extend(vec![0; u16::MAX as usize]);
        assert_eq!(unique_zip_eocd(&bytes), Some(eocd));
        assert!(raw_zip_census(&bytes, ZipCensusLimits::default(), || false).is_ok());
        assert!(matches!(
            zip_strict_census(&bytes, ZipCensusLimits::default(), || false),
            Err(ZipCensusUnknown::Invalid)
        ));
    }
    #[test]
    fn census_rejects_earlier_signature_with_optional_zip64() {
        let (mut bytes, start) = archive(&[(b"a", 0, &[])]);
        bytes.truncate(bytes.len() - 22);
        let record_offset = bytes.len() as u64;
        bytes.extend(b"PK\x06\x06");
        bytes.extend(44u64.to_le_bytes());
        bytes.extend([0u8; 12]);
        bytes.extend(1u64.to_le_bytes());
        bytes.extend(1u64.to_le_bytes());
        bytes.extend(47u64.to_le_bytes());
        bytes.extend((start as u64).to_le_bytes());
        bytes.extend(b"PK\x06\x07");
        bytes.extend(0u32.to_le_bytes());
        bytes.extend(record_offset.to_le_bytes());
        bytes.extend(1u32.to_le_bytes());
        let mut end = [0u8; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        end[8..10].copy_from_slice(&1u16.to_le_bytes());
        end[10..12].copy_from_slice(&1u16.to_le_bytes());
        end[12..16].copy_from_slice(&47u32.to_le_bytes());
        end[16..20].copy_from_slice(&(start as u32).to_le_bytes());
        bytes.extend(end);
        let mut prefixed = b"JM\x01\x00".to_vec();
        prefixed.extend(&bytes);
        let census = zip_strict_census(&prefixed, ZipCensusLimits::default(), || false).unwrap();
        assert_eq!(census.archive_offset, 4);
        prefixed[start..start + 4].copy_from_slice(b"PK\x01\x02");
        assert!(matches!(
            zip_strict_census(&prefixed, ZipCensusLimits::default(), || false),
            Err(ZipCensusUnknown::Invalid)
        ));
    }
}
