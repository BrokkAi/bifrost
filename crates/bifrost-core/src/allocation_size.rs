//! Allocation sizing for evictable retention caches.
use std::sync::OnceLock;

static ESTIMATOR: OnceLock<fn(usize) -> usize> = OnceLock::new();

/// Install the estimator for the process's global allocator before budgets open.
/// Only the executable declaring that allocator may call this function.
pub fn install_allocation_estimator(estimator: fn(usize) -> usize) {
    assert!(
        ESTIMATOR.set(estimator).is_ok(),
        "allocation estimator installed twice"
    );
}

/// Allocated payload allowance for one owned allocation, excluding inline data.
pub fn allocation_size(bytes: usize) -> usize {
    if bytes == 0 {
        return 0;
    }
    ESTIMATOR.get().map_or_else(
        || fallback_allocation_size(bytes),
        |estimate| {
            let allocated = estimate(bytes);
            // nallocx returns zero when no size class can represent the request.
            if allocated == 0 {
                usize::MAX
            } else {
                allocated
            }
        },
    )
}

/// Conservative fallback for executables that do not select an allocator.
/// Its coverage is checked against a counting System allocator in tests.
pub fn fallback_allocation_size(bytes: usize) -> usize {
    if bytes == 0 {
        return 0;
    }
    bytes.saturating_add(bytes.div_ceil(4).max(32))
}

/// Bytes jemalloc occupies for a request of `requested` bytes: the request
/// rounded up to its size class. Classes are 8, 16, then 16-byte steps to 128,
/// then four classes per doubling, so above 128 bytes a class is up to 25%
/// larger than the request (a 2,049-byte request occupies 2,560).
pub fn jemalloc_size_class(requested: usize) -> usize {
    match requested {
        0 => 0,
        1..=8 => 8,
        9..=16 => 16,
        17..=128 => (requested + 15) & !15,
        _ => {
            let step = 1usize << (usize::BITS - (requested - 1).leading_zeros() - 3);
            requested
                .checked_add(step - 1)
                .map_or(usize::MAX, |rounded| rounded & !(step - 1))
        }
    }
}

/// The page size mapped allocations round to: the runtime page size on Unix
/// (4 KiB on most hosts, 16 KiB on Apple silicon, 64 KiB on some AArch64
/// Linux), cached once. Elsewhere, a conservative 64 KiB.
fn mapping_page_size() -> usize {
    static PAGE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *PAGE.get_or_init(|| {
        #[cfg(unix)]
        {
            // SAFETY: sysconf only reads a configuration value.
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if let Ok(page) = usize::try_from(page)
                && page.is_power_of_two()
            {
                return page;
            }
        }
        64 * 1024
    })
}

/// Upper bound on the bytes the system allocator (glibc malloc) makes usable
/// for a request of `requested` bytes: the request plus an 8-byte header
/// rounded to 16 bytes with a 32-byte minimum chunk, less the header, plus 16
/// bytes. The extra 16 covers a free chunk handed out whole: malloc.c splits a
/// larger free chunk only when the remainder is at least MINSIZE (32 bytes);
/// a smaller remainder stays attached to the allocation. Chunk sizes are
/// multiples of 16, so that remainder is 0 or 16 bytes (a 25-byte request can
/// receive a 64-byte chunk with 56 usable bytes instead of 40). `realloc`
/// that grows in place keeps a remainder the same way. From the mmap threshold an
/// allocation may instead be mapped, which rounds the aligned request plus one
/// size word to whole pages (the runtime page size) and keeps a 16-byte
/// header. The threshold starts at 128 KiB and grows dynamically (up to
/// 32 MiB) as mapped chunks are freed, so for every chunk from 128 KiB the
/// larger of the two is taken.
pub fn glibc_usable_size(requested: usize) -> usize {
    glibc_usable_size_with_page(requested, mapping_page_size())
}

/// [`glibc_usable_size`] for a given power-of-two page size.
fn glibc_usable_size_with_page(requested: usize, page: usize) -> usize {
    const MMAP_THRESHOLD: usize = 128 * 1024;
    debug_assert!(page.is_power_of_two());
    if requested == 0 {
        return 0;
    }
    let Some(request) = requested.checked_add(8 + 15) else {
        return usize::MAX;
    };
    let chunk = (request & !15).max(32);
    // A remainder below MINSIZE (32) stays attached, and chunks are multiples
    // of 16, so at most one extra 16-byte step.
    let heap = chunk - 8 + 16;
    // The threshold applies to the aligned chunk size, not the request.
    if chunk < MMAP_THRESHOLD {
        return heap;
    }
    // A mapped chunk is the aligned request plus one more size word, rounded
    // up to whole pages, and keeps a 16-byte header (two size words).
    let mapped = chunk
        .checked_add(8 + page - 1)
        .map_or(usize::MAX, |rounded| (rounded & !(page - 1)) - 16);
    heap.max(mapped)
}

/// Conservative heap bytes of one allocation of `requested` bytes: at least
/// the usable size under jemalloc (the shipped binary's allocator) and under
/// the system allocator (tests and binaries that do not select jemalloc),
/// whichever is larger. A weight that charges every allocation this much
/// cannot fall below the live heap under either allocator, whatever the
/// allocation sizes are. Unlike [`allocation_size`] it does not depend on
/// which allocator a process installed, so weights built on it are the same
/// in tests and in production.
pub fn conservative_heap_bytes(requested: usize) -> usize {
    jemalloc_size_class(requested).max(glibc_usable_size(requested))
}

/// Conservative heap bytes of the one allocation behind a standard-library
/// `HashMap` or `HashSet` whose `capacity()` is `capacity` and whose entries
/// are `entry_size` bytes (`size_of::<(K, V)>()`, or `size_of::<T>()`).
///
/// The table (hashbrown) holds a power-of-two number of buckets, of which 7/8
/// can be filled (all but one when there are fewer than 8), so `capacity()`
/// reports the bucket count, not the entry count. The allocation is the
/// buckets' entries rounded up to the 16-byte control alignment, one control
/// byte per bucket and one group of 16 trailing control bytes; it is then
/// rounded through [`conservative_heap_bytes`]. A table that is never mutated
/// after it is built has the capacity its reservation produced, so this is
/// exact for the group width of SSE2 hosts and at least the actual size for
/// the 8-byte groups of others.
pub fn hash_table_heap_bytes(capacity: usize, entry_size: usize) -> usize {
    if capacity == 0 {
        return 0;
    }
    let buckets = if capacity < 8 {
        capacity + 1
    } else {
        capacity.div_ceil(7).saturating_mul(8)
    }
    .max(4)
    .next_power_of_two();
    const CONTROL_ALIGN: usize = 16;
    const GROUP_WIDTH: usize = 16;
    let entries = buckets
        .saturating_mul(entry_size)
        .saturating_add(CONTROL_ALIGN - 1)
        & !(CONTROL_ALIGN - 1);
    conservative_heap_bytes(entries.saturating_add(buckets).saturating_add(GROUP_WIDTH))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jemalloc_classes_follow_the_documented_table() {
        let table = [
            8, 16, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512, 640, 768,
            896, 1024, 1280, 1536, 1792, 2048, 2560, 3072, 3584, 4096, 5120, 6144, 7168, 8192,
        ];
        let mut previous = 0;
        for class in table {
            assert_eq!(jemalloc_size_class(class), class);
            assert_eq!(jemalloc_size_class(previous + 1), class, "after {previous}");
            previous = class;
        }
        assert_eq!(jemalloc_size_class(0), 0);
        assert_eq!(jemalloc_size_class(usize::MAX), usize::MAX);
    }

    #[test]
    fn glibc_usable_sizes_match_the_chunk_rules() {
        // Nominal usable size plus the 16-byte remainder that can stay
        // attached when a free chunk is too large to split.
        assert_eq!(glibc_usable_size(1), 24 + 16);
        assert_eq!(glibc_usable_size(24), 24 + 16);
        assert_eq!(glibc_usable_size(25), 40 + 16);
        assert_eq!(glibc_usable_size(56), 56 + 16);
        assert_eq!(glibc_usable_size(168), 168 + 16);
        // The threshold applies to the aligned chunk: 131,049 bytes and up.
        assert_eq!(glibc_usable_size_with_page(131_048, 4096), 131_048 + 16);
        // Mapped chunks: (aligned request + 8) rounded to pages, less 16.
        assert_eq!(glibc_usable_size_with_page(131_049, 4096), 135_152);
        assert_eq!(glibc_usable_size_with_page(131_064, 4096), 135_152);
        assert_eq!(glibc_usable_size_with_page(131_072, 4096), 135_152);
        // Just under a page boundary the unmapped bound (chunk + 8) is larger.
        assert_eq!(glibc_usable_size_with_page(135_144, 4096), 135_160);
        assert_eq!(glibc_usable_size_with_page(135_145, 4096), 139_248);
    }

    #[test]
    fn the_conservative_bound_covers_a_mapped_chunk_from_the_default_threshold() {
        // A mapped chunk occupies the request plus a 16-byte header rounded up
        // to pages, and its usable size is that less the header.
        for requested in (128 * 1024 - 64)..(140 * 1024) {
            let mapped = ((requested + 16 + 4095) & !4095) - 16;
            if (requested + 23) & !15 >= 128 * 1024 {
                assert!(conservative_heap_bytes(requested) >= mapped, "{requested}");
            }
        }
        for lg in 17..=25 {
            for requested in [(1usize << lg) - 9, 1 << lg, (1 << lg) + 1] {
                let mapped = ((requested + 16 + 4095) & !4095) - 16;
                assert!(conservative_heap_bytes(requested) >= mapped, "{requested}");
            }
        }
    }

    #[test]
    fn mapped_chunks_round_to_the_given_page_size() {
        // A 128 KiB request on a 64 KiB-page host occupies 192 KiB.
        assert_eq!(glibc_usable_size_with_page(131_072, 64 * 1024), 196_592);
        assert_eq!(glibc_usable_size_with_page(131_072, 4096), 135_152);
        assert_eq!(glibc_usable_size_with_page(131_072, 16 * 1024), 147_440);
        for page in [4096, 16 * 1024, 64 * 1024] {
            for requested in [131_049, 131_072, 200_000, 1 << 20, (1 << 20) + 1, 5 << 20] {
                let mapped = ((requested + 16 + page - 1) & !(page - 1)) - 16;
                assert!(
                    glibc_usable_size_with_page(requested, page) >= mapped,
                    "{requested} at page {page}"
                );
            }
        }
        // The runtime page size is a power of two of at least 4 KiB.
        assert!(glibc_usable_size(1 << 20) >= (1 << 20));
    }

    #[test]
    fn hash_tables_are_charged_by_their_buckets() {
        use std::collections::HashMap;
        // 4 buckets hold 3 entries, 8 hold 7, then 7/8 of each doubling.
        for (entries, expected_buckets) in [
            (1usize, 4usize),
            (3, 4),
            (4, 8),
            (7, 8),
            (8, 16),
            (14, 16),
            (15, 32),
        ] {
            let map: HashMap<u64, u32> = (0..entries as u64).map(|key| (key, 0)).collect();
            let capacity = map.capacity();
            let bytes = hash_table_heap_bytes(capacity, size_of::<(u64, u32)>());
            let floor = expected_buckets * (size_of::<(u64, u32)>() + 1) + 16;
            assert!(bytes >= floor, "{entries} entries: {bytes} < {floor}");
            // Not an entry-count charge: more than the capacity's entries.
            assert!(bytes >= capacity * size_of::<(u64, u32)>());
        }
        assert_eq!(hash_table_heap_bytes(0, 16), 0);
    }

    #[test]
    fn the_conservative_bound_covers_both_allocators() {
        for requested in (0..70_000).chain([1 << 17, (1 << 17) + 1, 1 << 22, (1 << 22) + 1]) {
            let bound = conservative_heap_bytes(requested);
            assert!(bound >= requested);
            assert!(bound >= jemalloc_size_class(requested));
            assert!(bound >= glibc_usable_size(requested));
        }
    }
}

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
#[doc(hidden)]
pub mod counting;
