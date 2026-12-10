//! Lifetime-scoped admission for temporary structural construction memory.

use crate::execution_memory_budget::MemoryBudgetExceeded;

/// The construction owner's accounting interface.
pub trait StructuralAdmission {
    fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded>;
    fn release(&mut self, bytes: usize);
}

/// Admission for non-structural callers without a construction budget.
pub struct NoopStructuralAdmission;

impl StructuralAdmission for NoopStructuralAdmission {
    fn reserve(&mut self, _: usize) -> Result<(), MemoryBudgetExceeded> {
        Ok(())
    }

    fn release(&mut self, _: usize) {}
}

/// Reserve a single exact-capacity vector backing before it is constructed.
pub fn reserve_array<T>(
    count: usize,
    admission: &mut dyn StructuralAdmission,
) -> Result<(), MemoryBudgetExceeded> {
    let bytes = count
        .checked_mul(std::mem::size_of::<T>())
        .filter(|&bytes| bytes <= isize::MAX as usize)
        .map(crate::allocation_size::conservative_heap_bytes)
        .filter(|&bytes| bytes != usize::MAX)
        .ok_or(MemoryBudgetExceeded {
            scope: crate::execution_memory_budget::MemoryBudgetScope::Request,
            attempted_bytes: usize::MAX,
            live_bytes: 0,
            capacity_bytes: usize::MAX,
        })?;
    admission.reserve(bytes)
}

/// Run a decoder that allocates at most one String bounded by `capacity`.
/// The returned backing transfers to the caller; failures release the charge.
pub fn try_bounded_string(
    capacity: usize,
    admission: Option<&mut dyn StructuralAdmission>,
    decode: impl FnOnce() -> Option<String>,
) -> Result<Option<String>, MemoryBudgetExceeded> {
    let Some(admission) = admission else {
        return Ok(decode());
    };
    let mut frame = AdmissionFrame::new(admission);
    frame.reserve(vec_bytes::<u8>(capacity)?)?;
    let value = decode();
    if let Some(value) = &value {
        assert!(
            value.capacity() <= capacity,
            "decoder exceeded its admitted capacity"
        );
        frame.transfer(vec_bytes::<u8>(value.capacity())?);
    }
    Ok(value)
}

/// Append to a push-grown vector, admitting the replacement while its old
/// backing allocation is still live. Use only for vectors wholly owned by the
/// admission frame from their first allocation.
pub fn try_push<T>(
    values: &mut Vec<T>,
    value: T,
    admission: &mut dyn StructuralAdmission,
) -> Result<(), MemoryBudgetExceeded> {
    reserve_vec(values, 1, admission)?;
    values.push(value);
    Ok(())
}

fn allocation_overflow() -> MemoryBudgetExceeded {
    MemoryBudgetExceeded {
        scope: crate::execution_memory_budget::MemoryBudgetScope::Request,
        attempted_bytes: usize::MAX,
        live_bytes: 0,
        capacity_bytes: usize::MAX,
    }
}

/// Conservative backing bytes for a vector of this capacity.
pub fn vec_bytes<T>(capacity: usize) -> Result<usize, MemoryBudgetExceeded> {
    let bytes = capacity
        .checked_mul(std::mem::size_of::<T>())
        .filter(|&bytes| bytes <= isize::MAX as usize)
        .ok_or_else(allocation_overflow)?;
    let bytes = crate::allocation_size::conservative_heap_bytes(bytes);
    if bytes == usize::MAX {
        Err(allocation_overflow())
    } else {
        Ok(bytes)
    }
}

/// Admit the replacement backing before growing an owned vector.
pub fn reserve_vec<T>(
    values: &mut Vec<T>,
    additional: usize,
    admission: &mut dyn StructuralAdmission,
) -> Result<(), MemoryBudgetExceeded> {
    let needed = values
        .len()
        .checked_add(additional)
        .ok_or_else(allocation_overflow)?;
    if needed <= values.capacity() {
        return Ok(());
    }
    let capacity = values
        .capacity()
        .checked_mul(2)
        .ok_or_else(allocation_overflow)?
        .max(4)
        .max(needed);
    let old = vec_bytes::<T>(values.capacity())?;
    let replacement = vec_bytes::<T>(capacity)?;
    admission.reserve(replacement)?;
    if values.try_reserve_exact(capacity - values.len()).is_err() {
        admission.release(replacement);
        return Err(allocation_overflow());
    }
    assert_eq!(values.capacity(), capacity, "unexpected vector growth");
    admission.release(old);
    Ok(())
}

/// Insert into an append-only map whose backing is owned by this admission.
pub fn try_insert<K: Eq + std::hash::Hash, V>(
    map: &mut crate::hash::HashMap<K, V>,
    key: K,
    value: V,
    admission: &mut dyn StructuralAdmission,
) -> Result<Option<V>, MemoryBudgetExceeded> {
    if !map.contains_key(&key) && map.len() == map.capacity() {
        let old_capacity = map.capacity();
        let entry = std::mem::size_of::<(K, V)>();
        let capacity = match old_capacity {
            0 => Some(3),
            3 => Some(7),
            capacity => capacity.checked_mul(2),
        }
        .filter(|capacity| {
            capacity
                .checked_mul(entry.saturating_add(4))
                .is_some_and(|bytes| bytes <= isize::MAX as usize / 2)
        })
        .ok_or(MemoryBudgetExceeded {
            scope: crate::execution_memory_budget::MemoryBudgetScope::Request,
            attempted_bytes: usize::MAX,
            live_bytes: 0,
            capacity_bytes: usize::MAX,
        })?;
        let replacement = crate::allocation_size::hash_table_heap_bytes(capacity, entry);
        let old = crate::allocation_size::hash_table_heap_bytes(old_capacity, entry);
        if replacement == usize::MAX {
            return Err(MemoryBudgetExceeded {
                scope: crate::execution_memory_budget::MemoryBudgetScope::Request,
                attempted_bytes: usize::MAX,
                live_bytes: old,
                capacity_bytes: usize::MAX,
            });
        }
        admission.reserve(replacement)?;
        if map.try_reserve(1).is_err() {
            admission.release(replacement);
            return Err(MemoryBudgetExceeded {
                scope: crate::execution_memory_budget::MemoryBudgetScope::Request,
                attempted_bytes: replacement,
                live_bytes: old,
                capacity_bytes: usize::MAX,
            });
        }
        let previous = map.insert(key, value);
        assert_eq!(map.capacity(), capacity, "unexpected hash-table growth");
        admission.release(old);
        Ok(previous)
    } else {
        Ok(map.insert(key, value))
    }
}

/// Insert into an append-only set whose backing belongs to this admission.
pub fn try_insert_set<K: Eq + std::hash::Hash>(
    set: &mut crate::hash::HashSet<K>,
    value: K,
    admission: &mut dyn StructuralAdmission,
) -> Result<bool, MemoryBudgetExceeded> {
    if set.contains(&value) {
        return Ok(false);
    }
    if set.len() == set.capacity() {
        let old_capacity = set.capacity();
        let entry = std::mem::size_of::<K>();
        let capacity = match old_capacity {
            0 => Some(3),
            3 => Some(7),
            capacity => capacity.checked_mul(2),
        }
        .filter(|capacity| {
            capacity
                .checked_mul(entry.saturating_add(4))
                .is_some_and(|bytes| bytes <= isize::MAX as usize / 2)
        })
        .ok_or_else(allocation_overflow)?;
        let replacement = crate::allocation_size::hash_table_heap_bytes(capacity, entry);
        let old = crate::allocation_size::hash_table_heap_bytes(old_capacity, entry);
        if replacement == usize::MAX {
            return Err(allocation_overflow());
        }
        admission.reserve(replacement)?;
        if set.try_reserve(1).is_err() {
            admission.release(replacement);
            return Err(allocation_overflow());
        }
        let inserted = set.insert(value);
        assert_eq!(set.capacity(), capacity, "unexpected hash-set growth");
        admission.release(old);
        Ok(inserted)
    } else {
        Ok(set.insert(value))
    }
}

/// Copy an owned name after admitting its exact backing.
pub fn try_box_str(
    value: &str,
    admission: &mut dyn StructuralAdmission,
) -> Result<Box<str>, MemoryBudgetExceeded> {
    let mut frame = AdmissionFrame::new(admission);
    reserve_array::<u8>(value.len(), &mut frame)?;
    let mut owned = String::new();
    owned
        .try_reserve_exact(value.len())
        .map_err(|_| allocation_overflow())?;
    assert_eq!(owned.capacity(), value.len(), "unexpected string growth");
    owned.push_str(value);
    let boxed = owned.into_boxed_str();
    frame.finish();
    Ok(boxed)
}

/// Releases the bytes of one construction phase on all exit paths.
pub struct AdmissionFrame<'a> {
    admission: &'a mut dyn StructuralAdmission,
    live: usize,
}

impl<'a> AdmissionFrame<'a> {
    pub fn new(admission: &'a mut dyn StructuralAdmission) -> Self {
        Self { admission, live: 0 }
    }

    pub fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
        // Overflow is itself a typed refusal, including for unbounded owners.
        if self.live.checked_add(bytes).is_none() {
            return Err(MemoryBudgetExceeded {
                scope: crate::execution_memory_budget::MemoryBudgetScope::Request,
                attempted_bytes: bytes,
                live_bytes: self.live,
                capacity_bytes: usize::MAX,
            });
        }
        self.admission.reserve(bytes)?;
        self.live += bytes;
        Ok(())
    }

    pub fn release(&mut self, bytes: usize) {
        assert!(bytes <= self.live, "cannot release unreserved bytes");
        self.admission.release(bytes);
        self.live -= bytes;
    }

    /// Transfer live bytes to the parent admission and release the rest.
    pub fn transfer(mut self, bytes: usize) {
        assert!(bytes <= self.live, "cannot transfer unreserved bytes");
        self.live -= bytes;
    }

    /// Transfer every live charge to the parent admission.
    pub fn finish(mut self) {
        self.live = 0;
    }
}

impl StructuralAdmission for AdmissionFrame<'_> {
    fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
        Self::reserve(self, bytes)
    }

    fn release(&mut self, bytes: usize) {
        Self::release(self, bytes);
    }
}

impl Drop for AdmissionFrame<'_> {
    fn drop(&mut self) {
        self.admission.release(self.live);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_memory_budget::MemoryBudgetScope;

    #[derive(Default)]
    struct Owner {
        live: usize,
        peak: usize,
        limit: usize,
    }

    impl StructuralAdmission for Owner {
        fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
            if bytes > self.limit - self.live {
                return Err(MemoryBudgetExceeded {
                    scope: MemoryBudgetScope::Request,
                    attempted_bytes: bytes,
                    live_bytes: self.live,
                    capacity_bytes: self.limit,
                });
            }
            self.live += bytes;
            self.peak = self.peak.max(self.live);
            Ok(())
        }

        fn release(&mut self, bytes: usize) {
            self.live -= bytes;
        }
    }

    #[test]
    fn nested_frames_release_on_refusal() {
        let mut owner = Owner {
            limit: 20,
            ..Owner::default()
        };
        {
            let mut outer = AdmissionFrame::new(&mut owner);
            outer.reserve(8).unwrap();
            {
                let mut inner = AdmissionFrame::new(&mut outer);
                inner.reserve(12).unwrap();
                assert!(inner.reserve(1).is_err());
            }
            outer.reserve(4).unwrap();
        }
        assert_eq!(owner.live, 0);
        assert_eq!(owner.peak, 20);
    }

    #[test]
    fn admitted_name_is_released_when_set_growth_is_refused() {
        let mut owner = Owner {
            limit: vec_bytes::<u8>(4).unwrap(),
            ..Owner::default()
        };
        {
            let mut frame = AdmissionFrame::new(&mut owner);
            let name = try_box_str("name", &mut frame).unwrap();
            let mut names = crate::hash::HashSet::default();
            assert!(try_insert_set(&mut names, name, &mut frame).is_err());
        }
        assert_eq!(owner.live, 0);
    }
}
