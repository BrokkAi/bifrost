#[derive(Default, Debug)]
pub struct Derived {
    pub f: i32,
}

#[cfg_attr(feature = "ser", derive(Clone))]
pub struct ConditionalDerived {
    pub f: i32,
}

/// Only inert attributes and a marker derive: macro identity remains unproven
#[repr(C)]
#[allow(dead_code)]
#[must_use]
#[non_exhaustive]
#[derive(Copy)]
pub struct Inert {
    pub f: i32,
}

impl Clone for Inert {
    fn clone(&self) -> Self {
        *self
    }
}

pub fn touch_all(d: &mut Derived, c: &mut ConditionalDerived, i: &mut Inert) -> i32 {
    d.f = 1;
    c.f = 2;
    i.f = 3;
    d.f + c.f + i.f
}

pub struct Plain {
    pub x: i32,
}

pub fn unknown_receiver(u: UnknownType, a: &Plain) -> i32 {
    u.x = 1;
    u.x + a.x
}

pub mod left {
    pub struct Twin {
        pub z: i32,
    }
}

pub mod right {
    pub struct Twin {
        pub z: i32,
    }
}

use crate::left::*;
use crate::right::*;

/// `Twin` is ambiguous between two glob imports, so `t.z` may name either
/// declaration and no usage of one of them is proven.
pub fn ambiguous_receiver(t: &mut Twin) -> i32 {
    t.z = 9;
    t.z
}
