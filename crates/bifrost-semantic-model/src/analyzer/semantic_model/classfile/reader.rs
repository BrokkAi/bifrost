//! Bounded reader for the class-file structures used by Bifrost.
use std::ops::BitOr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Truncated,
    Invalid,
    UnknownConstantTag(u8),
    InvalidModifiedUtf8,
    NestingLimit,
    ScratchLimit,
}
type Result<T> = std::result::Result<T, Error>;
// At most 64 attrs + 128 alternating annotation/element + 1 rejecting frame,
// plus fixed helpers, can be on the stack at once.
const MAX_ANNOTATION_DEPTH: usize = 64;

// The unbounded parser uses the same accounting path without a finite ceiling.
struct Scratch(Option<usize>);
impl Scratch {
    fn charge<T>(&mut self, count: usize) -> Result<()> {
        if let Some(remaining) = &mut self.0 {
            let bytes = count
                .checked_mul(std::mem::size_of::<T>())
                .ok_or(Error::ScratchLimit)?;
            *remaining = remaining.checked_sub(bytes).ok_or(Error::ScratchLimit)?;
        }
        Ok(())
    }
}
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n).ok_or(Error::Truncated)?;
        self.0 = b;
        Ok(a)
    }
    fn u1(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u2(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u4(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn count(&mut self, min: usize) -> Result<usize> {
        let n = usize::from(self.u2()?);
        if n > self.0.len() / min {
            return Err(Error::Truncated);
        }
        Ok(n)
    }
    fn finish(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}
fn modified_utf8(bytes: &[u8]) -> Result<Option<String>> {
    if let Ok(value) = std::str::from_utf8(bytes)
        && !bytes.iter().any(|&byte| byte == 0 || byte >= 0xf0)
    {
        return Ok(Some(value.to_owned()));
    }
    modified_utf8_slow(bytes)
}

fn modified_utf8_slow(bytes: &[u8]) -> Result<Option<String>> {
    let mut c = Cursor(bytes);
    let mut result = String::with_capacity(bytes.len());
    let mut pending_high = None;
    let mut unrepresentable = false;
    while !c.0.is_empty() {
        let a = c.u1()?;
        let v = match a {
            1..=0x7f => u16::from(a),
            0xc0..=0xdf => {
                let b = c.u1().map_err(|_| Error::InvalidModifiedUtf8)?;
                if b & 0xc0 != 0x80 {
                    return Err(Error::InvalidModifiedUtf8);
                }
                let v = (u16::from(a & 31) << 6) | u16::from(b & 63);
                if v < 128 && !(a == 0xc0 && b == 0x80) {
                    return Err(Error::InvalidModifiedUtf8);
                }
                v
            }
            0xe0..=0xef => {
                let b = c.u1().map_err(|_| Error::InvalidModifiedUtf8)?;
                let d = c.u1().map_err(|_| Error::InvalidModifiedUtf8)?;
                if b & 0xc0 != 0x80 || d & 0xc0 != 0x80 {
                    return Err(Error::InvalidModifiedUtf8);
                }
                let v = (u16::from(a & 15) << 12) | (u16::from(b & 63) << 6) | u16::from(d & 63);
                if v < 0x800 {
                    return Err(Error::InvalidModifiedUtf8);
                }
                v
            }
            _ => return Err(Error::InvalidModifiedUtf8),
        };
        if let Some(high) = pending_high.take() {
            if (0xdc00..=0xdfff).contains(&v) {
                let scalar = 0x10000 + ((u32::from(high) - 0xd800) << 10) + (u32::from(v) - 0xdc00);
                result.push(char::from_u32(scalar).ok_or(Error::InvalidModifiedUtf8)?);
                continue;
            }
            unrepresentable = true;
        }
        match v {
            0xd800..=0xdbff => pending_high = Some(v),
            0xdc00..=0xdfff => unrepresentable = true,
            _ => result.push(char::from_u32(u32::from(v)).ok_or(Error::InvalidModifiedUtf8)?),
        }
    }
    Ok((!unrepresentable && pending_high.is_none()).then_some(result))
}
macro_rules! flags {
    ($name:ident, $($flag:ident = $value:expr),* $(,)?) => {
        #[derive(Debug, Clone, Copy)]
        pub struct $name(pub(super) u16);
        impl $name {
            $(pub const $flag: Self = Self($value);)*
            pub fn contains(self, other: Self) -> bool {
                self.0 & other.0 == other.0
            }
            pub fn intersects(self, other: Self) -> bool {
                self.0 & other.0 != 0
            }
            pub fn bits(self) -> u16 {
                self.0
            }
        }
        impl BitOr for $name {
            type Output = Self;
            fn bitor(self, rhs: Self) -> Self {
                Self(self.0 | rhs.0)
            }
        }
    };
}
pub mod constant_pool {
    #[derive(Debug, Clone)]
    pub enum ConstantPool {
        Empty,
        Utf8 {
            value: Option<String>,
        },
        Class {
            name_index: u16,
        },
        NameAndType {
            name_index: u16,
            descriptor_index: u16,
        },
        Other,
    }
}
pub mod class_file {
    use super::*;
    flags!(
        ClassFlags,
        ACC_PUBLIC = 1,
        ACC_FINAL = 0x10,
        ACC_INTERFACE = 0x200,
        ACC_ABSTRACT = 0x400,
        ACC_SYNTHETIC = 0x1000,
        ACC_ANNOTATION = 0x2000,
        ACC_ENUM = 0x4000,
        ACC_MODULE = 0x8000
    );
    #[derive(Debug, Clone)]
    pub struct ClassFile {
        pub(super) constant_pool: Vec<constant_pool::ConstantPool>,
        pub(super) access_flags: ClassFlags,
        pub(super) this_class: u16,
        pub(super) super_class: u16,
        pub(super) interfaces: Vec<u16>,
        pub(super) fields: Vec<fields::FieldInfo>,
        pub(super) methods: Vec<methods::MethodInfo>,
        pub(super) attributes: Vec<attributes::Attribute>,
    }
    impl ClassFile {
        pub fn constant_pool(&self) -> &[constant_pool::ConstantPool] {
            &self.constant_pool
        }
        pub fn access_flags(&self) -> ClassFlags {
            self.access_flags
        }
        pub fn this_class(&self) -> u16 {
            self.this_class
        }
        pub fn super_class(&self) -> u16 {
            self.super_class
        }
        pub fn interfaces(&self) -> &[u16] {
            &self.interfaces
        }
        pub fn fields(&self) -> &[fields::FieldInfo] {
            &self.fields
        }
        pub fn methods(&self) -> &[methods::MethodInfo] {
            &self.methods
        }
        pub fn attributes(&self) -> &[attributes::Attribute] {
            &self.attributes
        }
    }
    pub fn parse(bytes: &[u8]) -> Result<ClassFile> {
        super::parse(bytes)
    }
    /// Parse with an aggregate cap on allocation capacities.
    pub fn parse_with_scratch_limit(bytes: &[u8], limit: usize) -> Result<ClassFile> {
        super::parse_inner(bytes, &mut Scratch(Some(limit)))
    }
}
pub mod fields {
    use super::*;
    flags!(
        FieldFlags,
        ACC_PUBLIC = 1,
        ACC_PRIVATE = 2,
        ACC_PROTECTED = 4,
        ACC_STATIC = 8,
        ACC_FINAL = 0x10,
        ACC_SYNTHETIC = 0x1000
    );
    #[derive(Debug, Clone)]
    pub struct FieldInfo {
        pub(super) access_flags: FieldFlags,
        pub(super) name_index: u16,
        pub(super) descriptor_index: u16,
        pub(super) attributes: Vec<attributes::Attribute>,
    }
    impl FieldInfo {
        pub fn access_flags(&self) -> &FieldFlags {
            &self.access_flags
        }
        pub fn name_index(&self) -> u16 {
            self.name_index
        }
        pub fn descriptor_index(&self) -> u16 {
            self.descriptor_index
        }
        pub fn attributes(&self) -> &[attributes::Attribute] {
            &self.attributes
        }
    }
}
pub mod methods {
    use super::*;
    flags!(
        MethodFlags,
        ACC_PUBLIC = 1,
        ACC_PRIVATE = 2,
        ACC_PROTECTED = 4,
        ACC_STATIC = 8,
        ACC_FINAL = 0x10,
        ACC_BRIDGE = 0x40,
        ACC_VARARGS = 0x80,
        ACC_NATIVE = 0x100,
        ACC_ABSTRACT = 0x400,
        ACC_SYNTHETIC = 0x1000
    );
    #[derive(Debug, Clone)]
    pub struct MethodInfo {
        pub(super) access_flags: MethodFlags,
        pub(super) name_index: u16,
        pub(super) descriptor_index: u16,
        pub(super) attributes: Vec<attributes::Attribute>,
    }
    impl MethodInfo {
        pub fn access_flags(&self) -> &MethodFlags {
            &self.access_flags
        }
        pub fn name_index(&self) -> u16 {
            self.name_index
        }
        pub fn descriptor_index(&self) -> u16 {
            self.descriptor_index
        }
        pub fn attributes(&self) -> &[attributes::Attribute] {
            &self.attributes
        }
    }
}
pub mod attributes {
    use super::*;
    flags!(
        NestedClassFlags,
        ACC_PUBLIC = 1,
        ACC_PRIVATE = 2,
        ACC_PROTECTED = 4,
        ACC_STATIC = 8,
        ACC_FINAL = 0x10,
        ACC_INTERFACE = 0x200,
        ACC_ABSTRACT = 0x400,
        ACC_SYNTHETIC = 0x1000,
        ACC_ANNOTATION = 0x2000,
        ACC_ENUM = 0x4000
    );
    #[derive(Debug, Clone)]
    pub struct InnerClassRecord {
        pub(super) inner: u16,
        pub(super) outer: u16,
        pub(super) name: u16,
        pub(super) flags: NestedClassFlags,
    }
    impl InnerClassRecord {
        pub fn inner_class_info_index(&self) -> u16 {
            self.inner
        }
        pub fn outer_class_info_index(&self) -> u16 {
            self.outer
        }
        pub fn inner_name_index(&self) -> u16 {
            self.name
        }
        pub fn inner_class_access_flags(&self) -> &NestedClassFlags {
            &self.flags
        }
    }
    #[derive(Debug, Clone)]
    pub struct Parameter {
        pub(super) name: u16,
    }
    impl Parameter {
        pub fn name_index(&self) -> u16 {
            self.name
        }
    }
    #[derive(Debug, Clone)]
    pub struct Annotation {
        pub(super) index: u16,
    }
    impl Annotation {
        pub fn type_index(&self) -> u16 {
            self.index
        }
    }
    #[derive(Debug, Clone)]
    pub enum Attribute {
        Signature { signature_index: u16 },
        InnerClasses { classes: Vec<InnerClassRecord> },
        EnclosingMethod { class_index: u16, method_index: u16 },
        PermittedSubclasses,
        Record,
        MethodParameters { parameters: Vec<Parameter> },
        Code { length: usize },
        RuntimeVisibleAnnotations { annotations: Vec<Annotation> },
        RuntimeInvisibleAnnotations { annotations: Vec<Annotation> },
    }
}
fn annotation(c: &mut Cursor<'_>, depth: usize) -> Result<attributes::Annotation> {
    if depth >= MAX_ANNOTATION_DEPTH {
        return Err(Error::NestingLimit);
    }
    let index = c.u2()?;
    let n = c.count(5)?;
    for _ in 0..n {
        c.u2()?;
        element(c, depth)?;
    }
    Ok(attributes::Annotation { index })
}
fn element(c: &mut Cursor<'_>, depth: usize) -> Result<()> {
    if depth >= MAX_ANNOTATION_DEPTH {
        return Err(Error::NestingLimit);
    }
    match c.u1()? {
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' | b's' | b'c' => {
            c.u2()?;
        }
        b'e' => {
            c.take(4)?;
        }
        b'@' => {
            annotation(c, depth + 1)?;
        }
        b'[' => {
            let n = c.count(1)?;
            for _ in 0..n {
                element(c, depth + 1)?;
            }
        }
        _ => return Err(Error::Invalid),
    }
    Ok(())
}
#[cfg(test)]
fn attrs(
    c: &mut Cursor<'_>,
    pool: &[constant_pool::ConstantPool],
    depth: usize,
) -> Result<Vec<attributes::Attribute>> {
    attrs_bounded(c, pool, depth, &mut Scratch(None))
}
fn attrs_bounded(
    c: &mut Cursor<'_>,
    pool: &[constant_pool::ConstantPool],
    depth: usize,
    budget: &mut Scratch,
) -> Result<Vec<attributes::Attribute>> {
    use attributes::*;
    use constant_pool::ConstantPool;
    if depth >= MAX_ANNOTATION_DEPTH {
        return Err(Error::NestingLimit);
    }
    let n = c.count(6)?;
    budget.charge::<Attribute>(n)?;
    let mut result = Vec::with_capacity(n);
    for _ in 0..n {
        let name = c.u2()?;
        let len = usize::try_from(c.u4()?).map_err(|_| Error::Invalid)?;
        let mut a = Cursor(c.take(len)?);
        let Some(ConstantPool::Utf8 { value: name }) = pool.get(usize::from(name)) else {
            return Err(Error::Invalid);
        };
        let Some(name) = name else { continue };
        let item = match name.as_str() {
            "Signature" => Some(Attribute::Signature {
                signature_index: a.u2()?,
            }),
            "EnclosingMethod" => Some(Attribute::EnclosingMethod {
                class_index: a.u2()?,
                method_index: a.u2()?,
            }),
            "InnerClasses" => {
                let n = a.count(8)?;
                budget.charge::<InnerClassRecord>(n)?;
                let mut classes = Vec::with_capacity(n);
                for _ in 0..n {
                    classes.push(InnerClassRecord {
                        inner: a.u2()?,
                        outer: a.u2()?,
                        name: a.u2()?,
                        flags: NestedClassFlags(a.u2()? & 0x761f),
                    });
                }
                Some(Attribute::InnerClasses { classes })
            }
            "PermittedSubclasses" => {
                let n = a.count(2)?;
                a.take(n * 2)?;
                Some(Attribute::PermittedSubclasses)
            }
            "Record" => {
                let n = a.count(6)?;
                for _ in 0..n {
                    a.take(4)?;
                    attrs_bounded(&mut a, pool, depth + 1, budget)?;
                }
                Some(Attribute::Record)
            }
            "MethodParameters" => {
                let n = usize::from(a.u1()?);
                if n > a.0.len() / 4 {
                    return Err(Error::Truncated);
                }
                budget.charge::<Parameter>(n)?;
                let mut parameters = Vec::with_capacity(n);
                for _ in 0..n {
                    let name = a.u2()?;
                    a.u2()?;
                    parameters.push(Parameter { name });
                }
                Some(Attribute::MethodParameters { parameters })
            }
            "Code" => {
                a.take(4)?;
                let length = usize::try_from(a.u4()?).map_err(|_| Error::Invalid)?;
                a.take(length)?;
                let n = a.count(8)?;
                a.take(n * 8)?;
                attrs_bounded(&mut a, pool, depth + 1, budget)?;
                Some(Attribute::Code { length })
            }
            "RuntimeVisibleAnnotations" | "RuntimeInvisibleAnnotations" => {
                let n = a.count(4)?;
                budget.charge::<Annotation>(n)?;
                let mut annotations = Vec::with_capacity(n);
                for _ in 0..n {
                    annotations.push(annotation(&mut a, 0)?);
                }
                if name == "RuntimeVisibleAnnotations" {
                    Some(Attribute::RuntimeVisibleAnnotations { annotations })
                } else {
                    Some(Attribute::RuntimeInvisibleAnnotations { annotations })
                }
            }
            _ => None,
        };
        if let Some(item) = item {
            a.finish()?;
            result.push(item);
        }
    }
    Ok(result)
}
fn parse(bytes: &[u8]) -> Result<class_file::ClassFile> {
    parse_inner(bytes, &mut Scratch(None))
}
fn parse_inner(bytes: &[u8], budget: &mut Scratch) -> Result<class_file::ClassFile> {
    use constant_pool::ConstantPool as CP;
    let mut c = Cursor(bytes);
    if c.u4()? != 0xcafebabe {
        return Err(Error::Invalid);
    }
    c.take(4)?;
    let count = usize::from(c.u2()?);
    if count == 0 || count - 1 > c.0.len() {
        return Err(Error::Truncated);
    }
    budget.charge::<CP>(count)?;
    let mut pool = Vec::with_capacity(count);
    pool.push(CP::Empty);
    while pool.len() < count {
        let tag = c.u1()?;
        let x = match tag {
            1 => {
                let n = usize::from(c.u2()?);
                let bytes = c.take(n)?;
                budget.charge::<u8>(n)?;
                CP::Utf8 {
                    value: modified_utf8(bytes)?,
                }
            }
            7 => CP::Class {
                name_index: c.u2()?,
            },
            12 => CP::NameAndType {
                name_index: c.u2()?,
                descriptor_index: c.u2()?,
            },
            3 | 4 | 9 | 10 | 11 | 17 | 18 => {
                c.take(4)?;
                CP::Other
            }
            5 | 6 => {
                c.take(8)?;
                if pool.len() + 1 >= count {
                    return Err(Error::Invalid);
                }
                pool.push(CP::Other);
                CP::Empty
            }
            8 | 16 | 19 | 20 => {
                c.take(2)?;
                CP::Other
            }
            15 => {
                c.take(3)?;
                CP::Other
            }
            _ => return Err(Error::UnknownConstantTag(tag)),
        };
        pool.push(x);
    }
    let access_flags = class_file::ClassFlags(c.u2()? & 0xf631);
    let this_class = c.u2()?;
    let super_class = c.u2()?;
    let n = c.count(2)?;
    budget.charge::<u16>(n)?;
    let mut interfaces = Vec::with_capacity(n);
    for _ in 0..n {
        interfaces.push(c.u2()?);
    }
    let n = c.count(8)?;
    budget.charge::<fields::FieldInfo>(n)?;
    let mut fields = Vec::with_capacity(n);
    for _ in 0..n {
        let access_flags = fields::FieldFlags(c.u2()? & 0x50df);
        let name_index = c.u2()?;
        let descriptor_index = c.u2()?;
        let attributes = attrs_bounded(&mut c, &pool, 0, budget)?;
        fields.push(fields::FieldInfo {
            access_flags,
            name_index,
            descriptor_index,
            attributes,
        });
    }
    let n = c.count(8)?;
    budget.charge::<methods::MethodInfo>(n)?;
    let mut methods = Vec::with_capacity(n);
    for _ in 0..n {
        let access_flags = methods::MethodFlags(c.u2()? & 0x1dff);
        let name_index = c.u2()?;
        let descriptor_index = c.u2()?;
        let attributes = attrs_bounded(&mut c, &pool, 0, budget)?;
        methods.push(methods::MethodInfo {
            access_flags,
            name_index,
            descriptor_index,
            attributes,
        });
    }
    let attributes = attrs_bounded(&mut c, &pool, 0, budget)?;
    c.finish()?;
    Ok(class_file::ClassFile {
        constant_pool: pool,
        access_flags,
        this_class,
        super_class,
        interfaces,
        fields,
        methods,
        attributes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use proptest::prelude::*;

    #[test]
    #[hardwon("#19083: class files are untrusted and decoding must remain bounded")]
    fn every_truncation_is_rejected_without_panicking() {
        let bytes = include_bytes!("../../../../tests/fixtures/classfile/Outer.class");
        assert!(parse(bytes).is_ok());
        for end in 0..bytes.len() {
            assert!(parse(&bytes[..end]).is_err(), "truncation at {end}");
        }
    }

    proptest! {
        #[test]
        fn mutated_class_never_panics(changes in prop::collection::vec((any::<u16>(), any::<u8>()), 1..16)) {
            let bytes = include_bytes!("../../../../tests/fixtures/classfile/Outer.class");
            let mut mutated = bytes.to_vec();
            for (index, value) in changes {
                let index = usize::from(index) % mutated.len();
                mutated[index] ^= value;
            }
            let _result = parse(&mutated);
        }
    }

    // Each true entry nests one annotation; false nests an array element.
    fn nested_annotation(transitions: &[bool]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for &is_annotation in transitions {
            if is_annotation {
                bytes.extend([0, 1, 0, 1, 0, 1, b'@']);
            } else {
                bytes.extend([0, 1, 0, 1, 0, 1, b'[', 0, 1, b'@']);
            }
        }
        bytes.extend([0, 1, 0, 0]);
        bytes
    }

    #[test]
    #[hardwon("#19561: nested annotations consumed two depth levels")]
    fn annotation_depth_boundary() {
        let bytes = nested_annotation(&[true; 63]);
        assert!(annotation(&mut Cursor(&bytes), 0).is_ok());
        let bytes = nested_annotation(&[true; 64]);
        assert!(matches!(
            annotation(&mut Cursor(&bytes), 0),
            Err(Error::NestingLimit)
        ));
    }

    #[test]
    #[hardwon("#19561: arrays and annotations share the nesting limit")]
    fn annotation_array_depth_boundary() {
        let bytes = nested_annotation(&[false; 31]);
        assert!(annotation(&mut Cursor(&bytes), 0).is_ok());
        let bytes = nested_annotation(&[false; 32]);
        assert!(matches!(
            annotation(&mut Cursor(&bytes), 0),
            Err(Error::NestingLimit)
        ));
    }

    #[test]
    #[hardwon("#19561: annotation attribute parsing honors the nesting limit")]
    fn annotation_attribute_depth_boundary() {
        let pool = [
            constant_pool::ConstantPool::Empty,
            constant_pool::ConstantPool::Utf8 {
                value: Some("RuntimeVisibleAnnotations".into()),
            },
        ];
        for (depth, succeeds) in [(63, true), (64, false)] {
            let mut body = vec![0, 1];
            body.extend(nested_annotation(&vec![true; depth]));
            let mut bytes = vec![0, 1];
            attribute(&mut bytes, 1, &body);
            let result = attrs(&mut Cursor(&bytes), &pool, 0);
            if succeeds {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(Error::NestingLimit)));
            }
        }
    }

    fn u2(out: &mut Vec<u8>, value: u16) {
        out.extend(value.to_be_bytes());
    }
    fn u4(out: &mut Vec<u8>, value: u32) {
        out.extend(value.to_be_bytes());
    }
    fn attribute(out: &mut Vec<u8>, name: u16, body: &[u8]) {
        u2(out, name);
        u4(out, body.len() as u32);
        out.extend(body);
    }
    fn fixture() -> Vec<u8> {
        let mut out = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61];
        u2(&mut out, 11);
        for name in [
            "X",
            "java/lang/Object",
            "f",
            "I",
            "m",
            "()V",
            "Other",
            "Code",
            "Record",
        ] {
            out.push(1);
            u2(&mut out, name.len() as u16);
            out.extend(name.as_bytes());
        }
        out.push(7);
        u2(&mut out, 1);
        u2(&mut out, 1);
        u2(&mut out, 10);
        u2(&mut out, 0);
        u2(&mut out, 0);
        u2(&mut out, 1);
        u2(&mut out, 1);
        u2(&mut out, 3);
        u2(&mut out, 4);
        u2(&mut out, 1);
        attribute(&mut out, 7, &[1, 2, 3]);
        u2(&mut out, 1);
        u2(&mut out, 1);
        u2(&mut out, 5);
        u2(&mut out, 6);
        u2(&mut out, 2);
        attribute(&mut out, 7, &[4]);
        let mut code = Vec::new();
        u2(&mut code, 0);
        u2(&mut code, 1);
        u4(&mut code, 1);
        code.push(0xb1);
        u2(&mut code, 0);
        u2(&mut code, 1);
        attribute(&mut code, 7, &[5]);
        attribute(&mut out, 8, &code);
        u2(&mut out, 1);
        let mut record = Vec::new();
        u2(&mut record, 1);
        u2(&mut record, 3);
        u2(&mut record, 4);
        u2(&mut record, 1);
        attribute(&mut record, 7, &[6]);
        attribute(&mut out, 9, &record);
        out
    }
    #[test]
    #[hardwon("#19083: unknown attributes must be skipped in every attribute table")]
    fn unknown_attributes_at_all_nested_sites() {
        let bytes = fixture();
        let class = parse(&bytes).unwrap();
        assert_eq!(class.fields().len(), 1);
        assert!(matches!(
            class.methods()[0].attributes()[0],
            attributes::Attribute::Code { length: 1 }
        ));
        assert!(matches!(
            class.attributes()[0],
            attributes::Attribute::Record
        ));
        let mut bad = bytes.clone();
        bad[10] = 2;
        assert!(matches!(parse(&bad), Err(Error::UnknownConstantTag(2))));
    }

    #[test]
    fn interpreted_attributes_require_exact_lengths() {
        for (name, body) in [
            ("Signature", vec![0, 1]),
            ("EnclosingMethod", vec![0, 1, 0, 0]),
            ("InnerClasses", vec![0, 0]),
            ("PermittedSubclasses", vec![0, 0]),
            ("Record", vec![0, 0]),
            ("MethodParameters", vec![0]),
            ("Code", vec![0; 12]),
            ("RuntimeVisibleAnnotations", vec![0, 0]),
            ("RuntimeInvisibleAnnotations", vec![0, 0]),
        ] {
            let pool = vec![
                constant_pool::ConstantPool::Empty,
                constant_pool::ConstantPool::Utf8 {
                    value: Some(name.to_owned()),
                },
            ];
            let run = |data: &[u8]| {
                let mut bytes = vec![0, 1];
                attribute(&mut bytes, 1, data);
                attrs(&mut Cursor(&bytes), &pool, 0)
            };
            assert!(run(&body).is_ok(), "{name}");
            assert!(run(&body[..body.len() - 1]).is_err(), "short {name}");
            let mut too_long = body;
            too_long.push(0);
            assert!(run(&too_long).is_err(), "long {name}");
        }
    }

    #[test]
    fn legal_unpaired_surrogates_are_unrepresentable_but_do_not_reject_class() {
        let mut bytes = fixture();
        let pool_end = 10
            + [
                "X",
                "java/lang/Object",
                "f",
                "I",
                "m",
                "()V",
                "Other",
                "Code",
                "Record",
            ]
            .iter()
            .map(|s| 3 + s.len())
            .sum::<usize>()
            + 3;
        bytes[8..10].copy_from_slice(&13u16.to_be_bytes());
        bytes.splice(pool_end..pool_end, [1, 0, 3, 0xed, 0xa0, 0x80, 8, 0, 11]);
        assert!(parse(&bytes).is_ok());
        bytes[11..13].copy_from_slice(&3u16.to_be_bytes());
        bytes.splice(13..14, [0xed, 0xa0, 0x80]);
        let class = parse(&bytes).unwrap();
        assert_eq!(
            super::super::class_name_at(&class, class.this_class()),
            None
        );
        assert_eq!(modified_utf8(&[0]), Err(Error::InvalidModifiedUtf8));
        assert_eq!(
            modified_utf8(&[0xf0, 0x90, 0x80, 0x80]),
            Err(Error::InvalidModifiedUtf8)
        );
    }

    #[test]
    fn modified_utf8_decodes_supplementary_and_non_ascii() {
        for bytes in [
            b"ordinary ASCII".as_slice(),
            b"\xc3\xa9".as_slice(),
            b"\xc0\x80\xed\xa0\xbd\xed\xb8\x80".as_slice(),
            b"\xc0\x80\xed\xa0\xbd\xed\xb8\x80\xed\xa0\x80".as_slice(),
        ] {
            assert_eq!(modified_utf8(bytes), modified_utf8_slow(bytes));
        }
        assert_eq!(
            modified_utf8(b"\xc0\x80\xed\xa0\xbd\xed\xb8\x80"),
            Ok(Some("\0\u{1f600}".to_owned()))
        );
        assert_eq!(
            modified_utf8(b"\xc0\x80\xed\xa0\xbd\xed\xb8\x80\xed\xa0\x80"),
            Ok(None)
        );
        assert_eq!(
            modified_utf8(b"\xed\xa0\x80\x00"),
            Err(Error::InvalidModifiedUtf8)
        );
        assert_eq!(
            modified_utf8(b"\xc3\xa9\xed\xa0\xbd\xed\xb8\x80\xc0\x80")
                .unwrap()
                .unwrap(),
            "\u{e9}\u{1f600}\0"
        );
        assert_eq!(modified_utf8(b"\xed\xa0\xbd"), Ok(None));
        let encoded = b"\xc3\xa9\xed\xa0\xbd\xed\xb8\x80";
        let mut bytes = fixture();
        bytes[11..13].copy_from_slice(&(encoded.len() as u16).to_be_bytes());
        bytes.splice(13..14, encoded.iter().copied());
        let class = parse(&bytes).unwrap();
        assert_eq!(
            super::super::class_name_at(&class, class.this_class()).as_deref(),
            Some("\u{e9}\u{1f600}")
        );
    }
    #[test]
    fn bounded_scratch_matches_parse_and_rejects_large_pool() {
        let bytes = fixture();
        let ordinary = parse(&bytes).unwrap();
        let bounded = class_file::parse_with_scratch_limit(&bytes, 1_000_000).unwrap();
        assert_eq!(format!("{ordinary:?}"), format!("{bounded:?}"));
        assert!(matches!(
            class_file::parse_with_scratch_limit(&bytes, 1),
            Err(Error::ScratchLimit)
        ));
        let mut bytes = fixture();
        let pool_end = 10
            + [
                "X",
                "java/lang/Object",
                "f",
                "I",
                "m",
                "()V",
                "Other",
                "Code",
                "Record",
            ]
            .iter()
            .map(|s| 3 + s.len())
            .sum::<usize>()
            + 3;
        let mut extra = Vec::new();
        for _ in 0..100 {
            extra.push(1);
            u2(&mut extra, 1000);
            extra.extend(std::iter::repeat_n(b'x', 1000));
        }
        bytes[8..10].copy_from_slice(&111u16.to_be_bytes());
        bytes.splice(pool_end..pool_end, extra);
        assert!(parse(&bytes).is_ok());
        assert!(matches!(
            class_file::parse_with_scratch_limit(&bytes, 10_000),
            Err(Error::ScratchLimit)
        ));
    }
    #[test]
    fn bounded_scratch_charges_repeated_inner_rows() {
        let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61];
        u2(&mut bytes, 2);
        bytes.push(1);
        u2(&mut bytes, 12);
        bytes.extend(b"InnerClasses");
        for value in [0, 0, 0, 0, 0, 0, 1] {
            u2(&mut bytes, value);
        }
        let mut rows = Vec::new();
        u2(&mut rows, 2000);
        rows.extend(vec![0; 2000 * 8]);
        attribute(&mut bytes, 1, &rows);
        assert!(parse(&bytes).is_ok());
        assert!(class_file::parse_with_scratch_limit(&bytes, 100_000).is_ok());
        assert!(matches!(
            class_file::parse_with_scratch_limit(&bytes, 1024),
            Err(Error::ScratchLimit)
        ));
    }
}
