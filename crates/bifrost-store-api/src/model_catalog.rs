/// Identity of the catalog rows visible to one JVM request reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReaderBinding(pub [u8; 32]);

use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_semantic_api::analyzer::semantic_model::dependency::JvmDependencyGap;
use std::error::Error;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogValueType {
    Null,
    Integer,
    Real,
    Text,
    Blob,
}
#[derive(Debug, Clone, PartialEq)]
pub enum CatalogValue {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}
impl CatalogValue {
    pub fn value_type(&self) -> CatalogValueType {
        match self {
            Self::Null => CatalogValueType::Null,
            Self::Integer(_) => CatalogValueType::Integer,
            Self::Real(_) => CatalogValueType::Real,
            Self::Text(_) => CatalogValueType::Text,
            Self::Blob(_) => CatalogValueType::Blob,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CatalogParam<'a> {
    Null,
    Integer(i64),
    Real(f64),
    Text(&'a str),
    Blob(&'a [u8]),
}
macro_rules! integer_param { ($($t:ty),*) => { $(impl From<$t> for CatalogParam<'_> { fn from(value: $t) -> Self { Self::Integer(i64::from(value)) } })* }; }
integer_param!(i64, i32, u32, bool);
impl From<f64> for CatalogParam<'_> {
    fn from(value: f64) -> Self {
        Self::Real(value)
    }
}
impl<'a> From<&'a str> for CatalogParam<'a> {
    fn from(value: &'a str) -> Self {
        Self::Text(value)
    }
}
impl<'a> From<&'a String> for CatalogParam<'a> {
    fn from(value: &'a String) -> Self {
        Self::Text(value)
    }
}
impl<'a> From<&'a [u8]> for CatalogParam<'a> {
    fn from(value: &'a [u8]) -> Self {
        Self::Blob(value)
    }
}
impl<'a> From<&'a Vec<u8>> for CatalogParam<'a> {
    fn from(value: &'a Vec<u8>) -> Self {
        Self::Blob(value)
    }
}
impl<'a, T: Into<CatalogParam<'a>>> From<Option<T>> for CatalogParam<'a> {
    fn from(value: Option<T>) -> Self {
        value.map(Into::into).unwrap_or(Self::Null)
    }
}
macro_rules! unsigned_param { ($($t:ty),*) => { $(impl TryFrom<$t> for CatalogParam<'_> {
    type Error = CatalogRowError;
    fn try_from(value: $t) -> Result<Self, Self::Error> { i64::try_from(value).map(Self::Integer).map_err(|source| CatalogRowError::Binding(Box::new(source))) }
})* }; }
unsigned_param!(u64, usize);

#[derive(Debug)]
pub enum CatalogRowError {
    InvalidColumnIndex(usize),
    InvalidColumnName(String),
    QueryReturnedNoRows,
    Binding(Box<dyn Error + Send + Sync>),
    Conversion {
        index: usize,
        name: Option<String>,
        storage_class: CatalogValueType,
        source: Box<dyn Error + Send + Sync>,
    },
}
impl CatalogRowError {
    pub fn conversion(
        index: usize,
        name: &str,
        storage_class: CatalogValueType,
        source: Box<dyn Error + Send + Sync>,
    ) -> Self {
        Self::Conversion {
            index,
            name: Some(name.to_owned()),
            storage_class,
            source,
        }
    }
}
impl fmt::Display for CatalogRowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl Error for CatalogRowError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Binding(source) | Self::Conversion { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}
/// Errors at the storage-neutral catalog row boundary.
#[derive(Debug)]
pub enum CatalogReadError {
    Cancelled,
    Row {
        operation: &'static str,
        error: CatalogRowError,
    },
    Backend(Box<dyn Error + Send + Sync>),
}

impl CatalogReadError {
    pub fn from_backend_error<E: Error + Send + Sync + 'static>(error: E) -> Self {
        Self::Backend(Box::new(error))
    }

    pub fn downcast_backend_error<E: Error + Send + Sync + 'static>(self) -> Result<E, Self> {
        match self {
            Self::Backend(error) => match error.downcast::<E>() {
                Ok(error) => Ok(*error),
                Err(error) => Err(Self::Backend(error)),
            },
            other => Err(other),
        }
    }
}

impl fmt::Display for CatalogReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("catalog read cancelled"),
            Self::Row { operation, error } => write!(f, "{operation}: {error}"),
            Self::Backend(error) => write!(f, "catalog backend: {error}"),
        }
    }
}
impl Error for CatalogReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Cancelled => None,
            Self::Row { error, .. } => Some(error),
            Self::Backend(error) => Some(error.as_ref()),
        }
    }
}

#[derive(Debug)]
pub enum CatalogValueError {
    InvalidType,
    OutOfRange(i64),
}
impl fmt::Display for CatalogValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidType => f.write_str("Invalid type"),
            Self::OutOfRange(value) => write!(f, "Value {value} out of range"),
        }
    }
}
impl Error for CatalogValueError {}
pub trait FromCatalogValue: Sized {
    fn from_catalog_value(value: &CatalogValue) -> Result<Self, Box<dyn Error + Send + Sync>>;
}
macro_rules! integer_value { ($($t:ty),*) => { $(impl FromCatalogValue for $t {
    fn from_catalog_value(value: &CatalogValue) -> Result<Self, Box<dyn Error + Send + Sync>> {
        match value { CatalogValue::Integer(v) => Self::try_from(*v).map_err(|_| Box::new(CatalogValueError::OutOfRange(*v)) as _), _ => Err(Box::new(CatalogValueError::InvalidType)) }
    }
})* }; }
integer_value!(i64, u64, u32, usize, i32);
impl FromCatalogValue for f64 {
    fn from_catalog_value(value: &CatalogValue) -> Result<Self, Box<dyn Error + Send + Sync>> {
        match value {
            CatalogValue::Real(v) => Ok(*v),
            CatalogValue::Integer(v) => Ok(*v as f64),
            _ => Err(Box::new(CatalogValueError::InvalidType)),
        }
    }
}
impl FromCatalogValue for bool {
    fn from_catalog_value(value: &CatalogValue) -> Result<Self, Box<dyn Error + Send + Sync>> {
        i64::from_catalog_value(value).map(|v| v != 0)
    }
}
impl FromCatalogValue for String {
    fn from_catalog_value(value: &CatalogValue) -> Result<Self, Box<dyn Error + Send + Sync>> {
        match value {
            CatalogValue::Text(v) => Ok(v.clone()),
            _ => Err(Box::new(CatalogValueError::InvalidType)),
        }
    }
}
impl FromCatalogValue for Vec<u8> {
    fn from_catalog_value(value: &CatalogValue) -> Result<Self, Box<dyn Error + Send + Sync>> {
        match value {
            CatalogValue::Blob(v) => Ok(v.clone()),
            _ => Err(Box::new(CatalogValueError::InvalidType)),
        }
    }
}
impl<T: FromCatalogValue> FromCatalogValue for Option<T> {
    fn from_catalog_value(value: &CatalogValue) -> Result<Self, Box<dyn Error + Send + Sync>> {
        if matches!(value, CatalogValue::Null) {
            Ok(None)
        } else {
            T::from_catalog_value(value).map(Some)
        }
    }
}
impl FromCatalogValue for CatalogValue {
    fn from_catalog_value(value: &CatalogValue) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Ok(value.clone())
    }
}

/// One statement's column names and values, released from the reader lock.
#[derive(Debug)]
pub struct OwnedCatalogRows {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<CatalogValue>>,
}

pub struct OwnedCatalogRow<'a> {
    columns: &'a [String],
    values: &'a [CatalogValue],
}

pub trait OwnedCatalogColumn {
    fn position(self, columns: &[String]) -> Result<usize, CatalogRowError>;
}

impl OwnedCatalogColumn for usize {
    fn position(self, columns: &[String]) -> Result<usize, CatalogRowError> {
        if self < columns.len() {
            Ok(self)
        } else {
            Err(CatalogRowError::InvalidColumnIndex(self))
        }
    }
}

impl OwnedCatalogColumn for &str {
    fn position(self, columns: &[String]) -> Result<usize, CatalogRowError> {
        columns
            .iter()
            .position(|column| column == self)
            .ok_or_else(|| CatalogRowError::InvalidColumnName(self.to_owned()))
    }
}

impl<'a> OwnedCatalogRow<'a> {
    pub fn column_index(&self, name: &str) -> Result<usize, CatalogRowError> {
        name.position(self.columns)
    }

    pub fn get<I: OwnedCatalogColumn, T: FromCatalogValue>(
        &self,
        index: I,
    ) -> Result<T, CatalogRowError> {
        let index = index.position(self.columns)?;
        let value = &self.values[index];
        T::from_catalog_value(value).map_err(|source| CatalogRowError::Conversion {
            index,
            name: Some(self.columns[index].clone()),
            storage_class: value.value_type(),
            source,
        })
    }
}

impl OwnedCatalogRows {
    pub fn iter(&self) -> impl Iterator<Item = OwnedCatalogRow<'_>> {
        self.rows.iter().map(|values| OwnedCatalogRow {
            columns: &self.columns,
            values,
        })
    }
}

/// Bindings use names because catalog questions are shared by both readers.
pub trait CatalogRowReader: Send + Sync {
    /// Convert a SQL-free decoding failure at the backing-store boundary.
    fn row_error(&self, operation: &'static str, error: CatalogRowError) -> CatalogReadError;

    /// Unknown dependency content admitted for this request, with closed causes.
    fn jvm_dependency_gaps(&self) -> &[JvmDependencyGap] {
        &[]
    }

    fn owned_rows(
        &self,
        statement: &str,
        bindings: &[(&str, CatalogParam<'_>)],
        cancellation: &CancellationToken,
    ) -> Result<OwnedCatalogRows, CatalogReadError>;
}

static UNCANCELLED_QUESTION: std::sync::LazyLock<CancellationToken> =
    std::sync::LazyLock::new(CancellationToken::new);
impl dyn CatalogRowReader + '_ {
    /// Request-local scalar projections which do not publish record handles.
    pub fn scalar_question<T>(
        &self,
        statement: &str,
        bindings: &[(&str, CatalogParam<'_>)],
        mut read: impl FnMut(&OwnedCatalogRow<'_>) -> Result<T, CatalogRowError>,
    ) -> Result<Vec<T>, CatalogReadError> {
        self.owned_rows(statement, bindings, &UNCANCELLED_QUESTION)?
            .iter()
            .map(|row| {
                read(&row).map_err(|error| self.row_error("read semantic scalar question", error))
            })
            .collect()
    }

    /// Visit one statement's rows after the reader has released them, so the
    /// visitor never runs under a reader lock. The reader observes
    /// `cancellation` between rows; a read the caller cancelled visits nothing,
    /// and the caller observes its own token afterwards.
    pub fn visit_owned_rows(
        &self,
        statement: &str,
        bindings: &[(&str, CatalogParam<'_>)],
        cancellation: Option<&CancellationToken>,
        mut visit: impl FnMut(&OwnedCatalogRow<'_>) -> Result<bool, CatalogRowError>,
    ) -> Result<(), CatalogReadError> {
        let rows = match self.owned_rows(
            statement,
            bindings,
            cancellation.unwrap_or(&UNCANCELLED_QUESTION),
        ) {
            Err(CatalogReadError::Cancelled)
                if cancellation.is_some_and(CancellationToken::is_cancelled) =>
            {
                return Ok(());
            }
            rows => rows?,
        };
        for row in rows.iter() {
            if !visit(&row)
                .map_err(|error| self.row_error("read semantic scalar question", error))?
            {
                break;
            }
        }
        Ok(())
    }
}

/// Build named bindings, borrowing each expression for the statement call.
#[macro_export]
macro_rules! catalog_params {
    ($($name:literal : $value:expr),* $(,)?) => {
        &[$(($name, $crate::model_catalog::CatalogParam::from(&$value))),*]
    };
}
macro_rules! borrowed_param { ($($t:ty),*) => { $(impl From<&$t> for CatalogParam<'_> { fn from(value: &$t) -> Self { <Self as From<$t>>::from(*value) } })* }; }
borrowed_param!(i64, i32, u32, f64, bool);
impl<'a> From<&&'a str> for CatalogParam<'a> {
    fn from(value: &&'a str) -> Self {
        Self::Text(value)
    }
}
impl<'a> From<&&'a String> for CatalogParam<'a> {
    fn from(value: &&'a String) -> Self {
        Self::Text(value)
    }
}
impl<'a> From<&&'a [u8]> for CatalogParam<'a> {
    fn from(value: &&'a [u8]) -> Self {
        Self::Blob(value)
    }
}
impl<'a> From<&&'a Vec<u8>> for CatalogParam<'a> {
    fn from(value: &&'a Vec<u8>) -> Self {
        Self::Blob(value)
    }
}
impl<'a, const N: usize> From<&'a [u8; N]> for CatalogParam<'a> {
    fn from(value: &'a [u8; N]) -> Self {
        Self::Blob(value.as_slice())
    }
}
impl<'a, const N: usize> From<&&'a [u8; N]> for CatalogParam<'a> {
    fn from(value: &&'a [u8; N]) -> Self {
        Self::Blob(value.as_slice())
    }
}
impl<'a> From<&CatalogParam<'a>> for CatalogParam<'a> {
    fn from(value: &CatalogParam<'a>) -> Self {
        *value
    }
}
macro_rules! borrowed_option_param {
    ($($t:ty),*) => {
        $(impl<'a> From<&'a Option<$t>> for CatalogParam<'a> {
            fn from(value: &'a Option<$t>) -> Self {
                value.as_ref().map(Self::from).unwrap_or(Self::Null)
            }
        })*
    };
}
borrowed_option_param!(i64, i32, u32, f64, bool, String, Vec<u8>);
impl<'a> From<&'a Option<&'a str>> for CatalogParam<'a> {
    fn from(value: &'a Option<&'a str>) -> Self {
        value.map(Self::Text).unwrap_or(Self::Null)
    }
}
impl<'a> From<&'a Option<&'a [u8]>> for CatalogParam<'a> {
    fn from(value: &'a Option<&'a [u8]>) -> Self {
        value.map(Self::Blob).unwrap_or(Self::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_params_accepts_checked_explicit_optional_and_blob_values() {
        let checked = CatalogParam::try_from(42u64).unwrap();
        let present = Some("value".to_owned());
        let absent: Option<i64> = None;
        let bytes: &[u8] = b"abc";
        let vec_buf = vec![1u8, 2, 3];
        let fixed = [4u8, 5];
        let params = crate::catalog_params! {
            ":checked": checked,
            ":null": CatalogParam::Null,
            ":present": present,
            ":absent": absent,
            ":bytes": bytes,
            ":vec_owned": vec_buf,
            ":vec_ref": &vec_buf,
            ":fixed": fixed,
            ":fixed_ref": &fixed,
            ":lit": b"xy",
        };
        assert_eq!(
            params,
            &[
                (":checked", CatalogParam::Integer(42)),
                (":null", CatalogParam::Null),
                (":present", CatalogParam::Text("value")),
                (":absent", CatalogParam::Null),
                (":bytes", CatalogParam::Blob(b"abc")),
                (":vec_owned", CatalogParam::Blob(&[1, 2, 3])),
                (":vec_ref", CatalogParam::Blob(&[1, 2, 3])),
                (":fixed", CatalogParam::Blob(&[4, 5])),
                (":fixed_ref", CatalogParam::Blob(&[4, 5])),
                (":lit", CatalogParam::Blob(b"xy")),
            ]
        );
    }

    #[test]
    fn unsigned_bindings_reject_overflow() {
        assert!(matches!(
            CatalogParam::try_from(u64::MAX),
            Err(CatalogRowError::Binding(_))
        ));
        if usize::BITS == 64 {
            assert!(matches!(
                CatalogParam::try_from(usize::MAX),
                Err(CatalogRowError::Binding(_))
            ));
        }
        assert_eq!(
            CatalogParam::try_from(i64::MAX as u64).unwrap(),
            CatalogParam::Integer(i64::MAX)
        );
    }

    #[test]
    fn owned_columns_retain_conversion_context() {
        let rows = OwnedCatalogRows {
            columns: vec!["answer".into()],
            rows: vec![vec![CatalogValue::Integer(42)]],
        };
        let row = rows.iter().next().unwrap();
        assert!(matches!(
            row.get::<_, i64>(1),
            Err(CatalogRowError::InvalidColumnIndex(1))
        ));
        assert!(
            matches!(row.get::<_, i64>("missing"), Err(CatalogRowError::InvalidColumnName(name)) if name == "missing")
        );
        assert!(
            matches!(row.get::<_, String>("answer"), Err(CatalogRowError::Conversion { index: 0, name: Some(name), storage_class: CatalogValueType::Integer, source }) if name == "answer" && source.downcast_ref::<CatalogValueError>().is_some())
        );
        assert_eq!(row.get::<_, i64>("answer").unwrap(), 42);
    }

    #[test]
    fn scalar_conversions_round_trip() {
        let integer = CatalogValue::Integer(42);
        assert_eq!(i64::from_catalog_value(&integer).unwrap(), 42);
        assert_eq!(u64::from_catalog_value(&integer).unwrap(), 42);
        assert_eq!(u32::from_catalog_value(&integer).unwrap(), 42);
        assert_eq!(usize::from_catalog_value(&integer).unwrap(), 42);
        assert_eq!(i32::from_catalog_value(&integer).unwrap(), 42);
        assert_eq!(f64::from_catalog_value(&integer).unwrap(), 42.0);
        assert!(bool::from_catalog_value(&integer).unwrap());
        assert_eq!(
            f64::from_catalog_value(&CatalogValue::Real(1.5)).unwrap(),
            1.5
        );
        assert_eq!(
            String::from_catalog_value(&CatalogValue::Text("text".into())).unwrap(),
            "text"
        );
        assert_eq!(
            Vec::<u8>::from_catalog_value(&CatalogValue::Blob(vec![1, 2])).unwrap(),
            vec![1, 2]
        );
        assert_eq!(
            Option::<i64>::from_catalog_value(&CatalogValue::Null).unwrap(),
            None
        );
        assert_eq!(
            Option::<i64>::from_catalog_value(&integer).unwrap(),
            Some(42)
        );
        assert_eq!(CatalogValue::from_catalog_value(&integer).unwrap(), integer);
        assert!(u64::from_catalog_value(&CatalogValue::Integer(-1)).is_err());
        assert!(u32::from_catalog_value(&CatalogValue::Integer(i64::MAX)).is_err());
    }
}
