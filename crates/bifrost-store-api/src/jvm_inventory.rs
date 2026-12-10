//! Storage-neutral JVM inventory coordinates.

/// One callable coordinate borrowed from the inventory snapshot cursor.
pub struct JvmInventoryMemberRow<'a> {
    pub provider: &'a str,
    pub owner: &'a str,
    pub ordinal: u32,
    pub name: &'a str,
    pub is_static: bool,
    pub parameters_json: &'a str,
}

/// Authored records selected from the request's pinned catalog membership.
pub struct JvmCatalogProjectionRecords {
    pub types: Vec<String>,
    pub members: Vec<String>,
}
