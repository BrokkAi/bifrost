//! Named incompleteness labels that the resolution engine reads and the
//! store's selected context producers write.

/// Registered native incompleteness label; readers share this value.
pub const GO_IMPORT_INCOMPLETE: &str = "go-import-incomplete";
/// A source-less package has no selected declaration provider for this member.
pub const GO_EXTERNAL_MEMBER_UNPROVIDED: &str = "go-external-member-unprovided";

/// Kind of the scoped gap that keeps an ambiguous name open (JLS 6.5.2) while a
/// static import of an unenumerated owner might supply a field of that name.
/// Never discharge it. The uncertainty concerns classifying the qualifier NAME
/// as a variable or a type, so an exact member proof on the type does not moot
/// it, unlike the owner-uncertainty kinds (OwnerInventoryOpen,
/// jvm-model-declared-type, ...) that such a proof does moot (#13632).
pub const JVM_IMPORT_MEMBER_ROUTE_OPEN_OBSCURING: &str = "jvm-static-import-field-open";
