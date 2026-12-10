//! Domain-separated SHA-256 identities for loaded policy meaning.

use std::fmt;
use std::str::FromStr;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::canonical_loaded;
#[cfg(test)]
use super::definition::MatchSetManifestHash;
use super::definition::{PolicyDefinition, Sha256ValueError, TaintCatalogHash, parse_lower_sha256};
#[cfg(test)]
use super::resolved::ResolvedEndpointDependencyExt;
use super::resolved::{
    EndpointDefinitionSchemaResolution, LoadedModelError, PolicyPrecedenceManifest,
    ResolvedCatalogIdentity, ResolvedEndpointDependency, ResolvedEndpointIdentity,
    ResolvedEndpointModel, ResolvedMatchDirectoryManifest, ResolvedPolicySelector,
    ResolvedTaintPolicySpec, ResolvedTypestatePolicySpec,
};

const POLICY_SOURCE_DOMAIN: &[u8] = b"bifrost-policy-source/v1";
const SELECTOR_SEMANTIC_DOMAIN: &[u8] = b"bifrost-policy-selector/v1";
const ENDPOINT_SEMANTIC_DOMAIN: &[u8] = b"bifrost-policy-endpoint/v1";
const ENDPOINT_ANALYSIS_DOMAIN: &[u8] = b"bifrost-policy-endpoint-analysis/v1";
const POLICY_SEMANTIC_DOMAIN: &[u8] = b"bifrost-policy-semantic/v1";
const CATALOG_SEMANTIC_DOMAIN: &[u8] = b"bifrost-policy-catalog/v1";
const ENDPOINT_SET_DOMAIN: &[u8] = b"bifrost-policy-endpoint-set/v1";
const TYPESTATE_AUTHORING_DOMAIN: &[u8] = b"bifrost-policy-typestate-authoring/v1";

macro_rules! define_sha256_identity {
    ($name:ident) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 32]);

        impl $name {
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            pub fn from_lower_hex(value: &str) -> Result<Self, Sha256ValueError> {
                parse_lower_sha256(value).map(Self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                for byte in self.0 {
                    write!(formatter, "{byte:02x}")?;
                }
                Ok(())
            }
        }

        impl FromStr for $name {
            type Err = Sha256ValueError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::from_lower_hex(value)
            }
        }

        /// The inverse of the `Display` rendering every wire spelling of this
        /// identity uses, so a stored evaluation product that names one is
        /// read back as the same identity or as a load error.
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                let wire = String::deserialize(deserializer)?;
                Self::from_lower_hex(&wire).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_sha256_identity!(PolicySourceHash);
define_sha256_identity!(ResolvedSelectorSemanticHash);
pub use brokk_bifrost_policy_api::EndpointAnalysisProjectionHash;
pub use brokk_bifrost_policy_api::EndpointSemanticHash;
pub use brokk_bifrost_policy_api::EndpointSetSemanticHash;
pub use brokk_bifrost_policy_api::TypestateAuthoringProjectionHash;

pub use brokk_bifrost_policy_api::PolicySemanticHash;

pub(crate) trait PolicySemanticHashExt {
    fn from_authored_catalog_policy(document: &super::definition::RqlpDocument) -> Self;
    #[allow(clippy::too_many_arguments)]
    fn from_resolved_policy(
        definition: &PolicyDefinition,
        analysis: ResolvedPolicyAnalysisRef<'_>,
        selectors: &[ResolvedPolicySelector],
        catalogs: &[ResolvedCatalogIdentity],
        endpoints: &[ResolvedEndpointDependency],
        match_manifests: &[ResolvedMatchDirectoryManifest],
        endpoint_set_dependencies: &[super::resolved::ResolvedEndpointSetDependency],
        precedence: &PolicyPrecedenceManifest,
        without_flow: Option<&ResolvedTaintPolicySpec>,
    ) -> Result<Self, LoadedModelError>
    where
        Self: Sized;
}

impl PolicySemanticHashExt for PolicySemanticHash {
    fn from_authored_catalog_policy(document: &super::definition::RqlpDocument) -> Self {
        Self::from_bytes(hash_canonical_value(
            b"bifrost.policy.catalog-authored.v1",
            &document.to_normalized_authored_json(),
        ))
    }

    /// Constructed only as part of [`super::resolved::LoadedPolicy`] validation.
    #[allow(clippy::too_many_arguments)]
    fn from_resolved_policy(
        definition: &PolicyDefinition,
        analysis: ResolvedPolicyAnalysisRef<'_>,
        selectors: &[ResolvedPolicySelector],
        catalogs: &[ResolvedCatalogIdentity],
        endpoints: &[ResolvedEndpointDependency],
        match_manifests: &[ResolvedMatchDirectoryManifest],
        endpoint_set_dependencies: &[super::resolved::ResolvedEndpointSetDependency],
        precedence: &PolicyPrecedenceManifest,
        without_flow: Option<&ResolvedTaintPolicySpec>,
    ) -> Result<Self, LoadedModelError> {
        let value = canonical_loaded::resolved_policy_to_json(
            definition,
            analysis,
            selectors,
            catalogs,
            endpoints,
            match_manifests,
            endpoint_set_dependencies,
            precedence,
            without_flow,
        )?;
        Ok(Self::from_bytes(hash_canonical_value(
            POLICY_SEMANTIC_DOMAIN,
            &value,
        )))
    }
}

impl PolicySourceHash {
    /// Hash exact source bytes. Comments, whitespace, and version-pin spelling
    /// are intentionally source identity.
    pub fn from_source_bytes(source: &[u8]) -> Self {
        Self(hash_fields(POLICY_SOURCE_DOMAIN, [source]))
    }
}

impl ResolvedSelectorSemanticHash {
    pub(crate) fn from_query(
        schema_version: u32,
        query: &brokk_bifrost_rql_api::query::CodeQuery,
    ) -> Self {
        let value = json!({
            "schema_version": schema_version,
            "query": query.to_canonical_query_plan_json(),
        });
        Self(hash_canonical_value(SELECTOR_SEMANTIC_DOMAIN, &value))
    }
}

pub(crate) trait EndpointSemanticHashExt {
    fn from_loaded_endpoint(
        definition: &super::definition::MatchEndpointDefinition,
        selector: &ResolvedPolicySelector,
    ) -> Result<Self, LoadedModelError>
    where
        Self: Sized;
    fn from_composed_endpoint(
        identity: &ResolvedEndpointIdentity,
        definition_schema: &EndpointDefinitionSchemaResolution,
        selector: &ResolvedPolicySelector,
        model: &ResolvedEndpointModel,
    ) -> Self;
}

impl EndpointSemanticHashExt for EndpointSemanticHash {
    fn from_loaded_endpoint(
        definition: &super::definition::MatchEndpointDefinition,
        selector: &ResolvedPolicySelector,
    ) -> Result<Self, LoadedModelError> {
        let value = canonical_loaded::loaded_endpoint_semantic_to_json(definition, selector)?;
        Ok(Self::from_bytes(hash_canonical_value(
            ENDPOINT_SEMANTIC_DOMAIN,
            &value,
        )))
    }

    fn from_composed_endpoint(
        identity: &ResolvedEndpointIdentity,
        definition_schema: &EndpointDefinitionSchemaResolution,
        selector: &ResolvedPolicySelector,
        model: &ResolvedEndpointModel,
    ) -> Self {
        let value = canonical_loaded::composed_endpoint_semantic_to_json(
            identity,
            definition_schema,
            selector,
            model,
        );
        Self::from_bytes(hash_canonical_value(ENDPOINT_SEMANTIC_DOMAIN, &value))
    }
}

pub(crate) trait EndpointAnalysisProjectionHashExt {
    fn from_loaded_endpoint(
        definition: &super::definition::MatchEndpointDefinition,
        selector: &ResolvedPolicySelector,
    ) -> Result<Self, LoadedModelError>
    where
        Self: Sized;
    fn from_composed_endpoint(
        definition_schema: &EndpointDefinitionSchemaResolution,
        selector: &ResolvedPolicySelector,
        model: &ResolvedEndpointModel,
    ) -> Self;
}

impl EndpointAnalysisProjectionHashExt for EndpointAnalysisProjectionHash {
    fn from_loaded_endpoint(
        definition: &super::definition::MatchEndpointDefinition,
        selector: &ResolvedPolicySelector,
    ) -> Result<Self, LoadedModelError> {
        let value =
            canonical_loaded::loaded_endpoint_analysis_projection_to_json(definition, selector)?;
        Ok(Self::from_bytes(hash_canonical_value(
            ENDPOINT_ANALYSIS_DOMAIN,
            &value,
        )))
    }

    fn from_composed_endpoint(
        definition_schema: &EndpointDefinitionSchemaResolution,
        selector: &ResolvedPolicySelector,
        model: &ResolvedEndpointModel,
    ) -> Self {
        let value = canonical_loaded::composed_endpoint_analysis_projection_to_json(
            definition_schema,
            selector,
            model,
        );
        Self::from_bytes(hash_canonical_value(ENDPOINT_ANALYSIS_DOMAIN, &value))
    }
}

pub(crate) trait TypestateAuthoringProjectionHashExt {
    fn from_spec(spec: &ResolvedTypestatePolicySpec) -> Result<Self, LoadedModelError>
    where
        Self: Sized;
}

impl TypestateAuthoringProjectionHashExt for TypestateAuthoringProjectionHash {
    fn from_spec(spec: &ResolvedTypestatePolicySpec) -> Result<Self, LoadedModelError> {
        let value = canonical_loaded::resolved_typestate_to_json(spec)?;
        Ok(Self::from_bytes(hash_canonical_value(
            TYPESTATE_AUTHORING_DOMAIN,
            &value,
        )))
    }
}

pub(crate) trait TaintCatalogHashExt {
    /// Hash canonical typed catalog JSON, never the registration byte layout.
    fn from_canonical_catalog_value(value: &Value) -> Self;
}

impl TaintCatalogHashExt for TaintCatalogHash {
    fn from_canonical_catalog_value(value: &Value) -> Self {
        Self::from_bytes(hash_canonical_value(CATALOG_SEMANTIC_DOMAIN, value))
    }
}

pub(crate) trait EndpointSetSemanticHashExt {
    fn from_canonical_value(value: &Value) -> Self;
}
impl EndpointSetSemanticHashExt for EndpointSetSemanticHash {
    fn from_canonical_value(value: &Value) -> Self {
        Self::from_bytes(hash_canonical_value(ENDPOINT_SET_DOMAIN, value))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ResolvedPolicyAnalysisRef<'a> {
    Match,
    Taint {
        spec: &'a ResolvedTaintPolicySpec,
    },
    Typestate {
        spec: &'a ResolvedTypestatePolicySpec,
    },
    Assertion,
}

/// SHA-256 over a domain plus an ordered sequence of independently
/// length-prefixed fields. No caller can introduce delimiter ambiguity.
fn hash_fields<'a>(domain: &[u8], fields: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    update_length_prefixed(&mut hasher, domain);
    for field in fields {
        update_length_prefixed(&mut hasher, field);
    }
    hasher.finalize().into()
}

fn hash_canonical_value(domain: &[u8], value: &impl serde::Serialize) -> [u8; 32] {
    let bytes = serde_json_canonicalizer::to_vec(value)
        .expect("validated policy values have a canonical JSON encoding");
    hash_fields(domain, [bytes.as_slice()])
}

pub(crate) use brokk_bifrost_analysis::analyzer::canonical_hash::write_length_prefixed as update_length_prefixed;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::load_match_policy;
    use crate::{
        CategoryPredicate, EndpointDefinitionSchemaResolution, EndpointOrigin, EndpointRole,
        LoadedEndpoint, MatchEndpointDefinition, PolicyDependencyPath, PolicyEndpointBinding,
        PolicyPrecedenceManifest, PolicySelector, PolicySelectorPath, PolicySourceIdentity,
        ResolvedEndpointDependency, ResolvedEndpointIdentity, ResolvedEndpointManifestEntry,
        ResolvedEndpointModel, ResolvedEndpointSelectorSchemas, ResolvedMatchDirectoryManifest,
        ResolvedPolicySelector, RqlpDocument, SelectorOrigin, parse_rqlp_source,
    };
    use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn hash_domains_are_distinct_for_equal_bytes() {
        let bytes = b"same bytes";
        let source = PolicySourceHash::from_source_bytes(bytes);
        let endpoint = EndpointSemanticHash::from_bytes(hash_fields(
            ENDPOINT_SEMANTIC_DOMAIN,
            [bytes.as_slice()],
        ));
        let projection = EndpointAnalysisProjectionHash::from_bytes(hash_fields(
            ENDPOINT_ANALYSIS_DOMAIN,
            [bytes.as_slice()],
        ));

        assert_ne!(source.as_bytes(), endpoint.as_bytes());
        assert_ne!(endpoint.as_bytes(), projection.as_bytes());
    }

    #[test]
    #[hardwon("01f6d9bccf74: embedding features changed policy semantic hashes")]
    fn canonical_value_hash_ignores_object_insertion_order() {
        use serde::ser::SerializeMap;

        struct OrderedEntries<'a>(&'a [(&'a str, u32)]);

        impl serde::Serialize for OrderedEntries<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut map = serializer.serialize_map(Some(self.0.len()))?;
                for (key, value) in self.0 {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }

        let ascending = OrderedEntries(&[("alpha", 1), ("omega", 2)]);
        let descending = OrderedEntries(&[("omega", 2), ("alpha", 1)]);
        assert_ne!(
            serde_json::to_vec(&ascending).unwrap(),
            serde_json::to_vec(&descending).unwrap(),
            "the regression must exercise distinct object-key orders"
        );

        assert_eq!(
            hash_canonical_value(POLICY_SEMANTIC_DOMAIN, &ascending),
            hash_canonical_value(POLICY_SEMANTIC_DOMAIN, &descending)
        );
    }

    #[test]
    fn endpoint_set_hash_is_domain_separated() {
        let value = json!({"entries": []});
        let endpoint_set = EndpointSetSemanticHash::from_canonical_value(&value);
        let policy = hash_canonical_value(POLICY_SEMANTIC_DOMAIN, &value);
        assert_ne!(endpoint_set.as_bytes(), &policy);
    }

    #[test]
    fn source_layout_and_version_origin_do_not_change_loaded_policy_semantics() {
        let implicit_source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/policies/dynamic-eval.rqlp"
        ));
        let commented_source = implicit_source.replacen(
            "(policy",
            "(policy\n  ; an origin-only comment and different layout",
            1,
        );
        let implicit = load_match_policy(implicit_source);
        // Origin-only difference: the explicit pin must name the version the
        // omitted document infers, not the newest supported version.
        let explicit_source = implicit_source.replacen(
            "(policy",
            &format!(
                "(policy\n  :schema-version {}",
                implicit.schema_resolution().version
            ),
            1,
        );

        let commented = load_match_policy(&commented_source);
        let explicit = load_match_policy(&explicit_source);

        assert_ne!(implicit.source_hash(), commented.source_hash());
        assert_ne!(implicit.source_hash(), explicit.source_hash());
        assert_eq!(implicit.semantic_hash(), commented.semantic_hash());
        assert_eq!(implicit.semantic_hash(), explicit.semantic_hash());
    }

    #[test]
    fn barrier_option_preserves_existing_canonical_bytes_and_hashes() {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/policies/dynamic-eval.rqlp"
        ));
        let disabled = source.replacen(":type match", ":type match :barrier-out-at-sinks false", 1);
        let enabled = source.replacen(":type match", ":type match :barrier-out-at-sinks true", 1);
        let [absent, disabled, enabled] =
            [source, disabled.as_str(), enabled.as_str()].map(|source| {
                let parsed =
                    parse_rqlp_source(source, PolicySourceIdentity::new("test:barrier-identity"))
                        .expect("barrier policy parses");
                let loaded = load_match_policy(source);
                [
                    (
                        parsed.document().to_normalized_authored_json(),
                        PolicySemanticHash::from_authored_catalog_policy(parsed.document()),
                    ),
                    (
                        canonical_loaded::loaded_policy_to_json(&loaded)
                            .expect("loaded barrier policy projects"),
                        loaded.semantic_hash(),
                    ),
                ]
            });
        for (index, domain) in [
            b"bifrost.policy.catalog-authored.v1".as_slice(),
            POLICY_SEMANTIC_DOMAIN,
        ]
        .into_iter()
        .enumerate()
        {
            let (absent_value, absent_hash) = &absent[index];
            let (disabled_value, disabled_hash) = &disabled[index];
            let (enabled_value, enabled_hash) = &enabled[index];
            // Before the option existed, match analysis had exactly these
            // two fields. Neither default spelling may add a serialized key.
            let mut legacy = absent_value.clone();
            legacy["analysis"] = json!({
                "type": "match",
                "selector": absent_value["analysis"]["selector"].clone(),
            });
            let legacy_bytes = serde_json_canonicalizer::to_vec(&legacy).unwrap();
            assert_eq!(
                serde_json_canonicalizer::to_vec(absent_value).unwrap(),
                legacy_bytes
            );
            assert_eq!(
                serde_json_canonicalizer::to_vec(disabled_value).unwrap(),
                legacy_bytes
            );
            assert_eq!(
                *absent_hash,
                PolicySemanticHash::from_bytes(hash_canonical_value(domain, &legacy))
            );
            assert_eq!(absent_hash, disabled_hash);
            assert_ne!(enabled_hash, absent_hash);
            assert_eq!(enabled_value["analysis"]["barrier_out_at_sinks"], true);
            assert_ne!(
                serde_json_canonicalizer::to_vec(enabled_value).unwrap(),
                legacy_bytes
            );
        }
    }

    #[test]
    fn endpoint_display_changes_only_the_full_semantic_hash() {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/policies/endpoints/http-request-parameter.rqlp"
        ));
        let renamed = source.replace("User-controlled I/O", "External request input");

        let original = load_endpoint(source);
        let renamed = load_endpoint(&renamed);

        assert_ne!(original.semantic_hash(), renamed.semantic_hash());
        assert_eq!(
            original.analysis_projection_hash(),
            renamed.analysis_projection_hash()
        );
    }

    #[test]
    fn selected_dependency_content_changes_policy_hash() {
        let policy = load_match_policy(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/policies/dynamic-eval.rqlp"
        )));
        let selector = policy.resolved_selectors()[0].clone();
        let dependency_a = dependency_with_revision(1, selector.clone());
        let dependency_b = dependency_with_revision(2, selector.clone());

        let hash_a = PolicySemanticHash::from_resolved_policy(
            policy.definition(),
            ResolvedPolicyAnalysisRef::Match,
            std::slice::from_ref(&selector),
            &[],
            &[dependency_a],
            &[],
            &[],
            &PolicyPrecedenceManifest::default(),
            None,
        )
        .unwrap();
        let hash_b = PolicySemanticHash::from_resolved_policy(
            policy.definition(),
            ResolvedPolicyAnalysisRef::Match,
            std::slice::from_ref(&selector),
            &[],
            &[dependency_b],
            &[],
            &[],
            &PolicyPrecedenceManifest::default(),
            None,
        )
        .unwrap();

        assert_ne!(hash_a, hash_b);
    }

    #[test]
    fn overlapping_manifest_origins_are_semantically_idempotent() {
        let policy = load_match_policy(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/policies/dynamic-eval.rqlp"
        )));
        let categories = CategoryPredicate::Any {
            categories: vec!["input.user-controlled".parse().unwrap()],
        };
        let first = ResolvedMatchDirectoryManifest::try_new(
            PolicyDependencyPath::new("/dependencies/match-directories/first").unwrap(),
            WorkspaceRelativePath::new("policies/first").unwrap(),
            crate::DirectoryScope::Recursive,
            Some(EndpointRole::Source),
            categories.clone(),
            Vec::new(),
        )
        .unwrap();
        let second = ResolvedMatchDirectoryManifest::try_new(
            PolicyDependencyPath::new("/dependencies/match-directories/second").unwrap(),
            WorkspaceRelativePath::new("policies/second").unwrap(),
            crate::DirectoryScope::Recursive,
            Some(EndpointRole::Source),
            categories,
            Vec::new(),
        )
        .unwrap();
        assert_eq!(first.semantic_hash(), second.semantic_hash());

        let one = PolicySemanticHash::from_resolved_policy(
            policy.definition(),
            ResolvedPolicyAnalysisRef::Match,
            policy.resolved_selectors(),
            &[],
            &[],
            std::slice::from_ref(&first),
            &[],
            &PolicyPrecedenceManifest::default(),
            None,
        )
        .unwrap();
        let overlapping = PolicySemanticHash::from_resolved_policy(
            policy.definition(),
            ResolvedPolicyAnalysisRef::Match,
            policy.resolved_selectors(),
            &[],
            &[],
            &[first, second],
            &[],
            &PolicyPrecedenceManifest::default(),
            None,
        )
        .unwrap();

        assert_eq!(one, overlapping);
    }

    #[test]
    #[hardwon("#15556: the API migration must preserve canonical match-set identities")]
    fn match_set_hash_excludes_richer_manifest_provenance() {
        let identity = ResolvedEndpointIdentity::MatchEndpoint {
            endpoint_id: "example-source".parse().unwrap(),
        };
        let semantic_hash = EndpointSemanticHash::from_bytes([7; 32]);
        let first = ResolvedEndpointManifestEntry {
            identity: identity.clone(),
            definition_schema: EndpointDefinitionSchemaResolution::PolicyDocument {
                resolution: brokk_bifrost_analysis::schema_version::SchemaVersionResolution {
                    version: 1,
                    origin: brokk_bifrost_analysis::schema_version::SchemaVersionOrigin::Explicit,
                },
            },
            selector_schemas: ResolvedEndpointSelectorSchemas::Query(
                brokk_bifrost_analysis::schema_version::SchemaVersionResolution {
                    version: 2,
                    origin: brokk_bifrost_analysis::schema_version::SchemaVersionOrigin::Explicit,
                },
            ),
            semantic_hash,
            analysis_projection_hash: EndpointAnalysisProjectionHash::from_bytes([1; 32]),
        };
        let second = ResolvedEndpointManifestEntry {
            identity,
            definition_schema: EndpointDefinitionSchemaResolution::CatalogDocument {
                schema_version: 99,
            },
            selector_schemas: ResolvedEndpointSelectorSchemas::Query(
                brokk_bifrost_analysis::schema_version::SchemaVersionResolution {
                    version: 77,
                    origin: brokk_bifrost_analysis::schema_version::SchemaVersionOrigin::ImplicitCompatible,
                },
            ),
            semantic_hash,
            analysis_projection_hash: EndpointAnalysisProjectionHash::from_bytes([2; 32]),
        };
        let categories = CategoryPredicate::Any {
            categories: vec!["input.user-controlled".parse().unwrap()],
        };

        let first_hash = MatchSetManifestHash::from_resolved_selection(
            crate::DirectoryScope::Recursive,
            Some(EndpointRole::Source),
            &categories,
            &[first],
        );
        let second_hash = MatchSetManifestHash::from_resolved_selection(
            crate::DirectoryScope::Recursive,
            Some(EndpointRole::Source),
            &categories,
            &[second],
        );
        assert_eq!(first_hash, second_hash);
        assert_eq!(
            first_hash.to_string(),
            "beceaf4dcbd2679d365330766f465319c5c98db0035fbd8b9f72319f00503f26"
        );
    }

    fn load_endpoint(source: &str) -> LoadedEndpoint {
        let identity = PolicySourceIdentity::new("endpoint.rqlp");
        let parsed = parse_rqlp_source(source, identity.clone()).unwrap();
        let schema_resolution = parsed.schema_resolution();
        let RqlpDocument::Endpoint { definition } = parsed.into_document() else {
            panic!("fixture must be an endpoint");
        };
        let definition: MatchEndpointDefinition = *definition;
        let PolicySelector::Inline { schema, query, .. } = &definition.selector else {
            panic!("fixture selector must be inline");
        };
        let selector = ResolvedPolicySelector::try_new(
            PolicySelectorPath::new("/endpoint/selector").unwrap(),
            *schema,
            query.clone(),
            SelectorOrigin::Document {
                source: identity.clone(),
            },
        )
        .unwrap();
        LoadedEndpoint::try_new(
            definition,
            identity,
            source.as_bytes(),
            schema_resolution,
            selector,
        )
        .unwrap()
    }

    fn dependency_with_revision(
        revision: u32,
        selector: ResolvedPolicySelector,
    ) -> ResolvedEndpointDependency {
        let definition_schema = EndpointDefinitionSchemaResolution::PolicyDocument {
            resolution: brokk_bifrost_analysis::schema_version::SchemaVersionResolution {
                version: 1,
                origin: brokk_bifrost_analysis::schema_version::SchemaVersionOrigin::Explicit,
            },
        };
        let model = ResolvedEndpointModel::new(
            EndpointRole::Source,
            format!("Example revision {revision}"),
            Vec::new(),
            PolicyEndpointBinding::ReturnValue { path: None },
            None,
            Vec::new(),
        );
        ResolvedEndpointDependency::from_composed_model(
            ResolvedEndpointIdentity::Local {
                policy_id: "bifrost.security.dynamic-eval".parse().unwrap(),
                entry_id: "example".parse().unwrap(),
            },
            definition_schema,
            &selector,
            model,
            vec![EndpointOrigin::PolicyLocal {
                path: PolicyDependencyPath::new("/dependencies/example").unwrap(),
            }],
        )
        .unwrap()
    }

    #[test]
    fn source_hash_covers_comments_and_layout() {
        let compact = PolicySourceHash::from_source_bytes(b"(policy :id \"x\")");
        let commented = PolicySourceHash::from_source_bytes(b"(policy\n  ; note\n  :id \"x\")");
        assert_ne!(compact, commented);
    }
}

#[cfg(test)]
mod callable_name_tests {
    use super::ResolvedSelectorSemanticHash;
    use brokk_bifrost_rql::structural::CodeQuery;

    #[test]
    fn resolved_callable_name_changes_selector_semantic_hash() {
        let hash = |name: Option<&str>| {
            let mut identity = serde_json::json!({"workspace_declaration": "same-target"});
            if let Some(name) = name {
                identity["callable_name"] = name.into();
            }
            let query = CodeQuery::from_sexp("(resolved-call :resolves-to \"Widget.create\" :proof exact (call-bindings (call-shape (call))))").unwrap();
            let mut json = query.to_canonical_json();
            json["steps"].as_array_mut().unwrap().last_mut().unwrap()["resolves_to"] = identity;
            let query = CodeQuery::from_json(&json).unwrap();
            ResolvedSelectorSemanticHash::from_query(1, &query)
        };
        let absent = hash(None);
        let create = hash(Some("create"));
        let other = hash(Some("other"));
        assert_ne!(absent, create);
        assert_ne!(absent, other);
        assert_ne!(create, other);
    }
}
