//! Model declaration classification shared by selected JVM store queries.

impl crate::analyzer::store::resolution_operation::SelectedModelAuthority
    for crate::analyzer::semantic_model::SemanticModelOverlay
{
    fn rust_deref_type_named(
        &self,
        name: &str,
    ) -> Option<std::sync::Arc<super::SemanticModelSymbol>> {
        self.symbols_named_in_family(name, "rust", super::SemanticModelNamespace::TypeOrModule)
            .unique()
    }
    fn rust_deref_type_id(&self, id: &str) -> Option<std::sync::Arc<super::SemanticModelSymbol>> {
        self.symbols_with_id_in_family(id, "rust").unique()
    }
    fn rust_deref_members(
        &self,
        owner_id: &str,
    ) -> Option<Vec<std::sync::Arc<super::SemanticModelSymbol>>> {
        rust_deref_members_from_inventory(self.members_of_in_family(owner_id, "rust"))
    }
    fn python_runtime_bases(
        &self,
        qualified_name: &str,
        symbol_id: &str,
        cancellation: &crate::CancellationToken,
    ) -> crate::analyzer::store::resolution_operation::ModelRuntimeBases {
        use crate::analyzer::semantic::type_flow::{ClassIdentity, ExternalClassCache};
        use crate::analyzer::semantic_model::python_runtime_bases::{
            MAX_PYTHON_HIERARCHY_VISITS, PythonRuntimeClaimBudget, runtime_bases,
        };
        use crate::analyzer::semantic_model::{ActiveSemanticModelShard, TypeFact};
        use crate::analyzer::store::resolution_operation::ModelRuntimeBases;
        use crate::analyzer::usages::python_class_hierarchy::{
            PythonAncestryBasis, PythonHierarchyReason,
        };
        use crate::hash::HashMap;

        struct Budget<'a> {
            cancellation: &'a crate::CancellationToken,
            visits: usize,
            retained: HashMap<(*const ActiveSemanticModelShard, *const TypeFact), usize>,
        }
        impl PythonRuntimeClaimBudget for Budget<'_> {
            fn cancellation(&self) -> Option<&crate::CancellationToken> {
                Some(self.cancellation)
            }
            fn charge(&mut self, visits: usize, work: usize) -> Result<(), PythonHierarchyReason> {
                if self.cancellation.is_cancelled() {
                    return Err(PythonHierarchyReason::Cancelled);
                }
                self.visits = self.visits.saturating_add(visits.max(work));
                if self.visits > MAX_PYTHON_HIERARCHY_VISITS {
                    return Err(PythonHierarchyReason::VisitLimit);
                }
                Ok(())
            }
            fn claim_index(
                &self,
                key: (*const ActiveSemanticModelShard, *const TypeFact),
            ) -> Option<usize> {
                self.retained.get(&key).copied()
            }
            fn mark_claim(
                &mut self,
                key: (*const ActiveSemanticModelShard, *const TypeFact),
                index: usize,
            ) {
                self.retained.insert(key, index);
            }
        }
        if cancellation.is_cancelled() {
            return ModelRuntimeBases::Cancelled;
        }
        let Some(active) = self.active_models.as_ref() else {
            return ModelRuntimeBases::Unproven;
        };
        let identity = ClassIdentity::External {
            qualified_name: qualified_name.into(),
            symbol_id: symbol_id.into(),
        };
        let mut budget = Budget {
            cancellation,
            visits: 0,
            retained: HashMap::default(),
        };
        let result = runtime_bases(
            active,
            Some(self),
            &identity,
            &mut PythonAncestryBasis::default(),
            &mut ExternalClassCache::default(),
            &mut budget,
        );
        if cancellation.is_cancelled() {
            return ModelRuntimeBases::Cancelled;
        }
        match result {
            Ok(bases) => ModelRuntimeBases::Agreed(
                bases
                    .into_iter()
                    .map(|base| {
                        let ClassIdentity::External { symbol_id, .. } = base else {
                            unreachable!("runtime claim base is external")
                        };
                        super::TypeRef::Declared {
                            id: symbol_id.into(),
                            arguments: Vec::new(),
                            nullable: false,
                        }
                    })
                    .collect(),
            ),
            Err(PythonHierarchyReason::Cancelled) => ModelRuntimeBases::Cancelled,
            Err(_) => ModelRuntimeBases::Unproven,
        }
    }

    fn model_declared_types_named(
        &self,
        language: &str,
        names: &[&str],
    ) -> Result<
        std::sync::Arc<std::collections::HashSet<(String, String)>>,
        super::SemanticModelOverlayBuildError,
    > {
        self.model_declared_types_named(language, names)
    }

    fn active_models(&self) -> Option<std::sync::Arc<super::ResolvedActiveSemanticModels>> {
        self.active_models.clone()
    }

    fn model_selected_groups(
        &self,
        language: &str,
        reference: &super::TypeRef,
        selection: &super::ModelProviderSelection,
        cancellation: &crate::CancellationToken,
    ) -> Result<Vec<Vec<super::SemanticModelSymbol>>, super::SemanticModelOverlayBuildError> {
        self.model_selected_groups(language, reference, selection, cancellation)
    }

    fn model_type_owner(
        &self,
        language: &str,
        nominal: &super::TypeRef,
        selection: &super::ModelProviderSelection,
        cancellation: &crate::CancellationToken,
    ) -> Result<
        super::ModelTypeOwnerAnswer<super::SemanticModelSymbol>,
        super::SemanticModelOverlayBuildError,
    > {
        self.model_type_owner(language, nominal, selection, cancellation)
    }

    fn model_canonical_ref(
        &self,
        contributor: &super::ModelSymbolRef,
        selection: &super::ModelProviderSelection,
        cancellation: &crate::CancellationToken,
    ) -> Result<super::ModelRefMapping, super::SemanticModelOverlayBuildError> {
        self.model_canonical_ref(contributor, selection, cancellation)
    }

    fn model_member_declarations(
        &self,
        owner: &super::ModelSymbolRef,
        selection: &super::ModelProviderSelection,
        cancellation: &crate::CancellationToken,
    ) -> Result<Option<super::ModelOwnerAnswer>, super::SemanticModelOverlayBuildError> {
        self.model_member_declarations(owner, selection, cancellation)
    }

    fn model_callable_results(
        &self,
        callable: &super::ModelSymbolRef,
        selection: &super::ModelProviderSelection,
        cancellation: &crate::CancellationToken,
    ) -> Result<Option<Vec<Option<super::TypeRef>>>, super::SemanticModelOverlayBuildError> {
        self.model_callable_results(callable, selection, cancellation)
    }

    fn modeled_external_package_identity(
        &self,
        language: crate::analyzer::Language,
        import_path: &str,
    ) -> Option<crate::analyzer::languages::ModeledExternalPackageIdentity> {
        crate::analyzer::languages::language_support_for_hook(
            language,
            "modeled_external_package_identity",
        )
        .expect("selected import mount language must have registered support")
        .modeled_external_package_identity(self, import_path)
    }

    fn declares_jvm_type(&self, fqn: &str) -> bool {
        model_declares_external_type(self, fqn)
    }

    fn declared_jvm_owner(
        &self,
        fqn: &str,
    ) -> Option<crate::analyzer::resolution::ExternalOwnerIdentity> {
        model_declared_external_owner(self, fqn)
    }

    fn active_model_set_hash(&self) -> &str {
        self.active_model_set_hash()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum JvmExternalTypeKind {
    Class,
    Interface,
    Enum,
    Annotation,
    Record,
}

/// Whether the reviewed packs in `overlay` declare the external type `fqn`.
#[doc(hidden)]
pub fn model_declares_external_type(
    overlay: &crate::analyzer::semantic_model::SemanticModelOverlay,
    fqn: &str,
) -> bool {
    qualified_model_symbols(overlay, fqn)
        .records
        .iter()
        .any(|symbol| pack_type_kind(symbol.kind).is_some())
}

/// One unambiguous model provider for a declared type, independently of
/// whether that provider has a complete durable owner inventory.
#[doc(hidden)]
pub fn model_declared_external_owner(
    overlay: &crate::analyzer::semantic_model::SemanticModelOverlay,
    fqn: &str,
) -> Option<crate::analyzer::resolution::ExternalOwnerIdentity> {
    // The unselected view folds the JVM owner; a joined authored owner must
    // bind to the representative selected with its contributor provenance.
    let symbols = qualified_model_symbols(overlay, fqn);
    if matches!(
        symbols.disposition,
        super::SemanticModelOverlayDisposition::Open(_)
    ) {
        return None;
    }
    match super::classify_model_type_owner(symbols.records.iter().map(|symbol| &**symbol), |kind| {
        pack_type_kind(kind).is_some()
    }) {
        super::ModelTypeOwnerAnswer::Unique { declaration, .. } => {
            let provider = if declaration.is_authored_joined_owner() {
                let active = overlay.active_models()?;
                let cancellation =
                    crate::analyzer::i_analyzer::current_query_cancellation().unwrap_or_default();
                let reference = super::ModelSymbolRef {
                    symbol_id: declaration.id.clone(),
                    provider: super::ModelProvider::from(&declaration.provenance),
                };
                match overlay.model_canonical_ref(
                    &reference,
                    &active.model_provider_selection(),
                    &cancellation,
                ) {
                    Ok(super::ModelRefMapping::Mapped(representative)) => representative.provider,
                    Ok(other) => {
                        crate::analyzer::i_analyzer::record_current_query_incomplete(
                            crate::analyzer::QueryReadIncomplete::SemanticEvidenceGap(
                                format!("JVM model owner mapping is unresolved: {other:?}").into(),
                            ),
                        );
                        return None;
                    }
                    Err(super::SemanticModelOverlayBuildError::Open(open)) => {
                        let _cause = super::SemanticModelOverlay::record_open_proof(
                            open,
                            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ModelOwnerDeclaration,
                        );
                        return None;
                    }
                    Err(super::SemanticModelOverlayBuildError::Cancelled) => {
                        crate::analyzer::i_analyzer::record_current_query_incomplete(
                            crate::analyzer::QueryReadIncomplete::Cancelled,
                        );
                        return None;
                    }
                    Err(error) => {
                        crate::analyzer::i_analyzer::record_current_query_incomplete(
                            crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                                format!("JVM model owner mapping failed: {error:?}").into(),
                            ),
                        );
                        return None;
                    }
                }
            } else {
                super::ModelProvider::from(&declaration.provenance)
            };
            Some(crate::analyzer::resolution::ExternalOwnerIdentity {
                provider_id:
                    crate::analyzer::store::jvm_external_publication::jvm_external_provider_id(
                        &provider.pack_digest,
                    )
                    .into(),
                owner_fqn: declaration.qualified_name.as_str().into(),
            })
        }
        super::ModelTypeOwnerAnswer::Ambiguous(_)
        | super::ModelTypeOwnerAnswer::Conflict(_)
        | super::ModelTypeOwnerAnswer::Unknown { .. } => None,
    }
}

#[doc(hidden)]
pub fn qualified_model_symbols(
    overlay: &crate::analyzer::semantic_model::SemanticModelOverlay,
    fqn: &str,
) -> super::SemanticModelOverlayMatch<crate::analyzer::semantic_model::SemanticModelSymbol> {
    let mut matched = overlay.symbols_named(fqn);
    matched.records.retain(|symbol| {
        symbol.qualified_name == fqn || symbol.aliases.iter().any(|alias| alias == fqn)
    });
    if !matches!(
        matched.disposition,
        super::SemanticModelOverlayDisposition::Open(_)
    ) {
        matched.disposition = match matched.records.as_slice() {
            [] => super::SemanticModelOverlayDisposition::Empty,
            [symbol] if !symbol.provenance.ambiguous => {
                super::SemanticModelOverlayDisposition::Unique
            }
            _ => super::SemanticModelOverlayDisposition::Conflict,
        };
    }
    matched
}

/// The JVM type shape an overlay symbol kind denotes, or `None` when the
/// symbol is not a type a JVM reference can name.
///
/// The overlay keeps the pack's declared kind, so this is the inverse of the
/// [`semantic_type_kind`] mapping the artifact producers use, narrowed to the
/// kinds that exist on a classpath. Members, macros and namespace scaffolds
/// are not type names; a Kotlin `typealias` is a source-level alias with no
/// class of its own.
#[doc(hidden)]
pub fn pack_type_kind(
    kind: crate::analyzer::semantic_model::SemanticModelSymbolKind,
) -> Option<JvmExternalTypeKind> {
    use crate::analyzer::semantic_model::SemanticModelSymbolKind as Kind;

    match kind {
        Kind::Class | Kind::Struct => Some(JvmExternalTypeKind::Class),
        Kind::Interface | Kind::Trait => Some(JvmExternalTypeKind::Interface),
        Kind::Enum => Some(JvmExternalTypeKind::Enum),
        Kind::Annotation => Some(JvmExternalTypeKind::Annotation),
        Kind::Record => Some(JvmExternalTypeKind::Record),
        Kind::Delegate
        | Kind::Union
        | Kind::Module
        | Kind::TypeAlias
        | Kind::Constructor
        | Kind::Method
        | Kind::Function
        | Kind::Field
        | Kind::Property
        | Kind::Constant
        | Kind::Static
        | Kind::Macro
        | Kind::Event => None,
    }
}

/// An open family cannot certify that the one observed member is unique.
fn rust_deref_members_from_inventory(
    inventory: super::SemanticModelOverlayMatch<super::SemanticModelSymbol>,
) -> Option<Vec<std::sync::Arc<super::SemanticModelSymbol>>> {
    if matches!(
        inventory.disposition,
        super::SemanticModelOverlayDisposition::Open(_)
    ) {
        None
    } else {
        Some(inventory.records)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn rust_deref_members_from_inventory_for_test(
    inventory: super::SemanticModelOverlayMatch<super::SemanticModelSymbol>,
) -> Option<Vec<std::sync::Arc<super::SemanticModelSymbol>>> {
    rust_deref_members_from_inventory(inventory)
}

#[cfg(test)]
mod rust_deref_inventory_tests {
    use super::*;
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7415: an open Deref member inventory cannot certify a unique observed member"
    )]
    fn open_inventory_with_one_complete_deref_member_withholds_certificate_candidates() {
        let mut member = super::super::test_support::class("alloc.String.deref", "rust");
        member.name = "deref".into();
        member.kind = super::super::SemanticModelSymbolKind::Method;
        member.callable_surface_complete = true;
        let member = std::sync::Arc::new(member);
        let open = super::super::SemanticModelOverlayMatch {
            records: vec![member.clone()],
            disposition: super::super::SemanticModelOverlayDisposition::Open(
                crate::analyzer::semantic_model::FamilyOpen::content_for_realm(
                    "incomplete Deref members",
                    "rust",
                ),
            ),
        };
        assert!(rust_deref_members_from_inventory(open).is_none());
        let closed = super::super::SemanticModelOverlayMatch {
            records: vec![member],
            disposition: super::super::SemanticModelOverlayDisposition::Unique,
        };
        assert_eq!(rust_deref_members_from_inventory(closed).unwrap().len(), 1);
    }
}
