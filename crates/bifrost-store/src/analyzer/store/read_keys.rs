//! Lossless analyzer-store columns for one recorded [`ReadKey`].
//!
//! Persisted derived products use the same read vocabulary and must rebuild
//! the exact structured key before verification. Keeping that encoding here
//! makes adding a new [`ReadKey`] variant an exhaustive-match compile error for
//! every store client instead of letting two product tables drift.

use brokk_bifrost_core::analyzer::structural::kinds::Role;
use brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion;
use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{
    FactSubject, PersistedDerivationFamily, WorkspaceFactFamily,
};
use git2::Oid;

use super::{Result, StoreError};
use crate::analyzer::content_identity::WorkspaceContentIdentity;
use crate::analyzer::invalidation::{DerivedArtifactId, DerivedArtifactKind};
use crate::analyzer::read_ledger::{
    CallSiteLocator, IndexFamily, LookupKind, LookupQuestion, ReadKey,
};
use crate::analyzer::semantic::ids::StableDigest;
use crate::analyzer::{CodeUnitType, Language};
use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{
    LocalResolutionIdentityDigest, SelectedProofSource, SelectedReceiverProofQuestion,
    StoredSemanticIrParseVariant, StoredSemanticIrPublicationQuestion,
};

/// Decode every member before an unsupported receipt can become a miss.
/// Stored canonical digests also let owners validate their enclosing content
/// without inventing a structured key for vocabulary this reader cannot know.
#[derive(Default)]
pub(super) struct ReadKeyBatch {
    keys: Vec<ReadKey>,
    digests: Vec<StableDigest>,
    seen: crate::hash::HashSet<[u8; 32]>,
    unsupported: Vec<String>,
    read_key_heap_bytes: usize,
}

impl ReadKeyBatch {
    pub(super) fn len(&self) -> usize {
        self.digests.len()
    }

    pub(super) fn materialized_bytes(&self) -> usize {
        let mut heap = super::cache_budget::RetainedHeap::allocated();
        heap.vec(&self.keys);
        heap.vec(&self.digests);
        heap.add(
            self.seen
                .capacity()
                .saturating_mul(std::mem::size_of::<[u8; 32]>() + 1),
        );
        heap.vec(&self.unsupported);
        for message in &self.unsupported {
            heap.add_allocation(message.capacity());
        }
        heap.total().saturating_add(self.read_key_heap_bytes)
    }

    pub(super) fn push(&mut self, row: &rusqlite::Row<'_>) -> Result<()> {
        let key = match decode_read_key(row) {
            Ok(key) => Some(key),
            Err(error) if error.is_unsupported_read_key() => {
                self.unsupported.push(error.to_string());
                None
            }
            Err(error) => return Err(error),
        };
        let raw: Vec<u8> = row.get(0)?;
        let digest = decode_digest(&raw, "read key")?;
        if !self.seen.insert(*digest.as_bytes()) {
            return Err(StoreError::corrupt(
                "stored reads duplicate a canonical key",
            ));
        }
        self.digests.push(digest);
        if let Some(key) = key {
            let mut heap = super::cache_budget::RetainedHeap::allocated();
            super::cache_budget::retained_read_key(&mut heap, &key);
            self.read_key_heap_bytes = self.read_key_heap_bytes.saturating_add(heap.total());
            self.keys.push(key);
        }
        Ok(())
    }

    /// The owner validates the remaining product before support is decided.
    /// A product built with only the known keys never escapes this boundary.
    pub(super) fn finish_with<T>(
        self,
        validate: impl FnOnce(Vec<ReadKey>, &[StableDigest]) -> Result<T>,
    ) -> Result<T> {
        let product = validate(self.keys, &self.digests)?;
        if !self.unsupported.is_empty() {
            return Err(StoreError::unsupported_read_key(format!(
                "unsupported stored read evidence: {:?}",
                self.unsupported
            )));
        }
        Ok(product)
    }
}

/// The normalized column values for one [`ReadKey`].
///
/// Clients persist these fields in this order and select them in the order
/// accepted by [`decode_read_key`]. Optional columns stay typed rather than
/// being folded into an opaque payload because SQLite can inspect and index
/// the structured questions later.
pub(super) struct ReadKeyColumns {
    pub(super) key_digest: [u8; 32],
    pub(super) kind: &'static str,
    pub(super) family: Option<&'static str>,
    pub(super) languages: Option<String>,
    pub(super) rel_path: Option<String>,
    pub(super) name: Option<String>,
    pub(super) structural_role: Option<&'static str>,
    pub(super) structural_keyword: Option<i64>,
    pub(super) index_key: Option<Vec<u8>>,
    pub(super) blob_oid: Option<String>,
    pub(super) subject: Option<Vec<u8>>,
    pub(super) start_byte: Option<i64>,
    pub(super) end_byte: Option<i64>,
    pub(super) digest: Option<Vec<u8>>,
    pub(super) site_ordinal: Option<i64>,
    pub(super) decl_kind: Option<&'static str>,
    pub(super) decl_signature: Option<String>,
    pub(super) workspace_fact_family: Option<&'static str>,
    pub(super) fact_member: Option<String>,
    pub(super) fact_names: Option<String>,
    pub(super) copy_owning_unit: Option<Vec<u8>>,
    pub(super) copy_target_unit: Option<Vec<u8>>,
    pub(super) copy_module_path: Option<String>,
    pub(super) copy_target_identity_digest: Option<Vec<u8>>,
    pub(super) copy_census_version: Option<i64>,
    pub(super) copy_config_digest: Option<Vec<u8>>,
    pub(super) copy_producer_digest: Option<Vec<u8>>,
    pub(super) selected_receiver_question: Option<&'static str>,
    pub(super) selected_resolution_epoch: Option<String>,
    pub(super) selected_application_digest: Option<Vec<u8>>,
    pub(super) selected_receiver_digest: Option<Vec<u8>>,
    pub(super) selected_transfer_rule_digest: Option<Vec<u8>>,
    pub(super) selected_reference_digest: Option<Vec<u8>>,
    pub(super) drop_owning_unit: Option<Vec<u8>>,
    pub(super) drop_module_path: Option<String>,
    pub(super) drop_identity_digest: Option<Vec<u8>>,
    pub(super) drop_config_digest: Option<Vec<u8>>,
    pub(super) drop_proof_version: Option<i64>,
    pub(super) parse_variant_kind: Option<&'static str>,
    pub(super) parse_variant_digest: Option<Vec<u8>>,
}

impl ReadKeyColumns {
    /// Encode one key by exhaustively projecting its structured fields.
    /// A memory-only key (`ReadKey::is_persistable`) is refused with an
    /// error: publication gates check it first, and this keeps a missed
    /// gate from writing a key that replay cannot serve.
    pub(super) fn of(key: &ReadKey) -> Result<Self> {
        if !key.is_persistable() {
            return Err(StoreError::new(format!(
                "a memory-only read key cannot be persisted: {key:?}"
            )));
        }
        let mut columns = Self {
            key_digest: *key.canonical_digest().as_bytes(),
            kind: key.stable_label(),
            family: None,
            languages: None,
            rel_path: None,
            name: None,
            structural_role: None,
            structural_keyword: None,
            index_key: None,
            blob_oid: None,
            subject: None,
            start_byte: None,
            end_byte: None,
            digest: None,
            site_ordinal: None,
            decl_kind: None,
            decl_signature: None,
            workspace_fact_family: None,
            fact_member: None,
            fact_names: None,
            copy_owning_unit: None,
            copy_target_unit: None,
            copy_module_path: None,
            copy_target_identity_digest: None,
            copy_census_version: None,
            copy_config_digest: None,
            copy_producer_digest: None,
            selected_receiver_question: None,
            selected_resolution_epoch: None,
            selected_application_digest: None,
            selected_receiver_digest: None,
            selected_transfer_rule_digest: None,
            selected_reference_digest: None,
            drop_owning_unit: None,
            drop_module_path: None,
            drop_identity_digest: None,
            drop_config_digest: None,
            drop_proof_version: None,
            parse_variant_kind: None,
            parse_variant_digest: None,
        };
        match key {
            ReadKey::File {
                language,
                rel_path,
                blob,
                parse_variant,
            } => {
                columns.languages = Some(language.config_label().to_string());
                columns.rel_path = Some(rel_path.to_string());
                columns.blob_oid = Some(blob.to_string());
                // For File keys, digest holds the parse variant; NULL means Empty.
                columns.digest = parse_variant.file_read_key_field().map(<[u8]>::to_vec);
            }
            ReadKey::PathAbsent { language, rel_path } => {
                columns.languages = Some(language.config_label().to_string());
                columns.rel_path = Some(rel_path.to_string());
            }
            ReadKey::Index { family, key } => {
                columns.family = Some(family.stable_label());
                columns.index_key = Some(key.to_vec());
            }
            ReadKey::Lookup {
                kind,
                question,
                digest,
            } => {
                assert!(
                    lookup_question_matches_kind(*kind, question),
                    "a lookup kind must use its supported question shape"
                );
                columns.family = Some(kind.stable_label());
                columns.digest = Some(digest.as_bytes().to_vec());
                match question {
                    LookupQuestion::CertifiedDefinition { .. } => {
                        unreachable!(
                            "a certified definition key is not persisted until #10325 adds its schema with a migration"
                        )
                    }
                    LookupQuestion::SelectedReceiverProof(question) => {
                        let source = question.source();
                        assert!(
                            !source.rel_path.is_empty()
                                && !source.storage_language.is_empty()
                                && !source.storage_language.contains(',')
                                && !source.producer_epoch.is_empty(),
                            "selected proof has a complete source binding"
                        );
                        columns.languages = Some(source.storage_language.to_string());
                        columns.rel_path = Some(source.rel_path.to_string());
                        columns.blob_oid = Some(
                            Oid::from_bytes(&source.blob_oid)
                                .expect("fixed-width OID")
                                .to_string(),
                        );
                        columns.selected_receiver_question = Some(question.stable_label());
                        columns.selected_resolution_epoch = Some(source.producer_epoch.to_string());
                        match source.parse_variant {
                            StoredSemanticIrParseVariant::Empty => {
                                columns.parse_variant_kind = Some("empty")
                            }
                            StoredSemanticIrParseVariant::Digest(digest) => {
                                columns.parse_variant_kind = Some("digest");
                                columns.parse_variant_digest = Some(digest.to_vec());
                            }
                        }
                        match question {
                            SelectedReceiverProofQuestion::BaseReceiverContext {
                                reference,
                                ..
                            } => {
                                columns.selected_reference_digest =
                                    Some(reference.as_bytes().to_vec());
                            }
                            SelectedReceiverProofQuestion::OwnerApplication {
                                application, ..
                            } => {
                                columns.selected_application_digest =
                                    Some(application.as_bytes().to_vec());
                            }
                            SelectedReceiverProofQuestion::CurrentInstanceTransfer {
                                application,
                                receiver,
                                transfer_rule,
                                ..
                            } => {
                                columns.selected_application_digest =
                                    Some(application.as_bytes().to_vec());
                                columns.selected_receiver_digest =
                                    Some(receiver.as_bytes().to_vec());
                                columns.selected_transfer_rule_digest =
                                    Some(transfer_rule.as_bytes().to_vec());
                            }
                        }
                    }
                    LookupQuestion::StoredSemanticIrPublication(question) => {
                        columns.languages = Some(question.storage_language.to_string());
                        columns.rel_path = Some(question.rel_path.to_string());
                        columns.subject = Some(question.subject.to_vec());
                        match question.parse_variant {
                            StoredSemanticIrParseVariant::Empty => {
                                columns.parse_variant_kind = Some("empty")
                            }
                            StoredSemanticIrParseVariant::Digest(digest) => {
                                columns.parse_variant_kind = Some("digest");
                                columns.parse_variant_digest = Some(digest.to_vec());
                            }
                        }
                    }
                    LookupQuestion::Derivation(question) => {
                        let LookupKind::Derivation(id) = kind else {
                            unreachable!()
                        };
                        let family = PersistedDerivationFamily::of(id.0)
                            .expect("unregistered persisted derivation family");
                        assert!(
                            family.admits(question),
                            "invalid persisted derivation question"
                        );
                        columns.languages = question
                            .language
                            .map(|language| language.config_label().to_string());
                        columns.subject = question.subject.map(|subject| subject.to_vec());
                        columns.rel_path = question.rel_path.as_deref().map(str::to_owned);
                        columns.name = question.name.as_deref().map(str::to_owned);
                    }
                    LookupQuestion::RustDropSubject {
                        rel_path,
                        blob,
                        start_byte,
                        end_byte,
                    } => {
                        columns.rel_path = Some(rel_path.to_string());
                        columns.blob_oid =
                            Some(Oid::from_bytes(blob).expect("fixed-width OID").to_string());
                        columns.start_byte = Some(*start_byte as i64);
                        columns.end_byte = Some(*end_byte as i64);
                    }
                    LookupQuestion::RustDropInventory {
                        rel_path,
                        blob,
                        start_byte,
                        end_byte,
                        owning_unit,
                        module_path,
                        identity_digest,
                        config_digest,
                        proof_version,
                    } => {
                        columns.rel_path = Some(rel_path.to_string());
                        columns.blob_oid =
                            Some(Oid::from_bytes(blob).expect("fixed-width OID").to_string());
                        columns.start_byte = Some(*start_byte as i64);
                        columns.end_byte = Some(*end_byte as i64);
                        columns.drop_owning_unit = Some(owning_unit.as_bytes().to_vec());
                        columns.drop_module_path = Some(module_path.to_string());
                        columns.drop_identity_digest = Some(identity_digest.as_bytes().to_vec());
                        columns.drop_config_digest = Some(config_digest.as_bytes().to_vec());
                        columns.drop_proof_version = Some(i64::from(*proof_version));
                    }
                    LookupQuestion::RustMacroInvocations {
                        unit_key,
                        module_path,
                        macro_name,
                        decided,
                    } => {
                        columns.subject = Some(unit_key.as_bytes().to_vec());
                        columns.rel_path = Some(module_path.to_string());
                        columns.name = Some(macro_name.to_string());
                        columns.site_ordinal = Some(i64::from(*decided));
                    }
                    LookupQuestion::RustCopyAbsence {
                        owning_unit,
                        target_unit,
                        module_path,
                        target_identity_digest,
                        census_version,
                        config_digest,
                        producer_digest,
                    } => {
                        columns.copy_owning_unit = Some(owning_unit.as_bytes().to_vec());
                        columns.copy_target_unit = Some(target_unit.as_bytes().to_vec());
                        columns.copy_module_path = Some(module_path.to_string());
                        columns.copy_target_identity_digest =
                            Some(target_identity_digest.as_bytes().to_vec());
                        columns.copy_census_version = Some(i64::from(*census_version));
                        columns.copy_config_digest = Some(config_digest.as_bytes().to_vec());
                        columns.copy_producer_digest = Some(producer_digest.as_bytes().to_vec());
                    }
                    LookupQuestion::StructuralName {
                        language,
                        name,
                        authority,
                    } => {
                        columns.languages = Some(language.config_label().to_string());
                        columns.name = Some(name.to_string());
                        columns.subject = Some(authority.as_bytes().to_vec());
                    }
                    LookupQuestion::StructuralRoleName {
                        language,
                        role,
                        name,
                        keyword,
                        authority,
                    } => {
                        columns.languages = Some(language.config_label().to_string());
                        columns.name = Some(name.to_string());
                        columns.subject = Some(authority.as_bytes().to_vec());
                        columns.structural_role = Some(role.label());
                        columns.structural_keyword = Some(i64::from(*keyword));
                    }
                    LookupQuestion::StructuralRecovered {
                        language,
                        authority,
                    }
                    | LookupQuestion::StructuralUnreadItem {
                        language,
                        authority,
                    } => {
                        columns.languages = Some(language.config_label().to_string());
                        columns.subject = Some(authority.as_bytes().to_vec());
                    }
                    LookupQuestion::Name { language, name } => {
                        columns.languages =
                            language.map(|language| language.config_label().to_string());
                        columns.name = Some(name.to_string());
                    }
                    LookupQuestion::RustPlacedDeclaration {
                        blob,
                        declaration,
                        rel_path,
                    } => {
                        columns.languages = Some("rust".into());
                        columns.blob_oid = Some(Oid::from_bytes(blob)?.to_string());
                        columns.rel_path = Some(rel_path.to_string());
                        columns.start_byte = Some(i64::from(*declaration));
                        columns.end_byte = Some(i64::from(*declaration));
                    }
                    LookupQuestion::Declaration {
                        rel_path,
                        fq_name,
                        kind,
                        signature,
                    } => {
                        columns.rel_path = Some(rel_path.to_string());
                        columns.name = Some(fq_name.to_string());
                        columns.decl_kind = Some(kind.identity_label());
                        columns.decl_signature = signature.clone();
                    }
                    LookupQuestion::RustDeclarationPlacementTopology => {}
                    LookupQuestion::File { rel_path } => {
                        columns.rel_path = Some(rel_path.to_string());
                    }
                    LookupQuestion::CallSite {
                        rel_path,
                        procedure,
                        site,
                    } => {
                        columns.rel_path = Some(rel_path.to_string());
                        columns.subject = Some(procedure.as_bytes().to_vec());
                        // Legacy interval columns now hold a scalar source-order rank.
                        // Keeping the SQL layout also preserves existing plan families.
                        columns.start_byte = Some(site.ordinal as i64);
                        columns.end_byte = Some(site.ordinal as i64);
                        if *kind == LookupKind::ProcedureDispatch {
                            columns.site_ordinal = Some(site.ordinal as i64);
                        }
                    }
                    LookupQuestion::ReceiverCallSite {
                        rel_path,
                        procedure,
                        site,
                        receiver_class,
                    } => {
                        columns.rel_path = Some(rel_path.to_string());
                        columns.subject = Some(procedure.as_bytes().to_vec());
                        columns.start_byte = Some(site.ordinal as i64);
                        columns.end_byte = Some(site.ordinal as i64);
                        columns.name = Some(receiver_class.to_string());
                    }
                    LookupQuestion::WorkspaceFact {
                        family,
                        language,
                        subject,
                    } => {
                        columns.workspace_fact_family = Some(family.stable_label());
                        columns.languages = Some(language.config_label().to_string());
                        match subject {
                            FactSubject::Whole => {}
                            FactSubject::Class { class } => {
                                columns.subject = Some(class.as_bytes().to_vec())
                            }
                            FactSubject::File { rel_path } => {
                                columns.rel_path = Some(rel_path.to_string())
                            }
                            FactSubject::Named { name } => columns.name = Some(name.to_string()),
                            FactSubject::NamedMember { owner, member } => {
                                columns.name = Some(owner.to_string());
                                columns.fact_member = Some(member.to_string());
                            }
                            FactSubject::ClassMember { class, member } => {
                                columns.subject = Some(class.as_bytes().to_vec());
                                columns.fact_member = Some(member.to_string());
                            }
                            FactSubject::NameGroupMember { names, member } => {
                                columns.fact_names = Some(
                                    serde_json::to_string(names)
                                        .expect("qualified names serialize"),
                                );
                                columns.fact_member = Some(member.to_string());
                            }
                            FactSubject::FileNamedMember {
                                rel_path,
                                owner,
                                member,
                                environment,
                            } => {
                                columns.rel_path = Some(rel_path.to_string());
                                columns.name = Some(owner.to_string());
                                columns.fact_member = Some(member.to_string());
                                columns.subject =
                                    environment.map(|digest| digest.as_bytes().to_vec());
                            }
                        }
                    }
                    LookupQuestion::Summary { identity } => {
                        columns.subject = Some(identity.as_bytes().to_vec());
                    }
                    LookupQuestion::ExternalSelection { question_digest } => {
                        columns.subject = Some(question_digest.to_vec());
                    }
                }
            }
            ReadKey::Artifact { id, rel_path } => {
                columns.family = Some(id.kind().stable_label());
                columns.subject = Some(id.fingerprint().as_bytes().to_vec());
                columns.rel_path = rel_path.as_ref().map(ToString::to_string);
            }
            ReadKey::Scope {
                languages,
                identity,
            } => {
                columns.languages = Some(language_list(languages));
                columns.digest = Some(identity.digest().as_bytes().to_vec());
            }
            ReadKey::Models(digest) | ReadKey::Configuration(digest) | ReadKey::Epoch(digest) => {
                columns.digest = Some(digest.as_bytes().to_vec());
            }
            ReadKey::Policy {
                semantic_hash,
                source,
            } => {
                columns.subject = Some(semantic_hash.as_bytes().to_vec());
                columns.digest = Some(source.as_bytes().to_vec());
            }
        }
        Ok(columns)
    }
}

/// Rebuild one read key from normalized columns and verify its stored digest.
///
/// `row` must select `key_digest`, `kind`, `family`, `languages`, `rel_path`,
/// `name`, `index_key`, `blob_oid`, `subject`, `start_byte`, `end_byte`,
/// `digest`, `site_ordinal`, `decl_kind`, `decl_signature`, and
/// `workspace_fact_family`, `fact_member`, `fact_names`, in that order.
/// Comparing the rebuilt key's canonical digest with `key_digest` turns column
/// fidelity into a checked store invariant.
pub(super) fn decode_read_key(row: &rusqlite::Row<'_>) -> Result<ReadKey> {
    let key_digest = row.get::<_, Vec<u8>>(0)?;
    let kind = row.get::<_, String>(1)?;
    let family = row.get::<_, Option<String>>(2)?;
    let languages = row.get::<_, Option<String>>(3)?;
    let rel_path = row.get::<_, Option<String>>(4)?;
    let name = row.get::<_, Option<String>>(5)?;
    let has_role_projection = row.as_ref().column_names().get(27) == Some(&"structural_role");
    if has_role_projection && row.as_ref().column_count() < 29 {
        return Err(StoreError::corrupt("partial structural role projection"));
    }
    let structural_role = has_role_projection
        .then(|| row.get::<_, Option<String>>(27))
        .transpose()?
        .flatten();
    let structural_keyword = has_role_projection
        .then(|| row.get::<_, Option<i64>>(28))
        .transpose()?
        .flatten();
    let drop_owning_unit = row
        .as_ref()
        .column_index("drop_owning_unit")
        .ok()
        .map(|index| row.get::<_, Option<Vec<u8>>>(index))
        .transpose()?
        .flatten();
    let drop_module_path = row
        .as_ref()
        .column_index("drop_module_path")
        .ok()
        .map(|index| row.get::<_, Option<String>>(index))
        .transpose()?
        .flatten();
    let drop_identity_digest = row
        .as_ref()
        .column_index("drop_identity_digest")
        .ok()
        .map(|index| row.get::<_, Option<Vec<u8>>>(index))
        .transpose()?
        .flatten();
    let drop_config_digest = row
        .as_ref()
        .column_index("drop_config_digest")
        .ok()
        .map(|index| row.get::<_, Option<Vec<u8>>>(index))
        .transpose()?
        .flatten();
    let drop_proof_version = row
        .as_ref()
        .column_index("drop_proof_version")
        .ok()
        .map(|index| row.get::<_, Option<i64>>(index))
        .transpose()?
        .flatten();
    let is_drop = kind == "lookup" && family.as_deref() == Some("rust_drop_inventory");
    if !is_drop
        && (drop_owning_unit.is_some()
            || drop_module_path.is_some()
            || drop_identity_digest.is_some()
            || drop_config_digest.is_some()
            || drop_proof_version.is_some())
    {
        return Err(StoreError::corrupt(
            "Rust Drop columns on another read kind",
        ));
    }
    let index_key = row.get::<_, Option<Vec<u8>>>(6)?;
    let blob_oid = row.get::<_, Option<String>>(7)?;
    let subject = row.get::<_, Option<Vec<u8>>>(8)?;
    let start_byte = row.get::<_, Option<i64>>(9)?;
    let end_byte = row.get::<_, Option<i64>>(10)?;
    let digest = row.get::<_, Option<Vec<u8>>>(11)?;
    let site_ordinal = row.get::<_, Option<i64>>(12)?;
    let decl_kind = row.get::<_, Option<String>>(13)?;
    let decl_signature = row.get::<_, Option<String>>(14)?;
    let workspace_fact_family = row.get::<_, Option<String>>(15)?;
    let fact_member = row.get::<_, Option<String>>(16)?;
    let fact_names = row.get::<_, Option<String>>(17)?;
    let has_copy_projection = row.as_ref().column_names().get(18) == Some(&"copy_owning_unit");
    if has_copy_projection && row.as_ref().column_count() < 25 {
        return Err(StoreError::corrupt("partial Rust Copy question projection"));
    }
    let copy_owning_unit = has_copy_projection
        .then(|| row.get::<_, Option<Vec<u8>>>(18))
        .transpose()?
        .flatten();
    let copy_target_unit = has_copy_projection
        .then(|| row.get::<_, Option<Vec<u8>>>(19))
        .transpose()?
        .flatten();
    let copy_module_path = has_copy_projection
        .then(|| row.get::<_, Option<String>>(20))
        .transpose()?
        .flatten();
    let copy_target_identity_digest = has_copy_projection
        .then(|| row.get::<_, Option<Vec<u8>>>(21))
        .transpose()?
        .flatten();
    let copy_census_version = has_copy_projection
        .then(|| row.get::<_, Option<i64>>(22))
        .transpose()?
        .flatten();
    let copy_config_digest = has_copy_projection
        .then(|| row.get::<_, Option<Vec<u8>>>(23))
        .transpose()?
        .flatten();
    let copy_producer_digest = has_copy_projection
        .then(|| row.get::<_, Option<Vec<u8>>>(24))
        .transpose()?
        .flatten();
    let has_variant_projection = row.as_ref().column_names().get(25) == Some(&"parse_variant_kind");
    let parse_variant_kind = has_variant_projection
        .then(|| row.get::<_, Option<String>>(25))
        .transpose()?
        .flatten();
    let parse_variant_digest = has_variant_projection
        .then(|| row.get::<_, Option<Vec<u8>>>(26))
        .transpose()?
        .flatten();
    let has_receiver_projection =
        row.as_ref().column_names().get(29) == Some(&"selected_receiver_question");
    if has_receiver_projection && row.as_ref().column_count() < 35 {
        return Err(StoreError::corrupt(
            "partial selected receiver proof projection",
        ));
    }
    let selected_receiver_question = has_receiver_projection
        .then(|| row.get::<_, Option<String>>(29))
        .transpose()?
        .flatten();
    let selected_resolution_epoch = has_receiver_projection
        .then(|| row.get::<_, Option<String>>(30))
        .transpose()?
        .flatten();
    let selected_application_digest = has_receiver_projection
        .then(|| row.get::<_, Option<Vec<u8>>>(31))
        .transpose()?
        .flatten();
    let selected_receiver_digest = has_receiver_projection
        .then(|| row.get::<_, Option<Vec<u8>>>(32))
        .transpose()?
        .flatten();
    let selected_transfer_rule_digest = has_receiver_projection
        .then(|| row.get::<_, Option<Vec<u8>>>(33))
        .transpose()?
        .flatten();
    let selected_reference_digest = has_receiver_projection
        .then(|| row.get::<_, Option<Vec<u8>>>(34))
        .transpose()?
        .flatten();
    // Even an unsupported future vocabulary must have well-typed SQL columns
    // and fixed-width digests. Do not mistake damaged rows for a cache miss.
    decode_digest(&key_digest, "read key")?;
    for (bytes, field) in [
        (digest.as_deref(), "answer"),
        (subject.as_deref(), "subject"),
        (copy_owning_unit.as_deref(), "Copy owning unit"),
        (copy_target_unit.as_deref(), "Copy target unit"),
        (
            copy_target_identity_digest.as_deref(),
            "Copy target identity",
        ),
        (copy_config_digest.as_deref(), "Copy configuration"),
        (copy_producer_digest.as_deref(), "Copy producer"),
        (parse_variant_digest.as_deref(), "parse variant"),
        (
            selected_application_digest.as_deref(),
            "selected application",
        ),
        (selected_receiver_digest.as_deref(), "selected receiver"),
        (selected_reference_digest.as_deref(), "selected reference"),
        (
            selected_transfer_rule_digest.as_deref(),
            "selected transfer rule",
        ),
    ] {
        if let Some(bytes) = bytes {
            decode_digest(bytes, field)?;
        }
    }
    let missing = |column: &str| StoreError::new(format!("read key `{kind}` has no {column}"));
    // These requirements belong to the known outer kind, independently of
    // any inner family or language vocabulary a newer writer may introduce.
    match kind.as_str() {
        "file" => {
            rel_path.as_ref().ok_or_else(|| missing("path"))?;
            decode_oid(blob_oid.as_deref().ok_or_else(|| missing("blob"))?)?;
            languages.as_ref().ok_or_else(|| missing("language"))?;
        }
        "path_absent" => {
            rel_path.as_ref().ok_or_else(|| missing("path"))?;
            languages.as_ref().ok_or_else(|| missing("language"))?;
        }
        "index" => {
            family.as_ref().ok_or_else(|| missing("family"))?;
            index_key.as_ref().ok_or_else(|| missing("key"))?;
        }
        "artifact" => {
            family.as_ref().ok_or_else(|| missing("kind"))?;
            subject.as_ref().ok_or_else(|| missing("fingerprint"))?;
        }
        "scope" => {
            languages.as_ref().ok_or_else(|| missing("languages"))?;
            digest.as_ref().ok_or_else(|| missing("identity"))?;
        }
        "lookup" => {
            family.as_ref().ok_or_else(|| missing("kind"))?;
            digest.as_ref().ok_or_else(|| missing("digest"))?;
        }
        _ => {}
    }
    // Decide vocabulary support before inspecting a known family's shape:
    // a future format may legitimately use today's unrelated columns.
    let lookup_kind = match kind.as_str() {
        "lookup" => {
            let label = family.as_deref().ok_or_else(|| missing("kind"))?;
            Some(
                if let Some(registered) = PersistedDerivationFamily::of(label) {
                    LookupKind::Derivation(registered.id)
                } else {
                    lookup_kind_of(label)?
                },
            )
        }
        "index" => {
            index_family_of(family.as_deref().ok_or_else(|| missing("family"))?)?;
            None
        }
        "artifact" => {
            artifact_kind_of(family.as_deref().ok_or_else(|| missing("kind"))?)?;
            None
        }
        "file" | "path_absent" | "scope" | "models" | "policy" | "configuration" | "epoch" => None,
        other => {
            return Err(StoreError::unsupported_read_key(format!(
                "unknown read key kind `{other}`"
            )));
        }
    };
    if lookup_kind == Some(LookupKind::WorkspaceFact) {
        let family = workspace_fact_family
            .as_deref()
            .ok_or_else(|| missing("workspace fact family"))?;
        languages
            .as_deref()
            .ok_or_else(|| missing("workspace fact language"))?;
        // These fields belong to the known envelope. A future family remains
        // uninterpreted; a known family validates its subject before language.
        workspace_fact_family_of(family)?;
    }
    let is_role_name =
        kind == "lookup" && family.as_deref() == Some("structural_role_name_inventory");
    if !is_role_name && (structural_role.is_some() || structural_keyword.is_some()) {
        return Err(StoreError::corrupt(
            "structural role columns on another read kind",
        ));
    }
    let is_publication =
        kind == "lookup" && family.as_deref() == Some("stored_semantic_ir_publication");
    let is_receiver_proof =
        kind == "lookup" && family.as_deref() == Some("selected_receiver_proof");
    if !is_receiver_proof
        && (selected_receiver_question.is_some()
            || selected_resolution_epoch.is_some()
            || selected_application_digest.is_some()
            || selected_receiver_digest.is_some()
            || selected_transfer_rule_digest.is_some()
            || selected_reference_digest.is_some())
    {
        return Err(StoreError::corrupt(
            "selected receiver columns on another read kind",
        ));
    }
    if !is_publication
        && !is_receiver_proof
        && (parse_variant_kind.is_some() || parse_variant_digest.is_some())
    {
        return Err(StoreError::corrupt(
            "publication variant columns on another read kind",
        ));
    }
    let copy_columns = (
        copy_owning_unit,
        copy_target_unit,
        copy_module_path,
        copy_target_identity_digest,
        copy_census_version,
        copy_config_digest,
        copy_producer_digest,
    );
    let is_copy = kind == "lookup" && family.as_deref() == Some("rust_copy_absence");
    if !is_copy
        && (copy_columns.0.is_some()
            || copy_columns.1.is_some()
            || copy_columns.2.is_some()
            || copy_columns.3.is_some()
            || copy_columns.4.is_some()
            || copy_columns.5.is_some()
            || copy_columns.6.is_some())
    {
        return Err(StoreError::corrupt(
            "Rust Copy question columns on another read kind",
        ));
    }
    let is_workspace_fact = kind == "lookup" && family.as_deref() == Some("workspace_fact");
    if !is_workspace_fact
        && (workspace_fact_family.is_some() || fact_member.is_some() || fact_names.is_some())
    {
        return Err(StoreError::corrupt(
            "workspace fact columns on a different read kind",
        ));
    }

    let key = match kind.as_str() {
        "file" => ReadKey::File {
            language: decode_language(languages.as_deref().ok_or_else(|| missing("language"))?)?,
            rel_path: Box::from(rel_path.ok_or_else(|| missing("path"))?.as_str()),
            blob: decode_oid(&blob_oid.ok_or_else(|| missing("blob"))?)?,
            parse_variant: match digest.as_deref() {
                None => brokk_bifrost_core::gitblob::ParseVariant::Empty,
                Some(bytes) => brokk_bifrost_core::gitblob::ParseVariant::Digest(
                    bytes
                        .try_into()
                        .map_err(|_| StoreError::corrupt("invalid File parse variant length"))?,
                ),
            },
        },
        "path_absent" => ReadKey::PathAbsent {
            language: decode_language(languages.as_deref().ok_or_else(|| missing("language"))?)?,
            rel_path: Box::from(rel_path.ok_or_else(|| missing("path"))?.as_str()),
        },
        "index" => ReadKey::Index {
            family: index_family_of(family.as_deref().ok_or_else(|| missing("family"))?)?,
            key: Box::from(index_key.ok_or_else(|| missing("key"))?.as_slice()),
        },
        "lookup" => {
            let lookup_kind = lookup_kind.expect("lookup vocabulary was checked");
            let question = if lookup_kind == LookupKind::SelectedReceiverProof {
                if !matches!(rel_path.as_deref(), Some(path) if !path.is_empty())
                    || !matches!(languages.as_deref(), Some(lang) if !lang.is_empty() && !lang.contains(','))
                    || !matches!(selected_resolution_epoch.as_deref(), Some(epoch) if !epoch.is_empty())
                    || name.is_some()
                    || index_key.is_some()
                    || subject.is_some()
                    || start_byte.is_some()
                    || end_byte.is_some()
                    || site_ordinal.is_some()
                    || decl_kind.is_some()
                    || decl_signature.is_some()
                    || workspace_fact_family.is_some()
                    || fact_member.is_some()
                    || fact_names.is_some()
                {
                    return Err(StoreError::corrupt(
                        "invalid selected receiver proof source or unrelated columns",
                    ));
                }
                let oid = decode_oid(blob_oid.as_deref().ok_or_else(|| missing("source OID"))?)?;
                let source = SelectedProofSource {
                    rel_path: rel_path.ok_or_else(|| missing("path"))?.into_boxed_str(),
                    storage_language: languages
                        .ok_or_else(|| missing("storage language"))?
                        .into_boxed_str(),
                    blob_oid: oid.as_bytes().try_into().expect("fixed-width OID"),
                    producer_epoch: selected_resolution_epoch
                        .ok_or_else(|| missing("producer epoch"))?
                        .into_boxed_str(),
                    parse_variant: match (parse_variant_kind.as_deref(), parse_variant_digest) {
                        (Some("empty"), None) => StoredSemanticIrParseVariant::Empty,
                        (Some("digest"), Some(digest)) => {
                            StoredSemanticIrParseVariant::Digest(digest.try_into().map_err(
                                |_| StoreError::corrupt("invalid selected proof parse digest"),
                            )?)
                        }
                        _ => {
                            return Err(StoreError::corrupt(
                                "invalid selected proof parse variant",
                            ));
                        }
                    },
                };
                let local = |bytes: Option<Vec<u8>>,
                             field: &str|
                 -> Result<LocalResolutionIdentityDigest> {
                    Ok(LocalResolutionIdentityDigest::new(
                        *decode_digest(&bytes.ok_or_else(|| missing(field))?, field)?.as_bytes(),
                    ))
                };
                LookupQuestion::SelectedReceiverProof(match selected_receiver_question.as_deref() {
                    Some("base_receiver_context")
                        if selected_application_digest.is_none()
                            && selected_receiver_digest.is_none()
                            && selected_transfer_rule_digest.is_none() =>
                    {
                        SelectedReceiverProofQuestion::BaseReceiverContext {
                            source,
                            reference: local(selected_reference_digest, "reference digest")?,
                        }
                    }
                    Some("owner_application")
                        if selected_reference_digest.is_none()
                            && selected_receiver_digest.is_none()
                            && selected_transfer_rule_digest.is_none() =>
                    {
                        SelectedReceiverProofQuestion::OwnerApplication {
                            source,
                            application: local(selected_application_digest, "application digest")?,
                        }
                    }
                    Some("current_instance_transfer") if selected_reference_digest.is_none() => {
                        SelectedReceiverProofQuestion::CurrentInstanceTransfer {
                            source,
                            application: local(selected_application_digest, "application digest")?,
                            receiver: LocalResolutionIdentityDigest::new(
                                *decode_digest(
                                    &selected_receiver_digest
                                        .ok_or_else(|| missing("receiver digest"))?,
                                    "receiver digest",
                                )?
                                .as_bytes(),
                            ),
                            transfer_rule: LocalResolutionIdentityDigest::new(
                                *decode_digest(
                                    &selected_transfer_rule_digest
                                        .ok_or_else(|| missing("transfer rule digest"))?,
                                    "transfer rule digest",
                                )?
                                .as_bytes(),
                            ),
                        }
                    }
                    _ => {
                        return Err(StoreError::corrupt(
                            "invalid selected receiver question tag or locators",
                        ));
                    }
                })
            } else if lookup_kind == LookupKind::StoredSemanticIrPublication {
                if !matches!(rel_path.as_deref(), Some(path) if !path.is_empty())
                    || !matches!(languages.as_deref(), Some(language) if !language.is_empty() && !language.contains(','))
                {
                    return Err(StoreError::corrupt(
                        "invalid publication path or storage language",
                    ));
                }
                if name.is_some()
                    || index_key.is_some()
                    || blob_oid.is_some()
                    || start_byte.is_some()
                    || end_byte.is_some()
                    || site_ordinal.is_some()
                    || decl_kind.is_some()
                    || decl_signature.is_some()
                    || workspace_fact_family.is_some()
                    || fact_member.is_some()
                    || fact_names.is_some()
                    || copy_columns.0.is_some()
                    || copy_columns.1.is_some()
                    || copy_columns.2.is_some()
                    || copy_columns.3.is_some()
                    || copy_columns.4.is_some()
                    || copy_columns.5.is_some()
                    || copy_columns.6.is_some()
                {
                    return Err(StoreError::corrupt(
                        "publication question carries unrelated columns",
                    ));
                }
                let parse_variant = match (parse_variant_kind.as_deref(), parse_variant_digest) {
                    (Some("empty"), None) => StoredSemanticIrParseVariant::Empty,
                    (Some("digest"), Some(digest)) => StoredSemanticIrParseVariant::Digest(
                        digest
                            .try_into()
                            .map_err(|_| StoreError::corrupt("invalid publication parse digest"))?,
                    ),
                    _ => return Err(StoreError::corrupt("invalid publication parse variant")),
                };
                LookupQuestion::StoredSemanticIrPublication(StoredSemanticIrPublicationQuestion {
                    rel_path: rel_path.ok_or_else(|| missing("path"))?.into_boxed_str(),
                    storage_language: languages
                        .ok_or_else(|| missing("language"))?
                        .into_boxed_str(),
                    subject: subject
                        .ok_or_else(|| missing("subject"))?
                        .try_into()
                        .map_err(|_| StoreError::corrupt("invalid publication subject"))?,
                    parse_variant,
                })
            } else if lookup_kind == LookupKind::CertifiedDefinitionAnswer {
                return Err(StoreError::corrupt(
                    "certified definition keys have no persisted schema",
                ));
            } else if let LookupKind::Derivation(id) = lookup_kind {
                let registered = PersistedDerivationFamily::of(id.0)
                    .ok_or_else(|| StoreError::corrupt("unregistered derivation family"))?;
                if languages.is_some() != registered.language
                    || subject.is_some() != registered.subject
                    || rel_path.is_some() != registered.rel_path
                    || name.is_some() != registered.name
                    || index_key.is_some()
                    || blob_oid.is_some()
                    || start_byte.is_some()
                    || end_byte.is_some()
                    || site_ordinal.is_some()
                    || decl_kind.is_some()
                    || decl_signature.is_some()
                    || workspace_fact_family.is_some()
                    || fact_member.is_some()
                    || fact_names.is_some()
                    || copy_columns.0.is_some()
                    || copy_columns.1.is_some()
                    || copy_columns.2.is_some()
                    || copy_columns.3.is_some()
                    || copy_columns.4.is_some()
                    || copy_columns.5.is_some()
                    || copy_columns.6.is_some()
                    || parse_variant_kind.is_some()
                    || parse_variant_digest.is_some()
                {
                    return Err(StoreError::corrupt("invalid derivation question columns"));
                }
                LookupQuestion::Derivation(DerivationQuestion {
                    language: languages.as_deref().map(decode_language).transpose()?,
                    subject: subject
                        .as_deref()
                        .map(|bytes| {
                            decode_digest(bytes, "derivation subject")
                                .map(|digest| *digest.as_bytes())
                        })
                        .transpose()?,
                    rel_path: rel_path.map(Into::into),
                    name: name.map(Into::into),
                })
            } else if lookup_kind == LookupKind::ExternalSelection {
                if languages.is_some()
                    || rel_path.is_some()
                    || name.is_some()
                    || index_key.is_some()
                    || blob_oid.is_some()
                    || start_byte.is_some()
                    || end_byte.is_some()
                    || site_ordinal.is_some()
                    || decl_kind.is_some()
                    || decl_signature.is_some()
                    || workspace_fact_family.is_some()
                    || fact_member.is_some()
                    || fact_names.is_some()
                    || copy_columns.0.is_some()
                    || copy_columns.1.is_some()
                    || copy_columns.2.is_some()
                    || copy_columns.3.is_some()
                    || copy_columns.4.is_some()
                    || copy_columns.5.is_some()
                    || copy_columns.6.is_some()
                    || parse_variant_kind.is_some()
                    || parse_variant_digest.is_some()
                {
                    return Err(StoreError::corrupt(
                        "external selection question carries unrelated columns",
                    ));
                }
                LookupQuestion::ExternalSelection {
                    question_digest: *decode_digest(
                        &subject.ok_or_else(|| missing("subject"))?,
                        "external selection question",
                    )?
                    .as_bytes(),
                }
            } else if lookup_kind == LookupKind::RustDropSubject {
                if languages.is_some()
                    || name.is_some()
                    || subject.is_some()
                    || site_ordinal.is_some()
                    || decl_kind.is_some()
                    || decl_signature.is_some()
                    || workspace_fact_family.is_some()
                    || fact_member.is_some()
                    || fact_names.is_some()
                    || drop_owning_unit.is_some()
                    || drop_module_path.is_some()
                    || drop_identity_digest.is_some()
                    || drop_config_digest.is_some()
                    || drop_proof_version.is_some()
                {
                    return Err(StoreError::corrupt(
                        "Rust Drop subject carries unrelated columns",
                    ));
                }
                LookupQuestion::RustDropSubject {
                    rel_path: rel_path
                        .ok_or_else(|| missing("rel_path"))?
                        .into_boxed_str(),
                    blob: decode_oid(&blob_oid.ok_or_else(|| missing("blob"))?)?
                        .as_bytes()
                        .try_into()
                        .expect("fixed-width OID"),
                    start_byte: usize::try_from(start_byte.ok_or_else(|| missing("start_byte"))?)
                        .map_err(|_| StoreError::corrupt("invalid Drop start byte"))?,
                    end_byte: usize::try_from(end_byte.ok_or_else(|| missing("end_byte"))?)
                        .map_err(|_| StoreError::corrupt("invalid Drop end byte"))?,
                }
            } else if lookup_kind == LookupKind::RustDropInventory {
                if languages.is_some()
                    || name.is_some()
                    || subject.is_some()
                    || site_ordinal.is_some()
                    || decl_kind.is_some()
                    || decl_signature.is_some()
                    || workspace_fact_family.is_some()
                    || fact_member.is_some()
                    || fact_names.is_some()
                {
                    return Err(StoreError::corrupt(
                        "Rust Drop question carries unrelated columns",
                    ));
                }
                LookupQuestion::RustDropInventory {
                    rel_path: rel_path
                        .ok_or_else(|| missing("rel_path"))?
                        .into_boxed_str(),
                    blob: decode_oid(&blob_oid.ok_or_else(|| missing("blob"))?)?
                        .as_bytes()
                        .try_into()
                        .expect("fixed-width OID"),
                    start_byte: usize::try_from(start_byte.ok_or_else(|| missing("start_byte"))?)
                        .map_err(|_| StoreError::corrupt("invalid Drop start byte"))?,
                    end_byte: usize::try_from(end_byte.ok_or_else(|| missing("end_byte"))?)
                        .map_err(|_| StoreError::corrupt("invalid Drop end byte"))?,
                    owning_unit: decode_digest(
                        &drop_owning_unit.ok_or_else(|| missing("drop_owning_unit"))?,
                        "Drop owner",
                    )?,
                    module_path: drop_module_path
                        .ok_or_else(|| missing("drop_module_path"))?
                        .into_boxed_str(),
                    identity_digest: decode_digest(
                        &drop_identity_digest.ok_or_else(|| missing("drop_identity_digest"))?,
                        "Drop identity",
                    )?,
                    config_digest: decode_digest(
                        &drop_config_digest.ok_or_else(|| missing("drop_config_digest"))?,
                        "Drop configuration",
                    )?,
                    proof_version: u32::try_from(
                        drop_proof_version.ok_or_else(|| missing("drop_proof_version"))?,
                    )
                    .map_err(|_| StoreError::corrupt("invalid Drop proof version"))?,
                }
            } else if lookup_kind == LookupKind::RustMacroInvocations {
                if languages.is_some()
                    || index_key.is_some()
                    || blob_oid.is_some()
                    || start_byte.is_some()
                    || end_byte.is_some()
                    || decl_kind.is_some()
                    || decl_signature.is_some()
                {
                    return Err(StoreError::corrupt(
                        "Rust macro invocation question carries unrelated columns",
                    ));
                }
                LookupQuestion::RustMacroInvocations {
                    unit_key: decode_digest(
                        &subject.ok_or_else(|| missing("subject"))?,
                        "Rust macro unit",
                    )?,
                    module_path: rel_path
                        .ok_or_else(|| missing("rel_path"))?
                        .into_boxed_str(),
                    macro_name: name.ok_or_else(|| missing("name"))?.into_boxed_str(),
                    decided: match site_ordinal {
                        Some(0) => false,
                        Some(1) => true,
                        None => {
                            return Err(StoreError::unsupported_read_key(
                                "legacy name-only Rust macro inventory key",
                            ));
                        }
                        _ => {
                            return Err(StoreError::corrupt("invalid macro inventory decided key"));
                        }
                    },
                }
            } else if lookup_kind == LookupKind::RustCopyAbsence {
                if rel_path.is_some()
                    || name.is_some()
                    || index_key.is_some()
                    || blob_oid.is_some()
                    || subject.is_some()
                    || start_byte.is_some()
                    || end_byte.is_some()
                    || site_ordinal.is_some()
                    || decl_kind.is_some()
                    || decl_signature.is_some()
                    || workspace_fact_family.is_some()
                    || fact_member.is_some()
                    || fact_names.is_some()
                    || languages.is_some()
                {
                    return Err(StoreError::corrupt(
                        "Rust Copy question carries unrelated columns",
                    ));
                }
                let (
                    Some(owning),
                    Some(target),
                    Some(module_path),
                    Some(identity),
                    Some(version),
                    Some(config),
                    Some(producer),
                ) = copy_columns
                else {
                    return Err(StoreError::corrupt("incomplete Rust Copy question columns"));
                };
                LookupQuestion::RustCopyAbsence {
                    owning_unit: decode_digest(&owning, "Rust Copy owning unit")?,
                    target_unit: decode_digest(&target, "Rust Copy target unit")?,
                    module_path: module_path.into_boxed_str(),
                    target_identity_digest: decode_digest(&identity, "Rust Copy target identity")?,
                    census_version: u32::try_from(version)
                        .map_err(|_| StoreError::corrupt("invalid Rust Copy census version"))?,
                    config_digest: decode_digest(&config, "Rust Copy configuration")?,
                    producer_digest: decode_digest(&producer, "Rust Copy producer")?,
                }
            } else if lookup_kind == LookupKind::WorkspaceFact {
                if start_byte.is_some()
                    || end_byte.is_some()
                    || site_ordinal.is_some()
                    || index_key.is_some()
                    || blob_oid.is_some()
                    || decl_kind.is_some()
                    || decl_signature.is_some()
                {
                    return Err(StoreError::corrupt(
                        "workspace fact carries unrelated question columns",
                    ));
                }
                let invalid = || StoreError::corrupt("inconsistent workspace fact subject columns");
                let scalar = |bytes: &[u8]| {
                    decode_digest(bytes, "workspace fact subject")
                        .map_err(|error| StoreError::corrupt(error.to_string()))
                };
                let subject = match (rel_path, name, subject, fact_member, fact_names) {
                    (None, None, None, None, None) => FactSubject::Whole,
                    (None, None, Some(class), None, None) => FactSubject::Class {
                        class: scalar(&class)?,
                    },
                    (Some(rel_path), None, None, None, None) => FactSubject::File {
                        rel_path: rel_path.into(),
                    },
                    (None, Some(name), None, None, None) => {
                        FactSubject::Named { name: name.into() }
                    }
                    (None, Some(owner), None, Some(member), None) => FactSubject::NamedMember {
                        owner: owner.into(),
                        member: member.into(),
                    },
                    (None, None, Some(class), Some(member), None) => FactSubject::ClassMember {
                        class: scalar(&class)?,
                        member: member.into(),
                    },
                    (None, None, None, Some(member), Some(names)) => {
                        let names: Vec<Box<str>> =
                            serde_json::from_str(&names).map_err(|error| {
                                StoreError::corrupt(format!("workspace fact names: {error}"))
                            })?;
                        if names.is_empty() || !names.windows(2).all(|pair| pair[0] < pair[1]) {
                            return Err(StoreError::corrupt(
                                "workspace fact names must be nonempty, sorted and deduplicated",
                            ));
                        }
                        FactSubject::name_group_member(names, member.into())
                    }
                    (Some(rel_path), Some(owner), environment, Some(member), None) => {
                        FactSubject::FileNamedMember {
                            rel_path: rel_path.into(),
                            owner: owner.into(),
                            member: member.into(),
                            environment: environment.as_deref().map(scalar).transpose()?,
                        }
                    }
                    _ => return Err(invalid()),
                };
                LookupQuestion::WorkspaceFact {
                    family: workspace_fact_family_of(
                        workspace_fact_family
                            .as_deref()
                            .ok_or_else(|| StoreError::corrupt("missing workspace fact family"))?,
                    )?,
                    language: decode_language(
                        languages.as_deref().ok_or_else(|| {
                            StoreError::corrupt("missing workspace fact language")
                        })?,
                    )?,
                    subject,
                }
            } else {
                if matches!(
                    lookup_kind,
                    LookupKind::StructuralNameInventory
                        | LookupKind::StructuralRoleNameInventory
                        | LookupKind::StructuralRecoveredInventory
                        | LookupKind::StructuralUnreadItemInventory
                ) {
                    let language_label =
                        languages.as_deref().ok_or_else(|| missing("languages"))?;
                    let authority = decode_digest(
                        &subject.ok_or_else(|| missing("subject"))?,
                        "structural authority",
                    )?;
                    if rel_path.is_some()
                        || start_byte.is_some()
                        || end_byte.is_some()
                        || site_ordinal.is_some()
                        || index_key.is_some()
                        || blob_oid.is_some()
                        || decl_kind.is_some()
                        || decl_signature.is_some()
                        || workspace_fact_family.is_some()
                        || fact_member.is_some()
                        || fact_names.is_some()
                    {
                        return Err(StoreError::corrupt(
                            "structural inventory carries unrelated columns",
                        ));
                    }
                    match lookup_kind {
                        LookupKind::StructuralNameInventory => LookupQuestion::StructuralName {
                            name: name.ok_or_else(|| missing("name"))?.into(),
                            authority,
                            language: decode_language(language_label)?,
                        },
                        LookupKind::StructuralRoleNameInventory => {
                            LookupQuestion::StructuralRoleName {
                                role: Role::from_label(
                                    structural_role
                                        .as_deref()
                                        .ok_or_else(|| missing("structural_role"))?,
                                )
                                .ok_or_else(|| StoreError::corrupt("unknown structural role"))?,
                                name: name.ok_or_else(|| missing("name"))?.into(),
                                keyword: match structural_keyword
                                    .ok_or_else(|| missing("structural_keyword"))?
                                {
                                    0 => false,
                                    1 => true,
                                    _ => {
                                        return Err(StoreError::corrupt(
                                            "invalid structural keyword",
                                        ));
                                    }
                                },
                                authority,
                                language: decode_language(language_label)?,
                            }
                        }
                        LookupKind::StructuralRecoveredInventory
                        | LookupKind::StructuralUnreadItemInventory => {
                            if name.is_some() {
                                return Err(StoreError::corrupt(
                                    "recovered inventory carries name",
                                ));
                            }
                            if lookup_kind == LookupKind::StructuralUnreadItemInventory {
                                LookupQuestion::StructuralUnreadItem {
                                    authority,
                                    language: decode_language(language_label)?,
                                }
                            } else {
                                LookupQuestion::StructuralRecovered {
                                    authority,
                                    language: decode_language(language_label)?,
                                }
                            }
                        }
                        _ => unreachable!(),
                    }
                } else if matches!(
                    lookup_kind,
                    LookupKind::RustBoundTraitImplInventory
                        | LookupKind::RustTraitsImplementedByInventory
                ) {
                    if languages.as_deref() != Some("rust")
                        || index_key.is_some()
                        || site_ordinal.is_some()
                        || name.is_some()
                        || subject.is_some()
                        || start_byte != end_byte
                        || decl_kind.is_some()
                        || decl_signature.is_some()
                    {
                        return Err(StoreError::corrupt("invalid Rust placed declaration"));
                    }
                    let oid =
                        Oid::from_str(blob_oid.as_deref().ok_or_else(|| missing("blob_oid"))?)?;
                    LookupQuestion::RustPlacedDeclaration {
                        blob: oid.as_bytes().try_into().expect("git OIDs are 20 bytes"),
                        declaration: u32::try_from(
                            start_byte.ok_or_else(|| missing("declaration"))?,
                        )
                        .map_err(|_| StoreError::corrupt("invalid declaration ID"))?,
                        rel_path: rel_path.ok_or_else(|| missing("rel_path"))?.into(),
                    }
                } else {
                    match (rel_path, name, subject, start_byte, end_byte) {
                        (None, Some(name), None, None, None) => LookupQuestion::Name {
                            language: languages.as_deref().map(decode_language).transpose()?,
                            name: Box::from(name.as_str()),
                        },
                        (Some(rel_path), Some(fq_name), None, None, None) => {
                            LookupQuestion::Declaration {
                                rel_path: Box::from(rel_path.as_str()),
                                fq_name: Box::from(fq_name.as_str()),
                                kind: CodeUnitType::ALL
                                    .into_iter()
                                    .find(|kind| {
                                        Some(kind.identity_label()) == decl_kind.as_deref()
                                    })
                                    .ok_or_else(|| {
                                        StoreError::new(format!(
                                            "unknown declaration kind {decl_kind:?}"
                                        ))
                                    })?,
                                signature: decl_signature,
                            }
                        }
                        (Some(rel_path), None, None, None, None) => LookupQuestion::File {
                            rel_path: Box::from(rel_path.as_str()),
                        },
                        (Some(rel_path), None, Some(subject), Some(rank), Some(end))
                            if rank == end
                                && rank >= 0
                                && matches!(
                                    lookup_kind,
                                    LookupKind::Dispatch
                                        | LookupKind::ProcedureDispatch
                                        | LookupKind::ArgumentClasses
                                ) =>
                        {
                            if site_ordinal.is_some_and(|ordinal| ordinal != rank) {
                                return Err(StoreError::corrupt("call rank columns disagree"));
                            }
                            LookupQuestion::CallSite {
                                rel_path: Box::from(rel_path.as_str()),
                                procedure: decode_digest(&subject, "procedure lineage")?,
                                site: CallSiteLocator {
                                    ordinal: rank as usize,
                                },
                            }
                        }
                        (
                            Some(rel_path),
                            Some(receiver_class),
                            Some(subject),
                            Some(rank),
                            Some(end),
                        ) if rank == end
                            && rank >= 0
                            && lookup_kind == LookupKind::ConditionalDispatch =>
                        {
                            LookupQuestion::ReceiverCallSite {
                                rel_path: Box::from(rel_path.as_str()),
                                procedure: decode_digest(&subject, "procedure lineage")?,
                                site: CallSiteLocator {
                                    ordinal: rank as usize,
                                },
                                receiver_class: Box::from(receiver_class.as_str()),
                            }
                        }
                        (None, None, None, None, None)
                            if lookup_kind == LookupKind::RustDeclarationPlacements
                                && languages.is_none()
                                && blob_oid.is_none()
                                && index_key.is_none()
                                && site_ordinal.is_none()
                                && decl_kind.is_none()
                                && decl_signature.is_none() =>
                        {
                            LookupQuestion::RustDeclarationPlacementTopology
                        }
                        (None, None, Some(identity), None, None) => LookupQuestion::Summary {
                            identity: decode_digest(&identity, "summary identity")?,
                        },
                        columns => {
                            return Err(StoreError::new(format!(
                                "read key `lookup` has no question in its columns: {columns:?}"
                            )));
                        }
                    }
                }
            };
            if !lookup_question_matches_kind(lookup_kind, &question) {
                return Err(StoreError::new(format!(
                    "lookup kind `{}` cannot carry question `{}`",
                    lookup_kind.stable_label(),
                    question.stable_label()
                )));
            }
            ReadKey::Lookup {
                kind: lookup_kind,
                question,
                digest: {
                    let answer = digest.as_deref().ok_or_else(|| {
                        if is_workspace_fact {
                            StoreError::corrupt("missing workspace fact answer")
                        } else {
                            missing("answer")
                        }
                    })?;
                    decode_digest(answer, "lookup answer").map_err(|error| {
                        if is_workspace_fact {
                            StoreError::corrupt(error.to_string())
                        } else {
                            error
                        }
                    })?
                },
            }
        }
        "artifact" => ReadKey::Artifact {
            id: DerivedArtifactId::new(
                artifact_kind_of(family.as_deref().ok_or_else(|| missing("kind"))?)?,
                decode_digest(
                    &subject.ok_or_else(|| missing("fingerprint"))?,
                    "artifact fingerprint",
                )?,
            ),
            rel_path: rel_path.map(|path| Box::from(path.as_str())),
        },
        "scope" => {
            let languages = languages.ok_or_else(|| missing("languages"))?;
            let mut scope = Vec::new();
            let mut unknown = Vec::new();
            let mut seen = std::collections::HashSet::new();
            let mut previous: Option<Language> = None;
            // Validate the entire CSV before refusing unknown vocabulary. An
            // unknown token cannot conceal a later empty/duplicate token or
            // a noncanonical order among the languages this reader knows.
            for label in languages.split(',') {
                if !seen.insert(label) {
                    return Err(StoreError::corrupt(format!(
                        "duplicate scope language {label:?}"
                    )));
                }
                if let Some(language) = known_language_label(label)? {
                    if previous.is_some_and(|previous| previous >= language) {
                        return Err(StoreError::corrupt(format!(
                            "noncanonical scope languages {languages:?}"
                        )));
                    }
                    previous = Some(language);
                    scope.push(language);
                } else {
                    unknown.push(label);
                }
            }
            if !unknown.is_empty() {
                return Err(StoreError::unsupported_read_key(format!(
                    "unknown scope language labels {unknown:?}"
                )));
            }
            ReadKey::Scope {
                languages: scope.into_boxed_slice(),
                identity: WorkspaceContentIdentity::from_digest(decode_digest(
                    &digest.ok_or_else(|| missing("identity"))?,
                    "scope identity",
                )?),
            }
        }
        "models" => ReadKey::Models(decode_digest(
            &digest.ok_or_else(|| missing("digest"))?,
            "model set",
        )?),
        "policy" => ReadKey::Policy {
            semantic_hash: decode_digest(
                &subject.ok_or_else(|| missing("semantic hash"))?,
                "policy semantic hash",
            )?,
            source: decode_digest(
                &digest.ok_or_else(|| missing("source digest"))?,
                "policy source",
            )?,
        },
        "configuration" => ReadKey::Configuration(decode_digest(
            &digest.ok_or_else(|| missing("digest"))?,
            "configuration",
        )?),
        "epoch" => ReadKey::Epoch(decode_digest(
            &digest.ok_or_else(|| missing("digest"))?,
            "epoch",
        )?),
        other => {
            return Err(StoreError::new(format!("unknown read key kind `{other}`")));
        }
    };
    let rebuilt = key.canonical_digest();
    if rebuilt.as_bytes().as_slice() != key_digest.as_slice() {
        return Err(StoreError::corrupt(format!(
            "read key `{kind}` did not rebuild to its stored identity {}",
            hex_of(&key_digest)
        )));
    }
    Ok(key)
}

fn lookup_question_matches_kind(kind: LookupKind, question: &LookupQuestion) -> bool {
    if matches!(
        kind,
        LookupKind::RustBoundTraitImplInventory | LookupKind::RustTraitsImplementedByInventory
    ) || matches!(question, LookupQuestion::RustPlacedDeclaration { .. })
    {
        return matches!(
            kind,
            LookupKind::RustBoundTraitImplInventory | LookupKind::RustTraitsImplementedByInventory
        ) && matches!(question, LookupQuestion::RustPlacedDeclaration { .. });
    }
    if kind == LookupKind::CertifiedDefinitionAnswer
        || matches!(question, LookupQuestion::CertifiedDefinition { .. })
    {
        return matches!(
            (kind, question),
            (
                LookupKind::CertifiedDefinitionAnswer,
                LookupQuestion::CertifiedDefinition { .. }
            )
        );
    }
    if kind == LookupKind::SelectedReceiverProof
        || matches!(question, LookupQuestion::SelectedReceiverProof(..))
    {
        return matches!(
            (kind, question),
            (
                LookupKind::SelectedReceiverProof,
                LookupQuestion::SelectedReceiverProof(..)
            )
        );
    }
    if kind == LookupKind::StoredSemanticIrPublication
        || matches!(question, LookupQuestion::StoredSemanticIrPublication(..))
    {
        return matches!(
            (kind, question),
            (
                LookupKind::StoredSemanticIrPublication,
                LookupQuestion::StoredSemanticIrPublication(..)
            )
        );
    }
    if let LookupKind::Derivation(id) = kind {
        return matches!(question, LookupQuestion::Derivation(q) if PersistedDerivationFamily::of(id.0).is_some_and(|family| family.admits(q)));
    }
    if matches!(question, LookupQuestion::Derivation(_)) {
        return false;
    }
    if kind == LookupKind::RustDropSubject
        || matches!(question, LookupQuestion::RustDropSubject { .. })
    {
        return matches!(
            (kind, question),
            (
                LookupKind::RustDropSubject,
                LookupQuestion::RustDropSubject { .. }
            )
        );
    }
    if kind == LookupKind::RustDropInventory
        || matches!(question, LookupQuestion::RustDropInventory { .. })
    {
        return matches!(
            (kind, question),
            (
                LookupKind::RustDropInventory,
                LookupQuestion::RustDropInventory { .. }
            )
        );
    }
    if kind == LookupKind::RustDeclarationPlacements
        || matches!(question, LookupQuestion::RustDeclarationPlacementTopology)
    {
        return kind == LookupKind::RustDeclarationPlacements
            && matches!(
                question,
                LookupQuestion::File { .. }
                    | LookupQuestion::RustDeclarationPlacementTopology
                    | LookupQuestion::Name {
                        language: Some(Language::Rust),
                        ..
                    }
            );
    }
    if matches!(
        kind,
        LookupKind::RustUnresolvedTraitImplInventory
            | LookupKind::RustModuleImportCandidateInventory
            | LookupKind::RustIdentifierOccurrenceInventory
            | LookupKind::RustAliasBlobInventory
            | LookupKind::RustMacroExpansionInventory
    ) {
        return matches!(
            question,
            LookupQuestion::Name {
                language: Some(Language::Rust),
                ..
            }
        );
    }
    if kind == LookupKind::RustMacroInvocations
        || matches!(question, LookupQuestion::RustMacroInvocations { .. })
    {
        return matches!(
            (kind, question),
            (
                LookupKind::RustMacroInvocations,
                LookupQuestion::RustMacroInvocations { .. }
            )
        );
    }
    if kind == LookupKind::RustCopyAbsence
        || matches!(question, LookupQuestion::RustCopyAbsence { .. })
    {
        return matches!(
            (kind, question),
            (
                LookupKind::RustCopyAbsence,
                LookupQuestion::RustCopyAbsence { .. }
            )
        );
    }
    if kind == LookupKind::ExternalSelection
        || matches!(question, LookupQuestion::ExternalSelection { .. })
    {
        return matches!(
            (kind, question),
            (
                LookupKind::ExternalSelection,
                LookupQuestion::ExternalSelection { .. }
            )
        );
    }
    if matches!(
        kind,
        LookupKind::StructuralNameInventory
            | LookupKind::StructuralRoleNameInventory
            | LookupKind::StructuralRecoveredInventory
            | LookupKind::StructuralUnreadItemInventory
    ) || matches!(
        question,
        LookupQuestion::StructuralName { .. }
            | LookupQuestion::StructuralRecovered { .. }
            | LookupQuestion::StructuralUnreadItem { .. }
            | LookupQuestion::StructuralRoleName { .. }
    ) {
        return matches!(
            (kind, question),
            (
                LookupKind::StructuralNameInventory,
                LookupQuestion::StructuralName { .. }
            ) | (
                LookupKind::StructuralRoleNameInventory,
                LookupQuestion::StructuralRoleName { .. }
            ) | (
                LookupKind::StructuralRecoveredInventory,
                LookupQuestion::StructuralRecovered { .. }
            ) | (
                LookupKind::StructuralUnreadItemInventory,
                LookupQuestion::StructuralUnreadItem { .. }
            )
        );
    }
    if kind == LookupKind::WorkspaceFact || matches!(question, LookupQuestion::WorkspaceFact { .. })
    {
        return matches!(
            (kind, question),
            (
                LookupKind::WorkspaceFact,
                LookupQuestion::WorkspaceFact { .. }
            )
        );
    }
    matches!(
        (kind, question),
        (
            LookupKind::ResolvedName
                | LookupKind::Definitions
                | LookupKind::IdentifierCandidates
                | LookupKind::ShortNameCandidates,
            LookupQuestion::Name { .. },
        ) | (
            LookupKind::DeclarationCandidates,
            LookupQuestion::Declaration { .. }
        ) | (LookupKind::Dispatch, LookupQuestion::CallSite { .. })
            | (
                LookupKind::ProcedureDispatch,
                LookupQuestion::CallSite { .. }
            )
            | (LookupKind::ArgumentClasses, LookupQuestion::CallSite { .. })
            | (
                LookupKind::ConditionalDispatch,
                LookupQuestion::ReceiverCallSite { .. }
            )
    ) || (!matches!(
        kind,
        LookupKind::ResolvedName
            | LookupKind::Definitions
            | LookupKind::IdentifierCandidates
            | LookupKind::ShortNameCandidates
            | LookupKind::Dispatch
            | LookupKind::ProcedureDispatch
            | LookupKind::ArgumentClasses
            | LookupKind::ConditionalDispatch
            | LookupKind::DeclarationCandidates
    ) && !matches!(
        question,
        LookupQuestion::Name { .. }
            | LookupQuestion::CallSite { .. }
            | LookupQuestion::ReceiverCallSite { .. }
    ))
}

/// The sorted language labels of one scope, as the one text column a scope
/// key is found and rebuilt by.
fn language_list(languages: &[Language]) -> String {
    languages
        .iter()
        .map(|language| language.config_label())
        .collect::<Vec<_>>()
        .join(",")
}

fn hex_of(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
}

fn decode_digest(bytes: &[u8], what: &str) -> Result<StableDigest> {
    let array = <[u8; 32]>::try_from(bytes)
        .map_err(|_| StoreError::new(format!("{what} digest has {} bytes, not 32", bytes.len())))?;
    Ok(StableDigest::from_array(array))
}

fn decode_oid(text: &str) -> Result<Oid> {
    text.parse()
        .map_err(|error| StoreError::new(format!("unreadable blob `{text}`: {error}")))
}

fn known_language_label(label: &str) -> Result<Option<Language>> {
    if label.trim().is_empty() || label.contains(',') {
        return Err(StoreError::corrupt(format!(
            "invalid scalar language label {label:?}"
        )));
    }
    if label == Language::None.config_label() {
        return Ok(Some(Language::None));
    }
    if let Some(language) = super::canonical_language_label(label) {
        return Ok(Some(language));
    }
    if Language::from_config_label(label).is_some() {
        return Err(StoreError::corrupt(format!(
            "noncanonical language label {label:?}"
        )));
    }
    // No character grammar is imposed on future labels we cannot interpret.
    Ok(None)
}

fn decode_language(label: &str) -> Result<Language> {
    known_language_label(label)?.ok_or_else(|| {
        StoreError::unsupported_read_key(format!("unknown language label `{label}`"))
    })
}

/// Every index family, so a label decodes to the variant that spells it.
const ALL_INDEX_FAMILIES: [IndexFamily; 9] = [
    IndexFamily::DefinitionExact,
    IndexFamily::DefinitionNormalizedTail,
    IndexFamily::DefinitionIdentifier,
    IndexFamily::ReferenceIdentifier,
    IndexFamily::ImportPathSegment,
    IndexFamily::PackageMembership,
    IndexFamily::Supertype,
    IndexFamily::SupertypeLookupPath,
    IndexFamily::PathSymbol,
];

/// Every derived-value lookup kind.
const ALL_LOOKUP_KINDS: [LookupKind; 40] = [
    LookupKind::CertifiedDefinitionAnswer,
    LookupKind::StoredSemanticIrPublication,
    LookupKind::SelectedReceiverProof,
    LookupKind::ResolvedName,
    LookupKind::Definitions,
    LookupKind::IdentifierCandidates,
    LookupKind::ShortNameCandidates,
    LookupKind::RustTraitsImplementedByInventory,
    LookupKind::RustBoundTraitImplInventory,
    LookupKind::RustUnresolvedTraitImplInventory,
    LookupKind::RustModuleImportCandidateInventory,
    LookupKind::RustDeclarationPlacements,
    LookupKind::RustIdentifierOccurrenceInventory,
    LookupKind::RustAliasBlobInventory,
    LookupKind::RustMacroExpansionInventory,
    LookupKind::DeclarationFacts,
    LookupKind::DeclarationCandidates,
    LookupKind::SignatureMetadata,
    LookupKind::Callers,
    LookupKind::Callees,
    LookupKind::Usages,
    LookupKind::Importers,
    LookupKind::ExtraPossibleImporters,
    LookupKind::ReferenceCandidates,
    LookupKind::Descendants,
    LookupKind::Dispatch,
    LookupKind::ProcedureDispatch,
    LookupKind::ArgumentClasses,
    LookupKind::ConditionalDispatch,
    LookupKind::ProcedureSummary,
    LookupKind::WorkspaceFact,
    LookupKind::StructuralNameInventory,
    LookupKind::StructuralRoleNameInventory,
    LookupKind::StructuralRecoveredInventory,
    LookupKind::StructuralUnreadItemInventory,
    LookupKind::RustCopyAbsence,
    LookupKind::RustDropSubject,
    LookupKind::RustDropInventory,
    LookupKind::ExternalSelection,
    LookupKind::RustMacroInvocations,
];

/// Every derived-artifact kind.
const ALL_ARTIFACT_KINDS: [DerivedArtifactKind; 8] = [
    DerivedArtifactKind::SemanticArtifact,
    DerivedArtifactKind::ProcedureSummary,
    DerivedArtifactKind::FlowSnapshot,
    DerivedArtifactKind::PolicyReport,
    DerivedArtifactKind::DerivedQueryLayer,
    DerivedArtifactKind::WorkspaceUsageGraph,
    DerivedArtifactKind::StructuralIndex,
    DerivedArtifactKind::PolicyEvaluationUnit,
];

fn index_family_of(label: &str) -> Result<IndexFamily> {
    ALL_INDEX_FAMILIES
        .into_iter()
        .find(|family| family.stable_label() == label)
        .ok_or_else(|| StoreError::unsupported_read_key(format!("unknown index family `{label}`")))
}

fn workspace_fact_family_of(label: &str) -> Result<WorkspaceFactFamily> {
    WorkspaceFactFamily::from_label(label).ok_or_else(|| {
        StoreError::unsupported_read_key(format!("unknown workspace fact family `{label}`"))
    })
}

fn lookup_kind_of(label: &str) -> Result<LookupKind> {
    ALL_LOOKUP_KINDS
        .into_iter()
        .find(|kind| kind.stable_label() == label)
        .ok_or_else(|| StoreError::unsupported_read_key(format!("unknown lookup kind `{label}`")))
}

fn artifact_kind_of(label: &str) -> Result<DerivedArtifactKind> {
    ALL_ARTIFACT_KINDS
        .into_iter()
        .find(|kind| kind.stable_label() == label)
        .ok_or_else(|| {
            StoreError::unsupported_read_key(format!("unknown derived artifact kind `{label}`"))
        })
}

#[cfg(test)]
pub(super) fn rust_drop_receipt_keys() -> Vec<ReadKey> {
    let digest = StableDigest::sha256(b"Drop receipt");
    vec![
        ReadKey::lookup(
            LookupKind::RustDropSubject,
            LookupQuestion::RustDropSubject {
                rel_path: "src/lib.rs".into(),
                blob: [0; 20],
                start_byte: 0,
                end_byte: 1,
            },
            digest,
        ),
        ReadKey::lookup(
            LookupKind::RustDropInventory,
            LookupQuestion::RustDropInventory {
                rel_path: "src/lib.rs".into(),
                blob: [0; 20],
                start_byte: 0,
                end_byte: 1,
                owning_unit: digest,
                module_path: "crate".into(),
                identity_digest: digest,
                config_digest: digest,
                proof_version: 1,
            },
            digest,
        ),
    ]
}

#[cfg(test)]
pub(super) fn workspace_fact_subjects() -> Vec<FactSubject> {
    let class = StableDigest::sha256(b"class");
    vec![
        FactSubject::Whole,
        FactSubject::Class { class },
        FactSubject::File {
            rel_path: "src/item.py".into(),
        },
        FactSubject::Named {
            name: "pkg.Item".into(),
        },
        FactSubject::NamedMember {
            owner: "pkg.Item".into(),
            member: "method".into(),
        },
        FactSubject::ClassMember {
            class,
            member: "method".into(),
        },
        FactSubject::name_group_member(vec!["pkg.A".into(), "pkg.B".into()], "method".into()),
        FactSubject::FileNamedMember {
            rel_path: "src/item.py".into(),
            owner: "pkg.Item".into(),
            member: "method".into(),
            environment: None,
        },
        FactSubject::FileNamedMember {
            rel_path: "src/item.py".into(),
            owner: "pkg.Item".into(),
            member: "method".into(),
            environment: Some(StableDigest::sha256(b"environment")),
        },
    ]
}

/// Test-only typed questions used by both real persisted receipt carriers.
#[cfg(test)]
pub(super) fn selected_receiver_proof_keys() -> Vec<ReadKey> {
    let mut keys = Vec::new();
    for parse_variant in [
        StoredSemanticIrParseVariant::Empty,
        StoredSemanticIrParseVariant::Digest([7; 32]),
    ] {
        let source = SelectedProofSource {
            storage_language: "csharp".into(),
            rel_path: "C.cs".into(),
            blob_oid: [3; 20],
            parse_variant,
            producer_epoch: "csharp-test-proof".into(),
        };
        let application = LocalResolutionIdentityDigest::new([4; 32]);
        for question in [
            SelectedReceiverProofQuestion::BaseReceiverContext {
                source: source.clone(),
                reference: LocalResolutionIdentityDigest::new([8; 32]),
            },
            SelectedReceiverProofQuestion::OwnerApplication {
                source: source.clone(),
                application,
            },
            SelectedReceiverProofQuestion::CurrentInstanceTransfer {
                source: source.clone(),
                application,
                receiver: LocalResolutionIdentityDigest::new([5; 32]),
                transfer_rule: LocalResolutionIdentityDigest::new([6; 32]),
            },
        ] {
            keys.push(ReadKey::lookup(
                LookupKind::SelectedReceiverProof,
                LookupQuestion::SelectedReceiverProof(question),
                StableDigest::sha256("observed answer"),
            ));
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, params};

    use super::*;
    use brokk_bifrost_semantic::analyzer::semantic::read_ledger::CertifiedDefinitionKind;

    #[test]
    fn original_selected_receiver_question_canonical_digests_are_unchanged() {
        let expected = [
            (
                "owner_application",
                false,
                "4d618c41771394270fc548f7c1dce0a122d117c75ac48f2d7d10c60cf6a264a2",
            ),
            (
                "current_instance_transfer",
                false,
                "70c2a5cff48fb51dbf147c54ba12ffac53e14c58f5af7ffaf186d68c7ad27380",
            ),
            (
                "owner_application",
                true,
                "7db4a8e3f09d10fc2cca3037ac6d0ab76a211c8e7dc51c10e8efaf12c792cbc5",
            ),
            (
                "current_instance_transfer",
                true,
                "dd09d397ee1e80f742fba034ec2905d8dfdf43fa0990e780712407472b5acf99",
            ),
        ];
        for key in selected_receiver_proof_keys() {
            let ReadKey::Lookup {
                question: LookupQuestion::SelectedReceiverProof(question),
                ..
            } = key
            else {
                unreachable!()
            };
            if let Some((_, _, digest)) = expected.iter().find(|(tag, variant, _)| {
                *tag == question.stable_label()
                    && *variant
                        == matches!(
                            question.source().parse_variant,
                            StoredSemanticIrParseVariant::Digest(_)
                        )
            }) {
                assert_eq!(question.canonical_digest().to_string(), *digest);
            }
        }
    }
    #[test]
    fn selected_receiver_proof_columns_round_trip_and_reject_malformed_shapes() {
        for key in selected_receiver_proof_keys() {
            let columns = ReadKeyColumns::of(&key).unwrap();
            assert_eq!(decode_columns(&columns).unwrap(), key);
            assert!(
                columns.name.is_none() && columns.subject.is_none() && columns.index_key.is_none()
            );
            for field in [
                "epoch",
                "application",
                "parse",
                "path",
                "oid",
                "tag",
                "receiver",
                "foreign",
            ] {
                let mut bad = ReadKeyColumns::of(&key).unwrap();
                match field {
                    "epoch" => bad.selected_resolution_epoch = Some(String::new()),
                    "application" => bad.selected_application_digest = Some(vec![0; 31]),
                    "parse" => bad.parse_variant_kind = None,
                    "path" => bad.rel_path = Some(String::new()),
                    "oid" => bad.blob_oid = None,
                    "tag" => bad.selected_receiver_question = None,
                    "receiver" => {
                        if bad.selected_receiver_question == Some("base_receiver_context") {
                            bad.selected_reference_digest = None;
                        } else if bad.selected_receiver_question == Some("owner_application") {
                            bad.selected_receiver_digest = Some(vec![0; 32]);
                        } else {
                            bad.selected_transfer_rule_digest = None;
                        }
                    }
                    "foreign" => bad.subject = Some(vec![0; 32]),
                    _ => unreachable!(),
                }
                assert!(decode_columns(&bad).is_err(), "{field}: {key:?}");
            }
            let mut future = ReadKeyColumns::of(&key).unwrap();
            future.family = Some("selected_receiver_proof:v2");
            assert!(
                decode_columns(&future)
                    .unwrap_err()
                    .is_unsupported_read_key()
            );
            for field in ["application", "receiver", "transfer rule", "reference"] {
                let mut malformed = ReadKeyColumns::of(&key).unwrap();
                malformed.family = future.family;
                let bytes = Some(vec![0; 31]);
                match field {
                    "application" => malformed.selected_application_digest = bytes,
                    "receiver" => malformed.selected_receiver_digest = bytes,
                    "transfer rule" => malformed.selected_transfer_rule_digest = bytes,
                    "reference" => malformed.selected_reference_digest = bytes,
                    _ => unreachable!(),
                }
                let error = decode_columns(&malformed).unwrap_err();
                assert!(!error.is_unsupported_read_key(), "{field}: {error}");
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10187: a new certificate arm could silently change existing persisted read-key columns"
    )]
    fn existing_read_key_columns_golden() {
        let digest = StableDigest::sha256(b"golden answer");
        let mut keys = vec![
            ReadKey::file(
                Language::Go,
                "src/main.go",
                Oid::zero(),
                brokk_bifrost_core::gitblob::ParseVariant::Empty,
            ),
            ReadKey::path_absent(Language::Go, "src/missing.go"),
            ReadKey::index(IndexFamily::DefinitionExact, b"main"),
            ReadKey::artifact(
                DerivedArtifactId::semantic_artifact(digest),
                Some("src/main.go"),
            ),
            ReadKey::scope(
                [Language::Go],
                WorkspaceContentIdentity::from_digest(digest),
            ),
            ReadKey::Models(digest),
            ReadKey::Policy {
                semantic_hash: digest,
                source: digest,
            },
            ReadKey::Configuration(digest),
            ReadKey::Epoch(digest),
        ];
        for kind in ALL_LOOKUP_KINDS.into_iter().filter(|kind| {
            !matches!(
                kind,
                LookupKind::SelectedReceiverProof
                    | LookupKind::RustBoundTraitImplInventory
                    | LookupKind::RustTraitsImplementedByInventory
                    | LookupKind::CertifiedDefinitionAnswer
                    | LookupKind::RustUnresolvedTraitImplInventory
                    | LookupKind::RustModuleImportCandidateInventory
                    | LookupKind::RustIdentifierOccurrenceInventory
                    | LookupKind::RustAliasBlobInventory
                    | LookupKind::RustMacroExpansionInventory
            )
        }) {
            let question = match kind {
                LookupKind::StoredSemanticIrPublication => {
                    LookupQuestion::StoredSemanticIrPublication(
                        StoredSemanticIrPublicationQuestion {
                            rel_path: "src/main.go".into(),
                            storage_language: "go".into(),
                            subject: [3; 32],
                            parse_variant: StoredSemanticIrParseVariant::Empty,
                        },
                    )
                }
                LookupKind::Derivation(_) => {
                    unreachable!("derivations have their own registered families")
                }
                LookupKind::RustDeclarationPlacements => LookupQuestion::File {
                    rel_path: "src/lib.rs".into(),
                },
                LookupKind::RustDropSubject => LookupQuestion::RustDropSubject {
                    rel_path: "src/lib.rs".into(),
                    blob: [0; 20],
                    start_byte: 0,
                    end_byte: 1,
                },
                LookupKind::RustDropInventory => LookupQuestion::RustDropInventory {
                    rel_path: "src/lib.rs".into(),
                    blob: [0; 20],
                    start_byte: 0,
                    end_byte: 1,
                    owning_unit: digest,
                    module_path: "crate".into(),
                    identity_digest: digest,
                    config_digest: digest,
                    proof_version: 1,
                },
                LookupKind::RustMacroInvocations => LookupQuestion::RustMacroInvocations {
                    unit_key: digest,
                    module_path: "crate".into(),
                    macro_name: "unknown".into(),
                    decided: false,
                },
                LookupKind::RustCopyAbsence => LookupQuestion::RustCopyAbsence {
                    owning_unit: digest,
                    target_unit: digest,
                    module_path: "crate".into(),
                    target_identity_digest: digest,
                    census_version: 1,
                    config_digest: digest,
                    producer_digest: digest,
                },
                LookupKind::StructuralNameInventory => LookupQuestion::StructuralName {
                    language: Language::Go,
                    name: "main".into(),
                    authority: digest,
                },
                LookupKind::StructuralRecoveredInventory => LookupQuestion::StructuralRecovered {
                    language: Language::Go,
                    authority: digest,
                },
                LookupKind::StructuralUnreadItemInventory => LookupQuestion::StructuralUnreadItem {
                    language: Language::Go,
                    authority: digest,
                },
                LookupKind::StructuralRoleNameInventory => LookupQuestion::StructuralRoleName {
                    language: Language::Go,
                    role: Role::Callee,
                    name: "main".into(),
                    keyword: false,
                    authority: digest,
                },
                LookupKind::ExternalSelection => LookupQuestion::ExternalSelection {
                    question_digest: [5; 32],
                },
                LookupKind::WorkspaceFact => LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::from_label("jvm_selected_root_presence").unwrap(),
                    language: Language::Java,
                    subject: FactSubject::Named {
                        name: "java.lang.Object".into(),
                    },
                },
                LookupKind::ResolvedName
                | LookupKind::Definitions
                | LookupKind::IdentifierCandidates
                | LookupKind::ShortNameCandidates => LookupQuestion::Name {
                    language: Some(Language::Go),
                    name: "main".into(),
                },
                LookupKind::DeclarationCandidates => LookupQuestion::Declaration {
                    rel_path: "src/main.go".into(),
                    fq_name: "main".into(),
                    kind: CodeUnitType::Function,
                    signature: None,
                },
                LookupKind::Dispatch
                | LookupKind::ProcedureDispatch
                | LookupKind::ArgumentClasses => LookupQuestion::CallSite {
                    rel_path: "src/main.go".into(),
                    procedure: digest,
                    site: CallSiteLocator { ordinal: 0 },
                },
                LookupKind::ConditionalDispatch => LookupQuestion::ReceiverCallSite {
                    rel_path: "src/main.go".into(),
                    procedure: digest,
                    site: CallSiteLocator { ordinal: 0 },
                    receiver_class: "Array".into(),
                },
                _ => LookupQuestion::File {
                    rel_path: "src/main.go".into(),
                },
            };
            keys.push(ReadKey::lookup(kind, question, digest));
        }
        let topology = ReadKey::lookup(
            LookupKind::RustDeclarationPlacements,
            LookupQuestion::RustDeclarationPlacementTopology,
            digest,
        );
        assert_eq!(
            decode_columns(&ReadKeyColumns::of(&topology).unwrap()).unwrap(),
            topology
        );
        keys.push(topology);
        let family = PersistedDerivationFamily::of("derivation:unit_summary:v1").unwrap();
        keys.push(ReadKey::lookup(
            LookupKind::Derivation(family.id),
            LookupQuestion::Derivation(DerivationQuestion {
                language: Some(Language::Rust),
                subject: Some([7; 32]),
                rel_path: None,
                name: None,
            }),
            digest,
        ));
        let case = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/read-key-columns/expected.txt");
        let actual = {
            let mut rendered = String::new();
            for key in &keys {
                let columns = ReadKeyColumns::of(key).unwrap();
                rendered.push_str(&format!("{:?}: kind={} family={:?} languages={:?} path={:?} name={:?} index={:?} blob={:?} subject={:?} start={:?} end={:?} digest={:?} ordinal={:?} decl_kind={:?} signature={:?} fact_family={:?} fact_member={:?} fact_names={:?} copy_owner={:?} copy_target={:?} copy_path={:?} copy_identity={:?} copy_census={:?} copy_config={:?} copy_producer={:?} parse_kind={:?} parse_digest={:?} key_digest={:?}\n",
                    key.stable_label(), columns.kind, columns.family, columns.languages, columns.rel_path, columns.name,
                    columns.index_key, columns.blob_oid, columns.subject, columns.start_byte, columns.end_byte,
                    columns.digest, columns.site_ordinal, columns.decl_kind, columns.decl_signature,
                    columns.workspace_fact_family, columns.fact_member, columns.fact_names, columns.copy_owning_unit,
                    columns.copy_target_unit, columns.copy_module_path, columns.copy_target_identity_digest,
                    columns.copy_census_version, columns.copy_config_digest, columns.copy_producer_digest,
                    columns.parse_variant_kind, columns.parse_variant_digest, columns.key_digest));
            }
            rendered
        };
        if std::env::var_os("BIFROST_BLESS").is_some() {
            std::fs::write(&case, &actual).expect("write read-key golden");
        }
        assert_eq!(
            std::fs::read_to_string(&case).expect("read read-key golden"),
            actual,
            "read-key columns changed; use BIFROST_BLESS=1 to update"
        );
    }

    #[test]
    #[should_panic(
        expected = "a certified definition key is not persisted until #10325 adds its schema with a migration"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#10187: certified definition columns violated both persisted read schemas"
    )]
    fn certified_definition_keys_cannot_be_encoded() {
        let key = ReadKey::lookup(
            LookupKind::CertifiedDefinitionAnswer,
            LookupQuestion::certified_definition(
                CertifiedDefinitionKind::Exact,
                "pkg.target",
                [Language::Rust],
            ),
            StableDigest::sha256(b"answer"),
        );
        ReadKeyColumns::of(&key).unwrap();
    }

    /// A memory-only Derivation lookup is refused with an error, not a
    /// panic, so a publication path that misses the ledger gate fails in
    /// the store instead of crashing it or writing an unreplayable key.
    #[test]
    fn a_memory_only_key_is_refused_with_an_error() {
        let family =
            PersistedDerivationFamily::of("derivation:rust_call_site_resolution:v1").unwrap();
        assert!(family.memory_only);
        let key = ReadKey::lookup(
            LookupKind::Derivation(family.id),
            LookupQuestion::Derivation(DerivationQuestion {
                language: Some(Language::Rust),
                subject: Some([7; 32]),
                rel_path: Some("src/lib.rs".into()),
                name: Some("0..3".into()),
            }),
            StableDigest::sha256(b"site answer"),
        );
        assert!(!key.is_persistable());
        let error = ReadKeyColumns::of(&key).err().expect("refused");
        assert!(error.to_string().contains("memory-only"), "{error}");
    }

    #[test]
    fn stored_publication_codec_round_trips_raw_language_and_variants() {
        for variant in [
            StoredSemanticIrParseVariant::Empty,
            StoredSemanticIrParseVariant::Digest([7; 32]),
        ] {
            for answer in [
                brokk_bifrost_semantic::analyzer::semantic::read_ledger::StoredSemanticIrPublicationAnswer::NoHead,
                brokk_bifrost_semantic::analyzer::semantic::read_ledger::StoredSemanticIrPublicationAnswer::StaleEpoch,
                brokk_bifrost_semantic::analyzer::semantic::read_ledger::StoredSemanticIrPublicationAnswer::ContentMismatch,
                brokk_bifrost_semantic::analyzer::semantic::read_ledger::StoredSemanticIrPublicationAnswer::Present { active_epoch: "epoch-x".into(), row_digest: [9; 32] },
            ] {
                let key = ReadKey::lookup(
                    LookupKind::StoredSemanticIrPublication,
                    LookupQuestion::StoredSemanticIrPublication(StoredSemanticIrPublicationQuestion {
                        rel_path: "src/File.kt".into(),
                        storage_language: "raw-kotlin-key".into(),
                        subject: [3; 32],
                        parse_variant: variant,
                    }),
                    answer.canonical_digest(),
                );
                let columns = ReadKeyColumns::of(&key).unwrap();
                assert_eq!(columns.languages.as_deref(), Some("raw-kotlin-key"));
                assert_eq!(decode_columns(&columns).unwrap(), key);
            }
        }
    }

    #[test]
    fn retired_derivation_read_sets_decode_and_replay_as_misses() {
        use brokk_bifrost_core::retention_budget::{RetainedBytes, RetentionBudget};
        use brokk_bifrost_semantic::analyzer::semantic::derivation::*;
        use std::sync::Arc;

        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        struct Binding;
        impl RetainedBytes for Binding {
            fn retained_bytes(&self) -> usize {
                std::mem::size_of::<Self>()
            }
        }
        impl DerivationRevision for Binding {
            fn is_established(&self) -> bool {
                true
            }
        }
        impl DerivationAuthority for Binding {
            fn retention_refusal(&self) -> Option<NotReusableCause> {
                None
            }
        }
        struct NoInputs;
        impl BaseInputs<Binding, Binding> for NoInputs {
            fn unchanged(&self, _: &ReadKey, _: &Binding, _: &Binding, _: &Binding) -> bool {
                panic!("retired kinds cannot verify inputs")
            }
        }
        struct NoCapture;
        impl CaptureHook<Binding, Binding> for NoCapture {
            fn capture(&self, _: &Binding, _: &Binding, _: &mut dyn FnMut()) -> CaptureReceipt {
                panic!("retired kinds cannot compute")
            }
            fn verify(&self, _: &Binding, _: &Binding, _: &mut dyn FnMut() -> bool) -> bool {
                panic!("retired kinds cannot verify")
            }
            fn verify_base_input(
                &self,
                _: &Binding,
                _: &Binding,
                _: &mut dyn FnMut() -> bool,
            ) -> bool {
                panic!("retired kinds cannot verify base inputs")
            }
            fn report_unattributed(&self) {
                panic!("unexpected capture")
            }
            fn report_execution_dependence(&self, _: NotReusableCause) {
                panic!("unexpected capture")
            }
            fn report_verdict(&self, _: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict) {
                panic!("unexpected capture")
            }
            fn forward_verdict(
                &self,
                _: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
            ) {
                panic!("unexpected capture")
            }
            fn report_reuse_refusal(&self, _: NotReusableCause) {
                panic!("unexpected capture")
            }
            fn report_persistence_refusals(&self, _: usize) {
                panic!("unexpected capture")
            }
            fn replay_reasons(&self, _: &[String]) {
                panic!("unexpected capture")
            }
            fn record(&self, _: ReadKey) {
                panic!("unexpected capture")
            }
        }
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let engine = DerivationEngine::new(&budget, Arc::new(NoCapture), Arc::new(NoInputs));
        let conn = Connection::open_in_memory().unwrap();
        for (label, subject, path, name) in [
            (
                "derivation:rust_local_glob_name_absence:v1",
                None,
                Some("src/lib.rs"),
                Some(r#"[0,["crate","exports"],"type","str"]"#),
            ),
            (
                "derivation:rust_local_glob_name_absence:v2",
                None,
                Some("src/lib.rs"),
                Some(r#"[0,["crate","exports"],"type","str"]"#),
            ),
            ("derivation:rust_selection_content:v1", None, None, None),
            ("derivation:rust_selection_content:v2", None, None, None),
            ("derivation:rust_unit_set:v1", None, None, None),
            (
                "derivation:rust_unit_inputs:v1",
                Some(vec![7u8; 32]),
                None,
                None,
            ),
            (
                "derivation:rust_unit_inputs:v2",
                Some(vec![7u8; 32]),
                None,
                None,
            ),
            (
                "derivation:rust_forward_scope_witness:v1",
                Some(vec![7u8; 32]),
                Some("src/lib.rs"),
                None,
            ),
            (
                "derivation:rust_call_site_resolution:v1",
                Some(vec![7u8; 32]),
                Some("src/lib.rs"),
                Some("0:3"),
            ),
        ] {
            let family = PersistedDerivationFamily::of(label).unwrap();
            let key = ReadKey::lookup(
                LookupKind::Derivation(family.id),
                LookupQuestion::Derivation(DerivationQuestion {
                    language: Some(Language::Rust),
                    subject: subject.as_ref().map(|v| v.as_slice().try_into().unwrap()),
                    rel_path: path.map(Into::into),
                    name: name.map(Into::into),
                }),
                StableDigest::sha256(b"retired answer"),
            );
            // Construct historical stored columns directly: the call-site arm
            // is memory-only and the current encoder correctly refuses it.
            let decoded = conn.query_row(
                "SELECT ?1, 'lookup', ?2, 'rust', ?3, ?4, NULL, NULL, ?5, NULL, NULL, ?6, NULL, NULL, NULL, NULL, NULL, NULL",
                params![key.canonical_digest().as_bytes().as_slice(), label, path, name, subject, StableDigest::sha256(b"retired answer").as_bytes().as_slice()],
                |row| Ok(decode_read_key(row).unwrap()),
            ).unwrap();
            assert_eq!(decoded, key, "{label}");
            let ReadKey::Lookup {
                kind: LookupKind::Derivation(id),
                question: LookupQuestion::Derivation(question),
                ..
            } = decoded
            else {
                panic!("expected derivation")
            };
            assert!(
                matches!(
                    engine.replay(id, &question, Binding, Binding),
                    ReplayedDemand::Unavailable(_)
                ),
                "{label}"
            );
        }
    }

    #[test]
    fn derivation_families_round_trip_and_reject_malformed_rows() {
        let schema = include_str!("../../../../bifrost-core/migrations/cache/current-schema.sql");
        let start = schema.find("CREATE TABLE \"policy_read_keys\"(").unwrap();
        let end = start + schema[start..].find(") STRICT;").unwrap() + ") STRICT;".len();
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(&schema[start..end]).unwrap();
        let subject = Some([7; 32]);
        let rust = Some(Language::Rust);
        let answer = StableDigest::sha256(b"derivation answer");
        for (label, language, subject, rel_path, name) in [
            (
                "derivation:rust_local_glob_name_absence:v3",
                rust,
                None,
                Some("src/lib.rs"),
                Some(r#"[0,["crate","exports"],"type","str"]"#),
            ),
            (
                "derivation:rust_selected_file_unit_set:v1",
                rust,
                None,
                Some("src/lib.rs"),
                None,
            ),
            (
                "derivation:rust_selected_unit_content_identity:v1",
                rust,
                subject,
                None,
                None,
            ),
            ("derivation:unit_summary:v1", rust, subject, None, None),
            (
                "derivation:rust_selected_units_known:v1",
                rust,
                None,
                None,
                None,
            ),
            (
                "derivation:rust_file_units:v1",
                rust,
                None,
                Some("src/lib.rs"),
                None,
            ),
            (
                "derivation:rust_broad_file_units:v1",
                rust,
                None,
                Some("src/off.rs"),
                None,
            ),
            ("derivation:rust_unit_naming:v1", rust, subject, None, None),
            (
                "derivation:rust_unit_dependency_identities:v1",
                rust,
                subject,
                None,
                None,
            ),
            ("derivation:rust_unit_inputs:v1", rust, subject, None, None),
            ("derivation:rust_unit_inputs:v2", rust, subject, None, None),
            ("derivation:rust_unit_inputs:v3", rust, subject, None, None),
            ("derivation:rust_unit_inputs:v4", rust, subject, None, None),
            (
                "derivation:rust_unit_dependents:v1",
                rust,
                subject,
                None,
                None,
            ),
            (
                "derivation:rust_package_units:v1",
                rust,
                None,
                None,
                Some("pkg"),
            ),
            (
                "derivation:rust_crate_name_units:v2",
                rust,
                None,
                None,
                Some("dep_crate"),
            ),
            (
                "derivation:rust_detached_file_units:v1",
                rust,
                None,
                Some("src/off.rs"),
                None,
            ),
            (
                "derivation:rust_detached_file_units:v2",
                rust,
                None,
                Some("src/off.rs"),
                None,
            ),
            ("derivation:rust_unit_routes:v1", rust, subject, None, None),
            ("derivation:rust_unit_routes:v2", rust, subject, None, None),
            (
                "derivation:rust_target_reachability:v2",
                rust,
                subject,
                None,
                None,
            ),
            (
                "derivation:rust_unit_package_rows:v1",
                rust,
                subject,
                None,
                None,
            ),
            // Historical read sets remain decodable even without a live kind.
            ("derivation:rust_route_directory:v1", None, None, None, None),
            ("derivation:rust_route_index:v1", None, None, None, None),
            (
                "derivation:rust_selection_content:v1",
                rust,
                None,
                None,
                None,
            ),
        ] {
            let family = PersistedDerivationFamily::of(label).unwrap();
            let question = DerivationQuestion {
                language,
                subject,
                rel_path: rel_path.map(Into::into),
                name: name.map(Into::into),
            };
            let key = ReadKey::lookup(
                LookupKind::Derivation(family.id),
                LookupQuestion::Derivation(question.clone()),
                answer,
            );
            let columns = ReadKeyColumns::of(&key).unwrap();
            connection.execute(
                "INSERT INTO policy_read_keys(key_digest, kind, family, languages, subject, rel_path, name, digest) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![columns.key_digest.as_slice(), columns.kind, columns.family, columns.languages, columns.subject, columns.rel_path, columns.name, columns.digest],
            ).unwrap();
            let read = |digest: &[u8]| {
                connection.query_row(
                    "SELECT key_digest, kind, family, languages, rel_path, name, index_key, blob_oid, subject, start_byte, end_byte, digest, site_ordinal, decl_kind, decl_signature, workspace_fact_family, fact_member, fact_names, copy_owning_unit, copy_target_unit, copy_module_path, copy_target_identity_digest, copy_census_version, copy_config_digest, copy_producer_digest, parse_variant_kind, parse_variant_digest, structural_role, structural_keyword, drop_owning_unit, drop_module_path, drop_identity_digest, drop_config_digest, drop_proof_version FROM policy_read_keys WHERE key_digest = ?1",
                    [digest],
                    |row| Ok(decode_read_key(row)),
                ).unwrap()
            };
            assert_eq!(read(&columns.key_digest), Ok(key.clone()), "{label}");
            // Recompute the canonical digest after changing the question so
            // these controls test exact field admission, not a stale key hash.
            for field in ["languages", "subject", "rel_path", "name"] {
                let mut malformed = question.clone();
                let value = match field {
                    "languages" => {
                        malformed.language = if language.is_some() { None } else { rust };
                        malformed
                            .language
                            .map_or(rusqlite::types::Value::Null, |language| {
                                language.config_label().to_owned().into()
                            })
                    }
                    "subject" => {
                        malformed.subject = if subject.is_some() {
                            None
                        } else {
                            Some([8; 32])
                        };
                        malformed
                            .subject
                            .map_or(rusqlite::types::Value::Null, |subject| {
                                subject.to_vec().into()
                            })
                    }
                    "rel_path" => {
                        malformed.rel_path = if rel_path.is_some() {
                            None
                        } else {
                            Some("extra.rs".into())
                        };
                        malformed
                            .rel_path
                            .as_deref()
                            .map_or(rusqlite::types::Value::Null, |path| path.to_owned().into())
                    }
                    "name" => {
                        malformed.name = if name.is_some() {
                            None
                        } else {
                            Some("extra".into())
                        };
                        malformed
                            .name
                            .as_deref()
                            .map_or(rusqlite::types::Value::Null, |name| name.to_owned().into())
                    }
                    _ => unreachable!(),
                };
                let malformed_digest = ReadKey::lookup(
                    LookupKind::Derivation(family.id),
                    LookupQuestion::Derivation(malformed),
                    answer,
                )
                .canonical_digest();
                connection.execute_batch("SAVEPOINT malformed").unwrap();
                connection.execute(
                    &format!("UPDATE policy_read_keys SET {field} = ?2, key_digest = ?3 WHERE key_digest = ?1"),
                    params![columns.key_digest.as_slice(), value, malformed_digest.as_bytes().as_slice()],
                ).unwrap();
                let error = read(malformed_digest.as_bytes()).unwrap_err();
                assert!(
                    !error.is_unsupported_read_key(),
                    "{label}: {field}: {error:?}"
                );
                connection
                    .execute_batch("ROLLBACK TO malformed; RELEASE malformed")
                    .unwrap();
            }
            for sql in [
                "UPDATE policy_read_keys SET family = 'derivation:unknown:v1' WHERE key_digest = ?1",
                "UPDATE policy_read_keys SET family = 'derivation:unit_summary:v2' WHERE key_digest = ?1",
                "UPDATE policy_read_keys SET key_digest = zeroblob(32) WHERE key_digest = ?1",
            ] {
                connection.execute_batch("SAVEPOINT malformed").unwrap();
                connection
                    .execute(sql, [columns.key_digest.as_slice()])
                    .unwrap();
                let digest = if sql.contains("key_digest = zeroblob") {
                    &[0; 32]
                } else {
                    &columns.key_digest
                };
                let error = read(digest).unwrap_err();
                assert_eq!(
                    error.is_unsupported_read_key(),
                    digest != &[0; 32],
                    "{label}: {sql}: {error:?}"
                );
                connection
                    .execute_batch("ROLLBACK TO malformed; RELEASE malformed")
                    .unwrap();
            }
        }
    }

    #[test]
    fn declaration_candidates_use_the_existing_declaration_columns() {
        let key = ReadKey::lookup(
            LookupKind::DeclarationCandidates,
            LookupQuestion::Declaration {
                rel_path: "src/Registry.java".into(),
                fq_name: "fixture.Registry.register".into(),
                kind: CodeUnitType::Function,
                signature: Some("()".to_owned()),
            },
            StableDigest::sha256(b"candidates"),
        );
        let columns = ReadKeyColumns::of(&key).unwrap();
        assert_eq!(columns.family, Some("declaration_candidates"));
        assert_eq!(
            columns.decl_kind,
            Some(CodeUnitType::Function.identity_label())
        );
        assert_eq!(decode_columns(&columns).unwrap(), key);
    }

    #[test]
    fn rust_placed_declaration_round_trip_and_requires_bound_inventory() {
        let question = LookupQuestion::RustPlacedDeclaration {
            blob: [7; 20],
            declaration: u32::MAX,
            rel_path: "src/lib.rs".into(),
        };
        for placed_kind in [
            LookupKind::RustBoundTraitImplInventory,
            LookupKind::RustTraitsImplementedByInventory,
        ] {
            let key = ReadKey::lookup(
                placed_kind,
                question.clone(),
                StableDigest::sha256(b"bound inventory"),
            );
            let columns = ReadKeyColumns::of(&key).unwrap();
            assert_eq!(decode_columns(&columns).unwrap(), key);
            for kind in ALL_LOOKUP_KINDS {
                assert_eq!(
                    lookup_question_matches_kind(kind, &question),
                    matches!(
                        kind,
                        LookupKind::RustBoundTraitImplInventory
                            | LookupKind::RustTraitsImplementedByInventory
                    )
                );
            }
            for language in [None, Some("go".to_string())] {
                let mut malformed = ReadKeyColumns::of(&key).unwrap();
                malformed.languages = language;
                assert!(decode_columns(&malformed).is_err());
            }
        }
    }

    #[test]
    fn rust_inventory_questions_round_trip_and_require_rust() {
        for kind in [
            LookupKind::RustUnresolvedTraitImplInventory,
            LookupKind::RustModuleImportCandidateInventory,
            LookupKind::RustIdentifierOccurrenceInventory,
            LookupKind::RustAliasBlobInventory,
            LookupKind::RustMacroExpansionInventory,
        ] {
            let key = ReadKey::lookup(
                kind,
                LookupQuestion::Name {
                    language: Some(Language::Rust),
                    name: "Clone".into(),
                },
                StableDigest::sha256(b"inventory"),
            );
            let columns = ReadKeyColumns::of(&key).unwrap();
            assert_eq!(decode_columns(&columns).unwrap(), key);
            for language in [None, Some(Language::Go)] {
                assert!(!lookup_question_matches_kind(
                    kind,
                    &LookupQuestion::Name {
                        language,
                        name: "Clone".into(),
                    }
                ));
            }
            assert!(!lookup_question_matches_kind(
                kind,
                &LookupQuestion::File {
                    rel_path: "src/lib.rs".into(),
                }
            ));
        }
    }

    #[test]
    fn structural_inventory_questions_round_trip_through_read_columns() {
        let authority = StableDigest::sha256(b"selection");
        let answer = StableDigest::sha256(b"inventory");
        for key in [
            ReadKey::lookup(
                LookupKind::StructuralRoleNameInventory,
                LookupQuestion::StructuralRoleName {
                    language: Language::Rust,
                    role: Role::Callee,
                    name: "put".into(),
                    keyword: false,
                    authority,
                },
                answer,
            ),
            ReadKey::lookup(
                LookupKind::StructuralNameInventory,
                LookupQuestion::StructuralName {
                    language: Language::Rust,
                    name: "put".into(),
                    authority,
                },
                answer,
            ),
            ReadKey::lookup(
                LookupKind::StructuralRecoveredInventory,
                LookupQuestion::StructuralRecovered {
                    language: Language::Rust,
                    authority,
                },
                answer,
            ),
            ReadKey::lookup(
                LookupKind::StructuralUnreadItemInventory,
                LookupQuestion::StructuralUnreadItem {
                    language: Language::Rust,
                    authority,
                },
                answer,
            ),
        ] {
            assert_eq!(
                decode_columns(&ReadKeyColumns::of(&key).unwrap()).unwrap(),
                key
            );
            if matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::StructuralRoleNameInventory,
                    ..
                }
            ) {
                let mut malformed = ReadKeyColumns::of(&key).unwrap();
                malformed.structural_role = None;
                assert!(decode_columns(&malformed).is_err());
                let mut malformed = ReadKeyColumns::of(&key).unwrap();
                malformed.structural_keyword = None;
                assert!(decode_columns(&malformed).is_err());
            } else {
                let mut malformed = ReadKeyColumns::of(&key).unwrap();
                malformed.structural_keyword = Some(1);
                assert!(decode_columns(&malformed).is_err());
            }
            if matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::StructuralUnreadItemInventory,
                    ..
                }
            ) {
                let mut malformed = ReadKeyColumns::of(&key).unwrap();
                malformed.name = Some("unexpected".into());
                assert!(decode_columns(&malformed).is_err());
                assert!(!lookup_question_matches_kind(
                    LookupKind::StructuralUnreadItemInventory,
                    &LookupQuestion::StructuralRecovered {
                        language: Language::Rust,
                        authority
                    },
                ));
            }
        }
    }

    #[test]
    fn rust_drop_inventory_question_round_trips_typed_columns() {
        let key = ReadKey::lookup(
            LookupKind::RustDropInventory,
            LookupQuestion::RustDropInventory {
                rel_path: "src/lib.rs".into(),
                blob: [0; 20],
                start_byte: 0,
                end_byte: 1,
                owning_unit: StableDigest::sha256(b"owner"),
                module_path: "crate::resource".into(),
                identity_digest: StableDigest::sha256(b"Resource"),
                config_digest: StableDigest::sha256(b"config"),
                proof_version: 1,
            },
            StableDigest::sha256(b"answer"),
        );
        let columns = ReadKeyColumns::of(&key).unwrap();
        assert_eq!(decode_columns(&columns).unwrap(), key);
        let mut malformed = columns;
        malformed.drop_identity_digest = None;
        assert!(decode_columns(&malformed).is_err());
        assert!(!lookup_question_matches_kind(
            LookupKind::RustCopyAbsence,
            match &key {
                ReadKey::Lookup { question, .. } => question,
                _ => unreachable!(),
            }
        ));
    }

    #[test]
    fn rust_copy_absence_question_round_trips_typed_columns() {
        let key = ReadKey::lookup(
            LookupKind::RustCopyAbsence,
            LookupQuestion::RustCopyAbsence {
                owning_unit: StableDigest::sha256(b"owner"),
                target_unit: StableDigest::sha256(b"target"),
                module_path: "crate::resource".into(),
                target_identity_digest: StableDigest::sha256(b"Resource"),
                census_version: 1,
                config_digest: StableDigest::sha256(b"cfg"),
                producer_digest: StableDigest::sha256(b"producer"),
            },
            StableDigest::sha256(b"absent"),
        );
        assert_eq!(
            decode_columns(&ReadKeyColumns::of(&key).unwrap()).unwrap(),
            key
        );
        let mut malformed = ReadKeyColumns::of(&key).unwrap();
        malformed.copy_target_unit = None;
        assert!(decode_columns(&malformed).is_err());
    }

    #[test]
    fn rust_macro_invocation_question_round_trips_and_rejects_missing_or_stray_fields() {
        let key = ReadKey::lookup(
            LookupKind::RustMacroInvocations,
            LookupQuestion::RustMacroInvocations {
                unit_key: StableDigest::sha256(b"dependency"),
                module_path: "crate::event".into(),
                macro_name: "unknown".into(),
                decided: false,
            },
            StableDigest::sha256(b"invocations"),
        );
        let columns = ReadKeyColumns::of(&key).unwrap();
        assert_eq!(decode_columns(&columns).unwrap(), key);
        for field in ["subject", "rel_path", "name", "languages"] {
            let mut malformed = ReadKeyColumns::of(&key).unwrap();
            match field {
                "subject" => malformed.subject = None,
                "rel_path" => malformed.rel_path = None,
                "name" => malformed.name = None,
                "languages" => malformed.languages = Some("rust".into()),
                _ => unreachable!(),
            }
            assert!(decode_columns(&malformed).is_err(), "{field}");
        }
    }

    #[test]
    fn external_selection_uses_the_lookup_columns_and_fails_closed_on_malformed_rows() {
        let key = ReadKey::lookup(
            LookupKind::ExternalSelection,
            LookupQuestion::ExternalSelection {
                question_digest: [5; 32],
            },
            StableDigest::sha256(b"external answer"),
        );
        let columns = ReadKeyColumns::of(&key).unwrap();
        assert_eq!(columns.kind, "lookup");
        assert_eq!(columns.family, Some("external_selection"));
        assert_eq!(columns.subject.as_deref(), Some([5_u8; 32].as_slice()));
        assert_eq!(decode_columns(&columns).unwrap(), key);

        let mut stray = ReadKeyColumns::of(&key).unwrap();
        stray.rel_path = Some("src/Main.java".to_owned());
        assert!(decode_columns(&stray).is_err());
        let mut missing = ReadKeyColumns::of(&key).unwrap();
        missing.subject = None;
        assert!(decode_columns(&missing).is_err());

        // A kind and a question of different shapes never pair.
        assert!(!lookup_question_matches_kind(
            LookupKind::Callers,
            &LookupQuestion::ExternalSelection {
                question_digest: [5; 32]
            }
        ));
        assert!(!lookup_question_matches_kind(
            LookupKind::ExternalSelection,
            &LookupQuestion::Summary {
                identity: StableDigest::sha256(b"summary")
            }
        ));
    }

    #[test]
    fn adding_external_selection_leaves_existing_lookup_encodings_unchanged() {
        // Digests recorded on the base commit before the variant existed.
        let answer = StableDigest::sha256(b"answer");
        let pinned = [
            (
                ReadKey::lookup(
                    LookupKind::ProcedureSummary,
                    LookupQuestion::Summary {
                        identity: StableDigest::sha256(b"summary"),
                    },
                    answer,
                ),
                "d01b2a3cf4ced479472461395d2565805dcdc60c5de8c0e07b434f3c35aa44a2",
            ),
            (
                ReadKey::lookup(
                    LookupKind::Callers,
                    LookupQuestion::File {
                        rel_path: "src/a.rs".into(),
                    },
                    answer,
                ),
                "89d9a2e0a682d9b53c5ef6794b916d7c2cc8da1256433fe2ba6f4c989e82c834",
            ),
            (
                ReadKey::lookup(
                    LookupKind::ResolvedName,
                    LookupQuestion::Name {
                        language: Some(Language::Rust),
                        name: "crate::a::f".into(),
                    },
                    answer,
                ),
                "f9f38cbc3a535e77a3f787def1df2df6c02eb799c7cc9b2f9c2e21b84c6ede3f",
            ),
        ];
        for (key, expected) in pinned {
            assert_eq!(key.canonical_digest().to_string(), expected, "{key:?}");
        }
    }

    #[test]
    fn file_receipts_preserve_legacy_encoding_and_round_trip_variants() {
        use brokk_bifrost_core::gitblob::ParseVariant;
        let oid = Oid::from_bytes(&[1; 20]).unwrap();
        let legacy = ReadKey::file(Language::Rust, "lib.rs", oid, ParseVariant::Empty);
        let columns = ReadKeyColumns::of(&legacy).unwrap();
        // Fixed base-branch canonical spelling; no optional field was present.
        assert_eq!(
            legacy.canonical_digest().to_string(),
            "8ead77b582602a575e7474157927d7c1c3ff56e55427ef0824220a9283e253aa"
        );
        assert_eq!(columns.digest, None);
        assert_eq!(columns.languages.as_deref(), Some("rust"));
        assert_eq!(columns.rel_path.as_deref(), Some("lib.rs"));
        assert_eq!(
            columns.blob_oid.as_deref(),
            Some("0101010101010101010101010101010101010101")
        );
        assert_eq!(decode_columns(&columns).unwrap(), legacy);
        let selected = ReadKey::file(
            Language::CSharp,
            "Shared.cs",
            oid,
            ParseVariant::Digest([2; 32]),
        );
        let selected_columns = ReadKeyColumns::of(&selected).unwrap();
        assert_eq!(
            selected_columns.digest.as_deref(),
            Some([2_u8; 32].as_slice())
        );
        assert_eq!(decode_columns(&selected_columns).unwrap(), selected);
        let changed = ReadKey::file(
            Language::CSharp,
            "Shared.cs",
            oid,
            ParseVariant::Digest([3; 32]),
        );
        assert_ne!(selected.canonical_digest(), changed.canonical_digest());
    }

    fn decode_columns(columns: &ReadKeyColumns) -> Result<ReadKey> {
        let connection = Connection::open_in_memory()?;
        connection
            .query_row(
                "SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19 AS copy_owning_unit, ?20, ?21, ?22, ?23, ?24, ?25, ?26 AS parse_variant_kind, ?27, ?28 AS structural_role, ?29, ?30 AS selected_receiver_question, ?31, ?32, ?33, ?34, ?35, ?36 AS drop_owning_unit, ?37 AS drop_module_path, ?38 AS drop_identity_digest, ?39 AS drop_config_digest, ?40 AS drop_proof_version",
                params![
                    columns.key_digest.as_slice(),
                    columns.kind,
                    columns.family,
                    columns.languages,
                    columns.rel_path,
                    columns.name,
                    columns.index_key,
                    columns.blob_oid,
                    columns.subject,
                    columns.start_byte,
                    columns.end_byte,
                    columns.digest,
                    columns.site_ordinal,
                    columns.decl_kind,
                    columns.decl_signature,
                    columns.workspace_fact_family,
                    columns.fact_member,
                    columns.fact_names,
                    columns.copy_owning_unit,
                    columns.copy_target_unit,
                    columns.copy_module_path,
                    columns.copy_target_identity_digest,
                    columns.copy_census_version,
                    columns.copy_config_digest,
                    columns.copy_producer_digest,
                    columns.parse_variant_kind,
                    columns.parse_variant_digest,
                    columns.structural_role,
                    columns.structural_keyword,
                    columns.selected_receiver_question,
                    columns.selected_resolution_epoch,
                    columns.selected_application_digest,
                    columns.selected_receiver_digest,
                    columns.selected_transfer_rule_digest,
                    columns.selected_reference_digest,
                    columns.drop_owning_unit,
                    columns.drop_module_path,
                    columns.drop_identity_digest,
                    columns.drop_config_digest,
                    columns.drop_proof_version,

                ],
                |row| Ok(decode_read_key(row)),
            )
            ?
    }

    #[test]
    fn python_parent_write_fact_round_trips() {
        let key = ReadKey::lookup(
            LookupKind::WorkspaceFact,
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::PythonParentWriteOpens,
                language: Language::Python,
                subject: FactSubject::Whole,
            },
            StableDigest::sha256([0, 1]),
        );
        let columns = ReadKeyColumns::of(&key).unwrap();
        assert_eq!(decode_columns(&columns).unwrap(), key);
    }

    #[test]
    fn dependency_discovery_fact_round_trips() {
        let key = ReadKey::lookup(
            LookupKind::WorkspaceFact,
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::DependencyDiscoveryEvidence,
                language: Language::Python,
                subject: FactSubject::Whole,
            },
            StableDigest::sha256(b"discovery"),
        );
        let columns = ReadKeyColumns::of(&key).unwrap();
        assert_eq!(
            columns.workspace_fact_family,
            Some("dependency_discovery_evidence")
        );
        assert_eq!(decode_columns(&columns).unwrap(), key);
    }

    #[test]
    fn extra_possible_importers_round_trip() {
        let key = ReadKey::lookup(
            LookupKind::ExtraPossibleImporters,
            LookupQuestion::File {
                rel_path: Box::from("src/Main.java"),
            },
            StableDigest::sha256(b"extra importers"),
        );
        let columns = ReadKeyColumns::of(&key).unwrap();
        assert_eq!(decode_columns(&columns).unwrap(), key);
    }

    #[test]
    fn a_dispatch_kind_cannot_reinterpret_another_question_shape() {
        let expected = ReadKey::lookup(
            LookupKind::Importers,
            LookupQuestion::File {
                rel_path: Box::from("src/Main.java"),
            },
            StableDigest::sha256(b"answer"),
        );
        let mut columns = ReadKeyColumns::of(&expected).unwrap();
        columns.family = Some(LookupKind::ProcedureDispatch.stable_label());

        let error = decode_columns(&columns).expect_err("the kind binds the question domain");
        assert!(
            error.to_string().contains("cannot carry question `file`"),
            "{error}"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10126: future languages hid malformed known lookup envelopes"
    )]
    fn future_languages_do_not_hide_known_lookup_corruption() {
        let answer = StableDigest::sha256(b"answer");
        let fact = ReadKey::lookup(
            LookupKind::WorkspaceFact,
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::FieldSlots,
                language: Language::Python,
                subject: FactSubject::Named {
                    name: "pkg.Item".into(),
                },
            },
            answer,
        );
        for damage in ["missing_family", "missing_language", "mixed_subject"] {
            let mut columns = ReadKeyColumns::of(&fact).unwrap();
            columns.languages = Some("Future.Language-v2+custom".into());
            match damage {
                "missing_family" => columns.workspace_fact_family = None,
                "missing_language" => {
                    columns.languages = None;
                    columns.workspace_fact_family = Some("future_workspace_fact");
                }
                "mixed_subject" => columns.subject = Some(vec![3; 32]),
                _ => unreachable!(),
            }
            let error = decode_columns(&columns).expect_err(damage);
            assert!(!error.is_unsupported_read_key(), "{damage}: {error:?}");
        }
        let authority = StableDigest::sha256(b"selection");
        for (kind, question) in [
            (
                LookupKind::StructuralNameInventory,
                LookupQuestion::StructuralName {
                    language: Language::Rust,
                    name: "put".into(),
                    authority,
                },
            ),
            (
                LookupKind::StructuralRoleNameInventory,
                LookupQuestion::StructuralRoleName {
                    language: Language::Rust,
                    role: Role::Callee,
                    name: "put".into(),
                    keyword: false,
                    authority,
                },
            ),
            (
                LookupKind::StructuralRecoveredInventory,
                LookupQuestion::StructuralRecovered {
                    language: Language::Rust,
                    authority,
                },
            ),
            (
                LookupKind::StructuralUnreadItemInventory,
                LookupQuestion::StructuralUnreadItem {
                    language: Language::Rust,
                    authority,
                },
            ),
        ] {
            let key = ReadKey::lookup(kind, question, answer);
            let mut columns = ReadKeyColumns::of(&key).unwrap();
            columns.languages = Some("Future.Language-v2+custom".into());
            columns.subject = None;
            let error = decode_columns(&columns).expect_err("missing structural authority");
            assert!(!error.is_unsupported_read_key(), "{kind:?}: {error:?}");
        }
    }

    #[test]
    fn workspace_fact_columns_reject_inconsistent_subjects() {
        for (family, subject) in [
            (
                WorkspaceFactFamily::SelectedDependencyEvidence,
                FactSubject::Whole,
            ),
            (
                WorkspaceFactFamily::WorkspaceFileListing,
                FactSubject::Whole,
            ),
            (
                WorkspaceFactFamily::WorkspaceFileInventory,
                FactSubject::Whole,
            ),
            (
                WorkspaceFactFamily::WorkspaceConfigurationOmissions,
                FactSubject::Whole,
            ),
            (
                WorkspaceFactFamily::WorkspaceOmissionCertification,
                FactSubject::Whole,
            ),
            (
                WorkspaceFactFamily::WorkspaceIgnoreRules,
                FactSubject::Whole,
            ),
            (
                WorkspaceFactFamily::SelectedSourceMembership,
                FactSubject::File {
                    rel_path: "src/lib.rs".into(),
                },
            ),
            (
                WorkspaceFactFamily::WorkspaceDirectory,
                FactSubject::File {
                    rel_path: "nested".into(),
                },
            ),
            (
                WorkspaceFactFamily::WorkspaceOverlayMembership,
                FactSubject::Whole,
            ),
            (
                WorkspaceFactFamily::WorkspaceOverlayMembership,
                FactSubject::File {
                    rel_path: "a.py".into(),
                },
            ),
        ] {
            let key = ReadKey::lookup(
                LookupKind::WorkspaceFact,
                LookupQuestion::WorkspaceFact {
                    family,
                    language: Language::None,
                    subject,
                },
                StableDigest::sha256(b"answer"),
            );
            assert_eq!(
                decode_columns(&ReadKeyColumns::of(&key).unwrap()).unwrap(),
                key
            );
        }
        for subject in workspace_fact_subjects() {
            let key = ReadKey::lookup(
                LookupKind::WorkspaceFact,
                LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::FieldSlots,
                    language: Language::Python,
                    subject,
                },
                StableDigest::sha256(b"answer"),
            );
            assert_eq!(
                decode_columns(&ReadKeyColumns::of(&key).unwrap()).unwrap(),
                key
            );
            let mut columns = ReadKeyColumns::of(&key).unwrap();
            columns.start_byte = Some(0);
            assert!(
                decode_columns(&columns)
                    .unwrap_err()
                    .to_string()
                    .contains("unrelated question columns")
            );
        }
        let key = ReadKey::lookup(
            LookupKind::WorkspaceFact,
            LookupQuestion::WorkspaceFact {
                family: WorkspaceFactFamily::FieldSlots,
                language: Language::Python,
                subject: FactSubject::name_group_member(
                    vec!["pkg.A".into(), "pkg.B".into()],
                    "method".into(),
                ),
            },
            StableDigest::sha256(b"answer"),
        );
        for invalid in [
            "[]",
            "[1]",
            "[\"pkg.B\",\"pkg.A\"]",
            "[\"pkg.A\",\"pkg.A\"]",
            "{}",
            "not json",
        ] {
            let mut columns = ReadKeyColumns::of(&key).unwrap();
            columns.fact_names = Some(invalid.into());
            assert!(decode_columns(&columns).is_err(), "{invalid}");
        }
        let mut columns = ReadKeyColumns::of(&key).unwrap();
        columns.name = Some("unexpected owner".into());
        assert!(decode_columns(&columns).is_err());
    }
}
