//! Content keys behind query-local runtime aliases.

use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

use brokk_bifrost_core::hash::HashMap;

pub use brokk_bifrost_store_api::resolution::ResolutionIdentityDigestKey;

/// Hash identity-bearing fields through their content authority. Raw byte
/// fields are for content, never the encounter-order alias naming that content.
pub trait CanonicalIdentityHasher {
    fn identity_field(
        &mut self,
        name: &str,
        identity: impl Into<ResolutionIdentityDigestKey>,
        resolve: impl FnMut(
            ResolutionIdentityDigestKey,
        ) -> brokk_bifrost_store_api::error::Result<[u8; 32]>,
    ) -> brokk_bifrost_store_api::error::Result<()>;
}

impl CanonicalIdentityHasher for CanonicalHasher {
    fn identity_field(
        &mut self,
        name: &str,
        identity: impl Into<ResolutionIdentityDigestKey>,
        mut resolve: impl FnMut(
            ResolutionIdentityDigestKey,
        ) -> brokk_bifrost_store_api::error::Result<[u8; 32]>,
    ) -> brokk_bifrost_store_api::error::Result<()> {
        self.field(name, &resolve(identity.into())?);
        Ok(())
    }
}

/// A descriptor or reason input. Identity aliases require their content
/// authority; labels and producer-owned content never name runtime aliases.
#[derive(Clone, Copy, Debug)]
pub enum CanonicalIdentityPart<'a> {
    Identity(ResolutionIdentityDigestKey),
    Label(&'a str),
    Content(&'a [u8]),
}

impl CanonicalIdentityPart<'_> {
    pub fn identity(identity: impl Into<ResolutionIdentityDigestKey>) -> Self {
        Self::Identity(identity.into())
    }
}

/// Shared hashing for selected bridges, context descriptors and reasons.
/// Language hooks supply typed fields; this builder owns their interpretation.
pub struct CanonicalIdentityDescriptor<R> {
    hash: CanonicalHasher,
    resolve: R,
}

impl<R> CanonicalIdentityDescriptor<R>
where
    R: FnMut(ResolutionIdentityDigestKey) -> brokk_bifrost_store_api::error::Result<[u8; 32]>,
{
    pub fn new(domain: &[u8], resolve: R) -> Self {
        Self {
            hash: CanonicalHasher::new(domain),
            resolve,
        }
    }

    pub fn field(
        &mut self,
        name: &str,
        part: CanonicalIdentityPart<'_>,
    ) -> brokk_bifrost_store_api::error::Result<()> {
        match part {
            CanonicalIdentityPart::Identity(key) => {
                self.hash.identity_field(name, key, &mut self.resolve)?;
            }
            CanonicalIdentityPart::Label(label) => self.hash.field(name, label.as_bytes()),
            CanonicalIdentityPart::Content(content) => self.hash.field(name, content),
        }
        Ok(())
    }

    pub fn finish(self) -> [u8; 32] {
        self.hash.finish()
    }
}

/// Resolve selected bridge inputs through the shared context/source authority.
pub fn selected_identity_content_digest(
    identities: &super::selected_context::SelectedContextIdentities,
    source: &dyn super::batch_contracts::BatchResolutionFragmentSource,
    key: ResolutionIdentityDigestKey,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> brokk_bifrost_store_api::error::Result<[u8; 32]> {
    if let Some(number) = key.context_number() {
        return Ok(identities
            .content_digest(number)
            .expect("context aliases are minted in this registry"));
    }
    source
        .identity_content_digest(key, cancellation)?
        .ok_or_else(|| {
            brokk_bifrost_store_api::error::StoreError::new(format!(
                "selected bridge identity has no content authority: {key:?}"
            ))
        })
}

/// A query's encounter-order aliases, with their canonical keys in both
/// directions. Digests are canonical before admission, so resolving an alias
/// recursively reaches the already-resolved content of its dependencies.
#[derive(Clone, Debug, Default)]
pub struct CanonicalIdentityNumbers {
    numbers: HashMap<[u8; 32], u64>,
    digests: Vec<[u8; 32]>,
}

impl CanonicalIdentityNumbers {
    pub fn number(&mut self, digest: [u8; 32]) -> u64 {
        if let Some(&number) = self.numbers.get(&digest) {
            return number;
        }
        let number = u64::try_from(self.digests.len()).expect("a query's identity count fits u64");
        assert_eq!(self.numbers.len(), self.digests.len());
        self.digests.push(digest);
        assert!(self.numbers.insert(digest, number).is_none());
        number
    }

    pub fn digest(&self, number: u64) -> Option<[u8; 32]> {
        self.digests.get(usize::try_from(number).ok()?).copied()
    }

    pub fn is_empty(&self) -> bool {
        self.digests.is_empty()
    }
}

/// Local content at one selected placement. Neither the mount ordinal nor
/// the catalog's runtime position belongs in this preimage.
pub fn mounted_identity_digest(kind: &[u8], mount: [u8; 32], identity: [u8; 32]) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-resolution-mounted-content:v1");
    hash.field("kind", kind);
    hash.field("mount", &mount);
    hash.field("identity", &identity);
    hash.finish()
}

impl CanonicalIdentityNumbers {
    pub fn charge_retained(&self, heap: &mut brokk_bifrost_store_api::cache_budget::RetainedHeap) {
        heap.map(&self.numbers);
        heap.vec(&self.digests);
    }
}
