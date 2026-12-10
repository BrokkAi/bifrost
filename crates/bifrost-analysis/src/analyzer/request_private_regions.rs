//! Retention regions owned by one outer request.
use brokk_bifrost_core::retention_budget::{
    BudgetRegion, BudgetedValue, RetainedBytes, RetentionBudget,
};
use std::hash::Hash;
use std::sync::Mutex;

type OwnerRegions<K, V> = Vec<(RetentionBudget, BudgetRegion<K, V>)>;

pub(crate) struct RequestPrivateRegions<
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
> {
    regions: Mutex<Option<OwnerRegions<K, V>>>,
}
impl<
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
> Default for RequestPrivateRegions<K, V>
{
    fn default() -> Self {
        Self {
            regions: Mutex::new(Some(Vec::new())),
        }
    }
}
impl<
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
> RequestPrivateRegions<K, V>
{
    pub(crate) fn region(
        &self,
        analyzer: &dyn super::i_analyzer::IAnalyzer,
        name: &'static str,
    ) -> Option<BudgetRegion<K, V>> {
        let registry = analyzer.owned_lookup_memo()?;
        self.region_for_owner(registry.owner(), name)
    }
    fn region_for_owner(
        &self,
        budget: &RetentionBudget,
        name: &'static str,
    ) -> Option<BudgetRegion<K, V>> {
        let mut guard = self
            .regions
            .lock()
            .expect("request private regions poisoned");
        let regions = guard.as_mut()?;
        if let Some((_, region)) = regions.iter().find(|(owner, _)| owner.ptr_eq(budget)) {
            return Some(region.clone());
        }
        let region = budget.region(name, None);
        regions.push((budget.clone(), region.clone()));
        Some(region)
    }
    pub(crate) fn insert(&self, region: &BudgetRegion<K, V>, key: K, value: V) -> BudgetedValue<V> {
        let guard = self
            .regions
            .lock()
            .expect("request private regions poisoned");
        if guard.is_some() {
            region.insert(key, value)
        } else {
            BudgetedValue::request_only(value)
        }
    }
    pub(crate) fn close(&self) {
        let closed = self
            .regions
            .lock()
            .expect("request private regions poisoned")
            .take();
        for (_, region) in closed.into_iter().flatten() {
            region.invalidate_all();
        }
    }
}
impl<
    K: Eq + Hash + Clone + Send + Sync + RetainedBytes + 'static,
    V: Send + Sync + RetainedBytes + 'static,
> Drop for RequestPrivateRegions<K, V>
{
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::outer_request::{
        OuterRequest, RequestEntryKey, RequestResource,
    };
    use std::sync::Arc;

    #[derive(Default)]
    struct Memo(RequestPrivateRegions<String, String>);
    impl RequestResource for Memo {
        fn close(&self) {
            self.0.close();
        }
    }

    #[test]
    fn request_private_regions_close_during_overlap() {
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let a = OuterRequest::new();
        let b = OuterRequest::new();
        let memo = |r: &OuterRequest| {
            r.resource::<Memo, std::convert::Infallible>(RequestEntryKey::UsageSyntax, || {
                Ok(Arc::default())
            })
            .unwrap()
        };
        let am = memo(&a);
        let bm = memo(&b);
        let ar = am.0.region_for_owner(&budget, "test-a").unwrap();
        let br = bm.0.region_for_owner(&budget, "test-b").unwrap();
        let key = "file".to_owned();
        drop(am.0.insert(&ar, key.clone(), "a".to_owned()));
        drop(bm.0.insert(&br, key.clone(), "b".to_owned()));
        assert!(ar.get(&key).is_some());
        assert!(br.get(&key).is_some());
        a.close();
        assert!(ar.get(&key).is_none());
        assert!(br.get(&key).is_some());
        drop(am.0.insert(&ar, key.clone(), "late".to_owned()));
        assert!(ar.get(&key).is_none());
        b.close();
        assert!(br.get(&key).is_none());
    }
}
