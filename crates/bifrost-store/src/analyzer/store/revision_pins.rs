//! Revision pins: the store's side of the cache lease registry (issue #13570).
//!
//! A pin keeps the named workspace revisions visible to cache collection until
//! it drops. Two kinds of holder use it, through the same call:
//!
//! - A request. The request binds its workspace selection once, when it opens
//!   (`AnalyzerQueryContext::bind_workspace_snapshots`), and holds a pin for
//!   the life of the request. The pin covers every later checkout of the
//!   request, so a checkout inside a pinned request never refuses a revision
//!   that went retiring after the pin was taken: the request checks once, at
//!   the pin.
//! - The `update_paths` fence, which pins the pre-fence revision so a request
//!   still reading it survives the publication of the next one.
//!
//! Every funnel that applies a revision selection to a reader also takes a pin
//! for the reader's checkout, so nothing reads a revision around the registry.
//! Inside a pinned request that is one in-process refcount change and no file
//! write. See `brokk_bifrost_core::cache_leases` for the files and the
//! ordering argument.

// Dedicated crate-pass connections do not come from the reader pool, so no
// funnel above covers them. Their snapshot startup pins the selection before
// its first main read and retains the pin with its read transaction (#13454).

use brokk_bifrost_core::cache_leases::{Lease, LeaseRegistry, RevisionKey};
use rusqlite::{OptionalExtension, params};

use super::{AnalyzerStore, Result, StoreError, WorkspaceSnapshotId, WorkspaceSnapshots};

/// Holds revisions against cache collection until dropped. Empty for an
/// ephemeral store, whose database no other process collects.
#[derive(Debug)]
#[must_use = "a pin that is dropped at once protects nothing"]
pub struct RevisionPin {
    _lease: Option<Lease>,
}

const REVISION_RETIRING_SQL: &str = "SELECT retiring FROM workspace_revisions
     WHERE workspace_id = ?1 AND lang = ?2 AND generation = ?3 AND revision = ?4";

impl AnalyzerStore {
    /// Pin every revision `snapshots` names, returning once the lease file lists
    /// them and a fresh read has shown that none is retiring. A retiring or
    /// missing revision is refused with [`StoreError::revision_retired`] and
    /// nothing stays pinned.
    #[doc(hidden)]
    pub fn pin_revisions(&self, snapshots: &WorkspaceSnapshots) -> Result<RevisionPin> {
        self.pin_revision_selection(snapshots.values(), &[])
    }

    /// Install a current snapshot. Even already-held revisions must pass a
    /// generation fence in the same fresh read as the retirement probe.
    #[doc(hidden)]
    pub fn pin_current_revision_selection<'a>(
        &self,
        snapshots: impl IntoIterator<Item = &'a WorkspaceSnapshotId>,
    ) -> Result<RevisionPin> {
        let snapshots: Vec<_> = snapshots.into_iter().collect();
        self.pin_revision_selection(snapshots.iter().copied(), &snapshots)
    }

    fn pin_revision_selection<'a>(
        &self,
        snapshots: impl IntoIterator<Item = &'a WorkspaceSnapshotId>,
        require_current: &[&WorkspaceSnapshotId],
    ) -> Result<RevisionPin> {
        let Some(registry) = self.leases.as_ref() else {
            return Ok(RevisionPin { _lease: None });
        };
        let lease = registry
            .acquire(snapshots.into_iter().map(|snapshot| RevisionKey {
                workspace_id: snapshot.workspace_id.as_str().to_owned(),
                lang: snapshot.lang.clone(),
                generation: snapshot.generation.0,
                revision: snapshot.revision,
            }))
            .map_err(StoreError::new)?;
        self.refuse_retiring_revisions(&lease, require_current)?;
        Ok(RevisionPin {
            _lease: Some(lease),
        })
    }

    /// Pin the current head, the one read where retrying is meaningful: the
    /// head is chosen here, so a head that collection retired between the
    /// choice and the pin (a writer published the next head and collection
    /// retired the old one) is answered by choosing again, once. A second
    /// refusal is returned. There is no loop. A caller that holds snapshots it
    /// did not choose just now (a request, a fence, a pinned analyzer) calls
    /// [`Self::pin_revisions`] and receives the refusal at once.
    #[doc(hidden)]
    pub fn pin_current_head(
        &self,
        mut head: impl FnMut() -> Result<WorkspaceSnapshots>,
    ) -> Result<(WorkspaceSnapshots, RevisionPin)> {
        let first = head()?;
        match self.pin_revisions(&first) {
            Ok(pin) => Ok((first, pin)),
            Err(error) if error.is_revision_retired() => {
                let second = head()?;
                let pin = self.pin_revisions(&second)?;
                Ok((second, pin))
            }
            Err(error) => Err(error),
        }
    }

    /// The lease-acquisition check of `workspace_revisions.retiring`, so its
    /// ordering in `cache_leases` has one site to hold: the lease file names
    /// the revisions already, and this read starts a fresh read transaction.
    /// Publication-owner fences can additionally reject terminal retirement
    /// (2), including writer staging without a reader lease. Those predicates
    /// allow pending retirement (1) and do not repeat this acquisition protocol.
    ///
    /// A revision some holder in this process already confirmed, and still
    /// holds, is not read again: the collector's rescan lists it, so it cannot
    /// be pruned while held. The statement therefore runs on the first holder
    /// of a revision, not on every checkout.
    ///
    /// The statement does not fold into a checkout lookup as the design first
    /// proposed: the checkout stamp reads only the Rust selection epoch, and
    /// it runs after the funnel pins, which is too late for the ordering.
    fn refuse_retiring_revisions(
        &self,
        lease: &Lease,
        require_current: &[&WorkspaceSnapshotId],
    ) -> Result<()> {
        let keys = lease.unverified();
        if keys.is_empty() && require_current.is_empty() {
            return Ok(());
        }
        let db_path = self
            .db_path
            .as_deref()
            .expect("a store with a lease registry has a database file");
        let mut probe = self.retiring_probe.lock().expect("retiring probe poisoned");
        if probe.is_none() {
            *probe = Some(
                crate::cache_db::open_readonly_temp_connection(db_path).map_err(StoreError::new)?,
            );
        }
        let conn = probe.as_mut().expect("probe opened above");
        let tx = conn.transaction()?;
        for snapshot in require_current {
            super::require_current_generation(&tx, &snapshot.lang, snapshot.generation)?;
        }
        let mut statement = tx.prepare_cached(REVISION_RETIRING_SQL)?;
        let mut retired = Vec::new();
        for key in keys {
            let retiring: Option<i64> = statement
                .query_row(
                    params![key.workspace_id, key.lang, key.generation, key.revision],
                    |row| row.get(0),
                )
                .optional()?;
            // A missing row is a revision collection already removed.
            if retiring != Some(0) {
                retired.push(key);
            }
        }
        // A store rebuilt under the holder (a cache reset) has moved on to a
        // new generation: that is the stale-generation condition, which is
        // what the holder's callers already handle.
        for key in &retired {
            super::require_current_generation(&tx, &key.lang, super::GenerationId(key.generation))?;
        }
        if !retired.is_empty() {
            return Err(StoreError::revision_retired(format!(
                "workspace revisions were retired by cache collection: {retired:?}"
            )));
        }
        drop(statement);
        tx.commit()?;
        lease.confirm_unverified();
        Ok(())
    }

    /// Insert the `workspace_revisions` rows `snapshots` name, for a test that
    /// selects revisions no build published. A pin refuses a revision with no
    /// row, because collection may have removed it.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn register_revisions_for_test(&self, snapshots: &WorkspaceSnapshots) {
        let rows: Vec<_> = snapshots
            .values()
            .map(|snapshot| {
                (
                    snapshot.workspace_id.as_str().to_owned(),
                    snapshot.lang.clone(),
                    snapshot.generation.0,
                    snapshot.revision,
                )
            })
            .collect();
        self.execute_selection_publication(move |conn| {
            for (workspace_id, lang, generation, revision) in rows {
                conn.execute(
                    "INSERT OR IGNORE INTO workspace_revisions(workspace_id, lang, generation, revision)
                     VALUES(?1, ?2, ?3, ?4)",
                    params![workspace_id, lang, generation, revision],
                )
                .expect("register a test revision");
            }
        });
    }

    /// The registry, when this store has a database file to coordinate on.
    #[doc(hidden)]
    pub fn lease_registry(&self) -> Option<&LeaseRegistry> {
        self.leases.as_ref()
    }
}

#[cfg(test)]
#[path = "revision_pins_tests.rs"]
mod tests;
