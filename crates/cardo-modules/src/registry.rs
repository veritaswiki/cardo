//! Dual-slot (Blue/Green) lock-free module hot-swap registry with RAII inflight
//! draining, Ed25519 manifest admission, and circuit-breaker auto-rollback.

use crate::sandbox::{validate_slot_capabilities, verify_signed_manifest};
use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use cardo_core::config::SecretRef;
use cardo_core::model::ModuleStatusView;
use cardo_core::module::{
    AiPipeSlot, ControlMcpSlot, IdentitySlot, IngressSlot, LedgerSlot, MeshSlot, ModuleManifest,
    PortalSlot, SlotHealth, SlotKind, SlotLifecycleState, VaultRefSlot,
};
use chrono::{DateTime, Utc};
use std::ops::Deref;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::Notify;

/// Default consecutive failure count that trips automatic rollback to `previous`.
pub const DEFAULT_CIRCUIT_BREAKER_THRESHOLD: usize = 3;

pub struct SlotEntry<T: ?Sized> {
    pub module: Arc<T>,
    pub manifest: ModuleManifest,
    pub state: SlotLifecycleState,
    pub inflight: AtomicUsize,
    drained_notify: Notify,
    pub switched_at: DateTime<Utc>,
}

pub struct InflightGuard<T: ?Sized> {
    entry: Arc<SlotEntry<T>>,
}

impl<T: ?Sized> Deref for InflightGuard<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        self.entry.module.as_ref()
    }
}

impl<T: ?Sized> Drop for InflightGuard<T> {
    fn drop(&mut self) {
        if self.entry.inflight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.entry.drained_notify.notify_waiters();
        }
    }
}

/// Lock-free Blue/Green capability slot (`ArcSwap` active pointer + staging +
/// rollback + circuit-breaker auto-rollback).
pub struct DualSlot<T: ?Sized> {
    slot: SlotKind,
    active: ArcSwap<SlotEntry<T>>,
    staging: RwLock<Option<Arc<SlotEntry<T>>>>,
    previous: RwLock<Option<Arc<SlotEntry<T>>>>,
    consecutive_failures: AtomicUsize,
    failure_threshold: usize,
}

impl<T: ?Sized> DualSlot<T> {
    pub fn new(slot: SlotKind, module: Arc<T>, manifest: ModuleManifest) -> Self {
        let entry = Arc::new(SlotEntry {
            module,
            manifest,
            state: SlotLifecycleState::Active,
            inflight: AtomicUsize::new(0),
            drained_notify: Notify::new(),
            switched_at: Utc::now(),
        });
        Self {
            slot,
            active: ArcSwap::from(entry),
            staging: RwLock::new(None),
            previous: RwLock::new(None),
            consecutive_failures: AtomicUsize::new(0),
            failure_threshold: DEFAULT_CIRCUIT_BREAKER_THRESHOLD,
        }
    }

    /// Overrides the circuit-breaker consecutive failure threshold (minimum 1).
    pub fn with_failure_threshold(mut self, threshold: usize) -> Self {
        self.failure_threshold = threshold.max(1);
        self
    }

    /// Lock-free hot-path acquisition with RAII inflight tracking.
    pub fn acquire(&self) -> InflightGuard<T> {
        let entry = self.active.load_full();
        entry.inflight.fetch_add(1, Ordering::AcqRel);
        InflightGuard { entry }
    }

    pub fn active_manifest(&self) -> ModuleManifest {
        self.active.load().manifest.clone()
    }

    pub fn inflight_count(&self) -> usize {
        self.active.load().inflight.load(Ordering::Acquire)
    }

    pub fn consecutive_failures(&self) -> usize {
        self.consecutive_failures.load(Ordering::Acquire)
    }

    pub fn has_staged(&self) -> bool {
        self.staging.read().map(|g| g.is_some()).unwrap_or(false)
    }

    pub fn has_previous(&self) -> bool {
        self.previous.read().map(|g| g.is_some()).unwrap_or(false)
    }

    /// Stages a replacement module for this slot after checking slot match and
    /// least-privilege capability boundaries.
    pub fn stage(&self, module: Arc<T>, manifest: ModuleManifest) -> Result<()> {
        if manifest.slot != self.slot {
            bail!(
                "manifest slot mismatch: expected {:?}, got {:?}",
                self.slot,
                manifest.slot
            );
        }
        validate_slot_capabilities(self.slot, &manifest.capabilities)?;
        let staged = Arc::new(SlotEntry {
            module,
            manifest,
            state: SlotLifecycleState::Staging,
            inflight: AtomicUsize::new(0),
            drained_notify: Notify::new(),
            switched_at: Utc::now(),
        });
        let mut guard = self
            .staging
            .write()
            .map_err(|_| anyhow::anyhow!("staging lock poisoned"))?;
        *guard = Some(staged);
        Ok(())
    }

    /// Strictly verifies an Ed25519-signed manifest (rejecting unsigned or
    /// 1-bit tampered manifests and out-of-slot capabilities) before staging.
    pub fn stage_verified(
        &self,
        pubkey_hex: &str,
        module: Arc<T>,
        manifest: ModuleManifest,
    ) -> Result<()> {
        let _guard = verify_signed_manifest(pubkey_hex, &manifest, self.slot)?;
        self.stage(module, manifest)
    }

    pub fn commit_staged(&self) -> Result<Arc<SlotEntry<T>>> {
        let staged = {
            let mut guard = self
                .staging
                .write()
                .map_err(|_| anyhow::anyhow!("staging lock poisoned"))?;
            guard
                .take()
                .ok_or_else(|| anyhow::anyhow!("no staged module for slot {:?}", self.slot))?
        };
        let promoted = Arc::new(SlotEntry {
            module: Arc::clone(&staged.module),
            manifest: staged.manifest.clone(),
            state: SlotLifecycleState::Active,
            inflight: AtomicUsize::new(0),
            drained_notify: Notify::new(),
            switched_at: Utc::now(),
        });
        let mut prev_guard = self
            .previous
            .write()
            .map_err(|_| anyhow::anyhow!("previous lock poisoned"))?;
        let old = self.active.swap(promoted);
        self.consecutive_failures.store(0, Ordering::Release);
        *prev_guard = Some(Arc::clone(&old));
        Ok(old)
    }

    pub async fn drain_entry(entry: &Arc<SlotEntry<T>>, timeout: Duration) -> Result<()> {
        let wait_fut = async {
            loop {
                let notified = entry.drained_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if entry.inflight.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        };
        if tokio::time::timeout(timeout, wait_fut).await.is_err() {
            let remaining = entry.inflight.load(Ordering::Acquire);
            if remaining == 0 {
                return Ok(());
            }
            bail!(
                "drain timeout after {}ms for module '{}' (remaining inflight={remaining})",
                timeout.as_millis(),
                entry.manifest.id
            );
        }
        Ok(())
    }

    pub async fn drain_and_unload(
        &self,
        entry: Arc<SlotEntry<T>>,
        timeout: Duration,
    ) -> Result<()> {
        Self::drain_entry(&entry, timeout).await?;
        drop(entry);
        Ok(())
    }

    #[inline]
    pub fn record_success(&self) {
        if self.consecutive_failures.load(Ordering::Relaxed) != 0 {
            self.consecutive_failures.store(0, Ordering::Release);
        }
    }

    pub fn record_failure_and_maybe_trip(&self) -> Result<bool> {
        let failures = self.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;
        if failures >= self.failure_threshold {
            if self.try_rollback()? {
                tracing::warn!(
                    slot = self.slot.as_str(),
                    failures,
                    threshold = self.failure_threshold,
                    "slot circuit breaker tripped; rolling back to previous module"
                );
                return Ok(true);
            }
            tracing::warn!(
                slot = self.slot.as_str(),
                failures,
                threshold = self.failure_threshold,
                "slot failure threshold reached with no previous module available for rollback"
            );
        }
        Ok(false)
    }

    fn try_rollback(&self) -> Result<bool> {
        let mut guard = self
            .previous
            .write()
            .map_err(|_| anyhow::anyhow!("previous lock poisoned"))?;
        let Some(prev) = guard.take() else {
            return Ok(false);
        };
        let restored = Arc::new(SlotEntry {
            module: Arc::clone(&prev.module),
            manifest: prev.manifest.clone(),
            state: SlotLifecycleState::RolledBack,
            inflight: AtomicUsize::new(0),
            drained_notify: Notify::new(),
            switched_at: Utc::now(),
        });
        self.active.store(restored);
        self.consecutive_failures.store(0, Ordering::Release);
        Ok(true)
    }

    pub fn rollback(&self) -> Result<()> {
        if self.try_rollback()? {
            Ok(())
        } else {
            bail!("no previous module available for rollback")
        }
    }

    pub fn status_view(&self, health: SlotHealth) -> ModuleStatusView {
        let cur = self.active.load();
        ModuleStatusView {
            slot: self.slot,
            module_id: cur.manifest.id.clone(),
            version: cur.manifest.version.clone(),
            builtin: cur.manifest.builtin,
            state: cur.state,
            health,
            inflight: cur.inflight.load(Ordering::Acquire),
            capabilities: cur.manifest.capabilities.clone(),
            last_switched_at: Some(cur.switched_at),
        }
    }
}

/// Live handle forwarding every `VaultRefSlot` call through a shared
/// `Arc<DualSlot<dyn VaultRefSlot>>`, so single-slot hot-swaps of `vault_ref`
/// take effect immediately across `Identity`, `AiPipe`, `Ledger`, and `ControlMcp`.
#[derive(Clone)]
pub struct VaultRefHandle {
    slot: Arc<DualSlot<dyn VaultRefSlot>>,
    initial_manifest: ModuleManifest,
}

impl VaultRefHandle {
    pub fn new(slot: Arc<DualSlot<dyn VaultRefSlot>>) -> Self {
        let initial_manifest = slot.active_manifest();
        Self {
            slot,
            initial_manifest,
        }
    }

    pub fn acquire(&self) -> InflightGuard<dyn VaultRefSlot> {
        self.slot.acquire()
    }
}

impl VaultRefSlot for VaultRefHandle {
    fn manifest(&self) -> &ModuleManifest {
        &self.initial_manifest
    }

    fn health(&self) -> SlotHealth {
        self.slot.acquire().health()
    }

    fn resolve_secret(&self, secret_ref: &SecretRef) -> Result<String> {
        self.slot.acquire().resolve_secret(secret_ref)
    }

    fn resolve_named(&self, name: &str) -> Result<Option<String>> {
        self.slot.acquire().resolve_named(name)
    }

    fn redact_text(&self, input: &str) -> String {
        self.slot.acquire().redact_text(input)
    }

    fn redact_json(&self, value: &mut serde_json::Value) {
        self.slot.acquire().redact_json(value);
    }
}

/// Registry holding all 8 orthogonal Bagua dual-slots.
pub struct ModuleRegistry {
    pub identity: DualSlot<dyn IdentitySlot>,
    pub vault_ref: Arc<DualSlot<dyn VaultRefSlot>>,
    pub ingress: DualSlot<dyn IngressSlot>,
    pub mesh: DualSlot<dyn MeshSlot>,
    pub ai_pipe: DualSlot<dyn AiPipeSlot>,
    pub portal: DualSlot<dyn PortalSlot>,
    pub ledger: DualSlot<dyn LedgerSlot>,
    pub control_mcp: DualSlot<dyn ControlMcpSlot>,
}

impl ModuleRegistry {
    pub fn status_views(&self) -> Vec<ModuleStatusView> {
        vec![
            self.identity.status_view(self.identity.acquire().health()),
            self.vault_ref
                .status_view(self.vault_ref.acquire().health()),
            self.ingress.status_view(self.ingress.acquire().health()),
            self.mesh.status_view(self.mesh.acquire().health()),
            self.ai_pipe.status_view(self.ai_pipe.acquire().health()),
            self.portal.status_view(self.portal.acquire().health()),
            self.ledger.status_view(self.ledger.acquire().health()),
            self.control_mcp
                .status_view(self.control_mcp.acquire().health()),
        ]
    }

    /// Verifies a third-party/external module manifest signature AND slot capability ceiling.
    pub fn verify_manifest(pubkey_hex: &str, manifest: &ModuleManifest) -> Result<()> {
        let _guard = verify_signed_manifest(pubkey_hex, manifest, manifest.slot)?;
        Ok(())
    }
}

/// Primary handle shared by `cardo-kernel` (stored inside `ArcSwap<RuntimeState>`).
#[derive(Clone)]
pub struct CardoModules {
    registry: Arc<ModuleRegistry>,
}

impl CardoModules {
    pub fn new(registry: ModuleRegistry) -> Self {
        Self {
            registry: Arc::new(registry),
        }
    }

    pub fn registry(&self) -> &Arc<ModuleRegistry> {
        &self.registry
    }

    pub fn identity(&self) -> InflightGuard<dyn IdentitySlot> {
        self.registry.identity.acquire()
    }

    pub fn vault_ref(&self) -> InflightGuard<dyn VaultRefSlot> {
        self.registry.vault_ref.acquire()
    }

    pub fn ingress(&self) -> InflightGuard<dyn IngressSlot> {
        self.registry.ingress.acquire()
    }

    pub fn mesh(&self) -> InflightGuard<dyn MeshSlot> {
        self.registry.mesh.acquire()
    }

    pub fn ai_pipe(&self) -> InflightGuard<dyn AiPipeSlot> {
        self.registry.ai_pipe.acquire()
    }

    pub fn portal(&self) -> InflightGuard<dyn PortalSlot> {
        self.registry.portal.acquire()
    }

    pub fn ledger(&self) -> InflightGuard<dyn LedgerSlot> {
        self.registry.ledger.acquire()
    }

    pub fn control_mcp(&self) -> InflightGuard<dyn ControlMcpSlot> {
        self.registry.control_mcp.acquire()
    }

    pub fn status_views(&self) -> Vec<ModuleStatusView> {
        self.registry.status_views()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardo_core::crypto::{generate_ed25519_keypair, sha256_hex};
    use cardo_core::module::{Capability, sign_manifest_hex};

    struct DummySlot(&'static str);

    fn manifest_for(id: &str, version: &str) -> ModuleManifest {
        ModuleManifest {
            id: id.to_string(),
            version: version.to_string(),
            slot: SlotKind::Portal,
            sha256: sha256_hex(format!("{id}:{version}").as_bytes()),
            ed25519_sig: String::new(),
            capabilities: vec![Capability::ReadConfig, Capability::NetworkProbe],
            description: "test portal".to_string(),
            builtin: false,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stage_verified_commit_drain_and_circuit_breaker_rollback() {
        let (sk, pk_hex) = generate_ed25519_keypair();
        let v1_manifest = manifest_for("portal.v1", "0.1.0");
        let slot: DualSlot<DummySlot> = DualSlot::new(
            SlotKind::Portal,
            Arc::new(DummySlot("v1")),
            v1_manifest.clone(),
        )
        .with_failure_threshold(2);

        // Unsigned manifest rejected by stage_verified
        let v2_unsigned = manifest_for("portal.v2", "0.2.0");
        assert!(
            slot.stage_verified(&pk_hex, Arc::new(DummySlot("v2")), v2_unsigned.clone())
                .is_err()
        );
        assert!(!slot.has_staged());

        // 1-bit tampered manifest rejected
        let mut v2_signed = v2_unsigned;
        v2_signed.ed25519_sig = sign_manifest_hex(&sk, &v2_signed);
        let mut v2_tampered = v2_signed.clone();
        v2_tampered.version = "0.2.1".to_string();
        assert!(
            slot.stage_verified(&pk_hex, Arc::new(DummySlot("v2")), v2_tampered)
                .is_err()
        );

        // Valid signed manifest stages cleanly
        slot.stage_verified(&pk_hex, Arc::new(DummySlot("v2")), v2_signed)
            .unwrap();
        assert!(slot.has_staged());

        // Hold an active inflight guard on v1 across commit_staged
        let guard_v1 = slot.acquire();
        assert_eq!(guard_v1.0, "v1");
        assert_eq!(slot.inflight_count(), 1);

        let displaced = slot.commit_staged().unwrap();
        assert_eq!(displaced.manifest.version, "0.1.0");
        assert_eq!(displaced.inflight.load(Ordering::Acquire), 1);
        assert_eq!(slot.acquire().0, "v2");

        // Drain times out while guard_v1 is held
        assert!(
            DualSlot::drain_entry(&displaced, Duration::from_millis(25))
                .await
                .is_err()
        );

        // Dropping guard_v1 lets drain_and_unload complete promptly
        let drop_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            drop(guard_v1);
        });
        slot.drain_and_unload(displaced, Duration::from_millis(250))
            .await
            .unwrap();
        drop_task.await.unwrap();

        // Circuit breaker: 1st failure does not trip, success resets, 2 consecutive trip rollback
        assert!(!slot.record_failure_and_maybe_trip().unwrap());
        assert_eq!(slot.consecutive_failures(), 1);
        slot.record_success();
        assert_eq!(slot.consecutive_failures(), 0);

        assert!(!slot.record_failure_and_maybe_trip().unwrap());
        assert!(slot.record_failure_and_maybe_trip().unwrap());
        assert_eq!(slot.active_manifest().version, "0.1.0");
        assert_eq!(slot.acquire().0, "v1");
        assert_eq!(
            slot.status_view(SlotHealth::Healthy).state,
            SlotLifecycleState::RolledBack
        );
    }

    #[test]
    fn registry_verify_manifest_rejects_signed_capability_escalation() {
        let (sk, pk_hex) = generate_ed25519_keypair();
        let mut escalated = manifest_for("portal.escalated", "0.3.0");
        escalated.capabilities.push(Capability::ApplyConfig);
        escalated.ed25519_sig = sign_manifest_hex(&sk, &escalated);

        let err = ModuleRegistry::verify_manifest(&pk_hex, &escalated).unwrap_err();
        assert!(
            err.to_string().contains("least-privilege"),
            "unexpected error: {err}"
        );

        let mut valid = manifest_for("portal.valid", "0.3.0");
        valid.ed25519_sig = sign_manifest_hex(&sk, &valid);
        ModuleRegistry::verify_manifest(&pk_hex, &valid).unwrap();
    }

    #[test]
    fn concurrent_circuit_breaker_trip_rolls_back_exactly_once_without_err() {
        let slot = Arc::new(
            DualSlot::new(
                SlotKind::Portal,
                Arc::new(DummySlot("v1")),
                manifest_for("portal.v1", "0.1.0"),
            )
            .with_failure_threshold(3),
        );
        slot.stage(
            Arc::new(DummySlot("v2")),
            manifest_for("portal.v2", "0.2.0"),
        )
        .unwrap();
        let _ = slot.commit_staged().unwrap();
        assert_eq!(slot.acquire().0, "v2");

        let barrier = Arc::new(std::sync::Barrier::new(16));
        let mut handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let slot_clone = Arc::clone(&slot);
            let barrier_clone = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier_clone.wait();
                slot_clone.record_failure_and_maybe_trip()
            }));
        }

        let mut tripped = 0usize;
        let mut errors = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(true) => tripped += 1,
                Ok(false) => {}
                Err(_) => errors += 1,
            }
        }

        assert_eq!(errors, 0);
        assert_eq!(tripped, 1);
        assert_eq!(slot.acquire().0, "v1");
        assert_eq!(slot.active_manifest().version, "0.1.0");
        assert_eq!(
            slot.status_view(SlotHealth::Healthy).state,
            SlotLifecycleState::RolledBack
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_entry_wakes_immediately_on_final_guard_drop_without_lost_wakeups() {
        for iter in 0..64u32 {
            let slot = DualSlot::new(
                SlotKind::Portal,
                Arc::new(DummySlot("v1")),
                manifest_for("portal.v1", "0.1.0"),
            );
            let g1 = slot.acquire();
            let g2 = slot.acquire();
            slot.stage(
                Arc::new(DummySlot("v2")),
                manifest_for("portal.v2", &format!("0.2.{iter}")),
            )
            .unwrap();
            let displaced = slot.commit_staged().unwrap();
            let displaced_clone = Arc::clone(&displaced);

            let drain_handle = tokio::spawn(async move {
                DualSlot::drain_entry(&displaced_clone, Duration::from_secs(1)).await
            });

            tokio::task::yield_now().await;
            drop(g1);
            let start = std::time::Instant::now();
            drop(g2);
            drain_handle.await.unwrap().unwrap();
            assert!(
                start.elapsed() < Duration::from_millis(20),
                "iter {iter}: drain took {:?}",
                start.elapsed()
            );
        }
    }
}
