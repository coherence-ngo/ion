//! Secret-free Android startup reconciliation for root-free pairing custody.
//!
//! This module joins the Rust-owned no-backup storage probe to Kotlin's
//! complete reserved-alias-prefix inspection. It never authenticates, unwraps
//! a credential, opens a vault, logs state, or exposes a renderer command.

#[cfg(test)]
use crate::android_pairing_storage::AndroidPairingStorageError;
use crate::android_pairing_storage::{
    AndroidPairingStorageResult, AndroidPairingStorageState, PlatformAliasVerdict,
};
use std::sync::Mutex;

#[cfg(target_os = "android")]
use crate::android_pairing_storage::{
    AndroidPairingStorageProbe, AndroidPairingStorageProbeState, probe_android_pairing_storage,
    reconcile_android_pairing_storage,
};
#[cfg(target_os = "android")]
use crate::android_vault_plugin::{
    AndroidCredentialBacking, AndroidCredentialErrorCode, AndroidCredentialResponse,
    AndroidCredentialStatus, AndroidVaultCredentialPlugin,
};
#[cfg(target_os = "android")]
use ion_android_jni_bridge::{
    KeySlotId, OperationContext, VaultBindingId, WrappedCredential, begin_unlock, cancel_operation,
};
#[cfg(target_os = "android")]
use tauri::Runtime;

enum StartupResultSlot {
    Pending,
    Completed(AndroidPairingStorageResult<AndroidPairingStorageState>),
}

/// Borrowed native-only view of the one-shot startup result.
///
/// `RecoveryRequired` is produced for poisoned synchronization state; callers
/// must never continue a custody lifecycle operation from that view.
pub(crate) enum AndroidPairingStartupResultView<'a> {
    Pending,
    Completed(&'a AndroidPairingStorageResult<AndroidPairingStorageState>),
    RecoveryRequired,
}

/// Process-local one-shot result retained for later native lifecycle commands.
/// It is neither serializable nor registered as a renderer command.
pub(crate) struct AndroidPairingStartupResult {
    slot: Mutex<StartupResultSlot>,
}

impl AndroidPairingStartupResult {
    pub(crate) const fn pending() -> Self {
        Self {
            slot: Mutex::new(StartupResultSlot::Pending),
        }
    }

    /// Stores exactly the first completed reconciliation. A duplicate startup
    /// task or poisoned lock can never replace a previously completed result.
    pub(crate) fn complete(
        &self,
        result: AndroidPairingStorageResult<AndroidPairingStorageState>,
    ) -> bool {
        let Ok(mut slot) = self.slot.lock() else {
            return false;
        };
        if matches!(*slot, StartupResultSlot::Completed(_)) {
            return false;
        }
        *slot = StartupResultSlot::Completed(result);
        true
    }

    /// Keeps the lock borrow synchronous and maps poisoning to a closed
    /// recovery-required view without inspecting the possibly tainted value.
    pub(crate) fn with_result<T>(
        &self,
        inspect: impl FnOnce(AndroidPairingStartupResultView<'_>) -> T,
    ) -> T {
        match self.slot.lock() {
            Ok(slot) => match &*slot {
                StartupResultSlot::Pending => inspect(AndroidPairingStartupResultView::Pending),
                StartupResultSlot::Completed(result) => {
                    inspect(AndroidPairingStartupResultView::Completed(result))
                }
            },
            Err(_) => inspect(AndroidPairingStartupResultView::RecoveryRequired),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExpectedAliasInventory {
    Empty,
    Exact([u8; 16]),
}

/// The only response shapes that matter to startup reconciliation.
///
/// Kotlin can report `Unavailable` before API 30 without inspecting the
/// reserved prefix. That response has unknown backing and deliberately stays
/// distinct from API-30 inventory proof: a proven-empty prefix uses not-
/// applicable backing, while an exact validated key uses hardware or
/// software/emulator backing even when strong authentication is unavailable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InspectionEvidence {
    Api30EmptyAvailable,
    Api30EmptyUnavailable,
    Api30ExactAvailable,
    Api30ExactUnavailable,
    UnavailableWithoutInventoryProof,
    ProvisioningOrBusy,
    Rejected,
    RecoveryRequired,
    Malformed,
}

fn alias_verdict(
    expected: ExpectedAliasInventory,
    evidence: InspectionEvidence,
) -> PlatformAliasVerdict {
    match (expected, evidence) {
        (
            ExpectedAliasInventory::Empty,
            InspectionEvidence::Api30EmptyAvailable | InspectionEvidence::Api30EmptyUnavailable,
        ) => PlatformAliasVerdict::Empty,
        (
            ExpectedAliasInventory::Exact(key_slot_id),
            InspectionEvidence::Api30ExactAvailable | InspectionEvidence::Api30ExactUnavailable,
        ) => PlatformAliasVerdict::ExactKeySlot(key_slot_id),
        _ => PlatformAliasVerdict::Conflict,
    }
}

#[cfg(target_os = "android")]
fn recovery_after_probe(
    probe: AndroidPairingStorageProbe,
) -> AndroidPairingStorageResult<AndroidPairingStorageState> {
    reconcile_android_pairing_storage(probe, PlatformAliasVerdict::Conflict)
}

/// Reconciles the exact app-private custody files and complete reserved
/// Keystore prefix without prompting or unwrapping a credential.
///
/// Availability errors before a storage probe remain storage errors. Once a
/// probe exists, every platform invocation, bridge, response-shape, mismatch,
/// busy, rejection, recovery, or cancellation uncertainty fails closed to the
/// storage module's `RecoveryRequired` state.
#[cfg(target_os = "android")]
pub(crate) async fn reconcile_android_pairing_startup<R: Runtime>(
    plugin: &AndroidVaultCredentialPlugin<R>,
) -> AndroidPairingStorageResult<AndroidPairingStorageState> {
    let no_backup_files_dir = ion_android_storage_bootstrap::no_backup_files_dir()
        .map_err(|_| crate::android_pairing_storage::AndroidPairingStorageError::Unavailable)?;
    let probe = probe_android_pairing_storage(no_backup_files_dir)?;

    match probe.state() {
        AndroidPairingStorageProbeState::RecoveryRequired => recovery_after_probe(probe),
        AndroidPairingStorageProbeState::Empty => {
            let response = match plugin.inspect_empty_support().await {
                Ok(response) => response,
                Err(_) => return recovery_after_probe(probe),
            };
            let verdict = alias_verdict(
                ExpectedAliasInventory::Empty,
                classify_inspection_response(response),
            );
            reconcile_android_pairing_storage(probe, verdict)
        }
        AndroidPairingStorageProbeState::DecodedCommitted => {
            reconcile_decoded_committed(plugin, probe).await
        }
    }
}

#[cfg(target_os = "android")]
async fn reconcile_decoded_committed<R: Runtime>(
    plugin: &AndroidVaultCredentialPlugin<R>,
    probe: AndroidPairingStorageProbe,
) -> AndroidPairingStorageResult<AndroidPairingStorageState> {
    let Some(committed) = probe.committed() else {
        return recovery_after_probe(probe);
    };
    let envelope = committed.envelope();
    let key_slot_id = *envelope.key_slot_id();
    let vault_binding_id = *envelope.vault_binding_id();
    let wrapper = WrappedCredential::new(
        *envelope.wrapper().iv(),
        *envelope.wrapper().ciphertext_and_tag(),
    );

    // `begin_unlock` is used only to mint an exact public operation binding.
    // `inspectSupport` never asks for authentication or borrows native scratch.
    let context = match begin_unlock(
        KeySlotId::new(key_slot_id),
        VaultBindingId::new(vault_binding_id),
        wrapper,
    ) {
        Ok(context) => context,
        Err(_) => return recovery_after_probe(probe),
    };
    let pending = PendingInspection::new(context);
    let response = plugin.inspect_bound_support(context).await;
    if !pending.cancel() {
        return recovery_after_probe(probe);
    }
    let response = match response {
        Ok(response) => response,
        Err(_) => return recovery_after_probe(probe),
    };
    let verdict = alias_verdict(
        ExpectedAliasInventory::Exact(key_slot_id),
        classify_inspection_response(response),
    );
    reconcile_android_pairing_storage(probe, verdict)
}

/// Cancels the exact bridge operation if the reconciliation future is dropped
/// while awaiting the synchronous, non-prompting Kotlin inspection.
#[cfg(target_os = "android")]
struct PendingInspection {
    context: Option<OperationContext>,
}

#[cfg(target_os = "android")]
impl PendingInspection {
    const fn new(context: OperationContext) -> Self {
        Self {
            context: Some(context),
        }
    }

    fn cancel(mut self) -> bool {
        let Some(context) = self.context.take() else {
            return false;
        };
        cancel_operation(context).is_ok()
    }
}

#[cfg(target_os = "android")]
impl Drop for PendingInspection {
    fn drop(&mut self) {
        if let Some(context) = self.context.take() {
            let _ = cancel_operation(context);
        }
    }
}

#[cfg(target_os = "android")]
fn classify_inspection_response(response: AndroidCredentialResponse) -> InspectionEvidence {
    use AndroidCredentialBacking as Backing;
    use AndroidCredentialErrorCode as Error;
    use AndroidCredentialStatus as Status;

    match (response.status(), response.backing(), response.error_code()) {
        (Status::Available, Backing::Unknown, None) => InspectionEvidence::Api30EmptyAvailable,
        (Status::Unavailable, Backing::NotApplicable, Some(Error::MobileCustodyUnavailable)) => {
            InspectionEvidence::Api30EmptyUnavailable
        }
        (Status::Available, Backing::Hardware | Backing::SoftwareOrEmulator, None) => {
            InspectionEvidence::Api30ExactAvailable
        }
        (
            Status::Unavailable,
            Backing::Hardware | Backing::SoftwareOrEmulator,
            Some(Error::MobileCustodyUnavailable),
        ) => InspectionEvidence::Api30ExactUnavailable,
        (Status::Unavailable, Backing::Unknown, Some(Error::MobileCustodyUnavailable)) => {
            InspectionEvidence::UnavailableWithoutInventoryProof
        }
        (Status::Provisioning, _, None | Some(Error::MobileCustodyOperationBusy)) => {
            InspectionEvidence::ProvisioningOrBusy
        }
        (Status::Rejected, _, Some(Error::MobileCustodyOperationRejected)) => {
            InspectionEvidence::Rejected
        }
        (Status::RecoveryRequired, _, Some(Error::MobileCustodyRecoveryRequired)) => {
            InspectionEvidence::RecoveryRequired
        }
        _ => InspectionEvidence::Malformed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_SLOT: [u8; 16] = [0x5a; 16];

    #[test]
    fn only_api30_empty_evidence_proves_an_empty_prefix() {
        for evidence in [
            InspectionEvidence::Api30EmptyAvailable,
            InspectionEvidence::Api30EmptyUnavailable,
        ] {
            assert_eq!(
                alias_verdict(ExpectedAliasInventory::Empty, evidence),
                PlatformAliasVerdict::Empty
            );
        }
        for evidence in [
            InspectionEvidence::Api30ExactAvailable,
            InspectionEvidence::Api30ExactUnavailable,
            InspectionEvidence::UnavailableWithoutInventoryProof,
            InspectionEvidence::ProvisioningOrBusy,
            InspectionEvidence::Rejected,
            InspectionEvidence::RecoveryRequired,
            InspectionEvidence::Malformed,
        ] {
            assert_eq!(
                alias_verdict(ExpectedAliasInventory::Empty, evidence),
                PlatformAliasVerdict::Conflict
            );
        }
    }

    #[test]
    fn only_api30_exact_key_evidence_proves_the_bound_slot() {
        for evidence in [
            InspectionEvidence::Api30ExactAvailable,
            InspectionEvidence::Api30ExactUnavailable,
        ] {
            assert_eq!(
                alias_verdict(ExpectedAliasInventory::Exact(KEY_SLOT), evidence),
                PlatformAliasVerdict::ExactKeySlot(KEY_SLOT)
            );
        }
        for evidence in [
            InspectionEvidence::Api30EmptyAvailable,
            InspectionEvidence::Api30EmptyUnavailable,
            InspectionEvidence::UnavailableWithoutInventoryProof,
            InspectionEvidence::ProvisioningOrBusy,
            InspectionEvidence::Rejected,
            InspectionEvidence::RecoveryRequired,
            InspectionEvidence::Malformed,
        ] {
            assert_eq!(
                alias_verdict(ExpectedAliasInventory::Exact(KEY_SLOT), evidence),
                PlatformAliasVerdict::Conflict
            );
        }
    }

    #[test]
    fn startup_result_is_one_shot_and_lock_poisoning_fails_closed() {
        let result = AndroidPairingStartupResult::pending();
        assert!(
            result.with_result(|view| matches!(view, AndroidPairingStartupResultView::Pending))
        );
        assert!(result.complete(Err(AndroidPairingStorageError::Unavailable)));
        assert!(result.with_result(|view| matches!(
            view,
            AndroidPairingStartupResultView::Completed(Err(
                AndroidPairingStorageError::Unavailable
            ))
        )));
        assert!(!result.complete(Err(AndroidPairingStorageError::RecoveryRequired)));

        let poisoned = AndroidPairingStartupResult::pending();
        let _ = std::panic::catch_unwind(|| {
            let _guard = poisoned.slot.lock().expect("test startup lock");
            panic!("poison startup result for fail-closed test");
        });
        assert!(
            poisoned.with_result(|view| matches!(
                view,
                AndroidPairingStartupResultView::RecoveryRequired
            ))
        );
        assert!(!poisoned.complete(Err(AndroidPairingStorageError::Unavailable)));
    }

    #[test]
    fn startup_reconciliation_is_nonblocking_and_native_only_source_locked() {
        let plugin = include_str!("android_vault_plugin.rs");
        assert!(plugin.contains("app.manage(AndroidPairingStartupResult::pending())"));
        assert!(plugin.contains("tauri::async_runtime::spawn(async move"));
        assert!(plugin.contains("reconcile_android_pairing_startup(&plugin).await"));
        assert!(!plugin.contains("block_on("));

        let source = include_str!("android_pairing_reconciliation.rs");
        assert!(!source.contains(concat!("#[tauri::", "command]")));
        assert!(!source.contains(concat!("android.util.", "Log")));
        assert!(!source.contains(concat!("print", "ln!(")));
    }
}
