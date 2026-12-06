//! Closed Android application-command orchestration for root-free pairing.
//!
//! The renderer supplies no operation data. Rust owns every picker, credential
//! operation, storage transition, exact-byte check, and process-lifecycle permit.

use crate::{
    NativeOperationFailure,
    android_document_plugin::{
        AndroidDocumentExportOutcome, AndroidDocumentImportOutcome, AndroidDocumentResponse,
        AndroidDocumentStatus,
    },
    android_pairing_custody::{
        AndroidCredentialWrapper, AndroidCustodyPhase, AndroidPairingCustodyEnvelope,
        KEY_SLOT_ID_BYTES, derive_vault_binding_id,
    },
    android_pairing_engine::{
        AndroidPairingEngineError, authenticate_android_pending,
        complete_android_pairing as engine_complete_android_pairing,
        generate_android_vault_credential, prepare_android_pairing_from_continuity,
        validate_android_active_vault, validate_android_pairing_response,
    },
    android_pairing_reconciliation::reconcile_android_pairing_startup,
    android_pairing_runtime::{
        AndroidKeystoreBackingState, AndroidPairingBeginResult, AndroidPairingCompletionResult,
        AndroidPairingExportResult, AndroidPairingLifecycle, AndroidPairingOperationKind,
        AndroidPairingOperationPermit, AndroidPairingPlatformSnapshot, AndroidPairingRuntime,
        AndroidPairingSnapshot, AndroidPairingUnlockResult, AndroidStrongBiometricState,
    },
    android_pairing_storage::{
        AndroidPairingStage, AndroidPairingStorageError, AndroidPairingStorageProbeState,
        AndroidPairingStorageState, create_android_pairing_stage, install_pending_android_pairing,
        probe_android_pairing_storage, replace_pending_android_pairing,
        rollback_android_pairing_stage,
    },
    android_vault_plugin::{
        AndroidCredentialBacking, AndroidCredentialResponse, AndroidCredentialStatus,
        AndroidUnlockOutcome, AndroidVaultCredentialPlugin, AndroidWrapOutcome,
    },
};
use ion_android_jni_bridge::{OperationContext, WrappedCredential};
use sha2::{Digest as _, Sha256};
use tauri::{AppHandle, Manager as _};
use zeroize::Zeroizing;

const UNAVAILABLE: &str = "mobile_custody_unavailable";
const OPERATION_REJECTED: &str = "mobile_custody_operation_rejected";
const RECOVERY_REQUIRED: &str = "mobile_custody_recovery_required";

type CommandResult<T> = Result<T, NativeOperationFailure>;

#[tauri::command]
pub(crate) fn android_pairing_snapshot(app: AppHandle) -> CommandResult<AndroidPairingSnapshot> {
    let snapshot = app.state::<AndroidPairingRuntime>().snapshot();
    if snapshot.lifecycle() == AndroidPairingLifecycle::Startup
        || snapshot.operation() == Some(AndroidPairingOperationKind::StartupReconciliation)
    {
        // Startup reconciliation and its cache sentinel are internal. Neither
        // is part of the renderer's closed lifecycle/operation vocabulary.
        Err(failure(UNAVAILABLE))
    } else {
        Ok(snapshot)
    }
}

#[tauri::command]
pub(crate) async fn begin_android_pairing(
    app: AppHandle,
) -> CommandResult<AndroidPairingBeginResult> {
    let runtime = app.state::<AndroidPairingRuntime>();
    let prior_platform = runtime.snapshot().platform();
    let mut permit = runtime
        .try_operation(AndroidPairingOperationKind::Begin)
        .map_err(|error| failure(error.code()))?;
    let vault_plugin = crate::android_vault_plugin::managed(&app);
    let document_plugin = crate::android_document_plugin::managed(&app);

    let initial = match reconcile_android_pairing_startup(&vault_plugin).await {
        Ok(state) => state,
        Err(error) => return reconciliation_failure(permit, error),
    };
    if !matches!(initial, AndroidPairingStorageState::Absent) {
        return observed_rejection(permit, &initial, prior_platform);
    }

    let continuity_bytes = match document_plugin.pick_continuity().await {
        Ok(AndroidDocumentImportOutcome::Imported(bytes)) => bytes,
        Ok(AndroidDocumentImportOutcome::NotCompleted(response)) => {
            return observed_document_failure(permit, &initial, prior_platform, response);
        }
        Err(_) => return observed_failure(permit, &initial, prior_platform, UNAVAILABLE),
    };
    let credential = match generate_android_vault_credential() {
        Ok(credential) => credential,
        Err(_) => return observed_failure(permit, &initial, prior_platform, UNAVAILABLE),
    };
    let prepared = match prepare_android_pairing_from_continuity(&continuity_bytes, &credential) {
        Ok(prepared) => prepared,
        Err(AndroidPairingEngineError::RandomnessUnavailable) => {
            return observed_failure(permit, &initial, prior_platform, UNAVAILABLE);
        }
        Err(_) => return observed_failure(permit, &initial, prior_platform, OPERATION_REJECTED),
    };

    let mut key_slot_id = [0_u8; KEY_SLOT_ID_BYTES];
    if getrandom::fill(&mut key_slot_id).is_err() {
        return observed_failure(permit, &initial, prior_platform, UNAVAILABLE);
    }
    let vault_binding_id = derive_vault_binding_id(
        *prepared.request().identity_id(),
        *prepared.request().request_id(),
        *prepared.request().device_key_id(),
    );
    let no_backup_files_dir = match ion_android_storage_bootstrap::no_backup_files_dir() {
        Ok(path) => path,
        Err(_) => return observed_failure(permit, &initial, prior_platform, UNAVAILABLE),
    };

    // The JNI bridge consumes an owned zeroising credential. Keep the engine's
    // retained copy until the exact staged pending container authenticates.
    let wrap_credential = Zeroizing::new(*credential);
    let wrapped = match vault_plugin
        .provision_credential_wrapper(key_slot_id, vault_binding_id, wrap_credential)
        .await
    {
        Ok(AndroidWrapOutcome::Wrapped(wrapped)) => wrapped,
        Ok(AndroidWrapOutcome::NotCompleted(response)) => {
            return finish_clean_begin_noncompletion(&app, permit, response).await;
        }
        Err(_) => {
            // A bridge failure can occur after Kotlin created the alias but
            // before Rust recovered the exact provisioning context.
            permit.latch_durable_uncertainty();
            return recovery_failure(permit);
        }
    };

    // Alias creation happened before the successful wrap response. From this
    // instruction onward, RAII drop is permanently fail-closed unless the exact
    // same-operation rollback below proves the installation empty again.
    permit.mark_custody_durable_boundary_crossed();
    let context = wrapped.context();
    let backing = wrapped.backing();
    let platform = match platform_from_successful_backing(backing) {
        Some(platform) => platform,
        None => return recovery_failure(permit),
    };
    let wrapper = AndroidCredentialWrapper::new(
        *wrapped.wrapper().iv(),
        *wrapped.wrapper().ciphertext_and_tag(),
    );
    let pending = match AndroidPairingCustodyEnvelope::new_pending(
        key_slot_id,
        prepared.exact_request_json().to_vec(),
        wrapper,
        prepared.sealed_pending_bytes().to_vec(),
    ) {
        Ok(pending) => pending,
        Err(_) => {
            return rollback_begin_to_absent(
                &app,
                permit,
                context,
                None,
                platform,
                OPERATION_REJECTED,
            )
            .await;
        }
    };
    let stage = match create_android_pairing_stage(no_backup_files_dir, &pending) {
        Ok(stage) => stage,
        Err(AndroidPairingStorageError::Unavailable) => {
            return rollback_begin_to_absent(&app, permit, context, None, platform, UNAVAILABLE)
                .await;
        }
        Err(AndroidPairingStorageError::OperationRejected) => {
            return rollback_begin_to_absent(
                &app,
                permit,
                context,
                None,
                platform,
                OPERATION_REJECTED,
            )
            .await;
        }
        Err(AndroidPairingStorageError::RecoveryRequired) => return recovery_failure(permit),
    };

    let staged_pending = match AndroidPairingCustodyEnvelope::decode(stage.exact_bytes()) {
        Ok(envelope) => envelope,
        Err(_) => {
            return rollback_begin_to_absent(
                &app,
                permit,
                context,
                Some(&stage),
                platform,
                OPERATION_REJECTED,
            )
            .await;
        }
    };
    let authenticated = match authenticate_android_pending(&staged_pending, &credential) {
        Ok(authenticated) => authenticated,
        Err(_) => {
            return rollback_begin_to_absent(
                &app,
                permit,
                context,
                Some(&stage),
                platform,
                OPERATION_REJECTED,
            )
            .await;
        }
    };
    if authenticated.request() != prepared.request()
        || authenticated.continuity_event_count() != prepared.continuity_event_count()
    {
        return rollback_begin_to_absent(
            &app,
            permit,
            context,
            Some(&stage),
            platform,
            OPERATION_REJECTED,
        )
        .await;
    }

    if install_pending_android_pairing(&stage).is_err() {
        // The hard-link commit may already exist even when its final cleanup or
        // verification failed, so rollback is no longer admitted here.
        return recovery_failure(permit);
    }
    let acknowledgement = match vault_plugin.acknowledge_provisioning_commit(context).await {
        Ok(response) => response,
        Err(_) => return recovery_failure(permit),
    };
    if acknowledgement.status() != AndroidCredentialStatus::ProvisioningCommitted
        || acknowledgement.backing() != backing
    {
        return recovery_failure(permit);
    }

    let fresh = match reconcile_android_pairing_startup(&vault_plugin).await {
        Ok(state) => state,
        Err(_) => return recovery_failure(permit),
    };
    let exact_pending = matches!(
        &fresh,
        AndroidPairingStorageState::ReadyLocked(stored)
            if stored.envelope().phase() == AndroidCustodyPhase::Pending
                && stored.exact_bytes() == stage.exact_bytes()
    );
    if !exact_pending {
        return recovery_failure(permit);
    }
    let snapshot = permit
        .finish_storage_state(&fresh, platform)
        .map_err(|error| failure(error.code()))?;
    AndroidPairingBeginResult::new(snapshot).map_err(|error| {
        runtime.latch_recovery_required();
        failure(error.code())
    })
}

#[tauri::command]
pub(crate) async fn export_android_pairing_request(
    app: AppHandle,
) -> CommandResult<AndroidPairingExportResult> {
    let runtime = app.state::<AndroidPairingRuntime>();
    let prior_platform = runtime.snapshot().platform();
    let permit = runtime
        .try_operation(AndroidPairingOperationKind::ExportRequest)
        .map_err(|error| failure(error.code()))?;
    let vault_plugin = crate::android_vault_plugin::managed(&app);
    let document_plugin = crate::android_document_plugin::managed(&app);

    let state = match reconcile_android_pairing_startup(&vault_plugin).await {
        Ok(state) => state,
        Err(error) => return reconciliation_failure(permit, error),
    };
    let stored = match &state {
        AndroidPairingStorageState::ReadyLocked(stored)
            if stored.envelope().phase() == AndroidCustodyPhase::Pending =>
        {
            stored
        }
        _ => return observed_rejection(permit, &state, prior_platform),
    };

    // Decode the exact committed bytes again. The custody decoder rechecks the
    // closed capsule, exact digests, canonical form, signed request, identifiers,
    // binding, and pending-container phase before any public export begins.
    let decoded = match AndroidPairingCustodyEnvelope::decode(stored.exact_bytes()) {
        Ok(envelope) if envelope.phase() == AndroidCustodyPhase::Pending => envelope,
        _ => return recovery_failure(permit),
    };
    let exact_request = decoded.exact_request_json().to_vec();
    let byte_length = exact_request.len();
    let sha256: [u8; 32] = Sha256::digest(&exact_request).into();
    match document_plugin.export_request(exact_request).await {
        Ok(AndroidDocumentExportOutcome::Observed(_)) => {}
        Ok(AndroidDocumentExportOutcome::NotCompleted(response)) => {
            return observed_document_failure(permit, &state, prior_platform, response);
        }
        Err(_) => return observed_failure(permit, &state, prior_platform, UNAVAILABLE),
    }

    let fresh = match reconcile_android_pairing_startup(&vault_plugin).await {
        Ok(state) => state,
        Err(AndroidPairingStorageError::Unavailable) => {
            return observed_failure(permit, &state, prior_platform, UNAVAILABLE);
        }
        Err(
            AndroidPairingStorageError::RecoveryRequired
            | AndroidPairingStorageError::OperationRejected,
        ) => return recovery_failure(permit),
    };
    let exact_pending = matches!(
        &fresh,
        AndroidPairingStorageState::ReadyLocked(fresh_stored)
            if fresh_stored.envelope().phase() == AndroidCustodyPhase::Pending
                && fresh_stored.exact_bytes() == stored.exact_bytes()
    );
    if !exact_pending {
        return recovery_failure(permit);
    }
    let snapshot = permit
        .finish_storage_state(&fresh, prior_platform)
        .map_err(|error| failure(error.code()))?;
    AndroidPairingExportResult::observed(snapshot, byte_length, sha256).map_err(|error| {
        runtime.latch_recovery_required();
        failure(error.code())
    })
}

#[tauri::command]
pub(crate) async fn complete_android_pairing(
    app: AppHandle,
) -> CommandResult<AndroidPairingCompletionResult> {
    let runtime = app.state::<AndroidPairingRuntime>();
    let prior_platform = runtime.snapshot().platform();
    let mut permit = runtime
        .try_operation(AndroidPairingOperationKind::Complete)
        .map_err(|error| failure(error.code()))?;
    let vault_plugin = crate::android_vault_plugin::managed(&app);
    let document_plugin = crate::android_document_plugin::managed(&app);

    let state = match reconcile_android_pairing_startup(&vault_plugin).await {
        Ok(state) => state,
        Err(error) => return reconciliation_failure(permit, error),
    };
    let stored = match &state {
        AndroidPairingStorageState::ReadyLocked(stored)
            if stored.envelope().phase() == AndroidCustodyPhase::Pending =>
        {
            stored
        }
        _ => return observed_rejection(permit, &state, prior_platform),
    };

    let response_bytes = match document_plugin.pick_response().await {
        Ok(AndroidDocumentImportOutcome::Imported(bytes)) => bytes,
        Ok(AndroidDocumentImportOutcome::NotCompleted(response)) => {
            return observed_document_failure(permit, &state, prior_platform, response);
        }
        Err(_) => return observed_failure(permit, &state, prior_platform, UNAVAILABLE),
    };
    let response = match validate_android_pairing_response(stored.envelope(), &response_bytes) {
        Ok(response) => response,
        Err(_) => return observed_failure(permit, &state, prior_platform, OPERATION_REJECTED),
    };
    let wrapper = WrappedCredential::new(
        *stored.envelope().wrapper().iv(),
        *stored.envelope().wrapper().ciphertext_and_tag(),
    );
    let unlocked = match vault_plugin
        .unlock_wrapper(
            *stored.envelope().key_slot_id(),
            *stored.envelope().vault_binding_id(),
            wrapper,
        )
        .await
    {
        Ok(AndroidUnlockOutcome::Unlocked {
            credential,
            backing,
        }) => (credential, backing),
        Ok(AndroidUnlockOutcome::NotCompleted(response)) => {
            return observed_unlock_noncompletion(permit, &state, prior_platform, response);
        }
        Err(_) => return recovery_failure(permit),
    };
    let (credential, backing) = unlocked;
    let platform = match platform_from_successful_backing(backing) {
        Some(platform) => platform,
        None => return recovery_failure(permit),
    };
    let completed = match engine_complete_android_pairing(stored.envelope(), &credential, &response)
    {
        Ok(completed) => completed,
        Err(
            AndroidPairingEngineError::CompletionBoundsRejected
            | AndroidPairingEngineError::PairingCompletionRejected,
        ) => return observed_failure(permit, &state, platform, OPERATION_REJECTED),
        Err(_) => return recovery_failure(permit),
    };

    let (expected_pending_bytes, pending) = match state {
        AndroidPairingStorageState::ReadyLocked(stored) => stored.into_parts(),
        _ => return recovery_failure(permit),
    };
    let active = match pending.promote_to_active(
        completed.sealed_device_vault_bytes().to_vec(),
        *completed.delegation_event_id(),
    ) {
        Ok(active) => active,
        Err(_) => return recovery_failure(permit),
    };
    let first_validation = match validate_android_active_vault(&active, &credential) {
        Ok(validation) => validation,
        Err(_) => return recovery_failure(permit),
    };
    if first_validation.snapshot() != completed.snapshot()
        || first_validation.request() != completed.request()
        || first_validation.delegation_event_id() != completed.delegation_event_id()
    {
        return recovery_failure(permit);
    }

    let no_backup_files_dir = match ion_android_storage_bootstrap::no_backup_files_dir() {
        Ok(path) => path,
        Err(_) => {
            return observed_pending_unavailable_after_completion(
                permit,
                &vault_plugin,
                &expected_pending_bytes,
                platform,
            )
            .await;
        }
    };
    let stage = match create_android_pairing_stage(no_backup_files_dir, &active) {
        Ok(stage) => stage,
        Err(AndroidPairingStorageError::Unavailable) => {
            return observed_pending_unavailable_after_completion(
                permit,
                &vault_plugin,
                &expected_pending_bytes,
                platform,
            )
            .await;
        }
        Err(AndroidPairingStorageError::RecoveryRequired) => {
            permit.latch_durable_uncertainty();
            return recovery_failure(permit);
        }
        Err(AndroidPairingStorageError::OperationRejected) => return recovery_failure(permit),
    };
    permit.mark_custody_durable_boundary_crossed();

    let staged_active = match AndroidPairingCustodyEnvelope::decode(stage.exact_bytes()) {
        Ok(envelope) if envelope.phase() == AndroidCustodyPhase::Active => envelope,
        _ => return recovery_failure(permit),
    };
    let staged_validation = match validate_android_active_vault(&staged_active, &credential) {
        Ok(validation) => validation,
        Err(_) => return recovery_failure(permit),
    };
    if staged_validation.snapshot() != completed.snapshot()
        || staged_validation.request() != completed.request()
        || staged_validation.delegation_event_id() != completed.delegation_event_id()
    {
        return recovery_failure(permit);
    }
    if replace_pending_android_pairing(&stage, &expected_pending_bytes).is_err() {
        return recovery_failure(permit);
    }

    let fresh = match reconcile_android_pairing_startup(&vault_plugin).await {
        Ok(state) => state,
        Err(_) => return recovery_failure(permit),
    };
    let exact_active = matches!(
        &fresh,
        AndroidPairingStorageState::ReadyLocked(stored)
            if stored.envelope().phase() == AndroidCustodyPhase::Active
                && stored.exact_bytes() == stage.exact_bytes()
    );
    if !exact_active {
        return recovery_failure(permit);
    }
    let snapshot = permit
        .finish_verified_active(&fresh, platform)
        .map_err(|error| failure(error.code()))?;
    AndroidPairingCompletionResult::verified(snapshot).map_err(|error| {
        runtime.latch_recovery_required();
        failure(error.code())
    })
}

#[tauri::command]
pub(crate) async fn unlock_android_pairing(
    app: AppHandle,
) -> CommandResult<AndroidPairingUnlockResult> {
    let runtime = app.state::<AndroidPairingRuntime>();
    let prior_platform = runtime.snapshot().platform();
    let permit = runtime
        .try_operation(AndroidPairingOperationKind::Unlock)
        .map_err(|error| failure(error.code()))?;
    let vault_plugin = crate::android_vault_plugin::managed(&app);

    let state = match reconcile_android_pairing_startup(&vault_plugin).await {
        Ok(state) => state,
        Err(error) => return reconciliation_failure(permit, error),
    };
    let stored = match &state {
        AndroidPairingStorageState::ReadyLocked(stored)
            if stored.envelope().phase() == AndroidCustodyPhase::Active =>
        {
            stored
        }
        _ => return observed_rejection(permit, &state, prior_platform),
    };
    let wrapper = WrappedCredential::new(
        *stored.envelope().wrapper().iv(),
        *stored.envelope().wrapper().ciphertext_and_tag(),
    );
    let unlocked = match vault_plugin
        .unlock_wrapper(
            *stored.envelope().key_slot_id(),
            *stored.envelope().vault_binding_id(),
            wrapper,
        )
        .await
    {
        Ok(AndroidUnlockOutcome::Unlocked {
            credential,
            backing,
        }) => (credential, backing),
        Ok(AndroidUnlockOutcome::NotCompleted(response)) => {
            return observed_unlock_noncompletion(permit, &state, prior_platform, response);
        }
        Err(_) => return recovery_failure(permit),
    };
    let (credential, backing) = unlocked;
    let platform = match platform_from_successful_backing(backing) {
        Some(platform) => platform,
        None => return recovery_failure(permit),
    };
    let first_validation = match validate_android_active_vault(stored.envelope(), &credential) {
        Ok(validation) => validation,
        Err(_) => return recovery_failure(permit),
    };

    let fresh = match reconcile_android_pairing_startup(&vault_plugin).await {
        Ok(state) => state,
        Err(_) => return recovery_failure(permit),
    };
    let fresh_stored = match &fresh {
        AndroidPairingStorageState::ReadyLocked(fresh_stored)
            if fresh_stored.envelope().phase() == AndroidCustodyPhase::Active
                && fresh_stored.exact_bytes() == stored.exact_bytes() =>
        {
            fresh_stored
        }
        _ => return recovery_failure(permit),
    };
    let second_validation =
        match validate_android_active_vault(fresh_stored.envelope(), &credential) {
            Ok(validation) => validation,
            Err(_) => return recovery_failure(permit),
        };
    if second_validation != first_validation {
        return recovery_failure(permit);
    }

    let snapshot = permit
        .finish_verified_active(&fresh, platform)
        .map_err(|error| failure(error.code()))?;
    AndroidPairingUnlockResult::verified(snapshot).map_err(|error| {
        runtime.latch_recovery_required();
        failure(error.code())
    })
}

fn failure(code: &'static str) -> NativeOperationFailure {
    NativeOperationFailure::new(code)
}

fn reconciliation_failure<T>(
    permit: AndroidPairingOperationPermit<'_>,
    error: AndroidPairingStorageError,
) -> CommandResult<T> {
    match error {
        AndroidPairingStorageError::Unavailable => {
            permit.finish_unchanged();
            Err(failure(error.code()))
        }
        AndroidPairingStorageError::RecoveryRequired
        | AndroidPairingStorageError::OperationRejected => recovery_failure(permit),
    }
}

fn recovery_failure<T>(permit: AndroidPairingOperationPermit<'_>) -> CommandResult<T> {
    let error = permit.finish_recovery_required();
    Err(failure(error.code()))
}

fn observed_failure<T>(
    permit: AndroidPairingOperationPermit<'_>,
    state: &AndroidPairingStorageState,
    platform: AndroidPairingPlatformSnapshot,
    code: &'static str,
) -> CommandResult<T> {
    match permit.finish_storage_state(state, platform) {
        Ok(_) => Err(failure(code)),
        Err(error) => Err(failure(error.code())),
    }
}

fn observed_rejection<T>(
    permit: AndroidPairingOperationPermit<'_>,
    state: &AndroidPairingStorageState,
    platform: AndroidPairingPlatformSnapshot,
) -> CommandResult<T> {
    observed_failure(permit, state, platform, OPERATION_REJECTED)
}

fn observed_document_failure<T>(
    permit: AndroidPairingOperationPermit<'_>,
    state: &AndroidPairingStorageState,
    platform: AndroidPairingPlatformSnapshot,
    response: AndroidDocumentResponse,
) -> CommandResult<T> {
    let code = match response.status() {
        AndroidDocumentStatus::Cancelled => UNAVAILABLE,
        AndroidDocumentStatus::Rejected => OPERATION_REJECTED,
        AndroidDocumentStatus::NativeCompleted => RECOVERY_REQUIRED,
    };
    if code == RECOVERY_REQUIRED {
        recovery_failure(permit)
    } else {
        observed_failure(permit, state, platform, code)
    }
}

fn observed_unlock_noncompletion<T>(
    permit: AndroidPairingOperationPermit<'_>,
    state: &AndroidPairingStorageState,
    platform: AndroidPairingPlatformSnapshot,
    response: AndroidCredentialResponse,
) -> CommandResult<T> {
    match response.status() {
        AndroidCredentialStatus::Cancelled | AndroidCredentialStatus::Unavailable => {
            observed_failure(permit, state, platform, UNAVAILABLE)
        }
        AndroidCredentialStatus::Available
        | AndroidCredentialStatus::Provisioning
        | AndroidCredentialStatus::Wrapped
        | AndroidCredentialStatus::Unlocked
        | AndroidCredentialStatus::Rejected
        | AndroidCredentialStatus::RecoveryRequired
        | AndroidCredentialStatus::ProvisioningCommitted
        | AndroidCredentialStatus::ProvisioningRolledBack => recovery_failure(permit),
    }
}

fn platform_from_successful_backing(
    backing: AndroidCredentialBacking,
) -> Option<AndroidPairingPlatformSnapshot> {
    let keystore_backing = match backing {
        AndroidCredentialBacking::Hardware => AndroidKeystoreBackingState::Hardware,
        AndroidCredentialBacking::SoftwareOrEmulator => {
            AndroidKeystoreBackingState::SoftwareOrEmulator
        }
        AndroidCredentialBacking::Unknown | AndroidCredentialBacking::NotApplicable => return None,
    };
    Some(AndroidPairingPlatformSnapshot::new(
        AndroidStrongBiometricState::Available,
        keystore_backing,
    ))
}

async fn finish_clean_begin_noncompletion<T>(
    app: &AppHandle,
    permit: AndroidPairingOperationPermit<'_>,
    response: AndroidCredentialResponse,
) -> CommandResult<T> {
    if !matches!(
        response.status(),
        AndroidCredentialStatus::Cancelled | AndroidCredentialStatus::Unavailable
    ) {
        return recovery_failure(permit);
    }
    let plugin = crate::android_vault_plugin::managed(app);
    let state = match reconcile_android_pairing_startup(&plugin).await {
        Ok(state) => state,
        Err(_) => return recovery_failure(permit),
    };
    if !matches!(state, AndroidPairingStorageState::Absent) {
        return recovery_failure(permit);
    }
    observed_failure(
        permit,
        &state,
        AndroidPairingPlatformSnapshot::not_checked(),
        UNAVAILABLE,
    )
}

async fn rollback_begin_to_absent<T>(
    app: &AppHandle,
    permit: AndroidPairingOperationPermit<'_>,
    context: OperationContext,
    stage: Option<&AndroidPairingStage>,
    platform: AndroidPairingPlatformSnapshot,
    original_failure_code: &'static str,
) -> CommandResult<T> {
    if let Some(stage) = stage {
        if rollback_android_pairing_stage(stage).is_err() {
            return recovery_failure(permit);
        }
    } else {
        let no_backup_files_dir = match ion_android_storage_bootstrap::no_backup_files_dir() {
            Ok(path) => path,
            Err(_) => return recovery_failure(permit),
        };
        let probe = match probe_android_pairing_storage(no_backup_files_dir) {
            Ok(probe) => probe,
            Err(_) => return recovery_failure(permit),
        };
        if probe.state() != AndroidPairingStorageProbeState::Empty || probe.committed().is_some() {
            return recovery_failure(permit);
        }
    }

    let plugin = crate::android_vault_plugin::managed(app);
    let rollback = match plugin.rollback_provisioning_alias(context).await {
        Ok(response) => response,
        Err(_) => return recovery_failure(permit),
    };
    if rollback.status() != AndroidCredentialStatus::ProvisioningRolledBack
        || rollback.backing() != AndroidCredentialBacking::NotApplicable
    {
        return recovery_failure(permit);
    }
    let state = match reconcile_android_pairing_startup(&plugin).await {
        Ok(state) => state,
        Err(_) => return recovery_failure(permit),
    };
    if !matches!(state, AndroidPairingStorageState::Absent) {
        return recovery_failure(permit);
    }
    observed_failure(permit, &state, platform, original_failure_code)
}

async fn observed_pending_unavailable_after_completion<T, R: tauri::Runtime>(
    permit: AndroidPairingOperationPermit<'_>,
    vault_plugin: &AndroidVaultCredentialPlugin<R>,
    expected_pending_bytes: &[u8],
    platform: AndroidPairingPlatformSnapshot,
) -> CommandResult<T> {
    let fresh = match reconcile_android_pairing_startup(vault_plugin).await {
        Ok(state) => state,
        Err(_) => return recovery_failure(permit),
    };
    let exact_pending = matches!(
        &fresh,
        AndroidPairingStorageState::ReadyLocked(stored)
            if stored.envelope().phase() == AndroidCustodyPhase::Pending
                && stored.exact_bytes() == expected_pending_bytes
    );
    if !exact_pending {
        return recovery_failure(permit);
    }
    observed_failure(permit, &fresh, platform, UNAVAILABLE)
}
