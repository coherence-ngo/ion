//! Rust-owned access to the narrow Android Keystore plugin.
//!
//! Only non-secret operation identifiers cross Tauri mobile-plugin JSON. The
//! vault credential itself crosses the fixed JNI bridge and is never present in
//! these payloads or responses.

use crate::android_pairing_reconciliation::{
    AndroidPairingStartupResult, reconcile_android_pairing_startup,
};
use crate::android_pairing_runtime::{
    AndroidPairingOperationKind, AndroidPairingPlatformSnapshot, AndroidPairingRuntime,
};
use crate::android_pairing_storage::AndroidPairingStorageError;
use ion_android_jni_bridge::{
    KeySlotId, OperationContext, VaultBindingId, VaultCredential, WrappedCredential, begin_unlock,
    begin_wrap, cancel_operation, finish_unlock, finish_wrap,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use tauri::{
    AppHandle, Manager, Runtime,
    plugin::{Builder, PluginHandle, TauriPlugin},
};

const PLUGIN_PACKAGE: &str = "org.ionprotocol.community_client";
const PLUGIN_CLASS: &str = "VaultCredentialPlugin";
const MAX_SAFE_OPERATION_ID: i64 = 9_007_199_254_740_991;

pub struct AndroidVaultCredentialPlugin<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> Clone for AndroidVaultCredentialPlugin<R> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("ion-android-vault-credential")
        .setup(|app, api| {
            let handle = api.register_android_plugin(PLUGIN_PACKAGE, PLUGIN_CLASS)?;
            let plugin = AndroidVaultCredentialPlugin(handle);
            if !app.manage(plugin.clone()) {
                return Err(
                    std::io::Error::other("Android vault plugin state already exists").into(),
                );
            }
            if !app.manage(AndroidPairingStartupResult::pending()) {
                return Err(
                    std::io::Error::other("Android pairing startup state already exists").into(),
                );
            }
            if !app.manage(AndroidPairingRuntime::new()) {
                return Err(
                    std::io::Error::other("Android pairing runtime state already exists").into(),
                );
            }
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let runtime = app_handle.state::<AndroidPairingRuntime>();
                let permit = match runtime
                    .try_operation(AndroidPairingOperationKind::StartupReconciliation)
                {
                    Ok(permit) => permit,
                    Err(_) => {
                        runtime.latch_recovery_required();
                        let _ = app_handle
                            .state::<AndroidPairingStartupResult>()
                            .complete(Err(AndroidPairingStorageError::RecoveryRequired));
                        return;
                    }
                };
                let result = reconcile_android_pairing_startup(&plugin).await;
                match &result {
                    Ok(state) => {
                        let _ = permit.finish_storage_state(
                            state,
                            AndroidPairingPlatformSnapshot::not_checked(),
                        );
                    }
                    Err(AndroidPairingStorageError::Unavailable) => {
                        permit.finish_unchanged();
                    }
                    Err(
                        AndroidPairingStorageError::RecoveryRequired
                        | AndroidPairingStorageError::OperationRejected,
                    ) => {
                        permit.finish_recovery_required();
                    }
                }
                let _ = app_handle
                    .state::<AndroidPairingStartupResult>()
                    .complete(result);
            });
            Ok(())
        })
        .build()
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AndroidCredentialStatus {
    Available,
    Unavailable,
    Provisioning,
    Wrapped,
    Unlocked,
    Cancelled,
    Rejected,
    RecoveryRequired,
    ProvisioningCommitted,
    ProvisioningRolledBack,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AndroidCredentialBacking {
    Hardware,
    SoftwareOrEmulator,
    Unknown,
    NotApplicable,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AndroidCredentialErrorCode {
    MobileCustodyUnavailable,
    MobileCustodyRecoveryRequired,
    MobileCustodyOperationRejected,
    MobileCustodyOperationBusy,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AndroidCredentialResponse {
    status: AndroidCredentialStatus,
    backing: AndroidCredentialBacking,
    error_code: Option<AndroidCredentialErrorCode>,
}

impl AndroidCredentialResponse {
    pub const fn status(self) -> AndroidCredentialStatus {
        self.status
    }

    pub const fn backing(self) -> AndroidCredentialBacking {
        self.backing
    }

    pub const fn error_code(self) -> Option<AndroidCredentialErrorCode> {
        self.error_code
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AndroidVaultPluginError {
    InvalidOperationContext,
    NativeBridgeFailed,
    PlatformInvokeFailed,
    InvalidPlatformResponse,
}

impl fmt::Display for AndroidVaultPluginError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidOperationContext => {
                "android vault operation context is not transport-safe"
            }
            Self::NativeBridgeFailed => "android vault credential bridge operation failed",
            Self::PlatformInvokeFailed => "android vault platform operation failed",
            Self::InvalidPlatformResponse => "android vault platform response was invalid",
        })
    }
}

impl std::error::Error for AndroidVaultPluginError {}

pub struct PreparedAndroidCredentialWrapper {
    context: OperationContext,
    wrapper: WrappedCredential,
    backing: AndroidCredentialBacking,
}

impl PreparedAndroidCredentialWrapper {
    pub const fn context(&self) -> OperationContext {
        self.context
    }

    pub const fn wrapper(&self) -> &WrappedCredential {
        &self.wrapper
    }

    pub const fn backing(&self) -> AndroidCredentialBacking {
        self.backing
    }
}

pub enum AndroidWrapOutcome {
    Wrapped(PreparedAndroidCredentialWrapper),
    NotCompleted(AndroidCredentialResponse),
}

pub enum AndroidUnlockOutcome {
    Unlocked {
        credential: VaultCredential,
        backing: AndroidCredentialBacking,
    },
    NotCompleted(AndroidCredentialResponse),
}

#[derive(Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CredentialPayload {
    operation_id: i64,
    key_slot_id_hex: String,
    vault_binding_id_hex: String,
    mode: &'static str,
}

#[derive(Clone, Copy)]
enum PluginCall {
    Inspect,
    Wrap,
    Unlock,
    Acknowledge,
    Rollback,
}

impl PluginCall {
    const fn command(self) -> &'static str {
        match self {
            Self::Inspect => "inspectSupport",
            Self::Wrap => "wrapCredential",
            Self::Unlock => "unlockCredential",
            Self::Acknowledge => "acknowledgeProvisioningCommit",
            Self::Rollback => "rollbackProvisioningAlias",
        }
    }

    const fn mode(self) -> &'static str {
        match self {
            Self::Inspect => "inspect_support",
            Self::Wrap => "wrap",
            Self::Unlock => "unlock",
            Self::Acknowledge => "acknowledge_provisioning_commit",
            Self::Rollback => "rollback_provisioning_alias",
        }
    }
}

impl<R: Runtime> AndroidVaultCredentialPlugin<R> {
    /// Runs the complete Rust -> direct JNI scratch -> biometric wrap seam.
    /// The returned context remains valid only for the subsequent custody-file
    /// commit acknowledgement or a Rust-authorized exact-alias rollback.
    pub async fn provision_credential_wrapper(
        &self,
        key_slot_id: [u8; 16],
        vault_binding_id: [u8; 32],
        credential: VaultCredential,
    ) -> Result<AndroidWrapOutcome, AndroidVaultPluginError> {
        let context = begin_wrap(
            KeySlotId::new(key_slot_id),
            VaultBindingId::new(vault_binding_id),
            credential,
        )
        .map_err(|_| AndroidVaultPluginError::NativeBridgeFailed)?;
        let response = match self.wrap_credential(context).await {
            Ok(response) => response,
            Err(error) => {
                let _ = cancel_operation(context);
                return Err(error);
            }
        };
        if response.status != AndroidCredentialStatus::Wrapped {
            let _ = cancel_operation(context);
            return Ok(AndroidWrapOutcome::NotCompleted(response));
        }
        let wrapper =
            finish_wrap(context).map_err(|_| AndroidVaultPluginError::NativeBridgeFailed)?;
        Ok(AndroidWrapOutcome::Wrapped(
            PreparedAndroidCredentialWrapper {
                context,
                wrapper,
                backing: response.backing,
            },
        ))
    }

    /// Runs the complete public-wrapper -> biometric -> direct JNI scratch ->
    /// zeroising Rust credential seam. No unlocked session is retained here.
    pub async fn unlock_wrapper(
        &self,
        key_slot_id: [u8; 16],
        vault_binding_id: [u8; 32],
        wrapper: WrappedCredential,
    ) -> Result<AndroidUnlockOutcome, AndroidVaultPluginError> {
        let context = begin_unlock(
            KeySlotId::new(key_slot_id),
            VaultBindingId::new(vault_binding_id),
            wrapper,
        )
        .map_err(|_| AndroidVaultPluginError::NativeBridgeFailed)?;
        let response = match self.unlock_credential(context).await {
            Ok(response) => response,
            Err(error) => {
                let _ = cancel_operation(context);
                return Err(error);
            }
        };
        if response.status != AndroidCredentialStatus::Unlocked {
            let _ = cancel_operation(context);
            return Ok(AndroidUnlockOutcome::NotCompleted(response));
        }
        let credential =
            finish_unlock(context).map_err(|_| AndroidVaultPluginError::NativeBridgeFailed)?;
        Ok(AndroidUnlockOutcome::Unlocked {
            credential,
            backing: response.backing,
        })
    }

    pub async fn inspect_empty_support(
        &self,
    ) -> Result<AndroidCredentialResponse, AndroidVaultPluginError> {
        self.invoke(
            PluginCall::Inspect,
            CredentialPayload {
                operation_id: 0,
                key_slot_id_hex: "00".repeat(16),
                vault_binding_id_hex: "00".repeat(32),
                mode: PluginCall::Inspect.mode(),
            },
        )
        .await
    }

    pub async fn inspect_bound_support(
        &self,
        context: OperationContext,
    ) -> Result<AndroidCredentialResponse, AndroidVaultPluginError> {
        self.invoke_context(PluginCall::Inspect, context).await
    }

    pub async fn wrap_credential(
        &self,
        context: OperationContext,
    ) -> Result<AndroidCredentialResponse, AndroidVaultPluginError> {
        self.invoke_context(PluginCall::Wrap, context).await
    }

    pub async fn unlock_credential(
        &self,
        context: OperationContext,
    ) -> Result<AndroidCredentialResponse, AndroidVaultPluginError> {
        self.invoke_context(PluginCall::Unlock, context).await
    }

    pub async fn acknowledge_provisioning_commit(
        &self,
        context: OperationContext,
    ) -> Result<AndroidCredentialResponse, AndroidVaultPluginError> {
        self.invoke_context(PluginCall::Acknowledge, context).await
    }

    pub async fn rollback_provisioning_alias(
        &self,
        context: OperationContext,
    ) -> Result<AndroidCredentialResponse, AndroidVaultPluginError> {
        self.invoke_context(PluginCall::Rollback, context).await
    }

    async fn invoke_context(
        &self,
        call: PluginCall,
        context: OperationContext,
    ) -> Result<AndroidCredentialResponse, AndroidVaultPluginError> {
        let operation_id = context.token().get();
        if operation_id <= 0 || operation_id > MAX_SAFE_OPERATION_ID {
            return Err(AndroidVaultPluginError::InvalidOperationContext);
        }
        self.invoke(
            call,
            CredentialPayload {
                operation_id,
                key_slot_id_hex: lower_hex(context.key_slot_id().as_bytes()),
                vault_binding_id_hex: lower_hex(context.vault_binding_id().as_bytes()),
                mode: call.mode(),
            },
        )
        .await
    }

    async fn invoke(
        &self,
        call: PluginCall,
        payload: CredentialPayload,
    ) -> Result<AndroidCredentialResponse, AndroidVaultPluginError> {
        let response = self
            .0
            .run_mobile_plugin_async(call.command(), payload)
            .await
            .map_err(|_| AndroidVaultPluginError::PlatformInvokeFailed)?;
        validate_response(call, response)
    }
}

fn validate_response(
    call: PluginCall,
    response: AndroidCredentialResponse,
) -> Result<AndroidCredentialResponse, AndroidVaultPluginError> {
    use AndroidCredentialErrorCode as Error;
    use AndroidCredentialStatus as Status;

    let status_allowed = match call {
        PluginCall::Inspect => matches!(
            response.status,
            Status::Available
                | Status::Unavailable
                | Status::Provisioning
                | Status::Rejected
                | Status::RecoveryRequired
        ),
        PluginCall::Wrap => matches!(
            response.status,
            Status::Wrapped
                | Status::Unavailable
                | Status::Provisioning
                | Status::Cancelled
                | Status::Rejected
                | Status::RecoveryRequired
        ),
        PluginCall::Unlock => matches!(
            response.status,
            Status::Unlocked
                | Status::Unavailable
                | Status::Provisioning
                | Status::Cancelled
                | Status::Rejected
                | Status::RecoveryRequired
        ),
        PluginCall::Acknowledge => matches!(
            response.status,
            Status::ProvisioningCommitted | Status::Rejected | Status::RecoveryRequired
        ),
        PluginCall::Rollback => matches!(
            response.status,
            Status::ProvisioningRolledBack | Status::Rejected | Status::RecoveryRequired
        ),
    };
    let error_matches = match (response.status, response.error_code) {
        (
            Status::Available
            | Status::Wrapped
            | Status::Unlocked
            | Status::ProvisioningCommitted
            | Status::ProvisioningRolledBack,
            None,
        ) => true,
        (Status::Provisioning, None) => matches!(call, PluginCall::Inspect),
        (Status::Provisioning, Some(Error::MobileCustodyOperationBusy)) => {
            matches!(call, PluginCall::Wrap | PluginCall::Unlock)
        }
        (Status::Unavailable | Status::Cancelled, Some(Error::MobileCustodyUnavailable)) => true,
        (Status::Rejected, Some(Error::MobileCustodyOperationRejected)) => true,
        (Status::RecoveryRequired, Some(Error::MobileCustodyRecoveryRequired)) => true,
        _ => false,
    };
    let backing_matches = match (call, response.status, response.backing) {
        (PluginCall::Inspect, Status::Unavailable, AndroidCredentialBacking::NotApplicable) => true,
        (_, Status::ProvisioningRolledBack, AndroidCredentialBacking::NotApplicable) => true,
        (_, _, AndroidCredentialBacking::NotApplicable) => false,
        _ => true,
    };

    if status_allowed && error_matches && backing_matches {
        Ok(response)
    } else {
        Err(AndroidVaultPluginError::InvalidPlatformResponse)
    }
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

pub fn managed<R: Runtime>(app: &AppHandle<R>) -> AndroidVaultCredentialPlugin<R> {
    app.state::<AndroidVaultCredentialPlugin<R>>()
        .inner()
        .clone()
}
