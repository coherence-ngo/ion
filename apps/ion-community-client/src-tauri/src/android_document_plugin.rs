//! Rust-owned access to the fixed Android pairing and provider-manifest
//! document plugin.
//!
//! Mobile-plugin JSON carries only a bridge-minted operation identifier and a
//! two-field terminal status. Document bytes remain in the isolated native
//! descriptor bridge; URI, path, filename, MIME type and bytes never enter the
//! payload or response.

use ion_android_document_bridge::{
    DocumentBridgeError, DocumentOperationContext, ExportObserved, begin_continuity_import,
    begin_provider_manifest_import, begin_request_export, begin_response_import, cancel_operation,
    finish_import, finish_request_export,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use tauri::{
    AppHandle, Manager, Runtime,
    plugin::{Builder, PluginHandle, TauriPlugin},
};

const PLUGIN_PACKAGE: &str = "org.ionprotocol.community_client";
const PLUGIN_CLASS: &str = "PairingDocumentPlugin";
const MAX_SAFE_OPERATION_ID: i64 = 9_007_199_254_740_991;

pub struct AndroidPairingDocumentPlugin<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> Clone for AndroidPairingDocumentPlugin<R> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("ion-android-pairing-document")
        .setup(|app, api| {
            let handle = api.register_android_plugin(PLUGIN_PACKAGE, PLUGIN_CLASS)?;
            if !app.manage(AndroidPairingDocumentPlugin(handle)) {
                return Err(
                    std::io::Error::other("Android document plugin state already exists").into(),
                );
            }
            Ok(())
        })
        .build()
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AndroidDocumentStatus {
    NativeCompleted,
    Cancelled,
    Rejected,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AndroidDocumentErrorCode {
    MobileDocumentUnavailable,
    MobileDocumentOperationRejected,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AndroidDocumentResponse {
    status: AndroidDocumentStatus,
    error_code: Option<AndroidDocumentErrorCode>,
}

impl AndroidDocumentResponse {
    pub const fn status(self) -> AndroidDocumentStatus {
        self.status
    }

    pub const fn error_code(self) -> Option<AndroidDocumentErrorCode> {
        self.error_code
    }
}

#[derive(Debug)]
pub enum AndroidDocumentPluginError {
    InvalidOperationContext,
    NativeBridge(DocumentBridgeError),
    PlatformInvokeFailed,
    InvalidPlatformResponse,
}

impl fmt::Display for AndroidDocumentPluginError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOperationContext => {
                formatter.write_str("Android document operation context is not transport-safe")
            }
            Self::NativeBridge(error) => {
                write!(formatter, "Android document bridge failed: {error}")
            }
            Self::PlatformInvokeFailed => {
                formatter.write_str("Android document platform operation failed")
            }
            Self::InvalidPlatformResponse => {
                formatter.write_str("Android document platform response was invalid")
            }
        }
    }
}

impl std::error::Error for AndroidDocumentPluginError {}

impl From<DocumentBridgeError> for AndroidDocumentPluginError {
    fn from(error: DocumentBridgeError) -> Self {
        Self::NativeBridge(error)
    }
}

pub enum AndroidDocumentImportOutcome {
    Imported(Vec<u8>),
    NotCompleted(AndroidDocumentResponse),
}

pub enum AndroidDocumentExportOutcome {
    Observed(ExportObserved),
    NotCompleted(AndroidDocumentResponse),
}

#[derive(Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DocumentOperationPayload {
    operation_id: i64,
}

#[derive(Clone, Copy)]
enum PluginCall {
    PickContinuity,
    PickResponse,
    PickProviderManifest,
    ExportRequest,
}

impl PluginCall {
    const fn command(self) -> &'static str {
        match self {
            Self::PickContinuity => "pickContinuity",
            Self::PickResponse => "pickResponse",
            Self::PickProviderManifest => "pickProviderManifest",
            Self::ExportRequest => "exportRequest",
        }
    }
}

impl<R: Runtime> AndroidPairingDocumentPlugin<R> {
    pub async fn pick_continuity(
        &self,
    ) -> Result<AndroidDocumentImportOutcome, AndroidDocumentPluginError> {
        let context = begin_continuity_import()?;
        self.run_import(PluginCall::PickContinuity, context).await
    }

    pub async fn pick_response(
        &self,
    ) -> Result<AndroidDocumentImportOutcome, AndroidDocumentPluginError> {
        let context = begin_response_import()?;
        self.run_import(PluginCall::PickResponse, context).await
    }

    pub async fn pick_provider_manifest(
        &self,
    ) -> Result<AndroidDocumentImportOutcome, AndroidDocumentPluginError> {
        let context = begin_provider_manifest_import()?;
        self.run_import(PluginCall::PickProviderManifest, context)
            .await
    }

    pub async fn export_request(
        &self,
        exact_request_bytes: Vec<u8>,
    ) -> Result<AndroidDocumentExportOutcome, AndroidDocumentPluginError> {
        let context = begin_request_export(exact_request_bytes)?;
        let response = match self.invoke(PluginCall::ExportRequest, context).await {
            Ok(response) => response,
            Err(error) => {
                let _ = cancel_operation(context);
                return Err(error);
            }
        };
        if response.status == AndroidDocumentStatus::NativeCompleted {
            return finish_request_export(context)
                .map(AndroidDocumentExportOutcome::Observed)
                .map_err(Into::into);
        }
        let _ = cancel_operation(context);
        Ok(AndroidDocumentExportOutcome::NotCompleted(response))
    }

    async fn run_import(
        &self,
        call: PluginCall,
        context: DocumentOperationContext,
    ) -> Result<AndroidDocumentImportOutcome, AndroidDocumentPluginError> {
        let response = match self.invoke(call, context).await {
            Ok(response) => response,
            Err(error) => {
                let _ = cancel_operation(context);
                return Err(error);
            }
        };
        if response.status == AndroidDocumentStatus::NativeCompleted {
            return finish_import(context)
                .map(AndroidDocumentImportOutcome::Imported)
                .map_err(Into::into);
        }
        let _ = cancel_operation(context);
        Ok(AndroidDocumentImportOutcome::NotCompleted(response))
    }

    async fn invoke(
        &self,
        call: PluginCall,
        context: DocumentOperationContext,
    ) -> Result<AndroidDocumentResponse, AndroidDocumentPluginError> {
        let operation_id = context.operation_id();
        if !(1..=MAX_SAFE_OPERATION_ID).contains(&operation_id) {
            return Err(AndroidDocumentPluginError::InvalidOperationContext);
        }
        let response = self
            .0
            .run_mobile_plugin_async(call.command(), DocumentOperationPayload { operation_id })
            .await
            .map_err(|_| AndroidDocumentPluginError::PlatformInvokeFailed)?;
        validate_response(response)
    }
}

fn validate_response(
    response: AndroidDocumentResponse,
) -> Result<AndroidDocumentResponse, AndroidDocumentPluginError> {
    use AndroidDocumentErrorCode as Error;
    use AndroidDocumentStatus as Status;

    if matches!(
        (response.status, response.error_code),
        (Status::NativeCompleted, None)
            | (Status::Cancelled, Some(Error::MobileDocumentUnavailable))
            | (
                Status::Rejected,
                Some(Error::MobileDocumentOperationRejected)
            )
    ) {
        Ok(response)
    } else {
        Err(AndroidDocumentPluginError::InvalidPlatformResponse)
    }
}

pub fn managed<R: Runtime>(app: &AppHandle<R>) -> AndroidPairingDocumentPlugin<R> {
    app.state::<AndroidPairingDocumentPlugin<R>>()
        .inner()
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_response_has_only_three_exact_combinations() {
        assert!(
            validate_response(AndroidDocumentResponse {
                status: AndroidDocumentStatus::NativeCompleted,
                error_code: None,
            })
            .is_ok()
        );
        assert!(
            validate_response(AndroidDocumentResponse {
                status: AndroidDocumentStatus::Cancelled,
                error_code: Some(AndroidDocumentErrorCode::MobileDocumentUnavailable),
            })
            .is_ok()
        );
        assert!(
            validate_response(AndroidDocumentResponse {
                status: AndroidDocumentStatus::Rejected,
                error_code: Some(AndroidDocumentErrorCode::MobileDocumentOperationRejected),
            })
            .is_ok()
        );
        assert!(
            validate_response(AndroidDocumentResponse {
                status: AndroidDocumentStatus::NativeCompleted,
                error_code: Some(AndroidDocumentErrorCode::MobileDocumentOperationRejected),
            })
            .is_err()
        );
    }
}
