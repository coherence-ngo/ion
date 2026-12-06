#![cfg_attr(not(target_os = "android"), allow(dead_code))]

//! Process-local coordination and secret-free reporting for Android pairing.
//!
//! This module deliberately owns no credential, wrapper, encrypted container,
//! request bytes, filesystem location, document URI, signer, or opened client
//! session. Its operation permit may live across an async native command, but
//! every lock in this module is acquired and released synchronously before the
//! command awaits a picker or biometric operation.

use crate::{
    android_pairing_custody::AndroidCustodyPhase,
    android_pairing_storage::AndroidPairingStorageState,
};
use ion_client_engine::{DevicePairingRequest, validate_device_pairing_request};
use serde::Serialize;
use std::{
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub(crate) const ANDROID_PAIRING_SNAPSHOT_SCHEMA: &str =
    "ion-community-client-android-pairing-snapshot/1";
pub(crate) const ANDROID_PAIRING_BEGIN_RESULT_SCHEMA: &str =
    "ion-community-client-android-pairing-begin-result/1";
pub(crate) const ANDROID_PAIRING_EXPORT_RESULT_SCHEMA: &str =
    "ion-community-client-android-pairing-export-result/1";
pub(crate) const ANDROID_PAIRING_COMPLETION_RESULT_SCHEMA: &str =
    "ion-community-client-android-pairing-completion-result/1";
pub(crate) const ANDROID_PAIRING_UNLOCK_RESULT_SCHEMA: &str =
    "ion-community-client-android-pairing-unlock-result/1";

/// Renderer-triggered native work cannot start more often than this even when
/// a previous picker or biometric operation returned immediately.
pub(crate) const ANDROID_PAIRING_OPERATION_COOLDOWN: Duration = Duration::from_secs(1);

const SNAPSHOT_WARNING: &str = "This is local Android custody state, not Ion authority, membership, provider custody, recovery, completeness, or human consent. Locked custody has not been authenticated in this process.";
const BEGIN_WARNING: &str = "The retained public request proves possession of the proposed device key only. It grants no authority; root-side approval still requires a separate exact high-impact review.";
const EXPORT_WARNING: &str = "The exported request is public correlation-bearing evidence. Exact write-and-reopen observation does not prove provider durability, future availability, transfer, approval, or authority.";
const COMPLETION_WARNING: &str = "The exact signed delegation reconstructed successfully into root-free device custody. The Android v0 client still enables no authored operation, provider action, membership action, or participant-pilot action.";
const UNLOCK_WARNING: &str = "Strong biometric authentication reopened and reverified this device-only vault for this invocation. No signing command was enabled and no unlocked session was retained.";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AndroidPairingLifecycle {
    /// Process startup reconciliation has not produced a usable observation.
    Startup,
    /// One live process permit owns a bounded lifecycle operation.
    Provisioning,
    Absent,
    ReadyLocked,
    RecoveryRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AndroidPairingPublicPhase {
    Pending,
    Active,
}

impl From<AndroidCustodyPhase> for AndroidPairingPublicPhase {
    fn from(value: AndroidCustodyPhase) -> Self {
        match value {
            AndroidCustodyPhase::Pending => Self::Pending,
            AndroidCustodyPhase::Active => Self::Active,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AndroidPairingOperationKind {
    StartupReconciliation,
    Begin,
    ExportRequest,
    Complete,
    Unlock,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AndroidStrongBiometricState {
    NotChecked,
    Available,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AndroidKeystoreBackingState {
    NotChecked,
    Hardware,
    SoftwareOrEmulator,
    NotApplicable,
}

/// Secret-free platform evidence collected by the native credential adapter.
/// Startup reconciliation currently discards this detail, so `not_checked()`
/// is the honest default until that caller supplies an attributed observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AndroidPairingPlatformSnapshot {
    strong_biometric: AndroidStrongBiometricState,
    keystore_backing: AndroidKeystoreBackingState,
}

impl AndroidPairingPlatformSnapshot {
    pub(crate) const fn not_checked() -> Self {
        Self {
            strong_biometric: AndroidStrongBiometricState::NotChecked,
            keystore_backing: AndroidKeystoreBackingState::NotChecked,
        }
    }

    pub(crate) const fn new(
        strong_biometric: AndroidStrongBiometricState,
        keystore_backing: AndroidKeystoreBackingState,
    ) -> Self {
        Self {
            strong_biometric,
            keystore_backing,
        }
    }

    pub(crate) const fn strong_biometric(self) -> AndroidStrongBiometricState {
        self.strong_biometric
    }

    pub(crate) const fn keystore_backing(self) -> AndroidKeystoreBackingState {
        self.keystore_backing
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AndroidPairingRequestSummary {
    identity_id: String,
    request_id: String,
    device_key_id: String,
    permitted_event_kinds: Vec<String>,
    scope: Option<String>,
    expires_at_ms: Option<u64>,
}

impl AndroidPairingRequestSummary {
    pub(crate) fn identity_id(&self) -> &str {
        &self.identity_id
    }

    pub(crate) fn request_id(&self) -> &str {
        &self.request_id
    }

    pub(crate) fn device_key_id(&self) -> &str {
        &self.device_key_id
    }

    pub(crate) fn permitted_event_kinds(&self) -> &[String] {
        &self.permitted_event_kinds
    }

    pub(crate) fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    pub(crate) const fn expires_at_ms(&self) -> Option<u64> {
        self.expires_at_ms
    }
}

/// Complete renderer-visible Android custody truth. Optional root/key facts are
/// `None` while the vault is locked because the outer capsule cannot prove
/// them. `authoring_enabled` and `session_retained` are construction constants.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AndroidPairingSnapshot {
    schema_version: &'static str,
    lifecycle: AndroidPairingLifecycle,
    phase: Option<AndroidPairingPublicPhase>,
    operation: Option<AndroidPairingOperationKind>,
    request: Option<AndroidPairingRequestSummary>,
    delegation_event_id: Option<String>,
    platform: AndroidPairingPlatformSnapshot,
    authority_checked_in_this_process: bool,
    root_secret_present_on_this_installation: Option<bool>,
    locally_held_device_secret_count: Option<u8>,
    authoring_enabled: bool,
    session_retained: bool,
    warning: &'static str,
}

impl AndroidPairingSnapshot {
    fn startup() -> Self {
        Self::empty(AndroidPairingLifecycle::Startup)
    }

    fn absent(platform: AndroidPairingPlatformSnapshot) -> Self {
        Self {
            platform,
            ..Self::empty(AndroidPairingLifecycle::Absent)
        }
    }

    fn recovery_required() -> Self {
        Self::empty(AndroidPairingLifecycle::RecoveryRequired)
    }

    fn empty(lifecycle: AndroidPairingLifecycle) -> Self {
        Self {
            schema_version: ANDROID_PAIRING_SNAPSHOT_SCHEMA,
            lifecycle,
            phase: None,
            operation: None,
            request: None,
            delegation_event_id: None,
            platform: AndroidPairingPlatformSnapshot::not_checked(),
            authority_checked_in_this_process: false,
            root_secret_present_on_this_installation: None,
            locally_held_device_secret_count: None,
            authoring_enabled: false,
            session_retained: false,
            warning: SNAPSHOT_WARNING,
        }
    }

    fn provisioning_from(&self, operation: AndroidPairingOperationKind) -> Self {
        let mut snapshot = self.clone();
        snapshot.lifecycle = AndroidPairingLifecycle::Provisioning;
        snapshot.operation = Some(operation);
        // A previous invocation's successful verification remains an attributed
        // process observation, but this new operation cannot retain a session.
        snapshot.session_retained = false;
        snapshot.authoring_enabled = false;
        snapshot
    }

    fn verified_active(mut self) -> Result<Self, AndroidPairingRuntimeError> {
        if self.lifecycle != AndroidPairingLifecycle::ReadyLocked
            || self.phase != Some(AndroidPairingPublicPhase::Active)
            || self.delegation_event_id.is_none()
            || self.request.is_none()
        {
            return Err(AndroidPairingRuntimeError::SnapshotRejected);
        }
        self.authority_checked_in_this_process = true;
        self.root_secret_present_on_this_installation = Some(false);
        self.locally_held_device_secret_count = Some(1);
        self.authoring_enabled = false;
        self.session_retained = false;
        Ok(self)
    }

    pub(crate) const fn lifecycle(&self) -> AndroidPairingLifecycle {
        self.lifecycle
    }

    pub(crate) const fn phase(&self) -> Option<AndroidPairingPublicPhase> {
        self.phase
    }

    pub(crate) const fn operation(&self) -> Option<AndroidPairingOperationKind> {
        self.operation
    }

    pub(crate) const fn request(&self) -> Option<&AndroidPairingRequestSummary> {
        self.request.as_ref()
    }

    pub(crate) fn delegation_event_id(&self) -> Option<&str> {
        self.delegation_event_id.as_deref()
    }

    pub(crate) const fn platform(&self) -> AndroidPairingPlatformSnapshot {
        self.platform
    }

    pub(crate) const fn authority_checked_in_this_process(&self) -> bool {
        self.authority_checked_in_this_process
    }

    pub(crate) const fn root_secret_present_on_this_installation(&self) -> Option<bool> {
        self.root_secret_present_on_this_installation
    }

    pub(crate) const fn locally_held_device_secret_count(&self) -> Option<u8> {
        self.locally_held_device_secret_count
    }

    pub(crate) const fn authoring_enabled(&self) -> bool {
        self.authoring_enabled
    }

    pub(crate) const fn session_retained(&self) -> bool {
        self.session_retained
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AndroidPairingBeginResult {
    schema_version: &'static str,
    snapshot: AndroidPairingSnapshot,
    export_observed: bool,
    warning: &'static str,
}

impl AndroidPairingBeginResult {
    pub(crate) fn new(
        snapshot: AndroidPairingSnapshot,
    ) -> Result<Self, AndroidPairingRuntimeError> {
        require_ready_phase(&snapshot, AndroidPairingPublicPhase::Pending)?;
        Ok(Self {
            schema_version: ANDROID_PAIRING_BEGIN_RESULT_SCHEMA,
            snapshot,
            export_observed: false,
            warning: BEGIN_WARNING,
        })
    }

    pub(crate) const fn snapshot(&self) -> &AndroidPairingSnapshot {
        &self.snapshot
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AndroidPairingExportResult {
    schema_version: &'static str,
    snapshot: AndroidPairingSnapshot,
    byte_length: u64,
    sha256: String,
    export_observed: bool,
    provider_durability_proven: bool,
    warning: &'static str,
}

impl AndroidPairingExportResult {
    pub(crate) fn observed(
        snapshot: AndroidPairingSnapshot,
        byte_length: usize,
        sha256: [u8; 32],
    ) -> Result<Self, AndroidPairingRuntimeError> {
        require_ready_phase(&snapshot, AndroidPairingPublicPhase::Pending)?;
        let byte_length =
            u64::try_from(byte_length).map_err(|_| AndroidPairingRuntimeError::SnapshotRejected)?;
        Ok(Self {
            schema_version: ANDROID_PAIRING_EXPORT_RESULT_SCHEMA,
            snapshot,
            byte_length,
            sha256: lower_hex(&sha256),
            export_observed: true,
            provider_durability_proven: false,
            warning: EXPORT_WARNING,
        })
    }

    pub(crate) const fn snapshot(&self) -> &AndroidPairingSnapshot {
        &self.snapshot
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AndroidPairingCompletionResult {
    schema_version: &'static str,
    snapshot: AndroidPairingSnapshot,
    authority_checked_this_invocation: bool,
    root_secret_present_on_this_installation: bool,
    locally_held_device_secret_count: u8,
    authoring_enabled: bool,
    warning: &'static str,
}

impl AndroidPairingCompletionResult {
    pub(crate) fn verified(
        snapshot: AndroidPairingSnapshot,
    ) -> Result<Self, AndroidPairingRuntimeError> {
        require_verified_active(&snapshot)?;
        Ok(Self {
            schema_version: ANDROID_PAIRING_COMPLETION_RESULT_SCHEMA,
            snapshot,
            authority_checked_this_invocation: true,
            root_secret_present_on_this_installation: false,
            locally_held_device_secret_count: 1,
            authoring_enabled: false,
            warning: COMPLETION_WARNING,
        })
    }

    pub(crate) const fn snapshot(&self) -> &AndroidPairingSnapshot {
        &self.snapshot
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AndroidPairingUnlockResult {
    schema_version: &'static str,
    snapshot: AndroidPairingSnapshot,
    vault_reopened: bool,
    authority_checked_this_invocation: bool,
    root_secret_present_on_this_installation: bool,
    locally_held_device_secret_count: u8,
    authoring_enabled: bool,
    session_retained: bool,
    warning: &'static str,
}

impl AndroidPairingUnlockResult {
    pub(crate) fn verified(
        snapshot: AndroidPairingSnapshot,
    ) -> Result<Self, AndroidPairingRuntimeError> {
        require_verified_active(&snapshot)?;
        Ok(Self {
            schema_version: ANDROID_PAIRING_UNLOCK_RESULT_SCHEMA,
            snapshot,
            vault_reopened: true,
            authority_checked_this_invocation: true,
            root_secret_present_on_this_installation: false,
            locally_held_device_secret_count: 1,
            authoring_enabled: false,
            session_retained: false,
            warning: UNLOCK_WARNING,
        })
    }

    pub(crate) const fn snapshot(&self) -> &AndroidPairingSnapshot {
        &self.snapshot
    }
}

fn require_ready_phase(
    snapshot: &AndroidPairingSnapshot,
    phase: AndroidPairingPublicPhase,
) -> Result<(), AndroidPairingRuntimeError> {
    if snapshot.lifecycle == AndroidPairingLifecycle::ReadyLocked
        && snapshot.phase == Some(phase)
        && snapshot.request.is_some()
    {
        Ok(())
    } else {
        Err(AndroidPairingRuntimeError::SnapshotRejected)
    }
}

fn require_verified_active(
    snapshot: &AndroidPairingSnapshot,
) -> Result<(), AndroidPairingRuntimeError> {
    require_ready_phase(snapshot, AndroidPairingPublicPhase::Active)?;
    if snapshot.authority_checked_in_this_process
        && snapshot.root_secret_present_on_this_installation == Some(false)
        && snapshot.locally_held_device_secret_count == Some(1)
        && !snapshot.authoring_enabled
        && !snapshot.session_retained
    {
        Ok(())
    } else {
        Err(AndroidPairingRuntimeError::SnapshotRejected)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AndroidPairingRuntimeError {
    OperationBusy,
    OperationCoolingDown,
    RecoveryRequired,
    StateUnavailable,
    SnapshotRejected,
}

impl AndroidPairingRuntimeError {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::OperationBusy | Self::OperationCoolingDown => "mobile_custody_operation_busy",
            Self::RecoveryRequired => "mobile_custody_recovery_required",
            Self::StateUnavailable => "mobile_custody_unavailable",
            Self::SnapshotRejected => "mobile_custody_recovery_required",
        }
    }
}

impl fmt::Display for AndroidPairingRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for AndroidPairingRuntimeError {}

pub(crate) trait AndroidPairingClock: Send + Sync {
    fn now(&self) -> Duration;
}

struct SystemAndroidPairingClock {
    origin: Instant,
}

impl SystemAndroidPairingClock {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl AndroidPairingClock for SystemAndroidPairingClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// Native-only process state. The permanent recovery latch cannot be cleared by
/// a renderer command or by a later apparently healthy observation.
pub(crate) struct AndroidPairingRuntime {
    operation_active: AtomicBool,
    recovery_latched: AtomicBool,
    last_release: Mutex<Option<Duration>>,
    cache: Mutex<AndroidPairingSnapshot>,
    clock: Arc<dyn AndroidPairingClock>,
}

impl Default for AndroidPairingRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl AndroidPairingRuntime {
    pub(crate) fn new() -> Self {
        Self::with_clock(Arc::new(SystemAndroidPairingClock::new()))
    }

    pub(crate) fn with_clock(clock: Arc<dyn AndroidPairingClock>) -> Self {
        Self {
            operation_active: AtomicBool::new(false),
            recovery_latched: AtomicBool::new(false),
            last_release: Mutex::new(None),
            cache: Mutex::new(AndroidPairingSnapshot::startup()),
            clock,
        }
    }

    /// Copies only the secret-free cache. A poisoned cache is itself ambiguous
    /// native lifecycle state and permanently fails closed.
    pub(crate) fn snapshot(&self) -> AndroidPairingSnapshot {
        if self.recovery_latched.load(Ordering::Acquire) {
            return AndroidPairingSnapshot::recovery_required();
        }
        match self.cache.lock() {
            Ok(snapshot) => snapshot.clone(),
            Err(_) => {
                self.recovery_latched.store(true, Ordering::Release);
                AndroidPairingSnapshot::recovery_required()
            }
        }
    }

    /// Acquires the only app-level lifecycle operation. All synchronization is
    /// complete before this method returns, so the permit itself holds no mutex
    /// guard while native work awaits.
    pub(crate) fn try_operation(
        &self,
        operation: AndroidPairingOperationKind,
    ) -> Result<AndroidPairingOperationPermit<'_>, AndroidPairingRuntimeError> {
        if self.recovery_latched.load(Ordering::Acquire) {
            return Err(AndroidPairingRuntimeError::RecoveryRequired);
        }
        self.operation_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| AndroidPairingRuntimeError::OperationBusy)?;

        let now = self.clock.now();
        let cooldown_result = match self.last_release.lock() {
            Ok(last_release) => {
                if last_release.is_some_and(|last| {
                    now.saturating_sub(last) < ANDROID_PAIRING_OPERATION_COOLDOWN
                }) {
                    Err(AndroidPairingRuntimeError::OperationCoolingDown)
                } else {
                    Ok(())
                }
            }
            Err(_) => Err(AndroidPairingRuntimeError::StateUnavailable),
        };
        if let Err(error) = cooldown_result {
            if error == AndroidPairingRuntimeError::StateUnavailable {
                self.latch_recovery_required();
            }
            self.operation_active.store(false, Ordering::Release);
            return Err(error);
        }

        let prior = match self.cache.lock() {
            Ok(mut cache) => {
                let prior = cache.clone();
                *cache = if operation == AndroidPairingOperationKind::StartupReconciliation {
                    AndroidPairingSnapshot::startup()
                } else {
                    prior.provisioning_from(operation)
                };
                prior
            }
            Err(_) => {
                self.latch_recovery_required();
                self.operation_active.store(false, Ordering::Release);
                return Err(AndroidPairingRuntimeError::StateUnavailable);
            }
        };

        Ok(AndroidPairingOperationPermit {
            runtime: self,
            prior,
            custody_durable_boundary_crossed: false,
            released: false,
        })
    }

    /// Permanently closes this process to further lifecycle operations.
    pub(crate) fn latch_recovery_required(&self) {
        self.recovery_latched.store(true, Ordering::Release);
        if let Ok(mut cache) = self.cache.lock() {
            *cache = AndroidPairingSnapshot::recovery_required();
        }
    }

    fn install_snapshot(
        &self,
        snapshot: AndroidPairingSnapshot,
    ) -> Result<AndroidPairingSnapshot, AndroidPairingRuntimeError> {
        if self.recovery_latched.load(Ordering::Acquire) {
            return Err(AndroidPairingRuntimeError::RecoveryRequired);
        }
        match self.cache.lock() {
            Ok(mut cache) => {
                *cache = snapshot.clone();
                Ok(snapshot)
            }
            Err(_) => {
                self.latch_recovery_required();
                Err(AndroidPairingRuntimeError::StateUnavailable)
            }
        }
    }
}

/// RAII exclusion for one startup, picker, or biometric lifecycle operation.
/// Dropping before a custody durable boundary restores the prior public cache;
/// dropping after that boundary permanently latches recovery-required.
pub(crate) struct AndroidPairingOperationPermit<'a> {
    runtime: &'a AndroidPairingRuntime,
    prior: AndroidPairingSnapshot,
    custody_durable_boundary_crossed: bool,
    released: bool,
}

impl AndroidPairingOperationPermit<'_> {
    /// Arm fail-closed drop immediately after alias creation or durable stage
    /// creation. A successful exact commit may still call a `finish_*` method.
    pub(crate) fn mark_custody_durable_boundary_crossed(&mut self) {
        self.custody_durable_boundary_crossed = true;
    }

    /// Use when a durable result is already uncertain; this cannot be undone by
    /// a later in-process observation.
    pub(crate) fn latch_durable_uncertainty(&mut self) {
        self.custody_durable_boundary_crossed = true;
        self.runtime.latch_recovery_required();
    }

    pub(crate) fn finish_storage_state(
        mut self,
        state: &AndroidPairingStorageState,
        platform: AndroidPairingPlatformSnapshot,
    ) -> Result<AndroidPairingSnapshot, AndroidPairingRuntimeError> {
        let snapshot = match snapshot_from_storage_state(state, platform) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.runtime.latch_recovery_required();
                self.release();
                return Err(error);
            }
        };
        let result = if snapshot.lifecycle == AndroidPairingLifecycle::RecoveryRequired {
            self.runtime.latch_recovery_required();
            Err(AndroidPairingRuntimeError::RecoveryRequired)
        } else {
            self.runtime.install_snapshot(snapshot)
        };
        self.release();
        result
    }

    /// Completion and explicit unlock call this only after a fresh vault reopen
    /// proved root absence, exactly one local device secret, exact request/key/
    /// delegation binding, and reconstructed authority.
    pub(crate) fn finish_verified_active(
        mut self,
        state: &AndroidPairingStorageState,
        platform: AndroidPairingPlatformSnapshot,
    ) -> Result<AndroidPairingSnapshot, AndroidPairingRuntimeError> {
        let snapshot = match snapshot_from_storage_state(state, platform)
            .and_then(AndroidPairingSnapshot::verified_active)
        {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.runtime.latch_recovery_required();
                self.release();
                return Err(error);
            }
        };
        let result = self.runtime.install_snapshot(snapshot);
        self.release();
        result
    }

    pub(crate) fn finish_recovery_required(mut self) -> AndroidPairingRuntimeError {
        self.runtime.latch_recovery_required();
        self.release();
        AndroidPairingRuntimeError::RecoveryRequired
    }

    /// Explicit clean cancellation before the custody durable boundary.
    pub(crate) fn finish_unchanged(mut self) -> AndroidPairingSnapshot {
        let snapshot = if self.custody_durable_boundary_crossed
            || self.runtime.recovery_latched.load(Ordering::Acquire)
        {
            self.runtime.latch_recovery_required();
            AndroidPairingSnapshot::recovery_required()
        } else {
            self.runtime
                .install_snapshot(self.prior.clone())
                .unwrap_or_else(|_| AndroidPairingSnapshot::recovery_required())
        };
        self.release();
        snapshot
    }

    fn release(&mut self) {
        if self.released {
            return;
        }
        if let Ok(mut last_release) = self.runtime.last_release.lock() {
            *last_release = Some(self.runtime.clock.now());
        } else {
            self.runtime.latch_recovery_required();
        }
        self.runtime
            .operation_active
            .store(false, Ordering::Release);
        self.released = true;
    }
}

impl Drop for AndroidPairingOperationPermit<'_> {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        if self.custody_durable_boundary_crossed
            || self.runtime.recovery_latched.load(Ordering::Acquire)
            || self.runtime.install_snapshot(self.prior.clone()).is_err()
        {
            self.runtime.latch_recovery_required();
        }
        self.release();
    }
}

fn snapshot_from_storage_state(
    state: &AndroidPairingStorageState,
    platform: AndroidPairingPlatformSnapshot,
) -> Result<AndroidPairingSnapshot, AndroidPairingRuntimeError> {
    match state {
        AndroidPairingStorageState::Absent => Ok(AndroidPairingSnapshot::absent(platform)),
        AndroidPairingStorageState::RecoveryRequired => {
            Ok(AndroidPairingSnapshot::recovery_required())
        }
        AndroidPairingStorageState::ReadyLocked(stored) => {
            let envelope = stored.envelope();
            let request: DevicePairingRequest =
                serde_json::from_slice(envelope.exact_request_json())
                    .map_err(|_| AndroidPairingRuntimeError::SnapshotRejected)?;
            validate_device_pairing_request(&request)
                .map_err(|_| AndroidPairingRuntimeError::SnapshotRejected)?;
            if request.body.identity_id != lower_hex(envelope.identity_id())
                || request.request_id != lower_hex(envelope.request_id())
                || request.body.device_key_id != lower_hex(envelope.device_key_id())
            {
                return Err(AndroidPairingRuntimeError::SnapshotRejected);
            }
            let phase = AndroidPairingPublicPhase::from(envelope.phase());
            let delegation_event_id = envelope.delegation_event_id().map(|id| lower_hex(id));
            if (phase == AndroidPairingPublicPhase::Pending && delegation_event_id.is_some())
                || (phase == AndroidPairingPublicPhase::Active && delegation_event_id.is_none())
            {
                return Err(AndroidPairingRuntimeError::SnapshotRejected);
            }
            Ok(AndroidPairingSnapshot {
                schema_version: ANDROID_PAIRING_SNAPSHOT_SCHEMA,
                lifecycle: AndroidPairingLifecycle::ReadyLocked,
                phase: Some(phase),
                operation: None,
                request: Some(AndroidPairingRequestSummary {
                    identity_id: request.body.identity_id,
                    request_id: request.request_id,
                    device_key_id: request.body.device_key_id,
                    permitted_event_kinds: request.body.permitted_event_kinds,
                    scope: request.body.scope,
                    expires_at_ms: request.body.expires_at_ms,
                }),
                delegation_event_id,
                platform,
                authority_checked_in_this_process: false,
                root_secret_present_on_this_installation: None,
                locally_held_device_secret_count: None,
                authoring_enabled: false,
                session_retained: false,
                warning: SNAPSHOT_WARNING,
            })
        }
    }
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    struct TestClock(AtomicU64);

    impl TestClock {
        const fn new(milliseconds: u64) -> Self {
            Self(AtomicU64::new(milliseconds))
        }

        fn advance(&self, duration: Duration) {
            self.0.fetch_add(
                u64::try_from(duration.as_millis()).expect("test duration fits u64"),
                Ordering::SeqCst,
            );
        }
    }

    impl AndroidPairingClock for TestClock {
        fn now(&self) -> Duration {
            Duration::from_millis(self.0.load(Ordering::SeqCst))
        }
    }

    fn runtime_with_clock() -> (AndroidPairingRuntime, Arc<TestClock>) {
        let clock = Arc::new(TestClock::new(0));
        (AndroidPairingRuntime::with_clock(clock.clone()), clock)
    }

    fn ready_snapshot(phase: AndroidPairingPublicPhase) -> AndroidPairingSnapshot {
        AndroidPairingSnapshot {
            schema_version: ANDROID_PAIRING_SNAPSHOT_SCHEMA,
            lifecycle: AndroidPairingLifecycle::ReadyLocked,
            phase: Some(phase),
            operation: None,
            request: Some(AndroidPairingRequestSummary {
                identity_id: "11".repeat(32),
                request_id: "22".repeat(32),
                device_key_id: "33".repeat(32),
                permitted_event_kinds: vec!["profile.update".to_owned()],
                scope: None,
                expires_at_ms: None,
            }),
            delegation_event_id: (phase == AndroidPairingPublicPhase::Active)
                .then(|| "44".repeat(32)),
            platform: AndroidPairingPlatformSnapshot::new(
                AndroidStrongBiometricState::Available,
                AndroidKeystoreBackingState::SoftwareOrEmulator,
            ),
            authority_checked_in_this_process: false,
            root_secret_present_on_this_installation: None,
            locally_held_device_secret_count: None,
            authoring_enabled: false,
            session_retained: false,
            warning: SNAPSHOT_WARNING,
        }
    }

    #[test]
    fn permit_is_exclusive_and_release_arms_fixed_cooldown() {
        let (runtime, clock) = runtime_with_clock();
        let permit = runtime
            .try_operation(AndroidPairingOperationKind::Begin)
            .expect("first permit");
        assert_eq!(
            runtime
                .try_operation(AndroidPairingOperationKind::Complete)
                .err(),
            Some(AndroidPairingRuntimeError::OperationBusy)
        );
        assert_eq!(
            runtime.snapshot().operation(),
            Some(AndroidPairingOperationKind::Begin)
        );
        drop(permit);
        assert_eq!(
            runtime
                .try_operation(AndroidPairingOperationKind::Begin)
                .err(),
            Some(AndroidPairingRuntimeError::OperationCoolingDown)
        );
        clock.advance(ANDROID_PAIRING_OPERATION_COOLDOWN);
        assert!(
            runtime
                .try_operation(AndroidPairingOperationKind::Begin)
                .is_ok()
        );
    }

    #[test]
    fn startup_reconciliation_uses_only_the_internal_startup_sentinel() {
        let (runtime, _) = runtime_with_clock();
        let permit = runtime
            .try_operation(AndroidPairingOperationKind::StartupReconciliation)
            .expect("startup permit");
        let snapshot = runtime.snapshot();
        assert_eq!(snapshot.lifecycle(), AndroidPairingLifecycle::Startup);
        assert_eq!(snapshot.operation(), None);
        drop(permit);
    }

    #[test]
    fn clean_drop_restores_prior_snapshot_without_claiming_authority() {
        let (runtime, _) = runtime_with_clock();
        let permit = runtime
            .try_operation(AndroidPairingOperationKind::Begin)
            .expect("permit");
        assert_eq!(
            runtime.snapshot().lifecycle(),
            AndroidPairingLifecycle::Provisioning
        );
        drop(permit);
        let restored = runtime.snapshot();
        assert_eq!(restored.lifecycle(), AndroidPairingLifecycle::Startup);
        assert!(!restored.authority_checked_in_this_process());
        assert_eq!(restored.root_secret_present_on_this_installation(), None);
        assert!(!restored.authoring_enabled());
        assert!(!restored.session_retained());
    }

    #[test]
    fn unfinished_post_durable_operation_permanently_latches_recovery() {
        let (runtime, clock) = runtime_with_clock();
        let mut permit = runtime
            .try_operation(AndroidPairingOperationKind::Begin)
            .expect("permit");
        permit.mark_custody_durable_boundary_crossed();
        drop(permit);
        assert_eq!(
            runtime.snapshot().lifecycle(),
            AndroidPairingLifecycle::RecoveryRequired
        );
        clock.advance(ANDROID_PAIRING_OPERATION_COOLDOWN);
        assert_eq!(
            runtime
                .try_operation(AndroidPairingOperationKind::Unlock)
                .err(),
            Some(AndroidPairingRuntimeError::RecoveryRequired)
        );
    }

    #[test]
    fn absent_and_recovery_storage_states_convert_without_material() {
        let absent = snapshot_from_storage_state(
            &AndroidPairingStorageState::Absent,
            AndroidPairingPlatformSnapshot::not_checked(),
        )
        .expect("absent snapshot");
        assert_eq!(absent.lifecycle(), AndroidPairingLifecycle::Absent);
        assert!(absent.request().is_none());
        assert!(absent.delegation_event_id().is_none());

        let recovery = snapshot_from_storage_state(
            &AndroidPairingStorageState::RecoveryRequired,
            AndroidPairingPlatformSnapshot::not_checked(),
        )
        .expect("recovery snapshot");
        assert_eq!(
            recovery.lifecycle(),
            AndroidPairingLifecycle::RecoveryRequired
        );
    }

    #[test]
    fn command_results_fix_observation_and_authoring_claims() {
        let pending = ready_snapshot(AndroidPairingPublicPhase::Pending);
        let begin = AndroidPairingBeginResult::new(pending.clone()).expect("begin result");
        let export =
            AndroidPairingExportResult::observed(pending, 123, [0x55; 32]).expect("export result");
        let active = ready_snapshot(AndroidPairingPublicPhase::Active)
            .verified_active()
            .expect("verified active");
        let completion =
            AndroidPairingCompletionResult::verified(active.clone()).expect("completion result");
        let unlock = AndroidPairingUnlockResult::verified(active).expect("unlock result");

        let begin_json = serde_json::to_value(begin).expect("begin JSON");
        let export_json = serde_json::to_value(export).expect("export JSON");
        let completion_json = serde_json::to_value(completion).expect("completion JSON");
        let unlock_json = serde_json::to_value(unlock).expect("unlock JSON");
        assert_eq!(begin_json["exportObserved"], false);
        assert_eq!(export_json["exportObserved"], true);
        assert_eq!(export_json["providerDurabilityProven"], false);
        assert_eq!(completion_json["authoringEnabled"], false);
        assert_eq!(
            completion_json["rootSecretPresentOnThisInstallation"],
            false
        );
        assert_eq!(unlock_json["authoringEnabled"], false);
        assert_eq!(unlock_json["sessionRetained"], false);
    }

    #[test]
    fn serialized_shapes_contain_no_transport_or_material_fields() {
        let active = ready_snapshot(AndroidPairingPublicPhase::Active)
            .verified_active()
            .expect("verified active");
        let value = serde_json::to_value(
            AndroidPairingUnlockResult::verified(active).expect("unlock result"),
        )
        .expect("serialize");
        let encoded = value.to_string().to_ascii_lowercase();
        for forbidden in [
            "credential",
            "wrapper",
            "container",
            "exactrequest",
            "requestbytes",
            "vaultbytes",
            "seedbytes",
            "alias",
            "filename",
            "filepath",
            "contenturi",
            "descriptor",
        ] {
            assert!(!encoded.contains(forbidden), "leaked field: {forbidden}");
        }
    }
}
