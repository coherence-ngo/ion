#![deny(unsafe_code)]

//! Narrow process-local bridge between Rust vault custody and Android
//! biometric/Keystore operations.
//!
//! Credential bytes cross JNI only through one fixed native direct-buffer
//! scratch allocation. The allocation has process lifetime; access is one-shot
//! and bound to an exact bridge-minted token, key slot, vault binding, mode,
//! and phase. Public IV/ciphertext bytes may use fixed-size Java byte arrays.

use std::{
    fmt,
    hint::black_box,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU8, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use jni::{JNIEnv, objects::JByteArray};
use zeroize::Zeroizing;

pub const CREDENTIAL_LEN: usize = 32;
pub const KEY_SLOT_ID_LEN: usize = 16;
pub const VAULT_BINDING_ID_LEN: usize = 32;
pub const GCM_IV_LEN: usize = 12;
pub const WRAPPED_CREDENTIAL_LEN: usize = CREDENTIAL_LEN + 16;
pub const JNI_WRAPPER_LEN: usize = GCM_IV_LEN + WRAPPED_CREDENTIAL_LEN;
pub const DIRECT_SCRATCH_LEN: usize = CREDENTIAL_LEN;
pub const SCRATCH_MODE_WRAP: i32 = 1;
pub const SCRATCH_MODE_UNLOCK: i32 = 2;
pub const OPERATION_TTL: Duration = Duration::from_secs(60);

pub type VaultCredential = Zeroizing<[u8; CREDENTIAL_LEN]>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationToken(i64);

impl OperationToken {
    fn from_callback(value: i64) -> Result<Self, BridgeError> {
        if value <= 0 {
            return Err(BridgeError::InvalidOperationToken);
        }
        Ok(Self(value))
    }

    pub const fn get(self) -> i64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeySlotId([u8; KEY_SLOT_ID_LEN]);

impl KeySlotId {
    pub const fn new(value: [u8; KEY_SLOT_ID_LEN]) -> Self {
        Self(value)
    }

    pub const fn as_bytes(&self) -> &[u8; KEY_SLOT_ID_LEN] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VaultBindingId([u8; VAULT_BINDING_ID_LEN]);

impl VaultBindingId {
    pub const fn new(value: [u8; VAULT_BINDING_ID_LEN]) -> Self {
        Self(value)
    }

    pub const fn as_bytes(&self) -> &[u8; VAULT_BINDING_ID_LEN] {
        &self.0
    }
}

/// Exact callback permit minted by this bridge. Callers cannot construct or
/// choose its token; accessors expose only the public values Kotlin must echo.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationContext {
    token: OperationToken,
    key_slot_id: KeySlotId,
    vault_binding_id: VaultBindingId,
}

impl OperationContext {
    const fn from_callback(
        token: OperationToken,
        key_slot_id: KeySlotId,
        vault_binding_id: VaultBindingId,
    ) -> Self {
        Self {
            token,
            key_slot_id,
            vault_binding_id,
        }
    }

    pub const fn token(self) -> OperationToken {
        self.token
    }

    pub const fn key_slot_id(self) -> KeySlotId {
        self.key_slot_id
    }

    pub const fn vault_binding_id(self) -> VaultBindingId {
        self.vault_binding_id
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WrappedCredential {
    iv: [u8; GCM_IV_LEN],
    ciphertext_and_tag: [u8; WRAPPED_CREDENTIAL_LEN],
}

impl WrappedCredential {
    pub const fn new(
        iv: [u8; GCM_IV_LEN],
        ciphertext_and_tag: [u8; WRAPPED_CREDENTIAL_LEN],
    ) -> Self {
        Self {
            iv,
            ciphertext_and_tag,
        }
    }

    pub const fn iv(&self) -> &[u8; GCM_IV_LEN] {
        &self.iv
    }

    pub const fn ciphertext_and_tag(&self) -> &[u8; WRAPPED_CREDENTIAL_LEN] {
        &self.ciphertext_and_tag
    }

    fn jni_bytes(self) -> [u8; JNI_WRAPPER_LEN] {
        let mut bytes = [0_u8; JNI_WRAPPER_LEN];
        bytes[..GCM_IV_LEN].copy_from_slice(&self.iv);
        bytes[GCM_IV_LEN..].copy_from_slice(&self.ciphertext_and_tag);
        bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BridgeError {
    InvalidOperationToken,
    InvalidScratchMode,
    InvalidWrittenLength,
    OperationTokenExhausted,
    OperationBusy,
    NoPendingOperation,
    OperationMismatch,
    WrongOperationPhase,
    OperationExpired,
    WatchdogUnavailable,
    StatePoisoned,
}

impl fmt::Display for BridgeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidOperationToken => {
                "operation token must be a positive signed 64-bit integer"
            }
            Self::InvalidScratchMode => "credential scratch mode is not recognised",
            Self::InvalidWrittenLength => "credential scratch must contain exactly 32 bytes",
            Self::OperationTokenExhausted => "operation token space is exhausted for this process",
            Self::OperationBusy => "one credential operation is already pending",
            Self::NoPendingOperation => "no credential operation is pending",
            Self::OperationMismatch => "credential operation context does not match",
            Self::WrongOperationPhase => "credential operation is in the wrong one-shot phase",
            Self::OperationExpired => "credential operation expired",
            Self::WatchdogUnavailable => "credential watchdog is unavailable",
            Self::StatePoisoned => "credential bridge state is unavailable",
        })
    }
}

impl std::error::Error for BridgeError {}

enum WrapPhase {
    CredentialReady(VaultCredential),
    ScratchBorrowed(VaultCredential),
    WrapperReady(WrappedCredential),
}

enum UnlockPhase {
    WrapperReady(WrappedCredential),
    WrapperCopied(WrappedCredential),
    ScratchBorrowed,
    CredentialReady(VaultCredential),
}

enum PendingKind {
    Wrap(WrapPhase),
    Unlock(UnlockPhase),
}

impl PendingKind {
    fn scratch_is_borrowed(&self) -> bool {
        matches!(
            self,
            Self::Wrap(WrapPhase::ScratchBorrowed(_)) | Self::Unlock(UnlockPhase::ScratchBorrowed)
        )
    }
}

struct PendingOperation {
    context: OperationContext,
    deadline: Instant,
    expired: bool,
    kind: PendingKind,
}

/// Process-lifetime backing allocation for the JNI direct buffer.
///
/// Atomic bytes provide interior mutability without creating a Rust reference
/// that aliases the JVM's raw view. Bridge protocol sequencing still forbids
/// Rust loads/stores while Kotlin holds that view.
struct DirectScratch {
    bytes: [AtomicU8; DIRECT_SCRATCH_LEN],
}

impl Default for DirectScratch {
    fn default() -> Self {
        Self {
            bytes: std::array::from_fn(|_| AtomicU8::new(0)),
        }
    }
}

impl DirectScratch {
    fn as_mut_ptr(&self) -> *mut u8 {
        self.bytes[0].as_ptr()
    }

    fn write(&self, bytes: &[u8; DIRECT_SCRATCH_LEN]) {
        for (destination, source) in self.bytes.iter().zip(bytes) {
            destination.store(*source, Ordering::SeqCst);
        }
    }

    fn read(&self) -> [u8; DIRECT_SCRATCH_LEN] {
        std::array::from_fn(|index| self.bytes[index].load(Ordering::SeqCst))
    }

    fn wipe(&self) {
        for byte in &self.bytes {
            byte.store(0, Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    fn is_zero(&self) -> bool {
        self.bytes
            .iter()
            .all(|byte| byte.load(Ordering::SeqCst) == 0)
    }
}

struct BridgeState {
    last_token: i64,
    pending: Option<PendingOperation>,
    // The allocation is shared rather than embedded so borrowing bridge state
    // never creates a Rust reference that overlaps the JVM direct-buffer view.
    scratch: Arc<DirectScratch>,
}

impl Default for BridgeState {
    fn default() -> Self {
        Self {
            last_token: 0,
            pending: None,
            scratch: Arc::new(DirectScratch::default()),
        }
    }
}

impl BridgeState {
    fn next_context(
        &mut self,
        key_slot_id: KeySlotId,
        vault_binding_id: VaultBindingId,
    ) -> Result<OperationContext, BridgeError> {
        self.last_token = self
            .last_token
            .checked_add(1)
            .ok_or(BridgeError::OperationTokenExhausted)?;
        Ok(OperationContext::from_callback(
            OperationToken(self.last_token),
            key_slot_id,
            vault_binding_id,
        ))
    }

    fn begin_wrap_at(
        &mut self,
        key_slot_id: KeySlotId,
        vault_binding_id: VaultBindingId,
        credential: VaultCredential,
        now: Instant,
        deadline: Instant,
    ) -> Result<OperationContext, BridgeError> {
        self.discard_expired(now);
        if self.pending.is_some() {
            return Err(BridgeError::OperationBusy);
        }
        self.wipe_scratch();
        let context = self.next_context(key_slot_id, vault_binding_id)?;
        self.pending = Some(PendingOperation {
            context,
            deadline,
            expired: false,
            kind: PendingKind::Wrap(WrapPhase::CredentialReady(credential)),
        });
        Ok(context)
    }

    fn begin_unlock_at(
        &mut self,
        key_slot_id: KeySlotId,
        vault_binding_id: VaultBindingId,
        wrapper: WrappedCredential,
        now: Instant,
        deadline: Instant,
    ) -> Result<OperationContext, BridgeError> {
        self.discard_expired(now);
        if self.pending.is_some() {
            return Err(BridgeError::OperationBusy);
        }
        self.wipe_scratch();
        let context = self.next_context(key_slot_id, vault_binding_id)?;
        self.pending = Some(PendingOperation {
            context,
            deadline,
            expired: false,
            kind: PendingKind::Unlock(UnlockPhase::WrapperReady(wrapper)),
        });
        Ok(context)
    }

    fn acquire_scratch(
        &mut self,
        context: OperationContext,
        mode: i32,
        now: Instant,
    ) -> Result<*mut u8, BridgeError> {
        match mode {
            SCRATCH_MODE_WRAP => self.acquire_wrap_scratch(context, now),
            SCRATCH_MODE_UNLOCK => self.acquire_unlock_scratch(context, now),
            _ => Err(BridgeError::InvalidScratchMode),
        }
    }

    fn acquire_wrap_scratch(
        &mut self,
        context: OperationContext,
        now: Instant,
    ) -> Result<*mut u8, BridgeError> {
        let mut pending = self.take_matching(context, now, false)?;
        let PendingKind::Wrap(WrapPhase::CredentialReady(credential)) = pending.kind else {
            self.wipe_scratch();
            return Err(BridgeError::WrongOperationPhase);
        };
        self.wipe_scratch();
        self.scratch.write(&credential);
        pending.kind = PendingKind::Wrap(WrapPhase::ScratchBorrowed(credential));
        self.pending = Some(pending);
        Ok(self.scratch.as_mut_ptr())
    }

    fn accept_wrapped_credential(
        &mut self,
        context: OperationContext,
        wrapper: WrappedCredential,
        now: Instant,
    ) -> Result<(), BridgeError> {
        let mut pending = self.take_matching(context, now, true)?;
        let PendingKind::Wrap(WrapPhase::ScratchBorrowed(_credential)) = pending.kind else {
            self.wipe_scratch();
            return Err(BridgeError::WrongOperationPhase);
        };
        self.wipe_scratch();
        pending.kind = PendingKind::Wrap(WrapPhase::WrapperReady(wrapper));
        self.pending = Some(pending);
        Ok(())
    }

    fn take_wrapped_credential(
        &mut self,
        context: OperationContext,
        now: Instant,
    ) -> Result<WrappedCredential, BridgeError> {
        let pending = self.take_matching(context, now, false)?;
        let PendingKind::Wrap(WrapPhase::WrapperReady(wrapper)) = pending.kind else {
            self.wipe_scratch();
            return Err(BridgeError::WrongOperationPhase);
        };
        self.wipe_scratch();
        Ok(wrapper)
    }

    fn copy_wrapper_for_unlock(
        &mut self,
        context: OperationContext,
        now: Instant,
    ) -> Result<WrappedCredential, BridgeError> {
        let mut pending = self.take_matching(context, now, false)?;
        let PendingKind::Unlock(UnlockPhase::WrapperReady(wrapper)) = pending.kind else {
            self.wipe_scratch();
            return Err(BridgeError::WrongOperationPhase);
        };
        pending.kind = PendingKind::Unlock(UnlockPhase::WrapperCopied(wrapper));
        self.pending = Some(pending);
        Ok(wrapper)
    }

    fn acquire_unlock_scratch(
        &mut self,
        context: OperationContext,
        now: Instant,
    ) -> Result<*mut u8, BridgeError> {
        let mut pending = self.take_matching(context, now, false)?;
        let PendingKind::Unlock(UnlockPhase::WrapperCopied(_wrapper)) = pending.kind else {
            self.wipe_scratch();
            return Err(BridgeError::WrongOperationPhase);
        };
        self.wipe_scratch();
        pending.kind = PendingKind::Unlock(UnlockPhase::ScratchBorrowed);
        self.pending = Some(pending);
        Ok(self.scratch.as_mut_ptr())
    }

    fn accept_unlocked_credential(
        &mut self,
        context: OperationContext,
        written_length: usize,
        now: Instant,
    ) -> Result<(), BridgeError> {
        let mut pending = self.take_matching(context, now, true)?;
        let PendingKind::Unlock(UnlockPhase::ScratchBorrowed) = pending.kind else {
            self.wipe_scratch();
            return Err(BridgeError::WrongOperationPhase);
        };
        if written_length != CREDENTIAL_LEN {
            self.wipe_scratch();
            return Err(BridgeError::InvalidWrittenLength);
        }
        let mut credential = Zeroizing::new([0_u8; CREDENTIAL_LEN]);
        credential.copy_from_slice(&self.scratch.read());
        self.wipe_scratch();
        pending.kind = PendingKind::Unlock(UnlockPhase::CredentialReady(credential));
        self.pending = Some(pending);
        Ok(())
    }

    fn take_unlocked_credential(
        &mut self,
        context: OperationContext,
        now: Instant,
    ) -> Result<VaultCredential, BridgeError> {
        let pending = self.take_matching(context, now, false)?;
        let PendingKind::Unlock(UnlockPhase::CredentialReady(credential)) = pending.kind else {
            self.wipe_scratch();
            return Err(BridgeError::WrongOperationPhase);
        };
        self.wipe_scratch();
        Ok(credential)
    }

    fn cancel(&mut self, context: OperationContext, now: Instant) -> Result<(), BridgeError> {
        self.take_matching(context, now, true)?;
        self.wipe_scratch();
        Ok(())
    }

    fn abort_exact(&mut self, context: OperationContext, terminal: bool) -> bool {
        let Some(pending) = self.pending.as_mut() else {
            return false;
        };
        if pending.context != context {
            return false;
        }
        if pending.kind.scratch_is_borrowed() && !terminal {
            pending.expired = true;
            return true;
        }
        self.pending.take();
        self.wipe_scratch();
        true
    }

    fn abort_all(&mut self) {
        if let Some(pending) = self.pending.as_mut()
            && pending.kind.scratch_is_borrowed()
        {
            pending.expired = true;
        } else {
            self.pending.take();
            self.wipe_scratch();
        }
    }

    /// Expires unborrowed work immediately. A borrowed direct-buffer view is
    /// only marked expired: touching or freeing its backing bytes here could
    /// race Kotlin. The exact terminal/cancel callback performs deferred wipe.
    fn discard_expired(&mut self, now: Instant) -> bool {
        let Some(pending) = self.pending.as_mut() else {
            return false;
        };
        if pending.expired || now < pending.deadline {
            return false;
        }
        if pending.kind.scratch_is_borrowed() {
            pending.expired = true;
        } else {
            self.pending.take();
            self.wipe_scratch();
        }
        true
    }

    fn watchdog_deadline(&self) -> Option<Instant> {
        self.pending
            .as_ref()
            .filter(|pending| !pending.expired)
            .map(|pending| pending.deadline)
    }

    fn take_matching(
        &mut self,
        context: OperationContext,
        now: Instant,
        terminal: bool,
    ) -> Result<PendingOperation, BridgeError> {
        let Some(pending) = self.pending.as_mut() else {
            return Err(BridgeError::NoPendingOperation);
        };
        if pending.context != context {
            self.discard_expired(now);
            return Err(BridgeError::OperationMismatch);
        }
        let expired = pending.expired || now >= pending.deadline;
        let borrowed = pending.kind.scratch_is_borrowed();
        if borrowed && !terminal {
            if expired {
                pending.expired = true;
                return Err(BridgeError::OperationExpired);
            }
            return Err(BridgeError::WrongOperationPhase);
        }
        if expired {
            self.pending.take();
            self.wipe_scratch();
            return Err(BridgeError::OperationExpired);
        }
        self.pending.take().ok_or(BridgeError::NoPendingOperation)
    }

    fn wipe_scratch(&self) {
        self.scratch.wipe();
    }

    #[cfg(test)]
    fn scratch_is_zero(&self) -> bool {
        self.scratch.is_zero()
    }
}

struct Bridge {
    state: Mutex<BridgeState>,
    wake_watchdog: Condvar,
}

impl Default for Bridge {
    fn default() -> Self {
        Self {
            state: Mutex::new(BridgeState::default()),
            wake_watchdog: Condvar::new(),
        }
    }
}

static BRIDGE: OnceLock<Bridge> = OnceLock::new();
static WATCHDOG_STARTED: OnceLock<Result<(), BridgeError>> = OnceLock::new();

fn bridge() -> &'static Bridge {
    BRIDGE.get_or_init(Bridge::default)
}

fn lock_bridge() -> Result<MutexGuard<'static, BridgeState>, BridgeError> {
    match bridge().state.lock() {
        Ok(guard) => Ok(guard),
        Err(poisoned) => {
            let mut state = poisoned.into_inner();
            state.abort_all();
            bridge().state.clear_poison();
            Err(BridgeError::StatePoisoned)
        }
    }
}

fn ensure_watchdog() -> Result<(), BridgeError> {
    *WATCHDOG_STARTED.get_or_init(|| {
        thread::Builder::new()
            .name("ion-android-credential-watchdog".to_owned())
            .spawn(watchdog_loop)
            .map(|_| ())
            .map_err(|_| BridgeError::WatchdogUnavailable)
    })
}

fn watchdog_loop() {
    loop {
        let mut state = match bridge().state.lock() {
            Ok(state) => state,
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                state.abort_all();
                bridge().state.clear_poison();
                state
            }
        };
        let Some(deadline) = state.watchdog_deadline() else {
            match bridge().wake_watchdog.wait(state) {
                Ok(_) => {}
                Err(poisoned) => {
                    let mut state = poisoned.into_inner();
                    state.abort_all();
                    bridge().state.clear_poison();
                }
            }
            continue;
        };
        let wait = deadline.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            state.discard_expired(Instant::now());
            continue;
        }
        match bridge().wake_watchdog.wait_timeout(state, wait) {
            Ok((mut state, _)) => {
                state.discard_expired(Instant::now());
            }
            Err(poisoned) => {
                let (mut state, _) = poisoned.into_inner();
                state.abort_all();
                bridge().state.clear_poison();
            }
        }
    }
}

fn operation_deadline(now: Instant) -> Result<Instant, BridgeError> {
    now.checked_add(OPERATION_TTL)
        .ok_or(BridgeError::WatchdogUnavailable)
}

/// Starts one wrapping operation and returns its bridge-minted callback permit.
pub fn begin_wrap(
    key_slot_id: KeySlotId,
    vault_binding_id: VaultBindingId,
    credential: VaultCredential,
) -> Result<OperationContext, BridgeError> {
    ensure_watchdog()?;
    let now = Instant::now();
    let context = lock_bridge()?.begin_wrap_at(
        key_slot_id,
        vault_binding_id,
        credential,
        now,
        operation_deadline(now)?,
    )?;
    bridge().wake_watchdog.notify_one();
    Ok(context)
}

/// Consumes the wrapper accepted from the exact Kotlin operation.
pub fn finish_wrap(context: OperationContext) -> Result<WrappedCredential, BridgeError> {
    let result = lock_bridge()?.take_wrapped_credential(context, Instant::now());
    bridge().wake_watchdog.notify_one();
    result
}

/// Starts one unwrapping operation and returns its bridge-minted callback permit.
pub fn begin_unlock(
    key_slot_id: KeySlotId,
    vault_binding_id: VaultBindingId,
    wrapper: WrappedCredential,
) -> Result<OperationContext, BridgeError> {
    ensure_watchdog()?;
    let now = Instant::now();
    let context = lock_bridge()?.begin_unlock_at(
        key_slot_id,
        vault_binding_id,
        wrapper,
        now,
        operation_deadline(now)?,
    )?;
    bridge().wake_watchdog.notify_one();
    Ok(context)
}

/// Consumes the unlocked credential accepted from the exact Kotlin operation.
pub fn finish_unlock(context: OperationContext) -> Result<VaultCredential, BridgeError> {
    let result = lock_bridge()?.take_unlocked_credential(context, Instant::now());
    bridge().wake_watchdog.notify_one();
    result
}

/// Cancels only the exact pending operation and wipes native scratch.
///
/// The caller must first await confirmation that Kotlin has stopped using any
/// direct-buffer view. Calling this concurrently with the plugin operation
/// would violate the bridge's direct-buffer alias contract.
pub fn cancel_operation(context: OperationContext) -> Result<(), BridgeError> {
    let result = lock_bridge()?.cancel(context, Instant::now());
    bridge().wake_watchdog.notify_one();
    result
}

/// Retains the five JNI symbols and starts the single bounded watchdog.
pub fn ensure_linked() {
    let exports = [
        jni_exports::Java_org_ionprotocol_community_1client_VaultCredentialPlugin_nativeAcquireCredentialScratch
            as *const (),
        jni_exports::Java_org_ionprotocol_community_1client_VaultCredentialPlugin_nativeAcceptWrappedCredential
            as *const (),
        jni_exports::Java_org_ionprotocol_community_1client_VaultCredentialPlugin_nativeCopyWrapperForUnlock
            as *const (),
        jni_exports::Java_org_ionprotocol_community_1client_VaultCredentialPlugin_nativeAcceptUnlockedCredential
            as *const (),
        jni_exports::Java_org_ionprotocol_community_1client_VaultCredentialPlugin_nativeCancelCredentialOperation
            as *const (),
    ];
    black_box(exports);
    black_box(bridge());
    let _ = ensure_watchdog();
}

fn read_exact<const N: usize>(env: &JNIEnv<'_>, bytes: &JByteArray<'_>) -> Result<[u8; N], ()> {
    if env.get_array_length(bytes).map_err(|_| ())? != N as i32 {
        return Err(());
    }
    env.convert_byte_array(bytes)
        .map_err(|_| ())?
        .try_into()
        .map_err(|_| ())
}

fn context_from_jni(
    env: &JNIEnv<'_>,
    token: i64,
    key_slot_id: &JByteArray<'_>,
    vault_binding_id: &JByteArray<'_>,
) -> Result<OperationContext, ()> {
    Ok(OperationContext::from_callback(
        OperationToken::from_callback(token).map_err(|_| ())?,
        KeySlotId::new(read_exact(env, key_slot_id)?),
        VaultBindingId::new(read_exact(env, vault_binding_id)?),
    ))
}

fn acquire_scratch_from_jni(
    env: &JNIEnv<'_>,
    token: i64,
    key_slot_id: &JByteArray<'_>,
    vault_binding_id: &JByteArray<'_>,
    mode: i32,
) -> Result<(OperationContext, *mut u8), ()> {
    let context = context_from_jni(env, token, key_slot_id, vault_binding_id)?;
    let address = lock_bridge()
        .map_err(|_| ())?
        .acquire_scratch(context, mode, Instant::now())
        .map_err(|_| ())?;
    Ok((context, address))
}

fn accept_wrapped_from_jni(
    env: &JNIEnv<'_>,
    token: i64,
    key_slot_id: &JByteArray<'_>,
    vault_binding_id: &JByteArray<'_>,
    iv: &JByteArray<'_>,
    ciphertext_and_tag: &JByteArray<'_>,
) -> Result<(), ()> {
    let context = context_from_jni(env, token, key_slot_id, vault_binding_id)?;
    let wrapper =
        WrappedCredential::new(read_exact(env, iv)?, read_exact(env, ciphertext_and_tag)?);
    lock_bridge()
        .map_err(|_| ())?
        .accept_wrapped_credential(context, wrapper, Instant::now())
        .map_err(|_| ())
}

fn copy_wrapper_from_jni(
    env: &JNIEnv<'_>,
    token: i64,
    key_slot_id: &JByteArray<'_>,
    vault_binding_id: &JByteArray<'_>,
) -> Result<[u8; JNI_WRAPPER_LEN], ()> {
    let context = context_from_jni(env, token, key_slot_id, vault_binding_id)?;
    lock_bridge()
        .map_err(|_| ())?
        .copy_wrapper_for_unlock(context, Instant::now())
        .map(WrappedCredential::jni_bytes)
        .map_err(|_| ())
}

fn accept_unlocked_from_jni(
    env: &JNIEnv<'_>,
    token: i64,
    key_slot_id: &JByteArray<'_>,
    vault_binding_id: &JByteArray<'_>,
    written_length: i32,
) -> Result<(), ()> {
    let context = context_from_jni(env, token, key_slot_id, vault_binding_id)?;
    let written_length = usize::try_from(written_length).map_err(|_| ())?;
    lock_bridge()
        .map_err(|_| ())?
        .accept_unlocked_credential(context, written_length, Instant::now())
        .map_err(|_| ())
}

fn cancel_from_jni(
    env: &JNIEnv<'_>,
    token: i64,
    key_slot_id: &JByteArray<'_>,
    vault_binding_id: &JByteArray<'_>,
) -> Result<(), ()> {
    let context = context_from_jni(env, token, key_slot_id, vault_binding_id)?;
    cancel_operation(context).map_err(|_| ())
}

fn abort_raw_exact(
    env: &JNIEnv<'_>,
    token: i64,
    key_slot_id: &JByteArray<'_>,
    vault_binding_id: &JByteArray<'_>,
    terminal: bool,
) {
    let Ok(context) = context_from_jni(env, token, key_slot_id, vault_binding_id) else {
        return;
    };
    abort_context_exact(context, terminal);
}

fn abort_context_exact(context: OperationContext, terminal: bool) {
    if let Ok(mut state) = lock_bridge() {
        state.abort_exact(context, terminal);
    }
    bridge().wake_watchdog.notify_one();
}

// Complete unsafe surface: one direct-buffer constructor plus five linker
// attributes. `BRIDGE` is process-static, so the scratch allocation is never
// moved or freed while a JVM ByteBuffer view can exist. Kotlin is the trusted
// protocol peer and must stop using a view before invoking accept/cancel, and
// must never access it again after that callback returns.
#[allow(unsafe_code)]
mod jni_exports {
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        ptr,
    };

    use jni::{
        JNIEnv,
        objects::{JByteArray, JObject},
        sys::{JNI_FALSE, JNI_TRUE, jboolean, jbyteArray, jint, jlong, jobject},
    };

    use super::*;

    fn direct_scratch(env: &mut JNIEnv<'_>, address: *mut u8) -> Result<jobject, ()> {
        // SAFETY: `address` points into the fixed scratch allocation owned by
        // process-static `BRIDGE`. The allocation remains at this address and
        // alive until process exit, exceeding every returned ByteBuffer view.
        unsafe { env.new_direct_byte_buffer(address, DIRECT_SCRATCH_LEN) }
            .map(|buffer| buffer.into_raw())
            .map_err(|_| ())
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ionprotocol_community_1client_VaultCredentialPlugin_nativeAcquireCredentialScratch<
        'local,
    >(
        mut env: JNIEnv<'local>,
        _this: JObject<'local>,
        token: jlong,
        key_slot_id: JByteArray<'local>,
        vault_binding_id: JByteArray<'local>,
        mode: jint,
    ) -> jobject {
        let acquisition = catch_unwind(AssertUnwindSafe(|| {
            acquire_scratch_from_jni(&env, token, &key_slot_id, &vault_binding_id, mode)
        }));
        let (context, address) = match acquisition {
            Ok(Ok(acquired)) => acquired,
            Ok(Err(())) | Err(_) => {
                abort_raw_exact(&env, token, &key_slot_id, &vault_binding_id, true);
                return ptr::null_mut();
            }
        };
        match catch_unwind(AssertUnwindSafe(|| direct_scratch(&mut env, address))) {
            Ok(Ok(buffer)) => buffer,
            Ok(Err(())) | Err(_) => {
                // No JVM view exists when direct-buffer construction fails.
                // Use the already-decoded context because NewDirectByteBuffer
                // may have left a pending JVM exception that forbids reparsing
                // the JNI arrays. Rust can therefore wipe borrowed scratch
                // without any further JNI call.
                abort_context_exact(context, true);
                ptr::null_mut()
            }
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ionprotocol_community_1client_VaultCredentialPlugin_nativeAcceptWrappedCredential<
        'local,
    >(
        env: JNIEnv<'local>,
        _this: JObject<'local>,
        token: jlong,
        key_slot_id: JByteArray<'local>,
        vault_binding_id: JByteArray<'local>,
        iv: JByteArray<'local>,
        ciphertext_and_tag: JByteArray<'local>,
    ) -> jboolean {
        match catch_unwind(AssertUnwindSafe(|| {
            accept_wrapped_from_jni(
                &env,
                token,
                &key_slot_id,
                &vault_binding_id,
                &iv,
                &ciphertext_and_tag,
            )
        })) {
            Ok(Ok(())) => JNI_TRUE,
            Ok(Err(())) | Err(_) => {
                abort_raw_exact(&env, token, &key_slot_id, &vault_binding_id, true);
                JNI_FALSE
            }
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ionprotocol_community_1client_VaultCredentialPlugin_nativeCopyWrapperForUnlock<
        'local,
    >(
        env: JNIEnv<'local>,
        _this: JObject<'local>,
        token: jlong,
        key_slot_id: JByteArray<'local>,
        vault_binding_id: JByteArray<'local>,
    ) -> jbyteArray {
        match catch_unwind(AssertUnwindSafe(|| {
            let wrapper = copy_wrapper_from_jni(&env, token, &key_slot_id, &vault_binding_id)?;
            env.byte_array_from_slice(&wrapper)
                .map(|array| array.into_raw())
                .map_err(|_| ())
        })) {
            Ok(Ok(wrapper)) => wrapper,
            Ok(Err(())) | Err(_) => {
                abort_raw_exact(&env, token, &key_slot_id, &vault_binding_id, false);
                ptr::null_mut()
            }
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ionprotocol_community_1client_VaultCredentialPlugin_nativeAcceptUnlockedCredential<
        'local,
    >(
        env: JNIEnv<'local>,
        _this: JObject<'local>,
        token: jlong,
        key_slot_id: JByteArray<'local>,
        vault_binding_id: JByteArray<'local>,
        written_length: jint,
    ) -> jboolean {
        match catch_unwind(AssertUnwindSafe(|| {
            accept_unlocked_from_jni(&env, token, &key_slot_id, &vault_binding_id, written_length)
        })) {
            Ok(Ok(())) => JNI_TRUE,
            Ok(Err(())) | Err(_) => {
                abort_raw_exact(&env, token, &key_slot_id, &vault_binding_id, true);
                JNI_FALSE
            }
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ionprotocol_community_1client_VaultCredentialPlugin_nativeCancelCredentialOperation<
        'local,
    >(
        env: JNIEnv<'local>,
        _this: JObject<'local>,
        token: jlong,
        key_slot_id: JByteArray<'local>,
        vault_binding_id: JByteArray<'local>,
    ) -> jboolean {
        match catch_unwind(AssertUnwindSafe(|| {
            cancel_from_jni(&env, token, &key_slot_id, &vault_binding_id)
        })) {
            Ok(Ok(())) => JNI_TRUE,
            Ok(Err(())) | Err(_) => {
                abort_raw_exact(&env, token, &key_slot_id, &vault_binding_id, true);
                JNI_FALSE
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_slot(seed: u8) -> KeySlotId {
        KeySlotId::new([seed; KEY_SLOT_ID_LEN])
    }

    fn binding(seed: u8) -> VaultBindingId {
        VaultBindingId::new([seed; VAULT_BINDING_ID_LEN])
    }

    fn wrapper(seed: u8) -> WrappedCredential {
        WrappedCredential::new([seed; GCM_IV_LEN], [seed; WRAPPED_CREDENTIAL_LEN])
    }

    fn deadline(now: Instant) -> Instant {
        now + Duration::from_secs(10)
    }

    #[test]
    fn zero_identifiers_are_values_while_zero_token_is_reserved() {
        assert_eq!(
            KeySlotId::new([0; KEY_SLOT_ID_LEN]).as_bytes(),
            &[0; KEY_SLOT_ID_LEN]
        );
        assert_eq!(
            VaultBindingId::new([0; VAULT_BINDING_ID_LEN]).as_bytes(),
            &[0; VAULT_BINDING_ID_LEN]
        );
        assert_eq!(
            OperationToken::from_callback(0),
            Err(BridgeError::InvalidOperationToken)
        );
    }

    #[test]
    fn wrap_scratch_is_phase_bound_wiped_and_one_shot() {
        let now = Instant::now();
        let mut state = BridgeState::default();
        let context = state
            .begin_wrap_at(
                key_slot(1),
                binding(1),
                Zeroizing::new([7; CREDENTIAL_LEN]),
                now,
                deadline(now),
            )
            .expect("begin wrap");
        state
            .acquire_scratch(context, SCRATCH_MODE_WRAP, now)
            .expect("acquire wrap scratch");
        assert_eq!(state.scratch.read(), [7; CREDENTIAL_LEN]);
        let expected = wrapper(9);
        state
            .accept_wrapped_credential(context, expected, now)
            .expect("accept wrapper");
        assert!(state.scratch_is_zero());
        assert_eq!(
            state
                .take_wrapped_credential(context, now)
                .expect("finish wrap"),
            expected
        );
        assert_eq!(
            state.take_wrapped_credential(context, now),
            Err(BridgeError::NoPendingOperation)
        );
    }

    #[test]
    fn unlock_scratch_is_wiped_before_credential_leaves_bridge() {
        let now = Instant::now();
        let mut state = BridgeState::default();
        let expected_wrapper = wrapper(6);
        let context = state
            .begin_unlock_at(
                key_slot(2),
                binding(2),
                expected_wrapper,
                now,
                deadline(now),
            )
            .expect("begin unlock");
        assert_eq!(
            state
                .copy_wrapper_for_unlock(context, now)
                .expect("copy wrapper"),
            expected_wrapper
        );
        state
            .acquire_scratch(context, SCRATCH_MODE_UNLOCK, now)
            .expect("acquire unlock scratch");
        assert!(state.scratch_is_zero());
        state.scratch.write(&[11; CREDENTIAL_LEN]);
        state
            .accept_unlocked_credential(context, CREDENTIAL_LEN, now)
            .expect("accept credential");
        assert!(state.scratch_is_zero());
        let credential = state
            .take_unlocked_credential(context, now)
            .expect("finish unlock");
        assert_eq!(credential.as_slice(), &[11; CREDENTIAL_LEN]);
        assert!(state.scratch_is_zero());
    }

    #[test]
    fn cancellation_wipes_and_rebegin_mints_a_new_token() {
        let now = Instant::now();
        let mut state = BridgeState::default();
        let first = state
            .begin_wrap_at(
                key_slot(3),
                binding(3),
                Zeroizing::new([12; CREDENTIAL_LEN]),
                now,
                deadline(now),
            )
            .expect("begin first");
        state
            .acquire_scratch(first, SCRATCH_MODE_WRAP, now)
            .expect("acquire first scratch");
        state.cancel(first, now).expect("cancel first");
        assert!(state.scratch_is_zero());

        let second = state
            .begin_unlock_at(key_slot(3), binding(3), wrapper(4), now, deadline(now))
            .expect("begin second");
        assert_ne!(first.token(), second.token());
    }

    #[test]
    fn terminal_abort_after_failed_direct_view_wipes_borrowed_scratch() {
        let now = Instant::now();
        let mut state = BridgeState::default();
        let context = state
            .begin_wrap_at(
                key_slot(3),
                binding(4),
                Zeroizing::new([17; CREDENTIAL_LEN]),
                now,
                deadline(now),
            )
            .expect("begin wrap");
        state
            .acquire_scratch(context, SCRATCH_MODE_WRAP, now)
            .expect("borrow scratch before direct view construction");
        assert_eq!(state.scratch.read(), [17; CREDENTIAL_LEN]);

        assert!(state.abort_exact(context, true));
        assert!(state.pending.is_none());
        assert!(state.scratch_is_zero());
    }

    #[test]
    fn stale_callback_and_abort_cannot_disturb_rebegun_operation() {
        let now = Instant::now();
        let mut state = BridgeState::default();
        let stale = state
            .begin_unlock_at(key_slot(4), binding(4), wrapper(5), now, deadline(now))
            .expect("begin stale");
        state.cancel(stale, now).expect("cancel stale");
        let current = state
            .begin_unlock_at(key_slot(4), binding(4), wrapper(6), now, deadline(now))
            .expect("begin current");
        state
            .copy_wrapper_for_unlock(current, now)
            .expect("copy current wrapper");
        state
            .acquire_scratch(current, SCRATCH_MODE_UNLOCK, now)
            .expect("acquire current scratch");
        state.scratch.write(&[22; CREDENTIAL_LEN]);
        let before = state.scratch.read();

        assert_eq!(
            state.accept_unlocked_credential(stale, CREDENTIAL_LEN, now),
            Err(BridgeError::OperationMismatch)
        );
        assert!(!state.abort_exact(stale, true));
        assert_eq!(state.scratch.read(), before);
        assert_eq!(
            state.pending.as_ref().map(|pending| pending.context),
            Some(current)
        );
    }

    #[test]
    fn borrowed_watchdog_expiry_preserves_scratch_blocks_reuse_then_exact_cancel_wipes() {
        let now = Instant::now();
        let expiry = now + Duration::from_millis(1);
        let mut state = BridgeState::default();
        let context = state
            .begin_wrap_at(
                key_slot(5),
                binding(5),
                Zeroizing::new([13; CREDENTIAL_LEN]),
                now,
                expiry,
            )
            .expect("begin expiring operation");
        state
            .acquire_scratch(context, SCRATCH_MODE_WRAP, now)
            .expect("acquire expiring scratch");
        assert!(state.discard_expired(expiry));
        assert_eq!(state.scratch.read(), [13; CREDENTIAL_LEN]);
        assert!(
            state
                .pending
                .as_ref()
                .is_some_and(|pending| pending.expired)
        );
        assert_eq!(
            state.begin_unlock_at(
                key_slot(5),
                binding(5),
                wrapper(8),
                expiry,
                deadline(expiry),
            ),
            Err(BridgeError::OperationBusy)
        );
        assert_eq!(state.scratch.read(), [13; CREDENTIAL_LEN]);
        assert_eq!(
            state.cancel(context, expiry),
            Err(BridgeError::OperationExpired)
        );
        assert!(state.pending.is_none());
        assert!(state.scratch_is_zero());
    }

    #[test]
    fn invalid_written_length_wipes_exact_scratch() {
        let now = Instant::now();
        let mut state = BridgeState::default();
        let context = state
            .begin_unlock_at(key_slot(5), binding(5), wrapper(8), now, deadline(now))
            .expect("begin unlock");
        state
            .copy_wrapper_for_unlock(context, now)
            .expect("copy wrapper");
        state
            .acquire_scratch(context, SCRATCH_MODE_UNLOCK, now)
            .expect("acquire scratch");
        state.scratch.write(&[23; CREDENTIAL_LEN]);
        assert_eq!(
            state.accept_unlocked_credential(context, CREDENTIAL_LEN - 1, now),
            Err(BridgeError::InvalidWrittenLength)
        );
        assert!(state.pending.is_none());
        assert!(state.scratch_is_zero());
    }

    #[test]
    fn wrong_exact_phase_aborts_and_wipes() {
        let now = Instant::now();
        let mut state = BridgeState::default();
        let context = state
            .begin_wrap_at(
                key_slot(6),
                binding(6),
                Zeroizing::new([14; CREDENTIAL_LEN]),
                now,
                deadline(now),
            )
            .expect("begin wrap");
        assert_eq!(
            state.accept_wrapped_credential(context, wrapper(3), now),
            Err(BridgeError::WrongOperationPhase)
        );
        assert!(state.pending.is_none());
        assert!(state.scratch_is_zero());
    }

    #[test]
    fn retention_hook_is_host_callable() {
        ensure_linked();
    }

    #[test]
    fn unsafe_surface_and_single_watchdog_are_source_locked() {
        let source = include_str!("lib.rs");
        assert_eq!(
            source
                .lines()
                .filter(|line| line.trim() == "#[allow(unsafe_code)]")
                .count(),
            1
        );
        assert_eq!(
            source
                .lines()
                .filter(|line| line.trim() == "#[unsafe(no_mangle)]")
                .count(),
            5
        );
        assert_eq!(source.matches(concat!("unsafe", " {")).count(), 1);
        assert!(!source.contains(concat!("unsafe", " fn")));
        assert_eq!(source.matches(concat!(".spa", "wn(")).count(), 1);
        assert!(!source.contains(concat!("read_", "credential")));
        let acquire_export = source
            .split(
                "pub extern \"system\" fn Java_org_ionprotocol_community_1client_VaultCredentialPlugin_nativeAcquireCredentialScratch",
            )
            .nth(1)
            .and_then(|tail| {
                tail.split(
                    "pub extern \"system\" fn Java_org_ionprotocol_community_1client_VaultCredentialPlugin_nativeAcceptWrappedCredential",
                )
                .next()
            })
            .expect("credential scratch JNI export");
        let direct_failure = acquire_export
            .split("direct_scratch(&mut env, address)")
            .nth(1)
            .expect("direct-buffer construction branch");
        assert!(direct_failure.contains("abort_context_exact(context, true);"));
    }
}
