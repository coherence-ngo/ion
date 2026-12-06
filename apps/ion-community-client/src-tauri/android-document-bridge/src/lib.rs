#![deny(unsafe_code)]

//! Fixed Android document-descriptor boundary for root-free device pairing and
//! public provider-manifest selection.
//!
//! The bridge accepts only one Rust-minted, purpose-bound operation at a time.
//! Kotlin owns the transient Android picker and `ParcelFileDescriptor`; this
//! crate duplicates only the borrowed descriptor for one bounded operation.
//! No URI, path, filename, MIME type, or document byte crosses mobile-plugin
//! JSON or the WebView boundary.

use std::{
    fmt,
    hint::black_box,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

pub const MAX_IMPORT_BYTES: usize = 25_165_824;
pub const MAX_PROVIDER_MANIFEST_BYTES: usize = 65_536;
pub const MAX_REQUEST_BYTES: usize = 65_536;
pub const DOCUMENT_OPERATION_TTL: Duration = Duration::from_secs(15 * 60);
pub const DESCRIPTOR_IO_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_SAFE_OPERATION_ID: i64 = 9_007_199_254_740_991;
const JNI_REJECTED: i32 = 0;
const JNI_WRITE_COMPLETE: i32 = 1;
const JNI_TERMINAL_STORED: i32 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DocumentPurpose {
    ContinuityImport,
    ResponseImport,
    ProviderManifestImport,
    RequestExport,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct OperationToken(i64);

impl OperationToken {
    fn from_callback(value: i64) -> Result<Self, DocumentBridgeError> {
        if !(1..=MAX_SAFE_OPERATION_ID).contains(&value) {
            return Err(DocumentBridgeError::InvalidOperationToken);
        }
        Ok(Self(value))
    }

    const fn get(self) -> i64 {
        self.0
    }
}

/// Opaque callback permit minted by the bridge. Callers can echo its token to
/// Kotlin, but cannot construct a permit or change its fixed purpose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DocumentOperationContext {
    token: OperationToken,
    purpose: DocumentPurpose,
}

impl DocumentOperationContext {
    const fn new(token: OperationToken, purpose: DocumentPurpose) -> Self {
        Self { token, purpose }
    }

    pub const fn operation_id(self) -> i64 {
        self.token.get()
    }

    pub const fn purpose(self) -> DocumentPurpose {
        self.purpose
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExportObserved;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DocumentBridgeError {
    InvalidOperationToken,
    InvalidRequestLength,
    OperationTokenExhausted,
    OperationBusy,
    NoPendingOperation,
    OperationMismatch,
    WrongOperationPhase,
    OperationExpired,
    OperationCancelled,
    DescriptorUnavailable,
    DescriptorIoFailed,
    DescriptorIoTimedOut,
    EmptyInput,
    InputTooLarge,
    ExportMismatch,
    WatchdogUnavailable,
    StatePoisoned,
}

impl fmt::Display for DocumentBridgeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidOperationToken => "document operation token is invalid",
            Self::InvalidRequestLength => "pairing request length is outside the fixed bound",
            Self::OperationTokenExhausted => "document operation token space is exhausted",
            Self::OperationBusy => "one document operation is already pending",
            Self::NoPendingOperation => "no document operation is pending",
            Self::OperationMismatch => "document operation context does not match",
            Self::WrongOperationPhase => "document operation is in the wrong one-shot phase",
            Self::OperationExpired => "document operation expired",
            Self::OperationCancelled => "document operation was cancelled",
            Self::DescriptorUnavailable => "document descriptor is unavailable",
            Self::DescriptorIoFailed => "document descriptor I/O failed",
            Self::DescriptorIoTimedOut => "document descriptor I/O timed out",
            Self::EmptyInput => "document is empty",
            Self::InputTooLarge => "document exceeds the fixed input bound",
            Self::ExportMismatch => "reopened export does not equal the exact request bytes",
            Self::WatchdogUnavailable => "document watchdog is unavailable",
            Self::StatePoisoned => "document bridge state is unavailable",
        })
    }
}

impl std::error::Error for DocumentBridgeError {}

enum OperationPhase {
    ImportWaiting,
    ImportReading,
    ImportReady(Result<Vec<u8>, DocumentBridgeError>),
    ExportWaitingWrite(Arc<[u8]>),
    ExportWriting(Arc<[u8]>),
    ExportWaitingCompare(Arc<[u8]>),
    ExportComparing,
    ExportReady(Result<ExportObserved, DocumentBridgeError>),
}

impl OperationPhase {
    const fn is_in_flight(&self) -> bool {
        matches!(
            self,
            Self::ImportReading | Self::ExportWriting(_) | Self::ExportComparing
        )
    }
}

struct PendingOperation {
    context: DocumentOperationContext,
    deadline: Instant,
    cancelled: bool,
    expired: bool,
    cancel_io: Arc<AtomicBool>,
    phase: OperationPhase,
}

#[derive(Default)]
struct BridgeState {
    last_token: i64,
    pending: Option<PendingOperation>,
}

impl BridgeState {
    fn next_context(
        &mut self,
        purpose: DocumentPurpose,
    ) -> Result<DocumentOperationContext, DocumentBridgeError> {
        if self.last_token >= MAX_SAFE_OPERATION_ID {
            return Err(DocumentBridgeError::OperationTokenExhausted);
        }
        self.last_token += 1;
        Ok(DocumentOperationContext::new(
            OperationToken(self.last_token),
            purpose,
        ))
    }

    fn begin_import_at(
        &mut self,
        purpose: DocumentPurpose,
        now: Instant,
        deadline: Instant,
    ) -> Result<DocumentOperationContext, DocumentBridgeError> {
        if !matches!(
            purpose,
            DocumentPurpose::ContinuityImport
                | DocumentPurpose::ResponseImport
                | DocumentPurpose::ProviderManifestImport
        ) {
            return Err(DocumentBridgeError::OperationMismatch);
        }
        self.discard_expired(now);
        if self.pending.is_some() {
            return Err(DocumentBridgeError::OperationBusy);
        }
        let context = self.next_context(purpose)?;
        self.pending = Some(PendingOperation {
            context,
            deadline,
            cancelled: false,
            expired: false,
            cancel_io: Arc::new(AtomicBool::new(false)),
            phase: OperationPhase::ImportWaiting,
        });
        Ok(context)
    }

    fn begin_export_at(
        &mut self,
        bytes: Vec<u8>,
        now: Instant,
        deadline: Instant,
    ) -> Result<DocumentOperationContext, DocumentBridgeError> {
        if !(1..=MAX_REQUEST_BYTES).contains(&bytes.len()) {
            return Err(DocumentBridgeError::InvalidRequestLength);
        }
        self.discard_expired(now);
        if self.pending.is_some() {
            return Err(DocumentBridgeError::OperationBusy);
        }
        let context = self.next_context(DocumentPurpose::RequestExport)?;
        self.pending = Some(PendingOperation {
            context,
            deadline,
            cancelled: false,
            expired: false,
            cancel_io: Arc::new(AtomicBool::new(false)),
            phase: OperationPhase::ExportWaitingWrite(Arc::from(bytes)),
        });
        Ok(context)
    }

    fn begin_import_io(
        &mut self,
        context: DocumentOperationContext,
        now: Instant,
    ) -> Result<Arc<AtomicBool>, DocumentBridgeError> {
        let pending = self.matching_mut(context, now)?;
        if !matches!(pending.phase, OperationPhase::ImportWaiting) {
            return Err(DocumentBridgeError::WrongOperationPhase);
        }
        pending.phase = OperationPhase::ImportReading;
        Ok(Arc::clone(&pending.cancel_io))
    }

    fn complete_import_io(
        &mut self,
        context: DocumentOperationContext,
        result: Result<Vec<u8>, DocumentBridgeError>,
    ) -> bool {
        let Some(pending) = self.pending.as_mut() else {
            return false;
        };
        if pending.context != context || !matches!(pending.phase, OperationPhase::ImportReading) {
            return false;
        }
        if pending.cancelled || pending.expired {
            self.pending.take();
            return false;
        }
        pending.phase = OperationPhase::ImportReady(result);
        true
    }

    fn take_import(
        &mut self,
        context: DocumentOperationContext,
        now: Instant,
    ) -> Result<Vec<u8>, DocumentBridgeError> {
        let pending = self.take_matching(context, now)?;
        match pending.phase {
            OperationPhase::ImportReady(result) => result,
            _ => Err(DocumentBridgeError::WrongOperationPhase),
        }
    }

    fn begin_export_write(
        &mut self,
        context: DocumentOperationContext,
        now: Instant,
    ) -> Result<(Arc<[u8]>, Arc<AtomicBool>), DocumentBridgeError> {
        let pending = self.matching_mut(context, now)?;
        let OperationPhase::ExportWaitingWrite(bytes) = &pending.phase else {
            return Err(DocumentBridgeError::WrongOperationPhase);
        };
        let bytes = Arc::clone(bytes);
        pending.phase = OperationPhase::ExportWriting(Arc::clone(&bytes));
        Ok((bytes, Arc::clone(&pending.cancel_io)))
    }

    fn complete_export_write(
        &mut self,
        context: DocumentOperationContext,
        result: Result<(), DocumentBridgeError>,
    ) -> ExportWriteCompletion {
        let Some(pending) = self.pending.as_mut() else {
            return ExportWriteCompletion::Rejected;
        };
        if pending.context != context {
            return ExportWriteCompletion::Rejected;
        }
        let OperationPhase::ExportWriting(bytes) = &pending.phase else {
            return ExportWriteCompletion::Rejected;
        };
        let bytes = Arc::clone(bytes);
        if pending.cancelled || pending.expired {
            self.pending.take();
            return ExportWriteCompletion::Rejected;
        }
        match result {
            Ok(()) => {
                pending.phase = OperationPhase::ExportWaitingCompare(bytes);
                ExportWriteCompletion::CompareRequired
            }
            Err(error) => {
                pending.phase = OperationPhase::ExportReady(Err(error));
                ExportWriteCompletion::TerminalStored
            }
        }
    }

    fn begin_export_compare(
        &mut self,
        context: DocumentOperationContext,
        now: Instant,
    ) -> Result<(Arc<[u8]>, Arc<AtomicBool>), DocumentBridgeError> {
        let pending = self.matching_mut(context, now)?;
        let OperationPhase::ExportWaitingCompare(bytes) = &pending.phase else {
            return Err(DocumentBridgeError::WrongOperationPhase);
        };
        let bytes = Arc::clone(bytes);
        pending.phase = OperationPhase::ExportComparing;
        Ok((bytes, Arc::clone(&pending.cancel_io)))
    }

    fn complete_export_compare(
        &mut self,
        context: DocumentOperationContext,
        result: Result<(), DocumentBridgeError>,
    ) -> bool {
        let Some(pending) = self.pending.as_mut() else {
            return false;
        };
        if pending.context != context || !matches!(pending.phase, OperationPhase::ExportComparing) {
            return false;
        }
        if pending.cancelled || pending.expired {
            self.pending.take();
            return false;
        }
        pending.phase = OperationPhase::ExportReady(result.map(|()| ExportObserved));
        true
    }

    fn take_export(
        &mut self,
        context: DocumentOperationContext,
        now: Instant,
    ) -> Result<ExportObserved, DocumentBridgeError> {
        let pending = self.take_matching(context, now)?;
        match pending.phase {
            OperationPhase::ExportReady(result) => result,
            _ => Err(DocumentBridgeError::WrongOperationPhase),
        }
    }

    fn cancel_context(&mut self, context: DocumentOperationContext) -> bool {
        let Some(pending) = self.pending.as_mut() else {
            return false;
        };
        if pending.context != context {
            return false;
        }
        Self::cancel_pending(&mut self.pending)
    }

    fn cancel_token(&mut self, token: OperationToken) -> bool {
        let Some(pending) = self.pending.as_mut() else {
            return false;
        };
        if pending.context.token != token {
            return false;
        }
        Self::cancel_pending(&mut self.pending)
    }

    fn cancel_pending(pending_slot: &mut Option<PendingOperation>) -> bool {
        let Some(pending) = pending_slot.as_mut() else {
            return false;
        };
        pending.cancelled = true;
        pending.cancel_io.store(true, Ordering::SeqCst);
        if !pending.phase.is_in_flight() {
            pending_slot.take();
        }
        true
    }

    fn matching_mut(
        &mut self,
        context: DocumentOperationContext,
        now: Instant,
    ) -> Result<&mut PendingOperation, DocumentBridgeError> {
        let Some(pending) = self.pending.as_mut() else {
            return Err(DocumentBridgeError::NoPendingOperation);
        };
        if pending.context != context {
            return Err(DocumentBridgeError::OperationMismatch);
        }
        if pending.cancelled {
            return Err(DocumentBridgeError::OperationCancelled);
        }
        if pending.expired || now >= pending.deadline {
            pending.expired = true;
            pending.cancel_io.store(true, Ordering::SeqCst);
            return Err(DocumentBridgeError::OperationExpired);
        }
        Ok(pending)
    }

    fn take_matching(
        &mut self,
        context: DocumentOperationContext,
        now: Instant,
    ) -> Result<PendingOperation, DocumentBridgeError> {
        let Some(pending) = self.pending.as_ref() else {
            return Err(DocumentBridgeError::NoPendingOperation);
        };
        if pending.context != context {
            return Err(DocumentBridgeError::OperationMismatch);
        }
        if pending.cancelled {
            self.pending.take();
            return Err(DocumentBridgeError::OperationCancelled);
        }
        if pending.expired || now >= pending.deadline {
            self.pending.take();
            return Err(DocumentBridgeError::OperationExpired);
        }
        self.pending
            .take()
            .ok_or(DocumentBridgeError::NoPendingOperation)
    }

    fn discard_expired(&mut self, now: Instant) {
        let Some(pending) = self.pending.as_mut() else {
            return;
        };
        if pending.expired || now < pending.deadline {
            return;
        }
        pending.expired = true;
        pending.cancel_io.store(true, Ordering::SeqCst);
        if !pending.phase.is_in_flight() {
            self.pending.take();
        }
    }

    fn watchdog_deadline(&self) -> Option<Instant> {
        self.pending
            .as_ref()
            .filter(|pending| !pending.expired && !pending.cancelled)
            .map(|pending| pending.deadline)
    }

    fn abort_all(&mut self) {
        if let Some(pending) = self.pending.as_mut() {
            pending.cancel_io.store(true, Ordering::SeqCst);
        }
        self.pending.take();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExportWriteCompletion {
    Rejected,
    CompareRequired,
    TerminalStored,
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
static WATCHDOG_STARTED: OnceLock<Result<(), DocumentBridgeError>> = OnceLock::new();

fn bridge() -> &'static Bridge {
    BRIDGE.get_or_init(Bridge::default)
}

fn lock_bridge() -> Result<MutexGuard<'static, BridgeState>, DocumentBridgeError> {
    match bridge().state.lock() {
        Ok(guard) => Ok(guard),
        Err(poisoned) => {
            let mut state = poisoned.into_inner();
            state.abort_all();
            bridge().state.clear_poison();
            Err(DocumentBridgeError::StatePoisoned)
        }
    }
}

fn ensure_watchdog() -> Result<(), DocumentBridgeError> {
    *WATCHDOG_STARTED.get_or_init(|| {
        thread::Builder::new()
            .name("ion-android-document-watchdog".to_owned())
            .spawn(watchdog_loop)
            .map(|_| ())
            .map_err(|_| DocumentBridgeError::WatchdogUnavailable)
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
            Ok((mut state, _)) => state.discard_expired(Instant::now()),
            Err(poisoned) => {
                let (mut state, _) = poisoned.into_inner();
                state.abort_all();
                bridge().state.clear_poison();
            }
        }
    }
}

fn operation_deadline(now: Instant) -> Result<Instant, DocumentBridgeError> {
    now.checked_add(DOCUMENT_OPERATION_TTL)
        .ok_or(DocumentBridgeError::WatchdogUnavailable)
}

pub fn begin_continuity_import() -> Result<DocumentOperationContext, DocumentBridgeError> {
    begin_import(DocumentPurpose::ContinuityImport)
}

pub fn begin_response_import() -> Result<DocumentOperationContext, DocumentBridgeError> {
    begin_import(DocumentPurpose::ResponseImport)
}

pub fn begin_provider_manifest_import() -> Result<DocumentOperationContext, DocumentBridgeError> {
    begin_import(DocumentPurpose::ProviderManifestImport)
}

fn begin_import(purpose: DocumentPurpose) -> Result<DocumentOperationContext, DocumentBridgeError> {
    ensure_watchdog()?;
    let now = Instant::now();
    let context = lock_bridge()?.begin_import_at(purpose, now, operation_deadline(now)?)?;
    bridge().wake_watchdog.notify_one();
    Ok(context)
}

pub fn finish_import(context: DocumentOperationContext) -> Result<Vec<u8>, DocumentBridgeError> {
    if !matches!(
        context.purpose,
        DocumentPurpose::ContinuityImport
            | DocumentPurpose::ResponseImport
            | DocumentPurpose::ProviderManifestImport
    ) {
        return Err(DocumentBridgeError::OperationMismatch);
    }
    let result = lock_bridge()?.take_import(context, Instant::now());
    bridge().wake_watchdog.notify_one();
    result
}

pub fn begin_request_export(
    exact_request_bytes: Vec<u8>,
) -> Result<DocumentOperationContext, DocumentBridgeError> {
    ensure_watchdog()?;
    let now = Instant::now();
    let context =
        lock_bridge()?.begin_export_at(exact_request_bytes, now, operation_deadline(now)?)?;
    bridge().wake_watchdog.notify_one();
    Ok(context)
}

pub fn finish_request_export(
    context: DocumentOperationContext,
) -> Result<ExportObserved, DocumentBridgeError> {
    if context.purpose != DocumentPurpose::RequestExport {
        return Err(DocumentBridgeError::OperationMismatch);
    }
    let result = lock_bridge()?.take_export(context, Instant::now());
    bridge().wake_watchdog.notify_one();
    result
}

/// Cancels only this exact operation. `false` means it had already completed
/// or no longer existed; it never permits cancellation of a later token.
pub fn cancel_operation(context: DocumentOperationContext) -> Result<bool, DocumentBridgeError> {
    let cancelled = lock_bridge()?.cancel_context(context);
    bridge().wake_watchdog.notify_one();
    Ok(cancelled)
}

fn context_from_callback(
    token: i64,
    purpose: DocumentPurpose,
) -> Result<DocumentOperationContext, DocumentBridgeError> {
    Ok(DocumentOperationContext::new(
        OperationToken::from_callback(token)?,
        purpose,
    ))
}

fn import_descriptor(token: i64, purpose: DocumentPurpose, borrowed_fd: i32) -> i32 {
    let Ok(context) = context_from_callback(token, purpose) else {
        return JNI_REJECTED;
    };
    let cancel =
        match lock_bridge().and_then(|mut state| state.begin_import_io(context, Instant::now())) {
            Ok(cancel) => cancel,
            Err(_) => return JNI_REJECTED,
        };
    let max_bytes = match purpose {
        DocumentPurpose::ProviderManifestImport => MAX_PROVIDER_MANIFEST_BYTES,
        DocumentPurpose::ContinuityImport | DocumentPurpose::ResponseImport => MAX_IMPORT_BYTES,
        DocumentPurpose::RequestExport => return JNI_REJECTED,
    };
    let result = native_fd::read_bounded(borrowed_fd, max_bytes, DESCRIPTOR_IO_TIMEOUT, &cancel)
        .and_then(|bytes| validate_import_bytes(purpose, bytes));
    let accepted = lock_bridge()
        .map(|mut state| state.complete_import_io(context, result))
        .unwrap_or(false);
    bridge().wake_watchdog.notify_one();
    if accepted {
        JNI_TERMINAL_STORED
    } else {
        JNI_REJECTED
    }
}

fn validate_import_bytes(
    purpose: DocumentPurpose,
    bytes: Vec<u8>,
) -> Result<Vec<u8>, DocumentBridgeError> {
    if purpose == DocumentPurpose::ProviderManifestImport && bytes.is_empty() {
        Err(DocumentBridgeError::EmptyInput)
    } else {
        Ok(bytes)
    }
}

fn write_request_descriptor(token: i64, borrowed_fd: i32) -> i32 {
    let Ok(context) = context_from_callback(token, DocumentPurpose::RequestExport) else {
        return JNI_REJECTED;
    };
    let (bytes, cancel) = match lock_bridge()
        .and_then(|mut state| state.begin_export_write(context, Instant::now()))
    {
        Ok(operation) => operation,
        Err(_) => return JNI_REJECTED,
    };
    let result = native_fd::write_all_bounded(borrowed_fd, &bytes, DESCRIPTOR_IO_TIMEOUT, &cancel);
    let completion = lock_bridge()
        .map(|mut state| state.complete_export_write(context, result))
        .unwrap_or(ExportWriteCompletion::Rejected);
    bridge().wake_watchdog.notify_one();
    match completion {
        ExportWriteCompletion::Rejected => JNI_REJECTED,
        ExportWriteCompletion::CompareRequired => JNI_WRITE_COMPLETE,
        ExportWriteCompletion::TerminalStored => JNI_TERMINAL_STORED,
    }
}

fn compare_request_descriptor(token: i64, borrowed_fd: i32) -> i32 {
    let Ok(context) = context_from_callback(token, DocumentPurpose::RequestExport) else {
        return JNI_REJECTED;
    };
    let (bytes, cancel) = match lock_bridge()
        .and_then(|mut state| state.begin_export_compare(context, Instant::now()))
    {
        Ok(operation) => operation,
        Err(_) => return JNI_REJECTED,
    };
    let result = native_fd::compare_exact(borrowed_fd, &bytes, DESCRIPTOR_IO_TIMEOUT, &cancel);
    let accepted = lock_bridge()
        .map(|mut state| state.complete_export_compare(context, result))
        .unwrap_or(false);
    bridge().wake_watchdog.notify_one();
    if accepted {
        JNI_TERMINAL_STORED
    } else {
        JNI_REJECTED
    }
}

fn cancel_from_callback(token: i64) -> bool {
    let Ok(token) = OperationToken::from_callback(token) else {
        return false;
    };
    let cancelled = lock_bridge()
        .map(|mut state| state.cancel_token(token))
        .unwrap_or(false);
    bridge().wake_watchdog.notify_one();
    cancelled
}

/// Retains exactly the six fixed JNI symbols in the Android native image.
pub fn ensure_linked() {
    let exports = [
        jni_exports::Java_org_ionprotocol_community_1client_PairingDocumentPlugin_nativeConsumeContinuityDescriptor
            as *const (),
        jni_exports::Java_org_ionprotocol_community_1client_PairingDocumentPlugin_nativeConsumeResponseDescriptor
            as *const (),
        jni_exports::Java_org_ionprotocol_community_1client_PairingDocumentPlugin_nativeConsumeProviderManifestDescriptor
            as *const (),
        jni_exports::Java_org_ionprotocol_community_1client_PairingDocumentPlugin_nativeWriteRequestDescriptor
            as *const (),
        jni_exports::Java_org_ionprotocol_community_1client_PairingDocumentPlugin_nativeCompareRequestDescriptor
            as *const (),
        jni_exports::Java_org_ionprotocol_community_1client_PairingDocumentPlugin_nativeCancelDocumentOperation
            as *const (),
    ];
    black_box(exports);
    black_box(bridge());
    let _ = ensure_watchdog();
}

// The only unsafe work is duplicating/owning raw descriptors and the syscalls
// which stream through them. The caller's borrowed descriptor is never closed.
#[allow(unsafe_code)]
mod native_fd {
    use std::{
        io,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        time::{Duration, Instant},
    };

    use super::*;

    const CHUNK_BYTES: usize = 64 * 1024;
    const CANCEL_POLL: Duration = Duration::from_millis(100);

    fn duplicate_nonblocking(borrowed_fd: i32) -> Result<OwnedFd, DocumentBridgeError> {
        if borrowed_fd < 0 {
            return Err(DocumentBridgeError::DescriptorUnavailable);
        }
        let duplicated = unsafe { libc::fcntl(borrowed_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if duplicated < 0 {
            return Err(DocumentBridgeError::DescriptorUnavailable);
        }
        let owned = unsafe { OwnedFd::from_raw_fd(duplicated) };
        let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) }
                < 0
        {
            return Err(DocumentBridgeError::DescriptorIoFailed);
        }
        Ok(owned)
    }

    fn deadline(timeout: Duration) -> Result<Instant, DocumentBridgeError> {
        Instant::now()
            .checked_add(timeout)
            .ok_or(DocumentBridgeError::DescriptorIoTimedOut)
    }

    fn poll_ready(
        fd: i32,
        events: libc::c_short,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Result<(), DocumentBridgeError> {
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err(DocumentBridgeError::OperationCancelled);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(DocumentBridgeError::DescriptorIoTimedOut);
            }
            let wait = remaining.min(CANCEL_POLL);
            let millis = i32::try_from(wait.as_millis().max(1)).unwrap_or(i32::MAX);
            let mut descriptor = libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            let result = unsafe { libc::poll(&mut descriptor, 1, millis) };
            if result == 0 {
                continue;
            }
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(DocumentBridgeError::DescriptorIoFailed);
            }
            if descriptor.revents & libc::POLLNVAL != 0 {
                return Err(DocumentBridgeError::DescriptorIoFailed);
            }
            if descriptor.revents & (events | libc::POLLHUP | libc::POLLERR) != 0 {
                return Ok(());
            }
        }
    }

    fn retryable(error: &io::Error) -> bool {
        matches!(error.raw_os_error(), Some(libc::EAGAIN) | Some(libc::EINTR))
    }

    pub(super) fn read_bounded(
        borrowed_fd: i32,
        maximum: usize,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<Vec<u8>, DocumentBridgeError> {
        let descriptor = duplicate_nonblocking(borrowed_fd)?;
        let deadline = deadline(timeout)?;
        let mut bytes = Vec::with_capacity(maximum.min(CHUNK_BYTES));
        let mut chunk = [0_u8; CHUNK_BYTES];
        loop {
            poll_ready(descriptor.as_raw_fd(), libc::POLLIN, deadline, cancel)?;
            let requested = maximum
                .checked_add(1)
                .and_then(|limit| limit.checked_sub(bytes.len()))
                .map(|remaining| remaining.min(chunk.len()))
                .filter(|requested| *requested > 0)
                .ok_or(DocumentBridgeError::InputTooLarge)?;
            let read =
                unsafe { libc::read(descriptor.as_raw_fd(), chunk.as_mut_ptr().cast(), requested) };
            if read == 0 {
                return Ok(bytes);
            }
            if read < 0 {
                let error = io::Error::last_os_error();
                if retryable(&error) {
                    continue;
                }
                return Err(DocumentBridgeError::DescriptorIoFailed);
            }
            let read =
                usize::try_from(read).map_err(|_| DocumentBridgeError::DescriptorIoFailed)?;
            bytes.extend_from_slice(&chunk[..read]);
            if bytes.len() > maximum {
                return Err(DocumentBridgeError::InputTooLarge);
            }
        }
    }

    pub(super) fn write_all_bounded(
        borrowed_fd: i32,
        bytes: &[u8],
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<(), DocumentBridgeError> {
        let descriptor = duplicate_nonblocking(borrowed_fd)?;
        let deadline = deadline(timeout)?;
        let mut offset = 0;
        while offset < bytes.len() {
            poll_ready(descriptor.as_raw_fd(), libc::POLLOUT, deadline, cancel)?;
            let written = unsafe {
                libc::write(
                    descriptor.as_raw_fd(),
                    bytes[offset..].as_ptr().cast(),
                    bytes.len() - offset,
                )
            };
            if written <= 0 {
                let error = io::Error::last_os_error();
                if written < 0 && retryable(&error) {
                    continue;
                }
                return Err(DocumentBridgeError::DescriptorIoFailed);
            }
            offset = offset
                .checked_add(
                    usize::try_from(written)
                        .map_err(|_| DocumentBridgeError::DescriptorIoFailed)?,
                )
                .ok_or(DocumentBridgeError::DescriptorIoFailed)?;
        }
        Ok(())
    }

    pub(super) fn compare_exact(
        borrowed_fd: i32,
        expected: &[u8],
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<(), DocumentBridgeError> {
        let descriptor = duplicate_nonblocking(borrowed_fd)?;
        let deadline = deadline(timeout)?;
        let mut offset = 0;
        let mut chunk = [0_u8; CHUNK_BYTES];
        loop {
            poll_ready(descriptor.as_raw_fd(), libc::POLLIN, deadline, cancel)?;
            let read = unsafe {
                libc::read(
                    descriptor.as_raw_fd(),
                    chunk.as_mut_ptr().cast(),
                    chunk.len(),
                )
            };
            if read == 0 {
                return if offset == expected.len() {
                    Ok(())
                } else {
                    Err(DocumentBridgeError::ExportMismatch)
                };
            }
            if read < 0 {
                let error = io::Error::last_os_error();
                if retryable(&error) {
                    continue;
                }
                return Err(DocumentBridgeError::DescriptorIoFailed);
            }
            let read =
                usize::try_from(read).map_err(|_| DocumentBridgeError::DescriptorIoFailed)?;
            let end = offset
                .checked_add(read)
                .ok_or(DocumentBridgeError::ExportMismatch)?;
            if end > expected.len() || chunk[..read] != expected[offset..end] {
                return Err(DocumentBridgeError::ExportMismatch);
            }
            offset = end;
        }
    }
}

// Complete JNI surface: six fixed symbols. Each catches panics and exposes
// only a tiny phase code; all bytes and detailed outcomes remain in Rust.
#[allow(unsafe_code)]
mod jni_exports {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use jni::{
        JNIEnv,
        objects::JObject,
        sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jlong},
    };

    use super::*;

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ionprotocol_community_1client_PairingDocumentPlugin_nativeConsumeContinuityDescriptor<
        'local,
    >(
        _env: JNIEnv<'local>,
        _this: JObject<'local>,
        token: jlong,
        borrowed_fd: jint,
    ) -> jint {
        catch_unwind(AssertUnwindSafe(|| {
            import_descriptor(token, DocumentPurpose::ContinuityImport, borrowed_fd)
        }))
        .unwrap_or(JNI_REJECTED)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ionprotocol_community_1client_PairingDocumentPlugin_nativeConsumeResponseDescriptor<
        'local,
    >(
        _env: JNIEnv<'local>,
        _this: JObject<'local>,
        token: jlong,
        borrowed_fd: jint,
    ) -> jint {
        catch_unwind(AssertUnwindSafe(|| {
            import_descriptor(token, DocumentPurpose::ResponseImport, borrowed_fd)
        }))
        .unwrap_or(JNI_REJECTED)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ionprotocol_community_1client_PairingDocumentPlugin_nativeConsumeProviderManifestDescriptor<
        'local,
    >(
        _env: JNIEnv<'local>,
        _this: JObject<'local>,
        token: jlong,
        borrowed_fd: jint,
    ) -> jint {
        catch_unwind(AssertUnwindSafe(|| {
            import_descriptor(token, DocumentPurpose::ProviderManifestImport, borrowed_fd)
        }))
        .unwrap_or(JNI_REJECTED)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ionprotocol_community_1client_PairingDocumentPlugin_nativeWriteRequestDescriptor<
        'local,
    >(
        _env: JNIEnv<'local>,
        _this: JObject<'local>,
        token: jlong,
        borrowed_fd: jint,
    ) -> jint {
        catch_unwind(AssertUnwindSafe(|| {
            write_request_descriptor(token, borrowed_fd)
        }))
        .unwrap_or(JNI_REJECTED)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ionprotocol_community_1client_PairingDocumentPlugin_nativeCompareRequestDescriptor<
        'local,
    >(
        _env: JNIEnv<'local>,
        _this: JObject<'local>,
        token: jlong,
        borrowed_fd: jint,
    ) -> jint {
        catch_unwind(AssertUnwindSafe(|| {
            compare_request_descriptor(token, borrowed_fd)
        }))
        .unwrap_or(JNI_REJECTED)
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ionprotocol_community_1client_PairingDocumentPlugin_nativeCancelDocumentOperation<
        'local,
    >(
        _env: JNIEnv<'local>,
        _this: JObject<'local>,
        token: jlong,
    ) -> jboolean {
        match catch_unwind(AssertUnwindSafe(|| cancel_from_callback(token))) {
            Ok(true) => JNI_TRUE,
            Ok(false) | Err(_) => JNI_FALSE,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{self, File, OpenOptions},
        io::Write,
        os::fd::AsRawFd,
        path::PathBuf,
        sync::atomic::AtomicU64,
    };

    use super::*;

    static NEXT_TEST_FILE: AtomicU64 = AtomicU64::new(0);

    struct TestFile {
        path: PathBuf,
    }

    impl TestFile {
        fn new(label: &str, bytes: &[u8]) -> Self {
            let id = NEXT_TEST_FILE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "ion-android-document-bridge-{label}-{}-{id}",
                std::process::id()
            ));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .expect("create isolated test file");
            file.write_all(bytes).expect("write test bytes");
            file.sync_all().expect("sync test bytes");
            Self { path }
        }

        fn open_read(&self) -> File {
            File::open(&self.path).expect("open test file for read")
        }

        fn open_write_truncate(&self) -> File {
            OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&self.path)
                .expect("open test file for write")
        }

        fn bytes(&self) -> Vec<u8> {
            fs::read(&self.path).expect("read test file")
        }
    }

    impl Drop for TestFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    fn deadline(now: Instant) -> Instant {
        now + Duration::from_secs(60)
    }

    #[test]
    fn token_and_purpose_are_one_shot_and_wrong_purpose_is_refused() {
        let now = Instant::now();
        let mut state = BridgeState::default();
        let continuity = state
            .begin_import_at(DocumentPurpose::ContinuityImport, now, deadline(now))
            .expect("begin continuity");
        let wrong =
            DocumentOperationContext::new(continuity.token, DocumentPurpose::ResponseImport);
        assert!(matches!(
            state.begin_import_io(wrong, now),
            Err(DocumentBridgeError::OperationMismatch)
        ));
        let cancel = state
            .begin_import_io(continuity, now)
            .expect("begin exact read");
        assert!(!cancel.load(Ordering::SeqCst));
        assert!(state.complete_import_io(continuity, Ok(b"exact".to_vec())));
        assert_eq!(
            state
                .take_import(continuity, now)
                .expect("finish exact import"),
            b"exact"
        );
        assert_eq!(
            state.take_import(continuity, now),
            Err(DocumentBridgeError::NoPendingOperation)
        );
    }

    #[test]
    fn cancellation_during_io_blocks_reuse_until_terminal_callback() {
        let now = Instant::now();
        let mut state = BridgeState::default();
        let context = state
            .begin_import_at(DocumentPurpose::ResponseImport, now, deadline(now))
            .expect("begin response");
        let cancel = state
            .begin_import_io(context, now)
            .expect("begin response read");
        assert!(state.cancel_context(context));
        assert!(cancel.load(Ordering::SeqCst));
        assert_eq!(
            state.begin_import_at(DocumentPurpose::ContinuityImport, now, deadline(now)),
            Err(DocumentBridgeError::OperationBusy)
        );
        assert!(!state.complete_import_io(context, Err(DocumentBridgeError::OperationCancelled)));
        assert!(state.pending.is_none());
        state
            .begin_import_at(DocumentPurpose::ContinuityImport, now, deadline(now))
            .expect("begin after terminal cancellation");
    }

    #[test]
    fn bounded_read_accepts_the_limit_and_rejects_one_more_byte() {
        let exact = TestFile::new("bounded-exact", b"1234");
        let exact_file = exact.open_read();
        let cancel = AtomicBool::new(false);
        assert_eq!(
            native_fd::read_bounded(exact_file.as_raw_fd(), 4, Duration::from_secs(1), &cancel,)
                .expect("read exact bound"),
            b"1234"
        );

        let overflow = TestFile::new("bounded-overflow", b"12345");
        let overflow_file = overflow.open_read();
        assert_eq!(
            native_fd::read_bounded(
                overflow_file.as_raw_fd(),
                4,
                Duration::from_secs(1),
                &cancel,
            ),
            Err(DocumentBridgeError::InputTooLarge)
        );
    }

    #[test]
    fn provider_manifest_import_is_purpose_bound_and_exactly_65536_bytes() {
        assert_eq!(MAX_PROVIDER_MANIFEST_BYTES, 65_536);
        assert_eq!(
            validate_import_bytes(DocumentPurpose::ProviderManifestImport, Vec::new()),
            Err(DocumentBridgeError::EmptyInput)
        );
        assert_eq!(
            validate_import_bytes(DocumentPurpose::ContinuityImport, Vec::new()),
            Ok(Vec::new())
        );
        let now = Instant::now();
        let mut state = BridgeState::default();
        let provider = state
            .begin_import_at(DocumentPurpose::ProviderManifestImport, now, deadline(now))
            .expect("begin provider manifest");
        let wrong =
            DocumentOperationContext::new(provider.token, DocumentPurpose::ContinuityImport);
        assert!(matches!(
            state.begin_import_io(wrong, now),
            Err(DocumentBridgeError::OperationMismatch)
        ));
        state
            .begin_import_io(provider, now)
            .expect("begin exact provider-manifest read");
        assert!(state.complete_import_io(provider, Ok(vec![0_u8; MAX_PROVIDER_MANIFEST_BYTES])));
        assert_eq!(
            state
                .take_import(provider, now)
                .expect("finish provider-manifest import")
                .len(),
            MAX_PROVIDER_MANIFEST_BYTES
        );
        assert_eq!(
            state.take_import(provider, now),
            Err(DocumentBridgeError::NoPendingOperation)
        );

        let overflow = TestFile::new(
            "provider-manifest-overflow",
            &vec![0_u8; MAX_PROVIDER_MANIFEST_BYTES + 1],
        );
        let overflow_file = overflow.open_read();
        assert_eq!(
            native_fd::read_bounded(
                overflow_file.as_raw_fd(),
                MAX_PROVIDER_MANIFEST_BYTES,
                Duration::from_secs(1),
                &AtomicBool::new(false),
            ),
            Err(DocumentBridgeError::InputTooLarge)
        );
    }

    #[test]
    fn duplicate_is_owned_without_closing_the_callers_descriptor() {
        let test = TestFile::new("borrowed-ownership", b"bytes");
        let file = test.open_read();
        let cancel = AtomicBool::new(false);
        assert_eq!(
            native_fd::read_bounded(file.as_raw_fd(), 16, Duration::from_secs(1), &cancel,)
                .expect("first bounded read"),
            b"bytes"
        );
        assert!(
            file.metadata().is_ok(),
            "borrowed descriptor remains owned by caller"
        );
    }

    #[test]
    fn export_requires_close_reopen_exact_eof_observation() {
        let expected = b"exact public request\n".to_vec();
        let test = TestFile::new("export", b"old trailing bytes");
        let cancel = AtomicBool::new(false);
        {
            let destination = test.open_write_truncate();
            native_fd::write_all_bounded(
                destination.as_raw_fd(),
                &expected,
                Duration::from_secs(1),
                &cancel,
            )
            .expect("write exact request");
        }
        assert_eq!(test.bytes(), expected);
        let reopened = test.open_read();
        native_fd::compare_exact(
            reopened.as_raw_fd(),
            &expected,
            Duration::from_secs(1),
            &cancel,
        )
        .expect("observe exact reopened request");

        fs::write(&test.path, b"exact public request\nextra").expect("append mismatch");
        let trailing = test.open_read();
        assert_eq!(
            native_fd::compare_exact(
                trailing.as_raw_fd(),
                &expected,
                Duration::from_secs(1),
                &cancel,
            ),
            Err(DocumentBridgeError::ExportMismatch)
        );

        fs::write(&test.path, b"exact public").expect("short mismatch");
        let short = test.open_read();
        assert_eq!(
            native_fd::compare_exact(
                short.as_raw_fd(),
                &expected,
                Duration::from_secs(1),
                &cancel,
            ),
            Err(DocumentBridgeError::ExportMismatch)
        );
    }

    #[test]
    fn complete_export_state_never_equates_write_with_observation() {
        let now = Instant::now();
        let mut state = BridgeState::default();
        let context = state
            .begin_export_at(b"request".to_vec(), now, deadline(now))
            .expect("begin export");
        let _ = state.begin_export_write(context, now).expect("begin write");
        assert_eq!(
            state.complete_export_write(context, Ok(())),
            ExportWriteCompletion::CompareRequired
        );
        assert_eq!(
            state.take_export(context, now),
            Err(DocumentBridgeError::WrongOperationPhase)
        );
        // `take_export` consumes a wrong-phase operation by design; a real
        // caller cannot reach finish until Kotlin reports terminal completion.
    }

    #[test]
    fn kotlin_boundary_is_source_locked_to_fixed_non_json_document_bytes() {
        let kotlin = include_str!(
            "../../gen/android/app/src/main/java/org/ionprotocol/community_client/PairingDocumentPlugin.kt"
        );
        assert_eq!(kotlin.matches("private external fun native").count(), 5);
        assert_eq!(kotlin.matches("@Command").count(), 3);
        assert_eq!(kotlin.matches("@ActivityCallback").count(), 3);
        assert!(kotlin.contains("Intent.ACTION_OPEN_DOCUMENT"));
        assert!(kotlin.contains("Intent.ACTION_CREATE_DOCUMENT"));
        assert!(kotlin.contains("Intent.CATEGORY_OPENABLE"));
        assert_eq!(kotlin.matches("\n      \"wt\",\n").count(), 1);
        assert_eq!(kotlin.matches("\n      \"r\",\n").count(), 2);
        assert!(kotlin.contains("uri.scheme != ContentResolver.SCHEME_CONTENT"));
        assert!(kotlin.contains("resultIntent?.clipData != null"));
        assert!(!kotlin.contains("ACTION_GET_CONTENT"));
        assert!(!kotlin.contains("ACTION_OPEN_DOCUMENT_TREE"));
        assert!(!kotlin.contains("ACTION_SEND"));
        assert!(!kotlin.contains("takePersistableUriPermission"));
        assert!(!kotlin.contains("FLAG_GRANT_PERSISTABLE_URI_PERMISSION"));
        assert!(!kotlin.contains("android.util.Log"));
        assert!(!kotlin.contains("Logger"));
        assert!(!kotlin.contains("println("));
        assert!(kotlin.contains("val outcome = performDescriptorOperation(operation, uri)"));
        assert!(kotlin.contains("mainHandler.post { finishNative(operation, outcome) }"));
        assert!(kotlin.matches("catch (_: LinkageError)").count() >= 2);

        let mut response_keys: Vec<_> = kotlin
            .lines()
            .filter_map(|line| line.trim().strip_prefix("response.put(\""))
            .filter_map(|line| line.split('"').next())
            .collect();
        response_keys.sort_unstable();
        response_keys.dedup();
        assert_eq!(response_keys, ["errorCode", "status"]);

        let proguard = include_str!("../../gen/android/app/proguard-rules.pro");
        assert!(
            proguard.contains(
                "-keep class org.ionprotocol.community_client.PairingDocumentPlugin { *; }"
            )
        );
    }
}
