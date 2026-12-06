#![cfg_attr(not(target_os = "android"), allow(dead_code))]

//! Pure Rust validation and composition for Android root-free pairing.
//!
//! This module deliberately has no Tauri, JNI, Android, filesystem, picker,
//! Keystore, or lifecycle dependency. It turns hostile public capsules and an
//! authenticated custody envelope into small checked facts, while leaving all
//! durable state transitions to the native orchestration layer.

use crate::android_pairing_custody::{
    AndroidCustodyPhase, AndroidPairingCustodyEnvelope, derive_vault_binding_id,
};
use ed25519_dalek::SigningKey;
use ion_client_engine::{
    ClientSnapshot, DEVICE_PERMITTED_KINDS, DevicePairingRequest, DevicePairingResponse,
    DiagnosticState, EvidenceInput, complete_device_pairing,
    decode_device_pairing_response_capsule, decode_public_continuity_capsule,
    enforce_android_initial_continuity_bounds, enforce_android_pairing_completion_event_bound,
    open_session, prepare_device_pairing, validate_device_pairing_request,
};
use ion_core::{Digest32, key_id};
use ion_vault::{Credential, open_pending_device};
use std::fmt;
use zeroize::Zeroizing;

pub(crate) const ANDROID_VAULT_CREDENTIAL_BYTES: usize = 32;

pub(crate) type AndroidVaultCredential = Zeroizing<[u8; ANDROID_VAULT_CREDENTIAL_BYTES]>;

/// Stable, deliberately low-detail failures for the native orchestration
/// boundary. The display form never includes identifiers, paths, credentials,
/// cryptographic material, or parser-controlled text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AndroidPairingEngineError {
    RandomnessUnavailable,
    ContinuityCapsuleRejected,
    InitialContinuityBoundsRejected,
    PairingPreparationRejected,
    PairingRequestRejected,
    CustodyPhaseRejected,
    CustodyBindingRejected,
    PendingAuthenticationRejected,
    PendingRequestMismatch,
    ResponseCapsuleRejected,
    ResponseRequestMismatch,
    CompletionBoundsRejected,
    PairingCompletionRejected,
    DeviceVaultAuthenticationRejected,
    DeviceVaultInvariantRejected,
}

impl AndroidPairingEngineError {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::RandomnessUnavailable => "android_pairing_randomness_unavailable",
            Self::ContinuityCapsuleRejected => "android_pairing_continuity_capsule_rejected",
            Self::InitialContinuityBoundsRejected => {
                "android_pairing_initial_continuity_bounds_rejected"
            }
            Self::PairingPreparationRejected => "android_pairing_preparation_rejected",
            Self::PairingRequestRejected => "android_pairing_request_rejected",
            Self::CustodyPhaseRejected => "android_pairing_custody_phase_rejected",
            Self::CustodyBindingRejected => "android_pairing_custody_binding_rejected",
            Self::PendingAuthenticationRejected => {
                "android_pairing_pending_authentication_rejected"
            }
            Self::PendingRequestMismatch => "android_pairing_pending_request_mismatch",
            Self::ResponseCapsuleRejected => "android_pairing_response_capsule_rejected",
            Self::ResponseRequestMismatch => "android_pairing_response_request_mismatch",
            Self::CompletionBoundsRejected => "android_pairing_completion_bounds_rejected",
            Self::PairingCompletionRejected => "android_pairing_completion_rejected",
            Self::DeviceVaultAuthenticationRejected => {
                "android_pairing_device_vault_authentication_rejected"
            }
            Self::DeviceVaultInvariantRejected => "android_pairing_device_vault_invariant_rejected",
        }
    }
}

impl fmt::Display for AndroidPairingEngineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for AndroidPairingEngineError {}

pub(crate) type AndroidPairingEngineResult<T> = Result<T, AndroidPairingEngineError>;

/// The exact public request fields that every later local object must match.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AndroidPairingRequestFacts {
    identity_id: [u8; 32],
    request_id: [u8; 32],
    device_key_id: [u8; 32],
    device_public_key: [u8; 32],
    request_nonce: [u8; 32],
    permitted_event_kinds: Vec<String>,
    scope: Option<String>,
    expires_at_ms: Option<u64>,
}

impl AndroidPairingRequestFacts {
    pub(crate) const fn identity_id(&self) -> &[u8; 32] {
        &self.identity_id
    }

    pub(crate) const fn request_id(&self) -> &[u8; 32] {
        &self.request_id
    }

    pub(crate) const fn device_key_id(&self) -> &[u8; 32] {
        &self.device_key_id
    }

    pub(crate) const fn device_public_key(&self) -> &[u8; 32] {
        &self.device_public_key
    }

    pub(crate) const fn request_nonce(&self) -> &[u8; 32] {
        &self.request_nonce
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

/// Secret-free request plus already-encrypted pending custody. It deliberately
/// implements neither `Debug` nor `Serialize`.
pub(crate) struct PreparedAndroidPairing {
    exact_request_json: Vec<u8>,
    sealed_pending: Zeroizing<Vec<u8>>,
    request: AndroidPairingRequestFacts,
    continuity_event_count: usize,
}

impl PreparedAndroidPairing {
    pub(crate) fn exact_request_json(&self) -> &[u8] {
        &self.exact_request_json
    }

    pub(crate) fn sealed_pending_bytes(&self) -> &[u8] {
        self.sealed_pending.as_slice()
    }

    pub(crate) const fn request(&self) -> &AndroidPairingRequestFacts {
        &self.request
    }

    pub(crate) const fn continuity_event_count(&self) -> usize {
        self.continuity_event_count
    }
}

/// Proof that the pending container authenticated and matched all fields that
/// can currently be checked before a root response exists. No seed escapes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AuthenticatedAndroidPending {
    request: AndroidPairingRequestFacts,
    continuity_event_count: usize,
}

impl AuthenticatedAndroidPending {
    pub(crate) const fn request(&self) -> &AndroidPairingRequestFacts {
        &self.request
    }

    pub(crate) const fn continuity_event_count(&self) -> usize {
        self.continuity_event_count
    }
}

/// A hostile public response accepted by the shared response parser and bound
/// to one retained request. It contains no credential or local key seed.
pub(crate) struct ValidatedAndroidPairingResponse {
    response: DevicePairingResponse,
    request: AndroidPairingRequestFacts,
    delegation_event_id: [u8; 32],
    response_event_count: usize,
}

impl ValidatedAndroidPairingResponse {
    pub(crate) const fn request(&self) -> &AndroidPairingRequestFacts {
        &self.request
    }

    pub(crate) const fn delegation_event_id(&self) -> &[u8; 32] {
        &self.delegation_event_id
    }

    pub(crate) const fn response_event_count(&self) -> usize {
        self.response_event_count
    }
}

/// An authenticated, reopened, device-only vault candidate. The encrypted
/// bytes remain zeroising until copied into the custody transaction.
pub(crate) struct CompletedAndroidPairing {
    sealed_device_vault: Zeroizing<Vec<u8>>,
    snapshot: ClientSnapshot,
    request: AndroidPairingRequestFacts,
    delegation_event_id: [u8; 32],
}

impl CompletedAndroidPairing {
    pub(crate) fn sealed_device_vault_bytes(&self) -> &[u8] {
        self.sealed_device_vault.as_slice()
    }

    pub(crate) const fn snapshot(&self) -> &ClientSnapshot {
        &self.snapshot
    }

    pub(crate) const fn request(&self) -> &AndroidPairingRequestFacts {
        &self.request
    }

    pub(crate) const fn delegation_event_id(&self) -> &[u8; 32] {
        &self.delegation_event_id
    }
}

/// Secret-free result of an explicit active-vault unlock and invariant check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ValidatedAndroidActiveVault {
    snapshot: ClientSnapshot,
    request: AndroidPairingRequestFacts,
    delegation_event_id: [u8; 32],
}

impl ValidatedAndroidActiveVault {
    pub(crate) const fn snapshot(&self) -> &ClientSnapshot {
        &self.snapshot
    }

    pub(crate) const fn request(&self) -> &AndroidPairingRequestFacts {
        &self.request
    }

    pub(crate) const fn delegation_event_id(&self) -> &[u8; 32] {
        &self.delegation_event_id
    }
}

/// Generate only the fixed-length opaque vault credential. The device seed and
/// possession nonce remain exclusively generated by the shared engine.
pub(crate) fn generate_android_vault_credential()
-> AndroidPairingEngineResult<AndroidVaultCredential> {
    let mut credential = Zeroizing::new([0_u8; ANDROID_VAULT_CREDENTIAL_BYTES]);
    getrandom::fill(credential.as_mut())
        .map_err(|_| AndroidPairingEngineError::RandomnessUnavailable)?;
    Ok(credential)
}

/// Decode and reconstruct exact imported continuity, apply Android's tighter
/// bounds, and ask the shared engine to create the possession request and
/// encrypted pending device secret.
pub(crate) fn prepare_android_pairing_from_continuity(
    continuity_capsule_bytes: &[u8],
    credential: &AndroidVaultCredential,
) -> AndroidPairingEngineResult<PreparedAndroidPairing> {
    let continuity = decode_public_continuity_capsule(continuity_capsule_bytes)
        .map_err(|_| AndroidPairingEngineError::ContinuityCapsuleRejected)?;
    enforce_android_initial_continuity_bounds(&continuity)
        .map_err(|_| AndroidPairingEngineError::InitialContinuityBoundsRejected)?;

    let labels: Vec<String> = (0..continuity.event_count())
        .map(|index| format!("android-continuity-{index}"))
        .collect();
    let evidence: Vec<_> = continuity
        .event_bytes()
        .iter()
        .zip(&labels)
        .map(|(bytes, label)| EvidenceInput { label, bytes })
        .collect();
    let prepared = prepare_device_pairing(continuity.identity_id(), &evidence, credential.to_vec())
        .map_err(|_| AndroidPairingEngineError::PairingPreparationRejected)?;
    let request = request_facts(prepared.request())?;
    let mut exact_request_json = serde_json::to_vec_pretty(prepared.request())
        .map_err(|_| AndroidPairingEngineError::PairingRequestRejected)?;
    exact_request_json.push(b'\n');
    let reparsed = request_facts_from_json(&exact_request_json)?;
    if reparsed != request {
        return Err(AndroidPairingEngineError::PairingRequestRejected);
    }

    Ok(PreparedAndroidPairing {
        exact_request_json,
        sealed_pending: Zeroizing::new(prepared.sealed_pending_bytes().to_vec()),
        request,
        continuity_event_count: continuity.event_count(),
    })
}

/// Authenticate a pending envelope and bind its protected seed, IdentityId,
/// RequestId and nonce to the retained signed request before native storage may
/// commit the pending capsule.
pub(crate) fn authenticate_android_pending(
    envelope: &AndroidPairingCustodyEnvelope,
    credential: &AndroidVaultCredential,
) -> AndroidPairingEngineResult<AuthenticatedAndroidPending> {
    if envelope.phase() != AndroidCustodyPhase::Pending {
        return Err(AndroidPairingEngineError::CustodyPhaseRejected);
    }
    let request = request_facts_from_envelope(envelope)?;
    let credential = Credential::new(credential.to_vec())
        .map_err(|_| AndroidPairingEngineError::PendingAuthenticationRejected)?;
    let pending = open_pending_device(envelope.sealed_container(), &credential)
        .map_err(|_| AndroidPairingEngineError::PendingAuthenticationRejected)?;
    let pending_public_key = SigningKey::from_bytes(pending.device_seed())
        .verifying_key()
        .to_bytes();
    let pending_key_id = key_id(Digest32::new(*pending.identity_id()), &pending_public_key);
    if pending.identity_id() != &request.identity_id
        || pending.request_id() != &request.request_id
        || pending.request_nonce() != &request.request_nonce
        || pending_public_key != request.device_public_key
        || pending_key_id.into_bytes() != request.device_key_id
    {
        return Err(AndroidPairingEngineError::PendingRequestMismatch);
    }
    let continuity_event_count = pending.continuity_events().len();
    if continuity_event_count == 0 {
        return Err(AndroidPairingEngineError::PendingRequestMismatch);
    }
    Ok(AuthenticatedAndroidPending {
        request,
        continuity_event_count,
    })
}

/// Validate one secret-free response capsule and bind every metadata identifier
/// to the retained signed request before a biometric prompt is necessary.
pub(crate) fn validate_android_pairing_response(
    envelope: &AndroidPairingCustodyEnvelope,
    response_capsule_bytes: &[u8],
) -> AndroidPairingEngineResult<ValidatedAndroidPairingResponse> {
    if envelope.phase() != AndroidCustodyPhase::Pending {
        return Err(AndroidPairingEngineError::CustodyPhaseRejected);
    }
    let request = request_facts_from_envelope(envelope)?;
    let response = decode_device_pairing_response_capsule(response_capsule_bytes)
        .map_err(|_| AndroidPairingEngineError::ResponseCapsuleRejected)?;
    let metadata = response.metadata();
    if parse_response_lower_hex_32(&metadata.identity_id)? != request.identity_id
        || parse_response_lower_hex_32(&metadata.request_id)? != request.request_id
        || parse_response_lower_hex_32(&metadata.device_key_id)? != request.device_key_id
        || parse_response_lower_hex_32(&metadata.device_public_key_hex)?
            != request.device_public_key
    {
        return Err(AndroidPairingEngineError::ResponseRequestMismatch);
    }
    let delegation_event_id = parse_response_lower_hex_32(&metadata.delegation_event_id)?;
    let response_event_count = response.public_events().len();
    Ok(ValidatedAndroidPairingResponse {
        response,
        request,
        delegation_event_id,
        response_event_count,
    })
}

/// Reauthenticate pending custody, repeat all response bindings, build the
/// shared-engine device-only vault, and reopen it before exposing a candidate
/// for the native pending-to-active transaction.
pub(crate) fn complete_android_pairing(
    envelope: &AndroidPairingCustodyEnvelope,
    credential: &AndroidVaultCredential,
    validated_response: &ValidatedAndroidPairingResponse,
) -> AndroidPairingEngineResult<CompletedAndroidPairing> {
    let pending = authenticate_android_pending(envelope, credential)?;
    if pending.request != validated_response.request {
        return Err(AndroidPairingEngineError::ResponseRequestMismatch);
    }
    enforce_android_pairing_completion_event_bound(
        pending.continuity_event_count,
        validated_response.response_event_count,
    )
    .map_err(|_| AndroidPairingEngineError::CompletionBoundsRejected)?;
    let completed = complete_device_pairing(
        envelope.sealed_container(),
        credential.to_vec(),
        &validated_response.response,
    )
    .map_err(|_| AndroidPairingEngineError::PairingCompletionRejected)?;
    validate_device_only_snapshot(
        completed.snapshot(),
        None,
        &pending.request,
        validated_response.delegation_event_id,
    )?;

    let reopened = open_session(completed.sealed_vault_bytes(), credential.to_vec(), &[])
        .map_err(|_| AndroidPairingEngineError::DeviceVaultAuthenticationRejected)?;
    if reopened.snapshot() != completed.snapshot() {
        return Err(AndroidPairingEngineError::DeviceVaultInvariantRejected);
    }
    validate_device_only_snapshot(
        reopened.snapshot(),
        Some(reopened.locally_held_key_count()),
        &pending.request,
        validated_response.delegation_event_id,
    )?;

    Ok(CompletedAndroidPairing {
        sealed_device_vault: Zeroizing::new(completed.sealed_vault_bytes().to_vec()),
        snapshot: completed.snapshot().clone(),
        request: pending.request,
        delegation_event_id: validated_response.delegation_event_id,
    })
}

/// Open an active envelope after biometric unwrap and require its sole local
/// secret-bearing device to match the retained request and delegation exactly.
/// The opened session is dropped here, so this v0 validation does not enable or
/// retain a signer.
pub(crate) fn validate_android_active_vault(
    envelope: &AndroidPairingCustodyEnvelope,
    credential: &AndroidVaultCredential,
) -> AndroidPairingEngineResult<ValidatedAndroidActiveVault> {
    if envelope.phase() != AndroidCustodyPhase::Active {
        return Err(AndroidPairingEngineError::CustodyPhaseRejected);
    }
    let request = request_facts_from_envelope(envelope)?;
    let delegation_event_id = *envelope
        .delegation_event_id()
        .ok_or(AndroidPairingEngineError::CustodyPhaseRejected)?;
    let session = open_session(envelope.sealed_container(), credential.to_vec(), &[])
        .map_err(|_| AndroidPairingEngineError::DeviceVaultAuthenticationRejected)?;
    validate_device_only_snapshot(
        session.snapshot(),
        Some(session.locally_held_key_count()),
        &request,
        delegation_event_id,
    )?;
    Ok(ValidatedAndroidActiveVault {
        snapshot: session.snapshot().clone(),
        request,
        delegation_event_id,
    })
}

fn request_facts_from_envelope(
    envelope: &AndroidPairingCustodyEnvelope,
) -> AndroidPairingEngineResult<AndroidPairingRequestFacts> {
    let request = request_facts_from_json(envelope.exact_request_json())?;
    if envelope.identity_id() != &request.identity_id
        || envelope.request_id() != &request.request_id
        || envelope.device_key_id() != &request.device_key_id
    {
        return Err(AndroidPairingEngineError::CustodyBindingRejected);
    }
    let expected_binding = derive_vault_binding_id(
        request.identity_id,
        request.request_id,
        request.device_key_id,
    );
    if envelope.vault_binding_id() != &expected_binding {
        return Err(AndroidPairingEngineError::CustodyBindingRejected);
    }
    Ok(request)
}

fn request_facts_from_json(
    exact_request_json: &[u8],
) -> AndroidPairingEngineResult<AndroidPairingRequestFacts> {
    let request: DevicePairingRequest = serde_json::from_slice(exact_request_json)
        .map_err(|_| AndroidPairingEngineError::PairingRequestRejected)?;
    request_facts(&request)
}

fn request_facts(
    request: &DevicePairingRequest,
) -> AndroidPairingEngineResult<AndroidPairingRequestFacts> {
    validate_device_pairing_request(request)
        .map_err(|_| AndroidPairingEngineError::PairingRequestRejected)?;
    let identity_id = parse_lower_hex_32(&request.body.identity_id)?;
    let request_id = parse_lower_hex_32(&request.request_id)?;
    let device_key_id = parse_lower_hex_32(&request.body.device_key_id)?;
    let device_public_key = parse_lower_hex_32(&request.body.device_public_key_hex)?;
    let request_nonce = parse_lower_hex_32(&request.body.request_nonce_hex)?;
    if key_id(Digest32::new(identity_id), &device_public_key).into_bytes() != device_key_id {
        return Err(AndroidPairingEngineError::PairingRequestRejected);
    }
    Ok(AndroidPairingRequestFacts {
        identity_id,
        request_id,
        device_key_id,
        device_public_key,
        request_nonce,
        permitted_event_kinds: request.body.permitted_event_kinds.clone(),
        scope: request.body.scope.clone(),
        expires_at_ms: request.body.expires_at_ms,
    })
}

fn validate_device_only_snapshot(
    snapshot: &ClientSnapshot,
    locally_held_key_count: Option<usize>,
    request: &AndroidPairingRequestFacts,
    delegation_event_id: [u8; 32],
) -> AndroidPairingEngineResult<()> {
    if snapshot.root_secret_present_on_this_installation
        || locally_held_key_count.is_some_and(|count| count != 1)
        || snapshot.identity_id != lower_hex(&request.identity_id)
        || snapshot.reconstruction_state != DiagnosticState::AuthoritativeWithinScope
    {
        return Err(AndroidPairingEngineError::DeviceVaultInvariantRejected);
    }
    let mut local_devices = snapshot
        .devices
        .iter()
        .filter(|device| device.secret_present_on_this_installation);
    let Some(device) = local_devices.next() else {
        return Err(AndroidPairingEngineError::DeviceVaultInvariantRejected);
    };
    if local_devices.next().is_some()
        || device.key_id != lower_hex(&request.device_key_id)
        || device.public_key_hex != lower_hex(&request.device_public_key)
        || device.delegation_event_id != lower_hex(&delegation_event_id)
        || device.permitted_event_kinds != request.permitted_event_kinds
        || device.scope != request.scope
        || device.expires_at_ms != request.expires_at_ms
        || device.state != DiagnosticState::AuthoritativeWithinScope
        || !device.authoritative
        || device.revoked
    {
        return Err(AndroidPairingEngineError::DeviceVaultInvariantRejected);
    }
    let expected_permissions: Vec<String> = DEVICE_PERMITTED_KINDS
        .iter()
        .map(ToString::to_string)
        .collect();
    if request.permitted_event_kinds != expected_permissions
        || request.scope.is_some()
        || request.expires_at_ms.is_some()
    {
        return Err(AndroidPairingEngineError::DeviceVaultInvariantRejected);
    }
    Ok(())
}

fn parse_lower_hex_32(value: &str) -> AndroidPairingEngineResult<[u8; 32]> {
    if value.len() != 64 {
        return Err(AndroidPairingEngineError::PairingRequestRejected);
    }
    let mut output = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        output[index] = (lower_hex_nibble(pair[0])? << 4) | lower_hex_nibble(pair[1])?;
    }
    Ok(output)
}

fn parse_response_lower_hex_32(value: &str) -> AndroidPairingEngineResult<[u8; 32]> {
    parse_lower_hex_32(value).map_err(|_| AndroidPairingEngineError::ResponseCapsuleRejected)
}

fn lower_hex_nibble(byte: u8) -> AndroidPairingEngineResult<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(AndroidPairingEngineError::PairingRequestRejected),
    }
}

fn lower_hex(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(TABLE[(byte >> 4) as usize] as char);
        output.push(TABLE[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android_pairing_custody::{
        ANDROID_WRAPPED_CREDENTIAL_BYTES, ANDROID_WRAPPER_IV_BYTES, AndroidCredentialWrapper,
        KEY_SLOT_ID_BYTES,
    };
    use ion_client_engine::{
        DevicePairingRequest, encode_device_pairing_response_capsule,
        encode_public_continuity_capsule,
    };
    use ion_core::{
        Core00DelegationDraft, create_core_0_0_delegation, create_core_0_0_identity,
        identity_id_from_genesis,
    };
    use ion_vault::{
        KdfParams, KeyRole, KeySecret, PendingDeviceSecret, Plaintext, seal, seal_pending_device,
    };

    struct RootFixture {
        sealed_vault: Vec<u8>,
        credential: AndroidVaultCredential,
        continuity_capsule: Vec<u8>,
    }

    fn root_fixture() -> RootFixture {
        let root_seed = [0x11; 32];
        let original_device_seed = [0x22; 32];
        let genesis = create_core_0_0_identity(&root_seed, &[0x33; 32]).expect("genesis");
        let identity_id = identity_id_from_genesis(genesis.event_id);
        let root_public_key = SigningKey::from_bytes(&root_seed)
            .verifying_key()
            .to_bytes();
        let root_key_id = key_id(identity_id, &root_public_key);
        let original_device_public_key = SigningKey::from_bytes(&original_device_seed)
            .verifying_key()
            .to_bytes();
        let original_device_key_id = key_id(identity_id, &original_device_public_key);
        let delegation = create_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: identity_id,
                root_key_ref: root_key_id,
                signer_sequence: 1,
                signer_previous: genesis.event_id,
                authored_at_ms: 1,
                device_public_key: original_device_public_key,
                permitted_event_kinds: DEVICE_PERMITTED_KINDS
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                scope: None,
                expires_at_ms: None,
            },
            &root_seed,
        )
        .expect("delegation");
        let continuity = vec![genesis.bytes, delegation.bytes];
        let plaintext = Plaintext::new(
            identity_id.into_bytes(),
            vec![
                KeySecret::new(root_key_id.into_bytes(), KeyRole::Root, root_seed, None),
                KeySecret::new(
                    original_device_key_id.into_bytes(),
                    KeyRole::Device,
                    original_device_seed,
                    Some(delegation.event_id.into_bytes()),
                ),
            ],
            continuity.clone(),
        )
        .expect("root plaintext");
        let credential = Zeroizing::new([0x31; ANDROID_VAULT_CREDENTIAL_BYTES]);
        let vault_credential = Credential::new(credential.to_vec()).expect("vault credential");
        let sealed_vault =
            seal(&plaintext, &vault_credential, KdfParams::PROFILE_FLOOR).expect("seal root vault");
        let continuity_capsule =
            encode_public_continuity_capsule(identity_id, &continuity).expect("continuity capsule");
        RootFixture {
            sealed_vault,
            credential,
            continuity_capsule,
        }
    }

    fn wrapper() -> AndroidCredentialWrapper {
        AndroidCredentialWrapper::new(
            [0x44; ANDROID_WRAPPER_IV_BYTES],
            [0x55; ANDROID_WRAPPED_CREDENTIAL_BYTES],
        )
    }

    fn pending_envelope(prepared: &PreparedAndroidPairing) -> AndroidPairingCustodyEnvelope {
        AndroidPairingCustodyEnvelope::new_pending(
            [0x66; KEY_SLOT_ID_BYTES],
            prepared.exact_request_json().to_vec(),
            wrapper(),
            prepared.sealed_pending_bytes().to_vec(),
        )
        .expect("pending envelope")
    }

    fn approve(fixture: &RootFixture, prepared: &PreparedAndroidPairing) -> Vec<u8> {
        let request: DevicePairingRequest =
            serde_json::from_slice(prepared.exact_request_json()).expect("request JSON");
        let root = open_session(&fixture.sealed_vault, fixture.credential.to_vec(), &[])
            .expect("open root");
        let delegation = root
            .prepare_device_pairing_request(&request, 2)
            .expect("prepare approval");
        let commit = root
            .confirm_device_pairing_request(&delegation, delegation.review().summary_id)
            .expect("confirm approval");
        let replacement = commit
            .validate_for_application(&fixture.sealed_vault)
            .expect("stale-check replacement");
        encode_device_pairing_response_capsule(replacement.response()).expect("response capsule")
    }

    #[test]
    fn root_free_pairing_round_trip_reopens_and_matches_the_retained_request() {
        let fixture = root_fixture();
        let prepared = prepare_android_pairing_from_continuity(
            &fixture.continuity_capsule,
            &fixture.credential,
        )
        .expect("prepare Android pairing");
        let pending = pending_envelope(&prepared);
        let authenticated = authenticate_android_pending(&pending, &fixture.credential)
            .expect("authenticate pending");
        assert_eq!(authenticated.request(), prepared.request());
        assert_eq!(
            authenticated.continuity_event_count(),
            prepared.continuity_event_count()
        );

        let response_capsule = approve(&fixture, &prepared);
        let response = validate_android_pairing_response(&pending, &response_capsule)
            .expect("bind public response");
        let completed = complete_android_pairing(&pending, &fixture.credential, &response)
            .expect("complete device-only custody");
        assert!(
            !completed
                .snapshot()
                .root_secret_present_on_this_installation
        );
        assert_eq!(
            completed
                .snapshot()
                .devices
                .iter()
                .filter(|device| device.secret_present_on_this_installation)
                .count(),
            1
        );

        let active = pending
            .promote_to_active(
                completed.sealed_device_vault_bytes().to_vec(),
                *completed.delegation_event_id(),
            )
            .expect("active envelope");
        let reopened = validate_android_active_vault(&active, &fixture.credential)
            .expect("reopen active device-only vault");
        assert_eq!(reopened.snapshot(), completed.snapshot());
        assert_eq!(reopened.request(), completed.request());
        assert_eq!(
            reopened.delegation_event_id(),
            completed.delegation_event_id()
        );
    }

    #[test]
    fn pending_response_and_active_material_substitution_fail_closed() {
        let fixture = root_fixture();
        let first = prepare_android_pairing_from_continuity(
            &fixture.continuity_capsule,
            &fixture.credential,
        )
        .expect("first request");
        let second = prepare_android_pairing_from_continuity(
            &fixture.continuity_capsule,
            &fixture.credential,
        )
        .expect("second request");
        assert_ne!(first.request().request_id(), second.request().request_id());

        let first_pending = pending_envelope(&first);
        let credential = Credential::new(fixture.credential.to_vec()).expect("test credential");
        let opened_pending = open_pending_device(first.sealed_pending_bytes(), &credential)
            .expect("open generated pending");
        let substituted_secret = PendingDeviceSecret::new(
            *opened_pending.identity_id(),
            [0x77; 32],
            *opened_pending.request_nonce(),
            *opened_pending.request_id(),
            opened_pending.continuity_events().to_vec(),
        )
        .expect("seed-substituted pending material");
        let sealed_seed_substitution =
            seal_pending_device(&substituted_secret, &credential, KdfParams::PROFILE_FLOOR)
                .expect("seal seed-substituted pending material");
        let seed_substituted_pending = AndroidPairingCustodyEnvelope::new_pending(
            [0x68; KEY_SLOT_ID_BYTES],
            first.exact_request_json().to_vec(),
            wrapper(),
            sealed_seed_substitution,
        )
        .expect("structurally valid seed-substituted pending envelope");
        assert_eq!(
            authenticate_android_pending(&seed_substituted_pending, &fixture.credential),
            Err(AndroidPairingEngineError::PendingRequestMismatch)
        );

        let substituted_pending = AndroidPairingCustodyEnvelope::new_pending(
            [0x67; KEY_SLOT_ID_BYTES],
            second.exact_request_json().to_vec(),
            wrapper(),
            first.sealed_pending_bytes().to_vec(),
        )
        .expect("structurally valid substituted pending envelope");
        assert_eq!(
            authenticate_android_pending(&substituted_pending, &fixture.credential),
            Err(AndroidPairingEngineError::PendingRequestMismatch)
        );

        let response_capsule = approve(&fixture, &first);
        assert!(matches!(
            validate_android_pairing_response(&substituted_pending, &response_capsule),
            Err(AndroidPairingEngineError::ResponseRequestMismatch)
        ));
        let response = validate_android_pairing_response(&first_pending, &response_capsule)
            .expect("first response");
        let completed = complete_android_pairing(&first_pending, &fixture.credential, &response)
            .expect("first completion");

        let substituted_active = substituted_pending
            .promote_to_active(
                completed.sealed_device_vault_bytes().to_vec(),
                *completed.delegation_event_id(),
            )
            .expect("structurally valid substituted active envelope");
        assert!(matches!(
            validate_android_active_vault(&substituted_active, &fixture.credential),
            Err(AndroidPairingEngineError::DeviceVaultInvariantRejected)
        ));

        let wrong_credential = Zeroizing::new([0x99; ANDROID_VAULT_CREDENTIAL_BYTES]);
        assert_eq!(
            authenticate_android_pending(&first_pending, &wrong_credential),
            Err(AndroidPairingEngineError::PendingAuthenticationRejected)
        );
    }
}
