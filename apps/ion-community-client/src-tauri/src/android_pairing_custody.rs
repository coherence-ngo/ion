//! Provisional Android-only custody capsule for root-free device pairing.
//!
//! This module owns only the closed deterministic-CBOR representation and its
//! validation. It performs no filesystem, Android Keystore, biometric, JNI, or
//! authority operation.

use ion_client_engine::{
    DevicePairingRequest, MAX_PAIRING_JSON_BYTES, validate_device_pairing_request,
};
use ion_vault::{
    KdfParams, MAX_CIPHERTEXT_BYTES, MAX_CONTAINER_BYTES, NONCE_BYTES, SALT_BYTES, TAG_BYTES,
};
use sha2::{Digest as _, Sha256};
use std::fmt;

pub const ANDROID_CUSTODY_SCHEMA: &str = "ion-client-android-root-free-custody/1";
pub const ANDROID_WRAPPER_SCHEMA: &str = "android-keystore-aes-256-gcm/1";
pub const ANDROID_WRAPPER_ALIAS_VERSION: u64 = 1;
pub const ANDROID_KEYSTORE_ALIAS_PREFIX: &str = "ion.android.vault-credential.v1.";
pub const KEY_SLOT_ID_BYTES: usize = 16;
pub const VAULT_BINDING_ID_BYTES: usize = 32;
pub const ANDROID_WRAPPER_IV_BYTES: usize = 12;
pub const ANDROID_WRAPPED_CREDENTIAL_BYTES: usize = 48;
pub const MAX_ANDROID_CUSTODY_BYTES: usize = MAX_CONTAINER_BYTES + MAX_PAIRING_JSON_BYTES + 4_096;

const VAULT_BINDING_DOMAIN: &[u8] = b"ion:android-vault-binding:id:v0.1\0";
const WRAPPER_AAD_DOMAIN: &[u8] = b"ion:android-vault-credential:aad:v0.1\0";
const PENDING_CONTAINER_NAME: &str = "ion.local-pairing-secret";
const ACTIVE_CONTAINER_NAME: &str = "ion.local-secrets";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AndroidCustodyPhase {
    Pending,
    Active,
}

impl AndroidCustodyPhase {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AndroidCustodyError {
    InputBounds,
    InvalidCbor,
    NonCanonicalCbor,
    UnsupportedSchema,
    UnsupportedPhase,
    InvalidWrapper,
    RequestRejected,
    IdentifierMismatch,
    DigestMismatch,
    VaultBindingMismatch,
    InvalidContainer,
    ContainerPhaseMismatch,
}

impl AndroidCustodyError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InputBounds => "android_custody_input_bounds",
            Self::InvalidCbor => "android_custody_invalid_cbor",
            Self::NonCanonicalCbor => "android_custody_non_canonical_cbor",
            Self::UnsupportedSchema => "android_custody_unsupported_schema",
            Self::UnsupportedPhase => "android_custody_unsupported_phase",
            Self::InvalidWrapper => "android_custody_invalid_wrapper",
            Self::RequestRejected => "android_custody_request_rejected",
            Self::IdentifierMismatch => "android_custody_identifier_mismatch",
            Self::DigestMismatch => "android_custody_digest_mismatch",
            Self::VaultBindingMismatch => "android_custody_vault_binding_mismatch",
            Self::InvalidContainer => "android_custody_invalid_container",
            Self::ContainerPhaseMismatch => "android_custody_container_phase_mismatch",
        }
    }
}

impl fmt::Display for AndroidCustodyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for AndroidCustodyError {}

pub type AndroidCustodyResult<T> = Result<T, AndroidCustodyError>;

#[derive(Clone, Eq, PartialEq)]
pub struct AndroidCredentialWrapper {
    iv: [u8; ANDROID_WRAPPER_IV_BYTES],
    ciphertext_and_tag: [u8; ANDROID_WRAPPED_CREDENTIAL_BYTES],
}

impl AndroidCredentialWrapper {
    pub const fn new(
        iv: [u8; ANDROID_WRAPPER_IV_BYTES],
        ciphertext_and_tag: [u8; ANDROID_WRAPPED_CREDENTIAL_BYTES],
    ) -> Self {
        Self {
            iv,
            ciphertext_and_tag,
        }
    }

    pub const fn iv(&self) -> &[u8; ANDROID_WRAPPER_IV_BYTES] {
        &self.iv
    }

    pub const fn ciphertext_and_tag(&self) -> &[u8; ANDROID_WRAPPED_CREDENTIAL_BYTES] {
        &self.ciphertext_and_tag
    }
}

struct CommonCustody {
    key_slot_id: [u8; KEY_SLOT_ID_BYTES],
    vault_binding_id: [u8; VAULT_BINDING_ID_BYTES],
    identity_id: [u8; 32],
    request_id: [u8; 32],
    device_key_id: [u8; 32],
    exact_request_json: Vec<u8>,
    wrapper: AndroidCredentialWrapper,
}

pub struct PendingAndroidCustody {
    common: CommonCustody,
    sealed_pending: Vec<u8>,
}

pub struct ActiveAndroidCustody {
    common: CommonCustody,
    sealed_device_vault: Vec<u8>,
    delegation_event_id: [u8; 32],
}

/// The only two persisted semantic variants. `unlocked` is deliberately not a
/// variant because it is process-only state.
pub enum AndroidPairingCustodyEnvelope {
    Pending(PendingAndroidCustody),
    Active(ActiveAndroidCustody),
}

impl AndroidPairingCustodyEnvelope {
    pub fn new_pending(
        key_slot_id: [u8; KEY_SLOT_ID_BYTES],
        exact_request_json: Vec<u8>,
        wrapper: AndroidCredentialWrapper,
        sealed_pending: Vec<u8>,
    ) -> AndroidCustodyResult<Self> {
        let common = CommonCustody::from_request(key_slot_id, exact_request_json, wrapper)?;
        let envelope = Self::Pending(PendingAndroidCustody {
            common,
            sealed_pending,
        });
        envelope.validate()?;
        Ok(envelope)
    }

    /// Consumes one validated pending capsule and promotes only its sealed
    /// container and delegation reference. Every request and wrapper binding is
    /// moved verbatim; callers cannot substitute them during activation.
    pub fn promote_to_active(
        self,
        sealed_device_vault: Vec<u8>,
        delegation_event_id: [u8; 32],
    ) -> AndroidCustodyResult<Self> {
        self.validate()?;
        let Self::Pending(pending) = self else {
            return Err(AndroidCustodyError::UnsupportedPhase);
        };
        let envelope = Self::Active(ActiveAndroidCustody {
            common: pending.common,
            sealed_device_vault,
            delegation_event_id,
        });
        envelope.validate()?;
        Ok(envelope)
    }

    pub const fn phase(&self) -> AndroidCustodyPhase {
        match self {
            Self::Pending(_) => AndroidCustodyPhase::Pending,
            Self::Active(_) => AndroidCustodyPhase::Active,
        }
    }

    pub const fn key_slot_id(&self) -> &[u8; KEY_SLOT_ID_BYTES] {
        &self.common().key_slot_id
    }

    pub const fn vault_binding_id(&self) -> &[u8; VAULT_BINDING_ID_BYTES] {
        &self.common().vault_binding_id
    }

    pub const fn identity_id(&self) -> &[u8; 32] {
        &self.common().identity_id
    }

    pub const fn request_id(&self) -> &[u8; 32] {
        &self.common().request_id
    }

    pub const fn device_key_id(&self) -> &[u8; 32] {
        &self.common().device_key_id
    }

    pub fn exact_request_json(&self) -> &[u8] {
        self.common().exact_request_json.as_slice()
    }

    pub const fn wrapper(&self) -> &AndroidCredentialWrapper {
        &self.common().wrapper
    }

    pub fn sealed_container(&self) -> &[u8] {
        match self {
            Self::Pending(pending) => pending.sealed_pending.as_slice(),
            Self::Active(active) => active.sealed_device_vault.as_slice(),
        }
    }

    pub const fn delegation_event_id(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Pending(_) => None,
            Self::Active(active) => Some(&active.delegation_event_id),
        }
    }

    pub fn request_sha256(&self) -> [u8; 32] {
        sha256(self.exact_request_json())
    }

    pub fn container_sha256(&self) -> [u8; 32] {
        sha256(self.sealed_container())
    }

    pub fn encode(&self) -> AndroidCustodyResult<Vec<u8>> {
        self.validate()?;
        let bytes = self.encode_validated();
        if bytes.len() > MAX_ANDROID_CUSTODY_BYTES {
            return Err(AndroidCustodyError::InputBounds);
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> AndroidCustodyResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_ANDROID_CUSTODY_BYTES {
            return Err(AndroidCustodyError::InputBounds);
        }
        let mut decoder = CborCursor::new(bytes);
        decoder.expect_array(13)?;
        if decoder.text_bounded(1, 96)? != ANDROID_CUSTODY_SCHEMA {
            return Err(AndroidCustodyError::UnsupportedSchema);
        }
        let phase = match decoder.text_bounded(1, 16)? {
            "pending" => AndroidCustodyPhase::Pending,
            "active" => AndroidCustodyPhase::Active,
            _ => return Err(AndroidCustodyError::UnsupportedPhase),
        };
        let key_slot_id = decoder.fixed_bytes::<KEY_SLOT_ID_BYTES>()?;
        let encoded_binding = decoder.fixed_bytes::<VAULT_BINDING_ID_BYTES>()?;
        let identity_id = decoder.fixed_bytes::<32>()?;
        let request_id = decoder.fixed_bytes::<32>()?;
        let device_key_id = decoder.fixed_bytes::<32>()?;
        let request = decoder.bytes_bounded(1, MAX_PAIRING_JSON_BYTES)?;
        let request_digest = decoder.fixed_bytes::<32>()?;
        decoder.expect_array(4)?;
        if decoder.text_bounded(1, 96)? != ANDROID_WRAPPER_SCHEMA
            || decoder.uint()? != ANDROID_WRAPPER_ALIAS_VERSION
        {
            return Err(AndroidCustodyError::InvalidWrapper);
        }
        let iv = decoder.fixed_bytes::<ANDROID_WRAPPER_IV_BYTES>()?;
        let ciphertext_and_tag = decoder.fixed_bytes::<ANDROID_WRAPPED_CREDENTIAL_BYTES>()?;
        let container = decoder.bytes_bounded(1, MAX_CONTAINER_BYTES)?;
        let container_digest = decoder.fixed_bytes::<32>()?;
        let delegation_event_id = match phase {
            AndroidCustodyPhase::Pending => {
                decoder.expect_null()?;
                None
            }
            AndroidCustodyPhase::Active => Some(decoder.fixed_bytes::<32>()?),
        };
        decoder.finish()?;

        if sha256(request) != request_digest || sha256(container) != container_digest {
            return Err(AndroidCustodyError::DigestMismatch);
        }
        let common = CommonCustody {
            key_slot_id,
            vault_binding_id: encoded_binding,
            identity_id,
            request_id,
            device_key_id,
            exact_request_json: request.to_vec(),
            wrapper: AndroidCredentialWrapper::new(iv, ciphertext_and_tag),
        };
        let envelope = match (phase, delegation_event_id) {
            (AndroidCustodyPhase::Pending, None) => Self::Pending(PendingAndroidCustody {
                common,
                sealed_pending: container.to_vec(),
            }),
            (AndroidCustodyPhase::Active, Some(delegation_event_id)) => {
                Self::Active(ActiveAndroidCustody {
                    common,
                    sealed_device_vault: container.to_vec(),
                    delegation_event_id,
                })
            }
            _ => return Err(AndroidCustodyError::InvalidCbor),
        };
        envelope.validate()?;
        if envelope.encode_validated() != bytes {
            return Err(AndroidCustodyError::NonCanonicalCbor);
        }
        Ok(envelope)
    }

    const fn common(&self) -> &CommonCustody {
        match self {
            Self::Pending(pending) => &pending.common,
            Self::Active(active) => &active.common,
        }
    }

    fn validate(&self) -> AndroidCustodyResult<()> {
        let common = self.common();
        let ids = verified_request_ids(&common.exact_request_json)?;
        if ids.identity_id != common.identity_id
            || ids.request_id != common.request_id
            || ids.device_key_id != common.device_key_id
        {
            return Err(AndroidCustodyError::IdentifierMismatch);
        }
        let binding = derive_vault_binding_id(ids.identity_id, ids.request_id, ids.device_key_id);
        if binding != common.vault_binding_id {
            return Err(AndroidCustodyError::VaultBindingMismatch);
        }
        validate_container_phase(self.sealed_container(), self.phase())?;
        Ok(())
    }

    fn encode_validated(&self) -> Vec<u8> {
        let common = self.common();
        let mut bytes = Vec::with_capacity(
            common.exact_request_json.len() + self.sealed_container().len() + 512,
        );
        encode_array(&mut bytes, 13);
        encode_text(&mut bytes, ANDROID_CUSTODY_SCHEMA);
        encode_text(&mut bytes, self.phase().as_str());
        encode_bytes(&mut bytes, &common.key_slot_id);
        encode_bytes(&mut bytes, &common.vault_binding_id);
        encode_bytes(&mut bytes, &common.identity_id);
        encode_bytes(&mut bytes, &common.request_id);
        encode_bytes(&mut bytes, &common.device_key_id);
        encode_bytes(&mut bytes, &common.exact_request_json);
        encode_bytes(&mut bytes, &sha256(&common.exact_request_json));
        encode_array(&mut bytes, 4);
        encode_text(&mut bytes, ANDROID_WRAPPER_SCHEMA);
        encode_uint(&mut bytes, ANDROID_WRAPPER_ALIAS_VERSION);
        encode_bytes(&mut bytes, &common.wrapper.iv);
        encode_bytes(&mut bytes, &common.wrapper.ciphertext_and_tag);
        encode_bytes(&mut bytes, self.sealed_container());
        encode_bytes(&mut bytes, &sha256(self.sealed_container()));
        match self.delegation_event_id() {
            Some(event_id) => encode_bytes(&mut bytes, event_id),
            None => bytes.push(0xf6),
        }
        bytes
    }
}

impl CommonCustody {
    fn from_request(
        key_slot_id: [u8; KEY_SLOT_ID_BYTES],
        exact_request_json: Vec<u8>,
        wrapper: AndroidCredentialWrapper,
    ) -> AndroidCustodyResult<Self> {
        let ids = verified_request_ids(&exact_request_json)?;
        Ok(Self {
            key_slot_id,
            vault_binding_id: derive_vault_binding_id(
                ids.identity_id,
                ids.request_id,
                ids.device_key_id,
            ),
            identity_id: ids.identity_id,
            request_id: ids.request_id,
            device_key_id: ids.device_key_id,
            exact_request_json,
            wrapper,
        })
    }
}

pub fn derive_vault_binding_id(
    identity_id: [u8; 32],
    request_id: [u8; 32],
    device_key_id: [u8; 32],
) -> [u8; VAULT_BINDING_ID_BYTES] {
    let mut digest = Sha256::new();
    digest.update(VAULT_BINDING_DOMAIN);
    digest.update(identity_id);
    digest.update(request_id);
    digest.update(device_key_id);
    digest.finalize().into()
}

pub fn android_wrapper_aad(
    key_slot_id: [u8; KEY_SLOT_ID_BYTES],
    vault_binding_id: [u8; VAULT_BINDING_ID_BYTES],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        WRAPPER_AAD_DOMAIN.len()
            + ANDROID_CUSTODY_SCHEMA.len()
            + 1
            + KEY_SLOT_ID_BYTES
            + VAULT_BINDING_ID_BYTES,
    );
    aad.extend_from_slice(WRAPPER_AAD_DOMAIN);
    aad.extend_from_slice(ANDROID_CUSTODY_SCHEMA.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&key_slot_id);
    aad.extend_from_slice(&vault_binding_id);
    aad
}

pub fn android_keystore_alias(key_slot_id: [u8; KEY_SLOT_ID_BYTES]) -> String {
    let mut alias = String::with_capacity(ANDROID_KEYSTORE_ALIAS_PREFIX.len() + 32);
    alias.push_str(ANDROID_KEYSTORE_ALIAS_PREFIX);
    push_lower_hex(&mut alias, &key_slot_id);
    alias
}

struct RequestIds {
    identity_id: [u8; 32],
    request_id: [u8; 32],
    device_key_id: [u8; 32],
}

fn verified_request_ids(bytes: &[u8]) -> AndroidCustodyResult<RequestIds> {
    if !(1..=MAX_PAIRING_JSON_BYTES).contains(&bytes.len()) {
        return Err(AndroidCustodyError::InputBounds);
    }
    let request: DevicePairingRequest =
        serde_json::from_slice(bytes).map_err(|_| AndroidCustodyError::RequestRejected)?;
    validate_device_pairing_request(&request).map_err(|_| AndroidCustodyError::RequestRejected)?;
    Ok(RequestIds {
        identity_id: parse_lower_hex_32(&request.body.identity_id)?,
        request_id: parse_lower_hex_32(&request.request_id)?,
        device_key_id: parse_lower_hex_32(&request.body.device_key_id)?,
    })
}

fn parse_lower_hex_32(value: &str) -> AndroidCustodyResult<[u8; 32]> {
    if value.len() != 64 {
        return Err(AndroidCustodyError::RequestRejected);
    }
    let mut decoded = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        decoded[index] = (lower_hex_nibble(pair[0])? << 4) | lower_hex_nibble(pair[1])?;
    }
    Ok(decoded)
}

fn lower_hex_nibble(byte: u8) -> AndroidCustodyResult<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(AndroidCustodyError::RequestRejected),
    }
}

fn push_lower_hex(output: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum InnerContainerPhase {
    Pending,
    Active,
}

struct ParsedInnerContainer<'a> {
    phase: InnerContainerPhase,
    salt: [u8; SALT_BYTES],
    params: KdfParams,
    nonce: [u8; NONCE_BYTES],
    ciphertext: &'a [u8],
}

fn validate_container_phase(
    bytes: &[u8],
    expected: AndroidCustodyPhase,
) -> AndroidCustodyResult<()> {
    let parsed = parse_inner_container(bytes)?;
    let expected = match expected {
        AndroidCustodyPhase::Pending => InnerContainerPhase::Pending,
        AndroidCustodyPhase::Active => InnerContainerPhase::Active,
    };
    if parsed.phase != expected {
        return Err(AndroidCustodyError::ContainerPhaseMismatch);
    }
    let canonical = encode_inner_container(&parsed);
    if canonical != bytes {
        return Err(AndroidCustodyError::InvalidContainer);
    }
    Ok(())
}

fn parse_inner_container(bytes: &[u8]) -> AndroidCustodyResult<ParsedInnerContainer<'_>> {
    if bytes.is_empty() || bytes.len() > MAX_CONTAINER_BYTES {
        return Err(AndroidCustodyError::InputBounds);
    }
    let parsed = (|| {
        let mut decoder = CborCursor::new(bytes);
        decoder.expect_map(4)?;
        decoder.expect_uint(0)?;
        decoder.expect_array(3)?;
        let phase = match decoder.text_bounded(1, 64)? {
            PENDING_CONTAINER_NAME => InnerContainerPhase::Pending,
            ACTIVE_CONTAINER_NAME => InnerContainerPhase::Active,
            _ => return Err(AndroidCustodyError::InvalidContainer),
        };
        decoder.expect_uint(0)?;
        decoder.expect_uint(1)?;
        decoder.expect_uint(1)?;
        decoder.expect_map(5)?;
        decoder.expect_uint(0)?;
        decoder.expect_uint(1)?;
        decoder.expect_uint(1)?;
        let salt = decoder.fixed_bytes::<SALT_BYTES>()?;
        decoder.expect_uint(2)?;
        let memory_kib =
            u32::try_from(decoder.uint()?).map_err(|_| AndroidCustodyError::InvalidContainer)?;
        decoder.expect_uint(3)?;
        let iterations =
            u32::try_from(decoder.uint()?).map_err(|_| AndroidCustodyError::InvalidContainer)?;
        decoder.expect_uint(4)?;
        let parallelism =
            u32::try_from(decoder.uint()?).map_err(|_| AndroidCustodyError::InvalidContainer)?;
        let params = KdfParams {
            memory_kib,
            iterations,
            parallelism,
        };
        if !params.is_accepted() {
            return Err(AndroidCustodyError::InvalidContainer);
        }
        decoder.expect_uint(2)?;
        decoder.expect_map(2)?;
        decoder.expect_uint(0)?;
        decoder.expect_uint(1)?;
        decoder.expect_uint(1)?;
        let nonce = decoder.fixed_bytes::<NONCE_BYTES>()?;
        decoder.expect_uint(3)?;
        let ciphertext = decoder.bytes_bounded(TAG_BYTES + 1, MAX_CIPHERTEXT_BYTES)?;
        decoder.finish()?;
        Ok(ParsedInnerContainer {
            phase,
            salt,
            params,
            nonce,
            ciphertext,
        })
    })();
    parsed.map_err(|error| match error {
        AndroidCustodyError::InputBounds => error,
        _ => AndroidCustodyError::InvalidContainer,
    })
}

fn encode_inner_container(container: &ParsedInnerContainer<'_>) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(container.ciphertext.len() + 96);
    encode_map(&mut bytes, 4);
    encode_uint(&mut bytes, 0);
    encode_array(&mut bytes, 3);
    encode_text(
        &mut bytes,
        match container.phase {
            InnerContainerPhase::Pending => PENDING_CONTAINER_NAME,
            InnerContainerPhase::Active => ACTIVE_CONTAINER_NAME,
        },
    );
    encode_uint(&mut bytes, 0);
    encode_uint(&mut bytes, 1);
    encode_uint(&mut bytes, 1);
    encode_map(&mut bytes, 5);
    encode_uint(&mut bytes, 0);
    encode_uint(&mut bytes, 1);
    encode_uint(&mut bytes, 1);
    encode_bytes(&mut bytes, &container.salt);
    encode_uint(&mut bytes, 2);
    encode_uint(&mut bytes, u64::from(container.params.memory_kib));
    encode_uint(&mut bytes, 3);
    encode_uint(&mut bytes, u64::from(container.params.iterations));
    encode_uint(&mut bytes, 4);
    encode_uint(&mut bytes, u64::from(container.params.parallelism));
    encode_uint(&mut bytes, 2);
    encode_map(&mut bytes, 2);
    encode_uint(&mut bytes, 0);
    encode_uint(&mut bytes, 1);
    encode_uint(&mut bytes, 1);
    encode_bytes(&mut bytes, &container.nonce);
    encode_uint(&mut bytes, 3);
    encode_bytes(&mut bytes, container.ciphertext);
    bytes
}

struct CborCursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> CborCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn expect_array(&mut self, expected: usize) -> AndroidCustodyResult<()> {
        self.expect_length(4, expected)
    }

    fn expect_map(&mut self, expected: usize) -> AndroidCustodyResult<()> {
        self.expect_length(5, expected)
    }

    fn expect_length(&mut self, major: u8, expected: usize) -> AndroidCustodyResult<()> {
        if self.length(major)? != expected {
            return Err(AndroidCustodyError::InvalidCbor);
        }
        Ok(())
    }

    fn uint(&mut self) -> AndroidCustodyResult<u64> {
        self.argument(0)
    }

    fn expect_uint(&mut self, expected: u64) -> AndroidCustodyResult<()> {
        if self.uint()? != expected {
            return Err(AndroidCustodyError::InvalidCbor);
        }
        Ok(())
    }

    fn text_bounded(&mut self, minimum: usize, maximum: usize) -> AndroidCustodyResult<&'a str> {
        let bytes = self.bytes_bounded_major(3, minimum, maximum)?;
        std::str::from_utf8(bytes).map_err(|_| AndroidCustodyError::InvalidCbor)
    }

    fn bytes_bounded(&mut self, minimum: usize, maximum: usize) -> AndroidCustodyResult<&'a [u8]> {
        self.bytes_bounded_major(2, minimum, maximum)
    }

    fn bytes_bounded_major(
        &mut self,
        major: u8,
        minimum: usize,
        maximum: usize,
    ) -> AndroidCustodyResult<&'a [u8]> {
        let length = self.length(major)?;
        if !(minimum..=maximum).contains(&length) {
            return Err(AndroidCustodyError::InvalidCbor);
        }
        self.take(length)
    }

    fn fixed_bytes<const N: usize>(&mut self) -> AndroidCustodyResult<[u8; N]> {
        self.bytes_bounded(N, N)?
            .try_into()
            .map_err(|_| AndroidCustodyError::InvalidCbor)
    }

    fn expect_null(&mut self) -> AndroidCustodyResult<()> {
        if self.take(1)? != [0xf6] {
            return Err(AndroidCustodyError::InvalidCbor);
        }
        Ok(())
    }

    fn finish(&self) -> AndroidCustodyResult<()> {
        if self.position != self.bytes.len() {
            return Err(AndroidCustodyError::InvalidCbor);
        }
        Ok(())
    }

    fn length(&mut self, major: u8) -> AndroidCustodyResult<usize> {
        usize::try_from(self.argument(major)?).map_err(|_| AndroidCustodyError::InvalidCbor)
    }

    fn argument(&mut self, expected_major: u8) -> AndroidCustodyResult<u64> {
        let first = self.take(1)?[0];
        if first >> 5 != expected_major {
            return Err(AndroidCustodyError::InvalidCbor);
        }
        let additional = first & 0x1f;
        match additional {
            value @ 0..=23 => Ok(u64::from(value)),
            24 => {
                let value = u64::from(self.take(1)?[0]);
                if value < 24 {
                    Err(AndroidCustodyError::InvalidCbor)
                } else {
                    Ok(value)
                }
            }
            25 => {
                let value = u64::from(u16::from_be_bytes(
                    self.take(2)?
                        .try_into()
                        .map_err(|_| AndroidCustodyError::InvalidCbor)?,
                ));
                if value <= u64::from(u8::MAX) {
                    Err(AndroidCustodyError::InvalidCbor)
                } else {
                    Ok(value)
                }
            }
            26 => {
                let value = u64::from(u32::from_be_bytes(
                    self.take(4)?
                        .try_into()
                        .map_err(|_| AndroidCustodyError::InvalidCbor)?,
                ));
                if value <= u64::from(u16::MAX) {
                    Err(AndroidCustodyError::InvalidCbor)
                } else {
                    Ok(value)
                }
            }
            27 => {
                let value = u64::from_be_bytes(
                    self.take(8)?
                        .try_into()
                        .map_err(|_| AndroidCustodyError::InvalidCbor)?,
                );
                if value <= u64::from(u32::MAX) {
                    Err(AndroidCustodyError::InvalidCbor)
                } else {
                    Ok(value)
                }
            }
            _ => Err(AndroidCustodyError::InvalidCbor),
        }
    }

    fn take(&mut self, length: usize) -> AndroidCustodyResult<&'a [u8]> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(AndroidCustodyError::InvalidCbor)?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or(AndroidCustodyError::InvalidCbor)?;
        self.position = end;
        Ok(bytes)
    }
}

fn encode_array(output: &mut Vec<u8>, length: usize) {
    encode_argument(output, 4, length as u64);
}

fn encode_map(output: &mut Vec<u8>, length: usize) {
    encode_argument(output, 5, length as u64);
}

fn encode_uint(output: &mut Vec<u8>, value: u64) {
    encode_argument(output, 0, value);
}

fn encode_text(output: &mut Vec<u8>, value: &str) {
    encode_argument(output, 3, value.len() as u64);
    output.extend_from_slice(value.as_bytes());
}

fn encode_bytes(output: &mut Vec<u8>, value: &[u8]) {
    encode_argument(output, 2, value.len() as u64);
    output.extend_from_slice(value);
}

fn encode_argument(output: &mut Vec<u8>, major: u8, value: u64) {
    let prefix = major << 5;
    match value {
        0..=23 => output.push(prefix | value as u8),
        24..=0xff => output.extend_from_slice(&[prefix | 24, value as u8]),
        0x100..=0xffff => {
            output.push(prefix | 25);
            output.extend_from_slice(&(value as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            output.push(prefix | 26);
            output.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            output.push(prefix | 27);
            output.extend_from_slice(&value.to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};
    use ion_client_engine::{
        DEVICE_PERMITTED_KINDS, DevicePairingRequestBody, PAIRING_REQUEST_ID_DOMAIN,
        PAIRING_REQUEST_SCHEMA, PAIRING_REQUEST_SIGNATURE_DOMAIN, PAIRING_REQUEST_WARNING,
        PAIRING_STATUS,
    };
    use ion_core::{Digest32, event_id_from_complete_bytes, identity_id_from_genesis, key_id};
    use ion_vault::{
        Credential, KeyRole, KeySecret, PendingDeviceSecret, Plaintext, seal, seal_pending_device,
    };

    const REVIEWED_GENESIS: &[u8] = include_bytes!(
        "../../../../tests/fixtures/gate-1/materialization/ION-G1-FX-VALID-GENESIS-001/v2/event.cbor"
    );
    const REVIEWED_DELEGATION: &[u8] = include_bytes!(
        "../../../../tests/fixtures/gate-1/candidate-vectors/ION-G1-FX-VALID-DELEGATION-001.cbor"
    );
    const REVIEWED_DEVICE_SEED: [u8; 32] = [
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e,
        0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8,
        0xa6, 0xfb,
    ];

    fn request_fixture() -> Vec<u8> {
        let identity_id = Digest32::new(sha256(b"android-custody-test-identity"));
        let signing_key = SigningKey::from_bytes(&[0x42; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let body = DevicePairingRequestBody {
            device_key_id: key_id(identity_id, &public_key).to_string(),
            device_public_key_hex: lower_hex(&public_key),
            expires_at_ms: None,
            identity_id: identity_id.to_string(),
            permitted_event_kinds: DEVICE_PERMITTED_KINDS
                .iter()
                .map(ToString::to_string)
                .collect(),
            request_nonce_hex: lower_hex(&[0x24; 32]),
            scope: None,
        };
        let body_bytes = serde_json::to_vec(&body).expect("serialize body");
        let mut signed_payload = PAIRING_REQUEST_SIGNATURE_DOMAIN.to_vec();
        signed_payload.extend_from_slice(&body_bytes);
        let signature = signing_key.sign(&signed_payload).to_bytes();
        let mut request_id_digest = Sha256::new();
        request_id_digest.update(PAIRING_REQUEST_ID_DOMAIN);
        request_id_digest.update(&signed_payload);
        request_id_digest.update(signature);
        let request = DevicePairingRequest {
            body,
            request_id: Digest32::new(request_id_digest.finalize().into()).to_string(),
            schema_version: PAIRING_REQUEST_SCHEMA.to_owned(),
            signature_hex: lower_hex(&signature),
            signed_payload_hex: lower_hex(&signed_payload),
            status: PAIRING_STATUS.to_owned(),
            warning: PAIRING_REQUEST_WARNING.to_owned(),
        };
        serde_json::to_vec_pretty(&request).expect("serialize request")
    }

    fn lower_hex(bytes: &[u8]) -> String {
        let mut output = String::with_capacity(bytes.len() * 2);
        push_lower_hex(&mut output, bytes);
        output
    }

    fn container_fixture(phase: InnerContainerPhase) -> Vec<u8> {
        encode_inner_container(&ParsedInnerContainer {
            phase,
            salt: [0x11; SALT_BYTES],
            params: KdfParams::PROFILE_FLOOR,
            nonce: [0x22; NONCE_BYTES],
            ciphertext: &[0x33; TAG_BYTES + 1],
        })
    }

    fn wrapper_fixture() -> AndroidCredentialWrapper {
        AndroidCredentialWrapper::new(
            [0x44; ANDROID_WRAPPER_IV_BYTES],
            [0x55; ANDROID_WRAPPED_CREDENTIAL_BYTES],
        )
    }

    fn pending_fixture() -> AndroidPairingCustodyEnvelope {
        AndroidPairingCustodyEnvelope::new_pending(
            [0x66; KEY_SLOT_ID_BYTES],
            request_fixture(),
            wrapper_fixture(),
            container_fixture(InnerContainerPhase::Pending),
        )
        .expect("valid pending fixture")
    }

    fn decode_error(bytes: &[u8]) -> AndroidCustodyError {
        match AndroidPairingCustodyEnvelope::decode(bytes) {
            Ok(_) => panic!("malformed capsule was accepted"),
            Err(error) => error,
        }
    }

    #[test]
    fn pending_and_active_are_exact_deterministic_round_trips() {
        let pending = pending_fixture();
        assert_eq!(pending.wrapper().iv(), &[0x44; ANDROID_WRAPPER_IV_BYTES]);
        assert_eq!(
            pending.wrapper().ciphertext_and_tag(),
            &[0x55; ANDROID_WRAPPED_CREDENTIAL_BYTES]
        );
        assert_eq!(pending.identity_id().len(), 32);
        assert_eq!(pending.request_id().len(), 32);
        assert_eq!(pending.device_key_id().len(), 32);
        assert_eq!(
            pending.request_sha256(),
            sha256(pending.exact_request_json())
        );
        assert_eq!(
            pending.container_sha256(),
            sha256(pending.sealed_container())
        );
        let bytes = pending.encode().expect("encode pending");
        let reopened = AndroidPairingCustodyEnvelope::decode(&bytes).expect("decode pending");
        assert_eq!(reopened.phase(), AndroidCustodyPhase::Pending);
        assert_eq!(reopened.encode().expect("re-encode pending"), bytes);

        let pending = pending_fixture();
        let preserved_request = pending.exact_request_json().to_vec();
        let preserved_wrapper = pending.wrapper().clone();
        let preserved_key_slot = *pending.key_slot_id();
        let preserved_binding = *pending.vault_binding_id();
        let active = pending
            .promote_to_active(container_fixture(InnerContainerPhase::Active), [0x77; 32])
            .expect("valid active fixture");
        assert_eq!(active.exact_request_json(), preserved_request);
        assert!(active.wrapper() == &preserved_wrapper);
        assert_eq!(active.key_slot_id(), &preserved_key_slot);
        assert_eq!(active.vault_binding_id(), &preserved_binding);
        let bytes = active.encode().expect("encode active");
        let reopened = AndroidPairingCustodyEnvelope::decode(&bytes).expect("decode active");
        assert_eq!(reopened.phase(), AndroidCustodyPhase::Active);
        assert_eq!(reopened.delegation_event_id(), Some(&[0x77; 32]));
        assert_eq!(reopened.encode().expect("re-encode active"), bytes);
    }

    #[test]
    fn identifier_substitution_is_rejected_after_structural_decode() {
        let pending = pending_fixture();
        let binding = *pending.vault_binding_id();
        let mut bytes = pending.encode().expect("encode pending");
        let offset = bytes
            .windows(binding.len())
            .position(|window| window == binding)
            .expect("binding occurs in capsule");
        bytes[offset] ^= 0x01;
        assert_eq!(
            decode_error(&bytes),
            AndroidCustodyError::VaultBindingMismatch
        );
    }

    #[test]
    fn container_substitution_is_rejected_by_digest() {
        let pending = pending_fixture();
        let container = pending.sealed_container().to_vec();
        let mut bytes = pending.encode().expect("encode pending");
        let offset = bytes
            .windows(container.len())
            .position(|window| window == container)
            .expect("container occurs in capsule");
        bytes[offset + container.len() - 1] ^= 0x01;
        assert_eq!(decode_error(&bytes), AndroidCustodyError::DigestMismatch);
    }

    #[test]
    fn truncation_and_non_shortest_cbor_are_rejected() {
        let mut truncated = pending_fixture().encode().expect("encode pending");
        truncated.pop();
        assert_eq!(decode_error(&truncated), AndroidCustodyError::InvalidCbor);

        let canonical = pending_fixture().encode().expect("encode pending");
        let mut non_shortest = vec![0x98, 13];
        non_shortest.extend_from_slice(&canonical[1..]);
        assert_eq!(
            decode_error(&non_shortest),
            AndroidCustodyError::InvalidCbor
        );
    }

    #[test]
    fn pending_active_container_phase_mismatch_is_rejected() {
        let result = AndroidPairingCustodyEnvelope::new_pending(
            [0x66; KEY_SLOT_ID_BYTES],
            request_fixture(),
            wrapper_fixture(),
            container_fixture(InnerContainerPhase::Active),
        );
        assert!(matches!(
            result,
            Err(AndroidCustodyError::ContainerPhaseMismatch)
        ));
    }

    #[test]
    fn real_ion_vault_containers_match_the_structural_phase_discriminator() {
        let credential = Credential::new(vec![0x31; 32]).expect("test credential");
        let genesis_event_id =
            event_id_from_complete_bytes(REVIEWED_GENESIS).expect("reviewed genesis EventId");
        let identity_id = identity_id_from_genesis(genesis_event_id);
        let pending = PendingDeviceSecret::new(
            identity_id.into_bytes(),
            [0x21; 32],
            [0x22; 32],
            [0x23; 32],
            vec![REVIEWED_GENESIS.to_vec(), REVIEWED_DELEGATION.to_vec()],
        )
        .expect("real pending plaintext");
        let sealed_pending = seal_pending_device(&pending, &credential, KdfParams::PROFILE_FLOOR)
            .expect("seal real pending container");
        validate_container_phase(&sealed_pending, AndroidCustodyPhase::Pending)
            .expect("recognize real pending container");

        let delegation_event_id =
            event_id_from_complete_bytes(REVIEWED_DELEGATION).expect("reviewed delegation EventId");
        let device_public = SigningKey::from_bytes(&REVIEWED_DEVICE_SEED)
            .verifying_key()
            .to_bytes();
        let device_vault = Plaintext::new(
            identity_id.into_bytes(),
            vec![KeySecret::new(
                key_id(identity_id, &device_public).into_bytes(),
                KeyRole::Device,
                REVIEWED_DEVICE_SEED,
                Some(delegation_event_id.into_bytes()),
            )],
            vec![REVIEWED_GENESIS.to_vec(), REVIEWED_DELEGATION.to_vec()],
        )
        .expect("real device-only plaintext");
        let sealed_device = seal(&device_vault, &credential, KdfParams::PROFILE_FLOOR)
            .expect("seal real device vault");
        validate_container_phase(&sealed_device, AndroidCustodyPhase::Active)
            .expect("recognize real active container");
    }

    #[test]
    fn alias_and_aad_bind_the_fixed_slot_and_binding() {
        let pending = pending_fixture();
        assert_eq!(
            android_keystore_alias(*pending.key_slot_id()),
            format!("{ANDROID_KEYSTORE_ALIAS_PREFIX}{}", "66".repeat(16))
        );
        let aad = android_wrapper_aad(*pending.key_slot_id(), *pending.vault_binding_id());
        assert!(aad.starts_with(WRAPPER_AAD_DOMAIN));
        assert!(aad.ends_with(pending.vault_binding_id()));
    }
}
