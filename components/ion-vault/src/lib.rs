#![forbid(unsafe_code)]
//! Portable encrypted local-secret containers for the proposed `ion.core@0.1`
//! profile.
//!
//! This crate implements the exact container and plaintext shapes fixed in the
//! draft profile. It is a local client component, not an Ion event, authority
//! verifier, recovery system, or production-security claim.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use ion_core::{
    Core01Evidence, Digest32, InputLabel, Projection, RawEventInput, VerificationContext,
    event_id_from_complete_bytes, evidence_view_id_from_inputs, identity_id_from_genesis, key_id,
    reconstruct_core_0_1, verify_event,
};
use minicbor::{Decoder, Encoder};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const SALT_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 24;
pub const KEY_BYTES: usize = 32;
pub const TAG_BYTES: usize = 16;
pub const MAX_CIPHERTEXT_BYTES: usize = 8_388_608;
pub const MAX_CONTAINER_BYTES: usize = MAX_CIPHERTEXT_BYTES + 256;
pub const MAX_CREDENTIAL_BYTES: usize = 1_024;
pub const MAX_EVENT_BYTES: usize = 65_536;
pub const MAX_EVENTS: usize = 256;
pub const MAX_KEYS: usize = 32;

const CONTAINER_VERSION: [&str; 1] = ["ion.local-secrets"];
const PLAINTEXT_VERSION: [&str; 1] = ["ion.local-secrets.plaintext"];
const PENDING_CONTAINER_VERSION: [&str; 1] = ["ion.local-pairing-secret"];
const PENDING_PLAINTEXT_VERSION: [&str; 1] = ["ion.local-pairing-secret.plaintext"];
const VERSION_MAJOR: u8 = 0;
const VERSION_MINOR: u8 = 1;
const KDF_ALGORITHM_ARGON2ID: u8 = 1;
const AEAD_ALGORITHM_XCHACHA20POLY1305: u8 = 1;
const AAD_DOMAIN: &[u8] = b"ion:local-secrets:aad:v0.1\0";
const PENDING_AAD_DOMAIN: &[u8] = b"ion:local-pairing-secret:aad:v0.1\0";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("credential must contain 1..=1024 opaque bytes")]
    CredentialBounds,
    #[error("Argon2id parameters are outside the profile bounds")]
    KdfParametersRejected,
    #[error("container exceeds the bounded input size")]
    ContainerBounds,
    #[error("container is not the exact deterministic ion.local-secrets 0.1 form")]
    InvalidContainer,
    #[error("credential is incorrect or the authenticated container was tampered with")]
    AuthenticationFailed,
    #[error(
        "authenticated plaintext is not the exact bounded ion.local-secrets.plaintext 0.1 form"
    )]
    InvalidPlaintext,
    #[error("authenticated pending device is not the exact bounded proposed 0.1 form")]
    InvalidPendingDevice,
    #[error("continuity events do not contain the valid genesis for the stored identity")]
    IdentityMismatch,
    #[error("a stored seed, key identifier, role, or delegation reference is inconsistent")]
    KeyMismatch,
    #[error("cryptographic operation failed")]
    Cryptography,
    #[error("randomness source failed")]
    Randomness,
    #[error("I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, VaultError>;

/// An opaque byte credential. No Unicode normalisation or newline trimming is
/// performed. The owned allocation is zeroised on drop.
pub struct Credential(Zeroizing<Vec<u8>>);

impl Credential {
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        if !(1..=MAX_CREDENTIAL_BYTES).contains(&bytes.len()) {
            let mut bytes = bytes;
            bytes.zeroize();
            return Err(VaultError::CredentialBounds);
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    fn expose(&self) -> &[u8] {
        self.0.as_slice()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    pub const PROFILE_FLOOR: Self = Self {
        memory_kib: 65_536,
        iterations: 3,
        parallelism: 1,
    };

    pub const fn is_accepted(self) -> bool {
        self.memory_kib >= 65_536
            && self.memory_kib <= 1_048_576
            && self.iterations >= 3
            && self.iterations <= 10
            && self.parallelism >= 1
            && self.parallelism <= 4
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum KeyRole {
    Root = 0,
    Device = 1,
}

impl TryFrom<u8> for KeyRole {
    type Error = VaultError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Root),
            1 => Ok(Self::Device),
            _ => Err(VaultError::InvalidPlaintext),
        }
    }
}

/// One Ed25519 seed and its identity-scoped references. The seed is zeroised
/// when this value is dropped.
pub struct KeySecret {
    key_id: [u8; 32],
    role: KeyRole,
    seed: Zeroizing<[u8; 32]>,
    delegation_event_id: Option<[u8; 32]>,
}

impl KeySecret {
    pub fn new(
        key_id: [u8; 32],
        role: KeyRole,
        seed: [u8; 32],
        delegation_event_id: Option<[u8; 32]>,
    ) -> Self {
        Self {
            key_id,
            role,
            seed: Zeroizing::new(seed),
            delegation_event_id,
        }
    }

    pub const fn key_id(&self) -> &[u8; 32] {
        &self.key_id
    }

    pub const fn role(&self) -> KeyRole {
        self.role
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub const fn delegation_event_id(&self) -> Option<&[u8; 32]> {
        self.delegation_event_id.as_ref()
    }
}

/// Authenticated local-secret plaintext. Its key seeds are zeroised when the
/// value is dropped; continuity events are public protocol bytes.
pub struct Plaintext {
    identity_id: [u8; 32],
    keys: Vec<KeySecret>,
    continuity_events: Vec<Vec<u8>>,
}

impl Plaintext {
    pub fn new(
        identity_id: [u8; 32],
        keys: Vec<KeySecret>,
        continuity_events: Vec<Vec<u8>>,
    ) -> Result<Self> {
        let value = Self {
            identity_id,
            keys,
            continuity_events,
        };
        validate_plaintext(&value)?;
        Ok(value)
    }

    pub const fn identity_id(&self) -> &[u8; 32] {
        &self.identity_id
    }

    pub fn keys(&self) -> &[KeySecret] {
        &self.keys
    }

    pub fn continuity_events(&self) -> &[Vec<u8>] {
        &self.continuity_events
    }
}

/// Proposed client-local state held by installation B while a public device
/// request is reviewed elsewhere. The device seed remains encrypted here and
/// is never part of the public pairing request.
pub struct PendingDeviceSecret {
    identity_id: [u8; 32],
    device_seed: Zeroizing<[u8; 32]>,
    request_nonce: [u8; 32],
    request_id: [u8; 32],
    continuity_events: Vec<Vec<u8>>,
}

impl PendingDeviceSecret {
    pub fn new(
        identity_id: [u8; 32],
        device_seed: [u8; 32],
        request_nonce: [u8; 32],
        request_id: [u8; 32],
        continuity_events: Vec<Vec<u8>>,
    ) -> Result<Self> {
        let value = Self {
            identity_id,
            device_seed: Zeroizing::new(device_seed),
            request_nonce,
            request_id,
            continuity_events,
        };
        validate_pending_device(&value)?;
        Ok(value)
    }

    pub const fn identity_id(&self) -> &[u8; 32] {
        &self.identity_id
    }

    pub fn device_seed(&self) -> &[u8; 32] {
        &self.device_seed
    }

    pub const fn request_nonce(&self) -> &[u8; 32] {
        &self.request_nonce
    }

    pub const fn request_id(&self) -> &[u8; 32] {
        &self.request_id
    }

    pub fn continuity_events(&self) -> &[Vec<u8>] {
        &self.continuity_events
    }
}

#[derive(Clone, Copy)]
struct KdfHeader {
    salt: [u8; SALT_BYTES],
    params: KdfParams,
}

#[derive(Clone, Copy)]
struct AeadHeader {
    nonce: [u8; NONCE_BYTES],
}

struct ParsedContainer<'a> {
    kdf: KdfHeader,
    aead: AeadHeader,
    ciphertext: &'a [u8],
}

#[derive(Clone, Copy)]
enum ParseTarget {
    Container,
    Plaintext,
    PendingDevice,
}

impl ParseTarget {
    const fn invalid(self) -> VaultError {
        match self {
            Self::Container => VaultError::InvalidContainer,
            Self::Plaintext => VaultError::InvalidPlaintext,
            Self::PendingDevice => VaultError::InvalidPendingDevice,
        }
    }
}

/// Seal a validated plaintext into a deterministic-header container using
/// fresh OS randomness for independent salt and nonce values.
pub fn seal(plaintext: &Plaintext, credential: &Credential, params: KdfParams) -> Result<Vec<u8>> {
    validate_plaintext(plaintext)?;
    if !params.is_accepted() {
        return Err(VaultError::KdfParametersRejected);
    }

    let plaintext_bytes = Zeroizing::new(encode_plaintext_unchecked(plaintext)?);
    if plaintext_bytes.len().saturating_add(TAG_BYTES) > MAX_CIPHERTEXT_BYTES {
        return Err(VaultError::InvalidPlaintext);
    }

    let mut salt = [0_u8; SALT_BYTES];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Randomness)?;
    let mut nonce = [0_u8; NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| VaultError::Randomness)?;

    let kdf = KdfHeader { salt, params };
    let aead = AeadHeader { nonce };
    let aad = encode_aad(kdf, aead)?;
    let key = derive_key(credential, kdf)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| VaultError::Cryptography)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&aead.nonce),
            Payload {
                msg: plaintext_bytes.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::Cryptography)?;
    if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(VaultError::InvalidPlaintext);
    }
    encode_container(kdf, aead, &ciphertext)
}

/// Open and authenticate a container. Wrong credentials and valid-shape
/// authenticated-data/ciphertext tampering deliberately share one error to
/// avoid creating a credential oracle.
pub fn open(container: &[u8], credential: &Credential) -> Result<Plaintext> {
    let parsed = parse_container(container)?;
    let aad = encode_aad(parsed.kdf, parsed.aead)?;
    let key = derive_key(credential, parsed.kdf)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| VaultError::Cryptography)?;
    let decrypted = cipher
        .decrypt(
            XNonce::from_slice(&parsed.aead.nonce),
            Payload {
                msg: parsed.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let decrypted = Zeroizing::new(decrypted);
    decode_plaintext(decrypted.as_slice())
}

/// Seal installation B's proposed pending device seed under a distinct
/// client-local format and AAD domain. This is not an Ion event or authority.
pub fn seal_pending_device(
    pending: &PendingDeviceSecret,
    credential: &Credential,
    params: KdfParams,
) -> Result<Vec<u8>> {
    validate_pending_device(pending)?;
    if !params.is_accepted() {
        return Err(VaultError::KdfParametersRejected);
    }
    let plaintext_bytes = Zeroizing::new(encode_pending_device_unchecked(pending)?);
    if plaintext_bytes.len().saturating_add(TAG_BYTES) > MAX_CIPHERTEXT_BYTES {
        return Err(VaultError::InvalidPendingDevice);
    }
    let mut salt = [0_u8; SALT_BYTES];
    getrandom::fill(&mut salt).map_err(|_| VaultError::Randomness)?;
    let mut nonce = [0_u8; NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| VaultError::Randomness)?;
    let kdf = KdfHeader { salt, params };
    let aead = AeadHeader { nonce };
    let aad = encode_named_aad(kdf, aead, PENDING_CONTAINER_VERSION[0], PENDING_AAD_DOMAIN)?;
    let key = derive_key(credential, kdf)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| VaultError::Cryptography)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&aead.nonce),
            Payload {
                msg: plaintext_bytes.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::Cryptography)?;
    encode_named_container(kdf, aead, &ciphertext, PENDING_CONTAINER_VERSION[0])
}

/// Authenticate and validate a proposed pending device without releasing any
/// partial seed on error.
pub fn open_pending_device(
    container: &[u8],
    credential: &Credential,
) -> Result<PendingDeviceSecret> {
    let parsed = parse_named_container(container, PENDING_CONTAINER_VERSION[0])?;
    let aad = encode_named_aad(
        parsed.kdf,
        parsed.aead,
        PENDING_CONTAINER_VERSION[0],
        PENDING_AAD_DOMAIN,
    )?;
    let key = derive_key(credential, parsed.kdf)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| VaultError::Cryptography)?;
    let decrypted = cipher
        .decrypt(
            XNonce::from_slice(&parsed.aead.nonce),
            Payload {
                msg: parsed.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;
    decode_pending_device(Zeroizing::new(decrypted).as_slice())
}

/// Authenticate with the old credential, then create a completely fresh
/// salt/nonce wrapper under the new credential.
pub fn change_credential(
    container: &[u8],
    old_credential: &Credential,
    new_credential: &Credential,
    params: KdfParams,
) -> Result<Vec<u8>> {
    let plaintext = open(container, old_credential)?;
    seal(&plaintext, new_credential, params)
}

/// Encode the exact deterministic plaintext form after validating all bounds,
/// the genesis-derived identity, and every stored key identifier.
pub fn encode_plaintext(plaintext: &Plaintext) -> Result<Vec<u8>> {
    validate_plaintext(plaintext)?;
    encode_plaintext_unchecked(plaintext)
}

/// Decode only the exact deterministic plaintext form and revalidate identity
/// and key derivations before returning any seed.
pub fn decode_plaintext(bytes: &[u8]) -> Result<Plaintext> {
    if bytes.is_empty() || bytes.len().saturating_add(TAG_BYTES) > MAX_CIPHERTEXT_BYTES {
        return Err(VaultError::InvalidPlaintext);
    }
    let mut decoder = Decoder::new(bytes);
    expect_map(&mut decoder, 4, ParseTarget::Plaintext)?;
    expect_u8(&mut decoder, 0, ParseTarget::Plaintext)?;
    decode_version(&mut decoder, PLAINTEXT_VERSION[0], ParseTarget::Plaintext)?;
    expect_u8(&mut decoder, 1, ParseTarget::Plaintext)?;
    let identity_id = decode_fixed::<32>(&mut decoder, ParseTarget::Plaintext)?;
    expect_u8(&mut decoder, 2, ParseTarget::Plaintext)?;
    let key_count = expect_array_range(&mut decoder, 1, MAX_KEYS, ParseTarget::Plaintext)?;
    let mut keys = Vec::with_capacity(key_count);
    for _ in 0..key_count {
        expect_map(&mut decoder, 4, ParseTarget::Plaintext)?;
        expect_u8(&mut decoder, 0, ParseTarget::Plaintext)?;
        let stored_key_id = decode_fixed::<32>(&mut decoder, ParseTarget::Plaintext)?;
        expect_u8(&mut decoder, 1, ParseTarget::Plaintext)?;
        let role = KeyRole::try_from(decoder.u8().map_err(|_| VaultError::InvalidPlaintext)?)?;
        expect_u8(&mut decoder, 2, ParseTarget::Plaintext)?;
        let seed = Zeroizing::new(decode_fixed::<32>(&mut decoder, ParseTarget::Plaintext)?);
        expect_u8(&mut decoder, 3, ParseTarget::Plaintext)?;
        let delegation_event_id = if decoder
            .datatype()
            .map_err(|_| VaultError::InvalidPlaintext)?
            == minicbor::data::Type::Null
        {
            decoder.null().map_err(|_| VaultError::InvalidPlaintext)?;
            None
        } else {
            Some(decode_fixed::<32>(&mut decoder, ParseTarget::Plaintext)?)
        };
        keys.push(KeySecret::new(
            stored_key_id,
            role,
            *seed,
            delegation_event_id,
        ));
    }
    expect_u8(&mut decoder, 3, ParseTarget::Plaintext)?;
    let event_count = expect_array_range(&mut decoder, 1, MAX_EVENTS, ParseTarget::Plaintext)?;
    let mut continuity_events = Vec::with_capacity(event_count);
    for _ in 0..event_count {
        let event = decoder.bytes().map_err(|_| VaultError::InvalidPlaintext)?;
        if event.is_empty() || event.len() > MAX_EVENT_BYTES {
            return Err(VaultError::InvalidPlaintext);
        }
        continuity_events.push(event.to_vec());
    }
    if decoder.position() != bytes.len() {
        return Err(VaultError::InvalidPlaintext);
    }

    let plaintext = Plaintext {
        identity_id,
        keys,
        continuity_events,
    };
    let canonical = Zeroizing::new(encode_plaintext_unchecked(&plaintext)?);
    if canonical.as_slice() != bytes {
        return Err(VaultError::InvalidPlaintext);
    }
    validate_plaintext(&plaintext)?;
    Ok(plaintext)
}

fn encode_pending_device_unchecked(pending: &PendingDeviceSecret) -> Result<Vec<u8>> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(6).map_err(|_| VaultError::Cryptography)?;
    encoder.u8(0).map_err(|_| VaultError::Cryptography)?;
    encode_version(&mut encoder, PENDING_PLAINTEXT_VERSION[0])?;
    encoder.u8(1).map_err(|_| VaultError::Cryptography)?;
    encoder
        .bytes(&pending.identity_id)
        .map_err(|_| VaultError::Cryptography)?;
    encoder.u8(2).map_err(|_| VaultError::Cryptography)?;
    encoder
        .bytes(pending.device_seed.as_ref())
        .map_err(|_| VaultError::Cryptography)?;
    encoder.u8(3).map_err(|_| VaultError::Cryptography)?;
    encoder
        .bytes(&pending.request_nonce)
        .map_err(|_| VaultError::Cryptography)?;
    encoder.u8(4).map_err(|_| VaultError::Cryptography)?;
    encoder
        .bytes(&pending.request_id)
        .map_err(|_| VaultError::Cryptography)?;
    encoder.u8(5).map_err(|_| VaultError::Cryptography)?;
    encoder
        .array(pending.continuity_events.len() as u64)
        .map_err(|_| VaultError::Cryptography)?;
    for event in &pending.continuity_events {
        encoder.bytes(event).map_err(|_| VaultError::Cryptography)?;
    }
    Ok(encoder.into_writer())
}

fn decode_pending_device(bytes: &[u8]) -> Result<PendingDeviceSecret> {
    if bytes.is_empty() || bytes.len().saturating_add(TAG_BYTES) > MAX_CIPHERTEXT_BYTES {
        return Err(VaultError::InvalidPendingDevice);
    }
    let mut decoder = Decoder::new(bytes);
    expect_map(&mut decoder, 6, ParseTarget::PendingDevice)?;
    expect_u8(&mut decoder, 0, ParseTarget::PendingDevice)?;
    decode_version(
        &mut decoder,
        PENDING_PLAINTEXT_VERSION[0],
        ParseTarget::PendingDevice,
    )?;
    expect_u8(&mut decoder, 1, ParseTarget::PendingDevice)?;
    let identity_id = decode_fixed::<32>(&mut decoder, ParseTarget::PendingDevice)?;
    expect_u8(&mut decoder, 2, ParseTarget::PendingDevice)?;
    let device_seed = Zeroizing::new(decode_fixed::<32>(
        &mut decoder,
        ParseTarget::PendingDevice,
    )?);
    expect_u8(&mut decoder, 3, ParseTarget::PendingDevice)?;
    let request_nonce = decode_fixed::<32>(&mut decoder, ParseTarget::PendingDevice)?;
    expect_u8(&mut decoder, 4, ParseTarget::PendingDevice)?;
    let request_id = decode_fixed::<32>(&mut decoder, ParseTarget::PendingDevice)?;
    expect_u8(&mut decoder, 5, ParseTarget::PendingDevice)?;
    let event_count = expect_array_range(&mut decoder, 1, MAX_EVENTS, ParseTarget::PendingDevice)?;
    let mut continuity_events = Vec::with_capacity(event_count);
    for _ in 0..event_count {
        let event = decoder
            .bytes()
            .map_err(|_| VaultError::InvalidPendingDevice)?;
        if event.is_empty() || event.len() > MAX_EVENT_BYTES {
            return Err(VaultError::InvalidPendingDevice);
        }
        continuity_events.push(event.to_vec());
    }
    if decoder.position() != bytes.len() {
        return Err(VaultError::InvalidPendingDevice);
    }
    let pending = PendingDeviceSecret {
        identity_id,
        device_seed,
        request_nonce,
        request_id,
        continuity_events,
    };
    let canonical = Zeroizing::new(encode_pending_device_unchecked(&pending)?);
    if canonical.as_slice() != bytes {
        return Err(VaultError::InvalidPendingDevice);
    }
    validate_pending_device(&pending)?;
    Ok(pending)
}

/// Atomically create or replace `path` with mode 0600 on Unix. The temporary
/// file is created in the destination directory and renamed only after sync.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file_name = path.file_name().ok_or_else(|| {
        VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "destination has no file name",
        ))
    })?;
    fs::create_dir_all(parent)?;

    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| VaultError::Randomness)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut suffix = String::with_capacity(random.len() * 2);
    for byte in random {
        suffix.push(char::from(HEX[usize::from(byte >> 4)]));
        suffix.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    let mut temporary_name = file_name.to_os_string();
    temporary_name.push(format!(".ion-tmp-{suffix}"));
    let temporary_path = parent.join(temporary_name);

    let result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary_path, path)?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    result
}

pub fn create_or_replace(
    path: &Path,
    plaintext: &Plaintext,
    credential: &Credential,
    params: KdfParams,
) -> Result<()> {
    let container = seal(plaintext, credential, params)?;
    write_atomic(path, &container)
}

pub fn open_file(path: &Path, credential: &Credential) -> Result<Plaintext> {
    let bytes = read_bounded(path, MAX_CONTAINER_BYTES)?;
    open(&bytes, credential)
}

pub fn create_or_replace_pending_device(
    path: &Path,
    pending: &PendingDeviceSecret,
    credential: &Credential,
    params: KdfParams,
) -> Result<()> {
    let container = seal_pending_device(pending, credential, params)?;
    write_atomic(path, &container)
}

pub fn open_pending_device_file(
    path: &Path,
    credential: &Credential,
) -> Result<PendingDeviceSecret> {
    let bytes = read_bounded(path, MAX_CONTAINER_BYTES)?;
    open_pending_device(&bytes, credential)
}

pub fn change_credential_file(
    input: &Path,
    output: &Path,
    old_credential: &Credential,
    new_credential: &Credential,
    params: KdfParams,
) -> Result<()> {
    let bytes = read_bounded(input, MAX_CONTAINER_BYTES)?;
    let changed = change_credential(&bytes, old_credential, new_credential, params)?;
    write_atomic(output, &changed)
}

pub fn read_bounded(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut bytes = Vec::with_capacity(file.metadata()?.len().min(maximum as u64) as usize);
    file.take((maximum as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        bytes.zeroize();
        return Err(VaultError::ContainerBounds);
    }
    Ok(bytes)
}

fn derive_key(credential: &Credential, header: KdfHeader) -> Result<Zeroizing<[u8; 32]>> {
    if !header.params.is_accepted() {
        return Err(VaultError::KdfParametersRejected);
    }
    let params = Params::new(
        header.params.memory_kib,
        header.params.iterations,
        header.params.parallelism,
        Some(KEY_BYTES),
    )
    .map_err(|_| VaultError::KdfParametersRejected)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0_u8; KEY_BYTES]);
    argon2
        .hash_password_into(credential.expose(), &header.salt, key.as_mut())
        .map_err(|_| VaultError::Cryptography)?;
    Ok(key)
}

fn validate_pending_device(pending: &PendingDeviceSecret) -> Result<()> {
    if !(1..=MAX_EVENTS).contains(&pending.continuity_events.len()) {
        return Err(VaultError::InvalidPendingDevice);
    }
    let mut event_ids = HashSet::with_capacity(pending.continuity_events.len());
    let mut matching_root = None;
    for event in &pending.continuity_events {
        if event.is_empty() || event.len() > MAX_EVENT_BYTES {
            return Err(VaultError::InvalidPendingDevice);
        }
        let event_id =
            event_id_from_complete_bytes(event).ok_or(VaultError::InvalidPendingDevice)?;
        if !event_ids.insert(event_id.into_bytes()) {
            return Err(VaultError::InvalidPendingDevice);
        }
        if identity_id_from_genesis(event_id).as_bytes() != &pending.identity_id {
            continue;
        }
        let label =
            InputLabel::new("pending-genesis").map_err(|_| VaultError::InvalidPendingDevice)?;
        let input = RawEventInput::new(label, event);
        let evidence_id =
            evidence_view_id_from_inputs(&[input]).ok_or(VaultError::InvalidPendingDevice)?;
        let result = verify_event(event, &VerificationContext::default(), evidence_id);
        if let Some(Projection::IdentityGenesis(genesis)) = result.projection.as_ref() {
            if genesis.identity_id.as_bytes() == &pending.identity_id {
                matching_root = Some(genesis.root_key_id);
            }
        }
    }
    let root_key_id = matching_root.ok_or(VaultError::IdentityMismatch)?;
    let identity = Digest32::new(pending.identity_id);
    let device_public = SigningKey::from_bytes(pending.device_seed())
        .verifying_key()
        .to_bytes();
    if key_id(identity, &device_public) == root_key_id {
        return Err(VaultError::KeyMismatch);
    }
    Ok(())
}

fn validate_plaintext(plaintext: &Plaintext) -> Result<()> {
    if !(1..=MAX_KEYS).contains(&plaintext.keys.len())
        || !(1..=MAX_EVENTS).contains(&plaintext.continuity_events.len())
    {
        return Err(VaultError::InvalidPlaintext);
    }

    let mut event_ids = HashSet::with_capacity(plaintext.continuity_events.len());
    let mut event_entries = Vec::with_capacity(plaintext.continuity_events.len());
    let mut matching_genesis = None;
    for event in &plaintext.continuity_events {
        if event.is_empty() || event.len() > MAX_EVENT_BYTES {
            return Err(VaultError::InvalidPlaintext);
        }
        let event_id = event_id_from_complete_bytes(event).ok_or(VaultError::InvalidPlaintext)?;
        if !event_ids.insert(event_id.into_bytes()) {
            return Err(VaultError::InvalidPlaintext);
        }
        event_entries.push((event_id.into_bytes(), event.as_slice()));
        if identity_id_from_genesis(event_id).as_bytes() != &plaintext.identity_id {
            continue;
        }
        let label = InputLabel::new("vault-genesis").map_err(|_| VaultError::InvalidPlaintext)?;
        let input = RawEventInput::new(label, event);
        let evidence_id =
            evidence_view_id_from_inputs(&[input]).ok_or(VaultError::InvalidPlaintext)?;
        let result = verify_event(event, &VerificationContext::default(), evidence_id);
        if let Some(Projection::IdentityGenesis(genesis)) = result.projection.as_ref() {
            if genesis.identity_id.as_bytes() == &plaintext.identity_id {
                let continuation = result
                    .continuation_context()
                    .ok_or(VaultError::IdentityMismatch)?;
                let _ = continuation;
                matching_genesis = Some((genesis.root_key_id, genesis.root_public_key));
            }
        }
    }
    let (genesis_root_key_id, genesis_root_public_key) =
        matching_genesis.ok_or(VaultError::IdentityMismatch)?;

    // Reconstruct the complete proposed Core state rather than advancing only
    // across 0.0 delegations. A later direct delegation may validly follow a
    // root-signed 0.1 release, revocation, or other supported root action.
    // Device secrets still remain present when a grant is later revoked or
    // conflicted; opening a vault authenticates custody evidence, while the
    // caller must separately require current authority before signing.
    let labels: Vec<_> = (0..event_entries.len())
        .map(|index| format!("vault-continuity-{index}"))
        .collect();
    let evidence: Vec<_> = event_entries
        .iter()
        .zip(&labels)
        .map(|((_, event), label)| Core01Evidence {
            label,
            bytes: event,
        })
        .collect();
    let state =
        reconstruct_core_0_1(&evidence, &[], &[]).map_err(|_| VaultError::InvalidPlaintext)?;
    let reconstructed_identity = state
        .identities
        .iter()
        .find(|identity| identity.identity_id.as_bytes() == &plaintext.identity_id)
        .ok_or(VaultError::IdentityMismatch)?;

    let identity = Digest32::new(plaintext.identity_id);
    let mut key_ids = HashSet::with_capacity(plaintext.keys.len());
    for secret in &plaintext.keys {
        let signing = SigningKey::from_bytes(secret.seed());
        let public = signing.verifying_key().to_bytes();
        let derived = key_id(identity, &public).into_bytes();
        if derived != secret.key_id || !key_ids.insert(derived) {
            return Err(VaultError::KeyMismatch);
        }
        match (secret.role, secret.delegation_event_id) {
            (KeyRole::Root, None) => {
                if derived != genesis_root_key_id.into_bytes() || public != genesis_root_public_key
                {
                    return Err(VaultError::KeyMismatch);
                }
            }
            (KeyRole::Device, Some(delegation_event_id)) => {
                let delegation = reconstructed_identity
                    .devices
                    .iter()
                    .find(|device| device.delegation_event_id.as_bytes() == &delegation_event_id)
                    .ok_or(VaultError::KeyMismatch)?;
                if delegation.key_id.as_bytes() != &derived || delegation.public_key != public {
                    return Err(VaultError::KeyMismatch);
                }
            }
            _ => return Err(VaultError::KeyMismatch),
        }
    }
    Ok(())
}

fn encode_plaintext_unchecked(plaintext: &Plaintext) -> Result<Vec<u8>> {
    let mut encoder = Encoder::new(Vec::new());
    encoder.map(4).map_err(|_| VaultError::Cryptography)?;
    encoder.u8(0).map_err(|_| VaultError::Cryptography)?;
    encode_version(&mut encoder, PLAINTEXT_VERSION[0])?;
    encoder.u8(1).map_err(|_| VaultError::Cryptography)?;
    encoder
        .bytes(&plaintext.identity_id)
        .map_err(|_| VaultError::Cryptography)?;
    encoder.u8(2).map_err(|_| VaultError::Cryptography)?;
    encoder
        .array(plaintext.keys.len() as u64)
        .map_err(|_| VaultError::Cryptography)?;
    for secret in &plaintext.keys {
        encoder.map(4).map_err(|_| VaultError::Cryptography)?;
        encoder.u8(0).map_err(|_| VaultError::Cryptography)?;
        encoder
            .bytes(&secret.key_id)
            .map_err(|_| VaultError::Cryptography)?;
        encoder.u8(1).map_err(|_| VaultError::Cryptography)?;
        encoder
            .u8(secret.role as u8)
            .map_err(|_| VaultError::Cryptography)?;
        encoder.u8(2).map_err(|_| VaultError::Cryptography)?;
        encoder
            .bytes(secret.seed.as_ref())
            .map_err(|_| VaultError::Cryptography)?;
        encoder.u8(3).map_err(|_| VaultError::Cryptography)?;
        if let Some(delegation) = secret.delegation_event_id {
            encoder
                .bytes(&delegation)
                .map_err(|_| VaultError::Cryptography)?;
        } else {
            encoder.null().map_err(|_| VaultError::Cryptography)?;
        }
    }
    encoder.u8(3).map_err(|_| VaultError::Cryptography)?;
    encoder
        .array(plaintext.continuity_events.len() as u64)
        .map_err(|_| VaultError::Cryptography)?;
    for event in &plaintext.continuity_events {
        encoder.bytes(event).map_err(|_| VaultError::Cryptography)?;
    }
    Ok(encoder.into_writer())
}

fn encode_container(kdf: KdfHeader, aead: AeadHeader, ciphertext: &[u8]) -> Result<Vec<u8>> {
    encode_named_container(kdf, aead, ciphertext, CONTAINER_VERSION[0])
}

fn encode_named_container(
    kdf: KdfHeader,
    aead: AeadHeader,
    ciphertext: &[u8],
    version_name: &str,
) -> Result<Vec<u8>> {
    let mut encoder = Encoder::new(Vec::with_capacity(ciphertext.len() + 96));
    encoder.map(4).map_err(|_| VaultError::Cryptography)?;
    encoder.u8(0).map_err(|_| VaultError::Cryptography)?;
    encode_version(&mut encoder, version_name)?;
    encoder.u8(1).map_err(|_| VaultError::Cryptography)?;
    encode_kdf_header(&mut encoder, kdf)?;
    encoder.u8(2).map_err(|_| VaultError::Cryptography)?;
    encode_aead_header(&mut encoder, aead)?;
    encoder.u8(3).map_err(|_| VaultError::Cryptography)?;
    encoder
        .bytes(ciphertext)
        .map_err(|_| VaultError::Cryptography)?;
    let bytes = encoder.into_writer();
    if bytes.len() > MAX_CONTAINER_BYTES {
        return Err(VaultError::ContainerBounds);
    }
    Ok(bytes)
}

fn encode_aad(kdf: KdfHeader, aead: AeadHeader) -> Result<Vec<u8>> {
    encode_named_aad(kdf, aead, CONTAINER_VERSION[0], AAD_DOMAIN)
}

fn encode_named_aad(
    kdf: KdfHeader,
    aead: AeadHeader,
    version_name: &str,
    domain: &[u8],
) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(96);
    bytes.extend_from_slice(domain);
    let mut encoder = Encoder::new(bytes);
    encoder.map(3).map_err(|_| VaultError::Cryptography)?;
    encoder.u8(0).map_err(|_| VaultError::Cryptography)?;
    encode_version(&mut encoder, version_name)?;
    encoder.u8(1).map_err(|_| VaultError::Cryptography)?;
    encode_kdf_header(&mut encoder, kdf)?;
    encoder.u8(2).map_err(|_| VaultError::Cryptography)?;
    encode_aead_header(&mut encoder, aead)?;
    Ok(encoder.into_writer())
}

fn encode_version(encoder: &mut Encoder<Vec<u8>>, name: &str) -> Result<()> {
    encoder.array(3).map_err(|_| VaultError::Cryptography)?;
    encoder.str(name).map_err(|_| VaultError::Cryptography)?;
    encoder
        .u8(VERSION_MAJOR)
        .map_err(|_| VaultError::Cryptography)?;
    encoder
        .u8(VERSION_MINOR)
        .map_err(|_| VaultError::Cryptography)?;
    Ok(())
}

fn encode_kdf_header(encoder: &mut Encoder<Vec<u8>>, header: KdfHeader) -> Result<()> {
    encoder.map(5).map_err(|_| VaultError::Cryptography)?;
    encoder.u8(0).map_err(|_| VaultError::Cryptography)?;
    encoder
        .u8(KDF_ALGORITHM_ARGON2ID)
        .map_err(|_| VaultError::Cryptography)?;
    encoder.u8(1).map_err(|_| VaultError::Cryptography)?;
    encoder
        .bytes(&header.salt)
        .map_err(|_| VaultError::Cryptography)?;
    encoder.u8(2).map_err(|_| VaultError::Cryptography)?;
    encoder
        .u32(header.params.memory_kib)
        .map_err(|_| VaultError::Cryptography)?;
    encoder.u8(3).map_err(|_| VaultError::Cryptography)?;
    encoder
        .u32(header.params.iterations)
        .map_err(|_| VaultError::Cryptography)?;
    encoder.u8(4).map_err(|_| VaultError::Cryptography)?;
    encoder
        .u32(header.params.parallelism)
        .map_err(|_| VaultError::Cryptography)?;
    Ok(())
}

fn encode_aead_header(encoder: &mut Encoder<Vec<u8>>, header: AeadHeader) -> Result<()> {
    encoder.map(2).map_err(|_| VaultError::Cryptography)?;
    encoder.u8(0).map_err(|_| VaultError::Cryptography)?;
    encoder
        .u8(AEAD_ALGORITHM_XCHACHA20POLY1305)
        .map_err(|_| VaultError::Cryptography)?;
    encoder.u8(1).map_err(|_| VaultError::Cryptography)?;
    encoder
        .bytes(&header.nonce)
        .map_err(|_| VaultError::Cryptography)?;
    Ok(())
}

fn parse_container(bytes: &[u8]) -> Result<ParsedContainer<'_>> {
    parse_named_container(bytes, CONTAINER_VERSION[0])
}

fn parse_named_container<'a>(bytes: &'a [u8], version_name: &str) -> Result<ParsedContainer<'a>> {
    if bytes.is_empty() || bytes.len() > MAX_CONTAINER_BYTES {
        return Err(VaultError::ContainerBounds);
    }
    let mut decoder = Decoder::new(bytes);
    expect_map(&mut decoder, 4, ParseTarget::Container)?;
    expect_u8(&mut decoder, 0, ParseTarget::Container)?;
    decode_version(&mut decoder, version_name, ParseTarget::Container)?;
    expect_u8(&mut decoder, 1, ParseTarget::Container)?;
    let kdf = decode_kdf_header(&mut decoder)?;
    expect_u8(&mut decoder, 2, ParseTarget::Container)?;
    let aead = decode_aead_header(&mut decoder)?;
    expect_u8(&mut decoder, 3, ParseTarget::Container)?;
    let ciphertext = decoder.bytes().map_err(|_| VaultError::InvalidContainer)?;
    if !(TAG_BYTES + 1..=MAX_CIPHERTEXT_BYTES).contains(&ciphertext.len())
        || decoder.position() != bytes.len()
    {
        return Err(VaultError::InvalidContainer);
    }
    let canonical = encode_named_container(kdf, aead, ciphertext, version_name)?;
    if canonical != bytes {
        return Err(VaultError::InvalidContainer);
    }
    Ok(ParsedContainer {
        kdf,
        aead,
        ciphertext,
    })
}

fn decode_kdf_header(decoder: &mut Decoder<'_>) -> Result<KdfHeader> {
    expect_map(decoder, 5, ParseTarget::Container)?;
    expect_u8(decoder, 0, ParseTarget::Container)?;
    if decoder.u8().map_err(|_| VaultError::InvalidContainer)? != KDF_ALGORITHM_ARGON2ID {
        return Err(VaultError::InvalidContainer);
    }
    expect_u8(decoder, 1, ParseTarget::Container)?;
    let salt = decode_fixed::<SALT_BYTES>(decoder, ParseTarget::Container)?;
    expect_u8(decoder, 2, ParseTarget::Container)?;
    let memory_kib = decoder.u32().map_err(|_| VaultError::InvalidContainer)?;
    expect_u8(decoder, 3, ParseTarget::Container)?;
    let iterations = decoder.u32().map_err(|_| VaultError::InvalidContainer)?;
    expect_u8(decoder, 4, ParseTarget::Container)?;
    let parallelism = decoder.u32().map_err(|_| VaultError::InvalidContainer)?;
    let params = KdfParams {
        memory_kib,
        iterations,
        parallelism,
    };
    if !params.is_accepted() {
        return Err(VaultError::KdfParametersRejected);
    }
    Ok(KdfHeader { salt, params })
}

fn decode_aead_header(decoder: &mut Decoder<'_>) -> Result<AeadHeader> {
    expect_map(decoder, 2, ParseTarget::Container)?;
    expect_u8(decoder, 0, ParseTarget::Container)?;
    if decoder.u8().map_err(|_| VaultError::InvalidContainer)? != AEAD_ALGORITHM_XCHACHA20POLY1305 {
        return Err(VaultError::InvalidContainer);
    }
    expect_u8(decoder, 1, ParseTarget::Container)?;
    let nonce = decode_fixed::<NONCE_BYTES>(decoder, ParseTarget::Container)?;
    Ok(AeadHeader { nonce })
}

fn decode_version(decoder: &mut Decoder<'_>, name: &str, target: ParseTarget) -> Result<()> {
    expect_array(decoder, 3, target)?;
    let actual = decoder.str().map_err(|_| target.invalid())?;
    if actual != name
        || decoder.u8().map_err(|_| target.invalid())? != VERSION_MAJOR
        || decoder.u8().map_err(|_| target.invalid())? != VERSION_MINOR
    {
        return Err(target.invalid());
    }
    Ok(())
}

fn decode_fixed<const N: usize>(decoder: &mut Decoder<'_>, target: ParseTarget) -> Result<[u8; N]> {
    let bytes = decoder.bytes().map_err(|_| target.invalid())?;
    bytes.try_into().map_err(|_| target.invalid())
}

fn expect_map(decoder: &mut Decoder<'_>, length: u64, target: ParseTarget) -> Result<()> {
    if decoder.map().map_err(|_| target.invalid())? != Some(length) {
        return Err(target.invalid());
    }
    Ok(())
}

fn expect_array(decoder: &mut Decoder<'_>, length: u64, target: ParseTarget) -> Result<()> {
    if decoder.array().map_err(|_| target.invalid())? != Some(length) {
        return Err(target.invalid());
    }
    Ok(())
}

fn expect_array_range(
    decoder: &mut Decoder<'_>,
    minimum: usize,
    maximum: usize,
    target: ParseTarget,
) -> Result<usize> {
    let length = decoder
        .array()
        .map_err(|_| target.invalid())?
        .ok_or_else(|| target.invalid())?;
    let length = usize::try_from(length).map_err(|_| target.invalid())?;
    if !(minimum..=maximum).contains(&length) {
        return Err(target.invalid());
    }
    Ok(length)
}

fn expect_u8(decoder: &mut Decoder<'_>, expected: u8, target: ParseTarget) -> Result<()> {
    if decoder.u8().map_err(|_| target.invalid())? != expected {
        return Err(target.invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ion_core::{
        Core00DelegationDraft, Core01Body, Core01Draft, Core01ReleaseArtifact,
        create_core_0_0_delegation, create_core_0_0_identity, sign_core_0_1_event,
    };

    const TEST_SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    const TEST_DEVICE_SEED: [u8; 32] = [
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e,
        0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8,
        0xa6, 0xfb,
    ];
    const GENESIS: &[u8] = include_bytes!(
        "../../../tests/fixtures/gate-1/materialization/ION-G1-FX-VALID-GENESIS-001/v2/event.cbor"
    );
    const DELEGATION: &[u8] = include_bytes!(
        "../../../tests/fixtures/gate-1/candidate-vectors/ION-G1-FX-VALID-DELEGATION-001.cbor"
    );

    fn sample_plaintext() -> Plaintext {
        let event_id = event_id_from_complete_bytes(GENESIS).expect("reviewed fixture has EventId");
        let identity = identity_id_from_genesis(event_id);
        let public = SigningKey::from_bytes(&TEST_SEED)
            .verifying_key()
            .to_bytes();
        let root_id = key_id(identity, &public).into_bytes();
        let delegation_id =
            event_id_from_complete_bytes(DELEGATION).expect("candidate delegation has EventId");
        let device_public = SigningKey::from_bytes(&TEST_DEVICE_SEED)
            .verifying_key()
            .to_bytes();
        let device_id = key_id(identity, &device_public).into_bytes();
        Plaintext::new(
            identity.into_bytes(),
            vec![
                KeySecret::new(root_id, KeyRole::Root, TEST_SEED, None),
                KeySecret::new(
                    device_id,
                    KeyRole::Device,
                    TEST_DEVICE_SEED,
                    Some(delegation_id.into_bytes()),
                ),
            ],
            vec![GENESIS.to_vec(), DELEGATION.to_vec()],
        )
        .expect("reviewed fixture and RFC test seed are coherent")
    }

    fn sample_device_only_plaintext() -> Plaintext {
        let event_id = event_id_from_complete_bytes(GENESIS).expect("reviewed fixture has EventId");
        let identity = identity_id_from_genesis(event_id);
        let delegation_id =
            event_id_from_complete_bytes(DELEGATION).expect("candidate delegation has EventId");
        let device_public = SigningKey::from_bytes(&TEST_DEVICE_SEED)
            .verifying_key()
            .to_bytes();
        let device_id = key_id(identity, &device_public).into_bytes();
        Plaintext::new(
            identity.into_bytes(),
            vec![KeySecret::new(
                device_id,
                KeyRole::Device,
                TEST_DEVICE_SEED,
                Some(delegation_id.into_bytes()),
            )],
            vec![GENESIS.to_vec(), DELEGATION.to_vec()],
        )
        .expect("exact delegation is sufficient for a device-only operational vault")
    }

    fn credential(bytes: &[u8]) -> Credential {
        Credential::new(bytes.to_vec()).expect("bounded test credential")
    }

    #[test]
    fn roundtrip_exact_plaintext() {
        let plaintext = sample_plaintext();
        let before = encode_plaintext(&plaintext).expect("encode");
        let container = seal(
            &plaintext,
            &credential(b"correct horse"),
            KdfParams::PROFILE_FLOOR,
        )
        .expect("seal");
        let opened = open(&container, &credential(b"correct horse")).expect("open");
        assert_eq!(encode_plaintext(&opened).expect("encode"), before);
    }

    #[test]
    fn device_only_vault_and_pending_device_roundtrip() {
        let credential = credential(b"device-local credential");
        let device_only = sample_device_only_plaintext();
        let container = seal(&device_only, &credential, KdfParams::PROFILE_FLOOR).expect("seal");
        let opened = open(&container, &credential).expect("open device-only vault");
        assert_eq!(opened.keys().len(), 1);
        assert_eq!(opened.keys()[0].role(), KeyRole::Device);

        let genesis_id = event_id_from_complete_bytes(GENESIS).expect("genesis EventId");
        let pending = PendingDeviceSecret::new(
            identity_id_from_genesis(genesis_id).into_bytes(),
            [21_u8; 32],
            [22_u8; 32],
            [23_u8; 32],
            vec![GENESIS.to_vec(), DELEGATION.to_vec()],
        )
        .expect("pending device");
        let pending_container =
            seal_pending_device(&pending, &credential, KdfParams::PROFILE_FLOOR)
                .expect("seal pending");
        let reopened = open_pending_device(&pending_container, &credential).expect("open pending");
        assert_eq!(reopened.device_seed(), &[21_u8; 32]);
        assert_eq!(reopened.request_nonce(), &[22_u8; 32]);
        assert_eq!(reopened.request_id(), &[23_u8; 32]);
    }

    #[test]
    fn device_only_vault_rejects_unproven_device_and_mismatched_root() {
        let genesis_id = event_id_from_complete_bytes(GENESIS).expect("genesis EventId");
        let identity = identity_id_from_genesis(genesis_id);
        let device_public = SigningKey::from_bytes(&TEST_DEVICE_SEED)
            .verifying_key()
            .to_bytes();
        let device_id = key_id(identity, &device_public).into_bytes();
        assert!(matches!(
            Plaintext::new(
                identity.into_bytes(),
                vec![KeySecret::new(
                    device_id,
                    KeyRole::Device,
                    TEST_DEVICE_SEED,
                    Some([24_u8; 32]),
                )],
                vec![GENESIS.to_vec()],
            ),
            Err(VaultError::KeyMismatch)
        ));

        let wrong_root_seed = [25_u8; 32];
        let wrong_root_id = key_id(
            identity,
            &SigningKey::from_bytes(&wrong_root_seed)
                .verifying_key()
                .to_bytes(),
        )
        .into_bytes();
        let delegation_id = event_id_from_complete_bytes(DELEGATION).expect("delegation EventId");
        assert!(matches!(
            Plaintext::new(
                identity.into_bytes(),
                vec![
                    KeySecret::new(wrong_root_id, KeyRole::Root, wrong_root_seed, None),
                    KeySecret::new(
                        device_id,
                        KeyRole::Device,
                        TEST_DEVICE_SEED,
                        Some(delegation_id.into_bytes()),
                    ),
                ],
                vec![GENESIS.to_vec(), DELEGATION.to_vec()],
            ),
            Err(VaultError::KeyMismatch)
        ));
    }

    #[test]
    fn device_vault_accepts_delegation_after_supported_root_event() {
        let root_seed = [26_u8; 32];
        let root = SigningKey::from_bytes(&root_seed);
        let genesis = create_core_0_0_identity(&root_seed, &[27_u8; 32]).expect("genesis");
        let identity = identity_id_from_genesis(genesis.event_id);
        let root_key_id = key_id(identity, &root.verifying_key().to_bytes());
        let release = sign_core_0_1_event(
            &Core01Draft {
                issuer_identity: identity,
                signing_key_ref: root_key_id,
                signer_sequence: 1,
                signer_previous: Some(genesis.event_id),
                authored_at_ms: 28,
                capability_proofs: Vec::new(),
                body: Core01Body::SoftwareRelease {
                    project_id: "ion-vault-test".to_owned(),
                    release_label: "0.1.0-test".to_owned(),
                    source_tree_digest: Digest32::new([29_u8; 32]),
                    artifacts: vec![Core01ReleaseArtifact {
                        artifact_name: "ion-vault-test.bin".to_owned(),
                        target_id: "test-target".to_owned(),
                        byte_length: 1,
                        sha256: Digest32::new([30_u8; 32]),
                    }],
                    previous_release: None,
                    advisory_ids: Vec::new(),
                },
            },
            &root_seed,
        )
        .expect("root release");
        let device_seed = [31_u8; 32];
        let device_public_key = SigningKey::from_bytes(&device_seed)
            .verifying_key()
            .to_bytes();
        let delegation = create_core_0_0_delegation(
            &Core00DelegationDraft {
                issuer_identity: identity,
                root_key_ref: root_key_id,
                signer_sequence: 2,
                signer_previous: release.event_id,
                authored_at_ms: 32,
                device_public_key,
                permitted_event_kinds: vec!["profile.update".to_owned()],
                scope: None,
                expires_at_ms: None,
            },
            &root_seed,
        )
        .expect("delegation after release");
        let device_key_id = key_id(identity, &device_public_key);
        let plaintext = Plaintext::new(
            identity.into_bytes(),
            vec![KeySecret::new(
                device_key_id.into_bytes(),
                KeyRole::Device,
                device_seed,
                Some(delegation.event_id.into_bytes()),
            )],
            vec![genesis.bytes, release.bytes, delegation.bytes],
        )
        .expect("full Core continuity proves the later direct delegation");
        assert_eq!(plaintext.keys().len(), 1);
        assert_eq!(plaintext.keys()[0].role(), KeyRole::Device);
    }

    #[test]
    fn wrong_credential_has_one_authentication_error() {
        let container = seal(
            &sample_plaintext(),
            &credential(b"credential one"),
            KdfParams::PROFILE_FLOOR,
        )
        .expect("seal");
        assert!(matches!(
            open(&container, &credential(b"credential two")),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn ciphertext_tamper_has_one_authentication_error() {
        let credential = credential(b"credential");
        let mut container =
            seal(&sample_plaintext(), &credential, KdfParams::PROFILE_FLOOR).expect("seal");
        *container.last_mut().expect("ciphertext") ^= 0x01;
        assert!(matches!(
            open(&container, &credential),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn credential_and_event_bounds_reject_before_crypto() {
        assert!(matches!(
            Credential::new(vec![0_u8; MAX_CREDENTIAL_BYTES + 1]),
            Err(VaultError::CredentialBounds)
        ));
        let identity = [7_u8; 32];
        let secret = KeySecret::new([8_u8; 32], KeyRole::Root, [9_u8; 32], None);
        assert!(matches!(
            Plaintext::new(
                identity,
                vec![secret],
                vec![vec![0_u8; MAX_EVENT_BYTES + 1]]
            ),
            Err(VaultError::InvalidPlaintext)
        ));
    }

    #[test]
    fn rewrap_preserves_plaintext_and_retires_old_credential() {
        let original = sample_plaintext();
        let expected = encode_plaintext(&original).expect("encode");
        let old = credential(b"old credential");
        let new = credential(b"new credential");
        let container = seal(&original, &old, KdfParams::PROFILE_FLOOR).expect("seal");
        let changed =
            change_credential(&container, &old, &new, KdfParams::PROFILE_FLOOR).expect("rewrap");
        assert!(matches!(
            open(&changed, &old),
            Err(VaultError::AuthenticationFailed)
        ));
        let opened = open(&changed, &new).expect("new credential opens");
        assert_eq!(encode_plaintext(&opened).expect("encode"), expected);
        assert_ne!(container, changed);
    }
}
