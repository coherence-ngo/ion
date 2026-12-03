#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ion_client_engine::{
    DevicePairingResponseMetadata, MAX_PAIRING_CAPSULE_JSON_BYTES,
    decode_device_pairing_response_capsule, decode_public_continuity_capsule,
    encode_device_pairing_response_capsule, encode_public_continuity_capsule,
    enforce_android_initial_continuity_bounds, parse_device_pairing_response,
};
use ion_core::{
    Core00DelegationDraft, Core00PreparedDelegation, Core00SignedEvent, Core01BlobEvidence,
    Core01Body, Core01Draft, Core01Evidence, Core01Reconstruction, Core01SignedEvent,
    Core01SubjectStatus, Digest32, core_0_1_record_key, create_core_0_0_delegation,
    create_core_0_0_identity, event_id_from_complete_bytes, identity_id_from_genesis, key_id,
    prepare_core_0_0_delegation, reconstruct_core_0_1, sign_core_0_1_event,
    sign_prepared_core_0_0_delegation,
};
use ion_vault::{
    Credential, KdfParams, KeyRole, KeySecret, MAX_CONTAINER_BYTES, MAX_CREDENTIAL_BYTES,
    MAX_EVENTS, PendingDeviceSecret, Plaintext, create_or_replace,
    create_or_replace_pending_device, open as open_vault, open_file, open_pending_device_file,
    read_bounded, write_atomic,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[cfg(unix)]
use rustix::fs::{Mode, OFlags, open as open_unix, openat};

const MAX_IMAGE_BYTES: usize = 10 * 1024 * 1024;
const HIGH_IMPACT_CONFIRMATION: &str = "delegate-device";
const CONFLICT_CONFIRMATION: &str = "revoke-and-replace-device";
const PAIRING_REQUEST_SCHEMA: &str = "ion-client-device-pairing-request/1";
const PAIRING_REVIEW_SCHEMA: &str = "ion-client-device-pairing-review/1";
const PAIRING_RESPONSE_SCHEMA: &str = "ion-client-device-pairing-response/2";
const PAIRING_REQUEST_SIGNATURE_DOMAIN: &[u8] = b"ion:device-pairing-request:v0.1\0";
const PAIRING_REQUEST_ID_DOMAIN: &[u8] = b"ion:device-pairing-request:id:v0.1\0";
const MAX_PAIRING_JSON_BYTES: usize = 65_536;
const DEVICE_PERMITTED_KINDS: [&str; 5] = [
    "content.image.manifest",
    "content.retract",
    "content.supersede",
    "content.text.publish",
    "profile.update",
];

struct PairingRequest {
    identity_id: Digest32,
    device_public_key: [u8; 32],
    device_key_id: Digest32,
    request_id: Digest32,
    permitted_event_kinds: Vec<String>,
}

struct PairingAuthority<'a> {
    identity_id: Digest32,
    root_key_id: Digest32,
    root_public_key: [u8; 32],
    root_seed: &'a [u8; 32],
    root_head: Digest32,
    next_sequence: u64,
}

/// Cooperative same-vault serialization for high-impact pairing approval.
/// The final byte comparison below also detects a non-locking writer that
/// changed the vault before replacement. A copied stale vault at another path
/// remains an explicit residual risk.
struct PairingVaultLock {
    path: PathBuf,
    file: Option<fs::File>,
}

impl PairingVaultLock {
    fn acquire(vault: &Path) -> Result<Self, String> {
        let file_name = vault
            .file_name()
            .ok_or_else(|| "pairing vault path has no file name".to_owned())?;
        let mut lock_name = file_name.to_os_string();
        lock_name.push(".pairing.lock");
        let path = vault.with_file_name(lock_name);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                format!(
                    "pairing approval lock already exists at {}; another approval may be active, or a crashed process left a stale lock that must be checked before removal",
                    path.display()
                )
            } else {
                format!("cannot create pairing approval lock: {error}")
            }
        })?;
        if let Err(error) = (|| -> std::io::Result<()> {
            writeln!(file, "pid={}", std::process::id())?;
            file.sync_all()
        })() {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(format!("cannot persist pairing approval lock: {error}"));
        }
        Ok(Self {
            path,
            file: Some(file),
        })
    }
}

impl Drop for PairingVaultLock {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(&self.path);
    }
}

struct PublicEvent {
    kind: String,
    event_id: Digest32,
    predecessor: Option<Digest32>,
    bytes: Vec<u8>,
}

struct DeviceContext<'a> {
    identity_id: Digest32,
    device_key_id: Digest32,
    delegation_event_id: Digest32,
    seed: &'a [u8; 32],
    authored_at_ms: u64,
}

struct BlobMaterial {
    digest: Digest32,
    bytes: Vec<u8>,
    media_type: String,
    pixel_width: u16,
    pixel_height: u16,
}

fn main() -> ExitCode {
    match run() {
        Ok(message) => {
            eprintln!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("ion-client: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<&'static str, String> {
    let mut args = env::args_os();
    let _program = args.next();
    let command = args.next().ok_or_else(usage)?;
    let options = parse_options(args.collect())?;
    match command.to_string_lossy().as_ref() {
        "create" => create_identity(&options),
        "recover" => recover_identity(&options),
        "author-profile" => author_profile(&options),
        "resolve-device-conflict" => resolve_device_conflict(&options),
        "export-pairing-continuity-capsule" => export_pairing_continuity_capsule(&options),
        "begin-device-pairing" => begin_device_pairing(&options),
        "review-device-pairing" => review_device_pairing(&options),
        "approve-device-pairing" => approve_device_pairing(&options),
        "pack-pairing-response-capsule" => pack_pairing_response_capsule(&options),
        "complete-device-pairing" => complete_device_pairing(&options),
        "list-devices" => list_devices(&options),
        _ => Err(usage()),
    }
}

fn create_identity(options: &[(String, OsString)]) -> Result<&'static str, String> {
    ensure_options(
        options,
        &[
            "--output",
            "--credential-file",
            "--display-name",
            "--biography",
            "--text",
            "--image",
            "--image-media-type",
            "--image-width",
            "--image-height",
            "--image-alt",
            "--confirm-high-impact",
        ],
    )?;
    let output = required_path(options, "--output")?;
    let credential_path = required_path(options, "--credential-file")?;
    let display_name = required_text(options, "--display-name")?;
    let public_text = required_text(options, "--text")?;
    if required_text(options, "--confirm-high-impact")? != HIGH_IMPACT_CONFIRMATION {
        return Err(format!(
            "creating a device delegation is a high-impact action; pass --confirm-high-impact {HIGH_IMPACT_CONFIRMATION} after reviewing the output fields"
        ));
    }
    if output.exists() {
        return Err("output directory already exists; refusing to merge identity state".to_owned());
    }
    let image_options = [
        "--image-media-type",
        "--image-width",
        "--image-height",
        "--image-alt",
    ];
    if optional_path(options, "--image").is_none()
        && image_options
            .iter()
            .any(|name| options.iter().any(|(key, _)| key == name))
    {
        return Err("image metadata requires --image".to_owned());
    }
    fs::create_dir_all(output.join("events")).map_err(|error| error.to_string())?;
    fs::create_dir_all(output.join("blobs")).map_err(|error| error.to_string())?;

    let credential = read_credential(&credential_path)?;
    let mut root_seed = Zeroizing::new([0_u8; 32]);
    let mut device_seed = Zeroizing::new([0_u8; 32]);
    let mut genesis_nonce = [0_u8; 32];
    let mut record_nonce = [0_u8; 32];
    getrandom::fill(root_seed.as_mut()).map_err(|_| "root randomness failed".to_owned())?;
    getrandom::fill(device_seed.as_mut()).map_err(|_| "device randomness failed".to_owned())?;
    getrandom::fill(&mut genesis_nonce)
        .map_err(|_| "genesis nonce randomness failed".to_owned())?;
    getrandom::fill(&mut record_nonce).map_err(|_| "record nonce randomness failed".to_owned())?;

    let genesis =
        create_core_0_0_identity(&root_seed, &genesis_nonce).map_err(|error| error.to_string())?;
    let identity_id = identity_id_from_genesis(genesis.event_id);
    let root_key_id = key_id(
        identity_id,
        &SigningKey::from_bytes(&root_seed)
            .verifying_key()
            .to_bytes(),
    );
    let device_public_key = SigningKey::from_bytes(&device_seed)
        .verifying_key()
        .to_bytes();
    let device_key_id = key_id(identity_id, &device_public_key);
    let authored_at_ms = authored_now()?;
    let delegation = create_core_0_0_delegation(
        &Core00DelegationDraft {
            issuer_identity: identity_id,
            root_key_ref: root_key_id,
            signer_sequence: 1,
            signer_previous: genesis.event_id,
            authored_at_ms,
            device_public_key,
            permitted_event_kinds: vec![
                "content.image.manifest".to_owned(),
                "content.retract".to_owned(),
                "content.supersede".to_owned(),
                "content.text.publish".to_owned(),
                "profile.update".to_owned(),
            ],
            scope: None,
            expires_at_ms: None,
        },
        &root_seed,
    )
    .map_err(|error| error.to_string())?;
    let genesis_event_id = genesis.event_id;
    let delegation_event_id = delegation.event_id;

    let mut events = vec![
        foundation_event("identity.genesis", genesis, None),
        foundation_event("key.delegate", delegation, Some(genesis_event_id)),
    ];
    let mut device_sequence = 0_u64;
    let mut device_previous = None;
    let mut image_reference = None;
    let mut blob_material = None;
    let device = DeviceContext {
        identity_id,
        device_key_id,
        delegation_event_id,
        seed: &device_seed,
        authored_at_ms,
    };
    if let Some(image_path) = optional_path(options, "--image") {
        let media_type = required_text(options, "--image-media-type")?;
        let width = required_u16(options, "--image-width")?;
        let height = required_u16(options, "--image-height")?;
        let image_bytes = read_bounded(&image_path, MAX_IMAGE_BYTES)
            .map_err(|error| format!("image: {error}"))?;
        if image_bytes.is_empty() {
            return Err("image must contain 1..=10485760 bytes".to_owned());
        }
        if media_type != "image/png" || png_dimensions(&image_bytes) != Some((width, height)) {
            return Err(
                "this client slice admits only PNG bytes whose IHDR dimensions exactly match --image-width/--image-height"
                    .to_owned(),
            );
        }
        let blob_digest = sha256(&image_bytes);
        let signed = device_event(
            &device,
            device_sequence,
            device_previous,
            Core01Body::ContentImageManifest {
                blob_digest,
                blob_length: image_bytes.len() as u64,
                media_type: media_type.clone(),
                pixel_width: width,
                pixel_height: height,
                alt_text: optional_text(options, "--image-alt").unwrap_or_default(),
            },
        )?;
        device_sequence += 1;
        device_previous = Some(signed.event_id);
        image_reference = Some(signed.event_id);
        blob_material = Some((blob_digest, image_bytes, media_type, width, height));
        events.push(signed_event("content.image.manifest", signed, None));
    }

    let profile = device_event(
        &device,
        device_sequence,
        device_previous,
        Core01Body::ProfileUpdate {
            expected_previous: None,
            display_name: Some(display_name),
            biography: optional_text(options, "--biography"),
            avatar_manifest: image_reference,
        },
    )?;
    device_sequence += 1;
    device_previous = Some(profile.event_id);
    events.push(signed_event("profile.update", profile, None));

    let text = device_event(
        &device,
        device_sequence,
        device_previous,
        Core01Body::ContentTextPublish {
            record_nonce,
            text: public_text,
            image_manifests: image_reference.into_iter().collect(),
        },
    )?;
    events.push(signed_event("content.text.publish", text, None));
    repair_predecessors(&mut events);

    let continuity_events: Vec<_> = events.iter().map(|event| event.bytes.clone()).collect();
    let plaintext = Plaintext::new(
        identity_id.into_bytes(),
        vec![
            KeySecret::new(root_key_id.into_bytes(), KeyRole::Root, *root_seed, None),
            KeySecret::new(
                device_key_id.into_bytes(),
                KeyRole::Device,
                *device_seed,
                Some(delegation_event_id.into_bytes()),
            ),
        ],
        continuity_events,
    )
    .map_err(|error| error.to_string())?;
    create_or_replace(
        &output.join("identity.ionvault"),
        &plaintext,
        &credential,
        KdfParams::PROFILE_FLOOR,
    )
    .map_err(|error| error.to_string())?;

    persist_public_state(&output, identity_id, &events, blob_material.as_ref())?;
    let record_key = core_0_1_record_key(identity_id, &record_nonce);
    let manifest = json!({
        "schema_version": "ion-client-kit/1",
        "status": "proposed-unratified",
        "identity_id": identity_id,
        "record_key": record_key,
        "vault": "identity.ionvault",
        "events": events.iter().map(|event| json!({
            "kind": event.kind,
            "event_id": event.event_id,
            "path": format!("events/{}.cbor", event.event_id),
            "predecessor_event_id": event.predecessor,
        })).collect::<Vec<_>>(),
        "blobs": blob_material.as_ref().map(|(digest, bytes, media_type, width, height)| json!({
            "digest": digest,
            "path": format!("blobs/{digest}"),
            "byte_length": bytes.len(),
            "media_type": media_type,
            "pixel_width": width,
            "pixel_height": height,
        })).into_iter().collect::<Vec<_>>(),
        "warning": "Public events are durable and correlatable. Retraction is not erasure. Protect the vault and credential separately."
    });
    write_json(&output.join("manifest.json"), &manifest)?;
    Ok("created a portable Ion identity kit with encrypted custody and reconstructed public state")
}

fn recover_identity(options: &[(String, OsString)]) -> Result<&'static str, String> {
    ensure_options(
        options,
        &[
            "--vault",
            "--credential-file",
            "--output",
            "--event-directory",
            "--blob-directory",
        ],
    )?;
    let vault_path = required_path(options, "--vault")?;
    let output = required_path(options, "--output")?;
    let credential = read_credential(&required_path(options, "--credential-file")?)?;
    let plaintext = open_file(&vault_path, &credential).map_err(|error| error.to_string())?;
    let identity_id = Digest32::new(*plaintext.identity_id());
    let events = merge_continuity_events(
        plaintext.continuity_events(),
        optional_path(options, "--event-directory").as_deref(),
    )?;
    let initial_state = reconstruct_events(&events, &[])?;
    let blobs = load_blobs(
        &initial_state,
        identity_id,
        optional_path(options, "--blob-directory").as_deref(),
    )?;
    let state = reconstruct_events(&events, &blobs)?;
    let identity = state
        .identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .ok_or_else(|| "recovered state does not contain the vault identity".to_owned())?;
    let conflicting_heads: Vec<_> = identity
        .devices
        .iter()
        .filter(|device| device.observed_head_event_ids.len() > 1)
        .map(|device| {
            json!({
                "delegation_event_id": device.delegation_event_id,
                "device_key_id": device.key_id,
                "observed_head_event_ids": device.observed_head_event_ids,
            })
        })
        .collect();
    let recovered_plaintext = Plaintext::new(
        *plaintext.identity_id(),
        clone_keys(plaintext.keys()),
        events.clone(),
    )
    .map_err(|error| error.to_string())?;
    persist_kit(
        &output,
        identity_id,
        &events,
        &state,
        &blobs,
        Some((&recovered_plaintext, &credential)),
        "recovered-proposed-unratified",
        "Recovered public events can be republished exactly. Conflicting signer heads remain visible until an explicit root checkpoint resolves device authority.",
    )?;
    write_json(
        &output.join("recovery.json"),
        &json!({
            "schema_version": "ion-client-recovery/1",
            "identity_id": identity_id,
            "event_count": events.len(),
            "source": "authenticated portable vault plus optional self-verifying exact events; no provider row, domain, directory, or cache used",
            "conflicting_devices": conflicting_heads,
            "blob_limitation": "vault carries continuity events, not blob bytes; availability requires separately held content-addressed bytes"
        }),
    )?;
    Ok("recovered Ion identity and public state from user-held recovery material")
}

fn clone_keys(keys: &[KeySecret]) -> Vec<KeySecret> {
    keys.iter()
        .map(|secret| {
            KeySecret::new(
                *secret.key_id(),
                secret.role(),
                *secret.seed(),
                secret.delegation_event_id().copied(),
            )
        })
        .collect()
}

fn merge_continuity_events(
    existing: &[Vec<u8>],
    event_directory: Option<&Path>,
) -> Result<Vec<Vec<u8>>, String> {
    let mut by_id = BTreeMap::new();
    let mut ordered = Vec::new();
    for bytes in existing {
        let event_id = event_id_from_complete_bytes(bytes)
            .ok_or_else(|| "vault continuity contains an invalid event".to_owned())?;
        by_id.insert(event_id, bytes.clone());
        ordered.push(event_id);
    }
    if let Some(directory) = event_directory {
        let mut paths = Vec::new();
        for entry in fs::read_dir(directory).map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            let file_type = entry.file_type().map_err(|error| error.to_string())?;
            if !file_type.is_file()
                || entry.path().extension().and_then(|value| value.to_str()) != Some("cbor")
            {
                return Err("event directory must contain regular .cbor files only".to_owned());
            }
            paths.push(entry.path());
        }
        paths.sort();
        for path in paths {
            let bytes = read_bounded(&path, 65_536).map_err(|error| error.to_string())?;
            let event_id = event_id_from_complete_bytes(&bytes)
                .ok_or_else(|| format!("invalid continuity event: {}", path.display()))?;
            let expected_name = format!("{event_id}.cbor");
            if path.file_name().and_then(|value| value.to_str()) != Some(expected_name.as_str()) {
                return Err(format!(
                    "continuity filename does not match EventId: {}",
                    path.display()
                ));
            }
            if let Some(previous) = by_id.get(&event_id) {
                if previous != &bytes {
                    return Err(format!("continuity EventId collision: {event_id}"));
                }
                continue;
            }
            if by_id.len() >= MAX_EVENTS {
                return Err(format!(
                    "continuity exceeds the {MAX_EVENTS}-event vault bound"
                ));
            }
            by_id.insert(event_id, bytes);
            ordered.push(event_id);
        }
    }
    ordered
        .into_iter()
        .map(|event_id| {
            by_id
                .remove(&event_id)
                .ok_or_else(|| "continuity inventory changed during merge".to_owned())
        })
        .collect()
}

fn reconstruct_events(
    events: &[Vec<u8>],
    blobs: &[BlobMaterial],
) -> Result<Core01Reconstruction, String> {
    let labels: Vec<_> = events
        .iter()
        .enumerate()
        .map(|(index, _)| format!("client-{index}"))
        .collect();
    let evidence: Vec<_> = events
        .iter()
        .zip(&labels)
        .map(|(bytes, label)| Core01Evidence { label, bytes })
        .collect();
    let blob_evidence: Vec<_> = blobs
        .iter()
        .map(|blob| Core01BlobEvidence {
            claimed_digest: blob.digest,
            bytes: &blob.bytes,
            media_type: &blob.media_type,
            pixel_width: blob.pixel_width,
            pixel_height: blob.pixel_height,
        })
        .collect();
    reconstruct_core_0_1(&evidence, &blob_evidence, &[]).map_err(|error| error.to_string())
}

fn load_blobs(
    state: &Core01Reconstruction,
    identity_id: Digest32,
    blob_directory: Option<&Path>,
) -> Result<Vec<BlobMaterial>, String> {
    let mut recovered = Vec::new();
    let Some(directory) = blob_directory else {
        return Ok(recovered);
    };
    let identity = state
        .identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .ok_or_else(|| "state does not contain the requested identity".to_owned())?;
    for image in &identity.images {
        let path = directory.join(image.blob_digest.to_string());
        if !path.try_exists().map_err(|error| error.to_string())? {
            continue;
        }
        let metadata = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(format!(
                "recovery blob is not a regular file: {}",
                path.display()
            ));
        }
        let bytes = read_bounded(&path, MAX_IMAGE_BYTES).map_err(|error| error.to_string())?;
        if sha256(&bytes) != image.blob_digest || bytes.len() as u64 != image.blob_length {
            return Err(format!(
                "recovery blob {} fails digest or length",
                image.blob_digest
            ));
        }
        recovered.push(BlobMaterial {
            digest: image.blob_digest,
            bytes,
            media_type: image.media_type.clone(),
            pixel_width: image.pixel_width,
            pixel_height: image.pixel_height,
        });
    }
    Ok(recovered)
}

fn public_events_from_state(
    events: &[Vec<u8>],
    state: &Core01Reconstruction,
    identity_id: Digest32,
) -> Result<Vec<PublicEvent>, String> {
    state
        .identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .ok_or_else(|| "state does not contain the requested identity".to_owned())?;
    events
        .iter()
        .map(|bytes| {
            let event_id = event_id_from_complete_bytes(bytes)
                .ok_or_else(|| "continuity contains an invalid event".to_owned())?;
            let result = state
                .event_results
                .iter()
                .find(|result| result.event_id == Some(event_id))
                .filter(|result| result.identity_id == Some(identity_id))
                .ok_or_else(|| format!("event {event_id} does not reconstruct for the identity"))?;
            let kind = result
                .kind
                .clone()
                .ok_or_else(|| format!("event {event_id} has no reconstructed kind"))?;
            // The transport predecessor is the predecessor committed inside the
            // signed signer chain. Capability proof events are authority evidence,
            // not an alternate transport edge.
            let predecessor = result.signer_previous;
            Ok(PublicEvent {
                kind,
                event_id,
                predecessor,
                bytes: bytes.clone(),
            })
        })
        .collect()
}

fn path_lexically_exists(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("cannot inspect {}: {error}", path.display())),
    }
}

fn pairing_staging_path(output: &Path) -> Result<PathBuf, String> {
    let parent = output
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file_name = output
        .file_name()
        .ok_or_else(|| "pairing response output has no directory name".to_owned())?;
    for _ in 0..8 {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random)
            .map_err(|_| "pairing response staging randomness failed".to_owned())?;
        let mut staging_name = file_name.to_os_string();
        staging_name.push(format!(".ion-pairing-stage-{}", hex::encode(random)));
        let candidate = parent.join(staging_name);
        if !path_lexically_exists(&candidate)? {
            return Ok(candidate);
        }
    }
    Err("could not allocate a unique pairing response staging directory".to_owned())
}

fn discard_pairing_stage(path: &Path) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        let _ = fs::remove_dir_all(path);
    } else {
        let _ = fs::remove_file(path);
    }
}

fn publish_pairing_stage(staging: &Path, output: &Path) -> Result<(), String> {
    match path_lexically_exists(output) {
        Ok(false) => {}
        Ok(true) => {
            return Err(format!(
                "A's private vault was advanced, but the response destination appeared before publication; the complete vault-free response remains at {}",
                staging.display()
            ));
        }
        Err(error) => {
            return Err(format!(
                "A's private vault was advanced, but the response destination could not be inspected ({error}); the complete vault-free response remains at {}",
                staging.display()
            ));
        }
    }
    fs::rename(staging, output).map_err(|error| {
        format!(
            "A's private vault was advanced, but response publication failed ({error}); the complete vault-free response remains at {}",
            staging.display()
        )
    })?;
    #[cfg(unix)]
    {
        let parent = output
            .parent()
            .filter(|value| !value.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| {
                format!("response published but parent directory sync failed: {error}")
            })?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn persist_kit(
    output: &Path,
    identity_id: Digest32,
    events: &[Vec<u8>],
    state: &Core01Reconstruction,
    blobs: &[BlobMaterial],
    vault: Option<(&Plaintext, &Credential)>,
    status: &str,
    warning: &str,
) -> Result<(), String> {
    if output.exists() {
        return Err("output directory already exists; refusing to merge identity state".to_owned());
    }
    fs::create_dir_all(output.join("events")).map_err(|error| error.to_string())?;
    fs::create_dir_all(output.join("blobs")).map_err(|error| error.to_string())?;
    let public_events = public_events_from_state(events, state, identity_id)?;
    for event in &public_events {
        write_atomic(
            &output
                .join("events")
                .join(format!("{}.cbor", event.event_id)),
            &event.bytes,
        )
        .map_err(|error| error.to_string())?;
    }
    for blob in blobs {
        write_atomic(
            &output.join("blobs").join(blob.digest.to_string()),
            &blob.bytes,
        )
        .map_err(|error| error.to_string())?;
    }
    if let Some((plaintext, credential)) = vault {
        create_or_replace(
            &output.join("identity.ionvault"),
            plaintext,
            credential,
            KdfParams::PROFILE_FLOOR,
        )
        .map_err(|error| error.to_string())?;
    }
    write_json(
        &output.join("state.json"),
        &serde_json::to_value(state).map_err(|error| error.to_string())?,
    )?;
    write_json(
        &output.join("manifest.json"),
        &json!({
            "schema_version": "ion-client-kit/1",
            "status": status,
            "identity_id": identity_id,
            "vault": vault.map(|_| "identity.ionvault"),
            "events": public_events.iter().map(|event| json!({
                "kind": event.kind,
                "event_id": event.event_id,
                "path": format!("events/{}.cbor", event.event_id),
                "predecessor_event_id": event.predecessor,
            })).collect::<Vec<_>>(),
            "blobs": blobs.iter().map(|blob| json!({
                "digest": blob.digest,
                "path": format!("blobs/{}", blob.digest),
                "byte_length": blob.bytes.len(),
                "media_type": blob.media_type,
                "pixel_width": blob.pixel_width,
                "pixel_height": blob.pixel_height,
            })).collect::<Vec<_>>(),
            "warning": warning,
        }),
    )
}

fn export_pairing_continuity_capsule(
    options: &[(String, OsString)],
) -> Result<&'static str, String> {
    ensure_options(options, &["--identity-id", "--event-directory", "--output"])?;
    let identity_id = parse_digest(&required_text(options, "--identity-id")?)?;
    let event_directory = required_path(options, "--event-directory")?;
    let canonical_event_directory = fs::canonicalize(&event_directory)
        .map_err(|error| format!("cannot resolve event directory: {error}"))?;
    let output = prepare_capsule_destination(&required_path(options, "--output")?)?;
    if output.path.starts_with(&canonical_event_directory) {
        return Err("capsule output must remain outside its event input directory".to_owned());
    }
    let events = merge_continuity_events(&[], Some(&canonical_event_directory))?;
    let expected_events = capsule_event_map(&events)?;
    let capsule = encode_public_continuity_capsule(identity_id, &events)
        .map_err(|error| format!("cannot encode public continuity capsule: {error}"))?;
    let verified = decode_public_continuity_capsule(&capsule)
        .map_err(|error| format!("cannot self-verify public continuity capsule: {error}"))?;
    enforce_android_initial_continuity_bounds(&verified)
        .map_err(|error| format!("public continuity exceeds Android v0 bounds: {error}"))?;
    if verified.identity_id() != identity_id
        || capsule_event_map(verified.event_bytes())? != expected_events
    {
        return Err("public continuity capsule semantic self-check failed".to_owned());
    }
    let stored = write_create_only(&output, &capsule)?;
    let stored_verified = decode_public_continuity_capsule(&stored)
        .map_err(|error| format!("persisted public continuity capsule is uncertain: {error}"))?;
    enforce_android_initial_continuity_bounds(&stored_verified).map_err(|error| {
        format!("persisted public continuity exceeds Android v0 bounds: {error}")
    })?;
    if stored_verified.identity_id() != identity_id
        || capsule_event_map(stored_verified.event_bytes())? != expected_events
    {
        return Err("persisted public continuity capsule semantic state is uncertain".to_owned());
    }
    Ok(
        "exported and reread a self-verified public continuity capsule within Android v0 bounds; it contains no authority or secret",
    )
}

fn begin_device_pairing(options: &[(String, OsString)]) -> Result<&'static str, String> {
    ensure_options(
        options,
        &[
            "--identity-id",
            "--event-directory",
            "--credential-file",
            "--output",
        ],
    )?;
    let output = required_path(options, "--output")?;
    if output.exists() {
        return Err(
            "output directory already exists; refusing to replace pairing state".to_owned(),
        );
    }
    let identity_id = parse_digest(&required_text(options, "--identity-id")?)?;
    let events = merge_continuity_events(
        &[],
        Some(required_path(options, "--event-directory")?.as_path()),
    )?;
    let state = reconstruct_events(&events, &[])?;
    let identity = state
        .identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .ok_or_else(|| "public evidence does not reconstruct the requested identity".to_owned())?;
    if identity.status != Core01SubjectStatus::Settled {
        return Err("pairing requires settled public identity evidence".to_owned());
    }

    let credential = read_credential(&required_path(options, "--credential-file")?)?;
    let mut device_seed = Zeroizing::new([0_u8; 32]);
    let mut request_nonce = [0_u8; 32];
    getrandom::fill(device_seed.as_mut())
        .map_err(|_| "device pairing randomness failed".to_owned())?;
    getrandom::fill(&mut request_nonce)
        .map_err(|_| "device pairing nonce randomness failed".to_owned())?;
    let signing_key = SigningKey::from_bytes(&device_seed);
    let device_public_key = signing_key.verifying_key().to_bytes();
    let device_key_id = key_id(identity_id, &device_public_key);
    if identity
        .devices
        .iter()
        .any(|device| device.key_id == device_key_id)
    {
        return Err("new device key unexpectedly already exists in public evidence".to_owned());
    }
    let body = json!({
        "device_key_id": device_key_id.to_string(),
        "device_public_key_hex": hex::encode(device_public_key),
        "expires_at_ms": Value::Null,
        "identity_id": identity_id.to_string(),
        "permitted_event_kinds": DEVICE_PERMITTED_KINDS,
        "request_nonce_hex": hex::encode(request_nonce),
        "scope": Value::Null,
    });
    let body_bytes = serde_json::to_vec(&body).map_err(|error| error.to_string())?;
    let mut signed_payload =
        Vec::with_capacity(PAIRING_REQUEST_SIGNATURE_DOMAIN.len() + body_bytes.len());
    signed_payload.extend_from_slice(PAIRING_REQUEST_SIGNATURE_DOMAIN);
    signed_payload.extend_from_slice(&body_bytes);
    let signature = signing_key.sign(&signed_payload).to_bytes();
    let request_id = digest_parts(&[PAIRING_REQUEST_ID_DOMAIN, &signed_payload, &signature]);
    let request = json!({
        "body": body,
        "request_id": request_id.to_string(),
        "schema_version": PAIRING_REQUEST_SCHEMA,
        "signature_hex": hex::encode(signature),
        "signed_payload_hex": hex::encode(&signed_payload),
        "status": "proposed-unratified",
        "warning": "Public request material correlates this identity and device key. It is proof of device-key possession, not authority, membership, or an invitation.",
    });
    let pending = PendingDeviceSecret::new(
        identity_id.into_bytes(),
        *device_seed,
        request_nonce,
        request_id.into_bytes(),
        events,
    )
    .map_err(|error| error.to_string())?;
    create_or_replace_pending_device(
        &output.join("pending-device.ionpair"),
        &pending,
        &credential,
        KdfParams::PROFILE_FLOOR,
    )
    .map_err(|error| error.to_string())?;
    write_json(&output.join("pairing-request.json"), &request)?;
    Ok("created a public pairing request that omits the encrypted pending device seed")
}

fn review_device_pairing(options: &[(String, OsString)]) -> Result<&'static str, String> {
    ensure_options(
        options,
        &[
            "--vault",
            "--credential-file",
            "--request",
            "--event-directory",
            "--output",
        ],
    )?;
    let output = required_path(options, "--output")?;
    if output.exists() {
        return Err("review output already exists; refusing to replace it".to_owned());
    }
    let request = parse_pairing_request(&required_path(options, "--request")?)?;
    let credential = read_credential(&required_path(options, "--credential-file")?)?;
    let plaintext = open_file(&required_path(options, "--vault")?, &credential)
        .map_err(|error| error.to_string())?;
    let events = merge_continuity_events(
        plaintext.continuity_events(),
        optional_path(options, "--event-directory").as_deref(),
    )?;
    let state = reconstruct_events(&events, &[])?;
    let authority = pairing_authority(&plaintext, &state, request.identity_id)?;
    reject_existing_pairing_device(&state, &request)?;
    let authored_at_ms = authored_now()?;
    let prepared = prepare_pairing_delegation(&authority, &request, authored_at_ms)?;
    write_json(
        &output,
        &json!({
            "authored_at_ms": authored_at_ms,
            "request_id": request.request_id,
            "schema_version": PAIRING_REVIEW_SCHEMA,
            "signing_review": prepared.review(),
            "status": "proposed-unratified",
            "warning": "Review the semantic device authority plus every exact byte/digest. This file contains no signature and grants no authority.",
        }),
    )?;
    Ok("prepared an exact unsigned device delegation review; no root signature was created")
}

fn approve_device_pairing(options: &[(String, OsString)]) -> Result<&'static str, String> {
    ensure_options(
        options,
        &[
            "--vault",
            "--credential-file",
            "--request",
            "--review",
            "--confirm-summary-id",
            "--event-directory",
            "--output",
        ],
    )?;
    let output = required_path(options, "--output")?;
    if output.exists() {
        return Err(
            "output directory already exists; refusing to merge pairing approval".to_owned(),
        );
    }
    let request = parse_pairing_request(&required_path(options, "--request")?)?;
    let review_value = read_json(&required_path(options, "--review")?, MAX_PAIRING_JSON_BYTES)?;
    expect_object_keys(
        &review_value,
        &[
            "authored_at_ms",
            "request_id",
            "schema_version",
            "signing_review",
            "status",
            "warning",
        ],
        "pairing review",
    )?;
    if json_string(&review_value, "schema_version")? != PAIRING_REVIEW_SCHEMA
        || json_string(&review_value, "status")? != "proposed-unratified"
        || parse_digest(json_string(&review_value, "request_id")?)? != request.request_id
    {
        return Err("pairing review does not match the exact proposed request".to_owned());
    }
    let authored_at_ms = review_value
        .get("authored_at_ms")
        .and_then(Value::as_u64)
        .filter(|value| *value <= 9_007_199_254_740_991)
        .ok_or_else(|| "pairing review authored_at_ms is invalid".to_owned())?;
    let confirmed_summary_id = parse_digest(&required_text(options, "--confirm-summary-id")?)?;
    let credential = read_credential(&required_path(options, "--credential-file")?)?;
    let vault_path = required_path(options, "--vault")?;
    let _approval_lock = PairingVaultLock::acquire(&vault_path)?;
    let original_vault_bytes =
        read_bounded(&vault_path, MAX_CONTAINER_BYTES).map_err(|error| error.to_string())?;
    let plaintext =
        open_vault(&original_vault_bytes, &credential).map_err(|error| error.to_string())?;
    let mut events = merge_continuity_events(
        plaintext.continuity_events(),
        optional_path(options, "--event-directory").as_deref(),
    )?;
    let state = reconstruct_events(&events, &[])?;
    let authority = pairing_authority(&plaintext, &state, request.identity_id)?;
    reject_existing_pairing_device(&state, &request)?;
    let prepared = prepare_pairing_delegation(&authority, &request, authored_at_ms)?;
    let expected_review =
        serde_json::to_value(prepared.review()).map_err(|error| error.to_string())?;
    if review_value.get("signing_review") != Some(&expected_review) {
        return Err(
            "pairing review no longer matches the exact request and current root evidence"
                .to_owned(),
        );
    }
    let delegation =
        sign_prepared_core_0_0_delegation(&prepared, authority.root_seed, confirmed_summary_id)
            .map_err(|error| error.to_string())?;
    events.push(delegation.bytes.clone());
    let updated_state = reconstruct_events(&events, &[])?;
    let updated_identity = updated_state
        .identities
        .iter()
        .find(|identity| identity.identity_id == request.identity_id)
        .ok_or_else(|| "approved state lost the identity".to_owned())?;
    if !updated_identity.devices.iter().any(|device| {
        device.delegation_event_id == delegation.event_id
            && device.key_id == request.device_key_id
            && device.public_key == request.device_public_key
            && device.authoritative
            && device.authority_status == Core01SubjectStatus::Settled
            && !device.revoked
    }) || updated_identity.status != Core01SubjectStatus::Settled
    {
        return Err(
            "signed delegation did not reconstruct as authoritative for the requested device"
                .to_owned(),
        );
    }
    let updated_plaintext = Plaintext::new(
        *plaintext.identity_id(),
        clone_keys(plaintext.keys()),
        events.clone(),
    )
    .map_err(|error| error.to_string())?;
    let staging_output = pairing_staging_path(&output)?;
    let staged = (|| -> Result<(), String> {
        persist_kit(
            &staging_output,
            request.identity_id,
            &events,
            &updated_state,
            &[],
            None,
            "device-pairing-approved-proposed-unratified",
            "This public kit adds a root-signed direct device delegation after exact SummaryId confirmation. It contains no vault or private key; the pairing envelope is not protocol authority.",
        )?;
        write_json(
            &staging_output.join("pairing-response.json"),
            &json!({
                "delegation_event_id": delegation.event_id,
                "delegation_path": format!("events/{}.cbor", delegation.event_id),
                "device_key_id": request.device_key_id,
                "device_public_key_hex": hex::encode(request.device_public_key),
                "identity_id": request.identity_id,
                "request_id": request.request_id,
                "schema_version": PAIRING_RESPONSE_SCHEMA,
                "status": "proposed-unratified",
                "warning": "Installation B must derive authority from the exact signed delegation and reconstructed continuity. This JSON is closed public transport metadata, not signing-review material or authority.",
            }),
        )?;
        if staging_output.join("identity.ionvault").exists() {
            return Err("public pairing response unexpectedly contains a private vault".to_owned());
        }
        Ok(())
    })();
    if let Err(error) = staged {
        discard_pairing_stage(&staging_output);
        return Err(error);
    }

    match path_lexically_exists(&output) {
        Ok(false) => {}
        Ok(true) => {
            discard_pairing_stage(&staging_output);
            return Err("pairing response output appeared while approval was prepared; private state was not advanced".to_owned());
        }
        Err(error) => {
            discard_pairing_stage(&staging_output);
            return Err(error);
        }
    }
    let current_vault_bytes = match read_bounded(&vault_path, MAX_CONTAINER_BYTES) {
        Ok(bytes) => bytes,
        Err(error) => {
            discard_pairing_stage(&staging_output);
            return Err(error.to_string());
        }
    };
    if current_vault_bytes != original_vault_bytes {
        discard_pairing_stage(&staging_output);
        return Err(
            "root vault changed during pairing approval; refusing stale signature publication and private-state replacement"
                .to_owned(),
        );
    }
    if let Err(error) = create_or_replace(
        &vault_path,
        &updated_plaintext,
        &credential,
        KdfParams::PROFILE_FLOOR,
    ) {
        discard_pairing_stage(&staging_output);
        return Err(error.to_string());
    }
    publish_pairing_stage(&staging_output, &output)?;
    Ok(
        "advanced A's private vault under a pairing lock and published a vault-free response kit for installation B",
    )
}

fn pack_pairing_response_capsule(options: &[(String, OsString)]) -> Result<&'static str, String> {
    ensure_options(options, &["--response-kit", "--output"])?;
    let response_kit = required_path(options, "--response-kit")?;
    let canonical_response_kit = fs::canonicalize(&response_kit)
        .map_err(|error| format!("cannot resolve pairing response kit: {error}"))?;
    let output = prepare_capsule_destination(&required_path(options, "--output")?)?;
    if output.path.starts_with(&canonical_response_kit) {
        return Err("capsule output must remain outside its response-kit input".to_owned());
    }
    if path_lexically_exists(&canonical_response_kit.join("identity.ionvault"))? {
        return Err(
            "pairing response kit contains a private vault; refusing public capsule packing"
                .to_owned(),
        );
    }
    let metadata_bytes = read_bounded(
        &canonical_response_kit.join("pairing-response.json"),
        MAX_PAIRING_JSON_BYTES,
    )
    .map_err(|error| error.to_string())?;
    let metadata: DevicePairingResponseMetadata = serde_json::from_slice(&metadata_bytes)
        .map_err(|_| "pairing response metadata is not the exact closed typed form".to_owned())?;
    let events =
        merge_continuity_events(&[], Some(canonical_response_kit.join("events").as_path()))?;
    let response = parse_device_pairing_response(metadata, events)
        .map_err(|error| format!("pairing response evidence was rejected: {error}"))?;
    let expected_metadata = response.metadata().clone();
    let expected_event_bytes: Vec<Vec<u8>> = response
        .public_events()
        .iter()
        .map(|event| event.bytes.clone())
        .collect();
    let expected_events = capsule_event_map(&expected_event_bytes)?;
    let capsule = encode_device_pairing_response_capsule(&response)
        .map_err(|error| format!("cannot encode pairing response capsule: {error}"))?;
    let verified = decode_device_pairing_response_capsule(&capsule)
        .map_err(|error| format!("cannot self-verify pairing response capsule: {error}"))?;
    let verified_event_bytes: Vec<Vec<u8>> = verified
        .public_events()
        .iter()
        .map(|event| event.bytes.clone())
        .collect();
    if verified.metadata() != &expected_metadata
        || capsule_event_map(&verified_event_bytes)? != expected_events
    {
        return Err("pairing response capsule semantic self-check failed".to_owned());
    }
    let stored = write_create_only(&output, &capsule)?;
    let stored_verified = decode_device_pairing_response_capsule(&stored)
        .map_err(|error| format!("persisted pairing response capsule is uncertain: {error}"))?;
    let stored_event_bytes: Vec<Vec<u8>> = stored_verified
        .public_events()
        .iter()
        .map(|event| event.bytes.clone())
        .collect();
    if stored_verified.metadata() != &expected_metadata
        || capsule_event_map(&stored_event_bytes)? != expected_events
    {
        return Err("persisted pairing response capsule semantic state is uncertain".to_owned());
    }
    Ok(
        "packed and reread a self-verified public response capsule; packing created no signature or authority",
    )
}

fn complete_device_pairing(options: &[(String, OsString)]) -> Result<&'static str, String> {
    ensure_options(
        options,
        &[
            "--pending",
            "--credential-file",
            "--response-kit",
            "--output",
        ],
    )?;
    let output = required_path(options, "--output")?;
    if output.exists() {
        return Err("output directory already exists; refusing to replace device state".to_owned());
    }
    let credential = read_credential(&required_path(options, "--credential-file")?)?;
    let pending = open_pending_device_file(&required_path(options, "--pending")?, &credential)
        .map_err(|error| error.to_string())?;
    let identity_id = Digest32::new(*pending.identity_id());
    let request_id = Digest32::new(*pending.request_id());
    let response_kit = required_path(options, "--response-kit")?;
    if path_lexically_exists(&response_kit.join("identity.ionvault"))? {
        return Err(
            "pairing response kit contains a private vault; installation B accepts public continuity and closed transport metadata only"
                .to_owned(),
        );
    }
    let response = read_json(
        &response_kit.join("pairing-response.json"),
        MAX_PAIRING_JSON_BYTES,
    )?;
    expect_object_keys(
        &response,
        &[
            "delegation_event_id",
            "delegation_path",
            "device_key_id",
            "device_public_key_hex",
            "identity_id",
            "request_id",
            "schema_version",
            "status",
            "warning",
        ],
        "pairing response",
    )?;
    if json_string(&response, "schema_version")? != PAIRING_RESPONSE_SCHEMA
        || json_string(&response, "status")? != "proposed-unratified"
        || parse_digest(json_string(&response, "request_id")?)? != request_id
        || parse_digest(json_string(&response, "identity_id")?)? != identity_id
    {
        return Err("pairing response does not match installation B's pending request".to_owned());
    }
    let device_public_key = SigningKey::from_bytes(pending.device_seed())
        .verifying_key()
        .to_bytes();
    let device_key_id = key_id(identity_id, &device_public_key);
    if parse_digest(json_string(&response, "device_key_id")?)? != device_key_id
        || decode_lower_hex::<32>(
            json_string(&response, "device_public_key_hex")?,
            "device public key",
        )? != device_public_key
    {
        return Err("pairing response targets a different device key".to_owned());
    }
    let delegation_event_id = parse_digest(json_string(&response, "delegation_event_id")?)?;
    if json_string(&response, "delegation_path")? != format!("events/{delegation_event_id}.cbor") {
        return Err("pairing response delegation path is not canonical".to_owned());
    }
    let events = merge_continuity_events(
        pending.continuity_events(),
        Some(response_kit.join("events").as_path()),
    )?;
    let state = reconstruct_events(&events, &[])?;
    let identity = state
        .identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .ok_or_else(|| "pairing response does not reconstruct the pending identity".to_owned())?;
    if !identity.devices.iter().any(|device| {
        device.delegation_event_id == delegation_event_id
            && device.key_id == device_key_id
            && device.public_key == device_public_key
            && device.authoritative
            && device.authority_status == Core01SubjectStatus::Settled
            && !device.revoked
    }) {
        return Err(
            "response does not contain the exact active authoritative delegation".to_owned(),
        );
    }
    let device_only = Plaintext::new(
        identity_id.into_bytes(),
        vec![KeySecret::new(
            device_key_id.into_bytes(),
            KeyRole::Device,
            *pending.device_seed(),
            Some(delegation_event_id.into_bytes()),
        )],
        events.clone(),
    )
    .map_err(|error| error.to_string())?;
    persist_kit(
        &output,
        identity_id,
        &events,
        &state,
        &[],
        Some((&device_only, &credential)),
        "device-pairing-complete-proposed-unratified",
        "This operational vault holds only installation B's device seed and exact public evidence; it has no root authority or root-loss recovery capability.",
    )?;
    Ok(
        "completed pairing with a device-only operational vault; no device seed was included in the public pairing artifacts",
    )
}

fn list_devices(options: &[(String, OsString)]) -> Result<&'static str, String> {
    ensure_options(
        options,
        &[
            "--vault",
            "--credential-file",
            "--event-directory",
            "--output",
        ],
    )?;
    let output = required_path(options, "--output")?;
    if output.exists() {
        return Err("device-list output already exists; refusing to replace it".to_owned());
    }
    let credential = read_credential(&required_path(options, "--credential-file")?)?;
    let plaintext = open_file(&required_path(options, "--vault")?, &credential)
        .map_err(|error| error.to_string())?;
    let identity_id = Digest32::new(*plaintext.identity_id());
    let events = merge_continuity_events(
        plaintext.continuity_events(),
        optional_path(options, "--event-directory").as_deref(),
    )?;
    let state = reconstruct_events(&events, &[])?;
    let identity = state
        .identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .ok_or_else(|| "vault identity does not reconstruct".to_owned())?;
    let local_root_secret_present = plaintext
        .keys()
        .iter()
        .any(|secret| secret.role() == KeyRole::Root);
    let devices: Vec<_> = identity
        .devices
        .iter()
        .map(|device| {
            let local_secret_present = plaintext.keys().iter().any(|secret| {
                secret.role() == KeyRole::Device
                    && Digest32::new(*secret.key_id()) == device.key_id
                    && secret.delegation_event_id().copied()
                        == Some(device.delegation_event_id.into_bytes())
            });
            json!({
                "accepted_head": device.accepted_head,
                "authoritative": device.authoritative,
                "authoritative_event_ids": device.authoritative_event_ids,
                "authority_status": device.authority_status,
                "delegation_event_id": device.delegation_event_id,
                "device_key_id": device.key_id,
                "device_public_key_hex": hex::encode(device.public_key),
                "expires_at_ms": device.expires_at_ms,
                "local_secret_present": local_secret_present,
                "observed_head_event_ids": device.observed_head_event_ids,
                "permitted_event_kinds": device.permitted_kinds,
                "revoked": device.revoked,
                "scope": device.scope,
            })
        })
        .collect();
    write_json(
        &output,
        &json!({
            "devices": devices,
            "identity_id": identity_id,
            "local_root_secret_present": local_root_secret_present,
            "normal_revocation": "not implemented: blocked until Core 0.1 root actions use the same prepare/review/confirm/sign boundary; conflict-specific checkpointing remains available",
            "schema_version": "ion-client-device-list/1",
            "status": "proposed-unratified",
        }),
    )?;
    Ok("listed reconstructed devices and which authoritative secrets are held locally")
}

fn pairing_authority<'a>(
    plaintext: &'a Plaintext,
    state: &Core01Reconstruction,
    requested_identity: Digest32,
) -> Result<PairingAuthority<'a>, String> {
    let identity_id = Digest32::new(*plaintext.identity_id());
    if identity_id != requested_identity {
        return Err("pairing request identity does not match the root vault".to_owned());
    }
    let identity = state
        .identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .ok_or_else(|| "root vault identity does not reconstruct".to_owned())?;
    if identity.status != Core01SubjectStatus::Settled {
        return Err("pairing approval requires settled identity evidence".to_owned());
    }
    let root_secrets: Vec<_> = plaintext
        .keys()
        .iter()
        .filter(|secret| secret.role() == KeyRole::Root)
        .collect();
    let [root_secret] = root_secrets.as_slice() else {
        return Err(
            "pairing approval requires exactly one locally held genesis root seed".to_owned(),
        );
    };
    let root_key_id = Digest32::new(*root_secret.key_id());
    if identity.current_root_key_id != Some(root_key_id) {
        return Err("locally held root is not the reconstructed current root".to_owned());
    }
    let root_events: Vec<_> = state
        .event_results
        .iter()
        .filter(|result| {
            result.identity_id == Some(identity_id)
                && result.signing_key_ref == Some(root_key_id)
                && result.event_id.is_some()
                && result.signer_sequence.is_some()
                && result.authoritative
                && result.status == Core01SubjectStatus::Settled
        })
        .collect();
    let root_ids: BTreeSet<_> = root_events
        .iter()
        .filter_map(|result| result.event_id)
        .collect();
    let root_predecessors: BTreeSet<_> = root_events
        .iter()
        .filter_map(|result| result.signer_previous)
        .filter(|previous| root_ids.contains(previous))
        .collect();
    let root_heads: Vec<_> = root_ids.difference(&root_predecessors).copied().collect();
    let [root_head] = root_heads.as_slice() else {
        return Err("pairing approval requires one unambiguous root signer head".to_owned());
    };
    let next_sequence = root_events
        .iter()
        .find(|result| result.event_id == Some(*root_head))
        .and_then(|result| result.signer_sequence)
        .and_then(|value| value.checked_add(1))
        .ok_or_else(|| "root signer sequence cannot advance".to_owned())?;
    let root_public_key = SigningKey::from_bytes(root_secret.seed())
        .verifying_key()
        .to_bytes();
    Ok(PairingAuthority {
        identity_id,
        root_key_id,
        root_public_key,
        root_seed: root_secret.seed(),
        root_head: *root_head,
        next_sequence,
    })
}

fn reject_existing_pairing_device(
    state: &Core01Reconstruction,
    request: &PairingRequest,
) -> Result<(), String> {
    let identity = state
        .identities
        .iter()
        .find(|identity| identity.identity_id == request.identity_id)
        .ok_or_else(|| "pairing identity does not reconstruct".to_owned())?;
    if identity.devices.iter().any(|device| {
        device.key_id == request.device_key_id || device.public_key == request.device_public_key
    }) {
        return Err("pairing request device key already has a delegation".to_owned());
    }
    Ok(())
}

fn prepare_pairing_delegation(
    authority: &PairingAuthority<'_>,
    request: &PairingRequest,
    authored_at_ms: u64,
) -> Result<Core00PreparedDelegation, String> {
    prepare_core_0_0_delegation(
        &Core00DelegationDraft {
            issuer_identity: authority.identity_id,
            root_key_ref: authority.root_key_id,
            signer_sequence: authority.next_sequence,
            signer_previous: authority.root_head,
            authored_at_ms,
            device_public_key: request.device_public_key,
            permitted_event_kinds: request.permitted_event_kinds.clone(),
            scope: None,
            expires_at_ms: None,
        },
        &authority.root_public_key,
    )
    .map_err(|error| error.to_string())
}

fn author_profile(options: &[(String, OsString)]) -> Result<&'static str, String> {
    ensure_options(
        options,
        &[
            "--vault",
            "--credential-file",
            "--output",
            "--display-name",
            "--biography",
            "--blob-directory",
        ],
    )?;
    let output = required_path(options, "--output")?;
    let credential = read_credential(&required_path(options, "--credential-file")?)?;
    let plaintext = open_file(&required_path(options, "--vault")?, &credential)
        .map_err(|error| error.to_string())?;
    let identity_id = Digest32::new(*plaintext.identity_id());
    let events = merge_continuity_events(plaintext.continuity_events(), None)?;
    let initial_state = reconstruct_events(&events, &[])?;
    let blobs = load_blobs(
        &initial_state,
        identity_id,
        optional_path(options, "--blob-directory").as_deref(),
    )?;
    let state = reconstruct_events(&events, &blobs)?;
    let identity = state
        .identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .ok_or_else(|| "vault identity does not reconstruct".to_owned())?;
    if identity.status != Core01SubjectStatus::Settled {
        return Err(
            "identity is not settled; recover and resolve conflicts before authoring".to_owned(),
        );
    }
    let local_active: Vec<_> = identity
        .devices
        .iter()
        .filter(|device| {
            device.authoritative
                && !device.revoked
                && device.authority_status == Core01SubjectStatus::Settled
        })
        .filter_map(|device| {
            plaintext
                .keys()
                .iter()
                .find(|secret| {
                    secret.role() == KeyRole::Device
                        && Digest32::new(*secret.key_id()) == device.key_id
                        && secret.delegation_event_id().copied()
                            == Some(device.delegation_event_id.into_bytes())
                })
                .map(|secret| (device, secret))
        })
        .collect();
    let [(device, secret)] = local_active.as_slice() else {
        return Err(
            "authoring requires exactly one locally held authoritative active device".to_owned(),
        );
    };
    let (next_sequence, signer_previous) = match device.observed_head_event_ids.as_slice() {
        [] => (0, None),
        [head] => {
            let head_result = state
                .event_results
                .iter()
                .find(|result| result.event_id == Some(*head))
                .ok_or_else(|| "active device head has no reconstruction result".to_owned())?;
            let next_sequence = head_result
                .signer_sequence
                .and_then(|value| value.checked_add(1))
                .ok_or_else(|| "active device sequence cannot advance".to_owned())?;
            (next_sequence, Some(*head))
        }
        _ => {
            return Err(
                "locally held device has multiple observed heads; resolve before authoring"
                    .to_owned(),
            );
        }
    };
    let signed = sign_core_0_1_event(
        &Core01Draft {
            issuer_identity: identity_id,
            signing_key_ref: device.key_id,
            signer_sequence: next_sequence,
            signer_previous,
            authored_at_ms: authored_now()?,
            capability_proofs: vec![device.delegation_event_id],
            body: Core01Body::ProfileUpdate {
                expected_previous: identity.profile.event_id,
                display_name: Some(required_text(options, "--display-name")?),
                biography: optional_text(options, "--biography"),
                avatar_manifest: identity.profile.avatar_manifest,
            },
        },
        secret.seed(),
    )
    .map_err(|error| error.to_string())?;
    let mut updated_events = events;
    updated_events.push(signed.bytes);
    let updated_state = reconstruct_events(&updated_events, &blobs)?;
    let updated_identity = updated_state
        .identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .ok_or_else(|| "authored state lost the identity".to_owned())?;
    if updated_identity.status != Core01SubjectStatus::Settled
        || updated_identity.profile.event_id != Some(signed.event_id)
    {
        return Err("authored profile did not settle as the identity head".to_owned());
    }
    let updated_plaintext = Plaintext::new(
        *plaintext.identity_id(),
        clone_keys(plaintext.keys()),
        updated_events.clone(),
    )
    .map_err(|error| error.to_string())?;
    persist_kit(
        &output,
        identity_id,
        &updated_events,
        &updated_state,
        &blobs,
        Some((&updated_plaintext, &credential)),
        "authored-proposed-unratified",
        "This kit contains a newly signed public profile update. Review its durable public fields before publication.",
    )?;
    Ok("authored a profile update from the settled active device")
}

fn resolve_device_conflict(options: &[(String, OsString)]) -> Result<&'static str, String> {
    ensure_options(
        options,
        &[
            "--vault",
            "--credential-file",
            "--event-directory",
            "--blob-directory",
            "--accepted-device-head",
            "--output",
            "--display-name",
            "--biography",
            "--confirm-high-impact",
        ],
    )?;
    if required_text(options, "--confirm-high-impact")? != CONFLICT_CONFIRMATION {
        return Err(format!(
            "device replacement is a high-impact root action; pass --confirm-high-impact {CONFLICT_CONFIRMATION} after reviewing the conflicting heads and accepted checkpoint"
        ));
    }
    let accepted_head = parse_digest(&required_text(options, "--accepted-device-head")?)?;
    let output = required_path(options, "--output")?;
    let credential = read_credential(&required_path(options, "--credential-file")?)?;
    let plaintext = open_file(&required_path(options, "--vault")?, &credential)
        .map_err(|error| error.to_string())?;
    let identity_id = Digest32::new(*plaintext.identity_id());
    let event_directory = required_path(options, "--event-directory")?;
    let mut events = merge_continuity_events(
        plaintext.continuity_events(),
        Some(event_directory.as_path()),
    )?;
    let initial_state = reconstruct_events(&events, &[])?;
    let blobs = load_blobs(
        &initial_state,
        identity_id,
        optional_path(options, "--blob-directory").as_deref(),
    )?;
    let conflicted_state = reconstruct_events(&events, &blobs)?;
    let identity = conflicted_state
        .identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .ok_or_else(|| "vault identity does not reconstruct".to_owned())?;
    let conflicting: Vec<_> = identity
        .devices
        .iter()
        .filter(|device| !device.revoked && device.observed_head_event_ids.len() > 1)
        .collect();
    let [lost_device] = conflicting.as_slice() else {
        return Err(
            "resolution requires exactly one unrevoked device with competing heads".to_owned(),
        );
    };
    if !lost_device.observed_head_event_ids.contains(&accepted_head) {
        return Err("accepted checkpoint is not one of the observed conflicting heads".to_owned());
    }
    let root_secrets: Vec<_> = plaintext
        .keys()
        .iter()
        .filter(|secret| secret.role() == KeyRole::Root)
        .collect();
    let [root_secret] = root_secrets.as_slice() else {
        return Err(
            "device resolution currently requires exactly one genesis root seed".to_owned(),
        );
    };
    let root_key_id = Digest32::new(*root_secret.key_id());
    if identity.current_root_key_id != Some(root_key_id) {
        return Err("stored root is not the reconstructed current root".to_owned());
    }
    let root_events: Vec<_> = conflicted_state
        .event_results
        .iter()
        .filter(|result| {
            result.identity_id == Some(identity_id)
                && result.signing_key_ref == Some(root_key_id)
                && result.event_id.is_some()
                && result.signer_sequence.is_some()
        })
        .collect();
    let root_ids: BTreeSet<_> = root_events
        .iter()
        .filter_map(|result| result.event_id)
        .collect();
    let root_predecessors: BTreeSet<_> = root_events
        .iter()
        .filter_map(|result| result.signer_previous)
        .filter(|previous| root_ids.contains(previous))
        .collect();
    let root_heads: Vec<_> = root_ids.difference(&root_predecessors).copied().collect();
    let [root_head] = root_heads.as_slice() else {
        return Err("device resolution requires one unambiguous root signer head".to_owned());
    };
    let root_sequence = root_events
        .iter()
        .find(|result| result.event_id == Some(*root_head))
        .and_then(|result| result.signer_sequence)
        .ok_or_else(|| "root head sequence is unavailable".to_owned())?;
    let delegation_sequence = root_sequence
        .checked_add(1)
        .ok_or_else(|| "root signer sequence cannot advance".to_owned())?;
    let revoke_sequence = delegation_sequence
        .checked_add(1)
        .ok_or_else(|| "root signer sequence cannot advance".to_owned())?;
    let mut new_device_seed = Zeroizing::new([0_u8; 32]);
    getrandom::fill(new_device_seed.as_mut())
        .map_err(|_| "replacement device randomness failed".to_owned())?;
    let new_device_public = SigningKey::from_bytes(&new_device_seed)
        .verifying_key()
        .to_bytes();
    let new_device_key_id = key_id(identity_id, &new_device_public);
    let authored_at_ms = authored_now()?;
    let new_delegation = create_core_0_0_delegation(
        &Core00DelegationDraft {
            issuer_identity: identity_id,
            root_key_ref: root_key_id,
            signer_sequence: delegation_sequence,
            signer_previous: *root_head,
            authored_at_ms,
            device_public_key: new_device_public,
            permitted_event_kinds: vec![
                "content.image.manifest".to_owned(),
                "content.retract".to_owned(),
                "content.supersede".to_owned(),
                "content.text.publish".to_owned(),
                "profile.update".to_owned(),
            ],
            scope: None,
            expires_at_ms: None,
        },
        root_secret.seed(),
    )
    .map_err(|error| error.to_string())?;
    let revoke = sign_core_0_1_event(
        &Core01Draft {
            issuer_identity: identity_id,
            signing_key_ref: root_key_id,
            signer_sequence: revoke_sequence,
            signer_previous: Some(new_delegation.event_id),
            authored_at_ms,
            capability_proofs: Vec::new(),
            body: Core01Body::KeyRevoke {
                delegation_event_id: lost_device.delegation_event_id,
                device_key_id: lost_device.key_id,
                accepted_device_head: Some(accepted_head),
            },
        },
        root_secret.seed(),
    )
    .map_err(|error| error.to_string())?;
    let continuation = sign_core_0_1_event(
        &Core01Draft {
            issuer_identity: identity_id,
            signing_key_ref: new_device_key_id,
            signer_sequence: 0,
            signer_previous: None,
            authored_at_ms,
            capability_proofs: vec![new_delegation.event_id],
            body: Core01Body::ProfileUpdate {
                expected_previous: Some(accepted_head),
                display_name: Some(required_text(options, "--display-name")?),
                biography: optional_text(options, "--biography"),
                avatar_manifest: identity.profile.avatar_manifest,
            },
        },
        &new_device_seed,
    )
    .map_err(|error| error.to_string())?;
    let continuation_event_id = continuation.event_id;
    events.push(new_delegation.bytes.clone());
    events.push(revoke.bytes);
    events.push(continuation.bytes);
    let resolved_state = reconstruct_events(&events, &blobs)?;
    let resolved_identity = resolved_state
        .identities
        .iter()
        .find(|identity| identity.identity_id == identity_id)
        .ok_or_else(|| "resolved state lost the identity".to_owned())?;
    if resolved_identity.status != Core01SubjectStatus::Settled
        || resolved_identity.profile.status != Core01SubjectStatus::Settled
        || resolved_identity.profile.event_id != Some(continuation_event_id)
        || !resolved_identity.devices.iter().any(|device| {
            device.delegation_event_id == lost_device.delegation_event_id
                && device.revoked
                && device.accepted_head == Some(accepted_head)
                && device.observed_head_event_ids.len() > 1
        })
    {
        return Err(
            "root checkpoint did not settle the selected branch and replacement device".to_owned(),
        );
    }
    let resolved_plaintext = Plaintext::new(
        *plaintext.identity_id(),
        vec![
            KeySecret::new(
                *root_secret.key_id(),
                KeyRole::Root,
                *root_secret.seed(),
                None,
            ),
            KeySecret::new(
                new_device_key_id.into_bytes(),
                KeyRole::Device,
                *new_device_seed,
                Some(new_delegation.event_id.into_bytes()),
            ),
        ],
        events.clone(),
    )
    .map_err(|error| error.to_string())?;
    persist_kit(
        &output,
        identity_id,
        &events,
        &resolved_state,
        &blobs,
        Some((&resolved_plaintext, &credential)),
        "device-replaced-proposed-unratified",
        "A root-signed checkpoint revoked the conflicting device, preserved the explicitly accepted branch, and delegated a replacement device. Public history remains durable.",
    )?;
    write_json(
        &output.join("resolution.json"),
        &json!({
            "schema_version": "ion-client-device-resolution/1",
            "identity_id": identity_id,
            "revoked_delegation_event_id": lost_device.delegation_event_id,
            "observed_conflicting_heads": lost_device.observed_head_event_ids,
            "accepted_device_head": accepted_head,
            "replacement_delegation_event_id": new_delegation.event_id,
            "continuation_event_id": continuation_event_id,
            "high_impact_confirmation": CONFLICT_CONFIRMATION,
        }),
    )?;
    Ok(
        "resolved a device signer conflict, revoked the old grant, and continued with a replacement device",
    )
}

fn parse_digest(value: &str) -> Result<Digest32, String> {
    let bytes = hex::decode(value).map_err(|_| "digest must be 64 lowercase hex characters")?;
    if value.len() != 64 || value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err("digest must be 64 lowercase hex characters".to_owned());
    }
    let fixed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "digest must be 64 lowercase hex characters".to_owned())?;
    Ok(Digest32::new(fixed))
}

fn digest_parts(parts: &[&[u8]]) -> Digest32 {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part);
    }
    Digest32::new(digest.finalize().into())
}

fn read_json(path: &Path, maximum: usize) -> Result<Value, String> {
    let bytes = read_bounded(path, maximum).map_err(|error| error.to_string())?;
    serde_json::from_slice(&bytes).map_err(|_| format!("invalid JSON: {}", path.display()))
}

fn expect_object_keys(value: &Value, expected: &[&str], label: &str) -> Result<(), String> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("{label} must be one closed JSON object"))?;
    let actual: BTreeSet<_> = object.keys().map(String::as_str).collect();
    let expected: BTreeSet<_> = expected.iter().copied().collect();
    if actual != expected {
        return Err(format!("{label} has unknown or missing fields"));
    }
    Ok(())
}

fn json_string<'a>(value: &'a Value, field: &str) -> Result<&'a str, String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{field} must be a string"))
}

fn decode_lower_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N], String> {
    if value.len() != N * 2 || value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(format!("{label} must be exact lowercase hex"));
    }
    hex::decode(value)
        .map_err(|_| format!("{label} must be exact lowercase hex"))?
        .try_into()
        .map_err(|_| format!("{label} must be exact lowercase hex"))
}

fn parse_pairing_request(path: &Path) -> Result<PairingRequest, String> {
    let value = read_json(path, MAX_PAIRING_JSON_BYTES)?;
    expect_object_keys(
        &value,
        &[
            "body",
            "request_id",
            "schema_version",
            "signature_hex",
            "signed_payload_hex",
            "status",
            "warning",
        ],
        "pairing request",
    )?;
    if json_string(&value, "schema_version")? != PAIRING_REQUEST_SCHEMA
        || json_string(&value, "status")? != "proposed-unratified"
    {
        return Err("unsupported pairing request version or status".to_owned());
    }
    let body = value
        .get("body")
        .ok_or_else(|| "pairing request body is missing".to_owned())?;
    expect_object_keys(
        body,
        &[
            "device_key_id",
            "device_public_key_hex",
            "expires_at_ms",
            "identity_id",
            "permitted_event_kinds",
            "request_nonce_hex",
            "scope",
        ],
        "pairing request body",
    )?;
    if !body.get("scope").is_some_and(Value::is_null)
        || !body.get("expires_at_ms").is_some_and(Value::is_null)
    {
        return Err("this pairing slice requires null scope and expiry".to_owned());
    }
    let identity_id = parse_digest(json_string(body, "identity_id")?)?;
    let device_public_key = decode_lower_hex::<32>(
        json_string(body, "device_public_key_hex")?,
        "device public key",
    )?;
    VerifyingKey::from_bytes(&device_public_key)
        .map_err(|_| "device public key is not valid Ed25519 material".to_owned())?;
    let device_key_id = parse_digest(json_string(body, "device_key_id")?)?;
    if key_id(identity_id, &device_public_key) != device_key_id {
        return Err("pairing request device KeyId does not rederive".to_owned());
    }
    let _request_nonce =
        decode_lower_hex::<32>(json_string(body, "request_nonce_hex")?, "request nonce")?;
    let permitted_event_kinds: Vec<String> = body
        .get("permitted_event_kinds")
        .and_then(Value::as_array)
        .ok_or_else(|| "permitted_event_kinds must be an array".to_owned())?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| "permitted_event_kinds entries must be strings".to_owned())
        })
        .collect::<Result<_, _>>()?;
    if permitted_event_kinds
        != DEVICE_PERMITTED_KINDS
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>()
    {
        return Err("pairing request permissions are outside this proposed slice".to_owned());
    }
    let body_bytes = serde_json::to_vec(body).map_err(|error| error.to_string())?;
    let mut expected_payload =
        Vec::with_capacity(PAIRING_REQUEST_SIGNATURE_DOMAIN.len() + body_bytes.len());
    expected_payload.extend_from_slice(PAIRING_REQUEST_SIGNATURE_DOMAIN);
    expected_payload.extend_from_slice(&body_bytes);
    let encoded_payload = json_string(&value, "signed_payload_hex")?;
    if encoded_payload
        .bytes()
        .any(|byte| byte.is_ascii_uppercase())
        || hex::decode(encoded_payload).map_err(|_| "signed payload must be lowercase hex")?
            != expected_payload
    {
        return Err("pairing request signed payload does not equal its canonical body".to_owned());
    }
    let signature_bytes =
        decode_lower_hex::<64>(json_string(&value, "signature_hex")?, "request signature")?;
    let signature = Signature::from_bytes(&signature_bytes);
    VerifyingKey::from_bytes(&device_public_key)
        .map_err(|_| "invalid device public key".to_owned())?
        .verify_strict(&expected_payload, &signature)
        .map_err(|_| "pairing request possession signature is invalid".to_owned())?;
    let request_id = parse_digest(json_string(&value, "request_id")?)?;
    if digest_parts(&[
        PAIRING_REQUEST_ID_DOMAIN,
        &expected_payload,
        &signature_bytes,
    ]) != request_id
    {
        return Err("pairing request ID does not rederive".to_owned());
    }
    Ok(PairingRequest {
        identity_id,
        device_public_key,
        device_key_id,
        request_id,
        permitted_event_kinds,
    })
}

fn foundation_event(
    kind: &'static str,
    event: Core00SignedEvent,
    predecessor: Option<Digest32>,
) -> PublicEvent {
    PublicEvent {
        kind: kind.to_owned(),
        event_id: event.event_id,
        predecessor,
        bytes: event.bytes,
    }
}

fn signed_event(
    kind: &'static str,
    event: Core01SignedEvent,
    predecessor: Option<Digest32>,
) -> PublicEvent {
    PublicEvent {
        kind: kind.to_owned(),
        event_id: event.event_id,
        predecessor,
        bytes: event.bytes,
    }
}

fn repair_predecessors(events: &mut [PublicEvent]) {
    // Client construction emits one root chain followed by one device chain.
    // The genesis and delegation edges are already explicit. A device signer's
    // sequence-zero event has no signer predecessor; later events follow the
    // immediately preceding event from that same device chain.
    let mut device_previous = None;
    for event in events.iter_mut().skip(2) {
        event.predecessor = device_previous;
        device_previous = Some(event.event_id);
    }
}

fn device_event(
    device: &DeviceContext<'_>,
    sequence: u64,
    previous: Option<Digest32>,
    body: Core01Body,
) -> Result<Core01SignedEvent, String> {
    sign_core_0_1_event(
        &Core01Draft {
            issuer_identity: device.identity_id,
            signing_key_ref: device.device_key_id,
            signer_sequence: sequence,
            signer_previous: previous,
            authored_at_ms: device.authored_at_ms,
            capability_proofs: vec![device.delegation_event_id],
            body,
        },
        device.seed,
    )
    .map_err(|error| error.to_string())
}

fn persist_public_state(
    output: &Path,
    identity_id: Digest32,
    events: &[PublicEvent],
    blob: Option<&(Digest32, Vec<u8>, String, u16, u16)>,
) -> Result<(), String> {
    for event in events {
        write_atomic(
            &output
                .join("events")
                .join(format!("{}.cbor", event.event_id)),
            &event.bytes,
        )
        .map_err(|error| error.to_string())?;
    }
    let labels: Vec<_> = events
        .iter()
        .enumerate()
        .map(|(index, _)| format!("client-{index}"))
        .collect();
    let evidence: Vec<_> = events
        .iter()
        .zip(&labels)
        .map(|(event, label)| Core01Evidence {
            label,
            bytes: &event.bytes,
        })
        .collect();
    let blob_evidence: Vec<_> = blob
        .map(|(digest, bytes, media_type, width, height)| {
            vec![Core01BlobEvidence {
                claimed_digest: *digest,
                bytes,
                media_type,
                pixel_width: *width,
                pixel_height: *height,
            }]
        })
        .unwrap_or_default();
    let state =
        reconstruct_core_0_1(&evidence, &blob_evidence, &[]).map_err(|error| error.to_string())?;
    if state
        .identities
        .iter()
        .all(|identity| identity.identity_id != identity_id)
    {
        return Err("new state does not contain the created identity".to_owned());
    }
    write_json(
        &output.join("state.json"),
        &serde_json::to_value(&state).map_err(|error| error.to_string())?,
    )?;
    if let Some((digest, bytes, ..)) = blob {
        write_atomic(&output.join("blobs").join(digest.to_string()), bytes)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn sha256(bytes: &[u8]) -> Digest32 {
    Digest32::new(Sha256::digest(bytes).into())
}

fn png_dimensions(bytes: &[u8]) -> Option<(u16, u16)> {
    const SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 24
        || &bytes[..8] != SIGNATURE
        || u32::from_be_bytes(bytes[8..12].try_into().ok()?) != 13
        || &bytes[12..16] != b"IHDR"
    {
        return None;
    }
    let width = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
    let height = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
    Some((
        u16::try_from(width)
            .ok()
            .filter(|value| *value > 0 && *value <= 16_384)?,
        u16::try_from(height)
            .ok()
            .filter(|value| *value > 0 && *value <= 16_384)?,
    ))
}

fn authored_now() -> Result<u64, String> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock precedes Unix epoch".to_owned())?
        .as_millis();
    u64::try_from(millis)
        .ok()
        .filter(|value| *value <= 9_007_199_254_740_991)
        .ok_or_else(|| "authored time exceeds the protocol safe-integer range".to_owned())
}

fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    write_atomic(path, &bytes).map_err(|error| error.to_string())
}

fn capsule_event_map(events: &[Vec<u8>]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut mapped = BTreeMap::new();
    for bytes in events {
        let event_id = event_id_from_complete_bytes(bytes)
            .ok_or_else(|| "capsule input contains an invalid event".to_owned())?
            .to_string();
        if mapped.insert(event_id, bytes.clone()).is_some() {
            return Err("capsule input repeats an EventId".to_owned());
        }
    }
    Ok(mapped)
}

struct PreparedCapsuleDestination {
    path: PathBuf,
    #[cfg(unix)]
    parent: fs::File,
    #[cfg(unix)]
    file_name: OsString,
}

#[cfg(unix)]
fn same_unix_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(unix)]
fn prepare_capsule_destination(path: &Path) -> Result<PreparedCapsuleDestination, String> {
    if path.file_name().is_none()
        || path.extension().and_then(|value| value.to_str()) != Some("json")
    {
        return Err("capsule output must name a new .json file".to_owned());
    }
    let parent_path = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let selected_metadata = fs::symlink_metadata(parent_path)
        .map_err(|error| format!("cannot inspect capsule output directory: {error}"))?;
    if selected_metadata.file_type().is_symlink() || !selected_metadata.is_dir() {
        return Err("capsule output parent must be an existing non-symlink directory".to_owned());
    }
    let canonical_parent = fs::canonicalize(parent_path)
        .map_err(|error| format!("cannot resolve capsule output directory: {error}"))?;
    let parent = fs::File::from(
        open_unix(
            &canonical_parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| format!("cannot pin capsule output directory: {error}"))?,
    );
    let opened_metadata = parent
        .metadata()
        .map_err(|error| format!("cannot inspect pinned capsule output directory: {error}"))?;
    if !opened_metadata.is_dir() || !same_unix_file(&selected_metadata, &opened_metadata) {
        return Err("capsule output directory changed while it was selected".to_owned());
    }
    let file_name = path
        .file_name()
        .expect("validated capsule output has a file name")
        .to_os_string();
    let path = canonical_parent.join(&file_name);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => {
            return Err(format!(
                "capsule output already exists at {}; refusing to replace it",
                path.display()
            ));
        }
    }
    Ok(PreparedCapsuleDestination {
        path,
        parent,
        file_name,
    })
}

#[cfg(not(unix))]
fn prepare_capsule_destination(_path: &Path) -> Result<PreparedCapsuleDestination, String> {
    Err(
        "secure capability-relative capsule creation is not implemented on this platform"
            .to_owned(),
    )
}

#[cfg(unix)]
fn write_create_only(
    destination: &PreparedCapsuleDestination,
    bytes: &[u8],
) -> Result<Vec<u8>, String> {
    if bytes.len() > MAX_PAIRING_CAPSULE_JSON_BYTES {
        return Err("capsule output exceeds its bounded document size".to_owned());
    }
    let selected_parent = fs::symlink_metadata(
        destination
            .path
            .parent()
            .expect("prepared capsule destination has a parent"),
    )
    .map_err(|error| format!("cannot recheck capsule output directory: {error}"))?;
    let pinned_parent = destination
        .parent
        .metadata()
        .map_err(|error| format!("cannot recheck pinned capsule output directory: {error}"))?;
    if selected_parent.file_type().is_symlink()
        || !selected_parent.is_dir()
        || !same_unix_file(&selected_parent, &pinned_parent)
    {
        return Err("capsule output directory changed before publication".to_owned());
    }

    let mut created = fs::File::from(
        openat(
            &destination.parent,
            &destination.file_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|error| {
            format!(
                "cannot create capsule output {}; refusing replacement: {error}",
                destination.path.display()
            )
        })?,
    );
    created.write_all(bytes).map_err(|error| {
        format!(
            "cannot persist capsule output {}; its partial create-only file may remain: {error}",
            destination.path.display()
        )
    })?;
    created.sync_all().map_err(|error| {
        format!(
            "cannot sync capsule output {}; its exact state is uncertain: {error}",
            destination.path.display()
        )
    })?;
    destination
        .parent
        .sync_all()
        .map_err(|error| format!("cannot sync capsule output directory: {error}"))?;
    let created_metadata = created
        .metadata()
        .map_err(|error| format!("cannot inspect created capsule output: {error}"))?;
    if !created_metadata.is_file() || created_metadata.len() != bytes.len() as u64 {
        return Err("created capsule output length is uncertain".to_owned());
    }

    let mut observed = fs::File::from(
        openat(
            &destination.parent,
            &destination.file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| format!("cannot reopen created capsule output: {error}"))?,
    );
    let observed_metadata = observed
        .metadata()
        .map_err(|error| format!("cannot inspect reopened capsule output: {error}"))?;
    if !observed_metadata.is_file() || !same_unix_file(&created_metadata, &observed_metadata) {
        return Err("created capsule output path no longer names the created file".to_owned());
    }
    let mut stored = Vec::with_capacity(bytes.len());
    (&mut observed)
        .take((MAX_PAIRING_CAPSULE_JSON_BYTES as u64).saturating_add(1))
        .read_to_end(&mut stored)
        .map_err(|error| format!("cannot reread created capsule output: {error}"))?;
    let observed_after = observed
        .metadata()
        .map_err(|error| format!("cannot recheck created capsule output: {error}"))?;
    let selected_parent_after = fs::symlink_metadata(
        destination
            .path
            .parent()
            .expect("prepared capsule destination has a parent"),
    )
    .map_err(|error| format!("cannot recheck capsule output directory: {error}"))?;
    if stored.len() > MAX_PAIRING_CAPSULE_JSON_BYTES
        || stored != bytes
        || !same_unix_file(&observed_metadata, &observed_after)
        || observed_after.len() != stored.len() as u64
        || selected_parent_after.file_type().is_symlink()
        || !selected_parent_after.is_dir()
        || !same_unix_file(&selected_parent_after, &pinned_parent)
    {
        return Err("persisted capsule output state is uncertain".to_owned());
    }
    Ok(stored)
}

#[cfg(not(unix))]
fn write_create_only(
    _destination: &PreparedCapsuleDestination,
    _bytes: &[u8],
) -> Result<Vec<u8>, String> {
    Err(
        "secure capability-relative capsule creation is not implemented on this platform"
            .to_owned(),
    )
}

fn parse_options(args: Vec<OsString>) -> Result<Vec<(String, OsString)>, String> {
    if args.len() % 2 != 0 {
        return Err(usage());
    }
    let allowed = [
        "--output",
        "--vault",
        "--blob-directory",
        "--event-directory",
        "--credential-file",
        "--display-name",
        "--biography",
        "--text",
        "--image",
        "--image-media-type",
        "--image-width",
        "--image-height",
        "--image-alt",
        "--accepted-device-head",
        "--confirm-high-impact",
        "--identity-id",
        "--request",
        "--review",
        "--pending",
        "--response-kit",
        "--confirm-summary-id",
    ];
    let mut options = Vec::new();
    for pair in args.chunks_exact(2) {
        let name = pair[0].to_str().ok_or_else(usage)?.to_owned();
        if !allowed.contains(&name.as_str())
            || options.iter().any(|(existing, _)| existing == &name)
        {
            return Err(usage());
        }
        options.push((name, pair[1].clone()));
    }
    Ok(options)
}

fn required_path(options: &[(String, OsString)], name: &str) -> Result<PathBuf, String> {
    options
        .iter()
        .find_map(|(key, value)| (key == name).then(|| PathBuf::from(value)))
        .ok_or_else(usage)
}

fn ensure_options(options: &[(String, OsString)], allowed: &[&str]) -> Result<(), String> {
    if options
        .iter()
        .all(|(name, _)| allowed.contains(&name.as_str()))
    {
        Ok(())
    } else {
        Err(usage())
    }
}

fn optional_path(options: &[(String, OsString)], name: &str) -> Option<PathBuf> {
    options
        .iter()
        .find_map(|(key, value)| (key == name).then(|| PathBuf::from(value)))
}

fn required_text(options: &[(String, OsString)], name: &str) -> Result<String, String> {
    optional_text(options, name).ok_or_else(usage)
}

fn optional_text(options: &[(String, OsString)], name: &str) -> Option<String> {
    options.iter().find_map(|(key, value)| {
        (key == name)
            .then(|| value.to_str().map(str::to_owned))
            .flatten()
    })
}

fn required_u16(options: &[(String, OsString)], name: &str) -> Result<u16, String> {
    required_text(options, name)?
        .parse::<u16>()
        .ok()
        .filter(|value| *value > 0 && *value <= 16_384)
        .ok_or_else(|| format!("{name} must be an integer from 1 through 16384"))
}

fn read_credential(path: &Path) -> Result<Credential, String> {
    Credential::new(read_bounded(path, MAX_CREDENTIAL_BYTES).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())
}

fn usage() -> String {
    "usage:\n  ion-client create --output DIR --credential-file FILE --display-name TEXT --text TEXT --confirm-high-impact delegate-device [--biography TEXT] [--image FILE --image-media-type image/png --image-width N --image-height N --image-alt TEXT]\n  ion-client recover --vault FILE --credential-file FILE --output DIR [--event-directory DIR] [--blob-directory DIR]\n  ion-client author-profile --vault FILE --credential-file FILE --output DIR --display-name TEXT [--biography TEXT] [--blob-directory DIR]\n  ion-client resolve-device-conflict --vault FILE --credential-file FILE --event-directory DIR --accepted-device-head HEX --output DIR --display-name TEXT --confirm-high-impact revoke-and-replace-device [--biography TEXT] [--blob-directory DIR]\n  ion-client export-pairing-continuity-capsule --identity-id HEX --event-directory DIR --output FILE\n  ion-client begin-device-pairing --identity-id HEX --event-directory DIR --credential-file FILE --output DIR\n  ion-client review-device-pairing --vault FILE --credential-file FILE --request FILE --output FILE [--event-directory DIR]\n  ion-client approve-device-pairing --vault FILE --credential-file FILE --request FILE --review FILE --confirm-summary-id HEX --output DIR [--event-directory DIR]\n  ion-client pack-pairing-response-capsule --response-kit DIR --output FILE\n  ion-client complete-device-pairing --pending FILE --credential-file FILE --response-kit DIR --output DIR\n  ion-client list-devices --vault FILE --credential-file FILE --output FILE [--event-directory DIR]\n\nPairing is proposed and unratified. On Unix, a public-only capsule export or pack operation creates a new file relative to a pinned output directory, rereads and self-verifies the shared provisional capsule format, and creates no signature or authority; other platforms fail closed until equivalent capability-relative creation exists. Installation B exports only the named public request file. A reviews exact unsigned delegation bytes, then approval advances the supplied private vault in place under a cooperative lock before publishing a vault-free response-v2 directory. B verifies the signed delegation and completes with a device-only vault. Pairing is not membership or an invitation. Copied stale vaults do not share a lock. General revocation remains blocked until Core 0.1 root actions use the same pre-signing boundary."
        .to_owned()
}
