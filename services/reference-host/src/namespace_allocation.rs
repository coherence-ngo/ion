//! Provider-local namespace quota policy and crash-conservative usage records.
//!
//! This module consumes only selectors already produced by the closed profile
//! verifier. Provider, policy, partition and usage identifiers remain outside
//! authored bytes and Core/profile reconstruction.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{MAX_DATA_BYTES, MAX_EVENTS, atomic_write, safe_digest};

const POLICY_SCHEMA: &str = "ion.provider-namespace-allocation@0.1";
const USAGE_SCHEMA: &str = "ion.provider-namespace-usage@0.1";
const POLICY_DOMAIN: &[u8] = b"ion:provider-namespace-allocation:v0\0";
const POLICY_ID_DOMAIN: &[u8] = b"ion:provider-namespace-allocation:id:v0\0";
const PARTITION_ID_DOMAIN: &[u8] = b"ion:provider-namespace-partition:v0\0";
const PROVIDER_ID_DOMAIN: &[u8] = b"ion:provider-id:v0\0";
const POLICY_STATEMENT: &str = "provider-local namespace service allocation; no identity membership capability validity custody or authority";
const MAX_POLICY_BYTES: usize = 64 * 1024;
const MAX_USAGE_BYTES: usize = 16 * 1024;
const MAX_ALLOCATIONS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    PolicyInvalid,
    PolicyUnsupported,
    NamespaceUnallocated,
    NamespaceQuotaExceeded,
    UsageInvalid,
    Persistence,
}

impl Failure {
    pub const fn message(self) -> &'static str {
        match self {
            Self::PolicyInvalid => "provider namespace allocation policy is invalid",
            Self::PolicyUnsupported => "provider namespace allocation policy is unsupported",
            Self::NamespaceUnallocated => "verified namespace is not allocated by this provider",
            Self::NamespaceQuotaExceeded => "provider namespace quota exceeded",
            Self::UsageInvalid => "provider namespace usage is unavailable or invalid",
            Self::Persistence => "provider namespace usage persistence failed",
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PolicyEnvelope {
    body: PolicyBody,
    signed_payload_hex: String,
    signature_hex: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PolicyBody {
    schema: String,
    provider_id: String,
    policy_nonce_hex: String,
    previous_policy_id: Option<String>,
    allocations: Vec<Allocation>,
    statement: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Allocation {
    pub profile_id: String,
    pub namespace_id: String,
    pub max_events: u64,
    pub max_retained_bytes: u64,
    pub partition_id: String,
}

#[derive(Debug, Clone)]
pub struct Policy {
    provider_id: String,
    policy_id: String,
    allocations: Vec<Allocation>,
}

#[derive(Debug, Clone)]
pub struct Charge {
    pub profile_id: String,
    pub namespace_id: String,
    pub events: u64,
    pub retained_bytes: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UsageRecord {
    schema: String,
    provider_id: String,
    profile_id: String,
    namespace_id: String,
    partition_id: String,
    events: u64,
    retained_bytes: u64,
    policy_id: String,
}

#[derive(Debug)]
pub struct PreparedUsage {
    path: PathBuf,
    bytes: Vec<u8>,
}

impl PreparedUsage {
    pub fn net_persistent_growth(&self) -> Result<u64, Failure> {
        let previous_length = match fs::symlink_metadata(&self.path) {
            Ok(metadata)
                if metadata.file_type().is_file() && !metadata.file_type().is_symlink() =>
            {
                metadata.len()
            }
            Ok(_) => return Err(Failure::UsageInvalid),
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(_) => return Err(Failure::UsageInvalid),
        };
        Ok((self.bytes.len() as u64).saturating_sub(previous_length))
    }

    pub fn into_parts(self) -> (PathBuf, Vec<u8>) {
        (self.path, self.bytes)
    }
}

pub struct Reservation {
    path: PathBuf,
    previous: Option<Vec<u8>>,
}

fn allowed_profile(value: &str) -> bool {
    matches!(value, "ion.dev-namespace@0.2" | "ion.dev-namespace@0.3")
}

fn sync_parent_directory(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "usage path has no parent"))?;
    File::open(parent)?.sync_all()
}

fn durable_usage_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    atomic_write(path, bytes)?;
    sync_parent_directory(path)
}

fn durable_usage_remove(path: &Path) -> io::Result<()> {
    fs::remove_file(path)?;
    sync_parent_directory(path)
}

fn provider_id(public_key: &[u8; 32]) -> String {
    hex::encode(Sha256::digest([PROVIDER_ID_DOMAIN, public_key].concat()))
}

fn partition_id(provider_id: &str, profile_id: &str, namespace_id: &str) -> Option<String> {
    let provider = hex::decode(provider_id).ok()?;
    let namespace = hex::decode(namespace_id).ok()?;
    if provider.len() != 32 || namespace.len() != 32 {
        return None;
    }
    Some(hex::encode(Sha256::digest(
        [
            PARTITION_ID_DOMAIN,
            provider.as_slice(),
            &[0],
            profile_id.as_bytes(),
            &[0],
            namespace.as_slice(),
        ]
        .concat(),
    )))
}

fn policy_id(payload: &[u8], signature: &[u8]) -> String {
    hex::encode(Sha256::digest(
        [POLICY_ID_DOMAIN, payload, signature].concat(),
    ))
}

fn policy_path(root: &Path) -> PathBuf {
    root.join("ops/namespace-allocation.json")
}

fn usage_path(root: &Path, partition_id: &str) -> PathBuf {
    root.join("ops/namespace-usage")
        .join(format!("{partition_id}.json"))
}

pub fn load_policy(
    root: &Path,
    public_key: &[u8; 32],
    required: bool,
) -> Result<Option<Policy>, Failure> {
    let path = policy_path(root);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound && !required => {
            let usage_directory = root.join("ops/namespace-usage");
            match fs::read_dir(usage_directory) {
                Ok(mut entries) => {
                    if entries.next().is_none() {
                        return Ok(None);
                    }
                    return Err(Failure::PolicyInvalid);
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                _ => return Err(Failure::PolicyInvalid),
            }
        }
        Err(_) => return Err(Failure::PolicyInvalid),
    };
    let metadata = fs::symlink_metadata(&path).map_err(|_| Failure::PolicyInvalid)?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || bytes.is_empty()
        || bytes.len() > MAX_POLICY_BYTES
        || bytes.len() as u64 != metadata.len()
    {
        return Err(Failure::PolicyInvalid);
    }
    let envelope: PolicyEnvelope =
        serde_json::from_slice(&bytes).map_err(|_| Failure::PolicyInvalid)?;
    if serde_json::to_vec(&envelope)
        .map(|encoded| encoded != bytes)
        .unwrap_or(true)
    {
        return Err(Failure::PolicyInvalid);
    }
    let payload = hex::decode(&envelope.signed_payload_hex).map_err(|_| Failure::PolicyInvalid)?;
    let signature_bytes =
        hex::decode(&envelope.signature_hex).map_err(|_| Failure::PolicyInvalid)?;
    if serde_json::to_vec(&envelope.body)
        .map(|encoded| encoded != payload)
        .unwrap_or(true)
        || envelope.signed_payload_hex != hex::encode(&payload)
        || envelope.signature_hex != hex::encode(&signature_bytes)
    {
        return Err(Failure::PolicyInvalid);
    }
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| Failure::PolicyInvalid)?;
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| Failure::PolicyInvalid)?;
    key.verify(&[POLICY_DOMAIN, payload.as_slice()].concat(), &signature)
        .map_err(|_| Failure::PolicyInvalid)?;

    let body = envelope.body;
    if body.schema != POLICY_SCHEMA {
        return Err(Failure::PolicyUnsupported);
    }
    if body.previous_policy_id.is_some() {
        return Err(Failure::PolicyUnsupported);
    }
    let expected_provider_id = provider_id(public_key);
    if body.provider_id != expected_provider_id
        || !safe_digest(&body.policy_nonce_hex)
        || body.allocations.is_empty()
        || body.allocations.len() > MAX_ALLOCATIONS
        || body.statement != POLICY_STATEMENT
    {
        return Err(Failure::PolicyInvalid);
    }
    for allocation in &body.allocations {
        if !allowed_profile(&allocation.profile_id) {
            return Err(Failure::PolicyUnsupported);
        }
        if !safe_digest(&allocation.namespace_id)
            || allocation.max_events == 0
            || allocation.max_events > MAX_EVENTS as u64
            || allocation.max_retained_bytes == 0
            || allocation.max_retained_bytes > MAX_DATA_BYTES
            || partition_id(
                &body.provider_id,
                &allocation.profile_id,
                &allocation.namespace_id,
            )
            .as_deref()
                != Some(allocation.partition_id.as_str())
        {
            return Err(Failure::PolicyInvalid);
        }
    }
    if !body.allocations.windows(2).all(|pair| {
        (&pair[0].profile_id, &pair[0].namespace_id) < (&pair[1].profile_id, &pair[1].namespace_id)
    }) {
        return Err(Failure::PolicyInvalid);
    }
    let policy = Policy {
        provider_id: body.provider_id,
        policy_id: policy_id(&payload, &signature_bytes),
        allocations: body.allocations,
    };
    audit_usage_state(root, &policy)?;
    Ok(Some(policy))
}

fn allocation<'a>(
    policy: &'a Policy,
    profile_id: &str,
    namespace_id: &str,
) -> Option<&'a Allocation> {
    policy.allocations.iter().find(|allocation| {
        allocation.profile_id == profile_id && allocation.namespace_id == namespace_id
    })
}

fn empty_usage(policy: &Policy, allocation: &Allocation) -> UsageRecord {
    UsageRecord {
        schema: USAGE_SCHEMA.to_owned(),
        provider_id: policy.provider_id.clone(),
        profile_id: allocation.profile_id.clone(),
        namespace_id: allocation.namespace_id.clone(),
        partition_id: allocation.partition_id.clone(),
        events: 0,
        retained_bytes: 0,
        policy_id: policy.policy_id.clone(),
    }
}

fn load_usage(
    root: &Path,
    policy: &Policy,
    allocation: &Allocation,
) -> Result<UsageRecord, Failure> {
    let path = usage_path(root, &allocation.partition_id);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(empty_usage(policy, allocation));
        }
        Err(_) => return Err(Failure::UsageInvalid),
    };
    let metadata = fs::symlink_metadata(&path).map_err(|_| Failure::UsageInvalid)?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || bytes.is_empty()
        || bytes.len() > MAX_USAGE_BYTES
        || bytes.len() as u64 != metadata.len()
    {
        return Err(Failure::UsageInvalid);
    }
    let usage: UsageRecord = serde_json::from_slice(&bytes).map_err(|_| Failure::UsageInvalid)?;
    if serde_json::to_vec(&usage)
        .map(|encoded| encoded != bytes)
        .unwrap_or(true)
        || usage.schema != USAGE_SCHEMA
        || usage.provider_id != policy.provider_id
        || usage.profile_id != allocation.profile_id
        || usage.namespace_id != allocation.namespace_id
        || usage.partition_id != allocation.partition_id
        || usage.policy_id != policy.policy_id
        || usage.events > allocation.max_events
        || usage.retained_bytes > allocation.max_retained_bytes
    {
        return Err(Failure::UsageInvalid);
    }
    Ok(usage)
}

pub fn audit_usage_state(root: &Path, policy: &Policy) -> Result<usize, Failure> {
    let directory = root.join("ops/namespace-usage");
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(_) => return Err(Failure::UsageInvalid),
    };
    let known: BTreeSet<_> = policy
        .allocations
        .iter()
        .map(|allocation| allocation.partition_id.as_str())
        .collect();
    let mut count = 0;
    for entry in entries {
        let entry = entry.map_err(|_| Failure::UsageInvalid)?;
        if !entry
            .file_type()
            .map_err(|_| Failure::UsageInvalid)?
            .is_file()
        {
            return Err(Failure::UsageInvalid);
        }
        let name = entry.file_name();
        let name = name.to_str().ok_or(Failure::UsageInvalid)?;
        let partition = name.strip_suffix(".json").ok_or(Failure::UsageInvalid)?;
        if !known.contains(partition) {
            return Err(Failure::UsageInvalid);
        }
        let allocation = policy
            .allocations
            .iter()
            .find(|candidate| candidate.partition_id == partition)
            .ok_or(Failure::UsageInvalid)?;
        load_usage(root, policy, allocation)?;
        count += 1;
        if count > MAX_ALLOCATIONS {
            return Err(Failure::UsageInvalid);
        }
    }
    Ok(count)
}

pub fn prepare_usage(
    root: &Path,
    policy: Option<&Policy>,
    charges: &[Charge],
) -> Result<Vec<PreparedUsage>, Failure> {
    let Some(policy) = policy else {
        return Ok(Vec::new());
    };
    let mut grouped = BTreeMap::<(&str, &str), (u64, u64)>::new();
    for charge in charges {
        if !allowed_profile(&charge.profile_id) || !safe_digest(&charge.namespace_id) {
            return Err(Failure::PolicyUnsupported);
        }
        let entry = grouped
            .entry((&charge.profile_id, &charge.namespace_id))
            .or_default();
        entry.0 = entry
            .0
            .checked_add(charge.events)
            .ok_or(Failure::NamespaceQuotaExceeded)?;
        entry.1 = entry
            .1
            .checked_add(charge.retained_bytes)
            .ok_or(Failure::NamespaceQuotaExceeded)?;
    }
    let mut prepared = Vec::with_capacity(grouped.len());
    for ((profile_id, namespace_id), (events, retained_bytes)) in grouped {
        let allocation =
            allocation(policy, profile_id, namespace_id).ok_or(Failure::NamespaceUnallocated)?;
        let mut usage = load_usage(root, policy, allocation)?;
        usage.events = usage
            .events
            .checked_add(events)
            .ok_or(Failure::NamespaceQuotaExceeded)?;
        usage.retained_bytes = usage
            .retained_bytes
            .checked_add(retained_bytes)
            .ok_or(Failure::NamespaceQuotaExceeded)?;
        if usage.events > allocation.max_events
            || usage.retained_bytes > allocation.max_retained_bytes
        {
            return Err(Failure::NamespaceQuotaExceeded);
        }
        prepared.push(PreparedUsage {
            path: usage_path(root, &allocation.partition_id),
            bytes: serde_json::to_vec(&usage).map_err(|_| Failure::UsageInvalid)?,
        });
    }
    Ok(prepared)
}

pub fn reserve_usage(prepared: Vec<PreparedUsage>) -> Result<Vec<Reservation>, Failure> {
    let mut reservations = Vec::with_capacity(prepared.len());
    for update in prepared {
        let previous = match fs::read(&update.path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(_) => {
                rollback_usage(reservations);
                return Err(Failure::Persistence);
            }
        };
        let reservation = Reservation {
            path: update.path,
            previous,
        };
        if durable_usage_write(&reservation.path, &update.bytes).is_err() {
            // The rename may already have succeeded before a directory sync
            // failed, so include this update in the best-effort rollback.
            reservations.push(reservation);
            rollback_usage(reservations);
            return Err(Failure::Persistence);
        }
        reservations.push(reservation);
    }
    Ok(reservations)
}

pub fn rollback_usage(mut reservations: Vec<Reservation>) {
    for reservation in reservations.drain(..).rev() {
        match reservation.previous {
            Some(bytes) => {
                let _ = durable_usage_write(&reservation.path, &bytes);
            }
            None => {
                let _ = durable_usage_remove(&reservation.path);
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn test_partition_id(provider_id: &str, profile_id: &str, namespace_id: &str) -> String {
    partition_id(provider_id, profile_id, namespace_id).expect("valid test selector")
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn temporary_root(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "ion-reference-host-namespace-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    fn test_policy() -> (Policy, Allocation) {
        let provider_id = "11".repeat(32);
        let profile_id = "ion.dev-namespace@0.3".to_owned();
        let namespace_id = "22".repeat(32);
        let allocation = Allocation {
            partition_id: partition_id(&provider_id, &profile_id, &namespace_id)
                .expect("valid test partition"),
            profile_id,
            namespace_id,
            max_events: 10,
            max_retained_bytes: 10_000,
        };
        (
            Policy {
                provider_id,
                policy_id: "33".repeat(32),
                allocations: vec![allocation.clone()],
            },
            allocation,
        )
    }

    #[test]
    fn signed_policy_with_unknown_profile_is_unsupported() {
        let root = temporary_root("unsupported-profile");
        let signing_key = SigningKey::from_bytes(&[41; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let provider_id = provider_id(&public_key);
        let profile_id = "ion.dev-namespace@9.9".to_owned();
        let namespace_id = "44".repeat(32);
        let body = PolicyBody {
            schema: POLICY_SCHEMA.to_owned(),
            provider_id: provider_id.clone(),
            policy_nonce_hex: "55".repeat(32),
            previous_policy_id: None,
            allocations: vec![Allocation {
                partition_id: partition_id(&provider_id, &profile_id, &namespace_id)
                    .expect("valid test partition"),
                profile_id,
                namespace_id,
                max_events: 1,
                max_retained_bytes: 1,
            }],
            statement: POLICY_STATEMENT.to_owned(),
        };
        let payload = serde_json::to_vec(&body).expect("policy body JSON");
        let signature = signing_key.sign(&[POLICY_DOMAIN, payload.as_slice()].concat());
        let envelope = PolicyEnvelope {
            body,
            signed_payload_hex: hex::encode(&payload),
            signature_hex: hex::encode(signature.to_bytes()),
        };
        let path = policy_path(&root);
        fs::create_dir_all(path.parent().expect("policy parent")).expect("policy directory");
        fs::write(
            &path,
            serde_json::to_vec(&envelope).expect("policy envelope JSON"),
        )
        .expect("policy file");

        assert_eq!(
            load_policy(&root, &public_key, true).unwrap_err(),
            Failure::PolicyUnsupported
        );

        fs::remove_dir_all(root).expect("remove namespace test root");
    }

    #[test]
    fn persisted_usage_above_its_allocation_is_invalid() {
        let root = temporary_root("over-quota-usage");
        let signing_key = SigningKey::from_bytes(&[42; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let provider_id = provider_id(&public_key);
        let profile_id = "ion.dev-namespace@0.3".to_owned();
        let namespace_id = "22".repeat(32);
        let allocation = Allocation {
            partition_id: partition_id(&provider_id, &profile_id, &namespace_id)
                .expect("valid test partition"),
            profile_id,
            namespace_id,
            max_events: 10,
            max_retained_bytes: 10_000,
        };
        let body = PolicyBody {
            schema: POLICY_SCHEMA.to_owned(),
            provider_id: provider_id.clone(),
            policy_nonce_hex: "66".repeat(32),
            previous_policy_id: None,
            allocations: vec![allocation.clone()],
            statement: POLICY_STATEMENT.to_owned(),
        };
        let payload = serde_json::to_vec(&body).expect("policy body JSON");
        let signature = signing_key.sign(&[POLICY_DOMAIN, payload.as_slice()].concat());
        let signature_bytes = signature.to_bytes();
        let envelope = PolicyEnvelope {
            body,
            signed_payload_hex: hex::encode(&payload),
            signature_hex: hex::encode(signature_bytes),
        };
        let policy_path = policy_path(&root);
        fs::create_dir_all(policy_path.parent().expect("policy parent")).expect("policy directory");
        fs::write(
            policy_path,
            serde_json::to_vec(&envelope).expect("policy envelope JSON"),
        )
        .expect("policy file");
        fs::create_dir_all(root.join("ops/namespace-usage")).expect("usage directory");
        let path = usage_path(&root, &allocation.partition_id);
        let mut usage = UsageRecord {
            schema: USAGE_SCHEMA.to_owned(),
            provider_id,
            profile_id: allocation.profile_id.clone(),
            namespace_id: allocation.namespace_id.clone(),
            partition_id: allocation.partition_id.clone(),
            events: 0,
            retained_bytes: 0,
            policy_id: policy_id(&payload, &signature_bytes),
        };

        usage.events = allocation.max_events + 1;
        fs::write(&path, serde_json::to_vec(&usage).expect("usage JSON"))
            .expect("over-event usage file");
        assert_eq!(
            load_policy(&root, &public_key, true).unwrap_err(),
            Failure::UsageInvalid
        );

        usage.events = 0;
        usage.retained_bytes = allocation.max_retained_bytes + 1;
        fs::write(&path, serde_json::to_vec(&usage).expect("usage JSON"))
            .expect("over-byte usage file");
        assert_eq!(
            load_policy(&root, &public_key, true).unwrap_err(),
            Failure::UsageInvalid
        );

        fs::remove_dir_all(root).expect("remove namespace test root");
    }

    #[test]
    fn reservation_and_rollback_restore_exact_usage_bytes() {
        let root = temporary_root("durable-rollback");
        let (policy, allocation) = test_policy();
        let charge = |events, retained_bytes| Charge {
            profile_id: allocation.profile_id.clone(),
            namespace_id: allocation.namespace_id.clone(),
            events,
            retained_bytes,
        };

        let initial =
            prepare_usage(&root, Some(&policy), &[charge(1, 100)]).expect("prepare initial usage");
        let created = reserve_usage(initial).expect("reserve initial usage");
        assert_eq!(load_usage(&root, &policy, &allocation).unwrap().events, 1);
        rollback_usage(created);
        assert!(!usage_path(&root, &allocation.partition_id).exists());

        reserve_usage(prepare_usage(&root, Some(&policy), &[charge(1, 100)]).unwrap())
            .expect("establish prior usage");
        let prior = fs::read(usage_path(&root, &allocation.partition_id)).unwrap();
        let replacement =
            reserve_usage(prepare_usage(&root, Some(&policy), &[charge(2, 200)]).unwrap())
                .expect("reserve replacement usage");
        assert_eq!(load_usage(&root, &policy, &allocation).unwrap().events, 3);
        rollback_usage(replacement);
        assert_eq!(
            fs::read(usage_path(&root, &allocation.partition_id)).unwrap(),
            prior
        );

        fs::remove_dir_all(root).expect("remove namespace test root");
    }
}
