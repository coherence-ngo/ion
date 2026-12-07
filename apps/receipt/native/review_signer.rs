// Shared by the local command-line reviewer and the desktop review desk.
// Operator signatures are specific to this application, network, action and record.
use ed25519_dalek::{Signer, SigningKey};
use ion_core::{Core01Evidence, Core01SubjectStatus, reconstruct_core_0_1};
use ion_vault::{KeyRole, Plaintext};
use serde_json::{Value, json};
use std::{
    error::Error,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub struct Reviewer {
    pub identity: String,
    device: SigningKey,
}
impl Reviewer {
    pub fn open(material: &Plaintext) -> Result<Self, Box<dyn Error>> {
        let inputs: Vec<_> = material
            .continuity_events()
            .iter()
            .map(|bytes| Core01Evidence {
                label: "vault",
                bytes,
            })
            .collect();
        let history = reconstruct_core_0_1(&inputs, &[], &[])?;
        let [identity] = history.identities.as_slice() else {
            return Err("Choose one review identity.".into());
        };
        if history.status != Core01SubjectStatus::Settled
            || identity.identity_id.as_bytes() != material.identity_id()
        {
            return Err("This identity's history is unsettled.".into());
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut devices = identity.devices.iter().filter_map(|device| {
            if !device.authoritative
                || device.revoked
                || device.authority_status != Core01SubjectStatus::Settled
                || device.scope.is_some()
                || device.expires_at_ms.is_some_and(|time| time <= now * 1000)
                || !device
                    .permitted_kinds
                    .iter()
                    .any(|k| k == "content.text.publish")
            {
                return None;
            }
            let secret = material
                .keys()
                .iter()
                .find(|k| k.role() == KeyRole::Device && k.key_id() == device.key_id.as_bytes())?;
            Some((device, secret))
        });
        let (device, secret) = devices.next().ok_or("No active local signing device.")?;
        if devices.next().is_some() {
            return Err("Use a review vault with one active local device.".into());
        }

        let device_key = SigningKey::from_bytes(secret.seed());
        if device_key.verifying_key().to_bytes() != device.public_key {
            return Err("The local signing key does not match its delegation.".into());
        }
        Ok(Self {
            identity: identity.identity_id.to_string(),
            device: device_key,
        })
    }
    pub fn enrollment(&self) -> Value {
        json!({"identity":self.identity,"key":hex(self.device.verifying_key().as_bytes())})
    }
    pub fn sign(&self, network: &str, action: &str, target: &str) -> Result<Value, Box<dyn Error>> {
        if network.len() > 500
            || !network.is_ascii()
            || network.chars().any(char::is_whitespace)
            || !network.ends_with("/networks/receipt/")
            || !(network.starts_with("https://")
                || network.starts_with("http://127.0.0.1:")
                || network.starts_with("http://localhost:"))
        {
            return Err("Choose the Receipt network on your own trusted host.".into());
        }
        match action {
            "pending" | "pending-updates" if target == "-" => (),
            "publish" | "publish-update" | "hide" | "hide-update" if digest(target) => (),
            _ => return Err("Unknown review action or target.".into()),
        }

        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let message = format!(
            "ion:receipt:directory-review:v1\n{network}\n{}\n{action}\n{target}\n{now}",
            self.identity
        );
        Ok(
            json!({"action":action,"target":target,"issued_at":now,"signature":hex(&self.device.sign(message.as_bytes()).to_bytes())}),
        )
    }
}
