// Signs only the Receipt directory's bounded, domain-separated operator commands.
// The device is enrolled explicitly by the directory operator. No Ion event is authored.
#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use ion_core::{Core01Evidence, Core01SubjectStatus, reconstruct_core_0_1};
use ion_vault::{Credential, KeyRole, MAX_CREDENTIAL_BYTES, open_file, read_bounded};
use serde_json::{Value, json};
use std::{
    env,
    error::Error,
    path::Path,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn run() -> Result<Value, Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let (mode, vault, unlock, rest) = match args.as_slice() {
        [mode, vault, unlock, rest @ ..] => (mode, vault, unlock, rest),
        _ => {
            return Err(
                "Use identity VAULT UNLOCK or sign VAULT UNLOCK NETWORK ACTION TARGET.".into(),
            );
        }
    };
    let credential = Credential::new(read_bounded(Path::new(unlock), MAX_CREDENTIAL_BYTES)?)?;
    let material = open_file(Path::new(vault), &credential)?;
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
    let identity = identity.identity_id.to_string();
    let key = hex::encode(device.public_key);
    match (mode.as_str(), rest) {
        ("identity", []) => Ok(json!({"identity":identity,"key":key})),
        ("sign", [network, action, target]) => {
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
            match action.as_str() {
                "pending" | "pending-updates" if target == "-" => (),
                "publish" | "publish-update" | "hide" | "hide-update" if digest(target) => (),
                _ => return Err("Unknown review action or target.".into()),
            }
            let message = format!(
                "ion:receipt:directory-review:v1\n{network}\n{identity}\n{action}\n{target}\n{now}"
            );
            let signer = SigningKey::from_bytes(secret.seed());
            if signer.verifying_key().to_bytes() != device.public_key {
                return Err("The local signing key does not match its delegation.".into());
            }
            let signature = hex::encode(signer.sign(message.as_bytes()).to_bytes());
            Ok(json!({"action":action,"target":target,"issued_at":now,"signature":signature}))
        }
        _ => Err("Unknown review command.".into()),
    }
}
fn main() -> ExitCode {
    match run() {
        Ok(result) => {
            println!("{result}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
