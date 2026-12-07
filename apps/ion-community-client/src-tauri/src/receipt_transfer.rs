// A private receipt is a portable proof assembled locally. No directory or provider is contacted.
use super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

struct TransferHistory {
    events: Vec<String>,
    reconstruction: ion_core::Core01Reconstruction,
}

fn history(
    session: &ClientSession,
    receiver: &str,
    reference: &str,
) -> Result<Option<TransferHistory>, String> {
    if session.snapshot().identity_id != receiver {
        return Err("Open the receiver’s Ion identity for this transfer.".into());
    }
    if reference.len() != 13
        || !reference.starts_with('R')
        || !reference[1..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    {
        return Err("This transfer reference is invalid.".into());
    }
    let mut targets = Vec::new();
    for record in &session.snapshot().records {
        for post in &record.publications {
            let Ok(body) = serde_json::from_str::<Value>(&post.text) else {
                continue;
            };
            if body["ref"] != reference
                || !matches!(
                    body["type"].as_str(),
                    Some("receipt.received" | "receipt.corrected")
                )
            {
                continue;
            }
            if record.state != DiagnosticState::AuthoritativeWithinScope
                || record.current_publication.as_deref() != Some(&post.event_id)
                || !post.image_manifests.is_empty()
            {
                return Err("This transfer has changed or conflicting records. Check the original and its signed history.".into());
            }
            targets.push(parse_digest32(&post.event_id).map_err(|_| "Invalid receipt record.")?);
        }
    }
    if targets.is_empty() {
        return Ok(None);
    }
    if targets.len() > 256 {
        return Err("This receipt exceeds the portable proof limit.".into());
    }
    let mut unique = BTreeMap::new();
    let mut size = 0;
    for target in targets.into_iter().rev() {
        if unique.contains_key(&target) {
            continue;
        }
        for e in session
            .provider_submission_chain(target)
            .map_err(|_| "This vault is missing part of the signing history.")?
        {
            if unique.contains_key(&e.event_id) {
                continue;
            }
            size += e.bytes.len();
            if unique.len() >= 256 || size > 2 * 1024 * 1024 {
                return Err("This receipt exceeds the portable proof limit.".into());
            }
            unique.insert(e.event_id, e.bytes);
        }
    }
    let events: Vec<_> = unique.into_values().collect();
    let labels: Vec<_> = (0..events.len()).map(|i| format!("event-{i}")).collect();
    let inputs: Vec<_> = events
        .iter()
        .zip(&labels)
        .map(|(bytes, label)| Core01Evidence { label, bytes })
        .collect();
    let reconstruction =
        reconstruct_core_0_1(&inputs, &[], &[]).map_err(|_| "Could not verify this receipt.")?;
    if reconstruction.status != ion_core::Core01SubjectStatus::Settled
        || reconstruction
            .event_results
            .iter()
            .any(|e| !e.authoritative || e.status != ion_core::Core01SubjectStatus::Settled)
    {
        return Err("The signing history is incomplete or conflicting.".into());
    }
    Ok(Some(TransferHistory {
        events: events.iter().map(|b| BASE64_STANDARD.encode(b)).collect(),
        reconstruction,
    }))
}

#[tauri::command]
pub(super) fn inspect_private_transfer(
    vault_path: String,
    credential_path: String,
    receiver: String,
    reference: String,
) -> Result<Option<Value>, String> {
    let session = receipt_handoff::read_session(&vault_path, &credential_path)?;
    Ok(history(&session,&receiver,&reference)?.map(|h|json!({
        "proof":{"format":"ion-receipt-proof/1","events":h.events},"reconstruction":h.reconstruction
    })))
}

#[tauri::command]
pub(super) fn save_private_transfer_proof(
    vault_path: String,
    credential_path: String,
    receiver: String,
    reference: String,
    reviewed_events: Vec<String>,
    destination: String,
) -> Result<(), String> {
    if reviewed_events.len() > 256
        || reviewed_events.iter().map(String::len).sum::<usize>() > 2_800_000
    {
        return Err("Invalid proof.".into());
    }
    let session = receipt_handoff::read_session(&vault_path, &credential_path)?;
    let h = history(&session, &receiver, &reference)?.ok_or("No signed receipt found.")?;
    if h.events != reviewed_events {
        return Err("This receipt changed. Review it again before saving.".into());
    }
    let path = Path::new(&destination);
    if path.extension() != Some(OsStr::new("json")) {
        return Err("Save the proof as a JSON file.".into());
    }
    let path =
        validate_new_destination(path, false).map_err(|_| "Choose a new file for the proof.")?;
    let data = serde_json::to_vec(&json!({"format":"ion-receipt-proof/1","events":h.events}))
        .map_err(|_| "Invalid proof.")?;
    write_new_synced(&path, &data)
        .map_err(|_| "Could not save this proof. Choose a new file.".into())
}
