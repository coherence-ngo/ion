// The web view sees queue entries and decisions. The native signer and its signatures stay here.
#[path = "../../../receipt/native/review_signer.rs"]
mod review_signer;
use super::{
    credential_permissions_restrictive, read_checked_input, receipt_handoff::client, same_file,
};
use ion_vault::{Credential, MAX_CONTAINER_BYTES, MAX_CREDENTIAL_BYTES};
use review_signer::{Reviewer, digest};
use serde_json::{Value, json};
use std::{collections::HashSet, io::Read, path::Path, sync::Mutex};
use tauri::async_runtime::spawn_blocking;

const NETWORK: &str = "https://ion.coherence.ngo/networks/receipt/";
type ResultText<T> = Result<T, String>;
#[derive(Default)]
pub(super) struct DeskState(Mutex<(String, HashSet<(String, bool)>)>);

fn signer(vault: &str, unlock: &str, identity: &str) -> ResultText<Reviewer> {
    let (sealed, vm) = read_checked_input(Path::new(vault), MAX_CONTAINER_BYTES, true)
        .map_err(|_| "Open your review identity again.")?;
    let (mut secret, cm) = read_checked_input(Path::new(unlock), MAX_CREDENTIAL_BYTES, false)
        .map_err(|_| "Open your review identity again.")?;
    if same_file(&vm, &cm) || !credential_permissions_restrictive(&cm) {
        return Err("Choose the separate private unlock file.".into());
    }
    let cred = Credential::new(std::mem::take(&mut *secret))
        .map_err(|_| "The unlock file could not be read.")?;
    let material =
        ion_vault::open(&sealed, &cred).map_err(|_| "Open your review identity again.")?;
    let signer = Reviewer::open(&material)
        .map_err(|_| "Choose an identity with an active review device.")?;
    if signer.identity != identity {
        return Err("Your identity changed. Reopen the review queue.".into());
    }
    Ok(signer)
}

fn read(response: reqwest::blocking::Response, limit: u64) -> ResultText<Value> {
    match response.status().as_u16() {
        200 => {}
        403 => return Err("This device does not have review access.".into()),
        404 | 409 => return Err("This listing changed. Refresh the queue to see it.".into()),
        429 => return Err("Too many checks. Try again in a minute.".into()),
        _ => return Err("Receipt is unavailable. Try again.".into()),
    }
    let mut bytes = Vec::new();
    response
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Could not read Receipt’s reply.")?;
    if bytes.len() as u64 > limit {
        return Err("Receipt returned too much data.".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "Receipt’s reply could not be read.".into())
}
fn command(
    client: &reqwest::blocking::Client,
    reviewer: &Reviewer,
    action: &str,
    target: &str,
    limit: u64,
) -> ResultText<Value> {
    let body = reviewer
        .sign(NETWORK, action, target)
        .map_err(|_| "This decision could not be signed.")?;
    let response = client
        .post(format!("{NETWORK}api/review"))
        .header("Content-Type", "application/json")
        .body(body.to_string())
        .send()
        .map_err(|_| "Could not reach Receipt. Check your connection.")?;
    read(response, limit)
}

#[tauri::command]
pub(super) async fn receipt_reviewer_identity() -> ResultText<Value> {
    spawn_blocking(|| {
        let remote = client().and_then(|client| {
            client.get(format!("{NETWORK}api/reviewer")).send().map_err(|_|"Receipt is offline.".into())
        });
        let value = match remote.and_then(|response|read(response,1024)) {
            Ok(value) => value,
            Err(_) => {
                // A first-time reviewer can see that the directory is offline. These public
                // build-time settings are only a display hint and never authorize an action.
                let built:Value=serde_json::from_str(include_str!("../../../receipt/wrangler.jsonc")).map_err(|_| "Review access is unavailable.")?;
                json!({"identity":built["vars"]["RECEIPT_REVIEWER_ID"],"key":built["vars"]["RECEIPT_REVIEWER_KEY"],"offline":true})
            }
        };
        if !value["identity"].as_str().is_some_and(digest)
            || !value["key"].as_str().is_some_and(digest)
        {
            return Err("Review access could not be checked.".into());
        }
        Ok(value)
    })
    .await
    .map_err(|_| "Review access could not be checked.")?
}

#[tauri::command]
pub(super) async fn receipt_review_queue(
    state: tauri::State<'_, DeskState>,
    vault_path: String,
    credential_path: String,
    identity: String,
) -> ResultText<Vec<Value>> {
    let owner = identity.clone();
    let rows = spawn_blocking(move || -> ResultText<Vec<Value>> {
        let signer = signer(&vault_path, &credential_path, &owner)?;
        let client = client()?;
        let mut rows = Vec::new();
        for action in ["pending", "pending-updates"] {
            let envelope = command(&client, &signer, action, "-", 4 * 1024 * 1024)?;
            let items = envelope["items"]
                .as_array()
                .filter(|items| items.len() <= 500)
                .ok_or("The review queue could not be read.")?;
            for row in items {
                let update = action == "pending-updates";
                if !row["id"].as_str().is_some_and(digest)
                    || !row["author"].as_str().is_some_and(digest)
                    || !row["title"].is_string()
                    || (update
                        && (!row["ask"].as_str().is_some_and(digest) || !row["note"].is_string()))
                    || (!update
                        && (!row["details"].is_string()
                            || !row["contact"].is_string()
                            || !row["cents"].is_u64()))
                {
                    return Err("Receipt returned an incomplete listing. Refresh the queue.".into());
                }
                let mut item = row.clone();
                item["kind"] = json!(if update { "update" } else { "request" });
                rows.push(item);
            }
        }
        Ok(rows)
    })
    .await
    .map_err(|_| "Could not read the review queue.")??;
    let targets = rows
        .iter()
        .filter_map(|row| {
            row["id"]
                .as_str()
                .map(|id| (id.to_owned(), row["kind"] == "update"))
        })
        .collect();
    *state.0.lock().map_err(|_| "Reopen the review queue.")? = (identity, targets);
    Ok(rows)
}

#[tauri::command]
pub(super) async fn receipt_review_decide(
    state: tauri::State<'_, DeskState>,
    vault_path: String,
    credential_path: String,
    identity: String,
    id: String,
    action: String,
) -> ResultText<String> {
    if !matches!(
        action.as_str(),
        "publish" | "publish-update" | "hide" | "hide-update"
    ) || !digest(&id)
    {
        return Err("Choose a listing and a decision.".into());
    }
    let target = (id.clone(), action.ends_with("-update"));
    {
        let listed = state.0.lock().map_err(|_| "Reopen the review queue.")?;
        if listed.0 != identity || !listed.1.contains(&target) {
            return Err("Refresh the queue before reviewing this listing.".into());
        }
    }
    let owner = identity.clone();
    let result = spawn_blocking(move || {
        let signer = signer(&vault_path, &credential_path, &owner)?;
        let decision = command(&client()?, &signer, &action, &id, 2048)?;
        let expected = if action.starts_with("publish") {
            "published"
        } else {
            "hidden"
        };
        if decision["id"] != id || decision["status"] != expected {
            return Err("The decision is unconfirmed. Refresh the queue.".into());
        }
        Ok::<String, String>(expected.into())
    })
    .await
    .map_err(|_| "The decision is unconfirmed. Refresh the queue.")??;
    let mut listed = state
        .0
        .lock()
        .map_err(|_| "Reopen the queue to see the result.")?;
    if listed.0 == identity {
        listed.1.remove(&target);
    }
    Ok(result)
}
