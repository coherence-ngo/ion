// Receipt is an application of ordinary signed Ion posts. Only this network can receive a reviewed proof.
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
#[cfg(target_os = "macos")]
use tauri::{Emitter, Manager};

const NETWORK: &str = "https://ion.coherence.ngo/networks/receipt/";
const HOST: &str = "ion.coherence.ngo";
const PRIVATE_CHAIN: &str = "This identity would have to share other posts. Choose an identity dedicated to public Receipt requests.";
type ResultText<T> = Result<T, String>;

#[derive(Default)]
pub(super) struct ReceiptState {
    incoming: Mutex<Option<String>>,
    transfer: Mutex<Option<String>>,
    proof: Mutex<Option<Submission>>,
}

#[derive(Clone)]
pub(super) struct Submission {
    id: String,
    endpoint: String,
    events: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ReceiptInspection {
    pub(super) identity: String,
    pub(super) id: Option<String>,
    pub(super) records: Vec<Row>,
}

#[derive(Serialize)]
pub(super) struct Row {
    label: String,
    detail: String,
    pub(super) id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    post: Option<String>,
}

fn digest_text(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn endpoint(text: &str) -> ResultText<String> {
    if text.len() > 6000 {
        return Err("Draft is too large.".into());
    }
    let v: Value = serde_json::from_str(text).map_err(|_| "Unreadable Receipt draft.")?;
    if v["v"] != 1 || v["network"] != NETWORK {
        return Err("This draft belongs to a different network.".into());
    }
    let keys = v.as_object().ok_or("Invalid Receipt draft.")?;
    let (fields, path): (&[&str], String) = match v["type"].as_str() {
        Some("receipt.ask")
            if v["currency"] == "AUD"
                && v["cents"]
                    .as_u64()
                    .is_some_and(|n| (1..=9_999_999_999).contains(&n))
                && ["title", "details", "contact"]
                    .iter()
                    .all(|k| v[k].is_string()) =>
        {
            (
                &[
                    "v", "type", "network", "title", "details", "contact", "cents", "currency",
                ],
                "api/asks".into(),
            )
        }
        Some("receipt.update")
            if v["ask"].as_str().is_some_and(digest_text)
                && v["note"].is_string()
                && (v["source"].is_string() || v["source"].is_null()) =>
        {
            (
                &["v", "type", "network", "ask", "note", "source"],
                format!("api/asks/{}/updates", v["ask"].as_str().unwrap()),
            )
        }
        _ => return Err("Unsupported Receipt draft.".into()),
    };
    if keys.len() != fields.len() || !fields.iter().all(|k| keys.contains_key(*k)) {
        return Err("Unexpected fields in this Receipt record.".into());
    }
    Ok(format!("{NETWORK}{path}"))
}

fn decode_url(url: &tauri::Url) -> Option<String> {
    let source = url.as_str();
    let encoded = source
        .strip_prefix("ion-receipt://review#d=")
        .or_else(|| source.strip_prefix("ion-receipt://review/#d="))?;
    if encoded.is_empty() || encoded.len() > 8000 {
        return None;
    }
    let data = String::from_utf8(URL_SAFE_NO_PAD.decode(encoded).ok()?).ok()?;
    endpoint(&data).ok()?;
    Some(data)
}

pub(super) fn on_run_event(_app: &tauri::AppHandle, _event: tauri::RunEvent) {
    #[cfg(target_os = "macos")]
    if let tauri::RunEvent::Opened { urls } = _event {
        if let Some(url) = urls.iter().find(|url| url.scheme() == "ion-receipt") {
            let state = _app.state::<ReceiptState>();
            let (slot, event, value) = if url.host_str() == Some("transfer") {
                let hash = url.fragment().unwrap_or_default();
                let valid = url.as_str().len() <= 3200 && (url.path() == "" || url.path() == "/")
                    && hash.starts_with("r=") && url.query().is_none();
                (&state.transfer, "receipt-transfer-ready", if valid {format!("https://ion.coherence.ngo/receipt/#{hash}")} else {String::new()})
            } else {
                (&state.incoming, "receipt-draft-ready", decode_url(url).unwrap_or_else(|| "Unrecognised Receipt link".into()))
            };
            if let Ok(mut pending) = slot.lock() {
                if pending.is_none() { *pending = Some(value); }
            }
            if let Some(window) = _app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
            let _ = _app.emit(event, ());
        }
    }
}

#[tauri::command]
pub(super) fn take_receipt_draft(state: tauri::State<'_, ReceiptState>) -> Option<String> {
    state.incoming.lock().ok()?.take()
}

#[tauri::command]
pub(super) fn take_receipt_transfer(state: tauri::State<'_, ReceiptState>) -> Option<String> {
    state.transfer.lock().ok()?.take()
}

pub(super) fn read_session(vault: &str, credential: &str) -> ResultText<ClientSession> {
    let (bytes, vm) = read_checked_input(Path::new(vault), MAX_CONTAINER_BYTES, true)
        .map_err(|_| "Could not open the selected vault.")?;
    let (mut key, km) = read_checked_input(Path::new(credential), MAX_CREDENTIAL_BYTES, false)
        .map_err(|_| "Could not open the unlock file.")?;
    if same_file(&vm, &km) || !credential_permissions_restrictive(&km) {
        return Err("Select the vault and its separate private unlock file.".into());
    }
    open_session(&bytes, std::mem::take(&mut *key), &[])
        .map_err(|_| "This file did not unlock that vault.".into())
}

fn chain_rows(session: &ClientSession, chain: &[ProviderSubmissionEvent]) -> ResultText<Vec<Row>> {
    if chain.len() > 48 || chain.iter().map(|e| e.bytes.len()).sum::<usize>() > 120 * 1024 {
        return Err("This signing history exceeds Receipt’s sharing limit. Use a dedicated public identity.".into());
    }
    let labels: Vec<_> = chain.iter().map(|e| e.event_id.to_string()).collect();
    let evidence: Vec<_> = chain
        .iter()
        .zip(&labels)
        .map(|(e, l)| Core01Evidence {
            label: l,
            bytes: &e.bytes,
        })
        .collect();
    let result = reconstruct_core_0_1(&evidence, &[], &[])
        .map_err(|_| "Could not check the signature history.")?;
    let identity = result
        .identities
        .first()
        .filter(|_| {
            result.identities.len() == 1 && result.status == ion_core::Core01SubjectStatus::Settled
        })
        .ok_or("Incomplete or conflicting signing history.")?;
    let mut rows = Vec::new();
    for e in result.event_results {
        let id = e.event_id.ok_or("Missing event identifier.")?;
        if !e.authoritative {
            return Err("The signing history could not be verified.".into());
        }
        let mut post = None;
        let (label, detail) = match e.kind.as_deref() {
            Some("identity.genesis") => (
                "Identity created",
                format!("Public identity {} and founding key.", identity.identity_id),
            ),
            Some("key.delegate") => {
                let d = identity
                    .devices
                    .iter()
                    .find(|d| d.delegation_event_id == id)
                    .ok_or("Unknown signing permission.")?;
                (
                    "Signing permission",
                    format!("Public key {} · {}", d.key_id, d.permitted_kinds.join(", ")),
                )
            }
            Some("key.revoke") => (
                "Signing permission withdrawn",
                "Public revocation record.".into(),
            ),
            Some("profile.update") => {
                // Reconstruct this exact revision, including historical profile values, before consent.
                let history = session
                    .provider_submission_chain(id)
                    .map_err(|_| "Incomplete profile history.")?;
                let part: Vec<_> = history
                    .iter()
                    .map(|entry| Core01Evidence {
                        label: "profile",
                        bytes: &entry.bytes,
                    })
                    .collect();
                let projection = reconstruct_core_0_1(&part, &[], &[])
                    .map_err(|_| "Unreadable profile history.")?;
                let p = &projection
                    .identities
                    .first()
                    .ok_or("Unreadable profile history.")?
                    .profile;
                if p.event_id != Some(id) {
                    return Err("This profile revision cannot be shown safely.".into());
                }
                (
                    "Public profile",
                    [
                        p.display_name.clone(),
                        p.biography.clone(),
                        p.avatar_manifest.map(|v| v.to_string()),
                    ]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" · "),
                )
            }
            Some("content.text.publish") => {
                let p = identity
                    .records
                    .iter()
                    .flat_map(|r| &r.publications)
                    .find(|p| p.event_id == id)
                    .ok_or(PRIVATE_CHAIN)?;
                if !p.image_manifests.is_empty() || endpoint(&p.text).is_err() {
                    return Err(PRIVATE_CHAIN.into());
                }
                post = Some(p.text.clone());
                ("Signed Receipt record", String::new())
            }
            _ => return Err(PRIVATE_CHAIN.into()),
        };
        rows.push(Row {
            label: label.into(),
            detail,
            id: id.to_string(),
            post,
        });
    }
    Ok(rows)
}

pub(super) fn inspect(
    session: &ClientSession,
    text: &str,
    expected: Option<&str>,
) -> ResultText<(ReceiptInspection, Option<Submission>)> {
    let destination = endpoint(text)?;
    let snapshot = session.snapshot();
    let identity = snapshot.identity_id.clone();
    let mut found = snapshot
        .records
        .iter()
        .flat_map(|r| &r.publications)
        .filter(|p| p.text == text && expected.is_none_or(|id| id == p.event_id));
    let exact = found.next();
    if found.next().is_some() {
        return Err("This identity has multiple matching signatures. Use the manual signed-file flow to choose one.".into());
    }
    let existing = exact.map(|p| p.event_id.clone());
    if expected.is_some() && existing.is_none() {
        return Err("That signed record could not be reopened in this vault.".into());
    }
    let target = match existing.as_deref() {
        Some(id) => id,
        None => {
            // Check the prior device chain before creating a signature that would disclose unrelated content.
            let device = snapshot
                .devices
                .iter()
                .find(|d| d.secret_present_on_this_installation && d.authoritative && !d.revoked)
                .ok_or("This vault needs an active signing key.")?;
            match device.observed_heads.as_slice() {
                [] => device.delegation_event_id.as_str(),
                [head] => head.as_str(),
                _ => return Err("The signing key has conflicting history.".into()),
            }
        }
    };
    let target = parse_digest32(target).map_err(|_| "Invalid event identifier.")?;
    let chain = session
        .provider_submission_chain(target)
        .map_err(|_| "Incomplete signing history.")?;
    let records = chain_rows(session, &chain)?;
    if existing.is_none() && chain.len() >= 48 {
        return Err("This identity has reached Receipt’s sharing limit.".into());
    }
    let packet = existing.as_ref().map(|id| Submission {
        id: id.clone(),
        endpoint: destination,
        events: chain
            .iter()
            .map(|e| BASE64_STANDARD.encode(&e.bytes))
            .collect(),
    });
    Ok((
        ReceiptInspection {
            identity,
            id: existing,
            records,
        },
        packet,
    ))
}

#[tauri::command]
pub(super) fn inspect_receipt_proof(
    state: tauri::State<'_, ReceiptState>,
    vault_path: String,
    credential_path: String,
    text: String,
    event_id: Option<String>,
) -> ResultText<ReceiptInspection> {
    let session = read_session(&vault_path, &credential_path)?;
    let (review, proof) = inspect(&session, &text, event_id.as_deref())?;
    *state.proof.lock().map_err(|_| "The review closed.")? = proof;
    Ok(review)
}

pub(super) fn client() -> ResultText<reqwest::blocking::Client> {
    let timeout = Duration::from_secs(10);
    let addrs = provider_transport::resolve_public_addresses(HOST, timeout)
        .map_err(|_| "Receipt is unreachable. Try again.")?;
    provider_transport::build_remote_client(HOST, &addrs, timeout)
        .map_err(|_| "Could not securely connect to Receipt.".into())
}
fn response_body(response: reqwest::blocking::Response) -> ResultText<Value> {
    let mut bytes = Vec::new();
    response
        .take(8193)
        .read_to_end(&mut bytes)
        .map_err(|_| "Could not read Receipt’s reply.")?;
    if bytes.len() > 8192 {
        return Err("Receipt’s reply was too large.".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "Receipt returned an unreadable response.".into())
}

#[tauri::command]
pub(super) async fn receipt_project(id: String) -> ResultText<Value> {
    if !digest_text(&id) {
        return Err("Invalid request identifier.".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let response = client()?
            .get(format!("{NETWORK}api/asks/{id}"))
            .send()
            .map_err(|_| "Could not check the original request.")?;
        if !response.status().is_success() {
            return Err("This request is unavailable. Reopen it from Receipt.".into());
        }
        let v = response_body(response)?;
        if v["id"] != id
            || !v["author"].as_str().is_some_and(digest_text)
            || !v["title"].is_string()
        {
            return Err("Could not verify the original organiser.".into());
        }
        Ok(json!({"title":v["title"],"author":v["author"]}))
    })
    .await
    .map_err(|_| "Request check interrupted.")?
}

#[tauri::command]
pub(super) async fn submit_receipt_proof(
    state: tauri::State<'_, ReceiptState>,
    id: String,
    check_only: Option<bool>,
) -> ResultText<String> {
    let check_only = check_only.unwrap_or(false);
    let packet = state
        .proof
        .lock()
        .map_err(|_| "Open the review again.")?
        .as_ref()
        .filter(|p| p.id == id)
        .cloned()
        .ok_or("Review this exact signed record first.")?;
    tauri::async_runtime::spawn_blocking(move || {
        let url = if check_only {
            format!("{}/status", packet.endpoint)
        } else {
            packet.endpoint
        };
        let response = client()?
            .post(url)
            .header("content-type", "application/json")
            .body(json!({"id":packet.id,"events":packet.events}).to_string())
            .send()
            .map_err(|_| {
                if check_only {
                    "Could not reach Receipt. The last checked status is still shown."
                } else {
                    "No confirmation from Receipt. Retry to send the same signed record."
                }
            })?;
        match response.status().as_u16() {
            200 | 202 => {}
            404 if check_only => {
                return Err("Receipt has no current status for this record.".into());
            }
            403 | 404 => return Err("The original request or organiser no longer matches.".into()),
            _ if check_only => {
                return Err(
                    "Receipt could not confirm the status. Try checking again later.".into(),
                );
            }
            429 => {
                return Err(
                    "Receipt’s review queue is busy. Retry this signed record later.".into(),
                );
            }
            _ => {
                return Err(
                    "Receipt did not confirm submission. You can retry the same signed record."
                        .into(),
                );
            }
        }
        let v = response_body(response)?;
        if v["id"] != packet.id {
            return Err("Receipt replied for a different record.".into());
        }
        match v["status"].as_str() {
            Some(s @ ("pending" | "published" | "hidden")) => Ok(s.into()),
            _ => Err("Receipt returned an unknown review state.".into()),
        }
    })
    .await
    .map_err(|_| "Submission interrupted. You can retry the same signature.")?
}

#[tauri::command]
pub(super) fn open_receipt_market(ask: Option<String>, update: Option<String>) -> ResultText<()> {
    let url = match (ask, update) {
        (None, None) => NETWORK.into(),
        (Some(a), None) if digest_text(&a) => format!("{NETWORK}?ask={a}"),
        (Some(a), Some(u)) if digest_text(&a) && digest_text(&u) => {
            format!("{NETWORK}?ask={a}&update={u}")
        }
        _ => return Err("Invalid Receipt address.".into()),
    };
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open")
            .arg(url)
            .spawn()
            .map_err(|_| "Could not open Receipt.")?;
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = url;
        Err("Open Receipt in your browser.".into())
    }
}
