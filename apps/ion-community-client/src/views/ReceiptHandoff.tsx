import { useEffect, useRef, useState } from "preact/hooks";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";
import { currentSigner, lastReview, readDraft, recordReview, reopen, useSigner, type Custody, type Draft, type ReceiptEntry, type ReviewState } from "../domain/receiptOrganiser";
import { formatAmount } from "../../../receipt/request.mjs";
import { cancelPendingOperation, confirmTextPublication, hasNativeBridge } from "../bridge/ionBridge";
import type { PreparedTextPublication, RecoveredIdentitySnapshot } from "../domain/types";
import "./receipt-handoff.css";

type Proof = {identity:string; id:string|null; records:{id:string;label:string;detail:string;post?:string}[]};
function describe(draft:Draft) {
  return draft.type==="receipt.ask" ? <><strong>{draft.title}</strong><p>{draft.details}</p><p>{formatAmount(draft.cents)} AUD goal · {draft.contact}</p></>
    : <><p>{draft.note}</p>{draft.source && <p>Source · {draft.source}</p>}</>;
}
function message(e:unknown) {
  if(typeof e==="string")return e;
  if(e instanceof Error)return e.message;
  const code=(e as {code?:string})?.code;
  if(code==="pending_operation_exists")return "Finish the other signing review in Ion, then reopen this draft.";
  if(code==="local_authorship_committed_queue_recovery_required"||code==="storage_state_uncertain")
    return "The local save needs checking. Reopen this draft with the same identity to look for its signature.";
  return "Ion could not finish this step. Check the vault and its unlock file, then try again.";
}

export function ReceiptHandoff() {
  const [raw,setRaw]=useState<string|null>(null);
  const held=useRef(false);
  const [error,setError]=useState("");
  const [busy,setBusy]=useState(false);
  const [project,setProject]=useState<{author:string;title:string}|null>(null);
  const [custody,setCustody]=useState<Custody|null>(null);
  const [prepared,setPrepared]=useState<PreparedTextPublication|null>(null);
  const [proof,setProof]=useState<Proof|null>(null);
  const [sent,setSent]=useState<ReviewState|null>(null);
  const [entry,setEntry]=useState<ReceiptEntry|null>(null);
  const [auto,setAuto]=useState(true);
  const [check,setCheck]=useState(0);
  const modal=useRef<HTMLDialogElement>(null);
  const working=useRef(false);
  const pending=useRef<string|null>(null);

  useEffect(()=>{
    if(!hasNativeBridge() || !/Mac/i.test(navigator.platform))return;
    let live=true; let stop:(()=>void)|undefined;
    async function take(){
      if(held.current||!live)return;
      held.current=true;
      let opened=false;
      try{
        const text=await invoke<string|null>("take_receipt_draft");
        if(live&&text){opened=true;setRaw(text);}
      } finally {if(!opened)held.current=false;}
    }
    // Listen first; macOS may deliver a URL before the window is ready.
    void listen("receipt-draft-ready",()=>{if(!modal.current?.open)void take();}).then(off=>{
      if(!live){off();return;} stop=off;void take();
    }).catch(()=>{});
    return ()=>{live=false;stop?.();};
  },[check]);

  useEffect(()=>{
    function resume(event:Event){
      if(held.current || working.current)return;
      const selected=(event as CustomEvent<ReceiptEntry>).detail;
      if(!selected || !currentSigner())return;
      held.current=true;setEntry(selected);setRaw(selected.text);
    }
    window.addEventListener(reopen,resume);
    return ()=>window.removeEventListener(reopen,resume);
  },[]);

  useEffect(()=>{
    if(!raw)return;
    let live=true;
    modal.current?.showModal();
    try{
      const draft=readDraft(raw);
      if(draft.type==="receipt.update") {
        void invoke<{author:string;title:string}>("receipt_project",{id:draft.ask})
          .then(p=>{if(live)setProject(p);}).catch(e=>{if(live)setError(message(e));});
      }
    }catch(e){setError(message(e));}
    return ()=>{live=false;};
  },[raw,check]);

  async function task(fn:()=>Promise<void>){
    if(working.current)return;
    working.current=true;setBusy(true);setError("");
    try{await fn();}catch(e){setError(message(e));}
    finally {working.current=false;setBusy(false);}
  }
  function inspect(paths:Custody,eventId:string|null=null){
    return invoke<Proof>("inspect_receipt_proof",{...paths,text:raw,eventId});
  }
  async function close(){
    if(working.current)return;
    if(pending.current){
      try{await cancelPendingOperation();}catch(e){setError(message(e));return;}
      pending.current=null;
    }
    modal.current?.close();
    if(proof?.id || entry)window.dispatchEvent(new Event("ion-receipt-saved"));
    setRaw(null);setEntry(null);setAuto(true);setCustody(null);setProject(null);setPrepared(null);setProof(null);setSent(null);setError("");
    held.current=false;setCheck(n=>n+1);
  }

  let draft:Draft|null=null;
  try{if(raw)draft=readDraft(raw);}catch{/* The review displays the validation error. */}
  const update=draft?.type==="receipt.update";
  async function selectSigner(paths:Custody,identity:string,exactId:string|null=null){
    if(!draft)return;
    const local=await inspect(paths,exactId);
    if(local.identity!==identity)throw Error("The selected vault has changed. Open your identity again.");
    if(project&&project.author!==local.identity)throw Error("This request belongs to another identity. Choose its organiser’s identity.");
    for(const row of local.records)if(row.post)readDraft(row.post);
    setCustody(paths);setProof(local);
    if(local.id){
      setSent(lastReview(local.id)?.state??null);
      return;
    }
    if(update&&!project)throw Error("Check the original request before signing an update.");
    const next=await invoke<PreparedTextPublication>("prepare_text_publication",{...paths,text:raw});
    pending.current=next.signingReview.summaryId;
    if(next.text!==raw || next.signingReview.kind!=="content.text.publish" || next.signingReview.issuerIdentity!==local.identity){
      await cancelPendingOperation();pending.current=null;
      throw Error("The identity or draft changed. Review it again.");
    }
    setPrepared(next);
  }
  useEffect(()=>{
    const active=currentSigner();
    if(!raw||!draft||!auto||!active||working.current||(update&&!project&&!entry))return;
    setAuto(false);
    void task(()=>selectSigner({vaultPath:active.vaultPath,credentialPath:active.credentialPath},active.snapshot.identity_id,entry?.id));
  },[raw,project,entry,auto]);

  if(!raw)return null;
  const choose=()=>task(async()=>{
    if(!draft || (update&&!project&&!entry))return;
    const vaultPath=await open({title:"Choose your Ion vault",multiple:false,filters:[{name:"Ion vault",extensions:["ionvault"]}]});
    if(typeof vaultPath!=="string")return;
    const credentialPath=await open({title:"Choose the unlock file for this vault",multiple:false});
    if(typeof credentialPath!=="string")return;
    const paths={vaultPath,credentialPath};
    const snapshot=await invoke<RecoveredIdentitySnapshot>("inspect_recovery",paths);
    if(pending.current){await cancelPendingOperation();pending.current=null;}
    setAuto(false);setPrepared(null);setCustody(null);setProof(null);setSent(null);
    await selectSigner(paths,snapshot.identity_id,entry?.id);
    useSigner(paths,snapshot);
  });
  const sign=()=>task(async()=>{
    if(!prepared||!custody)return;
    const summary=prepared.signingReview.summaryId;
    pending.current=null;setPrepared(null);
    const signed=await confirmTextPublication(summary);
    useSigner(custody,signed.snapshot);
    const result=await inspect(custody,signed.queueEntry.eventId);
    for(const row of result.records)if(row.post)readDraft(row.post);
    setProof(result);
  });
  const submit=(checkOnly:boolean)=>task(async()=>{
    if(!proof?.id)return;
    const state=await invoke<ReviewState>("submit_receipt_proof",{id:proof.id,checkOnly});
    if(state!=="pending"&&state!=="published"&&state!=="hidden")throw Error("Receipt returned an unknown state.");
    recordReview(proof.id,state);setSent(state);
  });
  const returnToSite=()=>task(async()=>{
    const published=sent==="published";
    await invoke("open_receipt_market",{ask:update&&draft?.type==="receipt.update"?draft.ask:published?proof?.id:null,
      update:published&&update?proof?.id:null});
  });
  const kind=update?"update":"request";
  return <dialog class="receipt-handoff" ref={modal} aria-labelledby="receipt-handoff-title"
    onCancel={e=>{e.preventDefault();void close();}}>
    <header><span>Receipt Network</span><button type="button" disabled={busy} onClick={()=>void close()}>Close</button></header>
    <h1 id="receipt-handoff-title">{sent?(sent==="pending"?"Submitted for review":sent==="published"?"Published":"No longer listed"):
      proof?.id?"Review what you’ll share":"Review your "+kind}</h1>
    {project && <p>Update for <strong>{project.title}</strong></p>}
    {draft && <section class="receipt-draft">{describe(draft)}</section>}
    {proof && <details><summary>Signing as {currentSigner()?.snapshot.profile.display_name || proof.identity.slice(0,10)}</summary><code>{proof.identity}</code></details>}
    {!sent&&proof?.id && <section><h2>What Receipt receives</h2>
      <p>Your signed {kind} and the records that show who signed it.</p>
      {proof.records.filter(r=>r.id!==proof.id && (r.post||r.label==="Public profile")).map(row=>
        <div key={row.id}><strong>{row.post?"Also included":"Public profile"}</strong>{row.post?describe(readDraft(row.post)):<p>{row.detail}</p>}</div>)}
      <details><summary>See all {proof.records.length} records</summary><ul>{proof.records.map(row=><li key={row.id}>{row.post ? (row.id===proof.id?<strong>This signed {kind}</strong>:describe(readDraft(row.post))) :
        <><strong>{row.label}</strong><p>{row.detail}</p></>}</li>)}</ul></details>
      <p>Your {kind} and identity can be public after approval.</p>
    </section>}
    {!sent&&draft&&(!update||project||proof?.id)&& <div class="receipt-handoff-actions">
      {proof?.id?<><button disabled={busy} onClick={()=>submit(false)}>Send to Receipt for review</button>
        <details><summary>Already sent this?</summary><p>Receipt can check these same records without submitting them again.</p>
          <button class="secondary-button" disabled={busy} onClick={()=>submit(true)}>Check previous submission</button></details></>:
      prepared?<><p>Ready to sign on this device. You’ll review what to share next.</p>
        <button disabled={busy} onClick={sign}>Sign this {kind}</button>
        <button class="secondary-button" disabled={busy} onClick={choose}>Change identity</button></>:
      <button disabled={busy} onClick={choose}>Choose signing identity</button>}
    </div>}
    {!sent&&update&&!project&&error&&<button disabled={busy} onClick={()=>{setError("");setCheck(n=>n+1);}}>Retry project check</button>}
    {sent && <><p>{sent==="pending"?"Receipt has your signed "+kind+". It’s waiting for approval.":sent==="published"?"This signed "+kind+" is public.":"Receipt has removed this "+kind+" from its public listing."}</p>
      {proof?.id && lastReview(proof.id) && <p>Last checked {new Date(lastReview(proof.id)!.time).toLocaleString()}</p>}
      <button disabled={busy} onClick={()=>submit(true)}>Check status</button>
      {sent==="published"&&<button disabled={busy} onClick={returnToSite}>Open published {kind}</button>}</>}
    <p role="status">{busy?"Working…":error}</p>
  </dialog>;
}
