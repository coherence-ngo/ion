import { useEffect, useRef, useState } from "preact/hooks";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";
import { askText, updateText } from "../../../receipt/network/asks.mjs";
import { formatAmount } from "../../../receipt/request.mjs";
import { cancelPendingOperation, confirmTextPublication, hasNativeBridge } from "../bridge/ionBridge";
import type { PreparedTextPublication } from "../domain/types";
import "./receipt-handoff.css";

type Ask = {type:"receipt.ask"; network:string; title:string; details:string; cents:number; contact:string};
type Update = {type:"receipt.update"; network:string; ask:string; note:string; source:string|null};
type Draft = Ask | Update;
type Proof = {identity:string; id:string|null; records:{id:string;label:string;detail:string;post?:string}[]};
type Custody = {vaultPath:string; credentialPath:string};
const network = "https://ion.coherence.ngo/networks/receipt/";
function readDraft(text:string): Draft {
  const d:Draft = JSON.parse(text);
  if (d?.network!==network ||
      (d.type==="receipt.ask"?askText(d):d.type==="receipt.update"?updateText(d):null)!==text)
    throw Error("This draft could not be reviewed.");
  return d;
}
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
  const [sent,setSent]=useState("");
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
    setRaw(null);setCustody(null);setProject(null);setPrepared(null);setProof(null);setSent("");setError("");
    held.current=false;setCheck(n=>n+1);
  }

  if(!raw)return null;
  let draft:Draft|null=null;
  try{draft=readDraft(raw);}catch{/* The visible error explains the rejection. */}
  const update=draft?.type==="receipt.update";
  const choose=()=>task(async()=>{
    if(!draft || (update&&!project))return;
    const vaultPath=await open({title:"Choose your organiser’s Ion vault",multiple:false,filters:[{name:"Ion vault",extensions:["ionvault"]}]});
    if(typeof vaultPath!=="string")return;
    const credentialPath=await open({title:"Choose the unlock file for this vault",multiple:false});
    if(typeof credentialPath!=="string")return;
    const paths={vaultPath,credentialPath};
    const local=await inspect(paths);
    if(project&&project.author!==local.identity)throw Error("This request belongs to another identity. Choose the original organiser’s vault.");
    for(const row of local.records)if(row.post)readDraft(row.post);
    setCustody(paths);setProof(local);
    if(!local.id) {
      const next=await invoke<PreparedTextPublication>("prepare_text_publication",{...paths,text:raw});
      pending.current=next.signingReview.summaryId;
      if(next.text!==raw || next.signingReview.kind!=="content.text.publish" || next.signingReview.issuerIdentity!==local.identity){
        await cancelPendingOperation();pending.current=null;
        throw Error("The identity or draft changed. Review it again.");
      }
      setPrepared(next);
    }
  });
  const sign=()=>task(async()=>{
    if(!prepared||!custody)return;
    const summary=prepared.signingReview.summaryId;
    pending.current=null;setPrepared(null);
    const signed=await confirmTextPublication(summary);
    const result=await inspect(custody,signed.queueEntry.eventId);
    for(const row of result.records)if(row.post)readDraft(row.post);
    setProof(result);
  });
  const send=()=>task(async()=>{
    if(proof?.id)setSent(await invoke<string>("submit_receipt_proof",{id:proof.id}));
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
    <h1 id="receipt-handoff-title">{sent?(sent==="pending"?"Submitted for review":sent==="published"?"Already published":"No longer listed"):
      proof?.id?"Review what you’ll share":"Review your "+kind}</h1>
    {project && <p>Update for <strong>{project.title}</strong></p>}
    {draft && <section class="receipt-draft">{describe(draft)}</section>}
    {!sent&&proof && <details><summary>Signing identity</summary><code>{proof.identity}</code></details>}
    {!sent&&proof?.id && <section><h2>Included records</h2>
      <p>Receipt receives these {proof.records.length} signed records. After review, your {kind} and Ion identity can be public.</p>
      <ul>{proof.records.map(row=><li key={row.id}>{row.post ? (row.id===proof.id?<strong>This signed {kind} (shown above)</strong>:describe(readDraft(row.post))) :
        <><strong>{row.label}</strong><p>{row.detail}</p></>}</li>)}</ul>
    </section>}
    {!sent&&draft&&(!update||project)&& <div class="receipt-handoff-actions">
      {proof?.id?<button disabled={busy} onClick={send}>Send to Receipt for review</button>:
      prepared?<><p>Your signature is saved on this device. You’ll see what goes to Receipt before sending.</p>
        <button disabled={busy} onClick={sign}>Sign this {kind}</button></>:
      <button disabled={busy} onClick={choose}>Choose signing identity</button>}
    </div>}
    {!sent&&update&&!project&&error&&<button disabled={busy} onClick={()=>{setError("");setCheck(n=>n+1);}}>Retry project check</button>}
    {sent && <><p>{sent==="pending"?"Receipt has your signed "+kind+". It will appear on the project page if approved.":sent==="published"?"This exact signed record is already public.":"Receipt has hidden this signed record."}</p>
      <button disabled={busy} onClick={returnToSite}>Return to Receipt</button></>}
    <p role="status">{busy?"Working…":error}</p>
  </dialog>;
}
