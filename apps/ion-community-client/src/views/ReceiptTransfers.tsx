import {useEffect,useRef,useState} from "preact/hooks";
import {invoke} from "@tauri-apps/api/core";
import {listen} from "@tauri-apps/api/event";
import {save} from "@tauri-apps/plugin-dialog";
import {cancelPendingOperation,confirmTextPublication,hasNativeBridge,inspectRecoveryMaterial} from "../bridge/ionBridge";
import {currentSigner,useSigner,type Custody} from "../domain/receiptOrganiser";
import type {PreparedTextPublication} from "../domain/types";
import {formatAmount,newRequest,parseLink,readAmount,requestLink,signedText,type TransferRequest} from "../../../receipt/request.mjs";
import {signedReceiptLink,unpack,type ReceiptProof} from "../../../receipt/proof.mjs";
import {verifyReconstructedReceipt,type InspectedReceipt} from "../../../receipt/verify.mjs";
import "./receipt-transfers.css";

const site="https://ion.coherence.ngo/receipt/";
type History={proof:ReceiptProof; receipt:InspectedReceipt};
async function lookup(paths:Custody,r:TransferRequest):Promise<History|null> {
  const packet=await invoke<{proof:ReceiptProof;reconstruction:unknown}|null>("inspect_private_transfer",
    {vaultPath:paths.vaultPath,credentialPath:paths.credentialPath,receiver:r.receiver,reference:r.ref});
  if(!packet)return null;
  const receipt=await verifyReconstructedReceipt(packet.reconstruction,r,unpack(packet.proof),{includeSharing:true,includeHistory:true});
  return {proof:packet.proof,receipt};
}
function readable(error:unknown) {
  if(error instanceof Error)return error.message;
  if(typeof error==="string")return error;
  const code=(error as {code?:string})?.code;
  if(code==="pending_operation_exists")return "Finish the other signing review first.";
  return "Ion couldn’t finish this step. Reopen the original request and check its latest receipt.";
}

export function ReceiptTransfers() {
  const [opened,setOpened]=useState(false);
  const [request,setRequest]=useState<TransferRequest|null>(null);
  const [known,setKnown]=useState("");
  const [input,setInput]=useState("");
  const [history,setHistory]=useState<History|null>(null);
  const [checked,setChecked]=useState(false);
  const [matched,setMatched]=useState(false);
  const [correct,setCorrect]=useState(false);
  const [amount,setAmount]=useState("");
  const [consent,setConsent]=useState(false);
  const [prepared,setPrepared]=useState<PreparedTextPublication|null>(null);
  const [message,setMessage]=useState("");
  const [manualCopy,setManualCopy]=useState("");
  const [busy,setBusy]=useState(false);
  const working=useRef(false);
  const visible=useRef(false);
  const modal=useRef<HTMLDialogElement>(null);
  const originalFocus=useRef<HTMLElement|null>(null);

  function reset() {
    setInput("");setRequest(null);setKnown("");setHistory(null);setChecked(false);setMatched(false);setCorrect(false);
    setAmount("");setConsent(false);setPrepared(null);setMessage("");setManualCopy("");
  }
  function begin(link?:string) {
    if(visible.current)return;
    originalFocus.current=document.activeElement as HTMLElement;reset();visible.current=true;setOpened(true);
    if(link!==undefined) {
      try {
        const url=new URL(link);
        const parts=new URLSearchParams(url.hash.slice(1));
        const seen=parts.get("known");
        if([...parts.keys()].some(k=>k!=="r"&&k!=="known")||parts.getAll("r").length!==1||parts.getAll("known").length>1||
            (seen!==null&&!/^[a-f0-9]{64}$/.test(seen)))throw Error();
        url.hash="r="+parts.get("r");const r=parseLink(url.href);if(!r)throw Error();
        setKnown(seen||"");setRequest(r);
      }catch{setMessage("This transfer link is incomplete. Open the original request instead.");}
    }
  }
  useEffect(()=>{
    if(!hasNativeBridge()||!/Mac/i.test(navigator.platform))return;
    let live=true,reading=false;let off:(()=>void)|undefined;
    const take=async()=>{
      if(!live||reading||visible.current||document.querySelector("dialog[open]"))return;
      reading=true;
      try{const value=await invoke<string|null>("take_receipt_transfer");if(live&&value!==null)begin(value);}
      finally{reading=false;}
    };
    const start=()=>begin();
    const retry=()=>{queueMicrotask(()=>{void take();});};
    window.addEventListener("ion-receipt-transfers-open",start);
    document.addEventListener("close",retry,true);
    void listen("receipt-transfer-ready",retry).then(stop=>{if(!live){stop();return;}off=stop;return take();}).catch(()=>{});
    return ()=>{live=false;off?.();window.removeEventListener("ion-receipt-transfers-open",start);document.removeEventListener("close",retry,true);};
  },[]);
  useEffect(()=>{if(opened)modal.current?.showModal();},[opened]);

  async function run(fn:()=>Promise<void>) {
    if(working.current)return;working.current=true;setBusy(true);setMessage("");setManualCopy("");
    try{await fn();}catch(error){setMessage(readable(error));}finally{working.current=false;setBusy(false);}
  }
  async function close(){
    if(working.current)return;
    if(prepared){try{await cancelPendingOperation();}catch(error){setMessage(readable(error));return;}}
    visible.current=false;modal.current?.close();setOpened(false);reset();originalFocus.current?.focus();
  }
  async function identify(receiver?:string) {
    let active=currentSigner();
    if(!active || (receiver && active.snapshot.identity_id!==receiver)){
      if(!await inspectRecoveryMaterial())throw Error("Choose the receiver’s vault and unlock file to continue.");
      active=currentSigner();
    }
    if(!active || (receiver && active.snapshot.identity_id!==receiver))throw Error("The identity you opened belongs to a different receiver.");
    return active;
  }
  async function load(r:TransferRequest,expected=known) {
    const signer=await identify(r.receiver);
    const found=await lookup(signer,r);
    if(expected && !found?.receipt.receiptIds.includes(expected))throw Error("This vault and the shared receipt show different histories. Open the latest receiver vault and request.");
    setHistory(found);setChecked(true);setConsent(false);setMatched(false);setCorrect(false);return found;
  }
  async function create(e:SubmitEvent) {
    e.preventDefault();const data=new FormData(e.currentTarget as HTMLFormElement);
    await run(async()=>{
      const signer=await identify();
      const r=newRequest({receiver:signer.snapshot.identity_id,name:String(data.get("name")||""),payid:String(data.get("payid")||""),amount:String(data.get("amount")||"")});
      setRequest(r);setKnown("");setChecked(true);setMessage("Request ready. Keep its link to return after the transfer.");
    });
  }
  async function openLink(e:SubmitEvent) {
    e.preventDefault();
    await run(async()=>{
      const r=parseLink(input.trim());if(!r)throw Error("Paste the original Receipt transfer link.");
      const embedded=new URL(input.trim()).hash.includes("&p=");
      if(embedded)throw Error("Open this signed link in your browser and choose Open transfer in Ion, or paste its original request link.");
      setRequest(r);setKnown("");await load(r,"");
    });
  }
  async function prepare(){
    if(!request||!matched)return;
    const signer=await identify(request.receiver);
    const fresh=await lookup(signer,request);
    if((fresh?.receipt.currentId??null)!==(history?.receipt.currentId??null)){
      setHistory(fresh);setMatched(false);setConsent(false);throw Error("This transfer changed. Review its latest receipt before signing.");
    }
    const cents=correct?readAmount(amount,true):request.cents;
    if(correct && cents===history?.receipt.cents)throw Error("Enter the corrected amount you received.");
    const text=history?await signedText(request,{previous:history.receipt.currentId,cents}):await signedText(request);
    const next=await invoke<PreparedTextPublication>("prepare_text_publication",{vaultPath:signer.vaultPath,credentialPath:signer.credentialPath,text});
    if(next.text!==text || next.signingReview.issuerIdentity!==request.receiver || next.signingReview.kind!=="content.text.publish"){
      await cancelPendingOperation();throw Error("The signer or receipt changed. Review the request again.");
    }
    setPrepared(next);
  }
  async function sign(){
    if(!prepared||!request)return;
    const signer=currentSigner();if(!signer||signer.snapshot.identity_id!==request.receiver)throw Error("Reopen the receiver’s identity.");
    const confirmation=prepared.signingReview.summaryId;
    setPrepared(null);setChecked(false);
    const signed=await confirmTextPublication(confirmation);
    useSigner(signer,signed.snapshot);
    const latest=await load(request,"");
    if(!latest || latest.receipt.currentId!==signed.queueEntry.eventId)throw Error("The signature was saved. Check the latest receipt before sharing.");
    setKnown("");setMessage("Signed on this Mac. Review what you’re sharing below.");
  }
  async function copy(value:string){
    try{await navigator.clipboard.writeText(value);setMessage("Link copied.");}
    catch{setManualCopy(value);setMessage("Select and copy the link below.");}
  }
  if(!opened)return null;
  const link=request?requestLink(request,site):"";
  const shareLink=request&&history?signedReceiptLink(request,history.proof,site):null;
  const shareAllowed=history && history.receipt.sharedRecords.every(r=>r.readable);
  return <dialog class="transfer-desk" aria-labelledby="transfer-title" ref={modal} onCancel={e=>{e.preventDefault();void close();}}>
    <header><span>Receipt Network</span><button type="button" disabled={busy} onClick={()=>void close()}>Close</button></header>
    <h1 id="transfer-title">{prepared?"Review your signature":request?(history?"Signed receipt":"Transfer request"):"Private transfers"}</h1>
    {!request&&<><form onSubmit={create} class="transfer-form"><h2>Create a request</h2>
      <label>Bank account name<input name="name" required maxLength={80}/></label>
      <label>PayID<input name="payid" required maxLength={120} placeholder="Email or mobile number"/></label>
      <label>Amount (AUD)<input name="amount" required inputMode="decimal" placeholder="0.00"/></label>
      <button type="submit" disabled={busy}>Create private link</button></form>
      <form onSubmit={openLink} class="transfer-form"><h2>Open a transfer</h2><label>Original request link<input type="url" required maxLength={32000} value={input} onInput={e=>setInput(e.currentTarget.value)}/></label>
      <button type="submit" disabled={busy} class="secondary-button">Open request</button></form></>}
    {request&&<><div class="transfer-slip"><strong>{formatAmount(prepared?JSON.parse(prepared.text).cents:history?.receipt.cents??request.cents)} <small>AUD</small></strong>
      <div>{request.name}</div><dl><dt>PayID</dt><dd>{request.payid}</dd><dt>Bank reference</dt><dd>{request.ref}</dd>
      {history?.receipt.status==="corrected"&&<><dt>Originally requested</dt><dd>{formatAmount(request.cents)}</dd></>}</dl>
      <details><summary>Receiver’s Ion ID</summary><code>{request.receiver}</code></details></div>
      {prepared?<><p>Your signature records the amount you matched in your bank.</p>
        <button disabled={busy} onClick={()=>void run(sign)}>{history?"Sign correction":"Sign receipt"}</button>
        <button class="secondary-button" disabled={busy} onClick={()=>void run(async()=>{await cancelPendingOperation();setPrepared(null);})}>Back</button></>:
      <>{!history&&<button class="secondary-button" disabled={busy} onClick={()=>void run(()=>copy(link))}>Copy private request link</button>}
      {!checked?<button disabled={busy} onClick={()=>void run(async()=>{await load(request);})}>Check receiver’s records</button>:
      <>{history&&<section class="transfer-proof"><h2>Share the receipt</h2>
        <p>The link includes this account name, PayID, reference, amount and the signed records below.</p>
        <details><summary>{history.receipt.sharedRecords.length} signed records</summary>
          {history.receipt.sharedRecords.map((row,i)=><details key={i}><summary>{row.title}{row.extra?" · also included":""}</summary>
            {row.excerpt&&<p>{row.excerpt}</p>}<pre>{JSON.stringify(row.details,null,2)}</pre></details>)}
        </details>
        {history.receipt.sharedRecords.filter(r=>r.extra).map((r,i)=><p key={i}><strong>Also included · {r.title}</strong><br/>{r.excerpt||"See the signed record above."}</p>)}
        {shareAllowed?<><label class="transfer-check"><input type="checkbox" checked={consent} onChange={e=>setConsent(e.currentTarget.checked)}/>I’ve reviewed what I’m sharing.</label>
          {shareLink?<button disabled={!consent||busy} onClick={()=>void run(()=>copy(shareLink))}>Copy signed receipt link</button>:
            <><p>This history is too large for a link. Send the proof file with its original request.</p><button disabled={!consent||busy} onClick={()=>void run(async()=>{
              const signer=await identify(request.receiver);
              const destination=await save({defaultPath:"receipt-"+request.ref+".json",filters:[{name:"Receipt proof",extensions:["json"]}]});
              if(destination){await invoke("save_private_transfer_proof",{vaultPath:signer.vaultPath,credentialPath:signer.credentialPath,receiver:request.receiver,reference:request.ref,reviewedEvents:history.proof.events,destination});setMessage("Saved. Send the file with the original request link.");}
            })}>Save proof file</button><button class="secondary-button" onClick={()=>void run(()=>copy(link))}>Copy original request</button></>}
        </>:<p>One included record cannot be displayed. Sharing is unavailable.</p>}
      </section>}
      {history&&!correct?<button class="secondary-button" disabled={busy} onClick={()=>{setCorrect(true);setAmount("");setMatched(false);}}>Correct the amount</button>:
        <section class="transfer-confirm"><h2>{correct?"Correct the amount":"Confirm money received"}</h2>
        {correct&&<label>Correct total (AUD)<input inputMode="decimal" value={amount} onInput={e=>{setAmount(e.currentTarget.value);setMatched(false);}}/></label>}
        <label class="transfer-check"><input type="checkbox" checked={matched} onChange={e=>setMatched(e.currentTarget.checked)}/>I matched the {correct?"corrected total":"amount"} and reference in my bank.</label>
        <button disabled={!matched||busy} onClick={()=>void run(prepare)}>{correct?"Review correction":"Review receipt"}</button></section>}
      </>}</>}</>}
    {manualCopy&&<label>Link to copy<textarea readOnly value={manualCopy} onFocus={e=>e.currentTarget.select()}/></label>}
    <p role="status">{busy?"Checking…":message}</p>
  </dialog>;
}
