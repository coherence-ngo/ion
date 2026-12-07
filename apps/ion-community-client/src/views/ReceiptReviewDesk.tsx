import { useEffect, useRef, useState } from "preact/hooks";
import { invoke } from "@tauri-apps/api/core";
import { ArrowLeft, ArrowUpRight, Check, ChevronRight, RefreshCw } from "lucide-preact";
import { hasNativeBridge } from "../bridge/ionBridge";
import { changed, currentSigner, network, type OpenSigner } from "../domain/receiptOrganiser";
import "./receipt-review.css";

type Enrollment = {identity: string; key: string};
type Request = {kind:"request"; id:string; author:string; title:string; name:string|null; details:string; contact:string; cents:number};
type Update = {kind:"update"; id:string; author:string; title:string; ask:string; note:string; source:string|null};
type Listing = Request | Update;
const cacheKey = "ion.receipt.reviewer.public.v1";
const money = new Intl.NumberFormat("en-AU",{style:"currency",currency:"AUD"});
const describeError = (e:unknown) => typeof e==="string" ? e : "Receipt could not be reached. Try again.";
const validId = (v:unknown) => typeof v==="string" && /^[0-9a-f]{64}$/.test(v);

function cachedEnrollment():Enrollment|null {
  try {
    const saved=JSON.parse(localStorage.getItem(cacheKey)||"null");
    return validId(saved?.identity)&&validId(saved?.key)?saved:null;
  } catch { return null; }
}

export function ReceiptReviewDesk() {
  const [signer,setSigner]=useState<OpenSigner|null>(currentSigner);
  const [enrolled,setEnrolled]=useState<Enrollment|null>(cachedEnrollment);
  const [offline,setOffline]=useState(false);
  const [checked,setChecked]=useState(false);
  const [attempt,setAttempt]=useState(0);
  useEffect(()=>{
    const refresh=()=>setSigner(currentSigner());
    window.addEventListener(changed,refresh);
    return ()=>window.removeEventListener(changed,refresh);
  },[]);
  const identity=signer?.snapshot.identity_id;
  useEffect(()=>{
    if(!identity||!hasNativeBridge())return;
    let active=true;
    setChecked(false);
    void invoke<Enrollment & {offline?:boolean}>("receipt_reviewer_identity").then(value=>{
      if(!active||!validId(value.identity)||!validId(value.key))return;
      setOffline(Boolean(value.offline));
      if(value.offline){
        setEnrolled(cachedEnrollment()??value);
        return;
      }
      setEnrolled(value);
      try {localStorage.setItem(cacheKey,JSON.stringify(value));} catch { /* Session only. */ }
    }).catch(()=>{if(active)setOffline(true);}).finally(()=>{if(active)setChecked(true);});
    return ()=>{active=false;};
  },[identity,attempt]);
  if(!checked||!signer||!enrolled||signer.snapshot.identity_id!==enrolled.identity||
     !signer.snapshot.devices.some(d=>d.public_key_hex===enrolled.key && d.authoritative && !d.revoked && d.secret_present_on_this_installation))return null;
  if(offline)return <section class="receipt-review-desk" aria-labelledby="review-offline-heading"><h2 id="review-offline-heading">Listing review</h2>
    <p role="status">Couldn’t check review access. Your queue hasn’t been loaded.</p>
    <button class="secondary-button" onClick={()=>setAttempt(n=>n+1)}>Try again</button></section>;
  return <Queue key={JSON.stringify([identity,signer.vaultPath,signer.credentialPath,enrolled.key])} signer={signer}/>;
}

function Queue({signer}:{signer:OpenSigner}) {
  const [rows,setRows]=useState<Listing[]|null>(null);
  const [error,setError]=useState("");
  const [busy,setBusy]=useState(false);
  const [selected,setSelected]=useState<Listing|null>(null);
  const [result,setResult]=useState<{item:Listing;published:boolean}|null>(null);
  const [hiding,setHiding]=useState(false);
  const alive=useRef(true);
  const lock=useRef(false);
  const focus=useRef<HTMLHeadingElement>(null);
  const {vaultPath,credentialPath}=signer;
  const owner={vaultPath,credentialPath,identity:signer.snapshot.identity_id};
  const task=async(op:()=>Promise<void>)=>{
    if(lock.current)return;
    lock.current=true; setBusy(true); setError("");
    try{await op();}catch(e){if(alive.current)setError(describeError(e));}
    finally{lock.current=false;if(alive.current)setBusy(false);}
  };
  const load=()=>task(async()=>{
    const next=await invoke<Listing[]>("receipt_review_queue",owner);
    if(alive.current){setRows(next);setSelected(null);setHiding(false);}
  });
  useEffect(()=>{
    alive.current=true;
    void load();
    return ()=>{alive.current=false;};
  },[]);
  useEffect(()=>{if(selected)focus.current?.focus();},[selected?.id]);
  const decide=(item:Listing,publish:boolean)=>task(async()=>{
    const action=(publish?"publish":"hide")+(item.kind==="update"?"-update":"");
    const state=await invoke<string>("receipt_review_decide",{...owner,id:item.id,action});
    if(!alive.current)return;
    setRows(previous=>previous?.filter(row=>row.id!==item.id)??null);
    setSelected(null);setHiding(false);setResult({item,published:state==="published"});
    window.dispatchEvent(new Event("ion-receipt-listing-reviewed"));
    requestAnimationFrame(()=>focus.current?.focus());
  });
  const external=(address:string)=>void invoke("open_community_url",{address}).catch(e=>setError(describeError(e)));
  const openUrl=(address:string,label:string)=><a href={address} onClick={event=>{event.preventDefault();external(address);}}>{label}<ArrowUpRight size={13} aria-hidden="true"/></a>;
  const back=()=>{setSelected(null);setError("");setHiding(false);requestAnimationFrame(()=>focus.current?.focus());};
  const inspect=(item:Listing)=>{setResult(null);setError("");setHiding(false);setSelected(item);};
  return <section class="receipt-review-desk" aria-labelledby="receipt-review-heading">
    <div class="receipt-review-heading">
      <h2 id="receipt-review-heading" tabIndex={-1} ref={selected?undefined:focus}>Listing review</h2>
      {!selected&&<button type="button" class="review-refresh" disabled={busy} onClick={()=>void load()} aria-label="Refresh review queue" title="Refresh review queue"><RefreshCw size={16} aria-hidden="true"/></button>}
    </div>
    {error&&<p role="alert" class="review-alert">{error}</p>}
    {!selected&&result&&<div class="review-result" role="status"><Check aria-hidden="true" size={15}/><span><strong>{result.item.title}</strong> · {result.published?"Published":"Hidden"}{result.published&&<> · {openUrl(result.item.kind==="update"?network+"?ask="+result.item.ask+"&update="+result.item.id:network+"?ask="+result.item.id,"View")}</>}</span></div>}
    {selected?<div class="review-sheet">
      <button type="button" class="review-back" disabled={busy} onClick={back}><ArrowLeft size={15} aria-hidden="true"/>All submissions</button>
      <p class="review-kind">{selected.kind==="update"?"Organiser update":"Donation request"}</p>
      <h3 ref={focus} tabIndex={-1}>{selected.title}</h3>
      <p class="review-description">{selected.kind==="request"?selected.details:selected.note}</p>
      <dl><div><dt>Organiser</dt><dd>{selected.kind==="request"&&selected.name ? selected.name : <code>{selected.author.slice(0,10)}…{selected.author.slice(-6)}</code>}</dd></div>
      {selected.kind==="request"?<><div><dt>Goal</dt><dd>{money.format(selected.cents/100)} AUD</dd></div><div><dt>Contact</dt><dd>{openUrl(selected.contact,selected.contact)}</dd></div></>:<><div><dt>Project</dt><dd>{openUrl(network+"?ask="+selected.ask,"Open original request")}</dd></div>{selected.source&&<div><dt>Source</dt><dd>{openUrl(selected.source,selected.source)}</dd></div>}</>}</dl>
      <details><summary>Signature details</summary><dl><div><dt>Organiser ID</dt><dd><code>{selected.author}</code></dd></div><div><dt>Record ID</dt><dd><code>{selected.id}</code></dd></div></dl></details>
      <div class="review-choices">{hiding?<><p>This removes the submission from review and keeps it off the public directory.</p><button class="secondary-button" disabled={busy} onClick={()=>void decide(selected,false)}>Sign and hide</button><button class="review-link" disabled={busy} onClick={()=>setHiding(false)}>Cancel</button></>:
        <><button class="primary-button" disabled={busy} onClick={()=>void decide(selected,true)}>Sign and publish</button><button class="review-link" disabled={busy} onClick={()=>setHiding(true)}>Hide…</button></>}</div>
    </div>:rows?.length?<><p class="review-count">{rows.length} waiting for your decision</p>
      <ul class="review-list">{rows.map(item=><li key={item.id}><button type="button" disabled={busy} onClick={()=>inspect(item)}><span>{item.title}<small>{item.kind==="request"?[item.name,money.format(item.cents/100)+" AUD"].filter(Boolean).join(" · "):"Organiser update"}</small></span><ChevronRight size={16} aria-hidden="true"/></button></li>)}</ul>
    </>:rows&&!error?<p class="review-empty"><Check aria-hidden="true" size={15}/> Nothing waiting for review.</p>:busy?<p role="status">Checking your queue…</p>:null}
  </section>;
}
