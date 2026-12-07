import { askText, updateText } from "../../../receipt/network/asks.mjs";
import type { RecoveredIdentitySnapshot } from "./types";

type Ask = {type:"receipt.ask"; network:string; title:string; details:string; cents:number; contact:string};
type Update = {type:"receipt.update"; network:string; ask:string; note:string; source:string|null};
export type Draft = Ask | Update;
export type Custody = {vaultPath:string; credentialPath:string};
export type OpenSigner = Custody & {snapshot:RecoveredIdentitySnapshot};
export type ReviewState = "pending"|"published"|"hidden";
export type ReceiptEntry = {id:string; text:string; draft:Draft};
export const network = "https://ion.coherence.ngo/networks/receipt/";
export const changed = "ion-receipt-session-changed";
export const reopen = "ion-receipt-resume";
const prefix="ion.receipt.review.v1.";
let signer:OpenSigner|null=null;
const updates = new Map<string,{state:ReviewState; time:number}>();

export function readDraft(text:string):Draft {
  const d:Draft=JSON.parse(text);
  if(d?.network!==network ||
      (d.type==="receipt.ask"?askText(d):d.type==="receipt.update"?updateText(d):null)!==text)
    throw Error("This draft could not be reviewed.");
  return d;
}

export function currentSigner(){return signer;}
export function useSigner(paths:Custody,snapshot:RecoveredIdentitySnapshot) {
  signer={vaultPath:paths.vaultPath,credentialPath:paths.credentialPath,snapshot};
  window.dispatchEvent(new Event(changed));
}
export function syncReceiptIdentity(snapshot:RecoveredIdentitySnapshot) {
  if(!signer || signer.snapshot===snapshot)return;
  signer=signer.snapshot.identity_id===snapshot.identity_id?{...signer,snapshot}:null;
  window.dispatchEvent(new Event(changed));
}
export function signedEntries(identity:RecoveredIdentitySnapshot):ReceiptEntry[] {
  return identity.records.flatMap(record=>record.publications.flatMap(p=>{
    if(p.image_manifests.length || !/^[a-f0-9]{64}$/.test(p.event_id))return [];
    try{return [{id:p.event_id,text:p.text,draft:readDraft(p.text)}];}catch{return [];}
  }));
}
export function lastReview(id:string) {
  if(updates.has(id))return updates.get(id)!;
  try {
    const v=JSON.parse(localStorage.getItem(prefix+id)||"null");
    if(v && ["pending","published","hidden"].includes(v.state) && Number.isSafeInteger(v.time) && v.time>0)
      return v as {state:ReviewState;time:number};
  }catch{/* The signed record can still be read from its vault. */}
  return null;
}
export function recordReview(id:string,state:ReviewState) {
  const entry={state,time:Date.now()};
  updates.set(id,entry);
  try{localStorage.setItem(prefix+id,JSON.stringify(entry));}catch{/* Keep the answer for this session. */}
  window.dispatchEvent(new Event(changed));
}
export const stateLabel = {pending:"Awaiting review",published:"Published",hidden:"No longer listed"};
