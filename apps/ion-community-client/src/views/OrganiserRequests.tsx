import {useEffect,useState} from "preact/hooks";
import {changed,currentSigner,lastReview,reopen,signedEntries,stateLabel} from "../domain/receiptOrganiser";

export function OrganiserRequests() {
  const [,render]=useState(0);
  useEffect(()=>{
    const update=()=>render(n=>n+1);
    window.addEventListener(changed,update);
    return ()=>window.removeEventListener(changed,update);
  },[]);
  const signer=currentSigner();
  if(!signer)return null;
  const entries=signedEntries(signer.snapshot);
  if(!entries.length)return null;
  return <section class="receipt-organiser"><h2>Your requests and updates</h2>
    {entries.map(entry=>{
      const {draft}=entry;
      const review=lastReview(entry.id);
      return <article key={entry.id}><div><h3>{draft.type==="receipt.ask"?draft.title:draft.note}</h3>
        <p>{review?stateLabel[review.state]:"Signed on this device"}{review && <> · Checked <time dateTime={new Date(review.time).toISOString()}>{new Date(review.time).toLocaleString()}</time></>}</p></div>
        <button class="secondary-button" onClick={()=>window.dispatchEvent(new CustomEvent(reopen,{detail:entry}))}>{review?"View status":"Continue"}</button></article>;
    })}</section>;
}
