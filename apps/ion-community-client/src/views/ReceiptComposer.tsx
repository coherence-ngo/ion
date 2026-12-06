import {useState} from "preact/hooks";
import {formatAmount, newRequest, parseLink, requestLink, signedText} from "../../../receipt/request.mjs";
import type {TransferRequest} from "../../../receipt/request.mjs";

interface Props {
  identityId?: string;
  busy: boolean;
  review: (text: string, receiver: string) => Promise<void>;
}

export function ReceiptComposer({identityId, busy, review}: Props) {
  const [request, setRequest] = useState<TransferRequest | null>(null);
  const [url, setUrl] = useState("");
  const [matched, setMatched] = useState(false);
  const [message, setMessage] = useState("");

  const inspect = () => {
    try {
      const parsed = parseLink(url.trim());
      if (!parsed) throw Error("Paste a complete Receipt request link.");
      setMatched(false);
      setRequest(parsed);
      setMessage("");
    } catch { setMessage("This link does not contain a supported Receipt request."); }
  };
  const create = (event: SubmitEvent) => {
    event.preventDefault();
    const fields = new FormData(event.currentTarget as HTMLFormElement);
    try {
      const next = newRequest({receiver:identityId ?? "",name:String(fields.get("name") ?? ""),
        payid:String(fields.get("payid") ?? ""),amount:String(fields.get("amount") ?? "")});
      setUrl(requestLink(next,"https://ion.coherence.ngo/receipt/"));
      setRequest(next);
      setMatched(false);
      setMessage("Request ready. Share its link directly with the donor.");
    } catch (error) { setMessage(error instanceof Error ? error.message : "Check the transfer details."); }
  };
  return <details class="publication-control-panel">
    <summary>Receipt</summary>
    <label class="form-field">Transfer request link
      <input value={url} onInput={e => {setUrl(e.currentTarget.value); setRequest(null); setMatched(false); setMessage("");}} />
    </label>
    {request ? <div>
      <p><strong>{formatAmount(request.cents)}</strong> · {request.name} · {request.ref}</p>
      <button type="button" class="secondary-button" onClick={async()=>{
        try { await navigator.clipboard.writeText(url); setMessage("Request link copied."); }
        catch { setMessage("Select the request link above and copy it."); }
      }}>Copy link</button>
      <label><input type="checkbox" checked={matched} onChange={e=>setMatched(e.currentTarget.checked)} /> I matched the amount and reference in my bank.</label>
      <button type="button" class="primary-button" disabled={!matched || busy}
        onClick={async()=>{try { await review(await signedText(request),request.receiver); }
          catch(error) {setMessage(error instanceof Error ? error.message : "Could not prepare the receipt.");}}}>Review acknowledgment</button>
    </div> : <button type="button" class="secondary-button" disabled={!url.trim() || busy} onClick={inspect}>Open request</button>}
    {identityId && <details><summary>Create a request</summary><form onSubmit={create}>
      <label class="form-field">Account name<input name="name" required maxLength={80}/></label>
      <label class="form-field">PayID<input name="payid" required maxLength={120}/></label>
      <label class="form-field">Amount (AUD)<input name="amount" required inputMode="decimal"/></label>
      <button class="secondary-button" disabled={busy}>Create link</button>
    </form></details>}
    {!identityId && <p>Open your identity to create a new request.</p>}
    {message && <p role="status">{message}</p>}
  </details>;
}
