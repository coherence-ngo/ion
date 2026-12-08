import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { invoke } from "@tauri-apps/api/core";
import { RefreshCw } from "lucide-preact";
import { hasNativeBridge } from "../bridge/ionBridge";
import { defaultOrigin, keyOf, loadInstalled, networkOrigin, readCatalog, readPage } from "../domain/communities";
import type { Ask, Community } from "../domain/communities";
import { ReceiptReviewDesk } from "./ReceiptReviewDesk";
import { currentSigner } from "../domain/receiptOrganiser";
import { OrganiserRequests } from "./OrganiserRequests";
import { formatAmount } from "../../../receipt/request.mjs";
import "./communities.css";

const get = (origin: string, community: string | null = null, after: string | null = null) =>
  invoke<unknown>("community_directory_read", { origin, community, after });
const message = (error: unknown) => error instanceof Error ? error.message : String(error);
const receipt = { origin: defaultOrigin, name: "Receipt", slug: "receipt" };
const selectionKey = "ion.communities.selection.v1";

function lastSelection(saved: Community[]) {
  try {
    const key = localStorage.getItem(selectionKey);
    if (key === keyOf(receipt) || saved.some(c => keyOf(c) === key)) return key!;
  } catch { /* Browsing still works for this visit. */ }
  return saved[0] ? keyOf(saved[0]) : "";
}

function PublicLink({ href, children, onError }: {
  href: string; children: ComponentChildren; onError: (error: string) => void;
}) {
  return <a href={href} target="_blank" rel="noopener noreferrer" onClick={event => {
    if (!hasNativeBridge()) return;
    event.preventDefault();
    onError("");
    void invoke("open_community_url", { address: href }).catch(error => onError(message(error)));
  }}>{children}</a>;
}

export function CommunitiesView({ receiptVisit, consumeReceiptVisit }: {
  receiptVisit: number; consumeReceiptVisit: () => void;
}) {
  const [saved, setSaved] = useState(loadInstalled);
  const [active, setActive] = useState(() => lastSelection(saved));
  const [preview, setPreview] = useState<Community | null>(null);
  const [found, setFound] = useState<Community[]>([]);
  const [origin, setOrigin] = useState("");
  const [finding, setFinding] = useState(false);
  const [info, setInfo] = useState("");
  const [openError, setOpenError] = useState("");
  const [asks, setAsks] = useState<Ask[]>([]);
  const [after, setAfter] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [refresh, setRefresh] = useState(0);
  const version = useRef(0);
  const lookup = useRef(0);
  const selected = saved.find(c => keyOf(c) === active)
    ?? (preview && keyOf(preview) === active ? preview : undefined)
    ?? (active === keyOf(receipt) ? receipt : undefined);
  const isReceipt = selected && keyOf(selected) === keyOf(receipt);
  function select(key: string) {
    setActive(key);
    setOpenError("");
    try { localStorage.setItem(selectionKey, key); } catch { /* Session changes still work. */ }
  }
  useEffect(() => {
    if (receiptVisit) {
      select(keyOf(receipt));
      consumeReceiptVisit();
    }
  }, [receiptVisit]);
  const discover = async (origins: string[]) => {
    const v = ++lookup.current;
    setFinding(true); setInfo("");
    const entries: Community[] = []; const errors: string[] = [];
    for (const input of origins) {
      try {
        const site = networkOrigin(input);
        entries.push(...readCatalog(site, await get(site)));
      } catch (error) { errors.push(message(error)); }
      if (v !== lookup.current) return;
    }
    setFound(entries);
    setInfo(errors.join(" ") || (!entries.length ? "No communities found at this address." : ""));
    setFinding(false);
  };
  useEffect(() => {
    void discover([...new Set([defaultOrigin, ...saved.map(c => c.origin)])]);
    return () => { lookup.current++; };
  }, []);
  const page = async (community: Community, cursor: string | null, v: number) => {
    setBusy(true); setStatus("");
    try {
      const data = readPage(await get(community.origin, community.slug, cursor));
      if (version.current !== v) return;
      setAsks(old => cursor ? [...old, ...data.items.filter(item => !old.some(a => a.id === item.id))] : data.items);
      setAfter(data.next);
      if (!cursor && !data.items.length) setStatus("No public requests yet.");
    } catch (error) { if (version.current === v) setStatus(message(error)); }
    finally { if (version.current === v) setBusy(false); }
  };
  useEffect(() => {
    const v = ++version.current;
    setAsks([]); setAfter(null); setStatus(""); setBusy(false);
    if (selected) void page(selected, null, v);
    return () => { version.current++; };
  }, [active, refresh]);
  const save = (next: Community[], selection: string) => {
    try {
      if (next.length > 24) throw Error("Remove a community before adding another.");
      localStorage.setItem("ion.communities.v1", JSON.stringify(next));
      setSaved(next); setPreview(null); select(selection);
    } catch (error) { setInfo(message(error)); }
  };
  useEffect(() => {
    const refreshListings=()=>setRefresh(n=>n+1);
    window.addEventListener("ion-receipt-listing-reviewed",refreshListings);
    return ()=>window.removeEventListener("ion-receipt-listing-reviewed",refreshListings);
  }, []);
  const snapshot=currentSigner()?.snapshot;
  const devices=snapshot?.devices.filter(d => d.authoritative && !d.revoked && d.secret_present_on_this_installation && d.scope===null && (d.expires_at_ms===null || d.expires_at_ms>Date.now()) && d.permitted_event_kinds.includes("content.text.publish"));
  const enrollment=snapshot && devices?.length===1 ? "#"+new URLSearchParams({identity:snapshot.identity_id,key:devices[0].public_key_hex}).toString() : "";
  const savedHere = selected && saved.some(c => keyOf(c) === active);
  const options = selected && !savedHere ? [...saved, selected] : saved;
  return <section class="view-stack communities-view">
    <header class={isReceipt ? "receipt-community-cover" : undefined}>
      <h1>{selected?.name ?? "Communities"}</h1>
      {options.length > 1 && <label class="form-field community-picker">Community
        <select value={active} onChange={e => select(e.currentTarget.value)}>
          {options.map(c => <option key={keyOf(c)} value={keyOf(c)}>{c.name} · {new URL(c.origin).host}</option>)}
        </select>
      </label>}
    </header>
    {isReceipt && <nav class="community-receipt-actions" aria-label="Receipt">
      <PublicLink href={keyOf(receipt)+"publish/"} onError={setOpenError}>Post a request</PublicLink>
      {hasNativeBridge() && /Mac/i.test(navigator.platform) && <button onClick={()=>window.dispatchEvent(new Event("ion-receipt-transfers-open"))}>Private transfers</button>}
      <PublicLink href={keyOf(receipt)+"notebook/"} onError={setOpenError}>Saved projects</PublicLink>
    </nav>}
    {isReceipt && <ReceiptReviewDesk />}
    {(!selected || isReceipt) && <OrganiserRequests />}
    {selected && <section aria-labelledby="community-public-title">
      <div class="community-heading">
        <h2 id="community-public-title">Public requests</h2>
        <button class="community-refresh" aria-label="Refresh public requests" title="Refresh public requests" disabled={busy} onClick={() => setRefresh(v => v + 1)}>
          <RefreshCw size={17} aria-hidden="true" />
        </button>
      </div>
      {asks.map(a => <article class="community-request" key={a.id}>
        <h3><PublicLink href={isReceipt ? keyOf(selected) + "?ask=" + a.id : a.contact} onError={setOpenError}>{a.title}</PublicLink></h3>
        <p>{a.details}</p>
        <div class="community-meta">
          <strong>{formatAmount(a.cents)} goal</strong>
          {isReceipt && <PublicLink href={a.contact} onError={setOpenError}>Contact · {new URL(a.contact).host}</PublicLink>}
        </div>
        <details><summary>Asked by {a.name || a.author.slice(0, 8)}</summary><code>{a.author}</code></details>
      </article>)}
      <p role="status" class="community-status">{busy ? "Loading requests…" : status}</p>
      {after && <button class="secondary-button" disabled={busy} onClick={() => void page(selected, after, version.current)}>More requests</button>}
    </section>}
    {openError && <p role="alert">{openError}</p>}
    <details class="community-discovery" open={!selected}><summary>Find communities</summary>
      {selected && !savedHere && <button class="secondary-button" onClick={() => save([...saved, selected], active)}>Add {selected.name} to my communities</button>}
      {found.map(c => {
        const installed = saved.some(s => keyOf(s) === keyOf(c));
        if (active === keyOf(c)) return null;
        return <div class="community-found" key={keyOf(c)}>
          <span><strong>{c.name}</strong> <small>{new URL(c.origin).host}</small></span>
          <button class="secondary-button" aria-label={`Open ${c.name}`} onClick={() => {
            if (!installed) setPreview(c);
            select(keyOf(c));
          }}>Open</button>
        </div>;
      })}
      <form onSubmit={e => { e.preventDefault(); void discover([origin || defaultOrigin]); }}>
        <label class="form-field">Network address<input value={origin} placeholder={defaultOrigin} onInput={e => setOrigin(e.currentTarget.value)} /></label>
        <button class="secondary-button" disabled={finding}>Discover</button>
      </form>
      <p><PublicLink href={defaultOrigin+"/networks/receipt/setup/"+enrollment} onError={setOpenError}>{enrollment ? "Set up with this identity" : "Set up a community"}</PublicLink></p>
      <p role="status">{finding ? "Checking network…" : info}</p>
      {selected && savedHere && <button class="community-action" onClick={() => {
        const remaining = saved.filter(c => keyOf(c) !== active);
        save(remaining, remaining[0] ? keyOf(remaining[0]) : "");
      }}>Remove {selected.name} from this device</button>}
    </details>
  </section>;
}
