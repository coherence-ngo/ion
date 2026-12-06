import {useEffect,useRef,useState} from "preact/hooks";
import {invoke} from "@tauri-apps/api/core";
import {defaultOrigin,keyOf,loadInstalled,networkOrigin,readCatalog,readPage} from "../domain/communities";
import type {Ask,Community} from "../domain/communities";
import {formatAmount} from "../../../receipt/request.mjs";
const get=(origin:string,community:string|null=null,after:string|null=null) =>
  invoke<unknown>("community_directory_read",{origin,community,after});
const message=(e:unknown)=>e instanceof Error?e.message:String(e);
export function CommunitiesView() {
  const [saved,setSaved]=useState(loadInstalled);
  const [active,setActive]=useState(()=>saved[0]?keyOf(saved[0]):'');
  const [found,setFound]=useState<Community[]>([]);
  const [origin,setOrigin]=useState('');
  const [finding,setFinding]=useState(false);
  const [info,setInfo]=useState('');
  const [asks,setAsks]=useState<Ask[]>([]);
  const [after,setAfter]=useState<string|null>(null);
  const [busy,setBusy]=useState(false);
  const [status,setStatus]=useState('');
  const [refresh,setRefresh]=useState(0);
  const version=useRef(0);
  const lookup=useRef(0);
  const selected=saved.find(c=>keyOf(c)===active);
  const discover=async (origins:string[])=>{
    const v=++lookup.current;setFinding(true);setInfo('');
    const entries:Community[]=[];const errors:string[]=[];
    for (const input of origins) {
      try {const site=networkOrigin(input);entries.push(...readCatalog(site,await get(site)));}
      catch(e){errors.push(message(e));}
      if(v!==lookup.current)return;
    }
    setFound(entries);setInfo(errors.join(' ') || (!entries.length?'No compatible communities found.':''));setFinding(false);
  };
  useEffect(()=>{
    void discover([...new Set([defaultOrigin,...saved.map(c=>c.origin)])]);
    return ()=>{lookup.current++;};
  },[]);
  const page=async(c:Community,cursor:string|null,v:number)=>{
    setBusy(true);setStatus('');
    try{
      const data=readPage(await get(c.origin,c.slug,cursor));
      if(version.current!==v)return;
      setAsks(old=>cursor?[...old,...data.items.filter(item=>!old.some(a=>a.id===item.id))]:data.items);
      setAfter(data.next);
      if(!cursor&&!data.items.length)setStatus('No public asks yet.');
    }catch(e){if(version.current===v)setStatus(message(e));}
    finally{if(version.current===v)setBusy(false);}
  };
  useEffect(()=>{
    const v=++version.current;setAsks([]);setAfter(null);setStatus('');setBusy(false);
    if(selected)void page(selected,null,v);
    return ()=>{version.current++;};
  },[active,refresh]);
  const save=(next:Community[],selection:string)=>{
    try{
      if(next.length>24)throw Error('Remove a community before adding another.');
      localStorage.setItem('ion.communities.v1',JSON.stringify(next));
      setSaved(next);setActive(selection);
    }catch(e){setInfo(message(e));}
  };
  return <section class="view"><h1>Communities</h1>
    {saved.length>0 && <label class="form-field">Your communities<select value={active} onChange={e=>setActive(e.currentTarget.value)}>{saved.map(c=><option key={keyOf(c)} value={keyOf(c)}>{c.name} · {new URL(c.origin).host}</option>)}</select></label>}
    {selected && <section><h2>Public asks</h2><button class="secondary-button" disabled={busy} onClick={()=>setRefresh(refresh+1)}>Refresh</button>
      {asks.map(a=><article key={a.id}><h3>{a.title}</h3><p>{a.details}</p><p>{formatAmount(a.cents)} goal</p>
        <details><summary>Asked by {a.name||a.author.slice(0,8)}</summary><code>{a.author}</code></details>
        <label class="form-field">Public contact page<input value={a.contact} readOnly onFocus={e=>e.currentTarget.select()}/></label></article>)}
      <p role="status">{busy?'Loading asks…':status}</p>
      {after&&<button disabled={busy} onClick={()=>void page(selected,after,version.current)}>More asks</button>}
    </section>}
    <details open={!saved.length}><summary>Find communities</summary>
      <form onSubmit={e=>{e.preventDefault();void discover([origin||defaultOrigin]);}}>
        <label class="form-field">Network address<input value={origin} placeholder={defaultOrigin} onInput={e=>setOrigin(e.currentTarget.value)}/></label>
        <button class="secondary-button" disabled={finding}>Discover</button>
      </form>
      {found.map(c=><p key={keyOf(c)}>{c.name} · {new URL(c.origin).host} {saved.some(s=>keyOf(s)===keyOf(c))?'Added':<button class="secondary-button" onClick={()=>save([...saved,c],keyOf(c))}>Add</button>}</p>)}
      <p role="status">{finding?'Checking network…':info}</p>
      {selected&&<button class="secondary-button" onClick={()=>{const remaining=saved.filter(c=>keyOf(c)!==active);save(remaining,remaining[0]?keyOf(remaining[0]):'');}}>Remove {selected.name} from this device</button>}
    </details></section>;
}
