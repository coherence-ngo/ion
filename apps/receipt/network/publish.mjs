import {readAmount,formatAmount} from '/receipt/request.mjs';
import {askText,inspectAsks} from './asks.mjs';
import {loadIonSdk} from '/receipt/sdk/browser.js';
const $=id=>document.getElementById(id);
const network=location.origin+'/networks/receipt/';
let selected=null, version=0;
$('draft').oninput=()=>{$('ready').hidden=true;};
$('draft').onsubmit=e=>{
  e.preventDefault();
  try {
    const data=Object.fromEntries(new FormData(e.currentTarget));
    $('text').value=askText({network,title:data.title.trim(),details:data.details.trim().replace(/\s+/gu,' '),contact:data.contact.trim(),cents:readAmount(data.amount)});
    $('ready').hidden=false;$('status').textContent='';
  } catch(err){$('status').textContent=err.message;}
};
$('prepare').disabled=false;
$('copy').onclick=async()=>{try{await navigator.clipboard.writeText($('text').value);$('status').textContent='Ask copied. Review and sign it in Ion.';}catch{$('text').select();}};
$('files').onchange=async e=>{
  const current=++version;
  $('review').hidden=true;$('consent').checked=false;selected=null;
  try {
    const files=Array.from(e.target.files);
    if(!files.length)return;
    if(files.length>48||files.some(f=>!f.name.endsWith('.cbor'))||files.reduce((n,f)=>n+f.size,0)>120*1024) throw Error('Choose public .cbor files under 120 KB total.');
    const inputs=await Promise.all(files.map(async(f,i)=>({label:'event-'+i,bytes:new Uint8Array(await f.arrayBuffer())})));
    const asks=inspectAsks(await loadIonSdk(),inputs,network);
    if(version!==current)return;
    selected=inputs;
    $('choice').replaceChildren(...asks.map(a=>new Option(a.title,a.id)));
    const showAsk=()=>{
      const ask=asks.find(a=>a.id===$('choice').value);
      $('preview').textContent=ask.details+' · '+formatAmount(ask.cents)+' goal · '+ask.contact;
      $('consent').checked=false;
    };
    $('choice').onchange=showAsk;showAsk();
    $('author').textContent=(asks[0].name||'Author')+' · '+asks[0].author;
    $('author').className='mono';$('review').hidden=false;$('status').textContent='Signature checked on this device.';
  } catch(err){if(current===version)$('status').textContent=err.message;}
};
$('submit').onclick=async()=>{
  if(!selected||!$('consent').checked){$('status').textContent='Confirm which public information to send.';return;}
  $('submit').disabled=true;
  const current=version;
  try{
    const events=selected.map(e=>{let str='';for(const b of e.bytes)str+=String.fromCharCode(b);return btoa(str);});
    const r=await fetch(network+'api/asks',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({id:$('choice').value,events})});
    const data=await r.json();if(!r.ok)throw Error(data.error || 'Could not submit.');
    if(current===version)$('status').textContent={pending:'Submitted for review.',published:'This ask is already listed.',hidden:'This ask was removed from the directory.'}[data.status];
  }catch(err){if(current===version)$('status').textContent=err.message;}
  finally{$('submit').disabled=false;}
};
