import {readAmount,formatAmount} from '/receipt/request.mjs';
import {askText,updateText,inspectPublicRecords,idPattern} from './asks.mjs';
import {loadIonSdk} from '/receipt/sdk/browser.js';
import {macNetwork,deviceLink,readDeviceDraft,reviewLink} from './handoff.mjs';
import {describeSharedRecords,renderSharedRecords} from '/receipt/sharing.mjs';
const $=id=>document.getElementById(id);
const network=location.origin+'/networks/receipt/';
const parent=new URLSearchParams(location.search).get('update');
const endpoint=parent===null ? network+'api/asks' : network+'api/asks/'+encodeURIComponent(parent)+'/updates';
let parentAuthor=null;
let selected=null, version=0;
const hosted=network===macNetwork;
const shareToMac=hosted && typeof navigator.share==='function' && matchMedia('(pointer:coarse)').matches;
const direct=hosted && /Mac/i.test(navigator.platform);
function draftText() {
  const data=Object.fromEntries(new FormData($('draft')));
  return parent!==null
    ? updateText({network,ask:parent,note:data.note.trim().replace(/\s+/gu,' '),source:data.source.trim()||null})
    : askText({network,title:data.title.trim(),details:data.details.trim().replace(/\s+/gu,' '),contact:data.contact.trim(),cents:readAmount(data.amount)});
}
function refreshManual() {
  try {
    $('text').value=draftText();
    $('ready').hidden=false;
  } catch {
    $('text').value='';
    $('ready').hidden=true;
  }
}
$('manual').ontoggle=()=>{if($('manual').open) refreshManual();};
$('draft').oninput=()=>{
  $('install').hidden=true;
  $('draft-status').textContent='';
  if($('manual').open) refreshManual();
};
$('draft').onsubmit=async e=>{
  e.preventDefault();
  try {
    const text=draftText();
    if(shareToMac) {
      await navigator.share({title:'Review a Receipt draft',url:deviceLink(text)});
      $('draft-status').textContent='Open the shared draft on your Mac and choose Review in Ion.';
    } else if(direct) {
      $('install').hidden=false;
      $('draft-status').textContent='Finish in Ion. It will show you what you’re signing and confirm when Receipt receives it.';
      location.assign(reviewLink(text));
    } else {
      $('manual').open=true;
      refreshManual();
      $('copy').focus();
    }
  } catch(err){if(err.name!=='AbortError')$('draft-status').textContent=err.message;}
};
async function ready() {
  if (parent!==null) {
    document.title='Add an update · Receipt';
    $('heading').textContent='Add an update';
    $('consent-text').textContent='Send these public events for checking. Publish this signed note, my Ion ID and any source link after review.';
    $('ask-fields').disabled=$('ask-fields').hidden=true;
    $('update-fields').disabled=$('update-fields').hidden=false;
    $('files').disabled=true;
    $('intro').textContent='Finding the original request…';
    try {
      if(!idPattern.test(parent)) throw Error();
      const r=await fetch(network+'api/asks/'+parent,{cache:'no-store'});
      if(!r.ok) throw Error();
      const ask=await r.json();
      if(ask.id!==parent || !idPattern.test(ask.author)) throw Error();
      parentAuthor=ask.author;
      const link=document.createElement('a');link.href=network+'?ask='+parent;link.textContent=ask.title;
      $('intro').replaceChildren('An update for ',link,'. Sign with the same Ion identity you used for this request.');
      $('files').disabled=false;
    } catch { $('intro').textContent='This request is unavailable. Open a listed request to add an update.';return; }
  }
  if(!direct && !shareToMac) {
    $('prepare').textContent='Prepare for signing';
    if(hosted)$('draft-status').textContent='Direct signing is available in Ion for Mac. You can use signed files here.';
  }
  if(shareToMac)$('prepare').textContent='Send draft to my Mac';
  try {
    const carried=readDeviceDraft(location.hash,network,parent);
    if(carried) {
      const fields=$('draft').elements;
      if(parent===null) {
        for(const key of ['title','details','contact']) fields.namedItem(key).value=carried[key];
        fields.namedItem('amount').value=(carried.cents/100).toFixed(2);
      } else {
        fields.namedItem('note').value=carried.note;
        fields.namedItem('source').value=carried.source||'';
      }
      $('draft-status').textContent='Your draft is ready to review.';
    }
  } catch { $('draft-status').textContent='This draft link could not be read. Ask for a new link or enter the details below.'; }
  $('prepare').disabled=false;
}
ready();
$('copy').onclick=async()=>{try{await navigator.clipboard.writeText($('text').value);$('status').textContent='Text copied. Review and sign it in Ion.';}catch{$('text').select();}};
$('files').onchange=async e=>{
  const current=++version;
  $('review').hidden=true;$('consent').checked=false;$('submit').disabled=true;
  $('status').textContent='';selected=null;
  try {
    const files=Array.from(e.target.files);
    if(!files.length)return;
    if(files.length>48||files.some(f=>!f.name.endsWith('.cbor'))||files.reduce((n,f)=>n+f.size,0)>120*1024) throw Error('Choose public .cbor files under 120 KB total.');
    const inputs=await Promise.all(files.map(async(f,i)=>({label:'event-'+i,bytes:new Uint8Array(await f.arrayBuffer())})));
    const sdk=await loadIonSdk();
    const history=sdk.core01.reconstruct({operation:'core01.reconstruct',inputs});
    const entries=inspectPublicRecords(sdk,inputs,network,history).filter(entry=>parent===null
      ? entry.type==='receipt.ask' : entry.type==='receipt.update' && entry.ask===parent && entry.author===parentAuthor);
    if(!entries.length)throw Error(parent===null?'Choose a signed request for this network.':'Choose an update signed by this request’s organiser.');
    if(version!==current)return;
    const records=describeSharedRecords(history,inputs);
    renderSharedRecords($('included'),records);
    const readable=records.length===inputs.length && records.every(record=>record.readable);
    selected=readable?inputs:null;
    $('consent').disabled=!readable;
    $('choice').replaceChildren(...entries.map(a=>new Option(a.title||a.note,a.id)));
    const showAsk=()=>{
      const ask=entries.find(a=>a.id===$('choice').value);
      $('preview').textContent=parent!==null ? [ask.note,ask.source].filter(Boolean).join(' · ') : ask.details+' · '+formatAmount(ask.cents)+' goal · '+ask.contact;
      $('consent').checked=false;$('submit').disabled=true;
    };
    $('choice').onchange=showAsk;showAsk();
    $('author').textContent=(entries[0].name||'Author')+' · '+entries[0].author;
    $('author').className='mono';$('review').hidden=false;$('status').textContent=readable?'Signature checked on this device.':'Some records cannot be shown. Choose a readable public export before sending.';
  } catch(err){if(current===version)$('status').textContent=err.message;}
};
$('consent').onchange=()=>{$('submit').disabled=!selected||!$('consent').checked;};
$('submit').onclick=async()=>{
  if(!selected||!$('consent').checked){$('status').textContent='Confirm which public information to send.';return;}
  $('submit').disabled=true;
  const current=version;
  try{
    const events=selected.map(e=>{let str='';for(const b of e.bytes)str+=String.fromCharCode(b);return btoa(str);});
    const r=await fetch(endpoint,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({id:$('choice').value,events})});
    const data=await r.json();if(!r.ok)throw Error(data.error || 'Could not submit.');
    if(current===version)$('status').textContent={pending:'Submitted for review.',published:'Already published.',hidden:'This record is no longer listed.'}[data.status];
  }catch(err){if(current===version)$('status').textContent=err.message;}
  finally{if(current===version)$('submit').disabled=!selected||!$('consent').checked;}
};
