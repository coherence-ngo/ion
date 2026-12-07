import {newRequest, requestLink, parseLink, formatAmount, readAmount, signedText, senderText} from './request.mjs';
import {verifyReceipt, maxEvents} from './verify.mjs';
import {unpack,signedReceiptLink} from './proof.mjs';
import {renderSharedRecords} from './sharing.mjs';
const $ = id => document.getElementById(id);
let request, proof, result;
let generation = 0;
const note = message => { $('notice').textContent = message; };
function resetProof() {
  $('receiver-open').hidden = $('transfer-share-note').hidden = true;
  $('receiver-open').removeAttribute('href');
  $('request-actions').hidden = true;
  $('qr').hidden = true;
  $('show-qr').setAttribute('aria-expanded','false');
  $('show-qr').textContent = 'Show QR';
  $('receipt-summary').hidden = $('original-request').hidden = true;
  $('original-request').open = $('verified-actions').open = false;
  $('share-status').textContent = $('bank-status').textContent = '';
  $('shared-request').replaceChildren();
  $('shared-records').replaceChildren();
  $('review-warning').hidden = true;
  $('share-consent').disabled = true;
  $('copy-payid').hidden = $('copy-ref').hidden = true;
  $('proof-link').disabled = $('download').disabled = true;
  proof = result = null;
  $('receiver-profile').textContent='Identity supplied by the request';
  $('senders').textContent='No signed sender identity shared.';
  $('verified-actions').hidden = $('correction').hidden = true;
  $('share-consent').checked = false;
  $('verification').textContent = '';
  $('status').textContent = 'Transfer request';
  $('directions').hidden = true;
  $('copy-text').disabled = !$('received').checked;
}
function base64(bytes) {
  let text = '';
  for (let i=0;i<bytes.length;i+=8192) text += String.fromCharCode(...bytes.subarray(i,i+8192));
  return btoa(text);
}
function receiverLink(currentId) {
  // Only the deployed network advertises its registered desktop handler.
  if(location.origin!=='https://ion.coherence.ngo')return;
  const hash=new URL(requestLink(request,location.href)).hash;
  $('receiver-open').href='ion-receipt://transfer'+hash+(currentId?'&known='+currentId:'');
  $('receiver-open').hidden=false;
  const onMac=/Mac/i.test(navigator.platform)&&navigator.maxTouchPoints<2;
  $('receiver-open').textContent=onMac?'Open transfer in Ion':'Send transfer to my Mac';
  $('transfer-share-note').hidden=onMac;
  if(!onMac){
    const url=requestLink(request,location.href);
    $('receiver-open').href=url;
    $('receiver-open').onclick=async e=>{e.preventDefault();
      try{if(navigator.share){await navigator.share({title:'Private Receipt transfer',url});}else{await copy(url,'Private transfer link');}}
      catch(error){if(error.name!=='AbortError')await copy(url,'Private transfer link');}
    };
  }else $('receiver-open').onclick=null;
}
async function check(inputs,version) {
  const {loadIonSdk} = await import('./sdk/browser.js');
  const sdk = await loadIonSdk();
  const checked = await verifyReceipt(sdk,request,inputs,{includeParties:true,includeSharing:true});
  if (version !== generation) return;
  proof = {format:'ion-receipt-proof/1',events:inputs.map(e=>base64(e.bytes))};
  result = checked;
  receiverLink(checked.currentId);
  $('receiver-profile').textContent=checked.receiver.name || 'Signature checked';
  if(checked.senders.length) {
    $('senders').replaceChildren(...checked.senders.map(person=>{
      const row=document.createElement('p');row.className='mono';
      row.textContent=(person.name ? person.name+' · ' : '')+person.id+' · signed sender statement';
      return row;
    }));
  }
  $('status').textContent = checked.status === 'corrected' ? 'Corrected by receiver' : 'Acknowledged by receiver';
  $('verification').textContent = '';
  $('check').open = false;
  $('receipt-summary').textContent = checked.status === 'corrected'
    ? 'Originally '+formatAmount(request.cents)+'. The receiver signed the corrected amount.'
    : 'The receiver signed this amount and reference.';
  $('receipt-summary').hidden = false;
  for (const [label,value] of [['Account name',request.name],['PayID',request.payid],['Bank reference',request.ref],
      ['Originally requested',formatAmount(request.cents)+' AUD'],['Receiver’s Ion ID',request.receiver]]) {
    const term = document.createElement('dt');
    const description = document.createElement('dd');
    term.textContent = label;
    description.textContent = value;
    $('shared-request').append(term,description);
  }
  $('records-heading').textContent = 'Signed records ('+checked.sharedRecords.length+')';
  renderSharedRecords($('shared-records'),checked.sharedRecords);
  $('share-consent').disabled = checked.sharedRecords.some(record=>!record.readable);
  const extra = checked.sharedRecords.some(record=>record.extra);
  if (extra) {
    $('review-warning').textContent = $('share-consent').disabled
      ? 'Receipt could not show every record. Choose a different export under Check a signed receipt.'
      : 'This bundle also includes information outside this transfer. To leave it out, choose a different export.';
    $('review-warning').hidden = false;
  }
  $('copy-payid').hidden = $('copy-ref').hidden = false;
  $('original-description').textContent = 'This is the request for '+formatAmount(request.cents)+'. It contains no signed receipt.';
  $('verified-actions').hidden = $('original-request').hidden = $('correction').hidden = false;
  $('copy-text').disabled = true;
  $('amount').textContent = formatAmount(checked.cents);
}
async function openRequest() {
  const version = ++generation;
  resetProof(); note('');
  $('transfer').hidden = $('create').hidden = true;
  $('files').value = ''; $('received').checked = false; $('copy-text').disabled = true;
  $('check').open = false; $('qr').hidden = true; $('show-qr').setAttribute('aria-expanded','false'); $('show-qr').textContent = 'Show QR';
  try {
    request = parseLink(location.href);
    if (!request) { $('create').hidden = false; return; }
    $('transfer').hidden = false;
    for (const key of ['name','payid','ref']) $(key).textContent = request[key];
    $('identity').textContent = request.receiver;
    $('amount').textContent = formatAmount(request.cents);
    const embedded = new URLSearchParams(location.hash.slice(1)).get('p');
    if (embedded) {
      $('check').open = true;
      $('verification').textContent = 'Checking signature…';
      await check(unpack(JSON.parse(atob(embedded.replaceAll('-','+').replaceAll('_','/')))),version);
    } else {
      $('copy-payid').hidden = $('copy-ref').hidden = false;
      receiverLink(null);
      $('request-actions').hidden = $('directions').hidden = false;
    }
  } catch(error) { if(version === generation) { $('status').textContent='Unverified'; $('verification').textContent = ''; note('Could not open or verify this link. ' + error.message); } }
}
$('new-request').onsubmit = event => {
  event.preventDefault();
  try { location.href = requestLink(newRequest(Object.fromEntries(new FormData(event.currentTarget))),location.href); }
  catch(error) {note(error.message);}
};
async function copy(value, label, announce = note) {
  try { await navigator.clipboard.writeText(value); announce(label + ' copied.'); }
  catch { window.prompt('Copy ' + label.toLowerCase(),value); }
}
for (const [field,label] of [['payid','PayID'],['ref','Bank reference']]) {
  $('copy-'+field).onclick = () => copy(request[field],label,message=>{ $('bank-status').textContent = message; });
}
$('copy-request').onclick = () => copy(requestLink(request,location.href),'Request link');
$('copy-original').onclick = () => copy(requestLink(request,location.href),'Original request link');
$('show-qr').onclick = () => {
  const el = $('qr');
  if (el.hidden) {
    try {
      const qr = window.qrcode(0,'M');
      qr.addData(requestLink(request,location.href)); qr.make();
      const img = document.createElement('img');
      img.src = qr.createDataURL(6,24); img.alt = 'Transfer request QR code';
      el.replaceChildren(img);
    } catch { note('Could not make the QR code. Use Copy request link.'); return; }
  }
  el.hidden = !el.hidden;
  $('show-qr').setAttribute('aria-expanded',String(!el.hidden));
  $('show-qr').textContent = el.hidden ? 'Show QR' : 'Hide QR';
};
$('received').onchange = () => { $('copy-text').disabled = !$('received').checked || !!result; };
$('copy-text').onclick = async () => {
  if ($('received').checked && !result) await copy(await signedText(request),'Acknowledgment');
};
$('sender-text').onclick = async () => copy(await senderText(request),'Sender statement');
$('correct').onclick = async () => {
  try {
    if (!result) return;
    const cents = readAmount($('revised').value,true);
    if (cents === result.cents) throw Error('Enter the corrected amount.');
    await copy(await signedText(request,{previous:result.currentId,cents}),'Correction');
  } catch(error) {note(error.message);}
};
$('match-link').onsubmit = async event => {
  event.preventDefault();
  const version=++generation;
  resetProof();note('');
  $('amount').textContent=formatAmount(request.cents);
  $('verification').textContent='Checking signature…';
  try {
    const url=new URL($('signed-link').value.trim());
    const linked=parseLink(url.href);
    if(!linked||requestLink(linked,location.href)!==requestLink(request,location.href))throw Error('That receipt belongs to a different transfer.');
    const proofData=new URLSearchParams(url.hash.slice(1)).get('p');
    if(!proofData)throw Error('This is a request link. Ask the receiver for the signed receipt.');
    await check(unpack(JSON.parse(atob(proofData.replaceAll('-','+').replaceAll('_','/')))),version);
    if(version===generation)$('signed-link').value='';
  } catch(error) {if(version===generation){$('status').textContent='Unverified';$('verification').textContent=error.message;}}
};
$('files').onchange = async event => {
  const version = ++generation;
  resetProof(); $('amount').textContent = formatAmount(request.cents); note('');
  try {
    const files = Array.from(event.target.files);
    if (!files.length) { await openRequest(); return; }
    if (files.length > maxEvents || files.reduce((n,f)=>n+f.size,0) > 3*1024*1024) throw Error('Choose a proof under 3 MB or up to 2 MB of public events.');
    $('verification').textContent = 'Checking signature…';
    const unique = new Map();
    for(const file of files) {
      let events;
      if(file.name.endsWith('.json')) events=unpack(JSON.parse(await file.text()));
      else if(file.name.endsWith('.cbor')) events=[{bytes:new Uint8Array(await file.arrayBuffer())}];
      else throw Error('Choose a saved proof or public .cbor files from Ion.');
      for(const e of events) unique.set(base64(e.bytes),e.bytes);
    }
    const inputs=Array.from(unique.values(),(bytes,i)=>({label:'event-'+i,bytes}));
    await check(inputs,version);
  } catch(error) { if (version === generation) { $('status').textContent='Unverified'; $('verification').textContent = 'Unverified. ' + error.message; } }
};
$('share-consent').onchange = () => {
  $('download').disabled = $('proof-link').disabled = !proof || $('share-consent').disabled || !$('share-consent').checked;
};
function shareable() {
  if (proof && !$('share-consent').disabled && $('share-consent').checked) return true;
  note('Review the public events before sharing.'); return false;
}
$('download').onclick = () => {
  if (!shareable()) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(proof)],{type:'application/json'}));
  const a = document.createElement('a'); a.href = url; a.download = 'receipt-'+request.ref+'.json'; a.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
};
$('proof-link').onclick = () => {
  if (!shareable()) return;
  const url = signedReceiptLink(request,proof,location.href);
  if (!url) {$('share-status').textContent = 'This receipt is too large for one link. Save the proof file and send it with the original request link below.'; return;}
  copy(url,'Signed receipt link');
};
$('create-request').disabled=false;
window.addEventListener('hashchange',openRequest);
openRequest();
