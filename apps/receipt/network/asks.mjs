// Shared checks for a public ask, used before sending evidence and again at the service.
const clean = (s,max) => typeof s === 'string' && s.length > 0 && s.length <= max && s === s.trim() && !/[\p{C}\p{Zl}\p{Zp}]/u.test(s);
export const idPattern = /^[0-9a-f]{64}$/;
export function askText({network,title,details,contact,cents}) {
  const url = new URL(contact);
  if (!clean(title,90) || !clean(details,500) || !clean(contact,300) ||
      url.protocol !== 'https:' || url.username || url.password || url.hash ||
      !Number.isSafeInteger(cents) || cents < 1 || cents > 9999999999) throw Error('Check the title, description, public contact page and AUD goal.');
  return JSON.stringify({v:1,type:'receipt.ask',network,title,details,contact,cents,currency:'AUD'});
}
export function updateText({network,ask,note,source=null}) {
  if (typeof ask!=='string' || !idPattern.test(ask) || !clean(note,500)) throw Error('Enter a short update for this request.');
  if (source!==null) {
    if (!clean(source,300)) throw Error('Use a public HTTPS source link.');
    const url=new URL(source);
    if(url.protocol!=='https:' || url.username || url.password || url.hash) throw Error('Use a public HTTPS source link without private details.');
  }
  return JSON.stringify({v:1,type:'receipt.update',network,ask,note,source});
}
export function inspectPublicRecords(sdk, inputs, network, history) {
  if (!inputs.length || inputs.length > 48 || inputs.reduce((n,e)=>n+e.bytes.length,0)>120*1024) throw Error('Select up to 48 public events, under 120 KB total.');
  const result = history ?? sdk.core01.reconstruct({operation:'core01.reconstruct',inputs});
  const allowed = ['identity.genesis','key.delegate','key.revoke','profile.update','content.text.publish'];
  if (result.status !== 'settled' || result.identities.length !== 1 || result.event_results.some(e=>!e.authoritative || e.status !== 'settled' || !allowed.includes(e.kind))) throw Error('Choose a complete public ask history for one Ion identity.');
  const person = result.identities[0];
  const displayName = person.profile?.status === 'settled' && clean(person.profile.display_name,100) ? person.profile.display_name : null;
  const records = [];
  for (const record of person.records) for (const post of record.publications) {
    let data;
    try {data = JSON.parse(post.text);} catch {throw Error('This export contains other posts. Use a dedicated public asking identity.');}
    if (data?.network !== network || !['receipt.ask','receipt.update'].includes(data.type)) throw Error('This export contains other posts or private transfer records. Choose your public asking identity.');
    if (record.status !== 'settled' || post.event_id !== record.current_publication) throw Error('This public record is no longer current in the supplied history.');
    const identity = {id:post.event_id,author:person.identity_id,name:displayName};
    if (data.type==='receipt.update' && updateText(data)===post.text) {
      const event=result.event_results.find(e=>e.event_id===post.event_id);
      records.push({...identity,type:data.type,ask:data.ask,note:data.note,source:data.source,inputLabel:event.input_label});
    } else if (data.type==='receipt.ask' && askText(data)===post.text) {
      records.push({...identity,type:data.type,title:data.title,details:data.details,contact:data.contact,cents:data.cents,currency:'AUD'});
    } else throw Error('Unsupported public record.');
  }
  return records;
}

// Older publication pages import this request-only view.
export function inspectAsks(sdk,inputs,network) {
  return inspectPublicRecords(sdk,inputs,network).filter(entry=>entry.type==='receipt.ask');
}
