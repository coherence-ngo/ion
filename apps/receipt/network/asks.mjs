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
export function inspectAsks(sdk, inputs, network) {
  if (!inputs.length || inputs.length > 48 || inputs.reduce((n,e)=>n+e.bytes.length,0)>120*1024) throw Error('Select up to 48 public events, under 120 KB total.');
  const result = sdk.core01.reconstruct({operation:'core01.reconstruct',inputs});
  const allowed = ['identity.genesis','key.delegate','key.revoke','profile.update','content.text.publish'];
  if (result.status !== 'settled' || result.identities.length !== 1 || result.event_results.some(e=>!e.authoritative || e.status !== 'settled' || !allowed.includes(e.kind))) throw Error('Choose a complete public ask history for one Ion identity.');
  const person = result.identities[0];
  const displayName = person.profile?.status === 'settled' && clean(person.profile.display_name,100) ? person.profile.display_name : null;
  const asks = [];
  for (const record of person.records) for (const post of record.publications) {
    let data;
    try {data = JSON.parse(post.text);} catch {throw Error('This export contains other posts. Use a dedicated public asking identity.');}
    if (data?.type !== 'receipt.ask' || data.network !== network || askText(data) !== post.text) throw Error('This export includes other text or payment records. Keep those private and use a dedicated asking identity.');
    if (record.status !== 'settled' || post.event_id !== record.current_publication) throw Error('This ask is no longer current in the supplied history.');
    asks.push({id:post.event_id,author:person.identity_id,name:displayName,title:data.title,details:data.details,contact:data.contact,cents:data.cents,currency:'AUD'});
  }
  if (!asks.length) throw Error('No signed ask for this network was found.');
  return asks;
}
