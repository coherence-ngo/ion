// Read the contents of records already verified by Ion. This view grants no authority.
import {formatAmount} from './request.mjs';

const kinds = new Map([
  ['identity.genesis', ['Identity created', ['Public root key','Identity nonce']]],
  ['key.delegate', ['Signing permissions', ['Public device key','Permitted actions','Expiry (milliseconds)']]],
  ['key.rotate', ['Root key changed', ['New public root key','Rotation nonce','Successor signature']]],
  ['key.revoke', ['Signing key revoked', ['Delegation record','Device key','Last accepted device record']]],
  ['profile.update', ['Public profile', ['Previous profile','Display name','Biography','Avatar reference']]],
  ['content.text.publish', ['Public post', ['Post nonce','Signed text','Image references']]],
  ['content.image.manifest', ['Image description', ['Image digest','Size in bytes','File type','Width','Height','Alternative text']]],
  ['content.supersede', ['Post replaced', ['Post','Previous version','Replacement']]],
  ['content.retract', ['Post withdrawn', ['Post','Previous version']]],
  ['software.release', ['Software release', ['Project','Release','Source digest','Files','Previous release','Advisories']]]
]);

// Only display the definite-length CBOR shapes used by verified Core 0.0/0.1.
// Read each nested byte string separately so earlier profiles and posts are shown
// as originally signed, even when the SDK projects a newer version as current.
function decode(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length > 65536) throw Error();
  let offset = 0;
  function take(count) {
    if (count > bytes.length - offset) throw Error();
    offset += count;
    return bytes.subarray(offset-count,offset);
  }
  function value(depth) {
    if (depth > 24) throw Error();
    const head = take(1)[0];
    if (head === 0xf6) return null;
    const kind = head >> 5, extra = head & 31;
    let n = extra;
    if (extra >= 24) {
      if (extra > 27) throw Error();
      n = 0;
      for (const byte of take(2 ** (extra-24))) n = n*256+byte;
      if (!Number.isSafeInteger(n)) throw Error();
    }
    if (kind === 0) return n;
    if (kind === 1) return -1-n;
    if (kind === 2) return take(n);
    if (kind === 3) return new TextDecoder('utf-8',{fatal:true}).decode(take(n));
    if (kind === 6 && n === 18 && depth === 0) return value(depth+1);
    if (n > bytes.length-offset) throw Error();
    if (kind === 4) return Array.from({length:n},()=>value(depth+1));
    if (kind === 5) {
      const map = Object.create(null);
      for (let i=0;i<n;i++) {
        const key = value(depth+1);
        if (!Number.isSafeInteger(key) || Object.hasOwn(map,key)) throw Error();
        map[key] = value(depth+1);
      }
      return map;
    }
    throw Error();
  }
  const result = value(0);
  if (offset !== bytes.length) throw Error();
  return result;
}

function hex(bytes) {
  return Array.from(bytes, b=>b.toString(16).padStart(2,'0')).join('');
}
function visibleValue(value) {
  if (typeof value === 'string') return value;
  return JSON.stringify(value,(_,item)=>item instanceof Uint8Array ? hex(item) : item,2);
}

// A public post can contain any text. Recognised Receipt posts get a short
// reading view; the complete original is always available under Signed text.
function describePost(text) {
  let data;
  try { data = JSON.parse(text); } catch { /* Ordinary public post. */ }
  if (data?.type === 'receipt.ask' && typeof data.title === 'string' && typeof data.details === 'string' &&
      typeof data.contact === 'string' && typeof data.network === 'string' && data.currency === 'AUD' && Number.isSafeInteger(data.cents)) {
    return {title:'Project request', excerpt:[data.title,data.details,formatAmount(data.cents)+' AUD goal',data.contact].join('\n')};
  }
  if (data?.type === 'receipt.update' && typeof data.note === 'string' && (typeof data.source === 'string' || data.source === null)) {
    return {title:'Organiser update', excerpt:[data.note,data.source].filter(Boolean).join('\n')};
  }
  if (['receipt.received','receipt.corrected'].includes(data?.type) && typeof data.ref === 'string' &&
      Number.isSafeInteger(data.cents) && data.currency === 'AUD') {
    return {title:'Recorded transfer',excerpt:formatAmount(data.cents)+' AUD · '+data.ref};
  }
  return {title:'Public post',excerpt:text};
}

export function describeSharedRecords(result, inputs, {transferTitles, partyIds} = {}) {
  const verified = new Map(result.event_results.map(e=>[e.input_label,e]));
  return inputs.map(({label,bytes})=>{
    const event = verified.get(label);
    try {
      if (!event?.authoritative || event.status !== 'settled' || !event.event_id) throw Error();
      const envelope = decode(bytes);
      const fields = decode(envelope[2]);
      const body = decode(fields[9]);
      const [kindTitle,labels] = kinds.get(event.kind);
      if (fields[2] !== event.kind || labels.length !== Object.keys(body).length ||
          !labels.every((_,index)=>Object.hasOwn(body,index)) ||
          ![10,12,13].every(index=>Array.isArray(fields[index]) && fields[index].length === 0)) throw Error();
      let title = transferTitles?.get(event.event_id) || kindTitle;
      const isKey = event.kind === 'identity.genesis' || event.kind.startsWith('key.');
      const extra = !!transferTitles && !transferTitles.has(event.event_id) && !(isKey && partyIds?.has(event.identity_id));
      let excerpt = '';
      if (event.kind === 'content.text.publish' && !transferTitles?.has(event.event_id)) {
        ({title,excerpt} = describePost(body[1]));
      }
      if (event.kind === 'profile.update') excerpt = [body[1],body[2]].filter(Boolean).join(' · ');
      if (event.kind === 'content.image.manifest') excerpt = body[5];
      const details = Object.fromEntries(labels.map((name,index)=>[name,body[index]]));
      Object.assign(details,{'Ion identity':event.identity_id,'Record ID':event.event_id,
        'Signing key':event.signing_key_ref,'Signed time (milliseconds)':fields[8],'Signer sequence':fields[5],
        'Previous signed record':fields[6],'Scope':fields[7],'Permission records':fields[11],
        'Signature':envelope[3]});
      return {title,excerpt,extra,readable:true,details};
    } catch {
      return {title:'Record Receipt cannot display',readable:false,extra:true,
        excerpt:'Sharing is unavailable. Choose an export whose contents you can review.'};
    }
  });
}

export function renderSharedRecords(container,records) {
  const list = document.createElement('ul');
  list.className = 'shared-records';
  for (const record of records) {
    const item = document.createElement('li');
    const details = document.createElement('details');
    const summary = document.createElement('summary');
    summary.textContent = record.title + (record.extra && record.readable ? ' · outside this receipt' : '');
    details.append(summary);
    if (record.readable) {
      const fields = document.createElement('dl');
      for (const [label,value] of Object.entries(record.details)) {
        if (value === null || Array.isArray(value) && value.length === 0) continue;
        const term = document.createElement('dt');
        const description = document.createElement('dd');
        term.textContent = label;
        description.textContent = visibleValue(value);
        fields.append(term,description);
      }
      details.append(fields);
      item.append(details);
    } else {
      item.append(summary.textContent);
    }
    if (record.excerpt) {
      const excerpt = document.createElement('p');
      excerpt.textContent = record.excerpt;
      item.append(excerpt);
    }
    list.append(item);
  }
  container.replaceChildren(list);
}

export function receiptRecordTitles(matching, senderIds) {
  const titles = new Map();
  for (const [previous, record] of matching) {
    const amount = formatAmount(record.cents);
    titles.set(record.id,previous === null ? 'Receiver acknowledged '+amount : 'Receiver corrected the amount to '+amount);
  }
  for (const id of senderIds) titles.set(id,'Sender’s statement for this transfer');
  return titles;
}
