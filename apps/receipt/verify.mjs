// Verify exact Ion events on the reader's device. The request comes from the receiver's own link.
import {signedText,senderText} from './request.mjs';
import {describeSharedRecords,receiptRecordTitles} from './sharing.mjs';
export const maxEvents = 256;
export const maxBytes = 2 * 1024 * 1024;
export async function verifyReceipt(sdk, request, inputs, {includeParties=false,includeSharing=false}={}) {
  if (!Array.isArray(inputs) || !inputs.length || inputs.length > maxEvents) throw Error('Select up to 256 public Ion event files.');
  let total = 0;
  const events = inputs.map(({bytes}, i) => {
    if (!(bytes instanceof Uint8Array) || !bytes.length || (total += bytes.length) > maxBytes) throw Error('The proof is empty or larger than 2 MB.');
    return {label:'event-' + i,bytes};
  });
  const result = sdk.core01.reconstruct({operation:'core01.reconstruct',inputs:events});
  return verifyReconstructedReceipt(result,request,events,{includeParties,includeSharing});
}

// The desktop shell reconstructs the same exact bytes with the native Ion Core.
export async function verifyReconstructedReceipt(result,request,events,{includeParties=false,includeSharing=false,includeHistory=false}={}) {
  const owner = result.identities.find(i => i.identity_id === request.receiver);
  if (!owner) throw Error('These records do not identify the receiver on this request.');
  if (result.status !== 'settled' || owner.status !== 'settled' ||
      result.event_results.some(e => !e.authoritative || e.status !== 'settled')) {
    throw Error('Ion could not verify the full history. Check for altered, missing or conflicting records.');
  }
  const matching = new Map();
  for (const record of owner.records) {
    for (const post of record.publications) {
      let entry;
      try { entry = JSON.parse(post.text); } catch { continue; }
      if (entry?.ref !== request.ref || !['receipt.received','receipt.corrected'].includes(entry.type)) continue;
      if (record.status !== 'settled' || record.current_publication !== post.event_id ||
          typeof entry.cents !== 'number' || !Object.hasOwn(entry,'previous') ||
          await signedText(request,{cents:entry.cents,previous:entry.previous}) !== post.text) {
        throw Error('A signed record disagrees with this request or is no longer current.');
      }
      if (matching.has(entry.previous)) throw Error('Two signed records disagree about which acknowledgment comes next.');
      matching.set(entry.previous,{id:post.event_id,cents:entry.cents});
    }
  }
  const original = matching.get(null);
  if (!original) throw Error('No signed acknowledgment matches this transfer.');
  let latest = original;
  let count = 1;
  while (matching.has(latest.id) && count <= matching.size) {
    latest = matching.get(latest.id);
    count++;
  }
  if (count !== matching.size) throw Error('A correction is missing its earlier signed record.');
  const verified = {status:count === 1 ? 'received':'corrected',originalId:original.id,currentId:latest.id,cents:latest.cents};
  if (includeHistory) verified.receiptIds=Array.from(matching.values(),record=>record.id);
  if (!includeParties && !includeSharing) return verified;
  const describe = identity => ({
    id:identity.identity_id,
    name:identity.profile?.status === 'settled' ? identity.profile.display_name : null
  });
  const expected = await senderText(request);
  const senderIds = [];
  const senders = [];
  for (const identity of result.identities) {
    if (identity.status !== 'settled') continue;
    const statements = identity.records.filter(record=>record.status==='settled').flatMap(record=>
      record.publications.filter(post=>post.event_id===record.current_publication && post.text===expected));
    if (statements.length) {
      senders.push(describe(identity));
      senderIds.push(...statements.map(post=>post.event_id));
    }
  }
  if (includeParties) Object.assign(verified,{receiver:describe(owner),senders});
  if (includeSharing) verified.sharedRecords = describeSharedRecords(result,events,{
    transferTitles:receiptRecordTitles(matching,senderIds),
    partyIds:new Set([owner.identity_id,...senders.map(person=>person.id)])
  });
  return verified;
}
