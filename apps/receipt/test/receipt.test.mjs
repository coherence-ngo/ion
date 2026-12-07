import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {signedReceiptLink,unpack} from '../proof.mjs';
const full = await import('../request.mjs').catch(()=>import('../public/receipt/request.mjs'));
const {verifyReceipt} = await import('../verify.mjs').catch(()=>import('../public/receipt/verify.mjs'));
const {parseLink,requestLink,newRequest,signedText} = full;
const fixture = async name => JSON.parse(await readFile(new URL(name+'.json',import.meta.url),'utf8'));
const sdkBase = await import('../../../packages/ion-sdk/dist/node.js').catch(()=>null);
const webDir = new URL('../public/receipt/sdk/',import.meta.url);
const sdk = sdkBase ? sdkBase.loadIonSdk() : await (await import(new URL('browser.js',webDir))).loadIonSdk({module_or_path:await readFile(new URL('wasm/web/ion_wasm_bg.wasm',webDir))});
const inputs = f => f.events.map((e,i)=>({label:'event-'+i,bytes:Uint8Array.from(Buffer.from(e,'base64'))}));
const original = await fixture('original'), corrected = await fixture('corrected');
test('request links round-trip and reject ambiguous links',()=>{
  const r=newRequest({receiver:original.request.receiver,name:'Library',payid:'library@example.invalid',amount:'13.09'});
  const link=requestLink(r,'https://example.org/receipt/');
  assert.deepEqual(parseLink(link),r); assert.equal(r.cents,1309);
  assert.throws(()=>parseLink(link+'&r=other')); assert.throws(()=>parseLink(link+'!'));
});
test('native Ion signature and correction verify against original transfer',async()=>{
  assert.equal((await verifyReceipt(sdk,original.request,inputs(original))).currentId,original.original);
  assert.deepEqual(await verifyReceipt(sdk,corrected.request,inputs(corrected)),{
    status:'corrected',originalId:corrected.original,currentId:corrected.correction,cents:1000
  });
});
test('changed destination, amount, reference, receiver and signed bytes fail',async()=>{
  for (const delta of [{payid:'changed@example.invalid'},{name:'Another receiver'},{cents:1},{ref:'RABCDEF123456'},{receiver:'00'.repeat(32)}]) {
    await assert.rejects(verifyReceipt(sdk,{...original.request,...delta},inputs(original)));
  }
  const edited=inputs(original); edited[0].bytes[edited[0].bytes.length-1]^=1;
  await assert.rejects(verifyReceipt(sdk,original.request,edited));
  await assert.rejects(verifyReceipt(sdk,original.request,inputs(original).slice(1)));
  await assert.rejects(signedText(original.request,{cents:1}));
});
test('each receiver can acknowledge their own transfer and neither proof verifies the other',async()=>{
  const second = await fixture('second');
  assert.notEqual(second.request.receiver,original.request.receiver);
  assert.equal((await verifyReceipt(sdk,second.request,inputs(second))).cents,2500);
  await assert.rejects(verifyReceipt(sdk,original.request,inputs(second)));
  await assert.rejects(verifyReceipt(sdk,second.request,inputs(original)));
});

test('the link shared from a correction carries the exact proof and never falls back to the original',async()=>{
  const proof={format:'ion-receipt-proof/1',events:corrected.events};
  const url=signedReceiptLink(corrected.request,proof,'https://example.org/receipt/');
  const encoded=new URLSearchParams(new URL(url).hash.slice(1)).get('p');
  const reopened=JSON.parse(Buffer.from(encoded,'base64url').toString('utf8'));
  assert.deepEqual(reopened,proof);
  const result=await verifyReceipt(sdk,parseLink(url),unpack(reopened));
  assert.equal(result.status,'corrected');assert.equal(result.cents,1000);
  assert.equal(signedReceiptLink(corrected.request,{...proof,events:Array(100).fill(proof.events[0])},url),null);
});

test('sharing lists each exact signed record, including another transfer, and blocks unreadable contents',async()=>{
  const second = await fixture('second');
  const events = inputs({events:[...corrected.events,...second.events]});
  const {sharedRecords} = await verifyReceipt(sdk,corrected.request,events,{includeSharing:true});
  assert.equal(sharedRecords.length,events.length);
  assert(sharedRecords.every(record=>record.readable));
  assert.deepEqual(sharedRecords.filter(record=>!record.extra).map(record=>record.title),[
    'Identity created','Signing permissions','Receiver acknowledged $12.00','Receiver corrected the amount to $10.00'
  ]);
  const other = sharedRecords.find(record=>record.extra && record.title==='Recorded transfer');
  assert.equal(other.details['Signed text'],await signedText(second.request));
  assert(other.excerpt.includes(second.request.ref));
  assert.equal(other.details['Ion identity'],second.request.receiver);
  const {describeSharedRecords} = await import('../sharing.mjs');
  const result = sdk.core01.reconstruct({operation:'core01.reconstruct',inputs:events});
  const unknown = describeSharedRecords(result,[{label:events[0].label,bytes:new Uint8Array([0xff])}]);
  assert.equal(unknown[0].readable,false);
});
