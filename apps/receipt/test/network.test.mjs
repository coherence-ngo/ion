import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {DatabaseSync} from 'node:sqlite';
import {binding} from '../network/local.mjs';
import {api} from '../network/api.mjs';
import {verifyReceipt} from '../verify.mjs';
const read = file => readFile(new URL(file,import.meta.url));
const fixture = async name => JSON.parse(await read(name+'.json'));
const {ask,sender}=await fixture('network-signed');
const original=await fixture('original');
const {loadIonSdk}=await import('../public/receipt/sdk/browser.js');
const sdk=await loadIonSdk({module_or_path:await read('../public/receipt/sdk/wasm/web/ion_wasm_bg.wasm')});
const endpoint='https://ion.coherence.ngo/networks/receipt/api/asks';

test('a signed ask remains private until reviewed, and duplicate submissions preserve the decision',async t=>{
  const db=new DatabaseSync(':memory:');
  t.after(()=>db.close());
  db.exec(await readFile(new URL('../network/schema.sql',import.meta.url),'utf8'));
  const send=(body,url=endpoint)=>api(new Request(url,body && {method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}),binding(db),()=>sdk);
  const list=async()=>(await (await send()).json()).items;
  const check=async()=>send(ask,endpoint+'/status');
  assert.equal((await check()).status,404);
  assert.equal((await send(ask,endpoint.replace('/asks','/review/status'))).status,404);
  assert.equal((await send({id:ask.id,events:[]},endpoint+'/status')).status,422);
  assert.equal(db.prepare('select count(*) as n from asks').get().n,0);
  assert.deepEqual(await list(),[]);
  for(let i=0;i<2;i++) assert.equal((await send(ask)).status,202);
  assert.equal(db.prepare('select count(*) as n from asks').get().n,1);
  assert.equal((await (await check()).json()).status,'pending');
  assert.deepEqual(await list(),[]);
  assert.equal((await send(undefined,endpoint+'/'+ask.id)).status,404);
  db.prepare("update asks set status='published',published_at=100 where id=?").run(ask.id);
  assert.equal((await (await check()).json()).status,'published');
  const [published]=await list();
  assert.equal(published.author,ask.identity);
  assert.equal(published.id,ask.id);
  assert.equal(published.title,'Test library shelf');
  assert.deepEqual(Object.keys(published).sort(),'id author name title details contact cents published_at'.split(' ').sort());
  assert.deepEqual(await (await send(undefined,endpoint+'/'+ask.id)).json(),published);
  db.prepare("update asks set status='hidden' where id=?").run(ask.id);
  assert.equal((await (await send(ask)).json()).status,'hidden');
  assert.deepEqual(await list(),[]);
  assert.equal((await send(ask,endpoint.replace('ion.coherence.ngo','another.example'))).status,422);
  const bytes=Buffer.from(ask.events[0],'base64');bytes[bytes.length-1]^=1;
  assert.equal((await send({...ask,events:[bytes.toString('base64'),...ask.events.slice(1)]})).status,422);
  assert.equal((await send({id:original.original,events:original.events})).status,422);
});
test('only an explicit sender statement for this transfer adds a sender ID',async()=>{
  const inputs=events=>events.map(bytes=>({bytes:Uint8Array.from(Buffer.from(bytes,'base64'))}));
  const check=(request,events)=>verifyReceipt(sdk,request,inputs(events),{includeParties:true});
  const unsigned=await check(original.request,original.events);
  assert.equal(unsigned.receiver.id,original.request.receiver);
  assert.deepEqual(unsigned.senders,[]);
  const signed=await check(original.request,[...original.events,...sender.events]);
  assert.deepEqual(signed.senders.map(p=>p.id),[sender.identity]);
  const other=await fixture('second');
  assert.deepEqual((await check(other.request,[...other.events,...sender.events])).senders,[]);
});

test('marketplace searches all published requests, paginates tied goals and keeps private rows out',async t=>{
  const db=new DatabaseSync(':memory:');
  t.after(()=>db.close());
  db.exec(await readFile(new URL('../network/schema.sql',import.meta.url),'utf8'));
  const insert=db.prepare('INSERT INTO asks(id,author,name,title,details,contact,cents,status,published_at) VALUES (?,?,?,?,?,?,?,?,?)');
  for(let n=1;n<=17;n++){
    insert.run(n.toString(16).padStart(64,'0'),ask.identity,'Library crew',
      n===1?'Repair the pump':'Book shelves','For the neighbourhood','https://example.org',n===1?900:500,
      n===16?'pending':n===17?'hidden':'published',n);
  }
  const browse=params=>api(new Request(endpoint+'?'+new URLSearchParams(params)),binding(db),()=>sdk);
  const first=await (await browse({q:'LiBrArY neighbourhood',sort:'goal-low'})).json();
  assert.equal(first.items.length,12);
  assert(first.items.every(item=>item.cents===500));
  const rest=await (await browse({q:'LiBrArY neighbourhood',sort:'goal-low',after:first.next})).json();
  const all=[...first.items,...rest.items];assert.equal(new Set(all.map(r=>r.id)).size,15);
  assert.equal(rest.items.at(-1).cents,900);assert.equal(rest.next,null);
  assert.equal((await (await browse({q:'pump'})).json()).items.length,1);
  assert.equal((await (await browse({sort:'goal-high'})).json()).items[0].title,'Repair the pump');
  assert.deepEqual((await (await browse({q:'%'})).json()).items,[]);
  for(const invalid of [{sort:'other'},{q:'x'.repeat(97)},{sort:'goal-high',after:first.next}])
    assert.equal((await browse(invalid)).status,400);
});

test('organiser updates remain attributed, citable and subject to both moderation decisions',async t=>{
  const f=await fixture('update-signed');
  const db=new DatabaseSync(':memory:');t.after(()=>db.close());
  db.exec(await readFile(new URL('../network/schema.sql',import.meta.url),'utf8'));
  const route=endpoint+'/'+f.ask+'/updates';
  const req=(url,body)=>api(new Request(url,body?{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}:{}),binding(db),()=>sdk);
  const body={id:f.update,events:f.events};
  assert.equal((await req(endpoint,{...body,id:f.ask})).status,202);
  assert.equal((await req(route,body)).status,403);
  db.prepare("UPDATE asks SET status='published',published_at=1 WHERE id=?").run(f.ask);
  assert.equal((await req(endpoint+'/'+ask.id+'/updates',body)).status,422);
  db.prepare('UPDATE asks SET author=? WHERE id=?').run(ask.identity,f.ask);
  assert.equal((await req(route,body)).status,403);
  db.prepare('UPDATE asks SET author=? WHERE id=?').run(f.identity,f.ask);
  for(let i=0;i<2;i++) assert.equal((await req(route,body)).status,202);
  const citation=route+'/'+f.update;
  assert.equal((await req(citation)).status,404);
  assert.deepEqual((await (await req(route)).json()).items,[]);
  db.prepare("UPDATE ask_updates SET status='published',published_at=2 WHERE id=?").run(f.update);
  const record=await (await req(citation)).json();
  assert.equal(record.author,f.identity);assert.equal(record.note,'The new seal is holding.');
  assert.equal(record.signed_event,f.events.at(-1));assert(!Object.hasOwn(record,'events'));
  assert.equal((await (await req(route)).json()).items[0].id,f.update);
  db.prepare("UPDATE asks SET status='hidden' WHERE id=?").run(f.ask);
  assert.equal((await req(route)).status,404);assert.equal((await req(citation)).status,404);
  db.prepare("UPDATE asks SET status='published' WHERE id=?").run(f.ask);
  db.prepare("UPDATE ask_updates SET status='hidden' WHERE id=?").run(f.update);
  assert.equal((await req(citation)).status,404);
  assert.equal((await (await req(route,body)).json()).status,'hidden');
});
