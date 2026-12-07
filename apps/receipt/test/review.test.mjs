import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {binding} from '../network/local.mjs';
import {api} from '../network/api.mjs';
import {reviewMessage} from '../network/review.mjs';

test('only a current decision from the enrolled reviewer can list one exact request or update',async t=>{
  const db=new DatabaseSync(':memory:');t.after(()=>db.close());
  for(const file of ['schema','review'])db.exec(readFileSync(new URL('../network/'+file+'.sql',import.meta.url),'utf8'));
  const network='https://example.test/networks/receipt/', author='a'.repeat(64);
  const id='1'.repeat(64),other='2'.repeat(64),update='3'.repeat(64);
  const insert=db.prepare('INSERT INTO asks(id,author,title,details,contact,cents) VALUES (?,?,?,?,?,?)');
  for(const ask of [id,other])insert.run(ask,author,'Garden','Water','https://example.org',3200);
  db.prepare("INSERT INTO ask_updates(id,ask,author,note,signed_event) VALUES(?,?,?,'It arrived','event')").run(update,id,author);
  const signers=await Promise.all([1,2].map(()=>crypto.subtle.generateKey('Ed25519',true,['sign','verify'])));
  const credentials={identity:'f'.repeat(64),key:Buffer.from(await crypto.subtle.exportKey('raw',signers[0].publicKey)).toString('hex')};
  const enrollment=await api(new Request(network+'api/reviewer'),binding(db),null,null,credentials);
  assert.deepEqual(await enrollment.json(),credentials);
  assert.equal((await api(new Request(network+'api/reviewer'),binding(db),null,null,{})).status,503);
  const now=Math.floor(Date.now()/1000);
  async function signed(action,target,index=0,issued_at=now){
    const message=new TextEncoder().encode(reviewMessage(network,credentials.identity,action,target,issued_at));
    const signature=Buffer.from(await crypto.subtle.sign('Ed25519',signers[index].privateKey,message)).toString('hex');
    return {action,target,issued_at,signature};
  }
  const send=(body,reviewer=credentials,origin=network)=>api(new Request(origin+'api/review',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}),binding(db),null,null,reviewer);
  const list=async()=> (await(await api(new Request(network+'api/asks'),binding(db))).json()).items;
  const approval=await signed('publish',id);
  assert.equal((await send({})).status,403);
  assert.equal((await send(approval,{})).status,503);
  assert.equal((await send(await signed('pending','-',1))).status,403);
  assert.equal((await send(await signed('publish',id,0,now-3600))).status,403);
  assert.equal((await send({...approval,target:other})).status,403);
  assert.equal((await send({...approval,action:'hide'})).status,403);
  assert.equal((await send(approval,credentials,network.replace('example.test','other.test'))).status,403);
  assert.throws(()=>db.prepare("UPDATE asks SET status='published' WHERE id=?").run(id),/sign/);
  assert.deepEqual(await list(),[]);
  assert.equal((await(await send(await signed('pending','-'))).json()).items.length,2);
  assert.equal((await send(await signed('publish-update',update))).status,409);
  for(let i=0;i<2;i++)assert.equal((await(await send(approval)).json()).status,'published');
  assert.equal(db.prepare('SELECT count(*) n FROM receipt_review_decisions').get().n,1);
  assert.deepEqual((await list()).map(row=>row.id),[id]);
  assert.equal((await(await send(await signed('publish-update',update))).json()).status,'published');
  assert.equal((await(await send(await signed('hide',id))).json()).status,'hidden');
  assert.equal((await send(approval)).status,409);
  assert.deepEqual(await list(),[]);
});
