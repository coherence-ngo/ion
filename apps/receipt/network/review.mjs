// This directory's explicitly enrolled Ion device authorises visibility on this directory.
import {idPattern} from './asks.mjs';
const operations=new Set(['pending','pending-updates','publish','publish-update','hide','hide-update']);
const isQueue=action=>action==='pending'||action==='pending-updates';
const response=(body,status=200)=>Response.json(body,{status,headers:{'cache-control':'no-store','x-content-type-options':'nosniff'}});
const hexBytes=hex=>Uint8Array.from(hex.match(/../g),byte=>parseInt(byte,16));
export function reviewMessage(network,identity,action,target,time) {
  return ['ion:receipt:directory-review:v1',network,identity,action,target,String(time)].join('\n');
}
async function signedCommand(request,credentials,network) {
  if(request.headers.get('content-type')?.split(';')[0]!=='application/json'||!request.body) return null;
  const reader=request.body.getReader(),buffer=new Uint8Array(1536);
  let length=0;
  try {
    while(true) {
      const {value,done}=await reader.read();
      if(done) break;
      if(length+value.length>buffer.length){await reader.cancel();return null;}
      buffer.set(value,length);length+=value.length;
    }
    const {action,target,issued_at,signature}=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(buffer.subarray(0,length)));
    if(!operations.has(action)||(isQueue(action)?target!=='-':typeof target!=='string'||!idPattern.test(target)) ||
      !Number.isSafeInteger(issued_at)||Math.abs(Date.now()/1000-issued_at)>300 ||
      typeof signature!=='string'||!/^[0-9a-f]{128}$/.test(signature))return null;
    const key=await crypto.subtle.importKey('raw',hexBytes(credentials.key),{name:'Ed25519'},false,['verify']);
    const bytes=new TextEncoder().encode(reviewMessage(network,credentials.identity,action,target,issued_at));
    if(await crypto.subtle.verify('Ed25519',key,hexBytes(signature),bytes))return {action,target,issued_at,signature};
    return null;
  }catch{return null;}finally{reader.releaseLock();}
}
export async function review(request,db,credentials,limiter) {
  if(!credentials||!idPattern.test(credentials.identity||'')||!idPattern.test(credentials.key||''))return response({error:'Review is not configured.'},503);
  const url=new URL(request.url);
  if(request.headers.has('origin')&&request.headers.get('origin')!==url.origin)return response({error:'Use the reviewer on your device.'},403);
  if(limiter&&!(await limiter.limit({key:'review:'+ (request.headers.get('cf-connecting-ip')||'unknown')})).success)return response({error:'Try again in a minute.'},429);
  const network=url.origin+'/networks/receipt/';
  const command=await signedCommand(request,credentials,network);
  if(!command)return response({error:'A current signature from the enrolled reviewer is required.'},403);
  const {action,target,issued_at,signature}=command;
  if(isQueue(action)) {
    const sql=action==='pending'
      ? "SELECT id,author,name,title,details,contact,cents FROM asks WHERE status='pending' ORDER BY submitted_at,id LIMIT 500"
      : "SELECT u.id,u.ask,u.author,u.note,u.source,a.title FROM ask_updates u JOIN asks a ON a.id=u.ask AND a.author=u.author AND a.status='published' WHERE u.status='pending' ORDER BY u.submitted_at,u.id LIMIT 500";
    const {results}=await db.prepare(sql).bind().all();
    return response({items:results});
  }
  const table=action.endsWith('-update')?'ask_updates':'asks';
  const publishing=action.startsWith('publish');
  const required=publishing?" AND status='pending'":" AND status!='hidden'";
  const parent=action==='publish-update'?" AND EXISTS(SELECT 1 FROM asks a WHERE a.id=ask_updates.ask AND a.author=ask_updates.author AND a.status='published')":'';
  await db.prepare(`INSERT OR IGNORE INTO receipt_review_decisions(signature,reviewer,public_key,network,issued_at,action,target)
    SELECT ?,?,?,?,?,?,id FROM ${table} WHERE id=?${required}${parent}`).bind(signature,credentials.identity,credentials.key,network,issued_at,action,target).run();
  const row=await db.prepare(`SELECT status FROM ${table} WHERE id=?`).bind(target).first();
  if(!row)return response({error:'Request not found.'},404);
  if(row.status!==(publishing?'published':'hidden'))return response({error:'Listing state changed. Refresh the queue.'},409);
  return response({id:target,status:row.status});
}
