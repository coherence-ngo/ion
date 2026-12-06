import {inspectAsks,idPattern} from './asks.mjs';
import {unpack} from '../proof.mjs';
const fields = 'id,author,name,title,details,contact,cents,published_at';
const json = (body,status=200) => Response.json(body,{status,headers:{'cache-control':'no-store','x-content-type-options':'nosniff'}});
async function readSubmission(request) {
  const cap = 180*1024;
  if (Number(request.headers.get('content-length'))>cap || !request.body) throw Error('Request too large or empty.');
  const reader=request.body.getReader(), chunks=[];
  let size=0;
  try {
    while(true) {
      const {done,value}=await reader.read();
      if(done) break;
      size+=value.length;
      if(size>cap) {await reader.cancel(); throw Error('Request exceeds 180 KB.');}
      chunks.push(value);
    }
  } finally {reader.releaseLock();}
  const bytes=new Uint8Array(size);
  let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length;}
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
}
export async function api(request,db,loadSdk,limiter) {
  const url=new URL(request.url);
  const path=url.pathname.slice('/networks/receipt/api/'.length);
  if (request.method==='GET' && path==='asks') {
    const cursor=url.searchParams.get('after');
    if(cursor && !/^\d{1,12}\.[0-9a-f]{64}$/.test(cursor)) return json({error:'Invalid page.'},400);
    const [stamp,id]=cursor ? cursor.split('.') : ['999999999999',''];
    const {results}=await db.prepare('SELECT '+fields+" FROM asks WHERE status='published' AND (published_at,id)<(?,?) ORDER BY published_at DESC,id DESC LIMIT 13").bind(Number(stamp),id).all();
    const items=results.slice(0,12);
    const last=items.at(-1);
    return json({schema:'ion.public-asks/1',items,next:results.length>12 ? last.published_at+'.'+last.id:null});
  }
  if(request.method==='GET' && /^asks\/[0-9a-f]{64}$/.test(path)) {
    const row=await db.prepare('SELECT '+fields+" FROM asks WHERE id=? AND status='published'").bind(path.slice(5)).first();
    return row ? json(row) : json({error:'Ask is not listed.'},404);
  }
  if(request.method==='POST' && path==='asks') {
    if(request.headers.get('content-type')?.split(';')[0]!=='application/json') return json({error:'Send JSON.'},415);
    if(request.headers.has('origin') && request.headers.get('origin')!==url.origin) return json({error:'Use this network to submit.'},403);
    if(limiter && !(await limiter.limit({key:request.headers.get('cf-connecting-ip') || 'unknown'})).success) return json({error:'Try again in a minute.'},429);
    let ask;
    try {
      const {events,id}=await readSubmission(request);
      if(typeof id!=='string'||!idPattern.test(id)||!Array.isArray(events)||events.length>48) throw Error('Choose a signed public ask.');
      const inputs=unpack({format:'ion-receipt-proof/1',events});
      ask=inspectAsks(await loadSdk(),inputs,url.origin+'/networks/receipt/').find(a=>a.id===id);
      if(!ask) throw Error('The signed ask does not match the submission.');
    } catch(error) {return json({error: error instanceof SyntaxError ? 'Invalid public ask.' : 'A verified public ask for this network is required.'},422);}
    // One conditional write bounds the queue even when several requests arrive together.
    await db.prepare("INSERT OR IGNORE INTO asks(id,author,name,title,details,contact,cents) SELECT ?,?,?,?,?,?,? WHERE (SELECT count(*) FROM asks WHERE status='pending')<500 AND (SELECT count(*) FROM asks WHERE author=? AND status='pending')<3")
      .bind(ask.id,ask.author,ask.name,ask.title,ask.details,ask.contact,ask.cents,ask.author).run();
    const row=await db.prepare('SELECT status FROM asks WHERE id=?').bind(ask.id).first();
    if(!row) return json({error:'The review queue is full.'},429);
    return json({id:ask.id,status:row.status},row.status==='pending'?202:200);
  }
  return json({error:'Unknown resource or method.'},404);
}
