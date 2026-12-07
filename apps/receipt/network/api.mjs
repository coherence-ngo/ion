import {inspectAsks,idPattern} from './asks.mjs';
import {unpack} from '../proof.mjs';
const fields = 'id,author,name,title,details,contact,cents,published_at';
const json = (body,status=200) => Response.json(body,{status,headers:{'cache-control':'no-store','x-content-type-options':'nosniff'}});

const ordering = new Map([
  ['newest', {field:'published_at', direction:'DESC', comparison:'<', prefix:''}],
  ['goal-low', {field:'cents', direction:'ASC', comparison:'>', prefix:'low.'}],
  ['goal-high', {field:'cents', direction:'DESC', comparison:'<', prefix:'high.'}]
]);

async function listRequests(params,db) {
  const query=params.get('q') || '';
  const order=ordering.get(params.get('sort') ?? 'newest');
  if(!order || query.length>96 || /\p{C}/u.test(query)) return json({error:'Check the search and sort order.'},400);
  const clauses=["status='published'"];
  const bindings=[];
  for(const word of new Set(query.trim().split(/\s+/u).filter(Boolean))) {
    clauses.push("instr(lower(title || ' ' || details || ' ' || coalesce(name,'')),lower(?)) > 0");
    bindings.push(word);
  }
  const cursor=params.get('after');
  if(cursor!==null) {
    const match=cursor.startsWith(order.prefix) && /^(\d{1,12})\.([0-9a-f]{64})$/.exec(cursor.slice(order.prefix.length));
    if(!match) return json({error:'Invalid page.'},400);
    clauses.push(`(${order.field},id) ${order.comparison} (?,?)`);
    bindings.push(Number(match[1]),match[2]);
  }
  const sql=`SELECT ${fields} FROM asks WHERE ${clauses.join(' AND ')}
    ORDER BY ${order.field} ${order.direction},id ${order.direction} LIMIT 13`;
  const {results}=await db.prepare(sql).bind(...bindings).all();
  const items=results.slice(0,12);
  const last=items.at(-1);
  const next=results.length>12 ? order.prefix+last[order.field]+'.'+last.id : null;
  return json({schema:'ion.public-asks/1',items,next});
}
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
  if(request.method==='GET' && path==='asks') return listRequests(url.searchParams,db);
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
