import {inspectPublicRecords,idPattern} from './asks.mjs';
import {unpack} from '../proof.mjs';
import {review} from './review.mjs';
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
async function listUpdates(db,parent,cursor) {
  const match=cursor===null ? ['','999999999999',''] : /^(\d{1,12})\.([0-9a-f]{64})$/.exec(cursor);
  if(!match) return json({error:'Invalid page.'},400);
  const visible=await db.prepare("SELECT id FROM asks WHERE id=? AND status='published'").bind(parent).first();
  if(!visible) return json({error:'Request is no longer listed.'},404);
  const {results}=await db.prepare(`SELECT u.id,u.note,u.source,u.published_at FROM ask_updates u
    JOIN asks a ON a.id=u.ask AND a.author=u.author AND a.status='published'
    WHERE u.ask=? AND u.status='published' AND (u.published_at,u.id)<(?,?)
    ORDER BY u.published_at DESC,u.id DESC LIMIT 7`).bind(parent,Number(match[1]),match[2]).all();
  const items=results.slice(0,6);
  const last=items.at(-1);
  return json({items,next:results.length>6?last.published_at+'.'+last.id:null});
}
async function queueUpdate(db,entry) {
  const parent=await db.prepare("SELECT author FROM asks WHERE id=? AND status='published'").bind(entry.ask).first();
  if(!parent || parent.author!==entry.author) return json({error:'Only the organiser of a listed request can add an update.'},403);
  await db.prepare(`INSERT OR IGNORE INTO ask_updates(id,ask,author,note,source,signed_event)
    SELECT ?,id,author,?,?,? FROM asks WHERE id=? AND author=? AND status='published'
    AND (SELECT count(*) FROM ask_updates WHERE status='pending')<500
    AND (SELECT count(*) FROM ask_updates WHERE author=? AND status='pending')<3`)
    .bind(entry.id,entry.note,entry.source,entry.signedEvent,entry.ask,entry.author,entry.author).run();
  const row=await db.prepare('SELECT status FROM ask_updates WHERE id=?').bind(entry.id).first();
  return queueResponse(entry.id,row);
}
function queueResponse(id,row) {
  if(!row) return json({error:'The review queue is full or the request is unavailable.'},429);
  return json({id,status:row.status},row.status==='pending'?202:200);
}
export async function api(request,db,loadSdk,limiter,reviewer) {
  const response=await route(request,db,loadSdk,limiter,reviewer);
  const path=new URL(request.url).pathname;
  if(request.method==='GET' && /^\/networks\/receipt\/api\/asks(?:\/[0-9a-f]{64}(?:\/updates(?:\/[0-9a-f]{64})?)?)?$/.test(path)) {
    response.headers.set('access-control-allow-origin','*');
  }
  return response;
}
async function route(request,db,loadSdk,limiter,reviewer) {
  const url=new URL(request.url);
  const resource=url.pathname.slice('/networks/receipt/api/'.length);
  const checkOnly=request.method==='POST' && /^asks(?:\/[0-9a-f]{64}\/updates)?\/status$/.test(resource);
  const path=checkOnly ? resource.slice(0,-7) : resource;
  if(request.method==='GET' && path==='reviewer') {
    if(!idPattern.test(reviewer?.identity||'') || !idPattern.test(reviewer?.key||''))return json({error:'Review is not configured.'},503);
    return json({identity:reviewer.identity,key:reviewer.key});
  }
  if(request.method==='POST' && path==='review') return review(request,db,reviewer,limiter);
  if(request.method==='GET' && path==='asks') return listRequests(url.searchParams,db);
  if(request.method==='GET' && /^asks\/[0-9a-f]{64}$/.test(path)) {
    const row=await db.prepare('SELECT '+fields+" FROM asks WHERE id=? AND status='published'").bind(path.slice(5)).first();
    return row ? json(row) : json({error:'Ask is not listed.'},404);
  }
  const updateRoute=/^asks\/([0-9a-f]{64})\/updates$/.exec(path);
  const citation=/^asks\/([0-9a-f]{64})\/updates\/([0-9a-f]{64})$/.exec(path);
  if(citation && request.method==='GET') {
    const row=await db.prepare(`SELECT u.id,u.ask,u.author,u.note,u.source,u.published_at,u.signed_event FROM ask_updates u
      JOIN asks a ON a.id=u.ask AND a.author=u.author WHERE a.status='published' AND u.status='published' AND u.ask=? AND u.id=?`).bind(citation[1],citation[2]).first();
    return row ? json(row) : json({error:'This update is no longer listed.'},404);
  }
  if(updateRoute && request.method==='GET') return listUpdates(db,updateRoute[1],url.searchParams.get('after'));
  if(request.method==='POST' && (path==='asks' || updateRoute)) {
    if(request.headers.get('content-type')?.split(';')[0]!=='application/json') return json({error:'Send JSON.'},415);
    if(request.headers.has('origin') && request.headers.get('origin')!==url.origin) return json({error:'Use this network to submit.'},403);
    if(limiter && !(await limiter.limit({key:request.headers.get('cf-connecting-ip') || 'unknown'})).success) return json({error:'Try again in a minute.'},429);
    let ask;
    try {
      const {events,id}=await readSubmission(request);
      if(typeof id!=='string'||!idPattern.test(id)||!Array.isArray(events)||events.length>48) throw Error('Choose a signed public ask.');
      const inputs=unpack({format:'ion-receipt-proof/1',events});
      const entries=inspectPublicRecords(await loadSdk(),inputs,url.origin+'/networks/receipt/');
      ask=entries.find(entry=>entry.id===id && (updateRoute
        ? entry.type==='receipt.update' && entry.ask===updateRoute[1] : entry.type==='receipt.ask'));
      if(!ask) throw Error('The signed record does not match the submission.');
      if(updateRoute) ask.signedEvent=events[inputs.findIndex(input=>input.label===ask.inputLabel)];
    } catch(error) {return json({error: error instanceof SyntaxError ? 'Invalid public ask.' : 'A matching signed public record for this network is required.'},422);}
    if(checkOnly) {
      const row=updateRoute
        ? await db.prepare(`SELECT CASE WHEN a.status='hidden' THEN 'hidden' ELSE u.status END AS status
            FROM ask_updates u JOIN asks a ON a.id=u.ask WHERE u.id=? AND u.ask=? AND u.author=? AND a.author=u.author`)
          .bind(ask.id,ask.ask,ask.author).first()
        : await db.prepare('SELECT status FROM asks WHERE id=? AND author=?').bind(ask.id,ask.author).first();
      return row ? json({id:ask.id,status:row.status}) : json({error:'No submission found.'},404);
    }
    if(updateRoute) return queueUpdate(db,ask);
    // One conditional write bounds the queue even when several requests arrive together.
    await db.prepare("INSERT OR IGNORE INTO asks(id,author,name,title,details,contact,cents) SELECT ?,?,?,?,?,?,? WHERE (SELECT count(*) FROM asks WHERE status='pending')<500 AND (SELECT count(*) FROM asks WHERE author=? AND status='pending')<3")
      .bind(ask.id,ask.author,ask.name,ask.title,ask.details,ask.contact,ask.cents,ask.author).run();
    const row=await db.prepare('SELECT status FROM asks WHERE id=?').bind(ask.id).first();
    return queueResponse(ask.id,row);
  }
  return json({error:'Unknown resource or method.'},404);
}
