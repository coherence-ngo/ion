export type Community = {origin:string;slug:string;name:string};
export type Ask = {id:string;author:string;name:string|null;title:string;details:string;contact:string;cents:number};
const id = /^[0-9a-f]{64}$/;
const slugPattern = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const string = (s:unknown,n:number):s is string => typeof s==='string' && s.length>0 && s.length<=n && !/[\p{C}]/u.test(s);
const object = (v:unknown):v is Record<string,unknown> => typeof v==='object' && v!==null;
export const defaultOrigin='https://ion.coherence.ngo';
export const keyOf=(c:Community)=>c.origin+'/networks/'+c.slug+'/';
export function networkOrigin(raw:string) {
  const url=new URL(raw.includes('://') ? raw.trim() : 'https://'+raw.trim());
  if(url.protocol!=='https:' || url.port || url.username || url.password || !url.hostname.includes('.')) throw Error('Enter a public HTTPS address.');
  return url.origin;
}
export function readCatalog(origin:string,data:unknown):Community[] {
  if(!object(data)||data.schema!=='ion.communities/1'||!Array.isArray(data.communities)||data.communities.length>40) throw Error('Unsupported community catalog.');
  const seen=new Set<string>();
  const entries: Community[]=[];
  for(const row of data.communities) {
    if(!object(row)||!string(row.slug,48)||!slugPattern.test(row.slug)||!string(row.name,80)||seen.has(row.slug)) throw Error('Invalid community entry.');
    seen.add(row.slug);
    if(row.interface==='ion.public-asks/1') entries.push({origin,slug:row.slug,name:row.name});
  }
  return entries;
}
export function readPage(data:unknown):{items:Ask[];next:string|null} {
  if(!object(data)||data.schema!=='ion.public-asks/1'||!Array.isArray(data.items)||data.items.length>12 ||
    (data.next!==null && !(typeof data.next==='string' && /^[A-Za-z0-9._-]{1,100}$/.test(data.next)))) throw Error('Unsupported community page.');
  const items=data.items.map((r:unknown)=>{
    if(!object(r)||typeof r.id!=='string'||!id.test(r.id)||typeof r.author!=='string'||!id.test(r.author)||
      (r.name!==null && !string(r.name,100))||!string(r.title,90)||!string(r.details,500)||!string(r.contact,300)||
      typeof r.cents!=='number'||!Number.isSafeInteger(r.cents)||r.cents<1||r.cents>9999999999) throw Error('Invalid public ask.');
    const url=new URL(r.contact);if(url.protocol!=='https:'||url.username||url.password) throw Error('Invalid contact page.');
    return {id:r.id,author:r.author,name:r.name,title:r.title,details:r.details,contact:r.contact,cents:r.cents};
  });
  return {items,next:data.next};
}
export function loadInstalled(): Community[] {
  try {
    const rows:unknown=JSON.parse(localStorage.getItem('ion.communities.v1')||'[]');
    if(!Array.isArray(rows)||rows.length>24)return [];
    return rows.flatMap(row=>readCatalog(networkOrigin(row.origin),{schema:'ion.communities/1',communities:[{...row,interface:'ion.public-asks/1'}]}));
  } catch {return [];}
}
