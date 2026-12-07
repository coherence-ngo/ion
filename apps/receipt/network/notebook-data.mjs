// Private notes travel in the fragment of a project link. The public directory never receives their contents.
export const idPattern=/^[0-9a-f]{64}$/;
export const choices=['Considering','Fund','Defer','Pass'];
const prefix='receipt.notebook.1.';
const linkLimit=24000;
const hiddenChars=/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069]/u;
const text=(v,limit)=>typeof v==='string'&&v.length<=limit&&!hiddenChars.test(v);
const keys=(v,names)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join('|')===names.split(' ').sort().join('|');
export function safeSource(value){
  if(value==='')return true;
  if(!text(value,400))return false;
  try{const u=new URL(value);return u.protocol==='https:'&&!u.username&&!u.password&&!u.hash;}catch{return false;}
}
const date=value=>typeof value==='string'&&/^\d{4}-\d\d-\d\d$/.test(value)&&!Number.isNaN(Date.parse(value))&&new Date(value).toISOString().slice(0,10)===value;
const observation=v=>keys(v,'day text source')&&date(v.day)&&text(v.text,700)&&v.text.trim().length>0&&safeSource(v.source);
export const blankDecision=()=>({choice:'Considering',expected:'',reason:'',followUp:'',outcome:'',source:''});
function decision(v){
  const fields='choice expected reason followUp outcome source';
  const c=v?.citation;
  const citation=c&&((keys(c,'observation')&&observation(c.observation)) ||
    (keys(c,'observation review')&&observation(c.observation)&&observation(c.review)));
  return (keys(v,fields)||(keys(v,fields+' citation')&&citation))&&choices.includes(v.choice)&&
    text(v.expected,500)&&text(v.reason,500)&&text(v.outcome,500)&&(v.followUp===''||date(v.followUp))&&safeSource(v.source);
}
export function validatePacket(p,origin,project){
  if(!idPattern.test(project)||p?.v!==1||p.origin!==origin||p.project!==project)throw Error('This note belongs to a different project or network.');
  const base='v origin project kind';
  const ok=p.kind==='observation'?keys(p,base+' observation')&&observation(p.observation):
    p.kind==='review'?keys(p,base+' observation review')&&observation(p.observation)&&observation(p.review):
    p.kind==='decision'?keys(p,base+' decision')&&decision(p.decision):false;
  if(!ok)throw Error('This note has missing or unsupported details.');
  return p;
}
export function makeNoteURL(p,origin,project){
  validatePacket(p,origin,project);
  const bytes=new TextEncoder().encode(JSON.stringify(p));
  const encoded=btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
  if(encoded.length>linkLimit)throw Error('Shorten the note before sharing it.');
  const link=new URL('/networks/receipt/notebook/',origin);
  link.searchParams.set('project',project);link.hash='note='+encoded;
  return link.href;
}
export function readNote(hash,origin,project){
  if(hash.length>linkLimit+6||!/^#note=[A-Za-z0-9_-]+$/.test(hash))throw Error('This note link is incomplete.');
  try{
    const bytes=Uint8Array.from(atob(hash.slice(6).replaceAll('-','+').replaceAll('_','/')),ch=>ch.charCodeAt(0));
    return validatePacket(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)),origin,project);
  }catch{throw Error('This note could not be opened for this project. Ask for the original link.');}
}
export function snapshot(ask){
  if(!idPattern.test(ask?.id)||!text(ask.title,90)||!ask.title||!text(ask.details,500)||!Number.isSafeInteger(ask.cents)||ask.cents<1)throw Error('The project details could not be saved.');
  return {id:ask.id,title:ask.title,details:ask.details,cents:ask.cents};
}
export function savedProject(id){
  if(!idPattern.test(id))throw Error('Invalid project.');
  const raw=localStorage.getItem(prefix+id);if(raw===null)return null;
  if(raw.length>160000)throw Error('This saved project could not be opened.');
  const item=JSON.parse(raw);
  if(item.project?.id!==id||!decision(item.decision)||!Array.isArray(item.notes)||item.notes.length>24)throw Error('This saved project could not be opened.');
  snapshot(item.project);
  item.notes.forEach(n=>validatePacket(n,location.origin,id));
  return item;
}
export function savedProjects(){
  return Object.keys(localStorage).filter(k=>k.startsWith(prefix)&&idPattern.test(k.slice(prefix.length))).map(k=>savedProject(k.slice(prefix.length)));
}
export function saveProject(ask,edit){
  const project=snapshot(ask),prior=savedProject(project.id);
  if(!prior&&savedProjects().length>=64)throw Error('Remove a saved project before adding another.');
  const item=prior??{project,decision:blankDecision(),notes:[]};item.project=project;
  if(edit)edit(item);
  if(!decision(item.decision)||item.notes.length>24)throw Error('This project cannot hold any more notes.');
  const serialized=JSON.stringify(item);
  if(serialized.length>160000)throw Error('This project is too large to save on this browser.');
  try{localStorage.setItem(prefix+project.id,serialized);}catch{throw Error('This browser could not save your changes. Keep a sharing link instead.');}
  return item;
}
export function removeSaved(id){if(idPattern.test(id))localStorage.removeItem(prefix+id);}
