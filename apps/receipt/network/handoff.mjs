// These links carry an unsigned public draft. Opening one cannot sign or publish it.
import {askText,updateText} from './asks.mjs';

export const macNetwork = 'https://ion.coherence.ngo/networks/receipt/';
const limit = 8192;

function encodeDraft(text) {
  if(typeof text!=='string' || text.length>limit)throw Error('Shorten the draft before opening it in Ion.');
  const bytes=new TextEncoder().encode(text);
  const encoded=btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
  if(encoded.length>limit)throw Error('Shorten the draft before opening it in Ion.');
  return encoded;
}

function checkedDraft(text) {
  const data=JSON.parse(text);
  const canonical=data.type==='receipt.ask'?askText(data):updateText(data);
  if(data.network!==macNetwork || text!==canonical)throw Error('Open a Receipt Network draft to review it in Ion.');
  return data;
}

export function reviewLink(text) {
  checkedDraft(text);
  return 'ion-receipt://review#d='+encodeDraft(text);
}

export function deviceLink(text) {
  const draft=checkedDraft(text);
  const page=new URL('publish/',macNetwork);
  if(draft.type==='receipt.update')page.searchParams.set('update',draft.ask);
  page.hash='draft='+encodeDraft(text);
  return page.href;
}

export function readDeviceDraft(fragment,network,parent) {
  if(!fragment)return null;
  const encoded=fragment.slice('#draft='.length);
  if(!fragment.startsWith('#draft=') || !encoded || encoded.length>limit || !/^[A-Za-z0-9_-]+$/.test(encoded))throw Error('This draft link is incomplete. Ask for a new link.');
  const bytes=Uint8Array.from(atob(encoded.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
  const text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
  const data=JSON.parse(text);
  const checked=parent===null ? askText(data) : updateText(data);
  if(network!==macNetwork || data.network!==network || (parent!==null && data.ask!==parent) || text!==checked || encoded!==encodeDraft(text))throw Error('This draft belongs to a different request or network.');
  return data;
}
