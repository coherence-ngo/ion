// Shared by the receiver's composer and the donor's browser. Money stays in integer cents.
const identity = /^[0-9a-f]{64}$/;
const fields = ['v', 'receiver', 'name', 'payid', 'ref', 'cents'];
const maximumCents = 99_999_999_99;
export function readAmount(value, allowZero = false) {
  const match = /^(0|[1-9]\d{0,7})(?:\.(\d{1,2}))?$/.exec(String(value).trim());
  const cents = match ? Number(match[1]) * 100 + Number((match[2] || '').padEnd(2, '0')) : NaN;
  if (!Number.isSafeInteger(cents) || cents < (allowZero ? 0 : 1) || cents > maximumCents) {
    throw Error('Enter an Australian dollar amount with up to two decimal places.');
  }
  return cents;
}
export function formatAmount(cents) {
  return new Intl.NumberFormat('en-AU', {style:'currency',currency:'AUD'}).format(cents / 100);
}
function checked(request) {
  if (!request || Object.keys(request).length !== fields.length ||
      fields.some(key => !Object.hasOwn(request,key)) || request.v !== 1 ||
      typeof request.receiver !== 'string' || !identity.test(request.receiver) ||
      typeof request.name !== 'string' || !request.name.trim() || request.name.trim() !== request.name ||
      request.name.length > 80 || /[\p{C}\p{Zl}\p{Zp}]/u.test(request.name) ||
      typeof request.payid !== 'string' || request.payid.length > 120 ||
      !/^(?:[^\s@<>\p{C}]+@[^\s@<>\p{C}]+\.[^\s@<>\p{C}]+|(?:04|\+614)\d{8})$/u.test(request.payid) ||
      typeof request.ref !== 'string' || !/^R[0-9A-F]{12}$/.test(request.ref) ||
      !Number.isSafeInteger(request.cents) || request.cents < 1 || request.cents > maximumCents) {
    throw Error('Check the Ion identity, account name, PayID and amount.');
  }
  return Object.fromEntries(fields.map(key => [key, request[key]]));
}
export function newRequest({receiver,name,payid,amount}) {
  const ref = 'R' + Array.from(crypto.getRandomValues(new Uint8Array(6)), b => b.toString(16).padStart(2,'0')).join('').toUpperCase();
  return checked({v:1,receiver:receiver.trim().toLowerCase(),name:name.trim(),payid:payid.trim(),ref,cents:readAmount(amount)});
}
export function requestLink(request, base) {
  const url = new URL(base);
  const bytes = new TextEncoder().encode(JSON.stringify(checked(request)));
  url.hash = 'r=' + btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
  url.search = '';
  return url.href;
}
export function parseLink(value) {
  const url = new URL(value);
  if (!url.hash) return null;
  const part = url.hash.split('&')[0];
  if (url.hash.length > 32000 || part.length > 2200 || !/^#r=[A-Za-z0-9_-]+$/.test(part) || !/^#r=[^&]+(?:&p=[A-Za-z0-9_-]+)?$/.test(url.hash)) throw Error('This request link is incomplete or unsupported.');
  try {
    const bytes = Uint8Array.from(atob(part.slice(3).replaceAll('-','+').replaceAll('_','/')), c=>c.charCodeAt(0));
    return checked(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)));
  } catch { throw Error('This request link is incomplete or unsupported.'); }
}
export async function signedText(request, {previous = null, cents = request.cents} = {}) {
  const canonical = JSON.stringify(checked(request));
  if ((previous !== null && (typeof previous !== 'string' || !identity.test(previous))) ||
      !Number.isSafeInteger(cents) || cents < 0 || cents > maximumCents ||
      (previous === null && cents !== request.cents)) throw Error('Invalid acknowledgment.');
  const hash = await crypto.subtle.digest('SHA-256',new TextEncoder().encode(canonical));
  const terms = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2,'0')).join('');
  return JSON.stringify({v:1,type:previous ? 'receipt.corrected' : 'receipt.received',receiver:request.receiver,ref:request.ref,cents,currency:'AUD',terms,previous});
}

// This separate statement is voluntary. It does not change the receiver's confirmation.
export async function senderText(request) {
  const original = JSON.parse(await signedText(request));
  return JSON.stringify({v:1,type:'receipt.sender',receiver:request.receiver,ref:request.ref,terms:original.terms});
}
