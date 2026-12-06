import {formatAmount} from '/receipt/request.mjs';
const $=id=>document.getElementById(id);
const el=(tag,text)=>Object.assign(document.createElement(tag),{textContent:text});
let next=null;
function card(ask) {
  const article=el('article','');
  const title=el('a',ask.title);title.href='?ask='+encodeURIComponent(ask.id);
  const heading=el('h2','');heading.append(title);article.append(heading,el('p',ask.details),el('strong',formatAmount(ask.cents)+' goal'));
  const who=el('details','');
  who.append(el('summary','Asked by '+(ask.name || 'Ion identity '+ask.author.slice(0,8))),Object.assign(el('p',ask.author),{className:'mono'}));
  const contact=new URL(ask.contact);
  if(contact.protocol!=='https:' || contact.username || contact.password) throw Error();
  const link=el('a','Contact via '+contact.hostname);link.href=contact.href;link.rel='external noreferrer nofollow';
  article.append(who,link);return article;
}
async function load() {
  $('more').disabled=true;
  try {
    const id=new URLSearchParams(location.search).get('ask');
    if(id!==null && !/^[0-9a-f]{64}$/.test(id)) throw Error('This ask link is invalid.');
    const url='./api/asks'+(id?'/'+id:next?'?after='+encodeURIComponent(next):'');
    const r=await fetch(url,{cache:'no-store'});
    if(!r.ok) throw Error(r.status===404?'This ask is no longer listed.':'Asks are temporarily unavailable. Reload to try again.');
    const data=await r.json();
    if(!id && (data.schema!=='ion.public-asks/1'||!Array.isArray(data.items))) throw Error('Unsupported ask directory.');
    const items=id?[data]:data.items;
    const cards=items.map(card);$('list').append(...cards);
    next=id?null:data.next;
    $('notice').textContent=$('list').childElementCount?'':'No public asks yet. You can be the first to submit one.';
    $('more').hidden=!next;
  } catch(error) {$('notice').textContent=error.message;}
  finally {$('more').disabled=false;}
}
$('copy').onclick=async()=>{try{await navigator.clipboard.writeText(location.origin);$('notice').textContent='Network address copied.';}catch{window.prompt('Copy network address',location.origin);}};
$('more').onclick=load;
load();
