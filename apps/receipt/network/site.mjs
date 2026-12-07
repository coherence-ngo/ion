import {formatAmount} from '/receipt/request.mjs';
import {savedProject,savedProjects,saveProject} from './notebook-data.mjs';

const byId = id => document.getElementById(id);
const locationParams = new URLSearchParams(location.search);
const requestId = locationParams.get('ask');
const query = locationParams.get('q') || '';
const sort = locationParams.get('sort') || 'newest';
const choices = ['newest','goal-low','goal-high'];
const filtersActive = !!query || sort !== 'newest';
let nextPage = null;
let loading = false;

function browseUrl(words,order) {
  const url = new URL('./',location.href);
  if (words) url.searchParams.set('q',words);
  if (order !== 'newest') url.searchParams.set('sort',order);
  return url;
}
function element(tag,text,className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}
function organiser(ask) {
  return ask.name || 'Ion ID '+ask.author.slice(0,8)+'…';
}
function requestCard(ask) {
  const card = element('article','','request-card');
  const url = browseUrl(query,sort);
  url.searchParams.set('ask',ask.id);
  const link = element('a',ask.title);
  link.href = url.href;
  const title = element('h2','');
  title.append(link);
  card.append(element('small',organiser(ask)),title,element('p',ask.details,'excerpt'),
    element('p',formatAmount(ask.cents)+' AUD goal','goal'));
  return card;
}
async function read(url) {
  const response = await fetch(url,{cache:'no-store',headers:{accept:'application/json'}});
  if (response.status===404) throw Error('This request is no longer listed.');
  if (response.status===400) throw Error('This search or page link is invalid. Start a new search.');
  if (!response.ok) throw Error('Requests are temporarily unavailable.');
  return response.json();
}
async function loadList() {
  if (loading) return;
  loading = true;
  const list = byId('list');
  const cursor = nextPage;
  byId('results').setAttribute('aria-busy','true');
  byId('more').disabled = true;
  byId('retry').hidden = true;
  byId('notice').textContent = 'Loading requests…';
  try {
    const url = new URL('./api/asks',location.href);
    if (query) url.searchParams.set('q',query);
    if (sort!=='newest') url.searchParams.set('sort',sort);
    if (cursor) url.searchParams.set('after',cursor);
    const page = await read(url);
    if (page.schema!=='ion.public-asks/1' || !Array.isArray(page.items)) throw Error('Unsupported request directory.');
    const cards = page.items.map(requestCard);
    list.append(...cards);
    nextPage = page.next;
    const count = list.childElementCount;
    byId('filters').hidden = !count && !filtersActive && !nextPage;
    byId('empty').hidden = !!count || !!query;
    byId('notice').textContent = count ? 'Showing '+count+(count===1?' request.':' requests.')
      : query ? 'No requests match “'+query+'”.' : 'No published requests.';
    // The visible empty heading and the live announcement describe the same state.
    byId('notice').classList.toggle('sr-only',!count && !query);
    byId('more').hidden = !nextPage;
    if (cursor && cards.length) cards[0].querySelector('a').focus();
  } catch(error) {
    byId('filters').hidden = false;
    byId('notice').classList.remove('sr-only');
    byId('notice').textContent = error.message;
    byId('more').hidden = true;
    byId('retry').hidden = false;
  } finally {
    byId('results').setAttribute('aria-busy','false');
    byId('more').disabled = false;
    loading = false;
  }
}

function organiserUpdates(ask) {
  const section=element('section','','updates');
  const heading=element('h2','From the organiser');
  const entries=element('div','');
  const status=element('p','');
  status.setAttribute('role','status');
  const earlier=element('button','Earlier updates','quiet');
  heading.hidden=earlier.hidden=true;
  section.append(heading,entries,earlier,status);
  const cited=locationParams.get('update');
  let cursor=null;
  async function load() {
    earlier.disabled=true;
    try {
      const url=new URL('./api/asks/'+ask.id+'/updates',location.href);
      if(cursor)url.searchParams.set('after',cursor);
      if(cited!==null) {
        if(!/^[0-9a-f]{64}$/.test(cited)) throw Error();
        url.pathname+='/'+cited;
      }
      const page=cited===null ? await read(url) : {items:[await read(url)],next:null};
      const notes=page.items.map(item=>{
        if(cited!==null && item.id!==cited) throw Error();
        const article=element('article','');
        const date=new Date(item.published_at*1000);
        const time=element('time','Published '+date.toLocaleDateString('en-AU',{day:'numeric',month:'short',year:'numeric'}));
        time.dateTime=date.toISOString();
        const permalink=new URL('./',location.href);
        permalink.searchParams.set('ask',ask.id);permalink.searchParams.set('update',item.id);
        const cite=element('a','');cite.href=permalink.href;cite.append(time);
        article.append(cite,element('p',item.note));
        if(item.source) {
          const source=new URL(item.source);
          if(source.protocol!=='https:'||source.username||source.password||source.hash) throw Error();
          const link=element('a','Source · '+source.hostname);
          link.href=source.href;link.rel='external noreferrer nofollow';article.append(link);
        }
        if(cited!==null) {
          const copy=element('button','Copy update link','quiet');
          copy.type='button';
          copy.onclick=()=>copyLink(permalink.href,status,'Update link copied.');
          article.append(copy);
        }
        return article;
      });
      entries.append(...notes);
      heading.hidden=!entries.childElementCount;
      cursor=page.next;earlier.hidden=!cursor;earlier.textContent='Earlier updates';status.textContent='';
    } catch {
      status.textContent=cited!==null?'This update could not be opened.':'Organiser updates are temporarily unavailable.';
      earlier.hidden=false;earlier.textContent='Retry updates';
    } finally {earlier.disabled=false;}
  }
  if(cited!==null) {
    const all=element('a','All project updates');all.href='./?ask='+ask.id;
    section.append(all);
  }
  earlier.onclick=load;
  void load();
  return section;
}
function showRequest(ask) {
  const contact = new URL(ask.contact);
  if (contact.protocol!=='https:' || contact.username || contact.password) throw Error('The contact page is unavailable.');
  const contactLink = element('a','Contact the organiser','contact-link');
  contactLink.href = contact.href;
  contactLink.rel = 'external noreferrer nofollow';
  const author = element('details','');
  author.append(element('summary','Organiser’s Ion ID'),element('p',ask.author,'mono'));
  const add=element('a','Add an organiser update');
  add.href='./publish/?update='+ask.id;
  const share = element('button','Copy request page','quiet');
  share.type = 'button';
  const canonical = browseUrl('','newest');
  canonical.searchParams.set('ask',ask.id);
  share.onclick = ()=>copyLink(canonical.href,byId('detail-status'),'Request page copied.');
  document.title = ask.title+' · Receipt Network';
  const notebook=element('div','','project-tools');
  const save=element('button','Save project','quiet');
  const saved=element('a','Open saved project');
  saved.href='./notebook/?project='+ask.id;
  function savedState(){
    let item;try{item=savedProject(ask.id);}catch{/* Browsing works without storage. */}
    save.hidden=!!item;saved.hidden=!item;
  }
  save.onclick=()=>{
    try{saveProject(ask);savedState();byId('saved-link').hidden=false;byId('detail-status').textContent='Project saved on this browser.';saved.focus();}
    catch{byId('detail-status').textContent='This browser could not save the project. You can still copy its public link.';}
  };
  const observe=element('a','Share an observation');observe.href='./notebook/?observe='+ask.id;
  notebook.append(save,saved,observe);savedState();
  const notes=organiserUpdates(ask);
  const cited=locationParams.has('update');
  byId('record').replaceChildren(element('h1',ask.title),element('p',ask.details,'story'),...(cited?[notes]:[]),
    element('p',formatAmount(ask.cents)+' AUD','amount'),element('span','Funding goal','goal-caption'),
    element('p','Organised by '+organiser(ask),'byline'),contactLink,
    element('p','Ask for a private payment link through '+contact.hostname+'.'),
    ...(!cited?[notes]:[]),notebook,author,...(cited?[]:[share]),add);
}

async function loadRequest() {
  byId('retry').hidden = true;
  byId('detail-status').textContent = 'Loading request…';
  byId('record').setAttribute('aria-busy','true');
  try {
    if (!/^[0-9a-f]{64}$/.test(requestId)) throw Error('This request link is invalid.');
    showRequest(await read('./api/asks/'+requestId));
    byId('detail-status').textContent = '';
  } catch(error) {
    byId('detail-status').textContent = error.message;
    byId('retry').hidden = !/^[0-9a-f]{64}$/.test(requestId);
  } finally {
    byId('record').setAttribute('aria-busy','false');
  }
}

async function copyLink(value,status,confirmation) {
  try {
    await navigator.clipboard.writeText(value);
    status.textContent = confirmation;
  } catch {
    window.prompt('Copy this address',value);
  }
}
function showSavedLink(){
  try{byId('saved-link').hidden=!savedProjects().length;}catch{byId('saved-link').hidden=true;}
}
showSavedLink();
addEventListener('pageshow',showSavedLink);
addEventListener('storage',showSavedLink);
byId('query').value = query;
byId('sort').value = choices.includes(sort) ? sort : 'newest';
function applyFilters() {
  location.assign(browseUrl(byId('query').value.trim(),byId('sort').value));
}
byId('filters').onsubmit = event => {event.preventDefault();applyFilters();};
byId('sort').onchange = applyFilters;
byId('filters').hidden = byId('clear').hidden = !filtersActive;
byId('copy').onclick = ()=>copyLink(location.origin,byId('copy-status'),'Network address copied.');
byId('more').onclick = loadList;
byId('retry').onclick = requestId===null ? loadList : loadRequest;
if (requestId===null) {
  loadList();
} else {
  byId('browse').hidden = true;
  byId('detail').hidden = false;
  if (query || sort!=='newest') byId('back').textContent = '← Back to results';
  byId('back').href = browseUrl(query, choices.includes(sort)?sort:'newest').href;
  loadRequest();
}

if(location.hostname!=='ion.coherence.ngo'){
  read('/.well-known/ion-communities.json').then(catalog=>{
    const community=catalog.communities?.find(c=>c.slug==='receipt' && c.interface==='ion.public-asks/1');
    if(typeof community?.name==='string' && community.name.length<=72 && community.name!=='Receipt'){
      document.querySelector('.market-bar .brand').textContent=community.name;
    }
  }).catch(()=>{});
}
