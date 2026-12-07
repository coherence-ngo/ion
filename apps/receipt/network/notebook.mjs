import {formatAmount} from '/receipt/request.mjs';
import {blankDecision,choices,idPattern,makeNoteURL,readNote,removeSaved,saveProject,savedProject,savedProjects,snapshot} from './notebook-data.mjs';

const page=document.querySelector('#page'), feedback=document.querySelector('#feedback'), back=document.querySelector('#back-project');
const params=new URLSearchParams(location.search), id=params.get('project')??params.get('observe');
const base=new URL('../',location.href), notebook=new URL('./',location.href);
function el(tag,text='',cls=''){
  const n=document.createElement(tag);n.textContent=text;if(cls)n.className=cls;return n;
}
function button(label,act,cls=''){
  const b=el('button',label,cls);b.type='button';
  b.onclick=async()=>{try{await act(b);}catch(e){feedback.textContent=e.message;}};return b;
}
function link(label,href){const a=el('a',label);a.href=href;return a;}
function notebookURL(key,value){const u=new URL(notebook);u.searchParams.set(key,value);return u;}
function projectURL(id){const u=new URL(base);u.searchParams.set('ask',id);return u;}
function sourceLink(value){const a=link('Source · '+new URL(value).hostname,value);a.rel='external noreferrer nofollow';return a;}
function localDay(){const d=new Date();return [d.getFullYear(),String(d.getMonth()+1).padStart(2,'0'),String(d.getDate()).padStart(2,'0')].join('-');}
function dayLabel(day){return new Date(day+'T12:00:00').toLocaleDateString('en-AU',{day:'numeric',month:'short',year:'numeric'});}
function heading(title,intro){
  document.title=title+' · Receipt Network';page.replaceChildren(el('h1',title));
  if(intro)page.append(el('p',intro));feedback.textContent='';
}
function decorateBack(label,url){back.textContent=label;back.href=url;back.hidden=false;}
function actions(...children){const row=el('div','','actions');row.append(...children);return row;}
function safeSaved(id){try{return savedProject(id);}catch{return null;}}
function field(form,label,name,kind,value='',max=500,required=false){
  const box=el('label',label);
  const control=el(kind==='textarea'?'textarea':'input');
  if(control.tagName==='INPUT')control.type=kind;
  control.name=name;control.value=value;control.required=required;control.maxLength=max;
  box.append(control);form.append(box);return control;
}
function submit(form,label,go){
  const b=el('button',label);b.type='submit';form.append(b);
  form.onsubmit=e=>{e.preventDefault();try{go();}catch(err){feedback.textContent=err.message;}};return b;
}
function readValues(form){return Object.fromEntries([...new FormData(form)].map(([k,v])=>[k,v.trim()]));}
function notePacket(kind,extra){return {v:1,origin:location.origin,project:id,kind,...extra};}

function home(){
  heading('Saved projects','Compare funding goals and keep track of your decisions on this browser.');
  const items=savedProjects();
  if(!items.length){page.append(el('h2','Start with a request'),el('p','Save a project from its public page to return to its updates.'),link('Browse requests',base));return;}
  const list=el('ul','','project-list');
  for(const {project,decision} of items.sort((a,b)=>a.project.title.localeCompare(b.project.title))){
    const row=el('li'),name=el('div'),title=el('h2');title.append(link(project.title,notebookURL('project',project.id)));
    name.append(title,el('p',decision.expected||project.details));
    const goal=el('div'),state=el('div');
    goal.append(el('small','Funding goal'),el('span',formatAmount(project.cents)+' AUD'));
    state.append(el('small','Decision'),el('span',decision.choice));
    if(decision.followUp)state.append(el('small','Revisit '+dayLabel(decision.followUp)));
    row.append(name,goal,state);list.append(row);
  }page.append(list);
}

function paper(title,body){
  const sheet=el('section','','paper');
  sheet.append(el('h2',title),el('p',body,'quote'));return sheet;
}
function observationCard(title,note){
  const sheet=paper(title,note.text);sheet.append(el('p',dayLabel(note.day)));
  if(note.source)sheet.append(sourceLink(note.source));return sheet;
}
const decisionFields=[['expected','Expected benefit'],['reason','Reason'],['followUp','Revisit on'],['outcome','Observed outcome']];
function decisionCard(value){
  const sheet=el('section','','paper');sheet.append(el('h2','Funding decision'));
  const facts=el('dl');facts.append(el('dt','Decision'),el('dd',value.choice));
  for(const [key,label] of decisionFields)if(value[key])facts.append(el('dt',label),el('dd',key==='followUp'?dayLabel(value[key]):value[key],'shared-text'));
  sheet.append(facts);if(value.source)sheet.append(sourceLink(value.source));return sheet;
}

function shareActions(packet){
  const href=makeNoteURL(packet,location.origin,id);
  const row=actions();
  async function copy(){
    try{await navigator.clipboard.writeText(href);feedback.textContent='Link copied.';}
    catch{
      const existing=row.querySelector('input');
      if(existing){existing.select();return;}
      const input=el('input');input.type='text';input.readOnly=true;input.value=href;input.setAttribute('aria-label','Sharing link');input.className='copy-field';row.append(input);input.select();feedback.textContent='Select and copy the link.';
    }
  }
  if(typeof navigator.share==='function')row.append(button('Share link',async()=>{
    try{await navigator.share({title:document.title,url:href});}catch(e){if(e.name!=='AbortError')await copy();}
  }));
  row.append(button('Copy link',copy,typeof navigator.share==='function'?'quiet':''));return row;
}
function reviewForm(ask,obs,previous={}){
  const form=el('form');form.append(el('h2','Review this observation'),el('p','Say what you checked. Your response travels with the original observation.'));
  field(form,'What did your check show?','text','textarea',previous.text||'',700,true);
  field(form,'Your source link (optional)','source','url',previous.source||'',400);
  submit(form,'Preview response',()=>{
    const values=readValues(form);
    showPacket(ask,notePacket('review',{observation:obs,review:{day:localDay(),...values}}),()=>{
      showPacket(ask,notePacket('observation',{observation:obs}),null,values);
      document.querySelector('textarea[name="text"]')?.focus();
    });
  });
  return form;
}
function showPacket(ask,packet,edit,previousReview){
  makeNoteURL(packet,location.origin,id);
  heading(ask?.title||'Project note',edit?'Preview what the link will share.':'Shared directly with you');
  decorateBack('← Public project',projectURL(id));
  if(!ask)page.append(el('p','The public request is currently unavailable.'));
  if(packet.observation)page.append(observationCard('Firsthand observation',packet.observation));
  if(packet.review)page.append(observationCard('Reader’s review',packet.review));
  if(packet.decision){
    page.append(decisionCard(packet.decision));
    const cited=packet.decision.citation;
    if(cited){page.append(observationCard('Cited observation',cited.observation));if(cited.review)page.append(observationCard('Cited reader review',cited.review));}
  }
  page.append(el('p',packet.kind==='decision'?'Anyone with the link can read this decision. It records a plan. Money moves separately.':'Anyone with the link can read these words and sources. The authors’ identities have not been verified.'));
  if(edit){
    const row=shareActions(packet);row.append(button('Edit',edit,'quiet'));page.append(row);
    if(packet.kind==='observation'&&ask?.contact){
      const a=link('Contact the organiser',ask.contact);a.rel='external noreferrer nofollow';page.append(a);
    }
  }else if(ask){
    const existing=safeSaved(id);
    const label=packet.kind==='decision' && existing?'Replace saved decision':'Save to this project';
    page.append(button(label,b=>{
      if(packet.kind==='decision'&&safeSaved(id)&&!confirm('Replace the funding decision saved on this browser?'))return;
      saveProject(ask,item=>{
        if(packet.kind==='decision'){item.decision=packet.decision;return;}
        const same=item.notes.some(n=>makeNoteURL(n,location.origin,id)===makeNoteURL(packet,location.origin,id));
        if(!same)item.notes.push(packet);
      });feedback.textContent='Saved on this browser.';const saved=link('Open saved project',notebookURL('project',id));b.replaceWith(saved);saved.focus();
    }));
  }
  if(packet.kind==='observation'&&!edit)page.append(reviewForm(ask,packet.observation,previousReview));
  if(!edit){const more=el('details');more.append(el('summary','Share this note'),shareActions(packet));page.append(more);}
}
function observe(ask,current={}){
  heading('Share an observation',ask.title);decorateBack('← Public project',projectURL(id));
  const form=el('form');page.append(form);
  const words=field(form,'What did you see?','text','textarea',current.text||'',700,true);
  words.placeholder='Describe what changed for you.';
  const day=field(form,'When did you see it?','day','date',current.day||localDay(),10,true);day.max=localDay();
  field(form,'Public source link (optional)','source','url',current.source||'',400);
  form.append(el('p','Leave out personal details. You choose who gets the link.'));
  submit(form,'Preview observation',()=>{
    const values=readValues(form);
    showPacket(ask,notePacket('observation',{observation:values}),()=>observe(ask,values));
  });
}
function latestUpdate(ask){
  const slot=el('aside','','recent-update');
  const label=el('p','Loading latest organiser update…');label.setAttribute('role','status');slot.append(label);
  fetch(new URL('api/asks/'+ask.id+'/updates',base),{cache:'no-store',headers:{accept:'application/json'}})
    .then(async response=>{if(!response.ok)throw Error();return response.json();})
    .then(result=>{
      if(!Array.isArray(result.items))throw Error();
      const note=result.items[0];
      if(!note){slot.replaceChildren(el('p','No organiser updates yet.'));return;}
      if(!idPattern.test(note.id)||typeof note.note!=='string')throw Error();
      const url=projectURL(ask.id);url.searchParams.set('update',note.id);
      slot.replaceChildren(el('h2','Latest organiser update'),el('p',note.note),link('Read dated update',url));
    }).catch(()=>{label.textContent='The latest organiser update could not be loaded.';});
  return slot;
}
function decisionEditor(ask,item,draft){
  heading(ask.title,ask.details);decorateBack('← Saved projects',notebook);
  const links=actions(link('Read project and updates',projectURL(id)),link('Write an observation',notebookURL('observe',id)));
  page.append(links,el('p',formatAmount(ask.cents)+' AUD funding goal'),latestUpdate(ask),el('h2','Your funding decision'),el('p','Saved on this browser. You can share a decision when it’s ready.'));
  const form=el('form');page.append(form);
  const v=draft??item?.decision??blankDecision();
  const pair=el('div','','short-fields'),l=el('label','Decision'),select=el('select');select.name='choice';
  choices.forEach(c=>{const o=el('option',c);o.value=c;select.append(o);});select.value=v.choice;l.append(select);pair.append(l);
  field(pair,'Revisit on (optional)','followUp','date',v.followUp,10);form.append(pair);
  field(form,'What would this make possible?','expected','textarea',v.expected);
  field(form,'Reason for the decision','reason','textarea',v.reason);
  const follow=el('details');follow.open=!!v.outcome||!!v.source;follow.append(el('summary','Record the outcome'));
  field(follow,'What actually happened?','outcome','textarea',v.outcome);
  field(follow,'Public source link (optional)','source','url',v.source,400);form.append(follow);
  const citations=(item?.notes||[]).map(p=>p.kind==='review'?{observation:p.observation,review:p.review}:{observation:p.observation});
  let citeIndex=v.citation?citations.findIndex(c=>JSON.stringify(c)===JSON.stringify(v.citation)):-1;
  if(v.citation&&citeIndex===-1){citeIndex=citations.push(v.citation)-1;}
  const cite=el('select');
  if(citations.length){
    const wrap=el('label','Include a private observation when sharing');cite.append(new Option('None',''));
    citations.forEach((c,i)=>cite.append(new Option(dayLabel(c.observation.day)+' · '+c.observation.text.slice(0,72)+(c.review?' · reviewed':''),String(i))));
    cite.value=citeIndex===-1?'':String(citeIndex);wrap.append(cite);form.append(wrap);
  }
  function currentDecision(){
    const values=readValues(form);
    if(cite.value!=='')values.citation=citations[Number(cite.value)];
    return values;
  }
  const buttons=actions();form.append(buttons);
  const save=el('button','Save decision');save.type='submit';buttons.append(save);
  form.onsubmit=e=>{e.preventDefault();try{const values=currentDecision();saveProject(ask,entry=>{entry.decision=values;});feedback.textContent='Decision saved on this browser.';}catch(err){feedback.textContent=err.message;}};
  buttons.append(button('Preview sharing',()=>{
    if(!form.reportValidity())return;const values=currentDecision();
    showPacket(ask,notePacket('decision',{decision:values}),()=>decisionEditor(ask,safeSaved(id),values));
  },'quiet'));
  if(item?.notes.length){
    page.append(el('h2','Saved observations'));const list=el('ul','','evidence-list');
    item.notes.forEach(p=>{
      const row=el('li');row.append(link((p.kind==='review'?'Reader’s review':'Observation')+' · '+dayLabel(p.observation.day),makeNoteURL(p,location.origin,id)),el('p',p.observation.text),button('Remove note',()=>{
        if(!confirm('Remove this note from your saved project?'))return;
        const next=saveProject(ask,entry=>{entry.notes=entry.notes.filter(n=>makeNoteURL(n,location.origin,id)!==makeNoteURL(p,location.origin,id));});decisionEditor(ask,next,currentDecision());feedback.textContent='Note removed.';
      },'quiet'));list.append(row);
    });page.append(list);
  }
  if(item)page.append(button('Remove saved project',()=>{
    if(confirm('Remove this project, decision and saved notes from this browser?')){removeSaved(id);location.assign(notebook);}
  },'plain-action'));
}
let navigation=0;
async function start(){
  const visit=++navigation;
  if(!id){if(location.hash)throw Error('Missing project in this link.');home();return;}
  if(!idPattern.test(id))throw Error('This project link is invalid.');
  const packet=location.hash?readNote(location.hash,location.origin,id):null;
  const item=safeSaved(id);let ask=null;
  try{
    const response=await fetch(new URL('api/asks/'+id,base),{cache:'no-store',headers:{accept:'application/json'}});
    if(response.ok){const value=await response.json();if(value.id===id){
      ask=snapshot(value);
      const contact=new URL(value.contact);
      if(contact.protocol==='https:'&&!contact.username&&!contact.password&&!contact.hash)ask.contact=contact.href;
    }}
  }catch{/* Saved details can be read offline. */}
  if(visit!==navigation)return;
  if(packet){showPacket(ask??item?.project??null,packet);return;}
  if(!ask&&!item)throw Error('This request is unavailable. Return to the directory or try the link again later.');
  const current=ask??item.project;
  if(params.has('observe'))observe(current);
  else decisionEditor(current,item);
  if(!ask)feedback.textContent='Showing saved project details. The public request could not be loaded.';
}
function renderRoute(){
  page.setAttribute('aria-busy','true');
  start().catch(e=>{heading('Notebook unavailable',e.message);page.append(link('Back to requests',base));}).finally(()=>page.setAttribute('aria-busy','false'));
}
addEventListener('hashchange',()=>{renderRoute();document.querySelector('main').focus();});
renderRoute();
