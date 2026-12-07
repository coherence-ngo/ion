import {communitySettings} from './community-config.mjs';
const form=document.querySelector('#configure');
const fields=form.elements;
function selectTab(){
  const connect=location.hash==='#connect';
  for(const [id,on] of [['connect',connect],['setup',!connect]]){
    document.getElementById(id).hidden=!on;
    const tab=document.getElementById(id+'-tab');
    if(on)tab.setAttribute('aria-current','page');else tab.removeAttribute('aria-current');
  }
  document.title=(connect?'Connect an app':'Run a community')+' · Receipt';
}
const signer=new URLSearchParams(location.hash.slice(1));
if([signer.get('identity'),signer.get('key')].every(v=>/^[0-9a-f]{64}$/.test(v||''))){
  fields.identity.value=signer.get('identity');fields.key.value=signer.get('key');
  const summary=document.querySelector('#enrolled');summary.textContent='Reviewer selected from Ion · '+fields.identity.value.slice(0,10);summary.hidden=false;
  history.replaceState(null,'',location.pathname+'#setup');
}
selectTab();window.addEventListener('hashchange',selectTab);
form.addEventListener('submit',event=>{
  event.preventDefault();const status=document.querySelector('#form-result');
  try{
    const settings=communitySettings(Object.fromEntries(new FormData(form)));
    const blob=new Blob([JSON.stringify(settings,null,2)+'\n'],{type:'application/json'});
    const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='receipt-community.json';a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),5000);
    status.textContent=settings.identity?'Settings ready. Place the file in your starter kit.':'Settings ready for a local preview. Choose a reviewer when you want to publish listings.';
  }catch(e){status.textContent=e.message;}
});
const endpoint=new URL('/networks/receipt/api/asks',location.origin);
document.querySelector('#sample').textContent='const response = await fetch('+JSON.stringify(endpoint.href)+');\nconst { items, next } = await response.json();';
document.querySelector('#read').onclick=async event=>{
  const button=event.currentTarget,state=document.querySelector('#read-state'),reply=document.querySelector('#reply');
  button.disabled=true;reply.hidden=true;state.textContent='Reading…';
  try{
    const r=await fetch(endpoint,{cache:'no-store'});if(!r.ok)throw Error();const page=await r.json();
    if(page.schema!=='ion.public-asks/1'||!Array.isArray(page.items))throw Error();
    reply.textContent=JSON.stringify(page,null,2);reply.hidden=false;
    state.textContent=page.items.length+' published '+(page.items.length===1?'request':'requests')+' on this page.';
  }catch{state.textContent='Couldn’t reach the directory. Try again.';}finally{button.disabled=false;}
};
