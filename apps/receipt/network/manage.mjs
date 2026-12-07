// Run on the owner's Mac. Only the short-lived signed decision crosses the network.
import {execFileSync} from 'node:child_process';
import {createInterface} from 'node:readline/promises';
import {stdin,stdout} from 'node:process';
const [command,...args]=process.argv.slice(2);
const setting=name=>{const i=args.indexOf(name);return i<0?undefined:args[i+1];};
const vault=setting('--vault')||process.env.RECEIPT_REVIEWER_VAULT;
const unlock=setting('--unlock')||process.env.RECEIPT_REVIEWER_UNLOCK;
const raw=process.env.RECEIPT_SITE_URL||'https://ion.coherence.ngo';
const url=new URL(raw);
if(!((url.protocol==='https:')||(url.protocol==='http:'&&['127.0.0.1','localhost'].includes(url.hostname))) ||
   url.username||url.password||url.hash||url.search)throw Error('Choose an HTTPS site or a local Receipt server.');
const network=url.origin+'/networks/receipt/';
const tool=process.env.RECEIPT_REVIEWER_BIN||'ion-receipt-reviewer';
const pending=new Set(['pending','pending-updates']);
const decisions=new Set(['publish','publish-update','hide','hide-update']);
let prompt;
async function request(action,target='-'){
  const signerArgs=['sign',vault,unlock,network,action,target];
  const body=execFileSync(tool,signerArgs,{encoding:'utf8',maxBuffer:4096,stdio:['ignore','pipe','inherit']});
  const result=await fetch(network+'api/review',{method:'POST',redirect:'error',signal:AbortSignal.timeout(20000),
    headers:{'content-type':'application/json'},body});
  const message=await result.json();
  if(!result.ok)throw Error(message.error||'Receipt could not complete this action.');
  return message;
}
function printListing(item){
  if(item.note!==undefined){
    console.log(item.title+' — organiser update\n'+item.note);
    if(item.source)console.log('Source: '+item.source);
    console.log('Original request: '+item.ask);
  }else{
    console.log(item.title+' — '+new Intl.NumberFormat('en-AU',{style:'currency',currency:'AUD'}).format(item.cents/100)+' AUD\n'+item.details);
    console.log('Contact: '+item.contact);
  }
  console.log('Organiser: '+(item.name?item.name+' · ':'')+item.author+'\nRecord: '+item.id);
}
async function browse(){
  const [asks,updates]=await Promise.all([request('pending'),request('pending-updates')]);
  const items=[...asks.items,...updates.items];
  if(!items.length){console.log('No listings or updates are waiting for you.');return;}
  console.log(items.map((item,i)=>(i+1)+'. '+item.title+(item.note!==undefined?' · update':'')).join('\n'));
  prompt=createInterface({input:stdin,output:stdout});
  const choice=await prompt.question('Open which number? Press Return to finish. ');
  if(!choice.trim())return;
  if(!/^\d+$/.test(choice.trim())||!items[Number(choice)-1])throw Error('Choose a number shown in the list.');
  const item=items[Number(choice)-1];printListing(item);
  const answer=(await prompt.question('Type publish to make this public, hide to remove it from review, or press Return to leave it pending. ')).trim();
  if(!answer)return;
  if(!['publish','hide'].includes(answer))throw Error('No decision was sent.');
  const result=await request(answer+(item.note!==undefined?'-update':''),item.id);
  console.log(result.status==='published'?'Published.':'Hidden.');
  if(result.status==='published')console.log(network+'?ask='+(item.ask||item.id)+(item.ask?'&update='+item.id:''));
}
try{
  if(command!=='review'&&!pending.has(command)&&!decisions.has(command))throw Error('Use review, pending, pending-updates, publish, publish-update, hide or hide-update.');
  if(!vault||!unlock)throw Error('Choose your review vault and its separate unlock file with --vault and --unlock.');
  if(command==='review')await browse();
  else if(pending.has(command)) {
    const {items}=await request(command);
    if(!items.length)console.log('Nothing waiting for review.');
    for(const item of items){printListing(item);console.log();}
  }else{
    const id=args[0];if(!/^[0-9a-f]{64}$/.test(id||''))throw Error('Choose the exact record ID from the private queue.');
    console.log((await request(command,id)).status);
  }
}catch(error){console.error(error.code==='ENOENT'?'Install ion-receipt-reviewer or set RECEIPT_REVIEWER_BIN to its location.':error.message);process.exitCode=1;}
finally{prompt?.close();}
