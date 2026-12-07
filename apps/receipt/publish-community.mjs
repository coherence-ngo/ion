// Stage this directory on the operator's own dedicated Cloudflare host.
import {readFile,writeFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {createInterface} from 'node:readline/promises';
import {execFileSync} from 'node:child_process';
import {hostingConfig} from './network/community-config.mjs';
process.chdir(fileURLToPath(new URL('.',import.meta.url)));
try{
  const config=hostingConfig(JSON.parse(await readFile('receipt-community.json','utf8')));
  await writeFile('wrangler.community.json',JSON.stringify(config,null,2)+'\n');
  console.log('Community: '+config.vars.RECEIPT_COMMUNITY_NAME+'\nPublic site: https://'+config.routes[0].pattern+'\nDatabase: '+config.d1_databases[0].database_id+'\nReviewer: '+config.vars.RECEIPT_REVIEWER_ID);
  if(process.argv.includes('--prepare'))console.log('Hosting configuration is ready.');
  else {
    const prompt=createInterface({input:process.stdin,output:process.stdout});
    let response;try{response=await prompt.question('Type the hostname to publish this directory: ');}finally{prompt.close();}
    if(response.trim()!==config.routes[0].pattern)throw Error('Publication cancelled.');
    const run=args=>execFileSync(process.env.WRANGLER||'wrangler',[...args,'--config','wrangler.community.json'],{stdio:'inherit'});
    for(const schema of ['schema.sql','review.sql'])run(['d1','execute','ASKS','--remote','--file','network/'+schema,'--yes']);
    run(['deploy']);
    console.log('Open https://'+config.routes[0].pattern+'/networks/receipt/');
  }
}catch(e){console.error(e.code==='ENOENT'?'Check that your community settings are in this folder and Wrangler is installed.':e.message);process.exitCode=1;}
