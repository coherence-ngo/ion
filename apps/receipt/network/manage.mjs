// Operator-only moderation uses local database access or the operator's Cloudflare login.
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {database} from './local.mjs';
const [action,id,...flags]=process.argv.slice(2);
const remote=id==='--remote'||flags.includes('--remote');
let sql;
if(action==='pending') sql="SELECT id,author,name,title,details,contact,cents FROM asks WHERE status='pending' ORDER BY submitted_at,id LIMIT 50";
else if(['publish','hide'].includes(action)&&/^[0-9a-f]{64}$/.test(id||'')) {
  sql=action==='publish' ? "UPDATE asks SET status='published',published_at=unixepoch() WHERE status='pending' AND id='"+id+"' RETURNING id,status"
    : "UPDATE asks SET status='hidden' WHERE id='"+id+"' RETURNING id,status";
} else throw Error('Use pending, publish EVENT_ID, or hide EVENT_ID. Add --remote to operate the hosted directory.');
if(remote) {
  execFileSync(process.env.WRANGLER || 'wrangler',['d1','execute','ASKS','--remote','--config',fileURLToPath(new URL('../wrangler.jsonc',import.meta.url)),'--command',sql],{stdio:'inherit'});
} else console.log(JSON.stringify(database().prepare(sql).all(),null,2));
