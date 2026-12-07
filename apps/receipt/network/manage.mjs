// Operator-only moderation uses local database access or the operator's Cloudflare login.
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {database} from './local.mjs';
const [action,id,...flags]=process.argv.slice(2);
const remote=id==='--remote'||flags.includes('--remote');
let sql;
if(action==='pending') sql="SELECT id,author,name,title,details,contact,cents FROM asks WHERE status='pending' ORDER BY submitted_at,id LIMIT 50";
else if(action==='pending-updates') sql="SELECT u.id,u.ask,u.author,u.note,u.source FROM ask_updates u JOIN asks a ON a.id=u.ask AND a.status='published' AND a.author=u.author WHERE u.status='pending' ORDER BY u.submitted_at,u.id LIMIT 50";
else if(['publish-update','hide-update'].includes(action)&&/^[0-9a-f]{64}$/.test(id||'')) {
  sql=action==='publish-update' ? "UPDATE ask_updates SET status='published',published_at=unixepoch() WHERE status='pending' AND id='"+id+"' AND EXISTS(SELECT 1 FROM asks WHERE asks.id=ask_updates.ask AND asks.author=ask_updates.author AND asks.status='published') RETURNING id,status"
    : "UPDATE ask_updates SET status='hidden' WHERE id='"+id+"' RETURNING id,status";
}
else if(['publish','hide'].includes(action)&&/^[0-9a-f]{64}$/.test(id||'')) {
  sql=action==='publish' ? "UPDATE asks SET status='published',published_at=unixepoch() WHERE status='pending' AND id='"+id+"' RETURNING id,status"
    : "UPDATE asks SET status='hidden' WHERE id='"+id+"' RETURNING id,status";
} else throw Error('Use pending, publish EVENT_ID, or hide EVENT_ID. For updates use pending-updates, publish-update or hide-update. Add --remote to operate the hosted directory.');
if(remote) {
  execFileSync(process.env.WRANGLER || 'wrangler',['d1','execute','ASKS','--remote','--config',fileURLToPath(new URL('../wrangler.jsonc',import.meta.url)),'--command',sql],{stdio:'inherit'});
} else console.log(JSON.stringify(database().prepare(sql).all(),null,2));
