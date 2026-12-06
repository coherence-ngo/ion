// Assemble only the named public assets and the portable source package.
import {copyFile,cp,mkdir,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import os from 'node:os';
const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here,'../..');
const root = path.join(here,'public');
const dest = path.join(root,'receipt');
const sdk = path.join(repo,'packages/ion-sdk/dist');
await mkdir(path.join(dest,'sdk/wasm/web'),{recursive:true});
for (const name of ['browser.js','index.js','wasm/web/ion_wasm.js','wasm/web/ion_wasm_bg.wasm']) {
  await copyFile(path.join(sdk,name),path.join(dest,'sdk',name));
}
for (const name of ['index.html','style.css','app.mjs','request.mjs','verify.mjs','proof.mjs','guide.html','vendor']) {
  await cp(path.join(here,name),path.join(dest,name),{recursive:true});
}
await copyFile(path.join(here,'_headers'),path.join(root,'_headers'));
const temp = await mkdtemp(path.join(os.tmpdir(),'receipt-release-'));
try {
  await mkdir(path.join(temp,'public/receipt'),{recursive:true});
  for(const file of ['index.html','style.css','app.mjs','request.mjs','verify.mjs','proof.mjs','guide.html','vendor','sdk']) {
    await cp(path.join(dest,file),path.join(temp,'public/receipt',file),{recursive:true});
  }
  for(const name of ['serve.mjs','README.md','test','_headers','wrangler.jsonc']) await cp(path.join(here,name),path.join(temp,name),{recursive:true});
  await copyFile(path.join(here,'_headers'),path.join(temp,'public/_headers'));
  await copyFile(path.join(repo,'LICENSE'),path.join(temp,'LICENSE'));
  await mkdir(path.join(temp,'mcp'),{recursive:true});
  for (const name of ['server.mjs','package.json','package-lock.json']) {
    await copyFile(path.join(here,'mcp',name),path.join(temp,'mcp',name));
  }
  // The archive contains the editable web sources, the matching SDK sources, and the working browser module.
  for(const name of ['packages/ion-sdk/src','packages/ion-sdk/scripts','crates/ion-core/src','crates/ion-wasm/src']) {
    await mkdir(path.dirname(path.join(temp,'ion',name)),{recursive:true});
    await cp(path.join(repo,name),path.join(temp,'ion',name),{recursive:true});
  }
  // Make the download available on self-hosted copies without recursive archives.
  let guide = await readFile(path.join(temp,'public/receipt/guide.html'),'utf8');
  guide = guide.replaceAll('href="./source.zip" download','href="https://ion.coherence.ngo/receipt/source.zip" download');
  guide = guide.replaceAll('href="./downloads/', 'href="https://ion.coherence.ngo/receipt/downloads/');
  await writeFile(path.join(temp,'public/receipt/guide.html'),guide);
  execFileSync('zip',['-q','-r',path.join(temp,'source.zip'),'.','-x','source.zip'],{cwd:temp});
  await copyFile(path.join(temp,'source.zip'),path.join(dest,'source.zip'));
} finally { await rm(temp,{recursive:true,force:true}); }
console.log('Built public/receipt/ and its source download.');
