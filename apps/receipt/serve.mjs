import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import {database,binding} from './network/local.mjs';
import {api} from './network/api.mjs';
import {namedCatalog,readSettings,releaseDownload} from './network/community-config.mjs';
import {execFile} from 'node:child_process';
const here=path.dirname(fileURLToPath(import.meta.url));
const root=path.join(here,'public');
let settings;
try{settings=readSettings(JSON.parse(await readFile(path.join(here,'receipt-community.json'),'utf8')));}
catch(error){if(error.code!=='ENOENT')throw error;}
const catalog=namedCatalog(JSON.parse(await readFile(path.join(here,'network/catalog.json'),'utf8')),settings?.name);
const reviewer={identity:settings ? settings.identity : process.env.RECEIPT_REVIEWER_ID,key:settings ? settings.key : process.env.RECEIPT_REVIEWER_KEY};
const db=binding(database());
const {loadIonSdk}=await import(new URL('public/receipt/sdk/browser.js',import.meta.url));
const wasm=await readFile(path.join(root,'receipt/sdk/wasm/web/ion_wasm_bg.wasm'));
const types={'.webp':'image/webp','.html':'text/html; charset=utf-8','.json':'application/json','.css':'text/css','.mjs':'text/javascript','.js':'text/javascript','.wasm':'application/wasm','.zip':'application/zip'};
const port=Number(process.env.PORT||42125);
createServer(async(req,res)=>{
  try{
    const host=req.headers.host;
    if(!['127.0.0.1:'+port,'localhost:'+port].includes(host)) throw Error('Unexpected host');
    const url=new URL(req.url,'http://'+host);
    if(url.host!==host) throw Error('Unexpected origin');
    if (url.pathname==='/') {res.writeHead(302,{location:'/networks/receipt/'});res.end();return;}
    if (url.pathname==='/.well-known/ion-communities.json' && req.method==='GET') {res.writeHead(200,{'content-type':'application/json','cache-control':'no-store','access-control-allow-origin':'*'});res.end(JSON.stringify(catalog));return;}
    if (url.pathname.startsWith('/networks/receipt/api/')) {
      const options={method:req.method,headers:req.headers};
      if(req.method==='POST') Object.assign(options,{body:req,duplex:'half'});
      const result=await api(new Request(url,options),db,()=>loadIonSdk({module_or_path:wasm}),null,reviewer);
      res.writeHead(result.status,Object.fromEntries(result.headers));res.end(await result.text());return;
    }
    let name=decodeURIComponent(url.pathname);
    if(name.endsWith('/'))name+='index.html';
    const file=path.resolve(root,'.'+name);
    if(!file.startsWith(root+path.sep)||!['GET','HEAD'].includes(req.method))throw Error();
    let bytes;
    try { bytes=await readFile(file); }
    catch(error){
      const download=releaseDownload(url.pathname);
      if(error.code==='ENOENT' && download){res.writeHead(302,{location:download});res.end();return;}
      throw error;
    }
    res.writeHead(200,{'content-type':types[path.extname(file)]||'application/octet-stream','referrer-policy':'no-referrer','x-content-type-options':'nosniff'});
    res.end(req.method==='HEAD'?undefined:bytes);
  }catch{res.writeHead(404);res.end();}
}).listen(port,'127.0.0.1',()=>{
  const address='http://127.0.0.1:'+port+'/networks/receipt/';
  console.log('Receipt is ready at '+address);
  if(process.env.RECEIPT_OPEN_BROWSER==='1' && process.platform==='darwin')execFile('/usr/bin/open',[address],()=>{});
});
