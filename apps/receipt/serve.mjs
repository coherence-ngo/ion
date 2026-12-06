// Serve the standalone download on loopback. The hosted site works on any HTTPS static host.
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(here,'public');
const types={'.html':'text/html; charset=utf-8','.css':'text/css','.mjs':'text/javascript','.js':'text/javascript','.wasm':'application/wasm','.zip':'application/zip'};
createServer(async (req,res)=>{
  try {
    let name = decodeURIComponent(new URL(req.url,'http://localhost').pathname);
    if (name.endsWith('/')) name += 'index.html';
    const file = path.resolve(root,'.'+name);
    if (!file.startsWith(root+path.sep) || !['GET','HEAD'].includes(req.method)) throw Error();
    const bytes = await readFile(file);
    res.writeHead(200,{'content-type':types[path.extname(file)]||'application/octet-stream','referrer-policy':'no-referrer','x-content-type-options':'nosniff'});
    res.end(req.method==='HEAD'?undefined:bytes);
  } catch {res.writeHead(404);res.end();}
}).listen(42125,'127.0.0.1',()=>console.log('Receipt is ready at http://127.0.0.1:42125/receipt/'));
