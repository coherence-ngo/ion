import wasm from '../public/receipt/sdk/wasm/web/ion_wasm_bg.wasm';
import {loadIonSdk} from '../public/receipt/sdk/browser.js';
import catalog from './catalog.json';
import {api} from './api.mjs';
export default {
  async fetch(request,env) {
    if (new URL(request.url).pathname==='/.well-known/ion-communities.json' && request.method==='GET') return Response.json(catalog);
    if (!new URL(request.url).pathname.startsWith('/networks/receipt/api/')) return env.ASSETS.fetch(request);
    try {return await api(request,env.ASKS,()=>loadIonSdk({module_or_path:wasm}),env.SUBMISSIONS,{identity:env.RECEIPT_REVIEWER_ID,key:env.RECEIPT_REVIEWER_KEY});}
    catch {return Response.json({error:'The ask directory is temporarily unavailable.'},{status:503,headers:{'cache-control':'no-store'}});}
  }
};
