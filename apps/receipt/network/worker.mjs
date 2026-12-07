import wasm from '../public/receipt/sdk/wasm/web/ion_wasm_bg.wasm';
import {loadIonSdk} from '../public/receipt/sdk/browser.js';
import catalog from './catalog.json';
import {namedCatalog,releaseDownload} from './community-config.mjs';
import {api} from './api.mjs';
export default {
  async fetch(request,env) {
    if (env.RECEIPT_COMMUNITY_NAME && new URL(request.url).pathname==='/')return Response.redirect(new URL('/networks/receipt/',request.url),302);
    if (new URL(request.url).pathname==='/.well-known/ion-communities.json' && request.method==='GET') return Response.json(namedCatalog(catalog,env.RECEIPT_COMMUNITY_NAME),{headers:{'access-control-allow-origin':'*'}});
    if (!new URL(request.url).pathname.startsWith('/networks/receipt/api/')) {
      const result=await env.ASSETS.fetch(request);
      const download=env.RECEIPT_COMMUNITY_NAME && releaseDownload(new URL(request.url).pathname);
      return result.status===404 && download ? Response.redirect(download,302) : result;
    }
    try {return await api(request,env.ASKS,()=>loadIonSdk({module_or_path:wasm}),env.SUBMISSIONS,{identity:env.RECEIPT_REVIEWER_ID,key:env.RECEIPT_REVIEWER_KEY});}
    catch {return Response.json({error:'The ask directory is temporarily unavailable.'},{status:503,headers:{'cache-control':'no-store'}});}
  }
};
