// Local MCP tool access uses the same request and proof checks as the web page.
import {access,readFile} from 'node:fs/promises';
import {McpServer} from '@modelcontextprotocol/sdk/server/mcp.js';
import {StdioServerTransport} from '@modelcontextprotocol/sdk/server/stdio.js';
import {z} from 'zod';
const source = new URL('../',import.meta.url);
const built = new URL('public/receipt/',source);
const local = await access(new URL('request.mjs',source)).then(()=>source,()=>built);
const {newRequest,requestLink,parseLink,signedText} = await import(new URL('request.mjs',local));
const {verifyReceipt,maxBytes,maxEvents} = await import(new URL('verify.mjs',local));
const {unpack} = await import(new URL('proof.mjs',local));
const {loadIonSdk} = await import(new URL('sdk/browser.js',built));
const sdk = await loadIonSdk({module_or_path:await readFile(new URL('sdk/wasm/web/ion_wasm_bg.wasm',built))});
const server = new McpServer({name:'receipt-ion',version:'1.0.0'});
const link = z.string().max(32000);
const evidence = z.array(z.string().min(1).max(Math.ceil(maxBytes*4/3))).min(1).max(maxEvents);
const response = data => ({content:[{type:'text',text:JSON.stringify(data)}]});
function selected(url) {
  const request=parseLink(url);
  if (!request) throw Error('Supply the original transfer request link.');
  return request;
}
function expose(name,description,inputSchema,operation) {
  server.registerTool(name,{description,inputSchema},async args=>{
    try {return response(await operation(args));}
    catch(error) {return {isError:true,content:[{type:'text',text:error.message || 'Could not verify these inputs.'}]};}
  });
}
expose('receipt_create_request','Create a private link for one Australian bank transfer. Returns a request for human review.',{
  receiver:z.string().length(64),name:z.string().min(1).max(80),payid:z.string().min(1).max(120),amount:z.string().min(1).max(12)
},args=>({link:requestLink(newRequest(args),process.env.RECEIPT_SITE_URL || 'https://ion.coherence.ngo/receipt/'),state:'requested'}));
expose('receipt_prepare_acknowledgment','Prepare unsigned text for the receiver to review in Ion after checking their bank.',{link},
  async ({link})=>({state:'unsigned',text:await signedText(selected(link))}));
expose('receipt_verify','Check the receiver’s signature against the original transfer request and supplied public Ion evidence.',{link,events:evidence},
  async ({link,events})=>verifyReceipt(sdk,selected(link),unpack({format:'ion-receipt-proof/1',events})));
expose('ion_check_records','Check supplied public Ion records locally. Reports identity and record state within this evidence set.',{events:evidence},
  ({events})=>{
    const inputs=unpack({format:'ion-receipt-proof/1',events});
    if(inputs.reduce((sum,e)=>sum+e.bytes.length,0)>maxBytes) throw Error('Evidence exceeds 2 MB.');
    const r=sdk.core01.reconstruct({operation:'core01.reconstruct',inputs});
    return {state:r.status,identities:r.identities.map(i=>({id:i.identity_id,state:i.status})),
      events:r.event_results.map(e=>({id:e.event_id,state:e.status,authoritative:e.authoritative}))};
  });
await server.connect(new StdioServerTransport());
