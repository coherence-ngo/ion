import {test} from 'node:test';
import assert from 'node:assert/strict';
import {communitySettings,hostingConfig,namedCatalog,releaseDownload} from '../network/community-config.mjs';
test('the starter kit separates its own directory, database and reviewer from the hosted network',()=>{
  const local=communitySettings({name:'West End'});
  assert.equal(namedCatalog({communities:[{slug:'receipt'}]},local.name).communities[0].name,'West End');
  assert.throws(()=>hostingConfig(local));
  const hosted={...local,host:'support.example.org',database:'68744313-1267-49ae-817c-3d0018020e33',identity:'2'.repeat(64),key:'a'.repeat(64)};
  const c=hostingConfig(hosted);assert.equal(c.routes[0].pattern,hosted.host);assert.equal(c.d1_databases[0].database_id,hosted.database);assert.equal(c.vars.RECEIPT_REVIEWER_ID,hosted.identity);
  assert.throws(()=>hostingConfig({...hosted,host:'ion.coherence.ngo'}));
  assert.throws(()=>hostingConfig({...hosted,key:''}));
  assert.equal(releaseDownload('/receipt/downloads/private.ionvault'),null);
});
