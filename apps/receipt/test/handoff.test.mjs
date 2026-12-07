import assert from 'node:assert/strict';
import test from 'node:test';
import {askText,updateText} from '../network/asks.mjs';
import {deviceLink,macNetwork,readDeviceDraft,reviewLink} from '../network/handoff.mjs';

test('a shared draft opens for local review with the exact text and destination',()=>{
  const ask=askText({network:macNetwork,title:'Repair the café pump',details:'A new seal for the village.',contact:'https://example.org/pump',cents:4850});
  const id='a'.repeat(64);
  const note=updateText({network:macNetwork,ask:id,note:'The seal is holding.',source:null});
  for(const text of [ask,note]) {
    const url=new URL(deviceLink(text));
    const parent=url.searchParams.get('update');
    assert.equal(parent,text===ask?null:id);
    assert.equal(url.origin,'https://ion.coherence.ngo');
    assert.deepEqual(readDeviceDraft(url.hash,macNetwork,parent),JSON.parse(text));
    assert.equal(reviewLink(text),'ion-receipt://review#d='+url.hash.slice(7));
  }
  assert.throws(()=>readDeviceDraft(new URL(deviceLink(note)).hash,macNetwork,'b'.repeat(64)));
  assert.throws(()=>reviewLink(ask.replace(macNetwork,'https://example.org/networks/receipt/')));
  assert.throws(()=>readDeviceDraft('#draft='+'a'.repeat(8193),macNetwork,null));
  assert.throws(()=>reviewLink(ask.replace('"v":1','"callback":"https://example.org/","v":1')));
});
