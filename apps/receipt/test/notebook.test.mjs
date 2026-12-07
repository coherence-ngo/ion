import test from 'node:test';
import assert from 'node:assert/strict';
import {blankDecision,makeNoteURL,readNote,saveProject,savedProject,removeSaved} from '../network/notebook-data.mjs';
const origin='https://receipt.example',id='a'.repeat(64),other='b'.repeat(64);
const sample={day:'2026-09-04',text:'The tap is running again.',source:'https://example.org/results'};
const packet=kind=>({v:1,kind,origin,project:id,...(kind==='decision'?{decision:{...blankDecision(),reason:'The repair restores water access.'}}:{observation:sample}),...(kind==='review'?{review:{...sample,text:'I checked the dated service note.'}}:{})});
test('observations, responses and decisions travel only in a bounded project-specific fragment',()=>{
  for(const type of ['observation','review','decision']){
    const p=packet(type),url=new URL(makeNoteURL(p,origin,id));assert.equal(url.search,'?project='+id);
    assert.deepEqual(readNote(url.hash,origin,id),p);assert.throws(()=>readNote(url.hash,'https://other.test',id));assert.throws(()=>readNote(url.hash,origin,other));
  }
  for(const change of [{source:'javascript:alert(1)'},{source:'https://name:pass@example.org'},{day:'2026-02-30'},{text:'x'.repeat(701)}]){
    const p=packet('observation');Object.assign(p.observation={...sample},change);assert.throws(()=>makeNoteURL(p,origin,id));
  }
  assert.throws(()=>readNote('#note='+'a'.repeat(24001),origin,id));
  assert.throws(()=>makeNoteURL({...packet('decision'),payment:{sent:true}},origin,id));
});
test('saving a decision preserves a previously saved observation; clearing the project removes both',()=>{
  const items=new Map();globalThis.localStorage={getItem:k=>items.get(k)??null,setItem:(k,v)=>items.set(k,v),removeItem:k=>items.delete(k)};globalThis.location={origin};
  const project={id,title:'Water pump',details:'Replace a seal.',cents:4800};saveProject(project,item=>item.notes.push(packet('observation')));
  saveProject(project,item=>item.decision=packet('decision').decision);
  assert.equal(savedProject(id).notes[0].observation.text,sample.text);assert.equal(savedProject(id).decision.reason,packet('decision').decision.reason);
  removeSaved(id);assert.equal(savedProject(id),null);
});
