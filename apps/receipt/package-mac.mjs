// Package the desktop build and a source archive from the same release checkout.
import {mkdir,copyFile,mkdtemp,cp,rm,access} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const here=path.dirname(fileURLToPath(import.meta.url));
const repo=path.resolve(here,'../..');
const target=process.env.CARGO_TARGET_DIR || path.join(repo,'apps/ion-community-client/src-tauri/target');
const bundle=path.join(target,'release/bundle/macos/Ion Community Client.app');
const out=path.join(here,'public/receipt/downloads');
await access(path.join(here,'public/receipt/index.html'));
await access(bundle);
await mkdir(out,{recursive:true});
const temp=await mkdtemp(path.join(os.tmpdir(),'ion-receipt-mac-'));
try {
  const staged=path.join(temp,'Ion Community Client.app');
  await cp(bundle,staged,{recursive:true,verbatimSymlinks:true});
  const version=execFileSync('/usr/libexec/PlistBuddy',['-c','Print :CFBundleShortVersionString',path.join(staged,'Contents/Info.plist')],{encoding:'utf8'}).trim();
  const arch=execFileSync('lipo',['-archs',path.join(staged,'Contents/MacOS/ion-community-client')],{encoding:'utf8'}).trim();
  if(!/^\d+\.\d+\.\d+$/.test(version)||!['arm64','x86_64'].includes(arch)) throw Error('Unexpected app version or architecture');
  const reviewer = process.env.RECEIPT_REVIEWER_BIN || path.join(repo,'apps/ion-client/target/release/ion-receipt-reviewer');
  const helpers = path.join(staged,'Contents/Helpers');
  await mkdir(helpers,{recursive:true});
  const helper = path.join(helpers,'ion-receipt-reviewer');
  await copyFile(reviewer,helper);
  if(execFileSync('lipo',['-archs',helper],{encoding:'utf8'}).trim()!==arch) throw Error('Reviewer and app architectures differ');
  execFileSync('codesign',['--force','--sign','-',helper]);
  execFileSync('codesign',['--force','--sign','-',staged]);
  execFileSync('codesign',['--verify','--deep','--strict',staged]);
  const name='ion-community-client-'+version+'-macos-'+arch+'.zip';
  execFileSync('ditto',['-c','-k','--norsrc','--keepParent',staged,path.join(temp,name)]);
  await copyFile(path.join(temp,name),path.join(out,name));
  execFileSync('git',['archive','--format=tar.gz','--prefix=ion/','--output='+path.join(out,'ion-receipt-source.tar.gz'),'HEAD'],{cwd:repo});
  console.log('Packaged '+name+' and its corresponding source.');
} finally { await rm(temp,{recursive:true,force:true}); }
