import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {execFileSync} from 'node:child_process';
import {demoBuildInfo} from './demo-build-info.mjs';

test('demo metadata comes from its own source manifest and exact clean checkout',()=>{
 const directory=mkdtempSync(join(tmpdir(),'beacon-demo-build-'));
 try{
  const root=pathToFileURL(directory+'/'),manifest=join(directory,'pyproject.toml');
  const git=(...args)=>execFileSync('git',args,{cwd:directory,encoding:'utf8',stdio:['ignore','pipe','ignore']}).trim();
  writeFileSync(manifest,'[project]\nname = "beacon"\nversion = "9.8.7"\n');
  assert.deepEqual(demoBuildInfo(root),{running_version:'9.8.7',running_build_revision:null,interactive_demo:true});
  git('init');git('add','pyproject.toml');
  git('-c','user.name=Synthetic Test','-c','user.email=test@example.test','commit','-m','synthetic fixture');
  assert.equal(demoBuildInfo(root).running_build_revision,git('rev-parse','HEAD'));
  writeFileSync(join(directory,'new-file.txt'),'untracked source');
  assert.equal(demoBuildInfo(root).running_build_revision,null);
  rmSync(join(directory,'new-file.txt'));
  writeFileSync(manifest,'[project]\nname = "beacon"\nversion = "0.1.3.dev0"\n[tool.example]\nversion = "9.9.9"\n');
  assert.deepEqual(demoBuildInfo(root),{running_version:'0.1.3.dev0',running_build_revision:null,interactive_demo:true});
  writeFileSync(manifest,'[project]\nname = "beacon"\n[tool.example]\nversion = "9.9.9"\n');
  assert.equal(demoBuildInfo(root).running_version,null);
  writeFileSync(manifest,'[project]\nname = "other"\nversion = "9.9.9"\n');
  assert.equal(demoBuildInfo(root).running_version,null);
 }finally{rmSync(directory,{recursive:true,force:true});}
});
