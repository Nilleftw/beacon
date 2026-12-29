// Local, read-only release gate for the standalone synthetic Pages artifact.
// Never publishes or modifies an application deployment.
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readdirSync,readFileSync,mkdtempSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve,relative} from 'node:path';
import {fileURLToPath} from 'node:url';
import {demoBuildInfo} from '../demo-build-info.mjs';

const web=resolve(fileURLToPath(new URL('../',import.meta.url)));
const artifact=join(web,'pages-dist');
const stamp=demoBuildInfo();
if(!stamp.running_version||!stamp.running_build_revision){
 throw Error('Prepublish requires an exact clean Git checkout with a recorded Beacon version and source revision.');
}
const evidence=mkdtempSync(join(tmpdir(),'beacon-pages-prepublish-'));
console.log('Verifying Beacon demo '+stamp.running_version+' from '+stamp.running_build_revision);
console.log('Browser screenshots: '+evidence);

function run(...args){
 console.log('\n> node '+args.join(' '));
 const filename=args.at(-1);
 const result=spawnSync(process.execPath,args,{cwd:web,stdio:'inherit',
  env:{...process.env,DEMO_REVIEW_DIR:join(evidence,filename.replace(/^pages-demo\//,'').replace(/\.mjs$/,''))}});
 if(result.error)throw result.error;
 if(result.status!==0)throw Error('Prepublish check failed: '+args.join(' '));
}
function artifactDigest(){
 const hash=createHash('sha256');
 function walk(directory){
  for(const entry of readdirSync(directory,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name,'en'))){
   const path=join(directory,entry.name);
   if(entry.isDirectory())walk(path);
   else if(entry.isFile()){
    // Hash each exact file independently before combining relative paths and hashes.
    hash.update(JSON.stringify([relative(artifact,path),createHash('sha256').update(readFileSync(path)).digest('hex')])+'\n');
   }else throw Error('Unexpected non-file artifact entry: '+path);
  }
 }
 walk(artifact);return hash.digest('hex');
}
run('node_modules/vite/bin/vite.js','build','--config','vite.pages.config.mjs');
for(const required of ['index.html','.nojekyll','LICENSE','NOTICE']){
 if(!existsSync(join(artifact,required)))throw Error('Missing required Pages artifact: '+required);
}
const digest=artifactDigest();
run('--test','pages-demo/test-fixture.mjs');
for(const script of ['review.mjs','review-expanded.mjs','review-counts.mjs'])run('pages-demo/'+script);
if(demoBuildInfo().running_build_revision!==stamp.running_build_revision||artifactDigest()!==digest){
 throw Error('Source revision or the tested artifact changed during prepublish verification.');
}
console.log('\nPASS: static Pages artifact '+artifact);
console.log('Artifact SHA-256 manifest digest: '+digest);
console.log('Screenshots: '+evidence);
console.log('No deployment or publication performed.');
