import {execFileSync} from 'node:child_process';
import {readFileSync,realpathSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

// The Pages build uses the same manifest as the container. Treat a dirty source
// tree or a checkout lacking Git metadata as unrecorded rather than claiming
// that the resulting static artifact is an exact published release.
export function demoBuildInfo(root=new URL('../',import.meta.url)){
 let version=null,revision=null;
 try{
  const manifest=readFileSync(new URL('pyproject.toml',root),'utf8');
  const project=manifest.match(/^\[project\]\s*\n([\s\S]*?)(?=^\[|(?![\s\S]))/m)?.[1];
  // Read only the [project] table and its literal version assignment.
  const value=project?.match(/^version\s*=\s*"([^"]+)"\s*$/m)?.[1];
  if(project&&/^name\s*=\s*"beacon"\s*$/m.test(project)&&
     value?.length<=80&&/^[0-9]+\.[0-9]+\.[0-9]+(?:[.+-][0-9A-Za-z]+)*$/.test(value))version=value;
 }catch{/* Unknown source version is displayed honestly. */}
 try{
  const git=(...args)=>execFileSync('git',args,{cwd:fileURLToPath(root),encoding:'utf8',stdio:['ignore','pipe','ignore']}).trim();
  if(realpathSync(git('rev-parse','--show-toplevel'))===realpathSync(fileURLToPath(root))&&!git('status','--porcelain','--untracked-files=normal','--','.',':(exclude)web/node_modules',':(exclude)web/test-results',':(exclude)web/playwright-report')){
   const value=git('rev-parse','HEAD');
   if(/^[0-9a-f]{40}$/.test(value))revision=value;
  }
 }catch{/* An exported source archive may not contain Git metadata. */}
 return {running_version:version,running_build_revision:revision,interactive_demo:true};
}
