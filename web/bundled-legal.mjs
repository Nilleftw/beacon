import {readFileSync} from 'node:fs';

// Serve the notices shipped with this exact build, including offline deployments.
export function bundledLegal(){
 return {name:'beacon-bundled-legal',generateBundle(){
  for(const name of ['LICENSE','NOTICE'])this.emitFile({type:'asset',fileName:name,source:readFileSync(new URL('../'+name,import.meta.url))});
 }};
}
