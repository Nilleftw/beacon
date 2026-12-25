export class ApiError extends Error {
 constructor(status,code){super(code||'Request failed');this.status=status;this.code=code;}
}
export async function api(path,{method='GET',json,body,headers={},csrf=true,signal,binary=false}={}){
 if(!/^\/(?:api|auth)\//.test(path))throw new Error('Invalid API path');
 if(method==='GET'&&typeof location!=='undefined'&&new URLSearchParams(location.search).get('area')==='servers'
    &&['/api/assets','/api/advisories','/api/findings','/api/my-work','/api/msp/advisory-status','/api/msp/overview','/api/findings/overview','/api/findings/technician-items','/api/findings/action-notices'].includes(path.split('?')[0])){
  path+=(path.includes('?')?'&':'?')+'area=servers';
 }
 const token=csrf&&method!=='GET'&&document.cookie.split('; ').find(x=>x.startsWith('__Host-fortiwatch-csrf='))?.split('=')[1];
 const res=await fetch(path,{method,signal,credentials:'same-origin',cache:'no-store',redirect:'error',
  body:json===undefined?body:JSON.stringify(json),headers:{...(json===undefined?{}:{'Content-Type':'application/json'}),
   ...(token?{'X-CSRF-Token':decodeURIComponent(token)}:{}),...headers}});
 if(binary&&res.ok&&res.headers.get('content-type')==='application/octet-stream')return res.blob();
 if(res.status===204)return null;
 const data=await res.json().catch(()=>null);
 if(!res.ok)throw new ApiError(res.status,data?.error?.code??data?.detail?.code);
 if(!data)throw new ApiError(res.status,'INVALID_RESPONSE');
 return data;
}
export async function readPages(path,limit,signal,onPage){
 const all=[],seen=new Set();
 const basePath=path.split('?')[0];
 for(let offset=0;offset<=10_000;offset+=limit){
  const res=await api(path+(path.includes('?')?'&':'?')+new URLSearchParams({limit,offset}),{signal});
  onPage?.(res);
  for(const item of res.items){
   const key=basePath==='/api/msp/overview'?[item.workspace_id,item.site_id].join('/'):basePath==='/api/notifications'?item.id:item.asset_id ? [item.vendor,item.vendor_advisory_id,item.asset_id].join(':'):
    item.advisory_id?[item.vendor,item.advisory_id].join(':'):item.id;
   if(!seen.has(key)){seen.add(key);all.push(item);}
  }
  if(res.has_more===false||res.items.length<limit||Number.isInteger(res.total)&&offset+limit>=res.total)return all;
 }
 throw new ApiError(422,'RESULT_LIMIT');
}
export const endpoint=(...parts)=>'/api/'+parts.map(encodeURIComponent).join('/');

export function workspacePath(path,workspace){
 if(!workspace)return path;
 return path+(path.includes('?')?'&':'?')+new URLSearchParams({workspace_id:workspace});
}

export async function perWorkspace(workspaces,load,signal){
 const results=new Array(workspaces.length);
 let cursor=0;
 await Promise.all(Array.from({length:Math.min(6,workspaces.length)},async()=>{
  while(cursor<workspaces.length){
   if(signal?.aborted)throw signal.reason;
   const index=cursor++;
   results[index]=await load(workspaces[index]);
  }
 }));
 return results;
}

export async function scopedWorkspaces(path,workspaces,signal){
 return (await perWorkspace(workspaces,w=>readPages(workspacePath(path,w.id),100,signal),signal)).flat();
}

export function aggregateImpact(items){
 const sums=new Map();
 for(const entry of items){
  const key=entry.vendor+':'+entry.advisory_id;
  if(!sums.has(key))sums.set(key,{vendor:entry.vendor,advisory_id:entry.advisory_id});
  const total=sums.get(key);
  total.hasOpenKevMatch=Boolean(total.hasOpenKevMatch||entry.open_kev_cves?.length);
  if(Number.isInteger(entry.completed_decisions)&&Number.isInteger(entry.verified_fixed_assets)){
   total.completedAssets=(total.completedAssets??0)+entry.completed_decisions+entry.verified_fixed_assets;
  }
  for(const field of ['affected_assets','open_decisions','unresolved_assets','pending_recheck','no_product_status_assets','workflow_review_assets']){
   total[field]=(total[field]??0)+(entry[field]??0);
  }
 }
 return [...sums.values()];
}
