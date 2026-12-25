const key='beacon.work-area';
const areas=['network','servers'];
const url=new URL(location.href);
let selected=url.searchParams.get('area');
if(!areas.includes(selected)){
 selected='network';
 if(!location.hash||location.hash==='#/'){
  try{if(localStorage.getItem(key)==='servers')selected='servers';}catch{}
 }
 if(selected==='servers'){
  url.searchParams.set('area',selected);
  history.replaceState(history.state,'',url);
 }
}
export const servers=selected==='servers';
export function workspaceAreaHref(area){
 if(!areas.includes(area))return undefined;
 const next=new URL(location.pathname,location.origin);
 next.searchParams.set('area',area);
 next.hash='#/';
 return next.pathname+next.search+next.hash;
}
export function changeArea(area){
 if(!areas.includes(area)||area===selected)return;
 try{localStorage.setItem(key,area);}catch{}
 location.assign(workspaceAreaHref(area));
}
