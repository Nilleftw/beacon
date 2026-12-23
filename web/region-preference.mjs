const storageKey='beacon-region-preferences-v1';
export const defaultRegion=Object.freeze({timeZone:'',dateFormat:'iso',hourFormat:'24'});
export const dateFormats=[['iso','YYYY-MM-DD'],['dmy','DD/MM/YYYY'],['mdy','MM/DD/YYYY']];

export function browserTimeZone(){
 return Intl.DateTimeFormat().resolvedOptions().timeZone||'UTC';
}
function validZone(zone){
 if(typeof zone!=='string'||zone.length>100||!/^(?:UTC|[A-Za-z_]+(?:\/[A-Za-z0-9_+-]+)+)$/.test(zone))return false;
 try{new Intl.DateTimeFormat('en',{timeZone:zone});return true;}catch{return false;}
}
export function normalizeRegion(value){
 return {
  timeZone:validZone(value?.timeZone)?value.timeZone:'',
  dateFormat:dateFormats.some(([key])=>key===value?.dateFormat)?value.dateFormat:defaultRegion.dateFormat,
  hourFormat:value?.hourFormat==='12'?'12':defaultRegion.hourFormat,
 };
}
export function timeZones(current=''){
 const zones=typeof Intl.supportedValuesOf==='function'?Intl.supportedValuesOf('timeZone'):[];
 // Keep a saved valid alias or the browser's own zone selectable if omitted by Intl's canonical list.
 return [...new Set(['UTC',browserTimeZone(),current,...zones].filter(validZone))];
}
function readRegion(){
 try{return normalizeRegion(JSON.parse(window.localStorage.getItem(storageKey)));}catch{return defaultRegion;}
}
export function sameRegion(a,b){
 return a.timeZone===b.timeZone&&a.dateFormat===b.dateFormat&&a.hourFormat===b.hourFormat;
}
let current=readRegion();
const listeners=new Set();
export const getRegion=()=>current;
function apply(next){
 if(sameRegion(next,current))return;
 current=next;
 for(const listener of listeners)listener();
}
function updateFromStorage(event){
 if(event.key===storageKey||event.key===null)apply(readRegion());
}
export function subscribeRegion(listener){
 if(!listeners.size)window.addEventListener('storage',updateFromStorage);
 listeners.add(listener);
 return ()=>{
  listeners.delete(listener);
  if(!listeners.size)window.removeEventListener('storage',updateFromStorage);
 };
}
export function saveRegion(draft){
 const next=normalizeRegion(draft);
 let persisted=true;
 try{window.localStorage.setItem(storageKey,JSON.stringify(next));}catch{persisted=false;}
 apply(next);
 return persisted;
}
