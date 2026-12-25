import {api} from './live-api.mjs';

// Bind events to the session that mounted this view. A later sign-in in
// another tab must never lend its CSRF token to this page's old events.
export function watchLocalActivity(invalidate,{entra=false,role=null}={}){
 const token=()=>document.cookie.split('; ').find(x=>x.startsWith('__Host-fortiwatch-csrf='))?.split('=')[1];
 const initial=token();
 if(!initial)return;
 const controller=new AbortController(),{signal}=controller;
 let last=-Infinity,pending=false,checking=false;
 function expired(){
  if(!signal.aborted){controller.abort();invalidate();}
 }
 async function check(){
  if(signal.aborted||document.hidden||checking)return;
  checking=true;
  try{
   const session=await api('/auth/session',{signal});
   if(!session.authenticated||token()!==initial||(entra&&session.entra_role!==role))expired();
  }catch{/* A network failure is not proof of logout. */}
  finally{checking=false;}
 }
 async function activity(event){
  if(signal.aborted||document.hidden||!event.isTrusted||event.repeat||pending)return;
  if(token()!==initial){void check();return;}
  const now=performance.now();
  if(now-last<5000||now-event.timeStamp>5000)return;
  last=now;
  pending=true;
  try{
   const result=await api(entra?'/auth/entra/activity':'/auth/local/activity',{method:'POST',json:{},signal,
    headers:{'X-CSRF-Token':decodeURIComponent(initial)}});
   if(entra&&result?.role_changed){
    try{localStorage.setItem('fortiwatch-session-change',crypto.randomUUID());}catch{}
    expired();
   }
  }catch(error){
   if(error.status===401||error.status===403||error.status===409)void check();
  }finally{pending=false;}
 }
 // No renewable timer or delayed trailing event. Checks are strictly read-only.
 for(const type of ['pointerdown','keydown','wheel']){
  window.addEventListener(type,activity,{capture:true,passive:true,signal});
 }
 document.addEventListener('visibilitychange',check,{signal});
 window.addEventListener('pageshow',check,{signal});
 const timer=setInterval(check,30000);
 return ()=>{controller.abort();clearInterval(timer);};
}
