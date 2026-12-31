import React,{useEffect,useRef,useState} from 'react';
import {Button,HeaderGlobalAction,InlineLoading,InlineNotification,Link,Stack,Tag,Tile,Toggle,ContentSwitcher,Switch,Pagination} from '@carbon/react';
import {Notification} from '@carbon/react/icons';
import {TableView,useCompactLayout} from './data-table.jsx';
import {api} from './live-api.mjs';
import {HeaderDisclosurePanel} from './header-disclosure.jsx';
import {formatRegionalDateTime} from './display-datetime.mjs';

const path='/api/account/assignment-notifications';
const changedEvent='beacon-assignment-notifications-changed';
const bellQuery='?unread_only=true&history=true&limit=5';
export const notificationsHref='#/notifications';
export const notificationSettingsHref='#/settings/notifications';
function findingLink(item){
 const url=new URL(window.location.href);
 if(item.vendor==='microsoft')url.searchParams.set('area','servers');
 else url.searchParams.delete('area');
 url.hash='/advisories/'+encodeURIComponent(item.vendor+':'+item.advisory)+'/notifications/'+encodeURIComponent(item.asset_id);
 return url.href;
}

export function AssignmentNotifications({onOpen}){
 const [open,setOpen]=useState(false),[data,setData]=useState(null),[error,setError]=useState(false);
 const trigger=useRef(null),panel=useRef(null),mounted=useRef(true);
 const version=useRef(0);
 const refresh=async()=>{
  const request=++version.current;
  try{const result=await api(path+bellQuery);if(mounted.current&&request===version.current){setData(result);setError(false);}}
  catch{if(mounted.current)setError(true);}
 };
 useEffect(()=>{
  mounted.current=true;refresh();
  const interval=setInterval(()=>{if(!document.hidden)refresh();},30000);
  window.addEventListener(changedEvent,refresh);
  return()=>{mounted.current=false;clearInterval(interval);window.removeEventListener(changedEvent,refresh);};
 },[]);
 useEffect(()=>{
  if(!open)return;
  const outside=event=>{if(!panel.current?.contains(event.target)&&!trigger.current?.contains(event.target))setOpen(false);};
  const navigate=()=>setOpen(false);
  document.addEventListener('pointerdown',outside);document.addEventListener('focusin',outside);
  window.addEventListener('hashchange',navigate);
  panel.current?.focus({preventScroll:true});
  return()=>{document.removeEventListener('pointerdown',outside);document.removeEventListener('focusin',outside);window.removeEventListener('hashchange',navigate);};
 },[open]);
 const escape=event=>{if(event.key==='Escape'&&open){event.preventDefault();setOpen(false);trigger.current?.focus({preventScroll:true});}};
 const read=async id=>{
  ++version.current;
  try{
   const result=await api(path+'/read'+bellQuery,{method:'POST',json:{id}});
   setData(result);setError(false);window.dispatchEvent(new Event(changedEvent));
   if(open)requestAnimationFrame(()=>{if(!panel.current?.contains(document.activeElement))panel.current?.focus({preventScroll:true});});
   return true;
  }catch{setError(true);return false;}
 };
 const unread=data?.unread??0;
 return <>
  <HeaderGlobalAction ref={trigger} aria-label={'Notifications'+(unread?' ('+unread+' unread)':'')} aria-expanded={open}
   aria-controls={open?'assignment-notification-panel':undefined} isActive={open} tooltipAlignment="end"
   onClick={()=>{if(!open){onOpen();refresh();}setOpen(!open);}} onKeyDown={escape} className="assignment-notice-trigger">
   <Notification size={20}/>{unread>0&&<Tag aria-hidden="true" size="sm" type="blue" className="assignment-notice-badge">{unread>99?'99+':unread}</Tag>}
  </HeaderGlobalAction>
  {open&&<HeaderDisclosurePanel ref={panel} id="assignment-notification-panel" label="Notifications"
   heading={'Notifications'+(unread>0?' ('+counts.format(unread)+' unread)':'')} onKeyDown={escape}>
   <Link className="workspace-header-row" href={notificationsHref}>View all notifications</Link>
   <Link className="workspace-header-row" href={notificationSettingsHref}>Notification settings</Link>
   {unread>0&&<Button className="workspace-header-row" kind="ghost" size="md" onClick={()=>read(null)}>Mark all as read</Button>}
   {error&&<InlineNotification kind="error" lowContrast title="Could not load notifications" hideCloseButton/>}
   {!data&&!error&&<InlineLoading description="Loading notifications"/>}
   {data&&data.items.every(item=>item.read)&&<div className="assignment-notice-empty">No unread notifications</div>}
   {data?.items.filter(item=>!item.read).map(item=><div key={item.id} className="assignment-notice-item">
    <Stack gap={2}>
     <div>New assignment</div>
     {item.available?<Link href={findingLink(item)} onClick={async event=>{
      if(event.button!==0||event.ctrlKey||event.metaKey||event.altKey||event.shiftKey){read(item.id);return;}
      event.preventDefault();if(await read(item.id))window.location.href=findingLink(item);
     }}>{item.hostname}</Link>:<span>Assignment no longer available</span>}
     {item.available&&<span className="assignment-notice-date">{item.advisory}</span>}
     {item.actor&&<span>Assigned by {item.actor}</span>}
     {item.superseded&&<span>Assignment changed</span>}
     <span className="assignment-notice-date">{formatRegionalDateTime(item.created_at)}</span>
     {!item.read&&<Button size="sm" kind="ghost" onClick={()=>read(item.id)}>Mark as read</Button>}
    </Stack>
   </div>)}
  </HeaderDisclosurePanel>}
 </>;
}

const headers=[['event','Notification',false],['advisory','Advisory',false],['actor','Assigned by',false],
 ['created','Received',false],['state','Status',false]];
const counts=new Intl.NumberFormat();

export function NotificationHistory({Page}){
 const compact=useCompactLayout('(width < 66rem)');
 const [position,setPosition]=useState({page:1,pageSize:25}),[scope,setScope]=useState('all');
 const [data,setData]=useState(null),[loadError,setLoadError]=useState(null),[writeError,setWriteError]=useState(null),[revision,setRevision]=useState(0);
 const [writing,setWriting]=useState(false);
 const query='?'+new URLSearchParams({history:true,unread_only:scope==='unread',limit:position.pageSize,
  offset:(position.page-1)*position.pageSize});
 useEffect(()=>{
  const controller=new AbortController();
  api(path+query,{signal:controller.signal}).then(result=>{
   if(controller.signal.aborted)return;
   const last=Math.max(1,Math.ceil(result.total/position.pageSize));
   if(position.page>last){setPosition(previous=>({...previous,page:last}));return;}
   setData({query,result});setLoadError(null);
  }).catch(()=>{if(!controller.signal.aborted)setLoadError({query,revision});});
  return()=>controller.abort();
 },[query,revision]);
 useEffect(()=>{
  const refresh=()=>setRevision(value=>value+1);
  window.addEventListener(changedEvent,refresh);
  const interval=setInterval(()=>{if(!document.hidden)refresh();},30000);
  return()=>{window.removeEventListener(changedEvent,refresh);clearInterval(interval);};
 },[]);
 const result=data?.query===query?data.result:null;
 const failed=loadError?.query===query&&loadError.revision===revision;
 const retry=()=>{
  setRevision(value=>value+1);
  requestAnimationFrame(()=>{
   (document.getElementById('notification-history-table-region')??document.getElementById('main-content'))?.focus({preventScroll:true});
  });
 };
 const failure=<InlineNotification lowContrast kind="error" hideCloseButton title={result?"Notifications could not be refreshed.":"Notifications could not be loaded."}/>;
 const loadRecovery=<Stack gap={3}>{failure}<div><Button kind="ghost" size="sm" onClick={retry}>Retry</Button></div></Stack>;
 async function read(id){
  setWriting(true);setWriteError(null);
  try{
   const changed=await api(path+'/read'+query,{method:'POST',json:{id}});
   const last=Math.max(1,Math.ceil(changed.total/position.pageSize));
   if(position.page>last)setPosition(previous=>({...previous,page:last}));
   else setData({query,result:changed});
   window.dispatchEvent(new Event(changedEvent));return true;
  }catch{setWriteError(query);return false;}
  finally{setWriting(false);}
 }
 const rows=result?.items.map(item=>{
  const label=item.available?<Link className="my-work-finding-label" href={findingLink(item)} onClick={async event=>{
   if(event.button!==0||event.ctrlKey||event.metaKey||event.altKey||event.shiftKey){if(!item.read)read(item.id);return;}
   event.preventDefault();if(item.read||await read(item.id))window.location.href=findingLink(item);
  }}>{item.hostname}</Link>:<span>Assignment no longer available</span>;
  const received=<time dateTime={item.created_at}>{formatRegionalDateTime(item.created_at)}</time>;
  const state=<Stack gap={2}>
   <span>{item.read?'Read':<Tag type="blue" size="sm">Unread</Tag>}</span>
   {!item.read&&<Button kind="ghost" size="sm" disabled={writing} onClick={()=>read(item.id)}>Mark as read</Button>}
  </Stack>;
  const event=<Stack gap={2}><span>New assignment</span>{label}{item.superseded&&<small>Assignment changed</small>}
   {compact&&<>{item.advisory&&<span>{item.advisory}</span>}{item.actor&&<small>Assigned by {item.actor}</small>}
    {received}{state}</>}
  </Stack>;
  return {id:item.id,event,advisory:item.advisory??'—',actor:item.actor??'—',created:received,state};
 })??[];
 const switcher=<div className="advisory-status-filter">
  <ContentSwitcher lowContrast size="sm" aria-label="Notification view"
   selectedIndex={scope==='all'?0:1} onChange={({name})=>{setScope(name);setPosition(previous=>({...previous,page:1}));}}>
   <Switch name="all" text="All" aria-controls={failed&&!result?undefined:"notification-history-table-region"}/>
   <Switch name="unread" text="Unread" aria-controls={failed&&!result?undefined:"notification-history-table-region"}/>
  </ContentSwitcher></div>;
 return <Page className="notification-history-page page-heading-wrap" title="Notifications" returnLink={['#/','Overview']}
  description="Assignment notifications, last 90 days."
  actions={<><Button kind="ghost" size="md" href={notificationSettingsHref}>Notification settings</Button><Button kind="secondary" size="md" disabled={!result?.unread||writing} onClick={()=>read(null)}>Mark all as read</Button></>}>
  <Stack gap={4}>
   {failed&&loadRecovery}
   {writeError===query&&<InlineNotification lowContrast kind="error" hideCloseButton title="Notifications could not be updated."/>}
   {switcher}
   {!(failed&&!result)&&<TableView id="notification-history" title="Notification history" rowHeader="event" pager={false}
    showToolbar={false} compactControls={false} compactQuery="(width < 66rem)"
    compactColumns={['event']} density="multiline" headers={headers} rows={rows}
    emptyMessage={!result?<InlineLoading description="Loading notifications…"/>:
     scope==='unread'?'No unread notifications':'No notifications in the last 90 days'}/>}
   {result&&<p role="status">{counts.format(result.unread)} unread{scope==='all'?', '+counts.format(result.total)+(result.total===1?' notification':' notifications'):''}</p>}
   {result?.total>position.pageSize&&<Pagination id="notification-history-pagination" page={position.page}
    pageSize={position.pageSize} pageSizes={[25,50,100]} totalItems={result.total}
    onChange={({page,pageSize})=>setPosition({page,pageSize})}/>}
  </Stack>
 </Page>;
}

export function AssignmentNotificationPreferences(){
 const [data,setData]=useState(null),[enabled,setEnabled]=useState(false),[error,setError]=useState(false),[busy,setBusy]=useState(false),[saved,setSaved]=useState(false);
 useEffect(()=>{api(path).then(result=>{setData(result.preference);setEnabled(result.preference.enabled);}).catch(()=>setError(true));},[]);
 async function save(){
  if(busy||!data||enabled===data.enabled)return;
  setBusy(true);setError(false);setSaved(false);
  try{await api(path+'/preference',{method:'PUT',json:{enabled}});setData(current=>({...current,enabled}));setSaved(true);}
  catch{setError(true);}finally{setBusy(false);}
 }
 return <Tile><section aria-labelledby="assignment-notification-heading">
  <Stack gap={4}>
   <h2 id="assignment-notification-heading">Assignment notifications</h2>
   <p className="settings-section-description">Email when a colleague assigns work to you.</p>
   {!data&&!error&&<InlineLoading description="Loading preferences"/>}
   {data&&<Toggle id="assignment-notice-email" labelText="Assignment email" labelA="Off" labelB="On" toggled={enabled}
    disabled={busy||(!data.available&&!enabled)} onToggle={value=>{setEnabled(value);setSaved(false);}}/>}
   {data&&!data.available&&<p>A verified mailbox is required to enable email reminders.</p>}
   {error&&<InlineNotification kind="error" lowContrast title="Could not save or load preferences" hideCloseButton/>}
   {saved&&<p role="status">Assignment preferences saved.</p>}
   <div><Button disabled={!data||busy||enabled===data.enabled} onClick={save}>Save changes</Button></div>
  </Stack>
 </section></Tile>;
}
