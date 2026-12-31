import React,{useEffect,useRef,useState} from 'react';
import {ActionableNotification,Button,Column,Grid,InlineNotification,Modal,Stack,Tile,Toggle} from '@carbon/react';
import {api} from './live-api.mjs';
import {ExternalLink} from './external-link.jsx';
import {formatRegionalDateTime} from './display-datetime.mjs';

const path='/api/release-notices';
const updateGuide='https://github.com/Nilleftw/beacon/blob/main/docs/RELEASING.md#existing-installations';
const validVersion=value=>typeof value==='string'&&/^(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})$/.test(value);
const notesLink=version=>validVersion(version)?'https://github.com/Nilleftw/beacon/releases/tag/v'+version:null;
const label=version=>validVersion(version)?'v'+version:'Not recorded';
const phases={not_configured:'Not configured by this deployment',deployment_disabled:'Disabled by deployment',disabled:'Off',version_unknown:'Running version not recorded',pending:'Waiting for the first check',unavailable:'Release check unavailable',stale:'Last check failed; showing last verified result',available:'Update available',current:'Up to date'};

// Read once per signed-in Operator, then refresh unobtrusively. Never use a
// browser-side GitHub request or persist account information in localStorage.
export function useReleaseNotices(operator,sessionVersion){
 const active=useRef(null),[snapshot,setSnapshot]=useState(null);
 useEffect(()=>{
  if(!operator){active.current=null;return;}
  const scope={sessionVersion,controller:new AbortController(),busy:false,reading:false,revision:0};
  active.current=scope;
  const publish=change=>{if(active.current===scope&&!scope.controller.signal.aborted)setSnapshot(previous=>({
   ...((previous?.scope===scope)?previous:{}),scope,...change,
  }));};
  const refresh=async()=>{
   if(scope.busy||scope.reading||scope.controller.signal.aborted)return;
   scope.reading=true;
   const revision=scope.revision;
   try{const value=await api(path,{signal:scope.controller.signal});if(!scope.busy&&scope.revision===revision)publish({value,error:null});}
   catch(error){if(!scope.controller.signal.aborted&&!scope.busy&&scope.revision===revision)publish({error:'Could not read release information.'});}
   finally{scope.reading=false;}
  };
  const background=()=>{if(!document.hidden&&!window.scrollY&&!document.querySelector('main :focus, main [role="menu"]'))refresh();};
  scope.refresh=refresh;
  refresh();
  const timer=setInterval(background,5*60*1000);
  document.addEventListener('visibilitychange',background);
  return()=>{scope.controller.abort();clearInterval(timer);document.removeEventListener('visibilitychange',background);if(active.current===scope)active.current=null;};
 },[operator,sessionVersion]);
 const scope=active.current;
 const result=operator&&scope?.sessionVersion===sessionVersion&&snapshot?.scope===scope?snapshot:{};
 async function mutate(method,endpoint,json){
  const current=active.current;
  if(!operator||current?.sessionVersion!==sessionVersion||current.busy||current.controller.signal.aborted)return;
  current.busy=true;current.revision++;
  const publish=change=>{if(active.current===current&&!current.controller.signal.aborted)setSnapshot(previous=>({
   ...((previous?.scope===current)?previous:{}),scope:current,...change,
  }));};
  publish({busy:true,error:null});
  try{const value=await api(endpoint,{method,json,signal:current.controller.signal});publish({value,error:null});return active.current===current;}
  catch(error){if(!current.controller.signal.aborted){publish({error:'Could not save release notice settings. Try again.'});}return false;}
  finally{current.busy=false;publish({busy:false});}
 }
 return {...result,operator,refresh:()=>active.current?.refresh?.(),configure:enabled=>mutate('PUT',path,{enabled}),
  dismiss:(kind,version)=>mutate('POST',path+'/dismiss',{kind,version})};
}

export const maintenanceUpdatesHref='#/settings/maintenance/updates';
function openGuide(info,href){
 if(info.interactive_demo){location.hash=maintenanceUpdatesHref;return;}
 if(href)window.open(href,'_blank','noopener,noreferrer');
}

export function ReleaseBanner({notices}){
 const info=notices.value;
 if(!notices.operator||!info)return null;
 const installed=validVersion(info.installed_notice)?info.installed_notice:null;
 const available=validVersion(info.available_notice)?info.available_notice:null;
 const version=installed??available;
 if(!version)return null;
 const kind=installed?'installed':'available';
 const isFeature=installed&&['feature','major'].includes(info.release_kind);
 const title=(info.interactive_demo?'Sample: ':'')+(installed?'Beacon updated to ':'Beacon ')+label(version)+(installed?'':' is available');
 const dismiss=()=>{if(!notices.busy)notices.dismiss(kind,version).then(saved=>{if(saved)requestAnimationFrame(()=>document.getElementById('main-content')?.focus({preventScroll:true}));});return false;};
 if(isFeature)return <Modal key={kind+version} open size="sm" modalHeading={title} primaryButtonText="Got it"
  primaryButtonDisabled={notices.busy} onRequestSubmit={dismiss} onRequestClose={dismiss}>
  <Stack gap={4}>
   <p>{info.interactive_demo?'This is a fictional example of a new feature release.':'This installation has been updated. See the release notes for details.'}</p>
   {Array.isArray(info.release_summary)&&info.release_summary.length>0&&<ul>{info.release_summary.map((item,index)=><li key={index}>{item}</li>)}</ul>}
   {!info.interactive_demo&&<ExternalLink href={notesLink(version)}>Release notes</ExternalLink>}
   {notices.error&&<InlineNotification kind="error" lowContrast hideCloseButton title={notices.error}/>}
  </Stack>
 </Modal>;
 return <Grid fullWidth><Column sm={4} md={8} lg={16}><Stack gap={2}>
  <ActionableNotification key={kind+version} inline lowContrast hasFocus={false} closeOnEscape={false} role="status"
   kind={installed?'success':'info'} title={title}
   subtitle={info.interactive_demo?'Fictional release information.':installed?'Review what changed in this version.':'An update is available. Beacon does not install updates automatically.'}
   actionButtonLabel={info.interactive_demo?'View sample':installed?'Release notes':'How to update'}
   onActionButtonClick={()=>openGuide(info,installed?notesLink(version):updateGuide)}
   aria-label={installed?'Dismiss update confirmation':'Dismiss available update'} onClose={dismiss}/>
  {notices.error&&<InlineNotification kind="error" lowContrast hideCloseButton title={notices.error}/>}
 </Stack></Column></Grid>;
}

export function ReleaseStatus({notices}){
 if(!notices.operator)return null;
 const info=notices.value;
 return <Tile role="region" className="system-issues" aria-labelledby="release-status-title"><Stack gap={4}>
  <h2 id="release-status-title">Beacon updates</h2>
  {!info?<><p>{notices.error??'Checking release information…'}</p>{notices.error&&<div><Button kind="secondary" size="sm" onClick={notices.refresh}>Retry</Button></div>}</>:<>
   {info.interactive_demo&&<p>Fictional release state. No external release check is made.</p>}
   <dl className="record-facts">
    <div><dt>Running version</dt><dd>{label(info.running_version)}</dd></div>
    <div><dt>{info.interactive_demo?'Sample latest release':'Latest verified release'}</dt><dd>{label(info.latest_version)}</dd></div>
    <div><dt>Release check</dt><dd>{phases[info.phase]??'Unavailable'}</dd></div>
    <div><dt>Last successful check</dt><dd>{info.last_checked_at?formatRegionalDateTime(info.last_checked_at):'Not recorded'}</dd></div>
   </dl>
   <p>Checks contact the public GitHub release API at most once per 24 hours. No inventory or installation identifiers are sent. Updates are never installed automatically.</p>
   <Toggle id="beacon-release-check-toggle" labelText="Check for new releases" labelA="Off" labelB="On" toggled={info.enabled===true}
    disabled={!info.can_configure||notices.busy} onToggle={value=>notices.configure(value)}/>
   {!info.interactive_demo&&<Stack gap={2}>
    <ExternalLink href={updateGuide}>How to update</ExternalLink>
    {notesLink(info.running_version)&&<ExternalLink href={notesLink(info.running_version)}>Running version release notes</ExternalLink>}
    {notesLink(info.latest_version)&&info.latest_version!==info.running_version&&<ExternalLink href={notesLink(info.latest_version)}>Latest verified release notes</ExternalLink>}
   </Stack>}
   {notices.error&&<InlineNotification kind="error" hideCloseButton lowContrast title={notices.error}/>}
  </>}
 </Stack></Tile>;
}
