import {createPortal} from 'react-dom';
import {applyCarbonTheme,readLightPreference} from './theme-preference.mjs';
import {passwordPolicyMessage} from './password-policy.mjs';
import './customer-directory-controls.scss';
import {formatRegionalDateTime,regionalDayRange,regionalTimeZone} from './display-datetime.mjs';
import {getRegion,subscribeRegion} from './region-preference.mjs';
import {CustomerSiteValue,siteFilterValue} from './site-id.jsx';
import {deviceTeamLabel,effectiveTeam,effectiveTeamName} from './device-team.mjs';
import {advisoryStatusLabels} from './advisory-status-labels.mjs';
import {TableFilterRadios,useTableFilters} from './table-sidebar.jsx';
import {AdvisoryFilterMultiSelect,AdvisoryPublicationFilter,AdvisoryScope,modelScopeOptions,productScopeOptions} from './advisory-scope.jsx';
import React,{useCallback,useEffect,useLayoutEffect,useId,useRef,useState,useSyncExternalStore} from 'react';
import {servers,changeArea,workspaceAreaHref} from './work-area.mjs';
import {Switcher,Checkmark} from '@carbon/react/icons';
import {createRoot} from 'react-dom/client';
import {Accordion,AccordionItem,Button,Column,ComboBox,ContentSwitcher,DismissibleTag,Dropdown,FeatureFlags,FileUploader,Grid,Header,HeaderGlobalAction,HeaderGlobalBar,HeaderMenuButton,HeaderMenuItem,HeaderName,HeaderNavigation,IconButton,InlineLoading,InlineNotification,Layer,Link,MenuButton,MenuItem,Modal,OverflowMenuItem,PasswordInput,RadioButton,RadioButtonGroup,Select,SelectItem,SideNav,SideNavItems,SideNavLink,SkipToContent,Stack,Switch,Switcher as CarbonSwitcher,SwitcherItem,Tab,TabList,TabPanel,TabPanels,Tabs,Tag,TextArea,TextInput,Theme,Tooltip,Toggletip,ToggletipButton,ToggletipContent,ToastNotification,preview__IconIndicator as IconIndicator} from '@carbon/react';
import {BackLabel} from './back-label.jsx';
import {Add,ArrowRight,Asleep,ChevronDown,Home,BareMetalServer,ShieldAlert,Edit,Partnership,Help,Light,Renew,Settings,Upload,UpToTop,UserAvatar,UserMultiple} from '@carbon/react/icons';
import {FirmwareCatalog,firmwareReleaseForKey,firmwareScopeLabel,matchesInstalledFirmware,releaseProduct} from './parity.jsx';
import {advisorySources,advisorySyncSummary,sourceHistoryLabel,sourceRunDescription,AssessmentJobs,AuditHistory,DeliveryHistory,SourceHealthTable,SyncHistory,SyncHistoryFilter,SyncHistoryPagination,syncHistorySources} from './system-views.jsx';
import {QuickStart} from './quick-start.jsx';
import {ReleaseBanner,useReleaseNotices} from './release-notices.jsx';
import {ManagedAccounts} from './managed-accounts.jsx';
import {ApiTokens} from './api-tokens.jsx';
import {automationApiUiEnabled} from './release-features.mjs';
import {SettingsHub,TeamSettings} from './team-settings.jsx';
import {SettingsNavigation,focusSettingsPage} from './settings-navigation.jsx';
import {HeaderDisclosurePanel} from './header-disclosure.jsx';
import {SourceSettings,microsoftMonthLabel} from './source-settings.jsx';
import {SmtpSettings} from './smtp-settings.jsx';
import {NotificationSettings} from './notification-settings.jsx';
import {EntraSettings} from './entra-settings.jsx';
import {RegionSettings} from './region-settings.jsx';
import {SecuritySettings} from './security-settings.jsx';
import {MaintenanceSettings} from './maintenance-settings.jsx';
import {TlsSettings} from './tls-settings.jsx';
import {AssignmentNotifications,NotificationHistory,notificationsHref,notificationSettingsHref} from './assignment-notifications.jsx';
import {ContactNotificationLink,readAdvisorySubscriptionLink,readContactNotificationLink,EnrollRecovery,readRecoveryLink,RecoveryLink,recoveryPath,RequestRecovery} from './local-recovery.jsx';
import {BatchStatus} from './batch-status.jsx';
import {ExternalLink} from './external-link.jsx';
import {VendorLifecycle,hardwareLifecycleFact} from './cisco-lifecycle.jsx';
import {DirectoryImportReview} from './directory-import.jsx';
import {CustomerCreate,CustomerTeamField,DirectoryEditForm,DirectoryLifecycle,SiteActions,SiteIdField,validSiteId,DeviceEditForm} from './directory-actions.jsx';
import {ModelCatalogue} from './model-catalogue.jsx';
import {RowOverflowMenu,ColumnAlignedDetails,DeviceSelectionButton,OpenRecordLink,FindingNextStep,RowDetailPanel,sortTableRows,TableLoading,TableView,tablePageSizes,useCompactLayout,useDeviceSelection} from './data-table.jsx';
import {collectColumnOptions,matchesColumnFilters} from './column-filters.jsx';
import {ColumnChooser,useTableColumns} from './column-chooser.jsx';
import {visibleFilters} from './column-layout.mjs';
import {fixAvailability,fixAvailabilityKey,fixAvailabilityOptions} from './fix-availability.mjs';
import {advisoryCompactQuery,CompletedCount,formatAdvisoryCount,OpenAdvisory,StatusCount,VulnerabilityOverview,VulnerabilityOverviewLoading} from './live-overview.jsx';
import {CompletedStatusLabel} from './advisory-completion.jsx';
import {FirmwarePicker} from './firmware-picker.jsx';
import {DeviceModelPicker} from './device-model-picker.jsx';
import {deviceCmdbIdLabel} from './device-fields.mjs';
import {isFortios,loadFortios,loadProductReleases,loadVendorCatalogs,installedFirmware,firmwareLabel,advisoryFirmwareLabel,firmwareReleases,versionsForProduct} from './firmware-releases.mjs';
import {advisorySupportNotice,asaInstalledFirmwareLifecycle,confirmedSupportEnded,firmwareLifecycle} from './firmware-lifecycle.mjs';
import {findingExplanation,verifiedFirmwareFix} from './finding-explanation.mjs';
import {canWriteDevice,canRetireDevice,DeviceRecord,LiveDevices,NewLiveDevice} from './live-devices.jsx';
import {AdvisorySeverity,AdvisorySeverityCell,commonScoreLabel,scenarioScoreLabel} from './advisory-severity.jsx';
import {AdvisoryKevStatus,KevTag} from './vulnerability-ui.jsx';
import {advisoryRemediation} from './advisory-remediation.mjs';
import {advisoryAuthentication,advisoryImpactType} from './advisory-vulnerability-summary.mjs';
import {ciscoVendorGuidance} from './cisco-vendor-guidance.mjs';
import {firstFixed} from './first-fixed.mjs';
import {recordedStatusLabels as stateLabels} from './recorded-status-labels.mjs';
import {AssessmentTag,findingAssessment} from './finding-assessment.jsx';
import {advisoryDisambiguators,advisoryProductPreview,advisoryProductLabels,advisoryTitle} from './advisory-titles.mjs';
import {watchLocalActivity} from './local-activity.mjs';
import {aggregateImpact,api,endpoint,perWorkspace,readPages,scopedWorkspaces,workspacePath} from './live-api.mjs';
import {advisoryVendorIds} from './advisory-vendors.mjs';
import {AdvisoryReporting} from './advisory-report.jsx';
import {FindingAssignmentBatch,FindingAssignmentDialog,FindingAssignmentHistory} from './finding-assignment.jsx';
import {MyWork,myWorkHref} from './my-work.jsx';
import {emptyServerUpdatesList,ServerUpdates,serverUpdatesHref} from './server-updates.jsx';
import {hasWindowsFix,WindowsFix,windowsPatchStep} from './windows-fix.jsx';
import {CompactDeviceSummary} from './device-summary.jsx';
import './style.scss';

const safeHref=url=>{try{const u=new URL(url);return u.protocol==='https:'&&!u.username&&!u.password?u.href:undefined;}catch{return undefined;}};
const vendorName=v=>({fortinet:'Fortinet',cisco:'Cisco',microsoft:'Microsoft',juniper:'Juniper',palo_alto:'Palo Alto Networks',ubiquiti:'Ubiquiti',mikrotik:'MikroTik',netgate:'Netgate',extreme:'Extreme Networks',clavister:'Clavister',hpe:'HPE Aruba'})[v]??v;
const label=v=>v?String(v).replaceAll('_',' ').toLowerCase().replace(/^./,x=>x.toUpperCase()):'—';
const advisoryDates=({published,updated})=>[
 published&&'Published '+formatRegionalDateTime(published),updated&&updated!==published&&'Updated '+formatRegionalDateTime(updated),
].filter(Boolean);
const handledStates=new Set(['RESOLVED','NOT_APPLICABLE']);
const reviewStates=new Set(['AWAITING_VERIFICATION','NEEDS_REVIEW','RECHECK_PENDING']);
const advisoryViews=[
 ['all','All'],['remaining','Work remaining'],['completed','Completed'],
];
const defaultAdvisorySort={key:null,direction:'NONE'};
const emptyAdvisoryList={view:'remaining',query:'',publishedRange:'any',publishedFrom:'',publishedTo:'',filters:{},sort:defaultAdvisorySort,position:{page:1,size:25,expanded:[]}};
const severityOrder=['Critical','High','Medium','Low','Unscored'];
const overviewListModes=['attention','kev'];
const advisoryListFromOverview=mode=>({...emptyAdvisoryList,view:'remaining',filters:{
 ...(mode==='kev'?{work:['kev']}:{work:['unresolved','review']}),
}});
const advisoryListLink=source=>severityOrder.includes(source)?'#/advisories/severity/'+source:
 overviewListModes.includes(source)?'#/advisories/overview/'+source:'#/advisories';
const advisoryReturnLink=source=>source==='my-work'?[myWorkHref,'My work']:
 source==='server-updates'?[serverUpdatesHref,'Server updates']:
 source==='notifications'?[notificationsHref,'Notifications']:
 source==='home'?['#/','Overview']:[advisoryListLink(source),'Advisories'];
function scopedPath(path,team,query={}){
 const params=new URLSearchParams(query);
 if(team!==null)params.set('team_scope',team);
 return params.size?path+'?'+params:path;
}
const overviewPath=(team,models=[])=>scopedPath('/api/msp/advisory-status',team,models.map(model=>['assessed_models',model]));
const brandAsset=(kind,light)=>'/brand/beacon-'+kind+'-on-'+(light?'light':'dark')+'.svg';
function BeaconLogo({light,compact=false}){
 return <img className="beacon-logo" src={brandAsset(compact?'mark':'wordmark',light)}
  alt="Beacon" width={compact?64:290} height={64}/>;
}
const headerIconSize=20;
const AccountIcon=()=><UserAvatar size={headerIconSize} aria-hidden="true"/>;
const route=()=>{
 const parts=location.hash.replace(/^#\/?/,'').split('/').map(s=>{try{return decodeURIComponent(s);}catch{return '';}});
 // NetBox remains deferred in this release. Old bookmarks return to Settings.
 if(parts[0]==='settings'&&parts[1]==='netbox'){
  history.replaceState(history.state,'','#/settings');
  return ['settings'];
 }
 return parts;
};
const detailLink=(a,fromSeverity)=>'#/advisories/'+encodeURIComponent(a.id)+(severityOrder.includes(fromSeverity)||overviewListModes.includes(fromSeverity)||fromSeverity==='home'?'/'+fromSeverity:'');
const errorText=e=>e?.status===403?'Access denied or session expired. Reload to check your sign-in.':e?.status===409?'Data changed on the server. Refresh and retry.':e?.code==='RESULT_LIMIT'?'Too many results to load safely. No partial results are shown.':'The request failed. Refresh and retry.';
function PageHeading({title,description,actions,tablePage=false}){
 return <div className={tablePage?"page-head advisories-table-heading":"page-head"}><div>
  <h1>{title}</h1>
  {description&&<p className="page-description">{description}</p>}
 </div>{actions&&<div className="actions">{actions}</div>}</div>;
}
const workspaceHistoryKey='beaconWorkspace';
const isWorkspaceLocation=url=>url.origin===location.origin&&url.pathname===location.pathname&&
 url.search===location.search&&(/^#?\/?$/.test(url.hash)||/^#\/(?:advisories|customers|assets|settings|system|help|my-work|server-updates|notifications|account)(?:\/|$)/.test(url.hash));
function markWorkspaceEntry(previousUrl){
 if(!isWorkspaceLocation(new URL(location.href))||history.state?.[workspaceHistoryKey])return;
 // Mark same-document entries once, so reload and Back/Forward retain their
 // original predecessor. A fresh deep link cannot point back outside Beacon.
 const previous=previousUrl&&new URL(previousUrl);
 history.replaceState({...history.state,[workspaceHistoryKey]:{
  previous:previous&&isWorkspaceLocation(previous)?previous.hash||'#/':null,
 }},'');
}
function Page({title,returnLink,returnThroughHistory=false,actions,description,beforeHeading,afterHeading,children,className,contentColumns={sm:4,md:8,lg:16}}){
 const previous=returnThroughHistory&&history.state?.[workspaceHistoryKey]?.previous;
 const handleBack=previous?event=>{
  if(event.button!==0||event.altKey||event.ctrlKey||event.metaKey||event.shiftKey)return;
  event.preventDefault();
  history.back();
 }:undefined;
 return <Grid fullWidth className={className?"page "+className:"page"}><Column {...contentColumns}>
  {returnLink&&<div className="crumb"><Link href={previous||returnLink[0]} onClick={handleBack}>
   <BackLabel>{previous?'Back':returnLink[2]??('Back to '+returnLink[1])}</BackLabel>
  </Link></div>}
  {beforeHeading}
  {(title||description||actions)&&<PageHeading title={title} description={description} actions={actions}/>}
  {afterHeading}
  {children}
 </Column></Grid>;
}
const SettingsOperator=React.createContext(false);
const SettingsSecurityOperator=React.createContext(false);
const SettingsSsoOperator=React.createContext(false);
const SettingsAudit=React.createContext(true);
function SettingsPage(props){
 const operator=React.useContext(SettingsOperator);
 const securityOperator=React.useContext(SettingsSecurityOperator);
 const ssoOperator=React.useContext(SettingsSsoOperator);
 const auditAllowed=React.useContext(SettingsAudit);
 return <Page {...props} contentColumns={{sm:4,md:8,lg:16}} returnLink={props.returnLink??['#/settings','Settings']} beforeHeading={<SettingsNavigation securityOperator={securityOperator} operator={operator} ssoOperator={ssoOperator} auditAllowed={auditAllowed} current={location.hash}/>}/>;
}
const OverviewPage=Page;
function Notice({message,kind='error'}){return message&&<InlineNotification lowContrast hideCloseButton kind={kind} title={message}/>;}
function LoadFailure({message,onRetry,standalone=false}){
 const content=<Stack gap={3}><Notice message={message}/>{onRetry&&<div><Button kind="secondary" size="sm" onClick={()=>{
  onRetry();if(standalone)document.getElementById('main-content')?.focus({preventScroll:true});
 }}>Retry</Button></div>}</Stack>;
 return standalone?<Page>{content}</Page>:content;
}
function Load({result,children,pending,onRetry,standalone=false}){
 if(result.error){
  const retry=onRetry??result.retry;
  const message=errorText(result.error);
  return <LoadFailure message={retry&&message==='The request failed. Refresh and retry.'?'Could not load this view. Try again.':message} onRetry={retry} standalone={standalone}/>;
 }
 if(!result.value)return pending??<InlineLoading description="Loading from Beacon…" />;
 return children(result.value);
}
// Read-only loads may briefly fail during a web restart or network interruption.
// Limit retries and abort both the wait and any outstanding read when scope changes.
function retryDelay(ms,signal){
 return new Promise(resolve=>{
  if(signal.aborted){resolve();return;}
  const finish=()=>{clearTimeout(timer);signal.removeEventListener('abort',finish);resolve();};
  const timer=setTimeout(finish,ms);
  signal.addEventListener('abort',finish,{once:true});
 });
}
async function loadRead(fn,signal){
 for(const delay of [0,500,1000,2000]){
  if(delay)await retryDelay(delay,signal);
  if(signal.aborted)throw signal.reason;
  try{return await fn(signal);}
  catch(error){
   if(signal.aborted||delay===2000||!(error instanceof TypeError||[502,503,504].includes(error?.status)))throw error;
  }
 }
}
function useLoad(fn,deps){
 const [result,set]=useState(null),[attempt,setAttempt]=useState(0);
 const retry=useCallback(()=>setAttempt(value=>value+1),[]);
 useEffect(()=>{
  const ctl=new AbortController();let alive=true;
  Promise.resolve().then(()=>loadRead(fn,ctl.signal)).then(value=>{if(alive)set({deps,attempt,value});},error=>{if(alive&&!ctl.signal.aborted)set({deps,attempt,error});});
  return()=>{alive=false;ctl.abort();};
 },[...deps,attempt]);
 return result&&attempt===result.attempt&&deps.every((v,i)=>Object.is(v,result.deps[i]))?{...result,retry}:{retry};
}
function microsoftLoginPath(value){
 try{
  const url=new URL(value);
  if(url.protocol==='https:'&&url.pathname==='/auth/login'&&!url.search&&!url.hash&&!url.username&&!url.password)return url.href;
 }catch{/* Existing deployments use the same-origin path. */}
 return '/auth/login';
}
function Login({onLogin,entra=false,localAvailable=false,onForgot,light,microsoftLoginUrl,renewalRequired=false}){
 const showLocal=!entra||localAvailable;
 const [microsoftError]=useState(()=>new URLSearchParams(location.search).get('microsoft'));
 const renewalUnavailable=microsoftError==='renewal-unavailable';
 useEffect(()=>{
  if(!['unavailable','renewal-unavailable'].includes(microsoftError))return;
  const url=new URL(location.href);
  if(url.searchParams.get('microsoft')!==microsoftError)return;
  url.searchParams.delete('microsoft',microsoftError);
  history.replaceState(history.state,'',url);
 },[microsoftError]);
 const [renewing,setRenewing]=useState(false),[renewalError,setRenewalError]=useState(false);
 async function continueSession(){
  setRenewing(true);setRenewalError(false);
  try{await api("/auth/entra/activity",{method:"POST",json:{}});onLogin();}
  catch{setRenewalError(true);}finally{setRenewing(false);}
 }
 const [user,setUser]=useState(''),[password,setPassword]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState('');
 const [setup,setSetup]=useState(false),[newPassword,setNewPassword]=useState(''),[newPasswordError,setNewPasswordError]=useState('');
 const [confirmation,setConfirmation]=useState('');
 const mismatch=confirmation!==''&&newPassword!==confirmation;
 function editCredential(set,value){
  if(setup||busy)return;
  set(value);
  setError('');
 }
 async function submit(e){
  e.preventDefault();
  if(busy)return;
  if(setup&&newPassword!==confirmation){document.getElementById('login-new-password-confirm')?.focus();return;}
  setBusy(true);setError('');setNewPasswordError('');try{
  const result=await api('/auth/local/login',{method:'POST',json:{
   username:user,password,...(setup?{new_password:newPassword}:{}),
  },csrf:false});
  if(result?.login_state==='PASSWORD_SETUP_REQUIRED'){setSetup(true);return;}
  if(result?.login_state==='CHOOSE_DIFFERENT_PASSWORD'){setNewPasswordError('Choose a different password from the one-time password.');return;}
  setPassword('');setNewPassword('');setConfirmation('');onLogin();
 }catch(error){const message=setup?passwordPolicyMessage(error.code):'';if(message){setNewPasswordError(message);requestAnimationFrame(()=>document.getElementById('login-new-password')?.focus());}else setError('Sign-in failed. Check your username and password.');}finally{setBusy(false);}}
 return <div className="sign-in-page"><section className="sign-in-panel" aria-labelledby="sign-in-heading">
  <Stack gap={5}>
   <header>
    <h1 id="sign-in-heading"><BeaconLogo light={light}/></h1>
   </header>
   <div className="sign-in-form"><Stack gap={5}>
    {entra&&microsoftError==='unavailable'&&
     <Notice message="Microsoft sign-in is unavailable. Try again later."/>}
    {entra&&renewalUnavailable&&<Notice message="Microsoft could not authorize session renewal. Sign in again or continue without renewal."/>}
    {renewalRequired&&<Stack gap={3}>
     <Notice kind={renewalError?'error':'info'} message={renewalError?'Microsoft could not verify your session. Try again or sign in again.':'Microsoft verification is required to continue your session.'}/>
     <Button onClick={continueSession} size="md" renderIcon={ArrowRight} disabled={renewing}>{renewing?'Verifying…':'Continue session'}</Button>
    </Stack>}
    {showLocal&&<form onSubmit={submit}>
     <Layer><Stack gap={5}>
      {error&&<Notice message={error}/>}
      <Stack gap={4}>
       <TextInput id="login-user" labelText="Username" autoComplete="username" value={user} readOnly={setup||busy} onChange={e=>editCredential(setUser,e.target.value)} required/>
       <PasswordInput id="login-password" labelText={setup?'One-time password':'Password'} autoComplete="current-password" value={password} readOnly={setup||busy} onChange={e=>editCredential(setPassword,e.target.value)} required/>
       {setup&&<><PasswordInput id="login-new-password" labelText="Choose a password (at least 16 characters)"
        autoComplete="new-password" autoFocus value={newPassword} minLength={16} maxLength={1024}
        invalid={Boolean(newPasswordError)} invalidText={newPasswordError}
        onChange={event=>{setNewPassword(event.target.value);setNewPasswordError('');}} required readOnly={busy}/>
       <PasswordInput id="login-new-password-confirm" labelText="Confirm new password"
        autoComplete="new-password" value={confirmation} maxLength={1024} required readOnly={busy}
        invalid={mismatch} invalidText="The new passwords do not match."
        onChange={event=>setConfirmation(event.target.value)}/></>}
      </Stack>
      <Button type="submit" kind={renewalRequired?'tertiary':'primary'} size="md" disabled={busy} renderIcon={ArrowRight}>{setup?'Set password and sign in':busy?'Signing in…':'Sign in'}</Button>
      {setup&&<Button kind="ghost" size="md" disabled={busy} onClick={()=>{setSetup(false);setNewPassword('');setConfirmation('');setError('');setNewPasswordError('');requestAnimationFrame(()=>document.getElementById('login-user')?.focus());}}><BackLabel>Back to sign in</BackLabel></Button>}
     </Stack></Layer>
    </form>}
    {entra&&<Button href={microsoftLoginPath(microsoftLoginUrl)} kind={showLocal||renewalRequired?'tertiary':'primary'} size="md" renderIcon={ArrowRight}>Sign in with Microsoft</Button>}
    {entra&&renewalUnavailable&&<Button href={microsoftLoginPath(microsoftLoginUrl)+'?renewal=off'} kind="ghost" size="md">Sign in without renewal</Button>}
    {onForgot&&showLocal&&<Button kind="ghost" size="md" onClick={onForgot}>Forgot password?</Button>}
   </Stack></div>
  </Stack>
 </section></div>;
}
const directVendorSource=a=>({hpe:'HPE CSAF',netgate:'Netgate signed advisory'})[a.vendorKey];
const hasCveListEvidence=a=>/^CVE-[0-9]{4}-[0-9]{4,19}$/.test(a.key)&&a.source==='https://www.cve.org/CVERecord?id='+a.key;
function advisorySource(a){
 if(hasCveListEvidence(a))return a.source;
 if(a.vendorKey==='cisco'){
  if(!/^cisco-sa-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$/.test(a.key)||a.key.length>100)return undefined;
  return 'https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/'+a.key;
 }
 if(a.vendorKey!=='fortinet')return a.source;
 if(!/^FG-IR-\d{2}-\d{3,4}$/.test(a.key))return undefined;
 const canonical='https://fortiguard.fortinet.com/psirt/'+a.key;
 return a.referenceSources?.map(safeHref).find(url=>url===canonical)??canonical;
}
const mapAdvisory=v=>({id:v.vendor+':'+v.advisory_id,key:v.advisory_id,title:v.title||v.advisory_id,vendor:vendorName(v.vendor),vendorKey:v.vendor,
 severity:v.advisory_severity?label(v.advisory_severity):'Unscored',cvssBaseScore:v.advisory_cvss_base_score,cvssRating:v.advisory_cvss_rating,product:(v.affected_products??[]).join(', ')||'—',affectedProducts:v.affected_products??[],affectedProductFacets:v.affected_product_facets??[],cves:v.cves??[],
 published:v.published_date,updated:v.updated_date,source:safeHref(v.source_url),summary:v.vendor_summary||v.advisory_description?.text||v.source_descriptions?.[0]?.text,
 kev:v.cisa_kev===true,kevAvailable:typeof v.cisa_kev==='boolean',
 productScopeNeedsReview:v.product_scope_needs_review===true,
 revision:v.content_sha256,referenceSources:(v.source_descriptions??[]).map(r=>r.source_url),archived:true});
const impactToCheck=i=>(i.unresolved_assets??0)+(i.pending_recheck??0)
 +(i.no_product_status_assets??0)+(i.workflow_review_assets??0);
const impactOpen=i=>Math.max(0,(i.open_decisions??i.affected_assets??0)-(i.workflow_review_assets??0));
function AdvisoryCount({value}){
 return <span className={value>0?'advisory-remaining-positive':'advisory-count-secondary'}>{value==null?'–':formatAdvisoryCount(value)}</span>;
}
function AdvisoryCountStatus({status}){
 if(status==='No assessment results')return <Tooltip description="No assessment results" align="top">
  <span className="advisory-count-secondary" tabIndex={0}>Not assessed</span>
 </Tooltip>;
 return <span className="advisory-count-secondary">{status}</span>;
}
function CompactAdvisoryCounts({remaining,completed,status}){
 if(status)return <AdvisoryCountStatus status={status}/>;
 return <span className="advisory-impact">
  {remaining>0&&<StatusCount label={advisoryStatusLabels.remaining}><AdvisoryCount value={remaining}/></StatusCount>}
  <StatusCount label="Completed"><CompletedCount value={completed} remaining={remaining}/></StatusCount>
 </span>;
}
function SourceAdvisoryLink({advisory}){
 const url=advisorySource(advisory);
 const name=advisory.source==='https://www.cve.org/CVERecord?id='+advisory.key?'CVE List':(({fortinet:'Fortinet PSIRT',cisco:'Cisco Security Advisory',hpe:'HPE Aruba security advisory',netgate:'Netgate security advisory'})[advisory.vendorKey]??'View source advisory');
 return url?<ExternalLink href={url}>{name}</ExternalLink>:null;
}
function useAdvisoryEvidence(advisory){
 const available=hasFortinetEvidence(advisory)||((hasCveListEvidence(advisory)||directVendorSource(advisory)||advisory.vendorKey==='microsoft')&&Boolean(advisory.revision));
 return useLoad(signal=>available?
  api(endpoint('advisories',advisory.vendorKey,advisory.key,'revisions',advisory.revision),{signal}):Promise.resolve({}),
  [advisory.id,advisory.revision,available]);
}
function AdvisoryConsequence({advisory}){
 const revision=useAdvisoryEvidence(advisory);
 const impacts=revision.value?.advisory_facts?.impacts??[];
 const normalize=value=>value.toLowerCase().replace(/\s*\([^)]*\)\s*$/,'').replaceAll('-',' ').trim();
 const impact=impacts.length===1?impacts[0]:null;
 if(!impact||normalize(advisory.title).includes(normalize(impact)))return null;
 return <span data-advisory-consequence>{impact}</span>;
}
function VendorRemediation({revision,remediation,showGuidance,paginate}){
 const {rows,commonProducts,explicitCve,incomplete}=remediation;
 const title='Affected and fixed versions';
 const headers=[
  ...(!commonProducts?[['products','Product',false]]:[]),
  ...(explicitCve?[['cve','CVE',false]]:[]),
  ['affected','Affected versions',false],['fixed','Fixed versions',false],
 ];
 const exceptions=new Map();
 for(const n of remediation.notes.filter(note=>note.kind==='Not applicable')){
  const products=n.products.join(', ');
  const scope=[products===commonProducts?'':products,explicitCve&&n.cve].filter(Boolean).join(' / ');
  if(!exceptions.has(scope))exceptions.set(scope,new Set());
  exceptions.get(scope).add(n.text);
 }
 const tableColumns=rows.length?headers.length:2;
 const formatBranches=branches=>[...branches].sort((a,b)=>a.localeCompare(b,'en',{numeric:true})).join(', ');
 const sharedExceptions=exceptions.get('');
 const scopedExceptions=[...exceptions].filter(([scope])=>scope);
 return <Grid as="section" className="record-heading" aria-label="Vendor recommendations" withRowGap>
  <Column as="section" aria-labelledby="vendor-versions-heading" sm={4} md={tableColumns>2?8:6} lg={tableColumns>3?12:tableColumns===3?8:6}>
  <Stack className="advisory-versions-stack" gap={3}>
   <h2 id="vendor-versions-heading">{title}</h2>
   {revision.error?<p role="status">Versions could not be loaded. Check the source advisory.</p>:
    !revision.value?<TableLoading columns={tableColumns} label="Loading vendor versions" showToolbar={false}/>:
    rows.length>0?<>{commonProducts&&<p>{commonProducts}</p>}
     <TableView id="vendor-remediation" title={title} rows={rows.map(row=>({...row,
      fixed:row.upcoming?<Stack gap={2}>
       <span>{row.fixed}</span><span>Upcoming from vendor: {row.upcoming}</span>
      </Stack>:row.fixed,
     }))} showToolbar={false} pager={paginate} density="compact" headers={headers}/>
     {incomplete&&<small>Some versions or guidance could not be displayed. Check the source advisory.</small>}
    </>:<p>No affected or fixed versions could be displayed. Check the source advisory.</p>}
   {exceptions.size>0&&<section aria-labelledby="vendor-not-applicable-heading">
    <h3 id="vendor-not-applicable-heading">Not applicable</h3>
    {sharedExceptions&&<p>{formatBranches(sharedExceptions)}</p>}
    {scopedExceptions.length>0&&<dl className="record-facts advisory-excluded-versions">
     {scopedExceptions.map(([scope,branches])=><div key={scope}><dt>{scope}</dt><dd>{formatBranches(branches)}</dd></div>)}
    </dl>}
   </section>}
  </Stack>
  </Column>
  {showGuidance&&<Column sm={4} md={6} lg={tableColumns>3?8:{span:8,start:9}}>
   <VendorArticle revision={revision} remediation={remediation}/>
  </Column>}
 </Grid>;
}
// The feed can flatten a Markdown section onto the preceding paragraph.
// Recover known vendor headings there without interpreting arbitrary prose or HTML.
function AdvisorySummaryCopy({text,details=false}){
 const Heading=details?'h2':'h4';
 const lines=text.replace(/\r\n?/g,'\n').replace(
  /[^\S\n]+(#{2,6}[ \t]+(?:workarounds?|solutions?|mitigations?|recommendations?|acknowledg(?:e)?ments?|references?)\s*:[ \t]*)/ig,
  '\n$1'
 ).split('\n');
 const blocks=[];
 let prose=[];
 const paragraph=()=>{
  if(prose.length)blocks.push({text:prose.join(' ')});
  prose=[];
 };
 for(const line of lines){
  const heading=line.match(/^ {0,3}#{1,6}[ \t]+(.+?)\s*$/);
  if(heading){
   paragraph();
   const label=heading[1].replace(/[ \t]+#+[ \t]*$/,'');
   const [title,body]=label.match(/^([^:]+):[ \t]*(.*)$/)?.slice(1)??[label,''];
   blocks.push({heading:title});
   if(body)prose.push(body);
  }else if(!line.trim())paragraph();
  else prose.push(line.trim());
 }
 paragraph();
 return <div className={'advisory-summary-copy'+(details?' advisory-detail-summary':'')}>
  {blocks.map((block,i)=>block.heading?<Heading key={i}>{block.heading}</Heading>:<p key={i}>{block.text}</p>)}
 </div>;
}
function hasFortinetEvidence(a){
 return a.vendorKey==='fortinet'&&!hasCveListEvidence(a)&&/^[a-f0-9]{64}$/.test(a.revision??'');
}
function FortinetGuidance({revision}){
 if(revision.error)return <p role="status">Guidance could not be loaded. Check the source advisory.</p>;
 if(!revision.value)return <InlineLoading description="Loading vendor guidance"/>;
 const facts=revision.value.advisory_facts;
 const {rows,notes,incomplete}=advisoryRemediation(revision.value);
 const conditions=facts?.conditions??[];
 const components=facts?.components??[];
 const advice=notes.filter(n=>['Workaround','Mitigation'].includes(n.kind));
 return <Grid fullWidth withRowGap>
  <Column lg={advice.length?7:8} md={advice.length?3:4} sm={4}><Stack gap={2}>
   <h3>What to check</h3>
   {components.length===1&&<p>Affected component: {components[0]}</p>}
   {conditions.length===1?<p>CVSS conditions: {conditions[0]}</p>:<p>Check the product and installed release against the source advisory.</p>}
   <p>Firmware matching does not verify the device configuration.</p>
  </Stack></Column>
  {advice.length>0&&<Column lg={3} md={2} sm={4}><Stack gap={2}>
   <h3>{[...new Set(advice.map(n=>n.kind))].join(' and ')}</h3>
   <p>See Vendor advisory details for the applicable products and instructions.</p>
  </Stack></Column>}
  {(!rows.length||facts?.guidance||incomplete)&&<Column lg={advice.length?6:8} md={advice.length?3:4} sm={4}><Stack gap={2}>
   <h3>Fixed software</h3>
   {facts?.guidance&&<p>{facts.guidance}</p>}
   {!rows.length&&<p>Check the source advisory for version information.</p>}
   {incomplete&&<p>Some source information could not be displayed.</p>}
  </Stack></Column>}
 </Grid>;
}
const advisoryReportsSupported=a=>advisoryVendorIds.includes(a.vendorKey)&&
 (['juniper','palo_alto','ubiquiti','mikrotik'].includes(a.vendorKey)?hasCveListEvidence(a):!hasCveListEvidence(a));
function AdvisoryOverview({advisory:a,affected=false,canReport=false,reportCustomers=[],exportProps,children}){
 const source=safeHref(a.key?advisorySource(a):a.source);
 const listed=a.kev||affected;
 const compact=useCompactLayout();
 const cves=[...new Set(a.cves.filter(Boolean))];
 const sharedIdentifier=cves.length===1&&a.key===cves[0];
 const [tab,setTab]=useState(0);
 const identifier=sharedIdentifier?cves[0]:a.key;
 const primaryCve=cves[0];
 // The source is reachable without reading the full vendor advisory. Keep a
 // single canonical link, labelled by the vendor ID (or CVE ID).
 const sourceLink=source?<ExternalLink href={source}>{identifier||'Vendor advisory'}</ExternalLink>:identifier;
 return <section className="advisory-overview" aria-label="Advisory overview">
  <Stack gap={4}>
   <div className="advisory-overview-intro">
    <div className="advisory-intro-title">
     {primaryCve&&<p className="advisory-intro-cves">{sharedIdentifier?sourceLink:primaryCve}{cves.length>1&&' +'+(cves.length-1)+' more'}</p>}
     {!primaryCve&&identifier&&<p className="advisory-intro-cves">{sourceLink}</p>}
     <h1 title={a.title}>{advisoryTitle(a)}</h1>
    </div>
    <div className="advisory-identities">
     <span className="advisory-severity-inline" aria-label="Severity"><AdvisorySeverity advisory={a}/></span>
     {commonScoreLabel(a.cvssRating)&&<p>{commonScoreLabel(a.cvssRating)}</p>}
     {a.cvssRating?.kind==='CVSS-BT'&&<p>CVSS 4.0 Base + Threat</p>}
     {listed&&<span className="advisory-kev-inline" aria-label="Known exploitation"><KevTag affected={affected}/></span>}
     {a.published&&<p>Published <time dateTime={a.published}>{formatRegionalDateTime(a.published)}</time></p>}
     {a.updated&&a.updated!==a.published&&<p>Updated <time dateTime={a.updated}>{formatRegionalDateTime(a.updated)}</time></p>}
     {!sharedIdentifier&&primaryCve&&identifier&&<span>{sourceLink}</span>}
     {!identifier&&source&&<span>{sourceLink}</span>}
     {hasCveListEvidence(a)?<p>CVE List</p>:directVendorSource(a)?<p>{directVendorSource(a)}</p>:null}
    </div>
    {(canReport||exportProps)&&a.key&&<div className="advisory-reporting-control">
     <AdvisoryReporting key={a.id} advisory={a} compact={compact} customers={reportCustomers} canReport={canReport} reportUnsupported={!advisoryReportsSupported(a)} exportProps={exportProps}/>
    </div>}
   </div>
   {a.productScopeNeedsReview&&<InlineNotification lowContrast hideCloseButton kind="warning" title="Product scope needs review"
    subtitle="Beacon could not verify all product families. A missing device result does not mean it is unaffected."/>}
   <Tabs selectedIndex={tab} onChange={({selectedIndex})=>setTab(selectedIndex)}>
    <TabList aria-label="Advisory views"><Tab>Devices</Tab><Tab>Vendor advisory</Tab></TabList>
    <TabPanels>
     <TabPanel className="advisory-tab-panel">
      <Stack gap={4}>
       <p className="advisory-exposure-note">{servers?'Recorded builds do not verify device exposure.':'Firmware matching does not verify configuration exposure or upgrade compatibility.'}</p>
       {children}
      </Stack>
     </TabPanel>
     <TabPanel className="advisory-tab-panel">
      {tab===1&&<AdvisoryVendorPanel advisory={a} source={source} cves={cves} listed={listed} sharedIdentifier={sharedIdentifier}/>}
     </TabPanel>
    </TabPanels>
   </Tabs>
  </Stack>
 </section>;
}
function AdvisoryVendorPanel({advisory:a,source,cves,listed,sharedIdentifier}){
 const guide=ciscoVendorGuidance(a);
 const fortinet=hasFortinetEvidence(a);
 const revision=useAdvisoryEvidence(a);
 const data=revision.value;
 const facts=data?.advisory_facts;
 const impacts=facts?.impacts??[];
 const singleImpact=impacts.length===1?impacts[0]:null;
 const type=guide?'Remote code execution':advisoryImpactType(a.title,singleImpact);
 const impact=guide?'Arbitrary code can run on an affected device.':
  impacts.length>1?'Varies across source entries':singleImpact?.length<=180?singleImpact:
   singleImpact?'See vendor guidance':'Not specified';
 const authentication=guide?'Not required':a.vendorKey==='microsoft'&&facts?.privileges?.length===1?facts.privileges[0]:advisoryAuthentication(singleImpact,impacts.length);
 const rating=data?.advisory_cvss_rating??a.cvssRating;
 const kevStatus=listed?'Listed':a.kevAvailable?'Not listed':'Unavailable';
 const structured=Boolean(hasCveListEvidence(a)||directVendorSource(a));
 const showIdentifiers=advisoryTitle(a)!==a.title||cves.length>1||(!sharedIdentifier&&cves.length>0);
 const sourceFacts=[['Type',type],['Authentication',authentication],['Impact',impact]];
 const unspecifiedFacts=!servers&&data!=null&&!revision.error&&sourceFacts.every(([,value])=>value==='Not specified');
 const copy=a.summary||'See the source advisory for the vendor summary.';
 const summary=source?copy.replace(/(?:\s+with the following )?indicators of compromise:\s*$/i,
  phrase=>/^\s*with the following/i.test(phrase)?
   '. Indicators of compromise are listed in the source advisory.':
   'Indicators of compromise are listed in the source advisory.'):copy;
 const ratingKind=rating?.kind==='CVSS-B'?'Base':rating?.kind==='CVSS-BT'?'Base + Threat':rating?.kind;
 return <Stack gap={5} className="vendor-details-content">
  <Grid fullWidth withRowGap className="advisory-vendor-grid">
   <Column sm={4} md={4} lg={8}>
    <Stack gap={5} as="section" aria-label="Vulnerability summary">
     <h2>Vulnerability</h2>
     <dl className="record-facts advisory-vulnerability-facts">
      <div><dt>Product</dt><dd>{a.affectedProducts?.length?a.affectedProducts.join(', '):a.product}</dd></div>
      {(rating||a.cvssBaseScore!=null)&&<div><dt>CVSS</dt><dd>{rating?[rating.cvss_version,ratingKind].filter(Boolean).join(' '):'Base score'}</dd></div>}
      <div><dt>CISA KEV</dt><dd>{kevStatus}</dd></div>
     </dl>
     {unspecifiedFacts?<p>Type, authentication and impact not specified in the source.</p>:
      <dl className="record-facts advisory-source-facts">
       {sourceFacts.map(([name,value])=><div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}
      </dl>}
     <Stack gap={2}>
      <h3>Vendor summary</h3>
      <AdvisorySummaryCopy text={summary} details/>
      {guide&&<div><ExternalLink href={guide.companion}>Related Cisco SSL VPN advisory</ExternalLink></div>}
     </Stack>
     {guide&&<Stack gap={3}>
      <h3>What to check</h3>
      <p>Is SSL VPN or IKEv2 remote access VPN with client services enabled?</p>
      <p>Firmware matching does not verify the device configuration.</p>
      {source&&<div><ExternalLink href={source+'#vulnerableproducts'}>Vulnerable configurations</ExternalLink></div>}
     </Stack>}
     <Accordion size="sm">
      <AccordionItem title="CVSS and identifiers">
       {showIdentifiers&&<dl className="record-facts" aria-label="Advisory identifiers">
        {advisoryTitle(a)!==a.title&&<div className="advisory-original-title"><dt>Original vendor title</dt><dd>{a.title}</dd></div>}
        {cves.length>0&&!sharedIdentifier&&<div><dt>{cves.length===1?'CVE ID':'CVE IDs'}</dt><dd>{cves.join(', ')}</dd></div>}
       </dl>}
       {rating&&<VendorCvssRating rating={rating}/>}
       <p>Listed means CISA has evidence of real-world exploitation. This does not mean your devices are exposed. Not listed does not rule out exploitation.</p>
       <div><ExternalLink href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA Known Exploited Vulnerabilities catalog</ExternalLink></div>
      </AccordionItem>
     </Accordion>
    </Stack>
   </Column>
   <Column sm={4} md={4} lg={8}>
    <Stack gap={5}>
     {structured?<AdvisoryGuidance advisory={a} revision={revision} compactVendor/>:
      guide?<Stack gap={3}>
       <h2>Remediation and workarounds</h2>
       <p>Cisco lists no workaround.</p>
       <p>Expand a device for its first fixed release. Confirm a compatible upgrade target against the vendor’s guidance.</p>
       <div><ExternalLink href={guide.checker}>Cisco Software Checker</ExternalLink></div>
      </Stack>:fortinet?<FortinetGuidance revision={revision}/>:null}
     {!structured&&!fortinet&&<AdvisoryGuidance advisory={a} revision={revision}/>}
    </Stack>
   </Column>
   {fortinet&&<Column sm={4} md={8} lg={16}><AdvisoryGuidance advisory={a} revision={revision}/></Column>}
  </Grid>
 </Stack>;
}

function VendorCvssRating({rating}){
 const scenario=scenarioScoreLabel(rating);
 const scenarios=Array.isArray(rating.scenarios)?rating.scenarios.filter(item=>typeof item?.value==='string'&&item.value.trim()):[];
 const facts=<dl className="record-facts" aria-label={scenario?undefined:'Vendor CVSS rating'}>
  <dt>Vendor CVSS {rating.cvss_version} {rating.kind}</dt>
  <dd>{rating.score.toFixed(1)} ({label(rating.severity)})</dd>
  {scenario&&<><dt>Score scope</dt><dd>{scenario}; not a general rating.</dd>
   <dt>Published scenario scores</dt><dd>{rating.scenario_count}</dd>
  </>}
  {rating.vector&&<><dt>CVSS vector</dt><dd>{rating.vector}</dd></>}
 </dl>;
 if(!scenario)return facts;
 return <Stack as="section" aria-label="Vendor CVSS rating" gap={3}>
  {facts}
  {scenarios.length>0&&<Stack gap={2}>
   <h3>{scenarios.length===1?'Selected scenario':'Selected scenarios'}</h3>
   {scenarios.map((item,index)=><p key={index} lang={typeof item.lang==='string'?item.lang:undefined}>{item.value}</p>)}
  </Stack>}
 </Stack>;
}

function AdvisoryGuidance({advisory,revision,compactVendor=false}){
 const direct=directVendorSource(advisory);
 if(direct){
  if(revision.error)return <p role="status">Vendor advisory evidence could not be loaded.</p>;
  if(!revision.value)return <InlineLoading description="Loading vendor advisory evidence"/>;
  const groups=revision.value.affected_version_groups??[],solutions=revision.value.direct_vendor_solutions??[];
  return <Stack gap={4}>
   {compactVendor?<h2>Affected and fixed versions</h2>:<h3>{direct}</h3>}
   {!compactVendor&&revision.value.advisory_cvss_rating&&<VendorCvssRating rating={revision.value.advisory_cvss_rating}/>}
   <p>Source-declared versions only. Hardware compatibility and configuration exposure are not verified.</p>
   {revision.value.source_incomplete&&<p>Source evidence is incomplete; review the original vendor advisory.</p>}
   {groups.length?<dl className="record-facts vendor-version-facts">{groups.map((group,index)=><div key={index}><dt>{compactVendor&&groups.length===1?'Affected versions and status':group.product}</dt><dd>{group.versions.join(', ')}{(group.conditions??[]).map((text,i)=><div key={i}>{text}</div>)}</dd></div>)}</dl>:<p>No affected version list is recorded.</p>}
   <h3>{compactVendor?'Remediation':'Published remediation'}</h3>
   {solutions.length?<dl className="record-facts">{solutions.map((solution,index)=><div key={index}><dt>{releaseProduct(solution.product)}</dt><dd>{solution.versions.join(', ')}{solution.cves?.length>0&&<div>{solution.cves.join(', ')}</div>}</dd></div>)}</dl>:<p>No remediation is recorded in this advisory.</p>}
  </Stack>;
 }
 if(hasCveListEvidence(advisory)){
  if(revision.error)return <p role="status">CVE List evidence could not be loaded.</p>;
  if(!revision.value)return <InlineLoading description="Loading CVE List evidence"/>;
  const groups=revision.value.affected_version_groups??[];
  const solutions=revision.value.cvelist_solutions??[];
  return <Stack gap={4}>
   {compactVendor?<h2>Affected and fixed versions</h2>:<h3>CVE List evidence</h3>}
   {revision.value.advisory_title_source==='cna_problem_type'&&<p>Display title derived from the CNA affected products and problem type.</p>}
   {revision.value.advisory_title_source==='cna_description'&&<p>Display title derived from the CNA description.</p>}
   {(revision.value.cvelist_vendor_references??[]).length>0&&<Stack gap={2}>
    <h3>Vendor references</h3>
    {revision.value.cvelist_vendor_references.filter(ref=>safeHref(ref.url)).map(ref=><div key={ref.url}>
     <ExternalLink href={safeHref(ref.url)}>{ref.label}</ExternalLink>
    </div>)}
   </Stack>}
   {!compactVendor&&revision.value.advisory_cvss_rating&&<VendorCvssRating rating={revision.value.advisory_cvss_rating}/>}
   <p>Source-declared versions only. Hardware compatibility and configuration exposure are not verified.</p>
   {groups.length?<dl className="record-facts vendor-version-facts">{groups.map((group,index)=><div key={index}><dt>{compactVendor&&groups.length===1?'Affected versions and status':group.product}</dt><dd>{group.versions.join(', ')}{(group.conditions??[]).map((condition,i)=><div key={i}>{condition}</div>)}</dd></div>)}</dl>:<p>No affected version list is recorded.</p>}
   {revision.value.cvelist_evidence_truncated&&<p>Some entries are omitted here. See the original CVE record for the complete evidence.</p>}
   <h3>{compactVendor?'Remediation':'Published remediation'}</h3>
   {solutions.length?solutions.map((text,index)=><AdvisorySummaryCopy key={index} text={text} details/>):<p>No remediation is recorded in this CVE entry.</p>}
  </Stack>;
 }
 const facts=revision.value?.advisory_facts;
 const display=values=>values?.length===1?values[0]:values?.length>1?'Varies across source entries':null;
 const metadata=[
  ['Updated',advisory.updated!==advisory.published?formatRegionalDateTime(advisory.updated,{fallback:null}):null],
  ['Affected component',display(facts?.components)],
  ['Exploitation conditions (CVSS)',display(facts?.conditions)],
  ['Vendor-reported impact',display(facts?.impacts)],
 ].filter(([,value])=>value);
 const hasVersions=advisory.vendorKey==='fortinet'&&Boolean(advisory.revision);
 const remediation=advisoryRemediation(revision.value);
 const showGuidance=(facts?.impacts?.length??0)>1||remediation.notes.some(n=>n.kind!=='Not applicable');
 if(!metadata.length&&!hasVersions&&ciscoVendorGuidance(advisory))return null;
 return <Stack gap={5} className="advisory-guidance">
  {metadata.length>0&&<Stack gap={3}>
   <h3>Technical details</h3>
   <dl className="record-facts advisory-identifiers" aria-label="Vendor advisory details">
    {metadata.map(([name,value])=><React.Fragment key={name}><dt>{name}</dt><dd>{value}</dd></React.Fragment>)}
   </dl>
  </Stack>}
  {hasVersions&&<VendorRemediation revision={revision} remediation={remediation}
   showGuidance={showGuidance} paginate={remediation.rows.length>tablePageSizes[0]}/>}
  {metadata.length===0&&!hasVersions&&!ciscoVendorGuidance(advisory)&&<p>No vendor guidance could be displayed.</p>}
 </Stack>;
}

function VendorArticle({revision,remediation}){
 const impacts=revision.value?.advisory_facts?.impacts??[];
 const groups=new Map();
 for(const n of remediation.notes.filter(note=>note.kind!=='Not applicable')){
  if(!groups.has(n.kind))groups.set(n.kind,new Map());
  const group=groups.get(n.kind);
  const qualifiers=[n.products.join(', '),remediation.explicitCve&&n.cve].filter(Boolean).join(' / ');
  const key=n.key;
  if(!group.has(key))group.set(key,{qualifiers,text:[]});
  group.get(key).text.push(n.text);
 }
 return <section aria-labelledby="vendor-recommendations-heading">
   <h2 id="vendor-recommendations-heading">Vendor recommendations</h2>
   <Stack gap={5}>
    {impacts.length>1&&<section aria-label="Vendor-reported impacts">
     <h3>Vendor-reported impacts</h3><ul>{impacts.map(impact=><li key={impact}>{impact}</li>)}</ul>
    </section>}
    {[...groups].map(([kind,group])=><section aria-label={kind} key={kind}>
     <h3>{kind}</h3>
     <Stack gap={4}>{[...group].map(([key,{qualifiers,text}])=><div key={key}>
      {qualifiers&&<small>{qualifiers}</small>}
      <p className="vendor-guidance-copy">{text.join('\n')}</p>
     </div>)}</Stack>
    </section>)}
   </Stack>
 </section>;
}
function AdvisorySummary({advisory:a,compact=false}){
 const ref=useRef(null);
 const products=a.product==='—'?[]:a.product.split(', ');
 const [clipped,setClipped]=useState(false);
 useLayoutEffect(()=>{
  if(compact)return;
  const row=ref.current?.closest('tr')?.previousElementSibling;
  const cell=row?.querySelector('[data-table-column="product"]');
  const label=cell?.querySelector('.megatable-product-preview');
  function measure(){setClipped(!label||label.scrollWidth>label.clientWidth);}
  measure();
  if(!label)return;
  const observer=new ResizeObserver(measure);
  observer.observe(label);
  document.fonts?.addEventListener('loadingdone',measure);
  return ()=>{observer.disconnect();document.fonts?.removeEventListener('loadingdone',measure);};
 },[a.product,compact]);
 const hasShortLabels=advisoryProductLabels(a).some((label,index)=>label!==products[index]);
 const showProducts=products.length>0&&(compact||products.length>2||clipped||hasShortLabels);
 return <RowDetailPanel className="advisory-list-expansion"><ColumnAlignedDetails firstColumn={compact?'advisory':'cve'} fallbackColumn="advisory" secondColumn={showProducts?'product':null}
  first={<section ref={ref} aria-label="Summary"><h3 className="advisory-preview-heading">Summary</h3><AdvisorySummaryCopy text={a.summary||'See the source advisory for the vendor summary.'}/>
   {compact&&<p className="megatable-summary-meta">Vendor: {a.vendor}</p>}
   {(compact?a.cves.length>0:a.cves.length>1)&&<p className="megatable-summary-meta">{compact?'CVE: ':'Other CVEs: '}{(compact?a.cves:a.cves.slice(1)).join(', ')}</p>}
   {advisoryDates(a).filter(date=>compact||!date.startsWith('Published ')).map(date=><p className="megatable-summary-meta" key={date}>{date}</p>)}
   <SourceAdvisoryLink advisory={a}/>
  </section>}
  second={showProducts&&<section aria-label="Affected products"><h3 className="advisory-preview-heading">Affected products</h3>
   <ul className="advisory-preview-products">{products.map(product=><li key={product}>{product}</li>)}</ul>
  </section>}/></RowDetailPanel>;
}
const sourceDefinitions=[
 {key:'fortinet',name:'Fortinet',source:'Fortinet PSIRT feed'},
 {key:'cisco',name:'Cisco',source:'Cisco PSIRT change index'},
];
const archiveSource={key:'cvelist',name:'CVE List',source:'Official CVE List V5 (retained snapshot)'};
const selectedSourceDefinitions=context=>context?.cve_list_lab?[archiveSource]:context?.source_details_by_vendor?[
 ...sourceDefinitions,{key:'microsoft',name:'Microsoft',source:'Microsoft MSRC'},
 ...[{key:'hpe',name:'HPE Aruba',source:'HPE Aruba official CSAF'}, {key:'netgate',name:'Netgate',source:'Netgate signed security advisories'}].filter(({key})=>context.source_details_by_vendor[key]),
 ...(context.archive_modules?[
 {key:'juniper',name:'Juniper',source:'Juniper CVE List evidence'},
 {key:'palo_alto',name:'Palo Alto Networks',source:'Palo Alto Networks CVE List evidence'},
 {key:'ubiquiti',name:'Ubiquiti',source:'Ubiquiti CVE List evidence'},
 ...(context.source_details_by_vendor.mikrotik?[{key:'mikrotik',name:'MikroTik',source:'MikroTik CVE List evidence'}]:[]),
 {...archiveSource,source:'Official CVE List V5 (shared download)'}]:[])
 ]:context?.archive_modules?[...sourceDefinitions,archiveSource]:sourceDefinitions;
function MicrosoftStatus(){
 const result=useLoad(signal=>api('/api/sources/msrc',{signal}),[]);
 const state=result.value;
 const text=result.error?'Unavailable':!state?'Checking…':state.module_paused?'Paused':state.queued?'Queued: '+microsoftMonthLabel(state.queued):
  state.status==='FAILED'?'Sync failed: '+microsoftMonthLabel(state.month):state.success?
   (Date.now()-Date.parse(state.success)>7*86400000?'Stale: ':'Last sync: ')+microsoftMonthLabel(state.month):'No releases synced';
 return <Link href="#/settings/sources">MSRC: {text}</Link>;
}
function SourceStatus(){
 const context=useLoad(signal=>api('/api/context',{signal}),[]);
 const records=context.value?advisorySources(context.value,selectedSourceDefinitions(context.value)):[];
 const summary=context.error?{kind:'unknown',label:'Unavailable'}:
  !context.value?{kind:'in-progress',label:'Checking'}:advisorySyncSummary(records);
 return <div className="source-status-summary">
  <IconIndicator kind={summary.kind} label={'Advisory sync: '+summary.label}/>
  <Toggletip align="bottom-end" autoAlign highContrast={false} border dropShadow>
   <ToggletipButton className="source-status-toggle" label="Sync details">Sync details<ChevronDown size={16} aria-hidden="true"/></ToggletipButton>
   <ToggletipContent>
    {context.error?<p>Sync status could not be loaded.</p>:!context.value?<p>Checking sync status…</p>:
     <>{records.map(record=>{
      const last=record.lastSuccess;
      const detail=sourceRunDescription(record);
      return <section key={record.id} aria-label={record.name+' source'}>
       <h3>{record.name}</h3>
       <IconIndicator kind={record.health.kind} label={record.health.label}/>
       {detail&&<p>{detail}</p>}
       <p>Last successful sync: {last?formatRegionalDateTime(last):'not recorded'}</p>
       <p>Last attempt: {record.lastRun?formatRegionalDateTime(record.lastRun):'not recorded'}</p>
       {record.history?.mode==='separate'&&<p>History: {sourceHistoryLabel(record)}</p>}
       {record.history?.mode==='combined'&&<p>History: included in this sync</p>}
      </section>;
     })}</>}
   </ToggletipContent>
  </Toggletip>
 </div>;
}
const advisoryWorkOptions=[
 ['kev','Open KEV matches'],['unresolved','Unresolved'],['review','Needs review'],['completed','Completed'],
];
const advisoryWorkChoices=advisoryWorkOptions.map(([value,label])=>({value,label}));
const publicationPeriods=[
 ['any','Any date'],['7','Last 7 days'],['30','Last 30 days'],['90','Last 90 days'],['custom','Custom'],
];
const stockholmDate=new Intl.DateTimeFormat('sv-SE',{
 timeZone:'Europe/Stockholm',year:'numeric',month:'2-digit',day:'2-digit',
});
function publicationBounds(range,from,to){
 if(range==='any')return ['', ''];
 if(range==='custom')return [from,to];
 const today=stockholmDate.format(new Date());
 const start=new Date(today+'T00:00:00Z');
 start.setUTCDate(start.getUTCDate()-Number(range)+1);
 return [start.toISOString().slice(0,10),today];
}
function ResponsiveTableLoading({desktop,compact=1,label,showToolbar}){
 return <TableLoading columns={useCompactLayout()?compact:desktop} label={label} showToolbar={showToolbar}/>;
}
function AdvisoriesTableLoading(){
 return <TableLoading columns={useCompactLayout(advisoryCompactQuery)?3:11} label="Loading advisories"/>;
}
function AdvisoryDevicesLoading(){
 return <ResponsiveTableLoading desktop={9} compact={2} label="Loading assessed devices"/>;
}
const advisoryFilterDefinitions=[
 {key:'severity',label:'Severity',options:['Critical','High','Medium','Low','Unscored'],value:r=>r.a.severity},
 {key:'kev',label:'CISA KEV',single:true,options:['Listed in KEV','No listed CVE'],value:r=>r.kevListed?'Listed in KEV':'No listed CVE'},
 {key:'vendor',label:'Vendor',value:r=>({value:r.a.vendorKey,label:r.a.vendor,vendor:r.a.vendorKey})},
 {key:'product',label:'Advisory product',value:r=>productScopeOptions(r.a,advisoryProductLabels)},
];
// Keep the Carbon control in the toolbar layout even when there is no update.
// A hidden control is neither focusable nor exposed to assistive technology.
function StatusUpdate({overview}){
 const pending=Boolean(overview.pending);
 function apply(){
  overview.apply();
  requestAnimationFrame(()=>{
   const region=document.querySelector('main .scenario-table-scroll');
   (region??document.getElementById('main-content'))?.focus({preventScroll:true});
  });
 }
 return <>
  <span role="status" className="cds--visually-hidden">{pending?'Updated results available. Choose Show updated results.':''}</span>
  <span className="status-update-slot" style={{visibility:pending?'visible':'hidden',flex:'none'}}>
   <IconButton kind="ghost" size="lg" label="Show updated results" align="bottom-end" autoAlign onClick={apply}>
    <Renew size={20} aria-hidden="true"/>
   </IconButton>
  </span>
 </>;
}
function AdvisoryList({statusAction,cases,initialSeverity,listSource,kevAvailable,state,update,impact,statusScope}){
 const {view,query,filters,sort,position,publishedRange,publishedFrom,publishedTo}=state;
 const work=filters.work??[];
 const compact=useCompactLayout(advisoryCompactQuery);
 // Keep the approved small desktop fields; use Carbon's native large hit areas
 // on mobile and coarse-pointer devices rather than custom control sizing.
 const filterSize=useCompactLayout('(width < 42rem), (pointer:coarse)')?'lg':'sm';
 const {filterOpen,filterButton,workspace,trigger}=useTableFilters("Advisory filters","Filter advisories");
 const setPosition=change=>update(old=>({position:change(old.position)}));
 const setCriteria=changes=>update(old=>({...changes,position:{...old.position,page:1}}));
 const selectedModels=filters.model??[];
 const filteredStatus=useAdvisoryStatus(selectedModels.length>0&&statusScope.active,statusScope.sessionVersion,statusScope.workspaces,statusScope.team,statusScope.refresh,statusScope.catalog,JSON.stringify([...selectedModels].sort()));
 const modelImpact={value:filteredStatus.value?.items,error:filteredStatus.error};
 const scopeImpact=selectedModels.length?modelImpact:impact;
 const message=scopeImpact.error?'Status unavailable':'Loading status…';
 const pending=scopeImpact.value?null:message;
 const waiting=Boolean(pending&&(selectedModels.length||view!=='all'||work.length||filters.kev?.length||
  (sort.direction!=='NONE'&&['remainingCount','completedCount'].includes(sort.key))));
 const impactByAdvisory=new Map((scopeImpact.value??[]).map(group=>[group.vendor+':'+group.advisory_id,group]));
 const [from,to]=publicationBounds(publishedRange,publishedFrom,publishedTo);
 const invalidRange=Boolean(from&&to&&from>to);
 const resettable=publishedRange!=='any'||Object.values(filters).some(values=>values.length);
 const rows=waiting?[]:cases.flatMap(item=>{
 const measured=impactByAdvisory.get(item.id);
 if(selectedModels.length&&!measured)return [];
 const a=measured?.hasOpenKevMatch&&!item.kev?{...item,kev:true}:item;
 if(invalidRange||(from||to)&&(!a.published||(from&&a.published<from)||(to&&a.published>to)))return [];
 if(initialSeverity&&a.severity!==initialSeverity)return [];
 const products=advisoryProductLabels(a);
 if(![a.title,advisoryTitle(a),a.key,a.vendor,a.product,...products,...a.cves].join(' ').toLowerCase().includes(query.trim().toLowerCase()))return [];
 const openCount=measured?impactOpen(measured):undefined;
 const reviewCount=measured?impactToCheck(measured):undefined;
 const remainingCount=measured?openCount+reviewCount:undefined;
 const completedCount=measured?.completedAssets;
 const tracked=remainingCount>0||completedCount>0;
 if((view==='remaining'&&!(remainingCount>0))||
  (view==='completed'&&!(remainingCount===0&&completedCount>0)))return [];
 // A zero summary is evidence from assessed devices; a missing group is not.
 const status=pending??(!measured?'No assessment results':!tracked&&completedCount===0?'No matches':
  !tracked?'No assessment results':null);
 const workMatches={
  kev:Boolean(measured?.hasOpenKevMatch)&&(openCount>0||reviewCount>0),
  unresolved:openCount>0,
  review:reviewCount>0,
  completed:completedCount>0,
 };
 if(work.length&&!work.some(value=>workMatches[value]))return [];
 return {
 id:a.id,a,compactHref:detailLink(a,listSource),published:formatRegionalDateTime(a.published),cve:<span title={a.cves.join(', ')||undefined}><span className="advisory-cve-id">{a.cves[0]||'—'}</span>{a.cves.length>1&&<small>+{a.cves.length-1} more</small>}</span>,advisory:<><span className="advisory-title-with-tag"><span className="megatable-advisory-title" title={a.title}>{advisoryTitle(a)}</span>{compact&&a.kev&&<KevTag/>}</span>
 {compact&&<div className="compact-advisory-meta"><AdvisorySeverityCell advisory={a}/><CompactAdvisoryCounts remaining={remainingCount} completed={completedCount} status={status}/></div>}</>,vendor:a.vendor,
 product:<span title={a.product}><span className="megatable-product-preview">{advisoryProductPreview(a,2)}</span>{products.length>2&&<small>+{products.length-2} more</small>}</span>,
 kevListed:a.kev,kev:<AdvisoryKevStatus listed={a.kev} available={a.kevAvailable}/>,severity:<AdvisorySeverityCell advisory={a}/>,remainingCount:status?<AdvisoryCountStatus status={status}/>:<AdvisoryCount value={remainingCount}/>,
 completedCount:status?<span className="advisory-count-secondary">–</span>:<CompletedCount value={completedCount} remaining={remainingCount}/>,
 open:<OpenAdvisory advisory={a} href={detailLink(a,listSource)}/>,
 sortValues:{severity:['Critical','High','Medium','Low','Unscored'].indexOf(a.severity),advisory:advisoryTitle(a),product:a.product,cve:a.cves[0],published:a.published,remainingCount,completedCount}
 };
 }).sort((left,right)=>
  (right.a.published??'').localeCompare(left.a.published??'')||left.id.localeCompare(right.id));
 const definitions=advisoryFilterDefinitions.filter(filter=>filter.key!=='kev'||kevAvailable);
 const optionRows=cases.map(a=>({a,vendor:a.vendor}));
 const setColumn=(key,values)=>update(old=>({filters:{...old.filters,[key]:values},position:{...old.position,page:1}}));
 const resetFilters=()=>setCriteria({publishedRange:'any',publishedFrom:'',publishedTo:'',filters:{},sort:defaultAdvisorySort});
 const chooseView=next=>update(old=>({
  view:next,filters:{...old.filters,work:[]},sort:defaultAdvisorySort,
  position:{...old.position,page:1,expanded:[]},
 }));
 const resetAndFocus=()=>{resetFilters();filterButton.current?.focus();};
 const heading=<div className="page-head"><div><h1>Advisories</h1></div><div className="actions">{initialSeverity&&<Link href="#/advisories">Clear severity filter</Link>}{servers?<MicrosoftStatus/>:<SourceStatus/>}</div></div>;
 const filterOptions={...Object.fromEntries(definitions.map(filter=>[filter.key,collectColumnOptions(optionRows,filter)])),model:modelScopeOptions(impact.models,vendorName)};
 const activeTags=[
  ...(work.length?[['Work: '+(work.length===1?advisoryWorkOptions.find(([value])=>value===work[0])?.[1]:work.length+' selected'),()=>setColumn('work',[])]]:[]),
  ...(publishedRange!=='any'?[['Published: '+publicationPeriods.find(([value])=>publishedRange===value)?.[1]]]:[]),
  ...[...definitions,{key:'model',label:'Assessed model'}].filter(filter=>filters[filter.key]?.length).map(filter=>{
   const values=filters[filter.key], option=filterOptions[filter.key]?.find(item=>item.value===values[0]);
   return [filter.label+': '+(values.length===1?(option?.label??(filter.key==='vendor'?vendorName(values[0]):filter.key==='severity'||filter.key==='kev'?values[0]: '1 selected')):values.length+' selected'),filter.single?null:()=>setColumn(filter.key,[])];
  }),
 ];
 const viewSwitcher=<div className={`advisory-view-switcher cds--layout cds--layout--density-${compact?"condensed":"normal"}`}>
  <ContentSwitcher lowContrast aria-label="Advisory view" size="sm"
   selectedIndex={advisoryViews.findIndex(([key])=>key===view)} onChange={({name})=>chooseView(name)}>
   {advisoryViews.map(([key,text])=><Switch key={key} name={key} text={text}
    aria-label={text} aria-controls="megatable-advisories-table-region"/>)}
  </ContentSwitcher>
 </div>;
 return <Page>
 {heading}
 {compact&&<div className="advisory-page-scope">{viewSwitcher}</div>}
 {workspace(resetFilters,<Stack gap={7}>
     <AdvisoryScope size={filterSize} options={filterOptions} filters={filters} onChange={setColumn} vendorName={vendorName}
      modelsLoading={!impact.value&&!impact.error} modelsError={impact.error} modelsTruncated={impact.modelsTruncated}/>
     <Stack gap={5}>
      <AdvisoryFilterMultiSelect size={filterSize} label="Severity" options={filterOptions.severity} selected={filters.severity??[]}
       onChange={values=>setColumn('severity',values)}/>
      <AdvisoryFilterMultiSelect size={filterSize} label="Work" options={advisoryWorkChoices} selected={work}
       onChange={values=>setColumn('work',values)}/>
      {kevAvailable&&<TableFilterRadios label="CISA KEV" value={filters.kev?.[0]??''}
       options={ [['','Any'],...filterOptions.kev.map(option=>[option.value,option.label])] } onChange={value=>setColumn('kev',value?[value]:[])}/>}
     </Stack>
     <Stack gap={4}>
      <AdvisoryPublicationFilter size={filterSize} value={publishedRange} options={publicationPeriods} onChange={value=>setCriteria({publishedRange:value})}/>
     {publishedRange==='custom'&&<div className="advisory-publication-dates" role="group" aria-label="Custom publication dates">
      <TextInput id="advisory-published-from" labelText="From date (Stockholm)" type="date" value={publishedFrom}
       onChange={event=>setCriteria({publishedFrom:event.target.value})}/>
      <TextInput id="advisory-published-to" labelText="To date (Stockholm)" type="date" value={publishedTo} invalid={invalidRange}
       invalidText="The end date must be on or after the start date."
       onChange={event=>setCriteria({publishedTo:event.target.value})}/>
      {(publishedFrom||publishedTo)&&<Button kind="ghost" onClick={()=>{
       setCriteria({publishedFrom:'',publishedTo:''});
       document.getElementById('advisory-published-from')?.focus();
      }}>Clear dates</Button>}
     </div>}
     </Stack>
  </Stack>,
 <TableView id="megatable-advisories" compactQuery={advisoryCompactQuery} stickyColumns scrollResetKey={JSON.stringify([view,work,publishedRange,publishedFrom,publishedTo])} bulkExpand compactSearch externalFilters compactColumns={['advisory','open']} title="Advisories" primaryColumn="advisory" rows={rows} countLabels={waiting?undefined:['advisory','advisories']} totalCount={cases.length} search={query} onSearch={query=>setCriteria({query})}
 toolbarHeader={<>
  {selectedModels.length>0&&<p className="cds--label">Counts reflect selected assessed models. Advisory details retain all devices in the selected team.</p>}
  {pending&&!waiting&&(scopeImpact.error?<Notice message="Status unavailable. Reload to retry."/>:<InlineLoading description={message}/>)}
  {!filterOpen&&activeTags.length>0&&<div className="active-filters column-filter-summary advisory-active-filters" role="group" aria-label="Active advisory filters">
    {activeTags.map(([label,remove])=>remove?<DismissibleTag key={label} text={label} title={'Remove '+label} dismissTooltipLabel={'Remove '+label}
     onClose={()=>{remove();requestAnimationFrame(()=>filterButton.current?.focus());}}/>:<Tag key={label} type="gray">{label}</Tag>)}
    <Button kind="ghost" size="sm" onClick={resetAndFocus}>Reset filters</Button>
  </div>}
 </>}
 toolbarLeading={<>{!compact&&<div className="advisory-toolbar-switcher">{viewSwitcher}</div>}{selectedModels.length?<StatusUpdate overview={filteredStatus}/>:statusAction}</>}
 tools={trigger}
 emptyMessage={waiting?<span role="status">{scopeImpact.error?(selectedModels.length?'Model assessments unavailable. Reload to retry or clear the model filter.':'Status unavailable. Reload to retry, or select All advisories to browse.'):message}</span>:invalidRange?'Choose a valid publication range.':
   selectedModels.length?'No advisories with recorded assessments match these filters. This does not establish safety.':query||resettable||initialSeverity?'No advisories match these filters.':
   view==='completed'?'No completed advisories in this scope.':
   view==='remaining'?'No advisories with work remaining in this scope.':'No advisories available.'}
 emptyAction={!waiting&&!invalidRange&&(resettable&&!(view!=='all'&&query.trim())?<Button kind="ghost" size="sm" onClick={resetAndFocus}>Reset advisory filters</Button>:
  view!=='all'&&<Button kind="ghost" size="sm" onClick={()=>{chooseView('all');requestAnimationFrame(()=>{
   document.querySelector('.advisory-view-switcher [aria-selected="true"]')?.focus();
  });}}>{query.trim()?'Search all advisories':'Show all advisories'}</Button>)}
 filterDefinitions={definitions} filterSelection={filters}
 sortState={sort} onSort={value=>setCriteria({sort:value})} listPosition={position} setListPosition={setPosition}
 headers={compact?
  [['advisory','Advisory'],['cve','CVE'],['vendor','Vendor'],['product','Product',false],['severity','Severity'],['remainingCount',advisoryStatusLabels.remaining],['completedCount','Completed'],['published','Published'],['open','Open',false]]:
  [['cve','CVE ID'],['advisory','Advisory title'],['severity','Severity'],['kev','CISA KEV',false],['vendor','Vendor'],['product','Product',false],['remainingCount',advisoryStatusLabels.remaining],['completedCount','Completed'],['published','Published'],['open','Open',false]]}
 expandHint={expanded=>expanded?'Hide summary':'Show summary'} expandedLabel={r=>'Summary for '+r.a.key} expand={({a})=><AdvisorySummary advisory={a} compact={compact}/>}/>
 )}
 </Page>;
}
function FirmwareObservation({row,onClose,onSaved}){
 const current=firmwareLabel(row.vendor,row.product,row.version,row.model);
 const product=releaseProduct(row.product);
 const options=versionsForProduct(vendorName(row.vendor),product,row.model).filter(release=>firmwareLabel(row.vendor,row.product,release,row.model)!==current);
 const [version,setVersion]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState('');
 const eligible=version!==row.version&&options.includes(version)&&!busy;
 async function save(){
  if(!eligible)return;
  setBusy(true);setError('');
  try{
   await api(workspacePath(endpoint('assets',row.asset_id,'version'),row.tenant_id),{method:'PATCH',
    json:{expected_version:row.version,new_version:version}});
   onSaved('Firmware saved. Reassessment queued.');
  }catch(e){setError(errorText(e));}finally{setBusy(false);}
 }
 return <Modal open size="sm" modalHeading={'Record installed firmware for '+row.hostname}
  primaryButtonText="Save firmware" secondaryButtonText="Cancel" primaryButtonDisabled={!eligible}
  onRequestClose={()=>{if(!busy)onClose();}} onRequestSubmit={save} selectorPrimaryFocus="#advisory-firmware">
  <Stack gap={4}>
   <dl className="record-facts">
    <div><dt>Product</dt><dd>{product}</dd></div>
    <div><dt>Previously recorded</dt><dd>{current}</dd></div>
   </dl>
   <FirmwarePicker id="advisory-firmware" formatVersion={v=>firmwareLabel(row.vendor,row.product,v,row.model)} items={options} value={version} onChange={setVersion}/>
   <p>Updates Beacon’s recorded version, not the device. Queues a new assessment without closing this advisory.</p>
   <Notice message={error}/>
  </Stack>
 </Modal>;
}
function ModelObservation({row,onClose,onSaved}){
 const id=useId(),initial=row.model_display??row.model??'';
 const [model,setModel]=useState(initial),[busy,setBusy]=useState(false),[error,setError]=useState('');
 const name=model.trim();
 const eligible=Boolean(name&&name!==initial&&!busy);
 async function save(){
  if(!eligible)return;
  setBusy(true);setError('');
  try{
   await api(workspacePath(endpoint('assets',row.asset_id,'identity'),row.tenant_id),{method:'PATCH',
    json:{expected_hostname:row.hostname,hostname:row.hostname,expected_site_id:row.site_id,site_id:row.site_id,
     model:{expected:row.model??null,name}}});
   onSaved('Model saved. Reassessment queued.');
  }catch(e){setError(errorText(e));}finally{setBusy(false);}
 }
 return <Modal open size="sm" modalHeading={'Change model for '+row.hostname}
  primaryButtonText="Save model" secondaryButtonText="Cancel" primaryButtonDisabled={!eligible}
  onRequestClose={()=>{if(!busy)onClose();}} onRequestSubmit={save} selectorPrimaryFocus={'#'+CSS.escape(id)}>
  <Stack gap={4}>
   <dl className="record-facts">
    <div><dt>Product</dt><dd>{releaseProduct(row.product)}</dd></div>
    <div><dt>Previously recorded</dt><dd>{initial||'—'}</dd></div>
   </dl>
   <DeviceModelPicker id={id} workspace={row.tenant_id} vendor={row.vendor} family={releaseProduct(row.product)}
    value={model} onChange={setModel} disabled={busy} allowCatalogManagement={false}/>
   <p>Saving updates the device in Inventory and queues a fresh assessment.</p>
   <Notice message={error}/>
  </Stack>
 </Modal>;
}
function StatusHistory({history}){
 return <Load result={history}>{({items})=>items.length?<Stack as="ul" gap={4}>
  {items.map(e=>{
   const time=formatRegionalDateTime(e.created_at,{fallback:null});
   return <li key={e.id}>
    <strong>{stateLabels[e.state]??label(e.state)}</strong>
    <small>{e.actor_label??'Operator'}, {time?<time dateTime={e.created_at}>{time} {regionalTimeZone()}</time>:'Not recorded'}</small>
    <p>{e.reason}</p>
    {e.ticket_reference&&<p>Reference: {e.ticket_reference}</p>}
   </li>;
  })}
 </Stack>:<p>No status changes recorded.</p>}</Load>;
}
function workflowPath(f){
 return workspacePath(endpoint('findings',f.asset_id,f.vendor,f.vendor_advisory_id,'workflow'),f.tenant_id);
}
function useWorkflowHistory(f){
 const url=workflowPath(f);
 return useLoad(signal=>api(url,{signal}),[url,f.workflow_state,f.latest_revision_sha256,f.latest_asset_fingerprint]);
}
function DeviceStatusLog({row,launcher,onClose}){
 const launcherRef=useRef(launcher);
 return <Modal open passiveModal size="sm" modalHeading="Work history"
   launcherButtonRef={launcherRef} selectorPrimaryFocus=".cds--modal-close"
   hasScrollingContent aria-label="Work history" onRequestClose={onClose} onKeyDownCapture={event=>{
    if(event.key==='Escape'){event.preventDefault();event.stopPropagation();onClose();}
   }}>
   <Stack gap={4}>
    <p>{row.hostname}</p>
    <Stack gap={2}><h4>Status changes</h4><DeviceStatusEvents finding={row}/></Stack>
    {row.assignee!==undefined&&<Stack gap={2}><h4>Assignment changes</h4><FindingAssignmentHistory finding={row}/></Stack>}
   </Stack>
 </Modal>;
}
function DeviceStatusEvents({finding}){
 const history=useWorkflowHistory(finding);
 return <StatusHistory history={history}/>;
}
function Workflow({row,initialState,onClose,onSaved}){
 const id=useId(), f=row.f;
 const history=useWorkflowHistory(f);
 const [state,setState]=useState(initialState),[reason,setReason]=useState(''),[ticket,setTicket]=useState('');
 const [pending,setPending]=useState(false),[error,setError]=useState('');
 const canSave=!pending&&row.nextStates.includes(state)&&history.value&&reason.trim();
 async function save(){
  if(!canSave)return;
  setPending(true);setError('');
  try{
   await api(workflowPath(f),{method:'POST',json:{state,reason:reason.trim(),ticket_reference:ticket.trim()||null,
    expected_event_id:history.value.items[0]?.id??null,expected_revision_sha256:f.latest_revision_sha256,
    expected_asset_fingerprint:f.latest_asset_fingerprint}});
   onSaved('Status saved for '+row.host+'.');
  }catch(e){setError(errorText(e));}finally{setPending(false);}
 }
 const close=()=>{if(!pending)onClose();};
 return <FeatureFlags flags={{'enable-focus-wrap-without-sentinels':true}}>
  <Modal open size="md" modalHeading="Change status" modalLabel={<span>{row.host}</span>}
   modalAriaLabel={'Change status for '+row.host}
   primaryButtonText={pending?'Saving status…':'Save status'} secondaryButtonText="Cancel"
   selectorPrimaryFocus={'#'+CSS.escape(id+'-reason')} primaryButtonDisabled={!canSave}
   onRequestClose={close} onRequestSubmit={save}
   onKeyDownCapture={event=>{if(event.key==='Escape'){event.preventDefault();event.stopPropagation();close();}}}>
   <p>{row.customer}. Current status: <strong>{row.decision}</strong></p>
   <Select id={id+'-state'} labelText="New status" value={state} disabled={pending} onChange={e=>setState(e.target.value)}>
    <SelectItem value="" text="Choose status" disabled/>
    {row.nextStates.map(option=><SelectItem key={option} value={option} text={stateLabels[option]}/>)}
   </Select>
   <TextArea id={id+'-reason'} labelText="Reason (required)" maxLength={2000}
    readOnly={pending} value={reason} onChange={e=>setReason(e.target.value)}/>
   <TextInput id={id+'-ticket'} labelText="Change or ticket reference (optional)" maxLength={200}
    readOnly={pending} value={ticket} onChange={e=>setTicket(e.target.value)}/>
   {!history.value&&!history.error&&<InlineLoading description="Checking latest device status…"/>}
   <Notice message={error||(history.error?'Status history could not be loaded. Reopen this dialog to retry.':'')}/>
  </Modal>
 </FeatureFlags>;
}
const viewFor=row=>['verify','pending'].includes(row.bucket)?'review':row.bucket==='affected'?'affected':
 row.bucket==='unaffected'?'unaffected':'complete';
const statusViews=[['all','Assessed devices'],['remaining',advisoryStatusLabels.remaining],['complete','Completed'],['unaffected','Not affected']];
function DeviceStatusFilter({counts,value,onChange,compact}){
 const options=statusViews.map(([key,name])=>[key,name+' ('+(key==='remaining'?counts.affected+counts.review:counts[key])+')']);
 return <div className="advisory-status-filter">
  {compact?<Select id="device-status-filter" labelText="Filter by device status" value={value}
   onChange={e=>onChange(e.target.value)}>
   {options.map(([key,text])=><SelectItem key={key} value={key} text={text}/>)}
  </Select>:<ContentSwitcher lowContrast size="sm" aria-label="Filter by device status"
   selectedIndex={Math.max(0,options.findIndex(([key])=>key===value))} onChange={({name})=>onChange(name)}>
    {options.map(([key,text])=><Switch key={key} name={key} text={text} aria-controls="megatable-devices-table-region"/>)}
   </ContentSwitcher>}
 </div>;
}
function DeviceTeamProgress({rows}){
 const compact=useCompactLayout();
 const groups=Map.groupBy(rows,row=>effectiveTeam(row.f));
 if(groups.size<2)return null;

 const summaries=[...groups].sort(([a],[b])=>a===null?1:b===null?-1:a.localeCompare(b))
  .map(([team,devices])=>{
   const counts=Map.groupBy(devices,viewFor);
   return {id:JSON.stringify(team),team:team??'Unassigned',total:devices.length,affected:counts.get('affected')?.length??0,
    review:counts.get('review')?.length??0,complete:counts.get('complete')?.length??0,unaffected:counts.get('unaffected')?.length??0};
  });
 return <Accordion size="sm" className="device-status-summary">
  <AccordionItem title="Progress by team">
  <TableView id="team-progress" title="Progress by team" density="compact" showToolbar={false}
   rowHeader="team" pager={false} compactColumns={['team']}
   headers={[[ 'team','Team',false],['affected','Unresolved',false],['review','Needs review',false],
    ['complete','Completed',false],['unaffected','Not affected',false],['total','Assessed devices',false]]} rows={compact?summaries.map(row=>({...row,team:
    <Stack gap={2}><strong>{row.team}</strong><span>
     <StatusCount label={advisoryStatusLabels.unresolved}>{row.affected}</StatusCount>, <StatusCount label={advisoryStatusLabels.review}>{row.review}</StatusCount>, <StatusCount label="Completed">{row.complete}</StatusCount>, <StatusCount label="Not affected">{row.unaffected}</StatusCount>
    </span></Stack>,
   })):summaries}/>
  </AccordionItem>
 </Accordion>;
}

const baseFindingHeaders=[['host','Device'],['customer','Customer / Site'],['model','Model'],['firmware','Installed firmware'],['firstFixed','First fixed'],['assessment','Assessment'],['assignee','Assignee'],['decision','Status'],['product','Product'],['reason','Reason'],['team','Team'],['assetCode',deviceCmdbIdLabel],['vendor','Vendor'],['platform','Platform'],['edition','Edition']];
const findingColumnRequired=['host','decision','assignee'];
const findingHeaders=servers?baseFindingHeaders.map(([k,label,...args])=>[k,({firmware:'Installed build',firstFixed:'Fixed build',model:'Edition'})[k]??label,...args]):baseFindingHeaders;
const defaultFindingColumns=servers?['host','customer','firmware','firstFixed','assessment','assignee','decision']:['host','customer','model','firmware','firstFixed','assessment','assignee','decision'];
function findingStatusReason(row,bucket){
 if(servers)return row.evaluation_stale?(row.windows_stale_reason||'Reassessment pending'):row.reason;
 if(bucket==='pending')return ({
  ASSET:'Inventory changed',ADVISORY:'Advisory was revised',ASSET_AND_ADVISORY:'Inventory and advisory changed',
 })[row.recheck_reason]||'Previous assessment is no longer current';
 if(verifiedFirmwareFix(row))return 'Firmware includes the vendor fix';
 if(row.workflow_state==='NEEDS_REVIEW')return 'Previous decision needs review';
 if(row.workflow_state==='AWAITING_VERIFICATION')return 'Change recorded; needs verification';
 if(row.verification_action==='CHECK_SSL_VPN_HISTORY')return 'Check whether SSL-VPN was ever enabled';
 if(row.verification_action==='CHECK_SSL_VPN_WEB_MODE')return 'Check SSL-VPN Web Mode';
 if(row.verification_action==='CHECK_IKE_OVER_TLS')return 'Check whether IKE over TLS is enabled';
 if(bucket!=='verify')return row.match_state==='NOT_AFFECTED'?'Firmware not affected':'—';
 if(!row.version||/^(unknown|not specified|n\/a)$/i.test(row.version.trim()))return 'Check installed firmware';
 return ({
  'unsupported installed version or build':'Check installed firmware or build',
  'unsupported canonical product':'Check product in Inventory',
  'advisory has no FortiOS product status':'Vendor did not list FortiOS version status',
  'platform or edition mapping is not verified for this product':'Check platform or edition in Inventory',
 })[row.reason]||'Review vendor guidance to confirm applicability';
}
function DeviceStatusSelect({row,disabled,onChangeStatus}){
 const id=useId(),control=useRef(null);
 const [resetKey,setResetKey]=useState(0);
 const tone=viewFor(row)==='complete'?'completed':undefined;
 const label=tone?<CompletedStatusLabel>{row.decision}</CompletedStatusLabel>:row.decision;
 if(!row.nextStates.length||disabled)return <span className="advisory-device-status-text" data-status-tone={tone}>{label}</span>;
 const name='Change status for '+row.host;
 return <Dropdown key={resetKey} className="advisory-device-status-select" data-status-tone={tone}
  id={id} hideLabel size="sm" autoAlign titleText={name} aria-label={name}
  label={label} selectedItem={null} items={row.nextStates} itemToString={option=>stateLabels[option]??row.decision}
  onChange={({selectedItem:next})=>{
   if(!row.nextStates.includes(next))return;
   onChangeStatus({row,next,restoreFocus:()=>{
    setResetKey(value=>value+1);
    requestAnimationFrame(()=>control.current?.focus({preventScroll:true}));
   }});
  }} ref={control}/>;
}
function LifecycleValue({value,details,subject}){
 const hardware=subject==='Model'?hardwareLifecycleFact(details):null;
 return <span className="advisory-lifecycle-value"><span>{value}</span>
  {confirmedSupportEnded(details)&&<Tag as="span" type="gray" size="sm"><span aria-hidden="true">EoS</span>
   <span className="cds--visually-hidden">{subject} end of support</span></Tag>}
  {hardware?.ended&&<Tag as="span" type="gray" size="sm"><span aria-hidden="true">HW EOL</span><span className="cds--visually-hidden">Model hardware end of life</span></Tag>}
 </span>;
}
function FindingRowActions({row,scope,compact,disabled,onOpen}){
 const button=useRef(null);
 const f=row.f;
 const canEdit=!f.retired_at&&(scope?.can_edit_devices===true||canWriteDevice(scope));
 const canModel=!servers&&canEdit&&Boolean(f.site_id&&f.product);
 const canFirmware=canEdit&&!f.evaluation_stale&&f.workflow_state!=='RECHECK_PENDING'&&
  versionsForProduct(row.vendor,row.product,f.model).some(release=>firmwareLabel(row.vendor,row.product,release,f.model)!==row.firmware);
 const name='Actions for '+row.host;
 const open=kind=>onOpen({kind,row:f,launcher:button.current});
 return <RowOverflowMenu ref={button} aria-label={name} iconDescription={name} size={compact?"md":"sm"}
  disabled={disabled}>
  {canModel&&<OverflowMenuItem itemText="Change model" onClick={()=>open('model')}/>}
  {canFirmware&&<OverflowMenuItem itemText="Change firmware" onClick={()=>open('firmware')}/>}
  {scope?.can_record===true&&f.assignee!==undefined&&<OverflowMenuItem
   itemText={f.assignee?'Change assignee':'Assign'} onClick={()=>open('assignment')}/>}
  <OverflowMenuItem itemText="View work history" hasDivider={canModel||canFirmware||scope?.can_record===true&&f.assignee!==undefined}
   onClick={()=>open('history')}/>
 </RowOverflowMenu>;
}
function CompactDeviceHost({row,disabled,onChangeStatus,showProduct,showModel,showFirmware,showTeam,assignment,actions}){
 return <CompactDeviceSummary hostname={row.host}
  actions={<><DeviceStatusSelect row={row} disabled={disabled} onChangeStatus={onChangeStatus}/>
   {disabled?React.cloneElement(actions,{disabled:true}):actions}</>}
  context={<CustomerSiteValue customer={row.customer} code={row.siteCode==='—'?null:row.siteCode} name={row.site}/>}
  fields={[
   ['Assignee',assignment],
   ...(showProduct?[['Product',row.product]]:[]),
   ...(showModel?[['Model',<LifecycleValue value={row.model} details={row.f.model_lifecycle} subject="Model"/>]]:[]),
   ...(showFirmware?[[servers?'Installed build':'Installed firmware',<LifecycleValue value={row.displayFirmware} details={row.firmwareLifecycle} subject={servers?'Installed build':'Installed firmware'}/>]]:[]),
   ...(showTeam?[['Team',row.team]]:[]),
  ]}/>;
}

function FindingDetails({row,advisory,isDisplayed}){
 const f=row.f;
 const pending=f.evaluation_stale||f.workflow_state==='RECHECK_PENDING';
 const inventoryChanged=pending&&f.recheck_reason!=='ADVISORY';
 const basisLabel=inventoryChanged?'Current inventory (recorded values)':'Assessment basis (recorded inputs)';
 const incompatible=!pending&&f.lifecycle_action==='NO_COMPATIBLE_VENDOR_FIX_LISTED';
 const vendorFix=incompatible?f.cisco_vendor_fix_reference:null;
 const fixed=pending||incompatible?null:firstFixed(advisory,f);
 const explanation=findingExplanation(f,row.firmware);
 const terminalDecision=({
  NOT_APPLICABLE:'A technician marked this device Not applicable. See Work history for the reason.',
  RESOLVED:'A technician marked this finding Resolved. See Work history for the action taken.',
  ACCEPTED_RISK:'A technician accepted the risk. See Work history for the reason.',
 })[f.workflow_state];
 const lifecycleNext=!pending&&f.lifecycle_action==='NO_COMPATIBLE_PATCH'&&row.bucket==='affected'
  ?f.model_lifecycle?.state==='end_of_support'
    ?'Plan replacement. Cisco does not list a compatible patch for this model.'
    :'No compatible patch is listed for this model. Check Cisco’s migration guidance.'
  :incompatible&&row.bucket==='verify'
   ?'Confirm whether the device is affected. No compatible fix is listed; if affected, review replacement options.'
   :null;
 const winreFix=servers&&!pending&&f.component_fix?.kind==='winre'&&hasWindowsFix(f.component_fix.kb,f.component_fix.fixed_build);
 const windowsFix=servers&&!pending&&hasWindowsFix(f.fix_kb,f.fixed_build);
 const shownUpdate=winreFix?{kb:f.component_fix.kb,build:f.component_fix.fixed_build,kind:'winre'}:
  {kb:f.fix_kb,build:f.fixed_build,kind:'os'};
 const windowsOpenFix=(windowsFix||winreFix)&&['affected','verify'].includes(row.bucket);
 const nextStep=servers?(pending?'Wait for reassessment.':windowsOpenFix?windowsPatchStep({affected:row.bucket==='affected',review:row.bucket==='verify',hasFix:true,kind:shownUpdate.kind}):row.bucket==='affected'||row.bucket==='verify'?'Verify the installation and Microsoft evidence before deciding.':f.reason):verifiedFirmwareFix(f)?'No further action for this advisory. The recorded firmware includes the fix.':
  explanation.find(([heading])=>heading==='Next step')?.[1]??lifecycleNext??
  explanation.find(([heading])=>heading==='What to check')?.[1]??terminalDecision??
  (row.bucket==='affected'?(fixed?.version?'Verify applicability and model compatibility before choosing an upgrade. Record the running firmware after remediation.':'Verify the vendor’s conditions. If affected, follow vendor remediation and record the running firmware after the change.'):
   row.bucket==='verify'?'Check the installed firmware and vendor conditions before deciding whether this device is affected.':
   'No further action for this advisory.');
 const reasons=servers?(pending?[]:[['Assessment',f.reason]]):explanation.filter(([heading])=>heading==='Firmware assessment'||heading.startsWith('Why '));
 const verifiedFix=verifiedFirmwareFix(f)?f.fixed_firmware_from:null;
 const evidence=pending?[]:explanation.filter(([heading])=>heading.startsWith('Vendor’s ')||heading==='Fixed firmware'&&!verifiedFix);
 const scope=f.matched_firmware_scopes??[];
 const scopeHeading=f.match_state==='AFFECTED'?'Vendor’s affected versions':'Vendor’s unaffected versions';
 if(!pending&&scope.length&&row.assessment!=='Needs verification'&&!evidence.some(([heading])=>heading===scopeHeading)){
  evidence.push([scopeHeading,scope.join(', ')]);
 }
 const inputs=servers?[]:[
  ['vendor','Vendor',row.vendor,row.vendor],['product','Product',row.product,row.product],
  ['model','Model',f.model,row.model],['firmware',servers?'Installed build':'Installed firmware',f.version,row.displayFirmware],
  ['platform','Platform',f.platform,row.platform],['edition','Edition',f.edition,row.edition],
 ].flatMap(([key,label,raw,display])=>{
  if((key==='platform'||key==='edition')&&!raw)return [];
  if(!isDisplayed(key))return [[label,raw||'Not recorded']];
  if(raw&&raw!==display)return [[label,raw]];
  return [];
 });
 const evaluatedSource=safeHref(f.source_url);
 const source=evaluatedSource&&![advisorySource(advisory),advisory.source].includes(evaluatedSource)?evaluatedSource:null;
 const evaluatedAt=formatRegionalDateTime(f.evaluated_at,{fallback:null});
 const showFixed=!verifiedFix&&Boolean(fixed&&(fixed.version||!isDisplayed('firstFixed')));
 const showModelLifecycle=advisorySupportNotice(f.model_lifecycle)||hardwareLifecycleFact(f.model_lifecycle)?.ended===true;
 const showFirmwareLifecycle=advisorySupportNotice(row.firmwareLifecycle);
 const hasFirmware=Boolean(incompatible||showFixed||showModelLifecycle||showFirmwareLifecycle);
 const firstFix=verifiedFix?<span className="finding-fixed-version"><span>Fixed firmware</span>
  <strong>{verifiedFix}</strong><span>or later in the same branch</span></span>:
  showFixed&&fixed.version&&!isDisplayed('firstFixed')?<span className="finding-fixed-version"><span>First fixed</span> <strong>{fixed.version}</strong></span>:null;
 const context=[row.host,row.customer,row.site].filter(value=>value&&value!=='—').join(', ');
 const regionLabel=label=>label+' for '+context;
 const plan=<div className="finding-plan">
    <FindingNextStep context={context} fix={windowsOpenFix?<WindowsFix {...shownUpdate} label/>:firstFix}>{nextStep}</FindingNextStep>
    {hasFirmware&&<Stack as="section" gap={3} aria-label={regionLabel('Firmware and support')}>
     {(incompatible||showModelLifecycle||showFirmwareLifecycle)&&<h4>Firmware and support</h4>}
     {incompatible&&<div><h5>No compatible fix confirmed</h5>
      {vendorFix&&<p>Cisco first fixed: <ExternalLink inline href={vendorFix.source_url} label={'Cisco first fixed: '+vendorFix.version}>{vendorFix.version}</ExternalLink></p>}</div>}
     {showFixed&&<div><h5>{fixed.version?'Fix source':'First fixed'}</h5>
      <p>{fixed.version?fixed.source:fixed.reason}</p></div>}
     {showModelLifecycle&&<div><h5>Model lifecycle</h5><VendorLifecycle details={f.model_lifecycle} vendor={f.vendor}/></div>}
     {showFirmwareLifecycle&&<div><h5>Installed firmware lifecycle</h5><VendorLifecycle details={row.firmwareLifecycle} vendor={f.vendor}/></div>}
    </Stack>}
   </div>;
 const assessmentEvidence=<Stack as="section" gap={3} aria-label={regionLabel('Assessment evidence')}>
    <h4>Assessment evidence</h4>
    {pending?<p><strong>Reassessment pending</strong>{' '}{servers?(f.windows_stale_reason||'The previous result is not current against the verified Windows release catalog.'):(inventoryChanged?'The inventory values shown are current, not the inputs used for the previous result.':'The previous result used an older vendor advisory revision.')}</p>:
     !isDisplayed('assessment')&&<p><strong>{row.assessment}</strong></p>}
    {servers&&<dl className="record-facts">
     {[['Product',releaseProduct(f.product)],['Edition',f.edition],['Platform',f.platform],['Installed build',f.version]].map(([label,value])=><div key={label}><dt>{label}</dt><dd>{value||'Not recorded'}</dd></div>)}
    </dl>}
    {servers&&!pending&&f.windows_evidence&&<dl className="record-facts">
     {[['MSRC product',f.product],['Vendor status',f.windows_evidence.statuses.join(', ')],['Vendor severity',f.windows_evidence.severity.join(', ')],['CVSS',f.windows_evidence.scores.map(([,score])=>score).join(', ')]].filter(([,value])=>value).map(([label,value])=><div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
    </dl>}
    {servers&&f.last_verified_at&&<p>Observed {formatRegionalDateTime(f.last_verified_at)}</p>}
    {(windowsFix||winreFix)&&!windowsOpenFix&&<WindowsFix {...shownUpdate} label/>}
    {(!servers||!windowsFix&&!winreFix)&&reasons.map(([heading,copy])=><p key={heading}>{copy}</p>)}
    {evidence.length>0&&<dl className="record-facts">{evidence.map(([name,value])=><div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}</dl>}
    {pending&&inputs.length>0&&<section aria-label={regionLabel(basisLabel)}>
     <h5>{basisLabel}</h5>
     <dl className="record-facts">{inputs.map(([label,value])=><div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
    </section>}
    {((!pending&&inputs.length>0)||source||evaluatedAt)&&<Accordion className="finding-technical-disclosure" size="sm">
     <AccordionItem title="Technical details">
      {!pending&&inputs.length>0&&<section aria-label={regionLabel(basisLabel)}>
       <h5>{basisLabel}</h5>
       <dl className="record-facts">{inputs.map(([label,value])=><div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
      </section>}
      {(source||evaluatedAt)&&<dl className="record-facts advisory-assessment-provenance">
       {evaluatedAt&&<div><dt>{pending?'Previous assessment':'Evaluated'}</dt><dd><time dateTime={f.evaluated_at}>{evaluatedAt}</time></dd></div>}
       {source&&<div><dt>{pending?'Previous source':'Assessment source'}</dt>
        <dd><ExternalLink href={source}>Vendor advisory</ExternalLink></dd>
       </div>}
      </dl>}
     </AccordionItem>
    </Accordion>}
   </Stack>;
 return <RowDetailPanel className="advisory-row-details">
  <div className="advisory-finding-grid finding-reading-layout" data-firmware-support={hasFirmware||undefined}>
   {plan}{assessmentEvidence}

  </div>
 </RowDetailPanel>;
}
function ReloadDeviceStatus({onReload,pending=false,compact=false}){
 const name=pending?'Reloading device status…':'Reload device status';
 if(compact)return <IconButton kind="ghost" label={name} aria-disabled={pending||undefined}
  onClick={()=>{if(!pending)onReload();}}><Renew size={16}/></IconButton>;
 return <Tooltip align="bottom-end" description="Reloads device assessments saved in Beacon. Does not sync the vendor feed.">
  <Button kind="ghost" size="md" aria-disabled={pending||undefined} onClick={()=>{if(!pending)onReload();}}>
   {name}
  </Button>
 </Tooltip>;
}
function FindingRows({a,affected,items,deviceFallback,sites,directory,reload,reloading,reloadError,onSaved,team,workspaces,focusAsset}){
 const compact=useCompactLayout(advisoryCompactQuery);
 const [status,setStatus]=useState('all'),[query,setQuery]=useState('');
 const [sort,setSort]=useState({key:null,direction:'NONE'});
 const selection=useDeviceSelection('megatable-devices');
 const [filters,setFilters]=useState({});
 const [focusedAsset,setFocusedAsset]=useState(focusAsset??null);
 const [position,setPosition]=useState({page:1,size:tablePageSizes[0],expanded:[]});
 const [batch,setBatch]=useState(null),[single,setSingle]=useState(null);
 const [deviceAction,setDeviceAction]=useState(null);
 function closeDeviceAction(){
  const launcher=deviceAction.launcher;
  setDeviceAction(null);
  requestAnimationFrame(()=>launcher?.focus({preventScroll:true}));
 }
 const batchLauncher=useRef(null),deviceArea=useRef(null),focusAfterSave=useRef(false);
 useLayoutEffect(()=>{
  if(!reloading&&focusAfterSave.current){
   focusAfterSave.current=false;
   if(document.activeElement===document.body)deviceArea.current?.querySelector('#megatable-devices-search')?.focus({preventScroll:true});
  }
 },[items,reloading]);
 function saved(message){
  focusAfterSave.current=true;
  onSaved(message);
  reload();
 }
 const preferences=useTableColumns({storageKey:servers?'beacon-server-advisory-columns-v1':'beacon-advisory-columns-v3',headers:findingHeaders,defaults:defaultFindingColumns,required:findingColumnRequired});
 const visible=preferences.visible;
 const isVisible=key=>visible.some(([name])=>key===name);
 const compactProduct=compact&&isVisible('product'),compactModel=compact&&isVisible('model'),compactFirmware=compact&&isVisible('firmware');
 const isDisplayed=key=>isVisible(key)&&(!compact||['product','model','firmware','team'].includes(key));
 const includesFortinet=(items??[]).some(row=>row.vendor==='fortinet');
 const lifecycle=useLoad(signal=>includesFortinet?api('/api/fortinet-lifecycle',{signal}):Promise.resolve({}),
  [includesFortinet]);
 const siteByScope=new Map((directory.value??[]).filter(s=>s.site_id).map(s=>[JSON.stringify([s.workspace_id,s.site_id]),s]));
 const permissions=new Map(workspaces.map(w=>[w.id,w]));
 const data=(items??[]).map(f=>{
  const stale=f.evaluation_stale||f.workflow_state==='RECHECK_PENDING';
  const assessment=findingAssessment(f);
  const showFixed=servers?!stale&&f.match_state==='NOT_AFFECTED'&&Boolean(f.fixed_build):verifiedFirmwareFix(f);
  const needsReview=assessment==='Needs verification'||(assessment==='Affected'&&reviewStates.has(f.workflow_state));
  const bucket=stale?'pending':showFixed?'handled':assessment==='Not affected'?'unaffected':needsReview?'verify':handledStates.has(f.workflow_state)?'handled':
   f.workflow_state==='ACCEPTED_RISK'?'accepted':'affected';
  const currentStatus=stale?'Reassessment pending':showFixed?'Fixed':bucket==='unaffected'?'Not affected':f.workflow_state==='NEEDS_REVIEW'?'Decision needs review':
   stateLabels[f.workflow_state]??(assessment==='Not affected'?'Not affected':bucket==='verify'?'Needs review':'Unresolved');
  const directorySite=siteByScope.get(JSON.stringify([f.tenant_id,f.site_id]));
  const fallbackSite=directorySite?null:sites.find(s=>s.id===f.site_id);
  const site=directorySite?.site||fallbackSite?.name||'—';
  const siteCode=directorySite?.site_code||fallbackSite?.site_code;
  const customer=directorySite?.workspace||permissions.get(f.tenant_id)?.name||'Customer unavailable';
  const nextStates=permissions.get(f.tenant_id)?.can_record!==true||stale||f.retired_at||assessment==='Not affected'?[]:['INVESTIGATING','PLANNED',...(f.match_state==='AFFECTED'?['RESOLVED','NOT_APPLICABLE']:[])].filter(x=>x!==f.workflow_state);
  const reason=findingStatusReason(f,bucket);
  const vendor=vendorName(f.vendor),product=releaseProduct(f.product);
  const release=installedFirmware(vendor,product,f.version,f.model);
  const firmwareEvidence=asaInstalledFirmwareLifecycle({vendor,product,version:f.version})??
   (release?firmwareLifecycle(release,undefined,lifecycle.value??{}):null);
  return {id:f.asset_id,f,assessment:servers&&showFixed?'Patch covered':assessment,bucket,reason,selectionLabel:f.hostname,disabled:!nextStates.length,nextStates,
   host:f.hostname,site,siteCode:siteCode||'—',team:deviceTeamLabel(f),customer,customerName:customer,
   siteFilter:siteFilterValue(f.tenant_id,f.site_id,siteCode,customer),firstFixed:servers?(f.fixed_build??(f.component_fix?.kind==='winre'?'WinRE '+f.component_fix.fixed_build:'Not confirmed')):firstFixed(a,f)?.version??(!stale&&f.match_state==='NOT_AFFECTED'&&!f.fixed_firmware_from?'Not applicable':'Not confirmed'),sortValues:{team:effectiveTeamName(f)},
   firmware:firmwareLabel(f.vendor,f.product,f.version,f.model),displayFirmware:advisoryFirmwareLabel(f.vendor,f.product,f.version,f.model),firmwareLifecycle:firmwareEvidence,product:releaseProduct(f.product),assetCode:f.external_id||'—',
   vendor:vendorName(f.vendor),model:servers?f.edition:f.model_display||f.model||'—',platform:f.platform||'—',edition:f.edition||'—',
   [fixAvailabilityKey]:fixAvailability(f,firstFixed(a,f)?.version),decision:currentStatus};
 });
 const searchText=query.trim().toLowerCase();
 const searched=data.filter(row=>(!focusedAsset||row.id===focusedAsset)&&
  [row.host,row.site,row.siteCode,row.customer,row.team,row.firmware,row.product,row.reason,row.decision,row.f.assignee?.label]
   .join(' ').toLowerCase().includes(searchText));
 const focusedRow=focusedAsset?data.find(row=>row.id===focusedAsset):null;
 function inStatusView(row,view){
  const bucket=viewFor(row);
  return view==='all'||view===bucket||(view==='remaining'&&(bucket==='affected'||bucket==='review'));
 }
 const filterDefinitions=[{key:'firmware',label:'Firmware'},
  {key:'decision',label:'Status',options:status==='all'?undefined:[...new Set(data
   .filter(row=>inStatusView(row,status)).map(row=>row.decision))].sort()},
  {key:'assessment',label:'Assessment'},
  {key:fixAvailabilityKey,label:'Fix availability',options:servers?fixAvailabilityOptions:fixAvailabilityOptions.filter(label=>label!=='Separate update listed')},
  {key:'customer',label:'Customer',value:row=>({value:row.f.tenant_id,label:row.customerName})},
  {key:'site',label:'Site',value:row=>row.siteFilter,optionScope:(row,active)=>!active.customer?.length||active.customer.includes(row.f.tenant_id)},
  {key:'team',label:'Team'},{key:'product',label:'Product'}].filter(f=>f.key===fixAvailabilityKey||f.key==='site'&&isVisible('customer')||isVisible(f.key));
 const counts={all:0,affected:0,review:0,complete:0,unaffected:0};
 for(const row of searched){
  if(matchesColumnFilters(row,filterDefinitions,filters)){
   counts.all++;
   counts[viewFor(row)]++;
  }
 }
 const rows=searched.filter(row=>inStatusView(row,status)).map(row=>{
  const assignee=row.f.assignee===undefined?'—':row.f.assignee?.label??'Unassigned';
  const actions=<FindingRowActions row={row} scope={permissions.get(row.f.tenant_id)} compact={compact} disabled={reloading} onOpen={setDeviceAction}/>;
  return {
  ...row,sortValues:{...row.sortValues,host:row.host,customer:[row.customer,row.siteCode==='—'?'':row.siteCode],model:row.model,firmware:row.firmware,assessment:row.assessment,decision:row.decision,assignee:row.f.assignee?.label??''},
  assignee,action:actions,
  assessment:<AssessmentTag assessment={row.assessment}/>,
  customer:<CustomerSiteValue customer={row.customer} code={row.siteCode==='—'?null:row.siteCode} name={row.site}/>,
  host:compact?<CompactDeviceHost row={row} disabled={reloading} onChangeStatus={setSingle}
   showProduct={compactProduct} showModel={compactModel} showFirmware={compactFirmware} showTeam={compact&&isVisible('team')} assignment={assignee} actions={actions}/>:row.host,
  model:<LifecycleValue value={row.model} details={row.f.model_lifecycle} subject="Model"/>,
  firmware:<LifecycleValue value={row.displayFirmware} details={row.firmwareLifecycle} subject="Installed firmware"/>,
  decision:<DeviceStatusSelect row={row} disabled={reloading} onChangeStatus={setSingle}/>,
 };
 });
 const canBatch=workspaces.some(workspace=>workspace.can_record)&&data.some(row=>!row.disabled);
 const selecting=canBatch&&selection.enabled;
 const deviceById=new Map(data.map(row=>[row.id,row]));
 const exportSort=visible.some(([key])=>key===sort.key)?sort:{key:null,direction:'NONE'};
 const exportProps=items&&workspaces.some(w=>w.can_export!==false)?{rows:sortTableRows(rows.filter(row=>matchesColumnFilters(row,filterDefinitions,filters)),exportSort).map(row=>deviceById.get(row.id)), columns:visible.filter(([key])=>key!=='assignee').flatMap(col=>col[0]==='customer'?[ ['customerName','Customer'],['siteCode','Site ID'] ]:[col]), subject:'this advisory',filename:a.key,context:[['Advisory',a.key]]}:undefined;
 function review(kind,ids,clear,button){
  const selectedRows=ids.map(id=>deviceById.get(id));
  if(!selectedRows.length||reloading||selectedRows.some(row=>!row?.f.tenant_id||row.disabled))return;
  batchLauncher.current=button;
  setBatch({kind,rows:selectedRows,clear});
 }
 function closeSingle(){
  const restoreFocus=single.restoreFocus;
  setSingle(null);
  restoreFocus();
 }
 function changeStatusView(next){
  setStatus(next);
  setFilters(previous=>{
   if(!previous.decision?.length)return previous;
   const available=new Set(data.filter(row=>inStatusView(row,next)).map(row=>row.decision));
   return {...previous,decision:previous.decision.filter(value=>available.has(value))};
  });
  setPosition(old=>({...old,page:1}));
 }
 return <>
 <AdvisoryOverview advisory={a} affected={affected}
  canReport={advisoryReportsSupported(a)&&workspaces.some(w=>w.can_report??w.can_record===true)} reportCustomers={workspaces} exportProps={exportProps}>
 {items?<><section ref={deviceArea} aria-label="Devices">
 {reloadError&&<Notice message="Device status could not be reloaded. Showing the last loaded data."/>}
 {focusedAsset&&!focusedRow&&<Notice message="This finding is no longer available."/>}
 <TableView id="megatable-devices" compactQuery={advisoryCompactQuery} catalog filterPanel stickyColumns
  routeFilter={focusedRow?{label:'Device: '+focusedRow.host,dismissLabel:'Show all devices',clear:()=>setFocusedAsset(null)}:undefined} scrollResetKey={JSON.stringify([team,status])} bulkExpand density="multiline" title="Devices and customers" rows={rows} countLabels={['device','devices']} totalCount={data.length} search={query} onSearch={setQuery}
  toolbarHeader={(compact||selecting)?<Stack gap={3} className="advisory-device-controls">
   {selecting&&<div className="advisory-devices-heading"><DeviceSelectionButton selecting finish onClick={selection.finish}/></div>}
   {compact&&<DeviceStatusFilter counts={counts} value={status} compact onChange={changeStatusView}/>}
  </Stack>:undefined}
  toolbarLeading={!compact&&<div className="advisory-toolbar-switcher"><DeviceStatusFilter counts={counts} value={status} compact={false} onChange={changeStatusView}/></div>}
  tools={(matched,{closeFilters})=><div className="table-global-actions">
   <ReloadDeviceStatus onReload={reload} pending={reloading} compact/>
   {canBatch&&!selecting&&<DeviceSelectionButton id="megatable-devices-select-devices" selecting={false} onClick={()=>selection.toggle(false,closeFilters)}/>}
   <ColumnChooser headers={findingHeaders} layout={preferences.layout} required={findingColumnRequired}
   reset={preferences.reset} onApply={value=>{const next=preferences.apply(value);setFilters(previous=>visibleFilters(previous,[...next,[fixAvailabilityKey],...(next.some(([key])=>key==='customer')?[['site']]:[])]));}}/>
  </div>}
  filterDefinitions={filterDefinitions} filterSelection={filters} onFilterSelection={setFilters} filterOptionRows={data}
  headers={compact?visible.map(([key,name,sortable])=>[key,key==='host'?'Hostname and status':name,sortable]):[...visible,['action','Actions',false]]} compactColumns={['host']} rowHeader="host"
  selectionScope={JSON.stringify([a.id,team,status,query,filters])}
  sortState={sort} onSort={setSort} listPosition={position} setListPosition={setPosition}
  expandedLabel={row=>'Details for '+row.selectionLabel} expandHint={expanded=>expanded?'Hide device details':'Show device details'}
  expand={row=><FindingDetails advisory={a} row={deviceById.get(row.id)} isDisplayed={isDisplayed}/>}
  batchAction={selecting?[{label:'Change status',review:(...args)=>review('status',...args),disabled:reloading},
   {label:'Change assignee',review:(...args)=>review('assignment',...args),disabled:reloading}]:undefined} batchActionColumns={['host','decision','action']}
  selectionGroup={()=>a.id}/>
 <small>{!items.length&&'No devices have been assessed in this scope. '}No assessment does not mean a device is unaffected.</small>
 </section>
 {team===null&&<DeviceTeamProgress rows={data}/>}
 {batch?.kind==='status'&&<BatchStatus rows={batch.rows} advisory={a} labels={stateLabels}
  onClose={()=>{setBatch(null);requestAnimationFrame(()=>batchLauncher.current?.focus());}}
  onIncomplete={()=>{batch.clear();setBatch(null);reload();}}
  onSaved={count=>{batch.clear();setBatch(null);saved('Status saved for '+count+(count===1?' device.':' devices.'));}}/>}
 {batch?.kind==='assignment'&&<FindingAssignmentBatch rows={batch.rows} launcher={batchLauncher.current}
  onClose={()=>{setBatch(null);requestAnimationFrame(()=>batchLauncher.current?.focus());}}
  onIncomplete={()=>{batch.clear();setBatch(null);reload();}}
  onSaved={message=>{batch.clear();setBatch(null);saved(message);}}/>}

 {single&&<Workflow row={single.row} initialState={single.next} onClose={closeSingle}
  onSaved={message=>{closeSingle();saved(message);}}/>}
 {deviceAction?.kind==='history'&&<DeviceStatusLog {...deviceAction} onClose={closeDeviceAction}/>}
 {deviceAction?.kind==='assignment'&&<FindingAssignmentDialog finding={deviceAction.row} launcher={deviceAction.launcher}
  onStale={reload} onClose={closeDeviceAction} onSaved={message=>{closeDeviceAction();saved(message);}}/>}
 {deviceAction?.kind==='firmware'&&<FirmwareObservation row={deviceAction.row}
  onClose={closeDeviceAction} onSaved={message=>{closeDeviceAction();saved(message);}}/>}
 {deviceAction?.kind==='model'&&<ModelObservation row={deviceAction.row}
  onClose={closeDeviceAction} onSaved={message=>{closeDeviceAction();saved(message);}}/>}
 </>:deviceFallback}
 </AdvisoryOverview>
 </>;
}
function Advisory({a,sites,directory,fromSeverity,team,workspaces,focusAsset}){
 const [version,setVersion]=useState(0),[notice,setNotice]=useState(null),[retained,setRetained]=useState(null);
 const noticeId=useRef(0);
 const findings=useLoad(signal=>scopedWorkspaces(scopedPath('/api/findings',team,{vendor:a.vendorKey,advisory_id:a.key}),workspaces,signal),[a.id,version,team,workspaces]);
 const previous=retained?.id===a.id&&retained.team===team&&retained.workspaces===workspaces?retained.items:null;
 const current=findings.value??previous;
 const reloading=Boolean(previous&&!findings.value&&!findings.error);
 function reload(){
  if(current)setRetained({id:a.id,team,workspaces,items:current});
  setVersion(v=>v+1);
 }
 const affected=(current??[]).some(f=>f.match_state==='AFFECTED'&&!f.evaluation_stale&&f.matched_kev?.length);
 return <Page returnLink={advisoryReturnLink(fromSeverity)}>
  {notice&&<ToastNotification key={notice.id} className="save-toast" kind="success" lowContrast
   title={notice.message} aria-label="Dismiss confirmation" timeout={5000} onClose={()=>setNotice(null)}/>}
  <FindingRows key={JSON.stringify([a.id,focusAsset])} a={a} affected={affected} items={current} focusAsset={focusAsset} sites={sites} directory={directory} team={team} workspaces={workspaces}
   onSaved={message=>setNotice({id:++noticeId.current,message:message||'Status saved to Beacon.'})}
   reload={reload} reloading={reloading} reloadError={findings.error}
   deviceFallback={findings.error?<section aria-labelledby="advisory-load-error-heading">
    <div className="page-title-status advisory-devices-heading">
     <h2 id="advisory-load-error-heading">Devices</h2><ReloadDeviceStatus onReload={reload}/>
    </div>
    <Notice message={errorText(findings.error)}/>
   </section>:<AdvisoryDevicesLoading/>}/>
 </Page>;
}
const csvHeaders={'Content-Type':'text/csv'};
const problemLabels={UNKNOWN_SITE:'Site not found in this workspace.',SITE_DECOMMISSIONED:'This site is decommissioned.',INVALID_SITE_NAME:'Invalid site name.',DUPLICATE_IN_FILE:'Duplicate row in this file.',
 DUPLICATE_EXISTING:'This device already exists. No duplicate was created.',INVALID_ASSET_FIELD:'Invalid device field.',INVALID_COLUMN_COUNT:'Column count differs from the template.'};
const csvHeader=csv=>csv.split(/\r?\n/,1)[0].split(/[,\t]/).map(field=>field.trim().replace(/^"|"$/g,'').toLowerCase());
const directoryFile=csv=>csvHeader(csv).some(field=>/^(customer_code|customer_cmdb_id|kund id)$/.test(field));
const oldInventoryReport=csv=>{const fields=csvHeader(csv);return fields.includes('device')&&fields.includes('installed firmware');};
const importErrors={INVALID_CSV:'This file does not match the import template. Export devices for import or use a matching CSV template.',
 INVALID_DIRECTORY_HEADER:'Use the CSV template with customer references or the tab-separated CMDB export.',
 CUSTOMER_DIRECTORY_LIMIT:'The directory has too many customers for one import.',
 CSV_TOO_MANY_ROWS:'Choose a file with no more than 500 devices.',
 NO_READY_ROWS:'No rows are ready to import.',
 CSV_STATE_CHANGED:'A customer, site or device changed after the preview. Preview the file again.'};
function ImportPage({onImported,fromCustomers=false}){
 const [file,setFile]=useState(null),[preview,setPreview]=useState(null),[pending,setPending]=useState(false),[notice,setNotice]=useState(null),[inputKey,resetInput]=useState(0);
 const capabilities=useLoad(signal=>api('/api/assets/import/capabilities',{signal}),[]);
 const singleAllowed=capabilities.value?.single_customer===true;
 const directoryAllowed=capabilities.value?.directory===true;
 const [directoryReadiness,setDirectoryReadiness]=useState(null);
 const commitReady=Boolean(preview&&(preview.directory?directoryReadiness?.result===preview.result&&directoryReadiness.ready:preview.result.valid_count&&!preview.result.problems.length));
 async function runDirectory(csv,customer_links={},edits={},focusReview=false,update_existing_rows=[],retained=[]){
  if(!directoryAllowed)return;
  setPending(true);setNotice(null);
  try{
   const input={csv,customer_links,edits,...(update_existing_rows.length?{update_existing_rows}:{})};
   const retained_update_keys=Object.fromEntries(retained.filter(row=>row.existing_update_key)
    .map(row=>[row.row,row.existing_update_key]));
   const result=await api('/api/assets/import/directory/preview',{method:'POST',json:{...input,
    ...(Object.keys(retained_update_keys).length?{retained_update_keys}:{})}});
   const retainedRows=retained.length?result.rows.filter(row=>row.updating_existing).map(row=>row.row):[];
   if(retainedRows.length)input.update_existing_rows=retainedRows;
   const released=retained.filter(row=>!retainedRows.includes(row.row)).length;
   if(released)setNotice({kind:'warning',message:released===1?
    'One existing device update was deselected because its match or values changed. Review it before applying.':
    released+' existing device updates were deselected because their matches or values changed. Review them before applying.'});
   setPreview({directory:true,input,result,focusReview});
  }catch(e){setPreview(null);setNotice({message:importErrors[e.code]??(e.status===403?'This account does not have permission to import across customers.':errorText(e))});}
  finally{setPending(false);}
 }
 async function check(e){
  e.preventDefault();if(!file||pending||(!singleAllowed&&!directoryAllowed))return;
  setPreview(null);setNotice(null);
  if(file.size>1_000_000){setNotice({message:'Choose a CSV smaller than 1 MB.'});return;}
  setPending(true);try{
   const bytes=new Uint8Array(await file.arrayBuffer());
   const csv=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
   if(oldInventoryReport(csv)){setNotice({message:'This is a visible-column inventory report, not an import CSV. Use Export devices or complete the current CSV template.'});return;}
   if(directoryFile(csv)){
    if(!directoryAllowed){setNotice({message:'This account can import only into its default customer. Choose a file based on the single-customer template.'});return;}
    await runDirectory(csv);return;
   }
   if(!singleAllowed){setNotice({message:'Use the CSV template with Customer ID for this account.'});return;}

   const result=await api('/api/assets/import/preview',{method:'POST',body:bytes,headers:csvHeaders});
   setPreview({bytes,result});
  }catch(e){setNotice({message:e instanceof TypeError?'Save the file as UTF-8 before importing.':importErrors[e.code]??errorText(e)});}
  finally{setPending(false);}
 }
 async function commit(approved_customers=[],approved_sites=[]){
  if(!preview||pending||!(preview.directory?directoryAllowed:singleAllowed)||(!preview.directory&&(!preview.result.valid_count||preview.result.problems.length)))return;
  setPending(true);setNotice(null);
  try{
   const response=preview.directory?
    await api('/api/assets/import/directory/commit',{method:'POST',json:{...preview.input,
     sha256:preview.result.sha256,approved_customers,approved_sites}}):
    await api('/api/assets/import/commit',{method:'POST',body:preview.bytes,
     headers:{...csvHeaders,'X-Preview-SHA256':preview.result.sha256}});
   const changed=[response.imported_count>0&&response.imported_count+(response.imported_count===1?' device imported':' devices imported'),
    response.updated_count>0&&response.updated_count+(response.updated_count===1?' existing device updated':' existing devices updated')].filter(Boolean);
   setNotice({message:changed.length?changed.join(', ')+'. Advisory evaluation is queued.':'No devices needed changes.',kind:'success'});
   setPreview(null);setFile(null);resetInput(i=>i+1);onImported?.();
  }catch(e){setPreview(null);setNotice({message:importErrors[e.code]??errorText(e)});}finally{setPending(false);}
 }
 return <Page title="Import devices" returnLink={fromCustomers?['#/customers','Customers']:['#/assets','Inventory']} description="Existing devices are skipped unless selected in the CMDB preview.">
  <Stack gap={5} className="import-review">
  {capabilities.error?<Notice message="Import permissions could not be checked. Reload the page to try again."/>:
   !capabilities.value?<p role="status">Checking import permissions…</p>:
   !singleAllowed&&!directoryAllowed?<p>This account does not have permission to import devices from a file.</p>:
   <>
    <Stack gap={3} className="import-template-links">
     {!directoryAllowed&&<p>This account can import devices only into its default customer. Use the single-customer template.</p>}
     {servers&&<><p>Use a stable external ID and an observation timestamp with time zone. Supported installations are conventional x64 LTSC Standard and Datacenter. Exclude Hotpatch.</p><Link href="/windows-server.csv" download>Download Windows Server CSV example</Link></>}
     {!servers&&directoryAllowed&&<Link href="/cmdb-import-template.csv" download>Download CSV template with Customer ID</Link>}
     {!servers&&singleAllowed&&<Link href="/asset-import-template.csv" download>Download single-customer CSV template</Link>}
    </Stack>
    {directoryAllowed&&<p>New customers and sites are only created after you approve them in the preview.</p>}

  <Stack as="form" gap={5} className="inventory-form" onSubmit={check}>
   <FileUploader key={inputKey} labelTitle="CMDB file" labelDescription="CSV or TSV, up to 500 rows" buttonLabel="Choose file" buttonKind={file?"secondary":"primary"} filenameStatus="edit" size="md"
    accept={['.csv','.tsv','.txt','text/csv','text/tab-separated-values']} disabled={pending}
    onChange={e=>{setFile(e.target.files?.[0]??null);setPreview(null);setNotice(null);}}
    onDelete={()=>{setFile(null);setPreview(null);setNotice(null);}}/>
   <div><Button type="submit" size="md" kind={file&&!commitReady?"primary":"secondary"} disabled={!file||pending}>Preview CSV</Button></div>
  </Stack>
  </>}
  <Notice {...notice}/>
  {preview?.directory&&<DirectoryImportReview key={JSON.stringify(preview.input.customer_links)} result={preview.result}
   mappings={preview.input.customer_links} pending={pending} onImport={commit} focusReview={preview.focusReview} onReadiness={setDirectoryReadiness}
   onChooseUpdates={rows=>runDirectory(preview.input.csv,preview.input.customer_links,preview.input.edits,false,rows)}
   onMap={(key,id)=>{
    const links={...preview.input.customer_links};if(id)links[key]=id;else delete links[key];
    runDirectory(preview.input.csv,links,preview.input.edits,true);
   }}
   onEdit={changes=>{
    const edits={...preview.input.edits};for(const [row,fields] of Object.entries(changes))edits[row]={...edits[row],...fields};
    runDirectory(preview.input.csv,preview.input.customer_links,edits,false,[],
     preview.result.rows.filter(row=>row.updating_existing));
   }}/>}
  {preview&&!preview.directory&&<>
   <p role="status">{preview.result.valid_count} of {preview.result.row_count} {preview.result.row_count===1?'row':'rows'} ready to import.</p>
   {[...(preview.result.problems??[]),...(preview.result.warnings??[])].map((p,i)=><p key={i}>Row {p.row}: {problemLabels[p.code]??label(p.code)}</p>)}
   <Button kind={commitReady?"primary":"secondary"} onClick={()=>commit()} disabled={!preview.result.valid_count||!!preview.result.problems.length||pending}>Commit import</Button>
  </>}
  </Stack>
 </Page>;
}
function NewCustomerSite({customer,onCreated}){
 const trigger=useRef(null);
 const [open,setOpen]=useState(false),[name,setName]=useState(''),[pending,setPending]=useState(false),[error,setError]=useState('');
 const [siteCode,setSiteCode]=useState('');
 const close=()=>{if(!pending){setOpen(false);requestAnimationFrame(()=>trigger.current?.focus({preventScroll:true}));}};
 async function save(){
  if(!open||!name.trim()||!validSiteId(siteCode)||pending)return;
  setPending(true);setError('');
  try{
   await api('/api/sites?'+new URLSearchParams({workspace_id:customer.id}),{method:'POST',json:{name:name.trim(),site_code:siteCode}});
   setOpen(false);onCreated();
  }catch(e){setError(e.code==='SITE_EXISTS'?'A site with that name already exists for this customer.':
   e.code==='SITE_ID_EXISTS'?'A site with that ID already exists for this customer.':
   e.status===403?'You cannot create sites for this customer with this account.':errorText(e));}
  finally{setPending(false);}
 }
 return <>
  <Button ref={trigger} kind="primary" size="lg" renderIcon={Add} onClick={()=>{setName('');setSiteCode('');setError('');setOpen(true);}}>New site</Button>
  {open&&createPortal(<Modal open size="sm" modalHeading={'New site for '+customer.customer} primaryButtonText="Create site"
   secondaryButtonText="Cancel" primaryButtonDisabled={pending||!name.trim()||!validSiteId(siteCode)} onRequestClose={close} onRequestSubmit={save} selectorPrimaryFocus="#new-customer-site" launcherButtonRef={trigger}>
   <Stack gap={4}>
    <TextInput id="new-customer-site" labelText="Site name" value={name} onChange={event=>setName(event.target.value)} maxLength={120} required/>
    <SiteIdField id="new-customer-site-id" value={siteCode} onChange={setSiteCode} required/>
   </Stack>
   <Notice message={error}/>
  </Modal>,trigger.current?.closest('[data-floating-menu-container]')??document.body)}
 </>;
}
function CustomerTeamBatch({rows,teams,onClose,onSaved,launcher}){
 const [team,setTeam]=useState(undefined),[pending,setPending]=useState(false),[error,setError]=useState('');
 const eligible=team!==undefined&&!pending;
 async function save(){
  if(!eligible)return;
  setPending(true);setError('');
  try{
   await api('/api/customers/team/batch',{method:'POST',json:{
    items:rows.map(row=>({customer_id:row.id,expected_team:row.team??null})),
    team,
   }});
   onSaved(rows.length===1?'Customer team changed.':'Customer teams changed.');
  }catch(e){setError([403,404,409,422].includes(e.status)?'No changes were saved. Refresh the list and check the selection.':'Could not confirm the changes. Refresh the list before retrying.');}
  finally{setPending(false);}
 }
 return <Modal open size="sm" modalHeading="Change team for selected customers" primaryButtonText="Change team"
  secondaryButtonText="Cancel" primaryButtonDisabled={!eligible} launcherButtonRef={launcher}
  onRequestClose={()=>{if(!pending)onClose();}} onRequestSubmit={save} hasScrollingContent={rows.length>5}>
  <Stack gap={4}>
   <ul>{rows.map(row=><li key={row.id}>{row.customer}</li>)}</ul>
   <CustomerTeamField id="customer-team-batch" teams={teams} value={team}
    onChange={setTeam} disabled={pending}/>
   <p>Devices without an explicit assignment follow the customer team.</p><Notice message={error}/>
  </Stack>
 </Modal>;
}
const emptyDirectoryList={query:'',sort:{key:null,direction:'NONE'},filters:{},position:{page:1,size:tablePageSizes[0]}};
const emptySiteDeviceList={...emptyDirectoryList,filters:null};

function DirectorySummary({title,facts,children}){
 return <section className="directory-summary" aria-label={title}>
  <dl className="record-facts">{facts.map(([name,value])=><div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}</dl>
  {children&&<div className="directory-lifecycle">{children}</div>}
 </section>;
}

function DirectoryRow({link,fields,action}){
 return <div className="directory-record">
  {link}
  <dl className="record-facts">{fields.map(([key,label,value])=><div key={key}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
  {action}
 </div>;
}

// Keep the heading visible while loading, then place it in the shared table pane.
function DirectoryLoad({heading,result,pending,children}){
 return <>
  {(!result.value||result.error)&&heading}
  <Load result={result} pending={pending}>{value=>children(value,heading)}</Load>
 </>;
}
// DirectoryLoad moves the heading into the table toolbar once results arrive.
function useDirectoryLinkFocus(){
 const link=useRef(null),restore=useRef(false);
 return useCallback(node=>{
  if(!node)restore.current=link.current===document.activeElement;
  const trigger=node?.querySelector('button')??node;
  if(trigger&&restore.current){
   restore.current=false;
   requestAnimationFrame(()=>{if(document.activeElement===document.body)trigger.focus({preventScroll:true});});
  }
  link.current=trigger;
 },[]);
}
function DirectoryTable({rows,headers,searchKeys,state,update,emptyMessage,...props}){
 const compact=useCompactLayout();
 const query=state.query.trim().toLowerCase();
 const display=rows.filter(row=>(searchKeys??headers.map(([key])=>key)).some(key=>{
  const value=row[key];
  return (typeof value==='string'||typeof value==='number')&&String(value).toLowerCase().includes(query);
 })).map(row=>{
  const link=props.id==='customers'?row.name:<Link href={row.href} aria-label={row.openLabel}>{row.name}</Link>;
  const fields=headers.filter(([key])=>key!=='name'&&key!=='action').map(([key,label])=>[key,label,row[key]]);
  return {...row,sortValues:{name:row.name},name:compact?<DirectoryRow link={link} fields={fields} action={row.action}/>:link};
 });
 return <TableView catalog stickyColumns {...props} rows={display} totalCount={rows.length} headers={headers} rowHeader="name" compactColumns={['name']}
  search={state.query} onSearch={query=>update(previous=>({query,position:{...previous.position,page:1}}))}
  filterSelection={state.filters} onFilterSelection={filters=>update(()=>({filters}))} filterOptionRows={rows}
  sortState={state.sort} onSort={sort=>update(()=>({sort}))}
  listPosition={state.position} setListPosition={change=>update(previous=>({position:change(previous.position)}))}
  emptyMessage={rows.length?undefined:emptyMessage}/>;
}

function CustomerDirectory({customerId,siteId,siteView,deviceId,refresh,onSiteCreated,team,teams,workspaces}){
 const [saved,setSaved]=useState(null),[teamBatch,setTeamBatch]=useState(null);
 const [selectCustomers,setSelectCustomers]=useState(false);
 useEffect(()=>{if(customerId)setSelectCustomers(false);},[customerId]);
 const [lists,setLists]=useState({});
 const list=(key,initial=emptyDirectoryList)=>{
  const state=lists[key]??initial;
  return {state,update:change=>setLists(previous=>{
   const current=previous[key]??initial;
   return {...previous,[key]:{...current,...change(current)}};
  })};
 };
 const batchLauncher=useRef(null);
 const customerImportLink=useDirectoryLinkFocus();
 const onSaved=message=>{setSaved({customerId,message});onSiteCreated();};
 const directory=useLoad(signal=>readPages('/api/msp/overview?directory=true&include_finding_impact=false',100,signal),[refresh]);
 const capabilities=useLoad(signal=>customerId?Promise.resolve(null):api('/api/customers/capabilities',{signal}),[customerId]);
 const grouped=new Map();
 for(const entry of directory.value??[]){
  if(!grouped.has(entry.workspace_id))grouped.set(entry.workspace_id,{id:entry.workspace_id,customer:entry.workspace,code:entry.customer_code,cmdbId:entry.cmdb_id,team:entry.responsible_team,retiredAt:entry.customer_retired_at,canManage:entry.can_manage===true,canAssignTeam:(entry.can_assign_customer_team??entry.can_manage)===true,canCreate:entry.can_create===true,deviceCount:0,locations:[]});
  const group=grouped.get(entry.workspace_id);
  if(entry.site_id){group.deviceCount+=entry.assets;group.locations.push(entry);}
 }
 const picked=grouped.get(customerId);
 const canMaintainDirectory=Boolean(picked&&(picked.canManage||picked.canCreate));
 const selectedSite=picked?.locations.find(site=>site.site_id===siteId);
 const siteWorkspace=workspaces?.find(workspace=>workspace.id===picked?.id);
 const canCreateSiteDevice=Boolean(picked&&(picked.canManage||canWriteDevice(siteWorkspace))&&!picked.retiredAt&&!selectedSite?.retired_at);
 const canEditSiteDevice=canCreateSiteDevice||Boolean(siteWorkspace?.can_edit_devices&&!picked?.retiredAt&&!selectedSite?.retired_at);
 const sitePath=selectedSite&&siteView!=='edit'&&siteView!=='new-device'?scopedPath('/api/assets',siteView==='device'||siteView==='edit-device'?null:team,{workspace_id:picked.id,site_id:siteId,...(siteView==='edit-device'?{}:{include_retired:'true'})}):'';
 const devices=useLoad(signal=>sitePath?readPages(sitePath,100,signal):Promise.resolve([]),[sitePath,refresh]);
 const customerHref=id=>'#/customers/'+encodeURIComponent(id);
 const siteHref=id=>customerHref(customerId)+'/'+encodeURIComponent(id);
 const siteDetailsHref=id=>siteHref(id)+'/details';
 const canProvision=capabilities.value?.can_create===true;
 const statusFilters=[{key:'status',label:'Status',single:true}];
 const countLabel=team===null?'Devices':'Devices (all teams)';
 const siteRows=(customer,includeCustomer=false)=>customer.locations.map(site=>{
  const href=customerHref(customer.id)+'/'+encodeURIComponent(site.site_id)+'/details';
  return {id:JSON.stringify([customer.id,site.site_id]),href,name:site.site,code:site.site_code||'—',
   customer:customer.customer,customerCode:customer.code||'—',deviceCount:site.assets,
   status:site.retired_at?'Decommissioned':'Active',
   ...(includeCustomer?{openLabel:[site.site,customer.customer,customer.code].filter(Boolean).join(', ')}:
    {action:<SiteActions customer={customer} site={site} onSaved={onSaved}/>}),
  };
 });
 if(customerId==='sites')return <Page className="directory-page" returnLink={['#/customers','Customers']}>
  <DirectoryLoad heading={<PageHeading tablePage title="All sites"/>} result={directory}
   pending={<ResponsiveTableLoading desktop={6} label="Loading sites"/>}>{(_,heading)=> <DirectoryTable toolbarHeader={heading} id="all-customer-sites" title="Sites" countLabels={['site','sites']} {...list('all-sites')}
   rows={[...grouped.values()].flatMap(customer=>siteRows(customer,true))}
   headers={[[ 'name','Site'],['code','Site ID'],['customer','Customer'],['customerCode','Customer ID'],['deviceCount',countLabel],['status','Status']]}
   filterDefinitions={[{key:'customer',label:'Customer'},...statusFilters]}
   emptyMessage="No sites are available."/>}</DirectoryLoad>
 </Page>;
 const canSelectCustomers=[...grouped.values()].some(group=>group.canAssignTeam&&!group.retiredAt);
 const directoryActions=<div className="table-global-actions directory-toolbar-actions">
  <Button kind="ghost" size="lg" href="#/customers/sites">All sites</Button>
  <Button ref={customerImportLink} kind="ghost" size="lg" href="#/assets/import/customers">Import CSV</Button>
  {canSelectCustomers&&<Button kind="ghost" size="lg" aria-pressed={selectCustomers}
   onClick={()=>setSelectCustomers(value=>!value)}>Select customers</Button>}
 </div>;
 if(!customerId)return <Page className="directory-page">
  <PageHeading title="Customers"/>
  {saved&&saved.customerId===customerId&&<Notice message={saved.message} kind="success"/>}
  <Load result={directory} pending={<><div className="directory-pending-actions">{directoryActions}</div><ResponsiveTableLoading desktop={6} label="Loading customers"/></>}>
   {()=> <DirectoryTable id="customers" title="Customers" compactSearch toolbarLeading={directoryActions}
   tools={canProvision?<CustomerCreate onCreated={id=>{
    setSaved({customerId:id,message:'Customer created.'});onSiteCreated();location.hash=customerHref(id);
   }}/>:undefined} searchKeys={['name','code','team','siteCount','deviceCount','status']} countLabels={['customer','customers']} {...list('customers')}
   rows={[...grouped.values()].map(group=>({...group,href:customerHref(group.id),name:group.customer,
    code:group.code||'—',selectionLabel:group.customer,disabled:!group.canAssignTeam||Boolean(group.retiredAt),
    team:group.team||'Unassigned',siteCount:group.locations.length,status:group.retiredAt?'Decommissioned':'Active',
    action:<OpenRecordLink href={customerHref(group.id)} label={'Open '+group.customer}/>}))}
   headers={[[ 'name','Customer'],['team','Responsible team'],['siteCount','Sites'],['deviceCount',countLabel],['action','Open',false]]}
   batchAction={selectCustomers&&canSelectCustomers?{label:'Change team',review:(ids,clear,button)=>{
    const rows=ids.map(id=>grouped.get(id));if(rows.some(row=>!row?.canAssignTeam||row.retiredAt))return;
    batchLauncher.current=button;setTeamBatch({rows,clear});
   }}:null}
   filterDefinitions={[{key:'team',label:'Responsible team'},...statusFilters]}
   emptyMessage="No customers are available."/>}</Load>
  {teamBatch&&<CustomerTeamBatch rows={teamBatch.rows} teams={teams} launcher={batchLauncher}
   onClose={()=>{setTeamBatch(null);requestAnimationFrame(()=>batchLauncher.current?.focus());}}
   onSaved={message=>{teamBatch.clear();setTeamBatch(null);onSaved(message);}}/>}
 </Page>;
 if(picked&&(siteId==='edit'||(selectedSite&&siteView==='edit'))){
  const destination=selectedSite?siteDetailsHref(siteId):customerHref(customerId);
  const title=selectedSite?'Edit site':'Edit customer';
  const unavailable=!canMaintainDirectory||Boolean(picked.retiredAt)||Boolean(selectedSite?.retired_at);
  return <Page title={title} returnLink={[destination,selectedSite?.site||picked.customer]}>
   {unavailable?<Notice message="This record cannot be edited."/>:<DirectoryEditForm key={selectedSite?.site_id||picked.id}
    customer={picked} site={selectedSite} teams={teams} onClose={()=>{location.hash=destination;}}
    onSaved={message=>{onSaved(message);location.hash=destination;}}/>}
  </Page>;
 }
 if(selectedSite&&siteView==='edit-device'){
  const asset=devices.value?.find(item=>item.id===deviceId);
  const close=()=>{location.hash=siteDetailsHref(siteId);};
  return <Page title={asset?'Edit '+asset.hostname:'Edit device'} returnLink={[siteDetailsHref(siteId),selectedSite.site]}>
   <Load result={devices}>{()=>asset&&canEditSiteDevice&&!asset.retired_at?
    <DeviceEditForm key={asset.id} asset={asset} teams={teams} customer={picked} onClose={close} onSaved={message=>{onSaved(message);close();}}/>:
    <Notice message="This device cannot be edited."/>}</Load>
  </Page>;
 }
 if(selectedSite&&siteView==='device'){
  const asset=devices.value?.find(item=>item.id===deviceId);
  return <Page title={asset?.hostname||'Device'} returnLink={['#/assets','Inventory']} returnThroughHistory
   actions={asset&&canEditSiteDevice&&!asset.retired_at?<Button kind="secondary" renderIcon={Edit} href={siteHref(siteId)+'/edit-device/'+encodeURIComponent(asset.id)}>Edit device</Button>:undefined}>
   {saved?.customerId===customerId&&<Notice message={saved.message} kind="success"/>}
   <Load result={devices}>{()=>asset?<DeviceRecord asset={asset} customer={picked} onSaved={onSaved}
    canDecommission={picked.canManage||canRetireDevice(siteWorkspace)}/>:
    <Notice message="This device is not available in this site."/>}</Load>
  </Page>;
 }
 if(selectedSite&&siteView==='new-device'&&servers)return <Page title="New device" returnLink={[siteDetailsHref(siteId),selectedSite.site]}>
  {canCreateSiteDevice?<>
   <Notice kind="info" message="Use Import CSV to add Windows Server devices."/>
   <Button href="#/assets/import/customers">Import CSV</Button>
  </>:<Notice message="You cannot add devices to this site."/>}
 </Page>;
 if(selectedSite&&siteView==='new-device')return <Page title="New device" returnLink={[siteDetailsHref(siteId),selectedSite.site]}>
  {canCreateSiteDevice?<NewLiveDevice customer={picked} siteId={siteId}
   onCancel={()=>{location.hash=siteDetailsHref(siteId);}} onSaved={(id,destination)=>{onSaved('Device created.');location.hash=siteHref(destination)+'/device/'+encodeURIComponent(id);}}/>:
   <Notice message="You cannot add devices to this site."/>}
 </Page>;
 if(siteId&&selectedSite)return <Page className="directory-page" title={selectedSite.site}
  returnLink={[customerHref(customerId),picked.customer]}
  actions={!selectedSite.retired_at&&(picked.canManage||canMaintainDirectory&&!picked.retiredAt)?<>
   <DirectoryLifecycle customer={picked} site={selectedSite} onSaved={onSaved} siteHeader compact/>
   {canMaintainDirectory&&!picked.retiredAt&&<Button kind="tertiary" size="md" href={siteHref(siteId)+'/edit'}>Edit site</Button>}
  </>:null}>
  {saved&&saved.customerId===customerId&&<Notice message={saved.message} kind="success"/>}
  <DirectorySummary title="Site information" facts={[
   ['Customer',picked.customer],['Customer ID',picked.code||'—'],['Site ID',selectedSite.site_code||'—'],
   ['Status',selectedSite.retired_at?'Decommissioned':'Active'],
  ]}>
   {selectedSite.retired_at&&(picked.canManage||canMaintainDirectory&&!picked.retiredAt)&&<DirectoryLifecycle customer={picked} site={selectedSite}
    onSaved={(message,action)=>{onSaved(message);if(action==='delete')location.hash=customerHref(customerId);}}/>}
  </DirectorySummary>
  <section className="directory-workspace" aria-labelledby="site-devices-heading">
   <DirectoryLoad heading={<div className="directory-workspace-heading advisories-table-heading directory-inline-heading"><h2 id="site-devices-heading">Devices</h2></div>}
    result={devices} pending={<ResponsiveTableLoading desktop={7} label="Loading devices"/>}>
    {(assets,heading)=><LiveDevices toolbarHeader={heading} key={siteId} id="customer-site-devices" siteList={list('devices:'+JSON.stringify([customerId,siteId]),emptySiteDeviceList)} assets={assets} customer={picked} customers={siteWorkspace?[{...siteWorkspace,name:picked.customer,locations:picked.locations}]:undefined} onSaved={onSaved}
    canManage={canEditSiteDevice||siteWorkspace?.can_decommission_devices} canBatch={picked.canManage||siteWorkspace?.can_batch_devices} canRemove={picked.canManage} initialStatus={selectedSite.retired_at?'Decommissioned':'Active'} team={team}
    detailHref={a=>siteHref(siteId)+'/device/'+encodeURIComponent(a.id)}
    editHref={a=>siteHref(siteId)+'/edit-device/'+encodeURIComponent(a.id)}/>}</DirectoryLoad>
  </section>
 </Page>;
 return <Page className="directory-page" title={picked?.customer??'Customer'} returnLink={['#/customers','Customers']}
  actions={picked&&!siteId&&!picked.retiredAt?<>
   <Button kind="ghost" size="md" href={'#/assets/by-customer/'+encodeURIComponent(picked.id)} onClick={event=>{
    if(event.button===0&&!event.altKey&&!event.ctrlKey&&!event.metaKey&&!event.shiftKey)
     requestAnimationFrame(()=>document.getElementById('main-content')?.focus());
   }}>All devices</Button>
   {canMaintainDirectory&&<DirectoryLifecycle customer={picked} compact onSaved={(message,action)=>{onSaved(message);if(action==='delete')location.hash='#/customers';}}/>}
   {canMaintainDirectory&&<Button kind="tertiary" size="md" href={customerHref(customerId)+'/edit'}>Edit customer</Button>}
  </>:null}>
  {saved?.customerId===customerId&&!siteId&&<Notice message={saved.message} kind="success"/>}
  <Load result={directory} pending={<ResponsiveTableLoading desktop={4} label="Loading customer sites"/>}>{()=>!picked||siteId?<Notice message="Customer or site not available."/>:<>
   <DirectorySummary title="Customer information" facts={[
    ['Customer ID',picked.code||'—'],['Responsible team',picked.team||'Unassigned'],
    ['Status',picked.retiredAt?'Decommissioned':'Active'],['Sites',picked.locations.length],[countLabel,picked.deviceCount],
   ]}>
    {canMaintainDirectory&&picked.retiredAt&&<DirectoryLifecycle customer={picked}
     onSaved={(message,action)=>{onSaved(message);if(action==='delete')location.hash='#/customers';}}/>}
   </DirectorySummary>
   <section className="directory-workspace" aria-labelledby="customer-sites-heading">
    <DirectoryTable id="customer-sites" title="Sites"
     toolbarLeading={<div className="directory-workspace-heading advisories-table-heading directory-inline-heading"><h2 id="customer-sites-heading">Sites</h2></div>}
     tools={picked.canCreate&&!picked.retiredAt?<NewCustomerSite key={picked.id} customer={picked} onCreated={()=>onSaved('Site created.')}/>:undefined} countLabels={['site','sites']} {...list('sites:'+customerId)} rows={siteRows(picked)}
     headers={[[ 'name','Site name'],['code','Site ID'],['deviceCount',countLabel],['status','Status'],...((picked.canManage||canMaintainDirectory&&!picked.retiredAt)?[['action','Actions',false]]:[])]}
     filterDefinitions={statusFilters} emptyMessage="This customer has no sites."/>
   </section>
  </>}</Load>
 </Page>;
}
function AddInventoryDevice({workspaces,onSaved}){
 const options=workspaces.filter(canWriteDevice);
 const [selected,setSelected]=useState(options.length===1?options[0].id:'');
 const workspace=options.find(w=>w.id===selected);
 const locations=useLoad(signal=>workspace?api(workspacePath('/api/sites',workspace.id),{signal}):Promise.resolve({items:[]}),[workspace?.id]);
 if(!options.length)return <Notice message="You cannot add devices to these customers."/>;
 const customer=workspace?{id:workspace.id,customer:workspace.name,
  locations:(locations.value?.items??[]).filter(site=>!site.retired_at).map(site=>({site_id:site.id,site:site.name}))}:null;
 const locationStatus=workspace?(locations.error?'error':locations.value?'loaded':'loading'):undefined;
 return <NewLiveDevice customer={customer} customerOptions={options} workspace={workspace} onCustomerChange={setSelected}
  locationStatus={locationStatus} locationFeedback={workspace&&locations.error?<LoadFailure message={errorText(locations.error)} onRetry={locations.retry}/>:null}
  onCancel={()=>{location.hash='#/assets';}} onSaved={(id,site)=>onSaved(id,workspace.id,site)}/>;

}
function InventoryTabs({isFirmware,isModels=false,canManageModels=false,canViewModels=canManageModels,canViewFirmware=true,canManageSources=false,activeCount,allDeviceCount,
 devices,firmware,onModelsChanged,returnLink,actions}){
 const [loadedModels,setLoadedModels]=useState();
 const [knownModelCount,rememberModelCount]=useState();
 const count=useLoad(signal=>canViewModels&&!isModels?
  api('/api/model-catalogue?count_only=true',{signal}):Promise.resolve(null),[canViewModels,isModels]);
 const currentModelCount=isModels?loadedModels:count.value?.total;
 useEffect(()=>{if(Number.isInteger(currentModelCount))rememberModelCount(currentModelCount);},[currentModelCount]);
 const modelCount=currentModelCount??knownModelCount;
 const deviceCount=allDeviceCount??activeCount;
 const deviceLabel=deviceCount===undefined?undefined:deviceCount+(allDeviceCount===undefined?' active':'')+(deviceCount===1?' device':' devices');
 const countDescriptionId=useId();
 const deviceDescription=deviceLabel?countDescriptionId+'-devices':undefined;
 const firmwareDescription=canViewFirmware?countDescriptionId+'-firmware':undefined;
 const modelDescription=canViewModels&&Number.isInteger(modelCount)?countDescriptionId+'-models':undefined;
 return <Page className="inventory-page" title="Inventory" actions={actions} description={returnLink?'All devices for this customer, across sites and teams.':undefined} returnLink={returnLink}>
  {deviceDescription&&<span className="cds--visually-hidden" id={deviceDescription}>{deviceLabel}</span>}
  {firmwareDescription&&<span className="cds--visually-hidden" id={firmwareDescription}>{firmwareReleases.length} catalog releases</span>}
  {modelDescription&&<span className="cds--visually-hidden" id={modelDescription}>{modelCount} catalog models</span>}
  <Tabs selectedIndex={isModels?(canViewFirmware?2:1):isFirmware?1:0} onChange={({selectedIndex})=>{
   const destination=['#/assets',...(canViewFirmware?['#/assets/firmware']:[]),...(canViewModels?['#/assets/models']:[])][selectedIndex];
   if(location.hash!==destination)location.hash=destination;
  }}>
   <TabList aria-label="Inventory views">
    <Tab aria-describedby={deviceDescription}>Devices</Tab>
    {canViewFirmware&&<Tab aria-describedby={firmwareDescription}>Firmware</Tab>}
    {canViewModels&&<Tab aria-describedby={modelDescription}>
     Models
    </Tab>}
   </TabList>
   <TabPanels>
    <TabPanel className="inventory-tab-panel">{devices}</TabPanel>
    {canViewFirmware&&<TabPanel className="inventory-tab-panel">{firmware}{isFirmware&&canManageSources&&<Link className="inventory-context-link" href="#/settings/sources">Settings → Sources</Link>}</TabPanel>}
    {canViewModels&&<TabPanel className="inventory-tab-panel">{isModels&&<ModelCatalogue canManage={canManageModels} onCount={setLoadedModels} onChanged={onModelsChanged}/>}</TabPanel>}
   </TabPanels>
  </Tabs>
 </Page>;
}
function InventoryLoading({isFirmware,canManageModels,canViewModels,canViewFirmware,canManageSources}){
 return <InventoryTabs isFirmware={isFirmware} canManageModels={canManageModels} canViewModels={canViewModels} canViewFirmware={canViewFirmware} canManageSources={canManageSources}
  devices={<ResponsiveTableLoading desktop={10} label="Loading inventory devices"/>}
  firmware={<ResponsiveTableLoading desktop={6} label="Loading firmware inventory"/>}/>;
}
const missingFirmware=asset=>!asset.retired_at&&
 firmwareLabel(asset.vendor,asset.product,asset.version,asset.model)==='Unknown';
function Inventory({sites,refresh,subroute,siteId,firmwarePath,team,teams,workspaces,canManageModels,canViewModels=canManageModels,canViewFirmware=true,canManageSources=false}){
 const isSite=subroute==='site';
 const activeSite=isSite&&sites.find(site=>site.id===siteId);
 const [feedback,setFeedback]=useState(''),[inventoryRevision,bumpInventory]=useState(0);
 const detailView=subroute==='device'||subroute==='edit';
 const firmwareFiltered=subroute==='by-firmware';
 const modelFiltered=subroute==='by-model';
 const customerFiltered=subroute==='by-customer';
 const selectedCustomer=customerFiltered?workspaces.find(workspace=>workspace.id===siteId):undefined;
 const missingFiltered=subroute==='missing-firmware';
 const selectedRelease=firmwareFiltered?firmwareReleaseForKey(siteId):undefined;
 const modelScope=useLoad(async signal=>{
  if(!modelFiltered||!canViewModels)return null;
  let model;
  const items=await readPages(endpoint('model-catalogue',siteId,'devices'),100,signal,page=>{model=page.model;});
  return {model,ids:new Set(items.map(item=>item.id))};
 },[modelFiltered,canViewModels,siteId,refresh,inventoryRevision]);
 const isFirmware=subroute==='firmware',isModels=subroute==='models';
 // A direct Models visit needs only scoped totals. Once a device tab opens,
 // keep its data across tab switches until team, workspace or inventory changes.
 const [openedDevices,setOpenedDevices]=useState(!isModels);
 useEffect(()=>{if(!isModels)setOpenedDevices(true);},[isModels]);
 const totalsOnly=isModels&&!openedDevices;
 const assetPath=scopedPath('/api/assets',detailView?null:team,{...(activeSite?{site_id:activeSite.id}:{}),
  ...(subroute==='edit'||subroute==='new'?{}:{include_retired:'true'}),
  ...(!detailView?{include_assessment:'false'}:{})});
 const assets=useLoad(signal=>totalsOnly?Promise.resolve(null):customerFiltered?
  selectedCustomer?readPages(workspacePath(assetPath,selectedCustomer.id),100,signal):Promise.resolve([]):
  detailView||isSite?readPages(assetPath,100,signal):scopedWorkspaces(assetPath,workspaces,signal),
  [assetPath,refresh,inventoryRevision,workspaces,detailView,isSite,totalsOnly,customerFiltered,selectedCustomer]);
 const deviceTotal=useLoad(async signal=>{
  if(!totalsOnly)return;
  const path=scopedPath('/api/assets',team,{limit:1,include_assessment:'false'});
  const pages=await perWorkspace(workspaces,w=>api(workspacePath(path,w.id),{signal}),signal);
  if(pages.every(page=>Number.isInteger(page.total)))return pages.reduce((sum,page)=>sum+page.total,0);
 },[totalsOnly,workspaces,team,refresh,inventoryRevision]);
 const customerContext=useLoad(signal=>isFirmware||isModels?Promise.resolve(null):api('/api/context',{signal}),[isFirmware,isModels,refresh]);
 const context=customerContext.value;
 const allSites=useLoad(async signal=>{
  if(isFirmware||isModels||detailView||isSite||subroute==='new')return [];
  if(customerFiltered){
   if(!selectedCustomer)return [];
   const {items}=await api(workspacePath('/api/sites',selectedCustomer.id),{signal});
   return [{...selectedCustomer,locations:items.map(site=>({
    site_id:site.id,site:site.name,site_code:site.site_code,retired_at:site.retired_at,
   }))}];
  }
  const locations=new Map(workspaces.map(w=>[w.id,[]]));
  const directory=await readPages('/api/msp/overview?directory=true&include_finding_impact=false',100,signal);
  for(const entry of directory){
   const sites=locations.get(entry.workspace_id);
   if(sites&&entry.site_id&&!entry.retired_at&&sites.length<100)sites.push({
    site_id:entry.site_id,site:entry.site,site_code:entry.site_code,retired_at:entry.retired_at,
   });
  }
  return workspaces.map(w=>({...w,locations:locations.get(w.id)}));
 },[workspaces,refresh,inventoryRevision,isFirmware,isModels,detailView,isSite,subroute,customerFiltered,selectedCustomer]);
 const customer=context?.tenant_id?{id:context.tenant_id,customer:context.name,locations:sites.map(site=>({site_id:site.id,site:site.name,site_code:site.site_code,retired_at:site.retired_at}))}:null;
 if(isSite&&!activeSite)return <Page title="Site unavailable" returnLink={['#/customers','Customers']}/>;
 const canEdit=a=>Boolean(customer&&customer.id===a.tenant_id&&!a.retired_at&&
  (context.can_assign_team===true||workspaces.some(w=>w.id===a.tenant_id&&(canWriteDevice(w)||w.can_edit_devices))));
 const onSaved=message=>{setFeedback(message);bumpInventory(n=>n+1);};
 const siteRoute=a=>'#/customers/'+encodeURIComponent(a.tenant_id)+'/'+encodeURIComponent(a.site_id);
 const editHref=a=>a.tenant_id===customer?.id?'#/assets/edit/'+encodeURIComponent(a.id):
  siteRoute(a)+'/edit-device/'+encodeURIComponent(a.id);
 const detailHref=a=>a.tenant_id===customer?.id?'#/assets/device/'+encodeURIComponent(a.id):
  siteRoute(a)+'/device/'+encodeURIComponent(a.id);
 if(detailView){
  const asset=assets.value?.find(item=>item.id===siteId);
  const close=()=>{location.hash='#/assets';};
  return <Page title={asset?(subroute==='edit'?'Edit ':'')+asset.hostname:subroute==='edit'?'Edit device':'Device'} returnLink={['#/assets','Inventory']} returnThroughHistory={subroute==='device'}
   actions={subroute==='device'&&asset&&canEdit(asset)?<Button kind="secondary" renderIcon={Edit} href={editHref(asset)}>Edit device</Button>:undefined}>
   <Notice message={feedback} kind="success"/>
   <Load result={customerContext}>{()=> <Load result={assets}>{()=>asset&&customer&&customer.id===asset.tenant_id?
    (subroute==='device'?<DeviceRecord asset={asset} customer={customer}
     onSaved={onSaved} canDecommission={workspaces.some(w=>w.id===asset.tenant_id&&(canRetireDevice(w)))}/>:
     canEdit(asset)?<DeviceEditForm key={asset.id} asset={asset} teams={teams} customer={customer} onClose={close}
      onSaved={message=>{onSaved(message);close();}}/>:<Notice message="This device cannot be edited."/>):
    <Notice message="This device is not available."/>}</Load>}</Load>
  </Page>;
 }
 if(subroute==='new'&&servers)return <Page title="New device" returnLink={['#/assets','Inventory']}>
  {workspaces.some(canWriteDevice)?<>
   <Notice kind="info" message="Use Import CSV to add Windows Server devices."/>
   <Button href="#/assets/import">Import CSV</Button>
  </>:<Notice message="You cannot add devices to these customers."/>}
 </Page>;
 if(subroute==='new')return <Page title="New device" returnLink={['#/assets','Inventory']}>
  <AddInventoryDevice workspaces={workspaces} onSaved={(id,workspace,site)=>{
   onSaved('Device created.');
   location.hash=workspace===customer?.id?'#/assets/device/'+encodeURIComponent(id):
    '#/customers/'+encodeURIComponent(workspace)+'/'+encodeURIComponent(site)+'/device/'+encodeURIComponent(id);
  }}/>
 </Page>;
 const activeAssets=assets.value?.filter(asset=>!asset.retired_at);
 const matchingAssets=firmwareFiltered?activeAssets?.filter(asset=>matchesInstalledFirmware(asset,siteId,selectedRelease)):
  modelFiltered?modelScope.value&&assets.value?.filter(asset=>modelScope.value.ids.has(asset.id)):
  missingFiltered?assets.value?.filter(missingFirmware):assets.value;
 const activeCount=totalsOnly?deviceTotal.value:activeAssets?.length;
 const description=activeCount===undefined?null:activeCount+(activeCount===1?' device':' devices');
 const canAdd=workspaces.some(canWriteDevice);
 const inventoryActions=!isSite;
 const devicePending=<ResponsiveTableLoading desktop={10} label="Loading inventory devices"/>;
 const modelMessage=modelFiltered&&(!canViewModels?'Your role does not grant access to models.':
  modelScope.error?.status===404?'This model is no longer in the catalog.':modelScope.error?errorText(modelScope.error):null);
 const devices=<>
 <Notice message={feedback} kind="success"/>
 {firmwareFiltered&&!selectedRelease?<Notice kind="info" message="This firmware release is not in the catalogue."/>:
 modelMessage?<Notice kind="info" message={modelMessage}/>:
 customerFiltered&&!selectedCustomer?<Notice kind="info" message="This customer is not available in Inventory."/>:
 modelFiltered&&!modelScope.value?devicePending:
 <Load result={allSites} pending={devicePending}>{customers=><Load result={assets} pending={devicePending}>{()=><LiveDevices id="inventory" key={firmwareFiltered||modelFiltered||customerFiltered?subroute+':'+siteId:missingFiltered?'missing-firmware':'inventory'} inventoryLayout={!isSite}
  emptyMessage={modelFiltered?'No devices use this model in this scope.':missingFiltered?'No active devices are missing firmware in this scope.':customerFiltered?'No devices match this customer view.':undefined} inventoryActions={inventoryActions}
  routeFilter={selectedCustomer?{label:'Customer: '+selectedCustomer.name,
   dismissLabel:'Remove customer filter',clear:()=>{location.hash='#/assets';}}:modelFiltered?{label:'Model: '+modelScope.value.model.name,
   dismissLabel:'Remove model filter',clear:()=>{location.hash='#/assets';}}:missingFiltered||firmwareFiltered&&selectedRelease?{
   label:missingFiltered?'Firmware: Missing':'Firmware: '+firmwareScopeLabel(selectedRelease),
   dismissLabel:missingFiltered?'Remove missing firmware filter':'Remove firmware filter',
   clear:()=>{location.hash='#/assets';},
  }:undefined}
  initialStatus={customerFiltered?null:'Active'} assets={matchingAssets} totalDeviceCount={firmwareFiltered||missingFiltered?activeAssets?.length:assets.value?.length} customer={customer} customers={customers} onSaved={onSaved}
  canManage={Boolean(customer&&context.can_assign_team)||customers.some(w=>canWriteDevice(w)||w.can_edit_devices||w.can_decommission_devices)}
  canManageDefault={context?.can_assign_team===true} canBatch={customers.some(w=>w.can_manage||w.can_batch_devices)} canRemove={context?.can_remove_inventory===true} team={team} detailHref={detailHref} editHref={editHref}/>}</Load>}</Load>}
 </>;
 if(activeSite)return <Page title={'Devices at '+activeSite.name} returnLink={['#/customers','Customers']} description={description}>{devices}</Page>;
 if(servers)return <Page title="Inventory" tablePage className="inventory-tab-panel" actions={canAdd?<Button href="#/assets/import" renderIcon={Add}>Import CSV</Button>:null}>{devices}</Page>;
 return <InventoryTabs isFirmware={isFirmware} isModels={isModels} canManageModels={canManageModels} canViewModels={canViewModels} canViewFirmware={canViewFirmware} canManageSources={canManageSources} onModelsChanged={()=>bumpInventory(n=>n+1)} activeCount={activeCount} devices={devices} actions={!isFirmware&&!isModels&&canAdd?<Button href="#/assets/new" renderIcon={Add}>New device</Button>:undefined}
  allDeviceCount={selectedCustomer?assets.value?.length:undefined}
  returnLink={selectedCustomer?['#/customers/'+encodeURIComponent(selectedCustomer.id),selectedCustomer.name]:undefined}
  firmware={<Load result={assets} pending={<ResponsiveTableLoading desktop={6} label="Loading firmware inventory"/>}>
   {()=><FirmwareCatalog assets={activeAssets} path={firmwarePath}/>}
  </Load>}/>;
}
// A poll refreshes only the status snapshot. Scope changes must still discard it
// immediately, even when the previous request has not finished.
function useAdvisoryStatus(active,sessionVersion,workspaces,team,refresh,catalog,modelScope="[]"){
 const scope=[active,sessionVersion,workspaces,team,refresh,catalog,modelScope];
 const [result,setResult]=useState(null);
 useEffect(()=>{
  if(!active){setResult(null);return;}
  const controller=new AbortController();
  const {signal}=controller;
  let busy=false;
  async function load(){
   if(busy)return;
   busy=true;
   try{
    const page=await api(overviewPath(team,JSON.parse(modelScope)),{signal});
    if(signal.aborted)return;
    if(!Array.isArray(page.items)||page.has_more||page.items.some(row=>!row.vendor||!row.advisory_id))throw new Error('Incomplete advisory status');
    const value={items:aggregateImpact(page.items),models:page.assessed_models??[],modelsTruncated:page.assessed_models_truncated===true,kevVerified:workspaces.length>0&&Boolean(page.kev_catalog_released_at)};
    // Check at completion so an interaction begun during the request is safe too.
    const reading=document.hidden||window.scrollY>0||document.querySelector(
     'main :focus, main tbody:hover, main [aria-expanded="true"], [role="menu"]'
    )||Array.from(document.querySelectorAll('main .scenario-table-scroll')).some(el=>el.scrollTop||el.scrollLeft);
    setResult(previous=>{
     if(previous?.scope===scope&&previous.value){
      if(JSON.stringify(previous.value)===JSON.stringify(value))return previous.pending?{scope,value:previous.value}:previous;
      if(reading)return {...previous,pending:value};
     }
     return {scope,value};
    });
   }catch(error){
    if(!signal.aborted)setResult(previous=>
     previous?.scope===scope&&previous.value&&![401,403].includes(error.status)?previous:{scope,error});
   }finally{busy=false;}
  }
  load();
  const check=()=>{if(!document.hidden)load();};
  const timer=setInterval(check,60000);
  document.addEventListener('visibilitychange',check);
  return ()=>{controller.abort();clearInterval(timer);document.removeEventListener('visibilitychange',check);};
 },scope);
 if(!active||!result||!scope.every((v,i)=>Object.is(v,result.scope[i])))return {};
 return {...result,apply:()=>setResult(current=>current?.pending?{scope:current.scope,value:current.pending}:current)};
}
function Dashboard({cases,refresh,team,openAllAdvisories,openOverviewAdvisories,workspaces,overview,canViewAdvisories,canViewSources,onRetry}){
 // Inventory coverage is independent of the priority list and must not delay it.
 const firmware=useLoad(async signal=>{
  if(!workspaces.length)return {missing:null,deviceCount:0};
  const assets=await scopedWorkspaces(scopedPath('/api/assets',team,{include_assessment:'false'}),workspaces,signal);
  return {missing:assets.filter(missingFirmware).length,deviceCount:assets.length};
 },[refresh,team,workspaces]);
 const checkImport=team===null&&firmware.value?.deviceCount===0;
 const importCapabilities=useLoad(signal=>checkImport?api('/api/assets/import/capabilities',{signal}):Promise.resolve(null),[checkImport,refresh]);
 const canImport=checkImport&&(importCapabilities.value?.single_customer===true||importCapabilities.value?.directory===true);
 if(overview.error)return <OverviewPage title="Overview"><LoadFailure message={[401,403].includes(overview.error.status)?errorText(overview.error):"Could not load advisory status."} onRetry={()=>{
  onRetry();document.getElementById('main-content')?.focus({preventScroll:true});
 }}/></OverviewPage>;
 return <Load result={overview} pending={<VulnerabilityOverviewLoading Page={OverviewPage} team={team}/>}>{({items,kevVerified})=>{
  const byId=new Map(cases.map(a=>[a.id,a]));
  const active=items.flatMap(i=>{
   const found=byId.get(i.vendor+':'+i.advisory_id),affected=impactOpen(i),unknown=impactToCheck(i);
   const kevMatch=i.hasOpenKevMatch;
   return found&&(affected||unknown)?[{a:kevMatch?{...found,kev:true}:found,stats:{affected,unknown,kevMatch,completed:i.completedAssets}}]:[];
  });
  // The overview already matches source evidence to open device findings.
  const kevPriority=({stats})=>Number(stats.kevMatch);
  active.sort((left,right)=>kevPriority(right)-kevPriority(left)||
   severityOrder.indexOf(left.a.severity)-severityOrder.indexOf(right.a.severity)||
   right.stats.affected-left.stats.affected||(right.a.published??'').localeCompare(left.a.published??'')||
   left.a.title.localeCompare(right.a.title));
  return <VulnerabilityOverview statusAction={<StatusUpdate overview={overview}/>} active={active} Page={OverviewPage} team={team} AdvisoryConsequence={AdvisoryConsequence}
   detailLink={a=>detailLink(a,'home')} openAllAdvisories={openAllAdvisories} openOverviewAdvisories={openOverviewAdvisories}
   advisoryLabels={advisoryDisambiguators(cases)} catalogSize={cases.length}
   firmware={firmware} canImport={canImport} canViewSources={canViewSources} kevVerified={kevVerified} serverUpdates={servers&&canViewAdvisories}/>;
 }}</Load>;
}
function SystemResult({result,denied,children,pending}){
 if(result.error?.status===403)return <Notice message={denied}/>;
 if(result.error?.status===401)return <Notice message="Your session ended. Reload to sign in again."/>;
 return <Load result={result} pending={pending}>{children}</Load>;
}
const auditPeriods=[
 ['1h','Last hour',1],['24h','Last 24 hours',24],['7d','Last 7 days',168],['30d','Last 30 days',720],['custom','Custom',null],
];
function AuditPage(){
 const [period,setPeriod]=useState(()=>({key:'24h',asOf:Date.now()}));
 const [dates,setDates]=useState({from:'',to:''});
 const [queryText,setQueryText]=useState(''),[filters,setFilters]=useState({});
 const custom=period.key==='custom';
 const displayZone=regionalTimeZone();
 const range=custom?regionalDayRange(dates.from,dates.to,displayZone):null;
 const invalid=custom&&!range;
 const params=new URLSearchParams();
 if(custom){
  if(range?.from)params.set('time_from',range.from);
  if(range?.to)params.set('time_to',range.to);
 }else{
  const hours=auditPeriods.find(([key])=>key===period.key)[2];
  params.set('time_from',new Date(period.asOf-hours*3_600_000).toISOString());
  params.set('time_to',new Date(period.asOf).toISOString());
 }
 const query=params.toString();
 const result=useLoad(signal=>invalid?Promise.resolve(null):readPages('/api/audit'+(query?'?'+query:''),100,signal),[query,invalid]);
 const denied=[401,403].includes(result.error?.status);
 const selectPeriod=key=>setPeriod({key,asOf:Date.now()});
 return <SettingsPage className="system-page" title="Audit log" returnLink={['#/settings','Settings']}
  description={'All sites in this workspace. Timestamps and custom ranges use '+displayZone+'.'}>
  {!denied&&<div className="audit-time-filters">
   <RadioButtonGroup name="audit-time-range" legendText="Time range" valueSelected={period.key} onChange={selectPeriod}>
    {auditPeriods.map(([key,label])=><RadioButton key={key} id={'audit-time-'+key} value={key} labelText={label}/>)}
   </RadioButtonGroup>
   {custom&&<div className="audit-dates" role="group" aria-label="Custom date range">
    <TextInput id="audit-from" labelText="From date" type="date" value={dates.from}
     onChange={event=>setDates({...dates,from:event.target.value})}/>
    <TextInput id="audit-to" labelText="To date" type="date" value={dates.to} invalid={invalid}
     invalidText={dates.from&&dates.to&&dates.from>dates.to?'The end date must be on or after the start date.':'Choose a valid date range in the displayed time zone.'}
     onChange={event=>setDates({...dates,to:event.target.value})}/>
    {(dates.from||dates.to)&&<Button kind="ghost" onClick={()=>setDates({from:'',to:''})}>Clear dates</Button>}
   </div>}
  </div>}
  {!invalid&&<SystemResult result={result} denied="Your account cannot view the audit log."
   pending={<ResponsiveTableLoading desktop={5} compact={2} label="Loading audit events"/>}>
   {records=><>
    <AuditHistory records={records} hasDates={Boolean(query)} query={queryText} setQuery={setQueryText} filters={filters} setFilters={setFilters}/>
    {!records.length&&period.key==='24h'&&<Button kind="ghost" onClick={()=>selectPeriod('7d')}>Show last 7 days</Button>}
   </>}
  </SystemResult>}
 </SettingsPage>;
}
function SystemPage({directHistory=false,directSource=null,initialSource=null}){
 const [tab,setTab]=useState(directHistory?1:0);
 const [historyScope,setHistoryScope]=useState(syncHistorySources.includes(directSource)?directSource:null);
 const [historyPosition,setHistoryPosition]=useState({page:1,size:25});
 const [historyTotal,setHistoryTotal]=useState(0);
 const initialContext=useLoad(signal=>api('/api/context?source_details=true',{signal}),[]);
 const [moduleContext,setModuleContext]=useState(null);
 const hasModules=Boolean(initialContext.value?.vendor_modules||initialContext.value?.cve_list_lab);
 useEffect(()=>{
  if(!hasModules)return;
  const controller=new AbortController();
  let timer;
  async function check(){
   let delay=30000;
   try{
    const value=await api('/api/context?source_details=true',{signal:controller.signal});
    if(controller.signal.aborted)return;
    setModuleContext(value);
    const archive=value.source_health_by_vendor?.cvelist;
    if(archive?.pending_modules>0||['pending','syncing'].includes(archive?.download?.state))delay=4000;
   }catch{/* Preserve the last recorded source status on transient failure. */}
   if(!controller.signal.aborted)timer=setTimeout(check,delay);
  }
  check();
  return()=>{controller.abort();clearTimeout(timer);};
 },[hasModules]);
 const context=moduleContext?{...initialContext,value:moduleContext}:initialContext;

 const statusTabs=useRef(null);
 const selectHistoryScope=scope=>{
  setHistoryScope(scope);
  setHistoryTotal(0);
  setHistoryPosition(previous=>({...previous,page:1}));
  // A deep link represents the current scope, including after clearing it.
  if(/^#\/system\/sync-history(?:\/[^/]+)?$/.test(location.hash))
   history.replaceState(history.state,'','#/system/sync-history'+(scope?'/'+scope:''));
 };
 const openSyncHistory=source=>{
  selectHistoryScope(source);
  setTab(1);
  requestAnimationFrame(()=>statusTabs.current?.querySelector('[role="tab"][aria-selected="true"]')?.focus());
 };
 const historySelected=tab===1;
 const historyResult=useLoad(signal=>{
  if(!historySelected)return Promise.resolve(null);
  const params=new URLSearchParams({limit:historyPosition.size,offset:(historyPosition.page-1)*historyPosition.size});
  if(historyScope)params.set('vendor',historyScope);
  return api('/api/sources/sync-history?'+params,{signal});
 },[historySelected,historyScope,historyPosition.page,historyPosition.size]);
 useEffect(()=>{
  if(!historySelected||!historyResult.value)return;
  setHistoryTotal(historyResult.value.total);
  const last=Math.max(1,Math.ceil(historyResult.value.total/historyPosition.size));
  if(historyPosition.page>last)setHistoryPosition(previous=>({...previous,page:last}));
 },[historySelected,historyResult.value,historyPosition.page,historyPosition.size]);
 const deliverySelected=tab===2;
 const failedDeliveries=useLoad(signal=>deliverySelected?api('/api/notifications?status=FAILED&limit=1',{signal}):Promise.resolve(null),[deliverySelected]);
 const jobsSelected=tab===3;
 const [jobsHistory,setJobsHistory]=useState(false);
 const [jobsRefresh,setJobsRefresh]=useState(0);
 const jobs=useLoad(signal=>jobsSelected?api('/api/evaluation-jobs'+(jobsHistory?'?history=true':''),{signal}):Promise.resolve(null),[jobsSelected,jobsHistory,jobsRefresh]);
 const delivery=useLoad(signal=>deliverySelected?readPages('/api/notifications',100,signal):Promise.resolve(null),[deliverySelected]);
 const sources=context.value&&advisorySources(context.value,selectedSourceDefinitions(context.value));
 const about=useLoad(signal=>api('/api/about',{signal}),[]);
 const info=about.value;
 const versionLabel=about.error?'Version information unavailable':!info?'Loading version information…':info.running_version?`Beacon v${info.running_version}`:'Beacon version: Not recorded';
 const description=context.value?.cve_list_lab?'Experimental CVE List-only snapshot. Vendor PSIRT and external integrations are disabled.':undefined;
 return <SettingsPage className="system-page" title="System status" returnLink={['#/settings','Settings']} description={description}>
  <div ref={statusTabs}><Tabs selectedIndex={tab} onChange={({selectedIndex})=>setTab(selectedIndex)}>
   <TabList aria-label="System status views"><Tab>Sources</Tab><Tab>Sync history</Tab><Tab>Notification delivery</Tab><Tab>Assessment jobs</Tab></TabList>
   <TabPanels>
    <TabPanel className="system-tab-panel">
     {tab===0&&<SystemResult result={context} denied="Your account cannot view advisory source status."
      pending={<ResponsiveTableLoading desktop={6} label="Loading advisory sources" showToolbar={false}/>}>
      {()=> <SourceHealthTable sources={sources} onSyncHistory={openSyncHistory} initialSource={initialSource} lab={context.value?.cve_list_lab===true}/>}
     </SystemResult>}
    </TabPanel>
    <TabPanel className="system-tab-panel">
     {historySelected&&<>
      {![401,403].includes(historyResult.error?.status)&&<SyncHistoryFilter scope={historyScope} onScope={selectHistoryScope}/>}
      <Stack gap={4}>
      <SystemResult result={historyResult} denied="Your account cannot view sync history."
       pending={<ResponsiveTableLoading desktop={8} compact={2} label="Loading sync history" showToolbar={false}/>}>
       {result=><SyncHistory result={result}/>}
      </SystemResult>
      {!historyResult.error&&<SyncHistoryPagination total={historyTotal} position={historyPosition} onPosition={setHistoryPosition}/>}
      </Stack></>}
    </TabPanel>
    <TabPanel className="system-tab-panel">
     {deliverySelected&&failedDeliveries.value?.items?.length>0&&<InlineNotification lowContrast hideCloseButton kind="warning"
      title={failedDeliveries.value.has_more?'Multiple notification deliveries failed':'Notification delivery failed'}/>}
     {deliverySelected&&<SystemResult result={delivery} denied="Your account cannot view notification delivery."
      pending={<ResponsiveTableLoading desktop={6} compact={2} label="Loading notification delivery"/>}>
      {records=><DeliveryHistory records={records}/>}
     </SystemResult>}
    </TabPanel>
    <TabPanel className="system-tab-panel">
     {jobsSelected&&<>
      <Button kind="ghost" size="sm" onClick={()=>setJobsHistory(value=>!value)}>{jobsHistory?<BackLabel>Back to active jobs</BackLabel>:'View history'}</Button>
      <Button kind="ghost" size="sm" renderIcon={Renew} onClick={()=>setJobsRefresh(n=>n+1)}>Refresh assessment jobs</Button>
      <SystemResult result={jobs} denied="Your account cannot view assessment jobs."
       pending={<ResponsiveTableLoading desktop={6} compact={2} label="Loading assessment jobs" showToolbar={false}/>}>
       {snapshot=><AssessmentJobs snapshot={snapshot} history={jobsHistory}/>}
      </SystemResult>
     </>}
    </TabPanel>
   </TabPanels>
  </Tabs></div>
  {tab===0&&<Stack gap={3} className="system-source-link">
   <Link href="#/settings/sources">Settings → Sources</Link>
   <div><Link href="#/help/about" aria-label={`About Beacon: ${versionLabel}`}>{versionLabel}</Link></div>
  </Stack>}
 </SettingsPage>;
}
const workspaceNavigation=[
 {page:'',href:'#/',label:'Overview',icon:Home},
 {page:'advisories',href:'#/advisories',label:'Advisories',icon:ShieldAlert},
 {page:'customers',href:'#/customers',label:'Customers',icon:Partnership},
 {page:'assets',href:'#/assets',label:'Inventory',icon:BareMetalServer},
 {page:'settings',href:'#/settings',label:'Settings',icon:Settings},
];
const navigationId='beacon-navigation';
const workspaceTeamStorage='beacon-workspace-team-v2';
const allTeams={value:null,label:'All teams'};
const unassignedTeam={value:'',label:'Unassigned'};
function savedWorkspaceTeam(){
 try{
  const stored=localStorage.getItem(workspaceTeamStorage);
  if(stored!==null)return JSON.parse(stored);
  const old=localStorage.getItem('beacon-workspace-team-v1');
  return old==='Unassigned'?'':old==='All teams'?null:old;
 }catch{return null;}
}
function WorkspaceTeam({team,setTeam,teamOptions,teamAvailability,compact,onOpen,locked}){
 const availability=teamAvailability==='failed'?'Teams unavailable':'Loading teams';
 const renderLabel=text=><span className="header-team-trigger">
  <UserMultiple size={headerIconSize} aria-hidden="true"/>
  {!compact&&<>
   <span className="header-team-name" title={'Team: '+text}>{text}</span>
   <ChevronDown size={16} aria-hidden="true"/>
  </>}
 </span>;
 const label=renderLabel(availability);
 return <Dropdown className={compact?'header-team header-team--compact':'header-team'} id="workspace-team" titleText="Team" hideLabel
  aria-label={compact?'Team: '+(team?.label??availability):'Team'}
  type="inline" size="lg" autoAlign={false} items={teamOptions} selectedItem={team}
  disabled={locked||teamAvailability!=='ready'} label={label} itemToString={item=>item?.label??''}
  itemToElement={item=><span title={item.label}>{item.label}</span>}
  renderSelectedItem={item=>renderLabel(item.label)}
  downshiftProps={{onIsOpenChange:({isOpen})=>{if(isOpen)onOpen();}}}
  onChange={({selectedItem})=>{if(selectedItem)setTeam(selectedItem.value);}}/>;
}
function ChangePassword({onClose}){
 const [password,current]=useState(''),[next,choose]=useState(''),[confirm,repeat]=useState('');
 const [busy,setBusy]=useState(false),[error,setError]=useState(''),[done,setDone]=useState(false),[newPasswordError,setNewPasswordError]=useState('');
 const mismatch=confirm!==''&&next!==confirm;
 async function submit(){
  if(done){onClose();return;}
  if(busy)return;
  if(next!==confirm){document.getElementById('confirm-password')?.focus();return;}
  if(next===password||!next.trim()){setNewPasswordError('Choose a different password.');return;}
  setBusy(true);setError('');setNewPasswordError('');
  try{
   await api('/auth/local/password',{method:'POST',json:{password,new_password:next}});
   current('');choose('');repeat('');setDone(true);
  }catch(error){const message=passwordPolicyMessage(error.code);if(message){setNewPasswordError(message);requestAnimationFrame(()=>document.getElementById('next-password')?.focus());}else setError('Password change failed. Check your current password and choose a different new password.');}
  finally{setBusy(false);}
 }
 return <Modal open size="sm" modalHeading={done?'Password changed':'Change password'}
  primaryButtonText={done?'Done':'Change password'} secondaryButtonText={done?undefined:'Cancel'}
  primaryButtonDisabled={busy||(!done&&(!password||next.length<16||!confirm))}
  onRequestClose={()=>{if(!busy)onClose();}} onRequestSubmit={submit}
  selectorPrimaryFocus={done?undefined:'#current-password'}>
  {done?<p>Other local sessions have been signed out.</p>:<Stack gap={5}>
   {error&&<Notice message={error}/>}
   <PasswordInput id="current-password" labelText="Current password" autoComplete="current-password" value={password} onChange={e=>current(e.target.value)} maxLength={1024}/>
   <PasswordInput id="next-password" labelText="New password (at least 16 characters)" autoComplete="new-password" value={next} invalid={Boolean(newPasswordError)} invalidText={newPasswordError} onChange={e=>{choose(e.target.value);setNewPasswordError('');}} maxLength={1024}/>
   <PasswordInput id="confirm-password" labelText="Confirm new password" autoComplete="new-password" value={confirm} onChange={e=>repeat(e.target.value)} maxLength={1024} invalid={mismatch} invalidText="The new passwords do not match."/>
  </Stack>}
 </Modal>;
}
function WorkspaceAccount({apiTokensAvailable,username,accountLabel,showLabel,logout,onOpen,canEnroll,recoveryEmail,recoveryEmailVerified,canChange,showRecovery,recoveryAvailable,recoveryChecking,refreshRecovery}){
 const [changing,setChanging]=useState(false);
 const [open,setOpen]=useState(false),[enrolling,setEnrolling]=useState(false);
 const trigger=useRef(null),panel=useRef(null);
 const close=()=>{setOpen(false);trigger.current?.focus({preventScroll:true});};
 useEffect(()=>{
  if(!open)return;
  const outside=event=>{if(!panel.current?.contains(event.target)&&!trigger.current?.contains(event.target))setOpen(false);};
  const navigate=()=>setOpen(false);
  document.addEventListener('pointerdown',outside);
  document.addEventListener('focusin',outside);
  window.addEventListener('hashchange',navigate);
  panel.current?.querySelector('button')?.focus({preventScroll:true});
  return()=>{
   document.removeEventListener('pointerdown',outside);
   document.removeEventListener('focusin',outside);
   window.removeEventListener('hashchange',navigate);
  };
 },[open]);
 const escape=event=>{if(event.key==='Escape'&&open){event.preventDefault();close();}};
 const navigateActions=event=>{
  if(event.key==='Escape'){escape(event);return;}
  if(!['ArrowDown','ArrowUp','Home','End'].includes(event.key))return;
  const items=Array.from(panel.current?.querySelectorAll('button')??[]);
  const current=items.indexOf(document.activeElement);
  if(!items.length)return;
  event.preventDefault();
  const index=event.key==='Home'?0:event.key==='End'?items.length-1:
   (current+(event.key==='ArrowDown'?1:-1)+items.length)%items.length;
  items[index]?.focus({preventScroll:true});
 };
 const toggle=()=>{if(!open){onOpen();if(showRecovery)refreshRecovery();}setOpen(!open);};
 const controls={'aria-expanded':open,'aria-controls':open?'account-panel':undefined,onClick:toggle,onKeyDown:escape};
 return <>
  <HeaderGlobalAction ref={trigger} {...controls} aria-label={accountLabel?'Account: '+accountLabel:'Account'} isActive={open}
   tooltipAlignment="end" className={showLabel&&accountLabel?'workspace-account-action':undefined}>
   <AccountIcon/>
   {showLabel&&accountLabel&&<>
    <span className="workspace-account-label" aria-hidden="true" title={accountLabel}>{accountLabel}</span>
    <ChevronDown size={16} aria-hidden="true"/>
   </>}
  </HeaderGlobalAction>
  {open&&<HeaderDisclosurePanel ref={panel} id="account-panel" label="Account" heading={username||accountLabel||'Account'}
   onKeyDown={navigateActions}>
   <ul className="workspace-account-options">
    {canChange&&<li><Button className="workspace-header-row" size="md" kind="ghost" onClick={()=>{setOpen(false);setChanging(true);}}>Change password</Button></li>}
    {showRecovery&&<li><Button className="workspace-header-row" size="md" kind="ghost" onClick={()=>{setOpen(false);setEnrolling(true);}}>Recovery email</Button></li>}
    {apiTokensAvailable&&<li><Button className="workspace-header-row" size="md" kind="ghost" onClick={()=>{setOpen(false);if(location.hash==="#/account/api-tokens")document.getElementById("main-content")?.focus({preventScroll:true});else{location.hash="#/account/api-tokens";requestAnimationFrame(()=>document.getElementById("main-content")?.focus({preventScroll:true}));}}}>API tokens</Button></li>}
    <li><Button className="workspace-header-row" size="md" kind="ghost" onClick={()=>{setOpen(false);location.hash=notificationSettingsHref;}}>Notification settings</Button></li>
    <li className="workspace-account-logout"><Button className="workspace-header-row" size="md" kind="ghost" onClick={()=>{close();logout();}}>Log out</Button></li>
   </ul>
  </HeaderDisclosurePanel>}
  {canChange&&changing&&<ChangePassword onClose={()=>{setChanging(false);requestAnimationFrame(()=>trigger.current?.focus());}}/>}
  {showRecovery&&enrolling&&<EnrollRecovery emailHint={recoveryEmail} emailVerified={recoveryEmailVerified} canEnroll={canEnroll} available={recoveryAvailable} checking={recoveryChecking} onClose={()=>{setEnrolling(false);requestAnimationFrame(()=>trigger.current?.focus({preventScroll:true}));}}/>}
 </>;
}
function WorkspaceArea({onOpen}){
 const choices=[['network','Network & Security'],['servers','Servers']];
 const active=servers?'servers':'network';
 const label=choices.find(([id])=>id===active)[1];
 const [open,setOpen]=useState(false);
 const trigger=useRef(null),panel=useRef(null);
 const close=(restore=false)=>{setOpen(false);if(restore)trigger.current?.focus({preventScroll:true});};
 useEffect(()=>{
  if(!open)return;
  const outside=event=>{if(!panel.current?.contains(event.target)&&!trigger.current?.contains(event.target))setOpen(false);};
  const navigate=()=>setOpen(false);
  document.addEventListener('pointerdown',outside);
  document.addEventListener('focusin',outside);
  window.addEventListener('hashchange',navigate);
  panel.current?.querySelector('[aria-current="true"]')?.focus({preventScroll:true});
  return()=>{document.removeEventListener('pointerdown',outside);document.removeEventListener('focusin',outside);window.removeEventListener('hashchange',navigate);};
 },[open]);
 const navigateItems=event=>{
  if(event.key==='Escape'){event.preventDefault();close(true);return;}
  if(!['ArrowDown','ArrowUp','Home','End'].includes(event.key))return;
  const items=Array.from(panel.current?.querySelectorAll('a')??[]);
  if(!items.length)return;
  event.preventDefault();event.stopPropagation();
  const current=items.indexOf(document.activeElement);
  const index=event.key==='Home'?0:event.key==='End'?items.length-1:
   (current+(event.key==='ArrowDown'?1:-1)+items.length)%items.length;
  items[index]?.focus({preventScroll:true});
 };
 return <>
  <HeaderGlobalAction id="workspace-area" ref={trigger} aria-label={'Workspace: '+label} tooltipAlignment="end"
   isActive={open} aria-expanded={open} aria-controls={open?'workspace-area-panel':undefined}
   onClick={()=>{if(!open)onOpen();setOpen(!open);}} onKeyDown={event=>{if(event.key==='Escape'&&open){event.preventDefault();close(true);}}}>
   <Switcher size={headerIconSize} aria-hidden="true"/>
  </HeaderGlobalAction>
  {open&&<HeaderDisclosurePanel ref={panel} id="workspace-area-panel" className="workspace-area-panel" label="Workspace"
   onKeyDownCapture={navigateItems}>
   <CarbonSwitcher aria-label="Available workspaces" expanded>
    {choices.map(([id,text])=><SwitcherItem key={id} href={workspaceAreaHref(id)} isSelected={id===active} aria-current={id===active?'true':undefined}
     onClick={event=>{if(event.button!==0||event.altKey||event.ctrlKey||event.metaKey||event.shiftKey)return;event.preventDefault();if(id===active)close(true);else changeArea(id);}}>
      <span>{text}</span>{id===active&&<Checkmark size={16} aria-hidden="true"/>}
    </SwitcherItem>)}
   </CarbonSwitcher>
  </HeaderDisclosurePanel>}
 </>;
}
function WorkspaceHeader({apiTokensAvailable,authorized,allowedNavigation=workspaceNavigation,username,accountLabel,canEnroll,recoveryEmail,recoveryEmailVerified,canChange,showRecovery,recoveryAvailable,recoveryChecking,refreshRecovery,view,light,setLight,logout,team,setTeam,teamOptions,teamAvailability,teamLocked}){
 const [desktop,setDesktop]=useState(()=>matchMedia('(min-width: 1056px)').matches);
 const [navOpen,setNavOpen]=useState(false);
 const compact=useCompactLayout();
 // Keep the full account label for Carbon extra-large headers only.
 const compactAccount=useCompactLayout('(width < 82rem)');
 // Keep the existing compact selector at constrained desktop widths; its
 // label and chevron must never overlap the fixed global actions.
 const compactTeam=compact||(desktop&&compactAccount);
 const menuButton=useRef(null);
 useEffect(()=>{
  const media=matchMedia('(min-width: 1056px)');
  const update=()=>{setDesktop(media.matches);if(media.matches)setNavOpen(false);};
  media.addEventListener('change',update);update();
  return()=>media.removeEventListener('change',update);
 },[]);
 useEffect(()=>{
  const close=()=>setNavOpen(false);
  window.addEventListener('hashchange',close);
  return()=>window.removeEventListener('hashchange',close);
 },[]);
 const close=(restore=false)=>{setNavOpen(false);if(restore)menuButton.current?.focus();};
 const open=authorized&&!desktop&&navOpen;
 const focusPage=()=>document.getElementById('main-content')?.focus();
 const followNavigation=event=>{
  if(event.button!==0||event.altKey||event.ctrlKey||event.metaKey||event.shiftKey)return;
  close();
  requestAnimationFrame(focusPage);
 };
 return <>
  <Header aria-label="Beacon">
   <SkipToContent href="#main-content" onClick={event=>{event.preventDefault();close();focusPage();}}/>
   {authorized&&!desktop&&<HeaderMenuButton ref={menuButton} aria-label={open?'Close navigation':'Open navigation'} aria-expanded={open}
    aria-controls={navigationId} isActive={open} onKeyDown={event=>{if(open&&event.key==='Escape'){event.preventDefault();close(true);}}} onClick={()=>setNavOpen(value=>!value)}/>}
   {authorized&&<HeaderName className="beacon-header-name" prefix="" href={allowedNavigation[0]?.href??'#/help'}>
    <BeaconLogo light={light} compact={!desktop}/>
   </HeaderName>}
   {authorized&&desktop&&<HeaderNavigation aria-label="Beacon navigation">
    {allowedNavigation.map(item=><HeaderMenuItem key={item.page} href={item.href} isActive={view===item.page}
     aria-current={view===item.page?'page':undefined} onClick={item.page==='settings'?followNavigation:undefined}><span className="workspace-nav-label"><item.icon size={16} aria-hidden="true"/>{item.label}</span></HeaderMenuItem>)}
   </HeaderNavigation>}
   <HeaderGlobalBar>
    {authorized&&<WorkspaceTeam team={team} setTeam={setTeam} teamOptions={teamOptions} teamAvailability={teamAvailability}
     compact={compactTeam} locked={teamLocked} onOpen={()=>close()}/>}
    <HeaderGlobalAction aria-label={light?'Dark mode':'Light mode'} onClick={()=>setLight(!light)}>{light?<Asleep size={headerIconSize}/>:<Light size={headerIconSize}/>}</HeaderGlobalAction>
    {authorized&&desktop&&<HeaderGlobalAction href="#/help" aria-label="Help" aria-current={view==='help'?'page':undefined}
     isActive={view==='help'} onClick={followNavigation}><Help size={headerIconSize}/></HeaderGlobalAction>}
    {authorized&&<AssignmentNotifications onOpen={()=>close()}/>}
    {authorized&&<WorkspaceAccount apiTokensAvailable={apiTokensAvailable} username={username} accountLabel={accountLabel} showLabel={desktop&&!compactAccount} canEnroll={canEnroll} recoveryEmail={recoveryEmail} recoveryEmailVerified={recoveryEmailVerified} canChange={canChange} showRecovery={showRecovery} recoveryAvailable={recoveryAvailable} recoveryChecking={recoveryChecking} refreshRecovery={refreshRecovery} logout={logout} onOpen={()=>close()}/>}
    {authorized&&<WorkspaceArea onOpen={()=>close()}/>}
   </HeaderGlobalBar>
  </Header>
  {authorized&&!desktop&&<SideNav id={navigationId} aria-label="Beacon navigation" expanded={open}
   onToggle={(event,expanded)=>{if(!expanded)close(event.key==='Escape');}} onOverlayClick={()=>close(true)}>
   <SideNavItems>{allowedNavigation.map(item=><SideNavLink key={item.page} href={item.href} isActive={view===item.page} renderIcon={item.icon}
    aria-current={view===item.page?'page':undefined} onClick={followNavigation}>{item.label}</SideNavLink>)}
    <SideNavLink href="#/help" isActive={view==='help'} aria-current={view==='help'?'page':undefined}
     renderIcon={Help} onClick={followNavigation}>Help</SideNavLink>
   </SideNavItems>
  </SideNav>}
 </>;
}
function BackToTop({main}){
 const [pastFirstScreen,setPastFirstScreen]=useState(false);
 const [focused,setFocused]=useState(false);
 useEffect(()=>{
  const update=()=>setPastFirstScreen(window.scrollY>=window.innerHeight);
  update();
  window.addEventListener('scroll',update,{passive:true});
  window.addEventListener('resize',update);
  return ()=>{
   window.removeEventListener('scroll',update);
   window.removeEventListener('resize',update);
  };
 },[]);
 const top=()=>{
  main.current?.focus({preventScroll:true});
  const reduceMotion=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  window.scrollTo({top:0,behavior:reduceMotion?'instant':'smooth'});
 };
 return (pastFirstScreen||focused)&&
  <div className="back-to-top">
   <IconButton kind="secondary" align="top" label="Back to top" onClick={top}
    onFocus={()=>setFocused(true)} onBlur={()=>setFocused(false)}>
    <UpToTop size={16} aria-hidden="true"/>
   </IconButton>
  </div>;
}

function App(){
 useSyncExternalStore(subscribeRegion,getRegion);
 const [teamPreference,setTeam]=useState(savedWorkspaceTeam);
 useEffect(()=>{try{localStorage.setItem(workspaceTeamStorage,JSON.stringify(teamPreference));}catch{}},[teamPreference]);
 const main=useRef(null);
 const [locationRoute,setRoute]=useState(route),[sessionVersion,bumpSession]=useState(0),[refresh,bumpRefresh]=useState(0),[light,setLight]=useState(readLightPreference),[notice,setNotice]=useState('');
 const [recoveryLink,setRecoveryLink]=useState(readRecoveryLink),[requestRecovery,setRequestRecovery]=useState(false);
 const [recoveryVersion,bumpRecovery]=useState(0);
 useEffect(()=>{
  markWorkspaceEntry();
  const update=event=>{
   const next=readRecoveryLink();
   if(!next)markWorkspaceEntry(event.oldURL);
   setRecoveryLink(next);setRequestRecovery(false);setRoute(route());
   if(next)bumpRecovery(n=>n+1);
  };
  window.addEventListener('hashchange',update);
  return()=>window.removeEventListener('hashchange',update);
 },[]);
 useLayoutEffect(()=>{
  applyCarbonTheme(light);
  document.querySelectorAll('link[data-beacon-icon]').forEach(icon=>icon.setAttribute('href',brandAsset('mark',light)));
 },[light]);
 const session=useLoad(signal=>api('/auth/session',{signal}),[sessionVersion]);
 const authorized=session.value?.authenticated===true;
 const restricted=session.value?.restricted_features===true;
 const grants=new Set(session.value?.feature_permissions??[]);
 const readArea=area=>!restricted||grants.has(area+'_read');
 const navAreas={'':'overview',advisories:'advisories',customers:'customers',assets:'devices',settings:'settings'};
 const allowedNavigation=workspaceNavigation.filter(item=>readArea(navAreas[item.page]));
 const canViewModels=session.value?.can_manage_accounts===true||grants.has('models_read');
 const canManageModels=session.value?.can_manage_accounts===true;
 const releaseNotices=useReleaseNotices(authorized&&canManageModels&&!recoveryLink,sessionVersion);
 const securityOperator=canManageModels||session.value?.can_manage_security===true;
 const canViewFirmware=readArea('firmware');
 const auditAllowed=readArea('audit');
 const username=session.value?.username;
 const accountLabel=session.value?.auth_mode==='local'?username:session.value?.account_label||username;
 const localShown=session.value?.auth_mode!=='entra'||session.value?.local_available===true;
 const checkRecovery=Boolean(session.value&&(recoveryLink||(!authorized&&localShown)||session.value.auth_mode==='local'));
 const recovery=useLoad(signal=>checkRecovery?api(recoveryPath,{signal}).catch(()=>({available:false})):Promise.resolve(null),
  [checkRecovery,sessionVersion,recoveryVersion]);
 const recoveryAvailable=recovery.value?.available===true;
 const recoveryChecking=checkRecovery&&!recovery.value&&!recovery.error;
 const canEnroll=authorized&&session.value?.auth_mode==='local'&&recoveryAvailable&&recovery.value?.can_enroll===true;
 const signIn=(afterReset=false)=>{if(afterReset===true)bumpSession(n=>n+1);setRecoveryLink(null);setRequestRecovery(false);requestAnimationFrame(()=>document.getElementById('login-user')?.focus());};
 const [,catalogChanged]=useState(0);
 useEffect(()=>{
  if(!authorized)return;
  const controller=new AbortController();
  const update=()=>api('/api/fortios-releases',{signal:controller.signal}).then(({items})=>{
   if(!controller.signal.aborted){loadFortios(items);catalogChanged(n=>n+1);}
  }).catch(()=>{}); // Keep the last snapshot and manual entry available.
  const updateProducts=()=>api('/api/product-releases',{signal:controller.signal}).then(({items})=>{
   if(!controller.signal.aborted){loadProductReleases(items);catalogChanged(n=>n+1);}
  }).catch(()=>{});
  const updateVendorCatalog=()=>api('/api/vendor-catalogs',{signal:controller.signal}).then(({items})=>{
   if(!controller.signal.aborted){loadVendorCatalogs(items);catalogChanged(n=>n+1);}
  }).catch(()=>{});
  const changed=()=>catalogChanged(n=>n+1);
  window.addEventListener('fortios-catalog-changed',changed);
  update();updateProducts();updateVendorCatalog();
  window.addEventListener('vendor-catalog-changed',updateVendorCatalog);
  const timer=setInterval(()=>{update();updateProducts();updateVendorCatalog();},6*60*60*1000);
  return ()=>{controller.abort();clearInterval(timer);window.removeEventListener('vendor-catalog-changed',updateVendorCatalog);window.removeEventListener('fortios-catalog-changed',changed);};
 },[authorized]);
 const workspaceCatalog=useLoad(signal=>authorized?readPages('/api/msp/workspaces',100,signal):Promise.resolve([]),[authorized,sessionVersion,refresh]);
 const workspaces=workspaceCatalog.value;
 const teamCatalog=useLoad(async signal=>{
  if(!authorized)return null;
  const {items}=await api('/api/teams?all_workspaces=true',{signal});
  return {items:items.sort((a,b)=>a.localeCompare(b))};
 },[authorized,sessionVersion,refresh]);
 const teamAvailability=Array.isArray(teamCatalog.value?.items)?'ready':teamCatalog.error||teamCatalog.value?'failed':'loading';
 const teamOptions=[allTeams,...(teamAvailability==='ready'?[...teamCatalog.value.items.map(value=>({
  value,label:value===allTeams.label||value===unassignedTeam.label?value+' (named team)':value,
 })),unassignedTeam]:[])];
 const teamOption=teamOptions.find(option=>option.value===teamPreference)??allTeams;
 const team=teamOption.value;
 const teamKey=JSON.stringify(team);
 const hiddenApiRoute=!automationApiUiEnabled&&(
  locationRoute[0]==='account'&&locationRoute[1]==='api-tokens'||
  locationRoute[0]==='system'&&locationRoute[1]==='users'&&locationRoute[2]==='api-tokens');
 const apiFallback=locationRoute[0]==='system'&&canManageModels&&readArea('settings')?'#/system/users':
  readArea('settings')?'#/settings':allowedNavigation[0]?.href??'#/help';
 const activeRoute=hiddenApiRoute?apiFallback.slice(2).split('/'):locationRoute;
 const [routeView,routeId,severity]=activeRoute;
 useEffect(()=>{
  if(authorized&&hiddenApiRoute){location.replace(apiFallback);focusSettingsPage();}
 },[authorized,hiddenApiRoute,apiFallback]);
 const legacyCustomers=routeView==='assets'&&['sites','customers'].includes(routeId);
 const view=legacyCustomers?'customers':routeView,id=legacyCustomers?undefined:routeId;
 const area=(view==='my-work'||view==='server-updates'&&servers)?'advisories':view==='system'?'settings':navAreas[view];
 const ownApiTokens=view==='account'&&id==='api-tokens'&&locationRoute.length===2;
 const managedApiTokens=view==='system'&&id==='users'&&severity==='api-tokens'&&Boolean(locationRoute[3]);
 const viewAllowed=managedApiTokens?session.value?.can_manage_accounts===true:ownApiTokens&&session.value?.api_tokens_available===true||view==='help'||view==='notifications'||(view==='settings'&&id==='notifications')||(area!==undefined&&readArea(area)&&
  (!restricted||((view!=='assets'||id!=='firmware'||canViewFirmware)&&
   (view!=='assets'||!['models','by-model'].includes(id)||canViewModels)&&
   (view!=='system'||id!=='audit'||auditAllowed)&&
   (!(view==='system'&&id==='users'||view==='settings'&&['teams','maintenance','tls','sso','security'].includes(id))||canManageModels)&&
   (!(view==='assets'&&['new','import'].includes(id))||grants.has('devices_write'))&&
   (!(view==='assets'&&id==='edit')||grants.has('devices_write')||grants.has('edit_devices')))));
 useEffect(()=>{
  if(authorized&&restricted&&!view&& !readArea('overview'))location.replace(allowedNavigation[0]?.href??'#/help');
 },[authorized,restricted,view,sessionVersion]);

 const importFromCustomers=view==='assets'&&id==='import'&&severity==='customers';
 // This drilldown shows the whole customer without overwriting the workspace team preference.
 const customerInventory=view==='assets'&&id==='by-customer';
 const personalQueue=view==='my-work'||(view==='advisories'&&['my-work','notifications'].includes(severity));
 const overviewMode=id==='overview'&&overviewListModes.includes(severity)?severity:null;
 const isAdvisoryDetails=view==='advisories'&&Boolean(id)&&id!=='severity'&&id!=='overview';
 const inventoryPending=view==='assets'&&(!id||id==='firmware'||id==='by-firmware'||id==='by-model'||id==='missing-firmware'||customerInventory)?
  <InventoryLoading isFirmware={id==='firmware'} canManageModels={canManageModels} canViewModels={canViewModels} canViewFirmware={canViewFirmware} canManageSources={canManageModels&&readArea('settings')}/>:undefined;
 const workspacePending=view==='advisories'?
  isAdvisoryDetails?<Page title="Advisory details"><AdvisoryDevicesLoading/></Page>:
   <Page title="Advisories"><AdvisoriesTableLoading/></Page>:
  view===''?<VulnerabilityOverviewLoading Page={OverviewPage} team={team}/>:
  view==='customers'&&!id?<Page title="Customers" className="directory-page">
   <ResponsiveTableLoading desktop={6} label="Loading customers"/>
  </Page>:inventoryPending;
 // The header always offers the preference, but global views never wait on it.
 const usesTeamScope=!ownApiTokens&&!personalQueue&&!customerInventory&&view!=='system'&&view!=='settings'&&view!=='help'&&view!=='notifications'&&!(view==='assets'&&id==='import');
 useEffect(()=>{
  if(legacyCustomers)location.replace('#/customers');
  else if(view==='assets'&&id==='models'&&severity)location.replace('#/assets/by-model/'+encodeURIComponent(severity));
 },[legacyCustomers,view,id,severity]);
 const catalog=useLoad(signal=>authorized&&['advisories',''].includes(view)?readPages('/api/advisories?include_asset_impact=false',servers?500:50,signal).then(rows=>rows.map(mapAdvisory)):Promise.resolve([]),[authorized,['advisories',''].includes(view),refresh,sessionVersion]);
 // One mounted result across Overview and the list. Leaving for a write-capable
 // route invalidates it, including on return from an advisory detail mutation.
 const statusActive=authorized&&Boolean(workspaces&&catalog.value)&&
  (view===''||view==='advisories'&&!isAdvisoryDetails)&&(teamPreference===null||teamAvailability==='ready');
 const overview=useAdvisoryStatus(statusActive,sessionVersion,workspaces,team,refresh,catalog.value);
 const locations=useLoad(signal=>authorized?api('/api/sites',{signal}):Promise.resolve({items:[]}),[authorized,refresh,sessionVersion]);
 const directory=useLoad(signal=>authorized&&isAdvisoryDetails
  ?readPages('/api/msp/overview?directory=true&include_finding_impact=false',100,signal):Promise.resolve(null),[authorized,isAdvisoryDetails,refresh,sessionVersion]);
 const [lists,setLists]=useState({});
 useEffect(()=>{
  if(!authorized||!(session.value?.auth_mode==='local'||session.value?.renewable))return;
  return watchLocalActivity(()=>{setLists({});bumpSession(x=>x+1);},
   {entra:session.value.auth_mode==='entra',role:session.value.entra_role??null});
 },[authorized,session.value?.auth_mode,session.value?.renewable,session.value?.entra_role,sessionVersion]);
 // Signal only invalidation across tabs. Never put identities or results in storage.
 useEffect(()=>{
  const invalidate=event=>{
   if(event.key==='beacon-session-change'){setLists({});bumpSession(x=>x+1);}
  };
  window.addEventListener('storage',invalidate);
  return ()=>window.removeEventListener('storage',invalidate);
 },[]);
 function sessionChanged(){
  setLists({});
  bumpSession(x=>x+1);
  try{localStorage.setItem('beacon-session-change',crypto.randomUUID());}catch{}
 }
 const listKey=JSON.stringify([team,severity??null]);
 const defaultList=overviewMode?advisoryListFromOverview(overviewMode):emptyAdvisoryList;
 const updateList=change=>setLists(previous=>{
  const state=previous[listKey]??defaultList;
  return {...previous,[listKey]:{...state,...change(state)}};
 });
 // Keep only navigation state, scoped to the current team and session.
 const serverUpdatesKey='server-updates:'+teamKey;
 const updateServerUpdates=change=>setLists(previous=>({...previous,
  [serverUpdatesKey]:change(previous[serverUpdatesKey]??emptyServerUpdatesList)}));
 const openAllAdvisories=()=>setLists(previous=>({...previous,[JSON.stringify([team,null])]:{...emptyAdvisoryList,view:'all'}}));
 const openOverviewAdvisories=(event,mode)=>{
  if(event.ctrlKey||event.metaKey||event.altKey||event.shiftKey)return;
  setLists(previous=>({...previous,[JSON.stringify([team,mode])]:advisoryListFromOverview(mode)}));
 };
 const reload=()=>bumpRefresh(x=>x+1);
 async function logout(){try{await api('/auth/logout',{method:'POST'});sessionChanged();}catch(e){setNotice(errorText(e));}}
 return <Theme theme={light?'white':'g100'} data-floating-menu-container="" className={'app '+(light?'light':'dark')}>
 <WorkspaceHeader key={sessionVersion} apiTokensAvailable={automationApiUiEnabled&&session.value?.api_tokens_available===true} authorized={authorized} allowedNavigation={allowedNavigation} canEnroll={canEnroll&&!recoveryLink} recoveryEmail={recovery.value?.email} recoveryEmailVerified={recovery.value?.email_verified} showRecovery={authorized&&session.value?.auth_mode==='local'&&!recoveryLink} recoveryAvailable={recoveryAvailable} recoveryChecking={recoveryChecking} refreshRecovery={()=>bumpRecovery(n=>n+1)} canChange={session.value?.can_change_password===true&&!recoveryLink} username={session.value?.username} accountLabel={accountLabel} view={view==='my-work'?'':importFromCustomers?'customers':view==='system'?'settings':view} light={light} setLight={setLight} logout={logout} team={customerInventory||personalQueue?allTeams:teamAvailability==='ready'?teamOption:null}
  setTeam={setTeam} teamOptions={customerInventory||personalQueue?[allTeams]:teamOptions} teamAvailability={customerInventory||personalQueue?'ready':teamAvailability}
  teamLocked={customerInventory||personalQueue}/>
 <main ref={main} id="main-content" className="workspace" tabIndex={-1}><Notice message={notice}/>
 <Load result={session} standalone>{()=>recoveryLink?
  checkRecovery&&!recovery.value&&!recovery.error&&recoveryLink.purpose!=='invalid'?<InlineLoading description="Checking recovery availability…"/>:
   <RecoveryLink key={recoveryVersion} link={recoveryLink} authenticated={authorized} available={recoveryAvailable}
    onBack={signIn} onForgetToken={()=>setRecoveryLink(current=>({purpose:current?.purpose}))}/>:
  !authorized?(requestRecovery?<RequestRecovery available={recoveryAvailable} checking={recoveryChecking} onBack={signIn}/>:
   <Login light={light} onLogin={sessionChanged} entra={session.value?.auth_mode==='entra'} localAvailable={session.value?.local_available}
    microsoftLoginUrl={session.value?.microsoft_login_url} renewalRequired={session.value?.renewal_required===true} onForgot={()=>{bumpRecovery(n=>n+1);setRequestRecovery(true);}}/>) :!viewAllowed?<Page title="Access denied"><Notice message="Your role does not grant access to this view." kind="warning"/></Page>:usesTeamScope&&teamAvailability!=='ready'&&teamPreference!==null
  ?teamAvailability==='failed'?<LoadFailure message="Team scope unavailable." onRetry={reload} standalone/>:workspacePending??<InlineLoading description="Loading team scope…"/>:<>
  <SettingsOperator.Provider value={session.value?.can_manage_accounts===true}>
  <SettingsSecurityOperator.Provider value={securityOperator}>
  <SettingsSsoOperator.Provider value={session.value?.can_manage_sso===true||session.value?.can_manage_accounts===true}>
  <SettingsAudit.Provider value={auditAllowed}>
  {view===''&&<ReleaseBanner notices={releaseNotices}/>}
  {ownApiTokens?<ApiTokens key={'self-'+sessionVersion} Page={Page} returnLink={[allowedNavigation[0]?.href??'#/help',allowedNavigation[0]?.label??'Help']}/>:managedApiTokens?<ApiTokens key={locationRoute[3]+'-'+sessionVersion} Page={SettingsPage} principal={locationRoute[3]} returnLink={['#/system/users','Users & roles']}/>:view==='notifications'?<NotificationHistory Page={Page}/>:view==='server-updates'?<ServerUpdates key={teamKey} Page={Page} team={team} refresh={refresh} state={lists[serverUpdatesKey]??emptyServerUpdatesList} updateState={updateServerUpdates}/>:view==='my-work'?<MyWork Page={Page} workspaces={workspaces}/>:view==='help'?<QuickStart Page={Page} section={id} useLoad={useLoad}/>:view==='settings'?(id==='sources'?<SourceSettings Page={SettingsPage} useLoad={useLoad} vendorName={vendorName}/>:id==='smtp'?<SmtpSettings Page={SettingsPage}/>:id==='notifications'?<NotificationSettings Page={readArea("settings")?SettingsPage:Page} personalOnly={!readArea("settings")} operator={session.value?.can_manage_accounts===true} section={severity}/>:id==='region'?<RegionSettings Page={SettingsPage}/>:id==='security'?<SecuritySettings Page={SettingsPage} operator={securityOperator}/>:id==='maintenance'?<MaintenanceSettings Page={SettingsPage} operator={session.value?.can_manage_accounts===true} section={severity} notices={releaseNotices}/>:id==='tls'?<TlsSettings Page={SettingsPage} operator={session.value?.can_manage_accounts===true}/>:id==='sso'?<EntraSettings Page={SettingsPage} operator={session.value?.can_manage_sso===true||session.value?.can_manage_accounts===true}/>:id==='teams'?
   <TeamSettings Page={SettingsPage} operator={session.value?.can_manage_accounts===true} onCreated={reload}
    onDeleted={deleted=>{setTeam(previous=>previous===deleted?null:previous);reload();}}
    onRenamed={(oldName,newName)=>{setTeam(previous=>previous?.toLowerCase()===oldName.toLowerCase()?newName:previous);reload();}}/>:
   <SettingsHub Page={Page} securityOperator={securityOperator} auditAllowed={auditAllowed} operator={session.value?.can_manage_accounts===true} ssoOperator={session.value?.can_manage_sso===true||session.value?.can_manage_accounts===true} onNavigate={focusSettingsPage}/>):view==='system'?(id==='audit'?<AuditPage/>:id==='users'?<ManagedAccounts Page={SettingsPage}/>:<SystemPage key={['sync-history','sources'].includes(id)?JSON.stringify([id,severity]):'system'} directHistory={id==='sync-history'} directSource={severity} initialSource={id==='sources'?severity:null}/>):view==='customers'?<CustomerDirectory key={teamKey} customerId={id} siteId={severity} siteView={locationRoute[3]} deviceId={locationRoute[4]} refresh={refresh} onSiteCreated={reload} team={team} teams={teamCatalog.value?.items} workspaces={workspaces}/>:view==='assets'&&id==='import'?<ImportPage onImported={reload} fromCustomers={importFromCustomers}/>:view==='assets'&&id==='models'&&!canViewModels?<Page title="Model catalog"><Notice message="Only Operators can manage models."/></Page>:view==='assets'?<Load result={workspaceCatalog} pending={inventoryPending} onRetry={reload} standalone>{()=> <Load result={locations} pending={inventoryPending} onRetry={reload} standalone>{({items})=><Inventory key={teamKey} sites={items} refresh={refresh} subroute={id} siteId={id==='firmware'?undefined:severity} firmwarePath={id==='firmware'?locationRoute.slice(2,5):undefined} team={customerInventory?null:team} teams={teamCatalog.value?.items} workspaces={workspaces} canManageModels={canManageModels} canViewModels={canViewModels} canViewFirmware={canViewFirmware} canManageSources={canManageModels&&readArea('settings')}/>}</Load>}</Load>:
   <Load result={view==='advisories'&&!isAdvisoryDetails?{value:true}:workspaceCatalog} pending={workspacePending} onRetry={reload} standalone>{()=> <Load result={catalog} pending={workspacePending} onRetry={reload} standalone>{cases=>{
    if(isAdvisoryDetails){
     const item=cases.find(a=>a.id===id);
     return item?<Load result={locations} pending={<Page returnLink={advisoryReturnLink(severity)}>
      <AdvisoryOverview advisory={item}><AdvisoryDevicesLoading/></AdvisoryOverview>
     </Page>}>{({items})=><Advisory key={JSON.stringify([item.id,personalQueue?null:team,locationRoute[3]])} a={item} sites={items} directory={directory} fromSeverity={severity} team={personalQueue?null:team} workspaces={workspaces} focusAsset={['my-work','server-updates','notifications'].includes(severity)?locationRoute[3]:null}/>}</Load>:
      <Page title="Advisory not found" returnLink={['#/advisories','Advisories']}/>;
    }
    return view==='advisories'?<AdvisoryList statusAction={<StatusUpdate overview={overview}/>} cases={cases} initialSeverity={id==='severity'?severity:undefined} listSource={overviewMode??severity} kevAvailable={cases.length>0&&cases.every(a=>a.kevAvailable)} state={lists[listKey]??defaultList} update={updateList} impact={{value:overview.value?.items,models:overview.value?.models,modelsTruncated:overview.value?.modelsTruncated,error:workspaceCatalog.error??overview.error}} statusScope={{active:statusActive,sessionVersion,workspaces,team,refresh,catalog:catalog.value}}/>:<Dashboard canViewAdvisories={readArea('advisories')} canViewSources={readArea('settings')} onRetry={reload} overview={overview} cases={cases} refresh={refresh} team={team} openAllAdvisories={openAllAdvisories} openOverviewAdvisories={openOverviewAdvisories} workspaces={workspaces}/>;
   }}</Load>}</Load>}
  </SettingsAudit.Provider>
  </SettingsSsoOperator.Provider>
  </SettingsSecurityOperator.Provider>
  </SettingsOperator.Provider>
 </>}</Load>
 {authorized&&!recoveryLink&&<BackToTop main={main}/>}
 </main>
 </Theme>;
}
// Public contact links must never mount App: App loads authenticated session,
// customer, catalog and finding data. The entry guard handles links even when
// the tab was already displaying an authenticated workspace.
function PublicContactPage({link,onForgetToken}){
 const [light,setLight]=useState(readLightPreference);
 useLayoutEffect(()=>{applyCarbonTheme(light);},[light]);
 return <Theme theme={light?'white':'g100'} className={'app '+(light?'light':'dark')}>
  <Header aria-label="Beacon">
   <HeaderGlobalBar>
    <HeaderGlobalAction aria-label={light?'Dark mode':'Light mode'} onClick={()=>setLight(!light)}>{light?<Asleep size={headerIconSize}/>:<Light size={headerIconSize}/>}</HeaderGlobalAction>
   </HeaderGlobalBar>
  </Header>
  <main className="workspace"><ContactNotificationLink link={link} onForgetToken={onForgetToken} brand={<BeaconLogo light={light}/>}/></main>
 </Theme>;
}
function Entry(){
 const [link,setLink]=useState(()=>readContactNotificationLink()??readAdvisorySubscriptionLink()),[version,bumpVersion]=useState(0);
 useLayoutEffect(()=>{
  const update=event=>{
   const next=readContactNotificationLink()??readAdvisorySubscriptionLink();
   if(next){event.stopImmediatePropagation();setLink(next);bumpVersion(value=>value+1);}
  };
  window.addEventListener('hashchange',update,true);
  return()=>window.removeEventListener('hashchange',update,true);
 },[]);
 return link?<PublicContactPage key={version} link={link} onForgetToken={()=>setLink(current=>({...current,token:undefined}))}/>:<App/>;
}
createRoot(document.getElementById('root')).render(<Entry/>);
