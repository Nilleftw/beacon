import React,{useEffect,useRef,useState} from 'react';
import {Button,InlineLoading,InlineNotification,Link,Modal,PasswordInput,RadioButton,RadioButtonGroup,Stack,Tile} from '@carbon/react';
import {api} from './live-api.mjs';

const path='/api/settings/maintenance/online';
const docs='https://github.com/Nilleftw/beacon/blob/main/docs/OPERATIONS.md#online-application-backup';
const labels={
 idle:'No backup in progress.',busy:'Another Operator has a backup in progress.',
 ready:'Ready for one download. The file expires 10 minutes after creation.',
 downloaded:'Download issued. Check your saved file before leaving.',
 failed:'Backup failed. Check service availability, size and settings, then retry.',
 expired:'Backup expired. Create a new copy.',cancelled:'Backup cancelled.',
};

export function MaintenanceSettings({Page,operator}){
 const [state,setState]=useState(null),[error,setError]=useState(''),[reload,retry]=useState(0);
 const [confirm,setConfirm]=useState(false),[busy,setBusy]=useState(false),[mode,setMode]=useState('full');
 const [password,setPassword]=useState(''),[repeat,setRepeat]=useState('');
 const trigger=useRef(null);
 const status=state?.status,active=['running','ready','busy'].includes(status);
 useEffect(()=>{
  if(!operator||busy||confirm)return;
  const controller=new AbortController();
  let timer;
  async function refresh(){
   try{
    const next=await api(path,{signal:controller.signal});
    if(controller.signal.aborted)return;
    setState(next);
    if(['running','ready','busy'].includes(next.status))timer=setTimeout(refresh,2500);
   }catch{if(!controller.signal.aborted)setState({status:'unavailable'});}
  }
  refresh();
  return()=>{controller.abort();clearTimeout(timer);};
 },[operator,reload,busy,confirm]);
 function close(){
  setPassword('');setRepeat('');setConfirm(false);
  trigger.current?.focus();
 }
 async function submit(action){
  if(busy)return;
  setBusy(true);setError('');
  try{
   if(action==='start'){
    setState(await api(path,{method:'POST',json:{mode,password}}));
    close();
   }else if(action==='download'){
    const blob=await api(path+'/'+state.job+'/download',{method:'POST',binary:true});
    const link=document.createElement('a');
    link.href=URL.createObjectURL(blob);link.download='beacon-'+state.mode+'.backup';
    link.click();setTimeout(()=>URL.revokeObjectURL(link.href),30000);
    setState({status:'downloaded'});
   }else setState(await api(path+'/'+state.job+'/cancel',{method:'POST'}));
  }catch(e){
   setError(e.status===409?'The backup changed or expired. Refresh status.':'Could not complete the request. Check status and retry.');
   if(action==='start')close();
  }finally{setBusy(false);}
 }
 return <Page title="Maintenance" description="Back up Beacon while people continue working." returnLink={['#/settings','Settings']}>
  {!operator?<InlineNotification kind="error" lowContrast hideCloseButton title="Only Operators can view maintenance information."/>:
   <Stack gap={5}>
    <Tile><Stack gap={4}>
     <h2>Application backup</h2>
     <p>Full Beacon includes all workspaces, accounts, workflow history, integration settings, stored secrets and TLS keys. Database only excludes files. Neither includes Docker, host settings or external secrets.</p>
     <p>Maximum compressed database size is 64 MiB. Avoid configuration changes during backup.</p>
     {!state||status==='running'?<InlineLoading description={state?'Creating encrypted backup…':'Checking backup service…'}/>:
      status==='unavailable'?<InlineNotification kind="warning" lowContrast hideCloseButton title="Online backup unavailable." subtitle="Check that the matching prebuilt backup service is running."/>:
      <p role="status">{labels[status]}</p>}
     {error&&<InlineNotification kind="error" lowContrast hideCloseButton title={error}/>}
     <div>
      {status==='ready'&&<Button size="md" disabled={busy} onClick={()=>submit('download')}>Download {state.mode==='full'?'full Beacon':'database'} backup</Button>}
      {['ready','running'].includes(status)&&<Button kind="secondary" size="md" disabled={busy} onClick={()=>submit('cancel')}>{status==='ready'?'Discard file':'Cancel backup'}</Button>}
      {!active&&state&&status!=='unavailable'&&<Button ref={trigger} size="md" disabled={busy} onClick={()=>{setError('');setConfirm(true);}}>Create backup</Button>}
      <Button kind="ghost" size="md" disabled={busy} onClick={()=>{setError('');retry(n=>n+1);}}>Refresh status</Button>
     </div>
    </Stack></Tile>
    <Tile><Stack gap={4}>
     <h2>Restore</h2>
     <p>Use a new, isolated installation and the matching release. Review credentials and delivery settings before bringing services online.</p>
     <div><Link href={docs} target="_blank" rel="noreferrer">Backup and recovery guide</Link></div>
    </Stack></Tile>
   </Stack>}
  {confirm&&<Modal open size="sm" modalHeading="Create backup" primaryButtonText="Start backup" secondaryButtonText="Cancel"
   primaryButtonDisabled={busy||password.trim().length<16||password.length>256||password!==repeat}
   onRequestSubmit={()=>submit('start')} onRequestClose={()=>{if(!busy)close();}}>
   <Stack gap={5}>
    <RadioButtonGroup name="backup-type" legendText="Contents" orientation="vertical" valueSelected={mode} onChange={setMode}>
     <RadioButton id="backup-full" value="full" labelText="Full Beacon (database and protected files)"/>
     <RadioButton id="backup-database" value="database" labelText="Database only"/>
    </RadioButtonGroup>
    <p>Use a unique passphrase and keep it separately. Beacon cannot recover it.</p>
    <PasswordInput id="backup-secret" labelText="Backup passphrase" helperText="16–256 characters" autoComplete="new-password" value={password} onChange={e=>setPassword(e.target.value)}/>
    <PasswordInput id="backup-repeat" labelText="Confirm passphrase" autoComplete="new-password" value={repeat} onChange={e=>setRepeat(e.target.value)} invalid={!!repeat&&password!==repeat} invalidText="Passphrases must match."/>
   </Stack>
  </Modal>}
 </Page>;
}
