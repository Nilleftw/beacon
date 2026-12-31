import React,{useEffect,useState} from 'react';
import {Button,InlineLoading,InlineNotification,Stack,Tag,Tile} from '@carbon/react';
import {ExternalLink} from './external-link.jsx';
import {api} from './live-api.mjs';
import {formatRegionalDateTime} from './display-datetime.mjs';

const path='/api/settings/tls';
const docs='https://github.com/Nilleftw/beacon/blob/main/docs/COMPOSE.md#trusted-https-certificates';
const fallback='Not recorded';
const format=value=>formatRegionalDateTime(value,{fallback});
const validTimestamp=value=>typeof value==='string'&&Number.isFinite(Date.parse(value));
function completeCertificate(value){
 return value?.available===true&&['self-signed','deployment-managed'].includes(value.source)&&
  typeof value.subject==='string'&&typeof value.issuer==='string'&&Array.isArray(value.sans)&&
  value.sans.every(name=>typeof name==='string'&&name.length>0)&&validTimestamp(value.not_before)&&
  validTimestamp(value.not_after)&&Date.parse(value.not_after)>Date.parse(value.not_before)&&
  /^(?:[\da-f]{2}:){31}[\da-f]{2}$/i.test(value.sha256_fingerprint??'')&&
  Number.isInteger(value.chain_length)&&value.chain_length>=1&&typeof value.public_origin==='string'&&
  (value.proxy_origin===null||typeof value.proxy_origin==='string')&&
  Number.isInteger(value.days_remaining)&&typeof value.renewal_warning==='boolean';
}
function validity(certificate){
 if(Date.parse(certificate.not_after)<=Date.now()||certificate.days_remaining<0)
  return {label:'Expired',type:'red',kind:'error',title:'Certificate has expired.',detail:'Contact the host administrator to replace the certificate.'};
 if(Date.parse(certificate.not_before)>Date.now())
  return {label:'Not yet valid',type:'red',kind:'error',title:'Certificate is not yet valid.',detail:'Check the certificate date and server clock with the host administrator.'};
 if(certificate.renewal_warning)
  return {label:'Renewal due',type:'warm-gray',kind:'warning',title:'Certificate expiry is approaching.',detail:'Arrange renewal with the host administrator before the expiry date.'};
 return {label:'Within validity period',type:'green'};
}
const dayText=days=>days<0?'Expired':days===0?'Less than one day remaining':days+' '+(days===1?'day':'days')+' remaining';

export function TlsSettings({Page,operator}){
 const [state,setState]=useState(null),[error,setError]=useState(false),[revision,reload]=useState(0);
 useEffect(()=>{
  if(!operator)return;
  const controller=new AbortController();
  setState(null);setError(false);
  api(path,{signal:controller.signal}).then(value=>{
   if(controller.signal.aborted)return;
   if(value?.available===false||completeCertificate(value))setState(value);
   else setError(true);
  }).catch(()=>{if(!controller.signal.aborted)setError(true);});
  return()=>controller.abort();
 },[operator,revision]);
 const certificate=state?.available===true?state:null;
 const status=certificate?validity(certificate):null;
 return <Page className="settings-subpage settings-record-page" title="HTTPS certificate" returnLink={['#/settings','Settings']}>
  {!operator?<InlineNotification kind="error" lowContrast hideCloseButton title="Only Operators can view HTTPS certificate information."/>:
   <Stack gap={5}>
    <Tile><Stack gap={4}>
     <h2>Native listener certificate</h2>
     {!state&&!error?<InlineLoading description="Checking certificate information…"/>:
      error?<InlineNotification kind="error" lowContrast hideCloseButton title="Could not load certificate information." subtitle="Refresh to try again."/>:
      !certificate?<InlineNotification kind="warning" lowContrast hideCloseButton title="Certificate information unavailable." subtitle="Beacon could not verify the native listener certificate. This does not establish whether the current connection is secure."/>:
      <>
       <div className="settings-record-tags"><Tag size="sm" type="gray">{certificate.source==='self-signed'?'Self-signed':'Deployment-managed'}</Tag>
        <Tag size="sm" type={status.type}>{status.label}</Tag></div>
       {status.kind&&<InlineNotification kind={status.kind} lowContrast hideCloseButton title={status.title} subtitle={status.detail}/>}
       {certificate.source==='self-signed'&&<InlineNotification kind="warning" lowContrast hideCloseButton title="Self-signed certificate" subtitle="Verify the fingerprint before trusting it on a client. For a managed installation, use a certificate issued by a trusted CA."/>}
       <dl className="record-facts">
        <div><dt>Subject</dt><dd>{certificate.subject||fallback}</dd></div>
        <div><dt>Issuer</dt><dd>{certificate.issuer||fallback}</dd></div>
        <div><dt>Valid from</dt><dd>{format(certificate.not_before)}</dd></div>
        <div><dt>Valid until</dt><dd>{format(certificate.not_after)}<div>{dayText(certificate.days_remaining)}</div></dd></div>
        <div><dt>SHA-256 fingerprint</dt><dd>{certificate.sha256_fingerprint}</dd></div>
        <div><dt>Certificates in configured chain</dt><dd>{certificate.chain_length.toLocaleString('en')}</dd></div>
       </dl>
       <Stack gap={2}>
        <h3>Subject alternative names</h3>
        <dl className="record-facts record-facts--single"><div><dt>DNS names and IP addresses</dt><dd>{certificate.sans.length?
         certificate.sans.map((name,index)=><div key={index}>{name}</div>):'None recorded'}</dd></div></dl>
       </Stack>
       <Stack gap={2}>
        <h3>Deployment origins</h3>
        <dl className="record-facts">
         <div><dt>Configured public origin</dt><dd>{certificate.public_origin||fallback}</dd></div>
         <div><dt>Configured proxy origin</dt><dd>{certificate.proxy_origin||'Not configured'}</dd></div>
        </dl>
       </Stack>
       <p className="settings-section-description">Native certificate metadata does not establish browser trust, chain trust or whether configured origins match this connection.</p>
      </>}
     <div><Button kind="secondary" size="md" disabled={!state&&!error} onClick={()=>reload(value=>value+1)}>Refresh certificate</Button></div>
    </Stack></Tile>
    <Tile><Stack gap={4}>
     <h2>Certificate management</h2>
     <p>Host-managed; this page is read-only. Private keys are never displayed here. Validate the replacement certificate, names, chain and matching key. Keep a rollback copy, then restart in a maintenance window.</p>
     <p>Reverse-proxy certificates are separate. Install a privately issued CA on clients according to your trust policy.</p>
     <div><ExternalLink href={docs}>HTTPS certificate management guide</ExternalLink></div>
    </Stack></Tile>
   </Stack>}
 </Page>;
}
