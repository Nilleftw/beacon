import React,{useId,useState} from 'react';
import {Button,Stack,Tile} from '@carbon/react';
import {ChevronDown,ChevronUp} from '@carbon/react/icons';
import './source-control-row.scss';
import {formatRegionalDateTime} from './display-datetime.mjs';

const sourceStates={
 not_configured:'Not configured',unavailable:'Unavailable',unconfigured:'Credentials required',
 disabled:'Paused','product excluded':'Product excluded','vendor paused':'Paused',queued:'Queued',running:'Syncing',cooldown:'Waiting',ready:'Ready',
 starting:'Starting','waiting for fresh assessment':'Waiting for assessment',idle:'Ready',
 active:'Active','retry scheduled':'Retry scheduled','invalid configuration':'Invalid configuration',deferred:'Deferred',
};

export function SourceState({phase,requested=false}){
 return <p role="status">{phase?(requested?'On · unavailable':sourceStates[phase]??'Unavailable'):'Checking…'}</p>;
}

export function SourceRunTimes({finished,success,result,successLabel='Last successful sync',successSuffix='',lookup=false,unavailable=false}){
 const valid=value=>typeof value==='string'&&Number.isFinite(Date.parse(value));
 const hasFinished=valid(finished),hasSuccess=valid(success);
 const same=hasFinished&&hasSuccess&&Date.parse(finished)===Date.parse(success);
 return <Stack gap={2}>
  {!lookup&&hasFinished&&(!same||result!=='success')&&<p>Last run: {formatRegionalDateTime(finished)}{result&&result!=='success'?' ('+result+')':''}.</p>}
  {hasSuccess?<p>{successLabel}: {formatRegionalDateTime(success)}{successSuffix}.</p>:
   <p>{lookup?successLabel:hasFinished?successLabel:'Last run'}: {unavailable?'unavailable':'not recorded'}.</p>}
 </Stack>;
}

export function SourceControlRow({title,status,times,toggle,feedback,children,compact=false}){
 const [expanded,setExpanded]=useState(false);
 const details=useId();
 if(!compact)return <Tile aria-label={title}><Stack gap={3}>
  <strong>{title}</strong>{status}{times}{toggle}{children}{feedback}
 </Stack></Tile>;
 return <li className="settings-source-row" aria-label={title}>
  <div className="settings-source-row-main">
   <strong>{title}</strong><Stack gap={2}>{status}{times}</Stack>
   <div className="settings-source-row-controls">
    {toggle}
    <Button kind="ghost" size="sm" renderIcon={expanded?ChevronUp:ChevronDown} aria-label={'Details for '+title}
     aria-expanded={expanded} aria-controls={details} onClick={()=>setExpanded(value=>!value)}>Details</Button>
   </div>
  </div>
  <div id={details} className="settings-source-row-details" hidden={!expanded}><Stack gap={3}>{children}</Stack></div>
  {feedback}
 </li>;
}
