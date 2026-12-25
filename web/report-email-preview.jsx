import React,{useEffect,useId,useRef,useState} from 'react';
import {ContentSwitcher,Stack,Switch,TextArea} from '@carbon/react';

// The HTML originates exclusively from escaped browser templates, not an API
// HTML response. The inline document retains the intended recipient colours.
export function ReportEmailPreview({email,plainLabel='Email summary',selectRequest=0}){
 const id=useId(), plain=useRef(null);
 const [mode,setMode]=useState(0);
 useEffect(()=>{
  if(selectRequest)setMode(1);
 },[selectRequest]);
 useEffect(()=>{
  if(mode===1&&selectRequest){plain.current?.focus();plain.current?.select();}
 },[mode,selectRequest]);
 return <Stack gap={3}>
  <ContentSwitcher lowContrast size="sm" aria-label="Report preview format"
   selectedIndex={mode} onChange={({index})=>setMode(index)}>
   <Switch text="Formatted" name="formatted" aria-controls={id+'-preview'}/>
   <Switch text="Plain text" name="plain" aria-controls={id+'-preview'}/>
  </ContentSwitcher>
  <div id={id+'-preview'}>{mode===0?
   <div role="region" aria-label="Formatted email preview" dangerouslySetInnerHTML={{__html:email.html}}/>:
   <TextArea ref={plain} id={id+'-plain'} labelText={plainLabel} readOnly rows={12} value={email.plain}/>
  }</div>
 </Stack>;
}
