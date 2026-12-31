import React,{useState} from 'react';
import {Button,InlineNotification,Stack} from '@carbon/react';

// Keep correlation references available on demand, without rendering the
// internal identifiers as ordinary user-facing text.
export function SupportCopy({label,text,copiedLabel='Copied',errorLabel='Could not copy.',kind='ghost'}){
 const [result,setResult]=useState(null);
 async function copy(){
  try{await navigator.clipboard.writeText(text);setResult('copied');}
  catch{setResult('failed');}
 }
 return <Stack gap={2}>
  <div><Button kind={kind} size="sm" onClick={copy}>{label}</Button></div>
  {result==='copied'&&<small role="status">{copiedLabel}</small>}
  {result==='failed'&&<InlineNotification lowContrast hideCloseButton kind="error" title={errorLabel}/>}
 </Stack>;
}
