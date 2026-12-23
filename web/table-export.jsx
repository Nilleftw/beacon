import React,{useRef,useState} from 'react';
import {createPortal} from 'react-dom';
import {Button,Modal} from '@carbon/react';
import {downloadTableCSV} from './parity.jsx';

export function TableExport({rows,columns,subject,filename,context=[],renderLauncher}){
 const launcher=useRef(null);
 const [open,setOpen]=useState(false);
 const close=()=>{setOpen(false);requestAnimationFrame(()=>{
  const trigger=launcher.current?.querySelector('button')??launcher.current;trigger?.focus();
 });};
 return <>
  {renderLauncher?renderLauncher({ref:launcher,disabled:!rows.length,open:()=>setOpen(true)}):
   <Button ref={launcher} kind="ghost" size="md" disabled={!rows.length} onClick={()=>setOpen(true)}>Export</Button>}
  {open&&createPortal(<Modal open size="sm" modalHeading={'Export '+subject} primaryButtonText="Download CSV" secondaryButtonText="Cancel"
   onRequestClose={close} primaryButtonDisabled={!rows.length}
   onRequestSubmit={()=>{downloadTableCSV(filename,rows,columns,context);close();}}>
   <p>{rows.length} matching {rows.length===1?'device':'devices'} across all pages. The CSV includes the visible columns in table order, not internal notes or history.</p>
   <p>This file is for internal use and can contain data for multiple customers.</p>
  </Modal>,launcher.current?.closest('[data-floating-menu-container]')??document.body)}
 </>;
}
