import React,{useRef,useState} from 'react';
import {createPortal} from 'react-dom';
import {Button,Modal,Stack} from '@carbon/react';
import {downloadTableCSV} from './parity.jsx';
import {inventoryImportColumns} from './inventory-import-export.mjs';

export function TableExport({rows,columns,subject,filename,context=[],renderLauncher,importExport}){
 const launcher=useRef(null);
 const [open,setOpen]=useState(null);
 const portable=open==='import'?importExport?.():null;
 const close=()=>{setOpen(null);requestAnimationFrame(()=>{
  const trigger=launcher.current?.querySelector('button')??launcher.current;trigger?.focus();
 });};
 return <>
  {renderLauncher?renderLauncher({ref:launcher,disabled:!rows.length,open:()=>setOpen('table'),openImport:()=>setOpen('import')}):
   <Button ref={launcher} kind="ghost" size="md" disabled={!rows.length} onClick={()=>setOpen('table')}>Export</Button>}
  {open&&createPortal(<Modal open size="sm" modalHeading={portable?'Export devices for import':'Export '+subject} primaryButtonText="Download CSV" secondaryButtonText="Cancel"
   onRequestClose={close} primaryButtonDisabled={!rows.length||Boolean(portable?.problem)}
   onRequestSubmit={()=>{
    if(portable){if(portable.problem)return;downloadTableCSV('Inventory-import',portable.rows,inventoryImportColumns);}
    else downloadTableCSV(filename,rows,columns,context);
    close();}}>
   <Stack gap={3}>
   {portable?<><p>{rows.length} matching {rows.length===1?'device':'devices'} across all pages. The CSV uses recorded inventory fields for import.</p>
   <p>Approve new customers and sites in the import preview. This is not a full backup.</p>
   {portable.problem&&<p role="status">{portable.problem}</p>}</>:<p>{rows.length} matching {rows.length===1?'device':'devices'} across all pages. The CSV includes the visible columns in table order, not internal notes or history.</p>}
   <p>This file is for internal use and can contain data for multiple customers.</p>
   </Stack>
  </Modal>,launcher.current?.closest('[data-floating-menu-container]')??document.body)}
 </>;
}
