import React,{useEffect,useId,useLayoutEffect,useRef,useState} from 'react';
import {Button,Checkbox,IconButton,Popover,PopoverContent,Stack} from '@carbon/react';
import {ArrowDown,ArrowUp} from '@carbon/react/icons';
import {moveColumn,normalizeColumns,shownColumns} from './column-layout.mjs';

export function useTableColumns({storageKey,legacyKey,headers,defaults,required}){
 const keys=headers.map(([key])=>key);
 const [saved,setSaved]=useState(()=>{
  if(!storageKey)return null;
  try{
   return JSON.parse(localStorage.getItem(storageKey)??(legacyKey&&localStorage.getItem(legacyKey))??'null');
  }catch{return null;}
 });
 const normalize=value=>normalizeColumns(value,keys,defaults??keys,required);
 const layout=normalize(saved);
 return {layout,visible:shownColumns(headers,layout),reset:()=>normalize(null),apply(value){
  const next=normalize(value);
  setSaved(next);
  try{if(storageKey)localStorage.setItem(storageKey,JSON.stringify(next));}catch{}
  return shownColumns(headers,next);
 }};
}

// Carbon Popover: keep the chooser beside its launcher and return focus on close.
export function ColumnChooser({headers,layout,required,reset,onApply,pinned=['action'],suppressed=[]}){
 const id=useId(), shell=useRef(null), launcher=useRef(null), panel=useRef(null), floating=useRef(null);
 const restoreLauncher=useRef(false), movedControl=useRef(null);
 const [draft,setDraft]=useState(null),[announcement,setAnnouncement]=useState('');
 const open=draft!==null;
 const activeHeaders=headers.filter(([key])=>!suppressed.includes(key));
 const optional=activeHeaders.map(([key])=>key).filter(key=>!required.includes(key));
 const fixed=[...pinned,...suppressed];
 const movable=draft?.order.filter(key=>draft.visible.includes(key)&&!fixed.includes(key))??[];
 const byKey=new Map(activeHeaders);
 const entries=draft?[...draft.order.filter(k=>draft.visible.includes(k)),...draft.order.filter(k=>!draft.visible.includes(k))].filter(k=>byKey.has(k)):[];
 function preserveHidden(visible){
  return [...visible.filter(key=>!suppressed.includes(key)),...layout.visible.filter(key=>suppressed.includes(key))];
 }
 useLayoutEffect(()=>{
  if(!open){
   if(restoreLauncher.current){restoreLauncher.current=false;launcher.current?.focus({preventScroll:true});}
   return;
  }
  // Match column filters: lift Carbon's floating layer above sticky table headings.
  const layer=floating.current?.parentElement;
  layer?.showPopover?.();
  panel.current?.focus({preventScroll:true});
  return ()=>{if(layer?.matches(':popover-open'))layer.hidePopover();};
 },[open]);
 useEffect(()=>{
  if(!open)return;
  function outside(e){if(!shell.current?.contains(e.target))setDraft(null);}
  document.addEventListener('pointerdown',outside);
  return ()=>document.removeEventListener('pointerdown',outside);
 },[open]);
 // Restore focus after React has removed the floating layer. A pending
 // column reorder must never steal focus from Apply, Cancel or the launcher.
 useLayoutEffect(()=>{
  const control=movedControl.current;
  movedControl.current=null;
  if(open&&control?.isConnected&&document.activeElement===document.body)control.focus({preventScroll:true});
 });
 function close(){
  movedControl.current=null;
  restoreLauncher.current=true;
  setDraft(null);
 }
 function move(key,delta){
  const next=moveColumn(draft,key,delta,fixed);
  if(next===draft)return;
  movedControl.current=document.activeElement;
  setDraft(next);
  const position=next.order.filter(k=>next.visible.includes(k)&&!fixed.includes(k)).indexOf(key)+1;
  setAnnouncement(byKey.get(key)+' moved to position '+position+' of '+movable.length+'.');
 }
 const all=optional.length>0&&optional.every(key=>draft?.visible.includes(key));
 return <Popover className="column-chooser" ref={shell} open={open} dropShadow={false} align="bottom-end" autoAlign
  onKeyDown={e=>{
   if(e.key==='Escape'&&open){e.preventDefault();e.stopPropagation();close();}
   if(e.key==='Tab'&&open)requestAnimationFrame(()=>{
    if(!shell.current?.contains(document.activeElement))setDraft(null);
   });
  }}>
  <Button kind="ghost" size="md" ref={launcher} aria-haspopup="dialog"
   aria-expanded={open} aria-controls={open?id:undefined} onClick={()=>{
    if(open){close();return;}
    setAnnouncement('');setDraft(layout);
   }}>Columns</Button>
  {open&&<PopoverContent ref={floating} popover="manual" className="column-filter-popover column-chooser-popover">
   <div ref={panel} tabIndex={-1} id={id} role="dialog" aria-labelledby={id+'-heading'}>
    <Stack gap={3}>
     <p id={id+'-heading'} className="column-filter-heading">Visible columns</p>
     <p>Choose columns and use the arrows to change their order.</p>
     <Checkbox id={id+'-all'} labelText="Select all columns" checked={all}
      indeterminate={!all&&optional.some(key=>draft.visible.includes(key))}
      onChange={()=>setDraft(old=>({...old,visible:preserveHidden(all?required:[...byKey.keys()])}))}/>
     <div className="column-filter-options">
      {entries.map(key=>{
       const label=byKey.get(key), index=movable.indexOf(key);
       return <div key={key} className="column-chooser-row">
        <Checkbox id={id+'-'+key} labelText={label} disabled={required.includes(key)} checked={draft.visible.includes(key)}
         onChange={(_,data)=>setDraft(old=>({...old,visible:data.checked?[...old.visible,key]:old.visible.filter(k=>k!==key)}))}/>
        {index>=0&&<Stack orientation="horizontal" gap={2}>
         <IconButton size="sm" kind="ghost" label={'Move '+label+' up'} aria-disabled={index===0} autoAlign
          onClick={()=>move(key,-1)}><ArrowUp size={16}/></IconButton>
         <IconButton size="sm" kind="ghost" label={'Move '+label+' down'} aria-disabled={index===movable.length-1} autoAlign
          onClick={()=>move(key,1)}><ArrowDown size={16}/></IconButton>
        </Stack>}
       </div>;
      })}
     </div>
     <span className="cds--visually-hidden" role="status">{announcement}</span>
     <Button size="sm" kind="ghost" onClick={()=>{const next=reset();setDraft({...next,visible:preserveHidden(next.visible)});}}>Use default columns</Button>
    </Stack>
    <div className="column-filter-footer">
     <Button size="sm" kind="ghost" onClick={close}>Cancel</Button>
     <Button size="sm" onClick={()=>{onApply(draft);close();}}>Apply columns</Button>
    </div>
   </div>
  </PopoverContent>}
 </Popover>;
}
