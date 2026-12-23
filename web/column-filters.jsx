import React,{useEffect,useId,useLayoutEffect,useRef,useState} from 'react';
import {Button,Checkbox,DismissibleTag,Popover,PopoverContent,RadioButton,RadioButtonGroup,Search,Stack,Tag} from '@carbon/react';
import {Filter} from '@carbon/react/icons';

const order = new Intl.Collator('en',{numeric:true,sensitivity:'base'});
function optionsFor(row,filter){
 const raw=filter.value?.(row)??row.sortValues?.[filter.key]??row[filter.key];
 return (Array.isArray(raw)?raw:[raw]).filter(v=>v!=null&&v!=='').flatMap(v=>
  typeof v==='object'?(typeof v.value==='string'?[v]:[]):[{value:String(v),label:String(v)}]);
}
export function collectColumnOptions(rows,filter){
 if(filter.options)return filter.options.map(label=>({label,value:label}));
 return [...new Map(rows.flatMap(row=>optionsFor(row,filter)).map(v=>[v.value,v])).values()].sort((a,b)=>order.compare(a.label,b.label));
}
export function matchesColumnFilters(row,definitions,selected){
 return definitions.every(filter=>!selected[filter.key]?.length||
  optionsFor(row,filter).some(option=>selected[filter.key].includes(option.value)));
}
export function ColumnFilter({filter,options,selected,onChange,toolbar=false,inline=false}){
 const uid=useId(), trigger=useRef(null), panel=useRef(null), disclosure=useRef(null);
 const pointerType=useRef(''), floating=useRef(null);
 const [open,setOpen]=useState(false),[query,setQuery]=useState(''),[draft,setDraft]=useState([]);
 const visible=options.filter(option=>option.label.toLowerCase().includes(query.trim().toLowerCase()));
 const current=filter.immediate?selected:draft;
 const update=change=>filter.immediate?onChange(change(selected)):setDraft(change);
 const selectedCount=visible.filter(option=>current.includes(option.value)).length;
 const all=visible.length>0&&selectedCount===visible.length;
 const filterTitle='Filter '+filter.label;
 useLayoutEffect(()=>{
  if(!open||inline)return;
  // Carbon keeps the anchor and styling. The browser layer escapes the table's scroll clipping.
  const layer=floating.current?.parentElement;
  layer?.showPopover?.();
  return ()=>{if(layer?.matches(':popover-open'))layer.hidePopover();};
 },[open,inline]);
 useEffect(()=>{
  if(open&&pointerType.current!=='touch')panel.current?.querySelector('input:not([disabled]), button')?.focus();
 },[open]);
 useEffect(()=>{
  if(!open)return;
  function outside(event){
   if(!disclosure.current?.contains(event.target))setOpen(false);
  }
  document.addEventListener('pointerdown',outside);
  return ()=>document.removeEventListener('pointerdown',outside);
 },[open]);
 function apply(values){
  trigger.current?.focus();setOpen(false);onChange(values);
 }
 function checkAll(checked){
  const values=visible.map(o=>o.value);
  update(previous=>checked?[...new Set([...previous,...values])]:previous.filter(v=>!values.includes(v)));
 }
 const Container=inline?Stack:Popover;
 const Content=inline?'div':PopoverContent;
 return <Container ref={disclosure} {...(inline?{gap:3}:{open,autoAlign:true,align:'bottom-end'})}
  onKeyDownCapture={event=>{
   // Carbon Search consumes Escape before it bubbles; the open disclosure owns dismissal.
   if(open&&event.key==='Escape'){event.preventDefault();event.stopPropagation();trigger.current?.focus();setOpen(false);}
  }}
  onKeyDown={event=>{
   if(event.key==='Tab')requestAnimationFrame(()=>{
    if(!disclosure.current?.contains(document.activeElement))setOpen(false);
   });
  }}
  className={inline?'column-filter-inline':'column-filter'} data-filter-active={selected.length>0}>
  <Button kind="ghost" size={toolbar?"lg":"sm"} {...(inline?{}:{hasIconOnly:true,autoAlign:true,tooltipPosition:'bottom'})} renderIcon={Filter} ref={trigger}
   iconDescription={filterTitle} aria-label={filterTitle}
   aria-expanded={open} aria-haspopup="dialog" aria-controls={open?uid:undefined}
   onPointerDown={event=>{pointerType.current=event.pointerType;}} onClick={event=>{if(event.detail===0)pointerType.current='';if(!open){setDraft([...selected]);setQuery('');}setOpen(!open);}}>{inline?filter.label:undefined}</Button>
  {open&&<Content {...(!inline?{ref:floating,popover:'manual'}:{})} className={inline?'column-filter-inline-content':'column-filter-popover'}><div ref={panel} id={uid} role="dialog" aria-label={filterTitle}>
   <p className="column-filter-heading">{filterTitle}</p>
   {!filter.single&&filter.searchable!==false&&<Search size="sm" labelText={'Search '+filter.label+' values'} placeholder="Search values" value={query} onChange={event=>setQuery(event.target.value)}/>}
   {filter.single?<RadioButtonGroup name={uid+'-radio'} orientation="vertical" legendText={filter.label} valueSelected={draft[0]??''}
    onChange={value=>apply(value?[value]:[])}>
    <RadioButton id={uid+'-all'} value="" labelText="All"/>
    {visible.map((opt,i)=><RadioButton key={opt.value} id={uid+'-radio-'+i} value={opt.value} labelText={opt.label}/>)}
   </RadioButtonGroup>:<>
    {!!visible.length&&<Checkbox id={uid+'-select-all'} checked={all} indeterminate={selectedCount>0&&!all}
     labelText={query.trim()?'Select all '+visible.length+' matches':'Select all '+visible.length+' values'}
     onChange={(_,{checked})=>checkAll(checked)}/>}
    <div className="column-filter-options">
     {visible.map((opt,i)=><Checkbox key={opt.value} id={uid+'-option-'+i} labelText={opt.label}
      checked={current.includes(opt.value)} onChange={(_,{checked})=>update(previous=>checked?[...previous,opt.value]:previous.filter(v=>v!==opt.value))}/>)}
     {!visible.length&&<p>No matching values</p>}
    </div>
   </>}
   {!filter.single&&<div className="column-filter-footer">
    <Button size="sm" kind="ghost" onClick={()=>apply([])}>Clear filter</Button>
    {!filter.immediate&&<Button size="sm" onClick={()=>apply(draft)}>Apply</Button>}
   </div>}
  </div></Content>}
 </Container>;
}
export function ColumnFilterSummary({catalog,definitions,options,selected,onChange,focusFallbackId,scopeLabel,routeFilter}){
 const summary=useRef(null);
 const active=definitions.filter(filter=>{
  const values=selected[filter.key];
  return values?.length&&!(values.length===1&&values[0]===filter.summaryDefault);
 });
 if(!active.length&&!scopeLabel&&!routeFilter)return null;
 function remove(next,index){
  const previous=document.activeElement;
  const restore=summary.current?.contains(previous);
  onChange(next);
  if(restore)requestAnimationFrame(()=>{
   // The next link may already have focus by the time the removed tag is gone.
   if(document.activeElement!==document.body&&document.activeElement!==previous)return;
   const controls=summary.current?.querySelectorAll('button');
   (controls?.[Math.min(index,controls.length-1)]??document.getElementById(focusFallbackId))?.focus();
  });
 }
 return <div ref={summary} className={catalog?"active-filters column-filter-summary advisory-active-filters":"active-filters column-filter-summary"} role="group" aria-label="Active filters">
  {scopeLabel&&<Tag type="gray" title={scopeLabel}>{scopeLabel}</Tag>}
  {routeFilter&&<DismissibleTag text={routeFilter.label} title={routeFilter.dismissLabel}
   dismissTooltipLabel={routeFilter.dismissLabel} onClose={routeFilter.clear}/>}
  {active.map((filter,index)=>{
   const values=selected[filter.key], suffix=values.length===1?options[filter.key].find(option=>option.value===values[0])?.label??values[0]:values.length+' selected';
   const label=filter.label+': '+suffix;
   if(catalog&&filter.single)return <Tag key={filter.key} type="gray">{label}</Tag>;
   return <DismissibleTag key={filter.key} text={label} title={'Remove '+label} dismissTooltipLabel={'Remove '+label} onClose={()=>remove({...selected,[filter.key]:[]},index+Number(Boolean(routeFilter)))}/>;
  })}
  {(active.length>0||(!catalog&&routeFilter))&&<Button kind="ghost" size="sm" onClick={()=>{remove({},0);if(!catalog)routeFilter?.clear();}}>{catalog?"Reset filters":"Clear filters"}</Button>}
 </div>;
}
