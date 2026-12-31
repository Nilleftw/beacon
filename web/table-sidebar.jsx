import React,{useId,useLayoutEffect,useRef,useState} from 'react';
import {Button,Checkbox,DismissibleTag,IconButton,RadioButton,RadioButtonGroup,Search} from '@carbon/react';
import {Close,Filter} from '@carbon/react/icons';

export function TableFilterRadios({label,value,options,onChange}){
 const id=useId();
 return <RadioButtonGroup name={id} legendText={label} orientation="vertical" valueSelected={value} onChange={onChange}>
  {options.map(([key,text],index)=><RadioButton key={key} id={id+'-'+index} value={key} labelText={text}/>)}
 </RadioButtonGroup>;
}
export function TableFilterChecks({filter,options,selected,onChange,onRequestClose}){
 const id=useId(),group=useRef(null);
 const [showAll,setShowAll]=useState(false),[query,setQuery]=useState('');
 const searchLabel=filter.key==='product'?'Search products':'Search '+filter.label+' values';
 const needle=query.trim().toLowerCase();
 const limited=options.length>5;
 const shown=needle?options.filter(option=>[option.label,...(option.aliases??[])].some(label=>label.toLowerCase().includes(needle))):
  limited&&!showAll?options.filter((option,index)=>index<5||selected.includes(option.value)):options;
 return <fieldset className="advisory-filter-checks" ref={group} aria-label={filter.label}>
  <legend className="cds--label"><span>{filter.label}</span>
   {selected.length>0&&<DismissibleTag size="sm" text={String(selected.length)} title={'Reset '+filter.label+' filter'} dismissTooltipLabel={'Reset '+filter.label+' filter'}
    onClose={()=>{
     onChange([]);
     requestAnimationFrame(()=>group.current?.querySelector('input')?.focus());
    }}/>}
  </legend>
  {(filter.key==='product'||(limited&&filter.searchable))&&<Search size="sm" labelText={searchLabel} placeholder={filter.key==='product'?'Search products':'Search values'} value={query}
   onChange={event=>setQuery(event.target.value)} onKeyDown={event=>{
    if(event.key==='Escape'&&!query){event.preventDefault();event.stopPropagation();onRequestClose();}
   }}/>}
  <div className="advisory-filter-check-options">
   {shown.map((option,index)=><Checkbox key={option.value} id={id+'-'+index} labelText={option.label}
    checked={selected.includes(option.value)} onChange={(_,{checked})=>onChange(checked?[...selected,option.value]:selected.filter(value=>value!==option.value))}/>)}
   {!shown.length&&<p>{needle?(filter.key==='product'?'No matching products':'No matching values'):'No values available'}</p>}
  </div>
  {limited&&!needle&&<Button kind="ghost" size="sm" className="advisory-filter-link" aria-expanded={showAll} onClick={()=>setShowAll(!showAll)}>
   {showAll?'Show fewer':'Show more…'}
  </Button>}
 </fieldset>;
}

export function useTableFilters(label,triggerLabel,buttonId){
 const [filterOpen,setFilterOpen]=useState(false);
 const filterId=useId(),panel=useRef(null),filterButton=useRef(null);
 function closeFilters(){
  setFilterOpen(false);
  filterButton.current?.focus();
 }
 function toggleFilters(){
  if(filterOpen)closeFilters();
  else setFilterOpen(true);
 }
 useLayoutEffect(()=>{
  if(filterOpen)panel.current?.querySelector('button')?.focus();
 },[filterOpen]);
 const trigger=<IconButton id={buttonId} ref={filterButton} kind="ghost" size="lg" className="advisory-toolbar-filter" label={triggerLabel} align="bottom"
   autoAlign aria-expanded={filterOpen} aria-controls={filterOpen?filterId:undefined} onClick={toggleFilters}><Filter size={20} aria-hidden="true"/></IconButton>;
 const workspace=(reset,fields,table)=>(
  <div className="advisories-workspace" data-filters-open={filterOpen} onKeyDownCapture={event=>{
   // A closed Carbon combobox can consume Escape before it bubbles. The
   // sidebar owns Escape only after the control's own menu has been closed.
   if(filterOpen&&event.key==='Escape'&&event.target.closest('[role=combobox][aria-expanded=false]')){
    event.preventDefault();event.stopPropagation();closeFilters();
   }
  }} onKeyDown={event=>{
   if(filterOpen&&event.key==='Escape'){
    // Carbon's open combobox owns its first Escape; a second Escape closes the sidebar.
    if(event.target.closest('[role=combobox][aria-expanded=true]'))return;
    event.preventDefault();event.stopPropagation();closeFilters();
   }
  }}>
   {filterOpen&&(
    <aside ref={panel} id={filterId} aria-label={label} className="advisory-filter-sidebar">
     <div className="advisory-filter-actions">
      <Button kind="ghost" size="sm" className="advisory-filter-link" onClick={reset}>Reset filters</Button>
      <IconButton kind="ghost" size="sm" label="Close filters" align="bottom-end" autoAlign
       onClick={closeFilters}><Close size={16} aria-hidden="true"/></IconButton>
     </div>
     <div className="advisory-filter-fields">
      {fields}
     </div>
    </aside>
   )}
   <div className="advisories-table-pane">{table}</div>
  </div>
 );
 return {filterOpen,filterButton,closeFilters,workspace,trigger};
}

export function TableFilterFields({definitions,options,selected,onChange,onRequestClose}){
 return definitions.map(filter=>{
  const choices=options[filter.key],values=selected[filter.key]??[];
  const change=next=>onChange({...selected,[filter.key]:next});
  return filter.single?<TableFilterRadios key={filter.key} label={filter.label} value={values[0]??''}
   options={[['','All'],...choices.map(option=>[option.value,option.label])]} onChange={value=>change(value?[value]:[])}/>:
   <TableFilterChecks key={filter.key} filter={{searchable:true,...filter}} options={choices}
    selected={values} onChange={change} onRequestClose={onRequestClose}/>;
 });
}
