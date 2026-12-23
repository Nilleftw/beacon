import React, {useEffect, useRef, useState} from 'react';
import {Button, Column, DismissibleTag, FilterableMultiSelect, Grid, Link, MultiSelect} from '@carbon/react';
import {Filter} from '@carbon/react/icons';

const scopeKey='fortiwatch-scenario-overview-v1';
const empty=()=>({customer:[],product:[],severity:[],applicability:[],kev:[]});
const axes={
 customer:'Customer',
 product:'Product / vendor',
 severity:'Severity',
 applicability:'Applicability',
 kev:'KEV',
};
const labels={
 applicability:['Affected','Unknown','Not affected'],
 kev:['In KEV catalog','Not in KEV catalog'],
};
const severityOrder=['Critical','High','Medium','Low','Informational'];
const rank=severity=>{
 const index=severityOrder.indexOf(severity);
 return index===-1?severityOrder.length:index;
};
const productLabel=item=>item.product+' / '+item.vendor;
const unique=values=>[...new Set(values)].sort((a,b)=>a.localeCompare(b));
const headers=[
 ['advisory','Advisory'],['product','Product / vendor'],['severity','Severity'],
 ['customers','Affected customers'],['affected','Affected devices'],
 ['unknown','Unknown devices'],['verified','Verified not affected'],
];

function readScope(){
 try{return JSON.parse(window.sessionStorage.getItem(scopeKey)||'{}')||{};}
 catch{return {};}
}

function matchesAny(values,value){return !values.length||values.includes(value);}

export function ScenarioOverview({Page,TableView,cases,impactFor,advisoryUrl,actionsUrl,Signs}){
 const options={
  customer:unique(cases.flatMap(item=>item.groups.map(group=>group[1]))),
  product:unique(cases.map(productLabel)),
  severity:unique(cases.map(item=>item.severity)).sort((a,b)=>rank(a)-rank(b)),
  ...labels,
 };
 const [filters,setFilters]=useState(()=>{
  const saved=readScope().filters;
  return Object.fromEntries(Object.keys(axes).map(key=>[
   key,Array.isArray(saved?.[key])?saved[key].filter(value=>options[key].includes(value)):[],
  ]));
 });
 const [search,setSearch]=useState(()=>{
  const saved=readScope().search;
  return typeof saved==='string'?saved.slice(0,200):'';
 });
 const [draft,setDraft]=useState(null);
 const filterButton=useRef(null);
 const filterHeading=useRef(null);
 const filterOpen=draft!==null;
 useEffect(()=>{if(filterOpen)filterHeading.current?.focus();},[filterOpen]);
 useEffect(()=>{
  try{window.sessionStorage.setItem(scopeKey,JSON.stringify({filters,search}));}
  catch{/* Overview still works when browser storage is disabled. */}
 },[filters,search]);

 const term=search.trim().toLowerCase();
 const filtered=cases.flatMap(item=>{
  if((term&&!(item.title+' '+item.id).toLowerCase().includes(term))||
     !matchesAny(filters.product,productLabel(item))||
     !matchesAny(filters.severity,item.severity)||
     !matchesAny(filters.kev,item.kev?'In KEV catalog':'Not in KEV catalog'))return [];
  const groupIds=filters.customer.length
   ?new Set(item.groups.filter(group=>filters.customer.includes(group[1])).map(group=>group[0]))
   :undefined;
  if(groupIds&&!groupIds.size)return [];
  const impact=impactFor(item,groupIds);
  const scope={Affected:impact.affected,Unknown:impact.unknown,'Not affected':impact.verified};
  return filters.applicability.length&&!filters.applicability.some(value=>scope[value]>0)?[]:[{item,impact}];
 }).sort((a,b)=>
  Number(Boolean(b.item.kev&&b.impact.affected))-Number(Boolean(a.item.kev&&a.impact.affected))||
  rank(a.item.severity)-rank(b.item.severity)||a.item.title.localeCompare(b.item.title),
 );
 const rows=filtered.map(({item,impact})=>({
  id:item.id,href:advisoryUrl(item),
  sortValues:{advisory:item.title,product:productLabel(item),severity:rank(item.severity)},
  advisory:<><Link href={advisoryUrl(item)}>{item.title}</Link><small>{item.id}</small></>,
  product:<>{item.product}<small>{item.vendor}</small></>,
  severity:<Signs advisory={item} affected={impact.affected>0}/>,
  customers:impact.customers,affected:impact.affected,unknown:impact.unknown,verified:impact.verified,
 }));
 const active=Object.entries(axes).flatMap(([key,title])=>filters[key].map(value=>({key,title,value})));
 const label=({title,value})=>title+': '+value;
 function remove({key,value}){
  setFilters(current=>({...current,[key]:current[key].filter(item=>item!==value)}));
 }
 function closeFilters(){
  setDraft(null);
  filterButton.current?.focus();
 }
 function apply(){
  if(!draft)return;
  setFilters(draft);
  closeFilters();
 }

 return <Page title="Overview" topLevel actions={<Button kind="tertiary" href={actionsUrl()}>Open team actions</Button>}>
  <p className="scenario-intro">Network &amp; Security East / Synthetic workflow scenarios</p>
  {!!active.length&&<div className="active-filters" aria-label="Active filters">
   {active.map(filter=><DismissibleTag key={label(filter)} text={label(filter)}
    title={'Remove '+label(filter)} dismissTooltipLabel={'Remove '+label(filter)} onClose={()=>remove(filter)}/>)}
   <Button kind="ghost" size="sm" onClick={()=>setFilters(empty())}>Clear filters</Button>
  </div>}
  {filterOpen&&<section id="scenario-overview-filter-panel" aria-labelledby="scenario-overview-filter-heading"
   className="table-filters" onKeyDown={event=>{
    if(event.key==='Escape'&&!event.defaultPrevented&&
       !event.target.closest('.cds--list-box')?.querySelector('[aria-expanded="true"]'))closeFilters();
   }}>
   <h2 id="scenario-overview-filter-heading" ref={filterHeading} tabIndex={-1}>Filter advisories</h2>
   <p className="hint">Choose one or more values per filter. An advisory must match every active filter.</p>
   <Grid fullWidth className="table-filter-fields">
    {Object.entries(axes).map(([key,title])=>{
     const searchable=key==='customer'||key==='product';
     const Control=searchable?FilterableMultiSelect:MultiSelect;
     return <Column key={key} sm={4} md={4} lg={8}>
      <Control id={'scenario-overview-filter-'+key} titleText={title}
       {...(searchable?{placeholder:'All'}:{label:'All'})}
       items={options[key]} selectedItems={(draft||filters)[key]} selectionFeedback="fixed"
       onChange={({selectedItems})=>setDraft(current=>({...current,[key]:selectedItems}))}/>
     </Column>;
    })}
   </Grid>
   <div className="field-actions">
    <Button size="sm" onClick={apply}>Apply filters</Button>
    <Button kind="secondary" size="sm" onClick={closeFilters}>Cancel</Button>
    <Button kind="ghost" size="sm" onClick={()=>setDraft(empty())}>Clear selections</Button>
   </div>
  </section>}
  <TableView id="scenario-overview" title="Advisories" headers={headers} rows={rows}
   search={search} onSearch={value=>setSearch(value.slice(0,200))} selectionScope={JSON.stringify(filters)}
   tools={<Button ref={filterButton} kind="ghost" renderIcon={Filter}
    aria-expanded={filterOpen} aria-controls={filterOpen?'scenario-overview-filter-panel':undefined}
    onClick={()=>filterOpen?closeFilters():setDraft(filters)}>
    Filters{active.length?' ('+active.length+')':''}
   </Button>}/>
 </Page>;
}
