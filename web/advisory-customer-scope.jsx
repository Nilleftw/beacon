import React,{useState} from 'react';
import {Column,Grid,Stack} from '@carbon/react';
import {TableView,useCompactLayout} from './data-table.jsx';

const limit=500;
const pageSizes=[10,25,50];

export function AdvisoryScopeHeading({id,title,count,noun,suffix=''}) {
 return <div className="advisory-scope-heading">
  <h3 id={id}>{title}</h3>
  <p role="status">{count} {noun}{count===1?'':'s'} selected{suffix}</p>
 </div>;
}

// Selection is a persistent form value, not page-local batch selection. Selecting
// all explicitly keeps the server's existing all-current-and-future semantics.
export function AdvisoryCustomerScope({id,scope,customerIds,customers,disabled,onChange,allHelp="Includes all current and future customers."}){
 const [query,setQuery]=useState('');
 const all=scope==='all';
 const selected=new Set(customerIds);
 const available=customers.filter(row=>selected.has(row.id)).length;
 const count=all?customers.length:available;
 const checked=all||customers.length>0&&available===customers.length;
 const indeterminate=!checked&&available>0;
 const selection={
  label:checked?'Deselect all customers':'Select all customers',
  checked,indeterminate,disabled,
  toggleAll:()=>{if(!disabled)onChange(checked?'customers':'all',[]);},
  isSelected:row=>all||selected.has(row.id),
  isDisabled:row=>disabled||(all?customers.length-1>limit:!selected.has(row.id)&&selected.size>=limit),
  toggleRow:row=>{
   if(selection.isDisabled(row))return;
   const ids=all?customers.map(customer=>customer.id):customerIds;
   const next=ids.includes(row.id)?ids.filter(value=>value!==row.id):[...ids,row.id];
   onChange('customers',next);
  },
 };
 const rows=customers.map(customer=>({id:customer.id,name:customer.name,selectionLabel:customer.name,searchValues:[customer.name]}));
 return <Stack gap={3}>
  <AdvisoryScopeHeading id={id+'-customer-heading'} title="Customers" count={count} noun="customer"
   suffix={all?' (all customers)':selected.size>=limit?' (maximum '+limit+')':''}/>
  {all&&<p className="settings-section-description">{allHelp}</p>}
  {all&&customers.length-1>limit&&<p className="settings-section-description">Clear all to select up to {limit} individual customers.</p>}
  <TableView id={id+'-customers'} title="Customers" search={query} searchState={[query,setQuery]} rows={rows}
   headers={[["name","Customer"]]} rowHeader="name" density="compact" stickyColumns={false}
   controlledSelection={selection} pageSizes={pageSizes} countLabels={['customer','customers']}
   compactControls={false} emptyMessage={customers.length?'No customers match your search.':'No customers configured.'}/>
 </Stack>;
}

// Both recurring settings and Account use the same responsive form layout.
export function AdvisoryScopeLayout({customers,vendors}){
 const compact=useCompactLayout('(width < 66rem)');
 return compact?<Stack gap={5}>{customers}{vendors}</Stack>:<Grid fullWidth>
  <Column sm={4} md={4} lg={8}>{customers}</Column><Column sm={4} md={4} lg={8}>{vendors}</Column>
 </Grid>;
}
