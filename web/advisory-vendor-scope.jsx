import React,{useState} from 'react';
import {Button,Checkbox,Stack} from '@carbon/react';
import {ChevronDown,ChevronRight} from '@carbon/react/icons';
import {AdvisoryScopeHeading} from './advisory-customer-scope.jsx';

export const advisoryVendorGroups=[
 {id:'network',label:'Network & Security',vendors:[['fortinet','Fortinet'],['cisco','Cisco']]},
 {id:'servers',label:'Servers',vendors:[['microsoft','Windows Server']]},
];
export const advisoryVendorIds=advisoryVendorGroups.flatMap(group=>group.vendors.map(([id])=>id));
export const knownAdvisoryVendors=value=>advisoryVendorIds.filter(id=>Array.isArray(value)&&value.includes(id));
export function advisoryVendorLabel(values){
 const vendors=knownAdvisoryVendors(values);
 if(vendors.length===advisoryVendorIds.length)return 'All';
 return advisoryVendorGroups.flatMap(group=>group.vendors.filter(([id])=>vendors.includes(id)).map(([,label])=>label)).join(', ')||'—';
}
function ScopeCheck({id,label,keys,selected,disabled,onToggle}) {
 const all=keys.every(key=>selected.includes(key));
 const partial=!all&&keys.some(key=>selected.includes(key));
 return <Checkbox id={id} labelText={label} checked={all} indeterminate={partial}
  disabled={disabled} onChange={()=>onToggle(keys,!all)}/>;
}
export function AdvisoryVendorScope({id,selected,disabled,onChange}){
 const [collapsed,setCollapsed]=useState([]);
 function toggle(keys,checked){onChange(advisoryVendorIds.filter(key=>keys.includes(key)?checked:selected.includes(key)));}
 function toggleGroup(key){setCollapsed(current=>current.includes(key)?current.filter(value=>value!==key):[...current,key]);}
 return <Stack gap={3}>
  <AdvisoryScopeHeading id={id+'-vendor-heading'} title="Vendors" count={knownAdvisoryVendors(selected).length} noun="vendor"/>
  <fieldset className="advisory-subscription-tree" aria-labelledby={id+'-vendor-heading'}>
  <div className="advisory-vendor-row advisory-vendor-select-all">
   <ScopeCheck id={id+'-all'} label="All vendors" keys={advisoryVendorIds} selected={selected} disabled={disabled} onToggle={toggle}/>
  </div>
  <ul className="advisory-vendor-groups">{advisoryVendorGroups.map(group=>{
   const expanded=!collapsed.includes(group.id);
   const childId=id+'-'+group.id+'-vendors';
   return <li key={group.id} className="advisory-vendor-group">
    <div className="advisory-vendor-row">
     <Button type="button" kind="ghost" size="sm" hasIconOnly renderIcon={expanded?ChevronDown:ChevronRight}
      iconDescription={(expanded?'Collapse ':'Expand ')+group.label} tooltipPosition="right"
      aria-expanded={expanded} aria-controls={childId} onClick={()=>toggleGroup(group.id)}/>
     <ScopeCheck id={id+'-'+group.id} label={group.label} keys={group.vendors.map(([key])=>key)} selected={selected} disabled={disabled} onToggle={toggle}/>
    </div>
    <ul className="advisory-vendor-children" id={childId} hidden={!expanded}>
     {group.vendors.map(([key,label])=><li className="advisory-vendor-row" key={key}><Checkbox id={id+'-'+key} labelText={label}
      checked={selected.includes(key)} disabled={disabled} onChange={(_,event)=>toggle([key],event.checked)}/></li>)}
    </ul>
   </li>;
  })}</ul>
 </fieldset>
 </Stack>;
}
