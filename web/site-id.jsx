import React from 'react';
import {DefinitionTooltip} from '@carbon/react';

export function SiteId({code,name}){
 if(!code||!name||name==='—'||name===code)return code||name||'—';
 return <DefinitionTooltip definition={name} align="top-start" autoAlign openOnHover style={{color:'inherit'}}>
  {code}
 </DefinitionTooltip>;
}

// Keep navigation context compact without turning site names into identifiers.
export function CustomerSiteValue({customer,code,name}){
 return <span className="customer-site-value"><span>{customer}</span>
  <small>{code?<SiteId code={code} name={name}/>:<span aria-label="No site ID">—</span>}</small>
 </span>;
}

export function siteFilterValue(customer,site,code,customerName){
 if(!site||!code)return [];
 return {value:JSON.stringify([customer,site]),label:code+' · '+customerName};
}
