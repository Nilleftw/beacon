import React from 'react';
import {Tooltip} from '@carbon/react';

const exactCount=new Intl.NumberFormat('en');
const compactCount=new Intl.NumberFormat('en',{notation:'compact',maximumFractionDigits:1});

export function OverviewCount({value}){
 const exact=exactCount.format(value);
 if(value<1000)return exact;
 return <span className="overview-compact-metric">
  <Tooltip label={exact} align="top" autoAlign>
   <span tabIndex={0} className="overview-compact-trigger"><span aria-hidden="true">{compactCount.format(value)}</span>
    <span className="cds--assistive-text">{exact}</span></span>
  </Tooltip>
 </span>;
}
