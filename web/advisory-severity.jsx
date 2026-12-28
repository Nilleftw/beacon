import React from 'react';
import {SeverityTag} from '../frontend/src/AdvisoryTags';

export function AdvisorySeverity({advisory}){
 const rating=advisory.cvssRating;
 const kind=rating?.kind==='CVSS-BT'?'Base + Threat':'Base';
 const description=rating?('Vendor CVSS '+rating.cvss_version+' '+rating.kind+' ('+kind+'): '+rating.score.toFixed(1)+' '+advisory.severity):undefined;
 return <SeverityTag severity={advisory.severity} score={rating?.score??advisory.cvssBaseScore}
  accessibleLabel={description} title={description}/>;
}

export function AdvisorySeverityCell({advisory}){
 return <span className="advisory-severity-cell"><AdvisorySeverity advisory={advisory}/></span>;
}
