import React from 'react';
import {SeverityTag} from '../frontend/src/AdvisoryTags';

export function AdvisorySeverity({advisory}){
 return <SeverityTag severity={advisory.severity} score={advisory.cvssBaseScore}/>;
}

export function AdvisorySeverityCell({advisory}){
 return <span className="advisory-severity-cell"><AdvisorySeverity advisory={advisory}/></span>;
}
