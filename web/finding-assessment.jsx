import React from 'react';
import {Tag} from '@carbon/react';

// Use the same current-assessment label and Carbon tag across finding views.
export function findingAssessment(finding){
 if(finding.evaluation_stale||finding.workflow_state==='RECHECK_PENDING')return 'Needs verification';
 return ({AFFECTED:'Affected',NOT_AFFECTED:'Not affected'})[finding.match_state]||'Needs verification';
}
export function AssessmentTag({assessment}){
 return <Tag type={assessment==='Affected'?'red':['Not affected','Patch covered'].includes(assessment)?'green':'warm-gray'}>{assessment}</Tag>;
}
