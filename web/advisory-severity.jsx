import React from 'react';
import {Stack} from '@carbon/react';
import {SeverityTag} from '../frontend/src/AdvisoryTags';

export function scenarioScoreLabel(rating){
 if(rating?.scope!=='scenario')return null;
 return rating.scenario_count>1?'Highest published scenario score':'Published scenario score';
}

export function commonScoreLabel(rating){
 if(rating?.scope!=='common')return null;
 return 'Common CVSS '+rating.cvss_version+' base score ('+rating.cve_count+' CVEs)';
}

export function AdvisorySeverity({advisory}){
 const rating=advisory.cvssRating;
 const kind=rating?.kind==='CVSS-BT'?'Base + Threat':'Base';
 const scenario=scenarioScoreLabel(rating);
 const description=rating?(rating.scope==='common'?
  'Common vendor CVSS '+rating.cvss_version+' base score across all CVEs: '+rating.score.toFixed(1)+' '+advisory.severity:
  'Vendor CVSS '+rating.cvss_version+' '+rating.kind+' ('+kind+'): '+rating.score.toFixed(1)+' '+advisory.severity+(scenario?'. '+scenario+'; not a general rating.':'')):undefined;
 return <SeverityTag severity={advisory.severity} score={rating?.score??advisory.cvssBaseScore}
  accessibleLabel={description} title={description} scenarioScore={Boolean(scenario)}/>;
}

export function AdvisorySeverityCell({advisory}){
 return <span className="advisory-severity-cell">{scenarioScoreLabel(advisory.cvssRating)?
  <Stack as="span" gap={1}><span><AdvisorySeverity advisory={advisory}/></span><small>Scenario</small></Stack>:
  <AdvisorySeverity advisory={advisory}/>}</span>;
}
