import React from 'react';
import {Column,ContainedList,ContainedListItem,Grid,Link} from '@carbon/react';
import {SimpleBarChart} from '@carbon/charts-react';
import '@carbon/charts-react/styles.css';
import {advisoryTitle} from './advisory-titles.mjs';

// Existing Beacon severity colors from docs/PALETTE.md. Not a new theme.
const severityColor={
 dark:{Critical:'#FF6D7D',High:'#F98035',Medium:'#D4AC3A',Low:'#56ADE8',Unscored:'#9FA0A8'},
 light:{Critical:'#991B1B',High:'#A64B00',Medium:'#795E00',Low:'#525B61',Unscored:'#505050'},
};
export const severities=['Critical','High','Medium','Low'];

export function HomeDashboard({active,Page,Signs,hasAffected,detailLink,listLink,severityLink,light,advisoryLabels,AdvisoryConsequence,openAllAdvisories,openSeverity}){
 const categories=active.some(({a})=>a.severity==='Unscored')?[...severities,'Unscored']:severities;
 const data=categories.map(group=>({group,value:active.filter(({a})=>a.severity===group).length}));
 const max=Math.max(1,...data.map(point=>point.value));
 const step=Math.ceil(max/5);
 const ticks=Array.from({length:Math.floor(max/step)+1},(_,i)=>i*step);
 return <Page title="Vulnerability overview" topLevel
  description="Beacon checks vendor security advisories against your devices so you can see what to verify or fix.">
  <Grid fullWidth className="home-dashboard">
   <Column sm={4} md={8} lg={8}>
    <section aria-labelledby="home-attention-title" className="home-section">
     <h2 id="home-attention-title">Priority advisories</h2>
     <p className="hint">Start here. Confirmed matches to known exploited vulnerabilities come first.</p>
     {active.length>0?<ContainedList isInset>{active.slice(0,5).map(({a,stats,rows})=>{
      const cves=[...new Set((a.cves??[]).filter(Boolean))];
      const cveLabel=cves.length>1?`${cves.length} CVEs`:cves[0];
      const identifier=advisoryLabels.get(a.id);
      const extraIdentifier=identifier&&!cves.includes(identifier)?identifier:null;
      const impact=[
       stats.affected>0?`${stats.affected} affected ${stats.affected===1?'device':'devices'}`:null,
       stats.unknown>0?`${stats.unknown} ${stats.unknown===1?'device':'devices'} to verify`:null,
      ].filter(Boolean).join(', ');
      return <ContainedListItem key={a.id}>
       <div className="home-priority-row">
        <div>
         <Link href={detailLink(a)} title={a.title} data-advisory-entry={a.id}>{advisoryTitle(a)}</Link>
         {cveLabel&&<small>{cveLabel}</small>}
         {extraIdentifier&&<small>{extraIdentifier}</small>}
         {AdvisoryConsequence&&<AdvisoryConsequence advisory={a}/>}
         {impact&&<small>{impact}</small>}
         {a.published&&<small>Published <time dateTime={a.published}>{a.published}</time></small>}
        </div>
        <Signs advisory={a} affected={hasAffected(rows,a,stats)}/>
       </div>
      </ContainedListItem>;
     })}</ContainedList>:<p className="hint">No advisories need attention.</p>}
     <Link href={listLink} onClick={openAllAdvisories}>View all advisories</Link>
    </section>
   </Column>
   <Column sm={4} md={8} lg={8}>
    <section aria-labelledby="home-severity-title" className="home-section">
     <h2 id="home-severity-title">Open advisories by severity</h2>
     <p className="hint">Counts advisories where the selected teams still have devices to verify or address.</p>
     {active.length>0?<SimpleBarChart data={[...data].reverse()} options={{
      title:'',theme:light?'white':'g100',height:'14rem',animations:false,
      accessibility:{svgAriaLabel:'Number of open advisories by severity'},
      axes:{left:{mapsTo:'group',scaleType:'labels'},bottom:{mapsTo:'value',scaleType:'linear',
       domain:[0,max],ticks:{values:ticks}}},
      grid:{x:{alignWithAxisTicks:true},y:{enabled:false}},
      color:{scale:severityColor[light?'light':'dark']},legend:{enabled:false},toolbar:{enabled:false},tooltip:{enabled:false},
     }}/>:<p className="hint">No open advisories in this view.</p>}
     <ul className="home-severity-links" aria-label="Filter open advisories by severity">{data.map(({group,value})=><li key={group}>
      <Link href={severityLink(group)} onClick={event=>openSeverity?.(group,event)}>{group} ({value})</Link>
     </li>)}</ul>
    </section>
   </Column>
  </Grid>
 </Page>;
}
export default HomeDashboard;
