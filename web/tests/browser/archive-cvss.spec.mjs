import {targetGeometry} from './standalone-target.mjs';
import {expect,test} from '@playwright/test';

const vector='CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U';
const pan={vendor:'palo_alto',advisory_id:'CVE-2099-111111',title:'Synthetic gateway assessment',
 affected_products:['PAN-OS long product label'],advisory_severity:'MEDIUM',advisory_cvss_base_score:null,
 advisory_cvss_rating:{cvss_version:'4.0',kind:'CVSS-BT',severity:'MEDIUM',score:5.2,vector,source_pointer:'/containers/cna/metrics/0/cvssV4_0'}};
const bulletin='https://community.ui.com/releases/Security-Advisory-Bulletin-074/01234567-1234-1234-1234-0123456789ab';
const unifi={vendor:'ubiquiti',advisory_id:'CVE-2099-111112',title:'UniFi Mobile Router: OS command injection',advisory_title_source:'cna_problem_type',
 cvelist_vendor_references:[{label:'Security Advisory Bulletin 074',url:bulletin}],
 affected_products:['UniFi Mobile Router'],advisory_severity:'HIGH',advisory_cvss_base_score:7.2,
 advisory_cvss_rating:{cvss_version:'3.1',kind:'CVSS-B',severity:'HIGH',score:7.2,vector:'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H',source_pointer:'/containers/cna/metrics/0/cvssV3_1'}};
const juniperVector='CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L';
const juniper={vendor:'juniper',advisory_id:'CVE-2099-111114',title:'Synthetic Junos assessment',
 affected_products:['Junos OS'],advisory_severity:'HIGH',advisory_cvss_base_score:8.2,
 advisory_cvss_rating:{cvss_version:'4.0',kind:'CVSS-B',severity:'HIGH',score:8.2,vector:juniperVector,source_pointer:'/containers/cna/metrics/1/cvssV4_0'}};
const cases=[pan,unifi,{vendor:'ubiquiti',advisory_id:'CVE-2099-111113',title:'Synthetic unscored record',
 affected_products:['UniFi OS'],advisory_severity:null,advisory_cvss_base_score:null},juniper].map((item,i)=>({
 ...item,source_url:'https://www.cve.org/CVERecord?id='+item.advisory_id,cves:[item.advisory_id],
 published_date:'2026-12-01',content_sha256:String(i+1).repeat(64),vendor_summary:'Synthetic advisory.',
}));
for(const width of [1512,1065,390,320])test('archive severity and vendor names at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await page.route(/\/(?:auth|api)\//,route=>{
  const {pathname}=new URL(route.request().url());
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true}});
  if(pathname==='/api/advisories')return route.fulfill({json:{items:cases,has_more:false}});
  const revision=cases.find(item=>pathname.includes(item.content_sha256));
  if(revision)return route.fulfill({json:{...revision,affected_version_groups:[],cvelist_solutions:[]}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/advisories');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 await page.getByRole('tab',{name:'All',exact:true}).click();
 const table=page.getByRole('table',{name:'Advisories',exact:true});
 const panRow=table.getByRole('row').filter({hasText:pan.title});
 const unifiRow=table.getByRole('row').filter({hasText:unifi.title});
 await expect(panRow.locator('.severity-pill')).toContainText('5.2');
 await expect(panRow.locator('.severity-pill').getByTitle(/Vendor CVSS 4.0 CVSS-BT \(Base \+ Threat\): 5.2/)).toBeVisible();
 await expect(unifiRow.locator('.severity-pill')).toContainText('7.2');
 await expect(unifiRow.locator('.severity-pill').getByTitle(/Vendor CVSS 3.1 CVSS-B/)).toBeVisible();
 const juniperRow=table.getByRole('row').filter({hasText:juniper.title});
 await expect(juniperRow.locator('.severity-pill')).toContainText('8.2');
 await expect(juniperRow.locator('.severity-pill').getByTitle(/Vendor CVSS 4.0 CVSS-B/)).toBeVisible();
 await expect(table.getByRole('row').filter({hasText:cases[2].title}).locator('.severity-pill')).toHaveText('Unscored');
 if(width>=1065){
  const vendor=panRow.locator('td[data-table-column="vendor"]');
  await expect(vendor).toHaveText('Palo Alto Networks');
  expect(await vendor.evaluate(el=>{
   const range=document.createRange(),cell=el.getBoundingClientRect();
   range.selectNodeContents(el);
   return [...range.getClientRects()].filter(r=>r.width>0).every(r=>r.right<=cell.right+1&&r.left>=cell.left-1);
  })).toBe(true);
 }
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('archive-advisories.png'),animations:'disabled'});
 await page.goto('/#/advisories/'+encodeURIComponent('palo_alto:'+pan.advisory_id));
 await expect(page.getByText('CVSS 4.0 Base + Threat',{exact:true})).toBeVisible();
 await expect(page.getByLabel('Severity',{exact:true}).locator('.severity-pill')).toContainText('5.2');
 await page.getByRole('tab',{name:'Vendor advisory',exact:true}).press('Enter');
 const dialog=page.getByRole('tabpanel',{name:'Vendor advisory',exact:true});
 await dialog.getByRole('button',{name:'CVSS and identifiers'}).press('Enter');
 await expect(dialog.getByText('CVSS vector',{exact:true})).toBeVisible();
 await expect(dialog.getByText(vector,{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('archive-rating-details.png'),animations:'disabled'});
 if(width===390||width===320)for(const link of [page.getByRole('link',{name:pan.advisory_id,exact:true}),dialog.getByRole('link',{name:'CISA Known Exploited Vulnerabilities catalog',exact:true})]){const geometry=await targetGeometry(link);console.log('ARCHIVE_TARGET',width,JSON.stringify(geometry));expect(geometry.pass).toBe(true);}
 await page.goto('/#/advisories/'+encodeURIComponent('ubiquiti:'+unifi.advisory_id));
 await expect(page.getByRole('heading',{name:unifi.title,exact:true})).toBeVisible();
 await page.getByRole('tab',{name:'Vendor advisory',exact:true}).press('Enter');
 await expect(dialog.getByText('Display title derived from the CNA affected products and problem type.')).toBeVisible();
 await expect(dialog.getByRole('link',{name:'Security Advisory Bulletin 074'})).toHaveAttribute('href',bulletin);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('unifi-title-details.png'),animations:'disabled'});
 await page.goto('/#/advisories/'+encodeURIComponent('juniper:'+juniper.advisory_id));
 await expect(page.getByLabel('Severity',{exact:true}).locator('.severity-pill')).toContainText('8.2');
 await page.getByRole('tab',{name:'Vendor advisory',exact:true}).press('Enter');
 await dialog.getByRole('button',{name:'CVSS and identifiers'}).press('Enter');
 await expect(dialog.getByText(juniperVector,{exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('juniper-rating-details.png'),animations:'disabled'});
});

const scenarioCases=[
 {vendor:'palo_alto',advisory_id:'CVE-2099-111115',title:'Synthetic gateway scenario with several ratings',score:8.9,severity:'HIGH',count:2,
  scenarios:[{lang:'en',value:'Attack succeeds on a gateway with the optional service configured to accept requests from an untrusted interface.'},
   {lang:'sv',value:'Det valfria gränssnittet är aktiverat.'}]},
 {vendor:'juniper',advisory_id:'CVE-2099-111116',title:'Synthetic Junos one-scenario rating',score:5.4,severity:'MEDIUM',count:1,
  scenarios:[{lang:'en',value:'One source-declared deployment condition.'}]},
 {vendor:'palo_alto',advisory_id:'CVE-2099-111117',title:'Synthetic unmatched critical scenario with a deliberately long gateway advisory title that wraps naturally at narrow screen widths',score:9.3,severity:'CRITICAL',count:3,
  scenarios:[{lang:'en',value:'Critical score applies only to this published scenario.'}]},
].map((sample,i)=>({vendor:sample.vendor,advisory_id:sample.advisory_id,title:sample.title,
 affected_products:[i===1?'Junos OS':'PAN-OS'],advisory_severity:sample.severity,advisory_cvss_base_score:null,
 advisory_cvss_rating:{cvss_version:'4.0',kind:i===2?'CVSS-BT':'CVSS-B',severity:sample.severity,score:sample.score,vector:i===2?vector:juniperVector,
  source_pointer:'/containers/cna/metrics/0/cvssV4_0',scope:'scenario',scenario_count:sample.count,scenarios:sample.scenarios},
 source_url:'https://www.cve.org/CVERecord?id='+sample.advisory_id,cves:[sample.advisory_id],published_date:'2026-12-01',
 content_sha256:String(i+5).repeat(64),vendor_summary:'Synthetic advisory with vendor-reported scenario evidence.'}));
const [highScenario,mediumScenario,criticalScenario]=scenarioCases;
const commonFortinet={vendor:'fortinet',advisory_id:'FG-IR-26-9000',title:'Synthetic FortiOS common rating across two CVEs',
 affected_products:['FortiOS'],advisory_severity:'HIGH',advisory_cvss_base_score:8.1,
 advisory_cvss_rating:{cvss_version:'3.1',kind:'CVSS-B',severity:'HIGH',score:8.1,scope:'common',cve_count:2},
 source_url:'https://fortiguard.fortinet.com/psirt/FG-IR-26-9000',cves:['CVE-2099-111118','CVE-2099-111119'],
 published_date:'2026-12-01',content_sha256:'8'.repeat(64),vendor_summary:'Synthetic multi-CVE advisory with identical ratings.'};
const matchedScenarios=[...scenarioCases.slice(0,2),commonFortinet].map((a,i)=>({vendor:a.vendor,advisory_id:a.advisory_id,
 open_decisions:1,affected_assets:1,completed_decisions:0,unresolved_assets:0,
 // A finding summary cannot override the verified advisory catalog rating.
 advisory_severity:'LOW',advisory_cvss_base_score:1.0,tenant_id:'lab',asset_id:'synthetic-'+i}));
for(const [width,light] of [[1512,false],[1065,false],[390,false],[320,false],[1512,true],[390,true],[320,true]])test('starred scenario score stays compact and evidence remains accessible at '+width+(light?' light':' dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const writes=[];
 await page.route(/\/(?:auth|api)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  if(request.method()!=='GET'){writes.push(request.method());return route.abort();}
  const items=items=>route.fulfill({json:{items,has_more:false}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/advisories':return items([...cases,...scenarioCases,commonFortinet]);
   case '/api/msp/workspaces':return items([{id:'lab',name:'Synthetic customer'}]);
   case '/api/msp/overview':return items([{workspace_id:'lab',workspace:'Synthetic customer',site_id:'site-lab',site:'Synthetic site'}]);
   case '/api/sites':return items([{id:'site-lab',name:'Synthetic site'}]);
   case '/api/msp/advisory-status':return items(matchedScenarios);
   case '/api/findings':{
    const sample=[...scenarioCases,commonFortinet].find(item=>item.advisory_id===u.searchParams.get('advisory_id'));
    return items(sample&&sample!==criticalScenario?[{asset_id:'synthetic-gateway',tenant_id:'lab',site_id:'site-lab',
      hostname:'synthetic-edge.example.test',vendor:sample.vendor,vendor_advisory_id:sample.advisory_id,
      product:sample.vendor==='juniper'?'junos os':sample.vendor==='fortinet'?'fortios':'pan-os',
      model:sample.vendor==='juniper'?'SRX300':sample.vendor==='fortinet'?'FG-60F':'PA-440',version:'10.2.1',
      match_state:'AFFECTED',workflow_state:'NEW',exposure_state:'UNKNOWN',matched_kev:[],latest_revision_sha256:sample.content_sha256}]:[]);
   }
   default:{
    const revision=[...cases,...scenarioCases,commonFortinet].find(item=>u.pathname.includes(item.content_sha256));
    return revision?route.fulfill({json:{...revision,affected_version_groups:[],cvelist_solutions:[]}}):items([]);
   }
  }
 });
 await page.goto('/#/advisories');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await expect(page.locator('html')).toHaveClass(light?'cds--white':'cds--g100');
 const table=page.getByRole('table',{name:'Advisories',exact:true});
 const row=sample=>table.getByRole('row').filter({hasText:sample.title});
 await expect(page.getByRole('tab',{name:'Work remaining',exact:true})).toHaveAttribute('aria-selected','true');
 await expect(row(highScenario)).toBeVisible();await expect(row(mediumScenario)).toBeVisible();
 await expect(row(criticalScenario)).toHaveCount(0);
 const verify=async(sample,scope,container=row(sample))=>{
  const pill=container.locator('.severity-pill');
  await expect(pill).toHaveAttribute('aria-label',new RegExp(scope));
  await expect(pill.getByTitle(new RegExp(scope))).toBeVisible();
  await expect(pill).toContainText(sample.advisory_cvss_rating.score.toFixed(1)+'*');
  await expect(container.getByText('Scenario',{exact:true})).toHaveCount(0);
  await expect(container.getByRole('button',{name:/scenario score/i})).toHaveCount(0);
  await expect(pill.locator('.cds--definition-term')).toHaveCount(0);
  expect(await pill.evaluate(el=>{
   const cell=el.closest('td'), bounds=el.getBoundingClientRect();
   const label=el.querySelector('.cds--tag__label');
   return (!cell||bounds.right<=cell.getBoundingClientRect().right+1)&&bounds.right<=innerWidth+1&&bounds.left>=0&&label.scrollWidth<=label.clientWidth+1;
  })).toBe(true);
 };
 await verify(highScenario,'Highest published scenario score');
 await verify(mediumScenario,'Published scenario score');
 await expect(row(highScenario).locator('.severity-pill-high')).toBeVisible();
 const commonPill=row(commonFortinet).locator('.severity-pill');
 await expect(commonPill).toHaveAttribute('aria-label',/Common vendor CVSS 3.1 base score across all CVEs: 8.1 High/);
 await expect(commonPill).toContainText('8.1');await expect(commonPill).not.toContainText('*');
 await expect(row(commonFortinet).getByText('Scenario',{exact:true})).toHaveCount(0);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('scenario-work-remaining.png'),animations:'disabled'});
 const filters=page.getByRole('button',{name:'Filter advisories',exact:true});
 await filters.click();
 const panel=page.getByRole('complementary',{name:'Advisory filters'}),severity=panel.getByRole('combobox',{name:/^Severity/});
 await severity.press('Enter');await panel.getByRole('option',{name:'High',exact:true}).click();
 await expect(row(highScenario)).toBeVisible();await expect(row(commonFortinet)).toBeVisible();await expect(row(mediumScenario)).toHaveCount(0);
 await panel.getByRole('option',{name:'High',exact:true}).click();
 await panel.getByRole('option',{name:'Medium',exact:true}).click();
 await expect(row(mediumScenario)).toBeVisible();await expect(row(highScenario)).toHaveCount(0);await expect(row(commonFortinet)).toHaveCount(0);
 await panel.getByRole('button',{name:'Close filters',exact:true}).press('Enter');
 await page.getByRole('button',{name:'Reset filters',exact:true}).click();
 await page.getByRole('tab',{name:'All',exact:true}).click();
 await verify(criticalScenario,'Highest published scenario score');
 await expect(row(pan).getByText('Scenario',{exact:true})).toHaveCount(0);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('scenario-all.png'),animations:'disabled'});
 await page.goto('/#/');
 const priority=page.getByRole('table',{name:'Priority advisories',exact:true});
 await verify(highScenario,'Highest published scenario score',priority.getByRole('row').filter({hasText:highScenario.title}));
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('scenario-overview.png'),animations:'disabled'});
 for(const sample of [highScenario,mediumScenario,criticalScenario]){
  const rating=sample.advisory_cvss_rating,scope=rating.scenario_count>1?'Highest published scenario score':'Published scenario score';
  await page.goto('/#/advisories/'+encodeURIComponent(sample.vendor+':'+sample.advisory_id));
  await expect(page.getByText(scope,{exact:true})).toHaveCount(0);
  await verify(sample,scope,page.getByLabel('Severity',{exact:true}));
  if(sample===criticalScenario)await expect(page.getByText('CVSS 4.0 Base + Threat',{exact:true})).toBeVisible();
  else await expect(page.getByText('synthetic-edge.example.test',{exact:true})).toBeVisible();
  await page.screenshot({path:info.outputPath('scenario-detail-'+rating.scenario_count+'.png'),animations:'disabled'});
  const details=page.getByRole('tab',{name:'Vendor advisory',exact:true});
  if(sample===mediumScenario)await details.press('Enter');else await details.click();
  const dialog=page.getByRole('tabpanel',{name:'Vendor advisory',exact:true}),evidence=dialog.getByLabel('Vendor CVSS rating');
  await dialog.getByRole('button',{name:'CVSS and identifiers'}).press('Enter');
  await expect(evidence.getByText(scope+'; not a general rating.',{exact:true})).toBeVisible();
  await expect(evidence.getByText('Published scenario scores',{exact:true})).toBeVisible();
  await expect(evidence.locator('dd').filter({hasText:new RegExp('^'+rating.scenario_count+'$')})).toBeVisible();
  for(const scenario of rating.scenarios)await expect(evidence.getByText(scenario.value,{exact:true})).toHaveAttribute('lang',scenario.lang);
  await expect(evidence.getByText(rating.vector,{exact:true})).toBeVisible();
  await expect(dialog.getByText(sample.content_sha256,{exact:true})).toHaveCount(0);
  await expect(dialog.getByText('Source revision',{exact:true})).toHaveCount(0);
  await expect(evidence.getByText('Vendor CVSS '+rating.cvss_version+' '+rating.kind,{exact:true})).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:info.outputPath('scenario-details-'+rating.scenario_count+'.png'),animations:'disabled'});
  await page.getByRole('tab',{name:'Devices',exact:true}).press('Enter');await expect(page.getByRole('tab',{name:'Devices',exact:true})).toBeFocused();
 }
 await page.goto('/#/advisories/'+encodeURIComponent(commonFortinet.vendor+':'+commonFortinet.advisory_id));
 await expect(page.getByText('Common CVSS 3.1 base score (2 CVEs)',{exact:true})).toBeVisible();
 await expect(page.getByLabel('Severity',{exact:true}).locator('.severity-pill')).toContainText('8.1');
 await expect(page.getByText('synthetic-edge.example.test',{exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('common-cvss-overview.png'),animations:'disabled'});
 expect(writes).toEqual([]);
});
