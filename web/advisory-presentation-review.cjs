const assert = require('node:assert/strict');
const { chromium, expect } = require('@playwright/test');

const origin = new URL(process.env.REVIEW_URL || 'http://127.0.0.1:4173');
assert(['localhost', '127.0.0.1'].includes(origin.hostname), 'Use a disposable loopback preview');
const sha='a'.repeat(64);
const severityRows=[['CRITICAL','red'],['HIGH','red'],['MEDIUM','warm-gray'],['LOW','cool-gray'],[null,'gray']];
const catalog=severityRows.map(([advisory_severity],index)=>({
 vendor:'fortinet',advisory_id:'FG-IR-26-90'+index,title:index===2?
  'Configuration settings may affect administrative access in an unusually long synthetic advisory title for layout testing':
  'Synthetic '+(advisory_severity||'unscored')+' advisory',
 vendor_summary:index===0?'Synthetic summary describing the advisory in regular body text.':index===1?'Indicators of compromise:':null,
 advisory_severity,published_date:'2026-01-01',...(index<2?{updated_date:index?'2026-01-02':'2026-01-01'}:{}),
 cves:index===0?['CVE-2099-90001']:index===1?['CVE-2099-90002','CVE-2099-90003']:[],affected_products:['FortiManager'],cisa_kev:false,content_sha256:sha,
}));
const longEntries=Object.fromEntries(Array.from({length:61},(_,i)=>[`FortiManager 7.${i}`,[`7.${i}.0`],
]));
const longRevision={fortinet_affected_ranges:{entries:{0:longEntries}}};
const revision={
 advisory_facts:{components:['Synthetic component'],conditions:['Synthetic conditions'],impacts:['Synthetic impact']},

 fortinet_affected_ranges:{entries:{0:{'FortiManager 7.2':['7.2.0 through 7.2.13'],'FortiManager 7.4':['7.4.0']}}},
 fortinet_remediations:{items:[{vulnerability_index:0,details:
  'FortiManager 7.2: Upgrade to upcoming  7.2.14 or above\nFortiManager 7.4: Upgrade to 7.4.1\nFortiAnalyzer Cloud 7.2: Not Applicable'}]},
 fortinet_mitigations:{items:[{vulnerability_index:0,category:'workaround',details:'Review the vendor workaround.'}]},
};

(async()=>{
 const browser=await chromium.launch();
 try{
  const page=await browser.newPage({viewport:{width:1440,height:1000}});
  let canRecord=false,firmwareSave,reloadResponse;
  await page.route('**/*',async route=>{
   const url=new URL(route.request().url()),path=url.pathname;
   if(url.origin!==origin.origin)return route.abort();
   if(!path.startsWith('/api/')&&!path.startsWith('/auth/'))return route.continue();
   if(path==='/api/assets/synthetic-0/version'&&route.request().method()==='PATCH'){
    firmwareSave=route.request().postDataJSON();
    return route.fulfill({json:{changed:true,version:'7.4.10'}});
   }
   assert.equal(route.request().method(),'GET');
   const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
   switch(path){
    case '/auth/session':return route.fulfill({json:{authenticated:true}});
    case '/api/msp/workspaces':return items([{id:'A',name:'Synthetic customer',can_manage:false,can_record:canRecord}]);
    case '/api/advisories':return items(catalog);
    case '/api/findings/overview':return items(catalog.map(a=>({
     vendor:a.vendor,advisory_id:a.advisory_id,open_decisions:1,affected_assets:1,
     workflow_review_assets:a.advisory_id===catalog[0].advisory_id?1:0,
    })));
    case '/api/msp/overview':case '/api/sites':case '/api/teams':return items([]);
    case '/api/findings':{
     if(reloadResponse&&url.searchParams.get('advisory_id')==='FG-IR-26-900'){
      const response=reloadResponse;reloadResponse=null;
      await new Promise(resolve=>setTimeout(resolve,250));
      if(response==='fail')return route.fulfill({status:503,json:{}});
     }
     return items(url.searchParams.get('advisory_id')==='FG-IR-26-900'?
     Array.from({length:25},(_,index)=>({asset_id:'synthetic-'+index,tenant_id:'A',site_id:'test',
      hostname:(index?'synthetic-device-':'synthetic-datacenter-border-firewall-')+index,
      vendor:'fortinet',product:index===0?'FortiAnalyzer':index%2?'FortiOS':'FortiClient EMS',version:index===0?'v7.4.7-build2685':index%2?'7.4.13':'7.4.8',
      match_state:'AFFECTED',workflow_state:'NEW'})):
     url.searchParams.get('advisory_id')==='FG-IR-26-902'?[{
      asset_id:'synthetic-many-versions',tenant_id:'A',site_id:'test',hostname:'synthetic-many-versions.example',
      vendor:'fortinet',product:'fortimanager',version:'7.4.0',match_state:'AFFECTED',workflow_state:'NEW',
     }]:[]);
    }
    case '/api/advisories/fortinet/FG-IR-26-900/revisions/'+sha:return route.fulfill({json:revision});
    case '/api/advisories/fortinet/FG-IR-26-902/revisions/'+sha:return route.fulfill({json:longRevision});
    default:return route.fulfill({status:404,json:{}});
   }
  });
  await page.goto(origin.href+'#/advisories');
  await expect(page.locator('.app.dark')).toBeVisible();
  const critical=page.getByRole('row').filter({hasText:'Synthetic CRITICAL advisory'});
  await expect(critical.locator('[data-table-column="remainingCount"]')).toHaveText('1');
  for(const [index,[severity,tagType]] of severityRows.entries()){
   const row=page.getByRole('row').filter({has:page.getByRole('button',{name:'Summary for FG-IR-26-90'+index})});
   const cell=row.locator('.advisory-severity-cell');
   await expect(cell.locator('.cds--tag--'+tagType)).toHaveText(severity?severity[0]+severity.slice(1).toLowerCase():'Unscored');
  }
  const summary=page.getByRole('button',{name:'Summary for FG-IR-26-900'});
  await summary.focus();await summary.press('Enter');
  const text=page.getByRole('region',{name:'Summary',exact:true});
  await expect(text).toContainText('Published 2026-01-01');
  await expect(text).not.toContainText('Updated');
  const rowSummaryColor=await text.locator('.advisory-summary-copy').evaluate(el=>getComputedStyle(el).color);
  if(process.env.REVIEW_ARTIFACT_PREFIX) await page.screenshot({path:process.env.REVIEW_ARTIFACT_PREFIX+'-list.png'});
  await summary.click();
  const later=page.getByRole('button',{name:'Summary for FG-IR-26-901'});
  await later.click();
  await expect(text.getByText('Published 2026-01-01',{exact:true})).toBeVisible();
  await expect(text.getByText('Updated 2026-01-02',{exact:true})).toBeVisible();
  await later.click();
  const detail=page.getByRole('link',{name:'Open FG-IR-26-900'});
  await detail.focus();await detail.press('Enter');
  const overview=page.getByRole('region',{name:'Advisory overview'});
  await expect(page.locator('.advisory-work-summary .advisory-severity svg.severity-tone-critical')).toBeVisible();
  const summaryCopy=overview.getByText('Synthetic summary describing the advisory in regular body text.',{exact:true});
  await expect(summaryCopy).toBeVisible();
  await expect(overview.getByText('CVE-2099-90001',{exact:true})).toBeVisible();
  const guidanceButton=page.getByRole('button',{name:'Vendor guidance',exact:true});
  await expect(guidanceButton).toHaveAttribute('aria-expanded','false');
  await guidanceButton.press('Enter');
  const identifiers=page.locator('dl[aria-label="Vendor advisory details"]');
  await expect(identifiers.locator('dt')).toHaveText(['Published','Affected component','Exploitation conditions (CVSS)','Vendor-reported impact']);
  await expect(identifiers.locator('dd').first()).toHaveText('2026-01-01');

  assert.equal(await summaryCopy.evaluate(el=>getComputedStyle(el).color),rowSummaryColor);
  assert.ok(await summaryCopy.evaluate(el=>{
   const probe=document.createElement('span');
   probe.style.color='var(--cds-text-primary)';
   el.append(probe);
   const primary=getComputedStyle(probe).color;
   probe.style.color='var(--cds-text-secondary)';
   const secondary=getComputedStyle(probe).color;
   probe.remove();
   return getComputedStyle(el).color===primary&&primary!==secondary;
  }));
  await expect(overview.getByRole('link',{name:'Vendor guidance',exact:true})).toHaveCount(0);
  await expect(identifiers.locator('dd').nth(1)).toHaveText('Synthetic component');
  await expect(identifiers.locator('dd').nth(2)).toHaveText('Synthetic conditions');
  await expect(identifiers.locator('dd').nth(3)).toHaveText('Synthetic impact');
  await expect(summaryCopy).not.toContainText('Synthetic impact');
  const external=overview.getByRole('link',{name:'FG-IR-26-900',exact:true});
  await expect(overview.getByRole('link',{name:'View source advisory',exact:true})).toHaveCount(0);
  await external.focus();await expect(external).toBeFocused();
  await expect(external).toHaveAttribute('href','https://fortiguard.fortinet.com/psirt/FG-IR-26-900');
  await expect(external).toHaveAttribute('target','_blank');
  await expect(overview.getByRole('link',{name:'Go to devices',exact:true})).toHaveCount(0);
  const table=page.getByRole('table',{name:'Affected and fixed versions'});
  await expect(table.getByRole('row',{name:/7\.2\.0–7\.2\.13/})).toContainText('No available fix listed');
  await expect(table.getByRole('row',{name:/7\.2\.0–7\.2\.13/})).toContainText('Upcoming from vendor: 7.2.14 or later');
  await expect(table.getByRole('row',{name:/7\.4\.0/})).toContainText('7.4.1');
  const exceptions=page.getByRole('region',{name:'Not applicable',exact:true});
  await expect(exceptions.locator('dt')).toHaveText('FortiAnalyzer Cloud');
  await expect(exceptions.locator('dd')).toHaveText('7.2');
  await expect(table).not.toContainText('FortiAnalyzer Cloud');
  const tableWidth=await table.boundingBox();
  assert(tableWidth.width<1440/2);
  const guidance=page.locator('section[aria-labelledby="vendor-recommendations-heading"]');
  await expect(guidance).toContainText('Review the vendor workaround.');
  await expect(guidance).not.toContainText('7.2.14');
  for(const width of [1440,390,320]){
   await page.setViewportSize({width,height:1000});
   await expect(summaryCopy).toBeVisible();
   await table.scrollIntoViewIfNeeded();
   assert.ok(await table.evaluate(el=>el.scrollWidth<=el.parentElement.clientWidth),
    'Both version columns must fit at '+width+' pixels');
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width);
   if(process.env.REVIEW_ARTIFACT_PREFIX) await page.screenshot({path:process.env.REVIEW_ARTIFACT_PREFIX+'-'+width+'.png'});
  }
  await page.setViewportSize({width:1512,height:982});
  await guidanceButton.press('Enter');
  const deviceRegion=page.getByRole('region',{name:'Devices',exact:true});
  const deviceSearch=deviceRegion.getByRole('searchbox',{name:'Search devices and customers'});
  const reload=deviceRegion.getByRole('button',{name:'Reload device status',exact:true});
  await expect(page.locator('.page-head').getByRole('button',{name:'Reload device status'})).toHaveCount(0);
  await deviceSearch.fill('synthetic-device-2');
  await reload.focus();
  for(const response of ['fail','success']){
   reloadResponse=response;
   await reload.press('Enter');
   await expect(deviceRegion.getByRole('button',{name:'Reloading device status…',exact:true})).toBeFocused();
   await expect(deviceSearch).toHaveValue('synthetic-device-2');
   await expect(deviceRegion.getByText('synthetic-device-2',{exact:true})).toBeVisible();
   await expect(reload).toBeFocused();
   const error=deviceRegion.getByText('Device status could not be reloaded. Showing the last loaded data.',{exact:true});
   if(response==='fail')await expect(error).toBeVisible();else await expect(error).toHaveCount(0);
  }
  await deviceSearch.fill('');
  const devices=page.getByRole('table',{name:'Devices and customers'});
  await page.getByRole('button',{name:'Reports & export',exact:true}).click();
  const sendExport=page.getByRole('menuitem',{name:'Export devices',exact:true});
  await sendExport.focus();await sendExport.press('Enter');
  const exportDialog=page.getByRole('dialog',{name:'Export this advisory',exact:true});
  await expect(exportDialog).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(exportDialog).toBeHidden();
  await expect(sendExport).toBeFocused();
  await sendExport.click();
  const file=page.waitForEvent('download');
  await exportDialog.getByRole('button',{name:'Download CSV',exact:true}).click();
  assert.match((await file).suggestedFilename(),/^Beacon-/);
  await expect(sendExport).toBeFocused();
  const product=devices.getByRole('columnheader',{name:/^Product/});
  await expect(product).toBeVisible();
  await expect(devices.getByRole('cell',{name:'7.4.7',exact:true})).toBeVisible();
  await expect(devices).not.toContainText('build2685');
  await expect(devices.getByRole('cell',{name:'FortiClient EMS',exact:true}).first()).toBeVisible();
  await expect(devices.getByRole('cell',{name:'FortiOS',exact:true}).first()).toBeVisible();
  for(const width of [1512,390,320]){
   await page.setViewportSize({width,height:982});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width);
  }
  const deviceScroller=page.getByRole('region',{name:'Devices and customers table'});
  await expect.poll(()=>deviceScroller.evaluate(el=>el.scrollWidth-el.clientWidth)).toBe(0);
  const search=page.getByRole('searchbox',{name:'Search devices and customers'});
  await search.fill('synthetic-datacenter-border-firewall-0');
  await expect(devices.locator('tbody tr')).toHaveCount(1);
  await search.fill('');
  await expect(devices.locator('tbody tr')).toHaveCount(25);
  await page.setViewportSize({width:1512,height:982});
  await expect(product).toBeVisible();
  const deviceHeaders=await devices.locator('thead th').allInnerTexts();
  assert.equal(deviceHeaders.findIndex(h=>h.trim().startsWith('Firmware')),
   deviceHeaders.findIndex(h=>h.trim().startsWith('Product'))+1);
  const columns=page.getByRole('button',{name:'Columns',exact:true});
  await columns.focus();await columns.press('Enter');
  const choice=page.getByRole('checkbox',{name:'Product',exact:true});
  await expect(choice).toBeChecked();
  await page.getByRole('dialog',{name:'Visible columns'}).locator('label').filter({hasText:/^Product$/}).click();
  await page.getByRole('button',{name:'Apply columns',exact:true}).click();
  await expect(product).toHaveCount(0);
  await page.reload();
  await expect(devices).toBeVisible();
  await expect(product).toHaveCount(0);
  await columns.focus();await columns.press('Enter');
  await page.getByRole('button',{name:'Use default columns',exact:true}).press('Enter');
  await expect(choice).toBeChecked();
  await page.getByRole('button',{name:'Apply columns',exact:true}).press('Enter');
  await expect(product).toBeVisible();
  await expect(columns).toBeFocused();
  await columns.press('Enter');
  await page.getByRole('button',{name:'Move Product up',exact:true}).press('Enter');
  await page.getByRole('button',{name:'Apply columns',exact:true}).press('Enter');
  const reordered=await devices.locator('thead th').allInnerTexts();
  assert.ok(reordered.findIndex(h=>h.trim().startsWith('Product'))<reordered.findIndex(h=>h.trim().startsWith('Site')));
  canRecord=true;
  await page.reload();
  const analyzer=devices.getByRole('row').filter({has:page.getByRole('cell',{name:'FortiAnalyzer',exact:true})});
  await analyzer.getByRole('button',{name:/Details for/}).press('Enter');
  const edit=devices.getByRole('button',{name:'Record firmware',exact:true});
  await edit.click();
  const firmware=page.getByRole('dialog',{name:/Record installed firmware/});
  await expect(firmware).toContainText('Previously recorded: 7.4.7');
  await expect(firmware).not.toContainText('build2685');
  await firmware.getByRole('combobox').press('ArrowDown');
  await expect(firmware.getByRole('option',{name:'7.4.10',exact:true})).toBeVisible();
  await expect(firmware.getByRole('option',{name:'7.4.7',exact:true})).toHaveCount(0);
  await expect(firmware.getByRole('option',{name:'7.4.11',exact:true})).toBeVisible();
  await firmware.getByRole('option',{name:'7.4.10',exact:true}).click();
  await expect(firmware.getByRole('combobox')).toHaveValue('7.4.10');
  await expect(firmware.getByRole('button',{name:'Save firmware',exact:true})).toBeEnabled();
  await firmware.getByRole('button',{name:'Cancel',exact:true}).click();
  await expect(firmware).toBeHidden();
  await edit.focus();await edit.press('Enter');
  await expect(firmware).toBeVisible();
  await firmware.getByRole('button',{name:'Cancel',exact:true}).press('Enter');
  await expect(firmware).toBeHidden();
  await edit.focus();await edit.press('Enter');
  await firmware.getByRole('combobox').press('ArrowDown');
  await firmware.getByRole('option',{name:'7.4.10',exact:true}).click();
  const sent=page.waitForRequest(r=>r.method()==='PATCH'&&new URL(r.url()).pathname==='/api/assets/synthetic-0/version');
  await firmware.getByRole('button',{name:'Save firmware',exact:true}).click();
  await sent;
  await expect(firmware).toBeHidden();
  assert.deepEqual(firmwareSave,{expected_version:'v7.4.7-build2685',new_version:'7.4.10'});
  await page.goto(origin.href+'#/advisories/fortinet%3AFG-IR-26-901/home');
  await expect(page.getByText('No records match this view.',{exact:true})).toBeVisible();
  await guidanceButton.press('Enter');
  await expect(identifiers.getByText('Updated',{exact:true})).toBeVisible();
  await expect(identifiers.getByText('2026-01-02',{exact:true})).toBeVisible();
  await expect(overview.locator('.advisory-detail-summary')).toHaveText('Indicators of compromise are listed in the source advisory.');
  await expect(overview.getByRole('link')).toHaveCount(2);
  await expect(overview.getByRole('link',{name:'FG-IR-26-901',exact:true}))
   .toHaveAttribute('href','https://fortiguard.fortinet.com/psirt/FG-IR-26-901');
  await page.goto(origin.href+'#/advisories/fortinet%3AFG-IR-26-902/home');
  await guidanceButton.press('Enter');
  const remediation=page.getByRole('region',{name:'Affected and fixed versions',exact:true});
  const versionRows=remediation.getByRole('table').locator('tbody tr');
  const firstVersion=await versionRows.first().innerText();
  await expect(versionRows).toHaveCount(25);
  const next=remediation.getByRole('button',{name:'Next page',exact:true});
  await next.focus();await next.press('Enter');
  await expect(versionRows).toHaveCount(25);
  assert.notEqual(await versionRows.first().innerText(),firstVersion);
  await next.click();await expect(versionRows).toHaveCount(11);
  await expect(next).toBeDisabled();
  await guidanceButton.press('Enter');
  const deviceTable=page.getByRole('table',{name:'Devices and customers',exact:true});
  for(const width of [1512,390,320]){
   await page.setViewportSize({width,height:982});
   await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
   await expect(deviceTable).toBeInViewport();
   await expect(page).toHaveURL(/FG-IR-26-902\/home$/);
  }
  console.log('Advisory presentation: all severity shapes/colors, date deduplication, explicit upcoming versions, separate vendor guidance, dark layout and keyboard navigation passed.');
 } finally {await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
