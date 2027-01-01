import {expect,test} from '@playwright/test';

const timestamp='2026-12-28T15:00:00Z';
for(const [width,light] of [[1512,false],[1065,false],[390,false],[320,false],[1512,true],[390,true],[320,true]])test('per-vendor system status with independent shared archive at '+width+(light?' light':' dark'),async({page},testInfo)=>{
 await page.setViewportSize({width,height:900});
 await page.clock.setFixedTime(new Date('2026-12-28T15:10:00Z'));
 const native={status:'COMPLETE',completed_at:timestamp,discovered:42,attempted:42,imported:42,pending_count:0};
 const archive={status:'PARTIAL',completed_at:timestamp,attempted:462369,imported:471,failure_count:2,shared_parse_failures:2,missing_records:0};
 const common={module_enabled:true,deployment_available:true,retained:100};
 await page.route(/\/(?:api|auth)\//,route=>{
  const {pathname}=new URL(route.request().url());
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(pathname==='/api/vendor-modules')return route.fulfill({json:{items:[{vendor:'juniper',source_kind:'cvelist',enabled:true}],can_manage:true,archive_status:{state:'success',parse_failures:2}}});
  if(pathname==='/api/context')return route.fulfill({json:{vendor_modules:true,archive_modules:true,
   source_health_by_vendor:{fortinet:{latest_run:native,last_complete_sync:timestamp,history:{mode:'separate',years:3,latest:{status:'COMPLETE',pending:0}}},
    cisco:{latest_run:native,last_complete_sync:timestamp,history:{mode:'combined',years:3,latest:native}}},
   source_details_by_vendor:{
    fortinet:{...common,catalogs:[{id:'fortios',name:'FortiOS',selected:true,phase:'ready',last_success_at:timestamp,last_result:'success',release_count:40,model_count:20}]},
    cisco:{...common,catalogs:[{id:'asa',name:'Cisco ASA',selected:true,phase:'disabled',release_count:10,model_count:5}]},
    microsoft:{...common,latest_run:native,last_complete_sync:timestamp,history:{mode:'msrc',years:3,latest:native,confirmed_months:8,known_months:12},catalogs:[]},
    juniper:{...common,ready:true,archive_parse_failures:0,archive_missing_count:0,latest_run:archive,history:{mode:'archive',years:3,latest:archive,ready:true,available:471,parse_failures:0,missing_records:0},catalog_state:'success',release_count:100,model_count:50,unresolved_groups:2,compatibility_count:40,lifecycle_count:32,vendor_eol_count:4},
    palo_alto:{...common,module_enabled:false,ready:false,history:{mode:'archive',years:3,ready:false,available:227},catalog_state:'paused',release_count:20,model_count:5},
    ubiquiti:{...common,ready:false,history:{mode:'archive',years:3,ready:false},catalog_state:'pending',catalog_supported:false,release_count:31,model_count:7},
    hpe:{...common,ready:true,catalog_supported:false,retained:1000,latest_run:native,history:{mode:'direct',years:3,latest:native}},
    mikrotik:{...common,ready:true,retained:101,latest_run:archive,history:{mode:'archive',years:3,latest:archive,ready:true,available:99},catalog_state:'failed',release_count:313,model_count:5,compatibility_count:0,lifecycle_count:0,unresolved_groups:1},
    netgate:{...common,ready:true,retained:0,latest_run:native,history:{mode:'direct',years:3,latest:native},catalog_state:'success',release_count:52,model_count:0,compatibility_count:0,lifecycle_count:0,unresolved_groups:0},
    cvelist:{shared_download:true,enabled_modules:2,download:{state:'success',checked_at:timestamp,last_success_at:timestamp,git_commit:'a'.repeat(40),parse_failures:2,parse_failure_ids:['CVE-2026-1100','CVE-2026-1101']}}
   }}});
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/system');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 const table=page.getByRole('table',{name:'Advisory sources'});
 const juniper=table.getByRole('row').filter({hasText:'Juniper'});
 await expect(juniper).toContainText('Indexed');
 const indexLabel=juniper.locator('.cds--icon-indicator').filter({hasText:/^Indexed$/});
 expect(await indexLabel.evaluate(element=>{
  const text=[...element.childNodes].find(node=>node.nodeType===Node.TEXT_NODE&&node.textContent.trim()==='Indexed');
  const range=document.createRange();range.selectNodeContents(text);return range.getClientRects().length;
 })).toBe(1);
 await expect(juniper).not.toContainText('100 releases, 50 models');
 await expect(juniper).not.toContainText('Limited coverage');
 await expect(table.getByRole('columnheader',{name:/Stored advisories/})).toHaveCount(0);
 await expect(table.getByText('2 records could not be parsed',{exact:true})).toHaveCount(1);
 await expect(table.getByRole('row').filter({hasText:'Palo Alto Networks'})).toContainText('Paused');
 await expect(table.getByRole('row').filter({hasText:'CVE List V5'})).toContainText('Partial');
 await expect(table.getByRole('row').filter({hasText:'CVE List V5'})).toContainText('—');
 await page.getByRole('button',{name:'Count definitions',exact:true}).press('Enter');
 await expect(page.getByText('Stored advisories: unique retained vendor bulletins or CVEs, not revisions or device hits. Current history and product selection may cover fewer records.',{exact:true})).toBeVisible();
 await page.getByRole('button',{name:'Count definitions',exact:true}).press('Escape');
 await page.screenshot({path:testInfo.outputPath('collapsed-stored-counts.png'),animations:'disabled'});
 const expandAll=table.getByRole('button',{name:'Expand all',exact:true});
 const collapseAll=table.getByRole('button',{name:'Collapse all',exact:true});
 const expanded=table.locator('[id^="sync-sources-row-"]');
 const visibleRows=await table.locator('tbody tr[data-parent-row=true]').count();
 await expandAll.press('Enter');
 await expect(expanded).toHaveCount(visibleRows);
 await expect(collapseAll).toBeFocused();
 await expect(collapseAll).toHaveAttribute('aria-expanded','true');
 const scope=vendor=>table.locator('#sync-sources-row-'+vendor);
 await expect(scope('juniper')).toContainText('Stored advisories');
 await expect(scope('cvelist')).toContainText('CVE-2026-1100, CVE-2026-1101');
 await expect(scope('cvelist')).toContainText('Vendor coverage is unknown for these records.');
 for(const vendor of ['fortinet','juniper','cisco','microsoft','hpe','mikrotik','ubiquiti','netgate'])
  await scope(vendor).getByRole('button',{name:'Coverage and catalog'}).click();
 const ciscoCatalog=scope('cisco').locator('dl.record-facts > div:has(>dt:text-is("Catalog")) dd');
 await expect(ciscoCatalog).toContainText('Off');
 await expect(scope('juniper')).toContainText('100 releases, 50 models');
 await expect(scope('juniper').getByText('Model groups without verified compatibility',{exact:true})).toBeVisible();
 await expect(scope('microsoft')).toContainText('8 of 12 releases verified');
 await expect(scope('hpe')).toContainText('1,000');await expect(scope('hpe')).toContainText('No verified catalog');
 await expect(scope('ubiquiti')).toContainText('No catalog in selection');await expect(scope('ubiquiti')).toContainText('31 releases, 7 models');
 await expect(scope('mikrotik')).toContainText('Refresh failed');
 await expect(scope('netgate')).toContainText('52 releases');
 await expect(scope('netgate')).toContainText('Stored advisories');
 await expect(scope('mikrotik').getByText('Model groups without verified compatibility',{exact:true})).toHaveCount(0);
 await expect(table.getByText('Model-to-release compatibility is not verified.',{exact:true})).toBeVisible();
 await expect(table.getByText('1 of 1 selected catalogs synced',{exact:true})).toBeVisible();
 await expect(table.getByText('Same advisory sync',{exact:true})).toBeVisible();
 await expect(scope('cvelist').getByText('Shared parse failures',{exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await collapseAll.scrollIntoViewIfNeeded();
 await page.screenshot({path:testInfo.outputPath('all-sources-expanded.png'),animations:'disabled'});
 await collapseAll.press('Space');
 await expect(expanded).toHaveCount(0);
 await expect(expandAll).toBeFocused();
 await table.getByRole('button',{name:'History details for CVE List'}).press('Enter');
 const filteredRequest=page.waitForRequest(request=>{
  const url=new URL(request.url());
  return url.pathname==='/api/sources/sync-history'&&url.searchParams.get('vendor')==='cvelist';
 });
 await scope('cvelist').getByRole('link',{name:'View sync history',exact:true}).press('Enter');
 await filteredRequest;
 await expect(page.getByRole('tab',{name:'Sync history',exact:true})).toBeFocused();
 await expect(page.getByRole('combobox',{name:'Source',exact:true})).toContainText('CVE List V5');
 await expect(page.getByRole('table',{name:'Sync history',exact:true})).toHaveCount(0);
 await expect(page.getByRole('region',{name:'Sync history results',exact:true})).toBeVisible();
 await expect(page.getByText('No source runs have been recorded.',{exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});
