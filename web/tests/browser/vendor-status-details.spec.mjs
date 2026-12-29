import {expect,test} from '@playwright/test';

const timestamp='2026-12-28T15:00:00Z';
for(const width of [1512,1065,390,320])test('per-vendor system status with independent shared archive at '+width,async({page},testInfo)=>{
 await page.setViewportSize({width,height:900});
 await page.clock.setFixedTime(new Date('2026-12-28T15:10:00Z'));
 const native={status:'COMPLETE',completed_at:timestamp,discovered:42,attempted:42,imported:42,pending_count:0};
 const archive={status:'PARTIAL',completed_at:timestamp,attempted:462369,imported:471,failure_count:2,shared_parse_failures:2,missing_records:0};
 const common={module_enabled:true,deployment_available:true,retained:100};
 await page.route(/\/(?:api|auth)\//,route=>{
  const {pathname}=new URL(route.request().url());
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(pathname==='/api/context')return route.fulfill({json:{vendor_modules:true,archive_modules:true,
   source_health_by_vendor:{fortinet:{latest_run:native,last_complete_sync:timestamp,history:{mode:'separate',years:3,latest:{status:'COMPLETE',pending:0}}},
    cisco:{latest_run:native,last_complete_sync:timestamp,history:{mode:'combined',years:3,latest:native}}},
   source_details_by_vendor:{
    fortinet:{...common,catalogs:[{id:'fortios',name:'FortiOS',selected:true,phase:'ready',last_success_at:timestamp,last_result:'success',release_count:40,model_count:20}]},
    cisco:{...common,catalogs:[{id:'asa',name:'Cisco ASA',selected:true,phase:'disabled',release_count:10,model_count:5}]},
    microsoft:{...common,latest_run:native,last_complete_sync:timestamp,history:{mode:'msrc',years:3,latest:native,confirmed_months:8,known_months:12},catalogs:[]},
    juniper:{...common,ready:true,archive_parse_failures:0,archive_missing_count:0,latest_run:archive,history:{mode:'archive',years:3,latest:archive,ready:true,available:471,parse_failures:0,missing_records:0},catalog_state:'success',release_count:100,model_count:50,unresolved_groups:2},
    palo_alto:{...common,module_enabled:false,ready:false,history:{mode:'archive',years:3,ready:false,available:227},catalog_state:'paused',release_count:20,model_count:5},
    ubiquiti:{...common,ready:false,history:{mode:'archive',years:3,ready:false},catalog_state:'pending'},
    cvelist:{shared_download:true,enabled_modules:2,download:{state:'success',checked_at:timestamp,last_success_at:timestamp,git_commit:'a'.repeat(40),parse_failures:2}}
   }}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/system');
 const table=page.getByRole('table',{name:'Advisory sources'});
 const juniper=table.getByRole('row').filter({hasText:'Juniper CVE List evidence'});
 await expect(juniper).toContainText('Indexed');
 const indexLabel=juniper.locator('.cds--icon-indicator').filter({hasText:/^Indexed$/});
 expect(await indexLabel.evaluate(element=>{
  const text=[...element.childNodes].find(node=>node.nodeType===Node.TEXT_NODE&&node.textContent.trim()==='Indexed');
  const range=document.createRange();range.selectNodeContents(text);return range.getClientRects().length;
 })).toBe(1);
 await expect(table.getByRole('row').filter({hasText:'Juniper CVE List evidence'})).toContainText('Coverage limited: 2 unresolved model groups');
 await expect(page.getByRole('region',{name:'Issues'}).getByText(/2 records could not be parsed/)).toHaveCount(1);
 await expect(table.getByRole('row').filter({hasText:'Microsoft MSRC'})).toContainText('8 of 12 releases verified');
 await expect(table.getByRole('row').filter({hasText:'Palo Alto Networks CVE List evidence'})).toContainText('Paused');
 await expect(table.getByRole('row').filter({hasText:'Official CVE List V5 (shared download)'})).toContainText('Shared archive');
 const expandAll=table.getByRole('button',{name:'Expand all',exact:true});
 const collapseAll=table.getByRole('button',{name:'Collapse all',exact:true});
 const expanded=table.locator('[id^="sync-sources-row-"]');
 const visibleRows=await table.locator('tbody tr[data-parent-row=true]').count();
 await expandAll.press('Enter');
 await expect(expanded).toHaveCount(visibleRows);
 await expect(collapseAll).toBeFocused();
 await expect(collapseAll).toHaveAttribute('aria-expanded','true');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await collapseAll.scrollIntoViewIfNeeded();
 await page.screenshot({path:testInfo.outputPath('all-sources-expanded.png'),animations:'disabled'});
 await collapseAll.press('Space');
 await expect(expanded).toHaveCount(0);
 await expect(expandAll).toBeFocused();
 await table.getByRole('button',{name:'History details for Juniper'}).press('Enter');
 await expect(table.getByText('Parse failures',{exact:true})).toHaveCount(0);
 await table.getByRole('button',{name:'History details for CVE List'}).press('Enter');
 await expect(table.getByText('Shared parse failures',{exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:testInfo.outputPath('vendor-status.png'),animations:'disabled',fullPage:true});
});
