const assert = require('node:assert/strict');
const { readFile } = require('node:fs/promises');
const { chromium, firefox, expect } = require('@playwright/test');

const origin = new URL(process.env.REVIEW_URL || 'http://127.0.0.1:4173');
assert(['localhost', '127.0.0.1'].includes(origin.hostname), 'Use an isolated loopback preview');

const advisory = (number, vendor = 'fortinet') => ({
  vendor, advisory_id: 'DEMO-' + number, title: 'Synthetic advisory ' + number,
  advisory_severity: number === 3 ? 'MEDIUM' : 'HIGH', affected_products: ['FortiManager'],
  cves: number===12?[]:number===10?['SYNTHETIC-CVE-10','SYNTHETIC-CVE-10','SYNTHETIC-CVE-100','SYNTHETIC-CVE-101']:['SYNTHETIC-CVE-' + number],
  published_date: '2026-01-01', vendor_summary: 'Synthetic test case.',
  cisa_kev: number >= 2 && number <= 38,
  fortinet_affected_ranges: vendor === 'fortinet'
    ? { entries: { 0: { 'FortiManager 7.4': ['7.4.1 through 7.4.10'] } }, incomplete: false } : null,
});
const east = 'Network & Security East';
const west = 'Network & Security West';
const extended = east + ' Extended';
const first = advisory(1);
const exploited = {...advisory(2),advisory_cvss_base_score:7.5,content_sha256:'a'.repeat(64)};
const titleOnly={...advisory(11,'cisco'),title:'Synthetic advisory 11: denial of service'};
const catalog = [first, exploited, ...Array.from({ length: 60 }, (_, i) =>
  i+3===11?titleOnly:advisory(i + 3, i % 2 ? 'fortinet' : 'cisco'))];
const site = (tenant, id) => ({
  workspace_id: tenant, workspace: 'Synthetic Customer ' + tenant, site_id: id,
  site: 'Shared site', assets: 1,
});
const directory = [site('A', 'site-a'), site('B', 'site-b')];
const finding = (device, tenant, siteId, extra = {}) => ({
  vendor: 'fortinet', vendor_advisory_id: exploited.advisory_id, asset_id: device,
  hostname: device + '.example', tenant_id: tenant, site_id: siteId, responsible_team: east,
  match_state: 'AFFECTED', workflow_state: 'NEW', evaluation_stale: false,
  latest_revision_sha256: 'synthetic-revision', latest_asset_fingerprint: 'synthetic-inventory',
  product: 'fortimanager', version: '7.4.9', ...extra,
});
const findings = [
  finding('alpha', 'A', 'site-a', {matched_firmware_scopes:['7.4.1–7.4.10'],exposure_state:'UNKNOWN'}),
  finding('beta', 'B', 'site-b', { workflow_state: 'INVESTIGATING', responsible_team: west }),
  finding('planned', 'A', 'site-a', { workflow_state: 'PLANNED', responsible_team: extended }),
  finding('resolved', 'A', 'site-a', { workflow_state: 'RESOLVED' }),
  finding('manual', 'A', 'site-a', { workflow_state: 'NOT_APPLICABLE' }),
  finding('auto', 'A', 'site-a', { match_state: 'NOT_AFFECTED' }),
  finding('unknown', 'A', 'site-a', { match_state: 'UNKNOWN' }),
  finding('stale', 'A', 'site-a', { evaluation_stale: true, workflow_state: 'RESOLVED' }),
  finding('reopened', 'A', 'site-a', { workflow_state: 'NEEDS_REVIEW' }),
  finding('risk', 'A', 'site-a', { workflow_state: 'ACCEPTED_RISK' }),
  finding('unassigned', 'A', 'site-b', { responsible_team: null }),
];
const asset = { id: 'alpha', hostname: 'alpha.example', site_id: 'site-a', tenant_id:'A',
  vendor: 'fortinet', product: 'fortimanager', version: '7.4.9', responsible_team: east };
const inventory = [asset,
  { ...asset, id: 'west', hostname: 'west.example', responsible_team: west },
  { ...asset, id: 'extended', hostname: 'extended.example', responsible_team: extended },
  { ...asset, id: 'no-team', hostname: 'no-team.example', responsible_team: null },
];

async function setup(browser, { restricted = false, missingTeams = false, hasTouch = false, dense = false, overviewEdges = false, kevUnavailable = false, firmwareUnavailable = false } = {}) {
  const page = await browser.newPage({ viewport: { width: 1512, height: 982 }, hasTouch });
  page.setDefaultTimeout(7500);
  const records = findings.map(row => ({ ...row }));
  if(dense){
    records[0].hostname='alpha-with-an-unusually-long-unbroken-synthetic-hostname-for-testing-compact-table-wrapping.example';
    records.find(row=>row.asset_id==='unknown').version=null;
    for(let i=0;i<289;i++) records.push(finding('dense-'+i,i%3?'A':'B',i%3?'site-a':'site-b',
      {workflow_state:i%4?'NEW':'RESOLVED'}));
  }
  const customerName=id=>dense&&id==='A'?'Synthetic Customer A with a long regional network operations name':'Synthetic Customer '+id;
  const savedHistory = new Map();
  await page.route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.origin !== origin.origin) return route.abort();
    const path = url.pathname;
    const team = url.searchParams.get('team_scope');
    const workspace = url.searchParams.get('workspace_id');
    const inScope = row => team === null || (team === '' ? row.responsible_team === null : row.responsible_team === team);
    if (missingTeams) assert.equal(team, null, 'Never request an unverified team scope');
    if (route.request().method() === 'POST' && path === '/api/findings/workflow/batch') {
      const body = route.request().postDataJSON();
      assert.equal(workspace, 'A');
      assert.equal(body.vendor, 'fortinet');
      assert.equal(body.advisory_id, exploited.advisory_id);
      assert.equal(body.state, 'RESOLVED');
      const items = body.items.map(item => {
        const row = records.find(record => record.asset_id === item.asset_id);
        assert.equal(item.expected_revision_sha256, row.latest_revision_sha256);
        assert.equal(item.expected_asset_fingerprint, row.latest_asset_fingerprint);
        assert.equal(item.expected_event_id, null);
        const event = { id: 'synthetic-' + row.asset_id, asset_id: row.asset_id, state: body.state, reason: body.reason, ticket_reference:body.ticket_reference, actor_label:'Synthetic Analyst', created_at:'2026-01-03T10:00:00Z' };
        row.workflow_state = event.state;
        savedHistory.set(row.asset_id, event);
        return event;
      });
      return route.fulfill({ json: { items } });
    }
    if(path.endsWith('/workflow')&&route.request().method()==='POST'){
      const id=path.split('/')[3], row=records.find(item=>item.asset_id===id);
      const body=route.request().postDataJSON();
      assert.equal(row.tenant_id,workspace);
      assert.equal(body.expected_event_id,savedHistory.get(id)?.id??null);
      assert.equal(body.expected_revision_sha256,row.latest_revision_sha256);
      assert.equal(body.expected_asset_fingerprint,row.latest_asset_fingerprint);
      assert.ok(body.reason.trim());
      const event={id:'synthetic-'+id,state:body.state,reason:body.reason,ticket_reference:body.ticket_reference,
        actor_label:'Synthetic Analyst',created_at:'2026-01-03T10:00:00Z'};
      row.workflow_state=body.state;
      savedHistory.set(id,event);
      return route.fulfill({json:event});
    }
    if (route.request().method() !== 'GET') throw new Error('Unexpected write: ' + path);
    if (!path.startsWith('/api/') && !path.startsWith('/auth/') && !path.endsWith('.json')) {
      return route.continue();
    }
    const items = data => route.fulfill({ json: { items: data, has_more: false, total: data.length } });
    if(path.endsWith('/workflow')&&path!=='/api/findings/resolved/fortinet/DEMO-2/workflow'){
      const id=path.split('/')[3], event=savedHistory.get(id);
      assert.equal(records.find(row=>row.asset_id===id)?.tenant_id,workspace);
      return items(event?[event]:[]);
    }
    switch (path) {
      case '/api/msp/workspaces': return items((restricted?['A']:['A','B']).map(id=>({id,name:customerName(id),can_manage:!restricted,can_record:!restricted})));
      case '/api/teams':
        return missingTeams ? route.fulfill({ status: 404, json: {} }) : items([east, extended, west]);
      case '/auth/session': return route.fulfill({ json: { authenticated: true } });
      case '/kev-cve-ids.json':
      case '/vendor-affected-ranges.json': throw new Error('Legacy static advisory feed requested: ' + path);
      case '/api/advisories': return items(catalog.map(advisory=>{
        if(dense&&advisory===exploited)return {...advisory,advisory_severity:'CRITICAL'};
        if(overviewEdges&&advisory===exploited)return {...advisory,
          title:'Synthetic advisory with a very long title for a distributed multi-customer application gateway',
          cves:[...advisory.cves,'SYNTHETIC-CVE-WITH-A-VERY-LONG-IDENTIFIER-WITHOUT-SPACES']};
        return advisory;
      }));
      case '/api/advisories/fortinet/DEMO-2/revisions/'+exploited.content_sha256:
        return route.fulfill({json:{
          advisory_facts:{impacts:['Remote code execution (RCE)']},
          fortinet_affected_ranges:exploited.fortinet_affected_ranges,
          fortinet_mitigations:{items:[{vulnerability_index:0,category:'workaround',details:'Synthetic workaround.'}]},
        }});
      case '/api/findings/overview': {
        const scope=overviewEdges&&team===null?[first,exploited,catalog[2]]:
          (team===west?[first]:[first,exploited,...catalog.slice(2,38)]);
        const rows=(workspace==='B'||team===''?[]:scope).map(a=>({
          vendor:a.vendor,advisory_id:a.advisory_id,
          open_decisions:overviewEdges&&team===null?(a===first?0:a.advisory_id==='DEMO-3'?30:3):
            team===null?(a===exploited?4:3):1,
          unresolved_assets:overviewEdges&&team===null?a===first?1:0:team===null?2:0,
          workflow_review_assets:a===exploited&&team===null&&!overviewEdges?1:0,
          open_kev_cves:a===exploited&&!kevUnavailable?['SYNTHETIC-CVE-2']:[],
        }));
        return route.fulfill({json:{items:rows,has_more:false,total:rows.length,
          kev_catalog_released_at:kevUnavailable?null:'2026-01-01T10:00:00Z'}});
      }
      case '/api/msp/overview': return items((restricted ? directory.slice(0, 1) : directory).map(row=>({...row,workspace:customerName(row.workspace_id)})));
      case '/api/sites': return items([{ id: workspace==='B'?'site-b':'site-a', name: 'Shared site' }]);
      case '/api/assets': {
        if(firmwareUnavailable&&workspace==='B')return route.fulfill({status:403,json:{}});
        if(overviewEdges&&workspace==='A'){
          const scoped=[...Array.from({length:100},(_,i)=>({...asset,id:'edge-'+i,
            version:i===0?'invalid-version':'7.4.9'})),{...asset,id:'missing-on-page-2',version:''}].filter(inScope);
          const offset=Number(url.searchParams.get('offset')||0),limit=Number(url.searchParams.get('limit')||100);
          return route.fulfill({json:{items:scoped.slice(offset,offset+limit),total:scoped.length,
            has_more:offset+limit<scoped.length}});
        }
        return items((workspace==='B'&&!restricted
          ?[{...asset,id:'beta',hostname:'beta.example',tenant_id:'B',site_id:'site-b',responsible_team:west}]
          :inventory).filter(inScope));
      }
      case '/api/findings': {
        const matching=records.filter(row => (!url.searchParams.get('advisory_id')||row.vendor_advisory_id===url.searchParams.get('advisory_id'))
          && inScope(row) && (!workspace||row.tenant_id===workspace) && (!restricted || row.tenant_id === 'A'));
        const offset=Number(url.searchParams.get('offset')||0),limit=Number(url.searchParams.get('limit')||100);
        return route.fulfill({json:{items:matching.slice(offset,offset+limit),has_more:offset+limit<matching.length,total:matching.length}});
      }
      case '/api/notifications': return restricted?route.fulfill({status:403,json:{}}):items([{
        id:'synthetic-delivery',asset_hostname:'alpha.example',event_type:'status_change',status:'FAILED',
        vendor_advisory_id:exploited.advisory_id,attempts:2,last_error_type:'Synthetic error',created_at:'2026-01-03T10:00:00Z',
      }]);
      case '/api/audit': return restricted?route.fulfill({status:401,json:{}}):items([]);
      case '/api/context': return route.fulfill({ json: {tenant_id:'A', name:'Synthetic customer', can_assign_team:!restricted} });
      case '/api/findings/resolved/fortinet/DEMO-2/workflow':
        return items([{ state: 'RESOLVED', actor_label: 'Synthetic Analyst', reason: 'Upgrade verified',
          created_at: '2026-01-03T10:00:00Z' }]);
      default: return route.fulfill({ status: 404, json: {} });
    }
  });
  return page;
}

const detail = '#/advisories/fortinet%3ADEMO-2';
const open = (page, path = '#/') => page.goto(origin.href.replace(/\/$/, '') + '/' + path);

async function checkDeviceStatus(page) {
  await open(page, detail);
  const table = page.getByRole('table', { name: 'Devices and customers' });
  await expect(table.getByRole('row', { name: /alpha.example/ })).toContainText('Synthetic Customer A');
  await expect(table.getByRole('row', { name: /beta.example/ })).toContainText('Synthetic Customer B');
  await expect(table.getByRole('row', { name: /unassigned.example/ })).toContainText('Synthetic Customer A');
  await page.getByRole('button', { name: 'Filter Customer', exact: true }).click();
  const customerFilter = page.getByRole('dialog', { name: 'Filter Customer' });
  await customerFilter.getByText('Synthetic Customer B', { exact: true }).click();
  await customerFilter.getByRole('button', { name: 'Apply', exact: true }).click();
  await expect(table.locator('tbody > tr')).toHaveCount(1);
  await expect(table.getByRole('row', { name: /beta.example/ })).toBeVisible();
  await page.getByRole('button', { name: 'Clear filters', exact: true }).click();
  for (const [label, expected] of [
    ['Completed', ['resolved', 'manual', 'auto', 'risk']],
    ['Needs review', ['unknown', 'reopened', 'stale']],
    ['Unresolved', ['alpha', 'beta', 'planned', 'unassigned']],
  ]) {
    await page.getByText(label+' ('+expected.length+')',{exact:true}).click();
    await expect(table.locator('tbody > tr')).toHaveCount(expected.length);
    for (const device of expected) await expect(table.getByRole('button',{name:'Details for '+device+'.example',exact:true})).toBeVisible();
  }
  await page.getByText('Completed (4)',{exact:true}).click();
  const resolved = table.getByRole('button',{name:'Details for resolved.example',exact:true});
  await resolved.press('Enter');
  await expect(resolved).toHaveAttribute('aria-expanded','true');
  await table.getByRole('button',{name:'Actions for resolved.example',exact:true}).press('Enter');
  await page.getByRole('menuitem',{name:'View work history',exact:true}).press('Enter');
  await expect(page.getByRole('dialog',{name:'Work history'}).getByText(/Synthetic Analyst/)).toBeVisible();
  await expect(page.getByRole('dialog',{name:'Work history'}).getByText('Upgrade verified',{exact:true})).toBeVisible();
  await page.keyboard.press('Escape');

  await page.getByRole('link', { name: 'Customers', exact: true }).click();
  await page.getByRole('link',{name:'All sites',exact:true}).click();
  const sites=page.getByRole('table',{name:'Sites',exact:true});
  await expect(sites.getByRole('row').filter({hasText:'Synthetic Customer A'})).toContainText('Shared site');
  await expect(sites.getByRole('row').filter({hasText:'Synthetic Customer B'})).toContainText('Shared site');
  await page.getByRole('link',{name:'Back to Customers'}).click();
  for (const [customer, device] of [['A', 'alpha'], ['B', 'beta']]) {
    const customerName = 'Synthetic Customer ' + customer;
    await page.getByRole('link', { name: customerName, exact: true }).click();
    await page.getByRole('link', { name: 'Shared site', exact:true }).click();
    await expect(page.getByRole('heading', { name: 'Shared site', exact:true })).toBeVisible();
    await expect(page.getByRole('row', { name: new RegExp(device + '\\.example') })).toContainText('7.4.9');
    await page.getByRole('link', { name: 'Back to ' + customerName }).click();
    await page.getByRole('link', { name: 'Back to Customers' }).click();
  }
}

async function checkOverviewEvidence(browser){
  const page=await setup(browser,{overviewEdges:true});
  await open(page);
  const assessment=page.getByRole('region',{name:'Assessment overview',exact:true});
  const value=label=>assessment.locator('.overview-metric').filter({has:page.getByText(label,{exact:true})})
    .locator('.overview-metric-value');
  await expect(value('Devices missing firmware')).toHaveText('1');
  const metric=label=>assessment.locator('.overview-metric').filter({has:page.getByText(label,{exact:true})});
  await expect(metric('Device findings with work remaining')).toHaveAttribute('data-tone','warning');
  await expect(metric('Advisories with work remaining')).not.toHaveAttribute('data-tone');
  const accent=label=>metric(label).evaluate(node=>getComputedStyle(node).borderInlineStartColor);
  expect(await accent('Device findings with work remaining')).toBe(await accent('Devices missing firmware'));
  expect(await accent('Device findings with work remaining')).not.toBe(await accent('KEV advisories with work remaining'));
  const priority=page.getByRole('table',{name:'Priority advisories',exact:true});
  const rows=priority.locator('tbody > tr');
  await expect(rows.nth(0)).toContainText('Confirmed KEV match with work remaining');
  await expect(rows.nth(1)).toContainText('High vendor severity');
  await expect(rows.nth(1).locator('[data-table-column="work"]')).toHaveText('1');
  await expect(rows.nth(2)).toContainText('Medium vendor severity');
  await expect(rows.nth(2).locator('[data-table-column="work"]')).toHaveText('30');
  await expect(rows.nth(2)).toContainText('Advisory listed; device impact is shown separately');
  for(const width of [390,320]){
   await page.setViewportSize({width,height:844});
   await expect(priority.getByRole('columnheader',{name:'Advisory',exact:true})).toBeVisible();
   await expect.poll(()=>priority.evaluate(table=>table.parentElement.scrollWidth-table.parentElement.clientWidth)).toBe(0);
  }
  await page.setViewportSize({width:1512,height:982});
  await selectTeam(page,west);
  await expect(value('KEV advisories with work remaining')).toHaveText('0');
  await expect(value('Devices missing firmware')).toHaveText('0');
  await page.close();
  const unavailable=await setup(browser,{overviewEdges:true,kevUnavailable:true,firmwareUnavailable:true});
  await open(unavailable);
  const summary=unavailable.getByRole('region',{name:'Assessment overview',exact:true});
  await expect(summary.locator('.overview-metric-value').filter({hasText:'Unavailable'})).toHaveCount(2);
  await expect(unavailable.getByRole('table',{name:'Priority advisories',exact:true})).toBeVisible();
  await unavailable.close();
}

const advisoryFilterToggle=page=>page.getByRole('button',{name:'Filter advisories',exact:true});
const advisoryFilterPanel=page=>page.getByRole('complementary',{name:'Advisory filters'});
const activeAdvisoryFilters=page=>page.getByRole('group',{name:'Active advisory filters'});

async function setAdvisoryKevFilter(page, choice) {
  const panel=advisoryFilterPanel(page);
  await advisoryFilterToggle(page).click();
  await panel.getByRole('group',{name:'CISA KEV',exact:true}).getByText(choice,{exact:true}).click();
  await expect(panel.getByRole('radio',{name:choice,exact:true})).toBeChecked();
  await panel.getByRole('button',{name:'Close filters',exact:true}).click();
  await expect(panel).toBeHidden();
}

async function checkAdvisoryFilters(page) {
  const table=page.getByRole('table',{name:'Advisories',exact:true});
  const high=table.getByRole('link',{name:'Open DEMO-2',exact:true});
  const medium=table.getByRole('link',{name:'Open DEMO-3',exact:true});
  const unlisted=table.getByRole('link',{name:'Open DEMO-1',exact:true});
  const column=key=>table.locator('tbody [data-table-column="'+key+'"]');
  await expect(high).toBeVisible();
  await expect(medium).toBeVisible();
  await expect(unlisted).toBeVisible();
  const toggle=advisoryFilterToggle(page);
  const panel=advisoryFilterPanel(page);
  await toggle.press('Enter');
  const severity=panel.getByRole('group',{name:'Severity',exact:true});
  await severity.getByRole('checkbox',{name:'High',exact:true}).press('Space');
  await expect(high).toBeVisible();
  await expect(medium).toHaveCount(0);
  for (const cell of await column('severity').all()) {
    await expect(cell).toHaveText(/^High(?:\s*CVSS \d+\.\d)?$/);
  }
  await panel.getByRole('button',{name:'Close filters',exact:true}).press('Enter');
  await expect(toggle).toBeFocused();
  const active=activeAdvisoryFilters(page);
  await expect(active).toContainText('Severity: High');
  await active.getByRole('button',{name:'Reset filters',exact:true}).click();
  await expect(medium).toBeVisible();
  await expect(active).toHaveCount(0);

  await expect(table.getByRole('columnheader',{name:'CISA KEV',exact:true})).toBeVisible();
  await expect(high.locator('xpath=ancestor::tr').locator('[data-table-column="kev"]')
    .getByText('KEV',{exact:true})).toBeVisible();
  await expect(unlisted.locator('xpath=ancestor::tr').locator('[data-table-column="kev"]').getByTitle('Not listed',{exact:true})).toHaveText('—Not listed');
  await setAdvisoryKevFilter(page,'Listed in KEV');
  await expect(high).toBeVisible();
  await expect(unlisted).toHaveCount(0);
  await expect(column('kev').getByText('Not listed',{exact:true})).toHaveCount(0);
  await expect(active).toContainText('CISA KEV: Listed in KEV');
  await active.getByRole('button',{name:'Reset filters',exact:true}).click();
  await expect(unlisted).toBeVisible();
  return table;
}

async function checkListAndOverview(page) {
  await open(page);
  const priority = page.getByRole('region', { name: 'Priority advisories' });
  const priorityTable=priority.getByRole('table',{name:'Priority advisories',exact:true});
  const firstPriority=priorityTable.locator('tbody > tr').first();
  await expect(firstPriority).toContainText(exploited.title);
  await expect(firstPriority.locator('[data-table-column="severity"]').locator('.advisory-cvss-score').filter({hasText:'7.5'})).toBeVisible();
  await expect(priorityTable.locator('.advisory-cvss-score')).toHaveCount(1);
  const kevColumn=priorityTable.locator('tbody [data-table-column="kev"]');
  await expect(kevColumn.getByText('KEV',{exact:true})).toHaveCount(4);
  await expect(kevColumn.locator('.advisory-kev-tag').getByText('KEV',{exact:true})).toHaveCount(4);
  await expect(kevColumn.getByText('Not listed',{exact:true})).toHaveCount(1);
  await expect(firstPriority.locator('[data-table-column="kev"] .advisory-kev-tag svg')).toHaveAttribute('aria-hidden','true');
  await expect(kevColumn.locator('.advisory-kev-tag.cds--tag--md')).toHaveCount(4);
  await expect(firstPriority).toContainText('Affected device confirmed');
  const priorityOrder='Confirmed KEV matches first, then severity, number of affected devices with work remaining, and newest publication date.';
  await expect(priority.getByText(priorityOrder,{exact:true})).toBeVisible();
  await expect(firstPriority.locator('time')).toHaveText('Published 2026-01-01');
  await expect(firstPriority.locator('time')).toHaveAttribute('datetime','2026-01-01');
  await expect(priority.getByText('Open finding on a confirmed affected device matches CISA KEV.',{exact:true})).toHaveCount(0);
  await expect(firstPriority.getByText('SYNTHETIC-CVE-2',{exact:true})).toBeVisible();
  await expect(firstPriority.getByText('Remote code execution (RCE)',{exact:true})).toBeVisible();
  const firstWork=firstPriority.locator('[data-table-column="work"]');
  await expect(firstWork).toHaveText('6');
  const moreCves=priority.getByRole('button',{name:'Show all 3 CVEs for DEMO-10',exact:true});
  await moreCves.press('Enter');
  await expect(priority.getByRole('list',{name:'CVE IDs',exact:true})).toContainText('SYNTHETIC-CVE-101');
  await page.keyboard.press('Escape');
  await expect(moreCves).toBeFocused();
  await expect(priority.getByLabel('No CVE listed',{exact:true})).toBeVisible();
  await expect(priorityTable.getByRole('columnheader')).toHaveText(
    ['CVE ID','Vendor','Advisory title','Priority reason','Severity','CISA KEV','Work remaining','Open']);
  await expect(priority.getByText('Denial of service (DoS)',{exact:true})).toHaveCount(0);
  const assessment=page.getByRole('region',{name:'Assessment overview',exact:true});
  await expect(assessment.getByText('Device findings with work remaining',{exact:true})).toBeVisible();
  await expect(assessment.getByText('191',{exact:true})).toBeVisible();
  await expect(assessment.getByText('Unresolved: 114',{exact:true})).toBeVisible();
  await expect(assessment.getByText('Needs review: 77',{exact:true})).toBeVisible();
  const metric=(label)=>assessment.locator('.overview-metric').filter({has:page.getByText(label,{exact:true})});
  await expect(metric('KEV advisories with work remaining').locator('.overview-metric-value')).toHaveText('1');
  await expect(metric('Devices missing firmware').locator('.overview-metric-value')).toHaveText('0');
  await expect(metric('Advisories with work remaining').locator('.overview-metric-value')).toHaveText(/^\d/);
  await expect(assessment.getByText('Completed decisions (7d)',{exact:true})).toHaveCount(0);
  await expect(assessment.getByText('A device can count once per advisory.',{exact:true})).toBeVisible();
  const openActions=priority.getByRole('link',{name:/^Open /});
  await expect(openActions).toHaveCount(5);
  for(const action of await openActions.all())await expect(action).toHaveClass(/cds--btn--primary/);
  const priorityAction=firstPriority.getByRole('link',{name:'Open DEMO-2',exact:true});
  await priorityAction.hover();
  await expect(page.getByRole('tooltip',{name:'Open DEMO-2',exact:true})).toBeVisible();
  const severityLinks=page.getByRole('region',{name:'Open advisories by severity',exact:true});
  await expect(severityLinks).toHaveCount(0);
  for(const width of [390,320]){
   await page.setViewportSize({width,height:982});
   await expect(priority.getByRole('columnheader',{name:'Advisory title',exact:true})).toHaveCount(0);
   await expect(firstPriority.getByText('CISA KEV',{exact:true})).toBeVisible();
   await expect(firstPriority.locator('[data-table-column="advisory"]').locator('.advisory-cvss-score').filter({hasText:'7.5'})).toBeVisible();
   await expect(firstPriority.getByText('KEV',{exact:true})).toHaveCount(0);
   await expect(priority.getByText('Confirmed KEV matches first. Then severity, affected devices and publication date.',{exact:true})).toBeHidden();
   await expect(priority.getByText('High vendor severity',{exact:true}).first()).toBeHidden();
   await expect(firstPriority.getByText('Confirmed KEV match with work remaining',{exact:true})).toBeVisible();
   await expect(firstPriority.getByText('Remote code execution (RCE)',{exact:true})).toBeVisible();
   await expect(firstPriority.getByText('Work remaining: 6',{exact:true})).toBeVisible();
   await priorityAction.focus();
   await expect(priorityAction).toBeFocused();
   const actionBox=await priorityAction.boundingBox();
   assert.ok(actionBox&&actionBox.x>=0&&actionBox.x+actionBox.width<=width);
   const tooltip=page.getByRole('tooltip',{name:'Open DEMO-2',exact:true});
   await expect(tooltip).toBeVisible();
   const tooltipBox=await tooltip.boundingBox();
   assert.ok(tooltipBox&&tooltipBox.x>=0&&tooltipBox.x+tooltipBox.width<=width);
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width);
   if(process.env.OVERVIEW_CAPTURE){
    await page.getByRole('heading',{name:'Overview'}).click();
    await page.screenshot({path:process.env.OVERVIEW_CAPTURE+'/overview-'+width+'.png'});
   }
  }
  await page.setViewportSize({width:1512,height:982});
  if(process.env.OVERVIEW_CAPTURE){
   await expect(priority.getByRole('columnheader',{name:'Advisory title',exact:true})).toBeVisible();
   await page.getByRole('heading',{name:'Overview'}).click();
   await page.evaluate(()=>document.fonts.ready);
   await page.screenshot({path:process.env.OVERVIEW_CAPTURE+'/overview-1512.png'});
  }
  await selectTeam(page,'Unassigned');
  await expect(priority.getByText('No advisories need attention.',{exact:true})).toBeVisible();
  await expect(severityLinks).toHaveCount(0);
  await selectTeam(page,'All teams');


  await page.getByRole('link', {name:/^Browse all advisories/}).click();
  await expect(page.getByRole('combobox',{name:'Work',exact:true})).toHaveValue('all');
  await open(page,'#/advisories');
  await page.reload();
  await expect(page.getByRole('combobox',{name:'Work',exact:true})).toHaveValue('attention');
  await page.getByRole('link',{name:'Beacon',exact:true}).click();
  await priority.getByRole('link',{name:'Open DEMO-2',exact:true}).click();
  await expect(page.getByRole('link',{name:'Back to Overview'})).toBeVisible();
  const guidance=page.getByRole('button',{name:'Vendor guidance',exact:true});
  const progress=page.getByRole('region',{name:'Progress by team',exact:true});
  await expect(guidance).toHaveAttribute('aria-expanded','false');
  await expect(progress).toBeVisible();
  const devices=page.getByRole('region',{name:'Devices',exact:true});
  const deviceBox=await devices.boundingBox(),progressBox=await progress.boundingBox(),guidanceBox=await guidance.boundingBox();
  assert.ok(guidanceBox.y<deviceBox.y&&deviceBox.y<progressBox.y);
  await guidance.press('Enter');
  await expect(page.getByText('Synthetic workaround.',{exact:true})).toBeVisible();
  await guidance.press('Enter');
  await expect(devices.getByRole('table').locator('tbody tr').first()).toBeVisible();
  await expect(page).toHaveURL(/\/home$/);
  await page.getByRole('link',{name:'Back to Overview'}).click();
  await page.getByRole('link', { name: 'Advisories', exact: true }).click();
  const advisoriesTable=await checkAdvisoryFilters(page);
  const highAdvisory=advisoriesTable.getByRole('link',{name:'Open DEMO-2',exact:true});
  const mediumAdvisory=advisoriesTable.getByRole('link',{name:'Open DEMO-3',exact:true});
  const scoreRow=highAdvisory.locator('xpath=ancestor::tr');
  await expect(scoreRow.locator('[data-table-column="severity"]').locator('.advisory-cvss-score').filter({hasText:'7.5'})).toBeVisible();
  await expect(mediumAdvisory.locator('xpath=ancestor::tr').locator('.advisory-cvss-score')).toHaveCount(0);
  await page.setViewportSize({width:390,height:844});
  await expect(scoreRow.locator('[data-table-column="advisory"]').locator('.advisory-cvss-score').filter({hasText:'7.5'})).toBeVisible();
  await page.setViewportSize({width:1512,height:982});
  const enriched = page.getByRole('button', { name: 'Summary for DEMO-2', exact: true });
  await enriched.click();
  await expect(page.getByRole('region', { name: 'Affected products' }))
    .toContainText('FortiManager');
  await enriched.click();
  await page.getByRole('searchbox', { name: 'Search advisories' }).fill('Synthetic advisory');
  await setAdvisoryKevFilter(page,'Listed in KEV');
  await page.locator('th button.cds--table-sort').filter({ hasText: /^Vendor$/ }).click();
  await page.getByRole('button', { name: 'Next page' }).click();
  const summary = page.locator('main tbody button[aria-label^="Summary for"]').first();
  const name = await summary.getAttribute('aria-label');
  await summary.click();
  const entry = name.replace('Summary for ', 'Open ');
  for (const useBrowserBack of [false, true]) {
    await page.getByRole('link', { name: entry, exact: true }).click();
    await expect(page.getByRole('link', { name: 'Back to Advisories' })).toBeVisible();
    if (useBrowserBack) await page.goBack();
    else await page.getByRole('link', { name: 'Back to Advisories' }).click();
    await expect(page).toHaveURL(/#\/advisories$/);
    await expect(page.getByRole('searchbox', { name: 'Search advisories' })).toHaveValue('Synthetic advisory');
    await expect(page.getByRole('group',{name:'Active advisory filters'})).toContainText('CISA KEV: Listed in KEV');
    await expect(page.getByRole('button', { name, exact: true })).toHaveAttribute('aria-expanded', 'true');
    await expect(page.getByRole('button', { name: 'Previous page' })).toBeEnabled();
    await expect(page.locator('th[aria-sort="ascending"]')).toContainText('Vendor');
  }
  await selectTeam(page, east);
  await expect(page.getByRole('searchbox', { name: 'Search advisories' })).toHaveValue('');
  await expect(page.getByRole('group',{name:'Active advisory filters'})).toHaveCount(0);
}

async function selectTeam(page, name) {
  await page.getByRole('combobox', { name: 'Team' }).click();
  await page.getByRole('option', { name, exact: true }).click();
}

async function checkTeamAndBatch(page) {
  await open(page, '#/assets');
  const inventoryTable = page.getByRole('table', { name: 'Devices', exact: true });
  await expect(inventoryTable.getByRole('row', { name: /alpha.example/ })).toBeVisible();
  await expect(inventoryTable.getByRole('row', { name: /extended.example/ })).toBeHidden();
  await selectTeam(page, 'All teams');
  await expect(inventoryTable.getByRole('row', { name: /extended.example/ })).toBeVisible();
  await selectTeam(page, 'Unassigned');
  await expect(inventoryTable.getByRole('row', { name: /no-team.example/ })).toBeVisible();
  await expect(inventoryTable.getByRole('row', { name: /west.example/ })).toBeHidden();
  await selectTeam(page, west);
  await page.getByRole('link', { name: 'Settings', exact: true }).click();
  await page.getByRole('link', { name: 'System status', exact: true }).click();
  await expect(page.getByRole('combobox', { name: 'Team' })).toContainText(west);
  await page.getByRole('tab',{name:'Notification delivery',exact:true}).click();
  await expect(page.getByText('Notification delivery for all teams in this workspace.')).toBeVisible();
  await page.getByRole('link', { name: 'Settings', exact: true }).click();
  await page.getByRole('link', { name: 'Audit log', exact: true }).click();
  await expect(page.getByRole('combobox', { name: 'Team' })).toContainText(west);
  await page.getByRole('link', { name: 'Customers', exact: true }).click();
  await expect(page.getByRole('combobox', { name: 'Team' })).toContainText(west);
  await page.getByRole('link', { name: 'Synthetic Customer A', exact: true }).click();
  await page.getByRole('link', { name: 'Shared site', exact:true }).click();
  const siteTable = page.getByRole('table', { name: 'Devices', exact: true });
  await expect(siteTable.getByRole('row', { name: /west.example/ })).toBeVisible();
  await expect(siteTable.getByRole('row', { name: /alpha.example/ })).toBeHidden();
  await page.getByRole('link', { name: 'Beacon', exact: true }).click();
  const priority = page.getByRole('region', { name: 'Priority advisories' });
  const scopedWork=priority.locator('[data-table-column="work"]');
  await expect(scopedWork.locator('strong')).toHaveText('1');
  await expect(priority.getByRole('link',{name:'Open DEMO-2',exact:true})).toHaveCount(0);
  await page.getByRole('link', { name: 'Advisories', exact: true }).click();
  await expect(page.getByRole('row').filter({ hasText: first.title }).locator('[data-table-column="remainingCount"]')).toHaveText('1');
  await open(page, detail);
  const devices = page.getByRole('table', { name: 'Devices and customers' });
  await expect(devices.getByRole('row', { name: /beta.example/ })).toBeVisible();
  await expect(devices.getByRole('row', { name: /alpha.example/ })).toBeHidden();

  await selectTeam(page, 'All teams');
  const alpha = devices.getByRole('button',{name:'Details for alpha.example',exact:true}).locator('xpath=ancestor::tr');
  const beta = devices.getByRole('row', { name: /beta.example/ });
  const selectPage=devices.getByRole('checkbox',{name:'Select eligible rows on this page'});
  await expect(selectPage).toBeDisabled();
  await alpha.locator('label.cds--checkbox-label').click();
  await expect(selectPage).toBeEnabled();
  const batch = page.getByRole('button', { name: 'Change status', exact: true });
  await expect(batch).toBeEnabled();
  await expect(beta.getByRole('checkbox',{name:'Select beta.example'})).toBeDisabled();
  await batch.click();
  const single = page.getByRole('dialog', { name: 'Change status for alpha.example' });
  await expect(single.getByRole('combobox', { name: 'New status' })).toBeFocused();
  for (const key of ['Tab', 'Shift+Tab', 'Shift+Tab']) {
    await page.keyboard.press(key);
    await expect.poll(() => single.evaluate(dialog => dialog.contains(document.activeElement))).toBe(true);
  }
  await page.keyboard.press('Escape');
  await expect(single).toBeHidden();
  await expect(batch).toBeFocused();
  await batch.click();
  await single.getByRole('combobox', { name: 'New status' }).selectOption('RESOLVED');
  await single.getByRole('textbox', { name: 'Reason (required)' }).fill('Verified in synthetic pilot');
  const submission = page.waitForRequest(request =>
    request.method() === 'POST' && new URL(request.url()).pathname==='/api/findings/workflow/batch');
  await single.getByRole('button', { name: 'Save status', exact: true }).click();
  assert.deepEqual((await submission).postDataJSON().items.map(item => item.asset_id), ['alpha']);
  await expect(page.getByText('Status saved for 1 device.', { exact: true })).toBeVisible();
  await expect(alpha).toContainText('Resolved');
  await expect(beta).toContainText('Investigating');
  await alpha.locator('label.cds--checkbox-label').click();
  await expect(beta.getByRole('checkbox',{name:'Select beta.example'})).toBeDisabled();
  await beta.locator('label.cds--checkbox-label').click({force:true});
  await expect(beta.getByRole('checkbox',{name:'Select beta.example'})).not.toBeChecked();
  const planned=devices.getByRole('button',{name:'Details for planned.example',exact:true}).locator('xpath=ancestor::tr');
  await planned.getByRole('checkbox').press('Space');
  await batch.click();
  const multiple = page.getByRole('dialog', { name: 'Change status',exact:true });
  await expect(multiple).toContainText('Synthetic Customer A · 2 devices');
  await expect(multiple.getByText('alpha.example', { exact: true })).toBeVisible();
  await expect(multiple.getByText('planned.example', { exact: true })).toBeVisible();
  await expect(multiple).not.toContainText('beta.example');
  if (process.env.REVIEW_BATCH_ARTIFACT) await page.screenshot({path:process.env.REVIEW_BATCH_ARTIFACT});
  await multiple.getByRole('button', { name: 'Cancel' }).click();
  await selectTeam(page, east);
  await expect(alpha).toBeVisible();
  await expect(beta).toBeHidden();
  await expect(page.locator('.cds--batch-actions--active')).toHaveCount(0);
  await alpha.getByRole('button',{name:'Details for alpha.example',exact:true}).press('Enter');
  const launch=devices.getByRole('combobox',{name:'Change status for alpha.example',exact:true});
  const log=devices.getByRole('button',{name:'Actions for alpha.example',exact:true});
  await expect(log).toHaveAttribute('aria-haspopup','true');
  await expect(devices.getByLabel('New status',{exact:true})).toHaveCount(0);
  await launch.click();
  await page.getByRole('option',{name:'Planned',exact:true}).click();
  const dialog=page.getByRole('dialog',{name:'Change status for alpha.example',exact:true});
  await expect(dialog.getByLabel('Reason (required)')).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(launch).toBeFocused();
  await launch.click();
  await page.getByRole('option',{name:'Planned',exact:true}).click();
  await expect(dialog.getByLabel('New status')).toHaveValue('PLANNED');
  await expect(dialog.getByRole('button',{name:'Save status'})).toBeDisabled();
  await dialog.getByLabel('Reason (required)').fill('Scheduled for synthetic test');
  await dialog.getByLabel('Change or ticket reference (optional)').fill('TEST-123');
  const write=page.waitForRequest(request=>request.method()==='POST'&&new URL(request.url()).pathname==='/api/findings/alpha/fortinet/DEMO-2/workflow');
  await dialog.getByRole('button',{name:'Save status'}).press('Enter');
  await write;
  await expect(dialog).toBeHidden();
  await expect(alpha).toContainText('Planned');
  await expect(log).toHaveAttribute('aria-haspopup','dialog');
  await log.press('Enter');
  await expect(page.getByRole('dialog',{name:'Work history'}).getByText('Reference: TEST-123',{exact:true})).toBeVisible();
  await page.keyboard.press('Escape');
}

async function checkDenseAdvisory(browser) {
  const page=await setup(browser,{dense:true,hasTouch:true});
  try {
    await open(page,detail);
    const devices=page.getByRole('region',{name:'Devices',exact:true});
    const table=devices.getByRole('table',{name:'Devices and customers'});
    const filter=devices.getByRole('group',{name:'Filter by device status'});
    await expect(filter).toContainText('All devices (300)');
    await expect(filter).toContainText('Unresolved (220)');
    await expect(filter).toContainText('Needs review (3)');
    await expect(filter).toContainText('Completed (77)');
    await expect(page.locator('.advisory-work-summary .severity-pill.cds--tag--red')).toBeVisible();
    const kev = page.locator('.advisory-work-summary [data-tone="kev"] .advisory-kev-tag');
    await expect(kev.getByText('KEV',{exact:true})).toBeVisible();
    await expect(kev.locator('svg')).toBeVisible();
    const critical = page.locator('.advisory-work-summary .advisory-severity');
    await expect(critical.locator(':scope > span')).toHaveCSS('font-weight','400');
    await expect(critical).toHaveClass(/cds--tag--red/);
    await expect(table.getByRole('columnheader',{name:/Product/})).toBeVisible();
    const overview=page.getByLabel('Severity and assessed device totals',{exact:true});
    await expect(overview).toContainText('Work remaining223');
    await expect(overview).toContainText('Completed77');
    assert.ok((await table.boundingBox()).y<450,'The compact overview leaves the table high in the desktop viewport');
    if(process.env.REVIEW_ADVISORY_ARTIFACT)await page.screenshot({path:process.env.REVIEW_ADVISORY_ARTIFACT+'-desktop.png'});
    await expect(table.getByRole('checkbox',{name:'Select eligible rows on this page'})).toBeEnabled();
    await expect.poll(()=>table.evaluate(el=>el.closest('.scenario-table-scroll').scrollWidth-el.closest('.scenario-table-scroll').clientWidth)).toBe(0);

    const search=devices.getByRole('searchbox');
    await search.fill('dense-');
    await filter.getByText('Unresolved (216)',{exact:true}).click();
    await devices.getByRole('button',{name:'Next page',exact:true}).press('Enter');
    const pageSelect=devices.locator('.cds--pagination').locator('.cds--select__page-number select');
    await expect(pageSelect).toHaveValue('2');
    const hosts=(await table.locator('tbody [data-table-column="host"]').allTextContents()).slice(0,3);
    await table.getByRole('checkbox',{name:'Select '+hosts[0],exact:true}).press('Space');
    await table.getByRole('checkbox',{name:'Select '+hosts[1],exact:true}).press('Space');
    const batch=devices.getByRole('button',{name:'Change status',exact:true});
    await batch.click();
    const modal=page.getByRole('dialog',{name:'Change status',exact:true});
    await expect(modal).toContainText('Synthetic Customer A with a long regional network operations name · 2 devices');
    await expect(modal).toContainText(hosts[0]);
    await expect(modal).toContainText(hosts[1]);
    await modal.getByLabel('New status').selectOption('RESOLVED');
    await modal.getByLabel('Reason (required)').fill('Verified corrective action in synthetic test');
    await modal.getByLabel('Change or ticket reference (optional)').fill('DENSE-42');
    if(process.env.REVIEW_ADVISORY_ARTIFACT)await page.screenshot({path:process.env.REVIEW_ADVISORY_ARTIFACT+'-batch.png',animations:'disabled'});
    await modal.getByRole('button',{name:'Save statuses'}).press('Enter');
    await expect(modal).toBeHidden();
    await expect(filter.getByRole('radio',{name:'Unresolved (214)'})).toBeChecked();
    await expect(search).toHaveValue('dense-');
    await expect(pageSelect).toHaveValue('2');
    await expect(table).not.toContainText(hosts[0]);
    await expect(table).toContainText(hosts[2]);
    await filter.getByText('Completed (75)',{exact:true}).click();
    await search.fill(hosts[0]);
    const row=table.getByRole('button',{name:'Details for '+hosts[0],exact:true});
    await row.press('Enter');
    await table.getByRole('button',{name:'Actions for '+hosts[0],exact:true}).press('Enter');
    await page.getByRole('menuitem',{name:'View work history',exact:true}).press('Enter');
    await expect(page.getByRole('dialog',{name:'Work history'}).getByText(/Synthetic Analyst/)).toBeVisible();
    await expect(page.getByRole('dialog',{name:'Work history'}).getByText('Reference: DENSE-42')).toBeVisible();
    if(process.env.REVIEW_ADVISORY_ARTIFACT)await page.screenshot({path:process.env.REVIEW_ADVISORY_ARTIFACT+'-saved.png',animations:'disabled'});
    await page.keyboard.press('Escape');
    await devices.getByRole('button',{name:'Export',exact:true}).click();
    const download=page.waitForEvent('download');
    await page.getByRole('button',{name:'Download CSV',exact:true}).click();
    const csv=await readFile(await (await download).path(),'utf8');
    assert.match(csv,/^"Advisory","Hostname","Customer","Site","Product","Firmware","Status","Reason"/);
    assert.equal(csv.trim().split('\r\n').length,2);
    assert.ok(csv.includes(hosts[0])&&csv.includes('Resolved')&&!csv.includes('DENSE-42'));
    await search.fill('no matching synthetic names');
    await expect(devices.getByText(/No (records|advisories) match/)).toBeVisible();
    await expect(devices.getByRole('button',{name:'Export',exact:true})).toBeDisabled();
    await open(page,'#/advisories/fortinet%3ADEMO-1');
    await expect(page.getByText(/No devices have been assessed in this scope/)).toBeVisible();
    await open(page,detail);

    for(const width of [390,320]){
      await page.setViewportSize({width,height:844});
      await expect(table).toBeVisible();
      const scroller=devices.getByRole('region',{name:'Devices and customers table'});
      const noOverflow=async()=>await expect.poll(()=>scroller.evaluate(el=>Math.max(el.scrollWidth-el.clientWidth,
        document.documentElement.scrollWidth-innerWidth))).toBe(0);
      await noOverflow();
      const state=devices.getByLabel('Filter by device status',{exact:true});
      await state.selectOption('affected');
      await expect(table.getByRole('button',{name:/Details for alpha-with-an/})).toBeVisible();
      const firstDevice=table.getByRole('button',{name:/Details for alpha-with-an/}).locator('xpath=ancestor::tr');
      await expect(firstDevice.getByText('Product',{exact:true})).toBeVisible();
      await expect(firstDevice.getByText('Installed firmware',{exact:true})).toBeVisible();
      if(width===390&&process.env.REVIEW_ADVISORY_ARTIFACT)await page.screenshot({path:process.env.REVIEW_ADVISORY_ARTIFACT+'-mobile.png'});
      await state.selectOption('review');
      const unknown=table.getByRole('button',{name:'Details for unknown.example',exact:true});
      await unknown.tap();
      await expect(table.getByText('Inventory has no installed firmware version to compare.')).toBeVisible();
      await expect(table.getByText('Technician decision',{exact:true})).toHaveCount(0);
      await expect(table.getByLabel('New status',{exact:true})).toHaveCount(0);
      await expect(table.getByRole('button',{name:'Actions for unknown.example',exact:true})).toHaveAttribute('aria-haspopup','true');
      await noOverflow();
      const launch=table.getByRole('combobox',{name:'Change status for unknown.example',exact:true});
      await launch.click();
      await page.getByRole('option',{name:width===390?'Investigating':'Planned',exact:true}).click();
      const dialog=page.getByRole('dialog',{name:'Change status for unknown.example',exact:true});
      await expect(dialog.getByLabel('Reason (required)')).toBeFocused();
      await expect(dialog.getByLabel('New status')).toHaveValue(width===390?'INVESTIGATING':'PLANNED');
      await dialog.getByLabel('Reason (required)').fill('Check running version');
      await noOverflow();
      await expect.poll(()=>dialog.evaluate(el=>el.scrollWidth-el.clientWidth)).toBe(0);
      if(width===390){
        if(process.env.REVIEW_ADVISORY_ARTIFACT){
          await page.screenshot({path:process.env.REVIEW_ADVISORY_ARTIFACT+'-mobile-decision.png',animations:'disabled'});
        }
        await dialog.getByRole('button',{name:'Save status',exact:true}).tap();
        await expect(unknown.locator('xpath=ancestor::tr')).toContainText('Investigating');
        await expect(state).toHaveValue('review');
      }else{
        await dialog.getByRole('button',{name:'Cancel',exact:true}).tap();
        await expect(launch).toBeFocused();
      }
      await unknown.press('Enter');
    }
  } finally {await page.close();}
}

async function checkFirmwareFocus(page) {
  await open(page, '#/assets');
  const launch = page.getByRole('link', {name:'Edit alpha.example', exact:true});
  await launch.focus();
  await launch.press('Enter');
  await expect(page.getByRole('heading',{name:'Edit alpha.example',exact:true})).toBeVisible();
  const picker=page.getByRole('combobox',{name:'Installed firmware version'});
  await picker.press('ArrowDown');
  await expect(picker).toHaveAttribute('aria-expanded','true');
  await picker.press('Escape');
  await expect(picker).toHaveAttribute('aria-expanded','false');
  if (process.env.REVIEW_ARTIFACT) await page.screenshot({path:process.env.REVIEW_ARTIFACT});
  await page.getByRole('button',{name:'Cancel',exact:true}).click();
  await expect(launch).toBeVisible();
  const tabs=page.getByRole('tablist',{name:'Inventory views'});
  await expect(tabs.getByRole('tab',{name:'Devices',exact:true})).toHaveText('Devices (1)');
  await selectTeam(page,'All teams');
  await expect(tabs.getByRole('tab',{name:'Devices',exact:true})).toHaveText('Devices (5)');
  await expect(tabs.getByRole('tab',{name:'Firmware catalog',exact:true})).toHaveText(/^Firmware catalog \(\d+\)$/);
}

async function checkMobileTechnician(browser, width) {
  const page = await setup(browser);
  try {
    await page.setViewportSize({ width, height: 844 });
    await open(page, detail);
    const table = page.getByRole('table', { name: 'Devices and customers' });
    const alpha = table.getByRole('row', { name: /alpha.example/ });
    await expect(alpha).toBeVisible();
    const fits = () => expect.poll(() => page.evaluate(() => ({
      width: document.documentElement.scrollWidth,
      x: window.scrollX,
    }))).toEqual({ width, x: 0 });
    await fits();
    const scroller=page.getByRole('region',{name:'Devices and customers table'});
    await expect.poll(()=>scroller.evaluate(el=>el.scrollWidth-el.clientWidth)).toBe(0);
    const expand=alpha.getByRole('button',{name:'Details for alpha.example',exact:true});
    await expand.press('Enter');
    await expect(table.getByRole('button',{name:'Record firmware',exact:true})).toBeVisible();
    await expect.poll(()=>scroller.evaluate(el=>el.scrollWidth-el.clientWidth)).toBe(0);
    await expand.press('Enter');
    await alpha.locator('label.cds--checkbox-label').click();
    await fits();
    const batch = page.getByRole('button', { name: 'Change status', exact: true });
    await batch.focus();
    await page.keyboard.press('Enter');
    const dialog = page.getByRole('dialog', { name: 'Change status for alpha.example' });
    await expect(dialog.getByRole('combobox', { name: 'New status' })).toBeFocused();
    await fits();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
    await expect(batch).toBeFocused();
    await fits();
    if (process.env.REVIEW_MOBILE_ARTIFACT) {
      await page.screenshot({path: process.env.REVIEW_MOBILE_ARTIFACT + '-' + width + '.png'});
    }
    const cancel = page.getByRole('button', { name: 'Cancel', exact: true });
    await page.keyboard.press('Tab');
    await expect(cancel).toBeFocused();
    await expect(cancel).toBeInViewport({ratio:1});
    await page.keyboard.press('Enter');
    await expect(page.locator('.cds--batch-actions--active')).toHaveCount(0);
    await fits();
  } finally { await page.close(); }
}

async function checkAccountHeader(browser,width) {
 const page=await setup(browser,{hasTouch:width<672});
 try {
  await page.setViewportSize({width,height:610});
  let signedIn=true;
  await page.route('**/auth/session',route=>route.fulfill({json:{authenticated:signedIn,username:signedIn?'synthetic-account-with-an-extra-long-name-to-check-wrapping@example.invalid':null}}));
  await page.route('**/auth/logout',route=>{
   assert.equal(route.request().method(),'POST');
   signedIn=false;
   return route.fulfill({json:{}});
  });
  await open(page,'#/help');
  await expect(page.getByRole('heading',{level:1})).toBeVisible();
  const account=page.getByRole('button',{name:'Account',exact:true});
  const panel=page.getByRole('region',{name:'Account',exact:true});
  const logout=panel.getByRole('button',{name:'Log out',exact:true});
  await expect(account).toBeVisible();
  await page.evaluate(()=>{
   const spacer=document.createElement('div');
   spacer.style.height='800px';
   document.body.append(spacer);
   window.scrollTo(0,200);
  });
  const position=()=>page.evaluate(()=>scrollY);
  const started=await position();
  assert.ok(started>0);
  for(let i=0;i<4;i++){
   if(width<672)await account.tap();
   else await account.click();
   await expect(account).toHaveAttribute('aria-expanded',String(i%2===0));
   if(i%2===0){
    await expect(panel).not.toBeFocused();
    if(width<672){
     const rect=await panel.boundingBox();
     assert.ok(rect.height<190&&rect.x>=16&&rect.x+rect.width<=width-16,JSON.stringify(rect));
     assert.equal(await panel.evaluate(e=>e.scrollWidth-e.clientWidth),0);
    }
   }
   assert.equal(await position(),started);
  }
  await account.press('Enter');
  await expect(panel).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(logout).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(panel).toHaveCount(0);
  await expect(account).toBeFocused();
  assert.equal(await position(),started);
  await account.press('Enter');
  await page.keyboard.press('Tab');
  await expect(logout).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('button',{name:'Sign in',exact:true})).toBeVisible();
  assert.equal(signedIn,false);
 }finally { await page.close(); }
}

async function checkCompactAdvisories(browser,width){
 const page=await setup(browser,{hasTouch:true});
 try{
  await page.setViewportSize({width,height:844});
  await open(page,'#/advisories');
  const table=page.getByRole('table',{name:'Advisories',exact:true});
  await expect(table).toBeVisible();
  const team=page.getByRole('combobox',{name:'Team: All teams',exact:true});
  await expect(team).toBeInViewport({ratio:0.98});
  await page.evaluate(()=>{
    const extra=document.createElement('div');
    extra.style.height='800px';
    extra.id='team-scroll-fixture';
    document.body.append(extra);
    window.scrollTo(0,200);
  });
  const scrollY=()=>page.evaluate(()=>window.scrollY);
  const initialScroll=await scrollY();
  assert.ok(initialScroll>0);
  for(let i=0;i<4;i++){
    await team.tap();
    await expect(team).toHaveAttribute('aria-expanded',String(i%2===0));
    assert.equal(await scrollY(),initialScroll);
  }
  await team.press('Enter');
  const menu=page.getByRole('listbox');
  await menu.getByRole('option',{name:extended,exact:true}).tap();
  const current=page.getByRole('combobox',{name:'Team: '+extended,exact:true});
  await expect(current).toBeFocused();
  await current.click();
  await expect(menu.getByRole('option',{name:extended,exact:true})).toHaveAttribute('aria-selected','true');
  if(process.env.REVIEW_MOBILE_ARTIFACT)await page.screenshot({path:process.env.REVIEW_MOBILE_ARTIFACT+'-team-'+width+'.png'});
  await page.keyboard.press('Escape');
  await expect(current).toBeFocused();
  await expect(current).toHaveAttribute('aria-expanded','false');
  await page.evaluate(()=>document.getElementById('team-scroll-fixture')?.remove());
  const target=table.getByRole('link',{name:'Open DEMO-2',exact:true});
  await target.scrollIntoViewIfNeeded();
  await expect(target).toBeInViewport({ratio:1});
  const container=table.locator('xpath=ancestor::div[contains(@class,"scenario-table-scroll")]');
  await expect.poll(()=>container.evaluate(el=>el.scrollWidth-el.clientWidth)).toBe(0);
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width);
  const row=table.locator('tbody tr').filter({has:page.getByRole('link',{name:'Open DEMO-2',exact:true})});
  await expect(row.getByText(exploited.title,{exact:true})).toBeVisible();
  await expect(row.getByText('CISA KEV',{exact:true})).toBeVisible();
  await expect(table.getByRole('columnheader',{name:/CISA KEV/})).toHaveCount(0);
  await row.getByRole('button',{name:'Summary for DEMO-2'}).press('Enter');
  await expect(table.getByText('CVE: SYNTHETIC-CVE-2',{exact:true})).toBeVisible();
  if(process.env.REVIEW_MOBILE_ARTIFACT)await page.screenshot({path:process.env.REVIEW_MOBILE_ARTIFACT+'-advisories-'+width+'.png'});
  await target.press('Enter');
  await expect(page.getByRole('link',{name:'Back to Advisories'})).toBeVisible();
  await page.getByRole('link',{name:'Back to Advisories'}).click();
  await page.getByRole('button',{name:'Sort and filter',exact:true}).click();
  await page.getByLabel('Sort by',{exact:true}).selectOption('advisory:ASC');
  await page.getByRole('button',{name:'Filter Vendor',exact:true}).press('Enter');
  const filter=page.getByRole('dialog',{name:'Filter Vendor',exact:true});
  const vendorOption=filter.getByRole('checkbox',{name:'Cisco',exact:true});
  await vendorOption.press('Space');
  await expect(vendorOption).toBeChecked();
  if(process.env.REVIEW_MOBILE_ARTIFACT)await page.screenshot({path:process.env.REVIEW_MOBILE_ARTIFACT+'-filter-'+width+'.png'});
  await filter.getByRole('button',{name:'Apply',exact:true}).click();
  await expect(page.getByText('Vendor: Cisco',{exact:true})).toBeVisible();
  await expect(target).toHaveCount(0);
  await page.setViewportSize({width:1512,height:844});
  await expect(table.getByRole('columnheader',{name:/^Vendor(?: Filter Vendor)?$/})).toBeVisible();
  await expect(page.getByText('Vendor: Cisco',{exact:true})).toBeVisible();
 }finally{await page.close();}
}

async function checkSystemAndPagination(page,restricted=false){
  await open(page,'#/system');
  await page.getByRole('tab',{name:'Notification delivery',exact:true}).click();
  if(restricted){
    await expect(page.getByText('Your account cannot view notification delivery.',{exact:true})).toBeVisible();
  }else{
    const notifications=page.getByRole('table',{name:'Notification delivery',exact:true});
    const expand=notifications.getByRole('button',{name:'Diagnostics for alpha.example'});
    await expand.focus();
    await expand.press('Enter');
    await expect(notifications.getByText('Synthetic error',{exact:true})).toBeVisible();
    await expand.click();
    await expect(notifications.getByText('Synthetic error',{exact:true})).toHaveCount(0);
    await expect(page.locator('.cds--pagination')).toHaveCount(0);
  }
  await page.getByRole('link',{name:'Settings',exact:true}).click();
  await page.getByRole('link',{name:'Audit log',exact:true}).click();
  await expect(page.getByText(restricted?'Your session ended. Reload to sign in again.':'No audit events match this view.',{exact:true})).toBeVisible();
  await expect(page.locator('.cds--pagination')).toHaveCount(0);
  if(restricted)return;
  await open(page,'#/advisories');
  const footer=page.locator('.cds--pagination');
  await expect(footer).toBeVisible();
  await expect(footer).not.toContainText(/of [0-9]+ items/);
  const items=footer.getByLabel('Items per page:');
  await expect(items.locator('option')).toHaveText(['25','50','100']);
  await items.selectOption('50');
  await expect(page.getByRole('table',{name:'Advisories',exact:true}).locator('tbody tr')).toHaveCount(38);
  await page.getByRole('searchbox',{name:'Search advisories'}).fill('does not exist');
  await expect(footer).toHaveCount(0);
}

(async () => {
  const engine = process.env.REVIEW_BROWSER === 'firefox' ? firefox : chromium;
  const browser = await engine.launch();
  try {
    if(process.env.REVIEW_ACCOUNT_ONLY==='1'){
      for(const width of [1512,390,320])await checkAccountHeader(browser,width);
      console.log('Account: scroll, keyboard, and synthetic logout passed.');
      return;
    }
    const page = await setup(browser);
    if (process.env.REVIEW_ADVISORY_FILTERS_ONLY === '1') {
      await open(page,'#/advisories');
      await checkAdvisoryFilters(page);
      console.log('Advisories: Severity and KEV filters apply immediately and restore rows on reset.');
      return;
    }
    await checkDenseAdvisory(browser);
    await checkDeviceStatus(page);
    await checkListAndOverview(page);
    await checkOverviewEvidence(browser);
    await checkTeamAndBatch(page);
    await checkFirmwareFocus(page);
    await checkSystemAndPagination(page);
    for (const width of [390, 320]){
      await checkMobileTechnician(browser, width);
      await checkCompactAdvisories(browser, width);
    }
    const restricted = await setup(browser, { restricted: true });
    await open(restricted, detail);
    const table = restricted.getByRole('table', { name: 'Devices and customers' });
    await expect(table.getByRole('row', { name: /alpha.example/ })).toContainText('Synthetic Customer A');
    await expect(table).not.toContainText('Synthetic Customer B');
    await expect(table).not.toContainText('beta.example');
    await checkSystemAndPagination(restricted,true);
    const unsupported = await setup(browser, { missingTeams: true });
    await unsupported.addInitScript(saved => localStorage.setItem('fortiwatch-workspace-team-v2', JSON.stringify(saved)), west);
    await open(unsupported, '#/assets');
    await expect(unsupported.getByRole('combobox', { name: 'Team' })).toBeDisabled();
    await expect(unsupported.getByRole('combobox', { name: 'Team' })).toContainText('Teams unavailable');
    await expect(unsupported.getByRole('row', { name: /alpha.example/ })).toBeVisible();
    console.log('Pilot UX: team scope, single and multi-row status actions, customer scope, status buckets and history, KEV, list return, firmware focus passed.');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
