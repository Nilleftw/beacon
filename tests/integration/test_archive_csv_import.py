"""Archive vendor inventory flows use the real API, PostgreSQL and evaluator."""

import csv
import io
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import insert, select, text
from test_tenant_isolation import tenant_context  # noqa: F401

from beacon.api import ApiSettings, create_app
from beacon.cvelist import parse
from beacon.db import Asset, MspGrant
from beacon.inventory import create_site, get_asset, list_assets
from beacon.jobs import process_one
from tools.cvelist_lab import import_one

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2]
PROFILE = [
    ('juniper', 'junos os', '23.4R1', 'EX3400', '', ''),
    ('Juniper Networks', 'Junos OS', '25.2R2', 'EX3400', '', ''),
    ('juniper', 'junos os', '24.4R2', 'SRX300', '', ''),
    ('Juniper Networks, Inc.', 'Junos OS', '26.2R1', 'SRX300', '', ''),
    ('palo_alto', 'pan-os', '10.1.0', 'PA-220', '', ''),
    ('Palo Alto Networks', 'PAN-OS', '10.2.7-h42', 'PA-220', '', ''),
    ('palo_alto', 'pan-os', '11.1.4', 'PA-440', '', ''),
    ('palo_alto', 'pan-os', '11.1.6', 'PA-440', '', ''),
    ('ubiquiti', 'unifi os', '5.1.34', 'UDM-Pro', '', ''),
    ('Ubiquiti Inc', 'UniFi OS', '6.0.19', 'UCG-Max', '', ''),
    ('ubiquiti', 'unifi access points', '6.7.31', 'U6-LR', '', ''),
    ('ubiquiti', 'unifi access points', '6.7.63', 'U6-LR', '', ''),
    ('ubiquiti', 'unifi switches', '7.2.120', 'USW-Pro-24', '', ''),
    ('ubiquiti', 'unifi switches', '7.6.11', 'USW-Pro-24', '', ''),
    ('fortinet', 'fortios', '7.4.13', 'FG-60F', '', ''),
    ('cisco', 'asa', '9.16(4)84', 'ASA 5506-X', '', ''),
    ('HPE Aruba', 'AOS-CX', 'ML.10.17.1021', 'CX-6300', '', ''),
    ('MikroTik', 'RouterOS', '7.24.2', 'RB750Gr3', '', ''),
    ('netgate', 'pfSense Community Edition', '2.9.0-RELEASE', '', '', ''),
    ('netgate', 'pfSense Plus', '26.07', '', '', ''),
    ('microsoft', '11923', '20348.200', '', 'x64 LTSC', 'Standard'),
]
CANONICAL = {'Juniper Networks': 'juniper', 'Juniper Networks, Inc.': 'juniper',
             'Palo Alto Networks': 'palo_alto', 'Ubiquiti Inc': 'ubiquiti',
             'HPE Aruba': 'hpe', 'MikroTik': 'mikrotik'}
PORTABLE = ['customer_code', 'customer_cmdb_id', 'source_customer_id', 'customer_name', 'site_name',
            'hostname', 'vendor', 'product', 'version', 'platform', 'edition', 'model', 'external_id',
            'site_code', 'observed_at']


def client(tenant, principal):
    return TestClient(create_app(ApiSettings('development', True, os.environ['BEACON_APP_DATABASE_URL'],
                                              tenant, principal.id)))


def csv_bytes(fields, rows):
    target = io.StringIO(newline='')
    writer = csv.writer(target, lineterminator='\n')
    writer.writerow(fields)
    writer.writerows(rows)
    return target.getvalue().encode()


def inventory_rows(site, profiles=PROFILE):
    return csv_bytes(['site_id', 'hostname', 'vendor', 'product', 'version', 'platform', 'edition',
                      'model', 'external_id'],
                     [[site, f'device-{i}.example.test', vendor, product, version, platform, edition,
                       model, f'EXTERNAL-{i}']
                      for i, (vendor, product, version, model, platform, edition) in enumerate(profiles)])


def seed_archive_advisories(owner):
    with owner.begin() as conn:
        conn.execute(text('UPDATE vendor_product_settings SET products=NULL,generation=0'))
    for i, (vendor, display, product, version) in enumerate([
        ('juniper', 'Juniper Networks', 'Junos OS', '23.4R1'),
        ('palo_alto', 'Palo Alto Networks', 'PAN-OS', '10.1.0'),
        ('ubiquiti', 'Ubiquiti Inc', 'UniFi OS', '5.1.34'),
    ]):
        cve = f'CVE-2026-98999{i}'
        raw = json.dumps({'dataType': 'CVE_RECORD', 'dataVersion': '5.2',
                          'cveMetadata': {'cveId': cve, 'state': 'PUBLISHED',
                                          'datePublished': '2026-12-01T10:00:00Z',
                                          'dateUpdated': '2026-12-28T10:00:00Z'},
                          'containers': {'cna': {'title': 'Synthetic regression', 'affected': [
                              {'vendor': display, 'product': product,
                               'versions': [{'version': version, 'status': 'affected'}]}]}}}).encode()
        if vendor == 'palo_alto':
            data = json.loads(raw)
            data['containers']['cna']['metrics'] = [
                {'cvssV4_0': {'version': '4.0', 'baseScore': score, 'baseSeverity': 'HIGH',
                   'vectorString': f'CVSS:4.0/AV:{access}/AC:L/AT:P/PR:N/UI:N/'
                                   'VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A'},
                 'scenarios': [{'lang': 'en', 'value': scenario}]}
                for score, access, scenario in [
                    (8.5, 'A', 'Restricted jump box'), (8.6, 'N', 'External access')]
            ]
            raw = json.dumps(data).encode()
        assert import_one(owner, parse(raw), raw, {vendor}, 2024) == 1


def test_ordinary_archive_csv_aliases_scope_and_queued_evaluation(tenant_context):  # noqa: F811
    owner, app, own, other, operator, (other_operator, viewer) = tenant_context
    seed_archive_advisories(owner)
    site = create_site(app, operator, own, 'Synthetic archive inventory')
    raw = inventory_rows(site)
    with client(own, operator) as api:
        preview = api.post('/api/assets/import/preview', content=raw).json()
        assert preview['valid_count'] == len(PROFILE) and preview['problems'] == []
        # Ordinary Windows imports do not silently acquire the portable
        # directory route's strict Windows observation semantics.
        assert preview['warnings'] == [{'row': len(PROFILE) + 1, 'code': 'UNSUPPORTED_SOFTWARE_FAMILY'}]
        response = api.post('/api/assets/import/commit', content=raw,
                            headers={'X-Preview-SHA256': preview['sha256']})
        assert response.status_code == 200 and response.json()['imported_count'] == len(PROFILE)
        preview = api.post('/api/assets/import/preview', content=raw).json()
        assert {problem['code'] for problem in preview['problems']} == {'DUPLICATE_EXTERNAL_ID'}
    with client(own, viewer) as api:
        assert api.post('/api/assets/import/preview', content=raw).status_code == 403
    with client(other, other_operator) as api:
        foreign = api.post('/api/assets/import/preview', content=raw).json()
        assert {problem['code'] for problem in foreign['problems']} == {'UNKNOWN_SITE'}
    with owner.begin() as conn:
        stored = {r['hostname']: r for r in conn.execute(
            select(Asset.__table__).where(Asset.tenant_id == own)).mappings()}
    assert len(stored) == len(PROFILE)
    for i, (vendor, product, version, _, _, _) in enumerate(PROFILE):
        row = stored[f'device-{i}.example.test']
        assert (row['vendor'], row['product'], row['version']) == (
            CANONICAL.get(vendor, vendor), product, version)
    assert list_assets(app, other_operator, other) == []
    with owner.begin() as conn:
        queued = conn.execute(text("SELECT count(*) FROM evaluation_jobs "
                                   "WHERE tenant_id=:id AND status='PENDING'"),
                              {'id': own}).scalar_one()
        assert queued >= 3
    for _ in range(queued):
        outcome = process_one(app, operator, own)
        assert outcome is not None and outcome['status'] == 'DONE'
    with owner.begin() as conn:
        findings = conn.execute(text("""
            SELECT a.hostname,f.match_state FROM findings f JOIN assets a ON a.id=f.asset_id
            WHERE f.tenant_id=:id AND f.match_state='AFFECTED'
        """), {'id': own}).all()
        assert {row.hostname for row in findings} == {
            'device-0.example.test', 'device-4.example.test', 'device-8.example.test'}
    # Real catalogue and revision expose the conditional rating irrespective
    # of matched and unknown devices. Customer-specific scores remain absent.
    cve = 'CVE-2026-989991'
    with client(own, operator) as api:
        res = api.get('/api/advisories')
        assert res.status_code == 200
        item = next(i for i in res.json()['items'] if i['advisory_id'] == cve)
        assert item['advisory_severity'] == 'HIGH' and item['advisory_cvss_base_score'] is None
        rating = item['advisory_cvss_rating']
        assert rating['score'] == 8.6 and rating['scope'] == 'scenario' and rating['scenario_count'] == 2
        assert rating['scenarios'] == [{'lang': 'en', 'value': 'External access'}]
        detail = api.get(f'/api/advisories/palo_alto/{cve}/revisions/{item["content_sha256"]}')
        assert detail.status_code == 200
        assert detail.json()['advisory_cvss_rating'] == rating
        assert len(detail.json()['cvelist_cvss_v4']) == 2
        results = api.get(f'/api/findings?vendor=palo_alto&advisory_id={cve}')
        assert results.status_code == 200
        results = results.json()['items']
        assert {'AFFECTED', 'UNKNOWN'} <= {r['match_state'] for r in results}
        assert all(not r['matched_cvss_scores'] for r in results)



def test_archive_cmdb_reconcile_valid_versions_and_stale_preview(tenant_context):  # noqa: F811
    _owner, app, own, _, operator, (_, viewer) = tenant_context
    site = create_site(app, operator, own, 'Synthetic reconcile')
    original = [PROFILE[0], PROFILE[4], PROFILE[8], *PROFILE[16:20]]
    updated = [
        ('Juniper Networks', 'junos os', '25.2R2', 'EX3400', '', ''),
        ('Palo Alto Networks', 'pan-os', '10.2.7-h42', 'PA-220', '', ''),
        ('Ubiquiti Inc', 'unifi os', '5.1.35', 'UDM-Pro', '', ''),
        ('HPE Aruba', 'AOS-CX', 'ML.10.17.1030', 'CX-6300', '', ''),
        ('MikroTik', 'RouterOS', '7.24.3', 'RB750Gr3', '', ''),
        ('netgate', 'pfSense Community Edition', '2.9.2-RELEASE', '', '', ''),
        ('netgate', 'pfSense Plus', '26.07.2', '', '', ''),
        PROFILE[10],
    ]
    with client(own, operator) as api:
        raw = inventory_rows(site, original)
        preview = api.post('/api/assets/import/preview', content=raw).json()
        assert not preview['problems'] and not preview['warnings']
        assert api.post('/api/assets/import/commit', content=raw,
                        headers={'X-Preview-SHA256': preview['sha256']}).status_code == 200
        initial = {row['hostname']: row['id'] for row in list_assets(app, operator, own)}
        raw = inventory_rows(site, updated)
        preview = api.post('/api/assets/import/reconcile/preview', content=raw).json()
        assert not preview['problems'] and not preview['warnings']
        assert (preview['create_count'], preview['update_count']) == (1, 7)
        headers = {'X-Preview-SHA256': preview['sha256'], 'X-Preview-State-SHA256': preview['state_sha256']}
        response = api.post('/api/assets/import/reconcile/commit', content=raw, headers=headers)
        assert response.status_code == 200 and response.json() == {
            'imported_count': 1, 'updated_count': 7, 'unchanged_count': 0}
        retry = api.post('/api/assets/import/reconcile/commit', content=raw, headers=headers)
        assert retry.status_code == 409
        repeated = api.post('/api/assets/import/reconcile/preview', content=raw).json()
        assert repeated['unchanged_count'] == 8
        for i, profile in enumerate(updated[:7]):
            row = get_asset(app, operator, own, initial[f'device-{i}.example.test'])
            assert row['version'] == profile[2]
    with client(own, viewer) as api:
        assert api.post('/api/assets/import/reconcile/preview', content=raw).status_code == 403


def test_portable_archive_directory_export_reimport(tenant_context):  # noqa: F811
    owner, app, own, _, operator, (_, viewer) = tenant_context
    site = create_site(app, operator, own, 'Synthetic Å, Lab', site_code='LAB')
    with owner.begin() as conn:
        conn.execute(insert(MspGrant).values(principal_id=operator.id, role='admin'))
    raw = inventory_rows(site)
    with client(own, operator) as api:
        preview = api.post('/api/assets/import/preview', content=raw).json()
        assert api.post('/api/assets/import/commit', content=raw,
                        headers={'X-Preview-SHA256': preview['sha256']}).status_code == 200
        with owner.begin() as conn:
            items = [dict(row) for row in conn.execute(select(Asset.__table__)).mappings()]
        # Use the actual frontend portable export helper where Node is present
        # (the backend's Docker-only test environment can replay its fixed CSV contract).
        for row in items:
            for k in ('id', 'tenant_id', 'site_id'):
                row[k] = str(row[k])
            row['last_verified_at'] = row['last_verified_at'].isoformat()
        scope = {'id': str(own), 'customer': 'Synthetic Customer A',
                 'locations': [{'site_id': str(site), 'site': 'Synthetic Å, Lab', 'site_code': 'LAB'}]}
        if shutil.which('node'):
            script = """
                import {inventoryImportExport} from './web/inventory-import-export.mjs';
                let chunks='';for await(const chunk of process.stdin)chunks+=chunk;
                const {items,scope}=JSON.parse(chunks);
                console.log(JSON.stringify(inventoryImportExport(items,
                    new Map(items.map(a=>[a.id,a])),new Map([[scope.id,scope]]))));
            """
            result = subprocess.run(['node', '--input-type=module', '-e', script],
                                    cwd=ROOT, input=json.dumps({'items': items, 'scope': scope}, default=str),
                                    text=True, capture_output=True, check=True, timeout=30)
            plan = json.loads(result.stdout)
            assert plan['problem'] is None
            exported = plan['rows']
        else:
            exported = [{**{key: a.get(key) or '' for key in PORTABLE}, 'source_customer_id': str(own),
                         'customer_name': scope['customer'], 'site_name': scope['locations'][0]['site'],
                         'site_code': 'LAB', 'observed_at': a['last_verified_at']} for a in items]
        portable_csv = csv_bytes(PORTABLE, [[row[key] for key in PORTABLE] for row in exported]).decode()
        with owner.begin() as conn:
            conn.execute(text('TRUNCATE assets CASCADE'))
        response = api.post('/api/assets/import/directory/preview', json={'csv': portable_csv})
        assert response.status_code == 200, response.text
        plan = response.json()
        assert [row['issue'] for row in plan['rows']] == [None] * len(PROFILE)
        committed = api.post('/api/assets/import/directory/commit', json={
            'csv': portable_csv, 'sha256': plan['sha256'],
            'approved_customers': [row['key'] for row in plan['customer_proposals']],
            'approved_sites': [row['key'] for row in plan['site_proposals']],
        })
        assert committed.status_code == 200, committed.text
        assert committed.json()['imported_count'] == len(PROFILE)
        repeat = api.post('/api/assets/import/directory/preview', json={'csv': portable_csv}).json()
        assert {row['issue'] for row in repeat['rows']} == {'DEVICE_ALREADY_EXISTS'}
    with client(own, viewer) as api:
        assert api.post('/api/assets/import/directory/preview', json={'csv': portable_csv}).status_code == 403
    with owner.begin() as conn:
        restored = {row.hostname: row for row in conn.execute(select(Asset.__table__))}
    for old in items:
        current = restored[old['hostname']]
        assert (current.vendor, current.version, current.model, current.external_id, current.platform,
                current.edition, current.last_verified_at.isoformat()) == (
            old['vendor'], old['version'], old['model'], old['external_id'], old['platform'], old['edition'],
            old['last_verified_at'])
