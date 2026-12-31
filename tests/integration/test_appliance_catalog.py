"""Synthetic device API and real PostgreSQL reconciliation against exact catalog metadata."""

import json
import os
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from test_tenant_isolation import CSAF_RAW, CSAF_URL, tenant_context  # noqa: F401

from beacon.api import ApiSettings, create_app
from beacon.findings import list_findings
from beacon.importer import import_csaf
from beacon.inventory import create_site
from beacon.jobs import process_one, reconcile_tenant
from beacon.product_releases import publish
from beacon.production_guard import verify_production_database

pytestmark = pytest.mark.integration


def test_exact_fortimail_picker_observation_reconciles_when_catalog_arrives(
    tenant_context, tmp_path, monkeypatch,  # noqa: F811
):
    owner, app, tenant, _, operator, _ = tenant_context
    verify_production_database(app)
    monkeypatch.setenv('BEACON_RUNTIME_FORTIOS_SYNC_DIR', str(tmp_path))
    with owner.begin() as conn:
        conn.execute(text("UPDATE native_vendor_modules SET enabled=true WHERE vendor='fortinet'"))
        conn.execute(text("UPDATE vendor_product_settings SET products=NULL,excluded_products=NULL "
                          "WHERE vendor='fortinet'"))
    source = json.loads(CSAF_RAW)
    source['document']['title'] = 'Synthetic FortiMail appliance advisory'
    entry = source['vulnerabilities'][0]
    entry['notes'] = [{'category': 'summary', 'text': 'Synthetic software status.'}]
    entry['product_status'] = {'known_affected': ['FortiMail >=7.6.0|<=7.6.3'],
                               'known_not_affected': ['FortiMail-7.6.4']}
    entry['remediations'] = [{'category': 'vendor_fix', 'product_ids': ['FortiMail'],
                              'details': 'FortiMail 7.6: Upgrade to 7.6.4 or above'}]
    source['vulnerabilities'] = [entry]
    import_csaf(owner, json.dumps(source).encode(), CSAF_URL)
    site = create_site(app, operator, tenant, 'Synthetic Mail lab')
    settings = ApiSettings('development', True, os.environ['BEACON_APP_DATABASE_URL'], tenant, operator.id)
    observations = [('old', 'FML-200F', 'v7.6.3-build792'), ('fixed', 'FML-900G', 'v7.6.4-build818'),
                    ('unknown', 'FML-900G', 'v7.6.3-build792'), ('raw', 'FML-200F', '7.6.3')]
    ids = {}
    with TestClient(create_app(settings)) as client:
        for name, model, version in observations:
            created = client.post('/api/assets', json={
                'site_id': str(site), 'hostname': name + '.example.test', 'vendor': 'fortinet',
                'product': 'fortimail', 'model': model, 'version': version,
            })
            assert created.status_code == 201
            ids[name] = UUID(created.json()['id'])
        recorded = {row['id']: row['version'] for row in client.get('/api/assets').json()['items']}
        assert recorded == {str(ids[name]): version for name, _, version in observations}
        assert client.get('/api/product-releases').json()['items'] == []
        while process_one(app, operator, tenant):
            pass
        before = {row['asset_id']: row for row in list_findings(app, operator, tenant)}
        assert before[ids['raw']]['match_state'] == 'AFFECTED'
        assert all(before[ids[name]]['match_state'] == 'UNKNOWN' for name in ('old', 'fixed', 'unknown'))
        directory = tmp_path / 'fortimail'
        directory.mkdir()
        rows = []
        for version, build, models in [('7.6.3', '792', ['FML-200F']), ('7.6.4', '818', ['FML-900G'])]:
            url = (f'https://docs.fortinet.com/document/fortimail/{version}/release-notes/'
                   '791340/introduction-and-supported-models')
            rows.append({'version': version, 'build': build, 'models': models, 'kind': 'standard',
                         'source': url, 'compatibility_source': url})
        publish(directory, rows)
        reported = client.get('/api/product-releases').json()['items']
        assert {item['product'] for item in reported} == {'FortiMail'}
        assert {item['version'] for item in reported} == {'7.6.3', '7.6.4'}
        stale = {row['asset_id']: row['evaluation_stale'] for row in list_findings(app, operator, tenant)}
        assert stale == {ids[name]: name in ('old', 'fixed') for name, _, _ in observations}
        assert reconcile_tenant(app, operator, tenant) == 2
        for _ in range(2):
            result = process_one(app, operator, tenant)
            assert result and result['status'] == 'DONE'
        after = {row['asset_id']: row for row in list_findings(app, operator, tenant)}
        assert after[ids['old']]['match_state'] == 'AFFECTED'
        assert after[ids['fixed']]['match_state'] == 'NOT_AFFECTED'
        assert after[ids['unknown']]['match_state'] == 'UNKNOWN'
        assert not any(row['evaluation_stale'] for row in after.values())
        # An offline switch keeps the verified data visible and only blocks requests.
        monkeypatch.setenv('BEACON_VENDOR_MODULES_NATIVE_AVAILABLE', '0')
        snapshot = (directory / 'releases.json').read_bytes()
        assert client.get('/api/product-releases').json()['items'] == reported
        sync = client.get('/api/product-releases/fortimail/sync').json()
        assert sync['phase'] == 'unavailable' and not sync['can_request_refresh']
        assert reconcile_tenant(app, operator, tenant) == 0
        assert (directory / 'releases.json').read_bytes() == snapshot
        recorded_after = {row['id']: row['version'] for row in client.get('/api/assets').json()['items']}
        assert recorded_after == recorded
