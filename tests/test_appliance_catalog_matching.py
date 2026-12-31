"""Exact appliance release recognition, not advisory or upgrade inference."""

import json
from pathlib import Path
from uuid import UUID

import pytest
import yaml

from beacon.csv_import import assessment_warnings
from beacon.findings import _fingerprint
from beacon.inventory import AssetInput
from beacon.matching import AssetSoftware, evaluate_csaf, parse_installed_version
from beacon.product_releases import publish, verified_appliance_build

SOURCE = 'https://docs.fortinet.com/document/'
URL = ('https://filestore.fortinet.com/fortiguard/psirt/'
       'csaf_improper-certificate-validation-in-radius-protocol_fg-ir-26-247.json')
RAW = (Path(__file__).parent / 'fixtures/live-csaf/fg-ir-26-247.csaf.json').read_bytes()

CASES = [
    ('fortimail', 'FortiMail', '7.6.3', '792', '7.6.4', '818', 'FML-200F', '900G'),
    ('fortiproxy', 'FortiProxy', '7.6.4', '1593', '7.6.7', '1663', 'FPX-400G', '4000Z'),
    ('fortiweb', 'FortiWeb', '8.0.5', '0110', '8.0.8', '0140', 'FWB-400F', '400D'),
    # Synthetic previous release rows; exact real current release/model used for the fixed row.
    ('fortiadc', 'FortiADC', '8.0.3', '0101', '8.0.4', '0136', 'FAD-100F', '60F'),
    ('fortipam', 'FortiPAM', '7.0.0', '0001', '7.0.1', '0034', 'FPA-400G', '100G'),
    ('fortideceptor', 'FortiDeceptor', '6.3.0', '0001', '6.3.1', '0516', 'FDR-100G', 'FDC-500G'),
]


def row(product, version, build, model):
    note = SOURCE + f'{product}/{version}/release-notes'
    model_source = {
        'fortimail': '/791340/introduction-and-supported-models',
        'fortiproxy': '/587449/product-integration-and-support',
        'fortiweb': '/756870/product-integration-and-support',
        'fortiadc': '/583910/hardware-vm-cloud-platform-and-browser-support',
        'fortipam': '/572890/hardware-support',
        'fortideceptor': '/135225/compatibility-and-support',
    }[product]
    return {'version': version, 'build': build, 'models': [model], 'kind': 'standard',
            'source': note + (model_source if product != 'fortiweb' else '/950216/introduction'),
            'compatibility_source': note + model_source}


def advisory(label, affected, fixed, *, qualified=False):
    doc = json.loads(RAW)
    doc['document']['title'] = 'Synthetic appliance status'
    entry = doc['vulnerabilities'][0]
    branch = '.'.join(affected.split('.')[:2])
    entry['product_status'] = {'known_affected': [f'{label} >={branch}.0|<={affected}'],
                               'known_not_affected': [f'{label}-{fixed}']}
    entry['notes'] = [{'category': 'summary', 'text': 'Synthetic software status.'}]
    entry['remediations'] = [{'category': 'vendor_fix', 'product_ids': [label],
                              'details': f'{label} {branch}: Upgrade to {fixed}'
                              + (' build 9999' if qualified else ' or above')}]
    doc['vulnerabilities'] = [entry]
    return json.dumps(doc).encode()


@pytest.mark.parametrize('product,label,old,old_build,fixed,fixed_build,model,wrong_model', CASES)
def test_verified_appliance_builds_use_exact_catalog_and_trigger_fingerprint_change(
    product, label, old, old_build, fixed, fixed_build, model, wrong_model, tmp_path, monkeypatch,
):
    monkeypatch.setenv('BEACON_RUNTIME_FORTIOS_SYNC_DIR', str(tmp_path))
    directory = tmp_path / product
    directory.mkdir()
    raw_old, raw_fixed = f'v{old}-build{old_build}', f'v{fixed}-build{fixed_build}'
    observed = dict(vendor='fortinet', product=product, version=raw_old, model=model,
                    platform=None, edition=None)
    unrelated = dict(observed, product='fortimanager')
    unknown = dict(observed, model=wrong_model)
    fingerprints = [_fingerprint(asset) for asset in (observed, unrelated, unknown)]
    payload = advisory(label, old, fixed)
    assert evaluate_csaf(payload, URL, AssetSoftware(product, raw_old, model=model)).state == 'UNKNOWN'
    assert evaluate_csaf(payload, URL, AssetSoftware(product, raw_fixed, model=model)).state == 'UNKNOWN'
    rows = [row(product, old, old_build, model), row(product, fixed, fixed_build, model)]
    publish(directory, rows)
    assert verified_appliance_build(product, raw_old, model) == (old, old_build, model)
    alias = label + ' ' + model.split('-', 1)[1]
    if product == 'fortideceptor':
        with pytest.raises(ValueError):
            parse_installed_version(label, raw_old, alias)
    else:
        assert parse_installed_version(label, raw_old, alias).patch == int(old.split('.')[-1])
    dotted = f'{fixed}.{fixed_build}'
    assert parse_installed_version(product, dotted, model).patch == int(fixed.split('.')[-1])
    assert _fingerprint(observed) != fingerprints[0]
    assert _fingerprint(unrelated) == fingerprints[1]
    assert _fingerprint(unknown) == fingerprints[2]
    assert evaluate_csaf(payload, URL, AssetSoftware(product, raw_old, model=model)).state == 'AFFECTED'
    assert evaluate_csaf(payload, URL, AssetSoftware(product, raw_fixed, model=model)).state == 'NOT_AFFECTED'
    assert evaluate_csaf(advisory(label, old, fixed, qualified=True), URL,
                         AssetSoftware(product, raw_fixed, model=model)).state == 'UNKNOWN'
    # No model, wrong product, leading-zero aliases, build/special suffix guesses or
    # unrelated rows can authorize a build. Raw observation remains inventory data.
    for key, raw, sku in ((product, raw_old, None), (product, raw_old, wrong_model),
                          (product + '_cloud', raw_old, model), ('fortimanager', raw_old, model),
                          (product, raw_old + '-special', model),
                          (product, raw_old.replace('-build', 'M-build'), model),
                          (product, f'v{old}-build0{old_build}', model)):
        with pytest.raises(ValueError):
            parse_installed_version(key, raw, sku)
    assert not assessment_warnings([(2, AssetInput(UUID(int=0), 'lab.example.test', 'fortinet',
                                                   product, raw_old, model=model))])
    # An unrelated catalog update must not make existing assessments stale.
    recognized = _fingerprint(observed)
    publish(directory, [*rows, row(product, fixed, '9999', wrong_model)])
    assert _fingerprint(observed) == recognized
    # Identical local row with an untrusted source or missing provenance fails closed.
    for broken in ({**rows[0], 'source': 'https://unrelated.invalid/release'},
                   {**rows[0], 'compatibility_source': 'https://unrelated.invalid/release'}):
        publish(directory, [broken, rows[1]])
        assert _fingerprint(observed) == fingerprints[0]
        assert evaluate_csaf(payload, URL, AssetSoftware(product, raw_old, model=model)).state == 'UNKNOWN'
    publish(directory, [rows[0], rows[0], rows[1]])
    assert verified_appliance_build(product, raw_old, model) is None


@pytest.mark.parametrize('base,override', [
    ('compose.yaml', 'compose.offline.yaml'),
    ('deploy/compose/compose.yaml', 'deploy/compose/compose.offline.yaml'),
])
def test_catalog_assessment_access_read_only_and_offline_source_gate(base, override):
    services = yaml.safe_load(Path(base).read_text())['services']
    offline = yaml.safe_load(Path(override).read_text())['services']
    path = '/var/lib/beacon/fortios-sync'
    assert services['evaluator']['networks'] == ['database']
    assert services['evaluator']['environment']['BEACON_RUNTIME_FORTIOS_SYNC_DIR'] == path
    assert f'fortios_sync:{path}:ro' in services['evaluator']['volumes']
    assert services['web']['environment']['BEACON_RUNTIME_FORTIOS_SYNC_DIR'] == path
    assert 'BEACON_RUNTIME_FORTIOS_SYNC_DIR' not in offline['web']['environment']
    assert 'BEACON_RUNTIME_FORTIOS_SYNC_DIR' not in offline['evaluator']['environment']
    assert offline['web']['environment']['BEACON_VENDOR_MODULES_NATIVE_AVAILABLE'] == '0'
    assert offline['evaluator']['environment']['BEACON_VENDOR_MODULES_NATIVE_AVAILABLE'] == '0'
    assert offline['fortios-catalog']['profiles'] == ['enable-public-advisories']
    assert offline['fortios-catalog']['environment']['BEACON_VENDOR_MODULES_NATIVE_AVAILABLE'] == '0'
