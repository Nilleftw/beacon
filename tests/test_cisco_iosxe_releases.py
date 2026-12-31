"""Synthetic, source-shaped Cisco catalog tests; no redistributed vendor documents."""

import hashlib
import json
from html import escape

import httpx
import pytest

from beacon import cisco_iosxe_releases as iosxe
from beacon.product_releases import refresh


def table(headers, rows):
    return '<table><tr>' + ''.join('<th>'+escape(h)+'</th>' for h in headers) + '</tr>' + ''.join(
        '<tr>'+''.join('<td>'+escape(cell)+'</td>' for cell in row)+'</tr>' for row in rows) + '</table>'


def switch(platform, branch, *, conflict=False, omit_image=False, floor_qualified=False):
    a, e = f'C{platform}-24P-A', f'C{platform}-24P-E'
    release = branch+'.1'
    models = [(a, 'Network Advantage', 'Synthetic hardware', 'Cisco IOS XE Gibraltar 16.10.1'),
              (e, 'Network Essentials', 'Synthetic hardware', 'Cisco IOS XE Gibraltar 16.10.1')]
    models += [(a, 'Network Advantage', 'Other hardware' if conflict else 'Synthetic hardware',
                'Cisco IOS XE Gibraltar 16.10.1')]
    models += [(f'C{platform}-NEW-A', 'Network Advantage', 'New synthetic hardware',
                'Cisco IOS XE 17.18.2 or later' if floor_qualified else 'Cisco IOS XE 17.18.2')]
    def model_table(items):
        return table(['Switch Model', 'Default License Level1', 'Description', 'Introductory Release'], items)
    pages = model_table(models)
    if platform == '9300':
        pages += ''.join(model_table([(f'C9300{suffix}-24T-A', 'Network Advantage', 'Synthetic hardware',
                                       'Cisco IOS XE 17.9.1')]) for suffix in ('L', 'LM', 'X'))
    return (pages + table(['Date', 'Release', 'Sections Updated'], [('Date', release, 'Release')]) +
            table(['Release', 'Image Type', 'File Name'], [] if omit_image else [
                ('Cisco IOS XE '+release, 'CAT9K_LITE_IOSXE' if platform == '9200' else 'CAT9K_IOSXE',
                 'Filename deliberately not used')])).encode()



def switch9500(*, branch="17.15", bad=None):
    """Factual table shape, synthetic versions and hardware labels."""
    def model_header(level):
        return ["Switch Model", "Default License Level" + str(level), "Description", "Introductory Release"]

    def group(label):
        return '<tr><td colspan="4">' + label + '</td></tr>'

    pair = [
        ("C9500-24Q-A", "Network Advantage", "Synthetic hardware", "Cisco IOS XE Everest 16.6.1"),
        ("C9500-24Q-E", "Network Essentials", "Synthetic hardware", "Cisco IOS XE Everest 16.6.1"),
    ]
    bundled = [("C9500-24Q-2Q-A", "Network Advantage", "Synthetic bundle", "Cisco IOS XE Everest 16.6.1")]
    base = table(model_header(1), pair).replace("</tr>", "</tr>" + group("Base PIDs"), 1)
    more = table(model_header(1), bundled).split("</tr>", 1)[1]
    base = base.replace("</table>", group("Bundled PIDs") + more)
    high = table(model_header(2), [("C9500-48Y4C-A", "Network Advantage", "Synthetic hardware",
                                 "Cisco IOS XE 17.15.2")])
    x = table(model_header(3), [("C9500X-28C8D-A", "Network Advantage", "Synthetic hardware",
                              "Cisco IOS XE Cupertino 17.7.1")])
    history = table(["Date", "Release", "Sections Updated"], [
        ("Date", "17.15.1", "Release"), ("Date", "17.15.2", "Release")])
    images = table(["Release", "Image Type", "File Name"], [
        ("Cisco IOS XE 17.15.1", "CAT9K_IOSXE", "Unused filename"),
        ("Cisco IOS XE 17.15.2", "CAT9K_IOSXE", "Unused filename")])
    result = base + high + x + history + images
    if bad == "missing_boundary":
        result = result.replace(group("Bundled PIDs"), "")
    elif bad == "duplicate_bundle":
        result = result.replace("C9500-24Q-2Q-A", "C9500-24Q-A")
    elif bad == "wrong_scope":
        result = result.replace("C9500X-28C8D-A", "C9500-28C8D-A")
    elif bad == "empty":
        result = result.replace(x, table(model_header(3), []))
    elif bad == "qualified":
        result = result.replace("Cisco IOS XE Cupertino 17.7.1", "Cisco IOS XE 17.7.1 or later")
    elif bad == "wrong_order":
        result = result.replace("Default License Level3", "Default License Level2")
    elif bad == "conflict":
        result = result.replace("C9500-48Y4C-A", "C9500-24Q-A")
    return result.replace("17.15.", branch + ".").encode()


def matrix():
    return table(['Cisco Wireless Controller Platform', 'First Support'], [
        (label, 'IOS XE 17.18.2' if 'CW9800L' in label else 'IOS XE 16.10.1')
        for label in iosxe.WLC_NAMES]).encode()


def controller(release):
    return ('<h1>Release Notes for Cisco Catalyst 9800 Series Wireless Controller, Cisco IOS XE Release '
            +release+
            '</h1>'+table(['Controller Model', 'Description'], [('C9800-40-K9', 'Synthetic hardware'),
                                                               ('CW9800L', 'Synthetic hardware')])+
            table(['Modification Date', 'Modification Details'], [('Date','Cisco IOS XE 17.15.7 release'),
                                                                 ('Date','Documentation only')])).encode()


def documents():
    docs = {url: switch9500(branch=branch) if platform == "9500" else switch(platform, branch)
            for (platform, branch), url in iosxe.SWITCH_SOURCES.items()}
    docs[iosxe.WLC_MATRIX] = matrix()
    urls = {v: iosxe.WLC_PATH+('17-15/release-notes/rn-17-15-9800.html' if v=='17.15.x' else
            '17-18/release-notes/rn-17-18'+('' if v.endswith('.1') else '-2')+'-9800.html')
            for v in ('17.15.x', '17.18.1', '17.18.2')}
    docs[iosxe.WLC_INDEX] = ''.join(f'<a href="{u}">Release</a>' for u in urls.values()).encode()
    docs.update({u: controller(v) for v, u in urls.items()})
    return docs


def test_exact_release_model_and_versions():
    docs = documents()
    rows = iosxe.discover_from_documents(docs.__getitem__)
    assert len(rows) == 11
    lookup = {(r['platform'],r['version']):r for r in rows}
    r = lookup['Catalyst 9200', '17.15.1']
    assert r['models'] == ['C9200-24P', 'C9200-24P-A', 'C9200-24P-E']
    assert r['build'] == '' and r['source_sha256'] == hashlib.sha256(docs[r['source']]).hexdigest()
    assert lookup['Catalyst 9800', '17.18.1']['models'] == ['C9800-40-K9']
    assert lookup['Catalyst 9800', '17.18.2']['models'] == ['C9800-40-K9','CW9800L']
    assert lookup['Catalyst 9800','17.18.2']['compatibility_sha256'] == hashlib.sha256(matrix()).hexdigest()


@pytest.mark.parametrize('bad', ['conflict', 'omit_image', 'floor_qualified'])
def test_malformed_source_fails_closed(bad):
    docs = documents()
    docs[iosxe.SWITCH_SOURCES['9200','17.15']] = switch('9200','17.15',**{bad:True})
    with pytest.raises(ValueError):
        iosxe.discover_from_documents(docs.__getitem__)


def test_only_reviewed_controller_index_links():
    docs = documents()
    docs[iosxe.WLC_INDEX] += (b'<a href="https://example.invalid/c/en/us/td/docs/wireless/controller/9800/'
                             b'17-18/release-notes/rn-17-18-9-9800.html">Untrusted</a>')
    assert len(iosxe.discover_from_documents(docs.__getitem__)) == 11
    docs[iosxe.WLC_INDEX] = b'<a href="https://example.invalid">Nothing verified</a>'
    with pytest.raises(ValueError):
        iosxe.discover_from_documents(docs.__getitem__)


def test_refresh_retains_snapshot_if_source_invalid_or_old_pair_disappears(tmp_path):
    docs = documents()
    def response(req):
        return httpx.Response(200,headers={'content-type':'text/html'},content=docs[str(req.url)])
    transport=httpx.MockTransport(response)
    refresh('cisco-iosxe',tmp_path,transport)
    target=tmp_path/'releases.json'
    original=target.read_bytes()
    assert len(json.loads(original)['items']) == 11
    url=iosxe.SWITCH_SOURCES['9200','17.15']
    docs[url]=switch('9200','17.15',conflict=True)
    with pytest.raises(ValueError):
        refresh('cisco-iosxe',tmp_path,transport)
    assert target.read_bytes() == original
    docs[url]=switch('9200','17.15').replace(b'C9200-24P-E',b'C9200-24Q-E')
    with pytest.raises(ValueError):
        refresh('cisco-iosxe',tmp_path,transport)
    assert target.read_bytes() == original
    with pytest.raises(ValueError):
        refresh('cisco-iosxe',tmp_path,httpx.MockTransport(lambda req:httpx.Response(302,headers={
            'location':'https://example.invalid/'})))
    assert target.read_bytes() == original


@pytest.mark.parametrize('raw',['17.15.4d','17.18.6','16.10.1','17.15.04D'])
def test_version_parser(raw):
    assert iosxe.version(raw) in {'17.15.4d','17.18.6','16.10.1'}


@pytest.mark.parametrize('raw',['cat9k.17.15.04.SPA.bin','17.15.4.1','17.15.4 SMU','17.15','17.15.4d2'])
def test_unsupported_version(raw):
    with pytest.raises(ValueError):
        iosxe.version(raw)


def test_9500_exact_base_pids_and_floor_only():
    urls = iosxe.SWITCH_SOURCES
    assert ("9500", "17.18") in urls and ("9500", "17.12") not in urls
    source = urls["9500", "17.15"]
    raw = switch9500()
    rows = iosxe.switch_releases(iosxe.Document(raw), "9500", "17.15", source)
    assert rows[0]["models"] == ["C9500-24Q", "C9500-24Q-A", "C9500-24Q-E", "C9500X-28C8D-A"]
    assert rows[1]["models"] == ["C9500-24Q", "C9500-24Q-A", "C9500-24Q-E",
                                 "C9500-48Y4C-A", "C9500X-28C8D-A"]
    assert {row["platform"] for row in rows} == {"Catalyst 9500"}
    assert all(row["source"] == source and row["source_sha256"] == hashlib.sha256(raw).hexdigest()
               for row in rows)
    # Bundled ordering identity must not be presented as an inventory model.
    assert not any("-2Q-" in pid for row in rows for pid in row["models"])


@pytest.mark.parametrize("bad", ["missing_boundary", "duplicate_bundle", "wrong_scope", "empty",
                                 "qualified", "wrong_order", "conflict"])
def test_9500_unreviewed_or_incomplete_evidence_rejected(bad):
    source = iosxe.SWITCH_SOURCES["9500", "17.15"]
    with pytest.raises(ValueError):
        iosxe.switch_releases(iosxe.Document(switch9500(bad=bad)), "9500", "17.15", source)

def test_9500_1718_exact_source_and_fail_closed():
    url = iosxe.SWITCH_SOURCES["9500", "17.18"]
    assert url.endswith("/17-18/release_notes/ol-17-18-9500.html")
    raw = switch9500(branch="17.18")
    rows = iosxe.switch_releases(iosxe.Document(raw), "9500", "17.18", url)
    assert [row["version"] for row in rows] == ["17.18.1", "17.18.2"]
    assert "C9500-48Y4C-A" not in rows[0]["models"]
    assert "C9500-48Y4C-A" in rows[1]["models"]
    assert all("C9500-24Q-2Q-A" not in row["models"] for row in rows)
    assert all(row["source"] == url for row in rows)
    with pytest.raises(ValueError):
        iosxe.switch_releases(iosxe.Document(switch9500()), "9500", "17.18", url)
