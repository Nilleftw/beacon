"""Offline checks for official historical download identities."""

import pytest

from fortiwatch.fortinet_history import published_csaf_link

AID = "FG-IR-24-535"
CSAF = "https://filestore.fortinet.com/fortiguard/psirt/csaf_synthetic_fg-ir-24-535.json"


def test_published_link_deduplicates_responsive_markup():
    html = f'<a href="/psirt/csaf/{AID}?csaf_url={CSAF}">CSAF</a>'.encode()
    assert published_csaf_link(html * 2, AID) == CSAF
    assert published_csaf_link(b'<a href="/psirt/cvrf/FG-IR-24-535">CVRF</a>', AID) is None


@pytest.mark.parametrize(("path", "url"), [
    ("FG-IR-24-534", CSAF),
    (AID, CSAF.replace("24-535", "24-534")),
    (AID, CSAF.replace("filestore.fortinet.com", "example.test")),
    (AID, CSAF + "&amp;csaf_url=" + CSAF),
])
def test_published_link_rejects_wrong_or_ambiguous_identity(path, url):
    html = f'<a href="/psirt/csaf/{path}?csaf_url={url}">CSAF</a>'.encode()
    with pytest.raises(ValueError):
        published_csaf_link(html, AID)
