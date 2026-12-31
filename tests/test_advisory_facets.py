from beacon.api import _advisory_product_facets


def test_known_product_facets_use_reviewed_identities_and_keep_source_labels():
    names = ["Cisco IOS XE", "Cisco IOS XE Software", "Unrecognized, exact product"]
    facets = _advisory_product_facets("cisco", names)
    assert facets[0] == {"name": names[0], "key": "canonical:ios_xe", "label": "Cisco IOS XE"}
    # The canonical mapping, not fuzzy substring matching, determines grouping.
    assert facets[-1] == {"name": names[-1], "key": "source:" + names[-1], "label": names[-1]}
    assert _advisory_product_facets("fortinet", ["Unrecognized, exact product"])[0] == facets[-1]
