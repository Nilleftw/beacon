from fortiwatch.source_descriptions import advisory_facts


def test_advisory_facts_use_only_structured_data_and_distinguish_planned_fix():
    result = advisory_facts([{
        "notes": [
            {"title": "Summary", "text": "The management interface is affected."},
            {"title": "Component", "text": "Management GUI"},
        ],
        "scores": [{"cvss_v3": {"vectorString": "CVSS:3.1/AV:N/PR:N/UI:R"}}],
        "threats": [{"category": "impact", "details": "Denial of service"}],
        "remediations": [
            {"category": "vendor_fix", "details": "FortiOS 7.4: Upgrade to upcoming 7.4.10 or above"},
            {"category": "vendor_fix", "details": "FortiOS 7.6: Upgrade to 7.6.5 or above"},
        ],
    }])
    assert result == {
        "components": ["Management GUI"],
        "conditions": ["Network access / No privileges required / User interaction required"],
        "impacts": ["Denial of service"],
        "guidance": "Fixed and planned releases listed",
    }


def test_advisory_facts_do_not_infer_fixes_from_summary_or_unrecognized_prose():
    assert advisory_facts([{
        "notes": [{"title": "Summary", "text": "Upgrade to 7.6.5 or above"}],
        "scores": [{"cvss_v3": {"vectorString": "invalid/AV:N/PR:N"}}],
        "remediations": [{"category": "vendor_fix", "details": "Check the source"}],
    }]) == {"components": [], "conditions": [], "impacts": [], "guidance": None}
