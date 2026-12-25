"""Explicit Fortinet lifecycle evidence; never infer a firmware ceiling from release notes."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from fortiwatch.cisco_lifecycle import Lifecycle
from fortiwatch.fortinet_feed import HARDWARE_SOURCE, SOFTWARE_SOURCE, reference
from fortiwatch.fortinet_feed import parse_lifecycle as parse_lifecycle
from fortiwatch.software_identity import inventory_product, inventory_vendor

RELEASE_NOTES = (
    "https://docs.fortinet.com/document/fortigate/8.0.1/fortios-release-notes/"
    "760203/introduction-and-supported-models"
)
# Exact FortiGate hardware IDs listed as supported on FortiOS 8.0.1 build 0245.
# This is positive compatibility evidence only, not the last release a device can run.
_VERIFIED_MODELS = frozenset({"200E", "401F", "40F", "50G", "60F", "70G", "90G", "91G"})


def fortios_lifecycle(
    vendor: str,
    family: str,
    model: str,
    lookup_after: datetime | None = None,
    *,
    now: datetime | None = None,
    installed: str | None = None,
) -> Lifecycle | None:
    if inventory_vendor(vendor) != "fortinet":
        return None
    family_name = family.strip().casefold()
    family_name = "fortiswitch" if family_name == "fortiswitchos" else family_name
    is_gate = family_name == "fortigate" or inventory_product("fortinet", family) == "fortios"
    model_name = model.strip().upper()
    if is_gate and model_name == "FORTIGATE VIRTUAL DOMAIN":
        return {"state": "not_applicable"}
    now = now or datetime.now(UTC)
    if lookup_after is not None and lookup_after > now:
        return {"state": "pending", "lookup_after": lookup_after.isoformat()}
    # Do not strip arbitrary suffixes, match near-names, or collapse VM types to hardware.
    out: Lifecycle = {"state": "unverified"}
    snapshot = reference()
    hardware = snapshot["hardware"]
    model_tag = re.sub(r"\s+", "-", model_name)
    family_id = "FORTIGATE" if is_gate else family_name.upper()
    prefixes = {
        "FORTIGATE": ("FORTIGATE", "FG"),
        "FORTIAP": ("FORTIAP", "FAP"),
        "FORTISWITCH": ("FORTISWITCH", "FS"),
        "FORTIMANAGER": ("FORTIMANAGER",),
        "FORTIANALYZER": ("FORTIANALYZER",),
    }
    prefix, _, suffix = re.sub(r"^([A-Z]+)\s+", r"\1-", model_name).partition("-")
    hardware_key = ""
    if prefix in prefixes.get(family_id, ()) and re.fullmatch(r"[A-Z0-9-]+", suffix):
        hardware_key = suffix if is_gate else family_id + ":" + suffix
    sku = hardware_key if is_gate else ""
    if family_name == "fortiap" and model_tag in {"FORTIAP-231F", "FAP-231F"}:
        out.update(
            Lifecycle(
                verified_product="FortiAP",
                verified_release="7.6.2",
                verified_release_source="https://docs.fortinet.com/document/fortiap/7.6.2/fortiap-release-notes/720334/introduction",
            )
        )
    elif family_name == "fortiswitch" and model_tag in {"FORTISWITCH-248E-FPOE", "FS-248E-FPOE"}:
        out.update(
            Lifecycle(
                verified_product="FortiSwitchOS",
                verified_release="7.6.5",
                verified_release_source="https://docs.fortinet.com/document/fortiswitch/7.6.5/fortiswitchos-release-notes/784383/introduction",
            )
        )
    elif (is_gate and model_tag in {"FORTIGATE-VM", "FGTVM"}) or (
        family_name in {"fortianalyzer", "fortimanager"}
        and model_tag in {"FORTIANALYZER-VM64", "FORTIMANAGER-VM64"}
    ):
        out["state"] = "sku_needed"
    if row := hardware.get(hardware_key):
        end = row["end_of_support"]
        out.update(
            Lifecycle(
                state="end_of_support" if end < now.date().isoformat() else "announced",
                end_of_support=end,
                support_source=HARDWARE_SOURCE,
            )
        )
        if last := row.get("last_release"):
            # Preserve the explicit model-specific version verbatim as evidence.
            # Do not set Cisco's last_train: it has different matching semantics.
            out.update(Lifecycle(vendor_final_release=last, vendor_final_release_source=HARDWARE_SOURCE))
    if sku in _VERIFIED_MODELS:
        out.update(Lifecycle(verified_release="8.0.1", verified_release_source=RELEASE_NOTES))
    software_name = "FortiOS" if is_gate else {
        "fortiswitch": "FortiSwitchOS", "fortiap": "FortiAP", "fortimanager": "FortiManager",
        "fortianalyzer": "FortiAnalyzer", "forticlient ems": "FortiClient EMS",
    }.get(family_name)
    if software_name and installed and (v := re.fullmatch(
        r"v?(\d+\.\d+)\.\d+(?:-build[0-9]{4}|\.[0-9]{4})?", installed, re.I,
    )):
        branch = v.group(1)
        if firmware_end := snapshot["software"].get(software_name, {}).get(branch):
            out.update(
                Lifecycle(
                    firmware_branch=branch,
                    firmware_end_of_support=firmware_end,
                    firmware_support_source=SOFTWARE_SOURCE,
                )
            )
    return out
