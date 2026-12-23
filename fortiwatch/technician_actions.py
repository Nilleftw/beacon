"""Operational action groups; never use an action group as a write scope."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from fortiwatch.advisory_metadata import SEVERITY_RANK


@dataclass(frozen=True)
class ActionDevice:
    id: str
    hostname: str
    site_id: str
    site_name: str
    vendor: str
    product: str
    version: str
    model: str | None
    platform: str | None
    edition: str | None
    team: str | None
    customer: str | None

    def group_key(self, minimum: str | None, vendor: str, advisory: str) -> tuple[str | None, ...]:
        if not minimum:
            return ("review", self.id, vendor, advisory)
        if not self.team or not self.customer:
            return ("device", self.id, minimum)
        # Exact identity plus scope. A vendor fix is not a supported upgrade path.
        return ("team", self.team, self.customer, vendor, self.product, self.version,
                self.model, self.platform, self.edition, minimum)


@dataclass(frozen=True)
class ActionFinding:
    vendor: str
    advisory: str
    title: str | None
    state: str
    severity: str | None
    kev: bool
    cves: frozenset[str]


@dataclass
class WorkAction:
    key: tuple[str | None, ...]
    minimum: str | None
    devices: dict[str, tuple[ActionDevice, list[ActionFinding]]] = field(default_factory=dict)
    fixed: dict[str, tuple[ActionDevice, set[tuple[str, str]]]] = field(default_factory=dict)

    @property
    def id(self) -> str:
        return hashlib.sha256(json.dumps(self.key, ensure_ascii=False).encode()).hexdigest()

    def add(self, device: ActionDevice, finding: ActionFinding) -> None:
        self.devices.setdefault(device.id, (device, []))[1].append(finding)

    def verify(self, device: ActionDevice, vendor: str, advisory: str) -> None:
        self.fixed.setdefault(device.id, (device, set()))[1].add((vendor, advisory))

    @property
    def findings(self) -> list[ActionFinding]:
        return [finding for _, findings in self.devices.values() for finding in findings]

    @property
    def severity(self) -> str | None:
        levels = (item.severity for item in self.findings if item.severity in SEVERITY_RANK)
        return max(levels, key=lambda value: SEVERITY_RANK[value or "NONE"], default=None)

    @property
    def kev(self) -> bool:
        return any(item.kev for item in self.findings)

    def matches(self, search: str) -> bool:
        if not search:
            return True
        text = [self.minimum or ""]
        for device, findings in self.devices.values():
            text.extend((device.hostname, device.site_name, device.customer or "",
                         device.product, device.version))
            for item in findings:
                text.extend((item.advisory, item.title or "", item.vendor, *sorted(item.cves)))
        return search.casefold() in " ".join(text).casefold()

    def as_dict(
        self, detail: bool = False, offset: int = 0, device_id: str | None = None, advisory_offset: int = 0,
        device_limit: int = 25, advisory_limit: int = 25,
    ) -> dict[str, object]:
        members = self.findings
        identities = {(item.vendor, item.advisory) for item in members}
        first, _ = next(iter(self.devices.values()))
        planned = awaiting = changed = 0
        sites = {device.site_id for device, _ in self.devices.values()}
        fixed = {key: device for key, (device, evidence) in self.fixed.items()
                 if key not in self.devices and identities <= evidence}
        sites.update(device.site_id for device in fixed.values())

        # Decisions stay per device/advisory. Page the exact open identities, not an arbitrary preview.
        details: list[dict[str, object]] = []
        position = 0
        device_rows: list[dict[str, object]] = []
        active_members: list[dict[str, object]] = []
        active_count = 0
        ordered = sorted(self.devices.values(), key=lambda entry: (entry[0].hostname, entry[0].id))
        for index, (device, findings) in enumerate(ordered):
            states = {item.state for item in findings}
            planned += states == {"PLANNED"}
            awaiting += states == {"AWAITING_VERIFICATION"}
            changed += "NEEDS_REVIEW" in states
            if detail:
                if offset <= index < offset + device_limit:
                    device_rows.append({
                        "asset_id": device.id, "hostname": device.hostname, "site_id": device.site_id,
                        "site_name": device.site_name, "version": device.version, "findings": len(findings),
                        "state": next(iter(states)) if len(states) == 1 else "MIXED",
                    })
                if device.id == device_id:
                    active_count = len(findings)
                for member_index, finding in enumerate(findings):
                    in_action_preview = offset <= position < offset + 25
                    in_device_page = (device.id == device_id
                                      and advisory_offset <= member_index < advisory_offset + advisory_limit)
                    if in_action_preview or in_device_page:
                        item: dict[str, object] = {
                            "asset_id": device.id, "hostname": device.hostname, "site_id": device.site_id,
                            "site_name": device.site_name, "version": device.version,
                            "vendor": finding.vendor,
                            "advisory_id": finding.advisory, "title": finding.title, "state": finding.state,
                        }
                        if in_action_preview:
                            details.append(item)
                        if in_device_page:
                            active_members.append(item)
                    position += 1

        all_devices = len(self.devices) + len(fixed)
        if not self.minimum:
            step = "Review vendor guidance"
        elif awaiting == len(self.devices):
            step = "Verify installed version"
        elif changed:
            step = "Review changed evidence"
        elif planned == len(self.devices):
            step = "Carry out planned upgrade"
        else:
            step = f"Plan upgrade to {self.minimum} or above"
        return {
            "id": self.id, "minimum": self.minimum, "vendor": first.vendor, "product": first.product,
            "version": first.version, "team": first.team, "customer": first.customer,
            "advisory_count": len(identities), "finding_count": len(members), "severity": self.severity,
            "kev": self.kev, "site_count": len(sites), "device_count": all_devices,
            "remaining": len(self.devices), "verified_fixed": len(fixed), "planned": planned,
            "awaiting": awaiting, "next_step": step, "members": details,
            "open_devices": device_rows, "device_members": active_members,
            "device_member_count": active_count,
            "fixed_devices": [
                {"hostname": device.hostname, "site_name": device.site_name, "version": device.version}
                for device in list(fixed.values())[:25]
            ] if detail else [],
            "headline": members[0].title or members[0].advisory if len(identities) == 1
            else f"{first.product} upgrade",
            "identity": members[0].advisory if len(identities) == 1 else None,
        }
