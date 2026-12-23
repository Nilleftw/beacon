from fortiwatch.technician_actions import ActionDevice, ActionFinding, WorkAction


def test_paged_group_detail_lists_each_device_once_and_preserves_every_advisory():
    device = ActionDevice("id", "manager.example", "site-id", "Site", "fortinet", "fortimanager",
                          "7.4.9", "synthetic", None, None, "East", "Demo")
    work = WorkAction(device.group_key("7.4.12", "fortinet", "FG-IR-26-123"), "7.4.12")
    for number in range(27):
        work.add(device, ActionFinding("fortinet", f"FG-IR-26-{100 + number}", None, "PLANNED",
                                       "HIGH", False, frozenset()))
    page = work.as_dict(detail=True, device_id=device.id, advisory_offset=25)
    assert page["device_member_count"] == 27 and page["remaining"] == 1
    assert [row["advisory_id"] for row in page["device_members"]] == ["FG-IR-26-125", "FG-IR-26-126"]
    assert [row["hostname"] for row in page["open_devices"]] == ["manager.example"]
    assert work.as_dict(detail=True, device_id="other")["device_members"] == []


def test_action_page_sizes_page_devices_and_advisories_without_changing_totals():
    devices = [ActionDevice(str(i), f"fw-{i:03}.example", "site-id", "Site", "fortinet",
                            "fortios", "7.4.9", "synthetic", None, None, "East", "Demo")
               for i in range(110)]
    work = WorkAction(devices[0].group_key("7.4.12", "fortinet", "FG-IR-26-123"), "7.4.12")
    for device in devices:
        count = 105 if device == devices[0] else 1
        for number in range(count):
            work.add(device, ActionFinding("fortinet", f"FG-IR-26-{100 + number}", None, "NEW",
                                           "HIGH", False, frozenset()))
    first = work.as_dict(detail=True, device_id=devices[0].id, device_limit=100,
                         advisory_limit=100)
    assert first["remaining"] == 110 and first["device_member_count"] == 105
    assert len(first["open_devices"]) == 100
    assert len(first["device_members"]) == 100
    next_page = work.as_dict(detail=True, offset=100, device_id=devices[0].id,
                             advisory_offset=100, device_limit=50, advisory_limit=50)
    assert len(next_page["open_devices"]) == 10
    assert len(next_page["device_members"]) == 5
    assert next_page["open_devices"][0]["hostname"] == "fw-100.example"
    assert next_page["device_members"][0]["advisory_id"] == "FG-IR-26-200"
