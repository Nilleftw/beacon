from unittest.mock import Mock
from uuid import uuid4

import pytest

from fortiwatch import directory_csv


@pytest.mark.parametrize("separator", [",", "\t"])
def test_cmdb_import_ignores_only_blank_rows_and_preserves_numbers(separator):
    header = separator.join(("customer_code", "site_name", "hostname", "product"))
    first = separator.join(("LAB", "Test site", "edge-a.example", "fortios"))
    second = separator.join(("LAB", "Test site", "edge-b.example", "fortios"))
    content = "\n".join((header, "", separator.join((" ", "", '"  "', "")), first, "bad record", second, ""))
    rows = directory_csv._parse(content, {6: {"hostname": "edge-edit.example"}})
    assert [number for number, _ in rows] == [4, 5, 6]
    assert rows[0][1]["hostname"] == "edge-a.example"
    assert rows[1][1] == {"_shape": "INVALID_COLUMN_COUNT"}
    assert rows[2][1]["hostname"] == "edge-edit.example"
    with pytest.raises(ValueError, match="INVALID_CSV"):
        directory_csv._parse(content, {3: {"hostname": "not-a-device.example"}})


def test_cmdb_limit_counts_only_nonempty_records(monkeypatch):
    monkeypatch.setattr(directory_csv, "MAX_CSV_ROWS", 2)
    header = "customer_code,site_name,hostname,product"
    data = "LAB,Test site,edge-a.example,fortios"
    content = "\n".join((header, "", ",,,", data, ",,,", data, ""))
    assert [number for number, _ in directory_csv._parse(content, {})] == [4, 6]
    with pytest.raises(ValueError, match="CSV_TOO_MANY_ROWS"):
        directory_csv._parse(content + data + "\n", {})


def test_cmdb_import_with_no_nonempty_rows_is_not_importable():
    with pytest.raises(ValueError, match="INVALID_CSV"):
        directory_csv._parse("customer_code,site_name,hostname,product\n\n,,,\n", {})


@pytest.mark.parametrize(("incoming", "expected"), [
    ("9.12(4)67 - 24 April 2024", "9.12(4)67"),
    ("9.20(4)49 – April 24, 2024", "9.20(4)49"),
    ("asa916-6-k8.bin", "9.1(6)6"),
    ("asa942-11-smp-k8.bin", "9.4(2)11"),
    ("asa9-12-4-67-smp-k8.bin", "9.12(4)67"),
    ("asa9-15-1-smp-k8.bin", "9.15(1)"),
    ("9.12(4)67 - unverified", "9.12(4)67 - unverified"),
    ("asa-old.bin", "asa-old.bin"),
    ("asa916-6-k8.bin or asa942-11-smp-k8.bin", "asa916-6-k8.bin or asa942-11-smp-k8.bin"),
    ("not-asa916-6-k8.bin", "not-asa916-6-k8.bin"),
])
@pytest.mark.parametrize("native", [False, True])
def test_asa_directory_versions_are_normalized_before_validation(incoming, expected, native):
    if native:
        header = "ID,Kund ID,Kund,Kundsite,FQDN,Modell,OS,OS-Utgåva"
        fields = "001,LAB,Test customer,Test site,edge.example,ASA 5512-X,ASA"
    else:
        header = "customer_code,site_name,hostname,vendor,product,version"
        fields = "LAB,Test site,edge.example,Cisco,ASA"
    source = f'{header}\n{fields},"{incoming}"\n'
    assert directory_csv._parse(source, {})[0][1]["version"] == expected
    correction = {2: {"vendor": "Cisco", "product": "ASA", "version": incoming}}
    assert directory_csv._parse(source, correction)[0][1]["version"] == expected


def test_asa_filename_does_not_change_other_product_families():
    source = ("customer_code,site_name,hostname,vendor,product,version\n"
              "LAB,Test site,edge.example,Cisco,FTD,asa916-6-k8.bin\n")
    assert directory_csv._parse(source, {})[0][1]["version"] == "asa916-6-k8.bin"


def test_single_customer_import_ignores_empty_rows_and_keeps_source_numbers():
    from fortiwatch.csv_import import HEADER, _parse_rows

    source = (f"{','.join(HEADER)}\n\n,,,,,,,\n"
              f"{uuid4()},lab.example.test,cisco,asa,9.12(4)67,,,\n"
              "bad row\n")
    rows, problems, count = _parse_rows(Mock(), uuid4(), source.encode())
    assert count == 2
    assert [index for index, _ in rows] == [4]
    assert [(problem.row, problem.code) for problem in problems] == [(5, "INVALID_COLUMN_COUNT")]
