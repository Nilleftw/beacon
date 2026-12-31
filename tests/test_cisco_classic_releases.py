"""Classic IOS source shape, exact SKU and patch scope tests (synthetic)."""
from io import BytesIO

import httpx
import pytest
from pypdf import PdfWriter

from beacon import cisco_classic_releases as classic
from beacon.cisco_iosxe_releases import Document
from beacon.product_releases import read_catalog, refresh


def table(head, rows):
    return "<table><tr>" + "".join(f"<th>{h}</th>" for h in head) + "</tr>" + "".join(
        "<tr>" + "".join(f"<td>{v}</td>" for v in row) + "</tr>" for row in rows
    ) + "</table>"


def titled(title, body):
    return f"<title>{title}</title><h1>{title}</h1>{body}".encode()


BASE_MODELS = {"WS-C2960X-24TS-L": "LAN Base", "WS-C2960XR-24TD-I": "IP Lite"}
X_ORDER_HEADERS = ["Part number", "10/100/1000 Ethernet interfaces", "Uplink interfaces",
                   "Cisco IOS Software feature set", "Available PoE power",
                   "FlexStack-Plus, FlexStack-Extended"]
XR_ORDER_HEADERS = X_ORDER_HEADERS[:-1] + ["Second FRU power supply option", X_ORDER_HEADERS[-1]]
S_ORDER_HEADERS = ["Part Number", "10/100/1000 Ethernet Interfaces", "Uplink Interfaces",
                   "Cisco IOS Software Feature Set", "Available PoE Power", "FlexStack Stacking"]


def ordering():
    return titled("Cisco Catalyst 2960-X and 2960-XR Series Switches Data Sheet",
                  table(X_ORDER_HEADERS, [("WS-C2960X-24TS-L", "24", "4", "LAN Base", "-", "yes")])
                  + table(XR_ORDER_HEADERS, [("WS-C2960XR-24TD-I", "24", "2", "IP Lite", "-", "-", "yes")]))


def features(train, patch="2"):
    return f"<h3>Features Introduced in Cisco IOS Release {train}{patch}</h3>"


def x_note(train):
    return titled(classic.X_TITLE + train + ("x" if train == "15.2(6)E" else ""),
                  table(["Switch Model", "Cisco IOS Image", "Description"],
                        [("Cisco Catalyst 2960X-24TS-L Switch", "LAN Base", "Synthetic")])
                  + table(["Switch Model", "Cisco IOS Image", "Description 3"],
                          [("Cisco Catalyst 2960XR-24TD-I", "IP Lite", "Synthetic")])
                  + features(train))


def blank_pdf():
    out = BytesIO()
    writer = PdfWriter()
    for _ in range(5):
        writer.add_blank_page(612, 792)
    writer.write(out)
    return out.getvalue()


class FakePage:
    def __init__(self, value):
        self.value = value

    def extract_text(self, *, extraction_mode):
        assert extraction_mode == "layout"
        return self.value


class FakeReader:
    is_encrypted = False

    def __init__(self, data, *, strict):
        assert strict
        self.pages = [FakePage(x) for x in [
            "Release Notes for Catalyst 2960-X and 2960-XR Series Switches, Cisco IOS Release 15.2(7)Ex",
            "Supported Hardware\n\nSwitch Models\n\nCatalyst 2960-X Switch Models\n"
            "   Cisco Catalyst      LAN Base      Cisco Catalyst 2960-X Synthetic\n"
            "   2960X-24TS-L Switch\nCatalyst 2960-XR Switch Models\n"
            "   Cisco Catalyst 2960XR-24TD-I      IP Lite    Cisco Catalyst 2960-XR Synthetic\n"
            "Optics Modules\n",
            "Features Introduced in Cisco IOS Release 15.2(7)E0a\n",
            "Caveats Resolved in Cisco IOS Release 15.2(7)E14\n",
            "See release 15.2(7)E999 in an unrelated paragraph.",
        ]]


def docs():
    sdata = titled("Cisco Catalyst 2960-S Series Switches Data Sheet",
                   table(S_ORDER_HEADERS, [("WS-C2960S-24TS-L", "24", "4", "LAN Base", "-", "yes")]))
    tdata = titled("Cisco Catalyst 3750-X and 3560-X Series Switches Data Sheet",
                   table(["Product Number", "Product Description"],
                         [("Cisco Catalyst 3750-X Series", "Synthetic"), ("WS-C3750X-24T-L", "Synthetic"),
                          ("WS-C3560X-24T-L", "Synthetic")]))
    s = titled(classic.S_TITLE + "15.2(2)E",
               table(["Switch", "Description", "Supported by Minimum Cisco IOS Release"],
                     [("Catalyst 2960S-24TS-L 1", "Synthetic", "Cisco IOS Release 12.2(53)SE1"),
                      ("Catalyst C2960P-24TC-L", "Synthetic", "Cisco IOS Release 15.0(2)EZ")])
               + features("15.2(2)E"))
    t = titled(classic.T_TITLE + "15.2(4)E",
               table(["Switch Model", "Description", "Supported by Minimum Cisco IOS Release"],
                     [("Catalyst 3750-X-24T-L", "Synthetic", "12.2(53)SE2"),
                      ("Catalyst 3560-X-24T-L", "Synthetic", "12.2(53)SE2")])
               + features("15.2(4)E"))
    return {classic.X_DATA: ordering(), classic.S_DATA: sdata, classic.T_DATA: tdata,
            classic.S_SOURCE: s, classic.T_SOURCE: t, classic.X_PDF: blank_pdf(),
            **{u: x_note(train) for train, u in classic.X_SOURCES.items()}}


def test_exact_classic_release_worker_and_retained_copy(monkeypatch, tmp_path):
    monkeypatch.setattr(classic, "PdfReader", FakeReader)
    files = docs()

    def source(req):
        url = str(req.url)
        return httpx.Response(200, content=files[url], headers={
            "Content-Type": "application/pdf" if url == classic.X_PDF else "text/html",
        })

    transport = httpx.MockTransport(source)
    refresh("cisco-ios", tmp_path, transport)
    rows = read_catalog(tmp_path)
    assert len(rows) == 13
    pdf_rows = [r for r in rows if r["source"] == classic.X_PDF]
    assert len(pdf_rows) == 4
    assert {r["version"] for r in pdf_rows} == {"15.2(7)E0a", "15.2(7)E14"}
    assert all(r["kind"] == "standard" and r["build"] == "" for r in rows)
    assert all(r["compatibility_source"].startswith("https://www.cisco.com/") for r in rows)
    assert all(not any("2960P" in x for x in r["models"]) for r in rows)
    previous = (tmp_path / "releases.json").read_bytes()
    # Removal of previously verified model evidence or unrelated redirect cannot
    # erase a healthy catalog.
    files[classic.X_SOURCES["15.2(2)E"]] = x_note("15.2(2)E").replace(b"24TS-L", b"48TS-L")
    with pytest.raises(ValueError):
        refresh("cisco-ios", tmp_path, transport)
    assert (tmp_path / "releases.json").read_bytes() == previous
    with pytest.raises(ValueError):
        refresh("cisco-ios", tmp_path, httpx.MockTransport(
            lambda _req: httpx.Response(302, headers={"Location": "https://example.invalid"})))
    assert (tmp_path / "releases.json").read_bytes() == previous


def test_pdf_fail_closed_and_sku_scope(monkeypatch):
    order = classic.x_ordering(Document(ordering()))
    assert order == BASE_MODELS
    for raw in (b"<html>not a PDF</html>", b"%PDF-1.7\ntruncated", blank_pdf()):
        with pytest.raises(ValueError):
            classic.x_pdf_models(raw, order)
    monkeypatch.setattr(classic, "PdfReader", FakeReader)
    assert classic.x_pdf_models(blank_pdf(), order) == (set(order), {"15.2(7)E0a", "15.2(7)E14"})
    with pytest.raises(ValueError):
        classic.x_pdf_models(blank_pdf(), {**order, "WS-C2960X-BOGUS-L": "LAN Base"})
    with pytest.raises(ValueError):
        classic.x_pdf_models(blank_pdf(), {"WS-C2960X-24TS-L": "LAN Lite", "WS-C2960XR-24TD-I": "IP Lite"})
