"""Offline probes from PSIRT tables. Run with python -m tools.panos_validation cves.zip."""

import sys
from collections import Counter
from zipfile import ZipFile

from beacon.cvelist import evaluate, parse
from beacon.matching import AssetSoftware
from beacon.panos import scores

cases = {
    "CVE-2026-0320": [
        "12.2.4",
        "12.1.4-h12",
        "12.1.7-h8",
        "12.1.10-h2",
        "11.2.4-h22",
        "11.2.7-h21",
        "11.2.10-h15",
        "11.2.13-h3",
        "11.2.16",
        "11.1.4-h37",
        "11.1.6-h39",
        "11.1.7-h11",
        "11.1.10-h35",
        "11.1.13-h15",
        "11.1.16-h3",
        "10.2.7-h38",
        "10.2.10-h41",
        "10.2.13-h26",
        "10.2.16-h11",
        "10.2.18-h12",
    ],
    "CVE-2024-3400": [
        "11.1.0-h3",
        "11.1.1-h1",
        "11.1.2-h3",
        "11.0.0-h3",
        "11.0.1-h4",
        "11.0.2-h4",
        "11.0.3-h10",
        "11.0.4-h1",
        "10.2.0-h3",
        "10.2.1-h2",
        "10.2.2-h5",
        "10.2.3-h13",
        "10.2.4-h16",
        "10.2.5-h6",
        "10.2.6-h3",
        "10.2.7-h8",
        "10.2.8-h3",
        "10.2.9-h1",
    ],
    "CVE-2024-0012": [
        "11.2.0-h1",
        "11.2.1-h1",
        "11.2.2-h2",
        "11.2.3-h3",
        "11.2.4-h1",
        "11.1.0-h4",
        "11.1.1-h2",
        "11.1.2-h15",
        "11.1.3-h11",
        "11.1.4-h7",
        "11.1.5-h1",
        "11.0.0-h4",
        "11.0.1-h5",
        "11.0.2-h5",
        "11.0.3-h13",
        "11.0.4-h6",
        "11.0.5-h2",
        "11.0.6-h1",
        "10.2.0-h4",
        "10.2.1-h3",
        "10.2.2-h6",
        "10.2.3-h14",
        "10.2.4-h32",
        "10.2.5-h9",
        "10.2.6-h6",
        "10.2.7-h18",
        "10.2.8-h15",
        "10.2.9-h16",
        "10.2.10-h9",
        "10.2.11-h6",
        "10.2.12-h2",
    ],
    "CVE-2025-0108": [
        "11.2.4-h4",
        "11.2.5",
        "11.1.2-h18",
        "11.1.4-h13",
        "11.1.6-h1",
        "10.2.7-h24",
        "10.2.8-h21",
        "10.2.9-h21",
        "10.2.10-h14",
        "10.2.11-h12",
        "10.2.12-h6",
        "10.2.13-h3",
        "10.1.14-h9",
    ],
    "CVE-2026-0343": [
        "12.2.4-h5",
        "12.1.4-h16",
        "12.1.7-h16",
        "12.1.10-h7",
        "12.1.11-h1",
        "11.2.4-h26",
        "11.2.7-h26",
        "11.2.10-h20",
        "11.2.13-h7",
        "11.2.16-h4",
        "11.1.4-h41",
        "11.1.6-h43",
        "11.1.7-h15",
        "11.1.10-h39",
        "11.1.13-h19",
        "11.1.16-h8",
        "10.2.7-h42",
        "10.2.10-h46",
        "10.2.13-h30",
        "10.2.16-h15",
        "10.2.18-h16",
    ],
}

if __name__ == "__main__":
    z = ZipFile(sys.argv[1])
    for id, vs in cases.items():
        r = parse(z.read(next(n for n in z.namelist() if n.endswith("/" + id + ".json"))))
        print(
            id,
            [(s["kind"], s["score"]) for s in scores(r.cna)],
            [
                (x["product"], list(x.keys() - {"vendor", "product", "defaultStatus", "versions", "cpes"}))
                for x in r.cna["affected"]
            ],
        )
        c = Counter()
        for v in vs:
            if "-h" not in v:
                print("plain", v)
                continue
            base, h = v.split("-h")
            for version, state in [
                (base + ("-h" + str(int(h) - 1) if int(h) > 1 else ""), "AFFECTED"),
                (v, "NOT_AFFECTED"),
            ]:
                a = evaluate(r, "palo_alto", AssetSoftware("pan-os", version))
                c[state, a.state] += 1
                if a.fixed_version:
                    c["correct fix" if a.fixed_version == v and state == "AFFECTED" else "wrong fix"] += 1
        print(c)
        if c["wrong fix"] or any(isinstance(k, tuple) and k[1] not in (k[0], "UNKNOWN") for k in c):
            raise SystemExit(1)
