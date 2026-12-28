# PAN-OS CVE List validation

Run `python -m tools.panos_validation cves.zip` on the retained December 28 baseline. The inputs are synthetic version probes immediately below each published hotfix boundary and exactly at it. A synthetic predecessor need not be a shipped release. This measures software scope only. It does not establish configuration exposure, model compatibility or viable upgrade paths.

| Official PSIRT table | Boundaries | Correct affected | Correct fixed | Unknown probes | CNA metric versus PSIRT |
|---|---:|---:|---:|---:|---|
| [2024-3400](https://security.paloaltonetworks.com/CVE-2024-3400) | 18 | 4 | 3 | 29 | CNA v3.1, PSIRT v4 B 10.0 |
| [2024-0012](https://security.paloaltonetworks.com/CVE-2024-0012) | 31 | 6 | 4 | 52 | B 9.3 and 5.9 agree. PSIRT also labels BT |
| [2025-0108](https://security.paloaltonetworks.com/CVE-2025-0108) | 12 | 4 | 4 | 16 | B 8.8 and 5.9 agree. PSIRT BT 8.8 and 5.1 |
| [2026-0343](https://security.paloaltonetworks.com/CVE-2026-0343) | 21 | 21 | 21 | 0 | BT 6.1 and 5.7 agree. PSIRT also supplies B 8.6 and 8.4 |

The first three were held out for the first pass. Their 43 false Affected results prompted a guard on hotfixes without maintenance-specific evidence. After tuning, 67/164 probes resolve, 97 remain Unknown, zero resolved disagreements and 32/82 explicit fixes match. No independent post-tuning accuracy claim. The plain 11.2.5 boundary is excluded. All four records distinguish PAN-OS from Cloud NGFW and Prisma Access. Qualifiers in structured platform and module fields block conclusions. Free text configuration requirements still require operator review.

For 3400 older backports are missing from the structured rules and sampled fixes are absent from CNA solutions. For 0012 examples appear in solutions but lack structured transitions. For 0108 the 10.2 rule includes transitions beyond its exclusive upper bound. Those semantics remain unresolved. Keep PSIRT as validation evidence. No second feed. Missing threat or base scores are not reconstructed.

## Independent check after tuning

[2026-0320](https://security.paloaltonetworks.com/CVE-2026-0320) was checked only after freezing the matcher. All 18 hotfix predecessors and 18 fixed boundaries agreed, including all 18 reported fixes. The two CVSS-BT scenarios of 6.1 and 5.7 agree. The CNA does not separately supply the PSIRT B scores of 8.6 and 8.4. The PAN-OS row is separate from Prisma Access and Cloud NGFW. Plain 12.2.4 and 11.2.16 boundaries were excluded from hotfix probes. Across all five advisories, 103/200 version probes resolved, 97 were Unknown, and all 50 reported fixes agreed. This sample has no false Not affected verdicts. It cannot establish that property across the catalog.

## Replay on beacon-dev

The 11 synthetic observations from the baseline fixture yielded 1,212 candidate pairs, 230 affected, 116 not affected, 866 unknown, and 35 explicit fixes. Compared to the original 184/114/914 and 19 fixes, only PAN-OS changed. Of 108 PAN-OS pairs, 46 are affected, 2 not affected, 60 unknown, and 16 have an explicit fix. The replay took 91.32 seconds. The source had 227 Palo Alto CVEs and two unrelated baseline parse failures. The same counts were observed in a separate PostgreSQL run with the combined development branch. No catalog or selector is required here. Use the existing CVE List lab schema 0108 and rerun evaluation with cvelist-experiment-v3.

The 11.1.4 fixture had two Not affected results, confirmed at [5913](https://security.paloaltonetworks.com/CVE-2024-5913) and [5920](https://security.paloaltonetworks.com/CVE-2024-5920). All 16 source-declared fixes below matched the first 11.1.4 hotfix threshold on the linked PSIRT page. These checks overlap the probe set.

- [CVE-2026-0320](https://security.paloaltonetworks.com/CVE-2026-0320) · 11.1.4-h37
- [CVE-2026-0286](https://security.paloaltonetworks.com/CVE-2026-0286) · 11.1.4-h35
- [CVE-2026-0343](https://security.paloaltonetworks.com/CVE-2026-0343) · 11.1.4-h41
- [CVE-2026-0321](https://security.paloaltonetworks.com/CVE-2026-0321) · 11.1.4-h37
- [CVE-2026-0322](https://security.paloaltonetworks.com/CVE-2026-0322) · 11.1.4-h37
- [CVE-2026-0300](https://security.paloaltonetworks.com/CVE-2026-0300) · 11.1.4-h33
- [CVE-2026-0283](https://security.paloaltonetworks.com/CVE-2026-0283) · 11.1.4-h35
- [CVE-2026-0329](https://security.paloaltonetworks.com/CVE-2026-0329) · 11.1.4-h39
- [CVE-2026-0331](https://security.paloaltonetworks.com/CVE-2026-0331) · 11.1.4-h39
- [CVE-2026-0280](https://security.paloaltonetworks.com/CVE-2026-0280) · 11.1.4-h35
- [CVE-2026-0319](https://security.paloaltonetworks.com/CVE-2026-0319) · 11.1.4-h37
- [CVE-2026-0342](https://security.paloaltonetworks.com/CVE-2026-0342) · 11.1.4-h41
- [CVE-2026-0288](https://security.paloaltonetworks.com/CVE-2026-0288) · 11.1.4-h35
- [CVE-2026-0285](https://security.paloaltonetworks.com/CVE-2026-0285) · 11.1.4-h35
- [CVE-2026-0328](https://security.paloaltonetworks.com/CVE-2026-0328) · 11.1.4-h39
- [CVE-2026-0256](https://security.paloaltonetworks.com/CVE-2026-0256) · 11.1.4-h33
