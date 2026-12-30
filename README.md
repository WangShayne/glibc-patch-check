# glibc Patch Check

[English](README.md) | [中文](README.zh-CN.md)

**Check a small Linux fleet's glibc versions against a distro advisory in one command — patched, vulnerable, or honestly unknown.**

![Overview](docs/overview.png)

When a glibc CVE drops, the hard part for a small fleet is not the patch — it is knowing which of your machines are below the fixed version. This tool compares an inventory you collect against fixed versions **you copy from your distro's security advisory**. It never invents a fixed version.

```mermaid
flowchart LR
  A[collect per host] --> B[inventory.json]
  C[distro advisory] --> D[advisory.json]
  B --> E[check]
  D --> E
  E --> F[report.md + exit code]
```

## Quick start

```bash
# on each host (or adapt the JSON by hand)
python3 glibc_patch_check.py collect --host web-1
# merge rows into inventory.json, copy fixed versions into advisory.json
python3 glibc_patch_check.py check --inventory sample/inventory.json \
  --advisory sample/advisory.example.json --allow-example-advisory --out-md report.md
```

## Real sample output

```
Patched: 1 · Vulnerable: 2 · Unknown (needs manual check): 1
| web-2 | debian 12 | 2.36-9+deb12u4 | 2.36-9+deb12u7 | 🔴 vulnerable |
| old-1 | centos 7  | 2.17           | —               | ⚠️ unknown |
```
Exit code 2 (a vulnerable host exists). Full output: `sample_output/report.md`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | every host patched |
| 2 | at least one host below the fixed version |
| 3 | none vulnerable, but some host could not be judged |
| 1 | bad input (empty inventory / advisory without a fixed table) |

## Honest limits

- Version comparison is numeric-component based; it handles Debian-style suffixes (`2.36-9+deb12u7`) but is not a full dpkg/rpm version algorithm. Backported fixes with unusual versioning need a human look.
- `unknown` never means safe. It means your advisory table has no entry for that distro/release.
- The sample advisory is an **example table**, not real CVE data.

Python 3 stdlib only. Tests: `python3 -m unittest discover -s tests` (9 tests).
