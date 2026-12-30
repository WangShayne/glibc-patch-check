# glibc patch check — CVE-2026-136270 (example table)

Patched: **1** · Vulnerable: **2** · Unknown (needs manual check): **1**

| Host | Distro | glibc | Fixed in | Status |
|---|---|---|---|---|
| web-1 | debian 12 | 2.36-9+deb12u7 | 2.36-9+deb12u7 | ✅ patched |
| web-2 | debian 12 | 2.36-9+deb12u4 | 2.36-9+deb12u7 | 🔴 vulnerable |
| db-1 | ubuntu 24.04 | 2.39-0ubuntu8.3 | 2.39-0ubuntu8.4 | 🔴 vulnerable |
| old-1 | centos 7 | 2.17 | — | ⚠️ unknown |

Unknown means the advisory table has no entry for that distro/release or the glibc version was not collected. It does **not** mean safe — check the distro advisory by hand.
