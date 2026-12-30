# glibc 补丁核验

[English](README.md) | [中文](README.zh-CN.md)

**一条命令核对一小队 Linux 机器的 glibc 版本是否打上补丁：已修复 / 仍脆弱 / 诚实标注未知。**

![Overview](docs/overview.png)

glibc 爆 CVE 时，小机队最难的不是打补丁，而是知道哪几台还没到修复版本。本工具把你采集的机器清单，与**你从发行版安全公告抄来的修复版本表**比对，绝不自己编造修复版本号。

```mermaid
flowchart LR
  A[每台机器 collect] --> B[inventory.json]
  C[发行版公告] --> D[advisory.json]
  B --> E[check 比对]
  D --> E
  E --> F[report.md + 退出码]
```

## 快速开始

```bash
python3 glibc_patch_check.py collect --host web-1
python3 glibc_patch_check.py check --inventory sample/inventory.json \
  --advisory sample/advisory.example.json --allow-example-advisory --out-md report.md
```

## 真实样例输出

```
Patched: 1 · Vulnerable: 2 · Unknown (needs manual check): 1
| web-2 | debian 12 | 2.36-9+deb12u4 | 2.36-9+deb12u7 | 🔴 vulnerable |
| old-1 | centos 7  | 2.17           | —               | ⚠️ unknown |
```
退出码 2（存在脆弱机器）。完整输出见 `sample_output/report.md`。

## 退出码

| 代码 | 含义 |
|---|---|
| 0 | 全部已修复 |
| 2 | 至少一台低于修复版本 |
| 3 | 无脆弱机器，但有机器无法判定 |
| 1 | 输入错误（清单为空 / 公告表缺失） |

## 诚实限制

- 版本比较按数字段进行，能处理 Debian 式后缀（`2.36-9+deb12u7`），但不是完整的 dpkg/rpm 版本算法；回移植补丁的非常规版本需人工确认。
- `unknown` 绝不等于安全，只表示你的公告表里没有该发行版条目。
- 样例公告表是**示例数据**，不是真实 CVE 数据。

Python 3 标准库，零依赖。测试：`python3 -m unittest discover -s tests`（9 个）。
