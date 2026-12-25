---
id: web-generic-file-inclusion-absolute-path-vfs-normalization-waf-bypass
title: 文件包含绝对路径 WAF 绕过：/./ 与 // 经 VFS 归一化等价（/etc///.//././/passwd）、/wtt/../etc/passwd 用非标准目录前缀+单个 ../ 规避连续 ../ 规则，并改包含非常见路径
type: scenario
domain: web
path: web/generic/file-inclusion
technique: lfi-absolute-path-vfs-normalization-waf-bypass
tags:
- web
- file-inclusion
- lfi
- waf-bypass
- path-normalization
- vfs
- linux
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1506
  verified_at: '2026-12-22T05:05:44+08:00'
  notes: 已对照原文 4.2.1/4.2.2 节核对：/etc/./passwd、/etc///.//././/passwd、/wtt/../etc/passwd、相对路径 ././..///./.././/../etc//passwd 与非常见路径示例均与原文一致；原文图片未落盘；未本地复现。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-absolute-path-vfs-normalization-waf-bypass/
draft: false
kb_aliases:
- /etc/./passwd 绕过
- /wtt/../etc/passwd
- 绝对路径文件包含 WAF
- 非连续 ../ 绕过
- VFS 路径等价
---

## 一句话结论

Linux VFS 解析路径时 `//` 与 `/./` 都是无操作（`/etc/./passwd`、`/etc///.//././/passwd` 与 `/etc/passwd` 等价）；WAF 的文件包含规则常只匹配字面 `../`（尤其连续 `../`）、常见敏感路径和 Linux 标准目录名。据此可用：在绝对路径中插入 `/./`、`//` 的归一化等价写法；用非标准目录名前缀加单个 `../`（`/wtt/../etc/passwd`）规避“连续 `../`”与目录名校验；改包含 WAF 未列出的其它绝对路径（如 `/usr/local/nginx/conf/nginx.conf`）——绕过 WAF 的文件包含检测。

## 原理

- **VFS 归一化等价**：文件系统路径逐段解析时空段（`//`）与 `.` 段（`/./`）不改变目标，`/etc/./passwd`、`/etc///.//././/passwd` 与 `/etc/passwd` 指向同一文件；WAF 若按字面比对常见路径就会漏报。
- **只查连续 `../` 的规则**：不少 WAF 文件包含规则为降低误报只检测连续 `../`（如 `../../`）；`/wtt/../etc/passwd` 只用了一个 `../`，且 `wtt` 不是 Linux 标准目录名（原文：WAF 只检测连续 `../`、并检查开始路径为 Linux 目录名时不会被规则匹配），整串仍归一化为 `/etc/passwd`。
- **常见路径黑名单不完整**：WAF 一般只拦 `/etc/passwd` 等常见敏感路径，不会覆盖所有绝对路径；可包含 `/usr/local/nginx/conf/nginx.conf` 等其他文件获取信息。
- **相对路径侧（原文同节）**：同样通过避免连续 `../`（用 `//`、`/./` 隔开）绕过，`././..///./.././/../etc//passwd` 等价 `../../../etc/passwd`。

## 触发条件

- 存在文件包含（或任意文件读取）点，参数可控并拼进 include/文件路径。
- 前置 WAF 按字面规则检测 `../`（尤其只查连续 `../`）、常见路径或 Linux 标准目录名。
- 目标为 Linux（VFS 归一化行为），被包含文件存在且可读。

## 利用步骤

1. 基线：直接传 `/etc/passwd` 或 `../../../etc/passwd`，观察是否被 WAF 拦截。
2. 插入等价段：传 `/etc/./passwd`、`/etc///.//././/passwd`，观察是否放行并读到同一文件。
3. 非标准目录前缀：传 `/wtt/../etc/passwd`（单个 `../`，前缀用不存在的目录名），绕过只查连续 `../`/标准目录名的规则。
4. 换非常见路径：如 `/usr/local/nginx/conf/nginx.conf` 读配置（Web 根、凭据、进一步路径）。
5. 相对路径场景用 `././..///./.././/../etc//passwd` 等避免连续 `../` 的写法。

## PoC

```text
# 绝对路径等价变形（原文示例）
/etc/./passwd
/etc///.//././/passwd
/wtt/../etc/passwd

# 相对路径变形（原文示例，等价 ../../../etc/passwd）
././..///./.././/../etc//passwd

# 非常见包含目标（原文示例）
/usr/local/nginx/conf/nginx.conf
```

## 变体与关联

- 关联：[[web-generic-file-inclusion-double-encoded-alternating-dotdot-traversal]] —— 同为“路径归一化等价避开字面规则”，但那是下载相对穿越 + 双重编码 + ./../ 交替；本卡是 LFI 绝对路径的 `/./`、`//` 等价、`/wtt/../` 前缀与非常见路径。
- 关联：[[web-generic-file-inclusion-elfinder-cve-2022-26960-double-slash-normalize-traversal]]（`//../` 使归一化正则失效）、[[web-generic-file-inclusion-eyoucms-uploadify-delupload-singlepass-dotdot-unlink]]（`..././` 还原 `../`）。
- 变体：其它归一化等价写法（多斜杠、`. ` 段组合）与不同目录前缀；不同 WAF 规则宽严不同，需实测。
- 边界：WAF 若先对路径做规范化（如 realpath）再匹配则失效；包含目标不存在会报错暴露路径。

## 检测与防御

- 防御：服务端在包含/读取前对路径做 realpath/规范化并校验必须在允许目录内；WAF 先归一化再匹配，并检测“非标准目录前缀 + ../”组合与非标准路径。
- 检测：日志中出现 `/./`、`//` 与 `..` 混合的包含参数；非常见目录名后紧接 `../`；对敏感文件的非常规路径访问。
