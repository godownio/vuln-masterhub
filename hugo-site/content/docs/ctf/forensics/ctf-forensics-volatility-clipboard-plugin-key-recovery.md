---
id: ctf-forensics-volatility-clipboard-plugin-key-recovery
title: Volatility clipboard 插件恢复剪贴板明文：CF_UNICODETEXT 内容作为古典/中文编码密钥解出 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: volatility-clipboard-plugin-unicode-text-recovery
tags:
- ctf
- forensics
- memory
- volatility
- clipboard
- windows
- key-recovery
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1081
  verified_at: '2026-12-12T15:37:27+08:00'
  notes: 已对照原文与img 07/08核对；CF_UNICODETEXT与佛曰解码一致；修正PoC表中Object地址为0xfffff900c2ea0ae0
url: /docs/ctf/forensics/ctf-forensics-volatility-clipboard-plugin-key-recovery/
draft: false
kb_aliases:
- 内存取证剪贴板
- Volatility clipboard
- CF_UNICODETEXT 取证
- 剪贴板密钥
- 佛说取证
---

## 一句话结论

Windows 内存镜像中，复制过的文本会以剪贴板对象保存在窗口站内存里；运行 `vol.py -f <image> --profile=<profile> clipboard` 可列出 `Session/WindowStation/Format/Handle/Object/Data`，其中 `CF_UNICODETEXT` 的 Data 字段直接给出当时复制的内容（本例为 `jingangjing`），把它作为后续“佛曰/与佛论禅”类中文编码器的 key/dict 参数即可解出 flag。

## 原理

- **剪贴板是窗口站级全局内存对象**：每次复制，系统在 `WinSta0` 窗口站上创建剪贴板数据对象，按格式（`CF_TEXT`、`CF_UNICODETEXT`、`CF_HDROP` 等）保存句柄与数据；进程崩溃/窗口关闭后数据仍可能驻留，直到被覆盖或会话结束。
- **Volatility clipboard 插件枚举内容**：插件遍历 `tagCLIP`/窗口站结构，打印每条剪贴板记录的会话、格式、对象地址与解析出的 Data；`CF_UNICODETEXT` 解码为 UTF-16LE 文本，`CF_TEXT` 为 ANSI。
- **为什么是有价值的取证点**：用户复制口令/密钥后往往不保存文件，磁盘上无痕，但剪贴板内存仍在；这使 clipboard 成为密钥、提示语、flag 片段的独立来源。
- **后续解码**：取回文本不一定是答案本身，可能是指示（如密钥 `jingangjing` 对应“金刚经”），需回到题目密文与指定编码器（与佛论禅类 128 字表/自定义字典）继续解码。
- **边界**：镜像采集前剪贴板已被新内容覆盖、会话注销/重启、或数据在分页文件中被换出时可能取不到。

## 触发条件

- 有 Windows 内存镜像且 profile 匹配。
- 采集时目标会话/窗口站仍存在，剪贴板内容未被覆盖。
- 题目提示“复制过/剪贴板”，或常规文件/命令历史都找不到密钥线索。

## 利用步骤

1. `imageinfo` 确认 profile。
2. 运行 `vol.py -f <image> --profile=<profile> clipboard`，逐条查看 Format 与 Data。
3. 优先看 `CF_UNICODETEXT`/`CF_TEXT` 的可读内容；`CF_HDROP` 可能给出复制过的文件路径。
4. 把得到的文本按题目语境使用：作口令解压、作 key/dict 解码密文、或直接是 flag 片段。
5. 若 Data 为空，检查其他 Session/WindowStation 条目或换用 `screenshot`/`strings` 镜像搜索补充。

## PoC

```text
vol.py -f chall.vmem --profile=Win7SP1x64 clipboard

Session  WindowStation  Format          Handle      Object              Data
-------  -------------  --------------  ----------  ------------------  ----------------
1        WinSta0        CF_UNICODETEXT  0x290113    0xfffff900c2ea0ae0  jingangjing
1        WinSta0        CF_TEXT         0x10
```

```text
# 将 jingangjing 作为“佛曰/与佛论禅”类解码器的 key/dict 参数，
# 输入密文后得到 flag{...}
```

## 变体与关联

- 格式变体：`CF_TEXT`（ANSI）、`CF_HDROP`（复制的文件列表）、自定义注册格式（应用私有数据）。
- 载体变体：剪贴板历史（Win10+）、输入法候选、RDP 剪贴板重定向也会留下副本。
- 后续利用变体：剪贴板口令解压/解卷、作维吉尼亚/中文编码密钥、作登录口令。
- 关联：[[ctf-forensics-volatility-cmdscan-consoles-command-history]]（命令历史线索）、[[ctf-crypto-tianshu-foshuo-double-layer-cryptojs-evp-bytes-to-key]]（与佛论禅/天书解码原理）、[[ctf-forensics-memory-base64-prefix-browser-history-flag]]（内存中被编码的 flag 搜索）。
- 边界：剪贴板内容已被覆盖、镜像不含对应用户会话时无效。

## 检测与防御

- 取证侧：剪贴板与命令历史、浏览器历史同属“用户操作残留”，应一起采集。
- 防御侧：敏感口令避免走剪贴板；使用密码管理器/硬件密钥；剪贴板历史与云同步应关闭或加密；内存转储按敏感数据管理。
- 检测特征：内存镜像中出现明文口令/密钥形态的短字符串且位于剪贴板对象区域。
