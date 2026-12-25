---
id: ctf-forensics-pcap-grep-keyword-file-magic-base64-png-mms
title: PCAP 流量取证 grep 关键字/文件魔数找回隐藏编码文件：MMS fileOpen flag.txt 拿不到内容时 grep -a 搜 .png 命中 base64 PNG 码解码得 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: pcap-raw-grep-keyword-base64-png-mms
tags:
- ctf
- forensics
- pcap
- grep
- base64
- png
- mms
- iec61850
- ics
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1283
  verified_at: '2026-12-15T04:11:50+08:00'
  notes: 已对照 content.md 与 18 张截图核对：MMS confirmed-RequestPDU fileOpen flag.txt(图05)、grep -a 关键字搜索命中 iVBORw0KGgo base64 PNG(图06)、解码得 1.png 内容 flag{ICS-mms104}(图07)均一致；原文未给受影响版本，无 affected_versions；无比赛名；未本机复现。
url: /docs/ctf/forensics/ctf-forensics-pcap-grep-keyword-file-magic-base64-png-mms/
draft: false
kb_aliases:
- pcap grep 找 flag
- grep -a pcap
- 流量包搜 base64 png
- 工业协议分析 grep
- MMS fileOpen flag.txt 无内容
- base64 图片码 流量
---

## 一句话结论

工控流量题（PRES/TCP/COTP/MMS）里 Wireshark 追了 MMS `fileOpen` 的 `flag.txt` 却拿不到文件内容时，别再只看协议字段：直接对原始 pcap 做二进制关键字 grep（`grep -a "flag" / ".png" / ".jpg" / ".zip" test.pcap`），可命中夹在流量里的 base64 图片码（`iVBORw0KGgo...`），base64 解码出 PNG 即得写有 flag 的图。

## 原理

- **Wireshark 协议解析 ≠ 全部内容**：MMS 的 `confirmed-RequestPDU → fileOpen(72)` 只暴露 `FileName: flag.txt` 等文件传输请求元数据，实际文件字节或以 base64/分段形式藏在别处（或没走完 fileRead），只看协议字段/Follow TCP Stream 未必看得到。
- **原始字节 grep**：pcap 是二进制，但其中的文本字段（base64 字符串等）仍可被 `grep -a`（把二进制当文本）按关键字匹配。用 `flag`、`.zip`、`.jpg`、`.png` 等关键词逐个搜，命中一行 `iVBORw0KGgo...` 这样的 base64 PNG 开头串。
- **base64 → 图片**：Python `base64.b64decode(img_str)` 写出 `1.png`，图片里直接是 `flag{ICS-mms104}`。
- 原文截图里 grep 还顺带看到 TCP 流里的 `device.icd`、`DF6501.icd`、`flag.txt`、`iec61850server.cfg`、`logcfg.xml` 等 MMS 文件名字符串（IEC61850/SCL 模型文件名）。

## 触发条件

- 拿到流量包（pcap/pcapng），协议为 MMS/IEC61850 或其它工控协议，存在 fileOpen/fileRead 类文件传输但未拿到内容。
- 流量中某处嵌有 base64 编码或文本形态的隐藏文件（通常题目埋的 flag）。
- 能用 `grep -a`/strings 等对原始文件做关键字检索。

## 利用步骤

1. 用 Wireshark 过滤 MMS（`mms`），看到 `fileOpen` 的 FileName（如 flag.txt）却拿不到内容时，转向原始文件检索。
2. 对 pcap 做多关键字 grep：
   `grep "flag" -a test.pcap`、`grep ".zip" -a test.pcap`、`grep ".jpg" -a test.pcap`、`grep ".png" -a test.pcap`。
3. 命中的 base64 串（`iVBORw0KGgo...`）复制出来，`base64.b64decode` 写成 png。
4. 打开图片读 flag。
5. 若 grep 不中，可换 `strings`、binwalk、`xxd | grep` 或按 base64 特征（`iVBOR`、`/9j/`、`UEsDB`）搜。

## PoC

```bash
grep "flag" -a test.pcap
grep ".zip"  -a test.pcap
grep ".jpg"  -a test.pcap
grep ".png"  -a test.pcap
# 命中：iVBORw0KGgoAAAANSUhEUgAAAdAAAABiCAYAAADgKILK...（base64 PNG）
```

```python
import base64
img_str = 'iVBORw0KGgoAAAANSUhEUgAAAdAAAABi...'  # 从 grep 行里取出的 base64
open('1.png', 'wb').write(base64.b64decode(img_str))
# 打开 1.png → flag{ICS-mms104}
```

原文以 `grep -a` 行看到 iVBORw0KGgo 串并解码得到带框字的 1.png；未在本机复现。

## 变体与关联

- 同类流量取证既有卡：[[ctf-forensics-mms-iec61850-fileopen-fileread-invokeid-extract]]（走 MMS fileOpen/fileRead 句柄关联提取 base64 文件，另一种解法）、[[ctf-forensics-hex-png-stream-qr-chain-base64]]、[[ctf-forensics-hexlines-wrpcap-tcpstream-jpeg]]。
- 变体：base64 换 hex（`89504e47`）、URL 编码；`grep` 换 `strings`/binwalk；文件类型判 `file`/魔数。
- 关联：流量里文件非协议字段直读时，优先“原始文件全文搜”。

## 检测与防御

- 对工控取证题：先协议结构、再全文件 grep/strings，二者互补。
- 防御方：涉敏数据不应以明文/base64 混入流量或日志；对 MMS 文件传输做审计。
