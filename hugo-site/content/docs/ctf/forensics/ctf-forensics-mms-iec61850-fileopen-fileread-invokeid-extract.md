---
id: ctf-forensics-mms-iec61850-fileopen-fileread-invokeid-extract
title: MMS/IEC 61850 流量题：fileOpen/fileRead 句柄关联提取 Base64 文件与 nameList 变量拼接
type: scenario
domain: ctf
path: ctf/forensics
technique: mms-fileopen-fileread-invokeid-extract
tags:
- ctf
- forensics
- ics
- mms
- iec61850
- pcap
- file-transfer
- base64
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1018
  verified_at: '2026-12-10T01:15:40+08:00'
  notes: 已对照原文 MMS_1/MMS_2/IEC61850_1 WP 核对：confirmedServiceRequest==72+FileName_item==flag.txt→invokeID 513/526/533/1134→fileRead 73/87504092 取 Base64 PNG；nameList 侧 (mms)&&(mms.domainId)&&!(mms.itemId contains LLN0)、偏移6提取两段拼接，均与原文一致；与 iot-industrial-mms-filewrite-firmware-upload-forensics 为 fileWrite/fileRead 不同方向，非同链。未复跑 pcap。
url: /docs/ctf/forensics/ctf-forensics-mms-iec61850-fileopen-fileread-invokeid-extract/
draft: false
kb_aliases:
- MMS 文件传输取证
- IEC61850 流量分析
- confirmedServiceRequest 72
- fileOpen fileRead
- mms.invokeID
- nameList LLN0
---

## 一句话结论

MMS（IEC 61850 站控层）流量题中，flag 常通过文件服务传输：过滤 `mms.confirmedServiceRequest == 72`（fileOpen）找到对 `flag.txt` 的打开请求，记下 invokeID，再用该 invokeID 过滤对应 fileRead（73）响应，取其 `mms.fileRead`/data 字段（常为 Base64 PNG 或文本）解码即可；另一类题目把 flag 藏在 nameList 的 domainId/itemId 字符串里，过滤掉正常的 `LLN0` 项后拼接提取。

## 原理

- **MMS 服务编码**：MMS confirmed-RequestPDU 里的 `confirmedServiceRequest` 用整数标识服务：72=fileOpen、73=fileRead、74=fileWrite、75=fileClose；`invokeID` 是该请求的唯一标识，响应报文携带相同 invokeID，因此可用 invokeID 把 fileOpen 与后续 fileRead 的请求/响应关联成一次文件会话。
- **文件内容走 fileRead**：fileOpen 只带文件名（如 `flag.txt`，`mms.FileName_item == "flag.txt"`）和初始位置；真正的内容在 fileRead 响应里，分块返回，`mms.fileRead` 字段可能是文本、Base64 图片（`iVBORw0...` 开头即 PNG）等。
- **nameList 也可以藏数据**：MMS 的 getNameList 响应会列出 VMD/域下的对象名；正常 IEC61850 设备对象多为 `LLN0` 前缀，题目把 flag 片段伪装成普通对象名（domainId/itemId），过滤 `!(mms.itemId contains "LLN0")` 后按偏移提取字符串拼接即可。
- **握手与结构**：一次会话先 initiate-RequestPDU/initiate-ResponsePDU 协商，然后 confirmed-RequestPDU/confirmed-ResponsePDU 一问一答；Wireshark 已能解析到 `mms.*` 字段，无需手工解 TPKT/COTP/ASN.1。

## 触发条件

- 题目给出 MMS/IEC 61850 pcap，提示文件传输或电力站控业务。
- pcap 中包含 fileOpen/fileRead 服务或 getNameList 响应，文件名/对象名含 `flag` 等关键字。
- 能用 Wireshark 显示过滤器按 `mms.confirmedServiceRequest`、`mms.invokeID`、`mms.FileName_item`、`mms.domainId`、`mms.itemId` 过滤。

## 利用步骤

1. 过滤 `mms`，先检索关键字 `flag.txt`：`mms.confirmedServiceRequest == 72 && mms.FileName_item == "flag.txt"`。
2. 记录该 fileOpen 请求（及响应）的 `mms.invokeID` 值；同题可能有多个候选（如 513/526/533/1134），逐一过滤确认。
3. 用 `mms.invokeID == <id>` 过滤该会话，定位 confirmedServiceRequest == 73（fileRead）的请求与其响应；响应 data 字段即文件块内容。
4. 若内容为 Base64（PNG 头 `iVBORw0` 或文本），复制到解码工具还原；多块则按 fileRead 顺序拼接。
5. nameList 类题目：`(mms) && (mms.domainId) && !(mms.itemId contains "LLN0")` 过滤出异常项，按固定偏移提取字符（如偏移 6 起的十六进制串），多段两两拼接还原 flag。

## PoC

```text
# 1) 找到对 flag.txt 的 fileOpen（服务号 72）
mms.confirmedServiceRequest == 72 && mms.FileName_item == "flag.txt"

# 2) 用 invokeID 过滤对应的 fileRead（73）会话
mms.invokeID == 513 || mms.invokeID == 526 || mms.invokeID == 533 || mms.invokeID == 1134

# 3) nameList 变量拼接：过滤掉正常 LLN0 对象
(mms) && (mms.domainId) && !(mms.itemId contains "LLN0")
```

```python
import base64
# fileRead 响应 data 字段示例（Base64 PNG）
data = "iVBORw0KGgoAAAANSUhEUgAAAdAAAABiCAYAAADgKILK..."
open("out.png", "wb").write(base64.b64decode(data))
```

## 变体与关联

- fileWrite（74）方向是恶意固件上传取证（库内 iot/industrial 已有 MMS fileWrite TLV 重组卡）；本卡针对 fileRead 读取方向的数据提取。
- 未解析 ASN.1 的原始 pcap 可用 tshark 的 `mms.*` 字段直接取值，必要时按 TPKT/COTP 手工剥离。
- 同类"服务号 + invokeID 关联"思路也适用于其他一问一答型工业协议（如 OPC UA 请求/响应配对）。

## 检测与防御

- 监控 MMS fileOpen/fileRead 对敏感文件名（flag、配置、固件）的访问，按 invokeID 还原会话内容。
- 限制 MMS 服务只允许授权站控层客户端，阻断对 VMD/域的异常 nameList 枚举。
- 对站控层流量做内容基线：正常对象名应符合 IEC 61850 命名规范，出现随机字符串/编码数据即告警。
