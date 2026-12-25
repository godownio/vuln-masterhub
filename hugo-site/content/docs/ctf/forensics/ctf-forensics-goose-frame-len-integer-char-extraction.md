---
id: ctf-forensics-goose-frame-len-integer-char-extraction
title: GOOSE 流量题：按 frame.len 筛异常帧长，取 goose.integer 字段 chr 拼接还原 Base32/Base64
type: scenario
domain: ctf
path: ctf/forensics
technique: goose-frame-length-integer-char-extraction
tags:
- ctf
- forensics
- ics
- goose
- iec61850
- pcap
- stego
- base32
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1018
  verified_at: '2026-12-10T01:16:04+08:00'
  notes: 已对照原文 goose_1/goose_2 WP 核对：frame.len 205/206 筛选、tshark -T json -e goose.integer 取 [2] chr 拼接、尝试先去 -Y 过滤的容错、goose.appid==8 变体、goose_2 Base32 解出 flag{fZ9WRVpc0FL0XtlU} 均与原文一致。修正解码顺序错误：原文提取串 TVpXR0Na... 实为 Base64，解出 MZWGCZ33...==== 后再 Base32 得 flag{cbe5378615c03732}（原卡写成先 Base32，PoC 直接 b32decode 会失败，已改为 Base64→Base32 两步并在知识库与 staging 同步修改）。未复跑 pcap。
url: /docs/ctf/forensics/ctf-forensics-goose-frame-len-integer-char-extraction/
draft: false
kb_aliases:
- GOOSE 流量分析
- goose.integer
- frame.len 过滤
- IEC 61850 GOOSE
- 工控流量隐写
---

## 一句话结论

IEC 61850 GOOSE 报文是周期性广播，正常帧的长度和字段值高度稳定；题目把隐藏数据的字符码塞进 `goose.integer` 等整数字段并让帧长出现异常（如 205/206 字节与常规帧不同）。先按 `frame.len` 过滤出异常长度帧，再用 tshark 导出 `goose.integer` 逐帧取整数转字符拼接，最后按 Base32/Base64 解码即可还原 flag。

## 原理

- **GOOSE 的周期性**：GOOSE（Generic Object Oriented Substation Event）用于变电站事件的快速发布/订阅，正常情况下按心跳周期重复发送相同结构、相同长度的报文，字段值（stNum/sqNum 之外）变化很小。
- **长度差暴露隐藏帧**：出题人把数据编码后塞进报文字段，导致部分帧长度与主流长度不同（如 205/206 与其余帧不同）；`frame.len == 205 or frame.len == 206` 即可把候选帧筛出。
- **整数字段承载字符**：`goose.integer` 是报文中的整型数据字段，出题人直接把 ASCII 码写入，逐帧读该字段整数并 `chr()` 即得到编码后的字符串（如 `TVpXR0Na...`，原文提取出的是 Base64 串）。
- **导出与容错**：`tshark -r goose.pcapng -T json -e goose.integer -e frame.len` 导出 JSON；遍历所有帧，`i["_source"]["layers"]["goose.integer"][2]` 取第三个整数字段，对缺字段/越界的帧 try/except 跳过；不做 `-Y` 过滤更稳妥，因为过滤表达式可能漏掉某些承载数据的帧。
- 另一类题用 `goose.appid == 8` 直接定位隐藏通道，取异常 data 值后 Base32 解码；说明 GOOSE 的 appid/data 同样可作隐蔽信道。

## 触发条件

- 题目给出 GOOSE pcap，提示变电站/继电保护流量。
- 存在与整体分布不同的帧长或 appid/data 异常值，隐藏数据以字符编码（Base32/Base64/ASCII）形式分布在字段中。
- 可用 tshark 导出 JSON 字段并脚本化处理。

## 利用步骤

1. 过滤 `goose`，观察帧长分布与 Protocol 列，找出与主流不同的长度（如 205/206）或异常 appid（如 8）。
2. 用 tshark 导出整数字段：`tshark -r goose.pcapng -T json -e goose.integer -e frame.len > 2.json`（先不加 -Y 或仅按长度过滤，取决于能否确定异常长度）。
3. Python 遍历 JSON：取 `layers["goose.integer"][2]` 转 `int` 再 `chr()` 拼接，缺字段帧跳过；必要时只保留 `frame.len` 符合候选的帧。
4. 得到编码串后识别字符集：题中示例先提取到的是 Base64 串（含大小写字母与数字、以 `==` 结尾），解 Base64 后得到 Base32 串（`MZWGCZ33...====`，A-Z2-7，按 8 字符补 `=`），再解 Base32 即得 flag（即 Base64→Base32 两层）；goose_2 一类题则直接是 Base32 串，补 `=` 后解一次即可。
5. 若解码乱码，回看是否多提/漏提了帧（如未过滤的其他 GOOSE 控制块混入），调整 appid/长度条件重提。

## PoC

```text
tshark -r goose.pcapng -T json -e goose.integer -e frame.len > 2.json
```

```python
import json
flag = ''
data = json.load(open("2.json", encoding="utf-8"))
for i in data:
    try:
        tmp = i["_source"]["layers"]["goose.integer"][2]
        flag += chr(int(tmp))
    except (KeyError, IndexError, ValueError):
        continue
print(flag)     # 形如 TVpXR0NaMzNNTlJHS05KVEc0NERNTUpWTU1ZREdOWlRHSjZRPT09PQ==（Base64）
import base64
stage = base64.b64decode(flag)      # b'MZWGCZ33MNRGKNJTG44DMMJVMMYDGNZTGJ6Q===='（Base32）
print(base64.b32decode(stage))      # b'flag{cbe5378615c03732}'
```

## 变体与关联

- 只按 appid 过滤：`goose.appid == 8` 后检查 data 值异常，直接提取字符串解 Base32。
- 其他周期性工业协议（IEC104、Modbus 轮询、CAN 周期帧）同样可用"周期稳定 → 异常帧长/字段值"的思路做隐蔽信道取证。
- GOOSE 字段含义可对照 IEC 61850-8-1 结构，`goose.integer` 只是众多可承载数据的字段之一。

## 检测与防御

- 对 GOOSE 报文建立基线：正常控制块的 appid、帧长、字段取值应稳定，出现长度抖动或 ASCII/编码字节模式即告警。
- 变电站网络按 IEC 62351 做认证与加密，限制 GOOSE 发布者 MAC/APPID 白名单。
- 取证时保留全部帧导出，不要只依赖显示过滤器，以免漏掉承载数据的异常帧。
