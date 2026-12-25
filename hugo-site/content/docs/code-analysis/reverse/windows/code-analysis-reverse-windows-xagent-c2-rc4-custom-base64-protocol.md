---
id: code-analysis-reverse-windows-xagent-c2-rc4-custom-base64-protocol
title: 'X-agent 木马 C2 URL/POST 载荷格式逆向：4 字节随机+4 字节 RC4 密钥+RC4(硬编码 key+卷序列号)，自定义 base64（字母表尾 -_），POST 体按模块 ID（0100/0110/0111/0113）与 # 分隔'
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: xagent-c2-rc4-custom-base64-protocol
tags:
- malware-analysis
- reverse
- x-agent
- apt28
- rc4
- base64
- custom-alphabet
- volume-serial
- protocol
- windows
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1285
  verified_at: '2026-12-15T04:40:53+08:00'
  notes: 已对照原文与 35 张 IDA 截图核对：硬编码 key V4MGNxZWlvcmhjOG9yZQ、卷序列号 RC4、-_ 自定义 base64、webhp?rel=psy&hl=7&ai= 前缀、POST 前 20 字节 key 与 0100/0110/0111/0113 模块 ID 均与原文一致；0x20 字节包布局按原文描述（截图代码为 2+2 字节前缀，细节未动态验证）；未复现
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-xagent-c2-rc4-custom-base64-protocol/
draft: false
kb_aliases:
- X-agent 协议解密
- X-agent C2 加密格式
- 硬编码 key + 卷序列号 RC4
- 自定义 base64 -_ 字母表
- webhp?rel=psy&hl=7&ai=
- 模块 ID 0100 0110 0111 0113
---

## 一句话结论

X-agent 木马的 C2 URL/POST 载荷采用固定配方：把硬编码字符串 key（样本内为 `V4MGNxZWlvcmhjOG9yZQ`）拼上 4 字节硬盘卷序列号做 RC4（密钥为随机 4 字节），前面加 4 字节随机与 4 字节密钥组成 0x20 字节包，再用改过字母表（最后两字符换成 `-_`）的 base64 编码拼进 `webhp?rel=psy&hl=7&ai=` 前缀的 URL；POST 明文前 20 字节为 key 验证、20-21 字节为模块 ID，后续模块 ID 以 `#`(0x23) 分隔（0100 AgentKernel、0110 modKey、0111 modFS、0113 modProcRet）。

## 原理

- **配置常量**（AgentKernel 初始化处）：`*(a1+20)=900000`（15 分钟间隔）、`*(a1+44)=54`、`*(a1+28)="V4MGNxZWlvcmhjOG9yZQ"`（硬编码 key 串，20 字节）、`*(a1+48)=&szAgent`、`*(a1+16)=L"webhp?rel=psy&hl=7&ai="`（URL 前缀）等。
- **key 组装**：`key_len = strlen(key)`；calloc(key_len+4)；先把 key 拷到头，再把 4 字节卷序列号（由 `GetVolumeInformationW` 取得 `VolumeSerialNumber`，案例为 0x5C997933）拷到 key 后面，得 0x18 字节明文。
- **RC4 加密**：`srand(GetTickCount())` 后 `rand_s(&Src)` 生成随机 4 字节密钥，标准 RC4（KSA 256 次交换 + PRGA 异或：`v12=(u8)(v12+1); v11=(u8)(v5[v12]+v11); swap; out ^= v5[((u8)v5[v11]+v14)%256]`）加密上述 0x18 字节。
- **封装**：0x20 字节 = 4 字节随机 + 4 字节 RC4 密钥（实现里由 `rand_s` 的随机值按 2+2 字节拼出并异或派生）+ 0x18 字节密文。
- **自定义 base64**：字母表为 `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_`（标准表末尾 `+/` 换成 `-_`），3 字节 → 4 字符，尾部补 `=`；因此先按标准表解码会失败，必须换表。
- **URL**：`webhp?rel=psy&hl=7&ai=<base64>`（仿 Google 搜索路径）；POST 与 GET 间隔 15 分钟交替发送（900000 ms）。
- **POST 明文结构**：0~19 字节 = 硬编码 key 字节（前导验证）；20~21 字节 = `01 00`（AgentKernel 模块 ID，必需）；22 字节起 = 各模块 ID 以 `#`(0x23) 分隔：`01 00` AgentKernel、`01 10` modKey、`01 11` modFS、`01 13` modProcRet（内存 hex 可见 `01 10` `#` `01 11` `#` `01 13` `#` 序列）。
- **连通性探测**：`getaddrinfo("adobeincorp.com")` + port 80 `connect`，最多 3 次（失败 Sleep 后再试）；另有备份 C&C IP `94.23.254.109`、`216.244.65.34`。
- **为什么可复用**：这是"硬编码 key + 机器绑定卷序列号 → 随机 RC4 密钥包裹 → 自定义 base64"的典型样本协议；非标字母表是识别与离线解码的关键点，可据此解密/解码流量或还原 C2 报文结构。

## 触发条件

- 拿到 X-agent 类 DLL 样本（如 `83D2CDE2-8311-40CB-B51D-EBE20FA803D1.dll`），需解析其 URL/POST/GET 数据。
- 已知样本内硬编码 key 串与目标机卷序列号（`GetVolumeInformation` 可取）。
- 解码方需按自定义字母表（`-_`）做 base64。

## 利用步骤

1. 在样本中定位 URL 前缀常量 `webhp?rel=psy&hl=7&ai=` 与硬编码 key 串（`V4MGNxZWlvcmhjOG9yZQ`）。
2. 抓包取 URL 的 `ai=` 参数或 POST 体；用字母表 `ABC...wxyz0123456789-_` 做 base64 解码 → 0x20 字节。
3. 按布局切分：4 字节随机 + 4 字节 RC4 密钥 + 0x18 字节密文。
4. RC4 解密（密钥为那 4 字节）：明文 = 硬编码 key(20B) + 卷序列号(4B 小端)。
5. 按 POST 明文结构解析：前 20 字节 key 验证；20-21 `01 00`；22 起 `#` 分隔模块 ID（0100 AgentKernel / 0110 modKey / 0111 modFS / 0113 modProcRet）。
6. 同一方法解 GET 响应/后续数据。

## PoC

无完整 PoC（原文仅 IDA 截图）；格式示意：

```text
plaintext = key(硬编码 20B, "V4MGNxZWlvcmhjOG9yZQ") + volume_serial_le(4B)     # 0x18 bytes
cipher    = RC4(key = rand4, plaintext)                                          # 0x18 bytes
blob      = rand4(4B) + rc4_key_derived(4B) + cipher                             # 0x20 bytes
b64       = base64(blob, alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
url       = "webhp?rel=psy&hl=7&ai=" + b64
# POST 明文: [0:20]=key 验证 | [20:22]=01 00 AgentKernel | [22:]= 01 10#01 11#01 13#...
```

案例卷序列号 `0x5C997933`；`0x20` 字节包与 `0x18` 明文字节数来自原文。

## 变体与关联

- 关联：[[code-analysis-reverse-windows-xagent-loader-modules-persistence]]（同族样本的加载、持久化与模块分析）、[[code-analysis-reverse-crypto-encoding-identification-decrypt]]（逆向加密/编码识别方法）。
- 变体：非标 base64 字母表可能换其它 2 字符；RC4 随机密钥取法（4 字节或 2+2 异或派生）按样本实现；硬编码 key 与 C2 域名/IP 按样本变化。
- 边界：卷序列号绑定使密文不能跨机复用；若要解密特定会话需拿到对应样本 key 与目标序列号。

## 检测与防御

- 检测：HTTP 请求路径含 `webhp?rel=psy&hl=7&ai=` 且后接 base64-like 长串；POST 体解码后出现 `#` 分隔的 `01 00/01 10/01 11/01 13` 模块 ID；对 `adobeincorp.com` 的异常 80 端口连接与 3 次重试。
- 防御：封禁/告警 IOC（adobeincorp.com、94.23.254.109、216.244.65.34）；对 rundll32 加载 `C:\WINDOWS\<GUID>.dll,init` 告警；流量侧按上述格式做 DPI 解码检测。
- 加固：主机监控 GetVolumeInformation + 异常 RC4+自定义 base64 字符串生成行为。
