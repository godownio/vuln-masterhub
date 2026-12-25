---
id: defense-detection-bisonal-http-c2-rc4-beacon-protocol
title: Bisonal 变种 HTTP C2 识别与解密：POST /ks8d<受害机IP>akspbu.txt、缺右括号 UA 与 8 字节 RC4 初始信标 81b2a8977ea31b91，session id + 命令 DWORD 结构
type: scenario
domain: defense
path: defense/detection
technique: bisonal-http-c2-rc4-beacon-session-protocol
tags:
- detection
- c2
- traffic-analysis
- bisonal
- rc4
- http
- beacon
- malware
- windows
- threat-hunting
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1449
  verified_at: '2026-12-21T02:20:54+08:00'
  notes: 已对照原文与图 03/04/05/06/07/13 核对：HTTP POST（TCP 443）、URI /ks8d<受害机IP>akspbu.txt、硬编码缺右括号 UA、初始信标 8 字节 81b2a8977ea31b91（RC4 key 78563412 加密 DWORD 0x10000/0x3E7，V1449 本地独立复算一致）、session id + 命令 DWORD(0xC8 起) + 偏移 8 活动代号（0425god/pmo）、命令表 0xC8/0xC9/0xCA/0xCB/0xCD/0xCF/0xD1（图07）、历史样本表（2012 XOR 1031、2014 0919-1、2018 0425god/pmo，图13）均与原文及图片一致；IOC 去活：C2 域名/IP 全部 [.] 形式（含 V1449 补去活的 www.hosting.temprors[.]com）；无厂商/来源/作者名，无真实机构与人名；原文无版本区间，未设 affected_versions；dedup 除自身外唯一 related 为 Graphite（0.8919，OneDrive/Graph API 文件型 C2，机制无关）、同篇姐妹卡 new，其余 new，dedup_review 成立；未实网复现。
url: /docs/defense/detection/defense-detection-bisonal-http-c2-rc4-beacon-protocol/
draft: false
kb_aliases:
- Bisonal C2 流量
- Bisonal 初始信标
- 81b2a8977ea31b91
- ks8d akspbu.txt
- Bisonal RC4 78563412
- Bisonal 命令码 0xC8
- 缺右括号 User-Agent
---

## 一句话结论

2018 年的 Bisonal 变种（RC4 版后门）以 HTTP POST（TCP 443）连接硬编码 C2：URI 为 `/ks8d<受害机IP>akspbu.txt`（静态串 `ks8d` 与 `akspbu.txt` 夹住被黑机器 IP），User-Agent 硬编码且**缺右括号**（`Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.0; .NET CLR 1.1.4322`）；首个请求体固定 8 字节 `81b2a8977ea31b91`（= RC4(key 0x78563412，字节序 `78 56 34 12`) 加密 DWORD `0x00010000` 与 `0x000003E7` 的 8 字节小端明文）。此后所有通信 RC4 同 key 加密，明文第 1 个 DWORD 为 session id、第 2 个 DWORD 为命令号（0xC8 起），偏移 8 起为活动代号（如 `0425god`、`pmo`）；按 beacon/UA/URL 形态即可在流量侧识别，用这个固定 key 可直接解密命令与回传。

## 原理

- **网络栈换血**：2012 年样本用 `send()`/`recv()` 裸 socket；本变种改用 WinINet 的 `HttpSendRequest()`/`InternetReadFile()`，HTTP POST，端口 443，C2 域名硬编码在样本中（2014–2015 年样本用 XOR 隐藏 C2 字符串，本变种改用 RC4 解密）。
- **固定 RC4 key**：所有使用 RC4 的 Bisonal 样本使用同一个 key `78563412`（按 DWORD 0x78563412 的大端字节序 `78 56 34 12` 取 4 字节）。加密类型从 XOR 换成 RC4 带来大量代码重写（网络通信、驻留方式等），但 key 不变，因此分析侧可以直接解密。
- **URL 形态**：`http://<C2 域名>:443/ks8d<受害机 IP>akspbu.txt`。样本内静态字符串 `ks8d`、`akspbu.txt` 把被感染机器的 IP 夹在中间，构成极易匹配的 URI 模式；C2 多解析自免费 DDNS 域名。
- **初始信标**：首次连接时后门发送硬编码的 DWORD `0x10000` 与 `0x3E7`（小端 8 字节 `00 00 01 00 E7 03 00 00`），经 RC4(key `78563412`) 加密后即 `81b2a8977ea31b91`——与抓包 POST body（`Content-Length: 8`，`Data: 81b2a8977ea31b91`）完全一致（按 key 字节 `78 56 34 12` 离线复算可验证）。这个 8 字节常量是 Bisonal 会话的强指纹。
- **会话协议**：初始信标后，C2 返回该会话的 session id 与后门命令（同样 RC4 key `78563412` 加密）；恶意软件执行命令后把「session id + 命令号 + 结果」回传，C2 回显同一 session id；随后后门等待 5 秒，用同一 session id 再次通信。解密载荷布局：明文第 1 个 DWORD = session id（原文示例 `0x00000003`），第 2 个 DWORD = 命令号（示例 `0x000000C8`），偏移 8 处是活动/目标代号（原文示例 `0425god`，韩国样本为 `pmo`）。
- **命令表**（自 0xC8 起）：`0xC8` 取系统信息（gets system info）、`0xC9` 取运行中进程列表、`0xCA` 结束进程、`0xCB` 进入 cmd shell、`0xCD` 下载文件、`0xCF` 执行文件、`0xD1` 创建文件。
- **UA 指纹**：样本硬编码的 User-Agent 末尾少一个右括号。研究人员收集的 230+ 个 Bisonal 样本中只有 14 个使用该不完整 UA（该 14 个即此批次变种），可作为网络日志 IoC（可能是笔误，也可能是作者用来验证到 C2 的连接）。
- **活动代号的用途**：加密载荷偏移 8 处的字符串（`0425god`、`pmo` 等）与样本内硬编码的 campaign/target code 对应，攻击者借此在 C2 侧区分受害目标与活动；对比历史样本表：2012 年 XOR 变种代号 `1031`（C2 `jennifer998.lookin[.]at` / `196.44.49[.]154`），2014 年韩国代号 `0919-1`（C2 `www.hosting.temprors[.]com`），2018 年俄罗斯代号 `0425god`，2018 年韩国代号 `pmo`。

## 触发条件

- 可获取代理日志、NDR/IDS 告警或 pcap，能看到该 HTTP 会话（明文 HTTP 最佳；HTTPS 只能依赖域名/证书/时序等侧面）。
- 出现「非浏览器规范」的 UA（缺右括号的 `...NET CLR 1.1.4322`）、`/ks8d<IP>akspbu.txt` 形态的 POST 路径、或 8 字节 `81b2a8977ea31b91` 的 POST body 三者之一。
- 或已确认样本/C2 地址，需要对会话流量解密以提取命令与回传结果（key 固定 `78563412`）。

## 利用步骤

1. 流量筛选：HTTP POST + URI 匹配 `^/ks8d[0-9A-Fa-f.:]+akspbu\.txt$`；Host 为低信誉/DDNS 域名（原文 2018 样本：`kted56erhg.dynssl[.]com`、`euiro8966.organiccrap[.]com`（解析至 `116.193.155[.]38`）、`games.my-homeip[.]com`），UA 缺右括号。
2. 确认首包 body 为 8 字节 `81b2a8977ea31b91`（可用 RC4 复算 `0x78563412` + `0x10000`/`0x3E7` 验证）。
3. 对后续请求/响应 payload 逐包 RC4 解密（key 字节 `78 56 34 12`），按 4 字节小端解析：`session id`、`command`；偏移 8 起读取活动代号文本。
4. 按命令表映射（0xC8/0xC9/0xCA/0xCB/0xCD/0xCF/0xD1）还原攻击者在目标上执行的动作（系统信息、进程列表、cmd、下载/执行/创建文件）。
5. 结合主机侧驻留指纹（`HKCU\...\Run` 值 `vert`/`mismyou`、`C:\Windows\Temp\pvcu.dll`、`%Temp%` 随机 `.tmp` 与 4 位随机数字 VBS）闭环归因并确认 Bisonal 家族。

## PoC

纯 Python RC4 复算信标并解密示例载荷（仅离线分析用）：

```python
def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff
        S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for b in data:
        i = (i + 1) & 0xff; j = (j + S[i]) & 0xff
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xff])
    return bytes(out)

KEY = bytes.fromhex("78563412")          # DWORD 0x78563412 的大端字节序
beacon = (0x10000).to_bytes(4, "little") + (0x3E7).to_bytes(4, "little")
assert rc4(KEY, beacon).hex() == "81b2a8977ea31b91"   # 初始信标

pt = rc4(KEY, bytes.fromhex("<C2 载荷 hex>"))
session_id = int.from_bytes(pt[0:4], "little")   # 示例 0x00000003
command    = int.from_bytes(pt[4:8], "little")   # 示例 0x000000C8 = get system info
campaign   = pt[8:].split(b"\x00")[0]            # 示例 b"0425god"
```

Wireshark 过滤：

```text
http.request.uri matches "/ks8d.*akspbu\\.txt"
http.user_agent contains ".NET CLR 1.1.4322" && !http.user_agent contains "1.1.4322)"
```

## 变体与关联

- **2018 韩国 EXE 变体**：协议、初始信标、RC4 key、命令集与俄罗斯 DLL 变体相同，仅 C2 域名（`games.my-homeip[.]com:443`）、活动代号（`pmo`）与驻留方式（EXE 自建 Run 键）不同。
- **历史变种**：2012 年代号 `1031` 用 XOR 而非 RC4（样本内含 `bisonal` 标记串）；2014 韩国 `0919-1` 已用 RC4（key 相同），C2 为 `www.hosting.temprors[.]com`。
- **shell 输出编码**：0xCB（cmd shell）回传时，若系统代码页为 866（Cyrillic）且命令不是 `ipconfig`，样本会把输出转 UTF-16 再回传（见样本指纹卡）。
- 关联：[[defense-detection-bisonal-sample-persistence-codepage-fingerprint]]（主机/样本侧驻留与行为指纹）；同类 HTTP C2 流量识别可对照 [[defense-detection-blacknet-http-c2-heartbeat-traffic]]、[[code-analysis-reverse-windows-pgoshell-go-c2-rc4-base64-field-protocol]]（协议不同，可参照「固定字段+固定 key+命令表」的解密思路）。

## 检测与防御

- **网络检测**：IDS/Suricata 规则匹配 URI `/ks8d<IP>akspbu.txt`、POST body 等于 `81b2a8977ea31b91`、UA 缺右括号；DNS/代理日志中出现上述 C2 域名与 `116.193.155[.]38`；HTTP POST 走 443 且 UA 为旧版 IE/.NET CLR 1.1 的非预期主机。
- **解密取证**：拿到明文 HTTP 会话后用固定 key `78563412` 解密，按 session id / command / 活动代号布局还原指令与输出。
- **防御**：封禁 IoC 域名/IP 与 DDNS 出站；限制办公终端出站 HTTP 443 明文 POST；邮件网关拦截 .exe 附件；主机侧监控 `HKCU\...\Run` 的 rundll32 + Temp DLL 启动项。
