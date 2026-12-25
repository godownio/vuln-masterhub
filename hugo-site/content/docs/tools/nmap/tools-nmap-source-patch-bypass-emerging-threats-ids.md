---
id: tools-nmap-source-patch-bypass-emerging-threats-ids
title: 改 nmap 源码/数据文件重编译绕过 ET 公开 IDS 规则：tcpip.cc 窗口常量、osscan2.cc 的 CCCC 填充改随机、service-probes 关键词、NSE UA 与 sqlspider/heartbleed 载荷逐项去特征
type: scenario
domain: tools
path: tools/nmap
technique: nmap-source-patch-bypass-et-ids-signatures
tags:
- nmap
- ids
- suricata
- snort
- emerging-threats
- evasion
- signature-bypass
- source-modification
- recon
- nse
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1283
  verified_at: '2026-12-15T03:25:35+08:00'
  notes: 已对照 content.md 与 13 张截图核对：ET SCAN 规则原文、tcpip.cc 第729行 htons(1024)→htons(1572)(图6)、osscan2.cc patternbyte=0x43/memset→get_random_bytes(图8-10)、http-sql-injection.nse OR sqlspider→OR google(图11)、http.lua UA 改浏览器UA(图12)、ssl-heartbleed.nse payload→google google-codes(图13)、sip.lua UA=FreeSWITCH-mod_sofia、nmap-service-probes 关键词替换、./configure && make && make install 与 Nmap 7.70SVN 输出均一致；未自行编译复现；无 affected_versions（教程无版本区间）。
url: /docs/tools/nmap/tools-nmap-source-patch-bypass-emerging-threats-ids/
draft: false
kb_aliases:
- 修改 nmap 绕过 IDS
- nmap 去特征重编译
- nmap 改造过 ET 规则
- Nmap_Bypass_IDS
- nmap 源码修改 窗口 1024
- nmap CCCC 填充改随机
- 改 nmap-service-probes
- Nmap Scripting Engine UA 绕过
---

## 一句话结论

ET 公开 emerging-scan 规则靠 nmap 默认报文里的常量特征告警；拿 nmap 源码逐项把生成这些常量的位置改掉再重新编译（`./configure && make && make install`），就能让扫描不再命中公开 IDS 规则：SYN/ACK 扫描的窗口常量（tcpip.cc）、OS 探测 UDP 的 0x43('C') 填充（osscan2.cc）、nmap-service-probes 里的 SIP 关键词、NSE 的默认 User-Agent（nselib/http.lua）、http-sql-injection.nse 的 ` OR sqlspider`、ssl-heartbleed.nse 的 `Nmap ssl-heartbleed`。

## 原理

- **检测面**：ET 的 `emerging-scan.rules` 逐条用报文常量识别 nmap（见关联卡 [[defense-detection-nmap-scan-et-snort-signatures]]）：`ET SCAN NMAP -sS window 1024/2048/3072/4096`、`ET SCAN NMAP -sA (1)/(2)` 等匹配 `flags:S,12`/`flags:A,12` + `dsize:0` + `ack:0` + 固定 `window`；`ET SCAN NMAP -sO` 匹配 `ip_proto:21`；`ET SCAN NMAP OS Detection Probe` 匹配 UDP 300 字节全 `CCCC...`（0x43）；NSE 规则匹配 `Mozilla/5.0 (compatible; Nmap Scripting Engine` / `Nmap NSE`；`ET SCAN NMAP SQL Spider Scan` 匹配 URI 里的 ` OR sqlspider`；Heartbleed 规则匹配 `Nmap ssl-heartbleed`；SIP 规则匹配 `OPTIONS sip:nm SIP/`、`Via: SIP/2.0/TCP nm`、`From: <sip:nm@nm`。
- **绕过思路**：不改扫描行为，只改生成特征的源码/数据文件，让规则里的 content/window 字面量匹配不上，然后重新编译。公开参考项目：Nmap_Bypass_IDS。
- 原文按扫描类型逐条对照规则给出修改点：
  - **-sS**：规则匹配 window 2048/1024/3072/4096 → 改 `tcpip.cc` 默认窗口（约 729 行 `tcp->th_win = htons(1024);`，改成如 `htons(1572)`）。
  - **-sT**：GPL SCAN 规则只匹配标志位（`flags:A,12` XMAS `flags:FPU,12`、`flags:SFPU`）→ 降速扫描即可。
  - **-sN/-sF/-sX**：ET 规则同样带 `window:2048` → 改窗口即可。
  - **-sA**：`ET SCAN NMAP -sA` 匹配 window 1024/3072 → 改窗口。
  - **-sO / OS 探测**：`ET SCAN NMAP OS Detection Probe` 用 `content:"CCCC..."` 匹配 UDP 300 字节全 C → 改 `osscan2.cc` 的 `HostOsScan::send_closedudp_probe`：`static u8 patternbyte = 0x43;` + `memset(data, patternbyte, datalen);` 改为 `get_random_bytes(data, datalen);`（函数在 `nbase/nbase_rnd.c`）。
  - **SIP**：`ET SCAN NMAP SIP Version Detect OPTIONS Scan` / `SIP Version Detection Script Activity` 匹配 `nm@nm`/`nm` 等 → 改 `nmap-service-probes` 里 SIPOptions 探针中的 `nm@nm`、`nm2@nm2`、`nmap` 等关键词。
  - **NSE 脚本**：`ET SCAN NMAP SQL Spider Scan` → 改 `scripts/http-sql-injection.nse` 的 `qtab[k] = qtab[k] .. "' OR sqlspider"` 为 `"' OR google"`；`ET SCAN Nmap Scripting Engine User-Agent Detected` → 改 `nselib/http.lua` 默认 UA 为普通浏览器 UA（如 `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:68.0) Gecko/20100101 Firefox/...`）；`nselib/sip.lua` 的 SIP UA 改为 `FreeSWITCH-mod_sofia`；`ET SCAN Nmap NSE Heartbleed Request` → 改 `scripts/ssl-heartbleed.nse` 的 `local payload = "Nmap ssl-heartbleed"` 为 `"google google-codes"`。

## 触发条件

- 目标网络部署了 Snort/Suricata + ET `emerging-scan.rules`（或等价规则），能看到扫描流量。
- 攻击者需要能拿到 nmap 源码并可本地编译（`./configure && make && make install`）。
- 攻击者了解对应规则用到的特征常量（ET 规则公开可查）。
- 修改后仍需能应对非特征类检测（频率、端口分布、JA4T 指纹等另说）。

## 利用步骤

1. 下载 nmap 源码，对照 ET emerging-scan.rules 逐条看自己的扫描方式会命中哪些规则（-sS/-sA/-sN/-sF/-sX/-sO/-sV、--script 的 UA/sqlspider/heartbleed、SIP 探测）。
2. 按命中规则定位并改源文件/数据文件：
   - `tcpip.cc`：默认 `th_win = htons(1024)` → 改别的值（如 1572），避开窗口常量规则；
   - `osscan2.cc`：`send_closedudp_probe` 改 `get_random_bytes(data, datalen)` 替代 `memset(data, patternbyte, datalen)`；
   - `nmap-service-probes`：替换 SIP 探针的 `nm@nm`/`nm2@nm2`/`nmap` 关键词；
   - `scripts/http-sql-injection.nse`：`' OR sqlspider` → `' OR google`；
   - `nselib/http.lua`：默认 UA 改浏览器 UA；`nselib/sip.lua`：SIP UA → `FreeSWITCH-mod_sofia`；
   - `scripts/ssl-heartbleed.nse`：`Nmap ssl-heartbleed` → `google google-codes`。
3. `./configure && make && make install` 重新编译安装。
4. `./nmap -version` 确认编译（原文显示 `Nmap version 7.70SVN`）。
5. 重新扫描并用 Wireshark 看特征是否已变（window 不再是 1024、UDP 包 raw data 随机、UA/URI 变了）。

## PoC

```c
/* tcpip.cc：未指定 window 时的默认窗口 */
- tcp->th_win = htons(1024);   /* who cares */
+ tcp->th_win = htons(1572);
```

```c
/* osscan2.cc HostOsScan::send_closedudp_probe：把固定 0x43('C') 填充改随机 */
- static u8 patternbyte = 0x43; /* character 'C' */
- memset(data, patternbyte, datalen);
+ get_random_bytes(data, datalen);   /* nbase/nbase_rnd.c */
```

```lua
-- nselib/http.lua 默认 UA（原文图12 改为普通浏览器 UA）
- "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
+ "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:68.0) Gecko/20100101 Firefox/..."
-- nselib/sip.lua
+ UA = "FreeSWITCH-mod_sofia"
-- scripts/http-sql-injection.nse
- qtab[k] = qtab[k] .. "' OR sqlspider"
+ qtab[k] = qtab[k] .. "' OR google"
-- scripts/ssl-heartbleed.nse
- local payload = "Nmap ssl-heartbleed"
+ local payload = "google google-codes"
```

```bash
./configure
make
make install
./nmap -version   # Nmap version 7.70SVN
```

原文给出了上述 diff 截图并在 Wireshark 中确认修改后 UDP payload 随机；未在本机复现。

## 变体与关联

- 防守侧（先看规则再改特征）：[[defense-detection-nmap-scan-et-snort-signatures]]（五类扫描特征与 ET 规则原文分析）、[[defense-detection-ja4t-ja4ts-ja4tscan-tcp-fingerprint]]（改特征后仍可能被被动 TCP 指纹识别）。
- nmap OS 探测原理：[[tools-nmap-os-detection-probes-fingerprint-matchpoints]]。
- 变体：不改源码时可用 `--script-args http.useragent=...` 覆盖 NSE UA；改 `--data-length`/`--ttl` 等参数；或改用 masscan/ZMap 等其他扫描器 —— 只改参数不一定能去掉所有常量（窗口等仍需改源码）。
- 同思路：任何“公开签名规则 + 开源工具常量”场景，修改生成特征的源码再编译即可规避（如其它工具的默认 UA/魔数）。

## 检测与防御

- 不要只依赖静态 content/window 常量：结合频率阈值（单源大量零载荷 SYN、端口分布）、连接行为、JA4T/JA4TS 被动指纹、威胁情报综合判定。
- 对 nmap 改特征后的扫描，可关注：窗口值异常、UDP payload 高熵随机、HTTP UA 与实际行为不符（如浏览器 UA 但高频扫描）、` OR google` 等改后的 SQLi 探测串。
- 检测资产是否被打：IDS 前移并封禁扫描源；关键资产做主动扫描告警。
- 定期维护规则：ET/suricata 规则更新后重新核对（改特征只是绕过旧字面量规则）。
