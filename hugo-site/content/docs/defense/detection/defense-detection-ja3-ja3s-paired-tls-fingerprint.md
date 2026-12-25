---
id: defense-detection-ja3-ja3s-paired-tls-fingerprint
title: JA3 + JA3S 配对 TLS 指纹识别加密 C2：ClientHello 五字段与 ServerHello 三字段 MD5，换 IP/域名/证书仍可识别
type: scenario
domain: defense
path: defense/detection
technique: ja3-ja3s-paired-tls-negotiation-fingerprint
tags:
- defense
- detection
- tls
- ja3
- ja3s
- fingerprint
- c2
- encrypted-traffic
- malware
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1371
  verified_at: '2026-12-18T17:51:27+08:00'
  notes: 已对照原文全文与全部 15 张图片核对：JA3 五字段/JA3S 三字段拼接与 MD5、示例指纹（769,47-53-...、769,47,65281-0-11-35-5-16 等）、Tor/Trickbot/Emotet/Meterpreter/Cobalt Strike 的 JA3+JA3S 组合、Win10 套接字 JA3、Pupy 套件串、Zeek bro-cut 与 Splunk 组合检索（JA3=Python AND JA3S=Empire C2）、换 IP/域名/证书仍可识别、MD5 选择理由均一致；未含原文 URL/作者名。dedup top 候选为 JA3 单体+Suricata 规则卡（related，0.9436），未覆盖 JA3S 字段计算与 JA3+JA3S 配对，--force 理由成立。
url: /docs/defense/detection/defense-detection-ja3-ja3s-paired-tls-fingerprint/
draft: false
kb_aliases:
- JA3S 服务端指纹
- JA3+JA3S 组合指纹
- TLS 握手协商指纹
- JA3 客户端指纹
- 加密 C2 流量 TLS 指纹识别
---

## 一句话结论

JA3 把 TLS ClientHello 的 TLSVersion、CipherSuites、Extensions、EllipticCurves、ECPointFormats 五个字段按序拼接后求 MD5，JA3S 把 ServerHello 的 TLSVersion、Cipher、Extensions 三个字段同样拼接求 MD5；当恶意客户端用公共 TLS 库（Python、Windows 套接字）导致客户端 JA3 不唯一时，把“客户端 JA3 + 服务端响应 JA3S”成对使用，就是客户端与服务端加密协商的指纹——即使 C2 更换 IP、域名、证书，只要客户端/服务端程序没变仍能立即识别。

## 原理

- TLS 握手中的 ClientHello/ServerHello 以明文传输；其字段取值与顺序由客户端/服务端 TLS 库及编译配置决定。JA3/JA3S 只依赖握手明文元数据，无需解密或中间人，抓包点被动采集即可。
- **JA3（客户端）**：依次取 ClientHello 中 `TLSVersion, Ciphers, Extensions, EllipticCurves, EllipticCurvePointFormats` 的十进制值，字段内用 `-` 连接、字段间用 `,` 连接，然后对整串求 MD5 得到 32 位十六进制。没有扩展时对应字段留空（如 `769,4-5-10-9-100-98-3-6-19-18-99,,,` → `de350869b8c85de67a350c8d186f11e6`）；含扩展示例 `769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0` → `ada70206e40642a3e4461f35503241d5`。Google GREASE 的随机值被 JA3 完全忽略，保证带 GREASE 的程序仍是同一指纹。
- **JA3S（服务端）**：取 ServerHello 的 `TLSVersion, Cipher, Extensions` 拼接求 MD5，如 `769,47,65281-0-11-35-5-16` → `4835b19f14997673071435cb321f5445`，无扩展时 `769,47,`。
- **为什么选 MD5**：指纹要短到能放进一条 tweet、易集成进现有安全设备（连老式防火墙都能批量算 MD5），指纹集合很小不必担心碰撞；JA3/JA3S 的字符串原文与哈希值都建议记录（日志空间不足时至少留哈希）。
- **为什么要 JA3+JA3S 配对**：服务器对不同的 ClientHello 会给出不同的 ServerHello（JA3S 单独看不是“服务器指纹”），但对同一客户端它的响应总是一致的——因此（JA3, JA3S）成对出现时构成“客户端-服务端 TLS 协商”的稳定指纹。客户端采用公共库/系统套接字时 JA3 在环境中很常见（如 Python、Windows 套接字的 `72a589da586844d7f0818ce684948eea`/`a0e9f5d64349fb13191bc781f81f42e1` 也见于大量正常程序），单靠 JA3 误报高；而恶意 C2 服务器对这类客户端的响应方式（JA3S）在互联网上很独特，组合查询能显著降低误报。
- **稳定性与抗变化**：检测只依赖 TLS 协商字段，不依赖目的 IP、域名或证书；渗透测试人员把 C2 迁到新 IP、新域名、新证书后，指纹不变，之前的检测规则立即命中，把对手推向“痛苦金字塔”更高层。
- **TLS 1.3**：JA3 同样可用（TLS 1.3 的 ClientHello 仍含版本、套件与扩展），不同浏览器的套件/扩展排序不同，JA3 仍可区分。
- **误判风险**：JA3 相当于 TLS 版的 User-Agent——某软件的指纹不一定永远唯一，其他程序也可能复用同一字符串；应把 JA3/JA3S 当作富化线索而非唯一结论，组合 JA3S 可显著降低误报。

## 触发条件

- 能在 NIDS/网关镜像/全流量或 Zeek(Bro)、Suricata 等日志中看到完整 TLS 握手，并能提取每一条流的 `ja3`（客户端）与 `ja3s`（服务端）字段（同一条流成对出现）。
- 目标恶意/可疑客户端以 TLS 通信；已有已知恶意软件 TLS 指纹库，或能对环境内的 TLS 客户端/服务端配对做基线统计。
- 客户端 JA3 与常见软件重合（如 Python、Windows 套接字）时，同时能取到服务端 JA3S。
- 有日志检索/分析平台（Splunk/ELK 等）可对 JA3、JA3S 及二者组合做聚合与告警。

## 利用步骤

1. 从 TLS 握手日志提取 JA3 与 JA3S（如 Zeek ssl.log：`bro-cut server_name resumed ja3 ja3s < ssl.log`），同一条连接成对取出。
2. 单查 JA3：与已知恶意指纹表比对（Tor、Trickbot、Emotet 等），命中即告警，并看分布是否异常。
3. 若客户端 JA3 很常见（Python/Windows 套接字等），改为查 (JA3, JA3S) 组合：例如 Python JA3 且服务端为该 C2 的 JA3S，流量从高基线降到少量周期性 beacon。
4. 对命中的流取证书（subject/issuer）、目的 IP/域名、时间间隔等上下文复核，确认为 C2 beacon。
5. 把一对 (JA3, JA3S) 沉淀为指纹签名；C2 改换 IP、域名或证书后继续用原组合检索，可立即发现迁移后的基础设施。

## PoC

无利用代码（检测型场景）。最小查询/检索思路：

```bash
# Zeek/Bro ssl.log：列出 (JA3, JA3S) 对的出现次数
bro-cut server_name ja3 ja3s < ssl.log | awk '{print $2, $3}' | sort | uniq -c | sort -nr
```

```text
# 组合检索（Splunk/ELK 伪查询）
JA3=<python 客户端 JA3> AND JA3S=<C2 服务端 JA3S>

# 文章给出的 Win10 套接字客户端（Meterpreter / Cobalt Strike Beacon）示例
(JA3=72a589da586844d7f0818ce684948eea OR JA3=a0e9f5d64349fb13191bc781f81f42e1)
  AND JA3S=70999de61602be74d4b25185843bd18e   # Meterpreter（Win10 -> Kali）
(JA3=72a589da586844d7f0818ce684948eea OR JA3=a0e9f5d64349fb13191bc781f81f42e1)
  AND JA3S=b742b407517bac9536a77a7b0fee28e9   # Cobalt Strike Beacon（Win10 -> Kali）
```

文章给出的指纹示例（IoC 参考）：

| 软件/场景 | JA3（客户端） | JA3S（服务端响应） |
|---|---|---|
| Tor 客户端/服务器 | `e7d705a3286e19ea42f587b344ee6865` | `a95ca7eab4d47d051a5cd4fb7b6005dc` |
| Trickbot 及其 C2 | `6734f37431670b3ab4292b8f60f29984` | `623de93db17d313345d7ea481e7443cf` |
| Emotet 及其 C2 | `4d7a28d6f2263ed61de88ca66eb011e3` | `80b3a14bccc8598a1f3bbe83e71f735f` |
| Meterpreter（Win10 套接字）→ Kali C2 | `72a589da586844d7f0818ce684948eea`（连 IP）/ `a0e9f5d64349fb13191bc781f81f42e1`（连域名） | `70999de61602be74d4b25185843bd18e` |
| Cobalt Strike Beacon（Win10 套接字）→ Kali C2 | 同上 | `b742b407517bac9536a77a7b0fee28e9` |
| Pupy RAT | 自定义套件串 `HIGH:!aNULL:!MD5:!RC4:!3DES:!DES:!AES128@STRENGTH`（套件列表异常独特，JA3 唯一） | — |
| Splunk 事件示例（Python/Empire 检测） | `db42e3017c8b6d160751ef3a04f695e7` | `e35df3e00ca4ef31d42b34bebaa2f86e`（JA3SExtensions: 65281-11-35） |

## 变体与关联

- 关联：[[defense-detection-ja3-tls-fingerprint-suricata]]（JA3 五字段原理 + tshark/Suricata `ja3.hash` 规则落地与多特征降误报）。
- 关联：[[defense-detection-jarm-active-tls-fingerprint-algorithm]]（主动 TLS 服务端指纹 JARM）、[[defense-detection-ja4s-tls-server-fingerprint]]（JA4S 服务端指纹）、[[defense-detection-ja4-tls-client-fingerprint-modular]]（JA4 客户端指纹，JA3 的演进）。
- 变体：JA3 也可由攻击方利用——定制恶意软件的 TLS 库/套件顺序来伪装成常见客户端（如模仿浏览器/JA3），或利用 JA3 冲突淹没告警；防守方需以 JA3+JA3S+证书+SNI+流行为组合判定。
- 变体：同时匹配 JA3 原始字符串（ja3.string）而非哈希，用于排查 GREASE/字段缺失等解析问题。

## 检测与防御

- 把 JA3 当作 TLS 版 User-Agent：单一 JA3 命中不等于恶意，需结合 JA3S、SNI、证书、IP 信誉与时间周期做二次确认。
- 记录并关联 JA3+JA3S 成对指纹：对公共库客户端（Python/Windows 套接字）不要仅凭 JA3 下结论，用服务端 JA3S 组合检索可把高基线降到少量 beacon。
- 维护已知恶意软件/C2 的 JA3-JA3S 指纹库并定期更新；对 TLS 1.3 与 ECH 等新特性同步升级解析能力（转向 JA4/JA4S、JARM 等）。
- 对抗升级：攻击者可修改 TLS 库/套件顺序伪装指纹，需结合主机侧 EDR、证书与流量行为等多维证据，不把 TLS 指纹作为唯一检测面。
