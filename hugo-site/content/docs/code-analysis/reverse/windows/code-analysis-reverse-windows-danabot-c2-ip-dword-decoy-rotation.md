---
id: code-analysis-reverse-windows-danabot-c2-ip-dword-decoy-rotation
title: DanaBot C2 列表静态提取：10 个 IP 以 DWORD 小端常量硬编码（g_c2_* 符号），每日轮换并混入 10/225–238 段不可路由诱饵地址
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: danabot-c2-list-dword-decoy-unroutable-rotation
tags:
- windows
- malware-analysis
- danabot
- banking-trojan
- c2
- ioc
- static-analysis
- ida
- dword
- reverse-engineering
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1424
  verified_at: '2026-12-20T12:44:50+08:00'
  notes: 已对照原文与图 4 核对；DWORD 小端还原、24 列表/240 IP/194 唯一、前 10 与有响应 10 个一致、10/225–238 不可路由诱饵均与原文一致
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-danabot-c2-ip-dword-decoy-rotation/
draft: false
kb_aliases:
- DanaBot C2 IP 提取
- DanaBot C2 列表
- DanaBot 诱饵 IP
- DanaBot 不可路由 C2
- DWORD 小端还原 IP
- DanaBot 每日 C2 轮换
- g_c2_45_77_231_138
---

## 一句话结论

DanaBot 主组件硬编码一个 10 个 C2 IP 的列表，每个 IP 以 **DWORD 小端常量**存放（IDA 数据视图如 `g_c2_45_77_231_138 dd 8AE74D2Dh`），用 `socket.inet_ntoa(struct.pack("<I", v))` 即可还原点分十进制；该列表随主模块每天更新（24 小时取到 24 个列表共 240 个 IP，其中 194 个即 80% 唯一，单 IP 最多出现在 7 个列表），且列表里混入 `10.181.255.78`（私网）与 `225–238` 段（组播 224/4 与保留 240/4 一带）等**不可路由的随机诱饵地址**；240 个 IP 中只有 10 个有响应（恰为出现频次最高的前 10 个），据此推断主组件只含少量真实 C2，其余为诱饵。

## 原理

- **DWORD 编码**：IDA 数据段中 `dd 8AE74D2Dh` 按小端字节序是 `2D 4D E7 8A` = `45.77.231.138`；符号名 `g_c2_45_77_231_138` 直接标出该 DWORD 的语义。原文给出的还原方式即 `socket.inet_ntoa(struct.pack("I", 0x8AE74D2D))` → `45.77.231.138`。图 4 中这组 `g_c2_* dd` 常量之后紧跟 `rsa_key` 数据，是定位 C2 表的锚点。
- **列表每天轮换**：主模块下载时其硬编码 C2 列表即刷新（原文：硬编码的 C2 列表每天变化一次，此时主模块会被下载下来）；不同样本的 C2 列表各不相同。研究者 24 小时内取得 24 个列表、240 个 IP 地址，其中 194 个（80%）唯一。
- **不可路由诱饵**：在重叠、交叉的 IP 列表中出现以下不可路由地址：`10.181.255[.]78`（10/8 私网），`225.100.146[.]224`、`225.21.55[.]173`、`226.181.243[.]104`、`228.226.171[.]37`、`234.106.187[.]114`、`234.63.249[.]87`、`234.97.12[.]178`、`235.40.105[.]171`、`238.87.111[.]55`（225–238 段，组播/保留区）。它们不可能被连接，却被混入列表；结合「只有 10 个 IP 好像有响应」，研究者推测主组件只含几个真实 C2，其余为随机诱饵。
- **为什么放诱饵**：一是撑大 IOC 列表，让自动封禁/扫描在不可达地址上浪费配额，并污染基于「列表即 IOC」的自动化情报；二是降低单一列表可被全量测绘/接管的概率；每日轮换则让静态封禁迅速失效。
- **高频即真实（本快照）**：出现次数最多的前 10 个 IP 与「有响应」的 10 个完全一致——`158.255.215[.]31`（7 个列表）、`149.154.152[.]64`（7）、`37.235.53[.]232`（6）、`95.179.151[.]252`（5）、`178.209.51[.]227`（5）、`149.154.157[.]220`（5）、`45.77.54[.]180`（4）、`45.77.96[.]198`（3）、`45.77.51[.]69`（3）、`45.77.231[.]138`（3）。
- **与 affiliate 共享基础设施**：不同 affiliate ID 的样本也会使用相同 C2 IP，说明这套 C2 是恶意软件即服务（MaaS）式共享基础设施。

## 触发条件

- 需要从 DanaBot 主模块样本静态提取 C2 IOC（加载器从 C2 下载主组件后，主组件内含 10 个硬编码 C2）。
- 或做检测/封禁规则时评估一组来自列表的 IP 地址（需区分真实与诱饵）。

## 利用步骤

1. IDA 载入主组件，搜索符号 `g_c2_*`（或先定位 `rsa_key` 附近连续的 `dd` 常量数组，图 4 布局）。
2. 对每个 DWORD 用 `socket.inet_ntoa(struct.pack("<I", v))` 还原为点分十进制。
3. 用 `ipaddress` 过滤私网（10/8、172.16/12、192.168/16）、环回、组播（224/4）、保留（240/4）等不可路由地址——命中的即诱饵。
4. 对剩余地址做 443 连通性/协议响应验证；多份样本（每日列表不同）汇总统计频次，高频且可响应的交集即真实 C2（该快照中为出现 3–7 次的前 10 个）。
5. 加载器中也有 C2：加载器与主模块的 C2 IP 均以 DWORD 形式保存（图 4 为加载器内存示例），加载器侧用于取主组件，主模块侧用于后续通信。

## PoC

```python
import ipaddress, socket, struct

def dword_to_ip(v: int) -> str:
    return socket.inet_ntoa(struct.pack("<I", v))   # 0x8AE74D2D -> 45.77.231.138

def is_unroutable(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return a.is_private or a.is_loopback or a.is_multicast or a.is_reserved or a.is_unspecified

# 图 4 示例: g_c2_45_77_231_138 dd 8AE74D2Dh
print(dword_to_ip(0x8AE74D2D))          # 45.77.231.138
# 说明: 实际使用时批量转换样本中的 10 个 DWORD 常量；被 is_unroutable 命中的即诱饵
```

## 变体与关联

- 关联：[[code-analysis-reverse-windows-danabot-c2-binary-protocol-commands]]（拿到 C2 后的 183 字节二进制协议）、[[code-analysis-reverse-windows-danabot-module-config-decrypt-md5-subheader-key]]（主组件下载解密）、[[code-analysis-reverse-windows-crimsonrat-decoy-c2-bytearray-config]]（另一族「可见诱饵 C2 字段 + 字节数组隐藏真实 C2」的配置提取思路，可对照）。
- 边界：诱饵为研究者推测（原文无法确认每个地址的实际使用逻辑）；以上 IP 是 2018 年样本快照，早已失效，仅作分析方法示例；「每天变化」由 24 小时 24 个列表的观测支持，不排除其他轮换周期。

## 检测与防御

- 检测：主机进程外联到列表内的任一可路由地址（尤其 `45.77.x`、`149.154.x` 等高频段）；不能只按单个样本的 10 个 IP 全量研判一个为诱饵（其中混有无路由地址）。
- 防御：封禁前对列表去伪（过滤不可路由地址、按响应性/多样本频次验证）；把 443 非 TLS 协议识别作为行为侧检测（见协议卡）；每日轮换意味着静态封禁有效期短，需结合行为检测与 C2 协议特征。
