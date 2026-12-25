---
id: code-analysis-reverse-windows-sage-ipga-lcg-bswap-ip-generation
title: Sage 2.0 IPGA 动态 IP 生成：r=(1−111051·r)&0x3FFFF 线性同余，目标 IP 取 bswap16(r^0x3F390)，跳过 0xF0000000 段后向 0x2000 个地址 UDP 发送
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: sage-ipga-lcg-bswap-ip-generation
tags:
- windows
- ransomware
- dga
- ipga
- lcg
- c2
- network
- malware-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1528
  verified_at: '2026-12-22T12:03:52+08:00'
  notes: 已对照原文与图26核对：r=(1-111051*r)&262143、0x3D2A7、0x2000 次、socket(2,2,17)、ntohs(13655)、sendto 失败 closesocket 重建、total_data_sent+length+28、0x20000/0x106 限速 SleepEx(min,0x32)、0xF0000000 过滤均一致；已按图26 修正地址构造为反编译原式 (x<<16)|*(v11+(x>>16))（v11=0x3B8BC58A）并注明 PoC 简化条件；报文描述已按图19 修正为单字母短键键值对；dedup 复核非同链
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-sage-ipga-lcg-bswap-ip-generation/
draft: false
kb_aliases:
- IPGA
- IP 生成算法
- 动态 IP 生成
- r=(1-111051*r)&0x3FFFF
- 258960
- Sage IPGA
- LCG IP 生成
---

## 一句话结论

Sage 2.0 不用域名 DGA，而是用 IPGA（IP Generation Algorithm）：初始 `r=0x3D2A7`，每轮 `r=(1−111051·r)&0x3FFFF`，取 `x=r^0x3F390`、`IP=(x<<16)|*(v11+(x>>16))`（反编译原式；v11 为样本内地址，若其中字节为索引 0..3 则等价于高低 16 位互换），跳过最高半字节为 0xF（240.0.0.0/4）的地址，共向 `0x2000` 个 IP 的 UDP 端口 13655 发送含受害者信息的报文，以 IP 空间扫描代替域名解析来找 C2/回传。

## 原理

- **IPGA vs DGA**：域名 DGA 依赖 DNS 解析，域名易被注册局/运营商封禁；IPGA 直接由确定性序列生成大量 IP 作为 UDP 目标（原文称"动态生成 0x2000 个 IP 地址，然后向这些 IP 地址发送感染用户的用户信息"），C2 只需占据序列中的某个地址即可收到回传，被封成本更高。
- **序列**：原文反编译片段（img26）：`r = 0x3D2A7; do { r = (1 - 111051 * r) & 262143; ... }`，即 18 位截断的线性同余（乘数 −111051 ≡ 0xFFFF... 取模 2^18，加 1）。
- **地址构造**：`x = r ^ 0x3F390`；原文反编译为 `v14 = ((x << 16) | *(v11 + (x >> 16)))`（v11=0x3B8BC58A），即把 x 的低 16 位移到高 16 位、低 16 位取 `*(v11 + (x>>16))`（x>>16∈{0..3}，读取样本内某地址/表）；若该处字节即索引值 0..3，则等价于 `(x << 16) | (x >> 16)` 的高低 16 位互换，得到形如 `A.B.0.C`（C∈{0..3}）的地址。
- **过滤**：`if ((v14 & 0xF0000000) != 0xF0000000)` 才发送——最高半字节 0xF 的 240.0.0.0/4 保留段被跳过。
- **发送与限速**：`socket(2, 2, 17)`（AF_INET / SOCK_DGRAM / IPPROTO_UDP）；sockaddr 端口经 `ntohs(13655)` 初始化（端口 13655/0x3557）；`sendto` 失败则 `closesocket` 重建 socket 重试；`total_data_sent += length + 28`（UDP+IP 头），累计超过 0x20000 后按 `(total_data_sent − 0x20000)/0x106` 计算应等待毫秒数，`SleepEx(min(差值, 0x32))` 限速，避免短时大流量暴露。
- **报文**：发送内容为 packmessage 格式（原文内存截图：类 JSON 的键值对，单字母短键，含 CPU 型号字符串、数值数组（如 `k`）、`i`:4096 等，来自受害机信息）；循环前还初始化了 `v11=0x3B8BC58A`、`v12=0x72D32D05` 两个常量（原文片段未说明用途；v11 在地址构造中被 `*(v11+(x>>16))` 引用）。

## 触发条件

- 样本运行在可发起 UDP 出站流量的主机上（原文向 0x2000 个地址发 UDP，UDP 无连接，发送后不等应答）。
- 分析侧已拿到样本并可反汇编（原文正文称算法细节在参考文章，本卡按原文反编译截图整理）。
- 需要复现/模拟 C2 发现或做流量检测时，按同一序列生成候选 IP。

## 利用步骤

1. 在样本中定位 `socket(2,2,17)` 与常量 `0x2000`、`111051`（0x1B1CB）、`0x3F390`、`0x3D2A7` 所在的循环（原文反编译片段见 img26）。
2. 按 `r=(1−111051·r)&0x3FFFF` 迭代 0x2000 次，计算 `x=r^0x3F390`、`v14=(x<<16)|*(v11+(x>>16))`（简化复现可用 `(x<<16)|(x>>16)`），过滤 `(v14&0xF0000000)==0xF0000000`。
3. 把 v14 转成点分十进制（按 32 位地址取高字节在前），得到候选目标列表；端口 13655。
4. 观察 sendto 的报文（packmessage），若需定位真实 C2 可在候选 IP 上布控/蜜罐或按序列回放抓包匹配。
5. 结合限速逻辑（每 0x20000 字节按 0x106 比例 SleepEx）估算全量发送时长，做流量异常检测阈值。

## PoC

按原文反编译片段整理的 IP 序列复现（Python，仅用于分析/检测，不发送任何报文）：

```python
r = 0x3D2A7
ips = []
for _ in range(0x2000):
    r = (1 - 111051 * r) & 0x3FFFF
    x = r ^ 0x3F390
    # 反编译原式为 (x << 16) | *(v11 + (x >> 16))；下表按 v11 处字节等于索引 0..3 简化为 (x >> 16)
    v14 = ((x << 16) | (x >> 16)) & 0xFFFFFFFF
    if (v14 & 0xF0000000) == 0xF0000000:
        continue
    ips.append("%d.%d.%d.%d" % ((v14 >> 24) & 0xFF, (v14 >> 16) & 0xFF,
                                 (v14 >> 8) & 0xFF, v14 & 0xFF))
print(len(ips), ips[:10])
# 目标端口：sockaddr 经 ntohs(13655) 初始化 -> 13655
```

说明：原文反编译片段为 `v14 = ((r ^ 0x3F390) << 16) | (*(v11 + ((r ^ 0x3F390u) >> 16)))`（v11=0x3B8BC58A，该处表内容未在截图中展示），上例简化为 `(x<<16)|(x>>16)`，仅当表字节为索引值 0..3 时与之等价；原文反编译片段未展示 v14 写入 sockaddr 的赋值语句，上例按"v14 为 32 位地址、高字节在前"解释；原文正文未展开 IPGA 细节（称见参考文章），算法依据原文反编译截图。未执行样本。

## 变体与关联

- 关联：[[code-analysis-reverse-windows-grandoreiro-multiseed-dga-doh-port-mapping]]、[[code-analysis-reverse-windows-sunburst-dga-dns-cname-http-c2]]、[[code-analysis-reverse-windows-rootkit-dga-date-seed-chrfun]]——域名 DGA 家族；本卡是"不生成域名、直接生成 IP"的 IPGA 变体。
- 关联：[[code-analysis-reverse-windows-sage-ransomware-three-party-curve25519-chacha20]]（同家族加密方案）、[[code-analysis-reverse-windows-sage-chacha20-tail-c2-config-decrypt]]（同家族 C2 域名后缀解密）。
- 变体：同一 LCG 换常量/位宽即得不同 IP 空间；限速参数可调。
- 边界：IPGA 只决定"向哪些地址发"，真正 C2 是否在序列内、报文格式与应答协议需结合样本/抓包确认。

## 检测与防御

- 检测：主机在短时间内向大量离散公网 IP 的固定 UDP 端口（13655/0x3557）发送等长报文；目标地址呈 `A.B.0.C`（C∈0..3）规律；样本中存在 `socket(2,2,17)` + 0x2000 循环 + 0x3F390/111051 常量。
- 防御：边界防火墙默认拒绝可疑 UDP 出站；对高频 UDP 扫描型流量告警；威胁情报侧可按 IPGA 序列生成 IOC 列表做封禁/蜜罐。
- 取证：按序列回放匹配流量目标，定位真正应答的 C2 地址。
