---
id: code-analysis-reverse-anti-debug-sunburst-multilayer-environment-gate
title: Sunburst 上线前九层环境自检：进程哈希、文件时间延迟、互斥管道、域/IP 与安全产品名单、厂商域名解析
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: sunburst-nine-layer-environment-gate
tags:
- windows
- anti-analysis
- anti-sandbox
- apt
- malware-analysis
- hash-blacklist
- named-pipe
- dormancy
affected_versions: SolarWinds Orion 2019.4.5200.9083（首个被感染版本，原文未给出结束版本）
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V954
  verified_at: '2026-11-18T05:43:36+08:00'
  notes: 已对照原文与图03/04/08/17核对：GetHash 常量14695981039346656037/1099511628211/6605813339339102567 与进程名哈希17291806236368054941、Random(288,336)小时、管道GUID、ReportStatus/Truncate、137进程哈希、域/IP分类名单、api.solarwinds.com 解析均与原文一致。affected_versions 核对：原文明确「感染的Origin软件第一个版本是2019.4.5200.9083」，卡内标注为首个被感染版本且原文未给结束版本，表述成立。修正：第8层驱动哈希正文称13个但附录/图08实列17条（原列表漏 groundling64），已按实列补全。未验证点：未运行样本或 patch 沙箱复现。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-sunburst-multilayer-environment-gate/
draft: false
kb_aliases:
- Sunburst 环境检测
- 九层环境检查
- SolarWinds 后门反沙箱
- 潜伏期文件时间检测
- 哈希黑名单反分析
---

## 一句话结论

Sunburst 后门在被宿主加载后并不立即上线，而是在 `OrionImprovementBusinessLayer.Initialize` 中串联九层环境自检：宿主进程名哈希、DLL 最后写入时间延迟约 12–14 天、命名管道互斥、产品配置状态、域黑名单、网卡 IP 分类名单、137 个进程哈希、安全驱动哈希名单（正文称 13 个，附录与反编译截图实列 17 条）以及厂商域名解析；全部通过才进入 C2 流程，任一项失败即延迟或永久退出，以避免在沙箱、分析机和厂商网络中触发。

## 原理

- **逐层门控**：九项检查共同构成一个“是否是真实受害环境”的判定，单项失败就静默退出或长期休眠，因此只满足一两个条件的沙箱无法观察到后续 C2 行为。
- **第 1 层 宿主进程哈希**：自定义哈希算法对当前进程名计算 64 位值，与硬编码 `17291806236368054941`（`SolarWinds.BusinessLayerHost.exe`）比较；算法为 FNV-1a 风格：初值 `14695981039346656037`，逐字节 `hash = (hash ^ b) * 1099511628211`，最后异或常量 `6605813339339102567`。确保恶意代码只在原厂宿主进程内运行。
- **第 2 层 文件时间延迟**：取执行中 DLL 的最后写入时间，加上 `Random(288, 336)` 小时（约 12–14 天）后与当前时间比较；只有 DLL 足够“老”才继续，使样本在植入或更新后潜伏约半个月，避开即时沙箱。
- **第 3 层 命名管道互斥**：使用固定 GUID 的命名管道作为单实例标记（反编译中为 `583da945-62af-10e8-4902-a8f205c72b2e`），避免同一主机重复执行或暴露多实例行为。
- **第 4 层 配置状态**：读取产品配置项 `ReportWatcherRetry` 的 `ReportStatus`，为 Truncate/3 时退出；复用合法产品的配置存储传递自身状态。
- **第 5 层 域黑名单**：对当前计算机所在域做哈希比对，命中 SolarWinds 内部/测试域（如 swdev.local、lab.local、lab.na、emea.sales、cork.lab、dev.local、dmz.local、pci.local、saas.swi、lab.rio、pac.lab 等）即退出；另有正则 `(?i)([^a-z]|^)(test)([^a-z]|$)` 排除测试域、`(?i)(solarwinds)` 排除厂商办公环境。
- **第 6 层 IP 分类名单**：检查第一个非回环、已启用网卡的 IP，按四类名单处理：内网/保留地址与已知托管网段为黑名单（命中即标记 Truncate 永不再上线），部分网段为等待名单，部分为白名单；用于识别沙箱、云分析环境和内部网络。
- **第 7 层 进程哈希黑名单**：内置 137 个分析工具、杀软与 EDR 进程的哈希，命中后还会尝试停止对应服务，确保当前机器没有安全分析活动。
- **第 8 层 驱动哈希黑名单**：内置安全产品驱动哈希，识别仅有驱动残留或进程被隐藏的环境。原文正文称 13 个，但附录与反编译截图（图08）实际列出 17 条：cybkerneltracker.sys、atrsdfw.sys、eaw.sys、rvsavd.sys、dgdmk.sys、sentinelmonitor.sys、hexisfsmonitor.sys、groundling32.sys、groundling64.sys、safe-agent.sys、crexecprev.sys、psepfilter.sys、cve.sys、brfilter.sys、brcow_x_x_x_x.sys、lragentmf.sys、libwamf.sys。
- **第 9 层 厂商域名解析**：解析 `api.solarwinds.com` 并检查返回 IP 是否符合预期，用于判断当前 DNS/网络是否仍处于厂商或特定企业环境。
- **隐藏手段**：DLL 由合法签名与合法宿主进程加载，恶意代码位于 6 层调用栈深处并由新线程调用 Initialize；常量字符串在 9 处使用哈希比较而非明文，降低静态扫描与流量特征命中率。

## 触发条件

- Windows 主机安装并运行 SolarWinds Orion，`SolarWinds.BusinessLayerHost.exe` 加载被篡改的 `SolarWinds.Orion.Core.BusinessLayer.dll`。
- 主机不是厂商/测试环境，域与 IP 不在黑名单，DLL 写入时间已超过约 12–14 天，环境中没有命中的分析工具/安全驱动。
- `api.solarwinds.com` 解析结果符合预期，进程配置状态允许继续。

## 利用步骤

1. 反编译 `SolarWinds.Orion.Core.BusinessLayer.dll`（C#/.NET），定位 `OrionImprovementBusinessLayer.Initialize` 与 `GetHash`。
2. 提取哈希算法常量（FNV 偏移、乘数、末尾异或值），对候选进程名、域名、服务名、驱动名计算哈希，还原各黑名单对应的明文。
3. 定位命名管道名、配置键 `ReportWatcherRetry`/`ReportStatus`、`api.solarwinds.com` 解析检查与 IP 名单表。
4. 画出九层判定顺序及失败动作（Truncate 永久退出、随机休眠、跳过），确认哪些是“一票否决”。
5. 分析/沙箱复现时满足或 patch 这些条件（宿主进程名、DLL 时间回拨到 14 天前、域/IP 不在名单、无分析工具、厂商域名解析可控），才能进入 C2 阶段观察后续行为。

## PoC

无独立可执行 PoC（恶意样本分析）。关键哈希逻辑如下（据反编译还原）：

```csharp
private static ulong GetHash(string s) {
    ulong num = 14695981039346656037UL;
    foreach (byte b in Encoding.UTF8.GetBytes(s)) {
        num = (num ^ b) * 1099511628211UL;
    }
    return num ^ 6605813339339102567UL;
}
// 进程名 SolarWinds.BusinessLayerHost.exe -> 17291806236368054941UL
```

## 变体与关联

- 与“恶意样本延迟执行与多信号条件触发”“银狐进程/窗口标题/杀软名单检测”等反沙箱卡同类，但本卡是九层组合，并专门规避厂商自身环境与内部测试域。
- 第 7/8 层与驱动 altitude 指纹卡互补：前者比对已知进程/驱动哈希，后者应对改名场景。
- 第 2 层用文件写入时间做潜伏判定，可与“外部时间 API 差值反沙箱”等时间类检测对照。

## 检测与防御

- 检测：命名管道 GUID `583da945-62af-10e8-4902-a8f205c72b2e`；合法签名 DLL 的哈希异常；DLL 文件时间被回拨或与构建时间不符；进程尝试停止安全服务；DNS 查询 `api.solarwinds.com` 后紧接 DGA 域名；对哈希常量做 YARA 规则。
- 防御：对已签名的厂商组件也做行为监控（签名不等于安全）；限制关键业务主机出网白名单；监控 Orion 进程的异常网络与注册表行为；及时升级/替换受影响版本。
- 应急：发现上述管道或哈希常量时按 Sunburst 家族排查同主机上的 TEARDROP 等后续载荷。
