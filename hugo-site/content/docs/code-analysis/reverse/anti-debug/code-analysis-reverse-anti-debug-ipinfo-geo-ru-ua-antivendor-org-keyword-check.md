---
id: code-analysis-reverse-anti-debug-ipinfo-geo-ru-ua-antivendor-org-keyword-check
title: 反沙箱：ipinfo.io/json 取出口 IP 的 country+org——country 为 ru/ua 才继续，再用 org 字段 Contains 匹配 23 个反厂商/云/托管关键字（cloud/hosting/eset/fireeye/kaspersky/ovh/hetzner 等），命中即中止
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: ipinfo-geo-antivendor-org-keyword-sandbox-check
tags:
- dotnet
- anti-sandbox
- anti-analysis
- geoip
- ipinfo
- antivendor
- malware
- evasion
- windows
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1451
  verified_at: '2026-12-21T03:35:07+08:00'
  notes: 已对照原文与图 05/06 反编译截图核对：CheckForGeoLocation 对 country 转小写等于 ru/ua 才继续并调 CheckForAntiVendors(ipSite.org)，org 小写 Contains 匹配 23 个关键字（图 06 列表 amazon…kaspersky 逐一核对一致）；已修正一句话结论中『上百个』为『内嵌的 23 个』。ipinfo.io 为第三方 IP 信息服务名，非来源/作者名；KB 先例保留服务名（ip-api.com 卡、ipinfo.io 在 defense/forensics 卡、VirusTotal/ngrok/Shodan 等均入 ID/正文），故保留并在 verify.json 说明。无版本号无 CVE，affected_versions 留空正确；非 DoS。dedup：与 ip-api.com/csv China 门控卡（无 org 维度）差异成立，并列保留。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-ipinfo-geo-ru-ua-antivendor-org-keyword-check/
draft: false
kb_aliases:
- CheckForGeoLocation
- CheckForAntiVendors
- ipinfo.io 反沙箱
- org 关键字 反厂商 沙箱
- 出口 IP 组织名 反分析
- GeoIP 国家 + 组织名 双重门控
---

## 一句话结论

.NET 样本通过 `ipinfo.io/json` 取本机出口 IP 的 `country` 与 `org` 字段：`country` 不是 `ru`/`ua` 就不算目标（中止）；是目标国后再用 `org` 字段对内嵌的 23 个反厂商/云/托管关键字（amazon、blue coat systems、cisco systems、cloud、data center、dedicated、eset, spol、fireeye、forcepoint、hetzner、hosted、hosting、leaseweb、microsoft、nforce、ovh sas、security、server、strong technologies、trend micro、blackoakcomputers、kaspersky、anonymous）做小写 Contains 匹配，命中即判为安全厂商/分析机/云主机环境而中止。

## 原理

- **CheckForGeoLocation（原文反编译截图）**：
  ```csharp
  IpSite ipSite = Program.CheckGeoInfo();   // 请求 ipinfo.io/json 解析 country/org
  if (ipSite != null)
  {
      if (ipSite.country.ToLowerInvariant() == "ru" || ipSite.country.ToLowerInvariant() == "ua")
          flag = true;
      if (flag)
          flag = Program.CheckForAntiVendors(ipSite.org);
  }
  ```
  异常（网络失败等）时 `flag = false`。
- **CheckForAntiVendors(string name)**：`if (source.Any((string t) => name.ToLowerInvariant().Contains(t.ToLowerInvariant()))) { result = false; }`——任意关键字被 `org` 包含即判失败（`catch` 同样置 false）。
- **为什么用 country + org 双重门控**：`ipinfo.io/json` 返回的 `org` 形如 `"AS16276 OVH SAS"`；沙箱、安全厂商分析集群、云服务器/VPS 的出口 IP 的 org 字段通常含 hosting/cloud/data center/server 或安全厂商名（eset、fireeye、kaspersky、trend micro 等）；只做国别判断拦不住“位于目标国的云沙箱”，加上 org 关键字过滤即可把云/托管/安全厂商网段筛掉。
- **定向性**：country 只放行 `ru`/`ua`，与攻击活动针对乌克兰（及俄罗斯）的目标一致；其他国家/地区直接退出，样本不执行。
- **为什么成立**：出口 IP 的注册组织（AS 名）由网络出口决定，分析基础设施通常寄生在云厂商/安全厂商网络中、难以伪装成普通住宅 IP；样本以一次 JSON API 请求即可拿到这两项。
- **代价**：启动即访问 ipinfo.io 是明显网络行为；断网/API 失败即退出；对目标国住宅 IP 上的分析环境无效。

## 触发条件

- .NET 样本可出网访问 `ipinfo.io/json`（或等价 IP 信息 API）。
- 目标为俄/乌地区用户（country 放行 ru/ua）。
- 分析环境的出口 IP 属于云厂商/托管商/安全厂商（org 命中关键字）或在非 ru/ua 国家。

## 利用步骤

1. 请求 `ipinfo.io/json`（本文样本的 CheckGeoInfo），解析 `country`、`org`。
2. `country` 不转小写后等于 `ru`/`ua` → `flag=false`，退出。
3. `org` 转小写后与关键字数组做 `Contains` 匹配，命中任一 → 退出。
4. 两项都通过才继续后续解密/执行。

## PoC

```csharp
private static bool CheckForGeoLocation()
{
    bool flag = false;
    try
    {
        IpSite ipSite = Program.CheckGeoInfo();          // ipinfo.io/json -> country/org
        if (ipSite != null)
        {
            if (ipSite.country.ToLowerInvariant() == "ru" || ipSite.country.ToLowerInvariant() == "ua")
            {
                flag = true;
            }
            if (flag)
            {
                flag = Program.CheckForAntiVendors(ipSite.org);
            }
        }
    }
    catch (Exception)
    {
        flag = false;
    }
    return flag;
}

private static bool CheckForAntiVendors(string name)
{
    bool result = true;
    string[] source = new string[]
    {
        "amazon", "anonymous", "blue coat systems", "cisco systems", "cloud",
        "data center", "dedicated", "eset, spol", "fireeye", "forcepoint",
        "hetzner", "hosted", "hosting", "leaseweb", "microsoft", "nforce",
        "ovh sas", "security", "server", "strong technologies",
        "trend micro", "blackoakcomputers", "kaspersky"
    };
    try
    {
        if (source.Any((string t) => name.ToLowerInvariant().Contains(t.ToLowerInvariant())))
        {
            result = false;
        }
    }
    catch (Exception)
    {
        result = false;
    }
    return result;
}
```

## 变体与关联

- 关联：[[code-analysis-reverse-anti-debug-ip-geolocation-country-sandbox-check]]（同主题另一实现：ip-api.com/csv 匹配 China，无 org 反厂商维度）、[[code-analysis-reverse-anti-debug-getkeyboardlayoutlist-cis-language-gate]]、[[code-analysis-reverse-anti-debug-dotnet-random-domain-http-fakenet-check]]、[[code-analysis-reverse-anti-debug-sandbox-username-list-cuckoo-andy-gate]]。
- 变体：换 ip-api.com / ip.sb 等 API；org 字段也可换 ASN/ISP 关键字；国家列表可扩到 CIS 多国；与语言门控（俄/乌键盘布局）、FakeNet 探测组合成完整环境门控。
- 边界：目标国住宅 IP 上的分析环境通过；断网/API 异常直接退出（样本无行为）；关键字匹配为小写 Contains，可能误伤名称含 "server"/"security" 的普通 ISP/公司网段。

## 检测与防御

- 分析环境：出口用非云、非安全厂商 org 的 IP（住宅代理/本地线路）并在目标国；避免 org 含 hosting/cloud/server/security 等关键字。
- 检测：样本启动即请求 ipinfo.io / IP 信息 API 并伴随退出行为；提取样本内的厂商/云关键字数组作为 IOC。
- 防御：对恶意样本分析平台做好网络出口伪装；企业侧可对访问 IP 信息 API 的异常进程做告警。
