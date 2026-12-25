---
id: code-analysis-reverse-anti-debug-dotnet-random-domain-http-fakenet-check
title: 反沙箱/反 FakeNet：.NET 下载器对随机域名发 HTTP GET（http://<随机>.org/<随机>.html），正常互联网必然 WebException 才算通过，能拿到响应即判定模拟网络
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: dotnet-random-domain-http-fakenet-check
tags:
- dotnet
- anti-sandbox
- anti-analysis
- fakenet
- network-check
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
  verified_at: '2026-12-21T03:34:54+08:00'
  notes: 已对照原文与图 07 反编译截图核对：CheckForFakeAddress 用 WebRequest.Create(string.Concat(new[]{"http://", RandomizeText(5,50), ".org/", RandomizeText(10,32), ".html"})).GetResponse()，catch(WebException){result=true}，能拿到响应即判模拟网络；原文语境为方法3 模拟网络环境检查。无版本号无 CVE，affected_versions 留空正确；非 DoS、无『未打通』；卡内无来源/作者名。dedup：与 VBA 宏 WMI Win32_PingStatus FakeNet 检测卡、用户名名单卡、ipinfo 卡为不同实现，并列保留。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-dotnet-random-domain-http-fakenet-check/
draft: false
kb_aliases:
- CheckForFakeAddress
- 随机域名 反 FakeNet
- FakeNet-NG 检测
- WebRequest 随机域名 异常 反沙箱
- 随机域名 HTTP 探测 模拟网络
---

## 一句话结论

.NET 样本在载荷阶段前用 `WebRequest` 访问运行期随机生成的域名 `http://<5~50 位随机串>.org/<10~32 位随机串>.html`：正常互联网里该域名必然不存在、请求抛 `WebException`（函数返回 true 表示通过）；而 FakeNet-NG 一类会劫持 DNS/HTTP 对所有域名做模拟应答的分析网络能返回响应、不抛异常，样本据此判定处在模拟网络并中止执行。

## 原理

- **代码（原文反编译截图）**：`((HttpWebRequest)WebRequest.Create(string.Concat(new string[]{ "http://", FakesHelper.RandomizeText(5, 50), ".org/", FakesHelper.RandomizeText(10, 32), ".html" }))).GetResponse();`，包在 try 里，`catch (WebException) { result = true; }`，最后 `return result;`。
- **判定逻辑是反的**：`result` 默认 false。正常环境中随机域名不存在 → DNS 解析失败 → `GetResponse()` 抛 `WebException` → `result = true`（“地址是假的”，正常网络，继续）。若请求成功拿到 HTTP 响应（FakeNet-NG 等模拟网络为观察样本会对任意域名返回伪造应答），不进 catch → `result` 仍为 false → 判定为分析环境。
- **为什么随机化**：域名与路径长度随机（5–50 / 10–32 字符）、后缀用 `.org` 和 `.html`，既避免命中真实站点，又让样本每次的请求都不同，静态 IOC 很难拉黑；正常网络下必然失败，模拟网络有没有这个域名都会“成功”。
- **为什么成立**：自动化分析环境常用 FakeNet 这类工具模拟全部网络以延续样本行为；这类工具有“任何域名都答”的特征，样本用一个正常必失败的网络请求即可反向识别。
- **副作用**：样本启动即向外发起随机域名 DNS/HTTP 请求，本身就是明显的行为特征；断网环境中 `GetResponse` 同样抛 `WebException` 会被当作“正常”，因此通常还会配合其他连通性/国别门控。
- **原文语境**：该方法属于该攻击活动反沙箱“方法 3：模拟网络环境检查”。

## 触发条件

- .NET 样本，可在载荷解密/执行前执行网络探测；主机可出网（或能解析 DNS）。
- 分析环境使用 FakeNet-NG 等“全应答”模拟网络工具（对所有域名伪造响应）。
- 正常用户环境 DNS 对随机域名返回 NXDOMAIN（而非被运营商劫持成广告页）。

## 利用步骤

1. 用随机函数生成域名与路径：`FakesHelper.RandomizeText(5, 50) + ".org/" + FakesHelper.RandomizeText(10, 32) + ".html"`。
2. `WebRequest.Create("http://" + ...).GetResponse()` 发请求。
3. 捕获 `WebException` → 判为真实网络继续；无异常（拿到响应）→ 判为模拟网络，停止后续载荷行为。

## PoC

```csharp
private static bool CheckForFakeAddress()
{
    bool result = false;
    try
    {
        ((HttpWebRequest)WebRequest.Create(string.Concat(new string[]
        {
            "http://",
            FakesHelper.RandomizeText(5, 50),
            ".org/",
            FakesHelper.RandomizeText(10, 32),
            ".html"
        }))).GetResponse();
    }
    catch (WebException)
    {
        result = true;   // 随机域名解析失败 = 真实网络
    }
    return result;       // 能拿到响应 = 模拟网络，返回 false
}
```

## 变体与关联

- 关联：[[code-analysis-reverse-anti-debug-vba-macro-wmi-pingstatus-fakenet-domain-check]]（同主题另一实现：VBA 宏用 WMI Win32_PingStatus 解析固定不存在的域判断 FakeNet，并顺带判断是否入域）、[[code-analysis-reverse-anti-debug-sandbox-fingerprint-collect-dnslog]]（沙箱指纹外带 DNSLOG）。
- 变体：固定域名（如不存在的微软域）+ ping/解析判断；用 `Dns.GetHostEntry` 或 socket connect 代替 HTTP；把探测结果 Bootstrap 到后续门控。
- 边界：运营商 DNS 劫持（NXDOMAIN 被替换成广告页）会造成误判；断网/防火墙拦截也会抛 WebException 被当成“正常”；只拦 HTTP 不拦 DNS 的沙箱能骗过该检查。

## 检测与防御

- 检测：样本启动早期出现对随机字符串域名（长度随机、`.org/<随机>.html`）的 DNS/HTTP 请求，或短时间后即退出；同一进程出现“随机域名请求 → 退出/无后续行为”的模式。
- 沙箱侧：让随机不存在域名正常返回 NXDOMAIN（不无条件应答），或对非白名单域名一律失败模拟；区分“真实 DNS 失败”和“FakeNet 应答”。
- 防御：出网白名单、DNS 日志审计；不要把 FakeNet 设为对任意域名应答。
