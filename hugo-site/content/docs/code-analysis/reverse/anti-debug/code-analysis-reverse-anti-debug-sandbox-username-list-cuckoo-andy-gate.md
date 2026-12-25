---
id: code-analysis-reverse-anti-debug-sandbox-username-list-cuckoo-andy-gate
title: 反沙箱：取当前用户名与沙箱默认账户名单（ANDY/COMPUTERNAME/CUCKOO/SANDBOX/NMSDBOX/WILBERT-SC/JOHN 等）忽略大小写精确比对，命中即中止
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: sandbox-default-username-blacklist-gate
tags:
- dotnet
- anti-sandbox
- anti-analysis
- username
- blacklist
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
  verified_at: '2026-12-21T03:34:58+08:00'
  notes: 已对照原文与图 08 反编译截图核对：CheckForSandboxUserNames 名单 ANDY/COMPUTERNAME/CUCKOO/SANDBOX/NMSDBOX/XXXX-OX/CWSX/WILBERT-SC/XPAMAST-SC/ANTONY/JOHN 共 11 项，PCAccountHelperEx.GetUserName().ToUpperInvariant() 后 string.Equals(..., InvariantCultureIgnoreCase) 精确比对，命中或异常 result=false；原文语境为方法4 特定用户名检查。无版本号无 CVE，affected_versions 留空正确；非 DoS、无『未打通』；卡内无来源/作者名。dedup：无同名单既有卡，与 FakeNet/ipinfo/宏进程名名单卡实现不同，并列保留。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-sandbox-username-list-cuckoo-andy-gate/
draft: false
kb_aliases:
- CheckForSandboxUserNames
- 沙箱用户名黑名单
- CUCKOO SANDBOX 用户名 检测
- 沙箱默认账户 反分析
- 用户名 精确比对 反沙箱
---

## 一句话结论

.NET 样本读取当前登录用户名（`PCAccountHelperEx.GetUserName()` 转大写后），与内嵌的沙箱/自动化分析系统常用账户名黑名单（ANDY、COMPUTERNAME、CUCKOO、SANDBOX、NMSDBOX、XXXX-OX、CWSX、WILBERT-SC、XPAMAST-SC、ANTONY、JOHN）做忽略大小写的精确相等比较，命中就判为分析环境并中止；取用户名抛异常也按命中处理。

## 原理

- **为什么要查用户名**：自动化恶意软件分析系统（如 Cuckoo Sandbox 等）通常以固定/默认用户上下文运行样本；攻击者把这些公开的默认用户名硬编码成黑名单，成本极低。
- **原文反编译代码**：
  ```csharp
  string strName = PCAccountHelperEx.GetUserName().ToUpperInvariant();
  if (source.Any((string t) => string.Equals(strName, t, StringComparison.InvariantCultureIgnoreCase)))
  {
      result = false;
  }
  ```
  其中 `source` 为字符串数组：`"ANDY"`, `"COMPUTERNAME"`, `"CUCKOO"`, `"SANDBOX"`, `"NMSDBOX"`, `"XXXX-OX"`, `"CWSX"`, `"WILBERT-SC"`, `"XPAMAST-SC"`, `"ANTONY"`, `"JOHN"`。
- **判定逻辑**：`result` 默认 true（正常用户）；任一精确相等（忽略大小写）即 `result = false` 中止。`catch (Exception) { result = false; }`——获取用户名失败同样视为可疑环境。
- **精确等值而非子串**：名字必须等于名单项才命中，普通用户名（如 john123）不会误伤；名单里混有 `COMPUTERNAME`（误把主机名当用户名）等样本作者自己的写法。
- **为什么成立**：分析环境的用户配置难以逐样本随机化；这是“环境指纹黑名单”里最便宜的一类检查。若沙箱改为非默认用户名（如普通英文名或随机串），该检查就失效。
- **原文语境**：属于该攻击活动反沙箱“方法 4：特定用户名检查”。

## 触发条件

- .NET 样本在载荷解密/执行前做环境检查。
- 分析环境/沙箱使用名单内的默认用户名（cuckoo、sandbox、andy 等）。
- 目标机上样本以普通用户身份运行（非名单内）。

## 利用步骤

1. 启动时取当前用户名（`GetUserName` 一类 API）并统一大小写。
2. 与硬编码的沙箱默认用户名名单做忽略大小写精确比较。
3. 命中或取用户名异常 → 判定分析环境，停止后续载荷行为；否则继续。

## PoC

```csharp
public static bool CheckForSandboxUserNames()
{
    bool result = true;
    string[] source = new string[]
    {
        "ANDY", "COMPUTERNAME", "CUCKOO", "SANDBOX", "NMSDBOX",
        "XXXX-OX", "CWSX", "WILBERT-SC", "XPAMAST-SC", "ANTONY", "JOHN"
    };
    try
    {
        string strName = PCAccountHelperEx.GetUserName().ToUpperInvariant();
        if (source.Any((string t) => string.Equals(strName, t, StringComparison.InvariantCultureIgnoreCase)))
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

- 关联：[[code-analysis-reverse-anti-debug-python-stealer-blacklist-environment-gate-decoy-animation]]（用户名/主机名/硬件 ID 黑名单门控 + 诱饵动画）、[[pentest-c2-grandoreiro-loader-victim-validation-anti-sandbox]]（主机/用户/OS/AV/国家比对）、[[code-analysis-reverse-anti-debug-ip-geolocation-country-sandbox-check]]、[[code-analysis-reverse-anti-debug-dotnet-random-domain-http-fakenet-check]]。
- 变体：改成 Contains 子串匹配会扩大误伤；名单可扩充主机名、计算机名、域用户；也可与 `Environment.UserName`、WMI `Win32_ComputerSystem.UserName` 组合。
- 边界：沙箱使用非默认用户名即绕过；多用户环境下分析账户命名无关则失效；名单依赖公开沙箱默认值。

## 检测与防御

- 沙箱/分析机：不要用 cuckoo/sandbox/andy 等默认用户名，样本分析前改随机/普通用户名，并避免用户名出现在样本可见特征里。
- 分析者：从样本字符串中提取用户名/主机名黑名单作为 IOC；关注 `GetUserName` 后紧接退出逻辑的调用序列。
- 防御：企业终端可监控非常规命名分析机的行为；EDR 检测读取用户名后短时间自终止的样本模式。
