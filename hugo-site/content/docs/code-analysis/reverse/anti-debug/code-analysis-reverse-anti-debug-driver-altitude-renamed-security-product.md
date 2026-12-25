---
id: code-analysis-reverse-anti-debug-driver-altitude-renamed-security-product
title: 驱动 altitude 指纹识别被重命名的安全产品：Sysmon 改名后仍暴露 385201
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: minifilter-altitude-security-product-fingerprint
tags:
- windows
- anti-analysis
- anti-sandbox
- edr
- sysmon
- minifilter
- altitude
- process-enumeration
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V954
  verified_at: '2026-11-18T05:43:34+08:00'
  notes: 已对照原文与图05-11核对：ProcessColor.cna/Seatbelt 进程枚举、sysmon64.exe 改名 foobar.exe、-d foobadrv 安装、tasklist 已看不到 sysmon、fltmc 仍显示 foobadrv altitude 385201、dir C:\Windows\foobadrv.sys 均与截图一致；WdFilter 328010 及 storqosflt 244000 等对照值逐项来自 fltmc 截图。修正：Sunburst 驱动哈希正文称13个而附录实列17条。未验证点：未在实机复现；无组件版本。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-driver-altitude-renamed-security-product/
draft: false
kb_aliases:
- 驱动 altitude 检测
- fltmc 识别杀软
- Sysmon 驱动 altitude
- 重命名 EDR 识别
- 进程服务驱动三路枚举
---

## 一句话结论

安全产品即使把进程名、服务名和驱动文件名全部改掉，minifilter 驱动注册的 altitude 仍然不变（Sysmon 为 385201）；用 `fltmc` 或注册表读取过滤驱动的 altitude，再对照产品-altitude 表，就能识别被重命名的 Sysmon/EDR。配合进程、服务、驱动文件三路枚举，可以在上线或执行载荷前判断目标主机是否部署安全软件。

## 原理

- Windows 过滤驱动（minifilter）在注册时由 INF/注册表分配 altitude，用来决定加载顺序和挂载位置；显示名、文件名、服务名都可以改，altitude 是产品功能的一部分，改动需要修改注册表/INF 并重启，成本和风险都高。
- `fltmc` 会列出过滤器名称、实例数、altitude 和 frame；Sysmon 的 `SysmonDrv` 为 385201，Defender 的 `WdFilter` 为 328010 等。
- 进程/服务名很容易被管理员重命名：把 `sysmon64.exe` 改为 `foobar.exe`、驱动改为 `foobadrv.sys` 后，`tasklist`/`tasklist /svc` 已经找不到 sysmon，但 `fltmc` 仍显示 385201，驱动文件也仍是同一产品。
- 只按进程名检测会漏掉改名、白加黑、服务伪装；把进程名、服务名、驱动文件路径/哈希与 altitude 组合，覆盖更稳。
- 成熟后门同样采用多路枚举：Sunburst 内置 137 个进程哈希及驱动/服务哈希黑名单（正文称 13 个驱动哈希，附录实列 17 条），说明单靠进程名名单不足以描述真实环境。

## 触发条件

- Windows 目标主机，攻击者或样本能执行命令/读取注册表（`fltmc` 列过滤器通常需要管理员权限）。
- 目的是判断是否存在 AV/EDR/分析工具，再决定执行载荷、延迟或更换规避手段。
- 安全产品使用 minifilter 且 altitude 保持默认部署值。

## 利用步骤

1. 进程与服务初筛：`tasklist /v`、`tasklist /svc`；红队可用 ProcessColor.cna 在 Cobalt Strike 中把 AV 进程标红，或用 Seatbelt 的 InterestingProcesses 枚举 defensive 进程。
2. 驱动枚举：执行 `fltmc` 查看过滤器名称、实例数与 altitude；也可用 `sc query type= driver` 或读取 `HKLM\SYSTEM\CurrentControlSet\Services\<驱动>\Instances`。
3. 按 altitude 对照产品：示例值包括 Sysmon 385201、WdFilter (Defender) 328010、storqosflt 244000、wcifs 189900、CldFlt 180451、FileCrypt 141100、luafv 135000、npsvctrig 46000、Wof 40700；实际环境需以自身基线核对。
4. 交叉验证驱动文件路径/哈希（如 `C:\Windows\SysmonDrv.sys`）与服务名，改名的驱动仍会命中同一 altitude 和文件特征。
5. 依据结果决定是否继续执行、延迟上线或更换工具链。

## PoC

```text
tasklist /svc | findstr /i sysmon
fltmc
dir C:\Windows\SysmonDrv.sys

# 把 sysmon 改名安装为 foobar 后：
tasklist /svc | findstr /i foobar    # 只能看到 foobar
fltmc                                 # 仍能看到 altitude 385201
```

## 变体与关联

- 驱动哈希黑名单（如 Sunburst 的 13 个安全驱动哈希）、服务哈希黑名单、进程哈希黑名单是同类多路检测，可与本卡的 altitude 指纹互补。
- 与只按进程名/窗口标题检测的卡片相比，altitude 抗改名；与探测驱动对象名（如 `\Driver\npf`）相比，altitude 不依赖对象名。
- 管理员修改 altitude（改 INF/注册表并重启）可以规避，但可能影响驱动加载顺序与系统稳定性。

## 检测与防御

- 蓝队：不要依赖改进程名隐藏 EDR；启用安全产品自保护与防篡改，定期校验驱动 altitude/哈希。
- 监控侦察行为：`fltmc`、`sc query type= driver`、服务注册表批量读取、`tasklist` 高频调用等，结合命令行与注册表访问日志告警。
- 资产盘点中维护产品-altitude 映射，发现未知 altitude 或已知 altitude 对应异常文件名时复核。
- 红队：枚举动作本身会留下命令行和注册表访问痕迹，控制调用频率并优先在低权限上下文完成。
