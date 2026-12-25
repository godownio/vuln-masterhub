---
id: defense-hardening-windows-sedebugprivilege-remove-mimikatz
title: 清空「调试程序」用户权限阻断 mimikatz privilege::debug：无 SeDebugPrivilege 时 RtlAdjustPrivilege 报 c0000061
type: scenario
domain: defense
path: defense/hardening
technique: windows-sedebugprivilege-removal-block-mimikatz
tags:
- windows
- hardening
- credential-access
- mimikatz
- lsass
- privilege
- group-policy
- defense
cve: []
severity: low
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V906
  verified_at: '2026-11-17T13:52:25+08:00'
  notes: 已对照原文与图01-05核对：默认Administrators持调试程序权限时privilege::debug成功(Privilege '20' OK)，组策略清空后报ERROR kuhl_m_privilege_simple ; RtlAdjustPrivilege (20) c0000061；命令、注册表/策略路径与效果描述一致；未验证点：域GPO下发与gpupdate/force路径原文未实测，属常规加固建议
url: /docs/defense/hardening/defense-hardening-windows-sedebugprivilege-remove-mimikatz/
draft: false
kb_aliases:
- 调试程序权限清空
- SeDebugPrivilege 移除
- privilege::debug 失败
- RtlAdjustPrivilege c0000061
- 用户权限分配 调试程序
- mimikatz 提权失败
---

## 一句话结论

在本地安全策略/组策略的「用户权限分配 → 调试程序」（SeDebugPrivilege）中清空 Administrators，使管理员令牌不再持有该权限后，mimikatz 的 `privilege::debug` 会在 `RtlAdjustPrivilege(SeDebugPrivilege)` 处直接失败并报 `ERROR kuhl_m_privilege_simple ; RtlAdjustPrivilege (20) c0000061`，无法取得打开 LSASS 所需的调试权限，后续 `sekurlsa::*` 凭据读取随之失效。

## 原理

- 调试权限（SeDebugPrivilege）允许进程打开并调试原本无权访问的进程，包括以 SYSTEM 运行的受保护服务进程。LSASS 保存登录凭据，读取其内存需要 `PROCESS_VM_READ` 等访问权，默认只有持有 SeDebugPrivilege 的管理员或 SYSTEM 才具备该能力，这也是 mimikatz 抓哈希必须先管理员运行的原因。
- mimikatz `privilege::debug` 的实现就是对自己的令牌调用 `RtlAdjustPrivilege(20, TRUE, FALSE, &old)` 启用 SeDebugPrivilege（20 即该权限的 LUID 编号）。该权限来自「用户权限分配」策略：默认本地/域策略把「调试程序」授予 Administrators，所以普通管理员能提权成功。
- 当策略把「调试程序」设为空（不再授予任何账户）时，管理员登录令牌中不包含 SeDebugPrivilege。启用一个令牌中不存在的权限会返回 `STATUS_PRIVILEGE_NOT_HELD (0xC0000061)`，mimikatz 打印上述错误，调试权限提升失败。
- 没有该权限，mimikatz 打开 LSASS 进程会因访问被拒而失败，`sekurlsa::logonpasswords`、`lsadump::*` 等依赖进程/注册表高权访问的模块都用不了，从而阻断「管理员登录即可抓凭据」的路径。
- 策略优先级：本地策略 < 站点策略 < 域策略 < OU 策略（冲突时高优先级生效，不冲突时合并）。因此域内必须用域/OU GPO 统一清空，并锁定本地策略修改权限，否则目标机本地管理员还能在本地策略里把 Administrators 加回。

## 触发条件

- 在目标主机（或所在域的 GPO）把「调试程序」用户权限删除到空，并使策略对目标管理员账户生效（`gpupdate /force` 或重新登录生成新令牌）。
- 目标账户的其他途径也不能拿到该权限：SYSTEM 账户、以 SYSTEM 运行的服务/计划任务天然具备 SeDebugPrivilege，不受此策略影响。
- 本地管理员若仍有权编辑本地安全策略，或能创建以 SYSTEM 运行的服务/计划任务、加载驱动，就能恢复等价能力；该加固是提高门槛，不是隔离恶意管理员的边界。

## 利用步骤

1. 单机：`secpol.msc` → 本地策略 → 用户权限分配 → 「调试程序」，删除 Administrators，确认列表为空。
2. 域内加固：组策略管理 → 计算机配置 → Windows 设置 → 安全设置 → 本地策略 → 用户权限分配 → 「调试程序」，定义为空；把 GPO 链接到目标 OU，确认优先级高于任何重新授予该权限的策略。
3. 生效：`gpupdate /force` 或重启，使账户令牌重新生成。
4. 验证：在目标机管理员命令行执行 `whoami /priv`，确认列表中没有 `SeDebugPrivilege`；运行 mimikatz 执行 `privilege::debug`，观察返回 `ERROR kuhl_m_privilege_simple ; RtlAdjustPrivilege (20) c0000061`。
5. 复核边界：确认本地管理员不能自行打开 `secpol.msc` 修改该权限（本地策略写权限受控），并评估服务创建、驱动加载等 SYSTEM 等价路径是否已被其他控制覆盖。

## PoC

```text
:: 管理员命令行：确认当前令牌是否持有调试权限
whoami /priv | findstr /i "SeDebugPrivilege"
:: 策略清空后应无输出

mimikatz # privilege::debug
ERROR kuhl_m_privilege_simple ; RtlAdjustPrivilege (20) c0000061
```

## 变体与关联

- 变体：同时收紧 SeBackupPrivilege、SeRestorePrivilege、SeTakeOwnershipPrivilege、SeLoadDriverPrivilege 等管理员高危权限，缩小管理员令牌的攻击面。
- 关联：与 WDigest 明文缓存、LSASS dump 类卡片互为攻防两面；即使移除调试权限，SYSTEM 权限的代码（服务、驱动、内核漏洞）仍可读取 LSASS，需要配合 LSA Protection（RunAsPPL）与 Credential Guard。
- 关联：Protected Users 组从凭据类型层面限制高权账户（禁 NTLM/明文缓存），与本卡的权限收敛互补。
- 边界：该策略只影响「账户是否被授予调试权限」，无法阻止已取得 SYSTEM 的攻击者；本地管理员可改本地策略或创建 SYSTEM 服务时防护失效。

## 检测与防御

- 检测：`whoami /priv`/令牌权限变化审计（4703、4672）；组策略/本地策略中「调试程序」被重新授予的变更；mimikatz 访问 LSASS 的句柄与进程行为（EDR/Sysmon）。
- 防御：域 GPO 强制「调试程序」为空并锁定本地策略编辑权限；限制本地管理员数量并用 LAPS 管理口令；开启 LSA Protection 与 Credential Guard；对 LSASS 句柄访问与凭据导出行为告警。
