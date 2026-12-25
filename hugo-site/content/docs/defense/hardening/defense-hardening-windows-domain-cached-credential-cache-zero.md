---
id: defense-hardening-windows-domain-cached-credential-cache-zero
title: 交互式登录缓存次数设为 0 使 mimikatz lsadump::cache 无 DCC2 凭据可抓：代价是域控不可达时域用户无法登录
type: scenario
domain: defense
path: defense/hardening
technique: windows-dcc-cache-count-zero-hardening
tags:
- windows
- hardening
- active-directory
- credential-access
- mscache
- dcc2
- mimikatz
- group-policy
cve: []
severity: low
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V906
  verified_at: '2026-11-17T13:52:27+08:00'
  notes: 已对照原文与图14-18核对：缓存次数默认10(图14)、改0后域控不可达登录失败(图17)、SYSTEM下lsadump::cache仅输出LSA Key无缓存条目(图18)；DCC2/PBKDF2 10240次迭代与图18 Iteration default(10240)一致，CachedLogonsCount注册表项与hashcat 2100属标准补充；未验证点：原文称默认10时可抓cache但图15实为sekurlsa::wdigest明文输出，图文不完全对应，卡片未引用该截图
url: /docs/defense/hardening/defense-hardening-windows-domain-cached-credential-cache-zero/
draft: false
kb_aliases:
- 域缓存凭据
- Domain Cached Credentials
- DCC2/mscache v2
- 缓存次数设为0
- CachedLogonsCount
- lsadump::cache 无结果
---

## 一句话结论

把「交互式登录: 之前登录到缓存的次数（域控制器不可用）」从默认 10 改为 0 后，域成员不再把域账户的派生凭据写入 `HKLM\SECURITY\Cache`（mscache/DCC2），攻击者即使提权到 SYSTEM 运行 mimikatz `lsadump::cache` 也抓不到可离线破解的缓存哈希；代价是域控制器不可达时，域用户无法再依靠缓存登录本机。

## 原理

- 域缓存凭据（Domain Cached Credentials，DCC，又称 mscache）：域成员在域控可达时交互登录，LSASS 会缓存该域账户的口令派生材料，供域控不可达时离线校验登录。缓存位于 `HKLM\SECURITY\Cache`（默认仅 SYSTEM 可读），默认缓存 10 条。
- 代际：XP/2003 时代为第一代 DCC；Vista/Server 2008 之后为第二代 DCC2（mscache v2），基于 PBKDF2 派生、默认迭代 10240 次，不能直接用于 Pass-the-Hash，只能离线破解还原口令后复用。
- mimikatz `lsadump::cache` 以 SYSTEM 权限读取 LSA 密钥并解密 `SECURITY\Cache`，输出缓存条目（域名、用户名、DCC2 哈希）。它与 `sekurlsa::*` 的数据源不同：后者读 LSASS 进程内的当前登录会话，前者读磁盘上的缓存凭据库。
- 缓存条数由安全策略「交互式登录: 之前登录到缓存的次数（域控制器不可用）」控制，对应注册表 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\CachedLogonsCount`。设为 0 后新登录不再写缓存，`lsadump::cache` 输出为空。
- 副作用：缓存正是域用户在域控不可达时的离线登录依据；设为 0 后，断网/域控故障时域账户登录会失败（提示无可用登录服务器）。这是该加固的可用性代价，需要按组织场景权衡。
- 边界：该策略只影响域缓存凭据；本地账户凭据仍保存在 SAM，`sekurlsa::*` 在线内存抓取、DCSync、LSASS dump 也不受其约束。

## 触发条件

- 通过本地安全策略或域 GPO 把「之前登录到缓存的次数」设为 0，并使策略覆盖目标主机（域 GPO 优先级高于本地策略）。
- 策略生效后发生新的登录；已存在的缓存条目不会因策略变更立刻消失，需要重启/重新登录后验证效果。
- 组织接受域控不可达时域用户无法登录的可用性损失；对需要离线办公的终端应改用其他方案而不是简单归零。

## 利用步骤

1. 单机：`secpol.msc` → 本地策略 → 安全选项 → 「交互式登录: 之前登录到缓存的次数（域控制器不可用）」，把 10 改为 0。
2. 域内加固：组策略管理 → 计算机配置 → Windows 设置 → 安全设置 → 本地策略 → 安全选项 → 同一项设为 0，链接到目标 OU。
3. 等效注册表（管理员）：`reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v CachedLogonsCount /t REG_SZ /d 0 /f`。
4. 重启或重新登录使策略生效。
5. 验证：断开域控后用域账户登录，应提示无可用登录服务器而失败；改用本地管理员登录并提权到 SYSTEM，运行 mimikatz `privilege::debug` + `lsadump::cache`，输出中应没有任何 mscache 缓存条目。
6. 回退：按组织策略把缓存次数恢复为所需值（默认 10），或仅在不需要离线登录的高风险终端上启用本加固。

## PoC

```text
:: 查看/修改缓存次数（注册表等效项）
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v CachedLogonsCount
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v CachedLogonsCount /t REG_SZ /d 0 /f

:: SYSTEM 权限下验证缓存凭据是否还可抓取
mimikatz # privilege::debug
mimikatz # lsadump::cache
:: 缓存次数=0 时无任何缓存凭据条目输出
```

## 变体与关联

- 攻击面：缓存次数未归零时，`lsadump::cache` 可提取 mscache v2 哈希，使用 hashcat 模式 2100 离线破解；弱口令/口令复用时破解结果可直接用于域内横向与 RDP。
- 关联：WDigest 明文缓存、LSASS dump、Credential Guard 等凭据防护；Protected Users 组限制高权账户凭据类型。
- 边界：该加固不防本地 SAM 与 LSASS 内存抓取；已控制域控的攻击者可直接 DCSync 获取凭据，无需依赖本机缓存；缓存次数归零会牺牲域用户离线登录能力。

## 检测与防御

- 检测：`CachedLogonsCount`/安全选项变更（策略审计与注册表监控）；SYSTEM 上下文启动 mimikatz、读取 `SECURITY` hive 的行为；域用户离线登录失败事件异常增多。
- 防御：域 GPO 统一设置缓存次数（0 或经评估的最小值）并锁定本地策略修改权限；对高风险终端与域管账户启用 Protected Users；部署 Credential Guard 与 LSA Protection；减少域管在普通终端交互登录、避免口令复用。
