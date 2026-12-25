---
id: defense-hardening-credential-guard-hash-extraction-boundary
title: Credential Guard 哈希防护边界：域凭据移入 LSAISO 但 SAM 不受保护，Win10 Pro 实测未生效，且禁用 NTLMv1 使 Internal Monologue 失效
type: scenario
domain: defense
path: defense/hardening
technique: credential-guard-hash-extraction-boundary
tags:
- windows
- credential-guard
- wdcg
- lsaiso
- vbs
- credential-protection
- pass-the-hash
- hash-extraction
- hardening
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1229
  verified_at: '2026-12-14T07:33:27+08:00'
  notes: 已对照原文4.3节、图08与图10可行性矩阵核对；LSAISO隔离占位、SAM不受保护、Pro版实测未生效、禁用NTLMv1副作用均一致；confidence medium符合单篇实测
url: /docs/defense/hardening/defense-hardening-credential-guard-hash-extraction-boundary/
draft: false
kb_aliases:
- Credential Guard 防护边界
- WDCG 不保护 SAM
- LSAISO 与 LSASS 哈希
- Credential Guard 实测效果
- Credential Guard 与 Pass-the-Hash
- Credential Guard NTLMv1
---

## 一句话结论

Windows Defender Credential Guard（WDCG）用基于虚拟化的安全把 LSASS 中的域 NTLM/Kerberos 派生凭据移入隔离进程 LSAISO，使管理员/SYSTEM 从 LSASS 只能读到 `LSA Isolated Data: NtlmHash`；但它不保护 SAM、也不保护已登录本地账户的 LSASS 数据，且原文在 Windows 10 Pro v1903 上实测启用后未观察到实际防护效果（域哈希仍可提取、Internal Monologue 仍可拿 NTLMv1），同时它禁用 NTLMv1 的副作用会让 Internal Monologue 失效——部署时应把它当作分层防护的一环并逐机验证，而不是 PtH 的终结方案。

## 原理

- **保护机制**：WDCG 依赖 VBS（虚拟化安全，Hyper-V 平台）创建隔离的 LSA 进程 LSAISO，只有受信任的特权应用能访问其中的机密；LSASS 内存中的域凭据被替换为占位数据（Mimikatz 显示 `LSA Isolated Data: NtlmHash`），因此即使以 admin/SYSTEM 读 LSASS 也拿不到域 NTLM 哈希与 Kerberos 派生凭据。
- **不保护 SAM**：SAM 数据库中的本地账户与 Microsoft 账户 NT 哈希不受 WDCG 保护，`lsadump::sam` 仍能读取；原文测试中启用 WDCG 的主机上本地账户哈希仍可从 SAM 与 LSASS 提取。
- **原文可行性矩阵（Windows 10 v1903）**：无 WDCG 时，本地账户的 SAM/LSASS/NTLMv1 提取均可行；域账户 SAM 提取不可行（域哈希本就不在 SAM）、LSASS/NTLMv1 可行；Microsoft 账户 SAM/LSASS 可行、NTLMv1 不可行。启用 WDCG（Education）后，域账户三项全部不可行；本地账户 SAM 与 LSASS 仍可行、NTLMv1 不可行；Microsoft 账户仅 SAM 可行。
- **功能副作用**：WDCG 会禁用 NTLMv1、DES 与无约束委派等旧能力，可能影响兼容性；对攻击方而言 NTLMv1 被禁使 Internal Monologue 只能产出 NTLMv2（无法直接还原 NT 哈希）。
- **Win10 Pro 实测差异**：原文在 Windows 10 Pro v1903 上启用 WDCG（msinfo32 与 Device Guard 就绪工具显示其运行）后，`sekurlsa::logonpasswords` 仍能取到已登录域账户哈希，Internal Monologue 仍能提取 NTLMv1，与 Education 版结果不同；作者判断在 Pro 上 WDCG 对 PtH 未产生防护效果。该差异可能与版本/配置有关，需按环境复测。
- **仍有绕过面**：WDCG 不防交互式登录时的凭据截获，自定义 SSP/AP 可在 `SpAcceptCredentials` 拿到明文口令（见关联卡）；因此即使 WDCG 生效，凭据仍可能以明文形式泄露。
- **为什么值得建卡**：很多组织认为“启用 WDCG 即终结 PtH”，实际 SAM 本地管理员哈希复用、Pro 版未生效、以及明文截获路径都会保留横向移动能力。

## 触发条件（评估场景）

- 需要评估 Windows 10 环境对凭据窃取/PtH 的防护现状：确认系统版本（Pro 与 Enterprise/Education 的差异）、WDCG 是否实际运行、账户类型分布（本地/域/Microsoft）。
- 攻击者已获得主机管理员/SYSTEM：在 WDCG 生效的机器上域凭据受保护，但 SAM 与本地账户 LSASS 数据仍可读，Internal Monologue 失效。
- 主机具备 VBS/虚拟化支持（WDCG 的部署前提）。

## 验证与评估步骤

1. 确认 WDCG 状态：`msinfo32` 的“基于虚拟化的安全性”、Device Guard/Credential Guard 硬件就绪工具、注册表 `HKLM\SYSTEM\CurrentControlSet\Control\LSA\LsaCfgFlags` 等。
2. 在测试机执行 `mimikatz # sekurlsa::logonpasswords`：WDCG 生效时，已登录域账户应显示 `LSA Isolated Data: NtlmHash`；本地账户仍显示可读 NTLM。
3. 执行 `mimikatz # lsadump::sam`：无论 WDCG 是否启用，本地/Microsoft 账户哈希都应可读（WDCG 不保护 SAM）。
4. 分别在 Pro 与 Enterprise/Education 上重复第 2、3 步：原文发现 Pro 上 WDCG 可能未产生实际效果，不能只看“已启用”状态。
5. 在无 WDCG 机器上运行 Internal Monologue 应得到 NTLMv1；WDCG 生效机器上应只能得到 NTLMv2。
6. 把上述结果映射到资产清单，评估哪些主机仍暴露可复用的本地管理员哈希。

## PoC

无攻击 PoC（本卡为防护边界评估卡）。验证命令：

```text
mimikatz # sekurlsa::logonpasswords
mimikatz # lsadump::sam
```

判定要点：域账户出现 `LSA Isolated Data: NtlmHash` 表示 LSASS 侧受保护；本地账户哈希仍可见表示 SAM/本地凭据不受保护。

## 变体与关联

- **绕过（明文截获）**：[[pentest-ad-credential-guard-bypass-custom-ssp-ap-plaintext]]——自定义 SSP/AP 在交互式认证时经 `SpAcceptCredentials` 拿明文，WDCG 无法阻止。
- **受影响面（NTLMv1）**：[[pentest-ad-internal-monologue-ntlmv1-token-impersonation]]——WDCG 禁 NTLMv1 使其失效，这是 WDCG 少见的有效防护面。
- **关联防御**：[[defense-hardening-windows-domain-cached-credential-cache-zero]]（域缓存凭据清零），以及 LAPS、Protected Users、分层管理与 PAW 等降低本地/域哈希复用的措施。
- **边界**：WDCG 不保护 SAM；Pro 版可能未生效；VBS 未启用或硬件不支持时 WDCG 无法部署；WDCG 与 NTLMv1/DES/无约束委派的兼容性代价需评估。

## 检测与防御

- **逐机验证而非只看开关**：以 msinfo32/就绪工具确认 WDCG 运行状态，并用第 2-5 步验证实际防护效果，重点检查 Pro 版与教育版差异。
- **弥补 SAM 暴露面**：部署 LAPS 定期轮换本地管理员密码、限制本地管理员组成员、禁用不需要的本地/微软账户、启用 Protected Users 与分层管理/PAW。
- **监控**：检测 LSASS 访问（Sysmon 10、EDR）、`sekurlsa`/`lsadump` 行为、SAM 注册表配置单元读取与 Mimikatz 特征；监控 Internal Monologue 的注册表降级行为。
- **部署注意**：WDCG 需 VBS/硬件支持并可能禁用 NTLMv1、DES、无约束委派，先在兼容性测试环境验证；把 WDCG 与凭据轮换、最小权限、PAW 组合成分层防护。
