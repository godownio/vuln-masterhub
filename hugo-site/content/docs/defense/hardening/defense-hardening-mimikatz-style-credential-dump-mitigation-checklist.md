---
id: defense-hardening-mimikatz-style-credential-dump-mitigation-checklist
title: 缓解 Mimikatz 风格攻击：WDigest 禁用、LSA RunAsPPL、禁用可逆加密、受限管理模式+NLA、缓存登录=0、Protected Users、Credential Guard 与 SMB 签名
type: scenario
domain: defense
path: defense/hardening
technique: mimikatz-style-credential-dump-mitigation-checklist
tags:
- windows
- hardening
- mimikatz
- credential-access
- lsass
- wdigest
- runasppl
- protected-users
- credential-guard
- rdp
- nla
- smb
- defense
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1355
  verified_at: '2026-12-17T10:01:54+08:00'
  notes: 已对照原文全文与 2 张图片核对：WDigest UseLogonCredential/Negotiate=0、RunAsPPL=1、GPO/ADAC 可逆加密禁用（图 01/02 一致）、DisableRestrictedAdmin=0 与 DisableRestrictedAdminOutboundCreds=1、GPO Credential Delegation、RDP NLA、缓存登录=0、Protected Users 两档限制、Credential Guard（VBS/Isolated User Mode/2018-09 绕过）、ADAC 身份验证策略固定主机、16~32 位长口令、SMBv1/签名等均与原文一致；cve 为空、affected_versions 未设正确（原文无版本号）；dedup 复跑仅单项加固/攻击面卡 related，无综合缓解清单卡，dedup_review 成立；无 CTF/来源/URL/作者/文章 ID；domain=defense 与 path defense/hardening 首段一致。未验证点：卡内 SeDebugPrivilege/DCC2 等标准术语与 privilege::debug 说明为合理技术补充；未在本机验证配置。
url: /docs/defense/hardening/defense-hardening-mimikatz-style-credential-dump-mitigation-checklist/
draft: false
kb_aliases:
- Mimikatz 缓解
- Mimikatz 风格攻击防御
- 凭证窃取缓解清单
- RunAsPPL 加固
- WDigest UseLogonCredential 0
- Protected Users 加固
- 受限管理模式 RDP 加固
---

## 一句话结论

对 Mimikatz 风格的凭据窃取（从 lsass 内存抓明文/NTLM 哈希、WDigest 明文缓存、DCC2 缓存、可逆加密口令、Responder 嗅探等）没有单一开关，需要一组 Windows/AD 加固组合：清空调试权限、禁用 WDigest（`UseLogonCredential=0`/`Negotiate=0`）、开启 LSA Protection（`RunAsPPL=1`）、关闭「可逆加密存储口令」、启用 RDP 受限管理模式与 NLA、关闭交互登录缓存（=0）、把管理员加入 Protected Users、启用 Credential Guard、用身份验证策略把服务账号固定到主机、管理员/服务账号用长口令，并禁 SMBv1、启用 SMB 签名。这些措施只能持续提高门槛（Mimikatz 与微软是长期军备竞赛），其中 RunAsPPL / Protected Users / Credential Guard 有兼容性风险，需先评估再用。

## 原理

- **攻击面**：Mimikatz 原始向量是从 `lsass.exe` 进程内存直接读凭据（明文或哈希），后来演化出 WDigest 明文、`sekurlsa::*`（MSV/Kerberos）、`lsadump::*`（SAM/LSA secrets/cache）、DCSync、Kerberoasting 等；拿到凭据后以被控主机为「中心点」横向移动到同网络其他资源。Emotet 等恶意软件也用同类手法。
- **升级 OS 与 AD 功能级别**：老的 Server 2003/2008、Windows 7 缺少后续保护；AD 功能级别也要到现代版本（2012 R2/2016+）才能启用 Protected Users 的完整限制与后续企业级保护。
- **清空调试权限（SeDebugPrivilege）**：组策略「安全设置/本地策略/用户权限分配/调试程序」不授予任何账户（默认未配置=本地 Administrators 有；单机也可在 MSConfig 引导/高级选项里关调试，新系统默认关）。没有该权限，mimikatz `privilege::debug` 失败，打不开 lsass。
- **禁用 WDigest 明文缓存**：WDigest 是 XP 时代的 HTTP 透明认证协议，Windows 7/Server 2008 默认启用并把明文口令缓存在 lsass；`HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest` 下 `UseLogonCredential=0`、`Negotiate=0`（Win10/Server 2016+ 不再有该值，Win8+ 默认已禁）。可对这两个注册表值加监视以发现攻击者改回 1。
- **LSA Protection（RunAsPPL）**：`HKLM\SYSTEM\CurrentControlSet\Control\LSA` 设 `RunAsPPL=1`，lsass 以 PPL（Protected Process Light）运行，未签名/未受信代码无法打开 lsass 进程内存；风险是可能影响依赖 lsass 的组件，需先用微软的审核设置评估。
- **禁用「可逆加密」密码存储**：AD 密码策略 `Store passwords using reversible encryption`（GPO：Computer Configuration/Security Settings/Account Policies/Password Policy；或 ADAC「细粒度密码策略」里的同名复选框）——开启时口令以可逆加密存储，拿到密钥即可还原明文；应关闭。
- **受限管理模式（Restricted Admin）**：RDP 会话不把凭据留在目标主机内存，`mstsc /restrictedadmin /v:targethost` 启动。注册表 `HKLM\System\CurrentControlSet\Control\Lsa`：`DisableRestrictedAdmin` 默认非 0（禁用），设 0 启用受限模式；`DisableRestrictedAdminOutboundCreds` 默认非 0（开启出站凭据），设 1 关闭向远端委派凭据。更优做法是 GPO：`Computer Configurations > Policies > Administrative Templates > System > Credential Delegation` → `Restrict Delegation of credentials to remote servers` 启用并选 `Require Restricted Admin`。代价：会话中无缓存凭据可用，服务器管理器/WMIC/PSRemoting 等横向工具不可用。
- **RDP 强制 NLA**：NLA 在 RDP 会话建立前经 CredSSP/TLS 预认证——防密码嗅探/Responder 类，不能防本机 mimikatz；与服务端 GPO「Remote Desktop Session Host/Security」的 NLA 选项及客户端「若身份验证失败则不连接」配合使用。
- **禁用交互登录缓存**：`Computer Configuration -> Windows Settings -> Local Policy -> Security Options -> Interactive Logon: Number of previous logons to cache` = 0，使 `lsadump::cache` 无 DCC2 可抓（代价：断网时域用户无法登录，笔记本离线场景需 VPN/热点等替代）。
- **Protected Users 组**：成员在 Win 8.1+/Server 2012 R2+ 上：CredSSP 不缓存明文、WDigest 不缓存明文、NTLM 不缓存 NTOWF、Kerberos 不自动重取 TGT、离线不能登录；域功能级别 2012 R2+ 时再禁 NTLM 认证、禁 DES/RC4 Kerberos 预认证、禁委派、TGT 4 小时不可刷新。只用于个人账号（服务账号/工作站入组可能有不可预期影响）。
- **Credential Guard**：基于虚拟化（VBS）把 LSA 凭据移入 `LSAISO`（Hyper-V Hypervisor 管理的 VSM 隔离内存）；需启用 Hyper-V Hypervisor 与 Isolated User Mode、UEFI、Intel VT/AMD-V，Win10 1607+ 内置、Secure Boot 用于启用基于 VBS 的代码完整性保护。2018-09 Mimikatz 已公布绕过（在凭据被送入受保护内存前窃取），故不是绝对。
- **按主机固定账号**：ADAC 的「身份验证策略」把服务账号「钉」到运行该服务的主机（Authentication Policy Silos），即使凭据被窃也不能轻易横向。
- **长口令**：管理员/服务账号用 16~32+ 位随机字符，显著提高 hash 破解成本（长度最重要，别用有意义的单词）。
- **SMBv1 与签名**：GPO 全局禁用 SMBv1、指定 SMB 连接必须签名（Microsoft network client: Digitally sign communications (always)），缓解 Responder 类欺骗/中继（启用 SMBv1 或未签名连接时比 mimikatz 更容易骗到域控）。

## 触发条件

- 适用场景：Windows 主机/AD 域中管理员凭据可能被 mimikatz 类工具从 lsass/SAM/缓存提取、或内网存在 Responder 类嗅探风险；
- 需具备域组策略/本地安全策略与注册表修改权限；
- Protected Users 完整限制需域功能级别 2012 R2+；Credential Guard 需 Win10 1607+/Server 2016+ 且 CPU 支持 VT/AMD-V、UEFI 启动；
- 部分加固有兼容性代价，需先在测试/审核环境评估。

## 利用步骤

（防御配置步骤）

1. 升级 Windows Server 与 AD 功能级别（尽量 2016+）。
2. GPO「用户权限分配 → 调试程序」清空（不授予任何账户）。
3. WDigest：`HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest` → `UseLogonCredential=0`、`Negotiate=0`，并加注册表监视。
4. LSA：`HKLM\SYSTEM\CurrentControlSet\Control\LSA` → `RunAsPPL=1`（先按微软审核设置评估兼容性）。
5. GPO Account Policies → Password Policy → `Store passwords using reversible encryption` = Disabled（ADAC 细粒度密码策略同样取消勾选）。
6. 受限管理模式：`DisableRestrictedAdmin=0`、`DisableRestrictedAdminOutboundCreds=1`；或 GPO `Restrict Delegation of credentials to remote servers` = Enabled + `Require Restricted Admin`。
7. GPO 强制 RDP NLA（服务端与客户端两侧）。
8. GPO Security Options → Interactive Logon: Number of previous logons to cache = 0。
9. 把管理员个人账号加入 Protected Users 组。
10. 启用 Credential Guard（VBS + Isolated User Mode + Secure Boot；GPO 开启基于虚拟化的安全性/Device Guard 代码完整性）。
11. ADAC 身份验证策略把服务账号固定到主机；管理员/服务账号改为 16~32 位随机长口令。
12. GPO 禁用 SMBv1，启用 SMB 签名。

## PoC

无 PoC（防御加固清单）。配置生效可用以下命令自查：

```text
reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v UseLogonCredential
reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v Negotiate
reg query "HKLM\SYSTEM\CurrentControlSet\Control\LSA" /v RunAsPPL
reg query "HKLM\System\CurrentControlSet\Control\Lsa" /v DisableRestrictedAdmin
gpresult /h gp.html    :: 查看组策略（NLA、缓存登录、可逆加密等）是否下发
```

## 变体与关联

- 单项加固细则：[[defense-hardening-windows-sedebugprivilege-remove-mimikatz]]（清空调试权限，mimikatz privilege::debug 报 c0000061）、[[defense-hardening-windows-domain-cached-credential-cache-zero]]（缓存登录=0）、[[defense-hardening-credential-guard-hash-extraction-boundary]]（Credential Guard 边界）。
- 对应攻击面：[[pentest-lateral-movement-wdigest-uselogoncredential-plaintext]]（WDigest 明文缓存）、[[pentest-lateral-movement-restricted-admin-rdp-pth]]、[[pentest-lateral-movement-xfreerdp-pth-restricted-admin-linux]]（Restricted Admin 被用于哈希传递的另一面）。
- 绕过视角：[[pentest-persistence-ad-skeleton-key-runasppl-mimidrv-bypass]]（mimidrv 摘 lsass PPL）、[[pentest-ad-credential-guard-bypass-custom-ssp-ap-plaintext]]（Credential Guard 被自定义 SSP/AP 绕过）、[[code-analysis-reverse-windows-wdigest-credential-guard-memory-patch-bypass]]（内存补丁恢复 WDigest 明文缓存）。
- 变体：Windows 8+ 默认禁 WDigest；Win10/Server 2016+ 默认无 UseLogonCredential 值；受保护用户组只对人；Credential Guard 与 RunAsPPL 都需硬件/固件支持。

## 检测与防御

- 检测：对 `WDigest\UseLogonCredential`、`Negotiate`、`LSA\RunAsPPL`、`DisableRestrictedAdmin` 等注册表值变更做监视/告警；组策略变更审计；lsass 进程句柄访问（Sysmon Event 10 / EDR）；管理员账号异常登录与横向（4624/4648）。
- 防御：按清单逐项部署并定期自查；配合最小权限、LAPS、分层管理模型与长口令；禁 SMBv1、强制 SMB 签名；对无法升级的老系统隔离出关键网段。
