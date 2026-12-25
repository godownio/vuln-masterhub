---
id: defense-detection-ad-decoy-object-4662-sacl-obscure-attribute-guid
title: AD 诱饵对象枚举检测：创建带密码永不过期/无约束委派/SPN/高权限等属性的诱饵用户、计算机与组，GPO 开审核目录服务访问(4662)，对象 SACL 用 Everyone+ReadProperty 绑定冷门属性 GUID 以只在批量抓全属性时告警
type: scenario
domain: defense
path: defense/detection
technique: ad-decoy-object-4662-sacl-obscure-attribute-guid
tags:
- defense
- detection
- active-directory
- deception
- honeypot
- sacl
- audit-4662
- enumeration-detection
- ldap
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1401
  verified_at: '2026-12-20T01:29:08+08:00'
  notes: 已对照原文与9张截图核对：DS Access 4662、SACL ACE 属性 GUID、分层诱饵、SlaveDeception 与 PoC 命令；未在域内复现。
url: /docs/defense/detection/defense-detection-ad-decoy-object-4662-sacl-obscure-attribute-guid/
draft: false
kb_aliases:
- AD 诱饵对象 4662 审计
- Deploy-Deception 诱饵用户
- SACL 冷门属性 GUID 降误报
- 分层诱饵 诱饵组 成员审计
- 诱饵计算机 无约束委派 审计
- SlaveDeception GenericAll 诱饵
---

## 一句话结论

在 AD 里创建带「攻击者爱枚举」属性的诱饵对象（用户：密码永不过期、可逆加密、SPN、描述里放密码、Domain Admins 成员、DCSync 权限、对他人的 ACL 权限；计算机：无约束委派、旧系统、SPN；组：名字带 admin 字样、成员是特权账号），先用 GPO 打开「审核目录服务访问（DS Access）」成功审计（事件 4662），再给诱饵对象的 SACL 加一条 `Everyone + ReadProperty` 的 ACE 并绑定一个冷门属性的 `ObjectTypeGuid`（如 x500uniqueIdentifier 的 `d07da11f-8a3d-42b6-b0aa-76c962be719a`）。正常管理工具只读常用属性不会触发，而 PowerView 的 `Get-NetUser`、ADExplorer 这类「一次抓取对象全部属性」的激进枚举一读该冷门属性就记 4662，把枚举行为从正常流量里分出来；把诱饵用户放进诱饵组、诱饵组再挂高权限组可做分层诱饵，读成员列表也触发。

## 原理

- **DS Access 审核与 4662**：组策略路径 `Computer Configuration → Policies → Windows Settings → Security Settings → Advanced Audit Policy Configuration → Audit Policies → DS Access → Audit Directory Service Access`，勾选 `Success`。开启后，对 AD 对象的属性读取/权限读取会生成安全事件 4662（记录请求者、对象 DN、所访问的属性 GUID 与访问类型）。
- **对象级审计 = 给对象 SACL 加 ACE**：通过 `AddAuditAccessObjectAce(PACL, dwAceRevision, AceFlags, AccessMask, ObjectTypeGuid, InheritedObjectTypeGuid, pSid, bAuditSuccess, bAuditFailure)` 写入审计 ACE——`pSid` 填 Everyone，`AccessMask` 填 `ReadProperty`（或 `ReadControl` / `WriteDacl`），`ObjectTypeGuid` 填只关心的那个属性的 schemaIDGUID（如 x500uniqueIdentifier `d07da11f-8a3d-42b6-b0aa-76c962be719a`、SPN `f3a64788-5306-11d1-a9c5-0000f80367c1`、组成员 `bc0ac240-79a9-11d0-9020-00c04fc2d4cf`），`bAuditSuccess=TRUE`。也可在对象的「高级安全 → 审核」GUI 里配。
- **误报来源与降噪**：如果对 Everyone 的 `ReadProperty` 不绑定属性（或绑的是常用属性），那任何枚举都会触发 4662——`net user /domain`、`Get-WmiObject -Class Win32_UserAccount`、`Get-ADUser -Filter *`、`Get-NetUser`（PowerView）、「查找用户/联系人/组」GUI 全部中招，噪声不可用。绑定冷门属性 GUID 后，只有把对象**所有属性**都取回的工具（PowerView、ADExplorer 等）才会命中这条 ACE——攻击者倾向一次抓全属性以免反复连 DC，于是 4662 就成了激进枚举的信号。也可换成对 SPN（读 SPN 或全属性时触发）或对 DACL 审计（`-Right ReadControl`，读 DACL 或全属性时触发）。
- **分层诱饵**：诱饵用户加入诱饵组（名字含 Admin 等吸引词）、诱饵组再加入高权限组（如 dnsadmins）；对组的「成员」属性审计后，读诱饵组成员列表也会触发 4662——枚举用户属性或枚举组成员都会留痕。
- **诱饵计算机**：可只在 AD 里建计算机对象而不映射真实机（文章提醒映射真实机器/VM 更难被识别）；属性设 `TrustedForDelegation`（无约束委派）、旧 OS、SPN，并只对 x500uniqueIdentifier 或 DACL 审计。也可用 DCShadow 把看起来像 DC 的计算机对象改成诱饵。
- **ACL 诱饵（SlaveDeception）**：建 masteruser / slaveuser，令 slaveuser 对 masteruser 有 `GenericAll` 权限；枚举或扫描域内 ACL 的对手读 DACL 会触发 4662；若 masteruser 真去改 slaveuser 的 DACL（`-Principal masteruser -Right WriteDacl`），只在该写动作发生时记 4662。
- **工具**：Deploy-Deception PowerShell 模块（`Deploy-UserDeception` / `Deploy-ComputerDeception` / `Deploy-GroupDeception` / `Deploy-PrivilegedUserDeception` / `Deploy-SlaveDeception`；`-GUID` 指定属性 GUID，`-Right` 指定 ReadProperty/ReadControl/WriteDacl，`-RemoveAuditing $true` 移除旧 ACE）。
- **边界**：需域功能级别/权限允许改对象 SACL 并已启用 DS Access 成功审计；冷门属性要确认环境里的监控/备份/管理工具不会读全部属性，否则仍可能误报；诱饵对象本身可能被有经验的红队按属性指纹识别（见关联卡），需配合真实登录记录等伪装。

## 触发条件

- 域内已创建诱饵用户/计算机/组对象，并设置了吸引枚举的属性（PasswordNeverExpires、TrustedForDelegation、SPN、PasswordInDescription、Domain Admins 成员、DCSync 权限、GenericAll 等）；
- 域 GPO 已启用 DS Access → Audit Directory Service Access（Success）；
- 诱饵对象 SACL 上有 `Everyone + ReadProperty`（或 ReadControl / WriteDacl）且绑定冷门属性 GUID 的审计 ACE；
- 攻击者使用抓取全部属性的工具（PowerView `Get-NetUser`、ADExplorer 等）、读 DACL、读组成员，或对诱饵做 DACL 写操作。

## 利用步骤

1. 在 DC 的 GPO 打开 Advanced Audit Policy Configuration → Audit Policies → DS Access → Audit Directory Service Access：Success。
2. 用 Deploy-Deception（或自写脚本）创建带吸引属性的诱饵用户/计算机/组，并用 `-GUID` 把审计 ACE 绑到冷门属性（先设宽泛 Everyone+ReadProperty 的话，用 `-RemoveAuditing $true` 移除后换绑）。
3. 需要分层时建诱饵组、把诱饵用户加进去并加入高权限组（如 dnsadmins），对读成员属性审计。
4. 建 ACL 诱饵：slaveuser 对 masteruser 有 GenericAll；读 DACL 触发 4662，masteruser 改 slaveuser DACL 时单独有 4662。
5. 在 SIEM 中按诱饵对象 DN、属性 GUID、请求者 SID 过滤 4662 出告警，正常管理员工具的账号/时间窗口做白名单。

## PoC

```powershell
Import-Module C:\Deploy-Deception\Deploy-Deception.psd1

# 诱饵用户：密码永不过期；审计 ACE 绑到冷门属性 x500uniqueIdentifier（仅当读该属性/全部属性时记 4662）
Create-DecoyUser -UserFirstName user -UserLastName manager -Password Pass@123 |
  Deploy-UserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose
# 已有宽泛 ACE 时先移除再加绑 GUID 的 ACE：
# Deploy-UserDeception -DecoySamAccountName usermanager -RemoveAuditing $true -Verbose

# 诱饵用户 + SPN（审计 SPN 属性）
Create-DecoyUser -UserFirstName user -UserLastName manager-spn -Password Pass@123 |
  Deploy-UserDeception -SPN 'MSSQLSvc/dc01' -GUID f3a64788-5306-11d1-a9c5-0000f80367c1 -Verbose

# 诱饵计算机：无约束委派 + 冷门属性审计
Create-DecoyComputer -ComputerName web01 -Verbose |
  Deploy-ComputerDeception -PropertyFlag TrustedForDelegation -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose

# 分层诱饵：诱饵用户 -> 诱饵组 "Forest Admins" -> 高权限组 dnsadmins（读组成员触发）
Create-DecoyUser -UserFirstName dns -UserLastName manager -Password Pass@123 |
  Deploy-UserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose
Create-DecoyGroup -GroupName 'Forest Admins' -Verbose |
  Deploy-GroupDeception -AddMembers dnsmanager -AddToGroup dnsadmins -GUID bc0ac240-79a9-11d0-9020-00c04fc2d4cf -Verbose

# ACL 诱饵：slaveuser 对 masteruser 有 GenericAll；masteruser 改 slaveuser 的 DACL 时才记 4662
Deploy-SlaveDeception -SlaveSamAccountName slaveuser -DecoySamAccountName masteruser -Verbose
Deploy-UserDeception -DecoySamAccountName slaveuser -Principal masteruser -Right WriteDacl -Verbose
```

说明：`-GUID` 与 `-Right` 组合决定「读哪个属性/哪种权限才记 4662」；`-Verbose` 输出会显示 `Turning 'Success' Auditing on for '<对象 DN>' when 'Everyone' uses 'ReadProperty' right.` 之类的确认。GPO 截图（DS Access → Audit Directory Service Access 勾 Success）与 `AddAuditAccessObjectAce` 参数含义见原文。

## 变体与关联

- **姊妹卡**：[[defense-detection-ad-privileged-decoy-user-credential-reuse-kerberos-4768]]（特权诱饵用户 + DenyLogon / LogonWorkstation 不可复用保护 + Kerberos 认证服务失败 4768 检测）、[[pentest-ad-honeypot-decoy-identification-attributes]]（红队识别诱饵对象的属性指纹）。
- **关联**：[[defense-detection-honeytoken-breadcrumb-deception-deployment]]（蜜币/面包屑假凭证诱饵）、[[pentest-ad-acl-enumeration-guid-sddl-interpretation]]（GUID→属性名映射，用来挑选冷门属性 GUID）。
- **变体**：GUI 配置对象审核替代 PowerShell；对 DACL 审计用 `-Right ReadControl`；诱饵计算机用真实 VM；域/森林信任诱饵（selective authentication：只允许在 DC 上认证、允许枚举对象但拒绝访问其它计算机资源）；DCShadow 伪装 DC 计算机对象。
- **边界**：权限不足不能写 SACL；冷门属性只有「全属性抓取」工具才触发，换用只读必要属性的精细枚举不会触发；环境内管理/备份工具读全属性会误报，需白名单。

## 检测与防御

- **蓝队自查**：确认 DS Access 成功审计与对象 SACL ACE 生效，在测试账号上用 `Get-NetUser`（PowerView）/ADExplorer 验证 4662 是否落日志；对诱饵对象属性做「像真账号」的填充（真实登录记录、合理 whenCreated 等），降低被识别概率。
- **SIEM 规则**：4662 按诱饵对象 DN + 绑定属性 GUID + 非白名单请求者告警；关注同一请求者在短时间内对多个诱饵用户的属性读取。
- **红队视角的规避提醒**：不要盲目跑抓全部属性的自动枚举工具，读对象时只取必要属性；本卡审计的正是暴力枚举。
- **权限与变更监控**：非预期账号对域对象 SACL 的修改（ACE 增加/删除）本身应告警；限制谁能改 SACL。
