---
id: defense-detection-ad-privileged-decoy-user-credential-reuse-kerberos-4768
title: AD 特权诱饵用户防滥用与凭据复用检测：诱饵加入 Domain Admins/给 DCSync 权限同时用 DenyLogon 或 LogonWorkstation 指向不存在主机使其无法登录，GPO 开审核 Kerberos 认证服务失败，攻击者复用其凭据即产生 4768 失败日志
type: scenario
domain: defense
path: defense/detection
technique: ad-privileged-decoy-user-credential-reuse-kerberos-4768
tags:
- defense
- detection
- active-directory
- deception
- honeypot
- kerberos
- audit-4768
- deny-logon
- credential-reuse
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1401
  verified_at: '2026-12-20T01:29:11+08:00'
  notes: 已对照原文与截图核对 DenyLogon/LogonWorkstation、Kerberos 失败 4768 与 PoC；修正 SlaveDeception ACL 方向表述；未在域内复现。
url: /docs/defense/detection/defense-detection-ad-privileged-decoy-user-credential-reuse-kerberos-4768/
draft: false
kb_aliases:
- 特权诱饵用户 DenyLogon
- LogonWorkstation 不存在主机 诱饵
- Kerberos 认证服务失败 4768 诱饵
- DCSync 权限 诱饵用户
- PasswordInDescription 诱饵
- 诱饵用户 凭据复用检测
---

## 一句话结论

把诱饵用户做成「看起来很值钱」的特权账号（Domain Admins 成员、给 DCSync 权限、或描述里写着密码/对别的用户有 GenericAll），但同时施加不可复用保护——`DenyLogon`（拒绝登录）或 `LogonWorkstation` 限制到不存在的计算机——使攻击者即使拿到它的密码、哈希或密钥也无法登录任何机器；再在 GPO 打开「审核 Kerberos 身份验证服务」失败审计，攻击者一旦拿这些凭据发起 Kerberos 预认证（如 OverPass-The-Hash），域控就会记录 4768 失败事件，形成高置信告警。

## 原理

- **诱饵为什么引诱人**：攻击者枚举时偏爱高权限账号（Domain Admins 成员、DCSync 权限、对其他用户有 ACL 权限）以及「描述里带密码」的账号（`-PasswordInDescription`），符合「找最低垂的果实、快速拿 DA」的心理。`Deploy-PrivilegedUserDeception -Technique DomainAdminsMemebership` / `-Technique DCSyncRights` 用来生成这类诱饵。
- **保护一 `DenyLogon`（拒绝登录）**：给诱饵用户设「拒绝登录」权限后，该账号无法以任何凭据形式（密码、哈希、票据）登录任何计算机——诱饵凭据因此不可被滥用。
- **保护二 `LogonWorkstation`**：把用户的可登录工作站限制为一台不存在的计算机（命名尽量像环境里的真实主机，如 `xxx-webserver1`），效果同样是凭据无法使用。
- **为什么是 4768**：用被限制账号的凭据发起 Kerberos AS-REQ 预认证时，KDC 的登录限制检查会失败，并在域控记录「Kerberos 身份验证服务」失败审计事件 **4768**（Failure）。GPO 配置：`Advanced Audit Policy Configuration → Audit Policies → Account Logon → Audit Kerberos Authentication Service`，勾选 `Failure`（成功不必勾）。
- **客户端表现**：用该诱饵凭据走交互式登录（如 Windows 的 Run as different user）会看到 “Account restrictions are preventing this user from signing in. For example: blank passwords aren't allowed, sign-in times are limited, or a policy restriction has been enforced.”；文章提到 OverPass-The-Hash 这类攻击下不会返回上述详细错误，但域控仍记录 4768 失败。
- **ACL 诱饵（SlaveDeception）**：另一条横向移动诱饵——slaveuser 对 masteruser 有 `GenericAll` 权限（攻击者拿下 slaveuser 即可控制 masteruser），攻击者枚举/扫描有趣 ACL 时触发 4662（见关联的 4662 诱饵卡）；若 masteruser 的凭据放在描述里，攻击者用它去改 slaveuser 的 DACL 时也会单独记 4662（`-Principal masteruser -Right WriteDacl`）。
- **为什么优于「内存里留假密码/假哈希」**：诱饵凭据本身被登录限制锁死，泄漏了也不能横向移动；同时任何对其凭据的使用都变成 4768 失败日志。
- **边界**：4768 仅覆盖 Kerberos 预认证路径；纯 NTLM 认证的凭据复用会落在 4625（登录失败）等其它事件，需要同时监控；`LogonWorkstation` 里填的主机名要语法正确且与真机风格相似（不存在即可）；需要 GPO 失败审计生效。

## 触发条件

- 域内已创建特权诱饵用户（Domain Admins 成员 / DCSync 权限 / 高权限组）并设置了 `DenyLogon` 或 `LogonWorkstation`；
- GPO 已开启 Account Logon → Audit Kerberos Authentication Service：Failure；
- 攻击者从某处（描述字段、脚本、共享文件等）拿到诱饵凭据并用它发起 Kerberos 认证（AS-REQ）/票据请求。

## 利用步骤

1. 在 GPO 打开 `Account Logon → Audit Kerberos Authentication Service：Failure`。
2. 创建诱饵用户并挂特权属性 + 保护：`Create-DecoyUser ... | Deploy-PrivilegedUserDeception -Technique DomainAdminsMemebership -Protection DenyLogon -Right ReadControl -Verbose`（或 `-Technique DCSyncRights -Protection LogonWorkStation <不存在的主机> -Right ReadControl`）。
3. 需要「描述里密码」诱饵时：`Create-DecoyUser ... | Deploy-UserDeception -PasswordInDescription 'The new password is Pass@123' -Verbose`，再对其 `Deploy-PrivilegedUserDeception -Technique DomainAdminsMemebership -Protection DenyLogon -Right ReadControl -Verbose`。
4. 在 SIEM 对 4768 Failure 且账户名命中诱饵账号的日志告警（可同时关注 4625 作为 NTLM 侧补充）。
5. 验证：用诱饵凭据做 Kerberos 预认证 → DC 记录 4768 Failure；GUI Run as different user 登录报 “Account restrictions are preventing this user from signing in…” 错误。

## PoC

```powershell
# 特权诱饵用户 + 拒绝登录保护（任何读取 DACL/全部属性的枚举都会触发 4662，配合 4768 失败日志做告警）
Create-DecoyUser -UserFirstName dec -UserLastName da -Password Pass@123 |
  Deploy-PrivilegedUserDeception -Technique DomainAdminsMemebership -Protection DenyLogon -Right ReadControl -Verbose

# 或：给 DCSync 权限，但把可登录工作站限制到不存在的主机
Create-DecoyUser -UserFirstName dec -UserLastName da -Password Pass@123 |
  Deploy-PrivilegedUserDeception -Technique DCSyncRights -Protection LogonWorkStation web-server-notexist1 -Right ReadControl -Verbose

# 描述里写密码的诱饵 + 特权化 + 拒绝登录
Create-DecoyUser -UserFirstName new -UserLastName da -Password Pass@123 |
  Deploy-UserDeception -PasswordInDescription 'The new password is Pass@123' -Verbose
Deploy-PrivilegedUserDeception -DecoySamAccountName newda -Technique DomainAdminsMemebership -Protection DenyLogon -Right ReadControl -Verbose
```

GPO 侧（文字描述，原文图 05/06）：`Advanced Audit Policy Configuration → Audit Policies → Account Logon → Audit Kerberos Authentication Service` 勾 **Failure**；用诱饵账号做「Run as different user」会弹 Windows Security “Account restrictions are preventing this user from signing in…”。

## 变体与关联

- **姊妹卡**：[[defense-detection-ad-decoy-object-4662-sacl-obscure-attribute-guid]]（诱饵用户/计算机/组对象 + DS Access 4662 + SACL 冷门属性 GUID 审计）、[[pentest-ad-honeypot-decoy-identification-attributes]]（红队识别诱饵对象的属性指纹与蓝队规避）。
- **关联**：[[defense-detection-honeytoken-breadcrumb-deception-deployment]]（蜜币/面包屑假凭证诱饵）。
- **变体**：`PasswordInDescription` 诱饵诱使攻击者读描述拿“密码”；SlaveDeception ACL 诱饵（读/改 DACL 触发 4662）；诱饵用户加入高权限组并同时限制登录；`LogonWorkstation` 指向不存在主机与 `DenyLogon` 两种保护可任选，也可与非 DA 账号组合。
- **边界**：只覆盖 Kerberos 预认证路径；NTLM 凭据复用需 4625 等事件配合；需要失败审计 GPO 生效；诱饵账号若长期无任何活动记录可能被识别（见识别卡）。

## 检测与防御

- **蓝队**：确认 GPO 失败审计已下发，定期用诱饵凭据在测试机做 AS-REQ 验证 4768 落日志；对 4768 Failure 且账户为诱饵名告警；同步监控 4625 覆盖 NTLM 侧；对诱饵账号的 Kerberos 预认证失败做基线排除，避免误报。
- **诱饵防识别**：给诱饵安排一次登录会话/合理属性（见识别卡），降低被有经验红队判定为 honeypot 的概率。
- **红队视角提醒**：拿到高权限账号凭据先确认登录限制与目标主机的合法性，不要假设「域管凭据一定可用」——受限凭据的每次尝试都会留 4768。
- **权限治理**：非预期账号对用户对象 `userWorkstations` / `DenyLogon` 等登录限制属性的修改应告警。
