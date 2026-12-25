---
id: cloud-cloud-iam-entra-guest-self-invite-backdoor-hybrid-sync
title: Azure AD 访客账号自邀后门：普通用户新建 Guest 并邀请可控邮箱，双向同步的 Azure AD Connect 可把该账号回流本地域登录 VPN 并注册 MFA
type: scenario
domain: cloud
path: cloud/cloud-iam
technique: entra-guest-self-invite-backdoor
tags:
- azure
- azure-ad
- entra-id
- cloud-iam
- guest-user
- b2b
- persistence
- backdoor
- azure-ad-connect
- hybrid-identity
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1409
  verified_at: '2026-12-20T06:11:42+08:00'
  notes: 已对照原文核对门户步骤与自邀流程；原文仅在一个双向同步客户处核实 Guest 回流本地域，是否回流取决于同步方向与对象过滤
url: /docs/cloud/cloud-iam/cloud-cloud-iam-entra-guest-self-invite-backdoor-hybrid-sync/
draft: false
kb_aliases:
- Azure AD 访客账号后门
- New guest user 自邀
- 普通用户创建 Azure AD Guest
- Azure AD Connect 双向同步访客
- 混合环境访客账号持久化
- B2B 自邀后门
- Guest 账号持久化访问
---

## 一句话结论

在 Azure AD 中，普通（非管理员）用户默认就能在 Azure 门户的 Azure Active Directory → 用户 里选择“新建访客用户（New guest user）”，把攻击者自己控制的外部邮箱作为 Guest 加入租户，从而获得一个独立于原受害凭据的后门账号；若租户的 Azure AD Connect 配置为双向同步，该 Guest 对象还可能回流到本地 Active Directory，使这个账号能在内网完成身份认证、注册多因素设备并登录内部 VPN。

## 原理

- **成员默认可以邀请 Guest**：Azure AD 的 B2B 协作允许成员用户向外部邮箱发起 Guest 邀请，门户提供“新建访客用户”向导（Azure Active Directory → 管理 → 用户 → 新建访客用户），填入外部邮箱并发送邀请即可。外部协作设置默认允许成员邀请，所以普通用户凭据就足够，无需任何管理员角色或漏洞。
- **后门账号独立于原凭据**：邀请被接受后，租户里出现一个由攻击者可控的外部 Microsoft 账号持有的 Guest 用户对象，其登录口令与 MFA 绑定都在攻击者手里。即使原受害用户改密、撤销会话，攻击者仍能凭这个访客身份回到租户，账号本身持久存在。
- **为什么是“后门”而非普通协作痕迹**：该对象由合法的邀请流程创建，属性看起来像正常外部协作，容易被巡检忽略；攻击者不修改任何现有对象，只新增一个自己控制的身份，事后可作为低噪声回访入口。
- **混合同步放大危害**：如果 Azure AD Connect（ADSync；旧版 DirSync/Forefront Identity Manager）启用了双向同步（本地 AD 与 Azure AD 互相同步），云端新建的 Guest/用户对象会被回写到本地 Active Directory。域内出现对应对象后，该账号即成为普通域身份：可参与 AD 身份认证、注册多因素设备，并按授权登录以 AD 为身份源的内部 VPN 等系统。该效果仅在一个配置了双向同步的客户处被核实；是否回流取决于同步方向与对象过滤配置（默认单向为本地 → 云端，不回流），因此其成立依赖环境，不能无条件假定。
- **与直接在内网建号的区别**：整个操作只需要一次 Azure 门户/Azure AD 的普通用户会话（可经 Webmail SSO 进入），不需要内网落脚点，也不依赖提权漏洞；命令执行或内网横向完全靠后续使用这个新身份完成。

## 触发条件

- 攻击者拥有目标租户任意普通用户的有效 Azure AD 凭据，并能登录 Azure 门户（可通过 Webmail SSO 会话进入）。
- 租户外部协作设置保持默认（成员可邀请 Guest）或至少允许普通成员邀请；门户中“新建访客用户”入口对普通成员可用。
- 攻击者控制一个能接收邀请的外部邮箱/Microsoft 账号，并完成邀请兑换（设置密码、按需注册 MFA）。
- （回流本地域）Azure AD Connect 配置为双向同步，同步范围/对象过滤未排除云端新建的 Guest 或外部身份。
- （使用本地身份）本地域允许该同步对象完成身份认证（例如 VPN 的身份源就是该 AD），且没有额外限制（如仅限域内设备或证书绑定）。

## 利用步骤

1. 用普通用户凭据经 Webmail SSO 或直接登录 Azure 门户（`https://portal.azure.com`）。
2. 进入 Azure Active Directory → 管理 → 用户 → 点击“新建访客用户（New guest user）”。
3. 填入攻击者控制的外部邮箱，发送邀请；在外部邮箱中接受邀请，完成访客账号设置（密码与 MFA 绑定到攻击者手中）。
4. 验证后门账号：用该 Guest 账号登录目标租户的 Azure AD / `az login`，确认在租户中可见并可被授权访问资源。
5. 若为双向同步环境：等待 Azure AD Connect 同步周期完成，确认本地 AD 中出现对应对象；随后用该账号注册多因素设备，并尝试登录以本地 AD 为身份源的内部 VPN 或其他内网系统。
6. 保持低噪声：不修改现有用户/组，仅保留该 Guest 账号作为长期回访入口；按需请有权限者或通过既有角色把该账号加入目标组。

## PoC

无 PoC（仅门户操作，原文未给出脚本）：Azure 门户 → Azure Active Directory → 用户 → 新建访客用户 → 输入可控外部邮箱 → 邀请 → 外部邮箱接受邀请并完成账号设置；在双向同步租户中等待 Azure AD Connect 同步后，用该账号尝试注册 MFA 设备与登录内部 VPN。

## 变体与关联

- 变体：非管理员成员只能邀请（B2B），若已有 `User.Invite.All` 类权限或更高角色，可用 Graph `POST /v1.0/invitations` 等价创建 Guest，便于脚本化与批量。
- 关联：[[cloud-cloud-iam-entra-dynamic-group-guest-invite-app-role]]（Guest 邀请的另一利用面：新 Guest 满足动态组规则后自动继承组上的应用角色，属提权链）；[[cloud-cloud-iam-entra-portal-azcli-directory-enum]]（如何用普通用户凭据经 SSO 进入 Azure AD 视图并枚举目录，为本场景的前置侦察）；[[pentest-ad-azure-ad-connect-adsync-credential-decrypt]] 与 [[pentest-ad-entra-connect-adsync-dual-connector-credential-decrypt]]（理解 Azure AD Connect 同步账户与本地连接器，与双向同步配置相关）。
- 与本地域持久化卡的区别：常见域持久化（ACL/票据/DSRM/AdminSDHolder 等）都需要先接触本地域对象，本卡是“云端自建身份随同步回流”，不触碰本地对象的权限。

## 检测与防御

- **收紧外部协作**：将 Guest 邀请限制为仅指定管理员角色可发起，或直接禁止成员邀请；启用 Guest 邀请审批、访问评审与 Guest 账号生命周期（到期自动清理），定期复核 Guest 列表与邀请者。
- **审计日志监控**：关注 Azure AD 审计日志中的 `Invite external user` / `Accept invitation` / `Add user`（Guest）事件——特别是邀请者是普通成员、邀请目标为新注册外部域名、创建后短时间内登录的情况；对新 Guest 建立基线并告警。
- **限制门户与条件访问**：限制普通用户访问 Azure AD 管理门户（注意该设置是否覆盖 CLI/Graph 未经证实），并用条件访问阻断成员发起外部邀请或限制 Guest 的登录来源/设备/客户端。
- **混合侧核查**：审查 Azure AD Connect 的同步方向与对象过滤；业务不需要云端新建对象回流本地时关闭双向写回或将 Guest 排除出同步范围，并在本地 AD 审计同步周期内新出现的异常对象（名称/UPN 指向外部域名）。
- **内网认证面**：以本地 AD 为身份源的 VPN/远程接入应对同步来的新对象最小化授权；对新建对象的 MFA 注册与首次 VPN 登录告警，结合登录日志核查异常地理来源。
