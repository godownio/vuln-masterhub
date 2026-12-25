---
id: cloud-cloud-iam-entra-portal-azcli-directory-enum
title: Azure AD 普通用户目录全量枚举：Webmail SSO 会话进入 Azure 门户 + AZ CLI az ad list 导出用户/组/成员/应用/服务主体
type: scenario
domain: cloud
path: cloud/cloud-iam
technique: azure-ad-directory-enum-portal-azcli
tags:
- cloud
- azure
- azure-ad
- entra-id
- cloud-iam
- directory-enumeration
- information-disclosure
- recon
- az-cli
- jmespath
- sso
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1409
  verified_at: '2026-12-20T06:11:39+08:00'
  notes: 已对照原文核对步骤与 az 命令；原文未实测，门户访问限制是否覆盖 AZ CLI/PowerShell/Graph 需按目标租户验证
url: /docs/cloud/cloud-iam/cloud-cloud-iam-entra-portal-azcli-directory-enum/
draft: false
kb_aliases:
- Azure AD 目录泄露
- Azure AD 全目录枚举
- 普通用户枚举 Azure AD
- az ad user list 导出用户
- az ad group member list 枚举组成员
- AZ CLI 导出 Azure AD
- Azure 门户 SSO 读目录
- Active Directory 结构泄露
---

## 一句话结论

在使用 Office 365 / Exchange Online 等微软云服务的企业里，攻击者只要拿到任意一名普通员工的有效凭据（无需管理员权限），就能先用同一凭据登录 Webmail（ADFS/OWA）拿到 Microsoft 身份平台的已认证会话，再直接改访问 Azure 门户（或在本机 `az login` 复用该会话）进入 Azure Active Directory，借租户默认允许成员读取目录对象的权限，把全部用户、组、组成员、注册应用与服务主体（含主页 URL、SAML 元数据地址）、设备与操作系统版本批量导出，从而得到完整的组织架构与攻击面清单。

## 原理

- **Azure AD 目录镜像组织架构**：常见混合部署里，本地 Active Directory 通过 Azure AD Connect（ADSync，或旧版 DirSync/Forefront Identity Manager）把用户与组同步到 Azure AD；Webmail（ADFS 联合或 OWA 云身份）同样以这套身份为认证源。因此 Azure AD 目录里的用户、组、组成员基本等价于内网的员工名册与组织分工。
- **统一身份与 SSO 会话**：用员工凭据登录 Webmail 后，浏览器已持有 Microsoft 身份平台的已认证会话；此时访问 `https://azure.microsoft.com/` 或 `https://portal.azure.com`，门户直接接受该会话（在活动会话中选择同一账户即可），无需任何额外凭据。也就是说，“一个员工的邮箱/Web 凭据”天然等价于“Azure 门户里的一个已认证普通用户会话”。
- **默认权限允许成员读目录**：Azure AD 普通成员默认可以读取租户的目录对象（用户、组、组成员、注册应用、服务主体等），且用户设置“限制对 Azure AD 管理门户的访问”默认未开启。因此非管理员也能在 Azure Active Directory 视图中浏览完整目录，并在 AZ CLI 中用 `az ad ... list` 拉取全量列表——这就是“凭借一份有效凭据即可泄露整个 Active Directory 结构”的根源。
- **AZ CLI 复用 Web 会话**：`az login` 会打开浏览器标签，复用已登录账户完成 OAuth 授权并把令牌缓存到本地；也可以用 `--use-device-code`，把输出的设备代码提交到 `https://microsoft.com/devicelogin` 完成登录。之后的 `az ad user list` / `az ad group list` / `az ad group member list` / `az ad app list` / `az ad sp list` 都以该用户身份调用目录 API，把门户里能看的对象变成可脚本化导出的表格/JSON/TSV。
- **JMESPath 过滤**：`--query` 使用 JMESPath 只取所需字段（UPN、显示名、职位、部门、邮箱、电话、账号是否启用等），既压缩输出又便于做目标排序；默认响应格式为 JSON，`table` 格式下键名大小写与 JSON 不一致，写查询时须按对应格式的字段名来写。
- **导出的信息价值**：用户清单 + 部门/职位 → 员工名册与组织结构；组名中的 Admin、VPN、财务、Azure、Oracle、VDI、开发等关键字 → 直接定位高价值组与远程接入方式；设备信息 → 终端类型与 Windows 版本；注册应用的主页 URL（例如内部 Splunk 实例）→ 侦察阶段未发现的攻击面入口；服务主体的 `samlMetadataUrl`、SPN、附加域名与虚拟资源（虚拟机、网络、数据库）→ 更完整的资产测绘与后续钓鱼/密码喷洒/横向目标筛选。若租户的 MFA 覆盖不全（例如 Outlook/EWS 协议仍未强制 MFA），拿到这份初始凭据的门槛会进一步降低。
- **边界**：该“普通用户即可读全目录”的行为依赖租户保持默认配置；已收紧成员默认目录读取权限、开启条件访问、或限制管理门户访问的租户，门户与 CLI 的可见范围会缩小。门户访问限制设置是否同样覆盖 AZ CLI / AzureRM PowerShell / Microsoft Graph API 未经证实，需要在目标租户实测。

## 触发条件

- 目标组织使用与 Azure AD 关联的微软云服务（Office 365、Exchange Online、Azure 等），通常还存在 Webmail/ADFS/OWA 登录入口；本地 AD + Azure AD Connect 混合部署最典型，纯云租户同样适用。
- 攻击者掌握任意一个普通员工账号的有效凭据，并能完成一次交互式登录（若账号已启用 MFA，须同步持有 MFA 令牌，或找到租户内未强制 MFA 的认证路径，如未覆盖 MFA 的 EWS/Outlook 协议）。
- 租户保持默认的成员目录读取权限（普通用户可读所有用户与组），用户设置中“限制对 Azure AD 管理门户的访问”未开启，且没有条件访问策略阻断陌生设备/位置/客户端登录。
- 攻击机可访问 login.microsoftonline.com、portal.azure.com / azure.microsoft.com 等微软认证与门户域名，并安装有 AZ CLI（或可改用 AzureRM PowerShell）。

## 利用步骤

1. 用获得的普通用户凭据登录目标 Webmail 门户（如 `https://webmail.domain.com/`，ADFS 联合认证或 OWA 云身份），按需完成 MFA，保持浏览器会话。
2. 在同一浏览器中直接访问 `https://azure.microsoft.com/` 或 `https://portal.azure.com`；在“活动会话中选择帐户”处选中刚才的账户，即可以同一身份进入 Azure 门户（SSO，无管理员权限也成立）。
3. 在门户左侧选择 Azure Active Directory，浏览用户、组及组成员、注册应用、企业应用/服务主体、设备等对象，确认普通用户的可见范围。
4. 在攻击机执行 `az login`：浏览器弹出的授权页列出已登录的账户，选中同一账户完成授权，OAuth 令牌即缓存到本地，后续可非交互地重复导出（无浏览器 SSO 时用 `az login --use-device-code`，把设备代码提交到 `https://microsoft.com/devicelogin`）。
5. 用 `--query` + `--output table/json/tsv` 批量导出：全部用户（含创建时间、UPN、显示名、职位、部门、邮箱、手机、账号是否启用）、按 UPN 查单用户、全部组（名称与描述）、指定组成员、注册应用（名称与主页 URL）、服务主体（主页 URL、发布者、SAML 元数据 URL）。
6. 分析结果：按组名关键字（管理员、VPN、财务、Amazon、Azure、Oracle、VDI、开发者等）筛出敏感组及其成员，得到高价值目标与远程接入途径；应用主页 URL 暴露内部业务系统入口；服务主体与元数据 URL 暴露更多域名与对接系统；设备信息辅助挑选目标终端。
7. 把枚举出的员工名册用于后续钓鱼/密码喷洒的目标筛选，或对暴露的内部应用与门户开展进一步攻击。

## PoC

```bash
# 1) 复用已登录的浏览器会话建立 Azure 会话（先在同一浏览器登录 Webmail 门户）
#    无浏览器 SSO 时：az login --use-device-code，把输出的设备代码提交到 https://microsoft.com/devicelogin
az login

# 2) 导出全部用户关键属性（表格输出）
az ad user list --output table --query '[].{Created:createdDateTime,UPN:userPrincipalName,Name:displayName,Title:jobTitle,Department:department,Email:mail,UserId:mailNickname,Phone:telephoneNumber,Mobile:mobile,Enabled:accountEnabled}'

# 3) 按 UPN 查看单个用户的目录信息（JSON 输出）
az ad user list --output json --query '[].{Created:createdDateTime,UPN:userPrincipalName,Name:displayName,Title:jobTitle,Department:department,Email:mail,UserId:mailNickname,Phone:telephoneNumber,Mobile:mobile,Enabled:accountEnabled}' --upn '<upn>'

# 4) 导出全部组名与描述（按管理员/VPN/财务/云平台等关键字筛选）
az ad group list --output json --query '[].{Group:displayName,Description:description}'

# 5) 导出指定组的成员
az ad group member list --output json --query '[].{Created:createdDateTime,UPN:userPrincipalName,Name:displayName,Title:jobTitle,Department:department,Email:mail,UserId:mailNickname,Phone:telephoneNumber,Mobile:mobile,Enabled:accountEnabled}' --group '<group name>'

# 6) 导出注册应用（主页 URL 常为内部应用地址，如内部 Splunk）
az ad app list --output table --query '[].{Name:displayName,URL:homepage}'
az ad app list --output json --identifier-uri '<uri>'

# 7) 导出服务主体（含 SAML 元数据 URL）
az ad sp list --output table --query '[].{Name:displayName,Enabled:accountEnabled,URL:homepage,Publisher:publisherName,MetadataURL:samlMetadataUrl}'
az ad sp list --output table --display-name '<display name>'
```

## 变体与关联

- 客户端变体：同一已认证会话也可用 AzureRM PowerShell（安装后 `Connect-AzureRmAccount` 弹出登录框复用账户，再调用 Active Directory cmdlets 导出数据）或 Azure .NET 的 AD Graph API 库完成同等枚举；门户 UI 自带浏览能力。
- 认证变体：`az login --use-device-code` 走设备代码流程，由用户在 `https://microsoft.com/devicelogin` 输入代码完成授权。该原语可反向利用——诱导持目标账户的用户在设备登录页输入攻击者生成的代码，等于让受害者替攻击者的 CLI 会话完成授权（设备代码钓鱼思路）。
- 关联：[[cloud-cloud-iam-entra-id-session-cookie-replay]]（微软身份平台会话/Cookie 可被复用为已认证会话，与本卡 SSO 步骤同族）；[[cloud-cloud-iam-azure-powershell-tokencache-plaintext-token]]（Azure PowerShell 本地令牌缓存明文可被窃取复用）；[[cloud-cloud-iam-entra-tenant-id-redirect-uri-adminconsent]]（无需用户凭据的租户枚举路径，可互补）；[[cloud-cloud-iam-entra-guest-self-invite-backdoor-hybrid-sync]]（枚举后普通用户可做的下一步：自邀 Guest 建后门）；[[cloud-cloud-iam-entra-dynamic-group-guest-invite-app-role]]（Guest 邀请的另一利用面）；[[web-generic-auth-browser-cookie-import-outlook-owa-replay]]（OWA 浏览器 Cookie 重放）。

## 检测与防御

- **关闭默认门户访问**：以 Global Administrator 登录 Azure 门户，在 Azure Active Directory → 用户设置 中开启“限制对 Azure AD 管理门户的访问”。该设置是否同样覆盖 AZ CLI / AzureRM PowerShell / Microsoft Graph API 未经证实，不能单独依赖。
- **条件访问**：配置 Conditional Access Policies（管理端访问要求 MFA、合规设备、可信位置、限定客户端应用等），并对普通用户生效。
- **收紧默认目录权限**：将允许成员读取所有用户与组的默认权限关闭（最小化目录可见性）；审查普通成员可读范围内哪些组、注册应用主页 URL、服务主体 SAML 元数据暴露了敏感内网地址，清理或脱敏。
- **身份审计与告警**：监控“同一账号先登录 Webmail/Exchange，短时间内又登录 Azure 门户或 Microsoft Azure CLI/AzureRM PowerShell 客户端”的异常序列；对非管理员账号首次使用 Azure 门户/AZ CLI、以及短时间批量目录读取/全量用户组查询告警。
- **MFA 全覆盖与撤销**：全员 MFA 覆盖包括 EWS/Outlook 在内的协议，避免“邮箱口令可用但 MFA 未覆盖”的旁路成为首个凭据来源；怀疑凭据泄露时立即撤销会话并作废刷新令牌。
- **数据治理**：组名与描述不要暴露用途与敏感设施；应用 homepage 与 SAML 元数据 URL 不要填内部系统敏感地址；定期清理闲置组与注册应用。
