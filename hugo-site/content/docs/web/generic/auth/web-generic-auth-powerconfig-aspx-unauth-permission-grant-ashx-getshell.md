---
id: web-generic-auth-powerconfig-aspx-unauth-permission-grant-ashx-getshell
title: 未授权 PowerConfig.aspx 权限配置页：给学生组开启后台登录权限，配合默认学籍号口令进后台传 ashx Getshell
type: scenario
domain: web
path: web/generic/auth
technique: unauth-permission-config-page-privilege-grant
tags:
- aspnet
- auth
- authorization
- unauth
- bfla
- privilege-escalation
- default-password
- webshell
- education
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V893
  verified_at: '2026-11-17T06:46:06+08:00'
  notes: 已对照 content.md 与12张图核对全链：图05 /admin 目录遍历（IIS 列表含 PowerConfig.aspx/UpLoadFiles.aspx），图06 在校生 xls 含姓名/身份证件号/学号，图07 学籍号登录提示「用户权限限制，无法登录后台」，图08 未授权 /admin/PowerConfig.aspx「用户权限管理」页（学生组 + ☑允许进入后台），图09 授权后登录成功见 admin 与全部用户列表，图10 下载专区上传入口，图11 Burp 捕获 /uploadfile/file/*.ashx（Referer /admin/UpLoadFiles.aspx），图12 .ashx?x=ipconfig 执行回显（Windows 6.1.7601，C:\Windows\SysWOW64\inetsrv）。修正点：原文未展示 login.aspx 表单参数名，已将 PoC 的 type/username/password 示意参数改为字段要素说明。与 admin-users-role-grant-missing-role-check（需低权会话）、unauth-user-create-admin-takeover（未授权建号）等卡非同链，dedup 无同链候选。原文未标注产品名/版本，未设 affected_versions。未验证点：未复现；「未授权」依据原文自述与截图。
url: /docs/web/generic/auth/web-generic-auth-powerconfig-aspx-unauth-permission-grant-ashx-getshell/
draft: false
kb_aliases:
- PowerConfig.aspx 未授权
- 用户权限管理 未授权访问
- 学生组允许进入后台
- 默认学籍号口令
- 教育系统权限配置页提权
- ashx Getshell
---

## 一句话结论

某 ASP.NET 教育产品的 `/admin/PowerConfig.aspx`（用户权限管理）无需登录即可访问，页面可直接给「学生」等权限组勾选「允许进入后台」并保存；配合该产品默认的「账号=密码=学籍号」初始口令（学籍号来自 `/admin` 目录遍历泄露的 `/admin/userfiles` 在校生信息表），原本被提示「用户权限限制，无法登录后台」的学生账号即可登录管理后台、查看全部用户信息，并在下载专区上传 `.ashx` 木马 Getshell。

## 原理

- **未授权的高权功能页**：产品后台登录在 `/admin/login.aspx`，但权限配置文件 `/admin/PowerConfig.aspx` 没有做任何认证/授权检查，直接访问即渲染「用户权限管理」页面。页面提供「分配登录权限 / 分配应用权限」两个维度，左侧选择权限组（普通用户、学生、老师、管理员、咨询师……），右侧勾选「允许进入后台」；保存后该组下所有账号获得后台登录资格。根因是把“权限管理”当成普通配置页面，功能级访问控制（BFLA）缺失，且“后台登录资格”与“后台数据访问角色”共用同一套可被匿名修改的配置。
- **默认口令放大影响**：该产品部署在学校时，登录账号与初始密码都是学籍号；非学校用户则是 ID 号。学籍号可从两个信息泄露点拿到：`/admin` 目录遍历（IIS 目录浏览）列出后台所有 aspx 与子目录；`/admin/userfiles` 下存在《2018在校生综合信息查询.xls》，包含姓名、性别、身份证件号、专业、学籍号、家庭现地址等，学籍号即默认凭据。
- **为什么先失败后成功**：学生账号初始无后台登录权限，用学籍号/学籍号登录 `/admin/login.aspx` 会提示「登录失败，用户权限限制，无法登录后台！」——验证了凭据正确、受限的是“登录权限”开关。PowerConfig.aspx 把这个开关打开后，同一凭据即可进入后台。
- **后利用**：登录后「用户信息」页列出全部用户（含 admin 与学籍号、用户组、分配权限按钮等）；「下载专区」的上传（`/admin/UpLoadFiles.aspx`）允许上传 `.ashx`，上传后文件落在 `/uploadfile/file/...ashx`，IIS 将其交给 .NET 处理器执行，形成 webshell。
- **批量风险**：同类产品被众多学校共用，权限组开关与默认口令规则一致，只要目录遍历仍在，单个目标验证过的链路可在同产品其他学校实例复用（原文称“getshell 众多学校”）。

## 触发条件

- 目标为该 ASP.NET 教育产品，`/admin/PowerConfig.aspx` 可未授权访问且在提交时仍不校验会话/角色（或仅前端隐藏）。
- 目标启用了目录浏览（`/admin` 可见文件列表），且 `/admin/userfiles` 存在含学籍号的公开表格。
- 学生/普通用户账号仍使用「账号=密码」的初始口令（产品或学校未强制改密）。
- 后台存在允许上传脚本后缀的上传点（本例下载专区 `UpLoadFiles.aspx` 接受 `.ashx`），且上传目录可执行。
- 若 PowerConfig 的“登录权限”与“应用权限”分别控制入口与功能，两步都要放开（本例先放登录权限即可进入后台）。

## 利用步骤

1. 访问 `http://target/admin`，利用目录遍历列出后台文件，确认存在 `PowerConfig.aspx`、`UpLoadFiles.aspx` 等。
2. 浏览 `/admin/userfiles`，下载 `2018在校生综合信息查询.xls` 等敏感表格，提取学籍号（同时获得 PII：姓名、身份证号、家庭住址）。
3. 用 `学籍号/学籍号` 尝试登录 `http://target/admin/login.aspx`：若提示「用户权限限制，无法登录后台」，说明凭据正确但缺后台登录权限。
4. 直接访问 `http://target/admin/PowerConfig.aspx`：在「分配登录权限」中选择权限组「学生」，勾选「允许进入后台」并保存；如需要，再在「分配应用权限」中放开对应功能。
5. 再次用学生账号登录 `/admin/login.aspx`，进入「用户信息」页，确认可查看全部用户（含 admin 与学籍号）。
6. 进入「下载专区」，通过 `/admin/UpLoadFiles.aspx` 上传 `.ashx` webshell，在响应/Burp 中拿到 `/uploadfile/file/<随机名>.ashx` 地址。
7. 访问 `http://target/uploadfile/file/<随机名>.ashx?x=ipconfig`，命令执行成功（IIS 工作进程权限，`C:\Windows\SysWOW64\inetsrv>`）。

## PoC

```http
# 1) 目录遍历 + 敏感表格
GET /admin HTTP/1.1
Host: target

GET /admin/userfiles/2018在校生综合信息查询.xls HTTP/1.1
Host: target
# 表格字段：姓名/性别/身份证件号/专业/学籍号/家庭现地址……

# 2) 默认口令登录后台（先被权限限制）
POST /admin/login.aspx HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

# 表单要素：身份=学生（单选）、用户账号=<学籍号>、密码=<学籍号>
# 原文未展示具体参数名，以下为示意
<login-type>=学生&<account-field>=<学籍号>&<password-field>=<学籍号>

# 3) 未授权打开权限配置页，给学生组勾选“允许进入后台”
GET /admin/PowerConfig.aspx HTTP/1.1
Host: target
# 权限组=学生；登录权限[允许进入后台]=checked；保存

# 4) 上传 ashx webshell 后访问
GET /uploadfile/file/<随机名>.ashx?x=ipconfig HTTP/1.1
Host: target
```

```text
PowerConfig.aspx 页面要素（截图实景）：
用户权限管理
  [分配登录权限] [分配应用权限]
  权限组：普通用户 / 学生 / 老师 / 管理员 / 普通 / 咨询师 / 后台限制删除修改
  登录权限：☑ 允许进入后台
```

## 变体与关联

- 变体：PowerConfig 的「应用权限」页进一步放开学生可访问的模块；只开登录权限即可浏览用户信息，说明后台功能普遍只校验登录态。
- 变体：同产品其他实例若默认口令已改，可用 `/admin/userfiles` 表格中的身份证号构造「学号@身份证后六位」等常见教育默认口令规则再试（见相关卡）。
- 关联：[[web-generic-auth-admin-users-role-grant-missing-role-check]]（后台只校验登录不校验角色的赋权提权，需低权会话；本卡是权限配置页完全未授权）、[[web-generic-auth-unauth-user-create-admin-takeover]]（未授权创建管理员）、[[web-generic-file-upload-dotnet-uploadpicture-aspx-webshell]]、[[web-dotnet-ashx-upload-query-filename-path-arbitrary-write]]（上传 ashx/aspx Getshell 的同类利用）、[[pentest-initial-access-supply-chain-shared-initial-password-mass-login]]（同产品多校共用初始口令的批量面）。
- 边界：PowerConfig.aspx 加认证/角色校验后失效；默认口令已强制修改、目录浏览关闭、上传点做后缀白名单或上传目录禁止执行时链路中断。

## 检测与防御

- **修复**：`PowerConfig.aspx` 等后台配置页统一接入认证与管理员角色校验，默认拒绝；“登录权限/应用权限”的变更要求管理员会话与二次确认、写审计日志。
- **口令与信息面**：强制首次登录改密、初始口令一账号一密；关闭 IIS 目录浏览，`/admin/userfiles` 等目录禁止匿名列出与下载敏感表格；对 PII 文件做访问控制。
- **上传**：上传点按白名单校验扩展名（拒绝 .ashx/.aspx/.asmx 等可执行后缀）+ 随机重命名 + 上传目录禁止脚本解析。
- **检测**：未登录请求访问 `/admin/PowerConfig.aspx`、权限组批量变更；同一源 IP 用大量学籍号/ID 号尝试登录并出现成功；`/uploadfile/file/*.ashx` 等脚本路径的访问与命令执行参数；IIS 日志中 `w3wp.exe` 派生 `cmd.exe` 的行为。
