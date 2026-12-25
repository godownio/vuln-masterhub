---
id: web-java-component-jenkins-anonymous-read-access-authz-misconfig
title: Jenkins Authorization 误勾 Allow anonymous read access：未认证可读构建历史与凭据插件条目，匿名 Script Console 开放则 Groovy 命令执行
type: scenario
domain: web
path: web/java/component
technique: jenkins-anonymous-read-access-authz-misconfig
tags:
- jenkins
- java
- ci-cd
- authz
- misconfiguration
- anonymous-access
- information-disclosure
- script-console
- rce
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1411
  verified_at: '2026-12-20T07:10:37+08:00'
  notes: 已对照原文及17张截图核对（匿名读/建作业/重配置外带均与图一致）；未实际复现，PoC 为文章示例；原文未给受影响版本
url: /docs/web/java/component/web-java-component-jenkins-anonymous-read-access-authz-misconfig/
draft: false
kb_aliases:
- Jenkins 匿名读访问
- Allow anonymous read access
- Jenkins 匿名访问构建历史
- Jenkins 匿名访问凭据插件
- Jenkins 匿名脚本控制台
- Jenkins 未认证信息泄露
---

## 一句话结论

Jenkins 启用安全域后，若在全局安全的 Authorization 中误勾 “Allow anonymous read access”（或用 Matrix-based security 给 anonymous 授予读权限），未登录访客就能看到 New Item / Build History / Credentials 等菜单，读取构建历史、控制台输出与凭据插件条目；若匿名账号还拥有 Script Console 权限，未认证即可在 Jenkins JVM 内执行任意 Groovy，等价于以服务账号权限 RCE。

## 原理

- **认证不等于授权**：Jenkins 全局安全的 Security Realm（Jenkins 自带用户库 / LDAP / Active Directory / SAML / Google 登录等）只决定“你是谁”；Authorization 策略（Anyone can do anything、Legacy mode、Logged-in users can do anything、Matrix-based security、Project-based Matrix 等）决定“你能做什么”。启用登录认证后，在 “Logged-in users can do anything” 一类策略下会多出 “Allow anonymous read access” 复选框，勾上后匿名用户获得 Overall/Read 及 Job/Read、View/Read 等基础读权限。
- **匿名读暴露什么**：文章指出启用后攻击者可访问构建历史记录与凭据插件——构建历史和控制台输出可能含源码、密钥、Token；凭据页面暴露凭据条目（ID/描述等元数据，旧版 Jenkins 页面暴露面更大）。这是文章总结的“最常见的错误配置”。
- **匿名 Script Console 等于 RCE**：Script Console（`/script`）接收任意 Groovy 并在 Jenkins JVM 内执行，Groovy 的 `"cmd".execute()` 等价于 `Runtime.exec`。正常授权下匿名没有 RUN_SCRIPTS；但若管理员把脚本权限也放开给匿名（或授权矩阵配置过宽），未认证访问者即可直接执行命令，权限为 Jenkins 服务账号（Windows 安装默认 `NT AUTHORITY\SYSTEM`，Linux 安装默认 `jenkins` 用户）。文章明确写到“有些系统还启用了匿名脚本控制台访问权限……攻击者就能够全权使用 Java 运行时来执行命令”。
- **页面判断特征**：未登录访问 Jenkins 首页，右上角仍显示 “log in” 按钮，但左侧已出现 New Item、People、Build History、Manage Jenkins、Credentials、New View 等菜单（或 “Please create new jobs to get started” 提示）——说明安全域已启用但匿名读权限开放。这与“未启用安全域/匿名管理员”的“不安全的 Jenkins”告警是两种不同形态（后者见关联卡）。
- **认证侧同族误配**：使用 Active Directory / Google 登录等认证插件时，若插件把全部域用户或全部外部账号都视为已认证用户，而授权策略又是 “Logged-in users can do anything”，则任何拿到域凭据（哪怕是低权限域账号）的人都能登录 Web 控制台并进入 Script Console。文章提醒授权边界要按边缘情况做安全测试，认证配置同样要严加保护。

## 触发条件

- Jenkins 已启用安全域（存在登录页），但 Authorization 勾选了 “Allow anonymous read access”，或 Matrix-based security 给 anonymous 授予了读权限。
- Jenkins HTTP 端口（常见 8080）对攻击者可达（公网暴露或内网可达）。
- 匿名脚本控制台 RCE 额外要求：匿名用户被授予 RUN_SCRIPTS/Script Console（或授权策略过宽使匿名可执行脚本）。
- 认证插件放行变体额外要求：AD/Google 等认证插件不限制来源账号，且登录后默认授权过宽（能进 Script Console）。

## 利用步骤

1. 未登录访问 `http://<target>:8080/`，记录右上角是否存在 “log in” 按钮，检查左侧是否出现 New Item、Build History、Manage Jenkins、Credentials、New View 等菜单；若“登录按钮存在而功能菜单可见”，即匿名读权限开放。
2. 直接访问 `http://<target>:8080/credentials/` 枚举凭据条目（ID、描述等）；访问各 Job 的 Build History 与 console output（如 `/job/<name>/1/console`）找源码、密钥、Token 等敏感信息。
3. 访问 `http://<target>:8080/script` 与 `/manage`；若匿名可打开 Script Console，提交 Groovy 验证执行：`println "whoami".execute().text`（Windows 返回 `nt authority\system`，Linux 返回 `jenkins`）。
4. 若匿名只有读权限、没有 Script Console，则结合其他入口提升危害：匿名可创建工作的情况下见作业创建卡；弱口令/泄露凭据登录见已认证 Script Console 卡。
5. 若目标是 AD 插件认证：用任意域账号口令尝试登录 Web 控制台（不需要 Jenkins 专属账号）；若登录成功后默认授权允许，再进 Script Console；同时用域账号也能访问其它 AD 集成系统。

## PoC

```text
# 1) 匿名可读特征：登录按钮（log in）与功能菜单同时存在
http://<target>:8080/
http://<target>:8080/credentials/
http://<target>:8080/job/<job>/1/console

# 2) 匿名 Script Console（若已放开）
http://<target>:8080/script
```

```groovy
// Script Console 验证执行权限（命令在 Jenkins 服务账号下运行）
println "whoami".execute().text
```

## 变体与关联

- 未启用安全域（匿名即管理员，“不安全的 Jenkins”告警）见 [[web-java-component-jenkins-unauth-manage-script-console-rce]]；本卡是“已启用认证但授权误开匿名读”的另一常见形态，触发条件与页面特征不同。
- 凭据登录后进 Script Console 见 [[web-java-component-jenkins-auth-script-console-rce]]；AD/Google 等认证插件放行全部域用户/外部账号时，任意域凭据即等价于有效 Jenkins 凭据。
- 匿名同时拥有创建/重配置作业权限时：见 [[web-java-component-jenkins-job-create-freestyle-build-step-rce]] 与 [[web-java-component-jenkins-job-reconfigure-credential-binding-usercontent-exfil]]。
- 匿名读可拿到凭据条目但不能解密；拿到 Script Console 后读密钥与解密见 [[web-java-component-jenkins-script-console-master-key-credential-decrypt]]。
- **边界**：禁止匿名读/匿名功能后本卡不成立；Jenkins 在反向代理后仅内网可达时匿名读更多是内网信息泄露面；现代 Jenkins 版本对 credentials 页面的匿名可见字段已收敛，但仍建议不要匿名暴露。

## 检测与防御

- **检测**：Web 访问日志中没有会话 Cookie 的请求访问 `/credentials/`、`/job/*/*/console`、`/script`、`/manage`；匿名会话直接进入功能页；首页同时出现 “log in” 按钮与功能菜单；Jenkins 进程账号下的可疑 Groovy 执行或子进程（java → cmd/powershell）；AD 集成中不常见域账号的 Jenkins 登录。
- **防御**：Authorization 使用 Matrix-based/Role-based 最小权限，不给 anonymous 授予 RUN_SCRIPTS/Script Console、Job/Configure、Job/Create；避免勾选 “Allow anonymous read access”，若必须，确认构建历史/控制台输出/凭据条目没有敏感内容；AD/Google 等认证插件限定允许登录的域组/账号域；Jenkins 不暴露公网、限制来源 IP；审计登录与匿名访问日志。
- **应急**：收紧授权策略并关闭匿名 Script Console；轮换可能经构建历史/控制台输出/凭据条目泄露的凭据；检查近期构建记录、新增任务与凭据、Script Console 执行记录。
