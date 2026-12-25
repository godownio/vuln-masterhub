---
id: web-java-component-jenkins-third-party-oauth-open-login-script-console
title: Jenkins 登录入口放行外部公共邮箱账号（第三方 OAuth 登录未限制域）：任意个人邮箱账号登录即获生产 Jenkins 已认证权限，Script Console 一行 Groovy 读服务器文件并可 `.execute()` 执行命令
type: scenario
domain: web
path: web/java/component
technique: jenkins-third-party-oauth-open-login-script-console-rce
tags:
- jenkins
- java
- ci-cd
- oauth
- authentication
- misconfiguration
- script-console
- groovy
- rce
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1508
  verified_at: '2026-12-22T05:52:27+08:00'
  notes: 已对照原文核对：登录入口允许外部个人公共邮箱账号 OAuth 登录、登录后获生产 Jenkins 已认证权限并能在脚本控制台运行脚本读服务器文件、Script Console 的 .execute()+consumeProcessOutput Groovy 片段与原文一致；已修正步骤 6 为原文所述（厂商删除实例并给予奖励、同意公开），公开 CVE 未展开。未验证点：未实际复现。
url: /docs/web/java/component/web-java-component-jenkins-third-party-oauth-open-login-script-console/
draft: false
kb_aliases:
- Jenkins 第三方 OAuth 登录绕过
- Jenkins 任意个人邮箱账号登录
- Jenkins 外部账号登录生产实例
- Jenkins 开放 OAuth 登录
- Jenkins 登录后脚本控制台读文件
- Jenkins 脚本控制台一行读文件
- Jenkins Groovy execute 命令执行
---

## 一句话结论

原文某个 Jenkins 实例的登录入口允许使用外部公共邮箱（第三方 OAuth）账号登录：研究者用自己的个人邮箱账号成功登录，获得该生产 Jenkins 的已认证权限，并能在 Jenkins 上运行脚本读取服务器文件。原文例 4 给出 Script Console 的两种 Groovy 用法：一行代码读文件（该处为图片，正文未给出文字版），以及用 `'命令'.execute()` + `consumeProcessOutput` / `waitForOrKill` 执行系统命令的片段；是否真能执行取决于实例的授权策略与该账号权限（原文也提醒「已认证 ≠ 能执行脚本/访问构建」）。

## 原理

- **第三方 OAuth 登录未限制域**：Jenkins 安装第三方登录插件（如公共邮箱账号 OAuth 一类）后，登录页会多出外部身份提供方入口。若未把可登录账号限制在组织域名内（hosted domain / 域白名单）或放开了自助注册，任何拥有该提供方账号的外部人员都能完成登录，成为 Jenkins 的已认证用户。
- **已认证用户的默认权限很宽**：旧版 Jenkins 启用安全域后默认授予已认证用户很大权限，普通登录用户可能打开 Manage Jenkins 与 Script Console（`/script`）；原文作者登录后即能在 Jenkins 上运行脚本读服务器文件。
- **Script Console 的 Groovy 能力**：Script Console 在 Jenkins JVM 内执行任意 Groovy。读取文件可用 Groovy 的文件读取 API（原文该示例为截图）；执行系统命令用 Groovy 字符串的 `.execute()`（等价 `Runtime.exec`），并用 `Process.consumeProcessOutput(sout, serr)` 收集 stdout/stderr、`waitForOrKill(1000)` 限时等待。
- **原文实例经过**：研究者通过证书 SAN 查询 + 环境名枚举找到 302 登录型实例（见关联 recon 卡），其中一个实例允许外部个人邮箱账号登录，登录后进入其 Jenkins 生产环境；因可直接运行脚本读任意文件而停止深入并报告。
- **权限边界**：能否打开 Script Console、能否读构建信息由 Jenkins 授权策略与账号权限决定；原文明确说「允许有不同用户权限，你已被授权，但不能保证你能进行远程代码执行」。
- **公开 CVE 是另一条路**：原文顺带列出 Jenkins 的公开 Java 反序列化 RCE（CVE-2016-9299、CVE-2015-8103，仅列名称与链接，未展开），本卡不覆盖。

## 触发条件

- 目标 Jenkins 登录页配置了第三方公共邮箱/云账号 OAuth 登录（原文为个人公共邮箱账号登录），但未限制登录账号的邮箱域，或允许自助注册，任意外部个人账号可登录。
- 登录后的账号具备运行脚本（Script Console）或其它可执行 Groovy 的权限（旧版默认授权下常见；若被矩阵授权收紧为仅管理员则普通登录用户做不到）。
- Jenkins 对攻击者可达（原文经 Censys 证书 SAN 查询 + 环境词枚举从 corp 域找到，302 判定「在登录之后」）。

## 利用步骤

1. 发现登录型 Jenkins 入口：证书 SAN 查子域 + 环境名占位枚举 + 302 判活，见 [[pentest-recon-cert-san-subdomain-env-placeholder-enumeration]]。
2. 打开登录页，选择第三方公共邮箱/OAuth 登录入口，用自己的个人公共邮箱账号登录（原文为个人邮箱账号）。
3. 登录确认已进入目标 Jenkins，检查当前账号权限（能否看到 Manage Jenkins / Script Console）。
4. 访问 `/script`（Script Console），先用一行 Groovy 读取服务器文件验证（原文示例为截图）。
5. 需要验证命令执行时，在 Script Console 提交基于 `.execute()` + `consumeProcessOutput` 的 Groovy 片段（见 PoC）。
6. 原文做法：因已能读取任意系统文件即认为影响充分，未继续在真实目标上演示 RCE，提交报告后厂商删除实例并给予奖励（并同意公开文章）。

## PoC

```groovy
// 原文给出的命令执行片段（Jenkins Script Console）
def sout = new StringBuilder(), serr = new StringBuilder()
def proc = 'ls /etc/'.execute()
proc.consumeProcessOutput(sout, serr)
proc.waitForOrKill(1000)
println "out> $sout err> $serr"
```

（原文另给出「一行代码读取文件」的 Groovy 示例，但该处为外链图片，正文无法转录。）

## 变体与关联

- 同一 sink（Jenkins Script Console 命令执行）但不同入口：[[web-java-component-jenkins-auth-script-console-rce]]（凭据登录 + Jenkins-Crumb + MSF 模块）、[[web-java-component-jenkins-anonymous-read-access-authz-misconfig]]（匿名读误配导致匿名可进脚本控制台）。本卡的区别是「第三方 OAuth 登录未限制域 → 任意外部账号成为已认证用户」的入口。
- 登录后凭据/敏感信息外带：[[web-java-component-jenkins-script-console-master-key-credential-decrypt]]（Script Console 解凭据）、[[web-java-component-jenkins-hudson-secret-plaintext-test-connection-token-leak]]（Secret 取明文）、[[web-java-component-jenkins-job-reconfigure-credential-binding-usercontent-exfil]]、[[cloud-cicd-jenkins-public-build-env-vars-github-token-repo-push]]（匿名构建环境变量泄代码托管平台 token）。
- 相关 recon：[[pentest-recon-cert-san-subdomain-env-placeholder-enumeration]]（本卡入口的发现手法）。
- 边界：授权策略收紧（普通用户无 RUN_SCRIPTS）时登录后未必能执行命令；第三方 OAuth 配置的正确性取决于是否限制域。
- 原文一句话提及的另一条线：Jenkins 插件里配置的第三方代码托管平台 OAuth 凭证可能泄漏为访问其 API 的 token；原文未给出可复现的操作细节（截图不可读），未单独建卡。

## 检测与防御

- 检测：Jenkins 登录日志出现非公司邮箱域的 OAuth 登录成功记录、新账号或异常 IP 登录后访问 `/script` 与 Manage Jenkins；系统审计里 Jenkins 进程派生 shell/子进程。
- 防御：第三方 OAuth 登录只允许组织域名（hosted domain / 域白名单）并关闭自助注册；用 Matrix-based security 按最小权限授权，不给普通用户 RUN_SCRIPTS/Admin；收紧或禁用 Script Console；Jenkins 不直接暴露公网（VPN/零信任访问代理）；启用审计插件并对异常登录告警。
