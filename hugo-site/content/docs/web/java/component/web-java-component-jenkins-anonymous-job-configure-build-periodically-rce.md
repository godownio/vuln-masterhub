---
id: web-java-component-jenkins-anonymous-job-configure-build-periodically-rce
title: Jenkins 匿名仅有 Job/Configure 权限：改 Execute shell 构建步骤并设 Build periodically，无 Build Now 权限也能定时命令执行
type: scenario
domain: web
path: web/java/component
technique: jenkins-job-configure-build-periodically-trigger-rce
tags:
- jenkins
- unauthorized
- authorization-misconfig
- rce
- cron
- ci-cd
- linux
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1462
  verified_at: '2026-12-21T07:59:48+08:00'
  notes: 已对照原文全文与截图 07/09/10/11/12/13 核对：项目矩阵授权策略下匿名 Overall/Read+Job/Read+Job/Configure、管理员全权限防锁死提示、/newJob 建 Test Freestyle 作业、配置页 Execute shell 填入 id/uname -a/cat /etc/passwd、Build periodically 日程表 */1 * * * *、匿名无立即构建按钮、Console Output 回显 uid=1000(jenkins) 与 Jenkins ver. 2.46.1 均与原文截图一致。dedup 复核 new（related 3）：与既有 web-java-component-jenkins-job-create-freestyle-build-step-rce 的差异（仅 Job/Configure 改已有作业 + Build periodically 由服务端定时器触发，对比 Job/Create + 手动 Build Now）成立，--force 独立成卡理由成立。卡内无作者名与来源链接。未验证点：未复跑。
url: /docs/web/java/component/web-java-component-jenkins-anonymous-job-configure-build-periodically-rce/
draft: false
kb_aliases:
- Jenkins 匿名配置权限 RCE
- Jenkins Build periodically 命令执行
- Jenkins 无构建权限定时触发
- Jenkins 项目矩阵授权 匿名 Job Configure
- Jenkins Execute shell 定时构建
- Jenkins 配置权限绕过立即构建限制
---

## 一句话结论

当 Jenkins 用项目矩阵授权策略只给匿名用户「查看 Job + Job Configure」权限时，匿名访问者可以打开现有 Freestyle 作业的配置页，在 Build 段选 Execute shell 写入任意命令，并在构建触发器勾选 Build periodically（如 `*/1 * * * *`）；虽然页面上没有「立即构建」按钮（匿名无 Build 权限），保存后 Jenkins 会按定时规则自动构建，命令即以 Jenkins 服务账号权限执行，Console Output 可见结果。

## 原理

- **Job/Configure 允许改动作业定义**：构建步骤（Execute shell，本质是任意 shell 命令）和 Build Triggers 都属于作业配置，拥有 Job/Configure 即可在 `/job/<name>/configure` 修改并保存。
- **定时触发绕过"无 Build 权限"**：Jenkins 的 Build periodically 触发器由服务端定时器按 cron 表达式自动发起构建。文章验证：匿名用户页面上没有「立即构建(Build Now)」按钮（无 Job/Build），但保存 Build periodically 后，Jenkins 自己按 `*/1 * * * *` 每分钟构建一次——触发由服务端定时器完成，不需要攻击者点击构建或持有 Build 权限。
- **命令执行上下文**：构建步骤由 Jenkins 进程启动 shell 执行，权限即 Jenkins 服务账号。文章环境 `id` 回显 `uid=1000(jenkins)`，`uname -a`、`cat /etc/passwd` 的输出直接出现在 Console Output。
- **权限配置背景**：Jenkins 默认安装下匿名无任何权限；文章把授权策略改为「项目矩阵授权策略」，给匿名只勾 Job 下的 Read 与 Configure（查看 Job、Job Configure）。同时必须给管理员/测试账号勾上全部权限（含 Overall/Read），否则保存后会出现 `admin is missing the Overall/Read permission` 把自己锁死。

## 触发条件

- Jenkins 授权策略为项目矩阵授权策略（或等价配置），匿名/低权限用户对某个 Freestyle 作业拥有 Job/Configure（文章：查看 Job + Job Configure）。
- 存在可配置的 Freestyle 作业（文章由管理员预先通过 `/newJob` 建好 Test；匿名没有 Job/Create）。
- Jenkins 服务可达，匿名可读作业页（Job/Read，可看到「配置」入口与 Console Output）。
- 不依赖特定 CVE 版本；文章环境为 Jenkins 2.46.1（截图页脚），成立与否取决于授权配置。

## 利用步骤

1. （管理员侧前提，文章模拟低权限环境）Configure Global Security → 授权策略选「项目矩阵授权策略」：匿名用户只勾 Overall/Read 及 Job 的 Read、Configure；给管理员/测试账号勾全部权限防止锁死。
2. 管理员访问 `/newJob` 新建 Freestyle 项目（如 `Test`）并保存。
3. 匿名（无痕窗口）打开作业页，能看到「配置(Configure)」链接；作业页没有「立即构建(Build Now)」按钮。
4. 进入 `/job/Test/configure` → Build → Add build step → 选「Execute shell」，Command 填入 `id`、`uname -a`、`cat /etc/passwd` → Save。
5. 进入「构建触发器(Build Triggers)」→ 勾选「Build periodically」，日程表填 `*/1 * * * *` → Save。
6. 等待约一分钟：Build History 出现 #1、#2…；打开 Console Output 可见 `Started by user ...` 与命令输出（文章回显 uid=1000(jenkins)、Linux 版本与 passwd 内容）。
7. 实战时把命令换成反弹 shell、下载执行或读凭据等。

## PoC

```text
# 构建步骤：Execute shell
id
uname -a
cat /etc/passwd

# 构建触发器：Build periodically，日程表
*/1 * * * *
```

```text
入口与回显：
http://<target>:8080/job/Test/configure   # 匿名有 Configure 链接即可打开
http://<target>:8080/job/Test/2/console   # Console Output 查看命令输出
# 匿名无 Build 权限：作业页无“立即构建”按钮，靠 Build periodically 定时触发
```

## 变体与关联

- [[web-java-component-jenkins-job-create-freestyle-build-step-rce]]：有 Job/Create 时新建作业 + 点 Build Now 触发；本卡只要求已有作业的 Job/Configure，且靠 Build periodically 绕过没有 Build 权限的限制（触发方式与权限点不同）。
- 其他无需 Build 权限的触发入口还有 SCM polling、远程触发（需 token）等，但需对应配置；Build periodically 最简单且不需要额外条件。
- 若匿名同时有 Job/Read，Console Output 直接返回命令结果（文章演示即如此）；文章还提到某些版本匿名可访问 asynchPeople 枚举用户名后爆破弱口令（仅一句带过）。
- Script Console 未授权/已认证路径见 [[web-java-component-jenkins-unauth-manage-script-console-rce]] 与 [[web-java-component-jenkins-auth-script-console-rce]]；仅有 Job/Configure 时的另一条路（Matrix 作业 Combination Filter Groovy 沙箱绕过）见 [[web-java-component-jenkins-matrix-project-combination-filter-groovy-sandbox-bypass]]；匿名只读泄露见 [[web-java-component-jenkins-anonymous-read-access-authz-misconfig]]。

## 检测与防御

- 防御：不要给匿名用户任何 Job 级权限（尤其 Job/Configure、Job/Create）；启用安全域与最小权限授权，定期审计授权矩阵。
- 检测：审计作业配置变更记录（构建步骤被改为 shell、Build Triggers 被加上 Build periodically）、匿名触发的构建（`Started by user unknown or anonymous`）、Console Output 中的敏感命令。
- 加固：不把 Jenkins 暴露公网；限制管理端口来源 IP；对构建脚本与触发器变更做告警。
