---
id: web-java-component-jenkins-job-create-freestyle-build-step-rce
title: Jenkins 具备建作业权限时新建 Freestyle 项目并添加 Execute Windows batch command 构建步骤，Build Now 后控制台输出回显以 SYSTEM 执行的命令
type: scenario
domain: web
path: web/java/component
technique: jenkins-job-create-freestyle-build-step-command-exec
tags:
- jenkins
- java
- ci-cd
- job
- freestyle
- build-step
- rce
- windows
- system
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1411
  verified_at: '2026-12-20T07:10:41+08:00'
  notes: 已对照原文及17张截图核对（匿名读/建作业/重配置外带均与图一致）；未实际复现，PoC 为文章示例；原文未给受影响版本
url: /docs/web/java/component/web-java-component-jenkins-job-create-freestyle-build-step-rce/
draft: false
kb_aliases:
- Jenkins 创建作业 RCE
- Jenkins Freestyle 构建步骤命令执行
- Jenkins New Item 命令执行
- Jenkins 无脚本控制台 作业命令执行
- Jenkins 构建步骤加管理员账号
- Jenkins 匿名创建作业
---

## 一句话结论

无法访问 Script Console、但当前账号（或匿名）在 Jenkins 上有创建作业权限时，New Item 新建 Freestyle 项目，在 Build 段 Add build step → “Execute Windows batch command” 填入系统命令（如 `whoami`、`net users /add backup Password123`、`net localgroup administrators /add backup`），保存后 Build Now，Console Output 回显 `nt authority\system` 与命令结果——以 Jenkins 服务账号（Windows 默认 SYSTEM）执行任意命令，危害与 Script Console 几乎等价。

## 原理

- **作业是构建步骤的执行载体**：Freestyle 项目的 Build 段可添加 “Execute Windows batch command”（Windows）/“Execute shell”（Unix）等步骤；构建时由 Jenkins 进程启动 shell 执行命令，权限即 Jenkins 服务账号（Windows 安装默认 `NT AUTHORITY\SYSTEM`，Linux 安装默认 `jenkins` 用户）。
- **权限门槛低**：只要用户有 Job/Create 权限即可新建任务并让自己的构建步骤运行；文章演示的环境因匿名开放创建，构建记录显示 `Started by user unknown or anonymous`——创建者甚至不需要登录。
- **与 Script Console 等价**：文章明确指出，获得创建作业的权限时，攻击者所能做的事情与获得 Script Console 访问权限几乎一样；差别是必须真正跑一次构建，结果在控制台输出里回显。
- **危害放大**：构建历史与控制台输出对所有能看 build history/console output 的用户可见；若历史/输出里有敏感信息（源码、密钥、Token），有只读权限的人即可读取。文章提醒要审计控制台输出与构建历史。
- **为什么成立**：Jenkins 把“配置构建步骤”当作受权限控制的管理操作，但构建步骤本质是任意命令，缺少对低权限/匿名配置者的隔离；一旦 Job/Create 被放给低权限或匿名用户，就直接成为命令执行入口。

## 触发条件

- 攻击者拥有创建作业权限（Job/Create：匿名开放配置、宽松的 Matrix 授权，或已登录低权限用户），或安全域未启用/匿名即管理员。
- Jenkins 支持 Freestyle 作业，且允许执行 Execute Windows batch command / Execute shell 构建步骤（默认支持）。
- Jenkins 进程可执行系统命令（默认；受限容器/受限 Agent 隔离除外）。
- 能触发 Build Now（构建/调度权限），或等待定时/触发条件。

## 利用步骤

1. 未登录或登录后访问 Jenkins 首页，确认存在 New Item（或 “create new jobs”）入口。
2. New Item → 输入名称（如 BackupProject）→ 选择 Freestyle project → OK。
3. Build 段点 Add build step → 选 “Execute Windows batch command”，在 Command 填入命令（PoC）；Linux 目标用 “Execute shell”。
4. Save → 任务页点 Build Now。
5. 构建完成点控制台输出 Console Output：可见 `Started by user unknown or anonymous`、`nt authority\system`（Windows）与命令回显（如 tasklist 输出）。
6. 用构建步骤直接加管理员账号（示例 `net users /add backup Password123` + `net localgroup administrators /add backup`），或换反弹 shell/读敏感文件等命令。

## PoC

```bat
:: Execute Windows batch command 构建步骤内容（文章示例）
whoami
tasklist /v
net users /add backup Password123
net localgroup administrators /add backup
```

```text
# 入口与回显
http://<target>:8080/newJob                       -> Freestyle project
http://<target>:8080/job/<name>/configure
http://<target>:8080/job/<name>/build?delay=0sec  # Build Now
http://<target>:8080/job/<name>/1/console         # 控制台输出回显 nt authority\system
```

## 变体与关联

- 只能重配置现有作业（无创建权限）时：见 [[web-java-component-jenkins-job-reconfigure-credential-binding-usercontent-exfil]]（同样可加构建步骤执行命令；该卡另演示凭据绑定环境变量 + userContent 外带）。
- Script Console 入口：未认证见 [[web-java-component-jenkins-unauth-manage-script-console-rce]]，凭据登录见 [[web-java-component-jenkins-auth-script-console-rce]]；文章指出 Job/Create 权限与 Script Console 危害几乎等价，是 Script Console 被禁/不可达时的替代路径。
- 只读权限（能看构建历史与控制台输出）即可利用已有构建输出做信息泄露，见 [[web-java-component-jenkins-anonymous-read-access-authz-misconfig]]。
- Linux 目标把构建步骤换成 Execute shell（`id; cat /etc/passwd` 等），权限为 jenkins 服务账号；Windows 默认 SYSTEM，可直接接管主机。
- **边界**：授权矩阵不给 Job/Create（或只给项目级 Create 且匿名/低权账号不可用）时不成立；Jenkins 在反向代理后仅内网可达时是内网横向/提权面。

## 检测与防御

- **检测**：新建 Freestyle 作业 + Execute batch/shell 构建步骤的配置变更；`Started by user unknown or anonymous` 的构建记录；Jenkins 进程（java.exe）派生 cmd.exe/powershell.exe 子进程执行 whoami/tasklist/net user 等；主机侧 `net users /add`、`net localgroup administrators /add` 审计事件；Jenkins 目录/工作区新增脚本与输出。
- **防御**：禁用匿名访问与匿名 Job/Create；最小权限授权（普通用户不给 Job/Create；构建权限与配置权限分离）；Jenkins 进程降权为专用低权账号（不要用 SYSTEM/Administrator）；控制器 Agent 隔离（构建跑专用 agent、脚本审批/沙箱/容器化）；审计作业配置变更与构建历史；定期清理不明作业。
- **应急**：禁用可疑作业，检查控制台输出/构建历史；排查 Jenkins 主机本地账号（net user、Administrators 组）、计划任务与新增持久化；轮换构建相关凭据。
