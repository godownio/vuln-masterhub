---
id: web-java-component-jenkins-job-reconfigure-credential-binding-usercontent-exfil
title: Jenkins 仅可重配置已有作业：Build Environment 用 Use secret text(s) or file(s) 把凭据绑定为环境变量，构建步骤 echo 到 userContent 目录形成匿名可读凭据文件
type: scenario
domain: web
path: web/java/component
technique: jenkins-job-reconfigure-credential-env-binding-usercontent-exfil
tags:
- jenkins
- java
- ci-cd
- job-reconfigure
- credentials
- environment-variable
- usercontent
- exfil
- windows
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1411
  verified_at: '2026-12-20T07:10:45+08:00'
  notes: 已对照原文及17张截图核对（匿名读/建作业/重配置外带均与图一致）；未实际复现，PoC 为文章示例；原文未给受影响版本
url: /docs/web/java/component/web-java-component-jenkins-job-reconfigure-credential-binding-usercontent-exfil/
draft: false
kb_aliases:
- Jenkins userContent 凭据外带
- Jenkins Use secret text(s) or file(s)
- Jenkins 环境变量凭据外泄
- Jenkins 重配置作业窃密
- Jenkins credentials 绑定环境变量
- Jenkins 仅配置权限利用
---

## 一句话结论

攻击者只有作业重配置权限（无创建权限、无 Script Console）时，可编辑已有 Freestyle 作业：在 Build Environment 勾选 “Use secret text(s) or file(s)” 把 Jenkins 凭据绑定成环境变量，再在构建步骤用 `echo %user% >> "...\Jenkins\userContent\out.txt"`、`echo %password% >> ...` 把凭据明文写入 userContent 文件夹；构建后任何人（含匿名只读用户）访问 `http://<jenkins>/userContent/out.txt` 即可拿到 `backup-svc` / `JenkinsPassword9999` 一类的凭据明文。

## 原理

- **凭据绑定把密文实时解成环境变量**：“Use secret text(s) or file(s)” 是 Jenkins 凭据绑定（credentials-binding）功能：在 Build Environment 中选择凭据并指定环境变量名（如 user、password），构建运行时 Jenkins 调用内部的 `hudson.util.Secret` 把 credentials.xml 的 `{AQAAAB...}` 密文解成明文注入构建进程环境变量。Windows 用 `%VAR%` 引用、Unix 用 `$VAR`（文章明确说明）。
- **userContent 是免鉴权静态目录**：文章指出 userContent 文件夹不受 Overall/Read 之外的任何访问控制约束——任何有 Overall/Read（含匿名只读，见匿名读卡）的人可直接 GET `/userContent/<file>`。构建步骤里 `echo` 重定向即可把凭据明文变成匿名可读的静态文件，形成不回显、不外连的隐蔽外带通道。
- **权限门槛更低**：只需对已有作业有 Configure（及 Build/调度）权限即可；文章描述“只能重新配置作业的话，区别也不大，只不过这时攻击者必须编辑现有作业并安排构建作业”。若还能加新构建步骤，则与命令执行等价（见作业创建卡）。
- **为什么能读到明文**：credentials.xml 里存的是 `{AQAAAB...}` 密文，但凭据绑定在 Jenkins JVM 内部完成解密后以环境变量交给构建；攻击者无需接触 master.key。
- **持久外带**：每次构建都会把结果重定向到该目录，可作为每次构建自动窃秘的持久点（文章指出攻击者可将后门植入现有构建项目，每次构建后把控制台输出中的凭据重定向到该目录）。

## 触发条件

- 攻击者对至少一个已有作业有 Configure 权限，并能触发构建（或等待定时/触发构建）；可为低权限登录用户。
- Jenkins 凭据库中存在可被凭据绑定功能选中的凭据（用户名口令/Secret text 等）。
- userContent 目录存在且 Jenkins 开启静态服务（默认可用；Windows 常见 `C:\Program Files (x86)\Jenkins\userContent\`）。
- 构建节点/步骤允许执行批处理或写文件（默认支持）；Linux 对应 `$JENKINS_HOME/userContent/` 与 Execute shell。

## 利用步骤

1. 用低权限账号登录（或匿名配置权限）打开目标项目（示例 BackupProject）→ 左侧 Configure。
2. Build Environment 勾选 “Use secret text(s) or file(s)”，添加凭据绑定：选择目标凭据（如用户名口令 backup-svc），设置环境变量名 `user` 与 `password`。
3. Build → Add build step → “Execute Windows batch command”（或 Execute shell），填入 PoC 中的 echo 重定向，把 `%user%`/`%password%` 追加写入 `C:\Program Files (x86)\Jenkins\userContent\out.txt`。
4. Save → Build Now（或等下一次定时构建）。
5. 浏览器访问 `http://<jenkins>:8080/userContent/out.txt`，读出 `backup-svc` / `JenkinsPassword9999`（文章结果）；无需登录。
6. 用泄露明文凭据横向到对应系统（backup-svc 等）；可重复触发构建保持更新。

## PoC

```bat
:: 重配置后的 Execute Windows batch command 构建步骤（文章示例）
echo %user% >> "C:\Program Files (x86)\Jenkins\userContent\out.txt"
echo %password% >> "C:\Program Files (x86)\Jenkins\userContent\out.txt"
```

```text
# 读取外带文件（任一 Overall/Read 用户，含匿名）
http://<jenkins>:8080/userContent/out.txt
# 输出示例：
# backup-svc
# JenkinsPassword9999
```

环境变量名 `user`/`password` 来自 “Use secret text(s) or file(s)” 绑定时指定的名字；Unix 构建步骤改为 `echo $user >> $JENKINS_HOME/userContent/out.txt`。

## 变体与关联

- 有创建作业权限时见 [[web-java-component-jenkins-job-create-freestyle-build-step-rce]]（无需重配置现有作业，直接加构建步骤执行命令）。
- Script Console 入口与凭据解密见 [[web-java-component-jenkins-script-console-master-key-credential-decrypt]]、[[web-java-component-jenkins-hudson-secret-plaintext-test-connection-token-leak]]。
- 匿名可读 userContent 的前提与判断见 [[web-java-component-jenkins-anonymous-read-access-authz-misconfig]]；若 userContent 不可写/不可读，也可把凭据 echo 到构建输出，由能看 console output 的只读用户读取。
- 变体：写入 userContent 的不只是凭据，还可 echo 命令输出实现信息外带；若允许加 shell 步骤，可直接反弹 shell。
- **边界**：账号无 Job/Configure（只有读或只读构建历史）时不成立；凭据绑定插件被禁用、凭据限定为项目/文件夹级不可选、或 userContent 被反向代理屏蔽时，需换输出位置（workspace、console、外连）。

## 检测与防御

- **检测**：作业配置 diff 出现 “Use secret text(s) or file(s)”/新增环境变量绑定、新增 Execute batch/shell 步骤写入 userContent；构建历史中 job 配置变更（谁改了 Config）；`<jenkins>/userContent/` 写入审计与异常访问日志（尤其匿名 GET userContent 下 txt 等非静态资产）；Jenkins 进程派生的 cmd/echo 子进程；构建输出中 `%password%` 等引用。
- **防御**：收紧 Job/Configure 权限（矩阵授权按项目粒度，不给普通用户全局 Configure）；不启用不必要的凭据绑定；不要把长期凭据做成全局可选凭据（用 Folder 级/外部提供者并限制用途）；Jenkins 不暴露匿名读；定期检查/清理 userContent；Jenkins 进程降权与 Agent 隔离。
- **应急**：撤销并轮换泄露凭据；检查 userContent、workspace 与构建输出是否残留 secrets；审计作业配置变更与最近构建，清除恶意构建步骤/后门。
