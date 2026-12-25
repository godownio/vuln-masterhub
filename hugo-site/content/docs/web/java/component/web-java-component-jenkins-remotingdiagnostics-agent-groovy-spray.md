---
id: web-java-component-jenkins-remotingdiagnostics-agent-groovy-spray
title: Jenkins 控制器 Script Console 经 RemotingDiagnostics 向全部 agent 批量下发 Groovy：一次投放、多节点执行与 base64 嵌套载荷
type: scenario
domain: web
path: web/java/component
technique: jenkins-remotingdiagnostics-agent-groovy-spray
tags:
- java
- jenkins
- groovy
- script-console
- remoting
- agent
- lateral-movement
- base64
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1265
  verified_at: '2026-12-14T18:47:24+08:00'
  notes: 已对照原文核对：Jenkins.instance.computers 遍历、if(it.hostName) 过滤、RemotingDiagnostics.executeGroovy(command, it.getChannel()) 批量下发、base64 嵌套载荷与跨网段 agent 散布均与原文一致；未在 Jenkins 环境复跑。
url: /docs/web/java/component/web-java-component-jenkins-remotingdiagnostics-agent-groovy-spray/
draft: false
kb_aliases:
- Jenkins agent 批量执行
- RemotingDiagnostics.executeGroovy
- Jenkins.instance.computers
- agent 散布
- Groovy 嵌套脚本
- Jenkins 主节点横向
---

## 一句话结论

拿下 Jenkins 控制器（管理员或 Script Console 执行权限）后，可在 Script Console 中遍历 `Jenkins.instance.computers`，对每个有 hostName 的 agent 调用 `hudson.util.RemotingDiagnostics.executeGroovy(command, agent.getChannel())`，把同一段 Groovy 推送到所有已连接 agent 执行；命令可先 base64 编码、在 agent 端解码，形成“主节点一次投放、全部 agent 生效”的批量执行/一次性后门。

## 原理

- **主从 remoting 通道**：Jenkins agent 通过 remoting 通道连接控制器，控制器可借 `hudson.util.RemotingDiagnostics.executeGroovy(script, channel)` 在 agent 的 JVM 里执行 Groovy 并取回输出。这是 Jenkins 的合法诊断能力，不是漏洞。
- **枚举与过滤**：`Jenkins.instance.computers` 返回所有节点；`getChannel()` 对已连接 agent 非空；`hostName` 为空的通常是控制器内置节点，脚本用 `if (it.hostName)` 过滤，只打远程 agent。
- **执行身份**：脚本在 agent 进程内以该 agent 服务账号权限运行，可直接调 `"cmd".execute().text`、`new File(...).text` 等 Groovy 能力。
- **base64 嵌套载荷**：外层脚本把一段多行 Groovy 源码做 base64，在 agent 端 `new String(b64.decodeBase64())` 还原后再交给 `executeGroovy`，既避免引号/换行转义问题，也让控制台里看不到明文命令，便于批量投放复杂脚本。
- **为什么成立**：Jenkins 的信任模型是“控制器可管理 agent”；任何能执行控制器 Groovy 的人都能复用该信任，把代码扩散到全部已连接节点。文章实测在一个控制器上看到跨 10.4.162/165/167 三个网段的 6 个 agent 被批量执行。

## 触发条件

- 已获得 Jenkins 管理员权限或 Script Console 执行权限（或其它控制器 Groovy 执行点）。
- 至少一个 agent 处于连接状态（`getChannel()` 非空、`hostName` 非空）。
- 脚本审批/沙箱允许使用 `hudson.util.RemotingDiagnostics`、`Jenkins.instance`（或沙箱关闭）。
- 目标 agent 允许派生进程/读写文件（取决于载荷）。

## 利用步骤

1. 在 Script Console 打印 `Jenkins.instance.computers.collect { it.hostName }`，确认在线 agent 列表。
2. 准备要在 agent 上执行的 Groovy（如 `println "whoami".execute().text`）。
3. 需要多行或隐蔽时，把内层脚本 base64 编码，外层脚本解码后传入 `executeGroovy`。
4. 遍历 `computers`，对 `hostName` 非空的节点调用 `RemotingDiagnostics.executeGroovy(payload, it.getChannel())`，收集输出。
5. 按需把载荷换成读凭据/SSH 私钥、执行 procdump、写后门或横向命令；一次投放即可覆盖所有在线 agent。

## PoC

```groovy
import hudson.util.RemotingDiagnostics;
def jenkins = Jenkins.instance
def computers = jenkins.computers
def command = 'println "whoami".execute().text'
computers.each {
  if (it.hostName) {
    println RemotingDiagnostics.executeGroovy(command, it.getChannel())
  }
}
```

base64 嵌套载荷：

```groovy
def b64 = 'ZGlyID0gbmV3IEZpbGUoJ2M6XFwnKQpkaXIuZWFjaEZpbGUgewoJcHJpbnRsbiBpdAp9Cg=='
def payload = new String(b64.decodeBase64())   // dir = new File('c:\\'); dir.eachFile { println it }
computers.each {
  if (it.hostName) {
    println RemotingDiagnostics.executeGroovy(payload, it.getChannel())
  }
}
```

## 变体与关联

- 变体：按 label/名称筛选目标 agent；对内置节点用本地 `execute()`；把载荷换成凭据读取、procdump、写计划任务/服务等。
- 关联：[[web-java-component-jenkins-script-console-master-key-credential-decrypt]]（控制器侧读 master.key/hudson.util.Secret 解密凭据）；[[cloud-cicd-jenkins-agent-admin-weak-password-node-credential-honeypot]]（从 agent 管理弱口令反向骗取 agent 凭据，方向不同）；[[cloud-cicd-jenkins-agent-label-builtin-node-file-read]]（agent 标签/内置节点文件读取）。
- 边界：agent 离线或 channel 为空时无法执行；脚本审批/沙箱拦截 `RemotingDiagnostics` 时失效；控制器未被控制则无此能力。

## 检测与防御

- 检测：Script Console 出现 `RemotingDiagnostics`、`executeGroovy`、`Jenkins.instance.computers`、base64 大段字符串；agent 侧出现异常 Groovy 执行/子进程；控制器日志中的脚本执行记录。
- 防御：限制 Script Console（仅超级管理员、必要时禁用）；启用脚本审批与 Groovy 沙箱；对 agent 做网络分区与最小权限；监控控制器到 agent 的异常脚本下发；定期轮换 agent 与凭据。
