---
id: code-analysis-reverse-windows-worm-dual-self-update-c2-lan-http-server
title: 蠕虫双层自更新分发：可出网主机从公网拉新归档并用内嵌 mongoose 起局域网 HTTP 服务，主控每次删旧模块后重下实现自愈
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: worm-dual-self-update-lan-http-web-server
tags:
- malware-analysis
- windows
- worm
- self-update
- http-server
- mongoose
- lan
- resilience
- c2
- archive
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1473
  verified_at: '2026-12-21T13:58:31+08:00'
  notes: 已对照原文与截图核对：公网下载 MsraReportDataCache32.tlb + mongoose 内嵌 HTTP 服务局域网分发 + 删旧模块后由 ServiceCrtMain 重下自愈一致；C2 URL 已 defang
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-worm-dual-self-update-c2-lan-http-server/
draft: false
kb_aliases:
- 蠕虫自更新
- 外网更新 局域网更新
- 双层自更新机制
- mongoose 微型 Web 服务
- ServiceCrtMain 下载更新
- 删模块后重下自愈
---

## 一句话结论

该挖矿蠕虫内置「公网 + 局域网」双层自更新：只要有一台感染主机能出网，它就从公网 URL 下载新压缩包 `MsraReportDataCache32.tlb` 解压自更新，并在本机启用内嵌 mongoose 库的微型 HTTP 服务，供不能出网的局域网主机下载同一压缩包；主控模块每次运行先删除已有病毒模块文件、结束相关进程，再由 `ServiceCrtMain` 走一遍下载更新——只要主服务（`srv` / `tpmagentservice.dll`）还在，被删的病毒文件很快会被重新下载生成，单一文件清理无法清除。

## 原理

- **外网更新**：感染主机可从公网拉取最新压缩包（原文追踪到的下载链接形如 `acs.njaavfxcgk3[.]club:4431/f79e53`、`rer.njaavfxcgk3[.]club:4433/a4c80e` 等），解压后自更新——把整个攻击组件归档换成最新版本。
- **局域网更新（内网分发）**：能出网的感染主机在本机创建一个微型 Web 服务端；同一局域网内不能出网的主机，其主控模块通过该 WebServer 下载压缩包完成更新。实现上复用了 mongoose 嵌入式 HTTP 库（反汇编字符串 `WebHost\mongoose.c:2870`、`Failed to open listener: %d`、`failed to open listener`），无人值守起监听端口。
- **自愈（删文件后重生）**：主控模块每次执行会先删除主机已存在的病毒模块文件并结束相应进程，然后执行更新模块、用 `ServiceCrtMain` 函数下载并重新落地全部模块。因此「清掉几个文件/杀几个进程」后，只要主服务未被删除，文件很快重新下载生成。
- **为什么这样设计**：内网常只有少数主机能出网；借一台能出网的主机做分发节点，全网都能及时更新到最新变种，既绕过内网出网限制，又极大提升僵尸网络的健壮性。

## 触发条件

- 主机已被感染，主服务（`srv` / `tpmagentservice.dll`）与主控/更新模块在位；
- 至少一台感染主机可访问公网 C2 下载地址（端口 4431/4433 等）；
- 局域网内主机互通（用于 Web 服务分发）；
- C2 下载地址存活。

## 利用步骤

1. 感染主机主控模块启动：先删除已有病毒模块文件并结束相关进程；
2. 执行更新模块 `ServiceCrtMain`：访问公网 URL 列表下载最新 `MsraReportDataCache32.tlb`，解压自更新；
3. 该主机在本机创建 mongoose 微型 Web 服务端，暴露给局域网；
4. 无法出网的内网感染主机主控模块从该 Web 服务下载压缩包并解压更新；
5. 任一主机上病毒文件被删：主服务仍在时，下一轮主控重新下载并恢复全部模块。

## PoC

无 PoC（原文为样本逆向与 EDR 遥测分析）。可复用的观察特征：

```text
# 内嵌 HTTP 库痕迹（反汇编字符串）
WebHost\mongoose.c:2870
Failed to open listener: %d
failed to open listener

# 更新入口（导出函数名，由计划任务/服务拉起）
ServiceCrtMain

# 原文追踪到的公网下载 URL（已 defang）
acs.njaavfxcgk3[.]club:4431/f79e53
rer.njaavfxcgk3[.]club:4433/a4c80e
rer.njaavfxcgk3[.]club:4433/5b8c1d
rer.njaavfxcgk3[.]club:4433/d0a01e
```

## 变体与关联

- 同一蠕虫的主传播链：[[code-analysis-reverse-windows-wannamine-eternalblue-doublepulsar-miner-worm-loop]]（srv→spoolsv→EternalBlue→DoublePulsar→payload 循环）。
- 同蠕虫的兜底持久化：[[pentest-persistence-service-fail-scheduled-task-upnp-masquerade-rundll32-export]]（服务装不上就建 `\Microsoft\Windows\UPnP\MaintenanceAgentTask` 计划任务跑 `rundll32 …,ServiceCrtMain`）。
- 同类自更新思路：[[pentest-initial-access-worm-anonymous-filehost-url-rotation-self-rewrite]]（匿名文件托管换 URL 自改写）、[[pentest-persistence-localappdata-browser-update-masquerade-runonce-browserupdatecheck]]（伪装浏览器更新目录）。
- 变体：任何把「删除自身模块再重新下载」作为例行维护的恶意样本都可这样观察自愈；内网分发 Web 服务可换任意嵌入式 HTTP 库（mongoose、cpp-httplib 等），流量上是主机间明文 HTTP 取 zip。

## 检测与防御

- **网络**：内网主机访问公网可疑 `*.club:4431/4433` 的 HTTP 下载；内网主机之间出现非业务 HTTP 端口与 zip/归档下载；感染主机反向成为对多台内网主机的 HTTP 服务端（被同一进程监听）。
- **主机**：进程/内存包含 `mongoose.c`、`WebHost` 字符串；`ServiceCrtMain` 导出名；已删文件周期性重新出现（自愈）；主服务 `tpmagentservice.dll` 存在。
- **清理要点**：先删除主服务（`srv`/`tpmagentservice.dll`）并阻止其重建，再清理其它模块；否则单删文件/杀进程会立刻被重新下载复原；同时隔离能出网的感染主机，切断公网更新源。
- **加固**：限制内网主机出网（白名单出口）、封禁 C2 域名与 4431/4433 端口、监控主机间异常 HTTP 服务与自启动项重建。
