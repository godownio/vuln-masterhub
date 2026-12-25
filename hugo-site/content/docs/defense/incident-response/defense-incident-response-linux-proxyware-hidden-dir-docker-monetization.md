---
id: defense-incident-response-linux-proxyware-hidden-dir-docker-monetization
title: Linux 失陷主机带宽变现：proxyware 客户端藏点目录与内存盘、或 docker run 官方镜像出租住宅代理
type: scenario
domain: defense
path: defense/incident-response
technique: linux-proxyware-hidden-dir-docker-monetization
tags:
- linux
- incident-response
- proxyware
- residential-proxy
- monetization
- malware
- docker
- ioc
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1135
  verified_at: '2026-12-13T08:33:53+08:00'
  notes: 已对照原文与全部23张图片核对：七家proxyware服务、docker run repocket/pawns/psclient方式、/var/.e.efm /var/.r.rpk /var/.b.bpn与/dev/shm/trf /dev/shm/spd隐藏目录、spdcli与Cli进程及deleted exe均与原文一致；卡中未含原文邮箱/API key/token等敏感值
url: /docs/defense/incident-response/defense-incident-response-linux-proxyware-hidden-dir-docker-monetization/
draft: false
kb_aliases:
- proxyware 变现
- 住宅代理挂机
- 带宽货币化
- repocket pawns packetstream traffmonetizer
- speedshare earnfm bitping
- /dev/shm 代理客户端
- spdcli
---

## 一句话结论

入侵 Linux 主机后，攻击者不再只挖矿：它会直接运行或 `docker run` 各 proxyware 服务的官方客户端，把受害者公网 IP 与闲置带宽接入住宅代理网络并按流量获利；客户端常藏在 `/var/.<随机缩写>` 点目录、`/dev/shm` 等位置，进程名如 `spdcli`、`Cli`、`earnfm_example`，容器名如 `rpk`、`ipr`、`pst`，磁盘上的可执行文件多已 `(deleted)`。

## 原理

- **proxyware 商业模式**：speedshare、earn.fm、bitping、repocket、traffmonetizer、pawns、packetstream 等服务把用户设备变成出口节点，第三方购买这些 IP 的流量；攻击者用邮箱/API key/token 注册账号，在失陷主机上跑客户端即可把带宽变现，且通常无需 root 常驻服务之外的高风险操作。
- **两种落地方式**：
  1. 直接下载官方 CLI/二进制运行，进程名与目录带服务特征（案例：`spdcli connect -p <id>`、`Cli start accept --token ...`、`earnfm_example`）；
  2. 在具备 Docker 的主机上 `docker run -d --rm` 官方镜像（如 repocket、pawns-cli、psclient 等），用环境变量传入账号/API key，容器名选短缩写。
- **隐藏位置**：客户端与数据目录放在点目录或内存盘，例如 `/var/.e.efm`（earn.fm）、`/var/.r.rpk`（repocket）、`/var/.b.bpn`（pawns）、`/dev/shm/trf`、`/dev/shm/spd`；`/dev/shm` 在重启后清空，取证时容易漏；可执行文件运行后删除，`/proc/<pid>/exe` 显示 `(deleted)`。
- **危害**：受害者公网 IP 成为他人代理出口，产生带宽消耗、隐私与合规风险，且外部攻击流量会归因到受害者 IP；对攻击者则是持续、低交互的变现渠道，可与挖矿、C2 共存。

## 触发条件

- 攻击者已获得 Linux 主机控制权（root 或可运行进程/容器）。
- 主机有稳定公网出口与足够带宽；Docker 方式需要可用的 Docker 守护进程。
- 能访问 proxyware 服务的注册/配置域名与下载地址（多数在公网可达）。
- 主机未被 EDR/流量审计识别出住宅代理流量。

## 分析/排查步骤

1. 进程层：`ps -eo pid,user,etime,cmd` 查找 `spdcli`、`Cli`、`earnfm_example`、`repocket`、`pawns`、`packetstream`、`traffmonetizer` 等特征名；对可疑 PID 看 `readlink /proc/<pid>/exe` 是否为 `(deleted)` 路径。
2. 目录层：检查 `/var/.<短名>`、`/dev/shm`、`/tmp` 下的点目录与可执行文件；案例路径包括 `/var/.e.efm`、`/var/.r.rpk`、`/var/.b.bpn`、`/dev/shm/trf/app`、`/dev/shm/spd`。
3. 容器层：`docker ps -a --no-trunc` 查找 `repocket`、`pawns-cli`、`psclient`、`traffmonetizer` 等镜像与 `rpk`、`ipr`、`pst` 等短容器名；`docker inspect` 查看环境变量中的邮箱/API key/token。
4. 网络层：抓取外联 DNS/域名与代理服务注册接口，结合流量设备识别住宅代理协议特征。
5. 关联排查：同一主机往往还有挖矿、C2、持久化；按主机应急清单检查 `/etc/ld.so.preload`、cron、systemd、启动脚本与隐藏二进制。

## 处置与防御

- 先留证（进程命令行、`/proc/<pid>/exe`、容器配置、外联连接、样本哈希），再停止容器与进程、删除客户端目录与配置。
- 封禁相关 proxyware 域名/IP；评估主机公网 IP 被用作代理出口期间的流量与法律风险，必要时通知网络出口方并轮换凭据。
- 排查并清除同源持久化（预加载库、服务、cron、启动脚本），避免删除客户端后攻击者重新投递。
- 加固：限制容器运行与镜像来源、监控异常 `docker run` 与短命容器、对点目录/`/dev/shm` 可执行文件告警、出口流量检测住宅代理特征。

## 变体与关联

- 变体：移动端以 SDK 形式嵌入正常 App 实现同样变现（Android bandwidth monetizer），Linux 端则以独立客户端/容器为主。
- 变体：与挖矿木马共存，先跑 xmrig 再把残余带宽交给 proxyware；或把 proxyware 客户端改名伪装成系统进程。
- 关联：Linux 挖矿/云主机应急 TTP、内存盘残留清理、以及预加载库持久化排查可与本卡组合。
- 边界：主机无公网出口、出口带宽受限、Docker 不可用或被策略限制时收益降低；部分服务需要邮箱/API key 注册，攻击者账号信息可从容器环境变量与配置文件中取得。

## 检测与防御

- 检测：进程名/容器镜像名匹配 proxyware 清单；`/var` 下点目录与 `/dev/shm` 二进制；`(deleted)` 可执行文件；容器环境变量含代理服务邮箱/API key；外联 proxyware 域名。
- 防御：最小化容器权限与镜像白名单；对 `docker run` 审计与告警；限制 `/dev/shm` 执行；出口流量识别代理协议；主机 EDR 对短命容器、隐藏目录可执行文件与陌生外联告警。
