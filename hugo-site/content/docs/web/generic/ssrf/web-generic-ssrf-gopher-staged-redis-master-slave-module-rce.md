---
id: web-generic-ssrf-gopher-staged-redis-master-slave-module-rce
title: SSRF gopher 分阶段完成 Redis 主从复制 RCE：VPS 模拟恶意 master 下发 .so，slaveof→module load→执行命令三段请求
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-gopher-staged-redis-master-slave-rce
tags:
- ssrf
- gopher
- redis
- master-slave
- module-load
- staged-payload
- internal-pivot
- rce
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1269
  verified_at: '2026-12-14T20:08:43+08:00'
  notes: 已对照原文核对：curl.php 无防御 SSRF、经 bot 扫内网发现 6379、VPS 模拟 master（PING→+PONG、REPLCONF→+OK、PSYNC→+FULLRESYNC Z*40 0 后下发 $len 的 exp.so 作 RDB）、抓取三段流量改回连地址、经 gopher 分三段（间隔约 3 秒）完成 slaveof→module load→执行命令拿反弹 shell，均与原文脚本与图一致；分阶段 gopher 未复跑。
url: /docs/web/generic/ssrf/web-generic-ssrf-gopher-staged-redis-master-slave-module-rce/
draft: false
kb_aliases:
- gopher 打 Redis 主从复制
- SSRF Redis module load
- 分三段 gopher
- rogue master 经 SSRF
---

## 一句话结论

当内网 Redis 只能经 SSRF 的 gopher 协议触达时，仍可完成主从复制 RCE：VPS 起监听模拟恶意 master（应答 PING/REPLCONF/PSYNC 并下发恶意 `.so` 作为 RDB），先用 gopher 发 `SLAVEOF` 让目标连回 VPS，等待同步完成后用第二个 gopher 请求 `MODULE LOAD` 加载落盘模块，第三个请求执行命令；每次 gopher 请求是独立 TCP 连接，阶段之间需要停顿等待复制完成。

## 原理

- **SSRF gopher 原语**：`curl.php?url=gopher://<host>:6379/_<URL 编码的 RESP>` 把解码后的字节原样写入 TCP 连接，等于可向任意内网 Redis 发送任意命令，绕开对内部地址的访问限制。
- **主从复制协议**：从库执行 `SLAVEOF <master> <port>` 后向 master 发起 PING、`REPLCONF listening-port`、`REPLCONF capa eof capa psync2`、`PSYNC <runid> 1`；master 依次回 `+PONG`、`+OK`、`+OK`、`+FULLRESYNC <40字节runid> 0`，随后以 `$<len>` 长度前缀下发 RDB 快照。攻击者把恶意 `.so` 当作 RDB 下发，从库会把它保存到 `dir`/`dbfilename` 指定的文件。
- **分阶段的原因**：每次 SSRF gopher 请求只建立一条短连接，而主从复制需要一次完整握手 + 大文件传输。`SLAVEOF` 命令发出后复制会话在 Redis 服务端持续进行（由目标主动连回 VPS），因此后续 `MODULE LOAD` 与执行命令可以在新的 gopher 连接里发送；原文在阶段间停顿约 3 秒等待文件同步完成。
- **RCE 收尾**：`MODULE LOAD ./<dbfilename>` 加载恶意模块，`RedisModule_OnLoad` 中执行系统命令（反弹 shell），以 Redis 进程权限运行。
- **前提**：Redis 未授权且未禁用 SLAVEOF/MODULE（或可 rename 绕过）；目标 Redis 主机可出网到攻击者 VPS；SSRF 允许 gopher scheme。

## 触发条件

- 存在无 scheme 限制的 SSRF（本例为 `curl.php?url=` 无防御直连），可发 gopher；
- 内网 Redis 未授权访问，允许主从复制与模块加载；
- 攻击者 VPS 可被目标 Redis 主机访问（出网/可达），且能自定义主库应答；
- 能抓到本地 redis-rce 工具发往 6379 的三段流量用于改写回连地址。

## 利用步骤

1. 用 SSRF（或经盲 XSS 的 bot）扫内网，发现相邻主机 6379 未授权 Redis。
2. 在本机运行 redis-rce.py 打一台可控 Redis，抓取三段流量（slaveof/握手、module load、执行命令），把 master 回连地址与反弹 IP/端口改为自己的 VPS。
3. VPS 监听端口模拟 master：对 PING 回 `+PONG`，对 REPLCONF 回 `+OK`，对 PSYNC 回 `+FULLRESYNC Z*40 0` 后紧跟 `$<len>` 与恶意 `.so` 内容（作为 RDB）。
4. 通过 SSRF gopher 发送第一段（SLAVEOF VPS 端口 + config dir/dbfilename），等待约 3 秒完成文件同步；VPS 日志可见 PING/REPLCONF/PSYNC 与 FULLRESYNC。
5. 发送第二段 `MODULE LOAD ./<dbfilename>`，第三段执行命令/反弹 shell。
6. 在 VPS 接收反弹 shell，读取目标文件。

## PoC

gopher 请求形态：

```text
/curl.php?url=gopher://<redis_host>:6379/_<URL编码后的RESP命令>
```

VPS 模拟 master 的关键应答（按原文脚本重写）：

```python
if b"PING" in data:            resp = b"+PONG\r\n"
elif b"REPLCONF" in data:      resp = b"+OK\r\n"
elif b"PSYNC" in data or b"SYNC" in data:
    resp = b"+FULLRESYNC " + b"Z"*40 + b" 0\r\n"
    resp += b"$" + str(len(payload)).encode() + b"\r\n" + payload + b"\r\n"
```

说明：payload 为恶意 `.so`；三段 gopher 请求分别发 slaveof、module load、执行命令，原文用 XSS 在 bot 中分三次 fetch 触发，每次间隔约 3 秒。

## 变体与关联

- 变体：若目标允许 CONFIG，可直接用单包 Gopherus 写 crontab/authorized_keys，无需主从复制；`rename-command CONFIG ""` 时主从复制把模块落盘为 dump.rdb 再 `module load ./dump.rdb` 绕过。
- 关联：直连网络的主从复制 rogue server [[pentest-initial-access-redis-master-slave-rogue-server-rce]]、rename 绕过 [[pentest-initial-access-redis-master-slave-rename-config-dump-rdb-module-load]]、盲 SSRF 经 302 转 gopher 的单包 Gopherus 链 [[web-generic-ssrf-blind-logo-grabber-302-gopher-redis-reverse-shell]]、SSRF 打 Redis 的 inline/CRLF 协议 [[web-generic-ssrf-redis-inline-protocol-crlf]]。
- 边界：目标 Redis 需能出网到 VPS；MODULE 命令可能被禁用；同步未完成就 module load 会失败，需停顿/重试；gopher 每请求独立连接，无法在一次连接内完成交互握手。

## 检测与防御

- 检测：SSRF 参数出现 `gopher://`；Redis 主机出站连接到陌生端口；Redis 日志中的 SLAVEOF/PSYNC/MODULE LOAD 事件。
- 防御：SSRF 侧限制 scheme 与目标网段、禁止跟随重定向；Redis 设置密码、bind 内网、rename/禁用 SLAVEOF/MODULE；最小权限运行 Redis。
