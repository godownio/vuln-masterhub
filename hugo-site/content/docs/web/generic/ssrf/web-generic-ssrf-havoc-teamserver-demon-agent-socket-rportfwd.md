---
id: web-generic-ssrf-havoc-teamserver-demon-agent-socket-rportfwd
title: Havoc C2 teamserver 未授权 SSRF：伪造 Demon agent 注册报文，滥用 COMMAND_SOCKET 端口转发指令发起任意 TCP 连接并读写
type: scenario
domain: web
path: web/generic/ssrf
technique: c2-agent-protocol-forgery-socket-rportfwd-ssrf
tags:
- havoc
- c2
- ssrf
- tcp
- protocol-abuse
- agent-registration
- port-forward
- internal-network
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1091
  verified_at: '2026-12-12T22:03:36+08:00'
  notes: 已对照原文与33张图核对：ParseHeader三字段、handleDemonAgent在AgentExist=false时DEMON_INIT=99触发ParseDemonRegisterRequest、IsKnownRequestID对COMMAND_SOCKET与COMMAND_PIVOT无条件放行、SOCKET_COMMAND_OPEN(16)/READ(0x11=17)解析与PortFwdNew/Open(net.Dial)/Write、COMMAND_GET_JOB取回job，均与图01-22一致；已将SOCKET_COMMAND_READ按原文PoC字节x11统一为0x11=17。未运行PoC。
url: /docs/web/generic/ssrf/web-generic-ssrf-havoc-teamserver-demon-agent-socket-rportfwd/
draft: false
kb_aliases:
- Havoc teamserver 未授权 SSRF
- 伪造 Demon agent 注册
- COMMAND_SOCKET 端口转发 SSRF
- rportfwd 指令滥用
- C2 服务端 SSRF
- socket open/write/read 指令伪造
---

## 一句话结论

Havoc teamserver 的 HTTP(S) 监听器不校验请求方是否为真实受控主机：攻击者按协议格式伪造一个不存在的 AgentID 与 `DEMON_INIT`(99) 注册报文即可在 teamserver 上“注册”自己的 Demon agent，随后发送 `COMMAND_SOCKET`(2540) 下的 `SOCKET_COMMAND_OPEN`/`SOCKET_COMMAND_READ` 子指令，让 teamserver 以自身身份 `net.Dial("tcp", 任意地址:端口)` 并写入任意数据、再经 `COMMAND_GET_JOB` 取回响应，形成可读写任意 TCP 的未授权 SSRF。

## 原理

- **入口与校验**：HTTP 监听器用 Gin 把所有 POST 路由到 `h.request`；`request` 读完整 body 后按监听器 profile 校验 URI/UA 等头（非默认 profile 需要先知道这些值，可从样本或公开 profile 提取），magic 值不符则转第三方 agent 处理。
- **报文结构**：`ParseHeader` 依次读 4 字节 Size、4 字节 MagicValue、4 字节 AgentID，其余为 Data。Demon 的 MagicValue 固定为 `0xDEADBEEF`。
- **免注册即可“创建” agent**：`handleDemonAgent` 在 `AgentExist(AgentID)` 为 false 时，把 Data 前 4 字节当 Command；等于 `DEMON_INIT`(99) 时调用 `ParseDemonRegisterRequest`：读 32 字节 AESKey + 16 字节 AESIV（全零则跳过解密，Data 可直接明文解析），再解析 DemonID、主机名/用户名/域/内网 IP（4 字节长度前缀字符串）、进程名（UTF-16）等字段并加入 teamserver 的 agent 列表。AgentID 由攻击者自选，注册不需要任何凭据。
- **绕过任务白名单**：已注册 agent 的后续请求进入 AgentExist 分支，按 (Command, RequestID) 循环解析；`IsKnownRequestID` 对 `COMMAND_SOCKET`(2540) 和 `COMMAND_PIVOT` 无条件返回 true（不要求 RequestID 来自真实任务），因此攻击者可任意下发 socket 命令。
- **端口转发指令即 SSRF**：`TaskDispatch` 的 `COMMAND_SOCKET` 分支中：
  - `SOCKET_COMMAND_OPEN`(16)：解析 SocketID、LocalAddr/Port、ForwardAddr/Port，`PortFwdNew` 把目标 `0.0.0.0:0 → ip:port` 记入 agent 的端口转发表；
  - `SOCKET_COMMAND_READ`(0x11=17)：解析 SocketID、Type、Success、Data（4 字节长度前缀）；当 Type=`SOCKET_TYPE_CLIENT`(3)、Success=TRUE 时，首次调用 `PortFwdOpen` 执行 `net.Dial("tcp", target)` 真正建立 TCP 连接，然后 `PortFwdWrite` 把 Data 写入连接；
  - teamserver 随后启动 goroutine `PortFwdRead` 读回数据，把读到的内容封装成 job 放进任务队列。
- **取回响应**：再发一个 Command 为 `COMMAND_GET_JOB`(1) 的请求，`asked_for_jobs=true` 后响应里带出排队的 job（socket 读回的数据），用注册时的 AESKey/AESIV 解密即可——因此不仅能打 SSRF，还能读内网服务响应，等价于一个任意 TCP 代理。
- **地址编码与加密**：目标 IP 在包内按 4 字节整数解析后转成点分字符串，PoC 里把点分 IP 反转后逐字节写入；命令段用注册时提交的 AESKey/AESIV 加密（全零密钥即用零密钥加密），注册响应同样用该密钥加密 AgentID。

## 触发条件

- 目标运行 Havoc teamserver 且 HTTP(S) 监听器对外开放（默认/可猜测的 URI 与 UA 等 profile 头；默认配置或 `havoc server -d` 启动时最易满足）。
- 攻击者能访问监听器端口，且知道或能获取 profile 校验所需的 URI、User-Agent 等值。
- teamserver 主机到目标内网/云元数据有出站连通性（SSRF 的收益面）。
- 该漏洞在原文写作时尚未修复；对应用无补丁版本可参照发行说明核实。

## 利用步骤

1. 抓取/推算出监听器的 profile 头（URI、User-Agent 等）；用 `havoc server -d` 默认启动的环境可直接用常见默认值尝试。
2. 构造注册包：`[Size][0xDEADBEEF][AgentID][99][RequestID][32B 零 AESKey][16B 零 AESIV][DemonID][len+Hostname][len+Username][len+Domain][len+InternalIP][UTF-16 进程名][PID/TID/PPID/Arch/Elevated/BaseAddr][填充]`，POST 到监听器，teamserver 将该 AgentID 加入列表。
3. 发送 `COMMAND_SOCKET` + `SOCKET_COMMAND_OPEN`(16)：登记 SocketID 与目标 IP/端口（IP 反序写入）。
4. 发送 `COMMAND_SOCKET` + `SOCKET_COMMAND_READ`(0x11=17)：Type=3、Success=1，Data 为要发送的字节（如 HTTP 请求或 Redis 命令），teamserver 即 `net.Dial` 目标并把 Data 写入。
5. 发送 `COMMAND_GET_JOB`(1)，从响应中取出 job，用 AESKey/AESIV 解密得到内网服务的返回数据；重复 3-5 可枚举端口、探测服务、读取响应。

## PoC

```text
# 报文骨架（均大端）
body = [size 4B][0xde 0xad 0xbe 0xef][agent_id 4B][data]
register_data = [0x00000063 DEMON_INIT][request_id 4B]
              + [32B AESKey=0][16B AESIV=0]
              + [demon_id 4B][len+hostname][len+username][len+domain][len+internal_ip]
              + [utf-16le process_name][pid][tid][ppid][arch][elevated][base_addr][padding]
socket_open_data = [0x000009EC COMMAND_SOCKET][request_id 4B]
              + aes([pkg_len 4B][0x00000010 SOCKET_COMMAND_OPEN][socket_id 4B]
                   [local_addr 4B][local_port 4B][reversed_ip 4B][port 4B])
socket_write_data = [0x000009EC COMMAND_SOCKET][request_id 4B]
              + aes([pkg_len 4B][0x00000011 SOCKET_COMMAND_READ][socket_id 4B]
                   [0x00000003 SOCKET_TYPE_CLIENT][0x00000001 TRUE][len+payload])
read_result_data = [0x00000001 COMMAND_GET_JOB][request_id 4B]
```

## 变体与关联

- 变体：`COMMAND_PIVOT` 同样无条件放行，可探索 Pivot 指令是否有类似效果；`SOCKET_COMMAND_RPORTFWD_ADD` 等其它子指令也走同一解析器。
- 关联：同产品还存在“payload 编译参数命令注入”的授权 RCE（另卡），两者可组合成 `SSRF → 本机 WS 管理接口 → 授权 RCE` 的链（另卡）。
- 关联：通用 SSRF 场景卡（如内网服务探测、云元数据读取）的结论同样适用；本卡的特殊性在于入口是 C2 团队服务器的 agent 协议而非 HTTP 参数。
- 边界：非默认 profile 需要先获得 URI/UA 校验值；读回响应依赖 agent 的 AES 密钥（全零密钥时最简）；实际打点前需确认监听器端口与协议（HTTP/HTTPS）。

## 检测与防御

- 修复/加固：升级到已修复版本；监听器启用严格的 profile 校验（URI、UA、Host 全部强校验），并对 `AgentExist=false + DEMON_INIT` 的注册行为做告警。
- 网络：teamserver 出站访问白名单，禁止其主动连接业务内网与本机管理端口；C2 基础设施与业务网隔离。
- 检测：日志中 `Agent does not exists. hope this is a register request` 后紧跟 `COMMAND_SOCKET` 指令；陌生 AgentID 注册后立即出现 socket 转发；teamserver 进程发起异常 `net.Dial`（尤其指向内网/云元数据/本机端口）；同一来源短时间大量注册不同 AgentID。
