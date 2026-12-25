---
id: code-analysis-dynamic-fuzzing-sulley-dcerpc-ndr-request-dispatch-group
title: Sulley 对 DCE/RPC 端点做协议 fuzz：IDL stub 剔掉不上线参数，按上下半字分发字段的 6 组跳表值域用 s_group+s_static 枚举子例程，s_size/s_block 手工拼 NDR 长度前缀与参数，自定义 encoder 包 utils.dcerpc.request(0,data)，pre_send 用 utils.dcerpc.bind 建连
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: sulley-dcerpc-ndr-request-dispatch-group-fuzz
tags:
- fuzzing
- sulley
- dcerpc
- rpc
- ndr
- protocol-fuzzing
- network-fuzzing
- python
- request-modeling
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1440
  verified_at: '2026-12-20T21:04:38+08:00'
  notes: 已对照原文核对：IDL stub（opcode 0x00、uuid 25288888-…）、arg_1/arg_5 不上线、trend_req_num 上下半字跳表 6 组值域（1..21/18/84/24/48/24）、s_group+s_static 枚举、s_size/s_block 手工 NDR、encoder utils.dcerpc.request(0,data)、pre_send utils.dcerpc.bind/bind_ack、代理端口 26001-26003 与 221 用例 19 崩溃均一致。判定：属可迁移的 DCE/RPC 协议 fuzz 建模方法（IDL→分发字段逆跳表→请求建模），非纯工具安装教程，保留。
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-sulley-dcerpc-ndr-request-dispatch-group/
draft: false
kb_aliases:
- Sulley DCE/RPC fuzz
- Sulley s_group 枚举 opcode
- s_size s_block 手工 NDR
- utils.dcerpc.request 自定义 encoder
- dcerpc bind pre_send
- 上下半字分发字段 fuzz
- IDL stub 写 Sulley 请求
- 协议 fuzz 请求建模
---

## 一句话结论

对一个只有 IDL stub 的 Microsoft DCE/RPC 端点做协议 fuzz：先从 stub 剔掉不上线的参数（handle_t 与 [out][size_is]），再认出带分发语义的字段（一个 long 的高半字选跳表、低半字选子例程，原文逆出 6 组值域），用 Sulley 的 `s_group` + `s_static` 把每个有效 (op, sub) 组合都构造出来，按 NDR 手工布局（`s_size` 放 [size_is] 长度前缀与 arg_4、`s_block` 包住 some_string、`s_static` 放小端 opcode 与输出缓冲大小），请求块挂自定义 encoder（`utils.dcerpc.request(0, data)`），pre_send 里 `utils.dcerpc.bind` + `bind_ack` 建连——一个 opnum 的 fuzz 就能覆盖它背后的全部子例程。

## 原理

- **从 IDL stub 读线上格式**：IDL 里 `[in] handle_t arg_1`（not sent on wire）和 `[out][size_is(arg_6)] byte arg_5[]`（not sent on wire）不出现在 wire 上，写 fuzz 请求时要剔掉；真正上线的是 `[in] long trend_req_num`、`[in][size_is(arg_4)] byte some_string[]`、`[in] long arg_4`、`[in] long arg_6`。原文 stub 的 opcode 为 0x00、接口 uuid/version 见 PoC。
- **分发字段**：`trend_req_num` 这个 long 的高半字（上半部分）和低半字（下半部分）控制一对跳转表——高半字选跳表、低半字选子例程，一个 RPC 函数因此能到达大批子例程。原文对跳表逆出有效组合：高半字 0x0001 → 低半字 1..21；0x0002 → 1..18；0x0003 → 1..84；0x0005 → 1..24；0x000A → 1..48；0x001F → 1..24。不 fuzz `trend_req_num` 本身，而是按合法值枚举。
- **请求结构（手工 NDR）**：请求 = `trend_req_num`（低半字 sub 占 1 字节 + `s_static("\x00")` 凑成小端 word + 高半字 op 占 2 字节 `struct.pack("<H", op)`，合起来是小端 DWORD = op<<16 | sub）+ some_string 的 NDR size 前缀（`s_size("some_string")`）+ some_string 内容（`s_static("A" * 0x5000, name="arg3")`，包在名为 `some_string` 的 block 里以便 s_size 量长度）+ arg_4（再一次 `s_size("some_string")`）+ arg_6（`s_static(struct.pack("<L", 0x5000))`，输出缓冲区大小）。原文说明：可用 Sulley 自带的 DCE/RPC NDR Lego 原语，但该请求简单，选择手工表示 NDR 格式。
- **自定义 encoder**：`s_block_start("everything", encoder=rpc_request_encoder)` 把整个请求块交给 encoder；`rpc_request_encoder(data)` 直接 `return utils.dcerpc.request(0, data)`，opnum 硬编码为 0，给数据套上 DCE/RPC 请求头。
- **建连（pre_send）**：`sess.pre_send = rpc_bind`，每个用例发送前先 `utils.dcerpc.bind(uuid, "1.0")` 生成 bind 包、`sock.send(bind)`，再 `utils.dcerpc.bind_ack(sock.recv(1000))` 校验 bind_ack——即每个测试用例前重建 DCE/RPC 绑定。
- **环境与恢复**：target 挂 netmon / procmon / vmcontrol 三个 pedrpc 客户端代理；`target.procmon_options` 给 `proc_name`（调试器 attach 的进程名）与 `stop_commands`/`start_commands`（服务停/起命令）；有 vmcontrol 时一旦检测到故障或连不上 target 默认恢复快照（`restart_target()`），没有 vmcontrol 但 procmon 可用时尝试重启目标进程，两者都没有只能靠传输失败后的恢复等待。
- **为什么用静态长串**：原文故意用静态 `"A"*0x5000` 而不是 `s_string()`——该目标对长字符串会崩，用静态值可减少测试集；正常情况这里应插 `s_string()` 原语。
- **结果**：221 个测试用例里 19 个触发故障（crashbin 分组与上下文见关联卡）。

## 触发条件

- 目标服务暴露 DCE/RPC 端点（TCP，原文为 5168 端口），能拿到接口 IDL stub（uuid、version、opnum、参数 [in]/[out]/[size_is] 标注）。
- 能在 VM/测试环境重启服务或恢复快照（原文用虚拟机 + 快照，如 "sulley ready and waiting"）。
- 装有 Sulley（含 utils.dcerpc 的 request/bind/bind_ack 帮助函数）与 network_monitor.py、process_monitor.py、vmcontrol.py 代理。

## 利用步骤

1. 读 IDL stub：划掉 not sent on wire 的参数，列出 [in] 参数与 NDR 布局；定位分发字段并逆出 (高半字, 低半字) 合法值域。
2. 写 requests/<target>.py：
   - 定义 encoder：`def rpc_request_encoder(data): return utils.dcerpc.request(0, data)`；
   - `for op, submax in [(0x1, 22), (0x2, 19), (0x3, 85), (0x5, 25), (0xa, 49), (0x1f, 25)]:` → `s_initialize("5168: op-%x" % op)`；
   - `s_block_start("everything", encoder=rpc_request_encoder)` 内：`s_group("subs", values=map(chr, range(1, submax)))` → `s_static("\x00")` → `s_static(struct.pack("<H", op))` → `s_size("some_string")` → `s_block_start("some_string", group="subs")` 内 `s_static("A" * 0x5000, name="arg3")` + `s_block_end()` → 再 `s_size("some_string")`（arg_4）→ `s_static(struct.pack("<L", 0x5000))`（arg_6）→ `s_block_end()`。
3. 写 fuzz 会话脚本：import sulley 与 requests；定义 pre_send `rpc_bind(sock)`；`sessions.session(session_filename="audits/<name>.session")`；`sessions.target(ip, 5168)`；挂 `pedrpc.client` 的 netmon(26001)/procmon(26002)/vmcontrol(26003)；填 `target.procmon_options`（proc_name、stop_commands、start_commands）；`target.vmcontrol.restart_target()`；`sess.add_target(target)`；`sess.pre_send = rpc_bind`；每个 op 一条 `sess.connect(s_get("5168: op-1"))`；`sess.fuzz()`。
4. 起代理：`network_monitor.py -d 1 -f "src or dst port 5168" -p audits/<name>`（BPF 只抓目标端口，为每个用例存 PCAP）；`process_monitor.py -c audits/<name>.crashbin -p <进程名>`；主机上 `vmcontrol.py -r <vmrun.exe> -x <vmx> --snapshot "<快照名>"`。
5. 运行会话脚本，浏览器开 `http://127.0.0.1:26000` 看进度；跑完对 crashbin 做初筛（见关联卡）。

## PoC

原文 IDL stub：

```
// opcode: 0x00, address: 0x65741030
// uuid: 25288888-bd5b-11d1-9d53-0080c83a5c2c
// version: 1.0
error_status_t rpc_opnum_0 (
[in] handle_t arg_1, // not sent on wire
[in] long trend_req_num,
[in][size_is(arg_4)] byte some_string[],
[in] long arg_4,
[out][size_is(arg_6)] byte arg_5[], // not sent on wire
[in] long arg_6
);
```

跳表值域（原文逆向结论）：

```
When the value for the upper half is 0x0001, 1 through 21 are valid lower half values.
When the value for the upper half is 0x0002, 1 through 18 are valid lower half values.
When the value for the upper half is 0x0003, 1 through 84 are valid lower half values.
When the value for the upper half is 0x0005, 1 through 24 are valid lower half values.
When the value for the upper half is 0x000A, 1 through 48 are valid lower half values.
When the value for the upper half is 0x001F, 1 through 24 are valid lower half values.
```

encoder（原文）：

```python
# dce rpc request encoder for the 5168 RPC service.
# opnum is always zero.
def rpc_request_encoder (data):
    return utils.dcerpc.request(0, data)
```

请求定义（原文，缩进按语义整理）：

```python
for op, submax in [(0x1, 22), (0x2, 19), (0x3, 85), (0x5, 25), (0xa, 49), (0x1f, 25)]:
    s_initialize("5168: op-%x" % op)
    if s_block_start("everything", encoder=rpc_request_encoder):
        # [in] long trend_req_num,
        s_group("subs", values=map(chr, range(1, submax)))
        s_static("\x00")                       # subs is actually a little endian word
        s_static(struct.pack("<H", op))        # opcode
        # [in][size_is(arg_4)] byte some_string[],
        s_size("some_string")
        if s_block_start("some_string", group="subs"):
            s_static("A" * 0x5000, name="arg3")
        s_block_end()
        # [in] long arg_4,
        s_size("some_string")
        # [in] long arg_6
        s_static(struct.pack("<L", 0x5000))    # output buffer size
    s_block_end()
```

pre_send 绑定（原文）：

```python
def rpc_bind (sock):
    bind = utils.dcerpc.bind("25288888-bd5b-11d1-9d53-0080c83a5c2c", "1.0")
    sock.send(bind)
    utils.dcerpc.bind_ack(sock.recv(1000))
```

会话与 target（原文，目标为某服务端进程，服务名以占位符代替）：

```python
sess = sessions.session(session_filename="audits/5168_rpc.session")
target = sessions.target("10.0.0.1", 5168)
target.netmon = pedrpc.client("10.0.0.1", 26001)
target.procmon = pedrpc.client("10.0.0.1", 26002)
target.vmcontrol = pedrpc.client("127.0.0.1", 26003)
target.procmon_options = {
    "proc_name": "SpntSvc.exe",
    "stop_commands": ['net stop "<服务名>"'],
    "start_commands": ['net start "<服务名>"'],
}
target.vmcontrol.restart_target()
sess.add_target(target)
sess.pre_send = rpc_bind
sess.connect(s_get("5168: op-1"))
sess.connect(s_get("5168: op-2"))
sess.connect(s_get("5168: op-3"))
sess.connect(s_get("5168: op-5"))
sess.connect(s_get("5168: op-a"))
sess.connect(s_get("5168: op-1f"))
sess.fuzz()
```

代理启动命令（原文，路径以占位符代替）：

```
network_monitor.py -d 1 -f "src or dst port 5168" -p audits\5168_rpc
process_monitor.py -c audits\5168_rpc.crashbin -p SpntSvc.exe
vmcontrol.py -r "<vmrun.exe 路径>" -x "<vmx 路径>" --snapshot "sulley ready and waiting"
```

## 变体与关联

- 同文的崩溃初筛（crashbin 分组、CONTEXT dump、PCAP 清理）见 [[code-analysis-dynamic-fuzzing-sulley-crashbin-explorer-triage-pcap-cleaner]]。
- 其他 fuzzer 的协议建模/流程卡：[[code-analysis-dynamic-fuzzing-peach-dns-protocol-pit-modeling]]、[[code-analysis-dynamic-fuzzing-boofuzz-primitive-generation-strategy-library]]、[[code-analysis-dynamic-fuzzing-mutiny-radamsa-network-pcap-mutation-workflow]]。
- IDL 获取/客户端调用可参考 [[code-analysis-reverse-windows-ncalrpc-rpcview-midl-client]]（RpcView + MIDL）。
- 变体：不知道分发字段合法值时也可对 `trend_req_num` 直接全量 fuzz（原文提示）；可用 Sulley 自带 DCE/RPC NDR Lego 原语替代手工 s_size/s_block；把静态 `"A"*0x5000` 换成 `s_string()` 可覆盖长度相关变异；同一套流程适用于任意暴露 DCE/RPC 的 Windows 服务。

## 检测与防御

- 本卡是漏洞挖掘方法（fuzzing 工程）卡：原文只做到使目标崩溃（部分 crash EIP 可控），未给出完整代码执行利用。
- 防御方视角：暴露的 DCE/RPC 接口应限制来源、启用认证/加密（如 RPC_C_AUTHN_LEVEL_PKT_PRIVACY）、及时打补丁；对异常长字符串与非法 opcode 组合的 RPC 请求做监控。
- 工程注意：fuzz 前确认有快照/重启恢复；用 BPF 只抓目标端口；静态长串会缩减用例数并漏掉长度相关变异（要测长度就换 `s_string()`）。
