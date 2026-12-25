---
id: defense-detection-ggml-rpc-graph-compute-tensor-nb0-entry-guard
title: ggml-rpc 入口检测与 TCP 守卫：解析 GRAPH_COMPUTE 的 296 字节 rpc_tensor，非空张量 nb[0] < type_size 即判恶意并在转发前断开，附补丁版拒绝日志与 iptables 隔离
type: scenario
domain: defense
path: defense/detection
technique: ggml-rpc-graph-compute-tensor-nb0-entry-guard
tags:
- defense
- detection
- llama-cpp
- ggml-rpc
- rpc
- tcp-proxy
- tensor
- guard
- cve-2026-155920
cve:
- CVE-2026-155920
severity: high
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
affected_versions: 'llama.cpp b12658 至 b13467（被检测漏洞的提交区间；截至 2026-12-19 上游 PR #34105、#35110 均未合并）'
verification:
  verified_by: verifier-V1549
  verified_at: '2026-12-25T19:27:45+08:00'
  notes: '已对照原文与图 01/15/20/25 核对：CVE 号、b12658–b13467 受影响区间（图 01 CVE 页面原文）、CVSS 4.0 9.3 与 CWE-1284、机制、PoC 与实测输出一致；PR #34105/#35110 未合并状态与原文一致。'
url: /docs/defense/detection/defense-detection-ggml-rpc-graph-compute-tensor-nb0-entry-guard/
draft: false
kb_aliases:
- ggml-rpc 张量描述符检测
- GRAPH_COMPUTE nb[0] 检测
- scan_graph_body
- rpc_guard.py TCP 守卫
- llama.cpp rpc-server 入口拦截
- ggml-rpc 守卫代理
- nb[0] smaller than type size 日志
- CVE-2026-155920 检测
---

## 一句话结论

针对 ggml-rpc-server 的 `nb[0] < type_size` 零步幅越界读写（CVE-2026-155920），在入口把 `GRAPH_COMPUTE(10)` 的 body 按线格式解析出来：16 字节头（`device(I) uid(Q) n_nodes(I)`）+ `n_nodes×8B` 节点 id + `n_tensors(I)` + `n_tensors×296B rpc_tensor`，逐个张量跳过 `ne` 中有 0 的项，按类型表取 `type_size`，只要 `nb[0] < type_size` 就判为恶意；把 `scan_graph_body()` 接进 TCP 守卫代理（`rpc_guard.py`，监听 50053 转发到 50055），转发 `GRAPH_COMPUTE` 前检查，命中即断开该客户端，其余命令照常透传；再配合 `iptables` 只放行推理节点与补丁版 `[deserialize_tensor] ... nb[0] = ... smaller than ... type size` 日志做纵深检测。

## 原理

- **被检测的攻击面**：llama.cpp `ggml-rpc-server` 无认证，`GRAPH_COMPUTE(10)` 里 296 字节 packed `rpc_tensor` 的 `ne`/`nb`/`data` 全由客户端控制。Q8_0 `nb[0]=0` 使 `rpc_tensor_nbytes()` 算得 0 而跳过 `rpc_in_buffer()`，DUP 仍按 `type_size=34` 拷贝 → 越界读写；F32 `nb[0]=0` 使 256 个元素只算 4 字节，RMS_NORM 仍写 1024 字节。两条路径的共同必要条件（原文根因不变量）：非空张量的 `nb[0]` 不小于其类型 `type_size`。检测就是把这个条件前移到入口。
- **线格式解析**：请求为 `cmd(u8) | size(u64) | body`；`GRAPH_COMPUTE` body = `device(I) + uid(Q) + n_nodes(I)`（16B）；随后 `n_nodes` 个 `Q`（8B）节点 id；再 `n_tensors(I)`（4B）；再 `n_tensors × 296B` 的 `rpc_tensor`。每个 `rpc_tensor` 的关键偏移：`id@0(Q)`、`type@8(I)`、`buffer@12(Q)`、`ne@20(4I)`、`nb@36(4I)`、`op@52(I)`、`name@228(64s)`、`use_count@292(i)`。检查项：`len(body) < 16`、节点列表截断、`len(body) != off + 296*n_tensors` 都按 malformed 报警。
- **判定规则**：类型表 `type -> (blck_size, type_size)`（`scan_graph_body` 的 `TYPE_INFO` 列了 14 个常见类型）：F32(0)=(1,4)、F16(1)=(1,2)、Q4_0(2)=(32,18)、Q4_1(3)=(32,20)、Q5_0(6)=(32,22)、Q5_1(7)=(32,24)、Q8_0(8)=(32,34)、Q8_1(9)=(32,36)、Q2_K(10)=(256,84)、Q3_K(11)=(256,110)、Q4_K(12)=(256,144)、Q5_K(13)=(256,176)、Q6_K(14)=(256,210)、Q8_K(15)=(256,292)。任意 `ne[i]==0` 视作空张量跳过；否则 `nb[0] < type_size` 即报警；未列出的类型（BF16/IQ* 等）跳过，需按 `ggml_type_traits` 补齐。这比只拦 `nb[0]==0` 更完整，能覆盖 1/33 这类边界值（与 PR #35110 的 `nb[0] < ggml_type_size(type)` 判定一致）。
- **实测**：`python3 detect_rpc.py` 自测：`q80_zero_dup`（620B）alerts=1（`tensor[0] 'src_q80_nb0_0' op=0 type=Q8_0 ne=[32, 1, 1, 1] nb=[0, 0, 0, 0] nb[0]=0 < type_size=34`）、`q80_nb1_dup` alerts=1、`f32_zero_rms` alerts=1（`tensor[1] 'dst_rms_norm' op=24 type=F32 ... nb[0]=0 < type_size=4`）、`valid_single`（324B）alerts=0。
- **TCP 守卫**：`rpc_guard.py` 监听 50053 → 上游 50055 的 `ggml-rpc-server`。循环读 9 字节头 `struct.unpack('<BQ', hdr)`；读 `size` 字节 body；若 `cmd == 10` 先 `scan_graph_body(body)`，有 alerts 就打印 `[guard] DROP <alert>` 并 `break`（断开客户端，不转发）；否则把 `hdr + body` 转发给上游。对需要回复的命令集合 `REPLY_CMDS = {0,1,2,3,7,8,9,11,13,14,15,19,20,23,24}`（`GRAPH_COMPUTE` 的 10 不在内）读回 `8B size + body` 转给客户端。实测 `q80_zero_dup` 经 guard 被 DROP、后端 b13467 存活；`valid_control` 穿过 guard 正常返回 `DEVICE_COUNT -> 1`。
- **补丁版日志**：打上 PR #34105 风格的 `[deserialize_tensor] nb[0] = 0 is smaller than the q8_0 type size (34)` 或 PR #35110 风格的 `[deserialize_tensor] tensor 'dst_rms_norm' (op RMS_NORM, type f32) has nb[0] = 0 smaller than type size (4)`；未打补丁的 b13467 成功利用时无日志。
- **边界**：`scan_graph_body` 只基于 `nb[0] < type_size` 的规则，不校验 `data` 范围、`view_offs`、`nbytes==0` 空张量/view 等其它绕过点（原文另测的 `empty_bad_data`/`view_zero_offs`/`view_null_src` 只被补丁纳入，未进检测脚本）；守卫代理只对明文 TCP 的 ggml-rpc 有效；每个客户端连接对应一条上游连接。

## 触发条件

- 部署了受影响 llama.cpp（b12658–b13467）的 `ggml-rpc-server`，端口可被攻击者访问；或防守方需要在链路上识别该攻击。
- 检测方位于客户端与 rpc-server 之间（可部署 TCP 守卫代理或镜像），或在服务端升级到带 `nb[0] < type_size` 拒绝日志的补丁版。
- 攻击者发送 `GRAPH_COMPUTE(10)` 帧，其 `rpc_tensor` 非空且 `nb[0] < type_size`（含 0/1/33 等），且帧长满足 `len(body) == 16 + 8*n_nodes + 4 + 296*n_tensors`。
- `scan_graph_body` 的 `TYPE_INFO` 覆盖到该张量类型（14 个常见类型；其它类型需补表）。

## 利用步骤

1.（构建检测脚本）实现 `scan_graph_body(body)`：校验长度，解析 `device/uid/n_nodes`，跳过节点 id，读 `n_tensors`，核对 body 长度；对每个 296B 记录读 `ttype@8`、`ne@20`、`nb@36`、`op@52`、`name@228`。
2. 对每个张量：`TYPE_INFO.get(ttype)` 不在表内跳过；`any(x == 0 for x in ne)` 跳过；`nb[0] < tsize` 则生成告警串（含 index、name、op、type、ne、nb、nb[0]、type_size）。
3. 自测：`python3 detect_rpc.py` 跑 `q80_zero_dup` / `q80_nb1_dup` / `f32_zero_rms` / `valid_single`，确认前三个各 1 条 alert、合法单张量 0 条。
4. 接守卫：把 `scan_graph_body` 放进 TCP 代理（`rpc_guard.py --listen 50053 --upstream 50055`），按 9 字节头分帧；`cmd==10` 且 alerts 非空就记录并断开；其余命令透明转发，对 `REPLY_CMDS` 回传上游回复。
5. 验证：经 guard 发 `q80_zero_dup` 被 DROP 且后端仍 alive；发 `valid_control` 正常 `DEVICE_COUNT -> 1`。
6. 纵深：防火墙只放行推理节点（`iptables -A INPUT -p tcp --dport 50052 ! -s 10.0.0.5 -j DROP`）；服务端打 PR #35110 补丁后以告警日志做二次验证；监控 50052 上非推理节点连接与 `free(): invalid size`/SIGABRT/SIGSEGV 异常退出。

## PoC

核心检测函数（按原文 `detect_rpc.py` 整理）：

```python
import struct

TYPE_INFO = {0:('F32',1,4), 1:('F16',1,2), 2:('Q4_0',32,18), 3:('Q4_1',32,20),
             6:('Q5_0',32,22), 7:('Q5_1',32,24), 8:('Q8_0',32,34), 9:('Q8_1',32,36),
             10:('Q2_K',256,84), 11:('Q3_K',256,110), 12:('Q4_K',256,144),
             13:('Q5_K',256,176), 14:('Q6_K',256,210), 15:('Q8_K',256,292)}

def scan_graph_body(body):
    if len(body) < 16:
        return ['malformed: short header']
    device, uid, n_nodes = struct.unpack_from('<IQI', body, 0)
    off = 16 + 8 * n_nodes
    if len(body) < off + 4:
        return ['malformed: truncated node list']
    n_tensors, = struct.unpack_from('<I', body, off)
    off += 4
    if len(body) != off + 296 * n_tensors:
        return ['malformed: n_tensors=%d body_len=%d' % (n_tensors, len(body))]
    alerts = []
    for i in range(n_tensors):
        t = body[off + 296*i: off + 296*(i+1)]
        tid, ttype, buf = struct.unpack_from('<QIQ', t, 0)
        ne = struct.unpack_from('<4I', t, 20)
        nb = struct.unpack_from('<4I', t, 36)
        op, = struct.unpack_from('<I', t, 52)
        name = t[228:292].split(b'\0')[0].decode('latin1', 'replace')
        info = TYPE_INFO.get(ttype)
        if info is None:
            continue
        tname, blck, tsize = info
        if any(x == 0 for x in ne):
            continue
        if nb[0] < tsize:
            alerts.append('tensor[%d] %r op=%d type=%s ne=%s nb=%s nb[0]=%d < type_size=%d'
                          % (i, name, op, tname, list(ne), list(nb), nb[0], tsize))
    return alerts
```

守卫代理分帧（按原文 `rpc_guard.py` 整理）：

```python
REPLY_CMDS = {0, 1, 2, 3, 7, 8, 9, 11, 13, 14, 15, 19, 20, 23, 24}

hdr = recv_exact(cs, 9)                    # cmd(u8) | size(u64)
cmd, size = struct.unpack('<BQ', hdr)
body = recv_exact(cs, size) if size else b''
if cmd == 10:                              # GRAPH_COMPUTE
    alerts = scan_graph_body(body)
    if alerts:
        print('[guard] DROP ' + alerts[0], flush=True)
        break                              # 不转发，直接断开客户端
us.sendall(hdr + body)
if cmd in REPLY_CMDS:                      # 读回 8B size + body 转给客户端
    rh = recv_exact(us, 8)
    rlen = struct.unpack('<Q', rh)[0]
    cs.sendall(rh + recv_exact(us, rlen))
```

## 变体与关联

- 被检测的两条攻击路径：[[binary-pwn-ggml-rpc-zero-stride-tensor-nbytes-bypass-dup-oob-rw]]（Q8_0 `nb[0]=0` + DUP 34B 越界读写）与 [[binary-pwn-ggml-rpc-f32-zero-stride-rms-norm-dst-nb-unchecked-heap-overflow]]（F32 4 字节放行 + RMS_NORM 1024B 堆写）。
- 规则可扩展：类型表按 `ggml_type_traits` 补全（BF16/IQ* 等）；补充对 `nbytes==0` 且 `data != 0`、`view_offs` 越界、`view_src->data == nullptr` 的检查（对应 PR #35110 收紧的三个口子）；也可把 `op` 与 `ne`/`nb` 的一致性（目标 op 为 RMS_NORM 且 `nb[0] < type_size` 等）作为加权规则。
- 边界：守卫只对明文 TCP 有效，不能防本机进程直连 50052；`TYPE_INFO` 未覆盖的类型会漏报；只基于 `nb[0]` 规则，不解析 `data` 范围；`GRAPH_COMPUTE` body 需完整缓存后再判定。

## 检测与防御

- **入口检测**：`scan_graph_body` 规则 + `rpc_guard.py` 守卫代理（命中即断）；也可在交换机/主机侧对 50052 的 TCP 载荷做同样的解析匹配。
- **日志**：补丁版 `[deserialize_tensor] ... nb[0] = ... smaller than ... type size (N)`；未补丁版观察 `free(): invalid size`、SIGABRT/SIGSEGV、非推理节点连 50052、`DEVICE_COUNT` 前连接被重置。
- **隔离**：`iptables -A INPUT -p tcp --dport 50052 ! -s 10.0.0.5 -j DROP`；不要 `-H 0.0.0.0` 暴露到不可信网络；默认 `127.0.0.1`。
- **修复**：应用 PR #35110（无条件 `nb[0] < ggml_type_size(type)` 拒绝 + `rpc_check_view` 收紧 + 空张量 data 校验）；只打 #34105 会漏 F32 路径。
