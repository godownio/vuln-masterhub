---
id: ctf-pwn-embedded-gdbstub-rsp-protocol-vm-drive
title: 二进制内置 gdbstub：用 QEMU gdbstub.c 字符串指纹识别协议，按 $data#checksum 构造 RSP 包（M/Z0/z0/c）驱动内置 VM，并用断点+continue 模拟单步
type: scenario
domain: ctf
path: ctf/pwn
technique: embedded-gdbstub-rsp-protocol-vm-drive
tags:
- ctf
- pwn
- vm
- gdbstub
- rsp
- protocol
- breakpoint
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T19:18:54+08:00'
  notes: 已对照原文与图 08-09、18 核对：内置 gdbstub 按 RSP 协议解析 stdin 包（m/M/g/G/c/s 等）驱动 VM 执行并回包；未复现；dedup 无同链重复
url: /docs/ctf/pwn/ctf-pwn-embedded-gdbstub-rsp-protocol-vm-drive/
draft: false
kb_aliases:
- 内嵌 gdbstub
- GDB RSP 协议
- gdb remote serial protocol
- PacketSize=%x 指纹
- gdbstub 识别
- RSP 客户端
- 断点+continue 模拟单步
- 调试协议驱动 VM
---

## 一句话结论

当二进制不读明文命令、而是把 stdin 当成 GDB Remote Serial Protocol 服务端（内置 QEMU gdbstub 风格的 `gdb_handlesig/gdb_handle_packet`）时，用字符串（如 `PacketSize=%x`）反查 QEMU `gdbstub.c` 即可给协议定名；随后按 `$<data>#<2位hex校验和>` 组包，用 `M` 写内存/代码区、`Z0/z0` 下/删断点、`c` 继续运行、`g/p` 读寄存器，就能完全控制内置 VM。stub 未实现 `s`（单步）时，用「在下一条指令处下断点 + continue」代替单步。

## 原理

- **识别**：反编译里出现一个巨大且嵌套的 switch，大概率是 VM/解释器；程序字符串很少，其中 `PacketSize=%x`、`Supported`、`%x;`、`\n%c` 等是 QEMU gdbstub 的典型字符串，搜任意一条即可定位到 qemu 的 `gdbstub.c`；与源码对照后，反编译中的 `gdb_handlesig`、`gdb_handle_packet`、`hextommem`、`put_packet` 等函数即可命名。
- **输入闭环**：程序唯一的 `read(0, &byte, 1)` 在 `custom_read` 里，被 `gdb_handlesig` 的循环逐字节调用，再喂给 `gdb_read_byte` 拼包解析——整个 stdin 就是 RSP 帧流。用 `ncat -vc ./binary -kl 0.0.0.0 4444` 把 I/O 转发到 TCP，`gdb` 里 `target remote :4444` 即可交互验证。
- **RSP 帧格式**：`$<payload>#<checksum>`，`checksum` 是 `#` 之前所有字符之和 mod 256 的两位十六进制；二进制数据（如 `M` 包的数据段）以十六进制字符串承载（enhex）。`set debug remote 1` 可让 gdb 打印收发包。
- **用到的报文**：`g` 读全部寄存器（该 VM 的 `g` 返回 23 个 4 字节寄存器：r0–r15、flag、pc、sp 及若干辅助字段）；`p`/`P` 读/写单个寄存器；`m addr,len` 读内存；`M addr,len:hex` 写内存（可把 VM 指令写进代码区）；`Z0,addr,kind` / `z0,addr,kind` 插入/删除断点；`c` 继续运行。程序在 `init_cpu` 初始化 PC/SP 后就把控制权交给 `gdb_handlesig`，收到 `c` 后才进 `parse → exec` 主循环。
- **缺 `s` 的单步替代**：该 stub 没有实现 `s`（单步），gdb 的 `next` 会卡住；但只要用 `Z0` 在目标指令（壳末尾）下断点再 `c`，执行到断点即停回 gdb 交互，等价于单步；读完 `g`/`p` 寄存器再 `z0` 删断点继续。
- **包实现**：移植 pyrsp 的 `pack`（拼 `$...#校验`）再在 pwntools 里封装 `cmd()`（发一包、收到 `#` 后两位校验字符为止）、`rc()`、`get_regs()`、`store()`（`M` 写内存）、`set_break()/del_break()`（`Z0/z0`）。
- **注意 M/m 第二字段**：原文文字把 `m/M` 的第二字段称为 length（示例 `M0,4:23010000` 写 4 字节），但原文 `store()` 实际发送 `M<addr>,<addr+len(data)>:hex`（结束地址）且 exploit 全流程成功，说明该 stub 的 `m/M` 第二字段按「结束地址」解析（addr=0 时与 length 恰好相同）。复用时应以抓包和反编译为准。

## 触发条件

- 目标二进制把 stdout/stdin 当 GDB RSP 服务端（内嵌 gdbstub），常见于把 VM/解释器包在调试协议后面的题目；
- stub 用字符串可指纹识别（QEMU gdbstub 风格）或行为可试出来（`$g#67` 之类的回复）；
- stub 的功能包（M 写内存、Z0/z0 断点、c 运行、g/p 读寄存器）对攻击者开放且无认证——这些本是给调试用的功能，却成了攻击者的控制面。

## 利用步骤

1. 反编译中找到大 switch 函数 → 疑似 VM；看 strings，搜 `PacketSize=%x` 等定位 QEMU `gdbstub.c`，对照命名 `gdb_handlesig/gdb_handle_packet/hextommem/put_packet`；确认唯一的 `read(0,...,1)` 在 `gdb_handlesig` 循环里。
2. 验证：`ncat -vc ./binary -kl 0.0.0.0 4444`；gdb 里 `target remote :4444`，应回显寄存器；`set debug remote 1` 看包；试 `c`、`Z0`、`m/M`。
3. 写 RSP 客户端：`pack(cmd)` 生成 `$<cmd>#<sum(cmd)%256:02x>`；发送后读回 `$...#xx` 并截出 payload。
4. 用 `M addr,len:enhex(data)` 把 VM 字节码写进代码区；用 `Z0,addr,2` 下断点、`c` 让它运行到断点；用 `g`/`p` 读 VM 寄存器；用 `z0,addr,2` 删断点。
5. 需要「单步」时：在下一条指令地址下 `Z0` 断点 → `c` → 读寄存器/内存 → `z0` 删断点。循环执行「写入下一段壳 → 壳尾断点 → c → 读结果」。

## PoC

```python
from pwn import *

BITSIZE = 32
REGS = ['r0','r1','r2','r3','r4','r5','r6','r7','r8','r9','r10','r11','r12','r13','r14','r15',
        'flag','pc','sp','foo1','foo2','counter','foo3']

def pack(cmd: bytes) -> bytes:                     # RSP 帧：$data#cs（cs = sum(cmd) % 256）
    return b'$' + cmd + b'#' + ('%02x' % (sum(cmd) & 0xff)).encode()

def rc():                                          # 收一包：$...#xx
    resp = p.recvuntil(b'#') + p.recv(2)
    return resp[2:-3]

def cmd(c: bytes):
    p.send(pack(c)); return rc()

def get_regs():
    resp = cmd(b'g')
    return dict(zip(REGS, (switch_endian(r) for r in split_by_n(resp, BITSIZE >> 2))))

def store(addr, data):                             # M 包写内存（原文第二字段按 end 地址写）
    cmd(b'M%x,%x:%s' % (addr, addr + len(data), enhex(data).encode()))
    return addr + len(data)                        # 返回写入末尾，可直接当下一次断点/PC 位置

def set_break(addr): cmd(b'Z0,%x,2' % addr)        # 插入断点（kind=2）
def del_break(addr): cmd(b'z0,%x,2' % addr)        # 删除断点
# cmd(b'c') 继续运行；cmd(b'g') 读寄存器；cmd(b'm%x,%x' % (addr, n)) 读内存
```

原始交互（gdb 侧）验证：`set debug remote 1` 可看到 `Sending packet: $M0,4:23010000#9d...Ack / Packet received: OK`、`$g#67`、`$m0,8#01` 之类的收发。

## 变体与关联

- 关联：[[ctf-pwn-vm-self-modifying-bytecode-parse-exec-mismatch-oob-rw]]（用本协议写入/运行自修改字节码得到越界读写）、[[ctf-pwn-vm-gdbstub-breakpoint-fastbin-heap-leak]]（利用 Z0/z0 的 calloc/free 泄堆）、[[ctf-pwn-vm-32bit-oob-rw-code-end-push-freehook]]（最终利用）。
- 关联（正常调试视角）：[[code-analysis-dynamic-debugging-qemu-user-system-ida-gdb-remote]]（gdb remote 协议用于调试 QEMU 用户态）。
- 变体：stub 若实现了 `s` 单步可直接用 `s`；有些实现支持 `vCont`/`qSupported`；`PacketSize=%x` 的响应可告知包大小。
- 边界：不同 gdbstub 实现的包支持不一（本题没有 `s`，`Z0` 只按 kind=2 用等）；`g` 包寄存器个数/顺序依赖该 VM 的 `cpu_state` 结构（23 个 dword）。

## 检测与防御

- 不要把调试接口当作面向用户的输入协议暴露；若必须内置，禁用写内存（M）与任意地址断点（Z0）或限制在受限区域，并加认证。
- 检测：stdin/网络流量出现 `$...#` 帧（如 `$g#67`）或 `PacketSize=%x` 特征串即可告警。
