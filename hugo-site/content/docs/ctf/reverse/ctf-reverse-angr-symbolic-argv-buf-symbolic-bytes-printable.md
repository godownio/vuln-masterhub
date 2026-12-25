---
id: ctf-reverse-angr-symbolic-argv-buf-symbolic-bytes-printable
title: angr 符号化命令行 argv 输入：entry_state(args) 传 claripy.BVS，调大 libc.buf_symbolic_bytes（默认 60 字节）并 argv.chop(8) 逐字节加可打印约束
type: scenario
domain: ctf
path: ctf/reverse
technique: angr-symbolic-argv-buf-symbolic-bytes-printable
tags:
- ctf
- reverse
- angr
- symbolic-execution
- claripy
- argv
- constraint
- x86_64
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1359
  verified_at: '2026-12-17T12:33:06+08:00'
  notes: 已对照原文与12张图核对：argv=claripy.BVS("argv", 0x43*8)、entry_state(args=...) + LAZY_SOLVES、state.libc.buf_symbolic_bytes=0x43+1（默认 60 字节）、argv.chop(8) 逐字节可打印约束（chop 文档截图）、explore 地址 0x400830/0x400850、INPUT_ADDR=0x6042c0、INPUT_LENGTH=0xf2-0xc0+1 及方法二 blank_state 逐字节 BVS 均与原文代码一致；INPUT_LENGTH 与 0x43 的关系按原文照录；未在本库复跑。
url: /docs/ctf/reverse/ctf-reverse-angr-symbolic-argv-buf-symbolic-bytes-printable/
draft: false
kb_aliases:
- angr 符号化 argv
- angr buf_symbolic_bytes
- angr chop(8) 可打印约束
- angr entry_state args
- angr 命令行参数符号化
- claripy chop 逐字节约束
- angr symbolic_bytes 60
---

## 一句话结论

目标从命令行参数（argv[1]）取输入时，可用 `argv = claripy.BVS("argv", 0x43*8)` 造符号位向量并在 `p.factory.entry_state(args={"./prog", argv}, add_options={angr.options.LAZY_SOLVES})` 里当作 argv[1] 传入；输入长度超过 angr 默认 60 字节时须调 `state.libc.buf_symbolic_bytes = 0x43 + 1`，再用 `for byt in argv.chop(8): state.add_constraints(state.solver.And(byt >= ord(' '), byt <= ord('~')))` 逐字节加可打印约束，`explore(find=..., avoid=...)` 后 `solver.eval(state.memory.load(INPUT_ADDR, INPUT_LENGTH), cast_to=bytes)` 取解。原文另给等价方法：`blank_state` 到计算开始处，在输入内存地址逐字节 store `state.solver.BVS('flag_%d' % i, 8)` 并加同样的可打印约束。

## 原理

- **符号化 argv**：`claripy.BVS("argv", 0x43*8)` 造 0x43 字节（67 字节）的位向量；`entry_state(args={"./prog", argv})` 把程序名与符号串作为命令行参数注入，angr 走真实的 argv 传递路径（注意 `args` 为集合/序列，第 2 项对应 argv[1]）。
- **调大 libc 缓冲的符号字节数**：原文引官方说明「angr 默认的 symbolic_bytes 只有 60 bytes，对于这题来说太小了」——当命令行传入的大小超过默认值时，必须手动设置 `state.libc.buf_symbolic_bytes = 0x43 + 1`，否则超长部分被具体化，约束不成立。
- **chop(8) 逐字节加可打印约束**：`claripy` 的 `chop(bits=1)` 把位向量切成连续子切片（每个 `bits` 长，第一个是最左/最高位；原文截图说明）。`argv.chop(8)` 得到每个字节的子位向量，再 `state.add_constraints(state.solver.And(byt >= ord(' '), byt <= ord('~')))` 限制在 0x20–0x7e 可打印 ASCII，大幅缩小搜索空间。
- **explore 与取解**：`ex = p.factory.simulation_manager(state)`，`ex.explore(find=(FIND_ADDR,), avoid=(AVOID_ADDR,))`（成功打印函数 `0x400830`、失败打印函数 `0x400850`），`ex.found[0].solver.eval(state.memory.load(INPUT_ADDR, INPUT_LENGTH), cast_to=bytes)`；其中 `INPUT_ADDR = 0x6042c0`，`INPUT_LENGTH = 0xf2 - 0xc0 + 1`（由数据里首尾字符引用推得），`START_ADDR = 0x4005bd`（计算开始处）。
- **方法二（内存逐字节 BVS）**：`state = p.factory.blank_state(addr=START_ADDR, add_options={angr.options.LAZY_SOLVES})`，`flag_chars = [state.solver.BVS('flag_%d' % i, 8) for i in range(0x43)]`，逐个加同样的 `And(ch >= ' ', ch <= '~')` 约束后 `state.memory.store(INPUT_ADDR + i, flag_chars[i])`；效果等价于符号化 argv，但绕开了输入过程。

## 触发条件

- 目标为 64 位 ELF，输入来自命令行参数（argv[1]），程序对输入做逐字节/编码计算后进入成功/失败分支。
- 已知输入在内存中的地址与长度（首尾引用）、成功/失败函数地址。
- 输入长度超过 angr 默认 60 字节时需要使用 `state.libc.buf_symbolic_bytes` 调大（原文环境）。
- 已知解为可打印字符串（便于加 `' '`–`'~'` 约束）。

## 利用步骤

1. IDA 确认 `START_ADDR`（计算开始）、`FIND_ADDR`（打印成功）、`AVOID_ADDR`（打印失败）、`INPUT_ADDR` 与 `INPUT_LENGTH`。
2. 方法一：造 `argv = claripy.BVS("argv", 0x43*8)`；`entry_state(args={"./prog", argv}, add_options={angr.options.LAZY_SOLVES})`；设 `state.libc.buf_symbolic_bytes = 0x43 + 1`。
3. 遍历 `argv.chop(8)` 逐字节 `add_constraints(And(byt >= ord(' '), byt <= ord('~')))`。
4. `explore(find=(FIND_ADDR,), avoid=(AVOID_ADDR,))`，从 found state `solver.eval(memory.load(INPUT_ADDR, INPUT_LENGTH), cast_to=bytes)` 输出答案。
5. 方法二：`blank_state(START_ADDR)` → 逐字节 BVS + 可打印约束 → `memory.store(INPUT_ADDR+i, flag_chars[i])` → 同样 explore/eval。

## PoC

方法一（符号化 argv）：

```python
import angr
import claripy

START_ADDR = 0x4005bd  # first part of program that does computation
AVOID_ADDR = 0x400850  # address of function that prints wrong
FIND_ADDR = 0x400830   # address of function that prints correct
INPUT_ADDR = 0x6042c0  # location in memory of user input
INPUT_LENGTH = 0xf2 - 0xc0 + 1

p = angr.Project('target', load_options={"auto_load_libs": False})

argv = claripy.BVS("argv", 0x43*8)
state = p.factory.entry_state(args={"./target", argv},
                              add_options={angr.options.LAZY_SOLVES})
state.libc.buf_symbolic_bytes = 0x43 + 1

for byt in argv.chop(8):
    state.add_constraints(state.solver.And(byt >= ord(' '), byt <= ord('~')))

ex = p.factory.simulation_manager(state)
ex.explore(find=(FIND_ADDR,), avoid=(AVOID_ADDR,))
found = ex.found[0]
print(found.solver.eval(state.memory.load(INPUT_ADDR, INPUT_LENGTH), cast_to=bytes))
```

方法二（blank_state 内存逐字节 BVS）：

```python
import angr

def main():
    p = angr.Project('target', load_options={"auto_load_libs": False})
    state = p.factory.blank_state(addr=START_ADDR,
                                  add_options={angr.options.LAZY_SOLVES})
    flag_chars = [state.solver.BVS('flag_%d' % i, 8) for i in range(0x43)]
    for flag_chr in flag_chars:
        state.add_constraints(state.solver.And(flag_chr >= ord(' '),
                                               flag_chr <= ord('~')))
    for i in range(0x43):
        state.memory.store(INPUT_ADDR + i, flag_chars[i])

    ex = p.factory.simulation_manager(state)
    ex.explore(find=(FIND_ADDR,), avoid=(AVOID_ADDR,))
    found = ex.found[0]
    print(found.solver.eval(state.memory.load(INPUT_ADDR, INPUT_LENGTH), cast_to=bytes))
```

说明：原文给出以上两段完整脚本；未在本库环境复跑。`INPUT_LENGTH` 与 `0x43` 的关系按原文照录。

## 变体与关联

- 符号 stdin 输入：[[ctf-reverse-angr-entry-state-stack-ciphertext-constraint]]。
- blank_state + 寄存器/栈槽注入：[[ctf-reverse-angr-symbolic-registers-manual-stack-input]]；全局地址直接 store：[[ctf-reverse-angr-symbolic-global-bss-memory-store-direct-address]]。
- 路径爆炸（逐字符比较）时改用约束表达式：[[ctf-reverse-angr-constraints-avoid-path-explosion]]。
- 变体：`argv.chop(8)` 也可换成对 `argv` 直接加 `And` 区间或按字符集约束；`buf_symbolic_bytes` 也可给 `entry_state(..., add_options=...)` 之外的其它 libc 缓冲（stdin 等）设置。
- 边界：默认 `buf_symbolic_bytes` 60 字节的限制在新版 angr 可能不同；输入长度、地址常量需从目标自身反汇编得出；若解含不可打印字符则不能加可打印约束。

## 检测与防御

- CTF 场景无防御。
- 工程对抗：输入经外部调用/环境变量间接获得、对输入做高非线性变换、逐字节比较（路径爆炸）、反调试或依赖不可建模的 syscall 提高符号执行成本。
