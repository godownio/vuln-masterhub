---
id: ctf-reverse-angr-entry-state-stack-ciphertext-constraint
title: angr entry_state 符号 stdin：explore 停在比较循环前，按 rbp 偏移 load 栈上整块密文缓冲并加等值约束
type: scenario
domain: ctf
path: ctf/reverse
technique: angr-entry-state-stack-ciphertext-constraint
tags:
- ctf
- reverse
- angr
- symbolic-execution
- claripy
- stdin
- stack
- constraints
- path-explosion
- pe
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1064
  verified_at: '2026-12-11T12:49:12+08:00'
  notes: 已对照原文全文与5张图核对：scanf 42s、42个dword加密后memcpy 0xA8密文、0x40273C比较循环前、rbp-0x60与42*4、posix.dumps输出flag均与图文一致；与既有blank_state固定地址卡为不同触发场景；未本机复跑脚本
url: /docs/ctf/reverse/ctf-reverse-angr-entry-state-stack-ciphertext-constraint/
draft: false
kb_aliases:
- angr 栈缓冲密文约束
- angr entry_state 符号 stdin 取 flag
- solution_state.regs.rbp-0x60
- angr memory.load 整块 int 数组
- angr posix.dumps(sys.stdin.fileno())
- 比较循环路径爆炸 约束替代
---

## 一句话结论

当 CrackMe 先把 42 字节输入逐元素做线性变换写进栈上 int 数组、再对 42 个 dword 逐个比较密文时，用 `entry_state` + 符号化未约束内存/寄存器让 `scanf` 输入自动成为符号，`simgr.explore(find=<比较循环起始地址>)` 只跑到加密完成，然后从解状态用 `memory.load(state.regs.rbp - 0x60, 42*4)` 整块取出符号化缓冲区，`add_constraints(缓冲区 == 二进制中的密文常量)` 一步替代逐 dword 比较循环（否则最多 2^42 条路径），最后 `posix.dumps(sys.stdin.fileno())` 即得原始输入。

## 原理

- **为什么要停在比较循环前**：程序对 42 个 dword 做 `if (buf[i] != cipher[i])` 的逐元素比较，符号执行进入该循环后每个元素都产生相等/不等两个分支，路径数随元素数指数增长，直接 `explore` 到成功分支会耗时极长甚至跑不出。把 `find` 设为比较循环入口地址（本例 `0x40273C`，即加密完成后、逐 dword 比较前的跳转处），只让 angr 走完加密阶段，路径数保持为 1。
- **为什么 load 出来加等值约束等价于跑比较**：到达比较点时栈缓冲区 `buf`（`[rbp-0x60]` 起 42 个 dword）的每个比特都是输入符号向量的确定表达式。此时 `memory.load` 得到 168 字节的位向量，`add_constraints(bv == 密文)` 把一个逐元素循环语义整体交给 SMT 求解器一次求解，避免符号执行在循环内分叉，这正是"约束替代比较"的核心。
- **为什么用 entry_state 而不用 blank_state**：`entry_state(add_options={SYMBOL_FILL_UNCONSTRAINED_MEMORY, SYMBOL_FILL_UNCONSTRAINED_REGISTERS})` 让 angr 从程序入口真实执行 `scanf` 等输入路径，未约束的内存/寄存器被自动填充为符号值，输入自然成为符号 stdin；求解后用 `posix.dumps(sys.stdin.fileno())` 读回即可。相比 blank_state + 手工 BVS 注入，少了输入建模的布置，但依赖 angr 能把输入函数真实模拟到底。
- **为什么地址要按 rbp 偏移取值**：比较缓冲区是 main 的栈上局部数组而非固定全局地址，解状态下用 `solution_state.regs.rbp - 0x60` 计算其运行时地址，再按 42*4 字节整体 load；若偏移或长度算错，约束对象就不是程序真正比较的那块内存，SMT 会给出错误结果或直接无解。
- **密文来源**：42 个期望 dword 是二进制中硬编码的常量表（本例为 42 个小端 dword），可从数据段/反编译代码中提取后按内存字节序写成 168 字节位向量参与约束。

## 触发条件

- 目标为无复杂反调试/系统调用副作用的 CrackMe，输入经 `scanf`/`read` 等标准输入路径读入后参与运算；
- 存在"先整体变换、后逐元素/逐块比较"的结构，比较循环会造成路径爆炸；
- 已在 IDA 中确认：比较循环起始地址、比较缓冲区相对 rbp 的偏移与总长度、硬编码密文常量；
- 安装 angr（建议独立 virtualenv）。

## 利用步骤

1. IDA 分析：定位输入函数（如 `scanf("%42s", buf)`）、加密循环、比较循环入口地址（本例 `0x40273C`）、比较缓冲区偏移（`[rbp-0x60]`）与长度（42 dword = 168 字节），并提取密文常量。
2. `entry_state` 打开 `SYMBOL_FILL_UNCONSTRAINED_MEMORY`/`SYMBOL_FILL_UNCONSTRAINED_REGISTERS`，使 stdin 输入符号化。
3. `simgr.explore(find=0x40273C)` 只跑到比较循环前。
4. 从 `sm.found[0]` 用 `memory.load(regs.rbp - 0x60, 42*4)` 取整块符号缓冲区，`add_constraints(bv == 密文168字节)` 一次求解。
5. `posix.dumps(sys.stdin.fileno())` 打印解出的输入。

## PoC

```python
import angr, sys
p = angr.Project('./ze.exe')
st = p.factory.entry_state(add_options={
    angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
    angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS,
})
sm = p.factory.simgr(st)
sm.explore(find=0x40273C)          # 加密完成、逐 dword 比较之前
assert sm.found
s = sm.found[0]
bv = s.memory.load(s.regs.rbp - 0x60, 42 * 4)   # 栈上 42 个 int 的密文缓冲
s.add_constraints(bv == CIPHERTEXT)             # 从二进制提取的 168 字节常量
print(s.posix.dumps(sys.stdin.fileno()))
```

（`CIPHERTEXT` 为二进制中硬编码的 42 个小端 dword 按内存序拼接的 168 字节；本例解出 `flag{7e171d43-...}` 形态的 42 字节输入。）

## 变体与关联

- 若目标读取固定地址的全局缓冲区，可改用 blank_state + `claripy.BVS` store 到该地址后同样在比较点加等式约束，求解时 `solver.eval(bvs, cast_to=bytes)`。
- 若比较点无法直接定位，可用 `find=state.posix.dumps(1)` 含成功输出字符串、`avoid=` 失败输出的方式判定，但路径多时不如约束法稳。
- 与该库既有"angr 约束表达式替代逐字符比较"卡同属约束替代比较一族，区别在于本场景缓冲区在栈上、需按 `rbp` 偏移整体 load，且输入侧走 `entry_state` 符号 stdin + `posix.dumps` 回收，而非 blank_state + 手工 BVS。
- 若变换是完全线性的逐元素方程，也可脱离 angr，直接用 z3 按方程建模求解。

## 检测与防御

CTF/逆向场景无防御概念；工程上对抗符号执行可提高求解成本，如引入非线性/哈希/逐元素复杂控制流、按块加密后再比较、增加与输入强相关的分支或反符号执行检测。
