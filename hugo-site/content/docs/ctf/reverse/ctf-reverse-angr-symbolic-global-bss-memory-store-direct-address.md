---
id: ctf-reverse-angr-symbolic-global-bss-memory-store-direct-address
title: angr 符号化全局 .bss 变量输入：entry_state 开 SYMBOLIC_WRITE_ADDRESSES 后 state.memory.store 固定地址写入 claripy.BVS
type: scenario
domain: ctf
path: ctf/reverse
technique: angr-global-bss-direct-address-symbolic-write
tags:
- ctf
- reverse
- angr
- symbolic-execution
- claripy
- memory
- bss
- i386
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1359
  verified_at: '2026-12-17T12:32:58+08:00'
  notes: 已对照原文与12张图核对：.bss 全局变量 u@0x804a021（u db ?）、entry_state(add_options={"SYMBOLIC_WRITE_ADDRESSES"})、claripy.BVS("u", 8)、state.memory.store(0x804a021, u)、explore(find=0x80484e3, avoid=0x80484f5) 返回 1 found 1 avoid 且 eval(u)=240，均与原文代码与截图一致；SimMemory store/load 接口与截图一致。dedup_review 复核：与寄存器/栈输入卡同属 angr 输入建模，但输入载体（.bss 固定地址全局变量、无输入函数）、状态创建（entry_state+SYMBOLIC_WRITE_ADDRESSES）与 PoC 均不同，按库内按输入载体分卡惯例保留成立。未在本库复跑。
url: /docs/ctf/reverse/ctf-reverse-angr-symbolic-global-bss-memory-store-direct-address/
draft: false
kb_aliases:
- angr 直接地址写入
- SYMBOLIC_WRITE_ADDRESSES
- angr memory.store 固定地址
- angr 全局变量符号化
- angr .bss 变量输入
- angr state.memory.store bss
---

## 一句话结论

当输入不在函数参数/缓冲区里、而是位于 `.bss` 等固定地址的全局变量中时，可在创建 state 时加 `SYMBOLIC_WRITE_ADDRESSES` 选项（`p.factory.entry_state(add_options={"SYMBOLIC_WRITE_ADDRESSES"})`），用 `u = claripy.BVS("u", 8)` 按变量位宽造符号向量并 `state.memory.store(0x804a021, u)` 直接写到该地址，再 `sm.explore(find=<成功地址>, avoid=<失败地址>)`，最后 `sm.found[0].solver.eval(u)` 即得到满足条件的全局变量取值（原文示例 eval 得 240）。

## 原理

- `.bss` 里的未初始化全局变量地址固定（非 PIE）：示例中 `u` 位于 `0x804a021`（`u db ?`，8 位），程序用 `movzx eax, ds:u` 读取它参与循环校验（成功打印 "you win!"、失败打印 "you lose!"）。
- angr 的 `SimMemory` 类负责进程内存空间，提供两个核心接口：`store(addr, data, size=None, condition=None, add_constraints=None, endness=None, ...)` 把数据写入内存；`load(addr, size=None, ...)` 从地址读出。
- 直接写符号向量到固定地址前要声明选项：原文称「为了可以进行符号地址的写入，在设置 state 需要申明 `add_options={"SYMBOLIC_WRITE_ADDRESSES"}`」。
- `claripy.BVS("u", 8)` 创建一个 8 位符号位向量（对应 `db` 的宽度），`state.memory.store(0x804a021, u)` 后程序每次读取 `u` 都变成符号表达式，路径约束交给 solver。
- `explore(find=..., avoid=...)` 用成功/失败基本块地址收束路径（原文 `find=0x80484e3`、`avoid=0x80484f5`）；命中后对符号变量 eval 即得答案。

## 触发条件

- 目标为无 PIE、地址固定的可执行文件，程序输入以固定地址全局变量（`.bss`/`.data`）的形式存在。
- 已用 IDA 确认该变量的地址与宽度（如 `db` → 8bit）、成功与失败分支的地址。
- angr 版本支持 `SYMBOLIC_WRITE_ADDRESSES` 选项（原文基于其当时的 angr 环境）。

## 利用步骤

1. IDA 找到全局变量的地址、类型宽度（`u db ?` 在 `0x804a021`）以及 win/lose 两条分支的地址（如 `0x80484e3` / `0x80484f5`）。
2. 创建 state 时带上 `SYMBOLIC_WRITE_ADDRESSES` 选项。
3. `claripy.BVS("u", 8)` 建符号向量并 `state.memory.store(0x804a021, u)` 写入该地址。
4. `simulation_manager` + `explore(find=win, avoid=lose)`。
5. `sm.found[0].solver.eval(u)` 取出答案（原文得 240）。

## PoC

```python
import angr
import claripy

p = angr.Project('./issue', load_options={"auto_load_libs": False})
state = p.factory.entry_state(add_options={"SYMBOLIC_WRITE_ADDRESSES"})
u = claripy.BVS("u", 8)
state.memory.store(0x804a021, u)

sm = p.factory.simulation_manager(state)
sm.explore(find=0x80484e3, avoid=0x80484f5)

print(sm.found[0].solver.eval(u))   # 原文截图输出 240
```

说明：原文交互式终端截图显示 `sm.explore(find=0x80484e3, avoid=0x80484f5)` 返回 `<SimulationManager with 1 found, 1 avoid>`，`sm.found[0].solver.eval(u)` 输出 `240`；未在本库环境复跑。

## 变体与关联

- 多字节/数组型全局变量：按宽度开对应位数的 BVS（或逐字节 BVS 后分别 store）。
- 其它输入载体：寄存器/栈槽输入见 [[ctf-reverse-angr-symbolic-registers-manual-stack-input]]，堆指针输入见 [[ctf-reverse-angr-symbolic-dynamic-memory-fake-pointer]]，文件输入见 [[ctf-reverse-angr-simfile-symbolic-file-input]]，命令行 argv 见 [[ctf-reverse-angr-symbolic-argv-buf-symbolic-bytes-printable]]。
- 若入口代码有反调试/需跳过前文，可改用 `blank_state(addr=...)` 再配合同样的 `memory.store` 写法（参见 [[ctf-reverse-angr-antidebug-blank-state-post-check-stack-layout]]）。
- 边界：开了 PIE/ASLR 则地址不固定；变量被频繁以具体值写回或与外部调用交互时符号化可能被冲掉。

## 检测与防御

- CTF 场景无防御。
- 工程对抗：启用 PIE/ASLR 使全局变量地址不固定；把输入经由外部调用/系统调用读入；加入反调试与环境检测、超长比较循环造成路径爆炸，提高符号执行成本。
