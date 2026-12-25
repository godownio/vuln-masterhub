---
id: ctf-reverse-angr-windows-check-func-blank-state-manual-stack-args
title: angr 符号化 Windows 程序的 API 之后检查函数：blank_state 跳过 Windows API，按 32 位调用约定用 s.mem[esp+偏移].dword 手工补栈参数并符号化全局缓冲区
type: scenario
domain: ctf
path: ctf/reverse
technique: angr-windows-blank-state-manual-stack-args
tags:
- ctf
- reverse
- angr
- symbolic-execution
- claripy
- windows
- stack-layout
- i386
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1359
  verified_at: '2026-12-17T12:33:01+08:00'
  notes: 已对照原文与12张图核对：Windows 程序 ReadFile 读入全局缓冲区 0x402159、从校验函数入口 0x401084 blank_state 起跑、esp+12 长度 BVV(40, arch.bits)、esp+8/4/0 的 0x402159/0x4010e4/0x401064、s.memory.store(0x402159, BVS("ans", 8*40))、explore(find=0x40106b, avoid=0x401072) 与原文代码一致；README 所述 40 字节可打印答案串未写入卡片；未在本库复跑。
url: /docs/ctf/reverse/ctf-reverse-angr-windows-check-func-blank-state-manual-stack-args/
draft: false
kb_aliases:
- angr Windows 程序符号执行
- angr blank_state 跳过 Windows API
- angr 手工布置栈参数
- angr s.mem esp dword
- angr Windows 栈参
- angr 检查函数入口 blank_state
---

## 一句话结论

对调用了 Windows API（ReadFile 等）的 Windows 程序做符号执行时，angr 难以直接穿过 API，于是从 API 调用之后的检查函数入口 `b.factory.blank_state(addr=0x401084)` 起跑，按 32 位调用约定用 `s.mem[s.regs.esp+偏移:].dword = ...`（长度参数用 `s.memory.store(s.regs.esp+12, s.solver.BVV(40, s.arch.bits))`）把栈上参数补齐，再把全局读缓冲区 `0x402159` 用 `s.memory.store(0x402159, s.solver.BVS("ans", 8*40))` 符号化，`explore(find=成功, avoid=失败)` 后对 40 字节缓冲区 eval 取解即可得到正确输入。

## 原理

- 该 Windows 程序的输入由 ReadFile 读入全局缓冲区（如 `unk_402159`，0x32/0x11 等长度），再 `call sub_401084` 进入校验函数；从入口 `entry_state` 跑会撞上未建模的 Windows API。
- 为避免调用 Windows API，把初始状态设在校验函数入口 `0x401084`：`s = b.factory.blank_state(addr=0x401084)`（带 `load_options={"auto_load_libs": False}`）。
- 跳过 API 后栈上参数为空，需按 Windows 32 位参数传递规则手工布置：`s.memory.store(s.regs.esp+12, s.solver.BVV(40, s.arch.bits))`、`s.mem[s.regs.esp+8:].dword = 0x402159`、`s.mem[s.regs.esp+4:].dword = 0x4010e4`、`s.mem[s.regs.esp:].dword = 0x401064`。
- `s.mem[addr:].dword` 为 angr 的类型化内存接口，支持 `dword`/`word`/`long`/`int`/`uint8_t`/`uint32_t` 等，按上下文选择即可；`s.memory.store(addr, expr)` 是通用写法（长度参数 `40` 用 `s.solver.BVV(40, s.arch.bits)` 转成位向量）。
- 输入缓冲在全局地址 `0x402159`：`s.memory.store(0x402159, s.solver.BVS("ans", 8*40))` 造 40 字节（8*40 bit）符号串。
- `sm = b.factory.simulation_manager(s)`，`sm.explore(find=0x40106b, avoid=0x401072)`（成功/失败分支）；从 found state `found_state.solver.eval(found_state.memory.load(0x402159, 40), cast_to=bytes).strip(b'\0')` 取答案（原文断言为 40 字节可打印串）。

## 触发条件

- 目标为 32 位 Windows 可执行文件，输入经 Windows API（ReadFile 等）读入固定地址的全局缓冲区，随后进入纯计算的校验函数。
- 已用 IDA 确认：校验函数入口地址、调用约定下的栈参数布局（esp+0/4/8/12）、输入缓冲地址与长度、成功/失败分支地址。
- angr 安装并在分析环境可加载该 PE（`auto_load_libs=False`）。

## 利用步骤

1. IDA 找校验函数入口（示例 0x401084）与调用处的栈参数：缓冲区指针、缓冲区地址、其他参数及长度（示例 esp+0=0x401064、esp+4=0x4010e4、esp+8=0x402159、esp+12=40）。
2. `b.factory.blank_state(addr=校验函数入口)`。
3. 用 `s.mem[s.regs.esp+off:].dword = ...` / `s.memory.store(s.regs.esp+off, s.solver.BVV(...))` 手工补齐栈参数。
4. 把全局输入缓冲区符号化：`s.memory.store(INPUT, s.solver.BVS("ans", 8*LEN))`。
5. `explore(find=成功分支, avoid=失败分支)`，对缓冲区 `memory.load(INPUT, LEN)` 后 `eval(..., cast_to=bytes)` 取解。

## PoC

```python
import angr

def main():
    b = angr.Project("target", load_options={"auto_load_libs": False})
    # create a state at the checking function
    # start after the windows library calls
    s = b.factory.blank_state(addr=0x401084)
    # set up the arguments on the stack
    s.memory.store(s.regs.esp+12, s.solver.BVV(40, s.arch.bits))
    s.mem[s.regs.esp+8:].dword = 0x402159
    s.mem[s.regs.esp+4:].dword = 0x4010e4
    s.mem[s.regs.esp:].dword = 0x401064
    # store a symbolic string for the input
    s.memory.store(0x402159, s.solver.BVS("ans", 8*40))
    # explore for success state, avoiding failure
    sm = b.factory.simulation_manager(s)
    sm.explore(find=0x40106b, avoid=0x401072)
    found_state = sm.found[0]
    return found_state.solver.eval(found_state.memory.load(0x402159, 40), cast_to=bytes).strip(b'\0')

if __name__ == '__main__':
    print(main())   # 原文断言结果为 40 字节可打印答案串
```

说明：原文给出以上完整脚本与运行结果断言（40 字节可打印串），未在本库环境复跑。

## 变体与关联

- Linux 下的同类手法（blank_state 跳过 scanf + stack_push / 寄存器注入）：[[ctf-reverse-angr-symbolic-registers-manual-stack-input]]。
- 全局变量直接地址写入（不跳过 API 的写法）：[[ctf-reverse-angr-symbolic-global-bss-memory-store-direct-address]]。
- 入口有反调试时需要另外修复栈帧：[[ctf-reverse-angr-antidebug-blank-state-post-check-stack-layout]]。
- 变体：64 位 Windows 用 rsp 与 8 字节槽、前 4 个参数走 rcx/rdx/r8/r9；也可以给 Windows API 写 hook/SimProcedure 而不是跳过。
- 边界：栈参数偏移必须与反汇编严格一致；若校验函数还依赖 API 调用残留的寄存器/内存副作用，blank_state 可能缺状态。

## 检测与防御

- CTF 场景无防御。
- 工程对抗：把关键校验放进 API 回调或外部库中、依赖系统调用副作用/环境检测、加入反调试，使 blank_state 难以直接复用；使用 PIE 化与加密常量增加静态分析成本。
