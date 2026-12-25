---
id: code-analysis-vuln-discovery-angr-stack-frame-restore-multi-overflow
title: angr 符号执行挖多个栈溢出：按 leave/ret 检测栈帧并保存/恢复 rbp，避免 unconstrained 提前终止路径
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery
technique: angr-stack-frame-save-restore-multi-overflow-discovery
tags:
- vuln-discovery
- symbolic-execution
- angr
- stack-overflow
- pwn
- automation
- rbp
- callstack
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1213
  verified_at: '2026-12-14T04:44:35+08:00'
  notes: 已对照原文全文与2张图片核对：push rbp加mov rbp rsp存rbp、leave ret检测栈帧、返回地址与rbp符号化判定PC或BP overflow并写回恢复路径；图01默认脚本仅报over一处、图02改进脚本报两处pc overflow且第二处stdin含admin与正文一致；与下篇堆漏洞卡非同链。PoC未执行
url: /docs/code-analysis/vuln-discovery/code-analysis-vuln-discovery-angr-stack-frame-restore-multi-overflow/
draft: false
kb_aliases:
- angr 挖栈溢出
- 符号执行多漏洞挖掘
- leave/ret 栈帧检测
- 恢复 rbp 继续路径探索
- AutoFindBug 栈溢出
- 按返回地址保存 rbp
---

## 一句话结论

angr 默认用 unconstrained 状态（PC 被符号化）发现栈溢出，但某个函数一旦溢出，该路径就被终止、后续分支永远走不到；在进入函数（`push rbp; mov rbp,rsp`）时按返回地址保存正确 rbp，在函数尾（`leave; ret`）检测栈上 rbp/返回地址是否符号化，命中即报告溢出并把正确值写回栈，可让路径继续执行，从而在一次符号执行中挖出多个栈溢出。

## 原理

- **默认挖掘的缺陷**：angr 把 stdin 符号化；栈溢出覆盖返回地址后，rip 成为符号值，状态进入 `unconstrained`。官方 AEG 例子/zeratool 的思路是找到 unconstrained 状态后，约束求解“缓冲区可放 shellcode 且 PC 指向该缓冲区”，从而生成 exp——但脚本见到 unconstrained 即认为漏洞已找到并结束该路径。
- **多漏洞场景失效**：程序若有多个溢出函数，先执行的溢出使路径提前终止，`strstr(name,"admin")` 之后的分支（第二个溢出）根本没机会被探索，只能挖出第一个。原文示例（`over()` 与 `func()` 各有一个 `read(0,buf,0x20)` 溢出）实测默认脚本只报 `over`。
- **可恢复的溢出检测**：把溢出当作可恢复事件，而不是路径终点：
  1. **函数头识别**：基本块前两条指令为 `push rbp; mov rbp,rsp` 时，把当前 `rbp` 以该次调用的返回地址（`state.callstack.ret_addr`）为 key 存入 `state.globals['rbp_list']`；
  2. **函数尾识别**：基本块内同时出现 `leave` 与 `ret` 时，读取 `[rbp]`（保存的调用者 rbp）与 `[rbp+8]`（返回地址）；
  3. **溢出判定**：返回地址符号化 → PC overflow；保存的 rbp 符号化 → BP overflow；用 `check_symbolic_bits` 统计符号化位数换算溢出字节数；
  4. **栈恢复**：用 `memory.store` 把 `rbp_list[ret_addr]` 与 `BVV(ret_addr)` 写回 `[rbp]`、`[rbp+8]`，路径继续执行后续逻辑。
- **为什么按返回地址做 key**：嵌套调用中 ret_addr 唯一标识一次调用的返回点，可还原对应栈帧的正确 rbp；`state.globals` 是路径敏感存储（只在该状态及衍生状态可见），不同路径的 rbp_list 互不干扰。
- **效果**：改进脚本在示例上同时报出 `over` 与 `func` 两处 pc overflow（各溢出 0x8 字节）并给出触发 stdin；默认 unconstrained 脚本只能报出前者。
- **边界**：只适用于 x86-64 标准栈帧（`push rbp; mov rbp,rsp` / `leave; ret`，即未省略帧指针）；原文示例关闭 canary；按基本块首/尾指令判断函数边界，编译优化、函数内联或非常规栈帧会失效；路径爆炸限制与 angr 相同。

## 触发条件

- 目标为小型二进制（自编译 pwn 示例），使用标准栈帧且关闭 canary（或另做 canary 处理）；
- angr 能符号执行到各溢出函数，路径规模可接受；
- 目标是“一次运行发现多个栈溢出”，单溢出场景用默认 unconstrained 搜索即可。

## 利用步骤

1. `angr.Project(filename, auto_load_libs=False)` 加载，`entry_state()` 建初始状态，初始化 `state.globals['rbp_list'] = {}`，`simulation_manager(state, save_unconstrained=True)`。
2. 每轮 `simgr.step()` 前，对每个 active 状态先执行 `check_head`（识别函数头并保存 rbp），再执行 `check_end`（识别函数尾并检测/恢复栈）。
3. `check_end` 命中时输出溢出类型（PC/BP）、溢出字节数、`state.posix.dumps(1)`（stdout 轨迹）与 `state.posix.dumps(0)`（触发输入），随后写回正确 rbp 与返回地址。
4. 循环直到 active 为空，汇总所有报告的 stdin 即各漏洞的 PoC 输入。
5. 与默认脚本对比验证：默认 unconstrained 搜索只报第一个溢出，改进脚本报出全部。

## PoC

核心实现（简化自原文完整代码）：

```python
import angr

def check_symbolic_bits(state, val):
    bits = 0
    for idx in range(state.arch.bits):
        if val[idx].symbolic:
            bits += 1
    return bits

def check_head(state):
    insns = state.project.factory.block(state.addr).capstone.insns
    if len(insns) >= 2:
        ins0, ins1 = insns[0].insn, insns[1].insn
        if (ins0.mnemonic == "push" and ins0.reg_name(ins0.operands[0].reg) == "rbp"
                and ins1.mnemonic == "mov" and ins1.reg_name(ins1.operands[0].reg) == "rbp"
                and ins1.reg_name(ins1.operands[1].reg) == "rsp"):
            state.globals['rbp_list'][hex(state.callstack.ret_addr)] = state.regs.rbp

def check_end(state):
    if state.addr == 0:
        return
    insns = state.project.factory.block(state.addr).capstone.insns
    mnemonics = [i.insn.mnemonic for i in insns]
    if mnemonics.count("leave") >= 1 and mnemonics.count("ret") >= 1:
        rbp, byte_s = state.regs.rbp, state.arch.bytes
        stack_rbp = state.memory.load(rbp, endness=angr.archinfo.Endness.LE)
        stack_ret = state.memory.load(rbp + byte_s, endness=angr.archinfo.Endness.LE)
        pre_target = state.callstack.ret_addr
        pre_rbp = state.globals['rbp_list'][hex(pre_target)]
        if stack_ret.symbolic:                       # 返回地址被覆盖 -> PC overflow
            print("pc overflow bytes:", check_symbolic_bits(state, stack_ret) // byte_s)
            state.memory.store(rbp, pre_rbp, endness=angr.archinfo.Endness.LE)
            state.memory.store(rbp + byte_s, state.solver.BVV(pre_target, 64),
                               endness=angr.archinfo.Endness.LE)
            return
        if stack_rbp.symbolic:                       # 仅 rbp 被覆盖 -> BP overflow
            print("bp overflow bytes:", check_symbolic_bits(state, stack_rbp) // byte_s)
            state.memory.store(rbp, pre_rbp, endness=angr.archinfo.Endness.LE)

p = angr.Project("stack1", auto_load_libs=False)
state = p.factory.entry_state()
state.globals['rbp_list'] = {}
simgr = p.factory.simulation_manager(state, save_unconstrained=True)
while simgr.active:
    for act in simgr.active:
        check_head(act)
        check_end(act)
    simgr.step()
```

示例程序含两处溢出（`over()` 与 `strstr(name,"admin")` 后的 `func()`）；原文实测改进脚本报出两处 `find a pc overflow`（均 `over for 0x8 bytes`，第二处 stdout 已包含 `input admin password:`），默认脚本只报第一处。

## 变体与关联

- [[code-analysis-vuln-discovery-angr-alloc-free-hook-double-free-uaf-detection]]：同作者系列下篇（angr 挖堆漏洞：hook malloc/free + action history 判 double free/UAF），思路一致——把漏洞检测翻译成路径上的轨迹/状态模式；本卡为上篇栈溢出。
- 官方 AEG / zeratool 思路（unconstrained 状态 + shellcode 约束求解生成 exp）是默认对照；本卡把“检测”与“路径终止”解耦。
- 变体：可按字节数区分部分溢出（只覆盖 rbp 若干字节）；把栈恢复替换为符号化约束求解亦可；canary 场景需额外 hook 或泄漏。
- 边界：编译优化/省略帧指针、函数内联、非标准栈帧、canary、路径爆炸时失效；只适用小型程序。

## 检测与防御

- 防守方检测：ASan、`-fstack-protector`（canary）、FORTIFY 在测试期捕获栈溢出；对提交的触发输入用 ASan 复跑确认。
- 防御设计：安全编译选项（`-fstack-protector-strong`、CET shadow stack）、内存安全语言；对危险 API（`read` 到固定小缓冲区）做代码审计与静态检查。
- 检测自动挖洞行为：符号执行消耗大量 CPU/内存，可作为异常进程特征；CI 中对小型 harness 主动跑符号执行/模糊测试以提前发现同类缺陷。
- 使用边界：该手法仅适用于可完整符号执行的小程序，不能据此对大型软件下“未发现即安全”的结论。
