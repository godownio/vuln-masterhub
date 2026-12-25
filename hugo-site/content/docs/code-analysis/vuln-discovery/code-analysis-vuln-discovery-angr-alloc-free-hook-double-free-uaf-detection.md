---
id: code-analysis-vuln-discovery-angr-alloc-free-hook-double-free-uaf-detection
title: angr 符号执行挖堆漏洞：hook malloc/free 记录堆操作 + action history 检测 double free/UAF
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery
technique: angr-alloc-free-hook-action-history-heap-bug-detection
tags:
- vuln-discovery
- symbolic-execution
- angr
- heap
- double-free
- use-after-free
- hook
- automation
- pwn
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1214
  verified_at: '2026-12-14T04:45:39+08:00'
  notes: 已对照原文全文及全部3张图片核对；hook malloc/free + action history 检测 double free/UAF 思路与脚本一致，PoC 为原文核心脚本整理未本机执行
url: /docs/code-analysis/vuln-discovery/code-analysis-vuln-discovery-angr-alloc-free-hook-double-free-uaf-detection/
draft: false
kb_aliases:
- angr 挖堆漏洞
- 符号执行检测 double free
- 符号执行检测 UAF
- malloc/free hook 记录堆操作
- action history 内存读写检测
- AutoFindBug
---

## 一句话结论

对小型菜单式堆程序，用 angr 做符号执行并 hook libc 的 `malloc`/`free`，把每次分配的堆地址记入路径全局变量 `malloc_list`、每次释放的地址记入 `free_list`，再扫描 `state.history.actions` 中 free 之后对已释放地址的 mem 读/写，即可自动判定 double free 与 UAF 读/UAF 写，并打印命中的 stdin 作为触发输入。

## 原理

- **默认 unconstrained 搜索对该类程序无效**：菜单程序的输入会被 `atoi` 等逻辑约束到各分支，符号执行遍历完所有路径也不会产生 unconstrained 状态（原文实测 SimulationManager 只有 active/deadended）。要发现堆漏洞必须换成"记录堆操作语义"的思路。
- **hook malloc 记录分配**：自定义 SimProcedure 继承 `angr.procedures.libc.malloc.malloc`，在 `run` 里调用 `self.state.heap._malloc(sim_size)` 取得模拟堆地址，用 `self.state.solver.eval(sim_size)` 求出大小，以 `{addr: size}` 存入 `state.globals["malloc_list"]`。`state.globals` 是路径敏感存储，各状态互不影响，适合逐路径记录堆历史。
- **hook free 检测 double free**：继承 `angr.procedures.libc.free.free`，把指针 `eval` 成具体地址 `f_ptr`。若当前路径已有 `free_list` 且 `f_ptr` 在其中，说明同一地址被释放两次，即 double free；否则初始化 `free_list`，且仅当 `f_ptr` 出现在 `malloc_list` 中才记录（避免把非 malloc 地址当作堆块）。记录后仍调用 `self.state.heap._free(ptr)` 保持语义。
- **UAF 检测靠 action history**：打开 `TRACK_ACTION_HISTORY` 选项后，`state.history.actions` 记录每个状态的 `mem` 读写 action。首次 free 之前把已有 action 存入 `before_free` 快照；出现 `free_list` 后，只对"新产生"的 action（`action_now - before_free`）判断：若 `act.type == 'mem'` 且 `act.action == 'read'/'write'`，把 `act.addr` 求值/规范化后与 `free_list` 中地址比对，命中即 UAF-R / UAF-W。free 之前不可能有 UAF，用快照过滤可避免误报和重复扫描。
- **配套 angr 选项**：`REVERSE_MEMORY_NAME_MAP`（符号内存命名）、`TRACK_ACTION_HISTORY`（记录 action）、`ZERO_FILL_UNCONSTRAINED_MEMORY`（未约束内存零填充）；`save_unconstrained=True` 并对 SimulationManager 启用 `Spiller()` 防止状态内存撑爆。
- **为什么成立**：glibc 的 malloc/free 在符号执行里被替换为可控 SimProcedure，堆地址由 angr 的模拟堆分配、路径内确定；`state.globals` 与 `history.actions` 共同构成"每条路径的堆操作轨迹"，把 double free/UAF 的定义（同一地址二次释放、释放后再读写）直接翻译成轨迹上的模式匹配。
- **边界**：路径数随分支几何增长，真实软件上很快路径爆炸/内存爆炸（原文分配 4G 内存的虚拟机，仅适合小型 CTF pwn 题或 AEG 思路优化）；重复漏洞很多，原文用函数调用链编辑距离（阈值 3）去重，但代码复杂后相似路径距离也会超过阈值，属治标。

## 触发条件

- 目标是小型二进制（如菜单式堆题），输入空间小、符号执行能在可接受时间（示例约 5 分钟）内遍历主要路径。
- 堆操作通过可 hook 的 libc `malloc`/`free` 符号完成（动态链接或导入符号可被 `hook_symbol` 替换）。
- 程序无复杂反调试/环境依赖，angr 能正常走到 free 之后的读写路径。
- 有足够内存（示例虚拟机分配 4G）容忍中间状态膨胀。

## 利用步骤

1. `angr.Project(filename, auto_load_libs=False)` 加载目标，`hook_symbol('malloc', MallocHook())`、`hook_symbol('free', FreeHook())`。
2. `entry_state(add_options={REVERSE_MEMORY_NAME_MAP, TRACK_ACTION_HISTORY, ZERO_FILL_UNCONSTRAINED_MEMORY})` 建初始状态。
3. `simulation_manager(state, save_unconstrained=True)` 并启用 `Spiller()`。
4. 每轮 `simgr.step()` 前，对每个 active 状态执行 UAF 读/写检查（首次 free 前只维护 `before_free` 快照）。
5. 命中时输出 `state.posix.dumps(1)`（stdout 轨迹）与 `state.posix.dumps(0)`（触发输入），即为可复现的 PoC 输入。
6. 结果去重：提取每条路径的函数调用链计算编辑距离，过滤与已报路径距离小于阈值的重复漏洞。

## PoC

最小核心脚本（原文示例 heap1；未在本机执行）：

```python
import angr
from angr.sim_type import SimTypeTop, SimTypeLength
from angr import sim_options as so

class MallocHook(angr.procedures.libc.malloc.malloc):
    def run(self, sim_size):
        self.argument_types = {0: SimTypeLength(self.state.arch)}
        self.return_type = self.ty_ptr(SimTypeTop(sim_size))
        addr = self.state.heap._malloc(sim_size)          # 模拟堆分配地址
        size = self.state.solver.eval(sim_size)
        self.state.globals.setdefault("malloc_list", {})[addr] = size
        return addr

class FreeHook(angr.procedures.libc.free.free):
    def run(self, ptr):
        f_ptr = self.state.solver.eval(ptr)               # 即将释放的地址
        if "free_list" in self.state.globals:
            if f_ptr in self.state.globals["free_list"]:
                print("double free, input:", self.state.posix.dumps(0))
        else:
            fl = self.state.globals.setdefault("free_list", {})
            ml = self.state.globals.get("malloc_list", {})
            if f_ptr in ml:                               # 只记录确实来自 malloc 的地址
                fl[f_ptr] = ml[f_ptr]
        return self.state.heap._free(ptr)

def check_uaf(state, kind):                               # kind: "read" 或 "write"
    acts = reversed(state.history.actions.hardcopy)
    if "free_list" not in state.globals:                  # 尚未 free，只做快照
        bf = state.globals.setdefault("before_free", [])
        bf += [a for a in acts if a not in bf]
        return
    new_acts = [a for a in acts if a not in state.globals["before_free"]]
    for act in new_acts:
        if act.type == "mem" and act.action == kind:
            addr = state.solver.eval(act.addr)            # 原文用 check_addr(state, act) 规范化
            if any(f == addr for f in state.globals["free_list"]):
                print(f"UAF {kind}, input:", state.posix.dumps(0))

p = angr.Project("./heap1", auto_load_libs=False)
p.hook_symbol("malloc", MallocHook())
p.hook_symbol("free", FreeHook())
extras = {so.REVERSE_MEMORY_NAME_MAP, so.TRACK_ACTION_HISTORY, so.ZERO_FILL_UNCONSTRAINED_MEMORY}
state = p.factory.entry_state(add_options=extras)
simgr = p.factory.simulation_manager(state, save_unconstrained=True)
simgr.use_technique(angr.exploration_techniques.Spiller())

while simgr.active:
    for act in simgr.active:
        check_uaf(act, "read")
        check_uaf(act, "write")
    simgr.step()
```

原文实测输出（约 5 分钟）：同时报出 double free 多条、`[UAF-R]`（free→show 读已释放块）与 `[UAF-W]`（free→edit 写已释放块），并给出对应 stdin 字节串；`check_addr` 为原文未贴出的地址规范化辅助函数，本卡 PoC 用 `solver.eval(act.addr)` 近似替代。

## 变体与关联

- **变体**：hook `calloc`/`realloc` 记录分配同样成立；对间接调用可改为在分配器实现地址插桩；UAF 判定可扩展为"free 后再 free"的时序组合。
- **关联**：同系列的栈溢出符号执行挖掘（上篇）思路一致，只是用栈读写 action 判定；作者完整实现 AutoFindBug（GitHub 23R3F/AutoFindBug）覆盖更多错误类型。
- **与既有 angr 卡的边界**：`ctf/reverse` 下的 angr 卡（约束求解、SimFile 输入、符号寄存器）用于求解输入/逆向，本卡用于"自动发现堆漏洞"这一发现类场景，两者不重叠。
- **局限**：真实软件上路径爆炸严重，原文自评"基本没卵用"，定位是 CTF 简单 pwn 与 AEG 的找洞思路优化；重复结果需按调用链编辑距离去重，复杂程序去重效果有限。

## 检测与防御

- **防守方检测**：CI/测试阶段对小型单元 harness 用 ASan、Valgrind 或 glibc 的 tcache 完整性检查捕获 double free/UAF；对符号执行类自动挖洞，可在构建中保留 sanitizer 版本以提前暴露同类缺陷。
- **防御设计**：内存安全语言/安全分配器（如 hardened_malloc、MTE）从根本上消除 UAF/double free；对 C/C++ 代码将 free 后指针置空、使用带代际的句柄。
- **使用边界**：该手法只适用于可完整符号执行的小程序；不要据此对大型软件做"未发现即安全"的结论。
- **检测自动挖洞行为**：符号执行会消耗大量 CPU/内存，可作为异常进程监控特征；对提交上来的 PoC 输入用 ASan 复跑确认。
