---
id: binary-pwn-browser-v8-escape-analysis-mergefields-phi-type-checkbounds-oob
title: V8 TurboFan 逃逸分析 MergeFields 合并新输入不更新 Phi 类型：CheckBounds 按陈旧 Range(0,1) 被删除致 double 数组越界读写
type: scenario
domain: binary
path: binary/pwn/browser
technique: v8-escape-analysis-mergefields-stale-phi-type-checkbounds-elimination
tags:
- v8
- browser
- turbofan
- escape-analysis
- phi-type
- checkbounds
- oob
- jit
- pwn
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-14'
affected_versions: Chrome 61.0.3158.0 (canary，崩溃报告版本)
verification:
  verified_by: V1200
  verified_at: '2026-12-14T00:30:01+08:00'
  notes: 已对照原文与7张图片核对：MergeFields合并新输入不更新Phi类型致CheckBounds按Range(0,1)删除，触发条件与PoC一致；未在本机复跑PoC，根因表述为原作者分析
url: /docs/binary/pwn/browser/binary-pwn-browser-v8-escape-analysis-mergefields-phi-type-checkbounds-oob/
draft: false
kb_aliases:
- MergeFields Phi 类型不更新
- escape-analysis-phi-type
- 逃逸分析 Phi 类型混淆
- CheckBounds 被消除
- 循环内对象字段作数组下标越界
---

## 一句话结论

V8 TurboFan 逃逸分析的 `VirtualObject::MergeFields` 在首次创建字段 Phi 时按当时缓存的输入类型求并集（常量 0/1 → `Range(0,1)`），之后合并新输入时只替换 Phi 的 value input、不重新计算 Phi 类型；下游简化降低阶段信任这个陈旧类型，把 `l[o.a]` 的 `CheckBounds` 判定为冗余删除，而运行时 `o.a` 可以是攻击者传入的任意数（如 101），于是对 `PACKED_DOUBLE_ELEMENTS` 数组产生越界读写。

## 原理

- **逃逸分析在做什么**：TurboFan 用逃逸分析（escape analysis）判断对象是否逃出函数；未逃逸对象的字段被虚拟化（`VirtualObject`），在分支/循环的合并点用 Phi 节点合并同一字段在各路径上的取值，从而做标量替换、消除堆分配。
- **Phi 类型的计算方式**：`VirtualObject::MergeFields` 首次为某字段创建 Phi 时，遍历当前 `MergeCache` 中的输入节点，取各输入类型的并集作为 Phi 的类型并 `SetType`。例如 `o = {a:0}` 且分支中 `o.a = 1` 时，输入是常量 0 与 1，Phi 类型被定为 `Range(0,1)`。
- **缺陷**：当 Phi 已存在（`IsCreatedPhi`）后再合并新的路径/迭代输入时，代码只对变化项调用 `NodeProperties::ReplaceValueInput` 替换 Phi 的 value input，**没有把新输入的类型并入 Phi 的类型**。替换进来的输入可以是任意 Number（如攻击者参数 `x`），Phi 类型却仍是创建时的 `Range(0,1)`。
- **类型为何造成越界**：`res = l[o.a]` 生成 `CheckBounds(phi, length)`。简化降低阶段按 Phi 类型 `Range(0,1)` 推断下标必落在 `[0, 数组长度)` 内，判定边界检查恒真而删除；实际生成的 `LoadElement` 不再做运行时边界检查。运行到合并路径时 `o.a` 的真实值是 `x`（如 101），越界下标被直接用于读取 elements。
- **崩溃报告的另一种表现**：同一「Phi 类型与实际输入不一致」在别的形状下会触发 `RepresentationChangerError: Phi of kRepFloat64 (Number) cannot be changed to kRepWord32` 的编译期 Fatal error——Phi 类型说它是小整数（可 Word32），却有 Float64 输入。这说明缺陷同时能造成编译崩溃（DoS）和静默误编译（可被利用的 OOB），本卡关注后者。
- **为何该版本利用需要 `--turbo-experimental`**：`l[o.a]` 会触发 `CheckMaps`，而 `EscapeAnalysis::ProcessCheckMaps` 默认会 `SetEscaped` 破坏逃逸状态；`--turbo-experimental` 分支里的提前 `return` 跳过了这次 `SetEscaped`。这是该版本上让 PoC 形状存活下来的便利条件，不是漏洞成立的必要条件——不使用数组索引的官方回归测试无需该标志。
- **修复**：官方修复（V8 提交 `2f2f9be7727eac23248fd91a776959d51de6b7c6`）补上了合并时对 Phi 类型的更新，并附带 `escape-analysis-phi-type-1.js`、`escape-analysis-phi-type-2.js` 两个回归测试，其中 phi-type-1 正是本卡的越界读形状。

## 触发条件

- 目标 V8 带该缺陷（崩溃报告为 Chrome 61.0.3158.0 canary；修复前版本均受影响，原文未给出完整受影响区间）。
- 函数被 TurboFan 优化，逃逸分析生效（该版本默认发生；调试可用 `--turbo-escape` 强制）。
- 存在循环/分支合并，且「未逃逸对象的字段先被赋常量、之后又被赋攻击者可控值」，该字段被用作数组下标；循环剥离（loop peeling）会改变合并结构，测试需 `--no-turbo-loop-peeling`，真实利用可用无害的 `if` 扰动循环使优化器不剥离。
- 被越界访问的数组应为 `PACKED_DOUBLE_ELEMENTS`：用 SMI 数组做越界读会把堆对象指针当 Smi 读，debug 版触发 `Debug check failed: !IsSmi() == HasHeapObjectTag` 崩溃，double 数组则直接按 8 字节原样读写。

## 利用步骤

1. 构造循环：`o = {a:0}`，循环体内按 `x` 的奇偶给 `o.a` 赋 1，随后 `res = l[o.a]`、`o.a = x`；`l` 为 double 数组。
2. 用少量不同 `x` 调用预热并强制优化（`%OptimizeFunctionOnNextCall(f)`，或默认环境下循环调用上万次）。
3. 优化后 Phi 类型停留在 `Range(0,1)`，`CheckBounds` 被删除；传入 `x=101` 等越界值调用，`l[o.a]` 越界读写 elements 相邻内存。
4. 越界写时把目标值编码成 double（例如把 SMI 65535 编码为 `1.39064994160909e-309`）直接写入，即可改写相邻对象的字段；越界读则得到相邻内存的原始 64 位内容，作为后续 addrof/任意读写的起点。
5. 与稳定 OOB、ArrayBuffer 任意读写、RWX JIT 页 shellcode 的完整提权链衔接见关联卡。

## PoC

最小越界读（官方回归测试 phi-type-1 的改造版，把断言换成打印；在修复前 V8 6.2 上运行）：

```javascript
function f(x) {
    var o = {a : 0};
    var l = [1.1, 2.2, 3.3, 4.4];
    var res;
    for (var i = 0; i < 3; ++i) {
        if (x % 2 == 0) { o.a = 1; b = false; }
        res = l[o.a];
        o.a = x;
    }
    return res;
}
f(0);
f(1);
%OptimizeFunctionOnNextCall(f);
print(f(101));   // 优化后 CheckBounds 已删除，返回数组外的 double
```

```bash
./d8 bug.js --allow-natives-syntax --turbo-escape --turbo-experimental --no-turbo-loop-peeling
# 输出形如 -1.1885946300594787e+148，证明越界读成功
```

说明：`%OptimizeFunctionOnNextCall` 与相关命令行标志仅用于本地复现；真实浏览器中可用预热循环替代。

## 变体与关联

- **变体**：字段不必是对象自身属性，任何被虚拟化的容器字段（含数组元素）参与合并都可形成同类 Phi；合并点可来自循环回边、分支汇合或内联后的多路径。
- **变体**：不触发 `CheckMaps` 的形状（如仅返回 `o.a + 1`）不需要 `--turbo-experimental`，会表现为编译期 representation 冲突崩溃（回归测试 phi-type-2）；把该形状改造成静默误编译即得到本卡利用。
- **关联**：[[binary-pwn-browser-v8-escape-analysis-virtual-object-map-cache-type-confusion]]（同为逃逸分析状态失效，但那条链是陈旧 map 缓存使 `CheckMaps` 被误删，本卡是陈旧 Phi 类型使 `CheckBounds` 被删）、[[binary-pwn-browser-v8-load-elimination-transition-elements-killmaps-type-confusion]]（优化阶段状态失效导致 CheckMaps 删除的另一种成因）、[[binary-pwn-browser-v8-oob-double-array-arraybuffer-backingstore-jit-rwx-shellcode]]（本卡 OOB 原语接完整提权链）。
- **边界**：修复后（Phi 类型随合并更新）该形状不再产生 OOB；偏移与可用的合并形状依赖具体 V8 版本与优化管线行为。

## 检测与防御

- **修复**：升级 V8/Chrome 到含 `2f2f9be7727eac23248fd91a776959d51de6b7c6` 之后的版本；该提交同时提供了 escape-analysis-phi-type 回归测试。
- **代码审计**：审查优化器中「缓存/状态在后续合并时是否被完整更新」的逻辑——Phi 类型、representation、map 缓存等任何在创建时计算一次、后续只替换输入不重算类型的代码，都可能让边界检查与类型检查基于陈旧信息被删除。
- **调试与验证**：用 `--trace-turbo`/Turbolizer 对比优化前后 `CheckBounds`、`LoadElement` 的 representation 与类型标注；用 `--trace-deopt` 确认脆弱函数未被提前去优化。
- **生产环境**：JIT 类型混淆在进程内无通用检测手段，主要依赖及时补丁、指针压缩/沙箱等缓解；对 d8/Node 等暴露 `--allow-natives-syntax` 的调试接口应禁用。
