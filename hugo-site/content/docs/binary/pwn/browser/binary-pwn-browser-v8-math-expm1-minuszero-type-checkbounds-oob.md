---
id: binary-pwn-browser-v8-math-expm1-minuszero-type-checkbounds-oob
title: V8 TurboFan Math.expm1(-0) 类型推断错误：NumberExpm1/JSCallTyper 类型不含 -0，Object.is 折叠 false 删除 CheckBounds 致 double 数组 OOB
type: scenario
domain: binary
path: binary/pwn/browser
technique: v8-math-expm1-minuszero-type-confusion-checkbounds-elimination-oob
tags:
- v8
- turbofan
- type-confusion
- minuszero
- object-is
- checkbounds
- oob
- jit
- browser
- pwn
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1257
  verified_at: '2026-12-14T15:50:50+08:00'
  notes: 已对照原文核对：OperationTyper::NumberExpm1/JSCallTyper 类型漏 -0，Object.is 折叠 false 删除 CheckBounds，去优化走内置 Call(PlainNumber|NaN)，逃逸分析使 SameValue 存活到 simplified-lowering 后折叠，PoC 输出 2.2741325538412e-310，与原文 IR 截图一致；原文未标注受影响版本、无 CVE，未设 affected_versions；未执行原文 PoC。
url: /docs/binary/pwn/browser/binary-pwn-browser-v8-math-expm1-minuszero-type-checkbounds-oob/
draft: false
kb_aliases:
- Math.expm1 OOB
- NumberExpm1 类型错误
- Object.is MinusZero 折叠
- CheckBounds 消除
- TurboFan 内置函数优化类型混淆
- expm1-poc
---

# 一句话结论

V8 TurboFan 把 `Math.expm1` 的返回类型推断为 `PlainNumber|NaN`（`PlainNumber` 明确排除 `-0`），但运行时 `Math.expm1(-0)` 返回 `-0`；在 `Object.is(Math.expm1(x), -0)` 中，优化器依据错误类型把 `SameValue` 折叠为 `false`，进而删除数组下标 `b*4` 的 `CheckBounds`；而优化后的内置函数调用在 `x=-0` 时实际返回 `true`（`b=1`），下标 4 越过长度为 4 的 double 数组，形成越界读（同一形状换成赋值即越界写）。

# 原理

- **错误的类型定义**：`OperationTyper::NumberExpm1` 返回 `Type::Union(Type::PlainNumber(), Type::NaN())`，而 `PlainNumber` 表示“除 -0 之外的任意浮点数”；`typer.cc` 的 `JSCallTyper` 中 `kMathExpm1` 也被归入 `PlainNumber|NaN` 一组。两处都漏掉了 `-0`，而 `Math.expm1(-0) === -0`，类型与实际值不一致。
- **两次补丁与两条触发路径**：官方先修 `operation-typer.cc`（把返回值改为 `Type::Number()`，即包含 -0），后修 `typer.cc`（把 `kMathExpm1` 移到包含 `-0` 的那组）。只打第一个补丁时，普通优化路径的 `NumberExpm1` 结点类型正确，但内置函数调用路径（`JSCallTyper`）仍然错误——这是本条链能被触发的空间。
- **如何走到内置函数路径**：`Math.expm1` 先按输入为 `Number` 优化成 `NumberExpm1` 结点；用字符串参数调用会触发去优化（日志 `not a Number or Oddball`），反馈告诉 TurboFan 输入不总是数字，重新编译时改用可接受任意类型的内置函数 `Call` 结点，其类型由 `JSCallTyper` 决定（`PlainNumber|NaN`）。
- **SameValue 折叠**：`OperationTyper::SameValue` 中，若右侧是 `MinusZero` 而左侧不 `Maybe(MinusZero)`，直接返回 `singleton_false()`。左侧类型为 `PlainNumber|NaN` 时该条件成立，`Object.is` 被折叠为 `false`，`b*4` 的下标被推断为 0，`CheckBounds` 判定恒真而被删除。
- **为什么要逃逸分析**：直接在 `typer` 阶段折叠 false 虽能消除边界检查，但会破坏后续利用形状；需要让 `SameValue` 存活到 `simplified-lowering` 再折叠。把 `-0` 放进未逃逸对象的字段 `c.x`：`typer`/`typed-lowering` 阶段看不到常量 `-0`，`SameValue` 保留；`escape-analysis` 阶段把 `c.x` 折叠为 `-0`；`simplified-lowering` 阶段再把 `SameValue` 折叠为 `false` 并删除 `CheckBounds`。
- **运行时越界**：优化代码仍通过内置 `Call` 结点调用 `Math.expm1`，`x=-0` 时返回 `-0`，`Object.is(-0,-0)` 为 `true`，`b=1`，下标为 4；由于 `CheckBounds` 已被删除，`LoadElement` 直接读取 `elements[4]`（数组长度 4，合法下标 0–3），得到相邻内存的原始 8 字节并解释为 double（原文输出 `2.2741325538412e-310`）。
- **本质**：TurboFan 的“类型反馈 + 预测”在遇到未覆盖的边界值（`-0`）时产生类型谎言；下游优化阶段信任该类型做常量折叠与检查消除，运行时值却与类型不符，形成类型混淆型 OOB。

# 触发条件

- 目标 V8 未打全 `operation-typer.cc` 与 `typer.cc` 两处补丁（原文分析的是只打了第一处的版本；具体受影响版本原文未标注）。
- 函数被 TurboFan 优化，且通过类型反馈触发内置函数调用路径（用字符串等非 Number 参数预热使其去优化后重编译）。
- 使用未逃逸对象字段（如 `{x:-0}`）让 `SameValue` 存活到 `simplified-lowering` 阶段，使 `CheckBounds` 在该阶段被删除。
- 被越界访问的数组为 `PACKED_DOUBLE_ELEMENTS`（SMI 数组会把堆指针当 Smi 读，调试版会崩溃；double 数组按 8 字节原样读写）。
- 需要 `--allow-natives-syntax` 以便 `%OptimizeFunctionOnNextCall` 控制优化（非必须，可循环预热）。

# 利用步骤

1. 构造测试函数：`var a=[1.1,2.2,3.3,4.4]; var c={x:-0}; var b=Object.is(Math.expm1(x), c.x); return a[b*4];`。
2. 用 `test("1")` 循环约 10 万次预热：先触发 `NumberExpm1` 优化，再因非数字输入去优化，重编译为内置 `Call`（`PlainNumber|NaN`）。
3. 调用 `test(-0)`：运行时 `Math.expm1(-0)=-0`，`Object.is` 为 true，`b*4=4`；因 `CheckBounds` 已被删除，越界读取 `a[4]` 的相邻 8 字节（原文得到 `2.2741325538412e-310`）。
4. 把返回语句改为 `a[b*4] = value`（原文未演示，同一检查消除形状对写同样成立），即可越界写相邻对象字段；把目标 SMI 编码为 double 写入可改写对象属性。
5. 以 OOB 读写为起点构造 addrof/fakeobj 与任意地址读写，再衔接 ArrayBuffer/WASM RWX 页写 shellcode 的完整提权链（见关联卡）。

# PoC

```javascript
function test(x) {
    var a = [1.1, 2.2, 3.3, 4.4];
    var c = { x: -0 };
    var b = Object.is(Math.expm1(x), c.x);   // 类型被推断为 false，实际 -0 时为 true
    return a[b * 4];                          // CheckBounds 被删除，b=1 时越界读 a[4]
}
for (var i = 0; i < 100000; i++) { test("1"); }  // 触发去优化 -> 内置函数优化
print(test(-0));                                  // 原文输出 2.2741325538412e-310
```

对照：最简单的 `Object.is(Math.expm1(-0), -0)` 在优化前为 `true`、优化后为 `false`，证明类型推断与运行时不一致。

# 变体与关联

- 变体（越界写）：把 `return a[b*4]` 改为 `a[b*4] = 1.1` 等赋值，利用同一次 CheckBounds 消除完成越界写（文章只演示读，写为同形状推演）。
- 关联（另一类 CheckBounds 消除）：逃逸分析 `MergeFields` 合并新输入不更新 Phi 类型导致陈旧 `Range(0,1)`，见 [[binary-pwn-browser-v8-escape-analysis-mergefields-phi-type-checkbounds-oob]]；两者根因不同（本条是 Math 内置函数类型定义漏 `-0`，那条是 Phi 类型未更新）。
- 关联（Typer 常量折叠类）：[[binary-pwn-browser-v8-reduceint32add-2plus2eq5-typer-hardening-oob]]。
- 关联（完整利用链衔接）：[[binary-pwn-browser-v8-oob-length-overwrite-bypass-elements-map-check-addrof-fakeobj]]、[[binary-pwn-browser-v8-cve-2020-6418-jscall-pop-side-effect-type-confusion-wasm-rce]]（addrof/fakeobj、任意读写与 WASM shellcode）。
- 修复：`OperationTyper::NumberExpm1` 返回 `Type::Number()`（包含 `-0`），并把 `kMathExpm1` 从 `PlainNumber|NaN` 组移到含 `-0` 的数学函数组；两处都要打。

# 检测与防御

- 及时更新 V8/Chrome/Electron 等内嵌引擎到包含两处补丁的版本，不能只依赖其中一处修复。
- 启用 V8 的 typer hardening/checkbounds hardening 等防御性编译选项，降低类型推断错误被利用的概率；生产环境慎用可被攻击者控制的 JIT 优化入口。
- 检测：渲染进程出现越界访问导致的崩溃/异常（尤其 `Math.expm1` 与 `Object.is` 组合的异常行为）、JIT 代码页异常执行、进程内存中出现 RWX 页；对浏览器 exploit 链可结合崩溃栈中的 `LoadElement`/`CheckBounds` 缺失特征分析。
