---
id: binary-pwn-browser-v8-code-dependency-disabled-stable-map-checkmaps-omitted-type-confusion
title: V8 禁用 CodeDependency（DependentCode::InstallDependency 置空）：stable map 的 CheckMaps 节点被省略，数组转 dictionary 后 JIT 仍按旧 map 访问产生 type confusion/OOB；无 wasm 时用 KERNELBASE BasepCurrentTopLevelFilter+8 栈指针 ROP
type: scenario
domain: binary
path: binary/pwn/browser
technique: v8-code-dependency-disabled-stable-map-type-confusion
tags:
- v8
- turbofan
- browser-pwn
- type-confusion
- checkmaps
- stable-map
- code-dependency
- deopt
- oob
- rop
- windows
- kernelbase
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1295
  verified_at: '2026-12-15T07:13:16+08:00'
  notes: '已对照原文全文与 8 张图核对：InstallDependency #if 0 patch、d8 CreateRealm global template 去除 patch、BuildCheckMaps stable 分支代码、PoC（arr.x=1 致 stable map、10 万次热循环、arr[0x100000]=5.5 转 dictionary、foo(1000) 输出 -1.1885946300594787e+148）与原文一致；图 07 非 stable map 有 39:CheckMaps、图 08 stable map 无 CheckMaps 直接 LoadField[+16] 与卡片描述一致；无 wasm 的 KERNELBASE BasepCurrentTopLevelFilter+8 栈指针 ROP 步骤与原文 5 步一致。原文 PoC 仅到 OOB 读、完整任意读写/ROP 未给 exp，卡片已如实标注。dedup 仅自身 duplicate，related 候选（Uint32LessThan+1、LoadElimination KillMaps 等）patch 与根因不同，dedup_review 成立；dup-scan.json 不涉及本卡。卡片无比赛名/题名，无 sources 字段，domain=binary 与 path 首段一致；原文另一节的 Uint32LessThan 场景与既有 verified 卡重复，skipped 理由成立。'
url: /docs/binary/pwn/browser/binary-pwn-browser-v8-code-dependency-disabled-stable-map-checkmaps-omitted-type-confusion/
draft: false
kb_aliases:
- V8 CodeDependency 禁用
- InstallDependency
- stable map type confusion
- BuildCheckMaps stable map 省略 CheckMaps
- DependOnStableMap 失效
- V8 全局数组 dictionary map OOB
- KERNELBASE BasepCurrentTopLevelFilter 栈指针
---

## 一句话结论

V8 题目 patch 把 `DependentCode::InstallDependency` 用 `#if 0` 置空，使优化代码的编译依赖不再注册：当元素访问的 receiver 是常量（HeapConstant）且其 map 是 stable 时，`BuildCheckMaps` 只调用 `dependencies()->DependOnStableMap(receiver_map)` 就 return、不插入 CheckMaps 节点；依赖注册被禁用后，之后把该数组改成 dictionary map 不会触发 deopt，已优化的 `arr[idx]` 仍按旧 double 数组 map 访问 → type confusion/越界读写 → 任意地址读写原语。题目另删 d8 Realm 的 global template（作者判断是禁用 wasm 利用路线），于是给出无 wasm 的 Windows ROP 路线：从堆泄漏二进制指针 → IAT 读 kernel32 → kernel32 IAT 读 kernelbase → `KERNELBASE!BasepCurrentTopLevelFilter+8` 处取栈指针 → ROP。

## 原理

- **BuildCheckMaps 的 stable map 快捷分支**：`JSNativeContextSpecialization::ReduceElementAccess` 中调用 `PropertyAccessBuilder::BuildCheckMaps(receiver, &effect, control, receiver_maps)`。若 receiver 是已知常量（`HeapObjectMatcher m(receiver); m.HasValue()`）且其 map `is_stable()`、与 `receiver_maps` 匹配，则只 `dependencies()->DependOnStableMap(receiver_map); return;` —— 不生成 `CheckMaps` 节点，省一次运行时 map 检查；否则才 `NewNode(simplified()->CheckMaps(flags, maps), receiver, *effect, control)`。
- **安全前提**：stable map 一旦变为不稳定/被弃用，V8 要通过 code dependencies（`DependentCode` 链表，由 `InstallDependency` 注册）把依赖它的优化代码 deopt 掉，否则省掉的 CheckMaps 就成了漏洞。
- **漏洞 patch**：`DependentCode::InstallDependency(...)` 整个函数体被 `#if 0 ... #endif` 包掉（空实现）→ `DependOnStableMap` 的注册变成空操作 → 依赖从未登记 → map 之后无论如何变化都不会让优化代码 deopt。
- **第二处 patch**：`d8.cc` 的 `Shell::CreateRealm` 把 `Local<ObjectTemplate> global_template = CreateGlobalTemplate(isolate); ... Context::New(isolate, nullptr, global_template, global_object)` 改成 `Context::New(isolate, nullptr, ObjectTemplate::New(isolate), v8::MaybeLocal<Value>())`（"strip global in realms"）——新建 realm 不再有 d8 注入的全局对象；原文作者判断这是禁用了 wasm 等利用路线。
- **为什么触发**：`arr` 是全局数组，被 JSON 化/常量化为 HeapConstant；`arr.x = 1` 让它的 map 成为 stable；热循环 JIT 后 `arr[idx]` 的元素访问走 stable 分支省略 CheckMaps。随后 `arr[0x100000] = 5.5` 把数组转为 dictionary elements（map 变化），因依赖被禁用而不 deopt；`foo(1000)` 仍以旧的 PACKED_DOUBLE 布局访问数组 → 越界读。
- **无 wasm 的 ROP 路线**（原文引用 stephen 的方法）：(1) 从堆里泄漏一个二进制指针；(2) 从二进制 IAT 读 kernel32 指针；(3) 从 kernel32 的 IAT 读 kernelbase 指针；(4) `KERNELBASE!BasepCurrentTopLevelFilter+8` 的某个 struct 里存着栈指针；(5) 据任意地址读写写 ROP 链。

## 触发条件

- V8 打了 `InstallDependency` 置空（禁用 code dependency）的 patch；且 d8/浏览器的 Realm 无 global template（禁 wasm 路线）。
- 目标代码对 `HeapConstant` receiver（如全局数组）做元素访问，且其 map 是 stable。
- 执行足够热的循环使 Turbofan 优化该函数（原文 100000 次）。
- 能把该对象转成 dictionary elements（超大下标赋值）或改变其 map，且不存在依赖 deopt。
- 具备 d8 或等效环境；利用偏移依赖具体 V8 版本。

## 利用步骤

1. 对比 patch 确认 `DependentCode::InstallDependency` 被 `#if 0`（依赖不注册）与 d8 `CreateRealm` 的 global template 被去掉。
2. 构造 PoC：全局 `arr = [1.1, 2.2, 3.3, 4.4]; arr.x = 1;` 使 map 变 stable；`function foo(idx){ return arr[idx]; }` 循环热 100000 次优化。
3. `arr[0x100000] = 5.5;` 把 arr 变为 dictionary elements map；因依赖不存在，优化代码不 deopt。
4. `console.log(foo(1000));` → 越界读，得到 `-1.1885946300594787e+148`（double 解释的越界值），确认 type confusion。
5. 以该 OOB 原语构造任意地址读写（原文称参考 V8 bug-906043 的利用思路；常规做法为 addrof/fakeobj + ArrayBuffer backing_store 任意读写）。
6. 无 wasm 的 ROP：leak binary pointer from heap → kernel32（读二进制 IAT）→ kernelbase（读 kernel32 IAT）→ `KERNELBASE!BasepCurrentTopLevelFilter+8` 取栈指针 → 写 ROP 链。

## PoC

```js
arr = [1.1, 2.2, 3.3, 4.4];
arr.x = 1;                                  // make the map stable
function foo(idx) {
    return arr[idx];
}
for (i = 0; i < 100000; i++) { foo(1); }    // optimize foo
arr[0x100000] = 5.5;                        // change arr to dictionary map (no deopt: CodeDependency disabled)
console.log(foo(1000));                     // -> -1.1885946300594787e+148  (OOB read)
```

说明：原文 PoC 只演示到 OOB 读；构建任意地址读写与 ROP 的细节原文交给作者博客的 bug-906043 利用，未在本卡展开。原文未给出最终完整 exp 代码。

## 变体与关联

- 关联（CheckBounds/类型假设失效类 V8 卡）：`binary-pwn-browser-v8-turbofan-uint32lessthan-plus1-checkbounds-off-by-one`、`binary-pwn-browser-v8-reduceint32add-2plus2eq5-typer-hardening-oob`、`binary-pwn-browser-v8-math-expm1-minuszero-type-checkbounds-oob`、`binary-pwn-browser-v8-escape-analysis-mergefields-phi-type-checkbounds-oob`、`binary-pwn-browser-v8-cve-2020-6418-jscall-pop-side-effect-type-confusion-wasm-rce`。
- 变体：任何依赖 code dependency 才能保证安全的优化（stable map 省 CheckMaps、依赖 map/原型链的字段折叠）在 `InstallDependency` 被禁用后都会退化成 type confusion 面；`arr.x = 1` 只是让 map 变 stable 的一种方式。
- 无 wasm ROP 链：`kernel32`/`kernelbase` IAT 解析 + `BasepCurrentTopLevelFilter+8` 栈指针定位，通用 Windows V8 利用技巧（wasm 被禁时的替代）。

## 检测与防御

- 修复：保证 `InstallDependency` 依赖注册逻辑存在；stable map 的优化代码必须在 map 失稳时通过 DependentCode 链表 deopt，不能省略 CheckMaps 而无兜底。
- 检测：异常超大下标赋值导致数组转 dictionary；JIT 热循环；越界读取出的非预期 double；对 `BasepCurrentTopLevelFilter` 等符号的读取与 ROP 栈行为。
- 加固：V8 sandbox/指针压缩、wasm W^X、CFI；及时升级引擎；分析时通过 `--trace-turbo`/`--trace-deopt` 对比 stable map 场景有无 CheckMaps 节点。
