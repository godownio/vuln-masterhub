---
id: binary-pwn-browser-webkit-jsc-newtypedarray-clobberize-type-confusion
title: WebKit JSC DFG JIT NewTypedArray intrinsic 副作用建模不一致：DFGAbstractInterpreterInlines 对 UntypedUse 调 clobberWorld，DFGClobberize 却只计 read/write(HeapObjectCount)，可致数组类型混淆（指针当浮点读、浮点当指针写）；修复 commit 36dd2d2b 在 DFGClobberize.h 按 child1().useKind() 补 Int32Use/UntypedUse 分支
type: scenario
domain: binary
path: binary/pwn/browser
technique: webkit-jsc-dfg-newtypedarray-clobberize-mismatch-type-confusion
tags:
- browser
- webkit
- jsc
- javascriptcore
- jit
- dfg
- type-confusion
- clobberize
- intrinsic
- newtypedarray
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1399
  verified_at: '2026-12-20T01:09:14+08:00'
  notes: 已对照原文与图01-05核对：图01 handleTypedArrayConstructor 注释（blah 四种可能、UntypedUse 为不透明调用可能 clobber world）、图02 DFGAbstractInterpreterInlines 的 NewTypedArray 分支（Int32Use break/UntypedUse clobberWorld/default RELEASE_ASSERT、forNode set typedArrayStructureConcurrently）、图03 DFGClobberize 仅 read/write(HeapObjectCount)、图04 ArithAbs 对照、图05 修复 commit 36dd2d2b 按 child1().useKind() 补 Int32Use/UntypedUse/default DFG_CRASH 均与卡片一致；原文未给完整触发 PoC/利用代码、未附 CVE 编号（卡片已如实标注）；未复现。
url: /docs/binary/pwn/browser/binary-pwn-browser-webkit-jsc-newtypedarray-clobberize-type-confusion/
draft: false
kb_aliases:
- JSC NewTypedArray clobberize
- DFGClobberize NewTypedArray
- DFG 抽象解释器 clobberWorld 不一致
- JavaScriptCore 类型混淆
- NewTypedArray UntypedUse
- handleTypedArrayConstructor
- DFG 副作用建模不一致
---

## 一句话结论

WebKit JavaScriptCore 的 DFG JIT 对 `NewTypedArray` intrinsic 的副作用建模前后不一致：`DFGAbstractInterpreterInlines.h` 在参数 useKind 为 `UntypedUse` 时调用 `clobberWorld(...)`（并记录结果为 TypedArray 结构），但 `DFGClobberize.h` 的 `NewTypedArray` 分支不看 useKind，只 `read(HeapObjectCount); write(HeapObjectCount);`，没有把“可能访问对象属性的副作用”建模出来。JIT 因此可在 `new FooArray(blah)`（blah 为非 buffer 对象）两侧保留/消除假设，混淆数组类型——把指针值当浮点数读、或把浮点数当指针值写；配合精心构造的假对象破坏 JIT 假设可导致代码执行。修复 commit `36dd2d2b40c5640412f39efcb6fd081a56016a5d` 在 `DFGClobberize.h` 给 NewTypedArray 按 `node->child1().useKind()` 补上 `Int32Use`（read/write HeapObjectCount）与 `UntypedUse`（read(World); write(Heap)）分支。

## 原理

- **Intrinsic 的两处建模**：JavaScriptCore JIT 为常见操作提供优化 intrinsic（`new Uint32Array` → `NewTypedArray`、`Math.abs(x)` → `ArithAbs` 等），其行为分别在 `DFGAbstractInterpreterInlines.h`（抽象解释器/类型推断）与 `DFGClobberize.h`（读写集/副作用建模）声明；两处必须一致，否则优化器会基于错误假设重排或删除代码。
- **副作用表示**：在抽象解释器中会改变全局状态的操作调 `clobberWorld(...)`；在 clobberize 中对应 `read(World)` 与 `write(Heap)`。参照 `ArithAbs`：参数是 `Int32Use`/`DoubleRepUse` 时 `def(PureValue(node))`（纯），否则 `read(World); write(Heap);`。
- **`new FooArray(blah)` 的多态性**（DFG 字节码解析器 `handleTypedArrayConstructor` 处的注释）：`blah` 可以是整数（按长度分配，期望的优化路径）、ArrayBuffer（建 view）、非 buffer 对象（按其 length/索引复制成 array-like）、其他（应抛异常）。Fixup 前 intrinsic 按“可能做上述任何事”处理；若 child1 预测为 Int32 就锁定为普通 typed array 分配，否则 NewTypedArray 变成“完全不透明的函数调用，可能 clobber world——因为它会访问可能为对象的属性”。
- **抽象解释器的建模**：`DFGAbstractInterpreterInlines.h` 的 `case NewTypedArray` 按 `node->child1().useKind()` 分支：`Int32Use` 直接 break；`UntypedUse` 调 `clobberWorld(node->origin.semantic, clobberLimit)`；default `RELEASE_ASSERT_NOT_REACHED()`；然后 `forNode(node).set(..., globalObjectFor(...)->typedArrayStructureConcurrently(node->typedArrayType()))`，把结果标为 TypedArray 结构。
- **Clobberize 的缺口**：`DFGClobberize.h` 里 `case NewArrayWithSize: case NewTypedArray: read(HeapObjectCount); write(HeapObjectCount); return;`——完全没对 `UntypedUse` 建模 `read(World)/write(Heap)`。两处对同一操作“会不会访问任意对象属性/产生副作用”的建模不一致：抽象解释器知道 UntypedUse 会 clobberWorld，优化器的副作用模型却认为它只动 HeapObjectCount。
- **后果**：JIT 可以在这个操作两侧错误地维持/删除假设，混淆数组的类型，从而把指针指向的值按浮点数读出、或写入可被解释为指针值的浮点数；若再用精心设计的假对象破坏 JIT 引擎设定的假设，这类混淆可导致代码执行。
- **修复**：commit `36dd2d2b40c5640412f39efcb6fd081a56016a5d` 在 `DFGClobberize.h` 把 NewTypedArray 改为按 `node->child1().useKind()` 的 switch：`Int32Use` → `read(HeapObjectCount); write(HeapObjectCount); return;`；`UntypedUse` → `read(World); write(Heap); return;`；default → `DFG_CRASH(graph, node, "Bad use kind")`。

## 触发条件

- 目标为包含该不一致的 WebKit JavaScriptCore（DFG JIT）版本（修复前）；攻击者能提供触发 DFG 优化的 JS。
- 能构造 `new <TypedArray 构造器>(<对象表达式>)` 使 `NewTypedArray` 走 `UntypedUse` 路径（注释指出该路径会访问对象属性，从而可能产生副作用）。
- 能在该副作用中改变后续 JIT 假设依赖的数组类型/对象状态，并配合伪造对象把类型混淆升级为读写原语。
- 原文只给出源码差异与混淆原语描述，未给出完整触发 PoC/利用代码（未附 CVE 编号；该 bug 后由他人独立提交，属撞洞）。

## 利用步骤

原文未给利用代码，以下是按源码差异整理的分析/复现路径：

1. 在 DFG 字节码解析器定位 `handleTypedArrayConstructor` 关于 `NewTypedArray` 的注释：只有 child1 预测 Int32 才锁定为普通 typed array 分配；否则是不透明调用、可能 clobber world（访问对象属性）。
2. 对照两处建模：`DFGAbstractInterpreterInlines.h` 的 `case NewTypedArray`（UntypedUse → `clobberWorld`）与 `DFGClobberize.h` 的 `case NewTypedArray`（只有 `read(HeapObjectCount); write(HeapObjectCount);`）。后者缺 `read(World)/write(Heap)`——与正确建模的 `ArithAbs`（非 Int32Use/DoubleRepUse → read(World); write(Heap)）对比即可看出。
3. 触发路径：让 DFG 优化代码里的 `new TypedArray(obj)` 参数不是整数常量而是对象（UntypedUse），该调用会访问对象属性（array-like 复制）产生可观测副作用；由于 clobberize 没把它当 world clobber，优化器可能在调用两侧做错误假设 → 数组类型混淆。
4. 升级：用混淆把指针按 double 读出（addrof）或把 double 当指针写（fakeobj），再构造假对象破坏 JIT 假设 → 代码执行。
5. 核对修复：commit `36dd2d2b` 补上 useKind switch 后，UntypedUse 被建模为 read(World)/write(Heap)，该路径不再可被当作无副作用。

## PoC

原文未提供可运行 PoC；以下为原文给出的源码差异（修复前后对比）：

```cpp
// 修复前 DFGClobberize.h：NewTypedArray 不看 useKind，只动 HeapObjectCount
case NewArrayWithSize:
case NewTypedArray:
    read(HeapObjectCount);
    write(HeapObjectCount);
    return;

// 修复后（commit 36dd2d2b40c5640412f39efcb6fd081a56016a5d）：按 child1().useKind() 分支
case NewTypedArray:
    switch (node->child1().useKind()) {
    case Int32Use:
        read(HeapObjectCount);
        write(HeapObjectCount);
        return;
    case UntypedUse:
        read(World);
        write(Heap);
        return;
    default:
        DFG_CRASH(graph, node, "Bad use kind");
    }
    break;

// 对照：DFGAbstractInterpreterInlines.h 的 NewTypedArray（UntypedUse → clobberWorld）
case NewTypedArray:
    switch (node->child1().useKind()) {
    case Int32Use:
        break;
    case UntypedUse:
        clobberWorld(node->origin.semantic, clobberLimit);
        break;
    default:
        RELEASE_ASSERT_NOT_REACHED();
        break;
    }
    forNode(node).set(m_graph,
        m_graph.globalObjectFor(node->origin.semantic)
            ->typedArrayStructureConcurrently(node->typedArrayType()));
    break;

// 对照：正确建模的 ArithAbs（Math.abs）：参数非 Int32Use/DoubleRepUse 时 read(World)/write(Heap)
case ArithAbs:
    if (node->child1().useKind() == Int32Use || node->child1().useKind() == DoubleRepUse)
        def(PureValue(node));
    else {
        read(World);
        write(Heap);
    }
    return;
```

## 变体与关联

- JSC 同族“内建/副作用漏建模 → JIT 类型混淆”：[[binary-pwn-browser-webkit-jsc-regexp-lastindex-side-effect-addrof]]（RegExpMatchFast 漏 clobberWorld 得 addrof）、[[binary-pwn-browser-webkit-cve-2020-9802-arithnegate-cse-oob-jit-shellcode]]、[[binary-pwn-browser-webkit-cve-2018-4441-shiftcount-arraystorage-oob-wasm-shellcode]]、[[binary-pwn-browser-jsc-boxdouble-purifynan-fakeobj-jit-rwx]]。
- 其它引擎同类“副作用/依赖注解错误”：[[binary-pwn-browser-v8-cve-2018-17463-object-create-side-effect-checkmaps-type-confusion]]、[[binary-pwn-browser-v8-cve-2020-6418-jscall-pop-side-effect-type-confusion-wasm-rce]]、[[binary-pwn-browser-v8-load-elimination-transition-elements-killmaps-type-confusion]]。
- 分析方法：clobberize 与抽象解释器对同一 intrinsic 的 useKind 分支必须一一对应；ArithAbs 是正确建模的参照；缺 `read(World)/write(Heap)` 的 UntypedUse/多态分支即嫌疑点。

## 检测与防御

- 检测/审计：审 `DFGClobberize.h` 的每个 case 是否与 `DFGAbstractInterpreterInlines.h` 的 useKind 分支一致（尤其多态参数是否建模 read(World)/write(Heap)）；对可疑版本构建做补丁前后差分。
- 防御：升级到包含该修复的 WebKit/Safari 版本；保持浏览器沙箱与及时更新；不要把不可信 JS 放到未打补丁的 JSC 运行。
