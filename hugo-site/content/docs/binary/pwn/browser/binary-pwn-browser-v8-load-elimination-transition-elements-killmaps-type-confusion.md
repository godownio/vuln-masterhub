---
id: binary-pwn-browser-v8-load-elimination-transition-elements-killmaps-type-confusion
title: V8 LoadElimination 处理 elements kind 转换漏掉 alias KillMaps：CheckMaps 被误删致 double/对象数组类型混淆→OOB 改相邻数组 length→任意读写
type: scenario
domain: binary
path: binary/pwn/browser
technique: v8-load-elimination-transition-elements-missing-killmaps-checkmaps-elimination-type-confusion
tags:
- v8
- browser
- turbofan
- load-elimination
- checkmaps
- type-confusion
- oob
- pointer-compression
- chrome
- ctf
- pwn
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V977
  verified_at: '2026-11-20T22:11:47+08:00'
  notes: 已对照原文核对；补丁删除 ReduceTransitionElementsKind/TransitionAndStoreElement 的 KillMaps、ReduceCheckMaps 误删逻辑、PoC 与 pwndbg 输出（Map HOLEY_ELEMENTS、b[15] 覆盖 o.length=0x2020）均与原文一致；语句到节点类型的对应为合理推断，原文未逐句标注；原文无版本号故未设 affected_versions；与逃逸分析卡为不同根因不同 PoC，非同一条链。
url: /docs/binary/pwn/browser/binary-pwn-browser-v8-load-elimination-transition-elements-killmaps-type-confusion/
draft: false
kb_aliases:
- Chromium Issue 799263
- GooExec
- GooExec
- ReduceTransitionElementsKind
- ReduceTransitionAndStoreElement
- KillMaps 遗漏
- AliasStateInfo
- elements kind transition
- HOLEY_ELEMENTS 类型混淆
- 指针压缩长度减半
- 浮点数组对象数组混淆
---

## 一句话结论

当 V8 的 LoadElimination 在 `TransitionElementsKind`/`TransitionAndStoreElement` 处没有对可能别名同一对象的其它节点执行 `KillMaps`（等于回退了 Issue 799263 的修复）时，对象 elements kind 从 double 数组转成对象数组后，别名节点仍保留旧 map 信息，使 `CheckMaps` 被判定为冗余而删除；优化代码继续按 8 字节 double 布局访问已变成 4 字节压缩指针布局的 FixedArray，用错位索引写就能覆盖相邻数组的 length，得到越界读写并升级为任意读写。

## 原理

- **LoadElimination 的作用**：TurboFan 的冗余加载消除 pass 用 `AbstractState` 按节点记录已知 map 集合。对象发生 elements kind 转换（`TransitionElementsKind`）时，编译器把对象的 map 从 source_map 换成 target_map，并必须先把所有「可能和该对象指向同一内存」的节点的 map 信息清除（`AliasStateInfo` + `KillMaps`），否则这些别名节点会带着过期的 map 假设继续被优化。
- **缺陷**：修复版代码是 `AliasStateInfo alias_info(state, object, source_map); state = state->KillMaps(alias_info, zone()); state = state->SetMaps(object, object_maps, zone());`。题目补丁把 `KillMaps` 两行删除，只保留 `SetMaps`；`ReduceTransitionAndStoreElement` 里的 `state = state->KillMaps(object, zone())` 同样被删。于是别名节点（如函数参数 b 和 a 在运行时实为同一数组）的旧 map 记录残留。
- **为什么会导致 CheckMaps 删除**：`ReduceCheckMaps` 对目标节点调用 `state->LookupMaps(object, &object_maps)`，若拿到的残留 map 集合被 `CheckMapsParametersOf(node->op()).maps()`（`maps.contains(object_maps)`）包含，就执行 `Replace(effect)`，把检查节点整个删掉。检查被删后，优化代码按编译期的 map 假设（PACKED_DOUBLE_ELEMENTS）直接按固定偏移和 8 字节步长访问 elements。
- **类型混淆如何变成越界**：运行时对象实际已被 `b[0]=0` 这类写入触发 transition，elements 由 FixedDoubleArray 变成 FixedArray（PACKED_ELEMENTS/HOLEY_ELEMENTS）。指针压缩下对象指针占 4 字节、double 占 8 字节，同一块 elements 转换后「元素个数减半」；优化代码仍用旧布局的索引乘 8 计算偏移，写入位置落到数组后面的相邻对象上。题目的布局让 `b[15]=4.063e-320`（位模式 0x2020）正好写到紧随其后的 float 数组 o 的 length 字段，把 o 撑成越界读写数组。
- **原语扩展**：用 o 的越界写修改其后方另一个 float 数组的 length，得到大范围 OOB；再按 `data_buf` 的大小特征在越界范围内搜索 `backing_store` 指针，伪造/篡改 ArrayBuffer 或 DataView 的 data pointer，即得到任意地址读写。

## 触发条件

- 目标 V8 构建包含「删除 TransitionElementsKind / TransitionAndStoreElement 分支 KillMaps」的补丁（与 Chromium Issue 799263 的根因一致，题目为复现该 issue 人为回退修复）。
- Chrome 以 `--no-sandbox --js-flags=--noexpose_wasm` 运行（题目设置，关闭沙箱与 wasm）；漏洞本身不依赖这两个开关，只影响后续利用路线。
- 热点函数能被 TurboFan 优化，且同一形参在多次调用中收到不同 elements kind 的数组（如 HOLEY_ELEMENTS 的 `arr_addr_of` 与 `PACKED_DOUBLE_ELEMENTS` 的浮点数组），迫使优化代码生成 TransitionElementsKind/TransitionAndStoreElement 节点。
- 堆布局可控：被混淆的数组 b 的 elements 之后紧跟目标数组 o，使错位写命中 o.length。

## 利用步骤

1. 循环调用 `foo` 约 10000 次，交替传入 `arr_addr_of`（HOLEY_ELEMENTS）和浮点 `tmp_arr`（PACKED_DOUBLE_ELEMENTS），让 TurboFan 编译并在 `a[i]=tmp` 处生成 TransitionElementsKind、在 `b[0]=0` 处生成 TransitionAndStoreElement。
2. 最终调用 `foo(float_arr, float_arr)`，让 a、b 在运行时是同一个浮点数组；循环中该数组 transition 成对象数组，而后续 `b[15]` 的访问仍按浮点数组布局编译。
3. `b[15]=4.063e-320` 以旧步长写入，覆盖紧随其后的数组 o 的 length（调试输出可见 o.length 变成 0x2020），o 变成越界读写数组。
4. 在 o 后方布置一个浮点数组，通过 o 的越界写修改该数组 length；再用其大范围越界读写扫描内存，定位 ArrayBuffer/DataView 的 backing store 指针并篡改，构造 64 位任意读写原语。
5. 拿到任意读写后，按环境选择后续执行路线：重开 wasm 走 RWX，或泄漏 libc/栈走 ROP（见关联卡）。

## PoC

原文 PoC（题目环境 Chrome，需 `--no-sandbox`）：

```javascript
function foo(a, b) {
    let tmp = {};
    b[0] = 0;
    a.length;
    for(let i=0; i<a.length; i++){
        a[i] = tmp;
    }
    let o = [1.1];
    b[15] = 4.063e-320;
    return o;
}
let arr_addr_of = new Array(1);
arr_addr_of[0] = 'a';

for(let i=0; i<10000; i++) {
    eval(`var tmp_arr = [1.1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24];`);
    foo(arr_addr_of, [1.1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24]);
    foo(tmp_arr, [1.1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24]);
}

var float_arr = [1.1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24];
var oob_array = foo(float_arr, float_arr, {});
console.log(oob_array.length);
```

调试观察：对象 b 的 map 已变成 `<Map(HOLEY_ELEMENTS)>`，elements 为 `FixedArray[23]`；`b[15]` 的写入值 0x0000000000002020 落在相邻数组 o 的 length 字段上（原文 pwndbg 内存 dump）。偏移依赖版本与堆布局，需用 `%DebugPrint`/gdb 现场确认。

## 变体与关联

- 同一根因的姊妹分支：`ReduceTransitionAndStoreElement` 缺 `KillMaps` 与 `ReduceTransitionElementsKind` 缺 `AliasStateInfo KillMaps` 都是「elements kind 状态变化未同步给别名节点」，任何在 try-to-double/对象的 transition 节点上遗漏别名失效的优化 pass 都可能复现同类混淆。
- 其他 CheckMaps 误删路径：[[binary-pwn-browser-v8-cve-2018-17463-object-create-side-effect-checkmaps-type-confusion]]（副作用注解错误）、[[binary-pwn-browser-v8-escape-analysis-virtual-object-map-cache-type-confusion]]（逃逸分析陈旧 map 缓存）、[[binary-pwn-browser-v8-cve-2020-6418-jscall-pop-side-effect-type-confusion-wasm-rce]]（JSCreate 副作用）。
- 本例是 Chromium Issue 799263 的复现环境；真实漏洞历史上通过 `kill maps on elements kind transition` 修复，说明该类缺陷真实存在。
- 后续执行路线：[[binary-pwn-browser-v8-expose-wasm-flag-flip-reenable-wasm-rwx]]（重开 wasm）、[[binary-pwn-browser-v8-arb-rw-libc-environ-stack-rop-mprotect-shellcode]]（无 wasm 时栈 ROP）。

## 检测与防御

- 升级 V8 到包含 `TransitionElementsKind`/`TransitionAndStoreElement` KillMaps 修复的版本；审计 LoadElimination 中所有 transition/store 节点对别名状态的失效处理。
- 启用渲染进程沙箱与站点隔离，降低 renderer 内任意读写的直接危害；不需要 wasm 时保持停用（但本卡表明该开关可被进程内任意写翻转，不能当作边界）。
- 检测：JS 层大量循环预热门、同一数组元素种类反复变化（PACKED_DOUBLE 与 PACKED_ELEMENTS 互转）、异常大的数组 length（如 0x2020 这类非自然值）、TurboFan CheckMaps 相关崩溃聚类；进程内对 libv8.so .data 的异常写与 RWX 页。
