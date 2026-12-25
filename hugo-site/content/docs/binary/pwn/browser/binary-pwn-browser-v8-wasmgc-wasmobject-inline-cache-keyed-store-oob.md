---
id: binary-pwn-browser-v8-wasmgc-wasmobject-inline-cache-keyed-store-oob
title: V8 WasmGC 引入 WasmObject 后旧键值存储内联缓存类型混淆：WasmArray 被当 JSObject 扩容，回写 elements 覆写 length 得 OOB 读写
type: scenario
domain: binary
path: binary/pwn/browser
technique: v8-wasmgc-wasmobject-legacy-inline-cache-keyed-store-length-overwrite-oob
tags:
- v8
- browser
- wasm-gc
- wasmobject
- type-confusion
- inline-cache
- keyed-store
- elements-kind
- pointer-compression
- oob
- v8-sandbox
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1136
  verified_at: '2026-12-13T08:45:22+08:00'
  notes: 已对照35张幻灯片逐张核对：KeyedStoreIC新旧代码对比、WasmArray map要素kind HOLEY_ELEMENTS、EmitElementStore/GrowElementsCapacity回写kElementsOffset覆写length、length=0时cage-1读长度、PoC骨架与利用路线均一致；无比赛名与source字段；原文未声明受影响版本故未填；medium合理（无完整exp未复现）
url: /docs/binary/pwn/browser/binary-pwn-browser-v8-wasmgc-wasmobject-inline-cache-keyed-store-oob/
draft: false
kb_aliases:
- WasmObject 类型混淆
- WasmArray length 覆写
- KeyedStoreIC 未识别 WasmObject
- StoreFastElementBuiltin 类型混淆
- 内联缓存未兼容 Wasm 对象
- Wasm GC 新攻击面
---

## 一句话结论

V8 为 Wasm GC 新增的 `WasmObject`（`WasmArray`/`WasmStruct`，继承 `JsReceiver`）没有被旧 JS 层的键值存储内联缓存纳入类型判断：旧 `KeyedStoreIC` 的 miss 逻辑只对 `JSProxy` 特判，其余对象按「有 fast elements 的 JSObject」缓存成 `StoreFastElementBuiltin`；而 `WasmArray` 的 map 的 elements kind 恰好是 `HOLEY_ELEMENTS`，该 handler 按 JSObject 布局 `LoadElements(object)` 并把扩容后的新 `FixedArray` 指针 `StoreObjectField(object, JSObject::kElementsOffset, ...)` 回写，实际写到 `WasmArray.length`（uint32）上，使其变成巨大的压缩指针值，随后对该数组的索引访问即越界读写（OOB R/W）。

## 原理

- **Wasm GC 的新对象模型**：Wasm GC 让高级语言（Java、Kotlin、Python 等）以非线性内存、自定义结构体/数组的形式编译进 Wasm，这些对象由 Wasm 虚拟机用 JavaScript 的堆分配与 GC 管理。JS 侧因此新增了 `WasmObject`（继承 `JsReceiver`），`WasmStruct`、`WasmArray` 都继承 `WasmObject`；`WasmArray` 带 `length: uint32`（8 字节 tagged size 时追加 padding）与内联的元素数据，和 JSObject 的「map/properties/elements」头布局并不兼容。
- **旧内联缓存只认识旧类型**：键值存储的 inline cache 在 miss 时按 receiver map 选择 store handler。修复前的逻辑只判断 `IsJSProxyMap(*receiver_map)`（Proxy 走 `StoreProxy`/slow stub），没有判断接收者是否为 `JSObject`；新版本才改为 `if (!IsJSObjectMap(*receiver_map)) return StoreHandler::StoreSlow(...)`，并注明「Wasm objects or other kind of special objects go through the slow stub」。修复前，非 Proxy 的 `WasmObject` 落入按 elements kind 分派的普通分支。
- **为什么踩中 fast-element 路径**：`WasmArray` 的 map 打印为 `WASM_ARRAY_TYPE`、`elements kind: HOLEY_ELEMENTS`、`instance size: variable`。holey elements 属于 fast elements，于是该 map 使 site 缓存 `StoreHandler::StoreFastElementBuiltin(isolate(), store_mode)`。
- **sink 在 CSA 的 element store**：`CodeStubAssembler::EmitElementStore` 只 `CSA_DCHECK(this, Word32BinaryNot(IsJSProxy(object)))` 后直接 `TNode<FixedArrayBase> elements = LoadElements(object);`——把对象当 JSObject 读取 `kElementsOffset` 处的 elements 指针。对 `WasmArray`，该偏移处的字并不是 elements 指针（而是 length/填充/元素数据），类型混淆从这里开始。
- **length 被指针覆写**：`GrowElementsCapacity` 分配新的 backing store 后执行 `StoreObjectField(object, JSObject::kElementsOffset, new_elements);`。对真正的 JSObject 这是更新 elements 字段；对 `WasmArray` 则是把新 `FixedArray` 的压缩指针（32 位）写进位于同一偏移的 `length: uint32`。length 被撑成 ~0x00xxxxxx 量级的巨大值，此后按该数组元素接口读写即越界，得到 OOB read/write。
- **长度 0 时的通过条件**：演讲指出，由于指针压缩，当 wasm array length 为 0 时，代码会把 cage 基址附近（cage-1 一类的派生地址）当作 FixedArray 去读其长度，读回的「长度」为 0，扩容路径因此不会提前退出，才走到覆写那一步。
- **后续利用链**：演讲给出的方向是 OOB R/W → cage 内任意读写 → 逃出 V8 sandbox → ROP/JOP/覆写 RWX 页；本卡只覆盖到 OOB 原语，后续各步原文未展开。

## 触发条件

- 目标 V8 已实现 Wasm GC 并暴露 `wasm.create_array` 等 Wasm GC JS API（演讲使用 wasm JS API 测试封装），且处于修复前的旧 `KeyedStoreIC` 代码（miss 逻辑不含 `!IsJSObjectMap` 分支）。
- 攻击者能执行 JavaScript（浏览器 renderer、d8 等）。
- 同一个键值存储 site 先被普通 fast-element 数组预热，再对 `wasm.create_array(0)` 生成的 `WasmArray` 用相同键写入：第一次 miss 使 site 缓存 `StoreFastElementBuiltin`，第二次命中该 handler。
- `WasmArray` 的 map elements kind 为 `HOLEY_ELEMENTS` 是踩中 fast-element 分派的关键；元素类型/布局若使该 map 不走 fast elements，则不会进入该 handler。
- V8 sandbox 开启时该原语先给出 cage 内任意读写，还需逃逸沙箱；关闭时可直接向进程内存升级（依目标版本与构建配置）。

## 利用步骤

1. 预热：对普通数组经同一存储 site 反复写数值键（PoC 中 `set_keyed_prop([], 0, 0x1337)` 循环 0x20 次），让该 site 的 inline cache 记录 fast-element 数组的 map/handler。
2. 用 Wasm GC JS API 创建 `wasm_array = wasm.create_array(0)`；调试输出确认其 map 为 `WASM_ARRAY_TYPE`、`elements kind: HOLEY_ELEMENTS`、`instance size: variable`。
3. 用同一 site 以字符串键写入该 `WasmArray`（`set_keyed_prop(wasm_array, "foo", 0x1337)`）触发 miss：旧逻辑只排除 `IsJSProxyMap`，`WasmObject` 落入普通分支，按 fast elements 缓存 `StoreFastElementBuiltin`；本次调用可能抛异常，用 try/catch 吞掉。
4. 重复同样的写入：IC 直接执行缓存的 fast-element handler，`LoadElements` 把 length 当成 elements，`GrowElementsCapacity` 把新 `FixedArray` 指针回写到 `JSObject::kElementsOffset`，即覆写 `WasmArray.length` 为巨大值。
5. 之后经该 WasmArray 的元素读写即越界（OOB R/W）；按演讲方向继续做 cage 内任意读写、逃逸 V8 sandbox 与控制流劫持（原文未展开细节，需按目标版本自行实现）。
6. 同根因的另一个 sink：`Object.assign` 的实现同样只按 JSObject 判断 target（新旧代码差为补上 `IsJSObject(*target)`），`NormalizeProperties` 会把 `WasmObject` 按 JSObject 规范化并产出 JSObject，造成类型混淆；原文只给源码对比，未给 PoC。

## PoC

```javascript
// 依据原文的最小触发骨架（set_keyed_prop 为文中 wasm JS API 测试封装）
for (let i = 0; i < 0x20; i++) { set_keyed_prop([], 0, 0x1337); } // 先让普通数组进入 inline cache
let wasm_array = wasm.create_array(0);
try {
  set_keyed_prop(wasm_array, "foo", 0x1337); // 让 wasm array 以同一 site 进入 inline cache（首次 miss）
} catch (err) {}
try {
  set_keyed_prop(wasm_array, "foo", 0x1337); // 命中 StoreFastElementBuiltin，覆写 length
} catch (err) {}
```

无进一步利用代码；演讲未给出 OOB 之后的完整 exp。

## 变体与关联

- **Object.assign / NormalizeProperties 变体**：同一根因（新对象类型未加入旧代码的类型判断）。`Object.assign` 快速路径旧代码只判 `HasFastProperties` 与 `!IsJSGlobalProxy`，对 `WasmObject` 的 target 调 `NormalizeProperties` 时按 JSObject 处理，最后产出 JSObject 视图，构成类型混淆；未给触发代码与危害证明。
- **Wasm 类型索引空间设计变体**：演讲另提到「自定义 wasm 类型数量若超过 `kV8MaxWasmTypes`」会与内置 `Representation` 枚举（`kFunc = kV8MaxWasmTypes`、`kEq`、`kI31`、`kStruct`、`kArray`、`kAny`…）发生混淆；原文只展示正常情况下的上限检查与设计层推测，无 PoC、未证明危害，未单独建卡。
- **审计线索**：任何新引入的 `JsReceiver`/`HeapObject` 子类（Wasm GC 的 WasmObject、其它新特性对象）都要对照旧代码里的 `IsJSObject`、`IsJSProxyMap`、`LoadElements`、`StoreObjectField(..., kElementsOffset, ...)` 等判断，确认慢路径会兜底——这是此类「新特性对象 × 旧代码耦合」漏洞的通用检索方式。
- **与已有 V8 elements 卡的区别**：库里已有的 JSArray length/elements 一致性绕过卡针对 JSArray 自身；本卡是 `WasmArray` 的 length 被 JSObject 风格的 elements 回写覆写，属 Wasm GC 新对象面。

## 检测与防御

- 修复方式：在 KeyedStoreIC miss 等旧路径用 `IsJSObjectMap` 排除非 JSObject 的 `JsReceiver`，让 WasmObject 等特殊对象走 slow stub；并补齐 `Object.assign`/`NormalizeProperties` 等处的 `IsJSObject` 判断。及时升级 Chrome/Chromium/内嵌 V8 的运行时。
- 审计特征：新增堆对象类型时，枚举旧代码中按 JSObject 布局的字段偏移访问（`kElementsOffset`、`LoadElements`、`GrowElementsCapacity` 回写），检查是否只按 Proxy/JSObject 判断而漏掉新类型。
- 运行检测：同一段脚本对 `wasm.create_array` 产生的对象做带 try/catch 的重复键值写入，是 inline cache 塑形的典型可疑形态；但正常 Wasm GC 使用也可能出现相近序列，需结合 V8 版本与上下文判断。
