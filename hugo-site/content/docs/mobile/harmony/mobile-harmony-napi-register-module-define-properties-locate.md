---
id: mobile-harmony-napi-register-module-define-properties-locate
title: HarmonyOS NAPI 模块逆向定位：从导出 RegisterEntryModule → napi_module_register 取 nm_register_func/nm_modname，再按 init 中 napi_define_properties 的 desc 表定位 check 等导出方法
type: scenario
domain: mobile
path: mobile/harmony
technique: harmony-napi-register-module-define-properties-locate
tags:
- harmonyos
- napi
- native
- reverse
- ida
- libentry
- hap
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1047
  verified_at: '2026-12-10T17:14:36+08:00'
  notes: 已对照原文与全部33张图片核对：hap解包ets/libs/resources/module.json（图2）、abc文本可见ArkTS源码与JADX反编译（图3/4）、EntryAbility loadContent(pages/Index)（图5）、Index中testNapi.check(flag,value)与0b100/0b10/0b1结果位（图7）、DevEco模板RegisterEntryModule→napi_module_register(&demoModule)（图9）、napi_module的nm_register_func=Init与nm_modname=entry（图10）、Init中napi_define_properties desc（图12）、libentry.so与IDA导出RegisterEntryModule→&unk_8210→sub_2290 memcpy &off_6E40 0x100注册4项add/check/register/call（图17-23）、Check中napi_get_cb_info/napi_get_value_string_utf8/napi_get_typedarray_info与methods树+napi_get_reference_value/napi_call_function按op与op|0x100反调ArkTS register回调（图24-31）均与图相符。修正一处表述：desc步长由x64下0x40改为64位下0x40（本例arm64-v8a），已同步staging。无source泄漏，CTF题无受影响版本未填正确
url: /docs/mobile/harmony/mobile-harmony-napi-register-module-define-properties-locate/
draft: false
kb_aliases:
- RegisterEntryModule
- napi_module_register
- napi_define_properties
- HarmonyOS native 模块逆向
- libentry.so 定位 check
- napi_call_function 反调 ArkTS 回调
---

## 一句话结论

HAP 中 ArkTS 通过 `import testNapi from 'libentry.so'` 调用的 native 能力，可在 so 内沿 HarmonyOS 固定加载链定位：从导出函数 `RegisterEntryModule` 进入（其函数体是 `napi_module_register(&module)`）→ 从 napi_module 结构读出 `nm_register_func`（模块初始化函数）与 `nm_modname`（模块名，对应 import 的 so 名）→ 进入初始化函数，其中 `napi_define_properties(env, exports, n, desc)` 的 `desc` 数组（常在 `.data.rel.ro`，每项 0x40 字节，含 "方法名" 与函数指针）就是 ArkTS 可见的导出方法表，按名字（如 check/register/call）即可拿到目标实现；native 侧还可能通过 `napi_get_reference_value` + `napi_call_function` 反调 ArkTS 用 `register(index, callback)` 存入的回调。

## 原理

- **模块注册入口固定**：DevEco Studio 的 Native C++ 模板中，`extern "C" __attribute__((constructor)) void RegisterEntryModule(void)` 在库加载时执行，函数体为 `napi_module_register(&demoModule);`，因此 in so 的导出表中可直接找到 `RegisterEntryModule`，且它同时会被放进 `.init_array`。
- **napi_module 结构给出下一步**：结构体关键字段 `.nm_register_func = Init`（模块初始化函数）与 `.nm_modname = "entry"`（模块名称，ArkTS 侧 `import xxx from 'libentry.so'` 就按这个名称识别模块）；在 IDA 中读 `napi_module_register` 的实参地址，按结构偏移即可取出这两个值。
- **init 内的方法表**：初始化函数构造 `napi_property_descriptor desc[]`（每项含 name 字符串、method 函数指针等，64 位下 0x40 字节，本例 arm64-v8a），并调用 `napi_define_properties(env, exports, 数量, desc)` 把 desc 数组注册到模块导出对象。逆向时常见 `memcpy(v3, &off_XXXX, 0x100)` 把 4 项（4*0x40）拷到栈上再注册，按 0x40 步长枚举 `.data.rel.ro` 即可得到全部方法名与地址。
- **为什么比盲搜字符串可靠**：导出函数的符号可能被剥离，但 `RegisterEntryModule`/`napi_module_register` 调用链与 desc 表是运行时约定；通过结构体偏移定位不依赖符号名，也不受方法名混淆影响（名称字符串仍会保留给 ArkTS 使用）。
- **反向调用（native→ArkTS）**：`napi_create_reference` 保存 ArkTS 函数引用、`napi_get_reference_value` 取回、`napi_call_function` 调用。若 ArkTS 侧用 `testNapi.register(index, fn)` 注册回调，native 就会按 index 存引用并在"解释器/VM"里反调 ArkTS 逻辑（如电池信息比较），分析时必须 native 与 ArkTS 两边按索引对照，不能只读 so。

## 触发条件

- 目标为 HarmonyOS HAP，业务调用了 `libs/<abi>/lib*.so` 的 native 能力（ArkTS 中有 `import x from 'libxxx.so'`）。
- so 未加壳，导出表或 `.init_array` 中能看到 `RegisterEntryModule`/napi 相关符号；初始化函数未被重度混淆。
- 需要定位的 ArkTS 可见方法（check/register 等）通过 `napi_define_properties` 注册，而非仅内部静态函数。
- 有 so 的反汇编/反编译工具（IDA/Ghidra）并了解 napi_module/napi_property_descriptor 结构。

## 利用步骤

1. 解包 HAP，ArkTS 侧找到 `import xxx from 'libxxx.so'` 及其调用的方法（如 `testNapi.check(flag, bin)`），确定 so 文件与目标方法名。
2. IDA 打开 so，在导出表/`.init_array` 找到 `RegisterEntryModule`，跟入其 `napi_module_register(&module)` 的实参。
3. 跳到 module 数据地址，按 napi_module 布局读取 `nm_register_func`（初始化函数地址）与 `nm_modname` 字符串（与 import 的模块名核对，防止找错 so）。
4. 进入初始化函数，定位 `napi_define_properties(env, exports, n, desc)`；若 desc 是栈上拷贝，回溯 `memcpy`/初始化常量来源（如 `.data.rel.ro: off_6E40`），按每项 0x40 字节枚举 name 与 method，得到完整方法表。
5. 按目标名（check/register/call…）进入对应函数；若函数内出现 `napi_get_cb_info` 取参、`napi_get_value_string_utf8`/`napi_get_typedarray_info` 取字符串与二进制、`napi_get_reference_value`+`napi_call_function` 反调 ArkTS，则按索引回 ArkTS 侧找 `register(index, ...)` 的回调实现，两边对照还原算法。

## PoC

```c
// 1) 导出函数：RegisterEntryModule 直接调用注册
__int64 RegisterEntryModule() { return napi_module_register(&unk_8210); }

// 2) module 数据（.data）：nm_register_func = sub_2290，nm_modname = "entry"
//    unk_8210: db 1 ...; dq sub_2290; dq aEntry("entry")

// 3) init：把 0x100 字节 desc 数组拷到栈上后注册 4 个方法
__int64 sub_2290(a1, a2) {
    _QWORD v3[37];
    v3[33] = __readfsqword(0x28);
    memcpy(v3, &off_6E40, 0x100);
    napi_define_properties(a1, a2, 4LL, v3);
    return a2;
}

// 4) .data.rel.ro 中每 0x40 字节一项：
//    off_6E40: "add"      -> sub_2310
//    0x6E80:   "check"    -> Check
//    0x6EC0:   "register" -> register
//    0x6F00:   "call"     -> sub_58D0
```

ArkTS 侧与之对应的回调注册（native 反调的索引表）：

```ts
aboutToAppear() {
  testNapi.register(0, (a) => { /* batteryInfo.batterySOC - a 比较 */ });
  // ...
  testNapi.register(259, () => batteryInfo.pluggedType);
}
```

## 变体与关联

- 变体：模块可能用 `napi_register_module_v1` 或纯 constructor 注册，符号被剥离时从 `.init_array` 遍历找调用 `napi_module_register` 的函数。
- 变体：desc 数组可能动态分配（`operator new`）或在 init 中逐项 `napi_define_properties`/`napi_set_named_property` 注册；此时按 name 字符串 xref 定位。
- 变体：native 反调 ArkTS 的索引表也可能自行维护（如 std::map<op|0x100, napi_ref>），需要把 so 中的 key 与 ArkTS `register(index, fn)` 一一映射。
- 关联：[[mobile-harmony-hap-abc-reverse-sourcemaps-workflow]]（ArkTS/ABC 层解包反编译）、[[mobile-harmony-arkts-napi-obfuscated-constants-sm4-vm-flag]]（NAPI 导出隐藏密钥的案例）。

## 检测与防御

- 防御：不要把核心校验/密钥放在客户端 native 层，napi 模块结构可稳定定位，native 隐藏只是提高门槛；关键逻辑放服务端并在客户端做完整性校验。
- 检测（应用加固视角）：监控/审计 HAP 中 `libs/*/*.so` 的 NAPI 导出集合与 `RegisterEntryModule` 初始化逻辑，发现异常导出或完整算法下发。
- 合规：仅在授权环境对自有/授权应用进行逆向分析。
