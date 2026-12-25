---
id: code-analysis-reverse-unity-il2cpp-frida-setupmethods-symbol-recovery
title: Unity IL2CPP 元数据被加密或改结构致 Il2CppDumper 失效时：Frida hook Class::SetupMethodsLocked 运行时还原类名/方法名/方法指针
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: unity-il2cpp-frida-setupmethodslocked-runtime-symbol-recovery
tags:
- reverse
- unity
- il2cpp
- frida
- hook
- metadata
- android
- game
- symbol-recovery
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V962
  verified_at: '2026-11-18T08:01:03+08:00'
  notes: 已对照原文与4张图核对：LoadMetadataFile 映射后 xxxmmword 解密调用、MetadataCache::Initialize 中文件头字段被改（+120/+124 及异常循环边界）、loc_72F0BF0 处 STR X20,[X8,W9,SXTW#3] 写 methods 数组、Frida 输出 MiHoYo.SDK.AndroidVerify:Invoke -> 0x51473ec 均与原文一致；hook 偏移 0x72F09EC+0x204=0x72F0BF0 与图一致，MethodInfo/Il2CppClass 偏移（16/24）与脚本一致。与 Il2CppDumper 静态卡为不同触发场景
url: /docs/code-analysis/reverse/code-analysis-reverse-unity-il2cpp-frida-setupmethods-symbol-recovery/
draft: false
kb_aliases:
- Frida 还原 il2cpp 符号
- SetupMethodsLocked hook
- global-metadata.dat 结构被修改
- Il2CppDumper 失效替代
- 运行时 dump MethodInfo
- libil2cpp.so 符号恢复
---

## 一句话结论

当 Unity IL2CPP 游戏的 `global-metadata.dat` 被加密或文件头结构被改到 Il2CppDumper 无法解析时，不必静态修复元数据：让游戏自己完成加载与解密，在运行时用 Frida hook `il2cpp::vm::Class::SetupMethodsLocked`，在它把每个 `MethodInfo` 写入 `klass->methods` 数组的循环处读取 `name`、`declaring_type` 与 `methodPointer`，即可还原“命名空间.类:方法 -> libil2cpp.so 内偏移”的符号表。

## 原理

- **IL2CPP 的元数据加载链路**：Unity IL2CPP 运行时启动时在 `MetadataCache::Initialize()` 中调用 `MetadataLoader::LoadMetadataFile("global-metadata.dat")`，后者把 `Data/il2cpp_data/Metadata/`（Android 为 `assets/bin/Data/Managed/Metadata/` 等）下的文件 `MemoryMappedFile::Map` 进内存，再按 `Il2CppGlobalMetadataHeader` 的 sanity/version 与各段 offset/count（stringLiteral、string、methods、parameters 等）索引全部类型/方法/字符串信息。
- **为什么静态工具会失效**：定制保护会在 `LoadMetadataFile` 映射后追加解密、在 `MetadataCache::Initialize` 里再做一次解密，并修改文件头各字段的语义（例如偏移改由文件内某固定偏移的值推导、循环边界取自非常规字段）。此时即使把 .dat 从 APK 里 dump 出来，其结构与公开头不一致，Il2CppDumper 会解析失败或输出错乱——堆文件头语义不现实，正确做法是让游戏运行时解密后的内存数据替我们说话。
- **hook 点的选择**：`il2cpp_class_get_methods`（导出函数）→ `Class::GetMethods` → `Class::SetupMethods` → `SetupMethodsLocked`。`SetupMethodsLocked` 在首次访问某类的 methods 时，为类内每个方法分配一个 `MethodInfo`，逐字段填充 `name = MetadataCache::GetStringFromIndex(methodDefinition->nameIndex)`、`methodPointer = MetadataCache::GetMethodPointerFromIndex(methodDefinition->methodIndex)` 等，最后执行 `klass->methods[index - start] = newMethod`。在这一步之后（或紧挨写数组的指令处）读取，拿到的就是运行时已解密、已正确解析的真实数据。
- **为什么能读到名字与地址**：`MethodInfo` 的内存布局是 `methodPointer`(0x0)、`invoker_method`(0x8)、`name`(0x10)、`declaring_type`(0x18)……；`Il2CppClass` 的布局是 `image`(0x0)、`gc_desc`(0x8)、`name`(0x10)、`namespaze`(0x18)……（64 位）。所以从循环中的 `newMethod` 指针出发，按指针大小偏移即可分别读出方法名 C 字符串、所属类指针、类名/命名空间，以及方法入口指针；用 `methodPointer - module.base` 换算成相对 `libil2cpp.so` 的偏移，就是静态分析可用的符号地址。
- **为什么在循环/写数组处下钩**：`SetupMethodsLocked` 只在类的方法第一次被需要时执行，是所有方法元数据从 `global-metadata.dat` 转为内存 `MethodInfo` 的必经之路；在这一个点下钩即可覆盖后续所有被初始化类的方法，不需要为每个类单独找函数。由于类是按需初始化，实际覆盖范围取决于游戏运行中触发到哪些类，可通过多跑场景扩大覆盖面。

## 触发条件

- 目标为 Unity IL2CPP 的 Android 应用/游戏（存在 `lib/<abi>/libil2cpp.so`），且有 `global-metadata.dat` 被加密、文件头被改或 Il2CppDumper 输出不可用的迹象。
- 能在真机/模拟器上运行 Frida（frida-server 或 frida-gadget），目标进程可被注入；反调试/反 Frida 可绕过或未启用。
- 已通过 IDA 等静态工具在目标 `libil2cpp.so` 中定位 `SetupMethodsLocked`（或其循环写 `klass->methods` 指令）的偏移；该偏移随游戏版本/架构变化，需按版本重新定位。
- Frida 脚本使用的寄存器/结构偏移与目标架构匹配（示例为 arm64，`newMethod` 在 `x20`；32 位需按调用约定调整）。

## 利用步骤

1. 解包 APK，确认 `libil2cpp.so` 与 metadata 位置；先尝试 Il2CppDumper，若解析失败/输出错乱则判定元数据受保护，转运行时路线。
2. 在 IDA 中加载 `libil2cpp.so`，从导出函数 `il2cpp_class_get_methods` 跟入 `Class::GetMethods` → `Class::SetupMethods` → `SetupMethodsLocked`，找到把 `MethodInfo` 写入 `klass->methods` 的循环（典型为 `STR X20, [X8, W9, SXTW#3]` 之类的存储指令），记录其地址/偏移（如 `base + 0x72F0BF0`）。也可用字符串/结构特征交叉验证。
3. 设备端启动 frida-server，`frida -U -f <包名> -l hook.js`（或 attach 已运行进程）；脚本里先 `Process.findModuleByName("libil2cpp.so")` 获取基址。
4. 对第 2 步地址 `Interceptor.attach(base.add(offset), { onEnter })`；在 `onEnter` 里从对应寄存器取出当前 `MethodInfo*`，按结构偏移读取 `methodPointer`、`name`、`declaring_type`，再从类指针读 `namespaze`/`name`，`send()` 出 `命名空间.类:方法 -> RVA`。
5. 让游戏进入不同界面/触发不同功能，令更多类被初始化，收集完整符号表；把输出转换成 IDA 脚本/`script.json` 类映射或在 IDA 中批量重命名函数。
6. 用还原出的方法与地址继续静态分析或做后续 Hook（如关键校验、加解密函数）。若名字本身被混淆，映射关系仍然有效，可先按调用关系/字符串交叉引用语义化。

## PoC

```javascript
// Frida（arm64，偏移需按目标版本在 IDA 中重新定位）
var m = Process.findModuleByName("libil2cpp.so");
var P = 8; // 指针大小
Interceptor.attach(m.base.add(0x72F09EC).add(0x204), { // SetupMethodsLocked 循环写数组处
  onEnter: function (args) {
    var mi = this.context.x20;                 // 当前 MethodInfo*
    var fn = mi.readPointer();                 // methodPointer
    var name = mi.add(P * 2).readPointer().readCString();
    var klass = mi.add(P * 3).readPointer();   // declaring_type (Il2CppClass*)
    var kname = klass.add(P * 2).readPointer().readCString();
    var kns = klass.add(P * 3).readPointer().readCString();
    send(kns + "." + kname + ":" + name + " -> " + fn.sub(m.base));
  }
});
```

```text
# 运行
frida -U -f <包名> -l hook.js
# 输出示例
# MiHoYo.SDK.AndroidVerify:Invoke -> 0x51473ec
# MyGame.Player:Update -> 0x1234567
```

## 变体与关联

- **静态路线优先**：元数据未加密时直接用 Il2CppDumper 生成 `dump.cs`/`script.json`/`il2cpp.h` 并导入 IDA/Ghidra，见 [[code-analysis-reverse-unity-il2cpp-dumper-symbol-recovery]]。
- **其他 hook 点**：`MetadataCache::Initialize` 解密完成后 dump 内存中的元数据、`il2cpp_class_get_methods` 外层遍历所有已加载类、`il2cpp_domain_get_assemblies` + `il2cpp_assembly_get_image` 枚举全量类型；也可在 `il2cpp_class_from_name` 等处挂钩。对按需初始化的类，多跑业务扩大覆盖。
- **Frida 注入被反调试阻断时**：改用 frida-gadget 重新打包、在 `Application.onCreate` 早期加载，见 [[mobile-android-unity-il2cpp-frida-gadget-infinite-revival]]；或改用 Zygisk/LSPosed 等注入框架。
- **名字混淆**：本方法只能还原索引关系与地址；若符号名被替换成随机串，仍需结合字符串、调用链与运行时行为语义化。
- 结构体布局参考 `il2cpp.h`（Il2CppClass/MethodInfo/Il2CppType 等），静态分析时可导入 IDA 辅助反编译。

## 检测与防御

- **检测（防护方）**：监控 `frida-server`/gadget 特征、`ptrace` 附加、进程内出现 Frida agent 线程与命名管道（`frida`/`gum-js-loop`/`gmain`）；检测对 `libil2cpp.so` 代码段的 `mprotect`/inline hook 修改；校验 `global-metadata.dat` 完整性。
- **防御**：加固方案中启用反调试/反 Frida、代码段完整性校验、符号名混淆与元数据加密（提高动态还原成本）；关键逻辑/校验放服务端，不依赖客户端隐藏。
- **分析方自律**：仅在自有或授权的应用上做动态分析，不用于破解他人商业软件或线上作弊。
