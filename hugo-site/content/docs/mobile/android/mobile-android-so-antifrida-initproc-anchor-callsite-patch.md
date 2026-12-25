---
id: mobile-android-so-antifrida-initproc-anchor-callsite-patch
title: 加固 SO 反 Frida 定位与绕过：init_proc 内 __system_property_get 作锚点、pthread_create 枚举检测线程，在调用点 patch 避开 NOP 完整性检测
type: scenario
domain: mobile
path: mobile/android
technique: so-antifrida-initproc-anchor-pthread-thread-callsite-patch
tags:
- android
- reverse
- frida
- anti-debug
- native
- so
- pthread
- hardening
- ollvm
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1165
  verified_at: '2026-12-13T14:54:04+08:00'
  notes: 已对照原文及全部 10 张图片核对：android_dlopen_ext 定位安全 SO、JNI_OnLoad 偏移 0x13A4C 判定检测早于 JNI_OnLoad、init_proc 内 __system_property_get 作早期锚点接力 hook pthread_create、按线程入口偏移过滤出 0x1c544/0x1b8d4/0x26e5c、xref 调用点 ADRP/ADD+BLR 后动态 patch 的流程与原文及图 08/09 一致，图 10 显示 patch 成功；原文未给出最终 patch 脚本细节，卡内 PoC 到线程枚举为止属如实呈现；App 版本 7170 属测试环境信息未写 affected_versions；PoC 未本机复跑
url: /docs/mobile/android/mobile-android-so-antifrida-initproc-anchor-callsite-patch/
draft: false
kb_aliases:
- init_proc 锚点 hook
- __system_property_get 时机定位
- pthread_create 枚举检测线程
- SO 层反调试调用点 patch
- 规避 NOP 完整性检测
- 加固 SO 检测定位
---

## 一句话结论

当加固 SO（本例 `libmsaoaidsec.so`）在 `JNI_OnLoad` 之前、即 `.init_proc`/构造函数阶段就创建反调试线程并杀进程时，dlopen/JNI_OnLoad 时再 hook 已来不及；可「`android_dlopen_ext` 命中安全 SO 路径时，先 hook `.init_proc` 内会调用的导入函数 `__system_property_get` 作为"构造函数已开始执行"的早期锚点，在其回调里再 hook `pthread_create` 枚举线程入口偏移找到检测线程，最后对检测函数的调用点（ADRP/ADD + BLR）做动态 patch」，不改检测函数本体，从而避开样本对函数体 NOP 的完整性检测。

## 原理

- **检测时机在构造函数阶段**：加固 SO 的反调试线程通常在 native 层读 `/proc/self/maps`、`TracerPid`、端口等特征。`.init_proc`/`.init_array` 构造函数在 `android_dlopen_ext` 内部执行，dlopen 返回前检测线程已启动，进程可能已被杀。先用导出表定位并 hook 该库的 `JNI_OnLoad`（示例偏移 `0x13A4C`），若进程仍退出，说明检测发生在 `JNI_OnLoad` 之前，范围缩小到 init 系列函数。
- **为什么需要锚点**：样本把 init 相关段/符号去掉，无法静态直接定位 `.init_array`；且对 init 函数的 hook 必须在它执行前安装。`init_proc` 内部会调用导入的 libc 函数（典型如 `__system_property_get("ro.build.version.sdk", ...)`，随后 `atoi` 使用）——在 `android_dlopen_ext` 的 `onEnter`（此时库尚未完成加载、构造函数尚未执行）安装对该导入函数的 hook，当 init_proc 调用它时即可确认"构造函数正在执行"这一早期时机。
- **从锚点接力 hook**：在 `__system_property_get` 回调（命中 `ro.build.version.sdk`）里再 hook `libc.so` 的 `pthread_create`，即可覆盖 init 阶段随后创建的检测线程；若等到 `android_dlopen_ext` 的 `onLeave` 再 hook，线程早已创建，hook 不上（与 Android 源码中 dlopen 内先跑 constructors、后返回的顺序一致）。
- **线程枚举找检测函数**：`pthread_create(thread, attr, start_routine, arg)` 的 `args[2]` 是线程入口。把它与安全 SO 基址相减得到偏移，落在 SO 大小范围内的多个小偏移（示例 `0x1c544`、`0x1b8d4`、`0x26e5c`）即检测线程入口；明显超出 SO 映射范围的偏移（示例 `0x110de6b3c`）属于系统/框架线程，忽略。
- **为什么在调用点 patch**：静态 xref 这些线程函数可见调用点模式 `ADRP Xn, func@PAGE; ADD Xn, Xn, func@PAGEOFF; BLR Xn`（或经 `X8`/`X19` 间接 `BLR`）。样本还会检测 NOP——它在检测函数内部完成相关值的初始化和设置，若把整个检测函数 NOP 掉，其行为/返回值会与预期不符而被识别；因此不改函数体，改为在调用点让 `BLR` 不生效（或 hook 调用方跳过调用），完整性检查只覆盖函数体时即被规避。
- **辅助逆向**：样本字符串加密模式为 `mingwen = miwen ^ key[i % key_len]`（循环异或），静态看不到明文；控制流为未魔改的 OLLVM 平坦化（大量 `while(1)` + 状态变量），IDA 的 d810 插件可还原。

## 触发条件

- App 使用商业加固，在线环境加载安全 SO 并启用 native 反调试；离线时无检测（便于对比确认）。
- 检测在 `.init_proc`/构造函数阶段启动线程，且早于 Java 层与 `JNI_OnLoad`。
- 分析者可用 frida-server/Xposed（本例脱壳用 ditor）在 arm64 真机（示例 Pixel 3）上 spawn/attach，并能配合 IDA 做静态 xref。
- 安全 SO 内存在可作锚点的导入函数调用（如 `__system_property_get`），或可用其他早期 libc 调用替代。

## 利用步骤

1. Hook `android_dlopen_ext` 打印加载路径，找到崩溃前最后加载的 SO（本例 `libmsaoaidsec.so`）。
2. 在其导出表中定位 `JNI_OnLoad`（示例 `0x13A4C`）并 hook；进程仍退出 → 确认检测在 `JNI_OnLoad` 之前的 init 阶段。
3. IDA 中对 `init_proc` 搜索/定位（样本去段后按函数特征识别），确认其调用 `__system_property_get("ro.build.version.sdk")` 等导入函数作为锚点候选。
4. 编写 Frida 脚本：`android_dlopen_ext` 的 `onEnter` 命中安全 SO 路径时，安装 `__system_property_get` hook；回调命中目标属性名时，再安装 `pthread_create` hook。
5. 记录各线程入口与 SO 基址的偏移，按 SO 大小过滤，得到检测线程函数（示例三个偏移）。
6. 对检测函数查 xref 得到调用点；在调用点动态 patch（让 `BLR` 失效/改写目标寄存器，或 hook 调用方跳过调用），不改检测函数体。
7. 重启 App 验证不再退出、frida 会话存活（本例脚本最终输出 `success`）。

## PoC

```javascript
// 1) dlopen 命中安全 SO 后安装 init_proc 锚点
function hook_dlopen(soName) {
  Interceptor.attach(Module.findExportByName(null, "android_dlopen_ext"), {
    onEnter(args) {
      const path = args[0] ? ptr(args[0]).readCString() : null;
      if (path && path.indexOf(soName) >= 0) locate_init();   // 此时构造函数尚未执行
    }
  });
}
// 2) init_proc 内 __system_property_get 作为早期锚点，接力 hook pthread_create
function locate_init() {
  Interceptor.attach(Module.findExportByName(null, "__system_property_get"), {
    onEnter(args) {
      const name = args[0] ? ptr(args[0]).readCString() : "";
      if (name.indexOf("ro.build.version.sdk") >= 0) hook_pthread_create();
    }
  });
}
function hook_pthread_create() {
  const base = Process.findModuleByName("libmsaoaidsec.so").base;
  Interceptor.attach(Module.findExportByName("libc.so", "pthread_create"), {
    onEnter(args) {
      const fn = args[2];
      console.log("thread entry", fn, "offset", fn.sub(base).toString(16));
    }
  });
}
setImmediate(hook_dlopen, "libmsaoaidsec.so");
// 3) 依据输出的 SO 内偏移查 xref 调用点，再在调用点 patch（跳过 BLR）
```

## 变体与关联

- 同一检测库在 `.init_array` 阶段的另一种时序绕过：hook linker64 的 `soinfo::call_constructors`，在构造函数执行前直接替换检测线程创建函数，见 [[mobile-android-linker-call-constructors-init-array-injection-bypass]]。
- 线程入口精准替换的第一条线程方案见 [[mobile-android-native-frida-antidebug-thread-bypass]]；Hook dlsym 伪造 `pthread_create` 空壳函数或按 `基址+偏移` 直接 replace 检测子函数见 [[mobile-android-frida-antidebug-dlsym-fake-pthread-create-offset-patch]]。
- 直接阻断检测 SO 加载/删除检测 SO 的思路见 [[mobile-android-frida-detection-florida-dlopen-delete-detector-so]]。
- 本例的字符串循环异或解密与 init_array/datadiv 处理可参考 [[code-analysis-reverse-obfuscation-ollvm-string-decrypt-frida]]；d810 去 OLLVM 平坦化见 [[code-analysis-reverse-obfuscation-ollvm-deflat-bss-opaque-predicate-d810]]。

## 检测与防御

- 加固方：把检测放在构造函数最早期；对检测函数做函数体 NOP/完整性校验并利用内部初始化值对抗整体 patch；字符串加密（循环异或等）+ OLLVM 提高静态定位成本；检测 inline hook（比对函数序言字节、扫描 maps/端口/线程名）。
- 分析方对策（本卡）：锚点 hook 抢早期时机、按线程入口偏移定位、调用点 patch 避开函数体校验；若样本进一步校验调用点指令，可换 hook 调用方或伪造 `pthread_create`/`dlsym` 返回值（见关联卡）。
- 检测特征：进程内出现对 `__system_property_get`、`pthread_create` 的异常 hook；安全 SO 的检测函数调用点 `BLR` 指令被改写；Frida 线程/maps 特征。
