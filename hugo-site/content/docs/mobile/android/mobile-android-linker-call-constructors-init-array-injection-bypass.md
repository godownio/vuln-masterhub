---
id: mobile-android-linker-call-constructors-init-array-injection-bypass
title: .init_array 阶段反 Frida 的时序绕过：hook linker64 的 soinfo::call_constructors，在检测库构造函数执行前完成检测线程替换
type: scenario
domain: mobile
path: mobile/android
technique: linker-call-constructors-init-array-antidebug-injection
tags:
- android
- reverse
- frida
- anti-debug
- linker
- init-array
- call-constructors
- pthread-create
- native
- bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1124
  verified_at: '2026-12-13T06:36:07+08:00'
  notes: 已对照原文与全部35张图核对：加载链(图02-14) System.loadLibrary→loadLibrary0→nativeLoad→Runtime_nativeLoad→JVM_NativeLoad→LoadNativeLibrary→OpenNativeLibrary→android_dlopen_ext→__loader_android_dlopen_ext→dlopen_ext→do_dlopen；do_dlopen 内 find_library 后 si->call_constructors(图17)，JNI_OnLoad 在 OpenNativeLibrary 之后(图18)；图15 日志停在 libmsaoaidsec.so 即被杀；图20 objdump 得 __dl__ZN6soinfo17call_constructorsEv 偏移0x50cf8；图21 call_constructors hook/ pthread_create 地址记录；图25-32 sub_1B8D4 死循环 TracerPid/stat t/mmap RWX 解密执行；图33/34 sub_1B924 创建线程；图35 replace sub_1B924 后绕过成功。PoC/步骤与原文最终脚本一致。无比赛名/来源/URL，未设 affected_versions(环境信息，偏移随版本变化已在正文说明)。dedup 与 delete-so/thread-bypass 卡原子不同，推荐 new 成立。
url: /docs/mobile/android/mobile-android-linker-call-constructors-init-array-injection-bypass/
draft: false
kb_aliases:
- call_constructors 注入时机
- init_array 反调试绕过
- libmsaoaidsec 反 Frida
- linker64 soinfo 构造函数 hook
- JNI_OnLoad 之前注入
- pthread_create 检测线程替换
---

## 一句话结论

当反 Frida 检测库（如 `libmsaoaidsec.so`）在 `.init`/`.init_array` 构造函数阶段就启动检测线程、进程在 `android_dlopen_ext` onLeave 甚至 JNI_OnLoad 之前就被杀时，常规“dlopen 后/JNI_OnLoad 时再 hook”来不及；正确做法是在 `android_dlopen_ext` onEnter 命中该库路径时，hook linker64 中 `soinfo::call_constructors`，在它 onEnter（库已映射、构造函数尚未执行）的窗口内定位并替换检测线程的创建/入口函数（`Interceptor.replace` 为空回调），再 detach 监听，Frida 会话即可存活。

## 原理

- **Android SO 加载链**：`System.loadLibrary` → `Runtime.loadLibrary0` → `nativeLoad` → `Runtime_nativeLoad` → `JVM_NativeLoad` → `LoadNativeLibrary` → `OpenNativeLibrary` → `android_dlopen_ext` → `__loader_android_dlopen_ext` → `dlopen_ext` → `do_dlopen`。`do_dlopen` 内先 `find_library` 得到 `soinfo`，随后执行 `si->call_constructors()` 运行 `.init`/`.init_array`；**返回之后** `LoadNativeLibrary` 才解析并调用 `JNI_OnLoad`。
- **检测时机判断**：用 `android_dlopen_ext` 打印每个库的 onEnter/onLeave；进程在加载某个库（如 libmsaoaidsec.so）后立刻被杀，说明检测逻辑在该库。再在 onLeave 里打印该库 `JNI_OnLoad` 地址，若从未打印，则检测发生在 JNI_OnLoad 之前，即 `.init`/`.init_array` 阶段——此时再注入已经太晚。
- **抢在构造函数前注入**：`call_constructors` 是 linker64 内的 C++ 函数（符号 `__dl__ZN6soinfo17call_constructorsEv`），对 stripped 的 linker64 可从设备 `/apex/com.android.runtime/bin/linker64` 拉取后用 `objdump -t`/IDA 按符号找到偏移（原文 Android 10 示例 `0x50cf8`，随系统版本/构建变化）。运行时 `Module.getBaseAddress('linker64').add(offset)` 即得地址。
- **窗口为什么存在**：`call_constructors` 的 onEnter 触发时，目标库已完成映射（`Process.findModuleByName` 可拿到 base），但其构造函数（检测线程启动）尚未执行；在这一瞬间完成 `Interceptor.replace`，检测线程就不会被创建或直接空转。
- **定位检测函数**：hook libc 的 `pthread_create`，记录第三个参数（start_routine 指针）；把地址减去检测库 base 得偏移，若偏移落在该库大小范围内即属于该库（落在远大于库大小的偏移则属 libc/其他库）。在 IDA 中对 offset 交叉引用可找到线程创建包装函数；原文线程入口 `sub_1B8D4` 是死循环，周期性检查 `/proc/<pid>/status` 的 `TracerPid`、目标进程的 stat 状态是否为 `t`（被跟踪），命中即走 mmap RWX + 动态解密 + 执行代码退出进程。
- **替换**：`Interceptor.replace(module.base.add(offset), new NativeCallback(function(){}, 'void', []))` 把创建检测线程的包装函数（原文 `sub_1B924`，内部 `pthread_create(..., sub_1B8D4, ...)`）替换为空实现，检测线程不再启动；替换后 detach `call_constructors` 监听，避免后续库加载反复触发。
- **边界**：call_constructors 偏移强依赖设备 Android 版本与 linker64 构建；对 linker 内部函数 hook 可能被完整性校验/反注入检测；替换的回调签名必须与目标函数一致；若检测在更早阶段（其他库的构造函数、`__attribute__((constructor))` 之前的静态初始化、或 native 侧早期注入）运行，此窗口仍可能错过；检测库若有二次校验（JNI_OnLoad 再启动线程），需同时处理。

## 触发条件

- Frida spawn 启动 App 后进程在某个 native 库加载后立刻被杀；`android_dlopen_ext` 日志可定位到该库。
- 该库的 `JNI_OnLoad` 从未被调用（日志缺失），证明检测在 `.init`/`.init_array`。
- 设备可读取 `/apex/com.android.runtime/bin/linker64`（root/adb）以计算 `call_constructors` 偏移。
- 检测线程通过 `pthread_create` 启动且入口函数位于检测库内（偏移过滤可确认）。

## 利用步骤

1. Hook `android_dlopen_ext`，打印 onEnter/onLeave 的库路径；确认进程在哪个库加载后终止（原文为 libmsaoaidsec.so）。
2. 在 onLeave 打印该库 `JNI_OnLoad` 地址；若日志中不出现，判定检测在 `.init_array`。
3. `adb pull /apex/com.android.runtime/bin/linker64`，用 `objdump -t | findstr call_constructors` 或 IDA 取得 `soinfo::call_constructors` 偏移（原文 0x50cf8）。
4. 在 `android_dlopen_ext` onEnter 命中检测库时，`Interceptor.attach(linker64.base+offset)`；在 `call_constructors` onEnter 里 `Process.findModuleByName` 拿到检测库 base，`Interceptor.replace(base+检测函数偏移, 空 NativeCallback)`，然后 detach。
5. 先用 libc `pthread_create` onEnter 打印 `args[2]`，过滤落在检测库偏移范围内的线程入口地址（原文 sub_1B8D4），IDA 交叉引用找到其创建包装函数（原文 sub_1B924）。
6. 将包装函数替换为空后运行；日志中可见 `hook_sub_1b924 >>> replace`，随后库继续加载、进程不再被杀，Frida 保持存活。

## PoC

```js
function hook_dlopen() {
  Interceptor.attach(Module.findExportByName(null, "android_dlopen_ext"), {
    onEnter(args) {
      this.name = args[0].readCString();
      if (this.name && this.name.indexOf("libmsaoaidsec.so") >= 0) hook_call_constructors();
    },
    onLeave() {
      if (this.name && this.name.indexOf("libmsaoaidsec.so") >= 0)
        console.log("JNI_OnLoad:", Module.getExportByName(this.name, "JNI_OnLoad"));
    }
  });
}

function hook_call_constructors() {
  const base = Module.getBaseAddress("linker64");
  const fn = base.add(0x50cf8);   // __dl__ZN6soinfo17call_constructorsEv，按设备 linker64 重新定位
  const listener = Interceptor.attach(fn, {
    onEnter() {
      const m = Process.findModuleByName("libmsaoaidsec.so");
      if (m) {
        // 线程创建包装函数偏移（先用 pthread_create 的 args[2] 过滤定位）
        Interceptor.replace(m.base.add(0x1B924), new NativeCallback(function () {}, "void", []));
        listener.detach();
      }
    }
  });
}

function hook_pthread_create() {
  Interceptor.attach(Module.findExportByName("libc.so", "pthread_create"), {
    onEnter(args) { console.log("thread start:", args[2]); }   // 与库 base 相减过滤出检测线程入口
  });
}

setImmediate(hook_dlopen);
```

## 变体与关联

- 与 [[mobile-android-frida-detection-florida-dlopen-delete-detector-so]] 的区别：该卡用 `android_dlopen_ext` 定位检测库后靠 root 删除 SO 或 nop JNI_OnLoad；本卡针对检测发生在 `.init_array`、删除/onLeave 注入已太晚的场景，用 linker64 的 `call_constructors` 抢时序。
- 与 [[mobile-android-frida-antidebug-dlsym-fake-pthread-create-offset-patch]]、[[mobile-android-native-frida-antidebug-thread-bypass]] 的关系：那两张卡分别处理 pthread_create 的 dlsym 取址伪装与运行期检测线程定位/替换；本卡补充“检测线程在构造函数阶段启动时的注入时机”这一前置原子。
- 与 [[mobile-android-frida-ptrace-slot-antidebug-spawn-resume]] 的关系：后者解决 Frida 自身 attach 被 ptrace 占位拦截的问题，本卡解决注入后抢在检测线程启动前完成替换。
- 边界：linker 偏移随版本变化；检测在更早阶段或存在多层校验时需组合处理；对 linker hook 可能被反注入检测。

## 检测与防御

- **检测**：Frida 对 linker64 的 `call_constructors` 下断点/hook（可通过 linker 完整性校验、对 linker 段做 CRC、检测 Interceptor 特征）；检测库在构造函数阶段即启动线程本身降低被 hook 窗口。
- **加固**：把检测提前到更早阶段并多层化；对关键函数做内联/去符号，减少偏移可定位性；校验 linker64 与自身内存完整性；检测 Frida 线程/端口/maps 的多种特征并用独立进程交叉监控。
- **审计**：关注 App 中随包检测库的 `.init_array` 与 `pthread_create` 调用；分析时先用 dlopen 日志与 JNI_OnLoad 是否出现判定检测阶段，再选择删除、nop 或时序注入策略。
