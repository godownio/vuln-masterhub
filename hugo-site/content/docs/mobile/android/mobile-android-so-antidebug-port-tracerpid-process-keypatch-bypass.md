---
id: mobile-android-so-antidebug-port-tracerpid-process-keypatch-bypass
title: Android .so 反调试三件套定位与绕过：.init_array/JNI_OnLoad 里的 IDA 端口 23946、TracerPid 与 *_server 进程扫描，改端口 + Keypatch jz→jnz
type: scenario
domain: mobile
path: mobile/android
technique: android-so-antidebug-port-tracerpid-procscan-keypatch-bypass
tags:
- android
- native
- so
- anti-debug
- ida
- keypatch
- jni-onload
- init-array
- tracerpid
- reverse-engineering
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1332
  verified_at: '2026-12-16T21:33:55+08:00'
  notes: 已对照原文全文与 21 张图核对：图02 MainActivity 调 myJNI.checkport()；图03 myJNI static loadLibrary("six") + native checkport；图04-05 .data.rel.ro.local/off_2E74 三项（aCheckport、"()Ljava/lang/String;"、sub_910）与 .init_array 段；图06 sub_910 popen("cat /proc/net/tcp |grep :5D8A")/fgets 4096/exit(0)/JNIEnv 返回"恭喜你,挑战成功!"/_stack_chk_guard；图07-08 .init_array:00002E88 dd offset thread_create；图09-10 thread_create→pthread_create→thread_function 读 /proc/%d/status 第6行 getnumberfor_str>0→exit(0)、sleep(1)；图11 JNI_OnLoad FindClass("demo2/jni/com/myapplication/myJNI")/SearchObjProcess/RegisterNatives 偏移860/off_2E74/1/失败与成功打印/返回65540；图12 SearchObjProcess popen("ps") 六个 strstr 特征；图13-14 Keypatch .text:0000084C jz 74 07→jnz 75 07 及 Save original instructions in IDA comment 均与卡片一致。affected_versions 留空正确（无版本声明，x86 为调试环境）。dedup 除自身外 top 候选为其它 Android .so 反调试/签名校验/IDA 调试卡（related），非同链。卡片无赛事名、无来源/URL。未实测。
url: /docs/mobile/android/mobile-android-so-antidebug-port-tracerpid-process-keypatch-bypass/
draft: false
kb_aliases:
- so 反调试绕过
- Android native 反调试 patch
- checkport 端口检测
- /proc/net/tcp :5D8A
- TracerPid 反调试
- SearchObjProcess 进程扫描
- android_server 进程检测
- Keypatch jz 改 jnz
- init_array 反调试
- JNI_OnLoad 反调试
---

## 一句话结论

Android .so 常用三类调试痕迹做反调试：IDA `android_server` 默认端口 23946（在 `/proc/net/tcp` 中 grep `:5D8A`）、`/proc/<pid>/status` 的 `TracerPid` 是否非 0、以及 `ps` 进程表里的 `android_server`/`gdbserver`/`gdb`/`android_ser` 等进程名；它们分别藏在 JNI 动态注册的 `checkport`、`.init_array` 提前拉起检测线程的 `thread_create/thread_function`、和 `JNI_OnLoad` 里的 `SearchObjProcess`。分析时从 `.init_array` 与 `.data.rel.ro.local` 的 `JNINativeMethod` 表定位，绕过只需改 IDA 调试端口 + 用 Keypatch 把条件跳转 `jz short loc_855`（74 07）改成 `jnz`（75 07）。

## 原理

- **检测 1：调试端口（`checkport` / `sub_910`）**：`popen("cat /proc/net/tcp |grep :5D8A", "r")`，`memset(&s, 0, 0x1000)` 后 `fgets(&s, 4096, result)`；只要 grep 有输出（`/proc/net/tcp` 存在处于 LISTEN 的 0x5D8A = 23946 端口）就 `exit(0)`。23946 是 IDA 的 `android_server`/`android_x86_server` 默认监听端口。未命中时通过 JNIEnv 函数返回字符串 `"恭喜你,挑战成功!"`；函数末尾有 `_stack_chk_guard` 栈保护。
- **检测 2：TracerPid（`thread_create` → `thread_function`）**：`.init_array`（`00002E88`）里有一项 `dd offset thread_create`，在 `JNI_OnLoad` 之前就执行：`thread_create` 调 `pthread_create(&t, 0, thread_function, 0)`（失败 `exit(1)`）；`thread_function` 里 `getpid()` 后 `sprintf(s, "/proc/%d/status", pid)`，循环 `fopen(s,"r")` → `fgets(&v9, 255, stream)` 读行，第 6 行（`v2=6; if(!--v2)`）调用 `getnumberfor_str(&v9)`，返回值 `> 0` 即 `exit(0)`（被调试时 `TracerPid` 非 0；原文称 TraceId），否则 `sleep(1)` 循环。
- **检测 3：调试器进程名（`SearchObjProcess`）**：`popen("ps", "r")`，`fgets(&haystack, 4096, stream)` 后对每行 `strstr` 匹配 `"android_server"`、`"gdbserver"`、`"gdb"`、`"fuyu"`、`"android_ser"`、`"and_"`，任一命中 `exit(0)`。
- **动态注册与定位（`JNI_OnLoad`）**：Java 层 `myJNI` 类 `System.loadLibrary("six")`，声明 `public static native String checkport();`；so 里没有 `Java_demo2_jni_com_myapplication_myJNI_checkport` 静态符号，因为函数用 `RegisterNatives` 动态注册。`JNI_OnLoad` 取 `JNIEnv`、`FindClass("demo2/jni/com/myapplication/myJNI")`，先调用 `SearchObjProcess()`，再用 `RegisterNatives(env, cls, off_2E74, 1)`（偏移 860 的 JNIEnv 函数）注册 1 个方法；失败打印 `register native method failed!`，成功打印 `---------JNI_OnLoad-----` 并返回 65540。`off_2E74` 位于 `.data.rel.ro.local` 段，`JNINativeMethod` 三项依次是 `"checkport"` 指针、`"()Ljava/lang/String;"` 指针、函数指针 `dd offset sub_910`。
- **为什么看 `.init_array`**：`.init_array` 的构造函数先于 `JNI_OnLoad` 运行，线程型反调试若只在 `JNI_OnLoad` 或 Java 层下断会漏掉；本例 `thread_create` 正是在 `.init_array` 中登记。
- **绕过原理**：
  - 端口检查：不用默认 23946 端口启动 `android_server`（换端口并在 IDA 远程调试设置里改对应端口），`grep :5D8A` 无输出即不触发。
  - 条件分支 patch：反调试判断被调试/命中进程就退出，逻辑上是“命中则跳转到退出”。用 Keypatch 在 `.text:0000084C` 把 `jz short loc_855`（编码 `74 07`）改成 `jnz short loc_855`（编码 `75 07`）反转条件，使命中时也不走退出路径；原文同时勾选“Save original instructions in IDA comment”在注释中保留原指令。
  - 类型边界：这些都只是本地状态检查 + 本地分支，无完整性校验时 patch 即过；若 so 对代码段做 CRC/哈希自校验，需改用 Frida hook（不改代码）。

## 触发条件

- 目标是 Android APK 的 native `.so`：Java 层声明 `native` 方法（原文 `checkport()`）并 `System.loadLibrary`，so 中无对应 `Java_*` 静态导出符号（动态注册）。
- so 内存在以下一种或多种反调试逻辑：
  - 读取 `/proc/net/tcp` 检查 23946/`0x5D8A` 端口；
  - 线程读取 `/proc/<pid>/status` 第 6 行判断 `TracerPid` > 0 则退出；
  - `popen("ps")`/读 `/proc` 进程表匹配 `android_server`、`gdbserver`、`gdb`、`android_ser` 等。
- 能静态分析 so（IDA/JEB）并把修改后的 so 装回/使用可 patch 的调试环境；或可改用 Frida 等动态绕过。
- 反调试仅依赖条件跳转、未做代码完整性/自校验；设备可运行对应架构的 `android_server`（原文为 x86 模拟器环境）。

## 利用步骤

1. JEB 反编译 Java 层：`MainActivity` 调用 `myJNI.checkport()`，`myJNI` 的 `static { System.loadLibrary("six"); }` 给出目标 so（libsix.so），`native checkport()` 给出要追的方法名。
2. IDA 打开 so：先搜 `checkport`/`Java_` 无符号；打开 Segments（View → Open subviews → Segments）看 `.data.rel.ro.local` 与 `.init_array` 段。
3. 在 `.data.rel.ro.local` 找到 `aCheckport`（`"checkport"`）、`"()Ljava/lang/String;"` 与 `dd offset sub_910`，确认 `JNINativeMethod` 表位于 `off_2E74`，`sub_910` 即 `checkport` 实现。
4. 查看 `JNI_OnLoad`：确认 `FindClass("demo2/jni/com/myapplication/myJNI")`、`SearchObjProcess()`、`RegisterNatives(..., off_2E74, 1)` 的调用；跟入 `SearchObjProcess` 看到 `popen("ps","r")` + 多个 `strstr` 进程名匹配 → `exit(0)`。
5. 查看 `.init_array`：看到 `dd offset thread_create`；跟入 `thread_create`（`pthread_create`）与 `thread_function`（`/proc/%d/status` 第 6 行 `getnumberfor_str > 0 → exit(0)`）。
6. 查看 `sub_910`：确认 `popen("cat /proc/net/tcp |grep :5D8A","r")` 命中即 `exit(0)`。
7. 绕过：启动 `android_server` 时改用非 23946 端口并在 IDA 远程调试配置中同步端口，避开端口检测；对条件跳转用 Keypatch：`.text:0000084C` 的 `jz short loc_855`（74 07）→ `jnz short loc_855`（75 07），应用 patch。
8. 重新附加调试（或按改后 so 启动），确认不再触发 `exit(0)`，可继续动态调试验证逻辑。

## PoC

反调试逻辑要点（据原文反编译，未在本机复跑）：

```c
// 1) checkport / sub_910：IDA android_server 默认端口 23946 = 0x5D8A
result = popen("cat /proc/net/tcp |grep :5D8A", "r");
if (result && fgets(&s, 4096, result))
    exit(0);                                  // 检测到调试端口即退出
// 否则返回 "恭喜你,挑战成功!"

// 2) .init_array -> thread_create -> pthread_create(..., thread_function, 0)
//    thread_function：读 /proc/<pid>/status，第 6 行（TracerPid）
sprintf(s, "/proc/%d/status", getpid());
v2 = 6;
while (!feof(stream)) {
    fgets(&v9, 255, stream);
    if (!--v2) {
        if (getnumberfor_str(&v9) > 0) exit(0);   // TracerPid != 0 → 被调试
        break;
    }
}

// 3) SearchObjProcess：ps 输出匹配调试器/框架进程名
stream = popen("ps", "r");
while (fgets(&haystack, 4096, stream)) {
    if (strstr(&haystack, "android_server") || strstr(&haystack, "gdbserver") ||
        strstr(&haystack, "gdb") || strstr(&haystack, "fuyu") ||
        strstr(&haystack, "android_ser") || strstr(&haystack, "and_"))
        exit(0);
}
```

Keypatch（凑 Patch 对话框原文参数）：

```
Address  : .text:0000084C
Original : jz  short loc_855    ; 74 07
Assembly : jnz short loc_855    ; 75 07
Patch    : 74 07 -> 75 07
```

## 变体与关联

- **JNI 动态注册定位**：[[mobile-android-jni-registernatives-static-real-function-locate]]（`JNI_OnLoad` → `JNINativeMethod{name,signature,fnPtr}`，本例 `off_2E74` 三项同理）。
- **IDA 远程调试准备**：[[mobile-android-ida-remote-debug-so-x86-server]]（`android_x86_server` 监听 23946 + `adb forward tcp:23946`；改端口即绕开本卡端口检测）。
- **其它 Android 反调试/反 Hook 绕过卡**：[[mobile-android-native-frida-antidebug-thread-bypass]]（`pthread_create` 线程替换）、[[mobile-android-so-antifrida-initproc-anchor-callsite-patch]]（`.init_proc` 调用点 patch）、[[mobile-android-frida-antidebug-dlsym-fake-pthread-create-offset-patch]]（dlsym 替换 pthread_create）、[[mobile-android-native-antidebug-counter-selfcheck-patch]]（反调试执行计数自校验）、[[mobile-android-mprop-ro-debuggable-avoid-repack-antidebug-bypass]]（`ro.debuggable`/`isDebuggerConnected`）、[[mobile-android-kernel-source-tracerpid-state-wchan-antidebug-bypass]]（内核源码改 TracerPid/wchan）。
- **变体检测点**：`/proc/self/status` 的 `TracerPid`、`ptrace(PTRACE_TRACEME)`、`Debug.isDebuggerConnected()`、读取 `/proc/self/maps` 查 frida/ xposed、检查 `android_server`/`gdbserver` 端口 23946/23947；绕过思路相同——定位后改条件跳转/返回值，或用 Frida hook 替代代码 patch。
- **有完整性校验时**：若 so 校验自身代码段哈希/CRC 或反调试计数与业务耦合，直接 Keypatch 会触发失败，应改用 Frida hook（`hook pthread_create`、`Interceptor.replace`）或同步伪造计数/校验值。

## 检测与防御

- **作为检测方的思路**：这三类信号本质是本地可观测状态——检查 `/proc/net/tcp` 是否存在 23946/23947 监听、`/proc/<pid>/status` 的 `TracerPid` 是否为 0、`/proc`/`ps` 是否有 `android_server`/`gdbserver`/`frida-server` 等；加固 App 可将其组合进 `.init_array`/JNI_OnLoad/子线程，并延迟/多点触发。
- **反绕过（增强）**：对检测代码页做完整性校验（哈希/CRC）、把反调试结果与业务解密/签名绑定、让检测在 `.init_array` 等早期阶段执行；但这些都只是提高逆向成本，客户端反调试无法作为安全边界。
- **真正的防御**：敏感逻辑放服务端或使用服务端可验证的签名/证明，不把“本地反调试”当唯一保护；针对 Android 调试面，合理使用 `android:debuggable=false`、混淆与完整性校验，并关注测试/发行构建的一致性。
- **对分析者**：先看 `.init_array`/`.init_proc` 与 `JNI_OnLoad`（不要只看 Java 层），再定位 `ps`、`/proc/net/tcp`、`/proc/*/status` 字符串与 `fork/pthread_create/popen` 调用；改端口 + patch 条件跳转是成本最低的静态绕过。
