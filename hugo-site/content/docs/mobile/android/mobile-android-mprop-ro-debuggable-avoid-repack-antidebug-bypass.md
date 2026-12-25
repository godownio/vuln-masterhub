---
id: mobile-android-mprop-ro-debuggable-avoid-repack-antidebug-bypass
title: 加固 App 免重打包开调试：mprop 改 ro.debuggable=1 替代改 Manifest 重打包（避开 signal 11 崩溃），再绕过 Java 层 Debug.isDebuggerConnected
type: scenario
domain: mobile
path: mobile/android
technique: mprop-ro-debuggable-no-repack-isdebuggerconnected-bypass
tags:
- android
- anti-debug
- ro.debuggable
- mprop
- repack
- jdwp
- smali
- dex-header
- dynamic-analysis
- reverse
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1302
  verified_at: '2026-12-15T11:20:18+08:00'
  notes: 已对照原文与33张图逐张核对：乐固/StubShell 3.0（libshella-3.0.0.0.so，Android 4.4 Dalvik）脱壳历程，本卡手法/参数/弹窗文本/地址与图文一致；dedup 仅自身 exact 重复，其余为 related(new)；标题别名正文无比赛名；domain=mobile=path 首段；无 sources 字段无 CVE；原文仅描述测试环境未声明受影响版本，affected_versions 省略。
url: /docs/mobile/android/mobile-android-mprop-ro-debuggable-avoid-repack-antidebug-bypass/
draft: false
kb_aliases:
- mprop ro.debuggable
- 免重打包开启调试
- 重打包 signal 11 崩溃
- Debug.isDebuggerConnected 绕过
- 加固 App 动态调试
- init 注入 / Xposed 改调试开关
---

## 一句话结论

给加固 APK 重打包（加 `android:debuggable="true"`）来开 JDWP 调试，在本例触发壳崩溃（`signal 11 (SIGSEGV)`，fault addr 0x20，回溯到 `libc.so memset+44`）；替代方案是不改 APK，用 `mprop ro.debuggable 1`（或 init 注入 / Xposed）直接改系统属性开启全局可调试，避免重打包带来的签名/完整性异常；调试器接上后再绕过壳的 Java 层反调试 `Debug.isDebuggerConnected()`——可 patch smali 并重算 dex 头 `signature`/`checksum`，或在动态调试时直接改返回值（作者用后者）。

## 原理

- **为什么重打包会崩**：要改 `AndroidManifest.xml` 的 `android:debuggable` 必须重打包重签，会改变 APK 签名/内容；加固壳通常做签名校验或依赖原包环境，本例重打包后启动即 `signal 11`，栈回溯 `#00 pc 00022108 /system/lib/libc.so (memset+44)`、`#01 pc 0000afa7 <unknown>`，无法继续分析。
- **ro.debuggable 替代路径**：JDWP 可调试能力由系统属性 `ro.debuggable`（以及应用 debuggable 位）控制；`mprop` 通过运行时修改内存中的只读属性值把 `ro.debuggable` 置 1，无需改动 APK，因此不触发加固壳对签名/重打包的校验。同类思路还有 init 注入、Xposed 等服务端/系统层修改。
- **Java 层反调试**：壳入口在 `attachBaseContext`/`onCreate` 处调用 `Debug.isDebuggerConnected()`，为真则走 `Process.myPid()` + `Process.killProcess()` 杀进程（smali：`invoke-static {}, Lcom/android/...Debug;->isDebuggerConnected()Z` → `move-result v2` → `if-ne v2, v0, loc_xxx` 正常分支 → `invoke-static {v1}, Landroid/os/Process;->killProcess(I)V`）。
- **两条绕过路径**：
  1. 静态 patch：改 smali 条件/删检测代码，但改完 dex 必须同步修正 DEX 头 `signature`（SHA-1）与 `checksum`（adler32），否则校验失败；
  2. 动态修改返回值：在调试器里把 `isDebuggerConnected()` 的返回值/寄存器改成 0（作者用此方式，无须重打包或改 dex）。
- **为什么成立**：`ro.debuggable` 是属性服务里的全局开关，进程可调试性最终由系统判断；绕过调试检测只需让 Java 层开关返回 false。加固壳的重打包检测让“改 Manifest”这条路成本高，改系统属性是绕开它的常见替代。

## 触发条件

- 目标是带反重打包/反调试的加固 App（本文为乐固/StubShell 一类），重打包后无法启动或 `signal 11`。
- 设备已 root 或处于可注入环境（可运行 `mprop`、init 注入或 Xposed），能修改 `ro.debuggable`。
- 具备调试器（jdb/IDA 等）与动态调试手段；壳至少有一处 Java 层 `Debug.isDebuggerConnected()` 检测。

## 利用步骤

1. 先确认症状：重打包（加 debuggable、处理 public.xml 等）后启动崩溃，logcat 里可见 `SIGSEGV` 与 `libc.so memset` 回溯；放弃重打包路线。
2. 用 root 执行 `./mprop ro.debuggable 1`（或采用 init 注入 / Xposed 等替代），使进程无需 Manifest 即可被调试。
3. 启动目标 App，附加调试器，在壳 native 方法（如 `load`）下断点，确认不再被杀。
4. 若调试器仍被拒：定位 `Debug.isDebuggerConnected()` 调用点。方案一为动态改返回值（把 `move-result` 后的寄存器/分支改掉）；方案二为 patch smali 后重算并回填 DEX 头 `signature`/`checksum`。
5. 通过检测后继续断点分析壳的 load 等核心逻辑（如 DEX 解密 dump，见关联卡）。

## PoC

```bash
# 免重打包开启全局调试
./mprop ro.debuggable 1
```

反调试 smali 片段（壳入口，检测到调试器即杀进程）：

```smali
invoke-static {}, L.../Debug;->isDebuggerConnected()Z
move-result v2
if-ne v2, v0, :loc_1FA3C     # v0=0；未连接调试器才走正常分支
invoke-static {}, Landroid/os/Process;->myPid()I
move-result v1
invoke-static {v1}, Landroid/os/Process;->killProcess(I)V
```

（smali patch 后需修正 DEX header 的 SHA-1 signature 与 adler32 checksum；原文方案二为动态修改返回值，未给出完整 PoC 脚本。）

## 变体与关联

- **重打包可调试路线**：[[mobile-android-apk-debuggable-repack-jadx-attach]]（无加固或可绕过加固时的改 Manifest 重打包 + JDWP 附加）。
- **同类反调试绕过**：[[mobile-android-frida-antidebug-dlsym-fake-pthread-create-offset-patch]]（Hook dlsym 伪造 pthread_create）、[[mobile-android-native-antidebug-counter-selfcheck-patch]]（反调试计数自校验）、[[mobile-android-frida-ptrace-slot-antidebug-spawn-resume]]（ptrace 占坑 + spawn resume）。
- **后续脱壳**：[[mobile-android-odex-memory-dump-dex-reconstruct]]（同一文后续从 ODEX 内存还原 DEX）。
- **变体**：mprop 改属性 / init 注入 / Xposed 改 `Debug.isDebuggerConnected` 返回值 / smali 补丁 + DEX 头校验修复；壳若同时有 native 层调试检测（ptrace、/proc/self/status TracerPid）需叠加对应绕过。
- **边界**：新版 Android 对 `ro.debuggable` 修改更困难；壳若在 native 层检测 `ro.debuggable`/JDWP 或校验 APK 签名，仍需额外处理。

## 检测与防御

- 检测（应用/加固侧）：检查 `ro.debuggable`、`Debug.isDebuggerConnected()`、`Debug.waitingForDebugger()`、JDWP 端口与 `TracerPid`；校验 APK 签名/重打包痕迹；对关键检测做 native 侧复核。
- 加固侧：重打包触发崩溃只是“提高成本”，调试属性修改、Xposed/hook 都可绕过，应叠加入 native 检测与反调试计数自校验。
- 分析方：优先选用不改包的系统级调试开关方案，减少与加固壳的重打包/签名校验正面冲突。
