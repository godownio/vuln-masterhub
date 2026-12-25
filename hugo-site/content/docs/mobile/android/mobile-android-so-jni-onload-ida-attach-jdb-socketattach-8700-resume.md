---
id: mobile-android-so-jni-onload-ida-attach-jdb-socketattach-8700-resume
title: 调试 Android SO 的 .init_array / JNI_OnLoad 时机：am start -D 后先 IDA attach 停在 libc，再用 monitor 选进程 + jdb SocketAttach 8700 恢复运行
type: scenario
domain: mobile
path: mobile/android
technique: android-so-jni-onload-ida-attach-then-jdb-resume
tags:
- mobile
- android
- ida
- jdb
- jdwp
- native
- so
- jni-onload
- init-array
- remote-debug
- adb
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1341
  verified_at: '2026-12-17T02:23:28+08:00'
  notes: 已对照原文全文与 31 张图片核对：android_server/adb forward 23946、aapt 取包名、am start -D、先 IDA attach 停在 libc 再 monitor 选进程 + jdb SocketAttach 8700 恢复顺序、Debugger Options 勾 Suspend on library load/unload 与图 18-24 一致
url: /docs/mobile/android/mobile-android-so-jni-onload-ida-attach-jdb-socketattach-8700-resume/
draft: false
kb_aliases:
- IDA 先 attach jdb 后恢复运行
- jdb -connect com.sun.jdi.SocketAttach 8700
- am start -D 调试 so
- monitor 选进程 JDWP 端口
- JNI_OnLoad 断点
- Suspend on library load/unload
---

## 一句话结论

要在 Android `.so` 的 `.init_array`/`JNI_OnLoad` 阶段下断（库还没加载完），用真机/root 环境：push 并运行 `android_server` + `adb forward tcp:23946 tcp:23946`；`aapt dump badging` 拿包名与 launcher Activity 后 `adb shell am start -D -n <pkg>/.MainActivity` 让 App 停在 “Waiting For Debugger”；**先让 IDA attach**（Debugger Options 勾 `Suspend on library load/unload`，进程停在 libc），再用 SDK 的 `monitor`（ddms 继任者）选中目标进程看到 JDWP 端口 8700，最后 `jdb -connect com.sun.jdi.SocketAttach:hostname=localhost,port=8700` 让 App 恢复运行——IDA 随即在库加载 / `JNI_OnLoad` 处断下，可继续在 `RegisterNatives`、`.init_array` 函数、`eq` 上下断。

## 原理

- **`am start -D`**：以 debug 模式启动 Activity，App 显示 “Waiting For Debugger”，即等 JDWP 调试器连接后才继续跑；此时进程已起、但 Java 代码未执行、`System.loadLibrary`/`JNI_OnLoad` 也还没跑。
- **`android_server`**：IDA 的 Android 调试代理（放在 `/data/local/tmp`，`chmod` 后运行，默认监听 23946），`adb forward tcp:23946 tcp:23946` 把端口转到本机，IDA 用 Remote Linux debugger attach 到目标进程（ptrace）。
- **为什么顺序是「先 IDA attach，再 jdb 恢复」**：`am start -D` 后进程处于等待调试器的挂起状态；IDA attach 后进程仍等待 JDWP。如果先让 jdb 连接让程序恢复跑，`.init_array`、`JNI_OnLoad` 早就执行完了，断点来不及下。所以要：IDA attach（此时停在 libc/loader）→ 再用 monitor + jdb 触发恢复 → IDA 在 loader 断下后再在 `JNI_OnLoad` / `.init_array` 函数下断（或提前勾选 `Suspend on library load/unload` 让 IDA 在加载 so 时自动断）。
- **monitor（ddms）**：SDK 27 起 ddms 换成 `$ANDROID_SDK/tools/monitor`；在 Devices 面板能看到进程列表，选中目标进程即知它的 JDWP 端口（如 8604/8700），打开 monitor 的行为等价于让 adb 把该端口转发到本机。
- **jdb**：JDK 自带命令行调试器，`jdb -connect com.sun.jdi.SocketAttach:hostname=localhost,port=8700` 连上 JDWP 后 App 即从 “Waiting For Debugger” 恢复运行。
- **Debugger Options**：IDA attach 前在 `Debugger → Debugger options` 勾选 `Suspend on library load/unload`（事件），这样 so 一加载就停、能在 `JNI_OnLoad` / `RegisterNatives` / `.init_array` 函数设断；可同时勾 `Thread start/exit`、`Debugging message` 日志。
- **与 x86 模拟器版差异**：本篇是 ARM 真机（已 root，Android 8.0）+ `android_server` + `jdb` 恢复；模拟器 + `android_x86_server` + JEB debugger 恢复的写法见关联卡。

## 触发条件

- 已 root 的 Android 真机（能运行 `android_server`、`adb forward`）；IDA 含对应架构的 `dbgsrv`；本机有 adb、aapt、JDK（jdb）、Android SDK `monitor`。
- APK 的 `android:debuggable="true"`（或可调试的 crackme/测试包）；`am start -D` 可让 App 停在 Waiting For Debugger。
- 目标 so 未加壳或壳的反调试已绕过；需要在库加载前/`JNI_OnLoad`/`.init_array` 断点。

## 利用步骤

1. `adb push android_server /data/local/tmp` → `adb shell` → `su` → `chmod 775 /data/local/tmp/android_server` → 运行 `./data/local/tmp/android_server`；另开终端 `adb forward tcp:23946 tcp:23946`。
2. `aapt dump badging target.apk | grep launchable-activity` 拿包名与 launcher Activity（例 `com.zhuotong.crackme/.MainActivity`）。
3. `adb shell am start -D -n com.zhuotong.crackme/.MainActivity`，手机出现 Waiting For Debugger。
4. IDA：`Debugger → Process options` 填 Hostname `127.0.0.1`、Port `23946`（或直接 attach 时填）；`Debugger options` 勾 `Suspend on library load/unload`；`Debugger → Attach to process` 选目标进程（此时断在 libc）。
5. 打开 `$ANDROID_SDK/tools/monitor`，在 Devices 列表选中目标进程（图标变红/显示 JDWP 端口 8700）。
6. 终端执行 `jdb -connect com.sun.jdi.SocketAttach:hostname=localhost,port=8700`，App 恢复运行。
7. IDA 会在库加载 / `JNI_OnLoad` 处停下：在 `RegisterNatives` 处看 `JNINativeMethod` 三参数（name/signature/fnPtr），在真实校验函数（如 `eq`）下断，输入 24 个字符触发后 dump keystream/S 盒等。

## PoC

```bash
adb push android_server /data/local/tmp
adb shell "su -c 'chmod 775 /data/local/tmp/android_server; /data/local/tmp/android_server'"
adb forward tcp:23946 tcp:23946

aapt dump badging target.apk | grep launchable-activity
adb shell am start -D -n com.zhuotong.crackme/.MainActivity   # Waiting For Debugger

# IDA: Process options 127.0.0.1:23946; Debugger options 勾 Suspend on library load/unload; Attach to process
$ANDROID_SDK/tools/monitor        # 选中目标进程 -> 看到 JDWP 端口 8700
jdb -connect com.sun.jdi.SocketAttach:hostname=localhost,port=8700   # App 恢复运行
```

## 变体与关联

- 模拟器 x86 + `android_x86_server` + JEB debugger 恢复：[[mobile-android-ida-remote-debug-so-x86-server]]
- 需要先绕过调试检测/重打包崩溃：[[mobile-android-mprop-ro-debuggable-avoid-repack-antidebug-bypass]]、[[mobile-android-apk-debuggable-repack-jadx-attach]]
- 断在 `JNI_OnLoad` 后看 `RegisterNatives` 与 `.init_array` 解密：[[mobile-android-jni-registernatives-static-real-function-locate]]、[[mobile-android-so-init-array-xor-decode-registernatives-name-sig]]
- 变体：不装 monitor 也可用 `adb jdwp` 列出可调试进程 PID，`adb forward tcp:8700 jdwp:<pid>` 手动转发后同样用 jdb 连接。

## 检测与防御

- 逆向侧：`android_server` 架构/版本要与设备匹配；IDA 与 jdb 的先后顺序不能反；老 app 需要低版本 Android；attach 不上先看 `ptrace` 反调试与 `ro.debuggable`。
- 防护侧：release 关 `debuggable`、检测 JDWP/调试器（`Debug.isDebuggerConnected`、`TracerPid`、端口扫描）、so 加壳与反调试；关键校验放服务端。
- 检测：设备上出现 `/data/local/tmp/android_server` 进程、23946 端口转发、`am start -D` 启动记录，均为逆向调试特征。
