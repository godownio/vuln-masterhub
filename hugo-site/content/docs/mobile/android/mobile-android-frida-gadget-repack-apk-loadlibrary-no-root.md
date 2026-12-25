---
id: mobile-android-frida-gadget-repack-apk-loadlibrary-no-root
title: 免 root 用 Frida：apktool 重打包把 libfrida-gadget.so 装进 APK，smali 注入 System.loadLibrary("frida-gadget") 并补 INTERNET 权限，重签名后启动即监听 27042（或 objection patchapk）
type: scenario
domain: mobile
path: mobile/android
technique: frida-gadget-repack-apk-loadlibrary-no-root
tags:
- android
- frida
- frida-gadget
- apk-repack
- apktool
- no-root
- smali
- hook
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1459
  verified_at: '2026-12-21T06:16:12+08:00'
  notes: '已对照原文核对：apktool 反编译、lib/armeabi/libfrida-gadget.so、smali System.loadLibrary("frida-gadget")、INTERNET 权限、apktool b 重编译、启动日志 Frida: Listening on TCP port 27042、objection patchapk 兼容性差评价均与原文一致；作者名/应用名未入卡，domain=mobile 与 path 首段一致。未实机重打包验证。'
url: /docs/mobile/android/mobile-android-frida-gadget-repack-apk-loadlibrary-no-root/
draft: false
kb_aliases:
- frida gadget 重打包
- 免 root frida
- frida-gadget loadLibrary
- objection patchapk
- 'Frida: Listening on TCP port 27042'
- 无 root 注入 frida gadget
---

## 一句话结论

无 root 设备上跑不了 frida-server，可以把 frida-gadget（libfrida-gadget.so）随 APK 重打包注入：apktool 反编译，把对应 ABI 的 gadget 放进 `lib/<abi>/`，在 Application 或入口 Activity 的 smali 里注入 `System.loadLibrary("frida-gadget")`，补 `INTERNET` 权限（gadget 默认监听 TCP 27042 需要网络权限），回编译并重签名安装；启动后日志出现 `Frida: Listening on TCP port 27042` 即注入成功。objection 的 `patchapk -s` 可自动完成同样流程（原文评价兼容性较差）。

## 原理

- frida-server 需要 root 在设备上运行；无 root 时只能把 frida-gadget 当作普通 native 库随 APP 进程加载——gadget 是 Frida 的嵌入式 runtime，进程加载它后就会监听 27042 端口（或按配置文件自动加载脚本）。
- 加载点在 smali 中注入（选 Application 类或 Activity 入口，加载时机越早越好）：
  ```
  const-string v0, "frida-gadget"
  invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
  ```
- gadget 默认 listen 模式监听 27042；无 root 下经 `adb forward tcp:27042 tcp:27042` 转发，PC 端用 frida 连 `127.0.0.1:27042`。
- AndroidManifest 需要 `<uses-permission android:name="android.permission.INTERNET" />`，否则 gadget 的 socket 监听可能失败（原文第 4 步）。
- 前提：无壳 APP（有壳需先脱壳）；重签名会改变 APK 签名，带签名校验/完整性校验的 APP 会失败；gadget 版本与 PC 端 frida 版本一致、ABI 匹配。

## 触发条件

- 目标设备无 root，无法运行 frida-server。
- APK 无加固/无签名校验（或已脱壳、能绕过签名校验），允许重打包安装。
- 能拿到与目标 ABI 匹配的 frida-gadget `.so`，PC 端 frida 版本与之一致。

## 利用步骤

1. `apktool d test.apk -o test` 反编译。
2. 下载对应版本 frida-gadget 的 `.so`（如 arm32 用 `libfrida-gadget.so`），放到 `lib/armeabi/`（目录名按目标 ABI，原文为 `/lib/armeabi/libfrida-gadget.so`）。
3. 在 Application 类或入口 Activity 的 smali 中插入 `System.loadLibrary("frida-gadget")` 的加载代码。
4. AndroidManifest 加 `INTERNET` 权限。
5. `apktool b -o newtest.apk test/` 回编译，重签名后安装。
6. 启动 APP，logcat 看到 `Frida: Listening on TCP port 27042`；`adb forward tcp:27042 tcp:27042`，PC 端用 frida 连接 gadget 并加载脚本。
7. 或 `pip3 install -U objection` → `objection patchapk -s yourapp.apk` 自动注入（原文：兼容性较差，不是很推荐）。

## PoC

smali 注入（原文）：

```smali
const-string v0, "frida-gadget"
invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
```

manifest 权限：

```xml
<uses-permission android:name="android.permission.INTERNET" />
```

命令流程：

```bash
apktool d test.apk -o test
cp libfrida-gadget.so test/lib/armeabi/libfrida-gadget.so
# 编辑 smali 注入 loadLibrary；编辑 AndroidManifest.xml 加 INTERNET 权限
apktool b -o newtest.apk test/
# apksigner sign ... newtest.apk（重签名）
adb install -r newtest.apk
adb logcat | grep Frida   # Frida: Listening on TCP port 27042
adb forward tcp:27042 tcp:27042
```

## 变体与关联

- [[mobile-android-unity-il2cpp-frida-gadget-infinite-revival]]（gadget script 模式 + 配置 JSON 的改包场景，同样是 APK 重打包注入 gadget）
- [[mobile-android-frida-ptrace-slot-antidebug-spawn-resume]]（有 root 时用 spawn 模式绕过 ptrace 占坑）
- 变体：在 `libfrida-gadget.config` 里配置 script 模式可让 gadget 启动即自动加载脚本（免 PC 连接）。
- objection patchapk 自动注入（兼容性较差）。

## 检测与防御

- 客户端：校验 APK 签名/完整性，检测 `libfrida-gadget.so`、`frida-gadget` 字符串、27042 端口与 Frida 特征。
- 服务端：设备完整性/Play Integrity 校验，不信任客户端环境。
