---
id: mobile-android-unity-il2cpp-metadata-api-route-recovery
title: Unity IL2CPP 游戏 App 抓包见接口但包内无关键字时，用 Il2CppDumper 从 global-metadata.dat 还原 Web API 路由与参数字段
type: scenario
domain: mobile
path: mobile/android
technique: unity-il2cpp-metadata-api-route-recovery
tags:
- android
- unity
- il2cpp
- apk
- api-discovery
- reverse
- il2cppdumper
- pentest
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1140
  verified_at: '2026-12-13T09:27:12+08:00'
  notes: 已对照原文与17张图片核对：metadata文件头、Il2CppDumper命令与产物、script.json路由与dump.cs签名均一致；查重为不同利用链（符号恢复vs接口路由提取），保留
url: /docs/mobile/android/mobile-android-unity-il2cpp-metadata-api-route-recovery/
draft: false
kb_aliases:
- Unity IL2CPP 接口提取
- global-metadata.dat 路由
- script.json 接口路径
- stringliteral.json base URL
- Il2CppDumper 找接口
- APK 反编译搜不到接口关键字
---

## 一句话结论

Unity IL2CPP 打包的 App 在抓包中能看到 HTTP 接口、但反编译 dex/资源搜不到接口路径或域名时，这些字符串通常保存在 `assets/bin/Data/Managed/Metadata/global-metadata.dat` 与 `lib/<abi>/libil2cpp.so` 中；用 Il2CppDumper 解析二者生成 `script.json`、`stringliteral.json` 与 `dump.cs`，即可恢复完整接口路由、服务器 base URL 以及方法参数名，把黑盒抓包升级为带接口清单的定向测试。

## 原理

- Unity 用 Mono 打包时保留 `Assembly-CSharp.dll`，ILSpy/dnSpy 可直接反编译；用 IL2CPP 打包时 C# 先转 C++ 再编译为原生机器码（Android 为 `libil2cpp.so`），托管层代码与字符串不再出现在 dex 中。
- 但 IL2CPP 运行时仍需反射、序列化所需的类名、方法名、字段与字符串常量，这些元数据保存在 `global-metadata.dat`。业务代码里的 HTTP 路由、接口路径、生产/测试 base URL 通常以字符串常量形式存在，因此在 `global-metadata.dat` 中能直接搜到接口域名关键字。
- Il2CppDumper 读取 `libil2cpp.so` 与 `global-metadata.dat`，把元数据中的类型/方法/字符串与 so 中的地址关联起来：`script.json` 为方法地址与字符串（含路由）映射，`stringliteral.json` 汇总全部字符串常量，`dump.cs` 为带参数签名的类/方法定义。
- 由于业务 HTTP 封装方法的签名被保留（例如 `GetCommonActivity(string id)`），路由关键字与参数名可以一一对应；攻击者无需动态调试即可推出接口所需参数，构造请求。
- 为什么有效：接口清单与域名属于客户端运行必需的数据，为让客户端能调用后端，它们必须以明文（或可逆）形式存在于元数据中；加密只能提高门槛，不能消除。

## 触发条件

- 目标 App 为 Unity IL2CPP 打包：APK 内存在 `lib/<abi>/libil2cpp.so` 与 `assets/bin/Data/Managed/Metadata/global-metadata.dat`。
- 抓包可见业务接口，但 jadx/资源反编译搜不到接口路径或域名（业务逻辑整体在 Unity 层）。
- `global-metadata.dat` 未加密（标准文件头 `AF 1B B1 FA 18`），或加密后可先解密（见关联卡）。
- 攻击者能获取 APK 并离线运行 Il2CppDumper（或 GUI 版）。

## 利用步骤

1. 解包 APK，在 `assets/bin/Data/Managed/Metadata/` 找到 `global-metadata.dat`，在 `lib/<abi>/` 找到 `libil2cpp.so`。
2. 十六进制查看 `global-metadata.dat` 前 5 字节，正常为 `AF 1B B1 FA 18`；不是则需先处理加密/头破坏。
3. 运行 `Il2CppDumper.exe input\libil2cpp.so input\global-metadata.dat output`，控制台会打印 Metadata Version 与 IL2CPP 版本（本例为 27 / 27.1）。
4. 产物：`DummyDll/`、`dump.cs`、`il2cpp.h`、`script.json`、`stringliteral.json`。
5. 在 `script.json` 中按 Address/Value 检索路由字符串（本例出现 `jpm/config/common-activity`、`jpm/relief/free-coin`、`jpm/user/export-award2`、`home/share-info` 等）；在 `stringliteral.json` 中检索服务器 base URL（生产、测试、内网 10.x 与 127.0.0.1 等地址均可能泄露）。
6. 以路由关键字在 `dump.cs` 中定位方法签名，得到参数名与类型；例如 `GetCommonActivity(string id)` 说明 common-activity 接口需要 `id` 参数。
7. 结合抓包得到的登录态（uid/session 等），对恢复出的接口清单做批量重放、改参、越权与并发测试。

## PoC

无 PoC（原文未提供可执行脚本）。关键命令：

```
Il2CppDumper.exe input\libil2cpp.so input\global-metadata.dat output
# 校验 metadata 文件头
head -c 5 global-metadata.dat | xxd   # 正常应为 af1bb1fa18
```

## 变体与关联

- Mono 打包：直接取 `Assembly-CSharp.dll` 用 dnSpy/ILSpy 反编译，无需 dump。
- metadata 加密/文件头被改：先沿 `LoadMetadataFile` 调用链还原解密再交给 Il2CppDumper（见关联的加密 metadata 还原卡）。
- 动态路线：Frida 在运行时打印字符串与 HTTP 客户端参数，与静态 dump 互补。
- dump 出的接口清单可继续用于废弃接口测试与马甲包跨包接口碰撞（见关联卡）。

## 检测与防御

- 不要把生产/测试/内网 base URL 与完整路由清单硬编码进客户端；接口应由网关按需签发，且每个接口在服务端独立鉴权。
- 对 metadata 加密/混淆可提高逆向门槛，但无法阻止确定攻击者；核心防线是服务端资源级鉴权、参数校验与幂等。
- 监控异常枚举：单账号短时间访问大量历史/隐藏接口、遍历 id 参数等行为可告警。
