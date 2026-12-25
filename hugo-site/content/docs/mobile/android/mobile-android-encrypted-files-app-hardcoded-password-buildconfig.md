---
id: mobile-android-encrypted-files-app-hardcoded-password-buildconfig
title: 加密文件 App 用户密文取证：反编译 APK 从调用点硬编码常量取口令，解密用户文件还原信息
type: scenario
domain: mobile
path: mobile/android
technique: android-encrypted-files-app-hardcoded-password-recovery
tags:
- android
- apk
- forensics
- encryption
- hardcoded-password
- buildconfig
- mobile
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1144
  verified_at: '2026-12-13T10:39:34+08:00'
  notes: 已对照原文与23张图核对：包名 com.zs.filecompress、FileCompress 目录 6 个密文、mm.txt 解出 15599555555、重要.txt 解出容器密码均属实；已修正口令来源为 MainActivity 中 mDialog4SingleFilePassword(file2, "1!8Da9Re5it2b3a") 的字符串字面量（BuildConfig.FLAVOR 仅用于设置输入框文本，非口令来源）
url: /docs/mobile/android/mobile-android-encrypted-files-app-hardcoded-password-buildconfig/
draft: false
kb_aliases:
- FileCompress 硬编码密码
- 加密软件口令硬编码
- 手机加密文件取证
- FileCompress 密码逆向
- APK 硬编码口令解密文件
- 用户加密容器口令找回
---

## 一句话结论

检材里存在明显由某个"文件加密"类 App 产生的密文（本例包名 `com.zs.filecompress`，密文落在 `/media/0/FileCompress/` 下的多个 `.txt`），需要口令时先别爆破：把该 App 的 APK 取出来反编译，其加密入口往往把固定口令硬编码在常量（方法实参字符串字面量、`BuildConfig` 字段等）里（本例 MainActivity 在写入文件后调用 `mDialog4SingleFilePassword(file2, "1!8Da9Re5it2b3a")`，口令以字符串字面量写死），用它解密 `mm.txt` 即得机主另一个手机号，再解压 `重要.zip` 中的 `重要.txt` 得到容器密码——用户自认为"加密"的文件，其密钥可能就躺在客户端里。

## 原理

- **本地加密的口令必须触手可及**：这类"一键加密文件"App 面向普通用户，口令要么由用户输入，要么内置固定值；若产品设计为固定口令（本例），APK 中必然存在该字符串或其派生值，否则 App 自己无法解密。
- **硬编码位置**：常见于加解密方法的字符串字面量实参（本例 `mDialog4SingleFilePassword(file2, "1!8Da9Re5it2b3a")`）、`static final String` 常量、`BuildConfig` 编译期字段、`strings.xml`/assets 配置；jadx 反编译后搜索加密入口 Activity 的参数来源即可。
- **密文载体**：加密文件按 App 约定落在外部存储的固定目录（本例 `/media/0/FileCompress/`），文件名保持原样；用反编译得到的口令+App 的加密格式（或直接调用 App 的加解密实现/在线工具复现）即可还原内容。
- **取证价值**：用户加密的往往正是"不想被看到"的信息（备用手机号、容器密码、名单表格等），解开即可推进后续取证；本例由 `mm.txt` 得到第二手机号，由 `重要.txt` 得到加密容器密码。

## 触发条件

- 检材中存在某加密 App 的密文文件，且能确定对应 App 包名（文件路径、应用列表、文件关联）。
- 能提取该 App 的 APK（`/data/app/<pkg>-*/base.apk`、备份、安装包残留或应用商店同版本）。
- 口令为客户端硬编码（而非用户输入或服务端下发）；APK 可反编译（未加固或已脱壳）。
- 仅限授权取证。

## 利用步骤

1. 在检材中定位密文目录与文件（本例 `FileCompress/` 下 6 个 `.txt`），从文件路径/应用列表确定加密软件包名 `com.zs.filecompress`。
2. 提取对应 APK：从 `/data/app/`、应用备份或同版本安装包获取；记录版本号以便复现算法。
3. jadx 反编译，定位加密入口 Activity（本例 MainActivity 中调用加密/解密逻辑），追踪密码参数来源：本例为写入文件后调用 `mDialog4SingleFilePassword(file2, "1!8Da9Re5it2b3a")` 的字面量实参；其他 App 也常见于 `BuildConfig`、常量或资源字符串。
4. 用取得的密码（本例 `1!8Da9Re5it2b3a`）按 App 的加密格式解密目标文件；若格式不明，可逆向加解密方法或用同版本 App 的导出功能复现。
5. 按需串联结果：解出的文本中出现备用手机号、服务器密码、容器密码等，继续解开 `重要.zip`/加密容器等下一层。
6. 在报告中注明密码来源（APK 硬编码字段）与解密链路，保留原始密文与哈希。

## PoC

无通用 PoC（加密格式因 App 而异）。定位硬编码口令的最小步骤：

```text
1) 反编译：jadx-gui <pkg>.apk
2) 全局搜索加密入口：MainActivity → onEncrypt/onDecrypt 调用链
3) 查看密码实参来源：本例 mDialog4SingleFilePassword(file2, "1!8Da9Re5it2b3a") 直接以字面量传密码
4) 以该字符串作为密码解密 /media/0/FileCompress/ 下的密文文件
```

本例结果：`mm.txt` 解密后为"我的另外一个号：15599555555"；`重要.txt` 解密后给出手机内重要容器的密码。

## 变体与关联

- **恶意 App 的加密配置**：同为"从 APK 硬编码取密钥"，但目标为窃密 C2 配置，见 [[mobile-android-apk-aes-hardcoded-config-mail-decrypt]]。
- **应用私密数据的加解密逆向**：Android 应用本地加密/密钥生成逻辑可结合 [[mobile-android-okhttp-requestcrypto-aes-cbc-hook-native-static-key-ida]] 等动态分析方法。
- **用户口令为非硬编码时**：回到字典/暴力或社会工程方向，硬编码路径不成立；若口令由设备指纹派生，需要复刻派生算法。
- **边界**：加固/白盒化的 App 反编译可能拿不到明文常量，需脱壳或动态 hook；不同版本 App 的密码可能随构建变化（`BuildConfig.FLAVOR` 在 CI 中可被改写），要使用与密文同期的版本。

## 检测与防御

- **产品侧**：加密文件应使用用户口令 + KDF/盐派生密钥，不要把固定口令编译进 APK；密钥/口令不应出现在 `BuildConfig`、常量或资源中。
- **取证侧**：优先从 APK 常量、资源、`BuildConfig` 排查口令；确认版本与密文同期；对解密结果保留校验。
- **用户侧**：不要依赖"应用自带加密"保护敏感文件，重要数据使用可信的全盘/容器加密（强口令）。
