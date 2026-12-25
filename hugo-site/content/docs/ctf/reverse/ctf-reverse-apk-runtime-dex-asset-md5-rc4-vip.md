---
id: ctf-reverse-apk-runtime-dex-asset-md5-rc4-vip
title: APK 运行时释放 yongye.dex 的提取 + assets 内 MP3 MD5 前缀作 RC4 密钥解出 VIP 码
type: scenario
domain: ctf
path: ctf/reverse
technique: runtime-dex-release-asset-md5-rc4-key
tags:
- ctf
- reverse
- apk
- android
- dex
- rc4
- dynamic-analysis
- asset-hash
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1016
  verified_at: '2026-12-10T01:11:49+08:00'
  notes: 已对照原文与图05/06核对：StubApp.attachBaseContext 经 splitPayloadFromDex 释放 yongye.dex 到 files 目录、DexClassLoader+RefInvoke 加载；checkVIP 用 music/qingtian.mp3 的 MD5 前6位作 RC4 key，vipcode 数组与 PoC 一致。未在设备上运行提取。
url: /docs/ctf/reverse/ctf-reverse-apk-runtime-dex-asset-md5-rc4-vip/
draft: false
kb_aliases:
- StubApp 释放 dex
- yongye.dex
- splitPayloadFromDex
- getAssetsFileMD5
- qingtian.mp3 RC4
- Task_get_vip
---

## 一句话结论

APK 的 `StubApp.attachBaseContext` 把 payload dex（`classes.dex`）释放到 `/data/user/0/<包名>/files/yongye.dex` 并用 `DexClassLoader` 动态加载，核心校验藏在释放出的 dex 里；运行时 pull 出该文件交 jadx，可见 `PlayFragment.checkVIP` 以 `assets/music/qingtian.mp3` 的 MD5 前 6 位为 RC4 密钥加密 VIP 码，离线用同一密钥 RC4 解密硬编码数组即得 `qjaidlhlf15621149463`。

## 原理

- **运行时释放 dex 绕过静态分析**：宿主 APK 的 `classes.dex` 只有壳/桩代码，`attachBaseContext` 里用 `FileUtils.splitPayloadFromDex` 从 APK 中拆分出真实 dex，写到 `getFilesDir()+"/yongye.dex"`，再通过 `RefInvoke`/`DexClassLoader` 加载并替换 `mClassLoader`。释放后的文件是普通 dex，落在应用私有目录，root 设备或 `adb shell run-as <包名>` 可直接 `cat`/`pull`。
- **密钥来自公开资源文件**：`checkVIP()` 调用 `FileUtils.getAssetsFileMD5(context, "music/qingtian.mp3").substring(0, 6)` 取内置 MP3 的 MD5 十六进制前 6 个字符作为 RC4 key（本题为 `92e3b9`）。MP3 随 APK 分发，任何人都能算出该 MD5，因此密钥等价于公开。
- **RC4 自逆**：`rc4Encrypt(key, input)` 在 native 层实现，但算法是标准 RC4；加密与解密同一运算，用相同 key 作用到 `vipCode` 字节数组即得明文。
- **细节**：`vipCode` 是 Java byte 有符号数组，脚本里需按 `i % 255` 转成无符号再 XOR（与 `& 0xFF` 有细微差别，照抄原文逻辑即可还原）。

## 触发条件

- APK 采用运行时释放 + 动态加载 dex 的壳（常见于加固/CTF 题），静态 jadx 看不到真实业务类。
- 可在设备/模拟器上运行 APK（root 或 debuggable 支持 run-as），并能访问应用私有目录 `files/`。
- 密钥派生只依赖 APK 内公开资源（如 assets 文件哈希），无需服务端参与。

## 利用步骤

1. 安装并启动 APK，等待壳完成 dex 释放。
2. 定位私有目录：`/data/user/0/<包名>/files/`（本题文件为 `yongye.dex`），root 或 `run-as` 下 pull 到本地。
3. jadx 打开释放出的 dex，定位校验类（本题 `com.example.wyy.ui.play.PlayFragment`）与 `checkVIP`。
4. 复刻密钥派生：计算 `assets/music/qingtian.mp3` 的 MD5，取前 6 个十六进制字符。
5. 用该 key 对 `vipCode` 数组做 RC4 解密，得到 VIP 码/flag。

## PoC

```python
from Crypto.Cipher import ARC4

vipcode = [79, -46, 102, -12, -14, 20, -63, 54, -104, 78, 93, -97, -124, -83, -108, 45, -81, 112, -46, -119]
vipcode = bytes([i % 255 for i in vipcode])

rc4 = ARC4.new(key=b'92e3b9')   # md5(qingtian.mp3)[:6]
print(rc4.encrypt(vipcode).decode())
# qjaidlhlf15621149463
```

## 变体与关联

- 取释放 dex 的其它方式：Frida `frida-dexdump`、`/proc/<pid>/maps` 找 dex 内存段 dump、hook `DexClassLoader` 构造器直接拿 dex 路径。
- 密钥派生变体：内置资源哈希、`Build`/设备信息、签名证书哈希（见 [[ctf-reverse-apk-signature-sha1-xor-key-hidden-flag]]）。
- 关联卡片：[[mobile-android-runtime-ciphertext-frida-dexdump-java-char-rc4-aes]]（运行时密文 + dex dump）、[[mobile-android-assets-dex-magic-naga-repatch-cache-dump]]（assets 中隐藏 dex 的处理）。

## 检测与防御

- 防护方：不要把关键校验与密钥放在可离线计算的资源/客户端；VIP 状态应由服务端签发并校验；对运行时释放 dex 的行为做完整性检测（应用私有目录出现 dex、动态 ClassLoader 加载外部 dex 都是可疑信号）。
- 分析方：先确认壳类型与释放路径，再决定 pull/内存 dump；密钥派生优先在反编译代码里找 `getAssets`/`getPackageInfo`/`MessageDigest` 组合。
