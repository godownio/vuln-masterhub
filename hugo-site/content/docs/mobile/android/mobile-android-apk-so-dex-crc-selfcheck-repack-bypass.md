---
id: mobile-android-apk-so-dex-crc-selfcheck-repack-bypass
title: Android APK 内 so/dex CRC 自校验的边界：参考值取自 APK 自身，重打包后两侧同步更新导致校验失效
type: scenario
domain: mobile
path: mobile/android
technique: android-apk-crc-selfcheck-repack-bypass
tags:
- android
- reverse-engineering
- integrity-check
- crc
- repack
- apktool
- bypass
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1244
  verified_at: '2026-12-14T11:04:55+08:00'
  notes: 已对照原文核对：verifyLibs 对 so/dex 做 CRC 自校验、参考值取自 APK 自身 zip 条目、重打包后两侧同步更新导致校验失效，原文明确陈述并实测 patch so 后 apktool 重打包重签可运行。原文未给受影响版本，versions 未设。边界与签名校验补充说明合理。
url: /docs/mobile/android/mobile-android-apk-so-dex-crc-selfcheck-repack-bypass/
draft: false
kb_aliases:
- CRC 自校验绕过
- so/dex 完整性校验
- 重打包 CRC 同步
- 原地篡改检测
- APK 本地完整性校验边界
---

# 一句话结论

Android 应用在 `verifyLibs()` 一类函数里做「so/dex CRC 自校验」时，若参考值取自 APK 文件自身（zip 条目记录的 CRC）并与当前文件系统里文件的 CRC 比较，该检查只能发现对已安装文件的原地篡改：修改 so/dex 后用 apktool 重新打包并重签名，zip 条目 CRC 与文件 CRC 会同步更新、比较仍然相等，校验通过，因此这种本地 CRC 自校验不构成对重打包的有效防护。

# 原理

- **校验逻辑**：应用在启动时遍历各 ABI 的 `libfoo.so` 与 `classes.dex`，重新计算当前文件系统上这些文件的 CRC32，再与「从 APK 文件本身获取的 CRC」比较，不同则调用 `System.exit(0)` 退出。
- **参考值与被校验对象同源**：APK 是 zip，每个条目（entry）在 central directory 里记录 CRC32；重打包时构建工具会按修改后的文件重新计算该字段。也就是说，攻击者改文件的同时也改掉了参考值。
- **能检测与不能检测的边界**：若直接修改已安装 APK 内的文件（例如原地替换条目内容但不更新 zip 记录、或改完不重打包），两侧 CRC 不一致，校验触发退出；若解包—修改—回编—重签名，两侧一致，校验失效。
- **为什么成立**：完整性校验的有效前提是参考值位于攻击者不可控的信任域。参考值与被校验数据放在同一个可被整体替换的容器里，攻击者只要拥有重打包能力就能让校验自洽；这属于自引用校验的设计缺陷，而不是实现 bug。
- **补充**：重打包会改变 APK 签名。若应用同时做签名/证书校验或服务端校验，CRC 校验虽被绕过，签名校验仍可能拦截，需要叠加对应的签名校验绕过手法。

# 触发条件

- 目标使用「APK 内记录 CRC vs 当前文件 CRC」的本地自校验，且没有额外的签名校验、服务端哈希校验或平台完整性校验作为兜底。
- 分析者可解包/回编 APK 并重签名安装（设备允许安装未知来源，或已卸载官方版本）。
- 修改目标是 so 或 dex（如 patch 反调试、改 smali 逻辑）；只改资源文件时通常不在该 CRC 校验范围内。

# 利用步骤

1. 用 jadx 定位完整性校验函数（常见名如 `verifyLibs`），确认 CRC 参考值来源：是 `ZipEntry.getCrc()`/APK 文件本身，还是硬编码常量或服务端下发。只有参考值来自 APK 自身时本手法成立。
2. 解包并修改目标文件（IDA/Keypatch patch so、或改 smali 后回编 dex）。
3. `apktool b` 重新打包；用 apksigner/jarsigner（或一体化签名工具）重新签名。
4. 安装运行，观察校验是否通过；若仍退出，排查是否还有签名校验、服务端校验或第二处完整性检查。
5. 若要验证「原地篡改会被检测」，可在已安装 APK 内直接替换条目内容（不重打包）复测，作为对照。

# PoC

流程性 PoC（无漏洞代码）：

```bash
apktool d target.apk -o target_src
# 修改 target_src/lib/x86_64/libfoo.so（例如 nop 反调试）或 smali 代码
apktool b target_src -o target_patched.apk
apksigner sign --ks debug.keystore --out target_signed.apk target_patched.apk
adb install -r target_signed.apk
```

关键点：修改后的 so/dex 与重新打包后的 zip 条目 CRC 同步更新，`verifyLibs` 的「当前文件 CRC == APK 内 CRC」比较保持相等。

# 变体与关联

- 变体：参考值不是 zip 条目 CRC，而是硬编码在代码/资源中的常量——此时重打包不会更新参考值，需要同时改常量或 patch 比较逻辑。
- 变体：校验对象包含 APK 签名证书哈希（`PackageManager.getPackageInfo(...).signatures`）——重打包签名变化会被检出，需用签名校验绕过（参见 [[mobile-android-repackage-signature-package-check-bypass]]、[[mobile-android-apk-signature-sha1-xor-key-decrypt]]）。
- 关联：重打包通用流程与重签安装见 [[mobile-android-apk-debuggable-repack-jadx-attach]]、[[mobile-android-ssl-pinning-smali-check-servertrusted-remove-repack]]；更强的完整性方案是服务端下发哈希、Google Play Integrity、native 层非对称签名验证。
- 边界：本卡只说明「本地 CRC 自校验」这一类实现；若校验在 native 层用签名公钥验证 APK 或关键文件，重打包会被检出。

# 检测与防御

- 防御：不要把参考哈希/CRC 与被校验文件放在同一 APK 内；改用 APK 签名方案（v2/v3 对整个 APK 签名）验证、服务端下发哈希或平台完整性 API；关键 so 可用非对称签名在 native 层校验。
- 检测（防守/取证）：安装包签名与官方不一致、apktool 重打包痕迹（资源目录、`resources.arsc` 变化）、应用启动即退出（校验触发）；服务端对客户端上报的版本/签名做交叉校验。
- 分析侧：jadx 搜索 `CRC32`、`getCrc`、`verifyLibs`、`ZipEntry` 等调用，确认参考值来源后再决定是重打包还是 patch 比较逻辑。
