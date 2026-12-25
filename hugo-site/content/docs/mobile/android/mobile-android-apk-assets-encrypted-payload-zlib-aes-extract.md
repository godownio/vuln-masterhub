---
id: mobile-android-apk-assets-encrypted-payload-zlib-aes-extract
title: Android 恶意 APK 加密载荷离线提取：assets 密文 + loader（dex / 硬编码密钥的 native 库），zlib+base64 或 AES 解密
type: scenario
domain: mobile
path: mobile/android
technique: apk-assets-encrypted-payload-zlib-aes-extract
tags:
- android
- apk
- malware
- payload-extraction
- zlib
- base64
- aes
- native
- reverse
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1423
  verified_at: '2026-12-20T12:35:16+08:00'
  notes: 已对照原文全文与 img05 样本对照表核对：两段 Python 提取脚本、Type A md5 956f32a28d0057805c7234d6a13aa99b/427KB、Type B md5 a19f4cb93274c949e66efe13173c95e6/2.3MB、loader/加密载荷路径/解密算法、别名 MaqHao(McAfee)/XLoader(TrendMicro) 与 FAKESPY、旧文件名、libkao.so 硬编码密钥 H8chGVmHxKRdjVSO14Mvgg== 均一致；卡内已注明 Type B 的 AES.new 未写 mode/IV 属简化脚本（confidence medium）。未验证点：未实际解密样本；运行期动态加载为通识表述。
url: /docs/mobile/android/mobile-android-apk-assets-encrypted-payload-zlib-aes-extract/
draft: false
kb_aliases:
- sagawa.apk payload 提取
- assets 加密载荷解密
- base64_dec(zlib_dec(enc_data))
- libkao.so 硬编码 AES 密钥
- MoqHao XLoader FAKESPY 载荷
- APK loader 加密 payload
---

## 一句话结论

同名的两类 `sagawa.apk` 样本都把真正的载荷加密放在 `assets` 下，APK 本体只留 loader：Type A 由 `classes.dex` 加载，`assets/a` 是 zlib 压缩后再 base64 的载荷（`base64_dec(zlib_dec(enc_data))`）；Type B 由 `classes.dex` + 多架构 `libkao.so` 加载，`assets/code.so` 用 AES 加密，密钥以 base64 硬编码在 `libkao.so` 中（`H8chGVmHxKRdjVSO14Mvgg==`）。按表里的算法在本地复现解密，就能把加密载荷还原成可分析的 `.dec` 文件。

## 原理

- **Loader/dropper 模式**：APK 的 `classes.dex` 只承担解密与加载逻辑，核心代码加密后放在 `assets`，静态查杀只看到"壳"，看不到明文特征；运行时再由 loader 解密/动态加载。
- **Type A**（别名 MaqHao / XLoader，427 KB）：加密载荷 `assets/a` 是经 zlib 压缩的 base64 文本，解密即 `payload = base64_dec(zlib_dec(enc_data))`。
- **Type B**（别名 FAKESPY，2.3 MB）：加密载荷 `assets/code.so` 为 AES 密文，算法 `payload = AES_dec(enc_data, aes_key)`，其中 `aes_key = base64_dec(硬编码数据)`——硬编码字符串（`H8chGVmHxKRdjVSO14Mvgg==`）位于 `libkao.so`；APK 带 arm64-v8a/armeabi-v7a/x86/x86_64 四个架构的 `libkao.so`，加载时由 native 代码完成解密。
- **为什么能离线提取**：解密算法（zlib/base64 调用在 dex，AES 在 native）和密钥都随 APK 分发，分析者无需运行样本，照着复现一遍即可得到明文载荷。
- 两个同名样本属于不同家族（代码结构与通信协议不同），共同点是都监控 SMS、窃取数据；Type B 仅针对日本（硬编码日文字符串），Type A 是多语言的。

## 触发条件

- 拿到可疑 APK，静态分析发现 `classes.dex` 很小/只有加载逻辑，而 `assets` 下有可疑大文件（`a`、`code.so` 等）。
- 能在 dex 中定位 zip/zlib/base64 解密调用，或在 `.so` 中定位硬编码 base64 密钥。

## 利用步骤

1. `unzip` 解包 APK，查看 `classes.dex`、`lib/*/libkao.so`、`assets/*` 的大小与类型。
2. 判型（对照原文表）：
   - Type A：`\assets\a` + 仅 `\classes.dex`；
   - Type B：`\assets\code.so` + `\classes.dex` + `\lib\<abi>\libkao.so`。
3. Type A：直接对 `assets/a` 跑 zlib 解压 + base64 解码脚本。
4. Type B：从 `libkao.so` 中取 base64 密钥字符串（原文 `H8chGVmHxKRdjVSO14Mvgg==`），对 `assets/code.so` 跑 AES 解密脚本。
5. 检查解出的 `.dec` 是否为 DEX（文件头 `dex\n`），再做 jadx 反编译/家族归属与 C2 提取。

## PoC

```python
# sagawa.apk_typeA_payload_extractor.py（原文脚本）
import sys, zlib, base64

data = open(sys.argv[1], "rb").read()
dec_z = zlib.decompress(data)
dec_b = base64.b64decode(dec_z)

with open(sys.argv[1] + ".dec", "wb") as fp:
    fp.write(dec_b)
```

```python
# sagawa.apk_typeB_payload_extractor.py（原文简化脚本）
import sys, base64
from Crypto.Cipher import AES, ARC4

data = open(sys.argv[1], "rb").read()
key = sys.argv[2]                  # libkao.so 中的硬编码密钥: H8chGVmHxKRdjVSO14Mvgg==
aes_key = base64.b64decode(key)
aes = AES.new(aes_key)             # 原文简化写法，未显式指定 mode/IV
dec = aes.decrypt(data)

with open(sys.argv[1] + ".dec", "wb") as fp:
    fp.write(dec)
```

样本对照（原文图 05）：

| 项 | Type A | Type B |
|---|---|---|
| 文件名 | sagawa.apk | sagawa.apk |
| md5 | 956f32a28d0057805c7234d6a13aa99b | a19f4cb93274c949e66efe13173c95e6 |
| 大小 | 427KB (437,556) | 2.3MB (2,381,665) |
| loader | `\classes.dex` | `\classes.dex` + `lib/{arm64-v8a,armeabi-v7a,x86,x86_64}/libkao.so` |
| 加密载荷 | `\assets\a` | `\assets\code.so` |
| 解密算法 | `payload = base64_dec(zlib_dec(enc_data))` | `aes_key = base64_dec(hardcoded data); payload = AES_dec(enc_data, aes_key)` |
| 别名 | MaqHao (McAfee) / XLoader (TrendMicro) | FAKESPY (TrendMicro) |
| 旧文件名 | facebook.apk、chrome.apk、`${random}`.apk | sagawa.apk |

## 变体与关联

- 变体：加密载荷不一定是 DEX，也可能是 jar/ELF；解密逻辑可以在 dex（Java）或 `.so`（JNI）里；密钥可能硬编码、分段拼接或由 C2 下发。
- 关联：[[mobile-android-encrypted-so-runtime-dlopen-extraction]]（运行时从 /data/data 提取解密后的 .so 再逆向）；[[mobile-android-so-shell-init-array-jni-onload-decrypt]]（.so 在 JNI_OnLoad/.init_array 阶段解密自身）；[[mobile-android-first-gen-dex-packer-attachbasecontext-classloader]]（dex 壳的载荷加载）。
- 边界：原文脚本为"简化脚本"——Type B 的 `AES.new(aes_key)` 未写明 mode/IV，若真实样本为 CBC 等模式，需要从 libkao.so 里读数出 mode 与 IV 后再解；Type A 若 `assets/a` 不是整文件 zlib 流需按实际结构调整。

## 检测与防御

- 检测：APK 中 `classes.dex` 很小 + `assets` 有高熵大文件 + 附带 native 库；运行时从 assets 解密出 DEX 再 `DexClassLoader` 加载，可用 Frida hook `DexClassLoader`/`openDexFile` 或内存 dump 提取明文。
- 防御：静态查杀需覆盖"加密载荷 + 解密后扫描"（沙箱动态执行后扫描内存/落盘文件）；应用商店/终端管控限制未知来源安装；对已提取载荷做 YARA/家族特征归类并更新 IOC。
