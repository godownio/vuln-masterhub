---
id: mobile-android-apk-native-modified-rc4-custom-base64-eq-reverse
title: APK native eq 登录校验逆向：改版 RC4 子密钥序列 + 魔改 Base64 表比对，动态 dump keystream 后逆解密码并用 AES/CFB 零 IV 解密
type: scenario
domain: mobile
path: mobile/android
technique: apk-native-modified-rc4-custom-base64-eq-reverse
tags:
- mobile
- android
- apk
- native
- jni
- rc4
- base64
- aes
- reverse
- ida
- keystream
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1341
  verified_at: '2026-12-17T02:23:22+08:00'
  notes: 已对照原文全文与 31 张图片核对：AppCompiatActivity.onStart 的 eq 校验、密码补齐 24 字节作 AES/CFB 零 IV 密钥、dec() 代码、native RC4 变体 KSA/PRGA、dest 表 byte_CC0E34E8 与魔改 base64 表/位置异或、16 轮解密脚本均与原文及截图一致；原文未写受影响版本，未设置
url: /docs/mobile/android/mobile-android-apk-native-modified-rc4-custom-base64-eq-reverse/
draft: false
kb_aliases:
- native eq 校验逆向
- 改版 RC4 + 魔改 Base64
- dump 子密钥序列
- 自定义 base64 表
- AES/CFB 零 IV 密码作密钥
- so 登录校验逆向
---

## 一句话结论

APK 登录按钮的 `onClick` 先调 `native boolean eq(password)` 校验，通过后用「密码字节补齐 24 字节」当 AES 密钥、零 IV 的 `AES/CFB/PKCS5Padding` 解一个 Base64 常量并 Toast 出结果；而 native `eq` 是「固定密钥 + 256 字节初始 S 盒 → 乱序 S 盒 → 类 RC4 PRGA 生成子密钥序列 → 与 24 字节输入异或 → 魔改 Base64（自定义表 `byte_CC0E5050`，部分位置 ^7/^0xF）→ 与 24 字节目标 `byte_CC0E34E8` 逐字节比较」——在 eq 下断动态 dump 子密钥序列/S 盒，把目标串按魔改 Base64 还原后异或即可逆出 16 字节密码，再按 Java 侧规则做 AES/CFB 解密。

## 原理

- **Java 层（校验通过后）**：`AppCompiatActivity.onStart` 的点击监听里 `if (eq(mPassword))` 为真才继续：`mPassword.getBytes()` 长度不为 24 时用 0 补齐到 24 字节（`new byte[24]`，越界位补 `(byte)0`），然后 `dec(v5, "2ggdrsLgM7iPNYPQrD58Rg==".getBytes())`，最后 `Toast "flag(" + new String(v5) + ")"`；为假则 Toast `error`。
- **`dec(byte[] key, byte[] data)`**：`Base64.decode(data, 0)` → `SecretKeySpec(key, "AES")`（24 字节 = AES-192）→ `Cipher.getInstance("AES/CFB/PKCS5Padding")` → `init(2, key, new IvParameterSpec(new byte[16]))`（模式 2 = DECRYPT_MODE，IV 全零 16 字节）→ `doFinal`。即密码（0 补齐到 24 字节）就是 AES 密钥。
- **native `eq`（sub_CC0E1784，JNI_OnLoad 里 RegisterNatives 动态注册）**：
  1. **固定密钥**：由常量字节串（含 `-`）去 `-` 后倒序生成（含 `-` 重新插入的细节），全程固定、不依赖输入，可直接跳过不看。
  2. **初始化 S 盒**：`memcpy(sbox, dword_CC0E33E8, 256)`，即 `.rodata` 里 256 字节的初始 S 盒表（首字节 `0xF0 0x37 0xE1 0x9B ...`）。
  3. **按密钥生成临时数据 K，再乱序 S 盒**（KSA）：形如 `v20 = (v20 + K[i] + S[i]) % 256; swap(S[i], S[v20])`，但起点是 `v20 = K[0] - ')'` 等魔改细节。
  4. **PRGA 式子密钥生成**：`i=(i+1)%256; v35=S[i]; j=(j+v35)%256; swap(S[i],S[j]); key = S[(v35 + S[i]) % 256]`，再与输入字节异或（「魔改 RC-4 最后的异或」）。
  5. **魔改 Base64**：用自定义 64 字符表 `byte_CC0E5050` 把异或结果编码，编码时对特定位置再做 XOR（脚本还原时：下标 `i%4==0` 的字符 `^7`，`i%4==2` 的字符 `^0xF`，`;` 为填充），输出缓冲与 `byte_CC0E34E8` 的 24 字节（`0x20 '{' 9 * 8 g a * l ! T n ? @ # f j ' j $ \ g ; ;`）逐字节比较。
- **为什么可逆**：子密钥序列只由固定 S 盒与固定密钥决定、与输入无关（流密码），所以可以动态 dump 或静态复刻；Base64 换表 + 位置 XOR 是双射，全部可逆。静态复刻 KSA 的魔改细节成本高，文章选择在 `eq` 下断、随便输入 24 个字符让 PRGA 跑完，把 S 盒/子密钥序列从内存 dump 下来。
- **为什么脚本只做 16 轮**：还原出的正确密码是 16 字节（Java 侧再零补齐到 24 字节作 AES-192 密钥），脚本 `for i in range(16)` 正好解出 16 个字符。

## 触发条件

- APK 登录/注册校验逻辑在 native `.so`（JNI 动态注册，`JNI_OnLoad` → `RegisterNatives`），Java 层只做调用与结果处理。
- 能反编译 APK（JEB/jadx）与反汇编 so（IDA/Ghidra）；能动态调试（root 设备 + android_server，或 Unicorn/Frida 模拟）。
- native 校验是确定性算法（固定密钥/固定 S 盒），无服务端参与、无强反调试。

## 利用步骤

1. JEB/jadx 反编译：找到 `native boolean eq(String)` 声明与调用点；看 `eq` 为真后的分支——`dec(v5, "2ggdrsLgM7iPNYPQrD58Rg==".getBytes())` 的 AES/CFB 零 IV 逻辑（见上）。
2. IDA 打开 so：`JNI_OnLoad` → `RegisterNatives` 找 `eq` 的 fnPtr（sub_CC0E1784）；读 `.rodata` 的 `byte_CC0E34E8`（24 字节目标）与 `byte_CC0E5050`（自定义 Base64 表），确认 `dword_CC0E33E8` 是 256 字节初始 S 盒。
3. 静态识别：初始 S 盒拷贝 + 密钥乱序 + `(i+1)/(j+S[i])/swap` 的 PRGA 形态 = RC4 变体；`byte_CC0E5050` 的表 + `^0xF`/`^7` = 魔改 Base64。
4. 动态：在 `eq` 函数下断，输入任意 24 个字符触发，跑到 PRGA 完成后 dump 子密钥序列/S 盒（文章 dump 的 S 盒即初始表 + 标准 PRGA 循环 16 次）。
5. 离线逆解：按脚本还原魔改 Base64（位置 XOR → 表 index 取 6bit → 拼 8bit），再与 dump 的 keystream 异或，得到 16 字节密码。
6. 把密码零补齐到 24 字节作 AES-192 密钥，`AES/CFB/PKCS5Padding` 零 IV 解密 `Base64.decode("2ggdrsLgM7iPNYPQrD58Rg==")` 得到结果串。

## PoC

```python
# 魔改 base64 还原 + PRGA 异或（思路与文章脚本一致，Python3 写法）
TABLE = "!:#$%&()+-*/`~_[]{}?<>,.@^abcdefghijklmnopqrstuvwxyz0123456789\\'"
TARGET = " {9*8ga*l!Tn?@#fj'j$\\g;;"        # .rodata byte_CC0E34E8，24 字节
SBOX = [...]                                 # 256 字节初始 S 盒（dword_CC0E33E8）

# 1) 逆掉魔改 base64 的位置 XOR：i%4==0 ^7，i%4==2 ^0xF；';' 为填充
s = "".join(chr(ord(TARGET[i]) ^ (7 if i % 4 == 0 else 0xf if i % 4 == 2 else 0))
            for i in range(len(TARGET))).replace(";", "")
x = "".join(bin(TABLE.index(c))[2:].zfill(6) for c in s)
x += "0" * (8 - len(x) % 8)
cipher = [int(x[i:i + 8], 2) for i in range(0, len(x), 8)]

# 2) PRGA 生成子密钥序列并与密文异或（文章脚本 16 轮）
sbox = SBOX[:]
i = j = 0
pw = []
for k in range(16):
    i = (i + 1) % 256
    v35 = sbox[i]
    j = (j + v35) % 256
    sbox[i], sbox[j] = sbox[j], sbox[i]
    pw.append(chr(sbox[(v35 + sbox[i]) % 256] ^ cipher[k]))
password = "".join(pw)

# 3) Java 侧：密码零补齐 24 字节作 AES-192 密钥，AES/CFB 零 IV 解密常量
from Crypto.Cipher import AES
import base64
key = password.encode().ljust(24, b"\x00")
ct = base64.b64decode("2ggdrsLgM7iPNYPQrD58Rg==")
pt = AES.new(key, AES.MODE_CFB, iv=b"\x00" * 16, segment_size=128).decrypt(ct)
print(pt)
```

（`SBOX` 数组按 so 的 `dword_CC0E33E8` 256 字节原样填入即可；也可在 `eq` 断点处直接从内存 dump 子密钥序列，免去 KSA 复刻。）

## 变体与关联

- 同类「native 变种 RC4 + 自定义编码」逆向：[[mobile-android-apk-ble-native-modified-rc4-vin]]（Java 预变换 + native KSA+3 变种 RC4 + BLE 流量）、[[ctf-reverse-android-frida-keystream-recovery-bypass-rc4-compare]]（Frida hook 比对函数取正确密文恢复 keystream）。
- 动态调试取数方法：[[mobile-android-ida-remote-debug-so-x86-server]]、[[mobile-android-so-jni-onload-ida-attach-jdb-socketattach-8700-resume]]（本篇用的 jdb 恢复方式）。
- 若 KSA 被改得无法静态复刻：可直接在 PRGA 后下断 dump S 盒/keystream，或用 Frida hook `eq` 的返回值/入参。
- AES 侧变体：IV 全零、CFB 模式、密码即密钥；遇到非零 IV/其他模式时按 `dec` 代码逐项复刻。

## 检测与防御

- 逆向侧：固定密钥流可被动态 dump，换表 Base64 可被表驱动还原；「密码即 AES 密钥」把校验与解密绑在一起，但密码一旦逆出即可解出结果。
- 防护侧：校验与解密放到服务端、密钥不落地；native 加壳/混淆/反调试提高动态分析成本；不要在客户端用固定 S 盒/固定密钥做确定性校验。
- 检测：APK 出现 `native boolean eq`、`AES/CFB/PKCS5Padding` 零 IV、`SecretKeySpec(密码字节)`、so 内有 256 字节 S 盒表与自定义 64 字符表，属于典型 crackme 校验特征。
