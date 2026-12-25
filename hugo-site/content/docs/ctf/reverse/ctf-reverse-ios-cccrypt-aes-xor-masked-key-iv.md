---
id: ctf-reverse-ios-cccrypt-aes-xor-masked-key-iv
title: iOS CrackMe：CCCrypt AES-128-CBC 校验口令，key/iv 与固定串 XOR 掩码后离线解密
type: scenario
domain: ctf
path: ctf/reverse
technique: ios-cccrypt-aes-xor-masked-key-iv
tags:
- ctf
- reverse
- ios
- macho
- aes
- cccrypt
- crackme
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1016
  verified_at: '2026-12-10T01:11:46+08:00'
  notes: 已对照原文与图01核对：原图参数为 CCCrypt(0,0,1u,key,0x10,iv,...) 即 kCCEncrypt+PKCS7，校验为加密用户输入后 memcmp 内置密文，卡片原先写成 kCCDecrypt/options=0 已修正；key/iv 掩码串与 PoC 密文一致。未执行离线解密验证输出。
url: /docs/ctf/reverse/ctf-reverse-ios-cccrypt-aes-xor-masked-key-iv/
draft: false
kb_aliases:
- iOS CrackMe
- CCCrypt AES 解密
- _verify_system_password
- key iv XOR 掩码
- iospassword
---

## 一句话结论

iOS CrackMe 的 `_verify_system_password` 用 `CCCrypt(0, 0, 1u, key, 0x10, iv, ...)`（即 kCCEncrypt + kCCAlgorithmAES + kCCOptionPKCS7Padding）把用户输入做 AES-128-CBC 加密后与硬编码密文 `memcmp`；key/iv 常量在调用前分别与固定串 `1234561234561234` 逐字节 XOR，逆出这段掩码后在本地做同样的 XOR 并对硬编码密文做 AES-CBC 解密，即可还原出口令 `iospassword`。

## 原理

- `CCCrypt` 是 CommonCrypto 的对称加解密入口：第 1 个参数 `0` 为 `kCCEncrypt`、`1` 为 `kCCDecrypt`（本题为 `0`，即调用方把用户输入加密后与内置密文比较）；第 2 个参数 `0` 为 `kCCAlgorithmAES`；第 3 个参数为 options（本题为 `1`，即 `kCCOptionPKCS7Padding`）；随后是 key 指针、key 长度（`0x10` 即 AES-128）、IV 指针、输入数据与输出缓冲区。逆向时只要认出这个调用签名，就能确定算法与参数布局。
- 本题的 key/iv 不是直接常量：伪代码中先取硬编码的 `encrypted_system_key`/`encrypted_system_iv`，在循环里分别与 `v8 = "1234561234561234"` 的对应字节 XOR，结果才传给 `CCCrypt`。这类"先 XOR 掩码再使用"只是把密钥材料换成另一份可还原的常量，静态分析时按同样循环就能恢复真实 key/iv。
- AES-CBC 加解密是确定性运算；密文与校验由同一把 key/iv 决定，拿到 key、iv 与硬编码密文（`9F8E534C9A66324216842F42E0DB6CEB`）即可离线解密，与程序内"加密用户输入后 memcmp 内置密文"的校验等价，解出的明文就是期望口令。
- 判定方法：`CCCrypt` 的 import、`0x10` 的 keyLength、16 字节 IV 以及"加密(或解密)后与内置密文 memcmp"这三者组合，基本可以确定是 AES-CBC 校验型 CrackMe。

## 触发条件

- 拿到 iOS 二进制（Mach-O 可执行文件/IPA），能定位 CommonCrypto 的 `CCCrypt` 调用或交叉引用。
- key/iv/密文是硬编码常量（或可由简单掩码/变换还原），无需运行时服务端参与。
- 校验逻辑只比较加密(或解密)结果与内置密文/明文，没有额外签名/时间因子。

## 利用步骤

1. 在 IDA/Hopper 中搜索 `CCCrypt` 交叉引用，定位校验函数（本题为 `_verify_system_password`）。
2. 读取调用参数，确认算法（AES）、模式（CBC）与 padding 选项（本题 options=1 即 PKCS7）、key 长度与 IV。
3. 找到传给 `CCCrypt` 前对 key/iv 做的变换（本题为与固定串逐字节 XOR），在脚本中复刻。
4. 取硬编码密文，用恢复出的 key/iv 做 AES-CBC 解密。
5. 将明文作为口令输入验证（或直接得到 flag）。

## PoC

```python
from Crypto.Cipher import AES

key = list(bytes.fromhex("30117653BC9DFCDD32177051B899FEDB"))
iv = list(bytes.fromhex("2306654CA59DFCDD2100634EA199FEDB"))
mask = "1234561234561234"
for i in range(len(key)):
    key[i] ^= ord(mask[i])
    iv[i] ^= ord(mask[i])

aes = AES.new(key=bytes(key), iv=bytes(iv), mode=AES.MODE_CBC)
print(aes.decrypt(bytes.fromhex("9F8E534C9A66324216842F42E0DB6CEB")).decode())
# iospassword
```

## 变体与关联

- 同类题型：key/iv 用其他单字节/固定串掩码、或由设备信息/时间派生；也可用 Frida Hook `CCCrypt` 直接取运行时 key/iv 与明文，绕过静态还原。
- 关联卡片：[[ctf-reverse-apk-native-custom-rc4-sbox-rle-credential]]（Android native 魔改 RC4 同类 CrackMe）、[[ctf-reverse-apk-signature-sha1-xor-key-hidden-flag]]（密钥来自应用公开信息）。

## 检测与防御

- 对 CrackMe/防护方：硬编码 key 与可逆掩码只能提高静态分析成本；动态 Hook `CCCrypt` 或 `memcmp` 即可拿到明文，敏感校验应放服务端或使用设备绑定密钥。
- 对分析方：识别 `CCCrypt` 参数（operation/algorithm/keyLen/IV）比逐行读混淆代码更高效；注意 CBC 的 IV 与 padding 选项。
