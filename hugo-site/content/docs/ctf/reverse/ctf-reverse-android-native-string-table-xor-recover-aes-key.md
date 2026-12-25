---
id: ctf-reverse-android-native-string-table-xor-recover-aes-key
title: Android 木马 so 字符串表分块 XOR 批量还原出 AES key/类名与签名，再对 Base64 密文做 AES 解密得 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: native-string-table-block-xor-recover-aes-key
tags:
- ctf
- reverse
- android
- native
- so
- string-decryption
- xor
- aes
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1031
  verified_at: '2026-12-10T07:46:28+08:00'
  notes: 已对照原文与图片核对：img15 dec(data,xor) 分块单字节异或脚本与卡内两个示例块一致（0x9d→HolyBibleILoveU!、0xA7→com/ctf/backdoor/MainActivity）；img16 base64.b64decode(ezAGDYwENV/al9r0udClbQ==)+aes.decrypt 与卡一致；原文未明确 AES 模式/IV 且输出两个候选 flag，卡以 confidence medium 如实记录、正文注明不确定性；CTF 题无版本区间；无 sources/URL/文章ID
url: /docs/ctf/reverse/ctf-reverse-android-native-string-table-xor-recover-aes-key/
draft: false
kb_aliases:
- 这个木马在干啥
- HolyBibleILoveU
- native 字符串表异或
- so 字符串解密脚本
- Base64 AES 解密
---

## 一句话结论

Android CTF 的木马样本在 native 层把字符串表按块用不同单字节 XOR 掩码加密，逆向时按每块的掩码 `bytes(i ^ xor for i in data)` 批量还原，即可读出 AES key 候选 `HolyBibleILoveU!`（16 字节）、类名 `com/ctf/backdoor/MainActivity`、JNI 方法签名等；随后用该 key 对 Base64 密文 `ezAGDYwENV/al9r0udClbQ==` 做 AES 解密即可得到 flag。

## 原理

- **字符串表分块异或**：样本把敏感字符串（类名、方法签名、密钥、提示语）拆成多段不可读字节块存放，每段在代码中被一个字节常量异或还原（例如 `for i: out[i] = data[i] ^ xor`）；IDA 中表现为连续 `MOV`/字节数组 + 单字节异或循环，作者用统一的 `dec(data, xor)` 脚本按块打印明文。
- **明文揭示后续算法**：批量还原后得到 `HolyBibleILoveU!`（恰好 16 字节，AES-128 密钥长度）、`com/ctf/backdoor/MainActivity`、`(Ljava/lang/String;)Ljava/lang/String;`、`ooxx`、`basic_string` 等——类名/签名说明这是反射或 JNI 桥接入口，16 字节可打印串是 AES key 候选，说明下一层是 AES。
- **Base64 + AES**：密文以 Base64 字符串形式出现在代码/资源中（`ezAGDYwENV/al9r0udClbQ==`，解码后 16 字节），用还原出的 key 做 AES 解密得到最终 flag；`base64.b64decode` 去编码，AES 模式（ECB/CBC）需按 so 中实际调用（EVP_* 或自实现）确认。
- **为什么必须分层**：字符串加密让 `strings` 和交叉引用失效，密钥本身也以混淆字节形式嵌入 so；先恢复字符串才能识别算法/key，再离线解密，避免全程动态调试。

## 触发条件

- Android so 中存在大量不可读字节块，引用处伴随按字节 `^=` 常量/参数的单字节密钥还原循环，或样本自带 `dec(data, xor)` 类脚本。
- 字符串还原后出现 16/24/32 字节可打印串（AES/DES key 候选）、类路径、JNI 签名、Base64 形态密文。
- 校验/解密在客户端本地完成（结果为 flag 或本地凭据）。

## 利用步骤

1. IDA 打开 `libxxx.so`，按导出函数（`Java_com_ctf_backdoor_MainActivity_*`）或 `JNI_OnLoad` 进入，观察字符串解密的循环与每块对应的 XOR 常量。
2. 把每个加密字节块和它的 xor 值抄进脚本，批量还原：
   ```python
   def dec(data, xor):
       print(bytes(i ^ xor for i in data))
   ```
   逐块运行，读出类名、方法签名、`HolyBibleILoveU!`、密文等明文字符串。
3. 识别 16 字节可打印串为 AES key 候选；在原文样本中即 `HolyBibleILoveU!`。
4. 对 Base64 密文解码后用该 key 解密：
   ```python
   from base64 import b64decode
   from Crypto.Cipher import AES
   key = b"HolyBibleILoveU!"
   ct = b64decode("ezAGDYwENV/al9r0udClbQ==")
   print(AES.new(key, AES.MODE_ECB).decrypt(ct))  # 模式需按 so 实际调用确认，CBC 需 IV
   ```
5. 若解密结果不可读，按 so 中的实际模式（ECB/CBC、IV 位置、是否再去 padding）调整后重试。

## PoC

字符串表分块还原（每块一个 xor 常量，原文脚本形式）：

```python
def dec(data, xor):
    print(bytes(i ^ xor for i in data))

dec([0xD5, 0xF2, 0xF1, 0xE4, 0xDF, 0xF4, 0xFF, 0xF1, 0xF8, 0xD4, 0xD1, 0xF2, 0xEB, 0xF8, 0xC8, 0xBC, 0x9D], xor=0x9d)  # -> b'HolyBibleILoveU!\x00'
dec([0xC4, 0xC8, 0xCA, 0x88, 0xC4, 0xD3, 0xC1, 0x88, 0xC5, 0xC6, 0xC4, 0xCC, 0xC3, 0xC8, 0xC8, 0xD5, 0x88, 0xEA, 0xC6, 0xCE, 0xC9, 0xE6, 0xC4, 0xD3, 0xCE, 0xD1, 0xCE, 0xD3, 0xDE, 0xA7], xor=0xA7)  # -> b'com/ctf/backdoor/MainActivity\x00'
```

AES 解密一行（原文 `aes` 对象的构造未在文中给出，key 由上一阶段还原，模式需按 so 确认）：

```python
print(aes.decrypt(base64.b64decode("ezAGDYwENV/al9r0udClbQ==")))
```

说明：原文输出中同时出现 `flag{7$1%j&6gh2}` 与 `flag{7$1%j&6gh4}` 两个候选串，未明确标注最终提交值；本卡只记录手法，不把任一候选当作确定结论。

## 变体与关联

- **动态替代静态**：Frida hook so 中的字符串解密函数（导出或通过偏移定位），在返回处打印明文，免手抄每块掩码；适合块数多或掩码由参数传入的样本。
- **同层算法替换**：字符串表解密后用 RC4/XTEA/自定义 S 盒的情况同理——先恢复字符串拿到 key/常量，再离线复现第二层；见 [[ctf-reverse-apk-native-custom-rc4-sbox-rle-credential]]、[[ctf-reverse-brotli-embedded-js-rc4-xtea-xor]]。
- **关联卡片**：[[mobile-android-frida-hook-native-key-material-precomputed-mapping]]（hook native 取密钥材料）、[[ctf-reverse-hidden-runtime-table-aes-sha256-bytewise-bruteforce]]（运行时表识别类）。
- **边界**：AES key/mode/IV 未在原文完整给出，复现时须以 so 实际调用为准；字符串块可能多层嵌套（xor 后再 base64/压缩），需逐层确认。

## 检测与防御

- **样本分析视角**：so 中成片的短字节数组 + 单字节异或循环是字符串加密的典型特征；批量还原后优先搜索类名/JNI 签名/16 或 32 字节可打印串，可快速定位密钥与算法。
- **对抗设计视角**（CTF/恶意样本）：把 key 与密文都嵌入 native 只能提高静态分析成本；一旦还原函数可复现（或可 Hook），密钥必然泄露。
- **实质防护**：敏感校验与 flag 下发放服务端；客户端 native 加密仅作提高门槛，结合反调试与完整性校验。
