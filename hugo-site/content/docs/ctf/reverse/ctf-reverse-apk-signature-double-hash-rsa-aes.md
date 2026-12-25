---
id: ctf-reverse-apk-signature-double-hash-rsa-aes
title: APK 签名双哈希派生 RSA 素数 + md5(p/q) 作 AES key/iv：native OpenSSL BN 加密链逆解
type: scenario
domain: ctf
path: ctf/reverse
technique: signature-double-hash-rsa-prime-aes-iv
tags:
- ctf
- reverse
- apk
- android
- native
- rsa
- aes
- openssl-bn
- signature
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1016
  verified_at: '2026-12-10T01:11:56+08:00'
  notes: 已对照原文与图15/16/17/19/20/21核对：EmbeddedServer /verify 将 postData 交 native aaa，sha1/sha256 双哈希经 bn_prime 找素数、e=31337 bn_exp、md5(p/q) 作 AES key/iv 均一致；SignalRadar 实为 a(Context) 单参，卡片已修正。未运行 PoC。
url: /docs/ctf/reverse/ctf-reverse-apk-signature-double-hash-rsa-aes/
draft: false
kb_aliases:
- SignalScope
- SignalRadar
- bn_prime
- bn_exp 31337
- APK 签名生成 RSA 参数
- md5(p) md5(q) AES key iv
---

## 一句话结论

SignalScope 的 HttpServer 把 POST 数据交给 native `aaa`：先通过 Java `SignalRadar.a` 取 APK 签名，对签名做 `sha1(sha1(sig))` 与 `sha256(sha256(sig))` 得到两个十六进制串，再各自用 OpenSSL BN 的 `bn_prime` 向后找素数作为 RSA 的 p/q（e=31337，`bn_exp` 加密），最后用 `md5(p_hex)`/`md5(q_hex)` 作 AES-CBC 的 key/iv 加密 RSA 密文；由于签名公开、p/q 可由哈希确定性复算，按同法重算出私钥 `d` 与 AES key/iv 即可解出 flag。

## 原理

- **签名获取**：native 通过反射调用 `com.google.signalscope.SignalRadar` 的静态方法 `a(Context)`（JNI 签名 `(Landroid/content/Context;)Ljava/lang/String;`，Java 层即取 `PackageManager` 签名证书），说明整个密钥体系锚定在 APK 签名这一公开值上。
- **素数派生**：对签名先做一次 sha1/sha256，再把摘要的十六进制字符串作为输入做第二次哈希，得到两个大整数候选；native 调用 OpenSSL BN 的 `bn_prime` 接口循环判断/递增直到素数，作为 RSA 的 p、q。由于输入固定，p、q 完全可离线复算。
- **RSA 层**：`bn_exp` 以 e=31337 对明文做模幂（明文以十六进制大整数表示），得到密文 c = m^e mod (p*q)。p、q 已知且 e 很小，可直接求 `d = e^{-1} mod (p-1)(q-1)` 解密。
- **AES 层**：RSA 密文的十六进制串再经 AES-CBC 加密，key/iv 分别是 `MD5(p_hex)` 与 `MD5(q_hex)` 的 16 字节摘要；脚本里需要注意 p/q 是"找素数前的十六进制串"还是整数——本题 AES 用的是找素数前十六进制字符串的 MD5，RSA 才用递增后的素数。
- **为什么可逆**：签名证书是 APK 公开信息；哈希与素数搜索是确定性过程；e 过小且因子已知使 RSA 私钥可算。

## 触发条件

- 可取得 APK 及其签名证书（jadx/`apksigner` 均可），并抓到发给 HttpServer 的加密 POST 数据。
- 能反编译 native（本题用 OpenSSL BN 接口 + 函数指针，静态识别成本较高，可结合动调）。
- 加密参数全部由客户端公开信息派生，无服务端秘密。

## 利用步骤

1. jadx 确认 `MainActivity` 启动 HttpServer，handler 把 POST body 传给 native `aaa`。
2. IDA 分析 `aaa`：定位反射取签名的调用、两次 sha1/sha256、`bn_prime`、`bn_exp`（e=31337）、`md5` 与 AES 调用。
3. 用 APK 签名 DER 复算 `p = sha1(sha1(sig).hexdigest())`、`q = sha256(sha256(sig).hexdigest())`。
4. 复刻 AES：`key = md5(p_hex)`、`iv = md5(q_hex)`，解密 POST 密文得到 RSA 密文的十六进制串 c。
5. 将 p_hex/q_hex 转整数并各自向后找素数，计算 `d = inverse(31337, (p-1)*(q-1))`，`m = pow(c, d, p*q)`，转字节即得 flag。

## PoC

```python
from Crypto.Util.number import *
from Crypto.Util.Padding import unpad
from Crypto.Cipher import AES
from hashlib import sha1, sha256, md5

sig = bytes.fromhex("<APK 签名证书 DER 的十六进制>")
p_hex = sha1(sha1(sig).hexdigest().encode()).hexdigest()
q_hex = sha256(sha256(sig).hexdigest().encode()).hexdigest()

key, iv = md5(p_hex.encode()).digest(), md5(q_hex.encode()).digest()
plain_hex = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(enc), 16).decode()

p, q = int(p_hex, 16), int(q_hex, 16)
while not isPrime(p): p += 1
while not isPrime(q): q += 1
d = inverse(31337, (p - 1) * (q - 1))
m = pow(int(plain_hex, 16), d, p * q)
print(long_to_bytes(m).decode())
# flag{d4691600a5bca6b84683bcce85d9e6be}
```

## 变体与关联

- 同类"签名派生密钥"：签名 SHA1 直接 XOR（[[ctf-reverse-apk-signature-sha1-xor-key-hidden-flag]]）、签名 MD5 作 SQLCipher 口令（[[ctf-reverse-sqlcipher-key-apk-signature-md5-pbkdf2]]）。
- 识别要点：native 里出现 `expand 32-byte k`/AES 结构之外，若见到 BN 的 prime/exp 相关导入与 31337 这类小指数，优先怀疑"哈希派生素数 + 小公钥 RSA"。
- 关联卡片：[[ctf-reverse-apk-native-custom-rc4-sbox-rle-credential]]（同类 native 逆向）。

## 检测与防御

- 防护方：不要用 APK 签名等公开值派生加密参数；客户端加密不能作为安全边界，敏感数据应由服务端密钥体系保护。
- 分析方：先抓明文结构（十六进制大整数提示 RSA），再定位哈希与素数派生；小 e + 已知因子时直接算私钥，无需分解大数。
