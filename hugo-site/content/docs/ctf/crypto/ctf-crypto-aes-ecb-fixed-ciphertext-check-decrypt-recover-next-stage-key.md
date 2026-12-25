---
id: ctf-crypto-aes-ecb-fixed-ciphertext-check-decrypt-recover-next-stage-key
title: AES 两段式脚本：用固定密钥对明文加密后要求等于常量（ECB 确定性）→ 直接 decrypt 该常量得 plain_text，再以 plain_text[::-1] 为密钥 AES-CBC 解密出图
type: scenario
domain: ctf
path: ctf/crypto
technique: aes-ecb-known-ciphertext-check-decrypt-recover-next-stage-key
tags:
- ctf
- crypto
- aes
- ecb
- cbc
- known-ciphertext
- key-derivation
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1442
  verified_at: '2026-12-20T22:27:48+08:00'
  notes: 已对照原文核对：固定密钥 AES.new(b'Hello, World...!')（默认 ECB）加密等于常量 b'Good Plain Text!' 的校验、decrypt 该常量得 plain_text、plain_text[::-1] 作 AES-CBC 密钥 IV=b'1234567887654321' 解密 data 的代码与原文一致；无受影响版本（CTF 题），cve=[]。
url: /docs/ctf/crypto/ctf-crypto-aes-ecb-fixed-ciphertext-check-decrypt-recover-next-stage-key/
draft: false
kb_aliases:
- AES ECB 校验反推密钥
- good plain text
- 加密校验与解密互逆
- two stage aes plaintext as key
- ecb encrypt equals constant
---

## 一句话结论

题目给出一段 Python 脚本：先用固定密钥 `AES.new(b'Hello, World...!')` 对玩家输入的 plain_text 做（默认 ECB）加密并要求等于常量 `b'Good Plain Text!'`，再以 `plain_text[::-1]` 为密钥、固定 IV 做 AES-CBC 解密 `data` 输出图片。由于 ECB 加密是确定性的，校验条件本身就是解密 oracle：直接 `AES.new(b'Hello, World...!').decrypt(b'Good Plain Text!')` 得到 plain_text，再以 `plain_text[::-1]` 为密钥、`IV=b'1234567887654321'` 做 CBC 解密 data 得图片，图中即 flag。

## 原理

- 题目脚本（Python 3，原文）：

```python
#!/usr/bin/env python3
import base64
from Crypto.Cipher import AES  # pip3 install pycrypto

def main(data):
    c = AES.new(b'Hello, World...!')
    plain_text = bytes.fromhex(input('What is your plain text? '))
    if c.encrypt(plain_text) != b'Good Plain Text!':
        print('Bad plain text'); exit()
    c2 = AES.new(plain_text[::-1], mode=AES.MODE_CBC, IV=b'1234567887654321')
    decrypted = c2.decrypt(data)
    with open('output.jpg', 'wb') as fout:
        fout.write(decrypted)

main(base64.b64decode('.......'))
```

- `AES.new(key)` 不指定 mode 时 pycryptodome 默认 `MODE_ECB`（无 IV）——同一密钥下加密确定：`C = E_K(P)`，于是 `P = D_K(C)`。
- 校验 `c.encrypt(plain_text) != b'Good Plain Text!'` 等价于要求 `plain_text == D_K(b'Good Plain Text!')`：直接对固定密文解密即可，无需爆破。
- 第二层密钥来自第一层结果：`c2 = AES.new(plain_text[::-1], CBC, IV=...)`，用它对 base64 解码后的 data 解密，写 `output.jpg`。
- 关键点：校验用「加密等于常量」而不是「哈希等于常量」——只要加密可逆、密钥已知，就等价于公开了明文。

## 触发条件

- 题目给源码：校验逻辑是 `encrypt_K(input) == 常量`（可逆的确定性加密）；
- 后续解密用的密钥/IV 由该输入或其变换（如 `[::-1]`）派生，且固定 IV 已知；
- data 为 base64 等可解析的密文。

## 利用步骤

1. 把输入 `encrypted` 文件 `.xz` 解压（`xz -d 1.py.xz`）拿源码。
2. 用固定密钥 `b'Hello, World...!'` 解密 `b'Good Plain Text!'` 得到 plain_text（16 字节）。
3. 以 `plain_text[::-1]` 为密钥、`IV=b'1234567887654321'`、AES-CBC 解密 base64 的 data。
4. 写出 `output.jpg`，查看图片得 flag。

## PoC

```python
import base64
from Crypto.Cipher import AES

c = AES.new(b'Hello, World...!')               # 默认 ECB
plain_text = c.decrypt(b'Good Plain Text!')    # 等价于求 encrypt(plain_text)==常量的 preimage
print(plain_text)

c2 = AES.new(plain_text[::-1], mode=AES.MODE_CBC, IV=b'1234567887654321')
data = base64.b64decode('<题给 base64>')
open('output.jpg', 'wb').write(c2.decrypt(data))
```

## 变体与关联

- 关联：[[ctf-crypto-aes-cbc-known-key-plaintext-reverse-iv]]（AES-CBC 已知密钥/明文反推 IV 等同类「读脚本反推」题）。
- 关联：[[ctf-crypto-aes-ecb-key-xor-add-oracle-byte-candidates-bruteforce]]（AES-ECB + oracle 的另一类题）。
- 变体：校验式换成 `encrypt_K(sha256(x)) == 常量`、`HMAC ==` 等则要看是否可逆；密钥派生若为 `plain_text[::-1]`、`plain_text.hex()` 等按脚本照做。
- 边界：若使用带随机 IV 的模式/加盐做校验，则本方法不成立；plain_text 长度必须满足分组（例 16 字节）。

## 检测与防御

- CTF 题型，不涉线上漏洞。出题侧若要避免“校验即解密”：不要用可逆加密的相等比较作为「口令检查」，校验值用不可逆的哈希/ HMAC；派生密钥不要来自用户输入本身。
