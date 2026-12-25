---
id: ctf-crypto-chained-rsa-small-codebook-block-xor-lcg-mod251-decode
title: 多层自造加密逐层反解：2048-bit RSA 只加密 4 位十六进制 ASCII（0x10000 码本枚举）+ 256 字节块 XOR 链接 + 64 位 LCG 低字节流 + mod 251 乘 17 逆元
type: scenario
domain: ctf
path: ctf/crypto
technique: chained-rsa-small-codebook-block-xor-lcg-mod251-decode
tags:
- ctf
- crypto
- rsa
- small-message-space
- codebook
- xor-chain
- lcg
- affine
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1442
  verified_at: '2026-12-20T22:28:05+08:00'
  notes: 已对照原文核对：n 为 2048-bit、e=0xcf98d5、0x10000 码本 pow(v,e,n)、256 字节块 XOR 链、LCG key=(key*0xc8763+9487) mod 2^64 低字节、mod 251 逆元 192、res[4:5]=='{' 与 res[-2:]=='}\n' 筛选均与原文脚本一致（已复算 bit 长度）；无受影响版本（CTF 题），cve=[]。
url: /docs/ctf/crypto/ctf-crypto-chained-rsa-small-codebook-block-xor-lcg-mod251-decode/
draft: false
kb_aliases:
- 多层自造加密 逐层反解
- RSA 小空间码本
- 0x10000 码本 pow(v,e,n)
- 块 XOR 链接 RSA
- LCG 低字节流
- mod 251 乘 17 逆元
---

## 一句话结论

`encrypted` 文件被多层自造加密包裹（base64 第 4 行 → 256 字节块）：每块 `C_i ^ C_{i-1}` 恰是 `pow(v, e, n)` 而 v 只是 4 个 ASCII 十六进制字符（0x10000 种），枚举建 `dec[pow(v,e,n)] = x` 码本直接查表得 hex 串 → hex 解码；再对 64 位 LCG 流 `key = (key*0xc8763 + 9487) mod 2^64`（取低字节异或）枚举初值 0..255；最后乘 `17⁻¹ mod 251 = 192` 还原明文；用 flag 格式（第 5 字符 `{`、以 `}\n` 结尾）筛出正确种子。

## 原理

- 原文解题脚本（Python，节选）：

```python
from Crypto.Util import number
n = 0x80dd2dec...e1b867      # 2048-bit
e = 0xcf98d5
data = base64.b64decode(open('encrypted').readlines()[3].strip())

dec = {}
for i in range(0x10000):
    x = b'%.4x' % i
    v = number.bytes_to_long(x)
    dec[pow(v, e, n)] = x

raw = b''
for i in range(256, len(data), 256):
    prev = data[i-256:i]
    curr = int(xor(prev, data[i:i+256]).encode('hex'), 16)
    raw += dec[curr]
data = raw.decode('hex')

r = number.inverse(17, 251)
for key in range(0, 256):
    output=''; res=''
    for i in data:
        key = (key * 0xc8763 + 9487) % 0x10000000000000000
        output += chr((ord(i) ^ key) & 0xff)
    for i in output:
        res += chr((ord(i) * r) % 251)
    if res[4:5] == '{' and res[-2:] == '}\n':
        print(res); break
```

- **第 1 层：RSA 小空间码本 + 块 XOR 链**
  - `n` 是 2048-bit（256 字节）、`e = 0xcf98d5 = 13605077`（公开参数）。
  - 加密侧把每 2 字节写成 4 个十六进制 ASCII 字符 `b'%.4x' % i`（65536 种），当大端整数 v 做 `pow(v, e, n)` 得 256 字节块；块间做 `C_i = RSA(v_i) XOR C_{i-1}`（首块充当 IV）。
  - 解密：消息空间只有 `0x10000`，预先对全部 v 计算 `pow(v,e,n)` 建字典 `dec[c] = x`；每块 `int((data[i-256:i] ^ data[i:i+256]).hex(), 16)` 查表得 4 个 hex 字符。拼起来 `raw` 是 ASCII 十六进制串，`raw.decode('hex')` 得下一层数据。
  - 为什么成立：RSA 安全性依赖无法从公钥求私钥，但这里明文空间极小（2 字节），直接枚举；XOR 链让每块必须与前一块结合，但前一块密文是公开的。
- **第 2 层：64 位 LCG 低字节流**
  - `key = (key * 0xc8763 + 9487) % 2^64`，每字节异或 `key & 0xff`（脚本写 `(ord(i) ^ key) & 0xff` 同义）。初值未知但只有 256 种可能，原文 `for key in range(0,256)` 穷举。
  - 为什么成立：LCG 参数已知、模 2^64，输出流完全由初值决定。
- **第 3 层：mod 251 仿射**
  - `res[i] = (output[i] * inverse(17, 251)) % 251`；`inverse(17,251) = 192`（17·192 ≡ 1 mod 251）——加密侧应是「明文 × 17 mod 251」，所以解密乘逆元。明文为 ASCII 码（<251）。
- **判定/筛种子**：用 flag 格式 `res[4:5] == '{'` 且 `res[-2:] == '}\n'`（形如 `XXXX{...}`）确认哪一路是对的。

## 触发条件

- 题目给多层自造加密的密文与解密脚本（或可从脚本反推）；
- RSA 参数公开且被加密的明文空间很小（此处每块只承载 4 个 hex 字符）；
- 其余层为可逆/可穷举变换（XOR 链、LCG 初值 256 种、mod 251 乘逆元）；
- 有已知格式（flag 前缀/后缀）可当判定条件。

## 利用步骤

1. 读 `encrypted`：第 4 行 base64 解码成 data（256 字节块）。
2. 建 `dec` 码本：`for i in range(0x10000): dec[pow(bytes_to_long(b'%.4x'%i), e, n)] = b'%.4x'%i`。
3. 对每 256 字节块：`prev ^ cur` 的十六进制整数查 `dec` 得 4 个 hex 字符，拼成 raw；`raw.decode('hex')` 得第二层数据。
4. 枚举 LCG 初值 0..255：逐字节 `b ^ (key & 0xff)`，`key = (key*0xc8763+9487) mod 2^64`。
5. 对结果乘 192 mod 251；以 `res[4]=='{'`、`res[-2:]=='}\n'` 判定，输出即 flag。

## PoC

```python
import base64
from Crypto.Util import number

n = int('80dd2dec...e1b867', 16)   # 完整 2048-bit n 用原文常量
e = 0xcf98d5
data = base64.b64decode(open('encrypted').readlines()[3].strip())

# 1) RSA 小空间码本
dec = {}
for i in range(0x10000):
    x = b'%.4x' % i
    dec[pow(number.bytes_to_long(x), e, n)] = x

raw = b''
for i in range(256, len(data), 256):
    xr = bytes(a ^ b for a, b in zip(data[i-256:i], data[i:i+256]))
    raw += dec[int.from_bytes(xr, 'big')]
data = bytes.fromhex(raw.decode())

# 2)+3) 穷举 LCG 初值 + mod 251 逆元
r = pow(17, -1, 251)          # = 192
for seed in range(256):
    key = seed
    out = bytearray()
    for b in data:
        key = (key * 0xc8763 + 9487) % (1 << 64)
        out.append((b ^ (key & 0xff)) * r % 251)
    if out[4:5] == b'{' and out[-2:] == b'}\n':
        print(out.decode()); break
```

## 变体与关联

- 同族的「小空间 RSA 枚举」：对明文逐字节/短块、或无填充小明文的 RSA，可用 `pow(v,e,n)` 码本直接反查。
- 同族的「LCG 初值/状态小空间」：种子只有 256 种时逐字节流穷举；若状态输出低位可用格/线性恢复。
- 关联：[[ctf-crypto-xor-keystream-reuse-known-plaintext]]（XOR 链/流式）、[[ctf-crypto-aes-ecb-key-xor-add-oracle-byte-candidates-bruteforce]]（按字节候选枚举）。
- 边界：块 XOR 链要先拿到首块（IV）；明文空间变大（如 4 字节）码本爆炸；未知 LCG 常数要先恢复常数。

## 检测与防御

- CTF 题手法。出题侧若要防止「小空间码本」：RSA 明文先做随机填充到全模数空间（OAEP）；流层用标准 AEAD，不拿自定义 LCG/仿射当加密。
