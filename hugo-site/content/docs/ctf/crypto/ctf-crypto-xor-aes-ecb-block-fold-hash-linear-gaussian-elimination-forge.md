---
id: ctf-crypto-xor-aes-ecb-block-fold-hash-linear-gaussian-elimination-forge
title: XOR 折叠 AES-ECB 块的自定义 keyed hash 可线性伪造：收集 128 个明密文块，GF(2) 高斯消元求子集异或等于目标 hash，再用 PKCS#7 填充块拼出碰撞输入登录管理员
type: scenario
domain: ctf
path: ctf/crypto
technique: xor-fold-aes-ecb-block-hash-linear-gaussian-elimination-forge
tags:
- ctf
- crypto
- hash-forge
- aes-ecb
- xor
- linear-algebra
- gaussian-elimination
- mac-forgery
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1430
  verified_at: '2026-12-20T15:30:37+08:00'
  notes: 已对照原文核对：AESHash digest（AES-ECB 密文块按位 XOR 折叠、_pkcs7pad 实现）、oracle 来自注册报错回显 user:hash 与 /etc/shadow 可读的目标 hash、128 个块 GF(2) 高斯消元求子集、out 索引列表与 Σ pubKey[i]=target 验证、末块不补靠 digest 自身 PKCS#7 补齐的拼接方法均与原文一致；原文赛事名/题名未入卡；未实测。
url: /docs/ctf/crypto/ctf-crypto-xor-aes-ecb-block-fold-hash-linear-gaussian-elimination-forge/
draft: false
kb_aliases:
- AESHash 伪造
- XOR-ECB hash 伪造
- 线性 MAC 伪造
- 异或折叠 hash 碰撞
- GF(2) 高斯消元 子集异或
- AES-ECB blocks xor digest forge
- hash forge 子集异或
- 块密文异或 hash 伪造
---

## 一句话结论

自定义 keyed hash 若定义为「输入经 PKCS#7 填充后按 16 字节分块，逐块 AES-ECB 加密，再把所有密文块按位异或」得到 128 位 digest（`q ^= int(AES_ECB(block).hex(), 16)`），则 digest 对密文块是 GF(2) 线性的：只要从 oracle 拿到 ≥128 个任意块的 (明文块, 密文块) 对，就能把目标 digest 表示成这些密文块的子集异或，用 128×128 的 GF(2) 线性方程组（高斯消元）解出子集；再把子集对应的明文块依次拼成输入（末块靠 hash 自身的 PKCS#7 补齐），即可伪造出 digest 等于目标（如管理员口令 hash）的用户名，密码留空即登录成管理员。

## 原理

- **目标 hash 结构**（原文源码）：
  ```python
  class AESHash(object):
      def __init__(self, key):
          self.bs = 16
          self.key = hashlib.sha256(key.encode()).digest()
      def _pkcs7pad(self, s, blksize=16):
          missing = abs(len(s) - (len(s) / blksize + 1) * blksize)
          return s + (chr(missing) * missing)
      def digest(self, user, password):
          cipher = AES.new(self.key, AES.MODE_ECB)
          q = 0
          data = self._pkcs7pad(user + password)
          for i in xrange(0, len(data), self.bs):
              block = data[i:i + self.bs]
              q ^= int(cipher.encrypt(block).encode("hex"), 0x10)
          return q
  ```
  这不是 CBC-MAC，而是“ECB 密文块的 XOR 折叠”：每块独立加密（无链式依赖），XOR 是 GF(2)^128 上的加法，所以 digest 是各密文块的线性组合，而每个密文块只取决于对应的 16 字节明文块。
- **攻击者的能力**：服务在“写入 /etc/shadow 失败”的错误信息里回显 `user:digest`（注册/登录响应即 oracle，可对任意输入求 digest），且目标用户（admin）的 digest 可读（`/etc/shadow` 可读）——目标向量已知，同时能对任意 16 字节明文块取 AES-ECB 密文块。
- **线性伪造**：取 128 个明文块 `pkcs7pad(str(i), 16)`（如 `"2"` + 15 个 `\x0f`）经 oracle 得到 128 个 128 位密文块 c_0..c_127。把它们当 GF(2)^128 的向量排成 128×128 矩阵，解 `Σ x_i·c_i = target (mod 2)`，得到子集 x ∈ {0,1}^128（128 个随机向量张成全空间的概率很高；多解任取一组）。
- **为什么输入可拼**：每个收集用的明文块本身就是“数字串 + 长度为 16-|数字串| 的填充字节”，即 `_pkcs7pad(str(i),16)`。把所选块的整块字节依次拼接成 username：除最后一块外每块都恰好是完整的 16 字节；最后一块只放 `str(i)` 不带填充，写进 digest 时整体 PKCS#7 补齐会补出同一块（因为 pad 长度 = 16-|str(i)|）。于是 `digest(user, "")` 的块序列与收集时逐一相同，XOR 结果 = target。
- **登录成功条件**：服务用 `digest(user, password)` 与各账号存储的 hash 比对，命中即视为该用户。伪造 username 的 digest 等于 admin 的 hash → 以 admin 身份登录 → 读取仅 admin 可读的文件拿到真 flag（`flag.txt` 是 brainfuck 编码的假 flag，invoice.xls 里才是真的）。
- **为什么成立**：XOR 折叠把“密码学 MAC”退化成了纯线性映射；线性映射的值域攻击只需解线性方程组，而无需求 AES 密钥。

## 触发条件

- 认证/校验用“分组密码 + XOR（或加法）线性组合”拼出的自定义 MAC/hash，输出位数 ≤ 可收集的明密文块数量（本例 128 bit）。
- 攻击者能对任意输入调用该 hash（注册/登录回显 hash、报错信息带出 hash 等 oracle），并能看到目标用户/记录的 digest。
- 分块之间无链式依赖（ECB），或链式依赖不影响线性建模。
- 服务以 hash 命中判定登录身份（hash 即口令验证）。

## 利用步骤

1. 读源码确认 digest = 各块 AES-ECB 密文的 XOR；找到 oracle（登录/注册报错回显 `user:hash`）与目标 digest（读 `/etc/shadow` 得 admin 的 hash）。
2. 对 i=0..127，用 oracle 求 `pkcs7pad(str(i),16)` 这一块的密文块 c_i；把 target digest 当向量。
3. 对 128 个 bit 位各建一条 mod 2 方程 `Σ x_j·bit_i(c_j) = bit_i(target)`，高斯消元（原文用 Mathematica，也可用 GF(2) 位矩阵消元）解出子集索引。
4. 把所选块的明文 `pkcs7pad(str(i),16)` 原始字节依次拼接为 username（末块只放 `str(i)` 未填充形态，靠 digest 自身 PKCS#7 补齐成同一块）；password 留空。
5. 用 socket 直接 `sendline` 发送含 `\x0f` 等控制字节的用户名（不要走 URL/表单编码）；服务重新计算 digest == admin hash，登录身份为 admin，读 invoice.xls 得真 flag。

## PoC

```python
from pwn import *

def pkcs7pad(s, bs=16):
    missing = abs(len(s) - (len(s)//bs + 1) * bs)
    return s + (chr(missing) * missing)

# 高斯消元解出的子集索引（原文示例，共 66 个）
out = [2,4,5,9,10,11,12,13,16,17,22,24,27,28,30,31,32,35,36,38,40,43,45,47,
       48,49,51,52,54,57,59,62,63,64,68,71,73,75,79,80,81,87,89,90,92,93,94,
       97,98,99,101,103,105,106,111,115,116,117,118,120,121,122,123,124,126,127]

aeshash = ""
for i in out[:-1]:
    aeshash += pkcs7pad(str(i), 16)   # 每块 = 数字串 + PKCS#7 填充
aeshash += str(out[-1])               # 末块不补，digest 的 PKCS#7 会补成同一块

io = remote("<host>", 3333)
io.recvuntil("user: ")
io.sendline(aeshash)                  # 用户名 = 拼接的明文块
io.recvuntil("password: ")
io.sendline()                         # 密码留空
io.recvuntil("Logged in as")
io.interactive()                      # cat invoice.xls 得真 flag
```

GF(2) 方程生成（原文脚本，逐 bit 生成到 Mathematica 求解）：

```python
target = 0x8f643bbafa959617b12b591f3145e5c0
pubKey = pubKey[:128]                 # 128 个密文块（128 bit 整数）
for i in range(0, 128):
    txt = ""
    for j in pubKey:
        if bin(j)[2:].zfill(128)[i] == "1":
            txt += "a" + str(pubKey.index(j)) + "+"
    txt = txt[:-1] + "==" + bin(target)[2:].zfill(128)[i]
    print(txt)
```

验证：`txt = 0; for i in out: txt ^= pubKey[i]` → `0x8f643bbafa959617b12b591f3145e5c0`（等于 target）。

## 变体与关联

- 变体：digest 换成“密文块相加 mod 2^128”“XOR + 固定 IV”“带 CBC 链的 XOR 折叠”等，只要对（部分）块保持线性，仍可建模为线性方程组或小规模非线性消元。
- 变体：oracle 只能取整段输入的 hash 时，用 PKCS#7 块边界与选择前缀构造单块明文对（前缀取满块并控制填充），或直接把 128 个块一次拼进一个输入里按块读回（若回显的是逐步值）。
- 关联：[[ctf-crypto-custom-matrix-hash-invert-linear-recurrence]]（自定义线性 hash 反解同族）；GMAC/GHASH 同样是 GF(2) 线性 MAC，nonce 复用攻击与本题同源。
- 边界：需要约“输出位数”个明密文块对；若 digest 再套非线性层（如再 AES 一次、标准 HMAC），或分块之间存在非线性混合（真正的 CBC-MAC 逐块加密），本线性攻击失效。

## 检测与防御

- 设计侧：不要自制 MAC；用 HMAC/CMAC 等标准构造；区分加密与 MAC 的用途与密钥。
- 审计侧：见到 `q ^= encrypt(block)`、块输出 XOR/ADD 折叠、无链式分块的自定义 keyed hash 即判线性可伪造（线性映射的值域覆盖问题）。
- 系统侧：不要把 hash 回显在错误信息里（信息泄漏）；限制 `/etc/shadow` 等口令文件的读权限；用户输入通道不应直接接受任意二进制控制字节作为用户名。
