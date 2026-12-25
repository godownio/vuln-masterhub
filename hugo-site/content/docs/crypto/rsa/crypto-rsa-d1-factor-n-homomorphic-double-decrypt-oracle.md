---
id: crypto-rsa-d1-factor-n-homomorphic-double-decrypt-oracle
title: RSA 解密服务两关：第一关令 d=1（e=1）取 c−m 的因子当 n 骗过私钥校验；第二关利用无填充 RSA 乘性同态，把 c 乘 2^e 得 (2m)^e 的解密结果 2m 再除 2 还原明文
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-d1-trivial-n-homomorphic-double-decrypt-oracle
tags:
- crypto
- rsa
- oracle
- homomorphic
- multiplicative
- malleability
- textbook-rsa
- pow
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1403
  verified_at: '2026-12-20T02:57:38+08:00'
  notes: 已对照原文核对：sha512 POW（4 字符字母数字）、第一关读 mes/cipher 求 mi=c-m 的因子作 n 并提交 d=1、第二关 c2=(pow(2,e,n)*c)%n 解密得 m2 后 mes2=m2/2 回传、AES.new(hex(mes2)[2:], CBC, hex(mes1)[2:]) 解 flag 均与原文脚本一致；原文未说明服务端 private key 校验公式，卡内已注明 d=1 可行是原文结论。未实际复现。
url: /docs/crypto/rsa/crypto-rsa-d1-factor-n-homomorphic-double-decrypt-oracle/
draft: false
kb_aliases:
- RSA 解密 oracle
- d=1 构造 n
- c-m 因子当 n
- RSA 乘性同态
- 2^e * c 翻倍解密
- 无填充 RSA 同态
- textbook rsa oracle
- 交互式 RSA 两关
---

## 一句话结论

一个要求打两关的交互式 RSA 服务：第一关让你自己提交 (n, d) 声称是给定明密文对 (m, c) 的私钥——令 `d = 1`（即 e = 1，加密退化为恒等映射），再取 `c − m` 的任一分因子作 n，就有 `m ≡ c (mod n)` 立刻通过；第二关服务给出一组 (n, e, c) 让你解出密文 c 的明文，利用无填充 RSA 的乘性同态，提交 `c2 = (2^e · c) mod n = (2m)^e mod n`，服务代为解密回来的是 `2m`，除以 2 即 m，回传通过；两关后以第一关 message 作 IV、第二关明文的十六进制字节串作 key 做 AES-CBC 解密拿 flag。

## 原理

- **第一关（自选 n、d 的「私钥」校验）**：
  - 服务给出 message m 与对应 ciphertext c（十六进制），要求你提交 n、d 使其成为这对 (m, c) 的合法 RSA 私钥。
  - 取 `d = 1`：由 `d·e ≡ 1 (mod φ(n))` 得 `e = 1`，此时「加密」就是恒等映射 `m^e mod n = m mod n`，所以只要 `c ≡ m (mod n)`，即 `n | (c − m)` 即可。
  - 于是 n 取 `c − m` 的任一分因子：脚本从 i=2 起找第一个能整除 `mi = c − m` 的 i，令 `n = mi / i` 提交（原文：「第一关令 d=1 可以很快得到一个满足的 N」）。
- **第二关（无填充 RSA 解密 oracle 的乘性同态）**：
  - 服务给出新的 (n, e, c)，要求解出密文 c 对应的明文 m（`c = m^e mod n`，无随机 padding 的 textbook RSA）。
  - RSA 乘法同态：`(2^e · c) mod n = (2^e · m^e) mod n = (2m)^e mod n`，把它交给服务解密，返回的就是 `2m`。
  - 拿到 2m 后除以 2 得 m 回传即过（原文：「让服务器解密 2m 对应的 cipher，把解密的结果除 2 即可得到 m」）。前提是 2m 在可恢复范围（2m < n；若 2m ≥ n 需按模加回 n 再除）。
- **收尾 AES**：两关后服务给出 AES-CBC 的 flag 密文；key 取第二关明文 m2/2 的十六进制数字串解成的字节（即整数 m 的大端字节），iv 取第一关 message 的同法字节串，AES-CBC 解密即 flag。
- **POW**：开头有 sha512 的 4 字符 proof-of-work（`sha512(msg+x).hexdigest() == dig`，x 为字母数字），pwntools `util.iters.bruteforce` 爆破。

## 触发条件

- 交互式 RSA 服务让用户参与两关：一关校验用户提交的 (n, d) 是否为给定 (m, c) 的私钥（不禁止 d=1 / e=1、不限制 n 的来源）；一关让服务解密攻击者提交的任意密文（解密 oracle）。
- 第二关 RSA 无填充（textbook RSA），加密是纯幂，无 OAEP/PKCS#1 v1.5 随机化。
- 攻击者可与服务交互并提交任意十六进制大整数；开头 POW 可解。

## 利用步骤

1. 解 POW：读 16 字节 msg 与 128 位 hex 目标，爆破 4 位字母数字使 sha512 匹配。
2. 读第一关的 message、ciphertext（hex），算 `mi = int(cipher,16) − int(message,16)`，找因子 n = mi // i（i 从 2 起第一个整除者）。
3. 依次提交 `n`（十进制）与 `d = 1`，服务回「private key!」。
4. 读第二关 n、e、c（hex）；算 `c2 = pow(2, e, n) * c % n` 提交，读回解密结果 m2；`mes2 = m2 // 2` 回传，服务回「math!」。
5. 用 `key = hex(mes2)[2:] 解成的字节`、`iv = hex(mes1)[2:] 解成的字节` 做 AES-CBC 解密服务给的 flag 密文。

## PoC

```python
from Crypto.Cipher import AES
from hashlib import sha512
from pwn import *
context.log_level = "debug"
con = remote("<host>", <port>)

def pofw():
    con.recvuntil("("); msg = con.recv(16)
    con.recvuntil("== "); dig = con.recv(128)
    ans = util.iters.bruteforce(lambda x: sha512(msg + x).hexdigest() == dig,
                                string.ascii_letters + string.digits, length=4)
    con.sendlineafter("X:", ans)
    con.recvuntil("f.")
pofw()

# 第一关：d=1，n 取 (c - m) 的因子
con.recvuntil("age:"); mes = con.recvuntil('\n').strip()
con.recvuntil("text:"); cipher = con.recvuntil('\n').strip()
mes1 = int(mes, 16); cipher = int(cipher, 16)
mi = cipher - mes1
i = 2
while True:
    if mi % i == 0:
        tmp = mi / i
        break
    i += 1
con.sendlineafter("n:\n", str(tmp))
con.sendlineafter("d:\n", str(1))
con.recvuntil("private key!")

# 第二关：提交 c2 = 2^e * c mod n = (2m)^e mod n，拿回 2m 后除 2
con.recvuntil("n="); n = int(con.recvuntil("\n").strip(), 16)
con.recvuntil("e="); e = int(con.recvuntil("\n").strip(), 16)
con.recvuntil("c="); c = int(con.recvuntil("\n").strip(), 16)
c2 = (pow(2, e, n) * c) % n
con.sendlineafter("):", str(c2))
con.recvuntil("message:"); m2 = int(con.recvuntil("\n").strip(), 16)
mes2 = m2 / 2
con.sendlineafter("message:", str(mes2))
con.recvuntil("math!\n")

# AES-CBC：key = hex(mes2) 的字节，iv = hex(mes1) 的字节
aes = AES.new(hex(mes2)[2:].strip("L").decode("hex"), AES.MODE_CBC,
              hex(mes1)[2:].strip("L").decode("hex"))
con.recvuntil("flag:"); cipher = con.recvuntil("\n").strip()
print(aes.decrypt(cipher[2:].decode("hex")))
```

## 变体与关联

- 关联：[[crypto-rsa-lsb-parity-oracle]]、[[crypto-rsa-bleichenbacher-pkcs1v15-padding-oracle]]、[[crypto-rsa-manger-oaep-first-byte-oracle]]（RSA 解密 oracle 家族）。
- 变体：乘性同态可推广为乘任意 k（提交 `c·k^e mod n` 得 km 再除 k）、提交 `−c`（得 `n − m`）、多次翻倍处理越界；第一关若服务要求 d ≠ 1，可尝试让 e=1 的其它组合或构造 n 使等式成立。
- 边界：第二关明文需使 2m 可恢复（2m < n）；若服务校验 d ≠ 1 或给明文加 padding（OAEP/PKCS#1 v1.5）则本路线不成立；原文未说明服务端「private key」校验的具体公式，d=1 可行是原文结论。

## 检测与防御

- 防御：不要用无填充 textbook RSA 做解密 oracle；解密前校验密文合法性，或改用 OAEP 且不提供任意密文解密接口；校验用户提交的 (n, d) 合法性（d 不能为 1、e 不能为 1、n 位数下限、n 与服务约定参数一致）。
- 检测：服务端出现 d=1/e=1 的私钥、n 恰为 c−m 的因子；同一密文被乘 2^e（或小常数幂）后再解密。
