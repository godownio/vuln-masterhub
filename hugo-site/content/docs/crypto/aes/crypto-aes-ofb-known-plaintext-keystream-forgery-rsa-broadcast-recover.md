---
id: crypto-aes-ofb-known-plaintext-keystream-forgery-rsa-broadcast-recover
title: AES-OFB 已知明文-密文对异或出 keystream 伪造等长新明文；明文不可猜时先用 RSA 低指数线性填充广播攻击（Coppersmith）从三份密文恢复明文
type: scenario
domain: crypto
path: crypto/aes
technique: aes-ofb-known-plaintext-keystream-forgery-rsa-broadcast-plaintext-recover
tags:
- crypto
- aes
- ofb
- keystream
- malleability
- known-plaintext
- rsa
- broadcast-attack
- coppersmith
- forgery
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1308
  verified_at: '2026-12-15T20:40:11+08:00'
  notes: 已对照原文核对 OFB 已知明密文 keystream 伪造与 Sage 线性填充广播攻击脚本及等长替换逻辑。未验证点：未复跑 Sage/PoC，依赖靶机 OFB 无认证与三模数广播条件。
url: /docs/crypto/aes/crypto-aes-ofb-known-plaintext-keystream-forgery-rsa-broadcast-recover/
draft: false
kb_aliases:
- OFB 已知明文伪造
- OFB 密钥流复用伪造
- 流模式等长明文替换
- 线性填充广播攻击恢复明文
- Coppersmith small_roots 广播变体
- OFB malleability
---

## 一句话结论

协议用 AES-OFB 这类流式无认证模式传输指令：keystream 只由 key/IV 决定、与明文无关，拿到任意一对明文-密文就能算出 `keystream = P xor C`，再把目标明文异或同一 keystream 得到伪造密文，服务端会解出攻击者选定的等长新明文（原文把 “I will send you the ticket tomorrow afternoon” 改成 “…morning”）。当需要伪造的明文本身未知时，原文先用另一条路恢复它：服务端把同一明文在三个模数下以 e=3 做线性填充仿射加密 `c_i = (a_i*m + b_i)^3 mod n_i`，用 Håstad 广播攻击变体（CRT 合并多项式 + Coppersmith 小根）求出 m，再实施 OFB 伪造。

## 原理

- **OFB 的结构**：每块的 keystream 由 key 对 IV 连续加密得到（`O_1=E_K(IV)`，`O_i=E_K(O_{i-1})`），密文 `C_i = P_i xor O_i`。解密即再异或一次 O_i；密文和明文都不参与 O_i 的生成，所以任意位置上 keystream 只取决于 key/IV，与提交的内容无关。
- **已知明密文对 → keystream**：拿到同一 IV 下的一段（明文 P, 密文 C），直接 `keystream = P xor C`（原文对 45 字节密文整段做 `strxor`）。要伪造 `P'`（必须与 P 等长），发 `C' = P' xor keystream`，服务端解密必然得到 P'。全程不需要知道 AES 密钥。
- **等长要求**：流式模式下没有填充对齐，只要替换后长度不变即可。原文原句 “afternoon\x03\x03\x03”(9+3=12) 与 “morning\x05\x05\x05\x05\x05”(7+5=12) 等长，尾部补 5 个 \x05 凑齐。
- **为什么明文要先恢复**：要伪造的“买票指令”明文不是可猜的固定前缀，没法仅凭密文算出 keystream。同协议里三名角色各自收到同一明文的 `e=3` 线性填充加密 `c_i=(a_i*m+b_i)^3 mod n_i` 及参数 `a_i,b_i,n_i`；这是广播攻击的仿射变体：对每个 `f_i(x)=(a_i*x+b_i)^3-c_i` 的系数用 CRT 合并得到模 `N=∏n_i` 的多项式 `F`，`F(m)≡0 mod N` 且 m 小，`g.monic().small_roots(epsilon=1/8)` 求根即得 m（原文 Sage `linearPaddingHastads` 脚本）。
- **为什么攻击成立**：无认证的流式加密可被等长位翻转/替换，而明文这一“缺口”被低指数广播攻击补齐；两个缺陷组合后即可伪造任意等长指令。修复方向为 AEAD + RSA-OAEP 等随机化填充。

## 触发条件

- 协议以 OFB（或其它无认证流式模式）加密指令，密文不含 MAC/签名，服务端接受攻击者改写的密文并按其解密结果行动。
- 攻击者能获得同一 IV/key 下一对（至少覆盖目标长度）的明文-密文，或明文可通过其他途径恢复（本例：e=3、同一明文在三个互素模数下做已知线性填充加密，明文足够小满足 Coppersmith 小根界）。
- 伪造明文与已知明文等长（流模式逐字节异或，无法改变长度）。

## 利用步骤

1. 收集三组 `(n_i, a_i, b_i, c_i)`（同一明文 m 的 e=3 线性填充密文），在 Sage 中做 CRT 合并多项式：`g = Σ T_i·((a_i x + b_i)^3 - c_i) mod ∏ n_i`，`g.monic().small_roots(epsilon=1/8)` 得到 m，验证明文文本。
2. 取得 David 的密文 cipher（同一 OFB 会话/IV 下的目标密文），`keystream = plaintext xor unhexlify(cipher)`。
3. 构造等长伪造明文 `forge_mess`（原文改 afternoon→morning 并以 \x05 补齐 12 字节）。
4. 计算 `forge_cipher = forge_mess xor keystream`，把十六进制提交给服务端，服务端解出伪造的买票指令。

## PoC

```python
from Crypto.Util.strxor import strxor
from binascii import unhexlify, hexlify

plaintext  = b'I will send you the ticket tomorrow afternoon\x03\x03\x03'
forge_mess = b'I will send you the ticket tomorrow morning\x05\x05\x05\x05\x05'
assert len(plaintext) == len(forge_mess)

cipher = unhexlify(cipher_hex)
keystream = strxor(plaintext, cipher)       # OFB: P = C xor keystream
forge_cipher = strxor(keystream, forge_mess)
send(hexlify(forge_cipher))
```

```sage
# 线性填充广播攻击（原文 crypto2-broadcast.sage 的 linearPaddingHastads 核心）
T = [-1]*e
for i in range(e):
    arrayToCRT = [0]*e; arrayToCRT[i] = 1
    T[i] = crt(arrayToCRT, nArray)          # 模 N=∏n_i 的 CRT 系数
P.<x> = PolynomialRing(Zmod(prod(nArray)))
g = sum(T[i] * (pow(aArray[i]*x + bArray[i], e) - cArray[i]) for i in range(e))
roots = g.monic().small_roots(epsilon=1/8)  # 小根即明文 m
```

## 变体与关联

- 同族无认证流模式已知明文伪造：CFB 见 [[crypto-aes-cfb-known-plaintext-ciphertext-forgery-shadowsocks-redirect]]，CTR 见 [[crypto-aes-ctr-keystream-known-plaintext-ciphertext-forgery]]；OFB 的 keystream 仅由 E_K 迭代输出，不含任何反馈耦合。
- 明文未知时的恢复：RSA 仿射广播 + CRT/Coppersmith 见 [[crypto-rsa-affine-broadcast-crt-coppersmith]]；本卡是“广播恢复明文 → 流模式伪造”的完整链。
- 变体：等式支持任意长度等长替换；明文可通过固定前缀猜测（如 HTTP 首行）直接得到时无需 RSA 广播。
- 修复：改用带完整性认证的 AEAD（GCM、ChaCha20-Poly1305）或 encrypt-then-MAC；RSA 用 OAEP 随机化填充，不要 e=3 对同一明文多模数广播。

## 检测与防御

- 加密模式必须带完整性认证（AEAD 或 Encrypt-then-MAC），拒绝未认证的 OFB/CTR/CFB 密文。
- RSA 禁止 e=3 对同一明文多模数广播；使用 OAEP。
- 检测：密文提交后被解密为与业务语义不符的指令、同一会话密文被替换；对同明文跨多模数出现密文要警惕。
