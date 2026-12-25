---
id: ctf-crypto-inner-product-challenge-response-linear-system-key-recovery
title: 线性内积 challenge-response 认证的抓包密钥恢复：39 条等式解 40 元一次方程组（Sage solve_right 特解）
type: scenario
domain: ctf
path: ctf/crypto
technique: inner-product-challenge-response-linear-system-key-recovery
tags:
- ctf
- crypto
- challenge-response
- linear-algebra
- gf-p
- sage
- pcap
- key-recovery
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1377
  verified_at: '2026-12-18T19:51:24+08:00'
  notes: 已对照原文与 11 张图核对：response==sum(x*y%p) 校验、key 40 个 128bit os.urandom 数、p 常量、39/40 次 ACCESS GRANTED、sha256(' '.join(map(str,key))) 作 AES-CFB(IV=0) 密钥、sage solve_right 脚本均与原文一致；卡片对『特解恰好是 key』的疑点标注与原文表述相符。未执行 PoC；无受影响版本。
url: /docs/ctf/crypto/ctf-crypto-inner-product-challenge-response-linear-system-key-recovery/
draft: false
kb_aliases:
- 内积挑战响应密钥恢复
- 线性 MAC 抓包恢复密钥
- challenge-response 线性方程组
- 欠定线性方程组恢复 key
- solve_right 特解
---

## 一句话结论

服务端用 `response == Σ (challenge_i × key_i mod p)` 做 challenge-response 认证，且 `key`（40 个 128bit 随机数）固定只生成一次——这是关于 key 的**线性函数**：从流量包中每次 ACCESS GRANTED 的会话可提一条方程 `Σ x_i·y_i ≡ response (mod p)`。原文从 40 次交互里拿到 39 条有效等式，构成 F_p 上 39×40 欠定非齐次线性方程组，用 Sage `Matrix(Integers(p), CH).solve_right(AW)` 求出一个特解，并称该特解恰好就是 key，再用 `sha256(' '.join(map(str,key)))` 作 AES-CFB（IV=0）密钥直接解出密文。

## 原理

- **协议**：`server.py` 每次 `keygen()` 生成 40 个 `int.from_bytes(os.urandom(16),'little')`（128bit）作为 challenge 打印给客户端；客户端回 `response`，服务端校验 `response != sum(x*y%p for x, y in zip(challenge, key))` 则 `ACCESS DENIED`，否则 `ACCESS GRANTED` 并用 `sha256(' '.join(map(str, key)).encode())` 作 AES-CFB 密钥（IV=0）加密 flag 输出密文。key 在 secrets.py 中一次性生成，所有会话共用。
- **为什么抓包就能建方程**：校验值是 challenge 与 key 的一阶内积（每项 `x_i*y_i % p` 后求和，和对 p 取模仍成立），没有任何哈希/非线性。密钥固定 → 每组 (challenge, response) 都是 key 的一条线性方程 `Σ_j challenge_{j,i}·key_i ≡ response_j (mod p)`；攒够方程解线性方程组即可恢复 key。
- **题目数据**：pcap 记录 40 次交互，39 次 ACCESS GRANTED（可用），1 次 ACCESS DENIED（客户端响应错误，不能入方程）。39 条方程、40 个未知数 → 矩阵 `Challenge` 为 39×40，方程组相容（真 key 是解），解集是 1 维仿射空间（p 个解）。
- **原文做法**：`CHM = Matrix(Integers(p), CH)`、`AWM = vector(Integers(p), AW)`、`KM = CHM.solve_right(AWM)` 求特解，用 `KM` 的字符串做 sha256 派生 AES 密钥解密，得到明文 flag。
- **成立边界 / 疑点（原文未解释）**：一般欠定方程组的特解并不唯一（Sage 通常把自由变量置 0），随机情形下特解碰巧等于真 key 的概率约为 1/p ≈ 0。原文称「经尝试，该特解恰好就是 key」缺乏一般性解释；数据里有可利用的“偏置”：key 与 challenge 都由 16 字节 urandom 生成、每个分量 < 2^128，而 p ≈ 2^134（约为 2^128 的 63.5 倍），真 key 是 p 个解里唯一一个 40 个分量全部 < 2^128 的解（题目提示语与 flag 都暗示 biased randomness），但原文脚本并未显式使用该约束。复现时若特解解不开，应补上「解向量各分量 < 2^128」约束（如格/区间交集），或确认是否漏了第 40 条等式。

## 触发条件

- 认证关系是被校验密钥的线性函数（内积 / 点积式 challenge-response，无哈希），且同一 key 被反复使用。
- 能收集到多组 `(challenge, response)`（流量包、日志、token、oracle 均算）。
- 模 p 与 challenge/response 格式可读（本例为明文十进制整数）。
- 等式数 ≥ 未知数时直接唯一求解；等式不足时需借助取值偏置（key 分量位宽 < 模数位宽等）或额外约束。

## 利用步骤

1. 阅读 server.py，确认：`response == sum(x*y%p for x, y in zip(challenge, key))` 为线性校验；key 只生成一次；密文密钥 = `sha256(' '.join(map(str,key)))`；AES 模式 CFB、IV 全 0。
2. 解析 pcap：对每次会话取服务端打印的 40 个 challenge 作为矩阵一行、客户端回复的 response 作为右端值（拖流到文本后按行解析即可）；只保留随后输出 `ACCESS GRANTED` 的会话——原文 40 次里 39 次成功、1 次 `ACCESS DENIED` 被剔除。
3. 组矩阵：`CH`（39×40）、`AW`（39 维）在 `Integers(p)` 上 `solve_right` 得特解。p 取 server.py 中常量 `21652247421304131782679331804390761485569`。
4. 把解向量拼成 `' '.join(map(str, key))`，sha256 后作 AES-CFB(IV=0) 密钥解 hex 密文。
5. 用已知 flag 前缀校验；若明文不似 flag，改按边界所述补 128bit 取值约束重求（或核对是否有漏/错的等式）。

## PoC

```python
from sage.all import *
from hashlib import sha256
from Crypto.Cipher import AES

p = 21652247421304131782679331804390761485569
CH = [...]  # 39 行 × 40 列：pcap 中 39 次 ACCESS GRANTED 会话的 challenge
AW = [...]  # 这 39 次会话对应的 response

I = Integers(p)
KM = Matrix(I, CH).solve_right(vector(I, AW))
key_str = ' '.join(map(str, list(KM))).encode('utf-8')
cipher = AES.new(sha256(key_str).digest(), AES.MODE_CFB, b'\0' * 16)
print(cipher.decrypt(bytes.fromhex("<抓包得到的 ciphertext hex>")))
```

（原文作为 Python 2 + Sage 运行；流程即 `CHM=Matrix(I,CH); AWM=vector(I,AW); KM=CHM.solve_right(AWM)` → sha256 → AES-CFB 解密。）

## 变体与关联

- 同类：线性 MAC / 点积式 challenge-response 的密钥恢复——只要校验函数对密钥是线性的且同一密钥复用，收集观察即可建模求解；命中用 HMAC 或带非线性/带随机盐的构造才安全。
- 关联：[[ctf-crypto-challenge-response-xor-fold-checksum-1in256]]（另一类 challenge-response 缺陷：校验值折叠成单字节导致 1/256 概率绕过）。
- 关联：[[ctf-crypto-deformed-shamir-linear-share-rank-deficiency-kernel-elimination]]（同为 F_p 线性代数恢复秘密）。
- 变体：等式不足时利用“小取值”偏置——本例 key/challenge 均 < 2^128 而 p ≈ 2^134，可用格（LLL）或区间交集从 p 个解中定位真 key。
- 注意：`sum(x*y%p ...)` 未对总和再取模，只给出 response < 40p 的上界，不能单独消去未知量。

## 检测与防御

- 不要用线性函数做认证：改用 HMAC（如 HMAC-SHA256）或带随机性/非线性的签名，避免多组观察即可解方程。
- challenge 由 CSPRNG 在完整模空间（或至少与密钥同域）抽取，并设失败封禁、限次；密钥定期轮换，避免长期复用同一 key 被攒够方程。
- 密钥派生不要直接用 secret 字符串的 sha256（无盐、可离线校验），用 KDF 并带盐；审计信号：协议代码里出现 `sum(x*y ...)` 形式的内积校验、密文固定不变。
