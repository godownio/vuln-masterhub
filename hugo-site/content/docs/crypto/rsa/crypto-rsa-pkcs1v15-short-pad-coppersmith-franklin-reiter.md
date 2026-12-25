---
id: crypto-rsa-pkcs1v15-short-pad-coppersmith-franklin-reiter
title: RSA PKCS#1 v1.5 短填充攻击：同一消息两次小指数加密用 Coppersmith 恢复 8 字节填充差，再 Franklin-Reiter 还原明文并伪造合法密文
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-pkcs1v15-short-pad-coppersmith-franklin-reiter
tags:
- rsa
- coppersmith
- short-pad
- franklin-reiter
- pkcs1
- padding
- resultant
- small-roots
- crypto
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1144
  verified_at: '2026-12-13T10:43:27+08:00'
  notes: 已对照原文与2张数学推导图核对：PKCS1 v1.5 EM 结构、PS 最短 8 字节(mLen=245,k=256)、M1-M2=2^1968*(ps1-ps2)、同为 e=3/5 的 Coppersmith short-pad 与 Franklin-Reiter gcd 恢复 M1、以及自造 0002||PS||00||watermark 密文过校验的 exp 均一致；无比赛名与 source 字段
url: /docs/crypto/rsa/crypto-rsa-pkcs1v15-short-pad-coppersmith-franklin-reiter/
draft: false
kb_aliases:
- Short Pad Attack
- Coppersmith 短填充攻击
- PKCS#1 v1.5 短填充
- 同一消息两次加密恢复明文
- resultant 消元 small_roots
- 伪造 PKCS#1 v1.5 密文
- watermark RSA 题
---

## 一句话结论

当 RSA 服务把**同一条长消息**用 PKCS#1 v1.5 填充、在小指数（如 3、5、7…）和同一个 `n` 下多次加密给你，且消息长度接近模数上限使随机填充段 PS 被压到最少 8 字节时，两次加密的明文（填充后的 EM）只差一个 8 字节的未知整数 `a = ps1−ps2`：构造 `f1 = x^e1 − c1`、`f2 = (2^{8·k}·a + x)^e2 − c2`，先用结式（Sylvester 矩阵行列式）消去 `x` 得到关于 `a` 的多项式，`small_roots(X=2^64, beta=0.5)` 求出 `a`，再用 Franklin-Reiter 多项式 GCD 恢复消息 `m`；拿到消息后还可以自造 `00 02||PS||00||消息` 的 EM 并用公钥加密，伪造一条服务端认可的“带水印”新密文拿 flag。

## 原理

- **PKCS#1 v1.5 加密的结构**：`EM = 0x00 || 0x02 || PS || 0x00 || M`，其中 PS 是不少于 8 字节、不含 0x00 的随机串，长度固定为 `k − mLen − 3`（k 为模数字节数）。当消息长度 `mLen` 取到允许的最大值 `k−11` 时，PS 只剩 **8 字节**——随机性只有 64 bit。
- **同一消息两次加密的线性关系**：设消息 `M`（含服务端前缀 watermark 等）长度固定，则 `EM1 = 0002 || ps1 || 00 || M`、`EM2 = 0002 || ps2 || 00 || M`。把 `0002||ps||00` 视为整数，有 `EM1 = ps1'·2^{8(|M|+1)} + M`、`EM2 = ps2'·2^{8(|M|+1)} + M`（`ps'` 为 PS 对应的整数），两式相减 `EM2 − EM1 = 2^{8(|M|+1)}·(ps2'−ps1') = 2^{K}·a`，`a` 只有 64 bit。
- **Coppersmith short-pad**：`c1 ≡ EM1^{e1}`、`c2 ≡ EM2^{e2} (mod n)`。令 `x = EM1`、`a = ps2'−ps1'`，得到两个多项式 `f1(x)=x^{e1}−c1`、`f2(x,a)=(2^K·a+x)^{e2}−c2`，二者在 `(x=EM1, a)` 处同时为 0。用结式 `res_a(x) = Res_a(f1, f2)` 消去 `x`（或反过来消去 `a`）得到只含 `a` 的单变量多项式；由于 `a < 2^64` 远小于模数，`small_roots` 可恢复 `a`。
- **Franklin-Reiter 还原消息**：把求得的 `a` 代回，`f1` 与 `f2` 都以 `x = EM1` 为根，在 `Z_n[x]` 中求 `gcd(f1, f2)` 得到一次因子 `x − EM1`，取常数项即得填充后的明文，去掉 `0002||ps1||00` 即得 `M`（含 watermark）。
- **伪造合法密文**：服务端若只校验“解密后以 watermark 开头”且“该消息没提交过”，攻击者可以自行构造 `EM' = 0x00||0x02||随机8字节(非零)||0x00||watermark||随机填充`（长度 ≤ k−11 的消息部分），直接用公钥 `e=65537` 加密成 `c'` 提交；服务端按 PKCS#1 v1.5 解密得到规范结构，watermark 校验通过即可拿到 flag——PKCS#1 v1.5 的“加密”并不要求私钥方参与，任何人都能造出合法密文。
- **为什么题目设计放大风险**：同一 `n` 下指数随轮次递增（3→5→7→…）且每次都给同一条消息的密文；消息长度顶满导致 PS 最短；`e` 小使多项式次数可控，short-pad 攻击成立。

## 触发条件

- 服务端用 PKCS#1 v1.5 填充 + 小指数（如 3 或 5）加密同一消息并返回密文，且允许获取多条（指数递增或重复加密）。
- 同一模数 `n` 被复用，消息长度接近 `k−11`，使 PS 被压缩到 8 字节左右（未知量 64 bit 级）。
- 解密侧存在可被利用的“格式/前缀校验”而不是 AEAD；或需要恢复明文才能进入下一关。
- 具备 SageMath（结式、`small_roots`、多项式 GCD）环境。
- 仅用于授权测试/竞赛题目。

## 利用步骤

1. 抓取同一消息在两个小指数（如 e1=3、e2=5）下的密文 `c1`、`c2` 及模数 `n`；确认消息长度使 `len(PS)=8`。
2. 计算 `K = 8·(len(M)+1)`（M 长度可由协议/题目推出）；在 `Z_n` 上建立 `f1 = x^e1 − c1`、`f2 = (2^K·a + x)^e2 − c2`。
3. 用 Sylvester 矩阵/结式消去 `x`，得到关于 `a` 的单变量多项式并化为首一；`a = res.small_roots(X=2^64, beta=0.5)[0]`。
4. 回代 `a`，对 `f1`、`f2` 求多项式 GCD，取一次因子 `x − EM1`，恢复填充明文 `EM1`，剥离 `0002||ps1||00` 得到消息 `M`（含 watermark 前缀）。
5. 构造新的 `EM' = 00 02 || 8字节随机非零 || 00 || watermark || 随机填充`，用 `pow(bytes_to_long(EM'), 65537, n)` 加密后提交给校验接口（未用免费次数、消息未重复）。
6. 服务端解密校验 watermark 通过即返回 flag。

## PoC

```python
# SageMath 核心（摘自原文 exp，变量名按本文统一）
n = ...          # 模数
c1, c2 = ...     # 同一消息在 e1=3、e2=5 下的密文
message = ...    # 已推出的原消息长度/内容（用于 K）
K = 8 * (len(message) + 1)

PR.<a, x> = PolynomialRing(Zmod(n))
f1 = x^3 - c1
f2 = (2^K * a + x)^5 - c2
res = f1.sylvester_matrix(f2, x).det()      # 消去 x，得关于 a 的多项式
PR1.<a> = PolynomialRing(Zmod(n))
res = PR1(eval(str(res).replace("^", "**"))).monic()
a = res.small_roots(X=2**64, beta=0.5)[0]   # 8 字节填充差

PR.<x> = PolynomialRing(Zmod(n))
f1 = x^3 - c1
f2 = (2^K * a + x)^5 - c2

def poly_gcd(g1, g2):
    while g2:
        g1, g2 = g2, g1 % g2
    return g1.monic()

EM = -poly_gcd(f1, f2)[0]                   # 填充后的明文 EM1
# 剥掉 00 02 || PS || 00 得到消息（含 watermark）

# 伪造合法密文
from os import urandom
from Crypto.Util.number import bytes_to_long
watermark = ...  # 已恢复的前缀
EM_new = b"\x00\x02" + urandom(8) + b"\x00" + watermark + urandom(117)
ct = pow(bytes_to_long(EM_new), 65537, n)
print(hex(ct))
```

原文变量：`f1=x^3-c1`、`f2=(2^(8*246)*a+x)^5-c2`，`t=f1.sylvester_matrix(f2,x); res=t.det()`，`small_roots(X=2**64,beta=0.5)`，随后 `gcd(f1,f2)[0]` 取负得 `m`。

## 变体与关联

- **Franklin-Reiter 已知仿射关系**：当 `m2 = a·m1 + b` 的 `a,b` 已知时直接多项式 GCD，见 [[crypto-rsa-franklin-reiter-affine-related-message]]；指数很大时用半 GCD，见 [[crypto-rsa-related-message-polynomial-hgcd-large-e]]。
- **Coppersmith + FR 组合**：先恢复隐藏量再 FR 的另一种组合见 [[crypto-rsa-additive-hidden-small-e-lowbits-coppersmith-franklin-reiter]]。
- **多元消元手法**：结式/Sylvester 矩阵消元的基本用法亦见 [[ctf-crypto-multivariate-elimination-univariate-polynomial]]。
- **PKCS#1 v1.5 的其他攻击面**：填充预言（Bleichenbacher）见 [[crypto-rsa-bleichenbacher-pkcs1v15-padding-oracle]]；本卡是“相同消息多次小指数加密 + 短填充”的确定性恢复，与 oracle 类不同。
- **边界**：若使用 OAEP 随机化填充、每次加密消息不同、或 PS 长度不固定为 8 字节而更长（未知量超大），short-pad 攻击不成立。

## 检测与防御

- **实现侧**：RSA 加密统一用 OAEP；禁止同一消息在同一模数、多个小指数下加密；不要用“解密后前缀匹配”作为授权凭据。
- **检测**：服务端出现同一明文短时间被多次小指数加密的请求；密文长度相同而指数不同；客户端提交的密文结构能被公钥正常加密（即自造 EM）时仍被接受。
- **取证/审计**：检查 PKCS#1 v1.5 填充实现是否强制 `PS≥8` 且随机；确认服务端对解密结果的校验是否有 MAC/签名，而不是仅格式与前缀。
