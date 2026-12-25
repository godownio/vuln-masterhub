---
id: blockchain-wallet-ethereum-tx-ecdsa-nonce-reuse-r-collision-private-key-recovery
title: 以太坊链上交易签名 r 相同（ECDSA nonce 复用）恢复账户私钥：web3 取签名比对 r，ethereumjs-tx hash(false) 算未签名交易摘要 z，k=(z1-z2)/(s1-s2)、d=(s1*k-z1)/r mod n
type: scenario
domain: blockchain
path: blockchain/wallet
technique: ethereum-tx-signature-r-collision-ecdsa-nonce-reuse-key-recovery
tags:
- ethereum
- ecdsa
- nonce-reuse
- private-key
- signature
- blockchain
- wallet
- secp256k1
- web3
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1432
  verified_at: '2026-12-20T16:47:48+08:00'
  notes: 已对照原文及 4 张图核对：两笔交易 r 相同(0x69a7...)而 s 不同、v=0x29、nonce 0/1 与原文一致；推导 k=(z1-z2)/(s1-s2)、d=(s1*k-z1)/r、以太坊 legacy z 用 ethereumjs-tx hash(false)（不含签名，hash(true) 为 TxHash）、inverse_mod 扩展欧几里得实现均与原文一致；PoC 用符号值未含原题私钥/地址；未复现
url: /docs/blockchain/wallet/blockchain-wallet-ethereum-tx-ecdsa-nonce-reuse-r-collision-private-key-recovery/
draft: false
kb_aliases:
- 以太坊 ECDSA nonce 复用
- 交易签名 r 相同恢复私钥
- 以太坊私钥恢复
- ethereumjs-tx hash(false)
- ECDSA 随机数冲突
- k 冲突恢复私钥
- 以太坊链上签名 nonce reuse
---

## 一句话结论

只拿到一个以太坊地址时，从其链上交易里找出两笔 `r` 值相同的签名（同一随机数 k 被复用于两条不同消息），就能代数恢复账户私钥：`k = (z1-z2)/(s1-s2) mod n`、`d = (s1*k - z1)/r mod n`（n 为 secp256k1 阶）；其中以太坊 legacy 交易的签名摘要 z 要对「未签名交易」重新哈希（原文用 ethereumjs-tx 的 `tx.hash(false)`，`false` 表示不含签名），s 直接用签名里的值，最后把恢复出的 d 导入钱包即可控制该地址。

## 原理

- **ECDSA 签名**：取消息哈希经截断得到 z；随机数 k∈[1,n-1]；`r = (k*G).x mod n`；`s = k^-1 (z + r*d) mod n`，签名为 (r, s)。
- **r 只由 k 决定**：同一曲线下同一个 k 必得同一个 r。同一私钥对两条消息复用 k 时，两签名 r 相同：
  - `s1*k = z1 + d*r`，`s2*k = z2 + d*r`
  - 相减：`(s1 - s2) * k = z1 - z2` → `k = (z1-z2)/(s1-s2) mod n`
  - 代回：`d = (s1*k - z1)/r mod n`（等价 `(s2*k - z2)/r`）。
- **以太坊的曲线与公开数据**：以太坊用 secp256k1，曲线阶 `n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141`；账户地址是公钥哈希截取，只有地址无法反推私钥，但每笔交易的签名 (r, s, v) 都公开在链上——所以「找出 r 冲突的两笔交易」是起点。
- **以太坊 z 的求法（关键坑）**：legacy 交易的签名摘要 z 是 RLP(未签名交易字段) 的 keccak256（EIP-155 起在 RLP 里加入 chainId,0,0）。原文用 ethereumjs-tx：
  - `tx.hash(false)` → 不含签名信息的哈希，即签名摘要 z（要的值）；
  - `hash(true)`（默认）→ 把 v,r,s 也算进去，得到的是交易哈希（浏览器上看到的 TxHash），不是 z。
  - 原文两笔交易 v=41（0x29），属 EIP-155 受保护 legacy 交易（chainId=3）。
- **历史教训**：2010 年某游戏机的 ECDSA 实现固定使用同一个 k，任意两条签名就能恢复私钥；2013 年某 Java 随机数生成器缺陷会导致 k 冲突，使部分比特币钱包私钥被恢复——ECDSA 的安全依赖每次签名 k 唯一且不可预测。

## 触发条件

- 目标是以太坊（或同类 secp256k1 ECDSA）地址，其链上有 ≥2 笔由同一私钥签名、且签名 `r` 相同的交易（nonce 复用）。
- 能拿到两笔交易的 (r, s, v) 与原始交易字段（nonce、gasPrice、gasLimit、to、value、data）以重算 z。
- `s1 != s2`，且 `s1-s2`、`r` 在模 n 下可逆（有效签名必然可逆）。

## 利用步骤

1. 取目标地址的交易列表（web3.eth.getTransaction 或区块浏览器），按 blockNumber 找出来自该地址且 **r 相同** 的两笔——原文地址下几十笔里只有最早两笔是同一签名者签的，其余是他人转入/转出。
2. 记录两笔交易的 nonce、gasPrice、gasLimit、to、value、data、v、r、s。
3. 计算 z1、z2：用 ethereumjs-tx 构造交易后 `tx.hash(false)`（或自行 RLP 编码未签名交易再 keccak256）。
4. 用 Python 做模 n 运算：`k=(z1-z2)*inv(s1-s2) mod n`，`d=inv(r)*(s1*k - z1) mod n`（原文的 `inverse_mod` 取自 python-ecdsa 的扩展欧几里得实现）。
5. 验证：用 d 推出公钥/地址应与目标地址一致。
6. 将 d 导入钱包或用它签交易，即可控制该地址。

## PoC

```js
// 计算签名摘要 z（ethereumjs-tx）：hash(false) 才是不含签名的签名哈希
const EthereumTx = require('ethereumjs-tx');
const tx1 = new EthereumTx(rawTx1);   // rawTx 含 nonce/gasPrice/gasLimit/to/value/data/v/r/s
const tx2 = new EthereumTx(rawTx2);
const z1 = tx1.hash(false).toString('hex');
const z2 = tx2.hash(false).toString('hex');
console.log(z1, z2);
```

```python
def inverse_mod(a, m):
    """Inverse of a mod m（扩展欧几里得）."""
    if a < 0 or m <= a:
        a = a % m
    c, d = a, m
    uc, vc, ud, vd = 1, 0, 0, 1
    while c != 0:
        q, c, d = divmod(d, c) + (c,)
        uc, vc, ud, vd = ud - q * uc, vd - q * vc, uc, vc
    assert d == 1
    return ud if ud > 0 else ud + m

def recover_privkey(n, r, s1, s2, z1, z2):
    k = ((z1 - z2) * inverse_mod(s1 - s2, n)) % n
    d = (inverse_mod(r, n) * (s1 * k - z1)) % n
    return d, k

n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # secp256k1 order
d, k = recover_privkey(n, r, s1, s2, z1, z2)
print("privatekey: %x\n k: %x" % (d, k))
```

说明：r、s1、s2、z1、z2 换成目标两笔交易的对应值；仅用于授权测试/教学。

## 变体与关联

- 通用数学与验证：[[crypto-ecc-ecdsa-nonce-reuse-private-key-recovery]]（同一公式的通用 ECDSA 场景；本卡补充「以太坊地址 → 链上交易找 r 冲突 → ethereumjs-tx 求 z」的链上落地面）。
- 相关：[[crypto-ecc-ecdsa-predictable-nonce-public-seed-recovery]]（k 由公开种子派生）、[[crypto-ecc-ecdsa-partial-nonce-leak-lattice]]（k 仅部分泄露时用格）、[[blockchain-wallet-iota-wots-normalized-bundle-m-tryte-private-key-recovery]]（另一条链上的钱包私钥恢复）。
- 变体：EIP-1559（type 2）交易的签名摘要是 `keccak256(0x02 || RLP(...))`，用对应库求 z 同理；原文只涉及 legacy 交易。
- 边界：z 算错（把 TxHash 当 z、漏掉 EIP-155 的 chainId,0,0、未按原字段重编码）会得到错误 k/d；两笔交易 r 不同、或 s1==s2 时公式不成立；仅有钱包签名（如 personal_sign 前缀差异）时需按实际摘要方式计算。

## 检测与防御

- 防御：钱包/签名服务使用 RFC 6979 确定性 nonce 或 CSPRNG 生成 k，绝不复用；避免弱随机数（如时间种子、缺陷 PRNG）；签名失败重试不得复用 k；使用经审计的签名库/硬件钱包。
- 检测：链上同一地址出现签名 r 重复；批量扫描历史交易 r 碰撞可发现已被暴露的账户。
- 响应：发现 r 复用即视为私钥已泄露，立刻转移资产、更换密钥并排查签名端随机数来源。
