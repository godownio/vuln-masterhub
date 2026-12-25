---
id: blockchain-wallet-iota-wots-normalized-bundle-m-tryte-private-key-recovery
title: IOTA WOTS 签名漏洞：normalized bundle hash 首个 tryte 为 M（十进制 13）时第 0 块私钥零次哈希直接出现在签名里，沿海绵哈希链迭代还原整把私钥后重签转账盗走地址资金
type: scenario
domain: blockchain
path: blockchain/wallet
technique: iota-wots-normalized-bundle-m-tryte-private-key-recovery
tags:
- blockchain
- wallet
- iota
- wots
- winternitz
- one-time-signature
- hash-signature
- tryte
- bundle-hash
- private-key-recovery
- signature-forgery
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1382
  verified_at: '2026-12-18T22:35:26+08:00'
  notes: 已对照原文全文与15张截图核对：Ni=13-TtoD(H[N])、M=13 时第0块私钥零哈希暴露、海绵链迭代还原整把私钥、安全等级2为54块/4374 trytes、等级2签名拆两笔交易、normalized 归一化(3段×27)与修复方式(obsoleteTag+1重算)均与原文一致；时间线(2017-08-14 39.61Gi→09-06 花出→11-29 02:41 转入23.46Gi、07:21 被盗)与图12一致；PoC为概念性伪代码，未复跑。
url: /docs/blockchain/wallet/blockchain-wallet-iota-wots-normalized-bundle-m-tryte-private-key-recovery/
draft: false
kb_aliases:
- IOTA WOTS M tryte 私钥恢复
- normalized bundle hash 首 tryte M
- WOTS 一次性签名 私钥泄露
- IOTA 地址复用 私钥还原
- IOTA signature M tryte key recovery
- Winternitz OTS 签名泄露私钥
---

## 一句话结论

IOTA 的 WOTS（Winternitz 一次性）签名按 normalized bundle hash 第 N 个 tryte 的值决定第 N 块私钥要哈希多少次：`Ni = 13 − TtoD(H[N])`。当该 tryte 为 `M`（十进制 13）时 `Ni = 0`，第 N 块私钥未经任何哈希、原样出现在签名里。若这个 `M` 恰好落在**第一个 tryte**（约 1/27，接近 4% 的 bundle），攻击者直接拿到私钥第 0 块 `H[0]`，再按 IOTA 私钥的海绵哈希链结构逐块迭代出整把私钥（安全等级 2 共 54 块 / 4374 trytes），用它给新转账重新签名，即可转走此后转入该复用地址的资金。

## 原理

- **平衡三进制 tryte**：IOTA 使用平衡三进制（trit 取 `T`=-1、`0`、`1`），1 tryte = 3 trits、共 27 个值，字母表为 `9,A–Z`（`9`=0，`A`=1，…，`L`=12，`M`=13，`N`=−13，…，`Z`=−1）。`TtoD` 就是 tryte 字母到十进制（−13..13）的映射，`M` 对应 13。
- **种子与私钥**：钱包由 81 trytes 的 seed 按 index 派生地址对应的私钥；安全等级 1/2/3 的私钥总长分别为 `2187 × level` trytes（官方钱包默认等级 2，即 4374 trytes），按 81 trytes 一块分成 `L = 27 × level` 块（等级 2 = 54 块）。
- **地址（公钥）派生**：私钥每块各自哈希 26 次（`H^26`），拼接成 digest，再对 digest 哈希 2 次（`H^2`）得到地址。
- **WOTS 签名**：对要签的 normalized bundle hash 的每个 tryte `H[N]`，把第 N 块私钥哈希 `Ni = 13 − TtoD(H[N])` 次作为签名第 N 块。验证则对签名块做 `Nj = 13 + TtoD(H[N])` 次哈希，再走 `H^26 → digest → H^2` 与地址比对——因为 `Ni + Nj = 26`，验证结果正好等于“私钥哈希 26 次”。
- **M tryte 暴露一块私钥**：`H[N] = 'M'`（13）时 `Ni = 0`，签名第 N 块即私钥第 N 块，明文泄露。普通的单块泄露并不致命；真正致命的是私钥的派生方式。
- **私钥是海绵哈希链**：IOTA 私钥很长（数千 trytes），由海绵结构被逐块链式生成：`seed → f → H[0]`，然后 `H[0] → f → H[1] → f → H[2] → …`。因此拿到 `H[0]` 就能顺着迭代重建剩下的全部私钥块。
- **normalized bundle hash**：签名对象不是 bundle hash 本身，而是归一化后的版本。把 81 tryte 的 bundle hash 切成 3 段 × 27 tryte，每段把各 tryte 的十进制值求和得 `sum`；`sum > 0` 时从该段第一个 tryte 起循环减 1（减到最小值 `T` 后从下一 tryte 继续），`sum < 0` 时则循环加 1，直到该段和为 0。归一化使每块私钥平均被哈希约 13 次。
- **bundle hash 的输入**：由 bundle 内每笔交易的 `address`、`value`、`obsoleteTag`、`timestamp`、`currentIndex`、`lastIndex` 计算；IOTA 交易定长 2673 trytes。
- **安全等级 2 的签名要拆两笔交易**：单笔交易签名段只有 2187 trytes，等级 2 的 4374 tryte 签名被拆成两半——一半在 `value < 0` 的输入交易里，另一半在 `value = 0` 的交易里，按 index 拼回完整签名。
- **为什么“首个 tryte 为 M”能还原整把私钥**：只要第一个 tryte 为 `M`，第 0 块私钥即被直接泄出，再经海绵链迭代即得全部私钥；若 `M` 落在其它位置，只暴露那一块，无法向前反推。文章指出满足“normalized bundle hash 第一个 tryte 为 M”的 bundle 接近 4%。
- **一次性签名本身的约束**：一次签名后攻击者知道每块 `H^13(privkey)`（签名块），可正向算出 `H^14..H^26`（约 50% 的链值）；同一地址签第二次会再暴露另一段随机链值，两者结合即可伪造签名——所以“地址只能签一次”是 WOTS 的固有前提。

## 触发条件

- 目标地址在存在该缺陷的 IOTA 签名规则下**至少签过一次名**（Tangle 上有该地址花出资金的输入交易、带 `signatureMessageFragment`）。
- 该次签名的 normalized bundle hash **第一个 tryte 为 `M`（十进制 13）**（概率约 1/27）；否则该 bundle 不能还原整把私钥。
- 该 bundle 可公开读取（Tangle / 节点 API）：可从签名片段按 index 拼出签名第 0 块（等级 2 需跨两笔交易拼 4374 trytes）。
- 攻击者知道对应安全等级与 index 的派生关系，能对 `H[0]` 沿海绵链迭代出 `L = 27 × level` 块。
- 受害者之后又向这个已用过的地址转入过资金（地址复用）或该地址仍有余额，攻击者可用还原的私钥签新转账把钱转走。
- 处于修复前版本（签名允许 normalized bundle hash 含 `M`）；修复后会调整 index 0 交易的 `obsoleteTag` 重算 bundle hash 直到不含 `M`，该攻击失效。

## 利用步骤

1. 取目标地址，在 Tangle 上找到它带签名的资金流出 bundle（`value < 0` 的输入交易；等级 2 时另一段签名在 `value = 0` 的交易里，按 `currentIndex` 顺序拼接）。
2. 用 bundle 内各交易的 `address/value/obsoleteTag/timestamp/currentIndex/lastIndex` 重算 bundle hash，再做 normalized（3 段 × 27 tryte 逐段把和调为 0）。
3. 看 normalized bundle hash 的第一个 tryte 是否 `M`（十进制 13）。不是则这个 bundle 无法直接还原整把私钥。
4. 第一个 tryte 是 `M` ⇒ `Ni = 13 − 13 = 0`：签名第 0 块（81 trytes）就是私钥第 0 块 `H[0]`。
5. 沿海绵哈希链 `H[i+1] = f(H[i])` 迭代出 `L = 27 × level` 块，拼出完整私钥（等级 2：54 块、4374 trytes）。
6. 用完整私钥对一笔新转账（把该地址余额转给攻击者地址）按正常 WOTS 流程签名并广播。
7. 原文记录的现场：受害者 2017-08-14 向某地址转入 39.61 Gi，2017-09-06 该地址花出（签名一次）；2017-11-29 02:41 又向同一地址转入 23.46 Gi，约 4 小时后（07:21）出现 23.46 Gi 的转出交易，资金被盗。

## PoC

原文只给了结构示意与外部脚本线索，没有给出可直接运行的完整代码。按原文算法整理的概念性伪代码如下：

```python
# 输入：目标地址及它的一笔签名 bundle（从 Tangle/节点拉取）
bundle = fetch_bundle_for_address(target_address)
# 交易字段：address / value / obsoleteTag / timestamp / currentIndex / lastIndex / signatureMessageFragment

# 1) bundle hash -> normalized bundle hash（3 段 x 27 tryte，逐段把 TtoD 之和调成 0）
bh  = bundle_hash(bundle)          # 由各交易 address/value/obsoleteTag/timestamp/currentIndex/lastIndex 计算
nbh = normalize(bh)                # 每 27 tryte 一段，从段首 tryte 起 +/-1 直到段内 TtoD 和为 0

if TtoD(nbh[0]) != 13:             # 首个 tryte 不是 M(13)：这个 bundle 还原不了整把私钥
    raise SystemExit("not an M-first bundle")

# 2) 首个 tryte 是 M => Ni = 13 - 13 = 0，签名第 0 块 == 私钥第 0 块
sig = "".join(tx.signatureMessageFragment for tx in sorted(bundle, key=lambda t: t.currentIndex))
key0 = sig[:81]                    # 81 trytes

# 3) 海绵链迭代出剩余私钥块（level=2 -> L=54 块）
level = 2
chunks = [key0]
for _ in range(1, 27 * level):
    chunks.append(sponge_f(chunks[-1]))   # H[i] = f(H[i-1])，具体 absorb/squeeze 依 IOTA 实现
private_key = "".join(chunks)      # 4374 trytes

# 4) 用完整私钥给转给攻击者地址的新交易做正常 WOTS 签名并广播
tx = build_transfer(src=target_address, dst=attacker_address, value=balance(target_address))
sig = wots_sign(private_key, normalize(bundle_hash(tx)))
broadcast(tx, sig)
```

说明：`sponge_f`、bundle 序列化等实现细节原文没有给出（只给了结构图和公式），上面是步骤级伪代码，未在本机复跑；不同安全等级下 `L` 和需要拼接的交易数不同（等级 1 为 27 块 / 2187 trytes，签名单笔交易即可装下）。

## 变体与关联

- **其它 hash-based 一次性签名的泄露**：Lamport OTS 每签一次也会给出约一半私钥（按消息哈希 bit 从每对私钥中选一个）；同地址签两次可暴露约 75% 并允许伪造。WOTS 的特别之处是暴露的是哈希链中间值，`M` 位置直接等于把那一块私钥明文给出，再叠加海绵链派生就成了整把私钥。
- **归一化带来的其它弱点**：把每段 27 tryte 的和强制调 0 会让后段相同、仅前段不同的 bundle 更容易落到同一 normalized bundle hash（降低碰撞复杂度），但影响有限。
- **旧版哈希算法**：IOTA 早期 Curl 哈希自身有密码学缺陷（后来换 Kerl），与本案缺陷叠加时代更脆弱。
- **地址复用的其它来源**：快照机制清理 Tangle 时，钱包会按 index 重新附加前面空余额的地址，也可能造成地址被再次使用。
- **关联卡片**：[[ctf-crypto-sm3-chain-ots-step-collision-forgery]]（SM3 哈希链一次性签名 + 多次签名 oracle 逐段拼接伪造）、[[blockchain-wallet-clef-secrets-dat-plaintext-master-seed-backup-decrypt]]（钱包种子/密钥明文泄露）、[[blockchain-wallet-node-rpc-export-unauth-keystore-disclosure]]（钱包 keystore 泄露 → 离线破解）。

## 检测与防御

- **签名实现（修复）**：计算 normalized bundle hash 时若结果中包含 `M`，就把 index 0 交易的 `obsoleteTag` 加 1，重新算 bundle hash / normalized，循环直到结果不含 `M`（原文所述修复方式）。
- **钱包与用户**：绝不重用地址——一次性签名地址签过（花出过）之后不再收币；发款始终用新 index 地址。
- **协议设计**：避免自研哈希签名；用 WOTS 时签名必须真正一次性，且私钥各块应由 seed 独立派生，而不是链式 `f` 迭代（否则单块泄露即等于整把私钥）。
- **检测**：链上分析把“签过一次后又有转入”的地址标为高风险；监控同一地址是否出现两笔以上不同 bundle 的输入交易（地址重用）。
- **认知**：hash-based 签名不依赖大数分解/离散对数，被认为抗量子，但一次性前提与实现细节一旦被破坏（如本 `M` tryte 漏洞），整把私钥仍可被还原。
