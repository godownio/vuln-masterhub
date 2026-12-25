---
id: ctf-crypto-crc32-repeated-hash-cycle-period-reduction
title: 重复 CRC32 超大次数循环用状态周期化简：鸽巢原理求周期后对大指数取模
type: scenario
domain: ctf
path: ctf/crypto
technique: crc32-iteration-cycle-period-reduction
tags:
- ctf
- crypto
- crc32
- cycle
- pigeonhole
- hash
- iteration
- reduction
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1235
  verified_at: '2026-12-14T08:35:38+08:00'
  notes: 已对照原文与9张图片核对；周期1431655765、1万位1取模得169873741、6个CRC终值与long_to_bytes拼接AES解密均与原文一致；输入串列表含活动名故卡面未列
url: /docs/ctf/crypto/ctf-crypto-crc32-repeated-hash-cycle-period-reduction/
draft: false
kb_aliases:
- CRC32 周期
- CRC 状态循环
- 大次数哈希化简
- 鸽巢原理求周期
- CRC 迭代终值
---

## 一句话结论

当题目把同一段数据反复做 `N = int("1"*10000)` 次 CRC32 更新、并用终值拼接成 AES 密钥时，不需要真的迭代 N 次：CRC32 状态只有 2^32 种，从固定初值出发的迭代序列必然周期化（原文实测周期 1431655765），把 N 对周期取模后只跑余数次即可得到同一终值。

## 原理

- **CRC32 是 32 位状态的确定性更新**：每次对固定数据做 `crc = crc32(crc, buf)`，本质是有限状态机（状态空间 ≤ 2^32）；由鸽巢原理，序列必然出现重复，此后进入周期。
- **为什么可以取模**：对固定输入，CRC32 更新是可逆的仿射变换，从初值出发的轨道是纯周期的（原文实测迭代若干次后状态回到初值 0）；因此 `f^N(x) = f^(N mod T)(x)`，T 为周期。
- **周期求法**：从初值 0 开始迭代，直到状态再次等于初值，计数即周期。原文对第一个字符串测得周期 1431655765，并说明 6 个待处理字符串的周期相同，对每个串都用同一周期取模。
- **计算量**：`int("1"*10000)` 无法直接循环；`N mod T = 169873741`（原文数值），此后每个串只需约 1.7 亿次迭代，用 C/C++ 可在可接受时间内跑完，得到 6 个 32 位终值。
- **密钥构造**：把 6 个终值按题目顺序 `long_to_bytes` 拼接成 AES 密钥，对密文做 AES-ECB 解密即得明文。

## 触发条件

- 题目对大指数/超大迭代次数的哈希或 PRNG 状态更新求终值，且状态空间较小（如 32 位 CRC）。
- 每次迭代的输入数据固定，更新函数确定且（对固定输入）可逆。
- 需要终值作为密钥/种子参与后续解密。

## 利用步骤

1. 审计源码，确认迭代函数与固定输入，记下初值与次数 N 的表达式。
2. 写快速实现（C/C++ 手写 CRC32 表或调用 zlib），从初值迭代到再次回到初值，得到周期 T。
3. 计算有效次数 `r = N mod T`（Python 大整数取模）。
4. 对每个输入串分别迭代 r 次，记录终值（若各串周期不同，需分别测周期）。
5. 按题目规则拼接终值为密钥，做 AES 解密得到明文。

## PoC

求周期（C，核心逻辑）：

```c
uint32_t crc = 0;
unsigned long long cycle = 0;
do {
    crc = crc32(crc, (const unsigned char *)buf, len);
    cycle++;
} while (crc != 0);          /* 回到初值即一个周期 */
printf("period=%llu\n", cycle);
```

取模与解密（Python）：

```python
N = int("1" * 10000)
T = 1431655765                 # 上一步实测周期
r = N % T
# 对每个串迭代 r 次得到 crc_i（C 侧完成）
key = b"".join(i.to_bytes(4, "big") for i in crcs)
plain = AES.new(key, AES.MODE_ECB).decrypt(ciphertext)
```

## 变体与关联

- 任意小状态迭代（CRC、LCG、MT19937 部分状态、轮转哈希）都可先找周期/不动点再化简；周期检测可用 Floyd 龟兔算法省内存。
- CRC 其他利用方向：CRC32 表缺项逆置换（[[ctf-reverse-crc32-table-missing-entry-reverse-permutation]]）、Zip CRC32 预映像爆破（[[ctf-misc-multi-file-byte-interleave-zip-crc32-preimage-password]]）。
- 边界：状态空间大（SHA-256 等）或每轮输入变化时周期化不可行；更新函数不可逆时只有预周期，需另算进入周期前的步数。

## 检测与防御

- 本题型无直接漏洞；对出题/防御的启示：不要把"迭代很多次的 CRC32"当作密钥派生，CRC 不是密码学哈希，状态小且可周期化。
- 密钥应由 CSPRNG 或慢哈希/KDF 生成；若必须迭代，使用大状态密码学哈希并绑定随机盐。
