---
id: ctf-crypto-double-spn-split-key-mitm-known-plaintext
title: 48 位密钥拆两段的双层自定义 SPN 加密：已知明密文正反向各枚举 2^24 半密钥、以哈希表碰撞做中间相遇
type: scenario
domain: ctf
path: ctf/crypto
technique: double-spn-split-key-mitm-known-plaintext
tags:
- ctf
- crypto
- mitm
- meet-in-the-middle
- known-plaintext
- spn
- sbox
- key-split
- hash-table
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-18'
verification:
  verified_by: V1364
  verified_at: '2026-12-18T14:45:55+08:00'
  notes: 已对照原文全文核对：toofun对6字节key按3+3拆分连续调用fun、fun为md5(3字节key)派生16字节轮密钥的16轮xor→sbox→置换p的SPN、sbox确为256元排列且p/dbox/q与原文C++数组一致（脚本验算）、明密文0467a52a...与flag密文04b34e5a...及输出1337_1n_mddl38f均与原文一致；2^24枚举+unordered_map约3GB内存的口述一致；原文无受影响版本与CVE，标题/正文无比赛名残留。
url: /docs/ctf/crypto/ctf-crypto-double-spn-split-key-mitm-known-plaintext/
draft: false
kb_aliases:
- 48 位拆分密钥中间相遇
- 双层自定义密码 MITM
- 密钥折半中间相遇爆破
- MD5 派生轮密钥 SPN 中间相遇
- 2^24 哈希表碰撞恢复密钥
---

## 一句话结论

当 48 位密钥被程序拆成两段 24 位（各 3 字节）先后对同一明文做两层可逆加密（`C = F(k2, F(k1, P))`）且已知一组明密文时，不必爆破 2^48：正向枚举全部 2^24 个 k1 把中间态存表，反向枚举全部 2^24 个 k2 从密文逆推中间态查表碰撞，即可恢复 k1‖k2，再解密目标密文。本例 F 是 MD5(3 字节 key) 派生轮密钥的 16 轮 S 盒+置换 SPN，逆运算需用逆 S 盒 dbox 与逆置换 q。

## 原理

- **双层加密受中间相遇限制**：`E = F_k2 ∘ F_k1`，若 `k1`、`k2` 各自只有 24 位，正向与反向各枚举 2^24 即可在中间态碰头，复杂度 O(2·2^24) 而非 2^48；代价是 2^24 条「中间态 → k1」的哈希表（约 3GB 内存）。
- **本题加密结构**：`fun(key, pt)` 把 3 字节 key 经 `md5(key).hexdigest()` 取 16 字节轮密钥；16 轮，每轮 `ct = xor(ct, key)` → 逐字节 S 盒替换 `ct[i]=sbox[ct[i]]` → 按置换 p 重排 `nct[i]=ct[p[i]]`。`toofun(key, pt)` 把 6 字节 key 拆成 `key1 = key[:3]`、`key2 = key[3:]`，先 `ct1 = fun(key1, pt)` 再 `ct2 = fun(key2, ct1)`。
- **可逆是 MITM 前提**：S 盒是 0–255 的排列，可建逆表 `dbox[sbox[i]] = i`；置换 p 可建逆 `q[p[i]] = i`。逆运算 `dec` 每轮先按 q 重排 → dbox 逆替换 → xor 轮密钥；16 轮后从密文推回明文。
- **碰撞与解密顺序**：正向把每个 k1 加密已知明文得到的 16 字节中间态作 map 的 key（value 存 k1）；反向对每个 k2 解密密文得中间态，在 map 中查到即得到 k1。两段拼成 6 字节 key 后，解密 flag 密文要先剥后用的 key2（最外层）再剥 key1，顺序写反解不出。
- **给定的明密文对**：明文 `16 bit plaintext` → 密文 `0467a52afa8f15cfb8f0ea40365a6692`；目标 flag 密文 `04b34e5af4a1f5260f6043b8b9abb4f8`。

## 触发条件

- 加密流程把密钥拆成两段（或等价的两层独立子密钥），每段可枚举（本文 2^24；到 ~2^28 量级仍可行）；
- 每层变换是双射（分组密码 / SPN / S 盒+置换），能写出解密逆函数（或原实现自带 decrypt）；
- 已知至少一组明密文对（例如程序泄露的 `pt → ct` 输出）作为碰头支点；
- 可承受 2^24 大小哈希表的内存与时间（C++ 约 3GB、几分钟；Python 需换 numpy/C 扩展）。

## 利用步骤

1. 读加密代码，确认 `toofun` 把 6 字节 key 拆成两段各 3 字节分别调用 `fun` → 双层串联 → 适用 MITM。
2. 写逆变换：`dbox = [0]*256; for i in range(256): dbox[sbox[i]] = i`；`q = [0]*16; for i in range(16): q[p[i]] = i`。
3. 正向：枚举 k1（3 字节，0..2^24-1），`fun(md5(k1), known_pt)` 得中间态，存入 `unordered_map<中间态, k1>`。
4. 反向：枚举 k2，`dec(md5(k2), known_ct)` 得中间态，在 map 中查；命中即得 k1、k2。
5. 拼接 6 字节 key，先 `dec(md5(k2), flag_ct)` 再 `dec(md5(k1), ...)` 得到 16 字节 flag 明文。
6. 用 C++ `-O3` 编译，2^24 的表约需 3GB 内存、几分钟。

## PoC

核心结构（C++，`-O3`）：

```cpp
// 正向建表: hexkey 为 3 字节候选
uchar pt[] = "16 bit plaintext";
copy(MD5((char*)hexkey, 3).digest, md5key);
fun(md5key, pt, tmp);                      // 16 轮 SPN 加密
map[std::string((char*)pt, 16)] = std::string((char*)hexkey, 3);

// 反向查表: 对 16 字节密文块做逆运算
uchar ct[] = "\x04g\xa5*\xfa\x8f\x15\xcf\xb8\xf0\xea@6Zf\x92"; // 0467a52a...
copy(MD5((char*)hexkey, 3).digest, md5key);
dec(md5key, ct, tmp);                      // 逆置换 q → 逆 S 盒 dbox → xor
if (map.find(std::string((char*)ct, 16)) != map.end()) { /* 得到 k1, k2 */ }
```

逆变换生成（Python 提取逆表）：

```python
dbox = [0]*len(sbox); q = [0]*len(p)
for i in range(len(sbox)): dbox[sbox[i]] = i
for i in range(len(p)):    q[p[i]] = i
```

示例输出：

```text
Key found
1337_1n_mddl38f
```

## 变体与关联

- 变体：两层用不同密码也成立（各自子密钥可枚举、可逆即可）；三段及以上密钥可推广为多层 MITM（分割点按两侧枚举量均衡选）。
- 关联：[[ctf-crypto-multi-layer-aes-mitm-known-plaintext]]（多层 AES 串联的同类中间相遇，4 层 2+2 分割 + 小候选集派生）、[[ctf-crypto-subset-sum-mitm-half-split]]（折半建字典思想）、[[ctf-crypto-rsa-small-key-meet-in-middle-split-powers]]（RSA 小空间拆段）。
- 边界：密钥段长度超过 ~2^28 后内存/时间不可行；无已知明密文对、或层变换不可逆（如带截断）时无法直接碰头；中间态碰撞可能多解，可用第二组明密文验证。

## 检测与防御

- 密码设计：不要把长密钥拆成两段串联使用——2×24 位双层的安全强度只有 ~24 位 MITM 成本；应使用标准算法与足够长的单密钥。
- 实现：自定义 SPN 用 MD5(短 key) 派生轮密钥并不增加安全性，攻击只面对 2^24 的 key 空间本身。
- 评估：遇到「自定义分组密码 + 短 key」先估算 MITM 复杂度（2·2^(n/2)）再决定可破性。
