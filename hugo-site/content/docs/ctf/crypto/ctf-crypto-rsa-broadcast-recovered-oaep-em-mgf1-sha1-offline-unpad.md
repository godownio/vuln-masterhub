---
id: ctf-crypto-rsa-broadcast-recovered-oaep-em-mgf1-sha1-offline-unpad
title: RSA 广播攻击恢复出 OAEP 填充块后的离线 EME-OAEP 解包：MGF1-SHA1 解 maskedSeed/maskedDB 两重掩码，校验首字节 0x00 与 label 哈希，取 0x01 分隔符后明文（改造 python-pkcs1 跳过 RSA 解密直接喂 em）
type: scenario
domain: ctf
path: ctf/crypto
technique: rsa-broadcast-oaep-em-offline-mgf1-unpad
tags:
- ctf
- crypto
- rsa
- oaep
- mgf1
- sha1
- broadcast
- unpadding
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1422
  verified_at: '2026-12-20T11:52:30+08:00'
  notes: 已对照原文核对：e=3 广播恢复出完整 EM 后按 EME-OAEP(SHA-1/MGF1,k=256) 离线解包、首字节 0x00/lHash/0x01 分隔符校验、改造 python-pkcs1 decrypt() 喂 em 的代码均与原文一致；未本机复跑
url: /docs/ctf/crypto/ctf-crypto-rsa-broadcast-recovered-oaep-em-mgf1-sha1-offline-unpad/
draft: false
kb_aliases:
- OAEP 离线解包
- OAEP unpadding
- EME-OAEP 解码
- MGF1-SHA1 解掩码
- 广播攻击后 OAEP 解包
- python-pkcs1 改造
---

## 一句话结论

RSA 小指数广播攻击（三组 e=3、互素模数 CRT 合成后开立方，见关联卡）恢复出的不是明文而是等长的 **OAEP 编码块 `EM`**；只要拿到完整 `EM`，不需要私钥和填充预言机，按 PKCS#1 的 EME-OAEP 解码即可离线还原消息：拆分 `0x00 || maskedSeed || maskedDB`，用 MGF1（SHA-1）互解两重掩码得到 `seed` 与 `DB`，校验 `DB` 前 hLen 字节等于 `Hash(label)`、其后 `0x00…0x01` 分隔符位置，分隔符后的字节就是明文。

## 原理

- **OAEP 编码结构**（EME-OAEP，以 SHA-1 为例 hLen=20，k=模数字节数如 256）：
  - `EM = 0x00 || maskedSeed || maskedDB`
  - `DB = lHash || PS(若干 0x00) || 0x01 || M`
  - `maskedDB = DB ^ MGF1(seed, k-hLen-1)`；`maskedSeed = seed ^ MGF1(maskedDB, hLen)`
  - `MGF1(seed, len)`：对 `i = 0,1,…` 计算 `Hash(seed || i2osp(i,4))` 拼接截断到 len。
- **为什么能离线解**：OAEP 解码只用公开的哈希与 MGF1，不需要私钥——只要 `EM` 完整。广播攻击（`c_i = EM^3 mod n_i`，CRT + 整数立方根）恰好给出了完整 `EM`。
- **原文做法**：把 `python-pkcs1` 的 `decrypt()` 改造成"直接喂 em"：设 `k=256`，`em` 为广播恢复出的 256 字节；保留其后的 EME-OAEP 解码部分（`mgf1` 用 `hashlib.sha1`，`xor` 逐字节），校验通过返回 `rest[i+1:]`（输出为一句含密码/flag 提示的文本）。
- **成立前提**：三次加密的明文必须相同——此处是同一个 OAEP 编码块 `EM`（例如挑战使用了固定/确定性 seed）；真实 OAEP 每次随机 seed，`EM` 不同则广播攻击不成立。

## 触发条件

- 已通过广播攻击（或其它方式）恢复出完整 OAEP 编码块 EM，长度等于 k（模数字节数，原文 2048 位 → 256 字节）。
- 知道 OAEP 参数：哈希与 MGF 均为 SHA-1（原文 `hash_class=hashlib.sha1`）、空 label、k=256。
- 无需私钥、无需填充预言机（纯离线计算）。

## 利用步骤

1. 三组 `(n_i, e=3, c_i)` CRT 合成 `m^3` 后 `iroot(·,3)` 得 256 字节 `em`（见关联卡 [[ctf-crypto-rsa-hastad-broadcast-e3-crt]]）。
2. 取 `hLen=20`（SHA-1）、`k=256`：`y=em[0]`、`maskedSeed=em[1:21]`、`maskedDB=em[21:]`。
3. `seed = maskedSeed ^ MGF1(maskedDB, 20)`；`DB = maskedDB ^ MGF1(seed, k-20-1=235)`。
4. 校验：`y == 0x00`；`DB[:20] == SHA1(label)`（label 为空则 `SHA1(b"")`）；在 `DB[20:]` 中找 `0x01`，其前必须是全 `0x00`（PS 段）。
5. `M = DB[20+i+1:]` 即明文（含 flag/密码提示）。

## PoC

原文改造后的 OAEP 解包核心（整理为 Python 3 等价写法）：

```python
import hashlib

def mgf1(seed, mask_len, hash_class=hashlib.sha1):
    h_len = hash_class().digest_size
    T = b''
    for i in range((mask_len + h_len - 1) // h_len):
        T += hash_class(seed + i.to_bytes(4, 'big')).digest()
    return T[:mask_len]

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def oaep_decode(em, k=256, label=b'', hash_class=hashlib.sha1):
    h_len = hash_class().digest_size
    lhash = hash_class(label).digest()
    y, masked_seed, masked_db = em[0], em[1:h_len+1], em[1+h_len:]
    if y != 0:                                  # 首字节必须为 0x00
        raise ValueError('decryption error')
    seed = xor(masked_seed, mgf1(masked_db, h_len, hash_class))
    db = xor(masked_db, mgf1(seed, k - h_len - 1, hash_class))
    label_hash_prime, rest = db[:h_len], db[h_len:]
    i = rest.find(b'\x01')                      # PS(0x00...) 后的 0x01 分隔符
    if i == -1: raise ValueError('decryption error')
    if rest[:i].strip(b'\x00') != b'': raise ValueError('decryption error')
    if label_hash_prime != lhash: raise ValueError('decryption error')
    return rest[i+1:]                           # 明文 M

em = long_to_bytes(m)        # 广播攻击 iroot 得到的 256 字节 OAEP 编码块
print(oaep_decode(em))
```

说明：原文直接改 `python-pkcs1` 的 `decrypt()`（`em = <恢复出的明文串>`、`k=256`，保留 `mgf1/EME-OAEP decoding` 部分）；以上按其逻辑整理，原文样例输出为一句含密码提示的文本（此处不抄录题面具体内容）。

## 变体与关联

- 攻击前半：[[ctf-crypto-rsa-hastad-broadcast-e3-crt]]（三组 e=3 同明文 CRT + 开立方）；[[crypto-rsa-affine-broadcast-crt-coppersmith]]（仿射广播变种）。
- 关联 OAEP 其它攻击面：[[crypto-rsa-manger-oaep-first-byte-oracle]]（Manger 首字节预言机，需要解密 oracle 的另一路线）；本卡是"已有 EM 无 oracle"的离线解包，二者互补。
- 变体：哈希/MGF 换成 SHA-256 时改 `hash_class=hashlib.sha256`（hLen=32）；k 按模数字节数（1024 位→128 等）；带 label 时 `lhash = Hash(label)`。
- 变体：广播恢复出的 EM 首字节若不为 0x00 或 DB 寻找 0x01 失败，检查 e/模数组合、是否混用不同 seed 的 EM。

## 检测与防御

- OAEP 的正确使用要求每次加密取**随机 seed**，使同一消息每次 `EM` 不同——广播攻击对随机化 OAEP 不成立；若实现里 seed 固定/由确定性派生，需立刻修复。
- 避免用 e=3 且依赖"同消息多次加密"的流程；如需对同一明文多次加密，使用不同随机性并考虑填充/密钥长度约束。
- 审计（CTF/代码视角）：看到"OAEP + 同消息多模数 + 小 e"即组合广播与离线解包两步；看到 `python-pkcs1`/自实现 `mgf1` 时注意其解码只依赖公开参数。
