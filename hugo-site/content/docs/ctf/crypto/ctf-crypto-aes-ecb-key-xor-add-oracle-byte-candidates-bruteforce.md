---
id: ctf-crypto-aes-ecb-key-xor-add-oracle-byte-candidates-bruteforce
title: AES-ECB 加密 oracle 把操作数逐字节 XOR/ADD 到 key 上：同一位置 XOR(i) 与 ADD(j) 密文相等 ⇒ i^k == (j+k) mod 256，收集命中对得 key 字节候选集，离线枚举候选解 flag 密文
type: scenario
domain: ctf
path: ctf/crypto
technique: aes-ecb-key-xor-add-oracle-ciphertext-equality-byte-candidates
tags:
- ctf/crypto
- aes
- ecb
- oracle
- key-recovery
- xor
- add
- bruteforce
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1414
  verified_at: '2026-12-20T08:43:37+08:00'
  notes: 已对照原文题解与脚本核对：XOR/ADD oracle 对同一位置操作数密文相等 ⇒ i^k==(j+k) mod 256 的推导、xor_add 候选枚举、16 位置候选笛卡尔积 + key 反序 pyaes 解密含 flag 判定均与原文一致；原脚本第 16 位置未查询，卡片以全候选兜底并注明；PoC 未对远端复跑。
url: /docs/ctf/crypto/ctf-crypto-aes-ecb-key-xor-add-oracle-byte-candidates-bruteforce/
draft: false
kb_aliases:
- AES oracle XOR ADD key
- 加密 oracle 密文相等恢复 key 字节
- XOR ADD oracle 密钥候选集
- AES-ECB 选择操作数 oracle
- key 候选集笛卡尔积离线爆破
---

## 一句话结论

服务每次连接生成 16 字节随机 AES-ECB key 加密 flag 并返回 base64 密文；提供 XOR oracle 与 ADD oracle：提交 hex 操作数后，服务把操作数逐字节与 key 做异或/加法（&0xff）再加密返回密文。对同一字节位置只改这一字节枚举 i、j（1..255）：若 `XOR(i)` 与 `ADD(j)` 的密文相同，则必有 `i ^ k == (j + k) mod 256`；收集该位置所有命中 (i,j) 对，可筛出此字节 key 的候选集（单字节约束可能多解，所以是候选集）。最后离线对 16 个位置的候选集做笛卡尔积，用 pyaes 解密截获的 flag 密文、搜 `flag` 即得明文。

## 原理

- **密文相等 ⇔ 该字节被变换后的 key 相同**：两次 oracle 加密的是同一个明文 flag，AES-ECB 是确定性加密；密文相等当且仅当 16 字节 key 完全相同。XOR oracle 的 key 是 `k ^ op_x`，ADD oracle 的 key 是 `(k + op_a) & 0xff`（逐字节模 256 加，原文验证过不会溢出）；当操作数只有位置 p 一字节非 0、其余为 0 时，其余 15 字节 key 不变，密文相等就等价于位置 p 上 `i ^ k_p == (j + k_p) mod 256`。
- **候选集推导**：对位置 p，记录所有命中对 `(i, j)`；候选 `x` 需对所有命中对满足 `x ^ i == (x + j) mod 256`。原文脚本 `xor_add()` 就是枚举 `x∈0..255` 检查 `x ^ xor_key[l] == x + add_key[l]` 收集候选。有的位置候选唯一，有的位置有多个（如 `x` 低位相同产生巧合），因此每位置得到 1~256 个候选。
- **离线爆破**：把 16 个位置的候选列表做笛卡尔积（多数位置仅 1~16 个候选；原文最后一字节候选为 0..255，其余位置候选总数约 3^15 级，但先按字节序/筛选可快速跑完），对截获的目标密文用 `pyaes.AESModeOfOperationECB(key[::-1])` 解密 4 个块，检查明文含 `flag` 即命中。原文字节顺序与 AES key 相反，所以拼出的 key 需要 `k[::-1]`。
- **DEC oracle**：另有"提交 base64 key 做 AES 解密"的选项（原文测试 key 长度/非法 base64 会抛 ValueError / binascii.Error），可用来本地验证或直接解密，但并非必需——有 flag 密文与候选 key 后离线 pyaes 即可。
- **同连接约束**：key 每次连接都变，所有 oracle 查询与目标密文必须在同一次连接内完成。

## 触发条件

- 加密服务每次连接用同一随机 key，暴露"对 key 做用户可控逐字节 XOR/ADD 后再 AES-ECB 加密固定明文并返回密文"的 oracle；
- 同一连接内另有该固定明文的密文（`XOR 00` 或 `ADD 00` 即基准）；
- 明文长度有限（此处 4 块 64 字节），便于离线解密验证。

## 利用步骤

1. 连一次服务，发 `XOR` 操作数 `00`（或任意 0）拿到 flag 的 AES-ECB 基准密文 c（base64）。
2. 对位置 p=0..14（原文取前 15 个字节位置）：
   - 对 i=1..255 发 `XOR` 操作数 `hex(i) + "00"*p`（数值上等于 `i << (8*p)`，即第 p 字节置 i），把返回密文存入集合 A；
   - 对 j=1..255 发 `ADD` 操作数 `hex(j) + "00"*p`，若返回密文 ∈ A，记录命中对 (i,j)；
   - 对全部命中对求候选 `x`：`x ^ i == (x + j) & 0xff`。
3. 第 16 个位置可直接用 0..255 全候选（或同样求候选）。
4. 离线对候选做笛卡尔积，用 `k[::-1]` 拼 key、pyaes 解密 c；明文含 `flag` 即得 flag。

## PoC

```python
from pwn import *
from base64 import b64decode
import pyaes

io = remote(host, port)

def oracle(cmd, operand_hex):
    io.recvuntil("-----------------------------*\n")
    io.sendline(cmd)                              # "XOR" / "ADD"
    io.recvuntil("Please choose the operand in hex >>> ")
    io.sendline(operand_hex)
    data = io.recvuntil("------------------------------\n")
    return data.split("Ciphertext is  ")[1].split("\n")[0]

c = oracle("XOR", "00")                           # 目标密文（base64 字符串）

key_cands = []
for p in range(15):
    xor_res = {}
    for i in range(1, 256):
        xor_res[oracle("XOR", hex(i) + "00" * p)] = i
    hits = []
    for j in range(1, 256):
        ct = oracle("ADD", hex(j) + "00" * p)
        if ct in xor_res:
            hits.append((xor_res[ct], j))
    cands = [x for x in range(256)
             if all((x ^ i) == ((x + j) & 0xff) for i, j in hits)]
    key_cands.append(cands)
key_cands.append(list(range(256)))                # 最后一字节未约束时的兜底

# 离线枚举候选并解密
target = b64decode(c)
import itertools
for combo in itertools.product(*key_cands):
    k = bytes(combo)[::-1]                        # 原文脚本 key 反序
    aes = pyaes.AESModeOfOperationECB(k)
    m = b"".join(aes.decrypt(target[i:i+16]) for i in range(0, len(target), 16))
    if b"flag" in m:
        print(m); break
```

说明：PoC 由原文两段脚本合并精简（原文首字节名 `loop*"00"` 即 `"00"*p` 的位移意义）；候选枚举量取决于命中对数量，原文实际可跑通；本会话未对远端复跑。

## 变体与关联

- [[crypto-aes-ecb-byte-at-a-time-hidden-suffix-oracle]]：ECB 选择前缀逐字节恢复隐藏后缀（比较目标块密文的 oracle）。
- [[crypto-aes-ecb-block-splice-admin-cookie-forgery]]、[[ctf-crypto-aes-ecb-duplicated-char-circular-xor]]：ECB 确定性/块独立带来的利用。
- [[crypto-aes-cbc-padding-oracle-arbitrary-plaintext-encryption]]：另一类 Oracle 逐字节恢复。
- 变体：若 key 的变换是 XOR/ADD 以外的可枚举逐字节运算（ROT、置换、乘常数），同样可用"两个 oracle 密文相等 ⇒ 变换后 key 字节相等"求候选；若操作数不能单独作用于一个字节，可先测出字节位置映射；若候选集过大，可用已知明文前缀（`flag{`）逐块剪枝。

## 检测与防御

- **服务设计**：不要向用户提供对密钥做可控变换（XOR/ADD）的加密 oracle；oracle 与 flag 加密若必须共存，应使用不同密钥/会话或限制调用次数；每次连接换 key 无法阻止同连接内的 oracle 查询。
- **检测/审计**：审计加密服务对"用户操作数作用于 key"的接口；关注同一连接内数百次 oracle 调用后获取密文并离线解密的行为。
- **边界**：原题方法依赖 key 长 16 字节、flag 明文恰好 4 块且每次连接 key 稳定；不同实现需调整字节序与候选集。
