---
id: ctf-crypto-custom-ae-uniform-xor-mac-malleability-unpad-oracle
title: 自定义 AE 模式均一 XOR 篡改 + unpad 长度 oracle：对 IV 与全部密文块同一偏移翻转同一 Δ，所有明文块同位置同翻而末尾明文块==IV 的 MAC 校验仍通过；借服务端 a==b 等式 oracle 先伪造命令明文换 flag 密文，再逐字节爆破 flag
type: scenario
domain: ctf
path: ctf/crypto
technique: custom-ae-uniform-xor-malleability-unpad-length-oracle
tags:
- crypto
- aes
- aead
- mac-forgery
- malleability
- unpad
- oracle
- chosen-ciphertext
- cryptanalysis
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1425
  verified_at: '2026-12-20T12:54:11+08:00'
  notes: 已对照原文 server.py、两份利用脚本及 2 张图核对：双 feed-forward 模式公式、均一 XOR 篡改使 P'=P⊕Δ 且 MAC 自比较恒成立、unpad 按末字节截断、空串自洽取随机明文密文（96 字节→填充后 64 字节→pad=13→flag 长 51）、a==b 等式 oracle 与逐字节恢复流程、j%16==15 处 padding 与数据字节重合的提醒均与原文一致；未用比赛名/题目名/flag；PoC 为重写的核心逻辑，未在本机执行
url: /docs/ctf/crypto/ctf-crypto-custom-ae-uniform-xor-mac-malleability-unpad-oracle/
draft: false
kb_aliases:
- 均一 XOR 篡改 MAC 绕过
- 自定义 AE 模式伪造
- IV 作 MAC 均一翻转
- 前后馈模式 MAC 可延展
- unpad 长度 oracle 逐字节恢复
- a==b 等式 oracle 明文恢复
- AES-ECB 自定义认证加密攻击
---

## 一句话结论

服务端自造了一个认证加密模式：明文块先与上一明文块（首块用 IV）异或过 AES-ECB，再与上一密文块（首块用 IV）异或，并在末尾额外加密一个“明文为 IV”的 MAC 块，解密时只检查末尾明文块是否等于 IV、去填充用 `msg[:-ord(msg[-1])]`（不校验填充）。把同一 Δ 同时异或进 IV 和全部密文块时，D 的输入 `Ci⊕C_{i-1}` 不变、所有明文块同位置一起翻转 Δ，而 `P_{n+1}==IV` 两边同变仍成立 → MAC 被完全绕过；再结合 unpad 截断长度可控与服务端“`a` 是否等于解密结果”的等式 oracle，先用“随机明文密文”伪造出指定命令串换取 flag 密文，再对 flag 密文逐字节爆破恢复明文。

## 原理

### 模式结构（原文 server.py）

- 加密 `msg`：pad 规则 `byte = 16 - len(msg) % 16`（值 1..16）；随机 16 字节 IV；对填充后的块 `P1..Pn`：
  - `C1 = AES_ECB(P1 ⊕ IV) ⊕ IV`
  - `Ci = AES_ECB(Pi ⊕ P_{i-1}) ⊕ C_{i-1}`（i = 2..n）
  - 末尾再对明文块 `IV` 做一次：`C_{n+1} = AES_ECB(IV ⊕ P_n) ⊕ C_n`
  - 输出 `IV || C1 || ... || C_{n+1}`
- 解密：`Pi = D(Ci ⊕ C_{i-1}) ⊕ P_{i-1}`（`P0 = C0 = IV`），得到 `pt = P1..Pn` 与尾块 `P_{n+1}`；若 `P_{n+1} != IV` 抛 CryptoError；否则 `return unpad(pt)`，其中 `unpad(pt) = pt[:-ord(pt[-1])]`。
- 服务协议：每轮先收原始字节串 `a`，再收该模式密文 `b` 并解密；`a == b` 时若 `a == 'gimme_flag'` 返回 `send_enc(FLAG)`，否则返回 `send_enc(random(len(FLAG)))`；不相等时返回固定错误串 “Looks like you don't know the secret key? Too bad.”。密文 MAC 不合法则异常断连。

### 漏洞 1：均一 XOR 篡改（MAC 延展）

- 任取 16 字节 Δ，把 `IV = X0, C1, ..., C_{n+1}` 每个块都改成 `Xi' = Xi ⊕ Δ`：
  - `P1' = D(C1' ⊕ IV') ⊕ IV' = D(C1 ⊕ IV) ⊕ IV ⊕ Δ = P1 ⊕ Δ`；
  - 归纳：`Pi' = D(Ci' ⊕ C_{i-1}') ⊕ P_{i-1}' = D(Ci ⊕ C_{i-1}) ⊕ P_{i-1} ⊕ Δ = Pi ⊕ Δ`，对尾块 `P_{n+1}` 同样成立；
  - 校验：`P_{n+1}' = P_{n+1} ⊕ Δ = IV ⊕ Δ = IV'` → 仍通过。
- 所以攻击者可以对**所有块的同一偏移**施加任意 Δ：每个明文块对应位置同时翻转，MAC 校验看不到任何异常。根因是 MAC 采用“末尾明文块 == IV”的明文域自比较，而明文的块间扩散是 XOR 前馈，整体对“全块同 Δ”是仿射不变（D 的输入差被抵消）。
- 原文手稿的表述：“change the last byte of IV, C0, ..., Cn to keep IV == mn, the same time, the last byte of pt changes”。

### 漏洞 2：unpad 长度可控 + 等式 oracle

- `unpad` 直接用明文最后一字节当截断长度且不验证填充：取 `Δ[15] = pad_byte ⊕ (63 - j)`（原文 pad_byte = 13、填充后长 64），明文最后字节变为 `63 - j`，unpad 长度恰好变成 `j + 1`。
- 服务端把“解密结果是否等于攻击者给的 a”用两类响应区分开（二进制密文 vs 固定文本错误串），这就是一个等式 oracle；又因均一 Δ 保持 MAC 合法，攻击者可以反复问而不会断连。
- 空串自洽：`a = ""`、`b = ""` 时，解密 `""` 没有任何块，`mac == iv == ""` 通过、`unpad("") == ""`，于是 `a == b` 成立，服务端返回 `send_enc(random(len(FLAG)))` —— 一条“随机明文、长度等于 FLAG”的合法密文；其长度 96 字节（IV + 5 块）说明明文填充后 64 字节（4 块），进而用 oracle 探出 pad 值为 13（即 FLAG 长 51）。（原文由长度得 64、再借 unpad 缺陷确认 pad=13。）

### 为什么能恢复 flag

- 把 Δ 用在某个字节位置 j 时，等式 oracle 比较的是“被篡改后明文的前 j+1 字节”，因此对第 j 字节可做 256 以内的枚举（原文只扫可见字符 126..32）；命中即把该字节固定（把 Δ[j] 折叠进基线密文），再处理 j+1。
- 先用这套办法把“随机明文密文”改造成 `unpad(decrypt(b)) == 'gimme_flag'` 的合法密文 → 服务端执行成功分支返回 FLAG 的密文。
- 再对 FLAG 密文同样逐字节爆破：对位置 j，置 `Δ[q] = 已知前缀[q] ⊕ 候选`（`q = j % 16`，用它把首块第 q 字节改成候选，从而第 j 字节变成候选），`Δ[15]` 把 unpad 长度控到 j+1，`a` 填按 Δ 重算后的前 j 字节前缀 + 一个已知固定字节；命中时候选就是 flag 第 j 字节。

## 触发条件

- 服务端提供“解密密文并与攻击者给的明文比较”的 oracle 接口，且成功/失败响应可区分（原文：成功回二进制密文，失败回固定错误串）；MAC 不合法时直接断连也不影响（均一 Δ 保持 MAC 合法）。
- 加密模式用“明文/密文双 feed-forward + IV 当 MAC”这类 XOR 线性扩散结构，MAC 校验只在明文块与 IV 之间自比较（对全块同 Δ 不变）。
- unpad 不验证填充、直接按末字节截断（长度可控）。
- 能拿到至少一条合法密文（如空明文自洽时服务端回显的随机消息密文），并知道或可探出目标明文长度（填充值）。
- 有可枚举的已知/部分已知明文：原文先是命令串 `gimme_flag`，后是已知格式前缀的 flag。

## 利用步骤

1. 读服务端代码，写出加解密公式；确认 MAC 校验为 `P_{n+1} == IV`、unpad 为 `pt[:-pt[-1]]`、失败分支返回固定文本。
2. 取基线密文：发送 `a=""`、`b=""`，接收 `send_enc(random(len(FLAG)))`（原文 96 字节）→ 填充后 64 字节、pad = 13、FLAG 长 51。
3. 用均一 Δ 把基线密文改造成 `unpad(decrypt(b)) == 'gimme_flag'`：
   - 对 j = 0..9：对候选 xx ∈ 可打印字符，取 Δ[j] = xx、Δ[15] = 13 ⊕ (63 - j)（unpad 长度变 j+1），把 Δ 异或进 IV 与每个密文块得到 b'；
   - 发 `a = "gimme_flag"[:j+1]`、`b = b'`；响应不是 “Too bad” 即命中（a == b），把 Δ[j] 折叠进基线密文（对基线所有块第 j 字节异或 xx），进入 j+1。
   - 注：原文把 Δ 的最后一字节按“Δ 链”对每块求值，等价于统一 Δ；判断命中用 `'Looks like ... Too bad.' not in check_data`。
4. j = 9 命中时 a 恰为 `gimme_flag`，服务端直接返回 `send_enc(FLAG)`（或随后再发一次 `a="gimme_flag"` 与改造好的 b′ 换取）→ 拿到 FLAG 密文。
5. 对 FLAG 密文逐字节恢复：原文从已知的 flag 格式前缀（固定花括号格式）起步（脚本中把已恢复前缀硬编码，只演示了 j = 47/48..50 尾段的枚举），之后对每个 j 逐个枚举：
   - 取 `Δ[q] = flag_array[q] ⊕ byte`（q = j % 16，`flag_array` 为已恢复前缀），`Δ[15] = 13 ⊕ (63 - j)`；
   - 构造 `a`：把前 j 字节按 Δ 在 q、q+16、q+32 及块尾（15/31/47）处被翻转后的值填好（原文 `flag_copy`），再补 1 个已知字节（`true_flag[q]`）；
   - 发 `a`（长 j+1）与改造密文 b′，响应非 “Too bad” 时 `byte` 即 flag[j]，追加进已知前缀继续。
6. 位置提醒：`j % 16 == 15` 时，猜测字节与 unpad 长度控制字节重合（Δ[15] 同时决定截断长度与数据翻转），命中可能来自 padding 值而不是 flag 字节（原文特别提醒）；此时需把已知的块尾字节按 `pad ⊕ (63-j)` 代入 `a` 的对应位置，并区分“flag 长度为 16 倍数 / 非 16 倍数”两种脚本（原文 step2_1 / step2_2）。
7. 逐字节到 flag 末尾（原文 51 字节，最后一位 `}`），得到完整 flag。

## PoC

```python
# 原文为 python2（pwn/Crypto）；这里只保留与模式攻击相关的核心逻辑，未在本机执行。
def xor_all_blocks(ct, delta):            # ct = IV || C1 || ... || C(n+1)
    return b''.join(xor(blk, delta) for blk in split_by(ct, 16))

TARGET = b'gimme_flag'

# 1) 空串自洽 → 服务器 send_enc(random(len(FLAG)))
send(p32(0) + b''); send(p32(0) + b'')
base = bytearray(recv_binary())            # 96 字节：IV + 5 块 → 填充后 64 字节

# 2) 均一 Δ 篡改 + 等式 oracle：把随机明文改造成 unpad(decrypt)==TARGET
for j in range(len(TARGET)):
    for xx in range(0x20, 0x7f):           # 原文 126..32 倒序扫可打印字符
        d = bytearray(16)
        d[j]  = xx                         # 该偏移全块同翻
        d[15] = 13 ^ (63 - j)              # 末字节：原 pad=13 → 新末字节 63-j → unpad 长 j+1
        cand = xor_all_blocks(bytes(base), bytes(d))
        send(p32(j + 1) + TARGET[:j + 1]); send(p32(len(cand)) + cand)
        resp_len = recv_u32(); resp = recv_exact(resp_len)
        if b'Too bad' not in resp:         # 非错误串 → a == unpad(decrypt(b))
            base = bytearray(cand)         # 把 Δ[j] 折叠进基线，固定该字节
            break

# 3) a == 'gimme_flag' → 服务端 send_enc(FLAG)（此步响应即 flag 密文）
send(p32(len(TARGET)) + TARGET); send(p32(len(base)) + base)
flag_ct = recv_binary()

# 4) 对 flag_ct 逐字节爆破（同款 Δ 手法；需按 Δ 重算 a 前缀，处理 q=15 冲突）
#    对 j：Δ[q]=known[q]^candidate, Δ[15]=13^(63-j)，a=按 Δ 翻转后的前缀...
```

说明：PoC 为按原文服务端代码与两份脚本重写的核心逻辑，未在本机执行；原文脚本完整版见出处文章。

## 变体与关联

- 变体：Δ 可同时在多个偏移非零（一次改多个明文位置），只要所有块（含 IV）施加同一 Δ，MAC 都通过 —— 即任意“统一的”明文异或改写都能通过校验。
- 变体：若 unpad 改为严格 PKCS#7 校验，“截断长度可控的等式 oracle”会退化为经典 padding oracle，仍可逐字节恢复（需换判定逻辑）。
- 关联：[[crypto-aes-cbc-padding-oracle-arbitrary-plaintext-encryption]]（CBC padding oracle 构造任意明文）、[[ctf-crypto-aes-cbc-padding-oracle-hash-length-extension-cookie-admin]]（padding oracle + 长度扩展伪造管理员）、[[ctf-crypto-custom-sbox-unpad-lastbyte-truncate-append-encrypt-oracle-bruteforce]]（另一“unpad 只看末字节不验填充”的自定义分组密码）、[[crypto-aes-pad-unpad-length-oracle-ciphertext-compare-byte-bruteforce]]（pad/unpad 长度操纵 + 密文比对爆破）。
- 边界：成功/失败响应无差别、有 POW/限速、或 MAC 是真正带密钥且覆盖密文与 IV 的不可延展 MAC（HMAC/GMAC/Poly1305）时，本手法不成立。

## 检测与防御

- **不要自造 AE**：直接使用 GCM/ChaCha20-Poly1305 等标准认证加密；本模式“密文尾部明文块 == IV”的校验不是 MAC。
- **MAC 设计**：校验值应是对 IV+密文（或密文）用独立密钥计算的不可延展 MAC，先验 MAC 再解密密文，比较用常数时间；不得把“明文自比较”当标签。
- **去填充**：必须严格校验 PKCS#7 填充（所有填充字节一致且长度合法），禁止 `pt[:-pt[-1]]` 这种不校验的截断。
- **oracle 端口**：解密/比对失败统一返回同一无差别响应，避免“密文是否合法 / 明文是否等于 a”形成可区分 oracle；限制请求速率。
- **检测**：同一连接出现大量“长度递增的短明文前缀 + 每次只变一个字节的密文”模式，或密文各块同偏移的相对异或恒定（全块被同 Δ 翻转）的流量特征。
