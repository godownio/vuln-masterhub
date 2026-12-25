---
id: ctf-crypto-custom-two-feedback-mode-malleability-equality-oracle
title: 自定义双反馈分组模式可延展构造 iv‖(iv⊕x)‖iv：解密恒等于 iv⊕AES.decrypt(x) 且 MAC 自洽，明文相等 oracle 逐字节恢复 D(x)
type: scenario
domain: ctf
path: ctf/crypto
technique: two-feedback-mode-malleability-equality-oracle-decrypt-recovery
tags:
- ctf
- crypto
- aes
- custom-mode
- malleability
- chosen-ciphertext
- oracle
- mac
- unpad
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1423
  verified_at: '2026-12-20T12:46:44+08:00'
  notes: 已对照原文全文核对（本题为自创分组模式 Crypto 题，原文给出服务端源码与利用脚本，3 张图不涉及）：tsb_encrypt/tsb_decrypt 双反馈模式、a==b 时 gimme_flag 分支返回 send_enc(FLAG) 否则随机字节、不等返回含 bad 的固定文本串、iv‖(iv⊕x)‖iv 解密为 iv⊕D(x) 且 MAC 自洽、guess() 用 t=0^15+j 定位末字节并逐位枚举恢复 D(block)、iv=D(0^16)⊕pad(gimme_flag) 换取 FLAG 密文、并发跑一组后会断连需分组记录，均与原文一致；原文脚本首块硬编码了已知 flag 前缀（未写入卡内），卡内已如实说明首块用已知前缀固定。未验证点：未实际复跑脚本；公式推导为核对所加（与源码逐行核对成立）。dedup：top 相关候选为 2510 篇同题另一写法的草稿卡（均一 Δ 篡改+unpad 长度 oracle），与本卡 iv‖(iv⊕x)‖iv 代数恢复 D(x) 的利用原语不同，非同链，并列保留；其余候选 related 非同链。
url: /docs/ctf/crypto/ctf-crypto-custom-two-feedback-mode-malleability-equality-oracle/
draft: false
kb_aliases:
- 自创分组模式可延展
- 双反馈模式 prev_pt prev_ct
- 明文相等 oracle
- MAC 等于 IV
- 伪造密文解密为指定明文
- tsb_encrypt tsb_decrypt
---

## 一句话结论

服务用自创的分组模式加解密（加密 `C_i = AES(P_i ⊕ P_{i-1}) ⊕ C_{i-1}`，`P_0 = C_0 = IV`，末块借 IV，MAC 直接等于 IV）：提交密文 `IV‖(IV⊕x)‖IV` 时解密结果恒为 `IV⊕AES.decrypt(x)` 且尾部 MAC 自洽；服务端又给出"解密结果是否等于你声明明文"的布尔回应（相等返回随机字节或加密 flag，不等返回含 "bad" 的错误串），可借 `t‖(t⊕block)‖t` 试探逐字节恢复 `AES.decrypt(x)`，再伪造密文让服务端把 flag 加密发回来，最后同样逐块解出。

## 原理

- **模式结构**（源码 `tsb_decrypt`）：输入前 16 字节为 `iv`，其余按 16 字节分块；每个块 `pt_i = AES.decrypt(ct_i ⊕ prev_ct) ⊕ prev_pt`，`prev_pt/prev_ct` 初值为 `iv`，循环后更新为 `pt_i/ct_i`；循环结束把明文最后 16 字节当 mac，要求 `mac == iv` 否则抛 `CryptoError`；返回 `unpad(pt[:-16])`，`unpad(m)` 即 `m[:-ord(m[-1])]`。
- **结构性可延展**：令 `C = iv ‖ (iv⊕x) ‖ iv`（每段 16 字节）：
  - 第 1 块：`D((iv⊕x)⊕iv) ⊕ iv = D(x)⊕iv`；
  - 第 2 块：`D(iv⊕(iv⊕x)) ⊕ (D(x)⊕iv) = D(x)⊕D(x)⊕iv = iv` → 尾块解出 `iv`，正好等于 iv，MAC 通过；
  - `unpad` 后明文为 `iv⊕D(x)`，即对任意 x，用已知 iv 就能得到"iv 异或 AES 解密结果"。
- **oracle**：服务协议先收一段二进制 `a`（攻击者声称的明文），再收一段密文交给 `tsb_decrypt` 得 `b`；`a==b` 时若 `a=='gimme_flag'` 返回加密 FLAG，否则返回同长度的随机字节；`a!=b` 返回 `Looks like you don't know the secret key? Too bad.`。响应里是否含 "bad" 就是"解密结果是否等于宣称明文"的布尔 oracle。
- **逐字节恢复 `D(block)`**：取密文 `t‖(t⊕block)‖t`，解密得 `t⊕D(block)`（MAC 恒通过）。
  - 定位末字节：枚举 `t = 0^15‖chr(j)`、宣称明文为空串——当 `pt[15] = j⊕D(block)[15]` 为 0 或 ≥16 时 `unpad` 返回空串；同块内除 `j == D(block)[15]` 外 `unpad` 非空。先找出"非空"的 16 字节块，再在该块内找到唯一使 `unpad` 为空的 `j`，即 `D(block)[15]`。
  - 逐位：已知前 i 字节 `fi` 后，令 `t = fi‖chr(j)‖0^(14-i)‖(D(block)[15]⊕(15-i))`，则 `pt[15] = 15-i`，`unpad` 恰好返回前 i+1 字节；宣称明文为 `chr(0)*(i+1)`，命中即 `D(block)[i] = j`，`fi += chr(j)`。
- **套出 flag**：恢复出 `D(0^16)` 后，令 `iv = D(0^16) ⊕ pad('gimme_flag')`，发 `a = 'gimme_flag'` 与密文 `iv‖(iv⊕0^16)‖iv` → 服务端解密为 `pad('gimme_flag')`、`unpad` 得 `gimme_flag`，返回加密 FLAG；再用同一 `guess(block)` 逐块解（首块用已知 flag 前缀固定，后续每块 16 字节逐位 oracle）。

## 触发条件

- 自创分组模式存在上述可延展结构，且认证值可被构造满足（MAC = IV）。
- 服务端提供可重复的"解密结果 == 宣称明文"布尔反馈，且可并发/重复调用。
- 提交密文的长度/分块可控，`unpad` 行为可观测。

## 利用步骤

1. 读 `tsb_decrypt` 源码，推导出 `decrypt(iv‖(iv⊕x)‖iv) = iv⊕D(x)` 且 MAC 自洽。
2. 写出 `chk(plain, cipher)`：按协议发 `plain` 与 `cipher`，响应无 "bad" 即 True（解密等于 plain）。
3. 写 `guess(block)`：先用 `t=0^15‖chr(j)` 定位 `D(block)[15]`，再按上式对 i=0..14 枚举 256 个候选字节，逐字节恢复整块 `D(block)`（文章用多线程批量发包，16 个一组）。
4. 令 `iv = D(0^16) ⊕ pad('gimme_flag')`，发 `a='gimme_flag'` 与上面的构造密文，收到加密 FLAG。
5. 用同一 oracle 逐块解 FLAG（首块已知前缀固定，后续块逐字节猜测），末尾 unpad 掉 MAC。

## PoC

```python
# 模式结构（原文源码节选）
def tsb_decrypt(aes, msg):
    iv, msg = msg[:16], msg[16:]
    prev_pt = prev_ct = iv
    pt = ''
    for block in split_by(msg, 16):
        pt_block = xor(block, prev_ct)
        pt_block = aes.decrypt(pt_block)
        pt_block = xor(pt_block, prev_pt)
        pt += pt_block
        prev_pt, prev_ct = pt_block, block
    pt, mac = pt[:-16], pt[-16:]
    if mac != iv: raise CryptoError()
    return unpad(pt)

# oracle：send_binary(plain); send_binary(cipher)；响应不含 'bad' <=> unpad(decrypt(cipher)) == plain
# 构造 C = iv || (iv ^ x) || iv  =>  unpad(decrypt(C)) == unpad(iv ^ D(x))

# 逐字节恢复 D(block)（文章 guess 思路）
# 1) t = 0^15 + chr(j) 枚举，找 unpad(t ^ D(block)) 非空/空的 16 字节块 -> D(block)[15]
# 2) for i in range(15):
#        t = fi + chr(j) + 0^(14-i) + chr(D15 ^ (15-i))
#        plain = chr(0)*(i+1); 命中(无 bad) => D(block)[i] = j; fi += chr(j)

# 套 flag：iv = D(0^16) ^ pad('gimme_flag'); 发 ('gimme_flag', iv || (iv^0^16) || iv)
```

## 变体与关联

- 关联：[[ctf-crypto-aes-cbc-decrypt-oracle-duplicate-block-iv-recover-custom-aes-inverse]]（同为自定义模式/解密回显 oracle 的密钥材料恢复）；[[ctf-crypto-custom-sbox-unpad-lastbyte-truncate-append-encrypt-oracle-bruteforce]]（同样利用 unpad 末字节长度做爆破区分）。
- 变体：其它"MAC=IV"或认证值可由结构构造满足的自创模式；oracle 也可来自 padding 报错、响应长度/时间差异。
- 边界：文章脚本并发跑一组（16 字节）后会断连，作者分组记录答案；需查询量约 256×16/块，要批量并发与断线重连。

## 检测与防御

- 防御：使用标准 AEAD（AES-GCM、ChaCha20-Poly1305）；不要把 MAC 设为 IV 或任何可被构造满足的值；解密失败统一响应、恒定时间，避免泄露"是否等于猜测明文"。
- 审计：自创模式先做线性结构分析（能找到两块互相抵消即为可延展）；检查协议是否回显可区分结果。
- 响应：换用标准库实现并重加密数据。
