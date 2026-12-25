---
id: crypto-aes-cbc-padding-oracle-arbitrary-plaintext-encryption
title: AES-CBC padding oracle 反向当加密机：逐块反推中间值，构造解密为任意指定明文的密文（PadBuster 原理）
type: scenario
domain: crypto
path: crypto/aes
technique: cbc-padding-oracle-arbitrary-plaintext-forgery
tags:
- crypto
- aes
- cbc
- padding-oracle
- forgery
- encryption
- sql-injection
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1228
  verified_at: '2026-12-14T07:14:42+08:00'
  notes: 已对照原文与全部15张图核对：AES.new(staticKey,CBC,iv)与unpad/PaddingException报错栈、CBC解密公式与中间值异或示意图、截断前5块重算IV改id、构造任意明文密文注入SQL后报错回显库名level3及表posts/tracking、列id/headers、headers中取回flag，均与卡片一致；卡片标题/别名/正文未含平台名或题目名，无source字段；原文无产品版本故未设affected_versions；PoC骨架未执行
url: /docs/crypto/aes/crypto-aes-cbc-padding-oracle-arbitrary-plaintext-encryption/
draft: false
kb_aliases:
- padding oracle 加密伪造
- PadBuster
- 构造任意明文密文
- 中间值异或构造 IV
- 填充预言机反向加密
- padding oracle encryption
---

# 一句话结论

当服务端对攻击者提交的密文做 PKCS#7 解填充、并以可区分响应暴露填充是否合法时，该 oracle 不仅能解密，还能当"加密机"：先逐字节恢复任一密文块对应的中间值 `D(C_i)`，再用 `D(C_i) XOR 目标明文块` 得到其前一块密文（首块时为 IV），从后往前逐块拼出"解密结果恰好等于任意指定明文"的完整密文，全程无需密钥；典型危害是把注入载荷注入加密的 JSON/查询串等客户端状态参数，把密码学缺陷升级为 SQL 注入或反序列化 RCE。

# 原理

- **CBC 解密公式**：`P_i = D(C_i) XOR C_{i-1}`，其中 `C_{-1}` 为 IV。密文块、IV 都由攻击者提交，只有 `D(C_i)` 未知。
- **oracle 给出 `D` 的逐字节信息**：提交 `IV' || C_i` 时服务端计算 `P' = D(C_i) XOR IV'` 并校验 PKCS#7 填充。逐字节枚举 `IV'`，使尾部解出合法的 `01`、`02 02`、…、`10×16` 填充，即可反推出 `D(C_i)` 的每个字节（每块最多约 256×16 次请求）。
- **反向构造**：把目标明文按 PKCS#7 填充为 `P_1..P_n`；随机取最后一块密文 `C_n`，用 oracle 求出 `D(C_n)`，令 `C_{n-1} = D(C_n) XOR P_n`；再求 `D(C_{n-1})`，令 `C_{n-2} = D(C_{n-1}) XOR P_{n-1}`；依此类推直到 `IV = D(C_1) XOR P_1`。最终提交 `IV || C_1 || ... || C_n`，解密结果逐块等于目标明文。
- **为什么成立**：oracle 实际暴露的是块密码解密函数 `D`；一旦能对任意块查询 `D`，CBC 的线性异或结构就允许从后往前"拼装"任意明文，等价于在不知道密钥的情况下获得了加密能力。
- **解析层约束**：若解密结果还要经过 UTF-8 解码、`json.loads` 等解析，构造的明文必须是合法 UTF-8/JSON；否则会先抛出解析错误，需要把这类响应与填充错误区分开作为 oracle 判定条件。

# 触发条件

- 服务端接受攻击者提供的密文并用 AES-CBC 解密（常见：加密 Cookie/参数承载状态）。
- 填充错误与其它错误（解析失败、业务拒绝）的响应可区分（异常文本、状态码、重定向或时序差异）。
- 可反复提交（每块约 256×16 次，按块数线性增长；实际可利用性取决于响应速度与并发）。
- 解密后的明文进入敏感 sink（SQL 拼接、反序列化、模板、命令）时危害升级。

# 利用步骤

1. 确认 oracle：提交非法填充密文，观察是否出现可区分的填充错误（如 `PaddingException`）。
2. 对目标块逐字节恢复中间值 `D(C_i)`（维护已知尾部填充）。
3. 设计目标明文并按 PKCS#7 填充，确保满足 UTF-8/JSON 等解析约束。
4. 随机生成最后一块密文，从后往前计算前驱块，最终得到 IV。
5. 提交伪造密文，触发解密后的注入/反序列化 sink。

# PoC

最小骨架（`oracle(iv, block)` 返回填充是否合法）：

```python
import os, requests

def bxor(a, b): return bytes(x ^ y for x, y in zip(a, b))

def oracle(iv, block):
    r = requests.get(URL, params={"post": encode(iv + block)})
    return "PaddingException" not in r.text

def decrypt_block(block):            # 恢复 D(block)
    inter = bytearray(16)
    for pad in range(1, 17):
        for g in range(256):
            iv = bytearray(16)
            iv[16 - pad] = g
            for k in range(1, pad):
                iv[16 - pad + k] = inter[16 - pad + k] ^ pad
            if oracle(bytes(iv), block):
                inter[16 - pad] = g ^ pad
                break
    return bytes(inter)

def encrypt_arbitrary(pt):           # 构造解密结果为 pt 的密文
    pt = pt + bytes([16 - len(pt) % 16]) * (16 - len(pt) % 16)
    n = len(pt) // 16
    C = [None] * n
    C[-1] = os.urandom(16)
    for i in range(n - 1, 0, -1):
        C[i - 1] = bxor(decrypt_block(C[i]), pt[i*16:(i+1)*16])
    iv = bxor(decrypt_block(C[0]), pt[0:16])
    return iv + b"".join(C)
```

# 变体与关联

- **截断 + IV 重算篡改**：已通过 padding oracle 解出某块明文 `P_k` 后，可丢弃它前面的所有密文块，令新 `IV = D(C_k) XOR 目标首块`，让该块成为新密文首块解出目标内容，避免修改前驱块导致前面明文乱码（例如破坏 UTF-8 触发 `UnicodeDecodeError`）。
- **解密方向**：[[crypto-aes-cbc-padding-oracle-certificate-service]]。
- **首块 IV 位翻转伪造**：[[web-generic-auth-cookie-cbc-bitflip-iv-first-block-role-forgery]]；若服务端同时提供真正的选择明文加密预言机，可直接走 [[crypto-aes-cbc-encryption-oracle-iv-control-plaintext-forgery]]。
- **产品实例**：[[web-java-component-apereo-cas4-execution-padding-oracle-version-forgery]]（用本手法逐块伪造 CAS execution 密文）。

# 检测与防御

- 统一错误响应并恒时处理：任何解密/解析失败都返回同一响应，不泄露填充是否合法。
- 使用 AEAD（AES-GCM/ChaCha20-Poly1305）或 Encrypt-then-MAC（HMAC/签名）对密文做完整性校验，解密前先验签。
- 不要把可被用户提交的密文直接当作可信状态；加密后附加服务端签名或改用服务端会话存储。
- 监控：同一参数高频大量提交且响应在两类错误间翻转，符合填充 oracle 探测特征。
