---
id: crypto-aes-ctr-keystream-known-plaintext-ciphertext-forgery
title: AES-CTR 无完整性校验的已知明文 keystream 伪造：用等长可控明文/密文对伪造恶意序列化数据密文
type: scenario
domain: crypto
path: crypto/aes
technique: aes-ctr-known-plaintext-keystream-ciphertext-forgery
tags:
- crypto
- aes
- ctr
- known-plaintext
- keystream
- malleability
- unauthenticated-encryption
- deserialization
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1020
  verified_at: '2026-12-10T02:36:53+08:00'
  notes: 已对照原文与图07-14核对：CryptoUtils为AES/CTR/NoPadding、随机16字节IV、Base64(IV||C)，导出接口对自选content的TimeCapsule序列化后用user key加密，攻击者用等长已知明文密文对恢复keystream并伪造恶意序列化数据密文（原文3607字节示例及Java/Python脚本一致）；无sources/URL；未实测PoC
url: /docs/crypto/aes/crypto-aes-ctr-keystream-known-plaintext-ciphertext-forgery/
draft: false
kb_aliases:
- CTR 已知明文伪造密文
- keystream 还原伪造
- AES/CTR/NoPadding 伪造
- 加密网关绕过
- 等长明文密文对伪造
---

## 一句话结论

AES-CTR 属于流密码：`密文 = 明文 XOR keystream`，keystream 只由 key 与 IV/nonce 决定。若应用把 IV 随密文一起返回、且允许攻击者拿到“自己可控明文”的加密结果（如导出接口先序列化再加密），攻击者用已知明文与对应密文异或还原出该 IV 的 keystream，再与任意等长的恶意明文（如反序列化 payload）异或，即可伪造出能被同一 key 正确解密的密文，绕过“必须先加密”的网关直达反序列化 sink。

## 原理

- **CTR 结构**：`C_i = P_i XOR AES(key, IV+counter_i)`。相同的 key 与 IV 会生成完全相同的 keystream，与明文内容无关；CTR 无 padding，密文长度等于明文长度。
- **应用的加密格式**：`CryptoUtils.encrypt()` 用 `AES/CTR/NoPadding`，随机生成 16 字节 IV，输出 `Base64(IV || C)`；解密时从数据前 16 字节取 IV。IV 完全由消息携带，接受方不校验 IV 是否复用。
- **攻击者获得等长明文-密文对**：注册用户后调用导出接口，应用会把攻击者可控制的 `TimeCapsule` 对象序列化（`ObjectOutputStream`）后用该用户的 key 加密返回。攻击者可以精确复现自己的 `TimeCapsule` 序列化字节（字段内容已知），并可通过填充 `content` 长度把序列化结果调到与恶意 payload 完全等长（如 3607 字节），从而得到同一长度、同一 IV 下的一对已知明文 `P` 与密文 `C`。
- **伪造**：`S = P XOR C`（即 keystream），恶意密文 `C' = P_evil XOR S`；把原 IV 与 `C'` 拼接并 Base64 提交到导入接口，服务端用同一 key 解密即得到 `P_evil`。
- **为什么可行**：无 MAC/签名，CTR 可延展；IV 由提交方携带且服务端不校验重用；加密/解密两侧都使用同一个用户 key，攻击者又能用同一账号制造“自选明文”的加密样本。长度约束通过填充可控字段满足。

## 触发条件

- 应用使用 AES-CTR（或其他无认证流模式）加密后传输/存储数据，密文中携带 IV，且解密端不校验 IV 重用与完整性。
- 存在让攻击者获得同一 key、同一 IV 下“自选明文 → 密文”的接口（如导出接口先序列化再加密），或存在已知明文的其他加密样本。
- 攻击者能把已知明文的长度调整到与待伪造明文一致（本题通过控制 `content` 字段长度实现）。
- 伪造后的明文会进入危险 sink（如 Java 反序列化 `readObject()`）。

## 利用步骤

1. 注册/登录获得用户密钥（服务端为每个用户生成）。
2. 构造可控制内容的 `TimeCapsule`，调整 `content` 长度使 `ObjectOutputStream` 序列化结果长度等于恶意 gadget 序列化后的长度（如 3607 字节）；本地保存其精确字节作为已知明文 `P`。
3. 调用导出接口，得到 `Base64(IV || C)`；解析出 IV 与密文 `C`（长度与 `P` 相同）。
4. 计算 `S = P XOR C`，再计算 `C' = P_evil XOR S`。
5. 提交 `Base64(IV || C')` 到导入接口；服务端解密得到 `P_evil` 并直接 `readObject()`，触发内层 gadget（配合二次反序列化绕过等）。

## PoC

```python
import base64
from Crypto.Util.strxor import strxor

def recover_keystream(b64_iv_cipher: str, known_plaintext: bytes):
    combined = base64.b64decode(b64_iv_cipher)
    iv, ciphertext = combined[:16], combined[16:]
    assert len(ciphertext) >= len(known_plaintext)
    keystream = strxor(known_plaintext, ciphertext[:len(known_plaintext)])
    return iv, keystream

def forge(b64_iv_cipher: str, known_plaintext: bytes, evil_plaintext: bytes) -> str:
    iv, keystream = recover_keystream(b64_iv_cipher, known_plaintext)
    assert len(keystream) == len(evil_plaintext)  # 必须等长
    forged = strxor(evil_plaintext, keystream)
    return base64.b64encode(iv + forged).decode()

# 已知明文为攻击者可复现的 TimeCapsule 序列化字节，evil 为恶意 payload 序列化字节
print(forge(exported_b64, known_plaintext, evil_plaintext))
```

## 变体与关联

- 变体：若已知明文只是一段固定前缀（如 `rO0AB` 序列化头、协议头），只能伪造同前缀部分，其余字节仍需已知；本题通过“自选等长明文”解决了整段 keystream 恢复问题。
- 变体：IV 由客户端完全控制时，可直接固定 IV 复用他人/历史密文的 keystream；GCM 的 nonce 复用同样导致 keystream XOR 恢复。
- 关联：[[crypto-aes-cfb-known-plaintext-ciphertext-forgery-shadowsocks-redirect]]（CFB 已知明文伪造，同属无认证流模式延展）；[[crypto-aes-ctr-fixed-nonce-keystream-dek-unwrap]]（固定 nonce 下用全零明文直接取 keystream 还原 DEK）；[[crypto-aes-gcm-nonce-reuse-keystream-xor]]。
- 关联：本题完整链中伪造的明文是 Java 序列化数据，需配合 [[web-java-deser-comparator-priorityqueue-proxy-getter-signedobject-second-deser]] 的二次反序列化 gadget 获得 RCE。

## 检测与防御

- 检测：同一用户短时间内“导出密文”与“导入密文”长度高度接近、导入解密后字节以 Java 序列化魔数 `AC ED`（Base64 `rO0AB`）开头；导入请求中的 IV 与历史导出响应 IV 相同。
- 检测：CTR 密文在传输层被重放/拼接，IV 重复出现。
- 修复：改用 AEAD（AES-GCM/ChaCha20-Poly1305）并校验 tag，拒绝 nonce 重用；或对密文做 HMAC 签名，先验签再解密与反序列化。
- 加固：IV 由服务端生成并与用户/请求绑定，禁止客户端指定；对反序列化入口做类型白名单（JEP 290）；加密与反序列化之间增加完整性校验步骤。
