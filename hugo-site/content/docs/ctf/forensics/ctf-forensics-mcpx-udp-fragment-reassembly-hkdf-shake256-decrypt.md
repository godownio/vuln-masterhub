---
id: ctf-forensics-mcpx-udp-fragment-reassembly-hkdf-shake256-decrypt
title: 自定义 UDP 协议 MCPX/2 分片重组 + HKDF-SHA256/SHAKE256 解密：按 session_tag 分组、seq 排序得 78/92/77 字节流，拆 nonce(16)|mac(32)|ciphertext；key=HKDF(sha256(token+sha256(db)), salt=链摘要, info=MCP-AUDIT-EXFIL-v2)，keystream=SHAKE256(key+nonce)
type: scenario
domain: ctf
path: ctf/forensics
technique: mcpx-udp-fragment-reassembly-hkdf-shake256-decrypt
tags:
- ctf
- forensics
- pcap
- udp
- protocol-reassembly
- hkdf
- shake256
- decrypt
cve: []
severity: medium
confidence: medium
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/ctf/forensics/ctf-forensics-mcpx-udp-fragment-reassembly-hkdf-shake256-decrypt/
draft: false
kb_aliases:
- MCPX/2 自定义协议 重组
- UDP 分片 按 session_tag seq 重组
- nonce mac ciphertext 拆分
- HKDF-SHA256 链摘要 salt
- SHAKE256 keystream 异或解密
- MCP 审计外发 解密
---

## 一句话结论

9 个 UDP 包按自定义协议 `MCPX/2`（`magic "MCPX"(4) | ver(1) | stream(u16le) | seq(u16le) | total(1) | session_tag(8) | 载荷`）按 tag 分组、seq 排序后得到长度 78/92/77 的三条流；拆 `nonce(16) | mac(32) | ciphertext`，与 a 链对应的流含 44 字节密文。密钥由三源数据派生：`ikm = sha256(token + sha256(整库文件))`，`chain_dig = sha256(a 链按哈希顺序拼接的 call_id+tool+canonical_json(args))`，`key = HKDF_SHA256(ikm, salt=chain_dig, info="MCP-AUDIT-EXFIL-v2", 32)`，`keystream = SHAKE256(key + nonce)`，`pt = ct ^ keystream` 得 44 字节 flag。注意原文未能验证 32 字节 mac，不能声称 MAC 校验通过。

## 原理

- **抓包与协议**：`capture.pcapng` 共 9 个 UDP 包，三组、每组三片。自定义协议 `MCPX/2`：`magic "MCPX"(4) | ver(1) | stream(u16le) | seq(u16le) | total(1) | session_tag(8) | 载荷`。
- **重组**：按 `session_tag` 分组、`seq` 排序，得到长度分别 78、92、77 字节的三条数据流；每条按 `nonce(16) | mac(32) | ciphertext` 拆分；与 a 链对应的数据流包含 44 字节密文（78 = 16 + 32 + 30? 实际 78-48=30；原文只说 a 链流含 44 字节密文——其余流长度不同）。
- **三源关联**：GIF 提取的 `session_token` 的 `sha256(token)[:16]` = a 链的 `session_tag`（`29e1211ef95506a2`）；WAL 旧帧恢复的 a 链最后一条 `net.send` 给出 `stream_id=7, fragments=3`。
- **密钥派生**（来自 `protocol_config` 的 13 条配置）：
  - `ikm = sha256(token.encode() + sha256(open("agent_state.db","rb").read()).digest())`
  - `chain_dig = sha256(b"".join(call_id + tool + canonical_json(args) for rec in a_chain))`（原始 32 字节；`a_chain` 必须按哈希链恢复出的顺序拼接，顺序变化会改变 HKDF 的 salt）
  - `key = HKDF_SHA256(ikm, salt=chain_dig, info=b"MCP-AUDIT-EXFIL-v2", length=32)`
  - `keystream = SHAKE256(key + nonce)`
  - `pt = bytes(c ^ k for c, k in zip(ct, keystream))`
- **MAC 未验证**：`auth_feature` 描述为 `mac = HMAC(context, nonce, ciphertext)`，但以 key、链摘要和上下文构造 HMAC 后仍未匹配数据流中的 32 字节 mac。能确认的只有解密结果可读、格式符合 flag、长度与密文一致，不能据此声称 MAC 校验通过。
- **b、c 链缺 token**：GIF 中只提取到 a 链对应的 token，b、c 两条流缺少各自 token，现有材料不足以验证它们的明文。

## 触发条件

- 有 pcap（UDP 多包、自定义分片协议）与配套的审计记录（WAL 旧帧可恢复）以及 token 来源（GIF 隐写）。
- 能从 `protocol_config` 还原 KDF 与 AEAD/流密码参数。
- 三源可通过 session_tag / sha256(token)[:16] 关联到同一会话。

## 利用步骤

1. 从 pcap 提取 UDP 载荷，解析 `MCPX` 头：`ver`、`stream`、`seq`、`total`、`session_tag`；按 tag 分组、seq 排序，拼出各流。
2. 每流按 `nonce(16) | mac(32) | ciphertext` 拆分，记录长度（78/92/77）。
3. 由 WAL a 链（`prev_hash → self_hash` 顺序）取 `call_id + tool + canonical_json(args)` 拼接后 SHA-256 得 `chain_dig`；由 `net.send` 记录确认 `stream_id=7, fragments=3` 对应的流。
4. 由 GIF 得到 `session_token`，`sha256(token)[:16]` 与 `session_tag` 对齐。
5. 读 `protocol_config` 的 13 条配置，按公式算 `ikm → key → keystream`，异或解密得 44 字节明文。
6. 对 mac 单独验证（本题未匹配，只能标注未验证）；b、c 链因缺 token 无法解密。

## PoC

```python
# 协议头（MCPX/2）
# magic "MCPX"(4) | ver(1) | stream(u16le) | seq(u16le) | total(1) | session_tag(8) | payload

# 解密（原文公式）
ikm = sha256(token.encode() + sha256(open("agent_state.db", "rb").read()).digest()).digest()
chain_dig = sha256(b"".join(call_id + tool + canonical_json(args) for rec in a_chain)).digest()
key = HKDF_SHA256(ikm, salt=chain_dig, info=b"MCP-AUDIT-EXFIL-v2", length=32)
keystream = SHAKE256(key + nonce)
pt = bytes(c ^ k for c, k in zip(ct, keystream))
```

```text
# 数据流长度（原文）
三条流：78 / 92 / 77 字节；a 链对应流含 44 字节 ciphertext
结构：nonce(16) | mac(32) | ciphertext
session_tag 29e1211ef95506a2 = sha256(session_token)[:16]
stream_id=7, fragments=3（来自 a 链最后一条 net.send）
```

## 变体与关联

- **关联**：[[ctf-forensics-sqlite-wal-old-frame-deleted-record-zlib-json-chain]]（WAL 恢复 a 链与链摘要来源）、[[ctf-misc-gif-palette-duplicate-color-pair-bit0-fragment-gfr1-token]]（GIF 提取 session_token）、[[ctf-forensics-udp-aes-ecb-key-header-xor-ole2-macro]]（其他 UDP 协议解密卡）、[[ctf-forensics-http-range-fragment-reassembly-sqlcipher]]（分片重组思路）。
- **变体**：HKDF 的 salt 用链摘要把「记录内容」绑进密钥；keystream 用 SHAKE256 而非 AES-CTR/GCM；分片按 `session_tag`+`seq` 重组。
- **边界**：a 链顺序错则 salt 错、解密出乱码；b、c 链缺 token；mac 未验证（不能声称通过校验）。

## 检测与防御

- **检测**：对非常规 UDP 协议（自定义 magic/分片头）做协议识别与重组；对审计库与 GIF 等静态文件的异常外发做关联。
- **防御**：审计数据外发应使用带认证的 AEAD（并验证 MAC）；密钥派生应绑定不可预测的随机盐而非可公开的记录摘要；会话标识不要直接用 token 哈希（可被关联）。
