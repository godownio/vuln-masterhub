---
id: ctf-crypto-aes-cbc-ticket-iv-substitution-prefix-block-forgery
title: CBC 票据 IV 替换伪造：用户名拼接进加密模板并对齐块边界，丢弃原 IV 把前一块密文当新 IV，解密出 admin JSON 票据
type: scenario
domain: ctf
path: ctf/crypto
technique: aes-cbc-ticket-iv-substitution-prefix-block-forgery
tags:
- crypto
- aes
- cbc
- iv-substitution
- cut-and-paste
- protocol
- ticket-forgery
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1431
  verified_at: '2026-12-20T16:15:39+08:00'
  notes: 已对照原文核对：ChallengeCookie/Ticket=Base64(RandomIV|AES-CBC(KS, Nonce|U|Timestamp 或 Identity|Timestamp))、用户名可控并用 8 个大写 A 补齐使 admin JSON 对齐块边界、丢弃原 IV 以首块密文作新 IV 解出 admin 票据、PoC 中 0x01/0x06 协议字节与交互流程均与原文一致；未实测。
url: /docs/ctf/crypto/ctf-crypto-aes-cbc-ticket-iv-substitution-prefix-block-forgery/
draft: false
kb_aliases:
- CBC IV 替换伪造票据
- 密文前块当 IV
- 丢弃原 IV 截断密文伪造
- 用户名拼接 CBC 模板伪造 admin
- CBC cut-and-paste IV substitution
---

## 一句话结论

服务端把 `Base64(IV | AES-CBC_KS(IV, Nonce | 用户名 | Timestamp))` 作为挑战值发回，且用户名完全由用户控制、直接拼在模板里：让用户名开头补齐 8 字节使 `Nonce|前缀` 正好构成一个 16 字节块、其后紧跟攻击者构造的 `{"user":"admin","groups":["admin"]}\x00` 块；再把返回数据去掉最前面的 16 字节 IV 后原样当作票据提交——校验端把首块密文（解密为 `Nonce|AAAAAAAA`）当成新 IV，下一块就被解成 admin JSON，伪造出管理员票据。

## 原理

- **CBC 解密关系**：`P_i = D_K(C_i) XOR C_{i-1}`，首块的 `C_0` 就是 IV。IV 不参与认证时，谁提供 IV 谁就能把 `D_K(C_i)` 异或成自己想要的首块明文。
- **协议把 IV 与密文拼在一起**：服务端返回 `ChallengeCookie = Base64(RandomIV | AES128-CBC(RandomIV, Nonce | U | Timestamp, KS))`，校验度过挑战后签发 `Ticket = Base64(RandomIV | AES128-CBC(RandomIV, Identity | TicketTimestamp, KS))`，`Identity` 是 JSON 字符串 `{ user: U, groups: [...] }`；协议用同一密钥 `KS`，且校验端按“前 16 字节是 IV”解析客户端提交的票据。
- **攻击者控制明文块**：模板是 `Nonce | U | Timestamp`，`Nonce` 8 字节，`U` 完全可控。提交 `U = 'A'*8 + '{"user":"admin","groups":["admin"]}\x00'` 时，明文的第 1 块恰好是 `Nonce(8B) | 'AAAAAAAA'`，第 2 块就是 JSON + NUL 终止符，第 3 块是 Timestamp 等。
- **丢弃原 IV，把第 1 块密文当新 IV**：新票据 = `Base64(cookie[16:])`，解析端得到 `IV' = C_1`、密文 `C_2 || C_3 ...`。第 1 块的解密结果是 `D_K(C_2) XOR C_1 = P_2 = '{"user":"admin","groups":["admin"]}\x00' | Timestamp...`，正是合法的 Identity JSON（`\x00` 终止）加时间戳。
- **为什么不需要解密能力**：攻击者从没拿到 `KS`，也没有 oracle——只是换了 IV 并把一段本来就会被加密的、自己控制的明文块“剪”到票据开头。这是 CBC IV substitution / cut-and-paste，与 padding oracle、CBC 位翻转都是不同的路径。
- **对齐细节**：`U` 的 JSON 必须从第二个块的块首开始，所以 `U` 的前缀长度要补齐 `16 - len(Nonce)`（本例 8）；JSON 结尾要有 `\x00` 以防解析器把后面的 Timestamp 读进字符串。

## 触发条件

- 服务端把用户可控字段直接拼入 CBC 加密的明文模板，且可控字段能对齐到 16 字节块边界；
- 加密结果与 IV 拼接（`IV | CT` 或 `Base64(IV | CT)`）返回或接受客户端提交的 IV，且没有 MAC/签名（或校验端信任提交的 IV）；
- 校验端用解密出的身份字段做授权（如 `user == admin` 才能执行目标命令）；
- 挑战值/票据的加密与校验用同一密钥、同一模板结构。

## 利用步骤

1. 分析协议：确认挑战值（或票据）格式为 `Base64(IV | AES-CBC(IV, 明文, KS))`，模板里有用户可控字段且长度可控。
2. 计算补齐：`pad = 16 - (len(Nonce) + 前缀偏移)`；构造 `U = 'A'*pad + JSON + '\x00'`，其中 `JSON = '{"user":"admin","groups":["admin"]}'`。
3. 带该用户名发登录/挑战请求，拿到 `ChallengeCookie`：`raw = base64decode(cookie_b64)`；`iv = raw[:16]`。
4. 直接丢弃原 IV：`fake_ticket = base64encode(raw[16:])`。
5. 以 `fake_ticket` 作为票据发起要求 admin 的命令（原文协议是 `cmd_header + fake_ticket + '\x00' + 'getflag\x00'`），读回结果。
6. 若协议对票据长度/结构有校验，确认去掉一块后总长仍合法（`IV' || CT'` 的长度与正常票据一致）。

## PoC

```python
import base64
# 协议示意：发送用户名 -> 服务器回 Nonce(8B) + Base64(IV|CT)
payload = "\x01" + "A" * 8 + '{"user": "admin", "groups": ["admin"]}\x00'
io.send(payload)
data = io.recv(1000)
nonce = data[1:9]
cookie = base64.b64decode(data[9:])
# 首块是 AES-CBC(RandomIV, Nonce|'AAAAAAAA')，后一块起是 admin JSON 块
fake_ticket = base64.b64encode(cookie[16:])          # 丢弃原 IV，把首块密文当新 IV
io.send("\x06" + fake_ticket + "\x00" + "getflag\x00")
```

```text
server: Ticket = Base64( IV | C1 | C2 | C3... )
attacker submits:      Base64( C1 | C2 | C3... )
server decrypt:  C1 as IV;  D(C2) XOR C1 = P2 = '{"user":"admin",...}\x00' | Timestamp
```

说明：仅用于授权测试/竞赛环境；未对真实系统执行。

## 变体与关联

- 变体：模板没有 `Nonce` 前缀时，让 `U` 第 1 块就是任意 16 字节垃圾（会成为新 IV），JSON 从第 2 块开始。
- 变体：只能“截断”不能自选 IV 时（如服务端固定原 IV），仍可用 `IV' = C_1` 同类拼接，只要服务端接受提交的长度不足的 IV|CT。
- 关联 [[crypto-aes-cbc-encryption-oracle-iv-control-plaintext-forgery]]：那条是“有加密预言机且 IV 可控”构造任意密文；本条无预言机，靠模板内可控字段 + IV 随密文传输。
- 关联 [[web-generic-auth-cookie-cbc-bitflip-iv-first-block-role-forgery]]：那条改 IV 做首块位翻转（同一已知密文改明文）；本条是丢掉 IV、换用密文块，让攻击者自建的明文块被解出来。
- 边界：有 HMAC/AEAD 或 IV 与密文绑定时失效；明文模板中可控字段位置不可控则需另找对齐方式。

## 检测与防御

- 防御：票据用 AEAD（AES-GCM）或 HMAC 认证，IV 与密文一起受 MAC 保护；校验端不接受客户端指定的 IV（如固定 IV 或由 HMAC 派生）；不要把用户输入直接拼接进加密模板，用固定长度编码/结构化序列化（如带长度前缀的字段）。
- 检测：用户名中出现 `{`、`"`、`\x00` 等 JSON 结构字符；提交的票据解码后首块不像随机 IV；同一用户短时间大量不同用户名长度。
- 分析侧：看到 `Base64(IV|CT)` 且明文含可控字段，先算可控字段到块边的偏移，再试“去 IV 提交”。
