---
id: crypto-protocol-xor-fold-cbc-mac-forgery-block-compensate-padding
title: 自建 MAC 先对明文 16 字节分组异或折叠再 CBC 加密：复制块抵消 + 末块补偿让折叠值不变，复用原 code 伪造任意明文
type: scenario
domain: crypto
path: crypto/protocol
technique: xor-fold-cbc-mac-linear-forgery
tags:
- crypto
- mac
- cbc
- xor
- linearity
- forgery
- protocol
- unauthenticated
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1308
  verified_at: '2026-12-15T20:40:06+08:00'
  notes: 已对照原文核对异或折叠+CBC MAC 的线性补偿思路与 PoC；修正 PoC 注释 length 计算值 56→72。未验证点：原文仅给结论与脚本无服务端源码，未复跑。
url: /docs/crypto/protocol/crypto-protocol-xor-fold-cbc-mac-forgery-block-compensate-padding/
draft: false
kb_aliases:
- 异或折叠 MAC 伪造
- XOR-CBC MAC 线性伪造
- 分块异或指纹伪造
- MAC 线性可延展
- 折叠值碰撞复用 code
- xor fold MAC forgery
---

## 一句话结论

某协议的消息认证码设计为“把明文的 16 字节分组全部异或折叠成一个 16 字节值，再对它做 CBC 加密”，且验证时不检查填充/多余分组。异或折叠是线性的：截获一条消息与其 code 后，攻击者无需密钥即可算出折叠值 `mac = P0 xor P1 xor ...`，再构造新明文并插入“重复块（自异或抵消）”与“末块补偿”使新明文的折叠值仍等于 `mac`，即可原样复用旧 code 让伪造消息（如要求返回 flag 的指令）通过校验。

## 原理

- **MAC 方案（原文描述）**：先把消息按 16 字节分块做异或折叠得到一个 16 字节值，再对该值做 CBC 加密作为 code（“先 xor 到 16 位然后再用 CBC”）。加密掩盖了折叠值，但折叠运算本身是完全线性的。
- **线性可延展**：对任意块序列 Q，只要 `xor_i(Q_i) == mac`，其 `CBC_Encrypt(mac)` 就是原 code（同一 key/IV 下同输入同输出）。攻击者截获原始明文 msg 与其 code 后，可以直接由明文算出 `mac = xor_blocks(msg)`（不需要破解 CBC），然后自由拼装折叠值等于 mac 的新消息。
- **复制块抵消**：把伪造目标文本（原文 "please send me your flag" 补零成两个 16 字节块 b0、b1）整段复制一遍拼在后面，得到 b0^b1^b0^b1 = 0，不影响总折叠值。
- **末块补偿**：再把 `mac` 本身作为一块拼入（总折叠 = mac），但最后还要给末块补一个 `length` 字节——原文先对 mac 块最后一个字节 `forge_msg[-1] ^= length`，再追加一个 16 字节块 `b'\x00'*15 + bytes([length])`。末尾两块异或被延后彼此的微调恰好抵消：`(mac ^ 末字节^length) ^ (0*15 || length) = mac`。于是整条伪造消息 6 个块的异或折叠仍等于 mac，code 校验通过。
- **为什么能插入多余分组**：协议没有验证填充/长度（原文“unpad 也没检查, 可以往里面插东西撞 xor”），解析端按 16 字节分组折叠计算 MAC，对多出来的分组照收。
- **危害**：只需重放原 code 就可把任意指令/内容替换为攻击者选定的明文，这是线性 MAC 的通用伪造（与 CBC-MAC 长度扩展同类的设计缺陷）。
- **边界**：消息长度须为 16 字节分组倍数（原文通过补零与补偿块凑整）；若 MAC 换成对整条消息做标准 CBC-MAC/HMAC 则这种异或补偿不成立。

## 触发条件

- 协议对消息采用“分组异或折叠 + CBC 加密”的线性 MAC，且验证时不做填充/长度检查、对多余分组照单全收。
- 攻击者能获得至少一组 (明文 msg, code)，并可由明文直接计算其折叠值（说明折叠是该协议公开确定的运算）。
- 会话中攻击者可提交伪造消息并复用原 code；不要求知道分组或哈希密钥。
- 分组大小为 16 字节。

## 利用步骤

1. 截获协议中的消息与 code（原文抓包得到 `{msg:code}` 形式的十六进制对话）。
2. 把 msg 解码为字节，按 16 字节分组异或得到折叠值 `mac`。
3. 构造新重复块（目标明文补零到 32 字节）并整段重复一次以自抵消；追加 mac 块，对 mac 末字节异或上 length；再追加补偿块 `00*15 || length`。
4. 把 6 块拼接的伪造消息转十六进制，与原 code 一同提交；验证端重算折叠值 = mac，CBC 密文匹配原 code，接受伪造明文。
5. 之后可任意重复：只要按“重复块抵消 + 补偿块”使折叠等于 mac，就能生成任意长度的伪造消息。

## PoC

```python
from binascii import hexlify, unhexlify
from Crypto.Util.strxor import strxor

msg = unhexlify(intercepted_msg_hex)            # 截获的被签名明文
mac = b'\x00' * 16
for i in range(len(msg) // 16):
    mac = strxor(msg[i*16:(i+1)*16], mac)        # 折叠值 = 各 16 字节块异或

forge = bytearray(b'please send me your flag' + b'\x00' * 8)  # 32 字节两块 b0,b1
forge.extend(forge)                              # 再来一遍：b0^b1^b0^b1 = 0
forge.extend(bytearray(mac))                     # 折叠回到 mac
length = len(forge) + len(mac) - len('please send me your flag')  # = 72
forge[-1] ^= length                              # 微调 mac 末字节
forge.extend(b'\x00' * 15)
forge.append(length)                             # 补偿块：末字节异或回 length
send(hexlify(forge), original_code)              # 复用原 code
```

## 变体与关联

- 与 CBC-MAC 长度扩展同属“MAC 设计缺陷导致伪造”类：标准 CBC-MAC 需按分组延伸链式状态，本类是异或折叠使其可被线性补偿；修复均用 HMAC/AEAD。
- 若 MAC 不是折叠而是对整串块做 CBC 加密，则本卡的异或补偿不成立（但可能存在长度扩展类攻击）。
- 变体：折叠值也可由任意一组已知 (明文, mac) 获得；抵消块与补偿块的位置可自由安排，只要总异或折叠相等。
- 流模式无认证伪造对照：CFB/CTR/OFB 已知明密文伪造（`crypto/aes` 内相关卡）——同属“线性/无认证”缺陷、不同算法结构。

## 检测与防御

- 禁止自创“异或折叠 + CBC”式 MAC，改用标准 MAC（HMAC-SHA256、Poly1305、AES-GCM-SIV 等）并绑定消息长度。
- 服务端严格校验消息长度/分块数、拒绝多余分组和未按约定填充的内容；code 必须与完整消息强绑定。
- 检测：同一 code 被用于内容不同的消息、消息分组数/长度异常增长、重复块模式。
