---
id: ctf-forensics-tcp-plaintext-password-key-custom-rc4-xor-decrypt
title: TCP 流量中明文口令作 key + 服务端魔改 RC4（PRGA 密钥流后再逐字节异或常量）解密 0x22 字节密文取 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: pcap-plaintext-password-custom-rc4-extra-xor-decrypt
tags:
- ctf
- forensics
- traffic-analysis
- pcap
- tcp
- rc4
- reverse
- crypto
- md5
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1111
  verified_at: '2026-12-13T03:31:06+08:00'
  notes: 已对照原文与全部3张图片核对：附件清单、Wireshark右键追踪TCP流、流8明文口令+right回执均与卡一致。服务端check反编译（硬编码MD5、right回执、modified_rc4、recv 8字节且首字节0x0A才下发）与modified_rc4实现（标准KSA/PRGA、输出额外异或0x25）逐行核对无误；v4[0..3]+v5小端拼出的0x22字节密文与卡内PoC一致。已用文中口令离线复算：34字节密文按卡内rc4_custom解出预期flag，算法与密文均正确。卡片按要求未转录口令与flag（含赛事字串），PoC用占位符，标题/别名/正文无比赛名；原文未给CVE/版本区间，未填affected_versions且无sources字段。未验证点：未在Wireshark中重放pcap。
url: /docs/ctf/forensics/ctf-forensics-tcp-plaintext-password-key-custom-rc4-xor-decrypt/
draft: false
kb_aliases:
- 魔改 RC4 解密
- RC4 每字节额外异或 0x25
- 流量中找加密 key
- 客户端服务端配合题
- MD5 校验通过后下发密文
- TCP 流追踪取口令
---

## 一句话结论

题目同时给出 `traffic.pcap`、客户端与服务端二进制时：服务端先用硬编码 MD5 校验客户端口令，校验通过后把该口令作为 RC4 密钥解一段 0x22 字节硬编码密文，且实现为“PRGA 密钥流每字节再异或 0x25”的魔改 RC4；MD5 不可逆无需爆破——直接在 Wireshark 追踪 TCP 流即可看到客户端明文发送的口令与 `right` 回执，取该口令按反编译逻辑重写相同变换（RC4 加解密同构，异或常量对称）即可解出 flag。

## 原理

- **协议**：客户端连接服务端端口，先发送口令（含换行），服务端 `md5_check` 对比硬编码摘要，成功回 `right`，再以口令为 key 调用 `modified_rc4(cipher, data, 0x22)`；服务端随后 `recv` 8 字节，仅当首字节为 0x0a（换行）时才把解出的 0x22 字节发回客户端，客户端打印为 Pass Token。因此只想离线解密时不必交互，直接在二进制里取密文数组解密即可。
- **魔改 RC4 指纹**：函数内 `for(i=0..255) S[i]=i` 的 S 盒初始化、KSA 用 `j=(j+S[i]+key[i%len])%256` 打乱、PRGA `i=(i+1)%256; j=(j+S[i])%256; swap; t=S[(S[i]+S[j])%256]`，与标准 RC4 一致；唯一差异是输出处 `data[k] ^= S[t] ^ 0x25`——每字节在与密钥流异或后又异或常量 0x25。
- **可逆性**：异或与 RC4 密钥流生成本身对称，`encrypt(decrypt(x)) = x`；用同一 key 调用同一函数即可解密，无需逆 S 盒或逆轮密钥。
- **key 来源**：服务端只存 MD5 摘要，反推口令需爆破；但 pcap 中客户端以明文口令上线，追踪 TCP 流（本例为第 8 条流）即可直接读到口令与 `right` 回执，比爆破更快。
- **杂项**：客户端读取口令用 `fgets` 会带换行，服务端用 `strcspn(buf,"\n")` 去掉换行后再 MD5，因此 key 不含 `\n`。

## 触发条件

- 拿到完整的客户端/服务端程序和对应 pcap；服务端以对称算法（或可逆自定义变换）处理密文，且密钥由客户端口令派生/直接使用。
- pcap 中保留了成功认证会话（口令明文传输），或密钥在二进制/内存中可提取。

## 利用步骤

1. 逆向服务端 `check`：确认 MD5 校验值、`modified_rc4` 的调用参数（key 为口令、数据为硬编码 0x22 字节数组、长度 0x22）与发送前需收到 0x0a 的条件。
2. 逆向 `modified_rc4`：按 256 字节 S 盒初始化、KSA、PRGA 结构识别为 RC4，记录 PRGA 输出处额外异或的常量（本例 0x25）。
3. Wireshark 打开 pcap，`追踪 TCP 流` 逐条浏览，找到口令明文与 `right` 的会话，记下口令。
4. 从服务端二进制/反编译中抄出密文字节数组（`v4[0..3]` 四个 qword + `v5` 一个 word，小端拼出 0x22 字节）。
5. 用口令作 key 写与 `modified_rc4` 完全相同的函数解密，得到 `flag{...}`。

## PoC

```python
def rc4_custom(key: bytes, data: bytes, xor_const=0x25) -> bytes:
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for b in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) % 256] ^ xor_const)
    return bytes(out)

enc = bytes.fromhex("1d37d95bf0a232c630a78c507e3ea73abac0586b81856b1c4cf5807c8ac1429790c7")
key = b"<从 pcap 成功会话中读到的口令>"
print(rc4_custom(key, enc).decode())   # flag{...}
```

密文数组为服务端 `v4`/`v5` 的小端字节序；key 与异或常量以目标二进制为准。

## 变体与关联

- RC4 变体识别与逆向总览见 [[code-analysis-reverse-crypto-encoding-identification-decrypt]]（改轮数、替换 S 盒、额外异或等结构指纹）。
- 同类“pcap 中取 key + 自定义协议解密”案例：[[ctf-forensics-pcap-custom-base64-tcp-protocol]]、[[ctf-forensics-custom-protocol-aes-gcm-pcap-binary-key]]。
- 若服务端不提供客户端程序，可从 pcap 重放认证流程后再触发密文下发（注意服务端等待 0x0a 的第二步交互）。

## 检测与防御

- 真实场景中口令明文传输本身即缺陷：认证交换应走 TLS/挑战应答，敏感数据用带认证的加密（AEAD）而非自定义 RC4。
- 魔改 RC4 加额外异或常量不增加强度（密钥流复用仍可分析），只是提高逆向门槛；不要作为安全机制。
- 取证/CTF 侧：先按结构识别算法再单步核对常量，能快速发现“标准算法+自定义异或/换表”的变体。

## 备注

原文另一道 pyarmor 逆向未给出解法，不建卡。本文 key 与 flag 含赛事相关字串，按要求未转录，卡片只保留通用手法。
