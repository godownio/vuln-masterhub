---
id: defense-forensics-ntlmv2-crack-ntlmssp-decrypt-unicodepwd-recover
title: pcap 取证：NetNTLMv2 破解出会话账户口令后回灌 Wireshark 解密 NTLMSSP 保护的 AD 管理流量，从 LDAP ModifyRequest 的 unicodePwd 属性还原被改写的 Administrator 新口令
type: scenario
domain: defense
path: defense/forensics
technique: ntlmv2-crack-ntlmssp-decrypt-unicodepwd-recover
tags:
- forensics
- traffic-analysis
- pcap
- active-directory
- ntlm
- ntlmssp
- netntlmv2
- hashcat
- unicodepwd
- incident-response
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1073
  verified_at: '2026-12-11T20:08:34+08:00'
  notes: 已对照原文与19张截图核对：NTLMSSP AUTH（sk/sk.com、NTProofStr 3d83dd54...）与 CHALLENGE（b7325db726cdddbe）拼 user::domain:challenge:ntproofstr:blob，hashcat m5600 与 john 均破解出 Eminem01；Wireshark NTLMSSP NT Password 回灌后 NMF GSS-API 载荷解密，LDAP ModifyRequest 的 unicodePwd 值按去掉引号+UTF-16LE 还原为 1202)78M5CcE=+!2，与原文与截图一致；DACL 滥用 ForceChangePassword 背景与原文说明一致；未本机复跑
url: /docs/defense/forensics/defense-forensics-ntlmv2-crack-ntlmssp-decrypt-unicodepwd-recover/
draft: false
kb_aliases:
- NTLMSSP 流量解密取证
- unicodePwd 提取新口令
- ForceChangePassword 取证
- AD 改密流量还原
- NTLM 密码回灌 Wireshark
- NMF GSS-API 解密
---

# 一句话结论

抓包中 SMB 认证走 NTLMv2 时，可以先用 `NTLMSSP_CHALLENGE/AUTH` 的 challenge、NTProofStr 与响应 blob 拼出 NetNTLMv2 哈希离线破解出该会话账户口令；再把明文口令填进 Wireshark 的 NTLMSSP `NT Password` 首选项，即可解密同一会话中 NMF/SPNEGO 包裹的 GSS-API 载荷，直接从 LDAP `ModifyRequest` 的 `unicodePwd` 属性值读出攻击者/管理员操作改写后的 Administrator 新口令，完成从「一个普通域账户口令」到「域管口令」的取证还原。

# 原理

- **NetNTLMv2 可离线破解**：SMB 的 NTLMv2 响应 = `NTProofStr` + blob，`NTProofStr = HMAC_MD5(NTOWFv2, ServerChallenge + blob)`，其中 `NTOWFv2` 由口令的 NT Hash 派生。抓到 `ServerChallenge`、`NTProofStr` 与 blob 后即可用 hashcat 5600 模式离线跑字典，不接触目标、不触发锁定。
- **NTLMSSP 会话加密的密钥来自口令**：认证完成后，NMF（.NET Message Framing）/SPNEGO 承载的 GSS-API 消息用 NTLM 会话密钥保护；该密钥可由 NT Hash、ServerChallenge 与 NTProofStr 推导，因此只要拿到明文口令，Wireshark 就能在 NTLMSSP 首选项里用 `NT Password` 派生出会话密钥，解密后续 NMF 载荷。
- **解密后能看到 AD 操作**：域内改密常经 LDAP `ModifyRequest` 完成，请求中包含 `Operation=replace`、`Attribute type=unicodePwd`、`Attribute value=<新口令>`；AD 的 `unicodePwd` 值按规则是加引号的 UTF-16LE 字符串，解密后即可直接读出明文新口令。`ForceChangePassword`（对目标对象拥有 User-Force-Change-Password 等控制权时的强制改密）在流量中表现为这种替换操作。
- **为什么一条口令能还原另一条口令**：会话账户 `sk` 只是拥有对 Administrator 的改密权限（DACL 委托/滥用），攻击者用 `sk` 的凭据发起改密请求；取证侧先破解 `sk` 的 NetNTLMv2，再用它解密整段会话，就能看到 Administrator 的新密码——即低权凭据成为解密高权操作的钥匙。
- **失败/成功认证都能提取**：即使 `sk` 的认证失败，响应仍可用于离线破解；但解密后续载荷要求该会话已完成认证（有可用会话密钥）。

# 触发条件

- pcap 中包含完整 NTLMSSP 认证序列（`NEGOTIATE/CHALLENGE/AUTH`），用户名、域名、`ServerChallenge`、`NTProofStr`、NTLMv2 blob 齐全。
- 该账户口令在字典/规则覆盖范围内（或有 GPU 算力）。
- 改密等 AD 管理操作发生在同一条 NTLMSSP 会话中，且载荷由 NMF/SPNEGO 封装（Kerberos 场景需另找 keytab/会话密钥）；Wireshark 支持该封装与加密方式的解密。
- 目标 AD 的 `unicodePwd` 改密值在请求中可见（未被额外 TLS 等外层保护）。

# 利用步骤

1. 过滤 `ntlmssp.messagetype == 0x00000003`（AUTH）与 `== 0x00000002`（CHALLENGE），记录用户名、域名、`NTProofStr`、`ServerChallenge` 与完整 NTLMv2 Response。
2. 拼 NetNTLMv2 哈希：`user::domain:serverchallenge:ntproofstr:blob`，其中 blob 为响应去掉前 16 字节 NTProofStr 后的部分（以 `01010000` 开头）。
3. `hashcat -m 5600 hash.txt rockyou.txt`（或 `john --format=netntlmv2`）离线破解，得到该账户明文口令。
4. Wireshark 首选项 → Protocols → NTLMSSP → `NT Password` 填入破解出的口令；确认同一 TCP 会话的 NMF/GSS-API 载荷变为可解密（出现 `Decrypted NTLMSSP Verifier` 等提示）。
5. 过滤 `nmf` 或 `dcerpc`/`ldap`，在解密出的 GSS-API Payload 中搜索 `unicodePwd`、`ModifyRequest`、`replace`；`Attribute value` 即是新口令的 UTF-16LE 表示。
6. 按 `unicodePwd` 编码规则还原：去掉包裹的双引号，按 UTF-16LE 解码（如十六进制 `31 00 32 00 30 00 32 00 29 00 ...` → `1202)78M5CcE=+!2`），得到 Administrator 新口令。
7. 用新口令验证或继续追踪（该口令可用于解密后续其它会话/登录，形成凭据链）。

# PoC

提取认证材料并拼哈希（tshark 字段名以实际版本为准）：

```bash
tshark -n -r capture.pcapng -Y "ntlmssp.messagetype == 0x00000003" -T fields \
  -e ntlmssp.auth.username -e ntlmssp.auth.domain \
  -e ntlmssp.ntlmv2_response.ntproofstr -e ntlmssp.ntlmv2_response
tshark -n -r capture.pcapng -Y "ntlmssp.messagetype == 0x00000002" -T fields \
  -e ntlmssp.ntlmserverchallenge
```

```bash
# hash 行：user::domain:ServerChallenge:NTProofStr:NTLMv2Response（去掉前16字节 NTProofStr）
hashcat -m 5600 hash.txt rockyou.txt -o cracked.txt
# cracked.txt: sk::sk.com:...:Eminem01
```

`unicodePwd` 值解码（Python）：

```python
raw = '"1\x002\x000\x002\x00)\x007\x008\x00M\x005\x00C\x00c\x00E\x00=\x00+\x00!\x002\x00"'
value = raw.strip('"').encode('latin-1').decode('utf-16le')
print(value)  # 1202)78M5CcE=+!2
```

# 变体与关联

- 前置的原语（SMB 流量提取 NetNTLMv2 + hashcat 5600）见 [[pentest-ad-ntlmv2-smb-pcap-hashcat-crack]]；本卡在其后新增「回灌口令解密 NTLMSSP 会话 → 提取 unicodePwd 新口令」两步。
- WinRM 场景下用明文口令解密 NTLM 会话并还原 SOAP 命令见 [[defense-forensics-winrm-ntlm-traffic-decrypt-soap-command]]（同为 NTLM 会话解密，目标是 WinRM SOAP）。
- NTLM 认证的 SMB3 解密密钥推导见 [[defense-forensics-smb3-session-key-wireshark-decrypt]]；Kerberos 认证的 SMB2 解密见 [[defense-forensics-kerberos-smb2-session-key-tgsrep-wireshark-decrypt]]。
- 改密权限背景（User-Force-Change-Password 滥用）见 [[pentest-ad-acl-chain-genericall-forcechange-genericwrite-disable-preauth-dcsync]]。
- 边界：若认证使用 Kerberos、载荷额外套 TLS、或口令不在字典范围，则无法解密；`unicodePwd` 也可能出现在 Kerberos 加密的 LDAP 会话中，需要 keytab 才能解密。

# 检测与防御

- 检测：pcap 中出现「NTLMv2 认证失败/成功 + 紧随其后的 NMF 大量加密载荷」；解密后出现 `unicodePwd`、`ForceChangePassword`、`User-Force-Change-Password` 等关键词；同一低权账户对高权对象的改密操作。
- 防御：限制并审计 User-Force-Change-Password 等 ACL 委托，最小化改密权限；启用 Kerberos/禁用 NTLM 减少可离线破解的认证材料；高权账户改密经安全通道并监控；抓包/取证材料按最高敏感级别保管（其中含可破解的口令验证材料）。
- 说明：本卡为取证分析手法（攻击侧对应 ACL 滥用改密），severity 记 high（可还原域管口令），confidence high（抓包解密后可见改密请求与新口令）。
