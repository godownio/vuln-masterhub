---
id: defense-forensics-kerberos-smb2-session-key-tgsrep-wireshark-decrypt
title: Kerberos 认证的 SMB2 加密流量解密：keytab 解 Kerberos 取 TGS-REP sessionKey，与 SMB2 SessionId 一一映射后填入 Wireshark 解密并导出 SMB 对象
type: scenario
domain: defense
path: defense/forensics
technique: kerberos-smb2-sessionkey-tgsrep-wireshark-decrypt
tags:
- forensics
- traffic-analysis
- pcap
- kerberos
- smb2
- session-key
- keytab
- wireshark
- tshark
- incident-response
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1073
  verified_at: '2026-12-11T20:08:29+08:00'
  notes: 已对照原文与19张截图核对：Kerberos 认证 SMB2、Administrator keytab（Realm SK.COM/Principal 大小写敏感）、TGS-REP encTGSRepPart keytype23 keyvalue c475652c...、tshark 提取 kerberos.keyvalue 与 smb2.sesid 后按字节反转配对、Wireshark SMB2 Secret session keys 对话框 5 组配对与原文表格一致、解密后可见 Create/Write flag.zip 与 RemCom_stdout 并可导出 SMB 对象；会话密钥映射步骤核对无误；未本机复跑
url: /docs/defense/forensics/defense-forensics-kerberos-smb2-session-key-tgsrep-wireshark-decrypt/
draft: false
kb_aliases:
- Kerberos SMB2 流量解密
- SMB2 SessionId 映射 sessionKey
- keytab 解密 SMB 流量
- TGS-REP sessionKey SMB
- Wireshark SMB2 secret session keys
- 导出 SMB 对象取证
---

# 一句话结论

当 SMB2 会话使用 Kerberos 认证并开启加密时（认证阶段没有 NTLMSSP、基于 NT Hash 的 SMB3 解密路径失效），只要已知某个域账户的明文口令：用 `Create-KeyTab`/`ktutil` 生成该账户的 keytab 导入 Wireshark 解开 Kerberos，从 TGS-REP 的 `encTGSRepPart` 取到 sessionKey（`kerberos.keyvalue`），再按抓包顺序把它与 SMB2 `Session Id` 一一对应填入 Wireshark 的 SMB2「Secret session keys for decryption」列表，即可把 `Encrypted SMB3` 还原为明文命令/文件操作，并通过导出 SMB 对象直接取出传输的文件。

# 原理

- **SMB2 加密与密钥来源**：SMB2/3 的会话加密密钥由 GSS-API 协商出的会话密钥派生；使用 Kerberos 认证时，该会话密钥不是从 NTLM Hash 推导，而是由 Kerberos 票据体系协商，落在 `TGS-REP` 的 `encTGSRepPart`（`keytype` 如 23 = RC4-HMAC，或 18 = AES256-CTS）里。
- **keytab 的作用**：keytab 保存 `principal@REALM` 的长期密钥（由账户口令或 AES key 生成）。Wireshark 配置 `kerberos.file` 指向 keytab 后，可解密 AS-REP/TGS-REP，从而把 `encTGSRepPart` 解出并显示 `kerberos.keyvalue`，即该服务会话的 sessionKey。
- **为什么 Wireshark 不自动解密 SMB**：Wireshark 能从 Kerberos 学到会话密钥，但 SMB2 加密流量需要按 `Session Id` 把密钥与具体 SMB 会话绑定；它不会自动完成 Kerberos sessionKey → SMB2 SessionId 的映射，必须手工在 SMB2 协议首选项里逐条添加 `Session ID + Session Key`。
- **SessionId 与字节序**：SMB2 头里的 Session Id 与对话/导出对话框中填写的十六进制表示存在字节序差异（tshark 的 `smb2.sesid` 字段按抓包显示顺序输出），需要按字节反转后再与 keytab 解出的 sessionKey 对应；同一抓包里可能有多个 SMB 会话，每对 `{SessionId, sessionKey}` 必须一一匹配，配错则只有部分会话可解。
- **解密后的价值**：明文里能看到 `Tree Connect`、`Create Request: flag.zip`、`Write Request`、named pipe（如 `RemCom_stdout`）等操作痕迹；Wireshark 的「导出 SMB 对象」还能把传输的文件内容直接落盘，是事件响应/CTF 取证中恢复被传输文件的关键一步。

# 触发条件

- pcap 中存在 SMB2 流量，Session Setup 使用 Kerberos（可见 `KRB5 AS-REQ/AS-REP/TGS-REQ/TGS-REP`，随后 SMB2 会话数据包标记 `Encrypted`），而非 NTLMSSP。
- 已知某个参与会话的域账户明文口令（或可生成其 keytab 的 AES key/hash），并能确定 principal 与 realm（大小写敏感）。
- 抓包中同时包含该账户的 TGS-REP（含 `encTGSRepPart`）和对应的 SMB2 Session Setup Response（含 Session Id）。
- Wireshark 具备 Kerberos 解密与 SMB2 secret session keys 配置能力；加密算法（keytype）受支持。

# 利用步骤

1. 确认认证类型：过滤 `kerberos` 与 `smb2`，看到 AS-REQ/AS-REP/TGS-REQ/TGS-REP 且 SMB2 包为 `Encrypted SMB3`，说明是 Kerberos 认证的加密 SMB 会话。
2. 用已知账户口令生成 keytab（Windows 可用 `Create-KeyTab.ps1`，Linux 用 `ktutil`），注意 `Realm`/`Principal` 大小写与实际一致；输出如 `login.keytab`。
3. Wireshark 首选项 → Protocols → KRB5 → `Kerberos keytab file` 指向该 keytab，勾选解密 Kerberos blobs；之后 TGS-REP 的 `encTGSRepPart` 可解，记下 `keytype` 与 `keyvalue`（32 位十六进制 sessionKey）。
4. 提取 SMB2 Session Id：过滤 `smb2`，在 `Session Setup Response` 或加密数据包头的 `Session Id` 字段读取；也可用 tshark 批量导出 `smb2.sesid`。
5. 按字节反转 `smb2.sesid` 后与 sessionKey 一一配对（多会话时按抓包时间顺序对应），得到 `{Session ID, Session Key}` 列表。
6. Wireshark 首选项 → Protocols → SMB2 → `Secret session keys for decryption` → 逐条添加上述配对；确定后过滤 `smb2`，原来的 `Encrypted SMB3` 变为 `Decrypted SMB3`，可见命令、文件名与 named pipe 内容。
7. File → Export Objects → SMB，列出会话中传输的所有文件，按需保存（如压缩包/工具/被外带文件），再结合其它线索继续分析。

# PoC

批量提取与配对（tshark + Python，核心逻辑）：

```bash
tshark -n -r capture.pcapng -Y "tcp" \
  -e kerberos.keyvalue -e smb2.sesid -T json > kv.json
```

```python
import json
data = json.load(open('kv.json'))
sesids, keys = [], []
for pkt in data:
    layers = pkt.get('_source', {}).get('layers', {})
    if layers.get('smb2.sesid'):
        raw = layers['smb2.sesid'][0]
        raw = raw[2:] if raw.startswith('0x') else raw
        # 按字节反转，匹配 Wireshark 解密对话框中的 Session ID 表示
        sesids.append(''.join(reversed([raw[i:i+2] for i in range(0, len(raw), 2)])))
    if layers.get('kerberos.keyvalue'):
        keys.append(layers['kerberos.keyvalue'][0])
print(list(zip(sesids, keys)))  # 按抓包顺序人工核对一一对应关系
```

Wireshark 配置（等价于 GUI 操作）：

```text
Preferences → Protocols → KRB5:
  Kerberos keytab file = login.keytab
  [x] Try to decrypt Kerberos blobs
Preferences → Protocols → SMB2:
  Secret session keys for decryption:
    Session ID           Session Key
    0500001000140000     c475652caee0502bbf57d0583c8d02f7
    2100001000140000     057ca236576c77a46c3974840f1a407f
    ...（每个会话一行）
```

# 变体与关联

- NTLM 认证的 SMB3 解密（由 NT Hash + NTProofStr 推导 Random Session Key）见 [[defense-forensics-smb3-session-key-wireshark-decrypt]]；本卡是其 Kerberos 认证变体，密钥来源与映射步骤完全不同。
- keytab 解密 Kerberos 后手工解 DCE/RPC Packet Privacy 分片见 [[ctf-forensics-kerberos-dcerpc-packet-privacy-subkey-decrypt]]（同为 keytab 用法，但目标是 RPC subkey 而非 SMB session key）。
- NTLMv2 抓包破解口令见 [[pentest-ad-ntlmv2-smb-pcap-hashcat-crack]]（本场景常见的前置步骤：先用它拿到账户口令，再生成 keytab）。
- 边界：若拿不到账户口令/keytab、TGS-REP 不在抓包内、SMB 会话密钥对应关系无法确定（大量并发会话且时间高度重叠），或加密算法为 Wireshark 不支持的类型，则无法解密。

# 检测与防御

- 检测：同一抓包中出现「Kerberos 认证 + SMB2 加密」组合；SMB2 会话数量多且 `Session Setup Response` 与 TGS-REP 时间紧邻；named pipe 名带工具特征（如 `RemCom_stdout*`）；导出对象中出现压缩包/可执行文件。
- 防御：域账户使用强口令并定期轮换（拿到口令即可解历史流量）；监控域内 TGS 请求异常与远程文件传输；减少 SMB 明文/弱认证暴露面，启用加密审计；对 pcap 等取证材料按敏感数据管理（其中含可离线解密的口令派生材料）。
- 说明：本卡为流量取证/事件响应手法，前提是已知口令或 keytab；severity 记 medium（信息恢复类），confidence high（抓包有完整的 Kerberos→SMB2 解密与导出对象结果）。
