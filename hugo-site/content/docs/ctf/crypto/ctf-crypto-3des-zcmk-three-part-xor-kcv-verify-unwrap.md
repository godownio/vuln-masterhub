---
id: ctf-crypto-3des-zcmk-three-part-xor-kcv-verify-unwrap
title: 3DES 密钥分发 ZCMK 恢复：主密钥 = 三段密钥分量异或，KCV（全零块 3DES-ECB 密文前 3 字节）比对确认主密钥，解出被包裹的 3DES 消息密钥并先用其 KCV 识别再解 enc_message
type: scenario
domain: ctf
path: ctf/crypto
technique: 3des-zcmk-parts-xor-kcv-verify-key-unwrap
tags:
- ctf
- crypto
- 3des
- zcmk
- kcv
- key-management
- key-components
- xor
- ecb
- base64
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1422
  verified_at: '2026-12-20T11:52:34+08:00'
  notes: 已对照原文核对：PART1^PART2^PART3 得 master=29d1438a10b3edee91c7a5c42735b378、KCV.py(pyDes 全零块取前3字节)输出 3f5dc3、工作密钥 KCV 3a2179、enc_message base64 后 40 字节 3DES 解密流程均与原文一致；原文缺失工作密钥密文与最终明文(截图上传缺失)，卡内已注明；未本机复跑
url: /docs/ctf/crypto/ctf-crypto-3des-zcmk-three-part-xor-kcv-verify-unwrap/
draft: false
kb_aliases:
- ZCMK
- KCV
- Key Check Value
- 3DES 密钥分量
- 三段密钥分量 XOR
- 3DES ECB KCV 校验
- 密钥校验值
---

## 一句话结论

密钥分发场景里 ZCMK（主密钥）常拆成三段分量保管，`主密钥 = PART1 ^ PART2 ^ PART3`；KCV（Key Check Value）是用密钥对全零块做 3DES-ECB 加密后取密文前 3 字节得到的密钥指纹，用来确认主密钥拼对、识别被主密钥包裹的 3DES 工作密钥；还原链路为：三段异或 → 与文档给出的 KCV（3f 5d c3）比对确认主密钥 → 3DES-ECB 解出工作密钥并用其 KCV（3a2179）确认 → 解 base64 的 enc_message 得明文。

## 原理

- **ZCMK 三段分量**：Zone Control Master Key 以 PART1/PART2/PART3 三个 16 字节十六进制分量分发，按字节异或即得主密钥（原文：`masterkey = PART1^PART2^PART3 = 29d1438a10b3edee91c7a5c42735b378`）。分段的意义是防止单人持有完整主密钥（职责分离）。
- **KCV 指纹**：`KCV(key) = E_3DES-ECB(key, 0x00 00 00 00 00 00 00 00)` 的前 3 字节（6 个 hex 字符）。原文 KCV.py 用 `data = '0'*64` 经 `unhexlify` 得到 32 个 0x00 字节，`triple_des(key, ECB, pad=None, padmode=PAD_PKCS5)` 加密，取 `hexlify(d)[:6]`；全零块在 ECB 下每块独立，取前 3 字节与前一块等价。
- **密钥包裹（key wrap）**：被分发的工作密钥用主密钥以 3DES-ECB 加密存放（原文借 tripledes.online-domain-tools.com 解密"被包裹的 3DES 密钥密文"），再用工作密钥自己的 KCV 与文档值比对，确认拿到的就是正确的工作密钥。
- **消息解密**：`enc_message.txt` 是 3DES 加密后 base64：先 `b64decode` 得 40 字节密文（如 `b8e798cc…5d0ea0`），再 3DES-ECB 解密得明文。
- **载体**：`.eml` 附件的一长串 base64 解码后是 zip，且 zip 末尾还拼接了 PDF（需要按文件头/偏移切分或 `binwalk` 提取），PDF 里给出 3DES 密钥的 KCV 提示。

## 触发条件

- 拿到 ZCMK 三段分量（或三段中的足够信息）；拿到被主密钥加密包裹的工作密钥密文；拿到 enc_message 与参考 KCV 值。
- 加解密均为 3DES-ECB + PKCS5 padding，base64 编码。
- 有参考 KCV（如 PDF 文档给出的 3f 5d c3 / 3a2179）可用于逐级确认。

## 利用步骤

1. 打开 `.eml`，把正文 base64 串解码；识别其中是 zip（尾部拼了 PDF，可 `binwalk` 或按 `%PDF-`/PK 头切分），提取 `zcmk_member.txt`（三段 PART）、`enc_message.txt`、PDF（含 KCV 提示）。
2. 三段分量按字节异或：`master = PART1 ^ PART2 ^ PART3`。
3. 用 KCV.py（pyDes）算 `KCV(master)`，与 PDF 中的 `3f 5d c3` 对比 → 主密钥正确。
4. 用主密钥 3DES-ECB 解密被包裹的 3DES 密钥密文 → 得工作密钥；算 `KCV(工作密钥)=3a2179`，与文档 KCV 比对确认。
5. `b64decode(enc_message)` 得密文，用工作密钥 3DES-ECB 解密 → 明文（flag）。

## PoC

原文 KCV.py（整理）：

```python
import binascii
from pyDes import triple_des, ECB, PAD_PKCS5

# 三段分量 (zcmk_member.txt)
part1 = binascii.unhexlify('5CD00A357AB2F472CDDEF15A98C91823')
part2 = binascii.unhexlify('6605B51DE869FE6CD69165D13F4A8207')
part3 = binascii.unhexlify('1304FCA28268E7F08A88314F80B6295C')
key = bytes(a ^ b ^ c for a, b, c in zip(part1, part2, part3))
# key = 29d1438a10b3edee91c7a5c42735b378

data = binascii.unhexlify('0' * 64)      # 32 个 0x00 字节（等价于全零块）
k = triple_des(key, ECB, "\0\0\0\0\0\0\0\0", pad=None, padmode=PAD_PKCS5)
d = k.encrypt(data)
print('KCV: ' + binascii.hexlify(d)[:6].decode())   # -> 3f5dc3
```

后续解密（原文在 tripledes.online-domain-tools.com 完成，等价 pyDes）：

```python
key3des = triple_des(master, ECB, pad=None, padmode=PAD_PKCS5).decrypt(wrapped_key_cipher)
# KCV(key3des) -> 3a2179，与文档比对
import base64
ct = base64.b64decode("<enc_message.txt 的 base64 串>")
print(triple_des(key3des, ECB, pad=None, padmode=PAD_PKCS5).decrypt(ct))
```

说明：被主密钥包裹的工作密钥密文与最终明文在原文中未给出完整十六进制/文本（正文截图上传缺失），以上流程与 KCV 数值 3f5dc3、3a2179 均来自原文；未在本机复跑。

## 变体与关联

- 变体：工作密钥包裹也可能是 3DES-ECB 加密的 TMK/TPK 结构；若 KCV 对不上，先检查三段分量顺序/大小端、是否漏了第 0 段校验位（ZCMK 结构常有 header）。
- 关联：[[crypto-aes-ctr-fixed-nonce-keystream-dek-unwrap]]（DEK 解包/包裹的同类密钥管理题）、[[ctf-crypto-des-ecb-pkcs5-padding-known-plaintext-parity-key-bruteforce]]（DES-ECB 的其它弱点）。
- 边界：拿不到完整三分量（如只给两段）时无法恢复主密钥；工作密钥若用带完整性保护的 wrap（如 AES-KW）则不能直接 3DES 解。

## 检测与防御

- 密钥分量应由不同管理员分别保管（双/三人控制），任何单点不可得全部三段；分发链路走 HSM。
- KCV 只是 24 位指纹，不可当作密钥保密性；弱密钥可被 KCV 快速比对，应使用强随机密钥并限制 KCV 可见范围。
- 不要用 3DES-ECB 做密钥包裹（无完整性、ECB 模式），升级为 AES-KW/AES-GCM 包裹；密钥包裹密文与 KCV 不要明文出现在同一文档里。
