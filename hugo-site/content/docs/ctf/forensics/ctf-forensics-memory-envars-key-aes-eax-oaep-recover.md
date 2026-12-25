---
id: ctf-forensics-memory-envars-key-aes-eax-oaep-recover
title: 内存镜像取环境变量密钥与加密脚本：volatility envars/filescan 复原 AES-EAX+OAEP 数据链并按口令列 RC4 解密
type: scenario
domain: ctf
path: ctf/forensics
technique: memory-envars-key-aes-eax-oaep-recover
tags:
- forensics
- memory
- volatility
- windows
- aes-eax
- rsa-oaep
- rc4
- environment-variable
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1092
  verified_at: '2026-12-12T22:04:19+08:00'
  notes: 已对照原文与截图45-48核对：volatility envars得hackkey=4etz0hHbU3TgKqduFL、filescan见private.pem/hack.py/encrypted_data.zip、脚本为sha256(env)+AES-EAX+PKCS1_OAEP包裹密钥、解出CSV后按密码列RC4解签名字段；nonce/tag须与密文同批次已在卡内注明；未复跑
url: /docs/ctf/forensics/ctf-forensics-memory-envars-key-aes-eax-oaep-recover/
draft: false
kb_aliases:
- volatility envars 取密钥
- 环境变量 hackkey
- filescan 恢复加密脚本
- AES-EAX 解密
- RSA-OAEP 包裹 AES 密钥
- RC4 按密码列解密
---

## 一句话结论

Windows 内存镜像题里，如果数据文件被「脚本 + 私钥」加密，脚本常把密钥放在环境变量中：用 Volatility `envars` 过滤变量名取出明文密钥，`filescan`/`dumpfiles` 恢复加密脚本、RSA 私钥与被加密数据，再按脚本逻辑复现解密——本例 AES 密钥为 `sha256(环境变量值)`、AES 用 EAX 模式、密钥本身用 RSA-OAEP 包裹，解出数据表后再用表中「密码」列作为 RC4 密钥逐行解密签名字段。

## 原理

- **环境变量残留**：进程的环境变量块常驻内存，脚本用 `os.getenv('hackkey')` 一类方式取密钥时，密钥值会出现在对应进程的 envars 输出里；Volatility 的 `envars` 插件按进程枚举变量名与值，结合 `grep` 即可定位。
- **脚本与私钥可恢复**：被删除或仍被打开的文件对象可通过 `filescan` 找到（`\Device\HarddiskVolume2\Users\...\rsa\private.pem`、`hack.py`、`encrypted_data.zip`），`dumpfiles -Q <物理地址>` 导出原文件；拿到脚本就拿到了加密算法与参数。
- **AES-EAX + RSA-OAEP 结构**：脚本计算 `aes_key = sha256(hackkey)`，用 AES-EAX 加密数据（输出密文、nonce、tag），再用公钥做 RSA-OAEP 加密 `aes_key`（输出 enc_aes_key）。解密时用私钥 OAEP 解出 AES 密钥，按 nonce 重建 EAX 并校验 tag 后解密。
- **二次按列解密**：解出的数据表中「个性签名」列是 base64 密文，密钥是该行「密码」列明文（RC4/ARC4）；对每行 `ARC4.new(password).decrypt(base64.b64decode(sig))` 即得明文签名。
- **为什么成立**：加密算法与密钥材料都在同一镜像内（脚本、私钥、环境变量），取证者拥有全部要素后可以完全离线复现；这体现「前端/本地加密不保护静态数据」的取证意义。

## 触发条件

- 提供 Windows 内存镜像（本例 Win7SP1x64 profile）。
- 目标机器上运行过加密脚本，脚本通过环境变量取密钥；镜像中仍残留进程环境变量、脚本文件与私钥文件对象。
- 被加密数据文件可恢复或已在附件中（如 encrypted_data.bin）。
- 解密所需的 nonce/tag 等参数可从脚本输出、日志或再次运行脚本获得（须与被加密数据同批次）。

## 利用步骤

1. `vol -f <镜像> --profile=Win7SP1x64 envars | grep <变量名>`，读出密钥值（本例 `hackkey=4etz0hHbU3TgKqduFL`）。
2. `vol ... filescan | grep -i <关键字>` 找到 `private.pem`、`hack.py`、被加密数据与脚本输出，`dumpfiles -Q <地址> -D <目录>` 导出。
3. 阅读脚本确认算法：AES 密钥 = sha256(hackkey)、AES-EAX 加密、AES 密钥用 RSA-OAEP 包裹。
4. 用私钥 OAEP 解出 AES 密钥，以 nonce 重建 EAX 并 `decrypt_and_verify(ciphertext, tag)` 解密数据表。
5. 对数据表中每个加密字段，以该行密码为 RC4 密钥解密（base64 先解码），检索得到目标明文。

## PoC

```bash
vol -f easyrawencode.raw --profile=Win7SP1x64 envars | grep hackkey
# 1804 explorer.exe ... hackkey 4etz0hHbU3TgKqduFL
vol -f easyrawencode.raw --profile=Win7SP1x64 filescan | grep rsa
# ... \Users\Administrator\rsa\private.pem / hack.py / encrypted_data.zip / data.csv
```

```python
from Crypto.Cipher import AES, PKCS1_OAEP, ARC4
from Crypto.PublicKey import RSA
from base64 import b64decode

key = RSA.import_key(open('private.pem').read())
aes_key = PKCS1_OAEP.new(key).decrypt(bytes.fromhex(enc_aes_key_hex))
data = AES.new(aes_key, AES.MODE_EAX, nonce=bytes.fromhex(nonce_hex)) \
          .decrypt_and_verify(ciphertext, bytes.fromhex(tag_hex))

# 每条记录：个性签名 = RC4(密码, b64decode(密文))
sig = ARC4.new(row['密码'].encode()).decrypt(b64decode(row['个性签名(加密版)']))
```

原文在恢复出的目录中运行 `hack.py` 生成配套的 enc_aes_key/nonce/tag，再用上述流程解出 CSV 并逐行 RC4 解密签名；具体 nonce 与被加密数据须同批次，混用不同次运行的结果会校验失败。

## 变体与关联

- 内存中环境变量作为口令/密钥的其它用法见 [[ctf-forensics-memory-cross-artifact-password-chain]]。
- 前端/流量中的 AES 硬编码密钥还原见 [[ctf-forensics-pcap-frontend-aes-login-password-and-memory-anomalous-process-trace]]。
- Windows 内存中的 OpenSSL/AES 数据恢复见 [[ctf-forensics-windows-sticky-notes-snt-memory-openssl-aes]]。
- 边界：profile 不匹配、进程已退出且环境块被覆盖、私钥被删除且未残留文件对象时，需要改从页面文件/磁盘恢复；nonce/tag 丢失则无法验证解密。

## 检测与防御

- 防御：不要把密钥放入环境变量或与加密数据、私钥同机保存；使用 KMS/DPAPI 等受保护存储并限制内存转储权限。
- 检测：审计进程环境变量中的敏感键名；监控内存转储工具的获取与运行；对加密脚本残留与私钥文件做最小化保存。
