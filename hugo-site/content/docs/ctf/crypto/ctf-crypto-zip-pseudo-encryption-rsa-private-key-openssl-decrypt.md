---
id: ctf-crypto-zip-pseudo-encryption-rsa-private-key-openssl-decrypt
title: ZIP 伪加密内藏 RSA 私钥：ZipCenOp 修复/清加密位解压后，用包内私钥 PEM 执行 openssl rsautl -decrypt 解出 flag
type: scenario
domain: ctf
path: ctf/crypto
technique: zip-pseudo-encryption-embedded-rsa-private-key-openssl-rsautl-decrypt
tags:
- ctf
- crypto
- rsa
- zip
- pseudo-encryption
- openssl
- private-key
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1429
  verified_at: '2026-12-20T14:58:01+08:00'
  notes: 已对照原文核对：ZipCenOp r 修复命令、包内私钥 imhere 与 128 字节 flag、openssl rsautl -decrypt 命令均与原文一致；未实际执行解密
url: /docs/ctf/crypto/ctf-crypto-zip-pseudo-encryption-rsa-private-key-openssl-decrypt/
draft: false
kb_aliases:
- ZIP 伪加密 RSA 私钥
- ZipCenOp
- openssl rsautl -decrypt
- 压缩包内 RSA 私钥
- zip 伪加密 openssl 解密
---

## 一句话结论

下载的 zip 提示需要解压密码时，先判断是否为 ZIP 伪加密（仅加密标志位被置 1、数据其实未加密）：`java -jar ZipCenOp.jar r rsa.zip`（或 7z/Linux 直接打开、手工清标志位）即可解压；包内一个文件是 `-----BEGIN RSA PRIVATE KEY-----` 私钥 PEM，另一个文件是 128 字节 RSA 密文，`openssl rsautl -decrypt -in flag -inkey imhere -out flag.txt` 用包内私钥直接解出明文。

## 原理

- ZIP 伪加密：ZIP 本地文件头（偏移 6–7）和中央目录（偏移 8–9）的 general purpose bit flag 的 bit0 表示“加密”。部分题目只把该 bit 置 1 而不真正加密数据，于是解压器提示密码；清掉标志位即可正常解压。ZipCenOp 的 `r` 参数就是自动查找并修复这类伪加密位。
- 伪加密包里直接放了 RSA 私钥 PEM（PKCS#1，`-----BEGIN RSA PRIVATE KEY-----`）和被 RSA 加密的明文文件：密文恰为 128 字节 = 1024 位，与私钥模长一致，说明是对整块数据做 RSA 直接加密（PKCS#1 v1.5 填充）。
- 持有私钥即可解密：`openssl rsautl -decrypt` 默认按 PKCS#1 v1.5 去填充后还原明文；因加密只做一次模幂，密文长度等于模长（1024 位 = 128 字节）。

## 触发条件

- zip 打开/解压提示输入密码；
- general purpose bit flag 的 bit0 置位但数据未加密（7z 或 Linux 归档工具能直接打开，或 ZipCenOp / 手工改动即可解压）；
- 解压得到的文件包含 PEM 私钥与一个长度等于模长（如 128 字节）的密文文件。

## 利用步骤

1. `java -jar ZipCenOp.jar r rsa.zip`（原文命令，输出 `success 3 flag(s) found`）；或 `7z x` 直接解压；或十六进制把伪加密标志位清 0（“加密位置的奇数位改为偶数”）。
2. 解压出两个文件：私钥 PEM（`imhere`）与密文（`flag`，128 字节）。
3. 文本编辑器确认私钥文件以 `-----BEGIN RSA PRIVATE KEY-----` 开头。
4. `openssl rsautl -decrypt -in flag -inkey imhere -out flag.txt`。
5. `cat flag.txt` 得明文（示例为 `key{...}` 形式）。

## PoC

```bash
# 1) 修复伪加密并解压（任选其一）
java -jar ZipCenOp.jar r rsa.zip        # 原文方式
7z x rsa.zip                            # 或用 7z 直接打开伪加密包
# 或手工清 bit0：本地头偏移 6-7 / 中央目录偏移 8-9 的 2 字节标志清除最低位

# 2) 用包内私钥解密
openssl rsautl -decrypt -in flag -inkey imhere -out flag.txt
# OpenSSL 3 中 rsautl 已废弃，可换：openssl pkeyutl -decrypt -inkey imhere -in flag -out flag.txt
cat flag.txt
```

## 变体与关联

- 伪加密字节级修复（本地头损坏、标志字节 `09 00` 等）见 [[ctf-misc-zip-local-header-repair-pseudo-encryption]]、[[ctf-misc-image-appended-zip-pseudo-encryption-nested-pcz]]。
- 若 ZIP 是真加密（ZipCrypto/AES）需 bkcrack 明文攻击或爆破，不能靠清标志位。
- 若包内只有公钥而没有私钥，则转为 RSA 模数分解等攻击（见 [[ctf-crypto-rsa-pem-small-modulus-yafu-rsatool-openssl-railfence]]）。
- 边界：密文长度不等于模长（非 128 字节）说明可能是分块加密、OAEP 或 RSA+AES 混合方案，需相应调整填充参数或先解出 AES 密钥。

## 检测与防御

- 检测：zip 要密码但归档工具能直接打开 → 伪加密；私钥 PEM 不应出现在任何压缩包或客户端可下载资源中。
- 防御：不要用伪加密“假装保护”文件；敏感数据用真实加密（AES-256 + 强口令），私钥只在服务端/HSM，绝不与密文同包分发。
