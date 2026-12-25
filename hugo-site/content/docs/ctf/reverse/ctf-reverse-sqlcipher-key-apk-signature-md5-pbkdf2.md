---
id: ctf-reverse-sqlcipher-key-apk-signature-md5-pbkdf2
title: SQLCipher 数据库密钥 = APK 签名证书 MD5：解库并按 PBKDF2WithHmacSHA256 重算用户口令
type: scenario
domain: ctf
path: ctf/reverse
technique: sqlcipher-key-apk-signature-md5-pbkdf2
tags:
- ctf
- reverse
- apk
- android
- sqlcipher
- sqlite
- pbkdf2
- signature
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1016
  verified_at: '2026-12-10T01:11:51+08:00'
  notes: 已对照原文与图07/08/09/10核对：getWritableDatabase 以 SignatureUtils.getSignatureMD5 为口令、CryptoUtil 为 PBKDF2WithHmacSHA256/10000/256；原图签名 MD5 指纹为 D0:3F:6C:A5...，卡内 DF 系误读已修正（含 PRAGMA key）。未实际开库验证。
url: /docs/ctf/reverse/ctf-reverse-sqlcipher-key-apk-signature-md5-pbkdf2/
draft: false
kb_aliases:
- taskDB
- SecureDatabaseHelper
- getSignatureMD5
- android-database-sqlcipher
- PBKDF2WithHmacSHA256 改密
---

## 一句话结论

APK 用 `android-database-sqlcipher` 加密 SQLite 库，`SecureDatabaseHelper.getWritableDatabase()` 直接把 `SignatureUtils.getSignatureMD5(context)`（APK 签名证书 DER 的 MD5 十六进制串）作为 SQLCipher 口令；由于签名证书随 APK 公开，任何人可算出该 key 打开数据库，再按 `PBKDF2WithHmacSHA256(password, salt, 10000, 256)` 复刻 `CryptoUtil.hashPassword` 就能把某用户密码改写为指定值（本题为手机号）。

## 原理

- **SQLCipher 口令入口**：`SQLiteDatabase.loadLibs(context)` + `getWritableDatabase(key)` 是 `net.sqlcipher` 的典型用法；传入的字符串是数据库口令（SQLCipher 内部再用 PBKDF2 派生实际密钥）。拿到真口令即可用 sqlcipher CLI `PRAGMA key='...'` 打开库。
- **密钥来自公开信息**：`SignatureUtils.getSignatureMD5` 通过 `PackageManager.getPackageInfo(pkg, 64).signatures[0]` 取签名证书，`MessageDigest.getInstance("MD5").digest(cert.getEncoded())` 后转 hex。签名证书是 APK 的公开元数据（apksigner/jadx 的 “APK signature” 视图直接给出 MD5 指纹，本题为 `D0:3F:6C:A5:6F:3C:71:A6:B3:50:DA:15:54:EB:9F:74`），因此数据库密钥等价于公开，离线即可解密随 APK 分发的 db 文件。
- **用户口令的存储格式**：`CryptoUtil.hashPassword` 使用 `PBEKeySpec(password, salt, 10000, 256)` + `SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")`，结果 Base64；salt 为 32 字节 `SecureRandom`，以 Base64 存在数据库对应用户行（本题 salt 为 `mzwLy9abXKAeWj8RNC3CRMCEzCHYzbGF+rLv1piGmQ0=`）。知道算法、迭代数、salt 后，改密只需重算哈希并写回。
- **可逆性**：数据库加密与 PBKDF2 都是确定性派生；签名证书可提取、salt 在库内可见，因此整条链不需要设备或运行时 hook。

## 触发条件

- 目标 APK 将加密数据库随包分发，或用同一签名密钥签发的 APK 可在本地取得签名证书。
- SQLCipher 的 key 由客户端可计算的公开信息派生（签名、包名、固定串等），未使用服务端秘密或 Android Keystore。
- 拿到数据库文件（assets/下载/备份）与 APK 本身。

## 利用步骤

1. 从 APK 提取签名证书并计算 MD5 十六进制（jadx 的 APK signature 视图或 `apksigner verify --print-certs` + `openssl dgst -md5`）。
2. 用 sqlcipher CLI 打开数据库：`PRAGMA key='<md5hex>';`，导出或直接查询用户表。
3. 读取目标用户的 `salt` 与现有 `password` 哈希，确认算法参数（PBKDF2WithHmacSHA256、10000 次、256 位）。
4. 按相同参数对新口令（本题为手机号）重算 PBKDF2-HMAC-SHA256，Base64 后更新数据库中的 password 字段。
5. 用新口令登录验证。

## PoC

```java
byte[] salt = Base64.getDecoder().decode("mzwLy9abXKAeWj8RNC3CRMCEzCHYzbGF+rLv1piGmQ0=");
PBEKeySpec spec = new PBEKeySpec("17581138909".toCharArray(), salt, 10000, 256);
byte[] hash = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        .generateSecret(spec).getEncoded();
System.out.println(Base64.getEncoder().encodeToString(hash));
// x/Mx9u97kkcQ5m/o2gQwoOXjbaRrMayS0iXlFaqzZCw=
```

```bash
sqlcipher secret.db
sqlite> PRAGMA key='d03f6ca56f3c71a6b350da1554eb9f74';
sqlite> SELECT * FROM user_msg;
```

## 变体与关联

- 密钥派生变体：签名 SHA1/XOR（[[ctf-reverse-apk-signature-sha1-xor-key-hidden-flag]]、[[mobile-android-apk-signature-sha1-xor-key-decrypt]]）、把 key 藏在数据行/字符串里（[[ctf-reverse-android-sqlcipher-key-recovery-export]]）。
- 同类"公开信息当密钥"的更多场景：包名、版本号、固定盐参与 MD5；审计时应优先检查 `getPackageInfo(...signatures)`、`MessageDigest`、`SQLiteDatabase.openOrCreateDatabase` 组合。
- 关联卡片：[[ctf-reverse-android-sqlcipher-key-recovery-export]]（SQLCipher 密钥恢复导出）、[[mobile-android-apk-signature-sha1-xor-key-decrypt]]。

## 检测与防御

- 防护方：不要用签名证书、包名等公开信息派生数据库密钥；使用服务端下发/设备 Keystore 保护的随机密钥，并对改密接口做服务端鉴权与审计。
- 分析方：确认 SQLCipher 版本与 key 传入方式（字符串口令 vs `x'hex'` 原始 key），口令错误时 SQLCipher 打开表会报 “file is not a database”。
