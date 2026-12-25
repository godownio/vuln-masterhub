---
id: mobile-android-szfreego-login-rsa-md5-aes-ecb-header-aes-key
title: 苏e行（com.bwton.szfreego）登录协议逆向：signature=RSA-ECB(MD5(body))、random=RSA-ECB(headerAesKey)、password=AES-ECB/PKCS5(headerAesKey)
type: scenario
domain: mobile
path: mobile/android
technique: szfreego-login-rsa-md5-aes-ecb-header-key
tags:
- mobile
- android
- reverse
- protocol
- rsa
- aes
- md5
- sign
- header
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1060
  verified_at: '2026-12-11T03:10:48+08:00'
  notes: 已对照原文与全部20张图片核对；signature=RSA/ECB/PKCS1(MD5(body))、random=RSA(headerAesKey)、password=AES/ECB/PKCS5随8位key、genAesKey 36字符表取8位、公钥X509 1024位均与源码截图一致；修正MD5大小写表述并注明原文未做端到端重放
url: /docs/mobile/android/mobile-android-szfreego-login-rsa-md5-aes-ecb-header-aes-key/
draft: false
kb_aliases:
- 苏e行签名分析
- com.bwton.szfreego
- MSXLocalSignatureStrategy
- headerAesKey
- loginByPassword 协议
- RSA/ECB/PKCS1Padding sign
---

## 一句话结论

苏e行（包名 `com.bwton.szfreego`，网易易盾加固）登录接口 `POST /api/v3/app/user/loginByPassword` 的 `signature`、`random`、`password` 三个字段：`signature = Base64_NO_WRAP(RSA/ECB/PKCS1(fixed_pubkey, MD5(请求体 JSON 原串)))`，`random = Base64_NO_WRAP(RSA/ECB/PKCS1(fixed_pubkey, headerAesKey))`，`password = HEX(AES/ECB/PKCS5(zero_pad16(headerAesKey), 明文密码))`，其中 `headerAesKey` 是每次请求从 `"0123456789abcdefghijklmnopqrstuvwxyz"` 随机取的 8 个字符，由客户端放在请求头并在签名时复用。

## 原理

- **字段生产链**（`com.bwton.metro.network.strategy.impl.MSXLocalSignatureStrategy.generateSignature(headers, str, str2)`）：
  - `str` 是请求体序列化后的 JSON 字符串（含 `form_token`、`password`、`deviceInfoStr` 等）；
  - `str2` = 请求头 `headerAesKey` 的值（`DefaultRequestInterceptor.intercept` 里 `str2 = request.headers().get(HEADER_AES_KEY)`）；
  - `hashMap.put("signature", HttpReqParamUtil.signReqJsonBody(str, publicKey))`；
  - `hashMap.put("random", Rsa.encryptByPublicKey(str2, publicKey))`。
- **signature**：`signReqJsonBody` 先 `Hash.getMD5(str)`（32 位 hex 字符串），再 `Rsa.encryptByPublicKey`；后者 `Cipher.getInstance("RSA/ECB/PKCS1Padding")`，`Base64.encode(..., 2)` 即 NO_WRAP（无换行）。公钥 `getPublicKey()` 每次返回同一固定 X509 公钥（1024 位）。
- **headerAesKey**：`HttpReqParamUtil.genAesKey(8)` 从 36 字符表 `"0123456789abcdefghijklmnopqrstuvwxyz"` 用 `Math.random()` 随机取 8 个字符；`MsxUserApi.loginByPassword` 生成后同时用于 `Aes.encryptByECBPKCS5(str2, genAesKey)`（加密明文密码）和 `getHeaderMap(genAesKey)`（放入 `headerAesKey` 请求头），因此头里能看到当天请求的 key。
- **password**：`Aes.encryptByECBPKCS5` 把 8 字符 key 拷贝进 16 字节数组（不足补 0），`Cipher.getInstance("AES/ECB/PKCS5Padding")` 加密 UTF-8 明文，结果 `HexUtil.toHex` 输出 32 位大写 hex。
- **为什么可复现**：公钥固定、随机 key 随请求头一起发送、所有变换都是无状态标准算法；拿到一份请求抓包即可离线算出 signature/random 与 password，用于自动化登录或改包重放。缺 `form_token` 等动态字段时需先从接口获取。

## 触发条件

- 目标为该 App（com.bwton.szfreego）对应接口，且服务端未做设备指纹/风控级校验。
- 能抓到一次登录请求或已取得固定 RSA 公钥（客户端内置，hook `getPublicKey` 可直接读出）。
- 请求体 JSON 的序列化顺序/格式必须与客户端一致（signature 对原串取 MD5）。

## 利用步骤

1. 抓包确认 `POST /api/v3/app/user/loginByPassword`，记录请求体 JSON 原串与 `headerAesKey` 请求头（或自行生成 8 位随机 key 并放入请求头）。
2. 从 App 中取固定公钥：hook `getPublicKey` 或从 `HttpConfig` 常量读取。
3. 计算 `signature = base64(RSA_ECB_PKCS1(md5(json_body)))`，`random = base64(RSA_ECB_PKCS1(headerAesKey))`（Base64 均无换行）。
4. 计算 `password = hex(AES_ECB_PKCS5(zero_pad16(key), plaintext))`。
5. 带上 `signature`、`random`、`headerAesKey` 头与加密后的 body 发包重放（原文只完成算法逆向，未展示端到端重放结果）。

## PoC

```python
import base64, hashlib
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5, AES
from Crypto.Util.Padding import pad

pub = RSA.import_key(public_key_pem)
header_aes_key = "enz33p81"          # 本次请求自选 8 位 key，放入 headerAesKey 头
key16 = header_aes_key.encode().ljust(16, b"\0")

# 1) 先加密密码，拼出与客户端一致的请求体 JSON 原串
ct = AES.new(key16, AES.MODE_ECB).encrypt(pad(plain_password.encode(), 16))
password_hex = ct.hex().upper()
body_str = '{"deviceInfoStr":"...","password":"%s",...}' % password_hex

# 2) signature = RSA(MD5(body 原串))，random = RSA(headerAesKey)，Base64 无换行
sig = base64.b64encode(PKCS1_v1_5.new(pub).encrypt(hashlib.md5(body_str.encode()).hexdigest().encode()))
rand = base64.b64encode(PKCS1_v1_5.new(pub).encrypt(header_aes_key.encode()))
```

注：`body_str` 的键序/空格必须与客户端序列化结果完全一致，否则服务端重算 MD5 不匹配。

## 变体与关联

- 变体：signature 的输入是“请求体原串”，若抓包工具重新序列化 JSON 会改变键序/空格导致 MD5 不一致，必须用原始字节。
- 变体：`random` 与 `password` 共用同一个 headerAesKey；服务端若只校验 signature 与 header 一致性，可固定任意 8 位 key 重放。
- 关联：[[mobile-android-collection-put-stack-trace-field-locate]]（本例用 HashMap.put 调用栈定位到 generateSignature/loginByPassword 的方法）、[[mobile-android-packer-apkid-frida-dexdump-jadx]]（加固脱壳基础）、[[mobile-android-sign-treemap-salts-both-ends-md5-uppercase]]（另一类固定盐 MD5 签名）。
- 差异：本卡是具体 App 的完整协议（RSA 加密 MD5、AES-ECB 密码、随机 8 位 header key），不是通用签名套路。

## 检测与防御

- 服务端应对登录做设备指纹、频率限制与二次验证，不能仅依赖客户端可复算的签名。
- 随机 key 应由服务端下发且与账号/会话绑定，避免客户端自生成后自校验。
- 检测：同一账号/设备短时间内大量登录、请求头 headerAesKey 重复或不符合随机分布、签名与 body 不匹配。
