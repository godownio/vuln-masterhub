---
id: ctf-reverse-native-double-ksa-rc4-chacha20-custom-base64
title: 恶意天气 App 三层解密：两次 KSA 魔改 RC4 + ChaCha20 + 自定义 Base64 字母表（native+Java）
type: scenario
domain: ctf
path: ctf/reverse
technique: double-ksa-rc4-chacha20-custom-base64
tags:
- ctf
- reverse
- apk
- android
- native
- rc4
- chacha20
- custom-base64
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1016
  verified_at: '2026-12-10T01:11:53+08:00'
  notes: 已对照原文与图11/12/13核对：nativeEncrypt 两次 KSA 且 j 额外加 S[j]，Java 层 ChaCha20 常量/counter=0/12字节 nonce、自定义 Base64 前6字节作 RC4 key 均与原代码一致；标题双击 KSA 笔误已改为两次 KSA。未运行解密脚本。
url: /docs/ctf/reverse/ctf-reverse-native-double-ksa-rc4-chacha20-custom-base64/
draft: false
kb_aliases:
- taskdecode
- SsService
- nativeEncrypt
- 两次 KSA
- 自定义 base64 字母表
- As_if_the_vernal_breeze
---

## 一句话结论

恶意天气 App 的 `SsService` 对外发送的数据经过 native 与 Java 两层加密：native `nativeEncrypt` 是魔改 RC4（KSA 连续执行两次，且每轮 `j` 额外加上 `S[j]`），Java 层是与 ChaCha20 同构的 ARX 实现（key 为短语 MD5 的 32 个 hex ASCII 字符、12 字节固定 nonce），外层 RC4 的密钥又来自"自定义 Base64 字母表"编码的 nonce 字符串前 6 位；按 `RC4 → ChaCha20` 顺序逆解即可把抓到的 `enc` 数组还原成 PNG。

## 原理

- **native 魔改 RC4**：IDA 中 256 字节 S 盒、两段 256 次循环、swap 与 `S[(S[i]+S[j])&0xFF]` 的 PRGA 是 RC4 特征；本题初始化连续做两次 KSA，且 `j = (j + S[i] + S[j] + key[i % keylen]) % 256`（比标准 RC4 多加了 `S[j]`）。把这两处非标点照抄进脚本，其余沿用标准 RC4 即可生成同样的密钥流。
- **Java 层 ChaCha20 结构**：`n(key, nonce, data)` 以四个常量 `1634760805/857760878/2036477234/1797285236`（"expand 32-byte k"）初始化状态，标准 20 轮 quarter-round（旋转 16/12/8/7），12 字节 nonce 写入状态 13-15，counter=0；key 直接是 `MD5("The king of heaven covers the earth tiger")` 的 32 个十六进制 ASCII 字符，nonce 为固定串 `5paaser2oe41`，输出按 4 字节小端与数据异或。
- **自定义 Base64 派生的 RC4 key**：Java 层先把 `As_if_the_vernal_breeze_had_come_back_overnight` 用自定义字母表 `AB2DEF6HIJKLmNOPQRsTUVwXYZabcdefg9ijklMnopqrStuvWxyz01C345G78h+/` 做 Base64，取结果前 6 个字符作为 RC4 key；字母表被替换后，常规 base64 解码会得到错误结果，必须复刻同一编码表。
- **分层顺序**：解密脚本先 `rc4.encrypt(enc)`（RC4 自逆），再把结果交给 ChaCha20 解密，说明加密端是先 ChaCha20 后 RC4；抓包得到的 `enc`（形如 `[12, 34, ...]` 的整数字节数组）按此逆序处理即可。

## 触发条件

- APK 含 native 库且对外发送加密数据，Java 层只是包装；能抓到/导出密文字节数组（本题为 assets/工作目录中的 `enc` 文件）。
- 加密算法由公开可复刻的常量与字符串决定（短语 MD5、固定 nonce、自定义字母表），无需服务端密钥。
- 可反编译 native（IDA/Ghidra）与 Java（jadx）以复刻实现。

## 利用步骤

1. jadx 定位恶意 service（`com.example.weather.util.SsService`）与发送函数，确认 `encrypt` 由 native 实现。
2. IDA 分析 native：识别 256 字节 S 盒、两次 KSA 与 `j += S[i] + S[j] + key[i]` 的魔改，写出等价 RC4。
3. jadx 分析 Java 层：还原 ChaCha20 的 key/nonce 来源（MD5 短语、固定 nonce）与自定义 Base64 字母表。
4. 复刻密钥派生：`rc4key = customBase64(nonceStr)[:6]`，`chachaKey = md5hex(phrase)`，`chachaNonce = "5paaser2oe41"`。
5. 先 RC4 解密 `enc`，再 ChaCha20 解密，输出 PNG，从图片/后续数据中取 flag。

## PoC

```java
// 关键参数（完整代码可按原文/反编译复制）
String phrase = "The king of heaven covers the earth tiger";
byte[] chachaKey = md5Hex(phrase).getBytes();          // 32 个 hex ASCII 字符
byte[] chachaNonce = "5paaser2oe41".getBytes();        // 12 字节
String b64 = customBase64("As_if_the_vernal_breeze_had_come_back_overnight");
byte[] rc4Key = b64.substring(0, 6).getBytes();

byte[] tmp = modifiedRc4(rc4Key, enc);                 // double-KSA RC4
byte[] dec = chacha20(chachaKey, chachaNonce, tmp);    // 20 轮 ARX，counter=0
Files.write(Paths.get("dec"), dec);                    // PNG
```

## 变体与关联

- 识别魔改 RC4 的要点在于 KSA/PRGA 的循环结构而非常量：S 盒初始化、j 的更新公式、double-KSA 都可能被改；见 [[ctf-reverse-apk-native-custom-rc4-sbox-rle-credential]]（S 盒旋转表）。
- ChaCha20 变体：counter 起点、key 为 ASCII hex、nonce 长度变化；见 [[ctf-reverse-apk-chacha20-counter-one-native]]。
- 关联卡片：[[ctf-reverse-android-embedded-python-sitecustomize-aes-rc4]]（多层自定义加密）、[[ctf-reverse-custom-aes-sbox-shiftrows-c2-traffic-decrypt]]。

## 检测与防御

- 分析方：先按"常量/结构特征"识别算法（S 盒与 swap → RC4；`expand 32-byte k` 与 quarter-round → ChaCha20），再把非标点逐项对照，避免被"魔改"标签误导。
- 恶意软件检测：流量中出现固定 nonce/短语 MD5 派生的密钥、native + Java 双层流密码，可作为家族/样本指纹；对应服务类与 assets 中加密载荷可做静态查杀。
