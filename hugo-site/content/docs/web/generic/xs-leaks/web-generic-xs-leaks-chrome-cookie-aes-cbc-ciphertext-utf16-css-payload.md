---
id: web-generic-xs-leaks-chrome-cookie-aes-cbc-ciphertext-utf16-css-payload
title: Chrome(Linux) Cookie 库泄露的 cookiemonster 构造：已知 peanuts/saltysalt 密钥与固定 0x20 IV，选明文搜索 AES-CBC 密文块使存储密文按 UTF-16 解析为合法 CSS，读 Cookie 库并解密他人 cookie
type: scenario
domain: web
path: web/generic/xs-leaks
technique: chrome-cookie-aes-cbc-ciphertext-utf16-css-payload-search
tags:
- web
- xs-leaks
- chrome
- cookie
- aes-cbc
- chosen-plaintext
- css-injection
- utf-16
- chromium-788936
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1426
  verified_at: '2026-12-20T13:34:46+08:00'
  notes: 已对照原文与图01核对：AES-128-CBC、固定 IV 0x20×16、Linux key PBKDF2(peanuts, saltysalt, 1 次)、V10 前缀、payload UTF-16LE {}*{--:( 共16字节、B0/B2 独立搜索（P2 末字节 0x01）、约十亿次 AES、最终 cookie 值与 40 秒落盘、SQLite 表结构均与原文一致；未实测。
url: /docs/web/generic/xs-leaks/web-generic-xs-leaks-chrome-cookie-aes-cbc-ciphertext-utf16-css-payload/
draft: false
kb_aliases:
- cookiemonster
- Chrome Cookie 库 CSS 泄露
- AES-CBC 密文块搜索 CSS payload
- UTF-16 CSS payload 构造
- Chrome Linux cookie 加密 peanuts saltysalt
- 固定 IV 0x20 cookie
- 选明文构造合法密文文本
---

## 一句话结论

Chrome（Linux）把 cookie 值用 AES-128-CBC 加密、以 `V10` 前缀存进 SQLite（key 由硬编码口令 "peanuts" 与固定 salt "saltysalt" 单次 PBKDF2 派生，IV 固定 0x20×16），而该 SQLite 文件可被本地恶意 HTML 当作 CSS 解析（见关联卡）。攻击者用可控的 cookie 明文“选明文强制密文块”为 `[B0][payload][B2]`（中段 `payload` = UTF-16LE 的 `{}*{--:(`），只需分别搜索 B0、B2 使对应解密出的 cookie 明文字节都是合法字符（末块以 0x01 填充收尾）——约 10 亿次 AES 运算（Skylake i5 上一两分钟）即可得到一个合法 cookie 值；写入数据库后其密文按 UTF-16 被 CSS 解析为自定义属性，经 getComputedStyle 泄露 cookie 库内容，再用已知 key 解密其他网站的 cookie。

## 原理

- **Chrome Linux cookie 加密格式**：cookie 值经 AES-128-CBC 加密（原文：“cookie 是被 128-aes 加密的，加密模式采用 CBC，aes 的 IV 固定为 0x20202020202020202020202020202020。在 Linux 中，key 是被硬编码的（"peanuts"）并且，对于 key 的推导，它使用单次迭代的 PBKDF2 加密方式，并且 salt 也是固定的（"saltysalt"）”）；OSX 的 key 保存在 Keychain 中，本文只利用 Linux。数据库中 `encrypted_value` 以 `V10` 前缀开头。
- **难点**：cookie 值必须是合法字符（可打印 ASCII、分号、等号、引号），且 cookie 不支持 NULL 字节——不能像 localStorage 那样直接把 payload 编码成 UTF-16；而数据库里存的是看似随机的密文，按 UTF-16 解析几乎必然是无效 CSS。
- **选明文强制密文块**：CBC 加密 `C_i = E_K(P_i ⊕ C_{i-1})`，攻击者可选明文，只要令 `P_i = D_K(C_i) ⊕ C_{i-1}`，就能让密文块等于任意目标值 `C_i`。目标密文布局为 `[B0][payload][B2]`：
  - `payload` = 16 字节 = UTF-16LE 的 `{}*{--:(`（8 字符 × 2 字节；原文注：8 字节 payload 经 UTF-16 编码为 16 字节，即 8 + 8 个 NULL 字节），CSS 解析器读到它时形成 `{}` 与 `*{--:(` 自定义属性声明；
  - 对应明文共 47 字节 + 1 字节 0x01 的 PKCS#7 填充（最简有效填充）。
- **搜索约束（原文）**：
  - `P0 = D_K(B0) ⊕ IV` 的字节必须是有效字符（每字节有 2 位限制、熵小于 32 字节）；
  - `P1 = D_K(payload) ⊕ B0` 也必须是有效文本——`D_K(payload)` 固定，可据此限制 B0 的搜索空间（即 P1 = B0 ^ AES(key,payload) 为有效文本）；
  - `P2 = D_K(B2) ⊕ payload` 的字节必须是有效字符，且结尾为 byte 0x01；
  - B0 与 B2 相互独立，可分别搜索；原文称至少十亿次 AES 计算（Skylake i5 上一两分钟）即得到有效 cookie 值。
- **得到的 cookie（原文）**：
  `document.cookie="whatever=i+GW*e@afGR]sYo{Wa>7[[[[[[[[[[[[xBLGWAJ|VCX<T*P;"`
  设置该 cookie 后加载本地恶意 HTML 约 40 秒（等待落盘），即可可靠地泄露一部分 cookie 数据库；把泄露内容按 UTF-16 解码，解析出 `V10` 前缀的加密值，并用 Web Crypto API 解密它们（Linux key 已知）。
- **为什么能泄露已存在的旧 cookie**：SQLite 开辟新空间后从底部向上填充数据（至少在某种程度上），新 cookie 的物理位置比旧 cookie 更靠前；而 CSS 解析从上往下——新写入的 payload 先被解析，随后的旧 cookie 密文被卷进同一自定义属性/后续文本一起带出。cookie 表结构（原文给出）：`creation_utc INTEGER, host_key TEXT, name TEXT, value TEXT, path TEXT, expires_utc INTEGER, secure INTEGER, httponly INTEGER, last_access_utc INTEGER, has_expires INTEGER, persistent INTEGER, priority INTEGER, encrypted_value BLOB, firstpartyonly INTEGER`。
- **局限**：特殊字符仍会截断 CSS 解析，多数情况下不能泄露整个 cookie；cookie 值不支持 NULL 字节无法直接 UTF-16 编码。可设置多个不同 cookie 值（`--a`、`--b`、`--c`）提高成功率。

## 触发条件

- Chrome 运行在 Linux（key 固定可推）；原文在 Linux 和 OSX 机器上测试，但只利用 Linux 的固定 key；
- 受害者打开了把 Cookies SQLite 当 CSS 加载的本地恶意 HTML（见关联卡）；
- 攻击者能在受害者浏览器中设置 cookie（任意页面即可，经 `document.cookie`）；
- Chrome 版本存在该行为（原文 Chrome stable 62 / Canary 64）。

## 利用步骤

1. 计算密钥：PBKDF2（口令 "peanuts"，salt "saltysalt"，单次迭代）取 16 字节；IV = 0x20×16。
2. 确定目标密文布局 `[B0][payload][B2]`，`payload` = UTF-16LE("{}*{--:(")，并规划明文 47 字节 + 0x01 填充。
3. 搜索 B0：使 `D_K(B0)⊕IV`（P0）与 `D_K(payload)⊕B0`（P1）均为合法 cookie 字符。
4. 搜索 B2：使 `D_K(B2)⊕payload`（P2）为合法字符且末字节 = 0x01。
5. 用 `P_i = D_K(C_i) ⊕ C_{i-1}` 反推明文（即 cookie 值），得到形如 `i+GW*e@afGR]sYo{Wa>7[[[…xBLGWAJ|VCX<T*P;` 的串。
6. `document.cookie = "whatever=…"` 写入该 cookie，等待 Chrome 落盘到 Cookies SQLite（约 40 秒）。
7. 打开本地恶意 HTML（把 Cookies 库加载为 stylesheet），`getComputedStyle(...).getPropertyValue('--')` 读出 `--` 自定义属性 → 按 UTF-16 解码 → 得到 `V10` 前缀的加密 cookie 值。
8. 用 Web Crypto API + 已知 key/IV（AES-128-CBC，去 PKCS#7 填充）解密这些 cookie，得到其他网站的明文 cookie。
9. 可设多个不同 payload 的 cookie（`--a`/`--b`/`--c`）重试提高成功率。

## PoC

```js
// 原文给出的最终合法 cookie 值（设置后约 40 秒加载本地 HTML）
document.cookie = "whatever=i+GW*e@afGR]sYo{Wa>7[[[[[[[[[[[[xBLGWAJ|VCX<T*P;";

// 关键参数
key = PBKDF2(password="peanuts", salt="saltysalt", iterations=1, dkLen=16);  // AES-128-CBC
IV  = 0x20202020202020202020202020202020;
payload16 = UTF-16LE("{}*{--:(");   // 16 字节，要求作为密文中间块出现

// 搜索（伪代码，B0 与 B2 独立）：
// 找 B0: validCookieChars(D(B0) ^ IV) && validCookieChars(D(payload16) ^ B0)
// 找 B2: validCookieChars(D(B2) ^ payload16) && (D(B2) ^ payload16)[15] == 0x01
// 明文（cookie 值）: P_i = D(C_i) ^ C_{i-1}，密文布局 C = B0 || payload16 || B2
```

## 变体与关联

- [[web-generic-xs-leaks-chrome-file-url-stylesheet-css-parse-local-file-leak]]：本体手法——file:// 资源被 Chrome 当 CSS 解析、CSS 注入自定义属性经 getComputedStyle 读取本地文件。
- [[defense-forensics-chromium-artifact-offline-decrypt]]：Chromium 数据离线解密（v10/v11/v20 前缀分派与 AES-CBC 还原）的背景卡。
- 原文称该漏洞是 Chromium issue 419383 的变体（issue 788936）。

## 检测与防御

- 原文建议：Linux 上每个系统使用独一无二的 key；在配置文件名前加随机字符串（Firefox 有类似方式）；Firefox 的 CSS 字符串解析遇 NULL 字节即停止，可减少泄露。
- 通用防御：升级 Chrome；限制不可信本地 HTML 对配置目录的 file:// stylesheet 加载；保护浏览器配置目录权限；避免 cookie 加密使用全网固定 key。
