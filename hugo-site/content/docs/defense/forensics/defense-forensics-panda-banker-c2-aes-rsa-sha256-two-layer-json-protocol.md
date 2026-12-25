---
id: defense-forensics-panda-banker-c2-aes-rsa-sha256-two-layer-json-protocol
title: Panda Banker C2 通信协议解析：RSA 封装 32 字节 AES 会话密钥 + 16 字节 IV + AES-256-CBC(JSON)，外层 SHA256(URL+数据)、响应二层 JSON 用 RSA 公钥验签，内嵌配置按 0x000 校验/0x020 密钥偏移/0x140 IV/0x150 密文解密
type: scenario
domain: defense
path: defense/forensics
technique: panda-banker-c2-aes-rsa-sha256-two-layer-json-protocol
tags:
- windows
- malware-analysis
- forensics
- network-traffic
- c2-protocol
- aes-256-cbc
- rsa
- sha256
- json
- panda-banker
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1420
  verified_at: '2026-12-20T11:27:33+08:00'
  notes: 已对照原文与全部20张图核对：内嵌配置 0x000/0x020/0x140/0x150 布局、上行包体结构、两层响应 JSON 与配置字段均一致；未用样本验证解密
url: /docs/defense/forensics/defense-forensics-panda-banker-c2-aes-rsa-sha256-two-layer-json-protocol/
draft: false
kb_aliases:
- Panda Banker C2 协议
- Panda Banker 流量解密
- RSA 封装 AES 会话密钥
- AES-256-CBC JSON C2
- 内嵌配置解密 0x150
- BotInfo File 两阶段响应
- Zeus 系 C2 加密
---

## 一句话结论

Panda Banker 的 C2 请求/响应不是明文：上行是 base64 包体，结构为 `SHA256(URL + 后续字节) | RSA 加密的 32 字节 AES 密钥 | 16 字节 IV | AES-256-CBC(JSON 明文)`；下行 base64 解出 `SHA256 | 16 字节 IV | AES 密文`，用同一 AES 会话密钥解密后得到 JSON，其中 `File.data` 再做一层 AES，二层明文是 `{"data": base64 二进制, "sign": base64 签名}`，要用样本内嵌的 RSA 公钥验签后才落地（配置 JSON、webinject 数据或 PE32 DLL）。样本本身的配置段同样分层：`0x000` 是对 `0x20` 起数据的 SHA256，`0x020` 处存「相对 0x20 的 32 字节 AES 密钥偏移」，`0x140` 为 16 字节 IV，`0x150` 起是 AES 密文；解密后得到 RC4 加密的 C2 URL 列表与 X.509 `SubjectPublicKeyInfo` 格式的 RSA 公钥。

## 原理

### 1. 样本内嵌配置（静态解密）
- 布局（原文图 06）：
  - `0x000`：对 `0x20` 之后数据计算的 SHA256；
  - `0x020`：一个值，表示 32 字节 AES 密钥相对 `0x20` 的偏移；
  - `0x140`：16 字节 AES IV；
  - `0x150`：AES 加密的数据体。
- 解密数据体后可见：RC4 加密的 C2 URL 列表（原文称需结合嵌入的 RSA 公钥做 RC4 解密），以及 RSA 公钥（X.509 SubjectPublicKeyInfo DER）。
- 校验：可先验证 `0x000` 的 SHA256 是否与 `0x20` 起的数据一致，以确认布局正确。

### 2. C2 上行请求（POST）
- 明文为 JSON，例如：
  `{"BotInfo":{"systime":1525924621,"process":"svchost.exe","user":"...","id":"...","botnet":"not set","version":"2.6.10"},"File":{"name":"2itopfetoebenfeakoqas[.]dat"}}`
- 二进制包体（原文图 11）：
  1. `SHA256(URL + 后面全部数据)` 作为校验（把请求 URL 也纳入哈希）；
  2. RSA 加密的 32 字节 AES 会话密钥（用样本内嵌 RSA 公钥加密，只有 C2 私钥可解）；
  3. 16 字节 IV；
  4. AES-256-CBC 加密的 JSON 明文。
- 最终整体 base64 作为请求体。

### 3. C2 下行响应（两阶段）
1. base64 解码 → `SHA256(16) | 16 字节 IV | AES 密文`；
2. 用上行同一 AES 会话密钥解密 → JSON：`{"File":{"data":"<base64 + AES 的二进制>","id":"...","name":"..."}}`；
3. 对 `data` 再 base64 解码并 AES 解密 → 第二层 JSON：`{"data":"<base64 二进制>","sign":"<base64 签名>"}`；
4. 用样本内嵌 RSA 公钥验证 `sign`（对 `data`），校验通过后 base64 解码 `data`，得到：配置 JSON（见下）、webinject 数据或 PE32（DLL 插件）。

### 4. 配置 JSON 典型字段（图 15）
`botnet`（如 `05-07-2018`）、`check_config`、`send_report`、`check_update` 等行为开关数值，以及一组 `url_*` 地址（`url_config`、`url_webinjects`、`url_plugin_update`、`url_plugin_webinject32/64`、`url_plugin_vnc32/64`、`url_plugin_vnc_backserver`、`url_plugin_backsocks`/`backserver`、`url_plugin_grabber`、`url_plugin_keylogger`，均指向同一 C2 域名），以及 `remove_csp`、`inject_vnc`、`grabber_pause`、`grab_softlist`、`grab_pass`、`grab_form`、`grab_cert`、`grab_cookie`、`grab_del_cookie`、`grab_del_cache`、`keylog_process`/`screen_process`（base64，如 `putty.exe`）、`reserved` 等。抓取/下发配置时这些字段决定插件拉取、表单/密码/证书/ Cookie 窃取与 CSP 移除等行为。

## 触发条件

- 取证/流量分析场景：已抓到 Panda Banker 的 C2 请求与响应（或内存/磁盘中的样本），需要解密复盘。
- 需要样本内嵌 RSA 公钥（验证下行签名）与上行中 RSA 加密的 AES 会话密钥（由 C2 私钥解出；纯断网取证时若无会话密钥，只能分析结构而不能解出 AES 明文）。要解密响应，必须拿到同一次会话的 AES 密钥。
- 解内嵌配置需要按其 0x000/0x020/0x140/0x150 布局实现。

## 利用（分析）步骤

1. 取样本：按 `0x000` SHA256 校验 `0x20` 起数据，读 `0x020` 得到密钥偏移（相对 0x20），读 `0x140` 的 16 字节 IV，`0x150` 起为 AES 密文；用对应 AES 密钥解密。
2. 对解密结果按 RC4 解出 C2 URL 列表，取出 RSA 公钥（X.509 SPKI DER）。
3. 抓包取 POST 体，base64 解码 → 先验 `SHA256(URL + 剩余数据)` → 切出 RSA 密文（32 字节 AES 密钥）、16 字节 IV、AES 密文；如获会话密钥，AES-256-CBC 解出 `BotInfo`/`File` JSON。
4. 取响应：base64 → 验 SHA256 → 用同一 AES 密钥与响应 IV 解密 JSON → 取 `File.data` base64+AES 解出第二层 JSON → 用样本 RSA 公钥验 `sign` → 解 `data`；据内容判定是配置 JSON、webinject 还是 PE32 DLL。
5. 记录：`version` 字段（如 `2.6.10`）、`botnet`、`id`、`name` 与 URL 字段，作为主机/流量画像与后续 IOC。

## PoC

无 PoC（原文未给出可直接运行的解密脚本；以下为按原文结构整理的解析伪代码）。

```text
# 上行
raw   = base64_decode(post_body)
assert raw[0:32] == sha256(url + raw[32:])
rsa_key_enc, iv, aes_ct = split_header(raw[32:])
aes_key = RSA_decrypt(c2_private_key, rsa_key_enc)   # 需 C2 私钥或已获会话密钥
plain   = AES_CBC_decrypt(aes_key, iv, aes_ct)      # -> JSON BotInfo/File

# 下行
raw   = base64_decode(resp_body)
h, iv, aes_ct = raw[0:32], raw[32:48], raw[48:]
j1    = AES_CBC_decrypt(aes_key, iv, aes_ct)        # -> {"File":{"data":...}}
j2    = AES_CBC_decrypt(aes_key, iv2?, base64_decode(base64_decode(j1.File.data)))
# j2 = {"data":..., "sign":...}; RSA_verify(pubkey, sign, data) 后解 data
```

## 变体与关联

- 变体：同类 Zeus 系木马（如原始 Zeus、各类衍生）常采用「RSA 包 AES 会话密钥 + AES 加密 JSON」的会话建立方式；配置中 `remove_csp`/`inject_vnc` 等开关决定后续行为。
- 关联：[[code-analysis-reverse-windows-panda-banker-c2-url-mt19937-host-fingerprint-xor]]（同一样本的 C2 URL 生成）、[[pentest-c2-panda-banker-browser-api-hook-webinject-csp-strip-mitb]]（配置中的 `remove_csp` 与 webinject 数据的落地用法）、[[code-analysis-reverse-windows-protego-rat-c2-custom-crypto-protocol]]（另一 RAT 的自定义 C2 加密）、[[defense-forensics-adaptixc2-beacon-http-rc4-session-key-traffic-decrypt]]（另一类 C2 流量解密示例）。
- 边界：AES 会话密钥在请求里被 RSA 加密，不持有 C2 私钥时不持有会话密钥就无法解正文；`0x020` 偏移与第二层 `data` 的内部细节（原文图 14 是 JSON 嵌套）以样本实测为准；`File.name` 为随机串的 `.dat` 文件名。

## 检测与防御

- 检测：出网请求 URL 符合固定域名 + 随机段形态且 POST 体为 base64、体积较小；响应体为 base64 且长度对齐 16 字节块；主机侧出现 `svchost.exe` 被注入、浏览器进程被注入、读取注册表 `DigitalProductId`/`InstallDate`。
- 防御：对可疑 TLS/HTTP 做解密与上述结构匹配（SHA256 头 + 固定偏移切分）；封禁 C2 域名；限制 `svchost.exe` 子进程与浏览器进程的跨进程写/注入；禁用未签名 DLL 加载与易受 MitB 影响的旧浏览器；监控对 `DigitalProductId` 等指纹注册表键的读取。
