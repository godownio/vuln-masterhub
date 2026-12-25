---
id: web-generic-auth-obfuscated-key-param-base64-noise-strip-idor
title: 越权测试中还原参数编码混淆：_key 的 Base64 前导字符与尾部 Jn 噪声剥离后改写业务 ID 并回填
type: scenario
domain: web
path: web/generic/auth
technique: obfuscated-key-param-base64-noise-strip-tamper-idor
tags:
- auth
- idor
- parameter-tampering
- base64
- obfuscation
- pentest
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-09'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1012
  verified_at: '2026-12-09T21:52:10+08:00'
  notes: 已对照原文与全部 9 张截图核对：取后 64 位、剥离前导 0s 两字符与尾部 Jn 噪声、截图中改 27946 为 27947 重编码回填、保存成功响应与换账号验证一致；已修正一句话结论中首部多加一个字符为两个干扰字符；参数名按原文正文写 _key（截图显示 _KEY，仅大小写差异）；未复现 PoC
url: /docs/web/generic/auth/web-generic-auth-obfuscated-key-param-base64-noise-strip-idor/
draft: false
kb_aliases:
- _key 参数解码
- 参数编码混淆越权
- Base64 混淆字符还原
- 混淆参数篡改 ID
- 越权 参数混淆
---

## 一句话结论

某系统保存接口的 `_key` 参数是“Base64(多字段明文查询串) + 首部多加 `0s` 两个干扰字符 + 尾部追加 `Jn`”的混淆包装（明文形如 `comwiseducomwisedusubmit=true&ypxhvalue=27946`）；按位剥离噪声即可解码，把业务对象 ID `ypxhvalue` 改成相邻值后按同样格式（Base64+尾部 `Jn`）回填，服务端不校验完整性，直接越权修改了他人记录。

## 原理

- **参数形态**：抓包得到 `_key` 值形如 `RuYW1lPVRfWlBHTF9ER1dSU0pHWlNYJklzaGFzWVBYSEJ5ZmlsZWQ9JnNlbGVjdGZpZWxkSWRzPSwmc2VsZWN0ZmllbGRJZHNWYWx1ZT0sY29td2lzZWR1Y29td2lzZWR1c3VibWl0PXRydWUmeXB4aHZhbHVlPTI3OTQ2Jn...`，直接 Base64 解码是乱码。
- **定位有效编码段**：先截取后 64 位再 Base64 解码仍乱码；依次尝试去掉第 1 位、再去掉第 2 位（相当于跳过前导干扰字符），直到解码结果不再是乱码，得到明文 `comwiseducomwisedusubmit=true&ypxhvalue=27946Jn`。
- **识别尾部噪声**：对干净明文重新 Base64 编码，与原始参数中对应段比对，发现 `Jn` 是额外追加的混淆字符（服务端解码时会剥离/忽略），去掉后得到真正的业务查询串 `comwiseducomwisedusubmit=true&ypxhvalue=27946`。
- **服务端信任参数**：`_key` 解码后按查询串解析（`&` 分隔键值），`ypxhvalue` 即被操作记录的 ID；参数没有 HMAC/签名，编码只是混淆而非完整性保护，攻击者可任意改写字段后重新编码。
- **越权成立**：把 `ypxhvalue` 从 `27946` 改成 `27947`，Base64 编码后补回 `Jn`，替换进 `_key` 的对应 62 位，服务端按新 ID 执行保存操作，实现水平越权（换账号验证可见他人记录已被修改）。

## 触发条件

- 请求参数（如 `_key`）是客户端可逆编码（Base64 及简单前后缀噪声），且服务端无签名/HMAC/会话绑定校验。
- 服务端把解码出的业务对象 ID 直接当作用户提交的目标，缺少“当前用户是否有权操作该记录”的校验。
- 攻击者已登录任意合法账号并能抓到保存/修改请求。

## 利用步骤

1. 登录系统，触发保存操作，Burp 抓包定位 `_key` 等可疑参数。
2. 尝试 Base64 解码；乱码则逐步裁剪首部/尾部字符（原文先取后 64 位，再去掉第 1、2 位）直到解码无乱码。
3. 将解码明文与“再 Base64 编码”的结果对比，识别并去掉附加噪声（原文尾部 `Jn`），还原出 `k1=v1&k2=v2` 形式的业务参数。
4. 修改其中的业务 ID（原文 `ypxhvalue=27946` → `27947`）。
5. 按原格式重新编码（Base64 后追加 `Jn`），替换 `_key` 中对应长度的片段，发送请求。
6. 换另一个账号查看目标记录，确认已被越权修改。

## PoC

```text
原始 _key 片段（后 64 位）：
0sY29td2lzZWR1Y29td2lzZWR1c3VibWl0PXRydWUmeXB4aHZhbHVlPTI3OTQ2Jn
去掉前导干扰字符后 Base64 解码：
comwiseducomwisedusubmit=true&ypxhvalue=27946Jn
去掉尾部噪声 Jn：
comwiseducomwisedusubmit=true&ypxhvalue=27946
改写 ID 并重新编码：
base64("comwiseducomwisedusubmit=true&ypxhvalue=27947") + "Jn"
-> 替换回 _key 对应片段后发送
```

原文在真实系统中按此步骤成功越权修改，并用另一账号验证。

## 变体与关联

- 变体：噪声可能加在首部/尾部/中间，或使用 URL-safe Base64、大小写翻转、前后缀固定盐；统一思路是“找出可解码窗口→比对重编码→定位噪声”。
- 变体：若参数是加密（AES 等）而非编码，需要逆向密钥或利用固定 IV/ECB 特性（见 CAS 登录 AES 卡）；无签名的密文参数同样可篡改重放。
- 关联：[[web-generic-auth-cas-aes-cbc-login-encryption-reverse]]（客户端登录参数加密逆向）；[[web-generic-auth-amf-getuserbyid-ciphertext-replay-login]]（密文重放）；[[web-generic-auth-api-signature-validation-differential-test]]（判断参数是否真做了签名校验）。
- 边界：若服务端对参数做 HMAC 或把业务 ID 绑定在会话中，单纯改编码不会生效。

## 检测与防御

- 检测：请求参数出现长 Base64 串且解密/解码后含业务 ID；同一接口的参数在不同用户间被替换后仍能操作；服务端日志中 `_key` 解码结果与用户不匹配。
- 防御：不要依赖客户端编码/混淆做安全控制；对关键参数做 HMAC/签名并绑定会话；业务对象 ID 必须做服务端属主校验（IDOR 防护）；编码损坏时返回错误而不是静默剥离噪声。
