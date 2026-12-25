---
id: ctf-crypto-rc4-known-plaintext-keystream-forge-cookie-admin
title: RC4 流密钥已知明文攻击：cookie 明文 JSON 已知、密文可读，逐字节推出流密钥 ks=c⊕p，与 29 字节目标明文（admin:true）异或伪造密文
type: scenario
domain: ctf
path: ctf/crypto
technique: rc4-known-plaintext-keystream-forge
tags:
- ctf
- crypto
- rc4
- stream-cipher
- known-plaintext
- cookie
- keystream
- forge
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1442
  verified_at: '2026-12-20T22:28:00+08:00'
  notes: 已对照原文核对：PHP set_session/restore_session 的 base64(rc4(json_encode(user))) 结构、RC4 流密钥 ks=c^p 恢复与 29 字节目标明文（admin:true，比原 30 字节明文短 1 字节）伪造脚本与原文一致；标题按原文修正为 29 字节（非等长）；无受影响版本（CTF 题），cve=[]。
url: /docs/ctf/crypto/ctf-crypto-rc4-known-plaintext-keystream-forge-cookie-admin/
draft: false
kb_aliases:
- RC4 known plaintext keystream
- RC4 流密钥复用伪造 cookie
- json cookie rc4 伪造
- user5 rc4 admin true
- 已知明文伪造密文
---

## 一句话结论

会话 cookie `user5 = base64($cipher->encrypt(json_encode($user)))`，加解密都用 RC4 且明文是玩家已知的 JSON（`{"name":"guest","admin":false}`）。RC4 是流密码：`密文 = 明文 ^ 流密钥`；已知明文与密文即可恢复流密钥 `ks = c ^ p`，再用 `ks` 与想要的新明文 `{"name":"guest","admin":true}` 异或得到伪造密文（长度不超过已恢复的密钥流即可，不必知道密钥），base64 后作为 cookie 提交，服务端 `json_decode` 出 `admin=true`。

## 原理

- 关键代码（原文 PHP 节选）：

```php
function set_session($user) {
    global $cipher;
    $cookie = base64_encode($cipher->encrypt(json_encode($user)));
    setcookie('user5', $cookie, time()+60*60, '/', '<host>', true, true);
}
function restore_session() {
    global $cipher; global $user;
    $data = $cipher->decrypt(base64_decode($_COOKIE['user5']));
    $user = json_decode($data, true);
}
```

- **RC4 是流密码**：`E_K(P) = P ^ KS`、`D_K(C) = C ^ KS`（KS 由 key 经 KSA+PRGA 生成，与明文长度无关的前缀流）。因此 RC4 的加解密是同一个异或：知道某条消息的明文 P 和密文 C 就得 `KS = C ^ P`。
- **KV 已知**：玩家自己的会话 cookie 解密出的 JSON 结构固定（`{"name":"guest","admin":false}`，30 字节），与密文对照即可恢复 30 字节流密钥。
- **伪造**：目标明文 `{"name":"guest","admin":true}` 长 29 字节（`true` 比 `false` 少 1 字符），用前 29 字节 `KS` 异或即得合法密文 `C' = P' ^ KS`；服务端 RC4 解密得到 P'，`json_decode` 后 `$user['admin']` 为 true。
- 原文脚本把 base64 后的伪造值再 `urllib.quote` 一次作为 cookie 发送。

## 触发条件

- cookie/令牌用流密码（RC4 等）加密，明文是可预测/已知结构（JSON、固定前缀）；
- 加密输出可读（base64/hex）且格式固定，且攻击者可把自己的合法密文与服务端解密/校验交互；
- 无完整性校验（无 MAC/AEAD）——任何同长度改写都合法。

## 利用步骤

1. 读源码看清 cookie：`base64(rc4(json_encode($user)))`，明文结构已知。
2. 拿自己的 cookie 密文（base64 解码）与已知明文逐字节异或，得流密钥 `ks`。
3. 构造目标明文（如把 `false` 改成 `true`，注意保持长度 ≤ 原明文长度），与 `ks` 前缀异或得伪造密文，base64。
4. 以伪造值作为 `user5` cookie 请求页面，响应里读出 flag。

## PoC

```python
import base64, urllib.parse, requests

c = base64.b64decode('U/osUbnY8nSrWz4WPwKSwWPzKq9tOIQ9eCWnN5E+')  # 自己的合法密文（30 字节）
plain = '{"name":"guest","admin":false}'
ks = bytes(ord(c[i]) ^ ord(plain[i]) for i in range(len(c)))

need = '{"name":"guest","admin":true}'      # 29 字节，取前 29 字节流密钥
payload = base64.b64encode(bytes(ord(need[i]) ^ ks[i] for i in range(len(need))))
cookie = {'user5': urllib.parse.quote(payload)}
r = requests.get('http://<host>/login5/', cookies=cookie)
print(r.text)
```

## 变体与关联

- [[ctf-crypto-xor-keystream-reuse-known-plaintext]]：two-time pad（两段密文 + 一段已知明文解另一段）；本卡是「单段密文 + 已知明文 → 流密钥 → 伪造新明文（不超过已恢复密钥流长度）」。
- [[crypto-prng-time-seeded-rand-rc4-auth-forge]]：RC4 密钥来自时间种子的预测伪造。
- 变体：RC4 换成其它流密码（ChaCha20 固定 nonce、AES-CTR 固定 nonce）；若明文结构未知用格式串 crib 逐步恢复；若有 MAC 则需先绕过完整性校验。
- 边界：明文长度超过已恢复的密钥流长度需更多已知明文；服务端若用 AEAD/带 MAC 的 cookie 则伪造被拒。

## 检测与防御

- 修复：cookie 用 AEAD（AES-GCM/ChaCha20-Poly1305）或 HTTPS 会话端存储；不要用无 MAC 的流密码加密可篡改的会话数据。
- 检测：cookie 高频变化/异常 `admin` 字段的会话；RC4 在 TLS 中已被禁，应用层也不应使用。
