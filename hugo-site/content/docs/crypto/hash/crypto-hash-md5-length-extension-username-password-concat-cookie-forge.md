---
id: crypto-hash-md5-length-extension-username-password-concat-cookie-forge
title: MD5 长度扩展打 md5($secret . username . password) 登录校验：用 sample-hash=md5($secret.'admin'.'admin') 与 secret 长 15 字节生成 glue，令 username=admin、password=admin+padding+后缀伪造 getmein cookie
type: scenario
domain: crypto
path: crypto/hash
technique: md5-length-extension-secret-concat-username-password-cookie-forge
tags:
- md5
- length-extension
- hash
- secret-prefix
- mac-forgery
- cookie
- login-bypass
- php
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1497
  verified_at: '2026-12-22T01:46:17+08:00'
  notes: 已对照原文核对：登录校验 md5($secret . urldecode($username . $password)) 与 cookie getmein 用 === 比较、sample-hash=md5($secret.urldecode("admin"."admin"))、secret 长 15 字节，扩展 glue（25 字节原消息 → 0x80+0x00*30+0xC8 小端长度）后令 username=admin、password=admin+glue+后缀并经 URL 编码提交，与原文及截图一致；原文数值演示 md5("secretusernamepassword")=3105ff5f8723abe628d54387f2de5641 → 状态 A=5fff0531/B=e6ab2387/C=8743d528/D=4156def2 → 扩展得 8e847c325fb05c60d437b23dc38ea6da，经复算一致，卡片更正原文“22=0x14”为 176 位 0xB0 的说明正确。dedup_review 与既有 MD5 长度扩展/验签卡的差异成立。原文无版本信息，未设 affected_versions。
url: /docs/crypto/hash/crypto-hash-md5-length-extension-username-password-concat-cookie-forge/
draft: false
kb_aliases:
- HASH 扩展攻击
- MD5 长度扩展攻击
- hash length extension
- md5(secret.username.password)
- getmein cookie 伪造
- sample-hash 长度扩展
- 已知 secret 长度 MD5 扩展
---

## 一句话结论

登录校验用 `md5($secret . urldecode($username . $password))` 与 cookie `getmein` 比较，页面又通过 `sample-hash` cookie 给出 `md5($secret . "admin" . "admin")`、源码注释标明 `$secret` 长 15 字节：对这个已知摘要做 MD5 长度扩展，令 `username=admin`、`password = admin + glue + 任意后缀`（仍满足 `password != "admin"`），提交扩展后的摘要作为 `getmein`，即可让 `md5($secret . 拼接串)` 与 cookie 相等，拿到 flag。

## 原理

- **题面校验代码（原文）**：
  ```php
  $secret = "XXXXXXXXXXXXXXX"; // This secret is 15 characters long for security!
  $username = $_POST["username"];
  $password = $_POST["password"];
  if (!empty($_COOKIE["getmein"])) {
      if (urldecode($username) === "admin" && urldecode($password) != "admin") {
          if ($_COOKIE["getmein"] === md5($secret . urldecode($username . $password))) {
              echo "Congratulations! You are a registered user.\n";
              die ("The flag is ". $flag);
          } else { die ("Your cookies don't match up! STOP HACKING THIS SITE."); }
      } else { die ("You are not an admin! LEAVE."); }
  }
  setcookie("sample-hash", md5($secret . urldecode("admin" . "admin")), time() + 60*60*24*7);
  ```
  `$secret` 长度 15 已知；`sample-hash` = `md5($secret . "admin" . "admin")` 是一个已知的 secret-prefix 摘要，已知原消息长 15+5+5=25 字节。
- **MD5 的 Merkle–Damgård 结构**：MD5 把消息按 512 位（64 字节）分块迭代；最后一块末尾固定补 `0x80`、若干 `0x00`，最后 8 字节是原消息比特长度（小端）。块内用 4 个 32 位链变量 A/B/C/D 压缩，最终摘要就是末块的 A/B/C/D（小端输出）。因此只要知道 `md5(secret || known)` 与原消息长度，就能把摘要还原成内部状态，接着从下一块继续压缩 `padding || suffix`，得到 `md5(secret || known || padding || suffix)`——不需要知道 secret。
- **原文数值演示**：以 `secretusernamepassword`（22 字节）为例，`md5 = 3105ff5f8723abe628d54387f2de5641`，反推状态 `A=5fff0531, B=e6ab2387, C=8743d528, D=4156def2`；按 MD5 规则补 `0x80`、若干 `0x00`、比特长度 `0xb0`（176 位 = 22 字节，`\x00`×7），追加 `rtuv`（`0x72747576`）后用该状态继续算，结果 `8e847c325fb05c60d437b23dc38ea6da` 与直接 `md5('secretusernamepassword' + pad + 'rtuv')` 相同。配图 01/02 为 hex 视图（01 展示原消息字节，02 展示 `0x80` 与长度字段所在位置；原文正文“22=0x14”及图 02 红框里的 0x14 为笔误，22 字节=176 位=0xB0，原文后文的 `\xb0` 与实测一致）。
- **套到登录校验**：`sample-hash` 对应消息 `secret + "adminadmin"`（25 字节，比特长 200 = 0xC8）；生成 glue = `0x80` + `0x00`×30 + `0xC8 00 00 00 00 00 00 00`（25 字节补齐到 56 再放长度）。扩展后消息 = `secret . "adminadmin" . glue . suffix`。
- **构造请求**：`username=admin`（urldecode 后为 admin），`password = "admin" + glue + suffix`（urldecode 后含二进制 padding；`password != "admin"` 仍成立），则 `$secret . urldecode($username . $password)` 正好是扩展后的消息；`getmein` 用扩展算出的摘要即可通过 `===` 比较。
- **URL 编码**：服务端对拼接结果做 `urldecode($username . $password)` 再求 md5，故 POST 的 password 中 glue 的二进制字节（`%80`、`%00` 等）要按 URL 编码提交；原文 Burp 截图 03 中 password 即 `admin%80%00%00…%c8%00…%00admin`（后缀为 `admin`）。
- **原文的纯 Python 续算**：文章给了一份 MD5 参考实现，用 `run_md5(A,B,C,D, inp)` 从已知 ABCD 状态继续压缩新块即可得扩展摘要；工程上更常用 hashpump/hashpumpy（给 hash、原消息长度与原消息即可）。

## 触发条件

- 应用用 `md5(secret . 用户输入)` 的 secret-prefix 哈希做登录/完整性校验，比较用 `===`（未用 `hash_equals`）。
- 攻击者知道一个合法摘要（页面下发 `sample-hash` cookie）以及 secret 的长度（源码注释/提示：15 字节）。
- 被签名的原消息已知（`adminadmin`），待扩展输入可控且会被拼在 secret 之后（`username . password` 先拼接再 `urldecode`）。
- 校验允许 password 携带二进制字节（经 URL 编码 `%80`、`%00`），密码长度不受限。
- 前置判断 `urldecode($username) === "admin"` 与 `urldecode($password) != "admin"` 可由 `admin` + padding + 后缀同时满足。

## 利用步骤

1. 读源码确认：`getmein` 比较式、`md5($secret . urldecode($username . $password))` 的拼接顺序、`$secret` 长 15、`sample-hash = md5($secret . "admin" . "admin")`。
2. 记录 `sample-hash`（原文 Burp 截图 03：`e2c25a7f7fd42f0f03194d7258fbcdb6`）与已知原消息 `adminadmin`（25 字节）。
3. 以 secret 长 15 + 原消息 25 字节生成 MD5 glue，用长度扩展工具（如 `hashpump -s <sample-hash> -d 'adminadmin' -a '<suffix>' -k 15`）或用原文 `run_md5(s1,s2,s3,s4, inp)` 续算，得到新摘要。
4. 构造 POST：`username=admin`，`password=admin` + URL 编码后的 glue + suffix；`Cookie: getmein=<扩展摘要>`（同带 `sample-hash`、`source` 等）。
5. 发送后 `urldecode($username)==='admin'`、`urldecode($password)!=='admin'`，且 `md5($secret . 拼接串)` 等于扩展摘要 → `Congratulations!` 并回显 flag。
6. 原文截图为 Content-Length 151 的 Burp 请求，password 以 `admin%80%00...%c8%00%00%00%00%00%00%00%00admin` 形式提交，getmein 为扩展后值。

## PoC

```http
POST / HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: sample-hash=e2c25a7f7fd42f0f03194d7258fbcdb6; source=0; getmein=c7b48fd99a4387ad46bd6f37da840c52

username=admin&password=admin%80%00...%c8%00%00%00%00%00%00%00%00admin
```

```text
# 等价（hashpumpy/hashpump）
hashpump -s <sample-hash> -d 'adminadmin' -a '<suffix>' -k 15
# 输出 new-hash 与 new-message（含二进制 padding）：new-message 去掉 "adminadmin" 前缀后的部分作为 password 值（URL 编码后提交）
# getmein = new-hash
```

（原文另附 Python2 MD5 续算实现 `run_md5(A,B,C,D, inp)`，演示向量 `samplehash=571580b26c65f306376d4f64e53cb5c7`、`A=0x5fff0531…`。）

## 变体与关联

- 同族长度扩展卡：[[crypto-hash-md5-length-extension-password-forge-admin]]（md5(secret_key||password) 密码哈希伪造）、[[crypto-hash-md5-length-extension-action-signature-oracle]]（md5(secret+param+action) 签名 oracle）、[[crypto-hash-sha256-length-extension-append-field]]（SHA256 追加字段）、[[ctf-crypto-aes-cbc-padding-oracle-hash-length-extension-cookie-admin]]（padding oracle + hashpump）、[[web-generic-auth-cookie-dedecms-fieldshash-md5-length-extension-cookie-forge]]（DedeCMS cookie 长度扩展）。
- 拼接边界变体：无分隔符时还可能存在拼接歧义（如 `md5(secret+param+action)` 的边界滑动，见 [[crypto-hash-md5-concat-ambiguity-signature-reuse]]）；secret 长度未知时可枚举。
- 防御：改用 HMAC-SHA256；比较用 `hash_equals`；secret 足够长且随机；不要把 `md5(secret."adminadmin")` 之类 secret-prefix 摘要下发给客户端。

## 检测与防御

- 检测：cookie 哈希值比正常签名长度多出一段（含 MD5 padding 字节）；POST password 中出现 `%80%00%00...`、`%c8`/`%b0` 等长度字段模式；username=admin 且 password 非 admin 的登录请求。
- 防御：不要用 `md5(secret . $input)` 当 MAC，改用 HMAC；`hash_equals` 比较；不泄露 secret-prefix 摘要；`urldecode` 后不直接拼入哈希；拒绝或规范化输入中的 NUL/二进制字节。
