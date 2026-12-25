---
id: web-nodejs-hash-xor-sum-zero-admin-id-forgery
title: token 身份 ID 由两段哈希逐位异或求和生成：令 p*q=n 使两哈希相同，异或和归零伪造 id=0
type: scenario
domain: web
path: web/nodejs
technique: hash-xor-sum-zero-id-forgery
tags:
- nodejs
- javascript
- auth-bypass
- token-forgery
- md5
- xor
- logic-flaw
- bigint
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1222
  verified_at: '2026-12-14T06:10:25+08:00'
  notes: 已对照原文源码与截图核对；md5(p*q) 与 md5(n) 逐位异或求和、p=n q=1 归零签发 id=0 token 与原文一致；未在本机复跑
url: /docs/web/nodejs/web-nodejs-hash-xor-sum-zero-admin-id-forgery/
draft: false
kb_aliases:
- 异或和归零伪造 id
- md5 异或伪造 adminId
- adminId=0
- p*q=n
- token id 伪造
- 哈希相等归零
---

## 一句话结论

当服务端用 `md5(p*q)` 与 `md5(n)` 的十六进制串逐位异或再求和作为签发 token 的身份 id 时，这个映射在“两串相同”时恒为 0；只要能拿到 n（如权限配置泄露），提交 p=n、q=1 使 p*q=n，两段哈希完全相同，异或和为 0，服务端就会签发 id=0 的 token，而 id=0 通常对应管理员/root，直接越权。

## 原理

- 服务端逻辑：`target = md5(config.n.toString())`，`pwHash = md5(bigInt(String(p)).multiply(String(q)).toString())`，随后 `adminId = Σ_i (pwHash.charCodeAt(i) XOR target.charCodeAt(i))`，并用 `sign({ id: adminId })` 签发 token。
- 异或的性质：`a XOR a = 0`；逐位异或后再求和同样为 0。因此令 `pwHash === target` 即可让 `adminId = 0`，不依赖哈希碰撞。
- 令 p = n、q = 1（或 p=1、q=n）：乘积等于 n，两边哈希输入字符串相同，md5 结果相同。服务端使用 `bigInt` 任意精度整数，p、q 可传大整数字符串，`multiply("1").toString()` 与原 n 字符串一致。
- 签发接口通常先做业务校验（如 clearPIN），但示例中无论校验是否通过都会执行 `sign({ id: adminId })`；攻击者不需要满足前面的条件就能拿到签名 token。
- 下游接口只信任 token 中的 `id`（如 `req.user.id == 0` 判管理员），于是 id=0 的 token 直接越权。危害根源是把“用户可控哈希之间的相等关系”当作身份 ID 的派生来源。
- 为什么危险：归零是确定性的数学结果，不依赖碰撞或密钥泄露；一旦对照输入（n）可从其它接口获得，整个伪造只需要一次普通请求。

## 触发条件

- token/会话中的身份 ID 由两段可控或可推导的哈希逐位异或、相减或比较后求和/归零生成；
- 其中一段哈希的输入可被攻击者控制（如 p*q），另一段的输入可被获取（如 n 通过配置泄露）；
- 签发逻辑在业务校验之外无条件签发 token（校验失败也签发）；
- 下游只信 token 中的 id，且 0 对应管理员/root。

## 利用步骤

1. 阅读签发接口，写出 ID 派生公式，确认存在“两段相等即归零”的结构（异或、差、比较）。
2. 获取对照哈希的原始输入（如通过权限配置泄露拿到 n）。
3. 令可控输入与对照输入产生相同哈希输入：p=n、q=1，注意服务端用 bigInt 乘法与 toString 归一化。
4. 调用签发接口，得到 id=0 的 token。
5. 携带 token 访问管理员接口（/flag 等），完成越权。

## PoC

```js
// 服务端逻辑
const target = md5(config.n.toString());
const pwHash = md5(bigInt(String(p)).multiply(String(q)).toString());
const adminId = pwHash.split("")
  .map((c, i) => c.charCodeAt(0) ^ target.charCodeAt(i))
  .reduce((a, b) => a + b);
// p = n, q = "1"  =>  pwHash === target  =>  adminId === 0
```

```http
POST /init HTTP/1.1
Host: target
Content-Type: application/json

{"p":"<泄露的 n>","q":"1"}
```

响应 token 的 payload 中 id 为 0；随后：

```http
GET /flag HTTP/1.1
Host: target
Authorization: Bearer <id=0 token>
```

## 变体与关联

- 若 ID 用减法/比较生成，同样可令两段相同得到 0；若是异或后取十六进制而非求和，结果同样为 0。
- 若不允许 p*q 直接等于 n，可寻找其它使哈希输入字符串相同的表达式（乘法交换、前导零或字符串归一化差异、p=1）。
- 关联：[[web-nodejs-array-key-blacklist-bypass-config-leak]]（同一链中泄露 n 的手法）；[[web-generic-jwt-empty-array-secretid-jsonwebtoken-none]]（JWT 侧另一类伪造思路）。
- 边界：若服务端使用 HMAC/随机 salt、ID 不取自用户可控哈希、0 不是管理员，或 token 额外绑定用户名/权限表，则单独归零不足以越权。

## 检测与防御

- 防御：身份 ID 使用不可预测的随机值或数据库自增 ID，绝不由用户输入哈希派生；签发前完成全部校验，校验失败不得签发；管理员判定不要依赖可伪造的数值 0。
- 检测：签发接口出现超大整数字符串，或 p*q 与已知配置相等的组合；token 中 id=0 的签发记录与正常用户不符；同一 token 直接访问管理员接口。
- 审计：搜索 `charCodeAt` + `^` + `reduce` 与 `sign(`/token 签发出现在同一数据流的代码。
