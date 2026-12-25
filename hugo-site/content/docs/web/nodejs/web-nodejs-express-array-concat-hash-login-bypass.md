---
id: web-nodejs-express-array-concat-hash-login-bypass
title: Express 数组参数拼接哈希登录绕过：username[]=admin&password=admin 通过 length/相等/字面量三重校验
type: scenario
domain: web
path: web/nodejs
technique: express-array-concat-hash-login-bypass
tags:
- nodejs
- express
- javascript
- type-juggling
- array
- auth-bypass
- sha256
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V921
  verified_at: '2026-11-17T19:48:23+08:00'
  notes: 已对照原文代码与图01/02核对：登录路由对 username/password 的 !username、!password、===、length===、=== 'admin' 五重判断与卡一致；qs 将 username[]=admin 解析为 ['admin']，拼接/哈希与 adminHash 相同，length 1!=5、数组!=='admin'，绕过成立；PoC GET /login?username[]=admin&password=admin 正确。原文通过该会话后续访问 /proxy，与卡描述一致。原文无 CVE/版本，cve 留空正确；dedup 候选（对象 toString md5、重复参数 JSON.parse）为不同利用面，非同链
url: /docs/web/nodejs/web-nodejs-express-array-concat-hash-login-bypass/
draft: false
kb_aliases:
- username[]=admin
- 数组参数哈希登录绕过
- Express 数组 toString 拼接
- Node 登录类型混淆
- qs 数组绕过 admin 判断
---

## 一句话结论

当 Express 登录接口用 `sha256(sha256(salt+username)+sha256(salt+password))` 与预置 `adminHash` 比较，并在之前用 `username === 'admin'`、`username === password`、`username.length === password.length` 做拦截时，提交 `username[]=admin&password=admin` 即可：数组 `['admin']` 与字符串拼接时被 `toString()` 成 `admin`，哈希与管理员一致；而数组与字符串不相等、长度 1 与 5 不相等、也不是字面量 `'admin'`，三重校验全部绕过，登录后获得管理员会话。

## 原理

- **qs 把 `username[]` 解析成数组**：Express 默认 extended query parser（qs）对 `username[]=admin` 得到 `['admin']`；Express 4 的默认 parser 也能对重复键或 `[]` 语法产生数组。
- **数组参与字符串拼接时被 join**：JavaScript 的 `+` 一侧是字符串时，数组先 `toString()`（`Array.prototype.join(',')`）。单元素数组 `['admin']` 变成 `admin`，因此 `salt + username` 与 `salt + 'admin'` 完全相同，两次 sha256 与 `adminHash` 相等。
- **三重前置校验为什么都失效**：
  - `username === 'admin'`：数组与字符串严格不等，false；
  - `username === password`：`['admin']` 与 `'admin'` 严格不等，false；
  - `username.length === password.length`：数组长度 1、字符串长度 5，不等，false。
- **为什么比较用密码是普通字符串**：只要 `salt+username` 与 `salt+password` 的字符串结果都为 `salt+'admin'` 即可；把 `password` 留作普通字符串 `admin` 同时满足长度差异与哈希一致。
- **影响**：登录成功即 `req.session.admin = true`（示例中为布尔值），后续仅检查 `req.session.admin` 的受保护路由（如 SSRF 代理）全部可访问。

## 触发条件

- Node/Express（或同样使用 qs 的框架）把 query 参数直接用于哈希拼接，未做类型归一化。
- 校验逻辑包含“与管理员字面量比较 / 两参数不相等 / 长度比较”等可被数组类型绕过的条件。
- 盐值与哈希算法在服务端固定（代码泄露或可知），攻击者只需让两个参数的字符串拼接结果等于目标用户名。

## 利用步骤

1. 阅读登录逻辑，确认哈希公式为 `sha256(sha256(salt+username)+sha256(salt+password))` 与目标 `adminHash` 比较，且前置校验包含字面量、相等、长度三类。
2. 构造 `username[]=admin&password=admin`：数组 `['admin']` 满足拼接，字符串 `admin` 满足长度不同且严格不等。
3. 发送 `GET /login?username[]=admin&password=admin`；服务端设置 `session.admin` 并重定向到 `/index`。
4. 携带会话访问受保护接口验证（原文用其访问 `/proxy` 进行后续 SSRF）。

## PoC

```http
GET /login?username[]=admin&password=admin HTTP/1.1
Host: target
```

```text
校验推演（username=['admin'], password='admin'）：
username === 'admin'            -> false（数组 vs 字符串）
username === password           -> false（引用 vs 字符串）
username.length === password.length -> 1 === 5 -> false
sha256(salt + ['admin'])        -> sha256(salt + 'admin')
sha256(salt + 'admin')          -> sha256(salt + 'admin')
两个 sha256 相加后再次 sha256 -> 与 adminHash 相同 -> session.admin 置位
```

## 变体与关联

- 变体：`username=admin&password[]=admin`（数组在密码侧）同样成立；嵌套数组/对象也能达到相同字符串化结果，但要注意长度校验。
- 变体：若哈希是 md5/sha1 等、或拼接顺序不同，只要“数组 toString 后等于目标字符串”即可套用。
- 关联：[[web-nodejs-express-object-tostring-md5-equal-bypass]]（对象 `[object Object]` 拼接让两参数哈希相同）、[[web-nodejs-express-duplicate-query-array-json-parse-bypass]]（重复参数数组被 JSON.parse 拼接）——同属 Express qs 参数类型混淆家族，但本卡利用单元素数组与字符串的拼接等价绕过登录哈希。
- 边界：服务端把参数强转 `String()`、用 `typeof` 校验字符串、或关闭 extended parser 只接受标量时失效。

## 检测与防御

- 检测：登录接口出现 `username[]`、嵌套对象等非字符串参数；同一会话短时间从登录成功直接访问管理接口；参数中含 `[]` 且值为 `admin` 的请求。
- 修复/加固：入口处强制类型归一化（`String(username)` 前先校验 `typeof === 'string'`），拒绝数组/对象参数；使用严格字符串比较与参数化校验；不要把用户输入直接参与哈希拼接。
- 防御：登录失败统一响应；管理员哈希使用不可逆加盐方案并对输入做白名单（如仅 `[a-zA-Z0-9_]`）。
