---
id: web-nodejs-session-file-store-signed-sessionid-path-traversal-session-forgery
title: express-session 只对 sessionID 签名 + session-file-store 把 sessionID 直接 path.join：拿到 secret 后签恶意 sessionID 穿越到任意 JSON 文件伪造 session
type: scenario
domain: web
path: web/nodejs
technique: session-file-store-sessionid-path-traversal-signed-cookie-forgery
tags:
- nodejs
- express-session
- session-file-store
- session
- cookie
- cookie-signature
- path-traversal
- session-forgery
- file-upload
- secret-leak
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1336
  verified_at: '2026-12-16T23:48:22+08:00'
  notes: '已对照原文全文与 3 张图片（02 Burp 中 connect.sid=s%3A 签名值、03 node test.js 输出 ../uploads/xxx.json 签名后的 name 值、04 重放后 200 OK views: 10000）核对：express-session setcookie/getcookie 只对 sessionID 签名、session-file-store sessionPath 直接 path.join 无过滤、length/任意文件上传 + secret 泄露/爆破两条件、__lastAccess 时间戳需修改、日志等替代写点均与原文一致；无组件版本信息，未设 affected_versions；无来源 URL/比赛名；dedup 复核仅 related 候选非同链。'
url: /docs/web/nodejs/web-nodejs-session-file-store-signed-sessionid-path-traversal-session-forgery/
draft: false
kb_aliases:
- session-file-store session 伪造
- express-session 签名 sessionID
- sessionPath path.join 路径穿越
- connect.sid 签名伪造
- 上传 JSON 冒充 session 文件
- __lastAccess 会话伪造
---

## 一句话结论

Express 应用用 express-session + session-file-store 时，`express-session` 只对 Cookie 里的 sessionID 做 HMAC 签名（内容在服务端明文 JSON 文件里），而 session-file-store 的 `sessionPath()` 把 sessionID 直接 `path.join(options.path, sessionId + '.json')` 无任何过滤；拿到 session secret（泄露或爆破）后，把自己的 json 文件上传到可上传目录、再用 secret 给 `../uploads/xxx.json` 这样的恶意 sessionID 签名并放进 Cookie，服务端就会把该任意 JSON 文件当成自己的 session 数据，实现 session 伪造（如把 views 改成 9999 等任意状态）。

## 原理

- **session-file-store 存储明文**：session 以 JSON 文件形式存于 session 目录（默认 `./sessions`），内容形如 `{"cookie":{"originalMaxAge":null,"expires":null,"httpOnly":true,"path":"/"},"views":4,"__lastAccess":1554220794810}`；文件内容本身不签名、不加密（除非开启其加密选项）。
- **express-session 只签名 sessionID**：签发时 `signed = 's:' + signature.sign(val, secret)`；验证时 `getcookie()` 看到 `s:` 前缀就 `unsigncookie(raw.slice(2), secrets)`。签名只覆盖 sessionID 字符串，与 session 内容无关——只要知道 secret，就能给任意 sessionID 伪造合法签名。
- **session-file-store 路径拼接不设防**：`get` 调用 `helpers.sessionPath(options, sessionId)` → `path.join(options.path, sessionId + options.fileExtension)`，对 sessionId 不做过滤、不校验是否为合法随机 ID；签名通过后的 sessionId 可以含 `/`、`../` 等，`path.join` 规范化后指向 sessions 目录之外的任意 `.json` 文件。
- **组合攻击**：攻击者把自定义内容的 JSON 文件（形如上面的 session 结构，`views` 等业务字段任意改）放到 sessions 目录的相对可达位置（如与 sessions 同级的 upload 目录），把相对路径 `../uploads/<文件名>.json` 当作 sessionID 用 secret 签名，发送 URL 编码后的 Cookie；服务端验签通过 → 按该路径读 JSON → 当作会话加载，业务逻辑据此判定状态。
- **必要条件**：① 任意文件上传或可读（甚至日志等任何可产生 `.json` 内容的地方）；② 通过配置文件泄露或爆破拿到 session secret。缺一不可。

## 触发条件

- Node.js + Express + express-session，store 为 session-file-store（默认或相近配置：`path` 为会话目录、`fileExtension: '.json'`）。
- 攻击者已知 `secret`（源码/配置泄露、GitHub 泄露、弱口令爆破）。
- 攻击者可让服务端读到一份自己可控内容的 JSON 文件（上传目录与 sessions 目录有相对路径可达，或借助日志等其他写文件点）。
- 会话字段由业务读取（如 `req.session.views`、登录用户标识等）作为权限/状态依据。

## 利用步骤

1. 抓包确认 Cookie 名（如 `connect.sid`）与格式：值以 `s:` 开头、`签名`由 cookie-signature 产生（`val.signature`）。
2. 取得 session secret（配置泄露/爆破）。
3. 构造并上传一个 session JSON（字段含 `cookie`、目标业务字段、`__lastAccess`，其中 `__lastAccess` 时间戳记得更新为当前时间），得到文件名如 `XcEx97vGpX0ORgSj8lGMiEg98lSOGDf_.json`。
4. 用 cookie-signature 对相对路径 sessionID（如 `../uploads/XcEx97vGpX0ORgSj8lGMiEg98lSOGDf_.json`）签名，输出 `s:` 开头的 Cookie。
5. 在 Burp Repeater 中把 Cookie 改成该签名值（URL 编码：`s%3A...`），发送请求，页面即读取攻击者 JSON 作为 session（如回显 `views: 10000`）。

## PoC

```javascript
// sign.js：放在 node_modules/express-session 目录下便于直接 require
var cookie = require('cookie');
var signature = require('cookie-signature');

var val = "../uploads/XcEx97vGpX0ORgSj8lGMiEg98lSOGDf_.json"; // 相对 sessions 目录的 json 路径
var secret = "<session secret>";
var signed = 's:' + signature.sign(val, secret);
console.log(cookie.serialize('connect.sid', signed));
```

```text
# 上传到 upload 目录的 JSON（views 改大，__lastAccess 用当前时间）
{"cookie":{"originalMaxAge":null,"expires":null,"httpOnly":true,"path":"/"},"views":9999,"__lastAccess":1554299511812}
```

```http
GET / HTTP/1.1
Host: 127.0.0.1:1337
Cookie: connect.sid=s%3A..%2Fuploads%2FXcEx97vGpX0ORgSj8lGMiEg98lSOGDf_.json.<签名>

HTTP/1.1 200 OK
<p>views: 10000</p>
```

## 变体与关联

- 变体：没有上传点时，可找日志、缓存、临时文件等任何能在 sessions 目录相对可达路径生成 `.json` 内容的地方（session 解析对字段容错高）。
- 变体：同样用路径穿越可把 sessionID 指向他人的 session 文件（配合任意文件读/目录遍历），把自己的会话挂到他人 session 数据上。
- 关联：[[web-nodejs-react-router-file-session-id-traversal-write]]（另一 Node 文件会话库 session id 路径穿越，未签名 cookie 直接可控）。
- 关联：[[web-generic-auth-cookie-laravel-name-value-unbound-cookie-forgery-session-deser]]（框架只签名/加密部分内容导致的会话伪造面）。
- 边界：secret 未知且不可爆破、session-file-store 更新后校验 sessionID、反代把 `/` 拦掉、或业务不读 session 业务字段时不行。

## 检测与防御

- 修复：session-file-store 的 sessionId 必须强制为合法格式（如 `^[A-Za-z0-9_-]{32}$`）或用 `path.basename`/`path.resolve` 校验仍在 sessions 目录；不要信任签名后的 sessionID 作为文件名/路径。
- 加固：session secret 用环境变量/密钥管理保存，禁止入库与前端打包；泄露后立即轮换；开启 store 加密选项（对 session 内容加密）；不用 store 默认 path 相对拼接。
- 检测：Cookie sessionID 解码后含 `..`、`/`、`%2f` 或超长/异常字符；sessions 目录之外出现被当作会话读取的 JSON 文件；会话文件出现非随机命名（如上传文件名）；同一 IP 访问日志中 session 值与文件名相似。
- 审计：检查 express-session `secret` 是否出现于源码仓库/配置；用 session-file-store 时确认版本是否已修复 sessionID 过滤。
