---
id: web-generic-jwt-empty-array-secretid-jsonwebtoken-none
title: koa/JWT 密钥查找弱类型绕过：secretid 传空数组通过数值范围检查但 secrets[[]] 取到 undefined，触发 node jsonwebtoken 空 secret 回退 alg none 伪造 admin
type: scenario
domain: web
path: web/generic/jwt
technique: jwt-empty-array-secretid-undefined-secret-none
tags:
- jwt
- nodejs
- koa
- jsonwebtoken
- alg-none
- weak-typing
- auth-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V924
  verified_at: '2026-11-17T20:35:19+08:00'
  notes: 已对照原文与23张图核对：img10 app.js global.secrets=[]、img11 /api/login 取 payload.secretid→范围检查 0<=sid<secrets.length→secret=secrets[sid]→jwt.verify(token,secret,{algorithm:'HS256'})、img12 /api/flag 判断 session.username==='admin' 后 fs.readFileSync('/flag')、img13/14 []>=0/[]<len 为 true 且 secrets[[]] 为 undefined、img15 Burp 用 alg none + secretid [] + username/password admin 登录返回 {"status":true} 均与卡片一致。jsonwebtoken 空 secret 回退已本地实测核实：临时目录安装 7.4.3/8.5.1/9.0.2，空签名+undefined/null/空串 secret+未指定 algorithms 时 7.4.3/8.5.1 放行、9.0.2 报 please specify none in algorithms；传 algorithms:['HS256'] 时 7.4.3/8.5.1 亦报 invalid algorithm，而有真实 secret 时为空签名报 jwt signature is required——印证卡片并把机制修正为『空签名+falsy secret+未传 algorithms 才默认允许 none』，同时注明本例单数 algorithm:'HS256' 不被库识别。已在卡内补充 8.x 及更早/9.x 边界。confidence high 恰当（原文登录成功截图+本地库行为复现）；原文未标注 jsonwebtoken 版本，未设 versions。与 web-generic-jwt-alg-none-bypass 非同一链（后者为服务端直接接受 none/白名单含 none 的通用场景）。未验证点：未复跑 easy_login 完整靶场；payload 密码需与登录表单一致（卡片已体现）。
url: /docs/web/generic/jwt/web-generic-jwt-empty-array-secretid-jsonwebtoken-none/
draft: false
kb_aliases:
- secretid 空数组绕过
- secrets[[]] undefined
- jsonwebtoken 空 secret none
- koa JWT 登录绕过
- easy_login
- JS 弱类型 JWT
---

## 一句话结论

当登录接口把 token payload 里的 `secretid` 直接当作 `global.secrets[secretid]` 的下标去取 `jwt.verify` 的密钥，且 Node 的 jsonwebtoken 版本存在“secret 为 null/undefined 时按 alg none 验证”的缺陷时，把 `secretid` 设为空数组 `[]` 即可：`[]` 与数字比较时被转换为 0，绕过 `0 <= sid < secrets.length` 的范围检查；而 `secrets[[]]` 等价于 `secrets[""]` 取不到真实元素返回 `undefined`，于是无签名的 `alg:none` token 被接受，payload 中写 `username: admin` 即登录为管理员并读取 flag。

## 原理

- **空数组的数值比较**：JavaScript 中 `[] == 0` 为 true（空数组转字符串 `""` 再转数字 0）。因此后端用 `if (sid === undefined || sid === null || !(sid < secrets.length && sid >= 0)) throw` 做范围检查时，`sid = []` 同时满足 `[] >= 0` 与 `[] < secrets.length`（长度大于 0 时），检查被绕过。
- **空数组作对象键**：`JSON.parse(base64url(token 第二段))` 的 `secretid` 字段可以是任意 JSON 值，包括数组。JS 用对象作键时会先做 ToPropertyKey：`[]` 转为 `""`，于是 `global.secrets[[]]` 实际是 `global.secrets[""]`——数组没有这个属性，返回 `undefined`。
- **jsonwebtoken 的空密钥回退**：旧版 node jsonwebtoken 的 `verify` 先看签名段是否为空：空签名 + 密钥为 falsy（`null`/`undefined`/空串）时不会报“必须提供密钥”，而是接受无签名令牌；此时若调用方没有传 `algorithms` 白名单，库会把允许算法默认置为 `['none']` 放行（本例代码写的是单数 `{algorithm:'HS256'}`，jsonwebtoken 只认复数的 `algorithms`，等于未指定）。攻击者把 header 的 `alg` 设为 `none`、签名段留空，token 即可通过验证；若代码传了 `algorithms:['HS256']`，none 会在白名单处被拒。8.x 及更早版本存在此行为（本地实测 7.4.3/8.5.1 放行），9.0.2 起即使空签名也要求显式在 `algorithms` 中包含 `none`，否则报错。
- **组合效果**：查找结果为空（undefined）触发库的回退，范围检查又被空数组骗过，两处“空值”叠加使无签名 token 被当成合法凭证；服务端随后用 payload 里的 `username` 建立会话，`session.username = admin`，再访问仅 admin 可用的接口（如 `/api/flag` 直接 `fs.readFileSync('/flag')`）即可拿到 flag。
- **为什么容易发生**：服务端以为“下标一定是数字”，只做了 `undefined/null` 与范围检查，没有 `Number.isInteger(sid)` 这类类型校验；同时依赖库对异常密钥的处理是隐式的。任一环节补上类型检查或显式拒绝 `alg:none`，链即断开。
- **边界**：`global.secrets` 必须非空（应用启动后登录等流程会向其中追加随机密钥），否则范围检查直接失败；仅对 8.x 及更早版本的 jsonwebtoken 有效，9.x 起未在白名单中放行 `none` 时会显式拒绝空密钥。

## 触发条件

- Node.js（koa/express 等）登录接口：从 token payload 取 `secretid` 等字段，直接作为密钥数组/对象的下标，业务代码未做整数类型校验。
- `global.secrets`（或等价密钥存储）在检查时长度大于 0。
- 依赖的 jsonwebtoken 为 8.x 及更早版本，且登录代码没有给 `verify` 传 `algorithms` 白名单（空签名 + 空密钥时库默认允许 `none`）。
- 攻击者能拿到至少一个正常签发的 token，以了解 payload 结构并复刻 header/payload 的 JSON 形态。

## 利用步骤

1. 注册/登录获得一个正常 JWT，base64url 解码第二段，确认存在 `secretid` 一类用于取密钥的字段。
2. 在 Node 控制台验证弱类型行为：`secrets=[];secrets[0]=1;console.log([]<secrets.length)` 为 true、`console.log(secrets[[]])` 为 undefined。
3. 构造 header `{"typ":"JWT","alg":"none"}`、payload `{"secretid":[],"username":"admin","password":"任意"}`，签名段留空（token 形如 `header.payload.`）。
4. 把该 token 放进 `authorization` 请求头或参数，提交登录接口；返回 `{"status":true}` 之类成功响应即会话已建立为 admin。
5. 访问仅 admin 可用的接口（如读取 flag 的路由）验证权限提升。

## PoC

```python
import jwt   # PyJWT
token = jwt.encode(
    {"secretid": [], "username": "admin", "password": "admin"},
    key="",
    algorithm="none",
).decode("utf-8")
print(token)
# eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJzZWNyZXRpZCI6W10sInVzZXJuYW1lIjoiYWRtaW4iLCJwYXNzd29yZCI6ImFkbWluIn0.
```

```http
POST /api/login HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

username=admin&password=admin&authorization=eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJzZWNyZXRpZCI6W10sInVzZXJuYW1lIjoiYWRtaW4iLCJwYXNzd29yZCI6ImFkbWluIn0.
```

## 变体与关联

- 关联：[[web-generic-jwt-alg-none-bypass]]（服务端直接接受 alg:none 的基础场景，本卡的差异在于 none 是由空密钥查找“间接”触发）、[[web-generic-jwt-unverified-signature-payload-tamper]]（完全不验签）。
- 变体：`secretid` 换成 `kid`/`keyid` 等任意用于取密钥的字段同样适用；空对象 `{}` 作键时 `secrets["[object Object]"]` 也是 undefined；某些实现用 `secrets.get(sid)` 的 Map 场景需按类型行为另测。
- 边界：密钥数组为空、代码用严格整数校验、或 jsonwebtoken 升到 9.x（空签名需显式在白名单放行 `none`）时失效；若后端用 jose 等库，请先确认其对 none 与空密钥的行为。

## 检测与防御

- 检测：登录请求中出现 `alg:"none"`（header 为 `eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0` 一类）、payload 中 `secretid`/`kid` 为数组/对象等非标量、签名段为空；同一账号异常登录后访问只读 flag/管理接口。
- 防御：对用于取密钥的字段做严格类型校验（`Number.isInteger`）；禁止用户控制密钥选择；升级 jsonwebtoken 并在 verify 时固定算法白名单、显式拒绝 none；密钥不存在时直接拒绝而不是把 undefined 交给库；会话建立后再做一次权限校验。
