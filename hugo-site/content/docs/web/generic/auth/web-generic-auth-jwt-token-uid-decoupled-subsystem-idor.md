---
id: web-generic-auth-jwt-token-uid-decoupled-subsystem-idor
title: JWT/OAM 令牌与请求 UID 解耦：合法 authorizationToken 不变、遍历 UID 即可越权登录子系统任意用户
type: scenario
domain: web
path: web/generic/auth
technique: jwt-authorization-token-uid-decoupled-idor
tags:
- jwt
- idor
- authorization
- uid
- sso
- token-binding
- web
- oam
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V983
  verified_at: '2026-11-21T01:11:48+08:00'
  notes: 已对照原文全文与全部13张图片核对（worker 未读图，本 verifier 逐张补读）：图01 portal/restfulinvoke 返回 resCode S；图02 OAM*.getuser 用 JSESSIONID 换 authorizationToken（eyJ0eXAiOiJKV1Qi...）；图03 UserService/getUserInfo 带 authorizationToken 返回 userId/userName 等；图04/05 getUwt 请求 header authorizationToken+uid，uid 由 10003 改为 124598 后返回 data.user（按 UID 签发的 User Token）；图06 解码该 User Token payload 为 alg HS256、sub=user、user.userid=10003；图07 getUserInfo 带 uid:124598 返回 userId 124598；图08 getUserMenus?userId=124598 返回菜单；图09 getNotifyList；图10 pageQuery；图11 getBusinessType；图12/13 越权前后菜单对比多出菜单管理/分析平台。已验证卡内“合法授权凭证不变、遍历 UID 越权”核心成立；已修正原理/步骤/PoC 说明，补充 getUwt 按 UID 签发 User Token、后续用 user header+uid 访问的实际流程（原文与卡内原先仅写 authorizationToken+UID，属简化）。修复建议与原文“校验 uid、user、authorizationToken 用户一致”一致。dedup 仅自身命中；related 的 jwt-sub IDOR、gettokenbyid 未授权签发 token 卡为不同触发条件（后者无需登录）；dup-scan 无涉及 pair。路径合法、无 sources/URL/作者/文章 ID；原文未标 CVE/版本，留空正确。未验证点：端点与参数在截图中打码，未复跑；置信度维持 medium。
url: /docs/web/generic/auth/web-generic-auth-jwt-token-uid-decoupled-subsystem-idor/
draft: false
kb_aliases:
- JWT 越权
- UID 遍历越权
- token 与 UID 不绑定
- SSO 子系统 JWT 越权
- authorizationToken UID 遍历
- Oracle WebCenter OAM JWT
---

## 一句话结论

SSO 登录后子系统用 JWT `authorizationToken` 做认证，但业务请求同时携带一个独立的 `UID` 并由它决定“当前是谁/能看什么”；服务端只验 token 有效、不校验 `UID` 与 token 中的用户是否一致，攻击者保持自己的合法 token 不变、只遍历 `UID`，即可读取任意用户的资料、菜单与权限，最终以任意用户身份登录子系统。

## 原理

- **认证与授权用了两套标识**：Oracle WebCenter/OAM 校验账号有效后，用会话 `SessionId` 换取 JWT `authorizationToken`；之后的业务请求在 header 中带 `authorizationToken`（或换取来的子系统 User Token）与 `UID` 两个值。部分实现会先用 `authorizationToken`+`UID` 调换取接口（原文抓包为 `getUwt` 一类接口），返回按该 `UID` 签发的 User Token（解码示例 payload 为 `sub=user`、`user.userid`），后续请求用 `user` header 携带它。无论哪一层，服务端都没有校验 `authorizationToken` 所属账号与请求 `UID` 是否一致：授权 token 的 payload 记录登录账号（原文两页账号名均为 AAA，未随 UID 改变），而数据查询/权限判断却使用请求中的 `UID`。
- **只验签不绑定资源**：服务端验证 JWT 签名通过后，认为“请求者已认证”，随后直接用客户端传入的 `UID` 查库/取菜单/判权限，没有做“token 里的用户 == UID”或“UID 属于当前账号”的对象级授权校验。JWT 的签名只保证 token 未被篡改，不能阻止攻击者改另一个参数 `UID`。
- **为什么能越权**：把“身份凭证”与“资源标识”混用。合法用户 A 的 token 能通过验签，但服务端把 `UID` 当成“要操作/查看的用户”；只要 `UID` 可控且可枚举，就能以 A 的会话访问 B 的资源。
- **账号名不变、权限变**：文章对比越权前后截图，两页显示的用户名都是 AAA（因为 JWT `sub` 从未改变），但越权后多出两个功能入口——说明权限管控实际落在 `UID` 上，而 token 只负责“放行”。
- **利用链**：先通过一个返回当前 `UID` 的接口获取自己的 UID，再按 ID 空间枚举/爆破其他 UID，把结果代入带 `authorizationToken` 的请求；因为 token 始终是自己的，整个过程无需伪造 JWT、无需知道他人密码。

## 触发条件

- 目标为 SSO（如 Oracle WebCenter/OAM）+ 子系统 JWT 认证架构，业务请求同时携带 JWT `authorizationToken` 与独立 `UID`（或 `userId`、`uid`）参数。
- 服务端仅校验 JWT 签名/有效期，未校验 `UID` 与 token 主体（`sub`/user）的一致性，也未做对象级授权。
- 攻击者拥有任意一个有效账号（能通过 SSO 登录并拿到合法 JWT）。
- UID 为连续整数或可预测格式，可通过某个接口枚举；子系统页面/接口随 UID 返回不同数据或菜单。

## 利用步骤

1. 正常登录 SSO 并进入任一子系统，抓包观察认证流程：第一个包由 Oracle WebCenter 校验账号有效并返回 JSON；第二个包带 `SessionId` 请求 OAM 接口换取 JWT `authorizationToken`；第三个包在 header 中带 `authorizationToken` 与 `UID` 请求业务资源。
2. 记录第三个包返回的 `UID` 与敏感信息，确认 `UID` 参与服务端查询/权限判断。
3. 保持 `authorizationToken` 不变，把请求中的 `UID` 改为其他值（相邻 ID、小 ID、管理员 ID），观察响应是否变为该用户的数据、菜单、未读消息等；若返回 200 且内容随 UID 变化，越权成立。
4. 找到返回/接受 UID 的接口（如按 UID 换取 User Token 的 `getUwt` 接口、获取菜单、分组权限、baseinfo 的接口），改变 UID 后接口会返回该 UID 对应的 token/数据，用它枚举/爆破 UID 空间。
5. 把枚举到的 UID 逐个代入第三步的请求，即可访问对应子系统用户的资源，最终以任意用户身份“登录”子系统。
6. 对比越权前后页面：用户名仍为自己的账号（token `sub` 未变），但权限/功能入口随 UID 改变，留存证据。

## PoC

```http
GET /subsystem/api/resource HTTP/1.1
Host: target
authorizationToken: <自己账号的合法 JWT>
UID: <目标用户 UID>
```

保持 `authorizationToken` 不变，遍历 `UID`：

```text
UID: 1      -> 管理员/测试账号数据
UID: 10001  -> 其他用户数据
UID: 10002  -> ...
```

说明：原文端点与参数名已打码，卡内用占位路径；典型流程是先用合法 `authorizationToken`+目标 `UID` 调换取接口取得该 UID 的 User Token，再带 User Token+`UID` 访问业务接口，核心都是“同一个合法授权凭证 + 不同 UID”这一对组合。仅用于授权测试。

## 变体与关联

- **参数变体**：`UID` 可能叫 `uid`、`userId`、`user_id`、`X-User-Id`，也可能放在 query/body；本质上都是“token 之外的用户标识”。
- **Token 变体**：除 JWT 外，也可能是 SSO 返回的不透明 token/authorizationToken；只要服务端不把它与业务参数中的用户 ID 绑定，问题相同。
- **利用变体**：先枚举 UID 再定向取数据；或直接尝试小 ID（管理员/测试账号）拿高权限；结合返回的菜单/按钮接口可推断角色。
- **关联**：[[web-generic-auth-jwt-sub-user-info-idor-enumeration]]（改 JWT `sub` 遍历用户资料，需要能改/重签 token；本卡 token 不变、改独立 UID，利用条件更低）；[[web-generic-auth-login-header-userid-token-binding-takeover]]（Userid + Token 绑定缺陷导致账户接管，本卡是已登录后的子系统授权缺陷）；[[web-generic-auth-idor-current-path-replacement-sibling-crud]]（对象级授权缺失的通用 IDOR 形态）。
- **边界**：若服务端从 token 取用户 ID、忽略请求中的 UID，或校验 UID 归属，则链失效；UID 为 UUID/长随机值时枚举成本高，但仍可通过泄露的 UID 定向越权；JWT 过期/刷新机制会限制单 token 的枚举时长。

## 检测与防御

- **修复**：服务端以 token 中的用户身份为唯一依据，忽略客户端传入的 UID；必须按 UID 查询时，校验“token 用户 == UID”或 UID 属于当前账号，并做对象级授权。
- **令牌设计**：JWT 中同时放入不可篡改的用户 ID 与角色，业务层统一从 token 读取；不要把权限判断建立在请求参数上。
- **加固**：UID 使用不可枚举的 UUID；对同一 token 访问大量不同 UID 做频控与告警；子系统统一接入网关做授权校验。
- **检测**：同一个 `authorizationToken` 在短时间内请求多个不同 `UID`；同一来源大量枚举 UID；响应中的用户名（token `sub`）与请求 UID 对应的用户不一致；越权前后权限菜单差异。
- **响应**：确认越权后立即失效相关 token、排查所有以请求参数做用户标识的接口，轮换会话密钥并审计访问日志。
