---
id: web-generic-sqli-spring-oauth-show-client-client-id-stacked-token
title: Spring OAuth 客户端信息接口 client_id 堆叠 SQL 注入：union 读 oauth_access_token.token 序列化凭证并可堆叠改写
type: scenario
domain: web
path: web/generic/sqli
technique: spring-oauth-show-client-client-id-stacked-sqli
tags:
- sqli
- oauth
- spring
- stacked-queries
- union
- token
- deserialization
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V876
  verified_at: '2026-11-16T21:29:52+08:00'
  notes: 已对照原文及18图核对：/show_client<id> POST client_id 拼SQL、11列union select hex(token)回显ACED0005、oauth_access_token.token为OAuth2AccessToken序列化、可堆叠update；RCE部分LDAP未打通已标未验证。修正JdbcTokenStore非框架默认的表述。dedup无同sink候选；未复现
url: /docs/web/generic/sqli/web-generic-sqli-spring-oauth-show-client-client-id-stacked-token/
draft: false
kb_aliases:
- OAuth client_id SQL 注入
- show_client 注入
- oauth_access_token token 读取
- Spring OAuth 堆叠注入
- token 列反序列化
---

## 一句话结论

Spring OAuth 业务站（原文为 30002 端口的「冰淇淋」应用）的客户端信息接口 `/show_client<id>` 把 POST 的 `client_id` 直接拼进 SQL 且支持堆叠语句：登录一个普通账号后，用 `union select hex(token),... from oauth_access_token` 可读出数据库中序列化的 access token（十六进制以 `ACED0005` 开头），用 `;update oauth_access_token set token=0x...` 还能改写 token 列，为下一次 OAuth 流程读取 token 时的反序列化触发埋点（原文未能打通 JNDI 部分）。

## 原理

- **注入点**：`show_client` 接口接收表单字段「客户端id」，后端把 `client_id` 拼进查询（`SELECT ... WHERE client_id='<输入>'` 之类的 11 列查询）。原文用 `union select` 精确补齐 11 列，说明未做参数化与列数校验。
- **数据价值**：该应用使用 `JdbcTokenStore`（`oauth_access_token` 表），`token` 列存储 `OAuth2AccessToken` 的 Java 序列化二进制（原文博客截图：token/authentication 列都是序列化后的二进制数据；`token_id` 是 access token 值的 MD5）。因此 `hex(token)` 读出的就是 `ACED0005...` 的序列化对象，解码后可还原 access token 值/权限信息，用于冒充用户访问资源。
- **堆叠改写**：MySQL 驱动允许一次请求执行多条语句，`;update oauth_access_token set token=0x...%23` 可直接改掉某用户的 token 列。由于 OAuth 服务端在后续授权流程中会从该列读取并反序列化 token，这构成"SQL 注入 → 反序列化落点"的组合；原文按 `pom.xml` 中的 `javax.transaction-api` 依赖推测使用 ysoserial `SpringJndiWithJtaTransactionManager` gadget，但作者实测 LDAP 未打通，RCE 部分未验证。
- **前提**：接口本身要求已登录（原文：正常登录一个 30002 账户后即可访问 `/show_client...` 页面），说明该注入是认证后 SQLi；堆叠 update 需要数据库账号具备对应写权限。

## 触发条件

- 目标为 Spring OAuth 双应用架构，业务端存在按 `client_id` 查询客户端信息的接口（`/show_client<id>`）。
- `client_id` 被直接拼接进 SQL，列数可 union，数据库驱动允许多语句（stacked queries）。
- 攻击者持有业务端普通账号（原文登录后即可访问该接口）。
- 数据库账号对 `oauth_access_token` 有读/写权限（同一库）。

## 利用步骤

1. 登录业务端普通账号，进入「查看客户端信息」页面，抓取 `POST /show_client<id>` 请求。
2. 提交 `client_id=<合法值>' union select ...` 试探列数与回显，确认注入。
3. 用 11 列 union 读 token：`client_id=<合法值>'union select hex(token),"1",'1','4','1','6','7',"9","99",'1','9' from oauth_access_token where user_name='<用户>' limit 1,1%23`，响应中看到 `ACED0005...` 十六进制。
4. （可选）堆叠更新 token：`;update oauth_access_token set token=0x<ysoserial payload> where user_name='<用户>'%23`，再访问正常授权链接触发服务端读取 token（原文该步未打通，属未验证方向）。
5. 从读出的 token 反序列化结果中提取 access token 值/用户信息，评估越权访问。

## PoC

```http
POST /show_client<id> HTTP/1.1
Host: target:30002
Cookie: JSESSIONID=<业务端普通账号会话>
Content-Type: application/x-www-form-urlencoded

client_id=62608e08adc29a8d6dbc9754e659f125'union select hex(token),"1",'1','4','1','6','7',"9","99",'1','9' from oauth_access_token where user_name='cxc' limit 1,1%23
```

响应中 `client_id:` 后回显 `ACED0005...` 开头的十六进制序列化 token（原文截图）。堆叠改写形态：

```http
client_id=<合法值>';update oauth_access_token set token=0xacedxxxx where user_name='cxc'%23
```

说明：占位符、列数与路径按原文整理；堆叠 update + 反序列化 RCE 在原文未成功，仅作方向记录，未在本机执行。

## 变体与关联

- **入口链**：攻击者先用 redirect_uri `%ff@` 绕过拿到管理员会话，再从后台链接进入本接口，见 [[web-generic-oauth-redirect-uri-percent-ff-userinfo-host-bypass]]。
- **OAuth token 存储反序列化**：配置为 `JdbcTokenStore` 时，从 `oauth_access_token.token` 读取 Java 序列化对象是已知反序列化落点；ysoserial `SpringJndiWithJtaTransactionManager` 依赖 `javax.transaction-api`，但原文 LDAP 未打通、未验证 RCE。
- **同类注入面**：Spring OAuth 其他按 id 查询的接口（客户端、token、approval）都可能复现，见 [[web-generic-sqli-union-seven-step-extraction]] 的通用 union 取数手法。
- **边界**：参数化查询、union 列数校验、数据库账号只读/禁止多语句、或 token 列加密/签名时失效。

## 检测与防御

- **检测**：`client_id` 等查询参数出现 `union/select/;update/hex(` 等关键字；同一账号短时间读取大量 `oauth_access_token` 记录；数据库出现对 token 列的 UPDATE 与随后 OAuth 反序列化错误。
- **防御**：所有查询参数化（PreparedStatement），禁止字符串拼接；数据库账号最小权限（业务账号不读 token 表、不允许多语句）；token 改为 JWT/加密且带签名，不以 Java 原生序列化持久化；启用 JEP 290 `jdk.serialFilter` 限制可反序列化类。
