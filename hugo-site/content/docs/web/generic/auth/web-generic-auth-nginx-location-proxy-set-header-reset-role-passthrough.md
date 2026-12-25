---
id: web-generic-auth-nginx-location-proxy-set-header-reset-role-passthrough
title: nginx location 自设 proxy_set_header 重置继承：服务端注入的 X-User-Role 清洗在 /admin/ 失效，客户端自带 admin 角色并借反代注入的 X-Secret 调后台
type: scenario
domain: web
path: web/generic/auth
technique: nginx-location-proxy-set-header-inheritance-reset-role-header-passthrough
tags:
- nginx
- reverse-proxy
- header-injection
- auth-bypass
- x-user-role
- proxy-set-header
- ctf
- awdp
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1048
  verified_at: '2026-12-10T16:41:26+08:00'
  notes: '已对照原文全文与全部3张图片核对：nginx server层 map+proxy_set_header X-User-Role $user_role，/admin/ location 自设 proxy_set_header X-Secret 导致继承重置；图01/02 仅带 X-User-Role: admin（客户端未提供 X-Secret）请求 /admin/raw_ask 返回200且 user 为 a:admin，证明角色头直通与反代自动注入 X-Secret，图03 /ask 渲染投毒模板回显 flag。nginx 继承规则与卡片描述一致，场景原子化，无来源/作者/URL泄漏，原文无受影响版本声明未填 affected_versions。主链 Redis 缓存投毒与既有卡 web-python-ssti-redis-prompt-cache-poison-format-globals 同链，合并判断成立。'
url: /docs/web/generic/auth/web-generic-auth-nginx-location-proxy-set-header-reset-role-passthrough/
draft: false
kb_aliases:
- proxy_set_header 继承重置
- nginx 头注入失效
- X-User-Role 直通
- 反代身份头清洗绕过
- map remote_addr 角色注入绕过
---

## 一句话结论

反代在 server 层用 `map`/`proxy_set_header` 统一覆盖客户端的身份头（非本机来源一律 `X-User-Role: guest`），但 `/admin/` location 为了注入 `X-Secret` 又写了自己的 `proxy_set_header`；nginx 的继承规则是“当前层只要定义了任意 `proxy_set_header`，就不再继承上一层的全部定义”，于是该 location 上 X-User-Role 的覆盖失效，客户端自带的 `X-User-Role: admin` 原样进入后端，而 `X-Secret` 由 nginx 自动附加，两道校验同时满足，任意远程用户获得后台能力。

## 原理

- 预期防线：server 层 `map $remote_addr $user_role { default guest; 127.0.0.1 admin; }` + `proxy_set_header X-User-Role $user_role`，试图把所有外部请求的角色统一改写为 guest，只有本机来源才拿到 admin；`/admin/` location 再 `proxy_set_header X-Secret "<常量>"`，让后端只接受经反代的后台请求。
- 失效点：nginx 文档明确 `proxy_set_header` 指令“只有当前层没有任何 proxy_set_header 定义时才从上一层继承”。`location /admin/` 为自己的 X-Secret 写了一条 `proxy_set_header`，导致 server 层的 X-User-Role 改写在该 location 内完全不生效；nginx 默认转发客户端原始请求头，攻击者自带的 `X-User-Role: admin` 就直达后端。
- 交叉放行：同一 location 注入的 X-Secret 恰好满足了应用第二道“密钥头”校验；攻击者既不需要知道该常量，也不需要本机来源，路径本身替他补齐了前提。
- 根因是“用请求头做信任边界，并假设反代会清洗它”：一旦某个 location 的配置让清洗规则断开继承，信任链就静默失效，而且从外部看请求确实经过了反代，极具迷惑性。
- 等价变体：后端服务端口直接对外暴露时，攻击者绕过反代直连后端，自行提供全部身份头，效果相同；反代层的任何头注入/覆盖只有在“后端不可直连”时才成立。
- 利用路径恰好是后台路径（如 `/admin/model_ports`、`/admin/raw_ask` 等），因为这些路径既命中注入了密钥的 location，又承载高权限功能。

## 触发条件

- 反代使用 `map`/`proxy_set_header` 按来源改写角色等身份头（server 层统一注入）。
- 某个敏感 location（如 `/admin/`）额外定义了 `proxy_set_header`（常见是注入内部密钥/转发头），从而重置继承。
- 后端应用直接信任这些身份头做鉴权，并且该 location 会被反代转发到后端（未被 deny/内部限制）。
- 客户端可以自定义同名请求头（默认 nginx 转发客户端头，未 `proxy_set_header X-User-Role ""` 清空）。

## 利用步骤

1. 审计/获取 nginx 配置，找 server 层 `proxy_set_header` 与各 location 内再次出现的 `proxy_set_header`，确认哪些路径丢失了身份头覆盖。
2. 用任意账号登录应用（若需要会话），或直接匿名请求，目标定位到重置了继承的敏感路径前缀，如 `/admin/xxx`。
3. 请求中自行添加 `X-User-Role: admin`（或目标应用期望的角色值）；`X-Secret` 等由反代注入的头无需提供。
4. 观察响应身份字段（如 `user: "<name>:admin"`）与业务结果，确认后台接口已放行。
5. 以同样方式调用其它后台接口（改配置、调试接口等），继续后续利用链。
6. 若后端端口另可直连，则跳过反代直接对后端伪造全部身份头，作为等价入口。

## PoC

```nginx
# 示意配置：server 层统一改写角色；/admin/ 为注入密钥又定义了自己的 proxy_set_header
map $remote_addr $user_role { default "guest"; "127.0.0.1" "admin"; }
server {
    listen 80;
    proxy_set_header X-User-Role $user_role;
    location /admin/ {
        proxy_pass http://localhost:8000;
        proxy_set_header X-Secret "<constant>";   # 本层有此指令 → 不再继承 X-User-Role 的改写
    }
    location / { proxy_pass http://localhost:8000; }
}
```

```http
POST /admin/model_ports HTTP/1.1
Host: target
Cookie: session=<任意已登录会话>
X-User-Role: admin
Content-Type: application/json

{"model_id": "x", "port": 6379}
```

```text
预期：经反代放行，响应身份显示 "<用户名>:admin"；X-Secret 由 nginx 的 /admin/ location 自动附加，无需攻击者提供。
```

## 变体与关联

- 变体：身份头名可为 `X-User`、`X-Role`、`X-Is-Admin`、`Remote-User` 等；应用也可能读 Cookie 里的角色，但反代清洗规则相同。
- 变体：location 内注入的不是密钥而是 `X-Forwarded-For`/`X-Real-IP` 时，同样会重置对 XFF 的清洗，可结合 IP 白名单绕过（见 [[web-generic-auth-xforwarded-for-ip-whitelist-bypass]]）。
- 变体：后端端口直连绕过整个反代，见上一挑战环境中直接访问 Flask 端口提交 X-User-Role 与 X-Secret 的形态。
- 关联：[[web-generic-auth-admin-role-header-hardcoded-secret]]（应用层信任客户端角色头，本卡是其反代侧成因）、[[web-generic-auth-connection-hop-by-hop-header-strip-default-uid]]（反代剥头导致默认 uid，同属代理与头清洗语义差）、[[web-generic-auth-header-value-equality-sole-access-gate]]（头值即门槛）。
- 边界：`/admin/` location 若同时显式重写 `proxy_set_header X-User-Role $user_role`，或入口统一 `proxy_set_header X-User-Role ""` 清空、再在可信层注入，则本绕过失效；后端若校验会话角色而非头，也不成立。

## 检测与防御

- 检测：经反代的后台请求中出现客户端提供的身份头（与反代自身注入值不一致）；同一 IP 对 `/admin/` 前缀的 403→200 变化；`user:admin` 形式的响应字段与真实会话角色不符。
- 检测（配置）：用 `nginx -T` 导出最终配置，逐个 location 检查 `proxy_set_header` 是否造成继承断链；敏感 location 若未显式清空/重写身份头即告警。
- 修复：在需要注入密钥的 location 内同时显式重写全部信任头（`proxy_set_header X-User-Role $user_role;`），或用 `proxy_set_header X-User-Role ""` 先清空再注入；更彻底的做法是后端只信任服务端会话角色。
- 加固：后端服务只监听回环/内网，禁止绕过反代直连；密钥/角色不通过客户端可见的名称传递，改用反代签名的独立票据（如带 HMAC 的内部头），后端校验签名与时效。
