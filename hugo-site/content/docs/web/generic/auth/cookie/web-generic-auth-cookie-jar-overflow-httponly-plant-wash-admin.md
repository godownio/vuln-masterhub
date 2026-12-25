---
id: web-generic-auth-cookie-jar-overflow-httponly-plant-wash-admin
title: Bot XSS 下 Cookie Jar 溢出驱逐 httpOnly cookie：植入 authorization 值被服务端会话写回洗白为 admin，绕过双 cookie 分离鉴权
type: scenario
domain: web
path: web/generic/auth/cookie
technique: cookie-jar-overflow-httponly-overwrite-auth-wash
tags:
- cookie
- httponly
- xss
- bot
- auth-bypass
- cookie-overflow
- flask
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1139
  verified_at: '2026-12-13T09:23:54+08:00'
  notes: 已对照原文与图片证据核对：/messages 与 /flag 源码证实 authentication 查非 admin 用户、is_admin(authorization) 查 admin 的分离校验，XSS 载荷先 700 次写 cookie 驱逐 httpOnly 再植入 authorization 并跳 /logout，最终携带双 cookie 访问 /flag 成功（FakeFlag 为未注入 flag 所致）。洗白写库代码原文未展示，卡已标 medium 并如实注明；PoC 已修正过期清理的 cookie 名与首轮注入一致。
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-jar-overflow-httponly-plant-wash-admin/
draft: false
kb_aliases:
- Cookie Jar 溢出
- cookie 炸弹驱逐 httpOnly
- 覆写 httpOnly cookie
- 700 个 cookie 溢出
- cookie 洗白
- bot XSS 鉴权绕过
---

## 一句话结论

当管理端 bot（无头浏览器）存在存储型 XSS、鉴权 cookie 设为 httpOnly 且服务端按"cookie 值查库"做双重校验（authentication 须为非 admin 用户、authorization 须命中 admin）时，可用 Cookie Jar 溢出：批量写 cookie 触发浏览器 LRU 驱逐把 httpOnly 的 authorization 挤出、再写入攻击者选定的同名值；bot 以 admin 身份重新登录/回复时服务端把该值写回 admin 记录（洗白），攻击者随后携带自己的 authentication 与洗白后的 authorization 即可通过分离校验。

## 原理

- **JS 改不了 httpOnly，但能让浏览器自己丢掉它**：浏览器对单域 cookie 的数量/总容量有上限（Chrome 单域约 180 个），超限按 LRU 驱逐。循环写数百个短 cookie 把 jar 填满，httpOnly 的授权 cookie 会被迫淘汰；随后用过期时间清掉这些临时 cookie 腾出空间，再用 `document.cookie` 写入同名 cookie——此时浏览器里已不存在 httpOnly 同名项，写入成功。
- **洗白的来源**：服务端登录/会话流程会把请求携带的 cookie 值绑定回用户记录（数据库按 cookie 值做身份索引）。被植入的 authorization 值随 bot 的 admin 会话提交后，admin 记录中的 authorization_cookie 被改写为攻击者选定值。
- **分离校验被同时满足**：目标路由要求 `authentication` 对应非 admin 用户（防 admin 自己拿 flag）且 `authorization` 经 `is_admin()` 查询命中 admin。攻击者用自己注册账号的 authentication（非 admin 通过）+ 洗白后的 authorization 值（命中 admin 通过），两条腿同时成立。
- **为什么必须溢出**：httpOnly 只屏蔽 JS 读写，不阻止浏览器按容量策略淘汰；bot 浏览器里没有人工干预，XSS 是唯一入口。

## 触发条件

- admin bot 会渲染用户内容（存储型 XSS）且使用真实浏览器会话；
- 鉴权 cookie 为 httpOnly，服务端把 cookie 值当作数据库查询键/身份绑定；
- 存在将请求 cookie 写回用户记录的登录/会话更新逻辑（否则洗白不成立）；
- 敏感路由采用"非 admin 身份 + admin 权限"分离校验。

## 利用步骤

1. 注册普通账号，确认自己的 authentication cookie 可用；向 admin 发送带 XSS 的消息。
2. XSS 执行 Cookie Jar 溢出：写 ~700 个临时 cookie 驱逐 httpOnly 项，过期清理后写入 `authorization=<选定值>`，并跳转 `/logout` 促使 bot 重新登录/回复。
3. bot 携带植入的 cookie 走 admin 会话流程，服务端把 `<选定值>` 绑定进 admin 记录（洗白）。
4. 攻击者本地以自己的 authentication cookie + `authorization=<选定值>` 访问敏感路由，通过 `username != admin && is_admin(authorization)` 校验。

## PoC

```javascript
// 在 admin bot 中执行的 XSS 载荷（简化）
function overflow() {
  for (let i = 0; i < 700; i++) document.cookie = `${i}=${i}; path=/;`;
  for (let i = 0; i < 700; i++)
    document.cookie = `${i}=; expires=Thu, 01 Jan 1970 00:00:00 UTC; path=/;`;
}
if (document.cookie.indexOf("attacked=") === -1) {
  overflow();
  document.cookie = "authorization=attacker_chosen_value; expires=Thu, 01 Jan 2025 00:00:01 GMT; path=/";
  document.cookie = "attacked=yes; path=/";
  window.location = "/logout";   // 促使 bot 重新登录，将植入值写回 admin 记录
}
```

洗白完成后，浏览器/脚本中带 `authentication=<自己的值>; authorization=attacker_chosen_value` 请求敏感路由即可。

## 变体与关联

- Cookie Jar 溢出本身是通用原语：也可用于 cookie tossing、会话覆盖、让目标站点回退到未签名 cookie 等场景。
- 与"httpOnly 通过 phpinfo/其他端点泄露"的区别：本卡不读取原 cookie，而是让其被浏览器淘汰后用同名新值替换。
- 若服务端不把请求 cookie 写库，植入值不会被洗白，此链不成立；可转而寻找会话固定/登录后不轮换 cookie 等其他缺陷。

## 检测与防御

- 鉴权不要用"cookie 值直接查库"作为身份索引；使用服务端会话（签名 session id），cookie 仅作载体。
- 登录成功时轮换会话标识，忽略客户端已存在的同名 cookie；敏感权限从服务端会话读取而非请求字段。
- bot/无头浏览器隔离运行：独立浏览器配置、仅访问目标站点、限制 cookie 数量；对用户内容做严格转义防 XSS。
- 监控异常的大量 Set-Cookie/document.cookie 行为不可行（客户端侧），重点放在消除 XSS 与改造鉴权模型。

> 说明：该链未给出把 cookie 写回数据库的会话代码，洗白步骤依据场景描述与最终成功访问敏感路由的截图，confidence 定为 medium；不同浏览器 cookie 上限有差异，PoC 的 700 次写入为经验值。
