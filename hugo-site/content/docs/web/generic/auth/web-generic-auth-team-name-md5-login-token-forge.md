---
id: web-generic-auth-team-name-md5-login-token-forge
title: 登录 token 仅为队伍名 MD5（无盐）：按 md5(队名) 改写 cookie 或本地存储 loginInfo 的 team/token 即可冒充任意团队登录，读取其实例 SSH 凭据
type: scenario
domain: web
path: web/generic/auth
technique: predictable-team-name-md5-login-token-forge
tags:
- auth
- token
- md5
- predictable
- cookie
- localstorage
- impersonation
- access-token
- awd
- platform
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1283
  verified_at: '2026-12-15T03:18:40+08:00'
  notes: '已对照 content.md 与截图核对：原文『每个队伍的 cookie 居然只是队伍名的 md5』、聊天截图 token是md5、可以登录任意team、哈希工具 Pass: team2 结果 md5=60962ab1d5d11d479644b34c182ea283（实算一致）；截图展示的是 localStorage loginInfo 对象（access_token 字段），卡片已如实注明字段名以实际平台为准；实例表列名与 SSH 凭据截图一致；无比赛名；未本机复现。'
url: /docs/web/generic/auth/web-generic-auth-team-name-md5-login-token-forge/
draft: false
kb_aliases:
- md5 队名 token
- md5(team) 登录绕过
- 登录 token 可预测
- loginInfo access_token 伪造
- 无盐 md5 token 伪造身份
- AWD 平台登录任意 team
- 队伍 cookie md5
---

## 一句话结论

多队训练/AWD 平台的登录态（cookie 或 localStorage 的 `loginInfo` 对象）里的 team 与 token/access_token 字段直接对应：token 只是「队伍名」的无盐 MD5。平台记分榜公开列出所有队名，对任意队名算一次 `md5(队名)` 并把 team/token 改成目标队，服务端就按该队身份放行，可看到其靶机 IP/端口与 SSH 账号口令并直接接管。

## 原理

- **客户端可写身份**：平台把当前队伍标识与 token 放在浏览器客户端存储（cookie 或 localStorage 的 `loginInfo[team-xx]`，截图里能看到 team 与 access_token 字段），服务端按该 token 认身份。
- **token 派生可预测**：原文称“每个队伍的 cookie 居然只是队伍名的 md5”——token = md5(队名)，无盐、无服务端随机数；队名在记分榜/队伍列表里公开可见，可离线批量计算。截图中用哈希工具以 `Pass: team2` 算出 `md5 = 60962ab1d5d11d479644b34c182ea283`（即 md5("team2")），还试了 md5(md5(pass))、md5(md5(md5(pass)))、md5(unicode) 等变体来确认派生方式。
- **冒充后能看到什么**：平台面板的实例表列出 Team ID、Country、Instance Name、Out IP、Out Port、Inl IP、Inl Port、Deadline、Status 等；被冒充队伍的面板里还有靶机 SSH 账号口令（原文借此拿到了几乎所有队伍的 SSH）。原文称“可以登录任意 team”。
- **为什么成立**：身份凭据由“公开可枚举字符串 + 无盐哈希”派生，任何人都能算出与真实 token 完全相同的值；服务端只比 hash 而不校验来源/绑定。

## 触发条件

- 平台登录态（cookie 或 localStorage）携带 team 标识与不透明 token，服务端直接信任该 token。
- token 由公开可枚举字段（队名/用户名等）经无盐 MD5 生成，无随机熵/服务端签名。
- 平台提供队伍列表/记分榜等可枚举队名的入口。
- 平台面板内可看到其他队伍的实例信息（IP/端口/SSH 账号口令）等敏感数据。

## 利用步骤

1. 用自己的账号登录，DevTools → Application 查看 cookie/localStorage（如 `loginInfo[team-xx]`），记录 team 与 token/access_token 字段。
2. 从记分榜或成员/管理页面收集其他队伍名。
3. 对目标队名计算 MD5（如 `echo -n team2 | md5sum`）。
4. 把存储里的 team 改为目标队名、token 改为对应 md5（或直接改 cookie），刷新页面。
5. 以目标队身份进入平台面板，读取其实例的 IP/端口与 SSH 凭据，SSH 登录该队靶机。
6. 原文以此“拿到所有人的 ssh”。

## PoC

```text
echo -n "team2" | md5sum
# 60962ab1d5d11d479644b34c182ea283

# DevTools → Application → Local Storage / Cookies
# loginInfo[team-xx] 中的 team 与 token/access_token 字段
# 将 team 改为目标队名，token 改为 md5(目标队名) 后刷新
```

原文文字说的是“每个队伍的 cookie 只是队伍名的 md5”，截图展示的是 localStorage 的 loginInfo 对象（含 access_token 字段），具体字段名以实际平台为准。原文另用哈希工具尝试 md5(md5(pass))、md5(md5(md5(pass)))、md5(unicode) 等变体确认派生规则。未在本机复现。

## 变体与关联

- 同类「可预测 token/cookie → 任意用户登录」既有卡：[[web-generic-auth-stay-logged-in-cookie-base64-username-md5-password]]、[[web-generic-auth-cookie-fastadmin-keeplogin-token-md5-forgery]]、[[web-generic-auth-cookie-dedecms-member-index-uid-md5-oracle]]、[[web-generic-auth-yii-oa-withub-hardcoded-md5-token-arbitrary-login]]。
- 变体：token 取 md5(用户名)、md5(时间戳)、md5(md5(密码)) 等无盐/弱派生；攻击方法都是枚举公开标识 → 离线算哈希 → 替换客户端字段。
- 关联 AWD 场景卡：[[ctf-web-awd-shared-secret-batch-replay]] 等。

## 检测与防御

- 服务端不要用 `md5(公开标识)` 生成登录 token；改用带密钥的 HMAC 签名或服务端 session，token 需带随机熵、可撤销、短期有效。
- 每次请求都要校验 token 与当前身份/会话的绑定，不能只比对 hash 值；对 team 与 token 联合校验。
- 监控异常：短时间内同一浏览器/账号尝试多个 team/token 组合；平台记录 access_token 变更与登录 IP。
- 平台不要把长期 SSH 账号口令直接展示在面板里，改用每次会话签发的短时凭据；限制面板的敏感字段展示范围。
- 前端存储只是载体，安全性应完全依靠服务端校验。
