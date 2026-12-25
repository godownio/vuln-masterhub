---
id: web-generic-auth-cookie-fastadmin-keeplogin-token-md5-forgery
title: FastAdmin keeplogin 自动登录 Cookie 可离线伪造：md5(md5(id).md5(keeptime).md5(expiretime).token) + X-Forwarded-For 伪造登录 IP 接管管理员
type: scenario
domain: web
path: web/generic/auth/cookie
technique: fastadmin-keeplogin-cookie-forgery
tags:
- php
- fastadmin
- thinkphp
- cookie
- auth
- session-forgery
- admin-takeover
- token
cve: []
severity: high
confidence: high
status: verified
affected_versions: <= V1.0.0.20191212_beta
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V982
  verified_at: '2026-11-20T23:33:32+08:00'
  notes: 已对照原文核对：autologin的md5(md5(id).md5(keeptime).md5(expiretime).token)校验、Cookie结构与刷新、X-Forwarded-For伪造loginip、id=1自动登录实测均与原文一致；示例key已本地复算得1fe1e4fc538e66089c4e24ed3b8e4c8c；影响版本取原文首部标注V1.0.0.20191212_beta及以下；PoC未实际执行
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-fastadmin-keeplogin-token-md5-forgery/
draft: false
kb_aliases:
- FastAdmin 自动登录伪造
- FastAdmin keeplogin
- FastAdmin autologin
- FastAdmin 记住我 Cookie
- fa_admin token 伪造
- FastAdmin 管理员接管
---

## 一句话结论

FastAdmin 的“记住我”Cookie `keeplogin=id|keeptime|expiretime|key` 中，`key` 只是 `md5(md5(id) . md5(keeptime) . md5(expiretime) . token)`，唯一的秘密是 `fa_admin` 表里的管理员 `token`；一旦通过 SQL 注入或数据库泄露拿到某管理员的 `id` 与 `token`，攻击者可离线算出 key 并自设未来的 `expiretime` 构造 Cookie，再借 `X-Forwarded-For` 伪造 `request()->ip()` 满足登录 IP 校验，在不知道密码的情况下被 `autologin()` 直接写成管理员会话。

## 原理

- **触发点**：后台登录控制器 `application/admin/controller/Index.php` 在已登录判断前执行 `if ($this->auth->autologin()) { $this->redirect($url); }`，即任何访问后台首页且未登录的请求都会先尝试自动登录。
- **Cookie 结构与校验**：`Auth::autologin()` 从 `Cookie::get('keeplogin')` 取值，按 `|` 分割为 `$id`、`$keeptime`、`$expiretime`、`$key`；要求四者非空且 `$expiretime > time()`；`Admin::get($id)` 取管理员记录并要求存在且 `token` 非空；然后校验：
  `$key != md5(md5($id) . md5($keeptime) . md5($expiretime) . $admin->token)`。
- **为什么可伪造**：签名拼接的四个输入里，`id`、`keeptime`、`expiretime` 完全由攻击者自选（`expiretime` 取未来时间即可），唯一的秘密 `token` 是 `fa_admin` 表中的普通字段——不是独立于数据库的服务端密钥，也没有 HMAC 密钥。SQL 注入读 `fa_admin`、数据库备份/配置泄露、日志泄露都能拿到 token，攻击者因而可以在本地离线计算出合法 key，不存在签名密钥不可得的问题。
- **IP 校验可绕过**：校验还要求 `$admin->loginip == request()->ip()`。`loginip` 同样能从 `fa_admin` 读出；而 ThinkPHP 的 `request()->ip()` 会信任 `X-Forwarded-For`/`X-Real-IP` 等客户端头（原文实测用 `X-Forwarded-For` 伪造成功），所以“IP 绑定”并不构成额外保护。
- **登录效果**：校验通过后代码执行 `Session::set("admin", $admin->toArray())` 并用 `$this->keeplogin($keeptime)` 刷新 Cookie——直接建立管理员会话，不经过口令校验；随后可正常访问该管理员有权访问的全部后台功能。
- **与加密签名的差别**：这不是“破解哈希”，而是把签名算法的所有输入都变成可获知/可控制的值；即使 token 是随机 UUID，只要被读出（本链前置的 SQL 注入即负责读出），伪造就是确定性的。
- **版本说明**：原文标注影响版本为 V1.0.0.20191212_beta 及以下，并在该版本上完成实测（构造 Cookie 后用 id=1 管理员自动登录成功）。

## 触发条件

- 目标为使用上述 `autologin()` 逻辑的 FastAdmin（原文测试 <= V1.0.0.20191212_beta）。
- 已获得某个管理员的 `id` 与 `token`（如通过 `Ajax::weigh` SQL 注入读 `fa_admin`、数据库配置/备份泄露等）；该管理员 `token` 非空。
- 目标的 `request()->ip()` 信任 `X-Forwarded-For` 等头，或攻击者与管理员同出口 IP。
- 攻击者可向目标域写入 `keeplogin` Cookie（直接 Cookie 编辑/浏览器开发者工具/脚本请求均可）。
- 自设的 `expiretime` 必须是未来 Unix 时间戳；`keeptime` 任意非空（秒）。

## 利用步骤

1. 通过 SQL 注入（见 [[web-generic-sqli-fastadmin-ajax-weigh-table-param-injection]]）或其他数据库读取手段，取得 `fa_admin` 中目标管理员的 `id`、`token`、`loginip`；优先选 `token` 非空、权限最高的账号（通常是 id=1）。
2. 自选 `keeptime`（如 `86400`）与未来的 `expiretime`（Unix 时间戳）。
3. 计算 `key = md5(md5(id) + md5(keeptime) + md5(expiretime) + token)`（前三项是各字段的 md5 十六进制串，token 用原值拼接）。
4. 构造 Cookie 值 `keeplogin=<id>|<keeptime>|<expiretime>|<key>`。
5. 请求后台入口/首页并带上该 Cookie；若请求 IP 与 `loginip` 不一致，添加 `X-Forwarded-For: <loginip>`（或按目标 ThinkPHP 配置使用 `X-Real-IP`/`Client-IP`）。
6. 验证 `autologin()` 通过：响应重定向到后台并建立会话，页面显示对应管理员已登录（原文用 id=1 的 admin 账号验证）。
7. 用管理员权限继续后台操作（如权限规则代码注入、上传等 getshell 路径），测试后清理 Cookie 与会话痕迹。

## PoC

已知 `id=1`、`token=43e78cd9-b16b-4f27-9648-d60fd0e9b464` 时的 key 计算：

```python
import hashlib
_id, keeptime, expiretime = '1', '86400', '1601902475'   # expiretime 需取未来时间
token = '43e78cd9-b16b-4f27-9648-d60fd0e9b464'
m = lambda s: hashlib.md5(str(s).encode()).hexdigest()
key = m(m(_id) + m(keeptime) + m(expiretime) + token)
print(f"{_id}|{keeptime}|{expiretime}|{key}")
# 1|86400|1601902475|1fe1e4fc538e66089c4e24ed3b8e4c8c
```

请求：

```http
GET /<后台入口>.php/index/index HTTP/1.1
Host: target
Cookie: keeplogin=1|86400|1601902475|1fe1e4fc538e66089c4e24ed3b8e4c8c
X-Forwarded-For: 192.168.0.100
```

`X-Forwarded-For` 的值需等于目标管理员在 `fa_admin.loginip` 中的记录；`1601902475` 为原文示例时间，复现时换成当前时间之后的戳。

## 变体与关联

- **token 来源变体**：除本链的 SQL 注入外，`application/database.php` 配置泄露后直连数据库、数据库备份/同步文件、`fa_admin` 导出数据等都能提供 id/token/loginip；凡能读 `fa_admin.token` 的场景都可接本卡。
- **IP 校验变体**：若目标 ThinkPHP 关闭了代理头信任，需在管理员常用出口 IP 下发起请求，或先通过其它途径改变 `loginip`；某些部署还会信任 `Client-IP` 等非常见头，可枚举测试。
- **前置链**：[[web-generic-sqli-fastadmin-ajax-weigh-table-param-injection]]（低权限后台 SQL 注入读 fa_admin token/loginip）。
- **同产品关联**：[[web-php-file-inclusion-fastadmin-lang-traversal-database-admin-takeover]]（未授权读库配置后改密文登录）、[[web-php-rce-fastadmin-auth-rule-condition-code-injection-webshell]]（后台规则条件写 WebShell）、[[web-generic-file-upload-fastadmin-chunkid-traversal-webshell]]（前台分片上传）。
- **同类 Cookie 伪造**：[[web-generic-auth-cookie-dedecms-member-index-uid-md5-oracle]]（从业务侧泄露 md5 签名材料伪造 Cookie）、[[web-generic-auth-kyxscms-cookie-data-auth-sign-forgery]]（签名不含密钥可重算）。

## 检测与防御

- **检测**：`keeplogin` Cookie 的 `expiretime` 明显远期、`keeptime` 与实际登录习惯不符、`key` 与正常登录生成值长度/格式异常；登录请求携带 `X-Forwarded-For`/`X-Real-IP` 且与真实来源不一致；无口令校验却出现 `admin` 会话；同一 `token` 在短时间内被用于重建 Cookie 或来自多个 IP。
- **防御**：`autologin` 改用带独立服务端密钥的 HMAC（`hash_hmac('sha256', ..., secret)`），secret 不能存在 `fa_admin` 表里；`token` 在改密、登录、权限变更后轮换；IP 校验使用 `REMOTE_ADDR` 而非可伪造的转发头；`keeplogin` 绑定 UA/设备指纹并限制有效期；修复 SQL 注入入口、禁止数据库账号读取 `fa_admin.token`（最小权限）；管理员强制 MFA。
- **应急**：立即批量重置 `fa_admin.token`（等同于吊销所有自动登录 Cookie）、重置管理员口令并使会话失效；排查 `fa_admin` 读取来源（如 `ajax/weigh` 注入请求）、后台登录日志中的异常 IP 与 `fa_admin_log` 操作；检查是否已被写入 WebShell 或新增管理员。
