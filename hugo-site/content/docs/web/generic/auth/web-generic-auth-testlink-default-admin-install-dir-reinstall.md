---
id: web-generic-auth-testlink-default-admin-install-dir-reinstall
title: TestLink 默认管理员 admin/admin 且安装目录未清理：/install/ 重装向导暴露，默认口令登录与重装接管风险
type: scenario
domain: web
path: web/generic/auth
technique: testlink-default-admin-install-reinstall
tags:
- php
- testlink
- default-credential
- installer
- reinstall
- admin-takeover
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V869
  verified_at: '2026-11-16T18:28:16+08:00'
  notes: 已对照原文与8张图片核对：安装完成页默认 admin/admin 且不强制改密、/install/ 页面仍有 New installation 入口、登录 CSRFName/CSRFToken 流程、LDAP Heavy Query 41.9 秒、init_args urldecode 与 doAuthorize 固定口令代码均一致；重装接管原文仅验证向导可达、未完整执行，severity/confidence=medium 合理。原文未给 TestLink 受影响版本区间，未设置 affected_versions。
url: /docs/web/generic/auth/web-generic-auth-testlink-default-admin-install-dir-reinstall/
draft: false
kb_aliases:
- TestLink 默认口令
- TestLink 重装漏洞
- TestLink install 目录未删除
- TestLink admin/admin
---

## 一句话结论

TestLink 安装完成后默认管理员为 `admin/admin` 且不强制修改密码，可直接登录后台；同时安装目录 `/install/` 默认不删除、也没有 `.lock` 之类的已安装标记，安装向导可被未授权再次访问，重跑安装即可重新初始化系统/覆盖管理员（原文验证到向导可达，未完整执行重装）。

## 原理

- **默认口令**：TestLink 安装成功页直接给出默认管理员账号 `admin` / `admin`，并提示登录后不强制改密；只要运维未手动修改，任何人访问 `login.php` 即可用默认口令进入管理后台。
- **安装目录未下线**：安装器没有“已安装”锁文件，安装完成后 `/install/` 目录保留且可匿名访问，页面仍显示 `New installation` 入口（原文浏览器直接打开 `http://<host>/install/` 即出现该链接）。按安装器逻辑，重装流程会重新收集数据库连接等信息并初始化库表/写入默认管理员，从而覆盖现有配置与账号。
- **为什么成立**：安全依赖部署时的人工清理，而默认部署不满足——安装器负责创建管理员，却不在完成后关闭自己，也不校验“已安装”状态；默认密码同样是最初生成后就不再强制的状态。两者叠加，未认证攻击者要么用默认口令直接登录，要么尝试重装重置管理员。
- 原文测试环境为 TestLink 1.9.20 [DEV]（PHP 7.4 + MySQL 5.7 + Apache），未给出受影响版本区间。

## 触发条件

- 目标为 TestLink，且管理员仍使用默认 `admin/admin`（或已知初始口令）。
- `/install/` 目录可从攻击面访问且无额外访问控制（默认安装即如此）。
- 登录处存在 CSRFGuard 等令牌机制时，先 GET 登录页取 `CSRFToken` 再提交（原文登录请求携带 `CSRFName/CSRFToken` 字段）。

## 利用步骤

1. 指纹识别 TestLink（登录页 `/login.php`、`/install/`、`tl_login`/`tl_password` 参数名）。
2. 尝试默认口令：GET `/login.php` 获取 CSRF token，POST `tl_login=admin&tl_password=admin&action=ajaxLogin`（带 `CSRFToken`），成功即进入管理后台。
3. 若默认口令已被修改，检查 `GET /install/` 是否仍可访问、是否提供 `New installation`；可达时按安装向导重跑（需要数据库连接信息与初始化条件），重装完成后使用安装时设置的管理员口令登录（此步原文未完整演示，现场评估）。
4. 登录后检查是否有进一步可上传/可写配置的功能扩大影响。

## PoC

```http
GET /login.php HTTP/1.1
Host: target
```

```http
POST /login.php?viewer=123&destination=1 HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

CSRFName=CSRFGuard_<随机>&CSRFToken=<从登录页获取>&tl_login=admin&tl_password=admin&action=ajaxLogin&reqURI=&destination=1
```

```http
GET /install/ HTTP/1.1
Host: target
```

## 变体与关联

- 同类“安装向导未下线/无安装锁”重装接管见 [[web-generic-auth-oa-setup-unauth-reinstall-admin-password]]（云网OA 重装后管理员口令被重置，验证完整）；本卡为 TestLink 产品实例，原文只验证向导可达。
- 通用默认口令与账号格式猜测见 [[web-generic-auth-default-password-account-format-cas-bruteforce]]、[[web-generic-auth-org-abbreviation-default-password-guess]]。
- 边界：管理员改过密码且 `/install/` 被删除/加访问控制时，本卡两条路径都不成立；重装的可行性与后果依赖安装器对已存在库表/配置的处理方式，需现场验证。
- 同文其它发现（LDAP 注入仅 Heavy Query DoS、第三方认证自动建号写入固定 MD5 口令、redirect_url 开放重定向→XSS）未达到可独立复现的最终危害或已有覆盖，不并入本卡。

## 检测与防御

- 检测：访问日志中出现对 `/install/` 的请求（尤其安装完成后）；登录请求使用 admin 默认口令；安装目录未删除、无 install.lock。
- 防御：安装完成后删除 `/install/` 或加访问控制与安装锁；首次登录强制修改默认口令并禁用默认账号口令；对管理端口做访问限制；定期扫描站点根残留安装目录/默认凭据。
