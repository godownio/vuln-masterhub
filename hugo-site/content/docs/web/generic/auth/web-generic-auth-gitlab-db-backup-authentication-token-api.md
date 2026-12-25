---
id: web-generic-auth-gitlab-db-backup-authentication-token-api
title: GitLab 数据库备份泄露后复用 users.authentication_token 调 API：绕过密码 hash 破解直接以用户身份访问
type: scenario
domain: web
path: web/generic/auth
technique: gitlab-db-backup-authentication-token-reuse
tags:
- gitlab
- database-backup
- credential-reuse
- authentication-token
- api
- initial-access
- credential-access
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-22'
updated: '2026-11-22'
verification:
  verified_by: verifier-V1006
  verified_at: '2026-11-22T04:04:58+08:00'
  notes: 已对照原文核对：8000 端口目录遍历获取 3 年前 GitLab 数据库备份、备份含用户名/密码 hash/提交日志、按 Seebug paper 104 思路用数据库中的 authentication_token 作为 PRIVATE-TOKEN 调接口测试成功、密码 hash 因 ruby 生成流程未爆破而转向 token 复用均与原文一致；文末 gitlab-rake gitlab:backup:create 与备份包内容表述相符。affected_versions 未设（原文无版本信息，正确）；无 sources/source_url/文章ID；dedup top 为自身，password-grant/CVE-2023-7028 卡前置条件不同；dup-scan 无本篇 pair。未验证点：原文未给出 API 回显与字段名细节，token 列名/明文性为通行背景知识，未复跑。
url: /docs/web/generic/auth/web-generic-auth-gitlab-db-backup-authentication-token-api/
draft: false
kb_aliases:
- GitLab 备份文件 token 复用
- authentication_token 调 API
- GitLab PRIVATE-TOKEN 泄露
- users 表 authentication_token
- 数据库备份接管 GitLab
---

## 一句话结论

GitLab 的 `gitlab-rake gitlab:backup:create` 备份包内含数据库导出，`users` 表同时保存用户名、bcrypt 密码 hash 和用于 API 认证的 `authentication_token`（明文）。一旦备份文件被目录遍历/错误配置暴露，攻击者不必破解密码 hash，直接把备份里的 `authentication_token` 作为 `PRIVATE-TOKEN` 请求头调用 `/api/v4`，即以对应用户（可能是管理员）身份操作 GitLab；原文用 8000 端口目录遍历拿到 3 年前的备份，并用其中的 token 测试 API 成功。

## 原理

- **备份内容**：GitLab 备份（默认 `/var/opt/gitlab/backups/*.tar`，由 `gitlab-rake gitlab:backup:create` 生成）包含 `db/database.sql.gz`（PostgreSQL 导出）与仓库/上传等数据。`users` 表字段含 `username`、`encrypted_password`（bcrypt hash）与 `authentication_token`。
- **authentication_token 的用途**：GitLab 支持 `PRIVATE-TOKEN: <token>` 头调用 API（个人访问令牌/私有令牌机制）；`authentication_token` 列即为服务端为每个用户保存的 API token 明文。持有它即可调用该用户权限范围内的 API，无需密码或 hash 破解。
- **为什么备份泄露即接管**：密码 hash 需要爆破/彩虹表（bcrypt 成本高），而 token 是明文且直接可用；若备份中的用户是管理员，攻击者可立即创建项目、读取私有仓库、导出 CI 变量/密钥、创建新 token 或用户，把备份泄露升级为完整接管。
- **token 不随密码立即失效**：除非用户/管理员主动重置 token（或触发 token 轮换），历史备份中的 `authentication_token` 可能长期有效——原文的备份已 3 年，token 仍能通过认证。
- **获取备份的典型途径**：备份目录被 Web 服务器暴露、文件下载接口目录遍历（原文 8000 端口）、对象存储/共享目录配置错误、CI 产物泄露等。

## 触发条件

- 能读取到一个 GitLab 备份 tar（或其解压后的 `db/database.sql`），其中包含 `users` 表与 `authentication_token`。
- 对应 token 未被重置（备份越旧越可能仍有效，取决于是否轮换）。
- GitLab API（`/api/v4`）可从攻击者位置访问；token 所属用户具有足够权限（管理员最佳）。
- 目标未启用仅限 IP/时间窗的 token 策略。

## 利用步骤

1. 获取备份文件（如通过目录遍历下载 `*.tar`），解包并解压数据库导出：
   `tar xf <backup>.tar && gunzip db/database.sql.gz`。
2. 在 SQL 中定位 `users` 表，取出 `username`、`authentication_token`（可忽略 `encrypted_password`）：
   `grep -i "authentication_token" db/database.sql`，或导入临时库后 `SELECT username, authentication_token FROM users;`。
3. 用 token 调 API 验证身份与权限：
   `curl --header "PRIVATE-TOKEN: <token>" http://target/api/v4/user`。
4. 以该用户身份枚举/导出项目、CI 变量、SSH key、个人访问令牌等：
   `GET /api/v4/projects`、`GET /api/v4/projects/<id>/variables`、`GET /api/v4/user/keys`。
5. 若为管理员，可创建新管理员/令牌、修改配置或结合其它漏洞（任意文件读写）进一步控制服务器。

## PoC

```bash
# 1) 解包备份
tar xf 1610000000_2020_05_01_10.7.3_gitlab_backup.tar
gunzip -k db/database.sql.gz

# 2) 提取 token（明文列）
grep -oE "INSERT INTO users .*" db/database.sql | head
# 或导入临时库：
# psql -f db/database.sql; SELECT username, authentication_token FROM users;

# 3) 用 token 访问 API
curl --header "PRIVATE-TOKEN: <authentication_token>" http://target/api/v4/user
curl --header "PRIVATE-TOKEN: <authentication_token>" http://target/api/v4/projects
```

说明：原文在真实测试中从 8000 端口目录遍历获得 GitLab 数据库备份，并用备份中的 token 成功访问接口（原文未给出 API 回显截图与字段名细节）；未在实验环境复跑。

## 变体与关联

- 变体：备份中的 `oauth_access_tokens`、`personal_access_tokens`、CI runner token 等同样可直接复用；gitlab-secrets.json（在备份 tar 中）可用于伪造 session/解密 CI 变量。
- 关联：[[web-generic-gitlab-cve-2016-4340-stop-impersonation-root]]、[[web-generic-auth-gitlab-cve-2022-1162-omniauth-hardcoded-default-password-takeover]]、[[web-generic-auth-gitlab-cve-2023-7028-reset-email-array-takeover]]（其他 GitLab 账号接管路径）。
- 关联：[[pentest-privilege-escalation-gitlab-rails-console-admin-reset]]（拿到服务器 root 后用 rails console 重置管理员，与本卡"拿备份令牌"互补）。
- 边界：token 已被重置/轮换、备份加密且无密钥、API 仅内网可达、目标启用 IP 白名单时失效。

## 检测与防御

- 检测：Web 目录/下载接口出现 `*_gitlab_backup.tar`、`database.sql.gz` 等文件名；异常来源下载大文件；API 请求使用 `PRIVATE-TOKEN` 且来源 IP/UA 与该用户历史不符；同一 token 短时间从多地调用。
- 防御：备份目录移出 Web 根并严控权限/加密备份；定期轮换 `authentication_token`/个人访问令牌；API 限制来源网段并审计 PRIVATE-TOKEN 使用；监控目录遍历与备份文件访问；泄露后立即轮换所有用户 token、gitlab-secrets.json 与相关密钥。
