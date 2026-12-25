---
id: web-generic-auth-gitlab-export-member-authentication-token-leak
title: GitLab 项目导出序列化成员 User 对象泄露 authentication_token：普通用户把管理员加入项目成员后导出 project.json 即得管理员令牌（GitLab CE/EE 8.10.3–8.10.5）
type: scenario
domain: web
path: web/generic/auth
technique: gitlab-export-member-user-authentication-token-leak
tags:
- web
- gitlab
- authentication-token
- information-disclosure
- export
- ruby
- authorization
cve: []
affected_versions: GitLab CE/EE 8.10.3–8.10.5
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1540
  verified_at: '2026-12-22T16:44:40+08:00'
  notes: 已对照原文核对：原文「漏洞影响」明确写任意用户 authentication_token 泄露影响 Gitlab CE/EE versions 8.10.3-8.10.5，affected_versions 一致；复现步骤（注册普通用户→建项目→member 添加管理员→edit project→Export project→下载导出包→project.json 含 authentication_token）、export→add_export_job→ProjectExportWorker→ExportService→project_tree_saver 调用链、json_hash_builder.rb create_model_value/parse_hash 局部变量重绑定缺陷、console 对比、官方修复（json_config_hash[current_key] 取 parse_hash 处理后的值）均与原文一致；原文未给该漏洞 CVE 编号，cve [] 正确；PoC 的 API 调用按原文 PRIVATE-TOKEN + api/v3 用法复原（PUT 修改文件参数为 v3 API 标准字段）。原文截图未下载，未实测复现。
url: /docs/web/generic/auth/web-generic-auth-gitlab-export-member-authentication-token-leak/
draft: false
kb_aliases:
- GitLab 任意用户 authentication_token 泄露
- GitLab 项目导出 token 泄露
- project.json authentication_token
- GitLab 导出 管理员 token
- GitLab 8.10.3 token 泄露
- parse_hash 局部变量 导出 token
---

## 一句话结论

GitLab CE/EE 8.10.3–8.10.5 的项目导出会把项目成员的完整 User 对象（含 authentication_token）序列化进 project.json；普通用户注册后创建项目、把管理员加为项目成员，再导出项目并下载导出包，即可从 project.json 中读到管理员的 authentication_token，用它在 API 中以管理员身份操作。

## 原理

- **导出流程**：ProjectsController#export → Project#add_export_job → ProjectExportWorker（Sidekiq）→ Projects::ImportExport::ExportService#execute 逐个 saver 生成导出文件，其中 project_tree_saver 负责生成 project.json。
- **关键缺陷**在 `lib/gitlab/import_export/json_hash_builder.rb`：`create_model_value(current_key, value, json_config_hash)` 里先 `parsed_hash = { include: value }`，再调用 `parse_hash(value, parsed_hash)`；`parse_hash` 内部的 `parsed_hash = { include: hash_or_merge(value, hash) }` 只重新绑定了 parse_hash 自己的局部变量，调用方的 `parsed_hash` 不变。于是 `json_config_hash[current_key]` 始终是 `{ include: value }`（完整对象），而不是 `{include: {user: {only: [:id, :email, :username]}}}` 这种裁剪后的字段白名单。
- **结果**：导出 User 模型（项目成员、author 等）时执行的是 `user.as_json`（全字段），包含 `authentication_token`。原文在 gitlab-rails console 对比：`parsed_hash={:include=>:user}` 的输出等同于 `user.as_json()`、含 authentication_token；而经 parse_hash 处理后的 hash 输出等同于 `user.as_json(only: [:id, :email, :username])`。
- **利用面**：任意普通用户可创建项目并把管理员加为项目成员，导出后 project.json 含管理员 authentication_token；GitLab API 用 `PRIVATE-TOKEN` 头即可代表该用户操作（管理员权限）。
- **官方修复**：让 `json_config_hash[current_key]` 取 `parse_hash()` 处理后的值（字段白名单生效）。
- **影响版本**：GitLab CE/EE 8.10.3–8.10.5（原文明确）。

## 触发条件

- 目标为 GitLab CE/EE 8.10.3–8.10.5。
- 攻击者可注册普通用户并创建项目（或已有普通账号）。
- 能把管理员（或目标高权限用户）加入项目成员。
- 能导出项目并下载导出包（下载链接发到注册邮箱，或页面 Download export）。

## 利用步骤

1. 注册普通用户，创建一个新项目。
2. 在项目的 member 选项中添加管理员到项目中。
3. 点击 edit project → Export project，等待几分钟，到注册邮箱看下载地址或刷新页面，点击 Download export 下载导出包。
4. 解压导出包，查看 project.json 中项目成员（管理员）的 authentication_token。
5. 用该 token 调 GitLab API（如 `curl -H "PRIVATE-TOKEN: <token>" http://domain/api/v3/projects`）以管理员身份操作。
6. （原文探讨）拿到管理员 token 后可经 API 修改项目仓库文件（如 PUT 更新 README.md）留下后门；作者指出该方式需等待开发者下一次更新，攻击时间跨度长。

## PoC

```bash
# 1) 导出包解压后查看 project.json（成员条目中应含 authentication_token）
tar zxf export.tar.gz -C ./pkg
grep -o '"authentication_token":"[^"]*"' ./pkg/project.json

# 2) 用泄露的管理员 token 调 API
curl -H "PRIVATE-TOKEN: <ADMIN_TOKEN>" "http://domain/api/v3/projects"
curl -H "PRIVATE-TOKEN: <ADMIN_TOKEN>" "http://domain/api/v3/projects/18/repository/files?file_path=README.md&ref=master"
# 返回的 content 为 base64；修改文件用 PUT
curl -X PUT -H "PRIVATE-TOKEN: <ADMIN_TOKEN>" \
  --data "file_path=README.md&branch_name=master&content=change%20by%20notroot&commit_message=test" \
  "http://domain/api/v3/projects/18/repository/files"
```

（原文以 gitlab-ce=8.10.3-ce.1 复现，示例 token 为演示值。）

## 变体与关联

- 关联：[[web-generic-auth-gitlab-db-backup-authentication-token-api]]（数据库备份泄露后复用 users.authentication_token 调 API，同一 token 复用原语，入口不同）、[[web-generic-gitlab-cve-2016-9086-import-symlink-arbitrary-file-read]]（同篇另一漏洞：项目导入软链接任意文件读取，CVE-2016-9086）。
- 变体：导出包中的其他 User 对象（author、project_members）同样会带出 token；修复前所有经 create_model_value 导出的模型都可能带出超出白名单的字段。
- 边界：仅影响 8.10.3–8.10.5；需能把管理员加入项目成员（普通用户可添加管理员为项目成员是 GitLab 协作功能）；管理员 token 若已重置/失效则不可用。

## 检测与防御

- 升级到修复版本；官方修复为让 json_config_hash[current_key] 获取 parse_hash() 处理后的值（字段白名单生效）。
- 导出内容严格按字段白名单序列化，禁止序列化 authentication_token 等敏感字段；导出前对敏感属性脱敏。
- 审计：检查导出包 project.json 是否含 authentication_token/password 等敏感字段；监控普通用户将高权限用户加入项目并立即导出的行为。
- 凭据：API token 应可轮换与撤销；发现泄露后重置 token。
