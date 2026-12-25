---
id: web-python-framework-django-debug-localvars-password-hash-leak
title: Django DEBUG 错误页 Local vars 泄露 MongoDB 用户记录：username[] 数组参数触发未捕获异常，回显 pbkdf2 密码哈希
type: scenario
domain: web
path: web/python/framework
technique: django-debug-error-localvars-user-record-leak
tags:
- python
- django
- debug
- information-disclosure
- password-hash
- local-vars
- parameter-type-confusion
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V941
  verified_at: '2026-11-18T02:03:00+08:00'
  notes: 已对照原文与图 04 核对：POST /login.html 以 username[]=admin&password=2&vault_password=2 触发 Django 技术错误页，响应回显 MongoDB 用户记录（username lykops、contact、password、vault_password 的 pbkdf2_sha256$36000$... 哈希），与卡中 PoC/泄露内容一致。修正：原文未给出具体异常类型，标题与原理中的「TypeError」「QueryDict list 值」推断已改为「未捕获异常（原文未展开具体异常点）」。dedup_review 成立：既有 django-debug-settings-jenkins 卡泄露的是 Settings 区块第三方凭据，本卡是数组参数触发异常后 Local vars 回显数据库记录，泄露区块与触发手法不同。未验证点：错误页具体渲染区块（Local vars）为按 Django technical_500 模板与截图推断。
url: /docs/web/python/framework/web-python-framework-django-debug-localvars-password-hash-leak/
draft: false
kb_aliases:
- Django DEBUG 局部变量泄露
- username[] 数组参数触发异常
- 错误页泄露密码 Hash
- Django technical_500 Local vars
- 参数类型混淆信息泄露
---

## 一句话结论

Django 开启 `DEBUG=True` 时，向期望字符串的表单参数传入数组语法（如 `username[]=admin`）会让类型不匹配的代码路径抛出未捕获异常，技术错误页的 Traceback/Local vars 区块会把该栈帧里的局部变量（本例为 MongoDB 查出的用户记录，含 `pbkdf2_sha256` 密码哈希）原样渲染，攻击者无需登录即可离线爆破口令。

## 原理

- Django `DEBUG=True` 时异常由 `technical_500_response` 渲染，页面包含异常信息、请求信息、settings 以及每个栈帧的 Local vars（局部变量 repr）。
- 表单参数以 `username[]=admin` 的数组语法提交后，视图/表单对键名或类型未做严格校验，会走入抛出未捕获异常的代码路径（原文只展示用该方式让 Django 报错并泄露敏感信息，未展开具体异常点，异常类型随实现而定）。
- 该异常发生前的栈帧往往已经完成数据库查询；错误页把局部变量整体 repr，因此查询结果（用户文档）随 traceback 泄露，包含用户名、联系方式、密码哈希盐值等。
- 泄露的 `pbkdf2_sha256$<iterations>$<salt>$<hash>` 可用 hashcat 等离线字典/规则爆破，等价于账户凭据泄露。

## 触发条件

- 目标 Django 项目 `DEBUG=True`（lykops 默认配置即如此），且未自定义 500 处理页隐藏技术信息。
- 存在接收用户输入并随后查询用户数据的功能点（登录、用户列表等），且参数类型未先做严格校验。
- 攻击者可向该功能点发送表单/查询参数，能把期望字符串的参数以数组语法（`name[]=`）传入。

## 利用步骤

1. 定位使用 Django 表单/参数并访问数据库的功能点（如登录 `POST /login.html`）。
2. 把 `username` 改为 `username[]=admin` 等数组形式提交，触发后端未捕获异常（原文即以此方式进入技术错误页）。
3. 阅读 500 技术错误页 Local vars，抓取泄露的用户文档与密码哈希。
4. 用 hashcat 对 `pbkdf2_sha256$...` 做离线爆破，取得明文口令后登录。

## PoC

```http
POST /login.html HTTP/1.1
Host: target:8000
Content-Type: application/x-www-form-urlencoded

csrfmiddlewaretoken=<token>&username[]=admin&password=1&vault_password=1
```

响应为 Django 技术错误页，Local vars 中出现用户记录列表（含 `password: pbkdf2_sha256$...`）。

## 变体与关联

- 同根因：[[web-python-framework-django-debug-settings-jenkins-basic-credential-leak]]（DEBUG 错误页 Settings 区块泄露第三方凭据）；本卡利用的是 Local vars 泄露数据库记录，二者同属 DEBUG 未关闭的信息泄露面。
- 触发方式变体：数组参数、超长参数、非法类型（字典/None）都可能让类型敏感代码抛异常；也可寻找本身会异常且栈帧含敏感数据的接口。
- 泄露内容变体：用户表记录、会话数据、数据库连接串、第三方 token 都可能出现在 Local vars/settings 中。

## 检测与防御

- 修复：生产环境 `DEBUG=False`，配置 `ALLOWED_HOSTS`；自定义 500 页面不渲染技术细节；日志集中化而非回显。
- 加固：所有入口参数做类型/长度校验（拒绝数组形式的标量参数）；敏感字段（密码哈希）避免出现在异常栈帧的局部变量中（查询后尽快裁剪）。
- 检测：响应中出现 `DisallowedHost`/`Traceback`/`Local vars`/`pbkdf2_sha256$` 等特征；监控大量触发 500 的数组参数请求。
