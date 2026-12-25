---
id: defense-hardening-django-owasp-top10-baseline-settings
title: Django OWASP Top 10 加固基线：ORM/execute 参数化、HTTPS 与安全 Cookie、PBKDF2 哈希、sensitive_variables、permission_required、DEBUG=False、模板自动转义、XML 禁 DTD、序列化校验与安全日志
type: scenario
domain: defense
path: defense/hardening
technique: django-owasp-top10-hardening-baseline
tags:
- django
- python
- web
- hardening
- owasp
- settings
- sql-injection
- xxe
- logging
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1330
  verified_at: '2026-12-16T19:38:52+08:00'
  notes: 已对照原文(译自 nvisium 博客)全文逐条核对 A1-A10：ORM/create 与 cursor.execute(%s 不加单引号)、auth/contenttypes 与 Session/AuthenticationMiddleware、PASSWORD_HASHERS 默认 PBKDF2、SECURE_SSL_REDIRECT/SESSION_COOKIE_SECURE/CSRF_COOKIE_SECURE、sensitive_variables、Django 2.2 XML 解析器禁 DTD、permission_required/login_required/django-guardian、DEBUG=False、模板自动转义、序列化字段校验、依赖扫描、DEBUG=False 时 ERROR/CRITICAL 邮件与 django.security.* 日志，均与原文一致。原文未声明组件受影响版本(Django 2.2 为示例)，未设 affected_versions 正确；无 sources/source_url 字段，domain 与 path 首段一致，未含赛事名。
url: /docs/defense/hardening/defense-hardening-django-owasp-top10-baseline-settings/
draft: false
kb_aliases:
- Django 加固
- Django OWASP Top 10 防御
- Django 安全配置清单
- Django ORM 参数化
- cursor.execute %s 不加引号
- sensitive_variables 脱敏
- SECURE_SSL_REDIRECT
- SESSION_COOKIE_SECURE
- CSRF_COOKIE_SECURE
- PASSWORD_HASHERS PBKDF2
- permission_required
---

## 一句话结论

对照 OWASP Top 10（2017）梳理 Django 2.2 的默认防护与需手动开启的加固项：ORM 自动参数化与 `cursor.execute` 的 `%s` 不加引号防注入、`django.contrib.auth`/SessionMiddleware 与 HTTPS 安全 Cookie、`PASSWORD_HASHERS`（默认 PBKDF2）与 `@sensitive_variables`、`@permission_required`/`@login_required`、`DEBUG=False`、模板自动转义、XML 解析器禁 DTD、序列化字段校验、依赖扫描、`django.security.*` 日志。

## 原理

- **A1 注入**：Django 内置 ORM 对参数做参数化/转义（`Person.objects.create(first_name=request.user.first_name, ...)` 中的参数会被转义），从数据层避免 SQL 注入。必须写原始 SQL 时用 `connection.cursor()` + `cursor.execute("INSERT ... VALUES (%s, %s)", [param1, param2])` 同样参数化——但格式说明符 `%s` 绝不能加单引号（写成 `'%s'` 只是字符串拼接，不会执行参数逃逸，反而引入注入）。
- **A2 认证失效**：`django.contrib.auth` 提供认证、授权与会话管理：`settings.py` 的 `INSTALLED_APPS` 加 `django.contrib.auth`、`django.contrib.contenttypes`，`MIDDLEWARE` 加 `django.contrib.sessions.middleware.SessionMiddleware`、`django.contrib.auth.middleware.AuthenticationMiddleware`。框架不自带密码强度检查、登录尝试限制、双因素认证，需第三方包或自建。
- **A3 敏感数据泄露**：`PASSWORD_HASHERS` 指定密码哈希算法（默认 PBKDF2，可在列表追加其他算法校验历史旧密码）；`SECURE_SSL_REDIRECT = True` 把 HTTP 全量重定向到 HTTPS，`SESSION_COOKIE_SECURE = True` 使会话 Cookie 仅经 HTTPS 发送，`CSRF_COOKIE_SECURE = True` 使 CSRF 令牌仅经 HTTPS 发送；`@sensitive_variables('first_name', 'last_name', 'credit_card', 'ssn', ...)` 修饰器阻止敏感变量值出现在错误报告/回溯中（函数内全部变量敏感时可不带参数）。
- **A4 XXE**：Django 2.2 的 XML 反序列化器不允许 DTD、外部实体或实体扩展，因此本身不易受 XXE；但应用若用第三方库解析 XML，很多默认不做防护，需单独确认。
- **A5 访问控制中断**：`django.contrib.auth` 在 `INSTALLED_APPS` 时自动为每个 Model 生成 add/change/delete/view 权限，可给用户分配 `appa.create_blogpost` 等；视图加 `@permission_required('appa.delete_blogpost')` 防越权删除，`@login_required` 防止未认证访问；`django-guardian` 可扩展对象级权限。
- **A6 安全配置错误**：至少 `DEBUG = False`（错误配置致敏感数据暴露、访问控制失效、XSS，详见原系列第二部分）。
- **A7 XSS**：Django 模板在输出前转义特殊字符——`render(request, 'welcome.html', context)` 传变量，模板里 `{{ first_name }}` 会自动转义。
- **A8 不安全反序列化**：Django 自带序列化框架反序列化时校验字段必须存在于模型上，不匹配即抛错（框架提供的唯一保护）；不要接受不可信来源的序列化数据，pickle/第三方库风险需另行控制。
- **A9 已知漏洞组件**：撰写时 Django 2.2 无已知漏洞；应用常引入第三方库，应用依赖扫描工具检查已知漏洞包并及时更新。
- **A10 记录与监控**：默认用 Python logging；`DEBUG` 关闭时 Django 把 `ERROR`/`CRITICAL` 日志邮件发给站点管理员；应进一步配置日志并启用 `django.security.*` logger。

## 触发条件

- 适用场景：Django 应用上线前按 OWASP Top 10 做安全基线自查/加固（原文以 Django 2.2 为例）。
- 应用使用 Django 模板渲染用户数据、ORM/原始 SQL、XML 或序列化、第三方依赖等对应功能。
- 需要有 `settings.py` 与视图代码的修改权限；多步认证增强需引入第三方包。

## 利用步骤

1. `settings.py`：`INSTALLED_APPS` 加入 `django.contrib.auth`、`django.contrib.contenttypes`；`MIDDLEWARE` 加入 `SessionMiddleware`、`AuthenticationMiddleware`。
2. `DEBUG = False`，并配置管理员邮箱与日志（启用 `django.security.*`），确认 `ERROR`/`CRITICAL` 会投递。
3. 设置 `SECURE_SSL_REDIRECT = True`、`SESSION_COOKIE_SECURE = True`、`CSRF_COOKIE_SECURE = True`；按合规要求配置 `PASSWORD_HASHERS`（默认 PBKDF2）。
4. 审计全部 `cursor.execute`/`raw()`：格式符 `%s` 不得带单引号，所有外部参数一律走参数列表。
5. 视图加 `@login_required`、`@permission_required('app.model.权限')`；对象级需求引入 `django-guardian`。
6. 含敏感变量的视图加 `@sensitive_variables('...')`，避免回溯/错误报告泄露。
7. 检查 XML 解析（第三方库可能允许 DTD/实体）与序列化入口（拒收不可信来源数据）。
8. 模板中不滥用 `|safe`/`autoescape off`，保持默认自动转义。
9. 用依赖检查工具扫描第三方包并升级有已知漏洞的版本。
10. 回归：逐项验证 HTTP→HTTPS 跳转、Cookie Secure 标志、无权限访问 403、越权删除被拒、DEBUG 关闭后无回溯。

## PoC

```python
# settings.py
INSTALLED_APPS = [
    ...,
    'django.contrib.auth',
    'django.contrib.contenttypes',
]
MIDDLEWARE = [
    ...,
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
]
DEBUG = False
SECURE_SSL_REDIRECT = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
PASSWORD_HASHERS = ['django.contrib.auth.hashers.PBKDF2PasswordHasher', ...]
```

```python
# 参数化原始 SQL：%s 不能写成 '%s'
from django.db import connection

def custom_sql(self, param1, param2):
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO Person (first_name, last_name) VALUES (%s, %s)",
            [param1, param2],
        )
```

```python
# 权限与敏感变量脱敏
@sensitive_variables('first_name', 'last_name', 'credit_card', 'ssn')
def save_user_info(request):
    ...

@permission_required('appa.delete_blogpost')
def delete_blog(request, blog_id):
    ...
```

## 变体与关联

- 边界（ORM 也不绝对安全）：ORM 注入面在 `extra()` 格式串、`annotate`/`order_by` 列名、`StringAgg delimiter`、`JSONField key` 等动态表达式处，见 [[web-python-framework-django-extra-format-injection-save-update-session-key]]、[[web-python-framework-django-annotate-kwargs-alias-sqli]]、[[web-python-framework-django-orderby-dot-column-sqli]]、[[web-python-framework-django-stringagg-delimiter-sqli]]、[[web-python-framework-django-jsonfield-keytransform-sqli-cve-2019-14234]]。
- 边界（DEBUG=True 的泄露代价）：[[web-python-framework-django-debug-localvars-password-hash-leak]]、[[web-python-framework-django-debug-settings-jenkins-basic-credential-leak]]。
- 关联（认证/会话加固）：[[web-python-framework-django-signed-cookies-session-forge-auth-user-hash]]（弱 SECRET_KEY 签名 Cookie 伪造）。
- 关联（Django 专项 RCE）：[[web-python-django-sql-explorer-load-extension-dll-rce]]、[[web-python-framework-django-middleware-http-cmd-backdoor]]。
- 变体（A2 增强）：密码强度策略、登录限速/锁定、2FA 等框架外能力用第三方包（如 django-axes 等）或自建。
- 变体（A9）：CI 中集成依赖漏洞扫描（pip-audit/Safety 类）与版本锁定。
- 变体（A10）：接入集中日志/SIEM，对 `django.security.*` 与 4xx/5xx 异常做告警。

## 检测与防御

- 基线审计：检查 `DEBUG`、`SECURE_SSL_REDIRECT`、`SESSION_COOKIE_SECURE`、`CSRF_COOKIE_SECURE`、`PASSWORD_HASHERS`、`ALLOWED_HOSTS` 等配置是否加固。
- 代码审计：搜索 `cursor.execute`/`raw()`/`extra(`/`annotate(` 的字符串拼接与引号包裹 `%s`；检查 `permission_required`/`login_required` 是否覆盖敏感视图；检查 `|safe`/`mark_safe` 使用。
- 依赖治理：持续扫描第三方包已知漏洞并及时升级（A9）。
- 监控：启用并集中收集 `django.security.*` 与 ERROR/CRITICAL 日志，告警异常登录与 403/500 峰值。
