---
id: web-python-ssti-jinja2-str-format-sandbox-bypass-2-8-1
title: Jinja2 <2.8.1 沙盒绕过：模板内对字符串字面量调用 str.format 遍历对象属性泄露 __globals__，2.8.1 起抛 SecurityError
type: scenario
domain: web
path: web/python/ssti
technique: jinja2-str-format-sandbox-bypass-2-8-1
tags:
- python
- jinja2
- sandbox
- ssti
- str-format
- sandbox-escape
- information-disclosure
- web
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
affected_versions: Jinja2 < 2.8.1（原文：Jinja2.8.1 以前；2.8.1 修复）
verification:
  verified_by: verifier-V1534
  verified_at: '2026-12-22T14:45:06+08:00'
  notes: 已对照原文全文与截图 06/07 核对：SandboxedEnvironment 下 str.format 遍历 __globals__ 输出、2.8.1 修复后 SandboxedFormatter/get_field 经 _env.getattr 抛 SecurityError 的异常栈均一致；affected_versions 按原文 2.8.1 以前 设置（2.8 为测试环境版本，2.8.1 为修复版本）。与 CVE-2025-27516 attr 过滤器卡机制/版本不同。未实跑。
url: /docs/web/python/ssti/web-python-ssti-jinja2-str-format-sandbox-bypass-2-8-1/
draft: false
kb_aliases:
- Jinja2 2.8.1 沙盒绕过
- Jinja2 SandboxedEnvironment str.format 绕过
- Jinja2 格式化字符串 沙盒逃逸
- '{{ "{0.__class__.__init__.__globals__}".format(user) }}'
- SandboxedFormatter
---

## 一句话结论

Jinja2 的 `SandboxedEnvironment` 只拦截模板自身的属性访问（如 `__class__`），但在 2.8.1 之前模板内仍可对字符串字面量调用 `str.format`：`{{ "{0.__class__.__init__.__globals__}".format(user) }}` 会用 Python 原生格式化逻辑遍历传入对象的属性，绕过沙盒泄露 `__globals__`（函数所在模块的全局字典，常含 settings 等敏感配置）；Jinja2 2.8.1 修复后抛 `SecurityError: access to attribute '__init__' of 'Undefined' object is unsafe.`。

## 原理

- **沙盒的检查范围**：`SandboxedEnvironment` 对模板表达式中的属性访问（`obj.attr`）做安全检查（is_internal_attribute / is_safe_attribute），拦截 `__class__`、`__globals__` 等双下划线属性，命中则返回 `Undefined`。
- **str.format 走另一条路**：模板表达式里可以对字符串字面量调用 `.format(...)`，例如 `"{0.__class__.__init__.__globals__}".format(user)`。`str.format` 的字段解析由 Python 标准库 `string.Formatter.get_field` 完成（按 `.` 取属性、按 `[]` 取下标），完全绕开 Jinja2 的沙盒检查。
- **泄露内容**：字段 `{0.__class__.__init__.__globals__}` 从 `user` 取到 `__class__` → `__init__`（函数）→ `__globals__`（函数定义模块的全局命名空间），整个字典被渲染进模板输出（原文输出含 `__builtins__`、`env`、`User`、`__name__` 等）。
- **2.8.1 的修复**：Jinja2 在沙盒中把格式化调用改为 `SandboxedFormatter`（`jinja2/sandbox.py` 的 `format_string` → `get_field`），字段解析的属性/下标访问改走 `self._env.getattr`/`getitem`，受沙盒策略约束；访问 `__init__` 时抛 `SecurityError`（原文异常栈：`sandbox.py format_string` → `vformat` → `get_field` → `getattr` → SecurityError）。
- **危害**：SSTI 被沙盒兜底时，该绕过可读出当前环境变量/已导入的 settings 等敏感信息；若 `__globals__` 中有 os、配置或可调用对象，可进一步利用。

## 触发条件

- 应用把用户可控内容作为 Jinja2 模板渲染（或允许在模板中写表达式），并用 `SandboxedEnvironment`（或其子类）作防护。
- Jinja2 版本 < 2.8.1（2.8.1 修复）。
- 模板上下文中存在可遍历的对象（如 user 对象），且能经 `__class__.__init__.__globals__` 到达有敏感内容的模块全局。

## 利用步骤

1. 确认模板求值（`{{ 7*7 }}`）且沙盒生效（直接 `{{ user.__class__ }}` 被拦截/输出空）。
2. 用 str.format 绕过：`{{ "{0.__class__.__init__.__globals__}".format(user) }}`。
3. 渲染后输出模块全局字典，寻找 `__builtins__`、settings、os 等；按需改用 `{0.__class__.__mro__[1].__init__.__globals__}` 等取其它基类的 globals。
4. 若上下文没有 user 对象，可对模板中可用的其它对象（如 lipsum/cycler/namespace 等全局函数）做同样的格式化遍历。
5. 版本对照：2.8.1+ 抛 `SecurityError`。

## PoC

```python
from jinja2.sandbox import SandboxedEnvironment
env = SandboxedEnvironment()
class User(object):
    def __init__(self, name):
        self.name = name
t = env.from_string('{{ "{0.__class__.__init__.__globals__}".format(user) }}')
t.render(user=User('joe'))
# Jinja2 < 2.8.1：输出 __main__ 的 globals 字典（含 env、User、__builtins__ 等）
# Jinja2 >= 2.8.1：SecurityError: access to attribute '__init__' of 'Undefined' object is unsafe.
```

说明：以上为原文 Python 交互截图中的复现代码，未在本机执行。

## 变体与关联

- 后续同类：[[web-python-ssti-jinja2-attr-filter-format-sandbox-escape]]（CVE-2025-27516，Jinja2 <3.1.6 经 `|attr` 过滤器取未包装的 format 绕过沙盒）。
- 常规 Jinja2 SSTI 到 RCE：[[web-python-ssti-jinja2-flask-globals-rce]]。
- 同篇其它手法：[[web-python-ssti-django-str-format-user-password-hash-leak]]、[[web-python-eval-json-fstring-expression-injection]]。
- 变体：字段表达式可继续用 `[]` 取下标；也可用 `format_map`；对象换成上下文里任何可用对象。
- 边界：Jinja2 ≥2.8.1 的 SandboxedFormatter 使该法失效；若自定义沙盒禁用 format/format_map 亦失效。

## 检测与防御

- 检测：模板输入中出现 `.format(`、`format_map`、`__class__`、`__globals__`、`__init__` 的组合；响应中出现模块 globals 字典或 `__builtins__` 字样。
- 防御：升级 Jinja2（≥2.8.1，建议最新）；不要用沙盒渲染用户可控模板；沙盒中禁用 format/format_map 属性；模板上下文最小化，不传函数/模块/配置对象。
