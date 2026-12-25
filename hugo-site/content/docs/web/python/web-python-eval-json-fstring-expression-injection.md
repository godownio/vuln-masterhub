---
id: web-python-eval-json-fstring-expression-injection
title: eval 解析 JSON 时的 f-string 注入：字符串值写成 f"...{__import__('os').system(...)}..." 不闭合引号即执行任意表达式（Python 3.6+）
type: scenario
domain: web
path: web/python
technique: eval-json-fstring-expression-injection
tags:
- python
- eval
- f-string
- pep-498
- code-execution
- injection
- web
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1534
  verified_at: '2026-12-22T14:45:11+08:00'
  notes: 已对照原文全文与截图 08/09/10 核对：eval 解析 JSON 返回 dict、字符串值内 f-string 注入执行 os.system 且无需闭合引号（Python 3.6+ PEP 498）、直接 f-string 执行与原文一致；与前三张 str.format 卡 sink 不同（eval 代码求值 vs format 字段遍历）。未实跑。
url: /docs/web/python/web-python-eval-json-fstring-expression-injection/
draft: false
kb_aliases:
- f-string 注入
- PEP 498 代码执行
- eval JSON f-string
- f-string 表达式求值
- PEP 498
---

## 一句话结论

Python 3.6 引入 f-string（PEP 498）后，若应用用 `eval()` 解析 JSON/字符串字面量，攻击者可在被求值的字符串值里写 f-string 表达式（`f"This is {__import__('os').system('id')} message"`），不必闭合引号或逃逸字符串，`eval` 求值时即执行任意 Python 表达式/系统命令。

## 原理

- **f-string**：`f'...{expr}...'` 在运行时对 `expr` 求值并格式化；`f'''{__import__('os').system('id')}'''` 直接执行命令（Python 3.6+，PEP 498）。
- **eval 解析 JSON 的坏习惯**：`eval('{"code":404, "info":"This is error message"}')` 返回 dict（把 JSON 当 Python 字面量求值）。
- **f-string 注入**：一旦被 eval 的字符串中含攻击者可控部分，把某个字符串值写成 f-string：`eval('{"code":404, "info": f"This is {__import__(\'os\').system(\'id\')} message"}')` → `__import__('os').system('id')` 被执行，返回值 0 被格式化进字符串 → `{'code': 404, 'info': 'This is 0 message'}`。
- **与常规 eval 注入的区别**：传统做法要闭合引号再拼代码（如 `" + __import__(...) + "`）；f-string 让攻击者在不破坏引号/字符串字面量结构的情况下插入表达式求值（类似 PHP 双引号字符串里的 `${@phpinfo()}`），更容易穿过只检查引号/括号的过滤。
- **局限（原文指出）**：Python 没有把普通字符串转成 f-string 的运行时方法——字符串必须作为代码被 eval/exec/编译（或模板）解析，f-string 才生效；因此实际利用依赖「用户可控数据进入 eval 等代码求值入口」。

## 触发条件

- 服务端 Python ≥ 3.6（PEP 498 实现）。
- 应用把用户可控内容交给 `eval`/`exec` 等代码求值入口（典型如用 eval 解析 JSON/配置/表达式）。
- 攻击者可控制被求值字符串中的某一段（如 JSON 的字符串值）。

## 利用步骤

1. 确认 eval 解析入口：提交普通 JSON（如 `{"code":404}`），观察是否被当作 Python 求值（单引号/True/None/表达式被接受）。
2. 在字符串值中注入 f-string：`{"code":404, "info": f"This is {__import__('os').system('id')} message"}`。
3. 求值后命令执行，返回值被格式化进输出；无回显时改用写文件/外带/反弹 shell 的表达式（如 `__import__('os').popen('...').read()`）。
4. 注意 JSON 传输时的引号转义；`f` 前缀须紧贴引号。

## PoC

```python
# 原文（IPython）
a = '{"code":404, "info":"This is error message"}'
eval(a)   # -> {'code': 404, 'info': 'This is error message'}

eval('{"code":404, "info": f"This is {__import__(\'os\').system(\'id\')} message"}')
# uid=0(root) gid=0(root) groups=0(root)
# -> {'code': 404, 'info': 'This is 0 message'}

# 直接 f-string 执行（原文 docker python:3.6 示例）
# python -c "f'''{__import__('os').system('id')}'''"
```

说明：原文在 Python 3.6 环境实测，未在本机复现。

## 变体与关联

- eval 注入常规手法：[[web-python-eval-exec-concat-expression-injection]]（拼接表达式 + `#` 注释截断）。
- f-string 在 eval 拼接中的另一用法：[[ctf-web-python-eval-fstring-prefix-concat-injection]]（`+f` 前缀劫持 repr 引号）。
- 同篇 Jinja2 沙盒绕过：[[web-python-ssti-jinja2-str-format-sandbox-bypass-2-8-1]]。
- 变体：`f'{...}'` 表达式内可做任意表达式（函数调用、下标、推导式）；`format`/`%` 不会产生此效果（不是 f-string）。

## 检测与防御

- 检测：请求内容中出现 `f"`、`f'`、`f'''`、`{__import__`、`os.system` 等；代码审计 `eval(` 解析 JSON 的用法。
- 防御：用 `json.loads` 代替 `eval` 解析 JSON；禁止把用户输入传入 eval/exec；必须求值时用 `ast.literal_eval`；Python 版本本身不是根因，入口才是。
