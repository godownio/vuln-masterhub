---
id: web-python-eval-percent-c-char-blacklist-file-read
title: Flask eval 字符黑名单下的 %c 字符串构造：eval 返回路径给 open() 读出任意文件
type: scenario
domain: web
path: web/python
technique: python-eval-percent-c-char-blacklist-bypass
tags:
- python
- flask
- eval
- blacklist
- percent-c
- file-read
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1157
  verified_at: '2026-12-13T13:20:33+08:00'
  notes: 已对照原文通读全文并抽读18-22及多张跨方向截图核对；黑名单字符集、%c构造与open(eval())读文件链、parselmouth等价载荷均与原文一致；其余截图抽读确认属既有卡覆盖的标准流程
url: /docs/web/python/web-python-eval-percent-c-char-blacklist-file-read/
draft: false
kb_aliases:
- eval 黑名单 %c 绕过
- Python %c 构造字符串
- eval 返回值当文件名
- open(eval(...)) 文件读取
- 禁字母 eval 绕过
- parselmouth 生成等价 payload
---

## 一句话结论

Flask 路由把 `eval(evalme)` 的结果直接交给 `open()` 当文件名时，即使黑名单ban掉了大写字母、小写 d-z、点、斜杠、空格等符号，只要 `%`、小写 `a/b/c`、数字与括号/引号/逗号可用，就能用 `"%c%c%c%c%c" % (47,102,108,97,103)` 在运行时构造出 `/flag`；eval 返回该字符串后被 `open()` 读取并回显。

## 原理

- `eval` 对格式化表达式求值：Python 的 `%c` 格式符把整数转成对应字符，`47,102,108,97,103` 依次是 `/ f l a g`，整个表达式的结果就是字符串 `"/flag"`。
- 该表达式只含 `%`、`c`、引号、数字、括号、逗号——若黑名单是字符级正则（如禁 `[A-Zd-z\. /*$#@!+^]`），这些字符恰好未被覆盖；真正的敏感字面量（斜杠、`f`/`l`/`g` 等字母）以 ASCII 码元组形式隐藏，不出现明文。
- 入口写法是 `with open(eval(evalme), 'rb') as f`：eval 的返回值就是文件名，无需在表达式里导入 `os` 或执行命令，仅凭“构造一个字符串”即可读任意路径。
- 若需要升级为命令执行，可用同一字符构造法拼出 `__import__('os').popen('cmd').read()` 等表达式——把每个字符写成 `%c` + 码值，运算符/括号用允许的字符；字母被禁得更严时，可借助 `getattr`、`dict(...)`、`join`、`chr`、`map` 等内置组合，或用 parselmouth 一类工具在给定黑名单下自动搜索等价表达式。
- 为什么成立：黑名单按字面字符拒绝，而格式化与反射能力可以在不含被禁字符的情况下生成任意字符串；eval 的执行语义本身没有被改变。

## 触发条件

- 应用对用户可控参数直接 `eval`（Flask/脚本/命令行工具等），且无沙箱或 AST whitelist。
- eval 结果进入敏感 sink：`open()` 文件名、`include`、`exec`、命令拼接等。
- 黑名单是字符级/正则级拒绝，且未覆盖 `%`、引号、数字、括号、逗号等构造所需字符（本例还允许小写 `a/b/c`）。
- 目标文件对进程可读；有回显或可观测的副作用。

## 利用步骤

1. 探测黑名单：逐类提交单个字符，确认大写字母、小写字母范围、点、斜杠、空格等是否被拒。
2. 找可用“构造原语”：`%c` 需要的 `%` 与 `c` 是否可用；引号、数字、括号、逗号是否可用。
3. 把目标路径（如 `/flag`、`/etc/passwd`）转为 ASCII 码元组，拼成 `"%c"*N % (codes)`。
4. 提交 `?evalme="%c%c%c%c%c"%(47,102,108,97,103)`，观察 `open()` 读出的文件内容。
5. 若要 RCE，按同一方法构造导入/命令表达式，或使用 parselmouth 自动生成；先写文件/带外验证再取结果。
6. 注意请求编码：`%` 在 URL 中需写成 `%25`（或被服务端二次解码时按实际层数处理），空格/特殊字符按需编码。

## PoC

```text
GET /?evalme="%c%c%c%c%c"%(47,102,108,97,103) HTTP/1.1
Host: target
```

等价通用形式：

```python
target = "/flag"
payload = '"' + "%c" * len(target) + '"%(' + ",".join(str(ord(c)) for c in target) + ')'
print(payload)   # "%c%c%c%c%c"%(47,102,108,97,103)
```

URL 编码后 `%` 写作 `%25`：

```text
GET /?evalme=%22%25c%25c%25c%25c%25c%22%25(47,102,108,97,103) HTTP/1.1
```

## 变体与关联

- 变体：`chr()`/`bytes([...]).decode()`/`map(chr,[...])` 等其它字符构造方式；黑名单更严时用 `getattr`、`dict(join=())` 等取属性/取字符组合（自动化工具可生成）。
- 变体：eval 结果进入命令 sink 而非 open 时，同样的字符串构造可直接拼出 `os.popen(...)` 表达式，从文件读取升级为 RCE。
- 关联：[[web-python-ssti-jinja2-percent-c-char-blacklist-bypass]]（`%c` 构造在 Jinja2 模板 WAF 绕过中的同族用法，但那次是模板表达式上下文，本卡是普通 eval + `open()` 文件名）；[[web-python-django-login-eval-base64-user-input-rce]]（另一条用户输入进 eval 的链路）。
- 边界：应用改用 `ast.literal_eval`、白名单、沙箱或直接不 eval 时失效；`open` 前对路径做 basename/固定目录时只能读白名单内文件；无回显且无可观测副作用时需盲读技巧。

## 检测与防御

- 检测：请求参数出现 `%c` 重复格式串、大段数字元组、`%(` 格式化或 `chr(`/`map(chr` 组合；eval 调用点附近的异常参数；响应直接返回本地文件内容。
- 防御：禁止对不可信输入 `eval`/`exec`；只需要字面量时用 `ast.literal_eval`；把用户输入当不可信路径处理（basename、白名单扩展名、固定根目录拼接并校验 realpath）；对输入做允许列表而非黑名单。
- 加固：运行在受限沙箱/低权限进程；对 eval 类 sink 做代码审计与 RASP 告警；WAF 不能替代安全设计。
