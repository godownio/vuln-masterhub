---
id: binary-pwn-sandbox-escape-python-exec-substring-blacklist-space-before-paren
title: Python exec 子串黑名单绕过：函数名与 ( 之间加空格绕过 'open(' 匹配，__getattribute__('read')() 绕 'read('，__getitem__ 替代下标
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: python-exec-substring-blacklist-space-before-paren-open
tags:
- python
- pyjail
- sandbox-escape
- blacklist
- substring-filter
- whitespace
- open-read
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1308
  verified_at: '2026-12-15T20:57:32+08:00'
  notes: 已对照原文与图13-15核对 final.py 黑名单 ['eval(','exec(','open(','read(','system(','[',']']、del __base__/__subclasses__、exec 'a='+filter(input) 及 open ('/flag').__getattribute__('read')() 回显；未复跑。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-python-exec-substring-blacklist-space-before-paren/
draft: false
kb_aliases:
- open ('/flag') 空格绕过
- Python 黑名单子串绕过
- __getattribute__('read')()
- exec a= 表达式 jail
- 黑名单 open( read( 绕过
- pyjail 空格绕过
---

## 一句话结论

一个把用户表达式拼进 `exec 'a='+filter(input)` 的 Python 求值题，用子串黑名单拦截 `['eval(','exec(','open(','read(','system(','[',']']`，并在删掉 builtins 若干函数后又从 type 字典删了 `__base__`/`__subclasses__`。绕过思路是「子串匹配 ≠ 语法」：Python 允许函数名与左括号之间留空格，`open ('/flag')` 不含子串 `open(`，通过过滤后在 exec 中照样调用；读取内容用 `.__getattribute__('read')()` 避免 `read(`，`[]` 用 `__getitem__` 替代。原文最终 payload 仅一句：`open ('/flag').__getattribute__('read')()`，直接把 flag 读进结果。

## 原理

- **脆弱逻辑（原文 final.py）**：`exec 'a='+filter(input)`；`filter()` 对整串做 `if black_word in string: raise Exception("Black words")`，black_list=`['eval(','exec(','open(','read(','system(','[',']']`；`make_secure()` 已从 `__builtins__.__dict__` 删 `file/execfile/reload/__import__/eval/input`；之后 `type_dict = dictionary_of(type); del type_dict["__base__"]; del type_dict["__subclasses__"]`。结果打印为 `{"success":...,"result": "...str(a)..."}`。
- **子串黑名单绕过的核心**：过滤匹配的是字符序列 `open(`——函数名后紧跟左括号。Python 词法里名字与 `(` 之间可有空白，`open ('/flag')` 是合法调用且与 `open('/flag')` 完全等价，但字符串里没有 `open(` 四个连续字符，故黑名单不命中。
- **`read(` 的替代**：`open('/flag').read()` 一样含 `read(`；改用 `.__getattribute__('read')()` —— 字符串里是 `'read')`（引号与右括号），属性名拿到了 read 方法再调用 `()`，不含 `read(`。
- **`[]` 的替代**：`__getitem__(i)` 是等价的“下标”调用；字符串拼接（如 `'__subc'+'lasses__'`）也能让被禁的标识符不以连续子串出现。
- **`__base__` 被删的应对**：原文先试 `().__class__.__mro__.__getitem__(1)...` 一类类继承链，服务端返回 `"type object 'str' has no attribute '__base__'"` —— 因为 `make_secure` 把 type 字典里的 `__base__`/`__subclasses__` 删了（反应出题目在黑名单之外还做了属性删除）。但内建 `open` 其实还在 builtins 里（只是子串被拦），所以根本不用走子类链：空格写法直接 `open` 即可。
- **为什么成立**：过滤层与执行层对同一字符串的理解不一致——过滤按“裸字符串包含”判断，Python 按词法/语法执行，空白、引号、属性访问写法都是等价变体。只删属性不删 open、只拦 `open(` 不拦 `open (`，防护被语义等价形式绕过。

## 触发条件

- 服务端对用户输入做 `exec`/`eval`（如 `exec 'a='+expr`），过滤是字面量子串黑名单，包含带括号的调用形态（`open(`、`read(`、`system(`）或 `[`/`]` 等符号。
- 黑名单未做词法/语法归一化（不检查函数名与括号间空白、不禁止空白参数分隔），也没有 AST 白名单。
- 危险函数 `open` 等未被真正删除（只被字符串拦截）。
- 用户输入作为表达式被求值（加前缀 `a=` 仍允许表达式与函数调用）。

## 利用步骤

1. 观察报错与返回：命中黑名单抛 "Black words"；正常返回 `{"success":200,"result": ...}`。
2. 探测过滤形态：提交 `open('/flag')` → 命中黑名单；提交 `open ('/flag')` → 不再命中而正常执行。
3. 取内容：`open ('/flag').__getattribute__('read')()`,exec `a=` 后 a 即文件内容（字符串），出现在 result。
4. 若 `open` 真被删：可用 `__class__`/`__mro__`/`__getitem__` + `__subc`+`lasses__` 拼接等链恢复（注意 __base__ 已被删的边界）；或从模块/子类找内置函数。

## PoC

```text
输入 expr: open ('/flag').__getattribute__('read')()
服务端 exec: a=open ('/flag').__getattribute__('read')()
返回: {"success":200,"result":"flag{...}"}
```

```python
# 服务端 final.py 关键过滤（原文）
black_list = ['eval(','exec(','open(','read(','system(','[',']']
for black_word in black_list:
    if black_word in string:
        raise Exception("Black words")
...
exec 'a='+filter(input)
```

## 变体与关联

- pyjail 通用字符串/符号黑名单绕过原语（getattr/__getattribute__ 取属性、__getitem__ 替 []、chr/__doc__/list(dict(...)) 造字符串、装饰器代替括号等）见 [[binary-pwn-sandbox-escape-pyjail-string-token-filter-bypass]]；本卡重点在“函数名与左括号之间加空格绕过带 `(` 的子串黑名单”。
- 若过滤禁止空白/改用 token 级检查，则空格绕过失效；若 `open` 被 del，可走类继承链或利用其它未删内建。
- 同类“字符串比对 vs 语法/词法”差异也出现在 PHP 黑名单（换行/注释/空格）与 WAF 场景。

## 检测与防御

- 禁止 exec/eval 用户表达式；必须动态求值时用 AST 白名单（仅允许字面量、四则运算、白名单函数调用），并在编译前解析 token 而非匹配子串。
- 若只能黑名单，至少规范化/分词后匹配、禁止空白分隔符等价形式，并真正移除危险 builtins；不要只 `del type.__dict__['__base__']` 这类治标操作。
- 检测：表达式含 `open `、`__getattribute__`、`__getitem__`、`__subc`+`lasses` 拼接、引号参数后接 `)(` 等模式；异常表达式与 500 响应。
