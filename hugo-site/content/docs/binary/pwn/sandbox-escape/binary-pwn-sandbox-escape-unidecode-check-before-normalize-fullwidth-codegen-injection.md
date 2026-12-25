---
id: binary-pwn-sandbox-escape-unidecode-check-before-normalize-fullwidth-codegen-injection
title: 代码生成器先按原始文本过滤再 unidecode 归一化：全角标点通过 ASCII 黑名单后被转回半角，闭合字符串注入任意 Python 语句
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: unidecode-check-before-normalize-fullwidth-codegen-injection
tags:
- python
- pyjail
- sandbox-escape
- unicode
- unidecode
- blacklist-bypass
- codegen
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1121
  verified_at: '2026-12-13T05:57:26+08:00'
  notes: 已通读原文(无图片)并核对：代码生成source中先check_for_blacklisted_symbols(原始TEXT)后unidecode.unidecode再引号拼接,顺序与卡片一致；本机以标准Text-Unidecode映射复刻该payload:全角文本不命中黑名单正则,归一化得print空串结束+globals()内置.len赋值+__import__注入序列且compile通过；原文审计钩子黑名单/长度限制细节与卡内关联描述一致；无比赛名/source/版本声明；dedup无同链卡(NFKC字母卡为标识符层不同手法)
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-unidecode-check-before-normalize-fullwidth-codegen-injection/
draft: false
kb_aliases:
- unidecode 绕过
- 全角标点注入
- 过滤与归一化顺序
- 全角转半角绕过黑名单
- 积木代码生成注入
- 可视化编程代码注入
---

## 一句话结论

可视化积木/代码生成器把文本块转成 Python 时，若先对**原始文本**做 ASCII 标点黑名单（如 `[!\"#$%&'()*+,-./:;<=>?@[\\\]^_`{|}~]`），之后才调用 `unidecode.unidecode(text)` 归一化并拼进引号字符串，攻击者可以用全角标点（`’ ）`、`（`、`＝`、`：`、`［］`、`．`、全角下划线等）通过黑名单；unidecode 会把它们转成半角 ASCII，闭合原字符串并注入任意 Python 语句，随后被 `compile`/`exec` 执行，形成代码注入原语。

## 原理

- **检查与使用对象不一致**：黑名单正则只匹配半角 ASCII 标点，`check_for_blacklisted_symbols(fields['TEXT'])` 在归一化前执行；全角 `（ ） ’ ‘ ＝ ： ［ ］ ． ＿` 等码点不命中。
- **归一化发生在检查之后**：代码生成逻辑为 `code = "'" + unidecode.unidecode(text) + "'"`，unidecode 按字符映射把全角转半角（`’`→`'`、`（`→`(`、`）`→`)`、`＝`→`=`、`：`→`:`、`［`→`[`、`］`→`]`、`．`→`.`、`＿`→`_`）。归一化后的文本里出现 `')` 等序列，原有的单引号包裹被闭合，后续内容成为可执行语句。
- **注入形态**：文本字段最终嵌入 `print(<文本>)` 一类模板；payload 以全角 `’）` 开头，归一化后成为 `')`，即 `print('')` 结束；换行后的 `globals（）［‘＿＿builtins＿＿’］．len＝lambda x： 1` 归一化为 `globals()['__builtins__'].len=lambda x: 1`，继续 `＿＿import＿＿（‘os’）．system（...）` 即执行命令；末尾用 `（‘` 补一个未闭合的 `('` 让整体语法闭合。
- **为什么是顺序问题**：如果黑名单在 `unidecode` 之后执行，注入字符会被当成半角标点拦下；"先过滤后归一化"让过滤器看到的是攻击者特意选择的等价码点，等价类变换绕过了基于字节的黑名单。
- **与审计钩子的叠加**：注入的代码仍在目标沙箱的 exec 中运行，若目标另有审计钩子，可再叠加覆盖内置函数等手段（本卡只负责代码注入原语；钩子绕过属于另一层，见关联卡）。

## 触发条件

- 应用把用户可控文本拼接生成 Python 源码并执行（可视化积木、模板代码生成、在线 Python 练习平台等）。
- 黑名单在 `unidecode`（或其他归一化：NFKC、`str.lower`、去除格式字符等）之前执行，且只覆盖 ASCII 半角子集。
- 生成器用引号包裹文本后直接进入 `compile`/`exec`，没有结构化参数化（不是 `repr`/JSON 序列化后再安全拼接）。
- 目标环境允许执行任意表达式语句（是否为受限沙箱不影响注入原语本身）。

## 利用步骤

1. 确认文本块进入代码前是否被引号包裹、是否调用 `unidecode`/`NFKC` 归一化，以及黑名单检查的顺序与字符集。
2. 用全角字符写出"闭合引号 + 语句 + 重新打开引号"的 payload，例如 `’）\n<语句1>\n<语句2>\n（‘`。
3. 语句中所有半角危险字符都换成全角等价（`=`→`＝`、`:`→`：`、括号/引号/点/下划线同理）；字符串参数用全角引号包裹。
4. 提交积木 JSON，观察服务端打印的生成代码：应为归一化后的半角 payload。
5. 若目标有额外沙箱（审计钩子等），按对应技巧叠加绕过；命令执行后用 `open`/`os.popen` 读取目标文件。

## PoC

```python
from unidecode import unidecode
import re
blacklist = r"[!\"#$%&'()*+,-./:;<=>?@[\\\]^_`{|}~]"

text = "’）\nglobals（）［‘＿＿builtins＿＿’］．len＝lambda x： 1\n＿＿import＿＿（‘os’）．system（‘dd if＝／flag’）\n（‘"
assert not re.search(blacklist, text)          # 原始文本通过黑名单（仅全角字符）
code = "'" + unidecode(text) + "'"             # 生成器实际拼接方式
print(code)                                     # 归一化后出现 ') 与 __builtins__ 等半角序列
# 生成的完整语句形如 print('') / globals()['__builtins__'].len=lambda x: 1 / __import__('os').system('dd if=/flag') / ('')
```

## 变体与关联

- Python 解释器层面的同类问题：NFKC 相似字母写 `__𝑖𝑚𝑝𝑜𝑟𝑡__` 绕过字母黑名单，见 [[binary-pwn-sandbox-escape-pyjail-nfkc-letter-lookalike-import]]、[[binary-pwn-sandbox-escape-nfkc-ast-name-decorator-cr-bypass]]；本卡是应用层 `unidecode` 对**标点**的归一化，攻击面在字符串拼接而非标识符解析。
- 归一化顺序类问题的通用模式：过滤器看到的是未归一化输入，执行器使用的是归一化输出；任何"先检查后 decode/规范化的字节类变换"都可能被等价编码绕过。
- 注入后的沙箱绕过：覆盖 `len`/`set` 等钩子依赖内置、`__loader__.load_module`+`fork_exec` 等见 [[binary-pwn-sandbox-escape-python-audit-hook-bypass]]、[[binary-pwn-sandbox-escape-python-audit-hook-load-module-posixsubprocess]]。
- 变体：全角数字/拉丁字母经归一化还原成关键字；不可见字符（零宽、格式字符）在过滤后由 `unidecode` 或 NFKC 删除，可用来拆散敏感子串。

## 检测与防御

- 代码侧：先归一化再过滤——对文本执行 `unicodedata.normalize('NFKC', s)`（并调用 unidecode）后再跑黑名单；更根本的是不要用字符串拼接生成代码，改用 AST/结构化节点生成，文本字段用 `repr()` 或参数传递。
- 输入侧：文本块只允许业务需要的字符集（白名单），拒绝非 ASCII 标点；拒绝换行。
- 检测：积木/TEXT 字段中出现全角标点、零宽字符、`unidecode` 输出与输入差异大的情况；生成代码中出现用户文本引入的 `globals()`、`__import__`、`system` 等调用。
- 沙箱侧：代码生成器与执行器分离，执行器按不可信代码对待（独立进程/容器/低权限/审计钩子只能作纵深防御）。
