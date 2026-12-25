---
id: web-python-ssti-bottle-default-syntax-pollution-delimiter-bypass
title: Bottle SSTI 花括号被过滤：借 Python 原型链污染改写 StplParser.default_syntax 新增 [[ ]] 分隔符，并用 $ 触发源码解析绕过 { } % < > _ 字符黑名单
type: scenario
domain: web
path: web/python/ssti
technique: bottle-default-syntax-pollution-delimiter-bypass
tags:
- web
- python
- bottle
- simpletemplate
- ssti
- waf-bypass
- prototype-pollution
- pydash
- delimiter
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1040
  verified_at: '2026-12-10T12:38:47+08:00'
  notes: 已对照原文全文与全部33张图片核对：templates() 的 \n/{/%/$ 源码分支判定、StplParser.__init__ 调 set_syntax、names 五段 block_start/block_close/line_start/inline_start/inline_end、pattern_vars 与 re_split/re_tok/re_inl 编译、两 token 污染报 KeyError line_start、五段 <% %> % [[ ]] 污染成功、[[7*7]] 无 $ 报 Template not found、[[7*7]]$ 返回 49$ 均与原文及截图一致；与同系列 brace-dot-banned 的 % 行语句+getattr 路线及 pydash 污染原语卡为不同链，dedup 判 new；原文未标注版本，未填 affected_versions；仅演示到表达式求值，未复跑
url: /docs/web/python/ssti/web-python-ssti-bottle-default-syntax-pollution-delimiter-bypass/
draft: false
kb_aliases:
- bottle 渲染标识符挖掘
- StplParser.default_syntax 污染
- Bottle 语法分隔符篡改
- '[[ ]] 模板分隔符'
- pydash 原型链污染打 bottle
---

## 一句话结论

当 Bottle 应用把用户输入直接交给 `bottle.template()` 当模板源码、且路径黑名单同时禁掉 `{ } . % < > _` 时，常规 `{{ }}`、`%` 行语句、`<% %>` 全被封死；但只要应用另有一个「按点路径写属性」的原型链污染/深层设置原语（如 `pydash.set_(globals()[name], path, value)`），就可以顺 `pydash.__spec__.__init__.__globals__.sys.modules['bottle'].StplParser.default_syntax` 把模板引擎的默认分隔符改成 `"<% %> % [[ ]]"`，让 `[[ ]]` 成为新的内联表达式分隔符，再给模板串追加一个 `$` 骗过 `templates()` 的源码/文件名分流，`[[7*7]]$` 即被当模板源码求值得到 `49$`，SSTI 重新成立。

## 原理

- **入口与分流**：`/render` 里 `path` 直接进 `bottle.template(path)`。`templates()` 只在模板串含 `\n`、`{`、`%` 或 `$` 时才按「模板源码」实例化 `SimpleTemplate(source=...)`，否则把该串当作模板文件名去 `TEMPLATE_PATH` 查找。禁掉 `{ %` 后，`[[7*7]]` 会被当文件名（`Template '[[7*7]]' not found`）；追加一个不在黑名单里的 `$` 即可命中源码分支，且 `$` 在渲染后原样保留（输出 `49$`）。
- **分隔符从哪来**：`SimpleTemplate` 使用 `StplParser`；其 `__init__` 调用 `set_syntax(syntax or self.default_syntax)`，`set_syntax` 把语法串 `syntax.split()` 得到的 token 与固定名字按顺序 zip：`block_start block_close line_start inline_start inline_end`，再为每个 token 编译正则（`re_split/re_tok/re_inl`）。`default_syntax` 是 `StplParser` 的类属性，默认类似 `'<% %> % {{ }}'`——也就是说「哪种括号算模板语法」由这个可写的类属性决定，而不是硬编码。
- **污染标识符**：演示代码 `setval(name, path, value)` 执行 `obj = globals()[name]; pydash.set_(obj, path, value)`。传 `name=pydash`、`path=__spec__.__init__.__globals__.sys.modules.bottle.StplParser.default_syntax`：从 pydash 模块对象的 `__spec__` → `__init__` 函数的 `__globals__`（含 `sys`）→ `sys.modules['bottle']` → `StplParser` 类，最终写入 `default_syntax`。把值设为 `"<% %> % [[ ]]"` 后，五个 token 依次映射为 `block_start=<%`、`block_close=%>`、`line_start=%`、`inline_start=[[`、`inline_end=]]`。
- **为什么要五个 token**：第一次只把值改成 `"[[ ]]"`（两个 token）时，`dict(zip(names, tokens))` 缺 `line_start`，`set_syntax` 直接抛 `KeyError: 'line_start'`——语法串必须保持与 names 数量/顺序一致的五个空格分隔段，否则模板引擎初始化即崩。
- **为什么成立**：模板语法入口由可写类属性派生，任何能写任意属性的原语都能重配「什么字符算代码」；黑名单只按原始字符过滤，无法覆盖被框架重新定义后的等价分隔符。`_`、`.` 仍在黑名单时，后续利用还需无下划线/无点号的表达式构造（如 `getattr` 取属性、字符串下标），文章只演示到表达式求值成立。

## 触发条件

- 应用把用户输入直接作为 `bottle.template()` 首参当模板源码渲染（而非模板变量或白名单文件名）。
- 存在能按点路径写入属性的原型链污染/深层设置原语，且目标对象可达 `sys.modules['bottle']`（示例为 pydash 模块的 `__spec__.__init__.__globals__`）。
- 模板 `path` 的黑名单覆盖 `{ } . % < > _` 等字符，常规 `{{ }}`、`%`/`<% %>` 行语句、点号/下划线载荷均被封；但污染路由本身不过滤这些字符（或过滤更弱）。
- `$` 未被过滤且不会被新语法消费，可用于触发 `templates()` 的源码分支；污染请求与渲染请求可分离。

## 利用步骤

1. **定位语法标识符**：Bottle 的 `StplParser` 在 `bottle.py` 中，`default_syntax` 为其类属性；正常可用 `sys.modules['bottle'].StplParser.default_syntax` 访问，`bottle` 名字被过滤时从已导入模块的 `__spec__/__loader__.__init__.__globals__['sys'].modules['bottle']` 绕到。
2. **污染语法**：POST `/setValue?name=pydash`，JSON `{"path":"__spec__.__init__.__globals__.sys.modules.bottle.StplParser.default_syntax","value":"<% %> % [[ ]]"}`，返回 `yes`；控制台可见值已变为 `<% %> % [[ ]]`。
3. **验证渲染**：GET `/render?path=[[7*7]]$`，返回 `49$` 即模板源码求值成立（若只传 `[[7*7]]` 会因不含 `\n { % $` 被当文件名报 `Template not found`）。
4. **继续利用**：在 `[[ ]]` 内构造表达式载荷；`_`/`.` 仍被过滤时，用 `getattr(对象,'属性')`、`['键']` 等无点号写法组合出命令执行/文件读取（文章未给出最终 RCE 载荷，属后续构造）。

## PoC

```http
# 1) 污染 Bottle 模板分隔符（演示环境已放宽长度/字符限制）
POST /setValue?name=pydash HTTP/1.1
Content-Type: application/json

{"path":"__spec__.__init__.__globals__.sys.modules.bottle.StplParser.default_syntax","value":"<% %> % [[ ]]"}
# → yes

# 2) 用新分隔符渲染模板源码（$ 触发源码分支，[[ ]] 内为表达式）
GET /render?path=[[7*7]]$ HTTP/1.1
# → 49$
```

失败样本：`value` 只传 `"[[ ]]"` 会因五段 names 缺 `line_start` 触发 `KeyError: 'line_start'`；`path=[[7*7]]`（无 `$`）会报 `Template '[[7*7]]' not found`。

## 变体与关联

- [[web-python-pydash-set-attribute-path-pollution]]：本卡所依赖的污染原语（`pydash.set_` 点分路径穿过 `__spec__/__init__/__globals__` 改写模块全局与类属性）；本卡是把该原语具体落到 `StplParser.default_syntax` 上重配模板分隔符的独立利用链。
- [[web-python-ssti-bottle-brace-dot-banned-getattr-noecho-exfil]]：同属 ezdash 系列，禁 `{ } .` 时走 `%` 行语句 + `getattr` + 计时/重定向外带；本卡场景连 `% < > _` 一并禁掉，靠污染 `default_syntax` 造出 `[[ ]]` 新语法，是另一条绕过路径。
- [[web-python-ssti-bottle-unicode-octal-walrus-bypass]]、[[web-python-ssti-bottle-percent-builtins-cross-request-staging]]、[[web-python-ssti-bottle-brace-strip-percent-line-memshell]]：Bottle/SimpleTemplate 的其他字符级绕过与跨请求暂存手法，可与本卡的「语法重配置」路线对照。
- 变体：凡模板语法/转义/过滤配置存放在可写类属性或全局中的框架（如 `default_syntax`、转义函数、白名单表），只要存在任意属性写原语都可尝试同类改写；污染原语也可来自各类 Python 对象注入/属性赋值 gadget。

## 检测与防御

- 修复根因：不要把用户输入作为 `template()` 首参；模板名使用固定枚举/白名单，模板源码与模板名严格分离；修复原型链污染（`pydash.set_` 等按点路径写属性的调用要拒绝 `__globals__`、`__spec__`、`__init__` 等敏感段，键名白名单，禁止污染模块/类属性）。
- 加固：模板引擎配置（`StplParser.default_syntax` 等）启动后做完整性校验/只读化；模板渲染使用受限环境；WAF 在 URL 解码后按语义匹配并覆盖多语法入口（`[[ ]]`、`$`、`getattr` 等）。
- 检测：`/render` 类参数出现 `[[]]`、`$`、`getattr`、`__class__`、`__globals__` 等特征；污染接口出现指向 `sys.modules`/`StplParser`/`default_syntax` 的路径；同一来源先调用深层设置接口再访问模板渲染接口的异常序列。
- 说明：文章演示到 `[[7*7]]$ → 49$` 的表达式求值（SSTI 成立），未给出最终命令执行载荷；演示环境移除了部分长度/字符限制，原题受限参数长度需要按题面另行满足。
