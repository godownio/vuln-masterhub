---
id: web-java-expression-ognl-blacklist-character-valueof-double-eval
title: OGNL 黑名单绕过：@Character@valueOf 拼字符 + @ognl.Ognl@getValue 二次求值执行构造出的表达式
type: scenario
domain: web
path: web/java/expression/ognl
technique: ognl-blacklist-character-construction-double-evaluation
tags:
- java
- ognl
- expression-injection
- waf-bypass
- blacklist-bypass
- double-evaluation
- character-construction
- rce
- ctf
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1125
  verified_at: '2026-12-13T06:42:23+08:00'
  notes: 已对照原文与11张图片核对；黑名单集合与文中一致，文中完整 payload 逐字符解码即 (#a = @Runtime@getRuntime().exec(\"calc\")) 后经 @ognl.Ognl@getValue 二次求值，构造与卡内 PoC 一致；图06/07 显示 calc 与 readflag 结果
url: /docs/web/java/expression/ognl/web-java-expression-ognl-blacklist-character-valueof-double-eval/
draft: false
kb_aliases:
- OGNL ASCII 编码绕过
- '@Character@valueOf 构造字符串'
- Ognl.getValue 二次求值
- 双重 OGNL 绕过黑名单
- OGNL 无引号命令构造
---

## 一句话结论

当 OGNL 注入点用字符串黑名单拦截引号、反斜杠以及 `runtime/exec/java/new/invoke/...` 等关键词时，可以用 `@String@valueOf(@Character@valueOf(<ASCII码>))` 逐字符拼出被禁的表达式（不出现任何字面引号与关键词），再用 `@ognl.Ognl@getValue(<拼好的表达式>, @String@class)` 触发第二次 OGNL 解析与求值，从而在不命中黑名单的情况下执行 `Runtime.getRuntime().exec(...)`。

## 原理

- **OGNL 静态方法调用**：OGNL 表达式支持 `@类名@静态方法(...)`。`@Character@valueOf(82)` 得到字符 `R`，`@String@valueOf(char)` 把它转为字符串；用 `+` 串联即可构造任意字符串，输入中不需要出现双引号、单引号或反斜杠。
- **黑名单只做子串匹配**：目标通常对原始表达式字符串做 `contains`/正则黑名单（如 `"`, `'`, `\`, `invoke`, `getclass`, `$`, `{`, `}`, `java`, `runtime`, `script`, `process`, `start`, `flag`, `exec`, `req`, `new`, `engine`）。用 ASCII 码拼出的表达式里这些子串都不出现，检查自然通过。
- **二次求值**：外层表达式先算出字符串变量 `#a`（例如 `(#a = @Runtime@getRuntime().exec("calc"))` 的字符拼装结果），再调用 `@ognl.Ognl@getValue(#a, @String@class)`。`Ognl.getValue(String expression, Object root)` 会把 `#a` 作为新的 OGNL 表达式重新解析并执行，于是“构造”和“执行”分离：黑名单检查的是构造代码，真正执行的是运行时生成的字符串。
- **为什么能落到 Runtime**：第二次解析发生在 OGNL 内部，不受外层注入点的字符过滤影响；`@Runtime@getRuntime().exec(...)` 作为新表达式的 AST 被正常求值。即使 OGNL 高版本对直接调用做 stricter invocation 检查，只要 `Ognl.getValue` 与新表达式中的调用未被额外限制，二次求值仍可执行。
- **关键前提**：表达式求值上下文允许静态方法调用（`@` 语法）与变量赋值 `#a`；`ognl.Ognl` 类在 classpath 且未被限制；`Character`/`String` 的静态 `valueOf` 可调用。

## 触发条件

- 存在 OGNL 表达式注入点（如把用户输入传给 `Ognl.getValue`/`Ognl.parseExpression`，或框架的 OGNL 参数注入），且前置过滤器是按字符串子串的黑名单。
- 黑名单覆盖引号与常见关键词，但没有限制 `@Character@valueOf`/`@String@valueOf`/`@ognl.Ognl@getValue` 等静态调用。
- OGNL 版本允许 `@Class@staticMethod` 语法与 `#变量` 赋值；目标 JDK 允许反射/执行命令（或可利用其它 sink）。
- 表达式长度未被严格限制（字符拼装会放大 payload 长度，必要时配合长度上限绕过）。

## 利用步骤

1. 收集黑名单，确认引号、反斜杠与 `runtime`、`exec`、`new`、`java` 等关键词被拦截。
2. 写出真正想执行的 OGNL 表达式，如 `(#a = @Runtime@getRuntime().exec("calc"))`。
3. 用脚本把表达式的每个字符转成 `@String@valueOf(@Character@valueOf(<ord>))`，用 `+` 连接。
4. 外层包成 `(#a = <字符拼装串>, #ognl = @ognl.Ognl@getValue(#a, @String@class))`，提交给注入点。
5. 观察命令执行/回显；若第二次执行的表达式被拦截，可继续嵌套 `Ognl.getValue` 或改用 `Ognl.parseExpression` + `getValue` 组合。

## PoC

```python
cmd = '(#a = @Runtime@getRuntime().exec("calc"))'
parts = [f'@String@valueOf(@Character@valueOf({ord(c)}))' for c in cmd]
payload = '(#a = ' + '+'.join(parts) + ', #ognl = @ognl.Ognl@getValue(#a, @String@class))'
print(payload)
# 外层表达式只包含 @String/@Character/@ognl.Ognl 静态调用与数字，
# 不含引号、反斜杠或 runtime/exec/new/java 等黑名单子串；
# 第二次求值执行 cmd 中的 Runtime.getRuntime().exec("calc")。
```

## 变体与关联

- **无引号字符串构造**：其它语言/引擎的同类手法见 [[web-java-expression-el-no-quote-tochars-string-construction-bypass]]、[[web-java-expression-jexl-no-quote-string-construction-bypass]]。
- **反射绕过**：若直接调用 `Runtime` 被 OGNL stricter invocation 拦截，可改用 `Class.forName` + `Method.invoke` 反射链，见 [[web-java-expression-ognl-high-version-reflection-invoke-bypass]]。
- **框架级二次求值**：Struts2 的 `%{}`/UIBean 双 OGNL 见 [[web-java-framework-struts2-s2-059-uibean-id-double-ognl-rce]]、[[web-java-framework-struts2-s2-062-uibean-name-double-ognl-beanmap-sandbox]]；本卡是注入点黑名单场景下的手工二次求值。
- **长度限制**：字符拼装 payload 很长，若目标有 expressionMaxLength，可先用 `@ognl.Ognl@applyExpressionMaxLength` 抬高上限，见 [[web-java-expression-ognl-expression-maxlength-apply-bypass]]。
- **边界**：禁用静态方法访问、对 OGNL AST 做白名单校验、或彻底移除 `ognl.Ognl` 类的可调用性会使该链失效；`#a` 变量赋值在某些上下文被禁用时需改用无变量拼接。

## 检测与防御

- 不要用字符串黑名单防御表达式注入；应对 OGNL 表达式做 AST 级白名单（仅允许字面量/有限属性访问），禁止静态方法调用与 `@ognl.Ognl` 自调用。
- 在 `OgnlContext` 中限制 `MemberAccess`，禁用 `Class.forName`、`Runtime`、`ProcessBuilder`、`Ognl.getValue` 等敏感类/方法；升级 OGNL 并使用官方安全配置。
- 检测：请求中出现大量 `@Character@valueOf(<数字>)`/`@String@valueOf` 拼接、`@ognl.Ognl@getValue` 自调用、表达式长度异常放大，均为二次求值绕过的强特征。
