---
id: web-java-expression-ognl-asteval-one-two-double-evaluation
title: OGNL (one)(two) 二次求值（ASTEval）：左侧表达式的结果被当字符串重新解析成 OGNL，以右侧结果为 root 再求值——字符黑名单下用括号链组织多段表达式的通用原语
type: scenario
domain: web
path: web/java/expression/ognl
technique: ognl-asteval-one-two-double-evaluation
tags:
- java
- ognl
- expression-injection
- ast
- double-evaluation
- blacklist-bypass
- payload-construction
- ast-eval
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1514
  verified_at: '2026-12-22T07:45:10+08:00'
  notes: 已对照原文核对：ASTEval (one)(two) 执行流程（one 结果作 expr、two 结果作 source、expr 非 Node 则 parseExpression、临时 setRoot 求值后还原）、S2-003/S2-005 PoC 片段、问题1/2/5（(one).(two)=ASTChain、one,two=ASTSequence 及子节点拆分）与原文一致；已按原文修正逗号/特殊字符黑名单表述并去除人名机构归属；dedup_review 成立（与 @Character@valueOf + @ognl.Ognl@getValue 显式二次求值卡机制不同）；PoC 未本机执行
url: /docs/web/java/expression/ognl/web-java-expression-ognl-asteval-one-two-double-evaluation/
draft: false
kb_aliases:
- OGNL ASTEval
- OGNL 二次求值模型
- (one)(two) 模型
- OGNL 双括号表达式再求值
- OGNL 括号链分段表达式
- (one).(two) 与 one,two 区别
- OGNL 表达式字符串再解析
---

## 一句话结论

OGNL 的 `(one)(two)` 语法（ASTEval 节点）会先求值左边 `one`，再把它的字符串结果重新解析成 OGNL 表达式，以右边 `two` 的求值结果作为 root 再求值；Struts2 S2-003/005/009 等参数名 OGNL 注入被字符黑名单卡住时，正是用 `('#...')(bla)` 这种括号链把被禁字符藏在字符串里、到二次求值才解析成真正的表达式（`#_memberAccess[...]`、`#context[...]`）；参数名黑名单拒绝 `,`/`#`/`=`/`:` 等字面字符时，PoC 便以括号链（配合 `&` 分隔的多参数）组织这些分段表达式。

## 原理

OGNL 官方文档：紧跟在一个表达式后的带括号表达式（中间没有 `.`）会让 OGNL 把第一个表达式的结果当作一个新的表达式去求值，并把带括号表达式的求值结果作为那次求值的 root 对象；如果第一个结果是 AST 节点，OGNL 就直接把它当解析好的表达式解释，否则取它的字符串值再解析（parseExpression）成 AST。漏洞作者对 `(one)(two)` 的概括即：one 作为 OGNL 表达式求值，其返回值会被当作另一个表达式再求值，以 two 为 root。

原文基于调试给出的 `ASTEval.getValueBody` 执行流程：

1. 取左子节点 `one` 的计算结果，记为 expr；
2. 取右子节点 `two` 的计算结果，记为 source（target）；
3. 判断 expr 是否为 Node（AST 节点）类型：是则直接强转，否则用 `ognl.Ognl.parseExpression()` 把 expr 的字符串解析成 AST，结果赋给 node；
4. 临时把 source 设为当前 root（`OgnlContext.setRoot(source)`）；
5. 对 node 求值，求值后还原 root，返回结果。

在 S2-005 PoC 中的表现（原文）：`('\u0023_memberAccess[\'allowStaticMethodAccess\']')(meh)` 里 one 是一个带引号的字符串，绕过了参数名字符检测；第一次计算得到字符串 `#_memberAccess['allowStaticMethodAccess']`，然后 OGNL 尝试把它解析成 AST 树并再次计算，内部真实 payload 因此被执行。`(aaa)((two)(three))` 一类嵌套表达式是 `(one)(two)` 的嵌套形式，流程相同（原文问题 2）。

在 S2-003 PoC 中的形态：`('\u0023context[\'xwork.MethodAccessor.denyMethodExecution\']\u003d\u0023foo')(\u0023foo\u003dnew java.lang.Boolean(false))` —— 左串里的 `\u0023`/`\u003d` 解码后是 `#`/`=`，第一次求值是字符串常量，第二次才按解析出的 `#context[...]=#foo` 执行；右侧 `(#foo=new java.lang.Boolean(false))` 的求值结果充当这次求值的 root。原文调试注释显示：S2-003 的 ParametersInterceptor.acceptableName() 判断参数名是否包含“=”“,”“#”“:”等特殊字符（S2-005 的 acceptedPattern 同样排除 , # : =），参数名里不能直接带逗号，PoC 因而以括号链（并配合 `&` 分隔多个参数）的形态组织分段表达式。

## 触发条件

- 存在 OGNL 表达式求值点（如 Struts2 参数名/参数值 OGNL 注入、其他把用户输入交给 OGNL 的模板/表达式上下文），且表达式里允许使用括号。
- 注入点对表达式做基于字面字符的过滤/黑名单（如 `#`、`=`、`,`、`:` 等被拦），需要先以字符串形态通过过滤、再二次解析执行。
- 目标 OGNL 保留 `(one)(two)` 的 ASTEval 行为（这是 OGNL 语言特性，不是被修复的漏洞点）。

## 利用步骤

1. 确认注入点接受含括号的表达式，并把表达式字符串交给 OGNL 求值。
2. 把真正的 OGNL 语句写成带引号的字符串放在左侧：`('...')`；必要时把 `#`、`=` 等写成 `\u0023`、`\u003d` 等编码以穿过字面字符黑名单（解码发生在 OGNL 编译/解析阶段）。
3. 右侧放不存在的属性作占位（如 `(bla)`），或放“构造值/变量赋值”的子表达式（如 `(#foo=new java.lang.Boolean(false))`）——它决定二次求值时用的 root。
4. 多条语句不能用逗号串联时，重复 `(...)(...)` 括号链按顺序串起来（如 S2-003/S2-005 PoC 那样）。
5. 发送后表达式按二次求值执行；无回显可用时间盲测或外带确认（详见关联卡的完整 PoC）。

## PoC

最小模型（原文记法）：

```text
(one)(two)
```

S2-005 PoC 中的片段（左侧带引号字符串、右侧 `meh` 为占位；`\u0023` 解码为 `#`）：

```text
('\u0023_memberAccess[\'allowStaticMethodAccess\']')(meh)=true
```

S2-003 中的嵌套/赋值形态（左串二次解析，右表达式作为 root）：

```text
(('\u0023context[\'xwork.MethodAccessor.denyMethodExecution\']\u003d\u0023foo')(\u0023foo\u003dnew java.lang.Boolean(false)))
```

说明：完整 exploit 见关联的 S2-003 / S2-005 / S2-009 卡；此处只摘录与 ASTEval 模型相关的片段。原文是跟踪调试记录，本卡未复跑。

## 变体与关联

- 嵌套：`(one)((two)(three))` 与 `(one)(two)` 同一模型（右侧本身又是一个 ASTEval 求值）。
- `(one).(two)` 与 `one,two`（原文问题 5）：`(one).(two)` 被解析成 `one.two`，即 ASTChain（遍历子节点，前一个子节点的结果作为临时 root 代入后一个子节点计算，返回最后一个子节点的结果；payload 样本 `@java.lang.Runtime@getRuntime().exec('calc')` 被分解为 `@java.lang.Runtime@getRuntime()` 和 `exec('calc')` 两个子节点）；`one,two` 被解析成 ASTSequence（遍历子节点、返回最后一个子节点的结果；同一 payload 样本被分解为 3 个子节点）。两者都能链式求值，但解析结构不同。
- 关联 [[web-java-framework-struts2-s2-003-unicode-hash-param-name-ognl-rce]]、[[web-java-framework-struts2-s2-005-memberaccess-allowstatic-bypass]]、[[web-java-framework-struts2-s2-009-param-name-ognl-bypass-rce]]：三个漏洞的 PoC 都以 `('...')(...)` 括号链作为绕字面字符黑名单与串联语句的手段。
- 另一种二次求值（不同机制）：[[web-java-expression-ognl-blacklist-character-valueof-double-eval]]（字符拼装 + `@ognl.Ognl@getValue` 显式二次求值）。
- 边界：注入点只接受简单标识符、不允许括号，或用严格白名单正则校验整个表达式时，ASTEval 模型无法落地；OGNL 若被裁剪（如不允许字符串常量作为左节点）也会失效。

## 检测与防御

- 检测：参数名/参数值/表达式中出现 `)(`、`')(` 括号链、`\u0023`/`\u003d` 等 Unicode 或八进制编码、`xwork.MethodAccessor.denyMethodExecution`、`#_memberAccess`、`allowStaticMethodAccess` 等特征。
- 防御：不要只按字面字符做黑名单；参数名用严格白名单正则（Struts 2.2.1 后为 `[a-zA-Z0-9\.\]\[\(\)_\'\s]+`）并升级框架；对 OGNL 求值入口做收敛，避免把用户可控内容交给 OGNL。
