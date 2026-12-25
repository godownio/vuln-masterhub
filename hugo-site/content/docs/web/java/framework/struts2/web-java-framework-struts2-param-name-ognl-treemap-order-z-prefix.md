---
id: web-java-framework-struts2-param-name-ognl-treemap-order-z-prefix
title: S2-009 参数名 z[(foo)('meh')] 为何用 z 前缀：参数表合并成 TreeMap 按 key 自然序处理，z 排在可见字符最末，保证二次求值在被引用参数写入之后
type: scenario
domain: web
path: web/java/framework/struts2
technique: struts2-s2-009-param-treemap-order-z-prefix
tags:
- java
- struts2
- ognl
- param-name
- s2-009
- treemap
- ordering
- payload-construction
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1514
  verified_at: '2026-12-22T07:45:16+08:00'
  notes: 已对照原文问题4核对：Dispatcher.createContextMap 将 parameterMap(LinkedHashMap) 转 HashMap 存入 ActionContext.parameters、StaticParametersInterceptor.addParametersToContext 将 config.params 合并为 TreeMap 按 key 自然序排序并覆盖、ParametersInterceptor.retrieveParameters 读取该 TreeMap；z 的 ASCII 在可见字符中靠后而 ( 较靠前；PoC 与原文一致；受影响区间引用既有 S2-009 卡 2.1.0-2.3.1.1；dedup_review 成立（既有 S2-009 卡未解释 z 前缀与 TreeMap 排序机制）；PoC 未本机执行
url: /docs/web/java/framework/struts2/web-java-framework-struts2-param-name-ognl-treemap-order-z-prefix/
draft: false
kb_aliases:
- S2-009 z 前缀 参数顺序
- TreeMap 参数排序 OGNL
- z[(foo)('meh')]
- StaticParametersInterceptor TreeMap
- 参数处理顺序 参数名 自然排序
---

## 一句话结论

S2-009 的 PoC 把触发参数名写成 `z[(foo)('meh')]` 而不是随便一个键：`StaticParametersInterceptor.addParametersToContext()` 会把参数表合并进一个 TreeMap（按 key 字符串自然序排序）覆盖进 ActionContext，`ParametersInterceptor.retrieveParameters()` 取用的正是这份 TreeMap，参数处理顺序由 key 排序而不是请求书写顺序决定；`z` 的 ASCII 在可见字符里很靠后、`(` 很靠前，用 `z[...]` 就能让该参数排在被引用的 `foo` 等参数之后被处理，`(foo)('meh')` 二次求值才拿得到 foo 的值。

## 原理

原文通过调试给出的链路（问题 4）：

- `Dispatcher.createContextMap()` 中，将 LinkedHashMap 类型的 `request.parameterMap` 转换为 HashMap，存储在 ActionContext 的 `parameters` 和 `com.opensymphony.xwork2.ActionContext.parameters` 中（此时顺序不变）。
- `StaticParametersInterceptor.intercept()` 的 `addParametersToContext()` 会把 `config.params` 与 ActionContext 的 `com.opensymphony.xwork2.ActionContext.parameters` 合并为一个 **TreeMap**（红黑树，按 key 值的自然顺序动态排序，可参考 Java 的字符串大小比较），并覆盖 ActionContext 中的原值。
- `ParametersInterceptor.doIntercept()` 的 `retrieveParameters()` 取得的是 `com.opensymphony.xwork2.ActionContext.parameters` 的值——即那个 TreeMap。
- 因此漏洞作者在 PoC 中写 `z[(foo)('meh')]` 这种形式，就是为了保证它的排序靠后（`z` 字符的 ASCII 码在可见字符中非常靠后，而 `(` 字符较靠前）。

## 触发条件

- Struts2 处于 S2-009 受影响版本区间（既有卡给 2.1.0 - 2.3.1.1），存在参数名 OGNL 注入入口。
- payload 依赖“先由前面的参数写入值/表达式，再由后面的参数名 `(参数名)('...')` 取该值二次求值”的顺序。
- 请求经过默认的 StaticParametersInterceptor / ParametersInterceptor 拦截器栈（参数表被合并成 TreeMap）。

## 利用步骤

1. 用普通参数（如 `foo=<OGNL 表达式>`）提交要执行的内容。
2. 另提交一个 key 排序靠后的参数 `z[(foo)('meh')]`（如 `=true`），使 `(foo)('meh')` 在 foo 已被写入后求值。
3. 为什么用 `z`：参数按 TreeMap 的 key 自然序处理，`z` 排在可见字符靠后位置（以 `(` 等靠前字符开头的 key 会排在它前面）。

## PoC

原文的 S2-009 PoC（z 前缀触发参数在前，`z[(foo)('meh')]` 在后）：

```text
foo=(#context['xwork.MethodAccessor.denyMethodExecution']=new java.lang.Boolean(false),#_memberAccess['allowStaticMethodAccess']=new java.lang.Boolean(true),@java.lang.Runtime@getRuntime().exec('calc'))(meh)&z[(foo)('meh')]=true
```

说明：完整 PoC 与利用链见关联的 S2-009 卡；本卡只解释 z 前缀的排序依据。原文未给出把 z 换成排序靠前参数名的失败实验。

## 变体与关联

- 关联 [[web-java-framework-struts2-s2-009-param-name-ognl-bypass-rce]]：S2-009 完整说明与回显 PoC。
- 关联 [[web-java-framework-struts2-s2-003-unicode-hash-param-name-ognl-rce]]、[[web-java-framework-struts2-s2-005-memberaccess-allowstatic-bypass]]：同系列参数名 OGNL 注入，PoC 都依赖多个参数各承载一段表达式。
- 边界：排序结论来自默认拦截器栈（StaticParametersInterceptor 把 parameters 合并成 TreeMap）；若应用改写参数获取/拦截器栈，处理顺序可能不同。

## 检测与防御

- 升级 Struts2 修复 S2-009。
- 检测：参数名中出现 `[(`、`)(`、`z[` 等异常组合，或参数名含 OGNL 语法（括号/方括号/`@`/`#`）。
- 防御：对参数名做严格白名单校验，收敛参数名被当 OGNL 求值的入口。
