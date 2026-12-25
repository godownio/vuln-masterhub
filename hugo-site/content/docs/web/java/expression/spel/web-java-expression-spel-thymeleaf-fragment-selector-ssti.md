---
id: web-java-expression-spel-thymeleaf-fragment-selector-ssti
title: 'Thymeleaf 片段选择器注入：:: 之后部分被二次表达式解析导致命令执行'
type: scenario
domain: web
path: web/java/expression/spel
technique: thymeleaf-fragment-selector-ssti
tags:
- ssti
- thymeleaf
- spring
- spel
- view-name
- fragment
- rce
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V898
  verified_at: '2026-11-17T09:58:11+08:00'
  notes: '已对照原文及截图核对：:: 后片段选择器经 fragmentSelector.execute 二次表达式求值，666::__${...}__ 写文件成功（图 09 显示 user/666 模板报错且 667 文件生成）。修正 YAML aliases 中损坏的对象别名。与 RuoYi 卡为通用机制 vs 组件入口差异，dedup 判定 related/new。原文无版本标记，未设置 versions。'
url: /docs/web/java/expression/spel/web-java-expression-spel-thymeleaf-fragment-selector-ssti/
draft: false
kb_aliases:
- Thymeleaf 片段选择器注入
- fragmentSpec 注入
- '''::'' 后表达式注入'
- FragmentSelection expression
---

## 一句话结论

Thymeleaf 把含 `::` 的视图名当作 fragment 表达式 `templateName::fragmentSpec` 解析时，`::` 之后的片段选择器/参数会被再次作为标准表达式求值；只要视图名中 `::` 之后的位置可控，即可注入 `__${T(java.lang.Runtime)...}__` 执行任意代码，`::` 前的模板名写任意值都行——模板不存在不影响已执行的表达式。

## 原理

- `FragmentSelectionUtils.internalParseFragmentSelection` 以 `::`（OPERATOR）为界拆分出 templateName 与 fragmentSpec；随后 `StandardFragmentProcessor` 对 `fragmentSelection.getFragmentSelector()` 调用 `execute(configuration, processingContext)` 求值，并对片段参数调用 `resolveFragmentParameters` 解析。也就是说 `::` 后不是普通选择器文本，而是完整的 Thymeleaf 标准表达式（Spring 集成下为 SpEL）。
- 因此写在 `::` 后的 `__${...}__` 会走与模板名部分相同的预处理执行链：`StandardExpressionPreprocessor.preprocess` 提取、`parseExpression` 解析、`execute(PREPROCESSING)` 求值。
- 即使 `::` 前模板名固定为不存在的模板（如 `666`），响应会报「Error resolving template」模板不存在错误，但 `::` 后表达式的求值在抛错前已经完成——写文件类 payload 可直接验证。
- 公开资料大多把注入点放在 `::` 前（模板名部分）；本场景补充：`::` 后同样是注入点，适用于模板名前缀固定不可控、仅片段选择器可注入的代码形态。

## 触发条件

- 视图名由「固定模板名 + `::` + 用户可控片段选择器」拼接，或用户输入整体作为含 `::` 的视图名返回；
- Thymeleaf 表达式解析未被禁用（默认允许）；
- 无过滤器拦截 `__${`、`${` 等表达式语法（有过滤时需另行绕过）。

## 利用步骤

1. 在可注入 `::` 后内容的位置构造 `666::__${T(java.lang.Runtime).getRuntime().exec("touch 667")}__`，整体做 URL 编码。
2. 发送请求，响应报 `Error resolving template "user/666"`（模板名部分为 666），说明拆分与求值已经发生。
3. 到目标文件系统对应目录检查 `667` 文件是否生成，确认表达式执行。
4. 写文件成功后可换成反弹 shell、落地脚本等无回显利用方式。

## PoC

拼接视图名 `return "user/" + lang + "/welcome";` 时，`lang` 传入：

```text
666::__$%7bT(java.lang.Runtime).getRuntime().exec(%22touch%20667%22)%7d__
```

视图名拼接结果为 `user/666::__${...}__/welcome`：预处理执行 `__${...}__` 后，`internalParseFragmentSelection` 拆出模板名 `user/666` 与片段选择器部分，模板解析失败报错，但 `touch 667` 已执行。

## 变体与关联

- 与 RuoYi 卡（[[web-java-expression-spel-ruoyi-thymeleaf-fragment-ssti]]）对比：同属 `::` 后片段可控的入口形态；RuoYi 场景有 `SpringRequestUtils#containsExpression` 过滤，需 `$${...}` 双写绕过且限定 `/monitor/cache/*` 与权限，本卡是无过滤器时的通用 Thymeleaf 机制，`__${...}__` 直接可用，模板名部分可任意。
- `::` 前的拼接模板名注入形态见 [[web-java-expression-spel-thymeleaf-viewname-concat-fragment-ssti]]；完全可控视图名与 URI 默认视图名入口分别见 [[web-java-expression-spel-thymeleaf-viewname-preprocessing-ssti]] 与 [[web-java-expression-spel-thymeleaf-uripath-default-viewname-ssti]]。

## 检测与防御

- 检测：视图名/参数中出现 `::` 且其后含 `__${`、`${`、`T(`、`exec`、`Runtime` 等表达式特征；错误页出现 `Error resolving template`、`Could not parse as fragment selection` 且请求携带表达式语法。
- 防御：不要将用户输入拼接进视图名的任何位置（包括 `::` 后）；片段选择器使用固定枚举白名单；不能只校验模板名部分而忽略 `::` 后的选择器与参数。
