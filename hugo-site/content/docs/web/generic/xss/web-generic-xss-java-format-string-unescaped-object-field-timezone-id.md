---
id: web-generic-xss-java-format-string-unescaped-object-field-timezone-id
title: Java 格式化字符串注入：name 参数带 %s 触发 String.format，未转义的 TimeZone id 经 Calendar.toString 拼入响应导致反射 XSS
type: scenario
domain: web
path: web/generic/xss
technique: java-format-string-object-tostring-unescaped-field-xss
tags:
- xss
- java
- format-string
- servlet
- timezone
- calendar
- reflection
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1215
  verified_at: '2026-12-14T05:07:40+08:00'
  notes: 已对照原文全文与 10 张图核对：图08 显示 id 为 script 标签与 name=%shello 触发弹窗；name 转义但作为 format 格式串、SimpleTimeZone id 未过滤经 Calendar.toString 拼入响应、URL 编码 payload 均与原文一致。无日号与作者包名。未执行 PoC。
url: /docs/web/generic/xss/web-generic-xss-java-format-string-unescaped-object-field-timezone-id/
draft: false
kb_aliases:
- 格式化字符串 XSS
- String.format %s 注入
- SimpleTimeZone id XSS
- Calendar toString 注入
- 反射型 XSS 格式化字符串
- format() 参数注入
---

## 一句话结论

页面把用户参数 `name` 当作格式化字符串、把包含用户输入的 `Calendar` 对象作为格式化参数交给 `String.format()` 输出；虽然 `name` 本身被转义，但其中写 `%s` 会让 `Calendar.toString()` 被插入响应，而 `Calendar` 内 `SimpleTimeZone` 的 `id` 由未过滤的用户参数 `id` 构造、未做 HTML 转义——在 `id` 中放入 `<script>alert(1)</script>` 即可借格式化字符串把这段未转义内容拼进页面，形成反射型 XSS。

## 原理

- **格式化字符串与参数分离**：代码把 `name` 作为 `format()` 的格式串，把 `Calendar`（内含用请求参数 `id` 构造的 `SimpleTimeZone`、以及 `current_time`）作为参数。`name` 中写 `%s` 时，`%s` 被替换为 `Calendar.toString()` 的结果。
- **转义对象错位**：开发者只对直接回显的 `name` 做了 escape（防 `<script>`），但 `%s` 引入的是对象字符串——`Calendar.toString()` 会包含时区显示名/`TimeZone` 的 `id`，而 `SimpleTimeZone` 的构造函数接受任意字符串作为 `id`，这条数据流没有经过任何转义。
- **为什么能执行脚本**：`id=<script>alert(1)</script>` 被存进 `SimpleTimeZone`，`Calendar.toString()` 把它原样带进格式化输出，最终写入 HTML 响应；浏览器把这段未转义字符串当标签解析，脚本执行。
- **格式化字符串漏洞的双重性**：在 Java 里 `String.format` 不会像 C 的 `printf` 那样写内存，但「用户控制格式串」仍可造成信息泄露（`%s`/`%d` 触发的异常回显、对象 toString 泄露）与输出内容注入；本例即利用 `%s` 把攻击者控制的未转义字段“搬运”进响应。
- **实测**：请求 `/<应用路径>?id=<script>alert(1)</script>&current_time=2013-06-28T00:00:00+00:00&name=%shello`（URL 编码 `%` 为 `%25`、`+` 为 `%2B`）后浏览器弹出 `1`。

## 触发条件

- 应用用 `String.format`/`format()` 且格式串来自用户输入（或用户输入可注入 `%s` 等占位符）。
- 作为格式化参数的对象（`Calendar`、`TimeZone`、用户对象等）包含用户可控且未转义的字段，并会被 `toString()` 输出。
- 输出直接写入 HTML 响应，且未对格式化结果整体做 HTML 编码。
- 可构造触发格式化参数的对象（本例 `current_time` 需为可解析的日期格式）。

## 利用步骤

1. 观察页面参数：`id`（时区标识）、`current_time`（时间）、`name`（回显内容）。
2. 确认 `name` 被转义（直接写 `<script>` 不执行），但格式串语义生效：尝试 `name=%s` 观察是否输出对象字符串/异常。
3. 构造 `id` 为 XSS 载荷（如 `<script>alert(1)</script>`），`name` 设为 `%s` 前缀（如 `%shello`），使 `Calendar.toString()` 被格式化进响应。
4. 发送 URL 编码后的请求，确认弹窗；可把 `alert(1)` 换成窃取 Cookie/发起请求的载荷。
5. 若 `id` 长度/字符受限，可尝试在 `current_time` 的时区段注入或寻找其他进入 `toString()` 的字段。

## PoC

```text
# 原始载荷
/<应用路径>?id=<script>alert(1)</script>&current_time=2013-06-28T00:00:00+00:00&name=%shello

# URL 编码后（% -> %25，+ -> %2B）
/<应用路径>?id=<script>alert(1)</script>&current_time=2013-06-28T00:00:00%2B00:00&name=%25shello
```

```java
// 漏洞代码形态（示意）
SimpleTimeZone tz = new SimpleTimeZone(offset, request.getParameter("id")); // id 未过滤
Calendar cal = Calendar.getInstance(tz);
// ... 设置时间 ...
String out = String.format(request.getParameter("name"), cal); // name 为格式串，cal.toString() 含未转义 id
response.getWriter().write(out);
```

说明：原文截图中浏览器弹出 `alert(1)`；`current_time` 的解析格式在复现时需按环境调整（如 `yyyy-MM-dd'T'HH:mm:ss`）。

## 变体与关联

- **变体 sink**：任何“用户控制格式串 + 对象 toString 含未转义字段”的组合，如日志格式化（`String.format`/`MessageFormat`/`Formatter`）、模板引擎的格式化函数、异常信息回显；`%s` 可换 `%1$s`、`%,s` 等。
- **信息泄露方向**：`%s`/`%d` 不匹配参数类型会抛 `IllegalFormatException`，错误页可能回显格式串/对象内容；大量 `%s` 可触发参数耗尽异常。
- **关联**：[[web-generic-xss-referer-header-showmsg-reflection]]（另一处“看似转义但数据流错位”的反射 XSS）、[[web-generic-xss-hash-route-param-jquery-html-sink]]（输出编码缺失类）。
- **边界**：格式串若被固定（用户只控制参数值）、或对象字段已转义、或输出整体 HTML 编码，则不成 XSS；`name` 被当作格式串前若做了 `%` 转义/校验也失效。

## 检测与防御

- **代码层**：格式串必须是常量，用户输入只能作为参数值；对输出做统一的 HTML 编码（如 OWASP Encoder），不要只编码单个参数。
- **对象层**：构造 `SimpleTimeZone`/`Calendar` 等对象时对 `id` 做白名单（合法时区 ID 正则）；避免把用户输入放进会被 `toString()` 输出的字段。
- **检测**：请求参数出现 `%s`、`%n`、`%1$s` 等格式占位符；`id`/`current_time` 中含 `<`、`>`、`script` 等标签特征；响应中出现对象 `toString()` 文本或格式化异常堆栈。
- **加固**：全局配置 CSP 降低内联脚本执行影响；对反射参数做输入校验与输出编码双重防护。
