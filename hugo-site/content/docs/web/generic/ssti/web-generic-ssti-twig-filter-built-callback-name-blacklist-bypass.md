---
id: web-generic-ssti-twig-filter-built-callback-name-blacklist-bypass
title: Twig SSTI 回调函数名黑名单绕过：striptags/title 过滤器现场拼出 Passthru，再作为 map 回调执行命令
type: scenario
domain: web
path: web/generic/ssti
technique: twig-filter-built-callback-name-bypass
tags:
- ssti
- php
- twig
- filter-bypass
- callback
- map
- striptags
- rce
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1110
  verified_at: '2026-12-13T03:25:20+08:00'
  notes: 已对照原文与图片02核对：striptags 去标签拼出 passthru、title 大写变形、map 回调执行 cat /f* 与原文载荷逐字一致；原「Twig 3 已移除 title」无来源版本断言已改为按目标版本确认；dedup 判 related 的 map 回调卡为不同绕过点；PoC 未复跑
url: /docs/web/generic/ssti/web-generic-ssti-twig-filter-built-callback-name-blacklist-bypass/
draft: false
kb_aliases:
- Twig 回调名绕过
- striptags title 拼函数名
- map Passthru
- Twig 黑名单绕过
- Twig 命令执行
---

## 一句话结论

Twig 模板注入点若把 `system`、`passthru`、`cat` 等命令/函数名列入黑名单，可不在模板里写这些字面量：用 `striptags` 去掉插在两个半段之间的 HTML 标签拼接出函数名、再用 `title` 改成首字母大写，作为 `map` 过滤器的回调字符串交给 PHP 的大小写不敏感函数调用，最终执行 `passthru('cat /f*')` 读取目标文件。

## 原理

- **回调字符串即函数名**：Twig 的 `map`/`filter`/`reduce`/`sort` 过滤器接受回调参数；当允许字符串回调时，模板 `['cmd']|map('函数名')` 会对数组元素调用该 PHP 函数。
- **字面量拆分**：输入过滤器按原文匹配会拦截完整的 `passthru`/`system`，但 `'<a>pass<a>thru'|striptags` 在渲染时去标签得到 `passthru`——请求中只出现带 `<a>` 的碎片。
- **大小写变形**：`|title` 把 `passthru` 变为 `Passthru`（首字母大写），进一步避开只匹配小写形式的规则；PHP 函数名大小写不敏感，调用仍命中 `passthru`。
- **斜杠与通配符规避**：命令里写 `cat /f*` 而不是具体文件名，配合通配符扩展读取 `/flag` 等以 f 开头的文件，避免泄露目标路径。
- **为什么成立**：黑名单是对提交文本的字面匹配，而 Twig 表达式在服务端求值后才产生真正的函数名；过滤器链就是一层运行时字符串构造。
- **版本边界**：`title` 过滤器与 `map` 字符串回调是否可用取决于目标 Twig 版本与沙箱/安全策略（本例环境实测可用）；原文未给出 Twig 版本，实际利用前先按目标环境确认。

## 触发条件

- 用户输入被作为 Twig 模板源码渲染（SSTI）。
- 存在对函数名/命令关键字的文本黑名单，但允许 `striptags`、`title`、`map` 等过滤器。
- 目标 Twig 版本提供 `title` 过滤器，且沙箱允许字符串回调；PHP 未 `disable_functions` 对应函数。

## 利用步骤

1. 用报错/指纹确认 Twig 与 SSTI 上下文。
2. 黑名单探测：直接写 `{{['id']|map('system')}}` 或 `{{['id']|map('passthru')}}` 看是否被拦截。
3. 构造绕过载荷：`{{['cat /f*']|map('<a>pass<a>thru'|striptags|title)}}`。
4. 观察命令回显（`passthru` 直接输出）；若只返回 Array 警告，命令输出仍已打印在页面上。
5. 需要更复杂命令时可继续用过滤器拼接其他函数名，或配合 `reduce`/`sort`。

## PoC

```twig
{{['cat /f*']|map('<a>pass<a>thru'|striptags|title)}}
```

渲染过程：`'<a>pass<a>thru'|striptags` → `passthru`；`|title` → `Passthru`；`map` 以 `Passthru` 为回调对 `cat /f*` 执行。

## 变体与关联

- 关联：[[web-generic-ssti-twig-filter-map-reduce-callback-rce]]（map/filter/reduce 回调原语）；本卡补充「回调名被黑名单时的运行时拼接」。
- 变体：用其它字符串过滤器组合构造 `system`、`exec`、`file_get_contents`；也可用变量拼接/编码函数构造。
- 变体：`title` 不可用时试 `upper`/`lower`/`capitalize` 与 PHP 大小写不敏感的组合，或 `striptags` 拼接出完整小写名。

## 检测与防御

- 检测：模板输入含 `striptags`、`title`、`map`、`filter` 等过滤器链，或出现 `<a>pass` 之类刻意拆分的碎片。
- 防御：不要渲染用户可控模板；启用 Twig 沙箱并禁止字符串回调；黑名单不可靠，应从模板语法层限制函数调用。
