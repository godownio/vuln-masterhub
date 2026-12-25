---
id: web-generic-ssti-email-localpart-quoted-filter-validate-bypass-twig
title: 邮件订阅 local part 注入 Twig：FILTER_VALIDATE_EMAIL 接受带引号 local part，双引号内 {{...}} 通过校验进入 createTemplate 触发 SSTI
type: scenario
domain: web
path: web/generic/ssti
technique: email-localpart-quoted-filter-validate-bypass-twig-ssti
tags:
- ssti
- php
- twig
- email
- filter-bypass
- input-validation
- rce
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V886
  verified_at: '2026-11-17T03:39:39+08:00'
  notes: 已对照原文代码与载荷核对：源码 filter_var(email,FILTER_VALIDATE_EMAIL)→substr(email,0,strpos(email,'@'))→createTemplate("<p>Hello ${name}...</p>")→render，与卡中原理一致；原文给出的探针 "{{3*4}}"@qq.com 与最终 payload email="{{['id']|map('passthru')}}"@qq.com 与卡中 PoC 逐字一致；map 过滤器 twig_array_map 直接把 $arrow 作为函数调用（原文给出源码与 twig_array_map([0 => "id"], "passthru") 编译结果），回调链成立。限制：本篇 0 张本地图，content.md 11 处 whoamianony.oss-cn-beijing.aliyuncs.com 外链图（含 Twig1.x/3.x 执行输出、例题截图）实测 AccessDenied（img_remote/test.jpg 为 335 字节 XML 错误页），全部不可读——相关执行结果仅依据正文文字与代码；未因此删卡，限制如实记录。PoC 未本机复跑。原文未写受影响版本区间（环境 Twig 3.x/PHP 7.2.5 为工具版本，非漏洞区间），未设置 affected_versions。dedup：与既有 twig-filter-map-reduce-callback-rce（模板侧回调链）和 twig-1x-self-env 卡为 related 但触发入口不同（FILTER_VALIDATE_EMAIL quoted local part 绕过），dedup_review 成立。skipped 的两个 Twig 链与语法教程判断合理。无 sources/source_url。
url: /docs/web/generic/ssti/web-generic-ssti-email-localpart-quoted-filter-validate-bypass-twig/
draft: false
kb_aliases:
- FILTER_VALIDATE_EMAIL 绕过
- 邮箱引号 local part 绕过
- 邮件订阅 SSTI
- filter_var email 绕过
---

## 一句话结论

当应用用 `filter_var($email, FILTER_VALIDATE_EMAIL)` 校验邮箱、再取 `@` 前的 local part 拼进 Twig 模板字符串 `createTemplate`/`render` 时，可以用带双引号的 local part 绕过校验：PHP 允许 `"..."@example.org` 形式，双引号内可含 `{`、`}`、`[`、`]`、`|` 等特殊字符，于是 `"{{['id']|map('passthru')}}"@qq.com` 通过邮箱校验，local part 中的 Twig 表达式随后被当作模板编译执行命令。

## 原理

- PHP 的 `FILTER_VALIDATE_EMAIL` 按 RFC 5321/5322 校验，支持 quoted-string 形式的 local part：整个 local part 用双引号包起来时，引号内允许大量特殊字符（空格、`<>[]:;@\`、`!#$%&'*+-/=?^_\`{}|~` 等），只有引号与反斜杠需要转义。
- 应用常见写法：`$name = substr($email, 0, strpos($email, '@'));` 然后 `$twig->createTemplate("<p>Hello ${name}.</p>...")`。`$name` 直接来自用户输入且没做 HTML/Twig 转义。
- 攻击者构造 `"{{['id']|map('passthru')}}"@qq.com`：整个字符串通过 `FILTER_VALIDATE_EMAIL`，`@` 前的 local part 为 `"{{['id']|map('passthru')}}"`（含引号），拼接进模板字符串后成为一个合法的 Twig 表达式。
- Twig 3.x 的 `map` 过滤器把数组元素作为参数调用回调；回调传 `passthru`/`system` 且数组元素为命令时，即执行系统命令（若回调字符串被沙箱禁止，可换其他过滤器回调或函数，参见关联卡）。
- 关键点不是 Twig 本身的漏洞，而是「输入校验器接受的语法」与「下游模板引擎解析的语法」不一致：校验器看到的是一个合法邮箱，模板引擎看到的是表达式。

## 触发条件

- 应用把用户邮箱的 local part（`@` 前部分）或其他经 `FILTER_VALIDATE_EMAIL` 校验的字段拼进 Twig 模板源码（`createTemplate`/`render` 动态字符串），而不是作为模板变量传入。
- 使用 Twig 2.x/3.x（`map` 等回调过滤器可用）且未启用严格沙箱/未禁用回调字符串，`passthru`/`system` 未被 `disable_functions`。
- 校验使用 `FILTER_VALIDATE_EMAIL`（或等价的、支持 quoted local part 的 RFC 校验）。

## 利用步骤

1. 确认邮箱参数会被取出 local part 并拼进模板渲染（常见于订阅/问候语/通知邮件功能）。
2. 先用 `"{{3*4}}"@qq.com` 之类探针验证：收到的邮件/页面出现 `12` 说明 local part 被当作模板求值。
3. 构造命令执行 payload：`email="{{['id']|map('passthru')}}"@qq.com`。
4. 提交订阅请求，服务端生成模板并渲染，`passthru('id')` 的输出写入邮件正文/响应。
5. 替换命令读取敏感文件或反弹 shell；若回显困难，用写文件或带外方式。

## PoC

```http
POST /subscribe HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

email="{{['id']|map('passthru')}}"@qq.com
```

```twig
{# local part 拼接后模板中的实际内容 #}
<p>Hello "{{['id']|map('passthru')}}".</p>
```

`map` 回调把 `['id']` 的元素传给 `passthru`，命令输出出现在邮件正文；Twig 3.x 编译为 `twig_array_map([0 => "id"], "passthru")`。

## 变体与关联

- [[web-generic-ssti-twig-filter-map-reduce-callback-rce]]：Twig 2.x/3.x 的 filter/map/reduce/sort 回调 RCE 与写文件，本卡的模板表达式部分复用该链。
- [[web-generic-ssti-twig-1x-self-env-registerundefinedfiltercallback-rce]]：若目标是 Twig 1.x，可改用 `{{_self.env.registerUndefinedFilterCallback("exec")}}{{_self.env.getFilter("id")}}`，同样能塞进引号 local part。
- 变体：`filter_var` 的 `FILTER_VALIDATE_EMAIL` 也常用于用户名/昵称/发件人字段；任何「校验后取局部拼接进模板/命令/SQL」的位置都可尝试 quoted local part 绕过。
- 变体：若双引号被过滤，可尝试 RFC 允许的其他特殊字符组合或编码；不同 PHP 版本的 `FILTER_VALIDATE_EMAIL` 行为有差异。
- 关联：[[web-generic-ssti-engine-identification-decision-tree-errors]]（SSTI 引擎识别方法）。

## 检测与防御

- 检测：邮箱参数中出现双引号包裹的 local part、`{{`/`}}`、`|map(`、`|filter(`、`passthru`/`system` 等特征；订阅接口的异常请求体；邮件正文/响应中出现命令输出。
- 防御：邮箱只作为**模板变量**传入（`render('tpl', ['email' => $email])`），绝不拼进模板源码；用 `htmlspecialchars` 输出；升级并启用 Twig 沙箱、禁用回调字符串；`disable_functions` 禁用命令执行函数。
- 加固：对所有 `FILTER_VALIDATE_EMAIL` 结果不要假定“合法即安全”，后续使用点仍需按目标上下文做转义/白名单（如 local part 只允许字母数字点号）。
