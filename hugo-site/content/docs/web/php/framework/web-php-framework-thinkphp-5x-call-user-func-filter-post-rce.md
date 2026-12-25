---
id: web-php-framework-thinkphp-5x-call-user-func-filter-post-rce
title: ThinkPHP 5.0.x _method=__construct 过滤器注入：filter=call_user_func 执行任意零参函数、PHP5 assert 字符串代码执行、POST 体绕 URL 关键词 WAF
type: scenario
domain: web
path: web/php/framework
technique: thinkphp-method-construct-filter-call-user-func-rce
tags:
- php
- thinkphp
- rce
- method-override
- filter-injection
- call-user-func
- assert
- waf-bypass
- post-body
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V866
  verified_at: '2026-11-16T16:25:24+08:00'
  notes: 已对照原文(9982)与11张截图核对：TP5.0.5/PHP5.6.40、宝塔拦截URL形式、POST体 filter=call_user_func&get[]=phpinfo 成功回显(图02-03)、disable_functions 列表均一致；与既有 invokefunction/captcha 卡为同注入点不同利用变体，保留。未验证点：PHP5 assert 代码执行变体原文无截图，属作者说明；filterValue 内部调用次序未在本地复现。
url: /docs/web/php/framework/web-php-framework-thinkphp-5x-call-user-func-filter-post-rce/
draft: false
kb_aliases:
- _method=__construct
- filter=call_user_func
- filter=assert
- get[]=phpinfo
- ThinkPHP 5.0.5 RCE
- TP5 POST 体绕宝塔 WAF
- Request 属性覆盖
---

## 一句话结论

ThinkPHP 5.0.x 处理 `_method` 参数时会把它的值当方法名调用，`_method=__construct` 即可用整份 POST 数组重新构造 `Request`，攻击者由此覆盖 `method`/`filter`/`get` 等属性；设置 `filter=call_user_func&method=get&get[]=phpinfo` 后，框架对 GET 值做过滤器回调时实际执行 `call_user_func('phpinfo')`。该 payload 放在 POST 体内提交，可绕过只检查 URL 查询串关键词的 WAF（如宝塔），在 `system` 等命令执行函数被禁用时仍能调用任意零参函数；PHP5 下把过滤器换成 `assert` 并传入 PHP 代码字符串可直接代码执行，PHP7 下 assert 字符串求值默认不生效，只能退回函数调用。

## 原理

- **可控方法名**：ThinkPHP 5.0 的 `Request::method()` 在发现 `$_POST[Config::get('var_method')]`（默认 `_method`）时执行 `$this->method = strtoupper($_POST['_method']); $this->{$this->method}($_POST);`，方法名与方法调用参数都不做白名单校验。
- **构造函数变属性写入**：`_method=__construct` 等价于以 POST 数组为参数再次调用 `Request::__construct()`。构造函数按 `property_exists` 把数组键写入同名属性，于是 `method=get`、`filter=call_user_func`、`get[]=phpinfo` 分别覆盖请求方法、过滤器配置和 GET 数据源，攻击者完全控制这些内部状态。
- **过滤器变成函数调用**：框架读取请求参数时，对每个值执行过滤器回调，形如 `call_user_func($filter, $value)`；`$filter` 与 `$value` 都来自攻击者。`filter=call_user_func`、`get[]=phpinfo` 时链条为 `call_user_func('call_user_func', 'phpinfo')` → `call_user_func('phpinfo')` → `phpinfo()` 执行。把 `get[]` 换成其它零参函数名（`phpversion`、`php_uname` 等）即可调用任意零参函数。
- **assert 边界**：`filter=assert&get[]=<PHP 代码>` 会变成 `call_user_func('assert', '<PHP 代码>')`。PHP5 的 `assert()` 对字符串参数做代码求值，因此直接代码执行；PHP7 起 assert 改为语言结构、默认不对字符串求值，同一 payload 失效，需要退回 `call_user_func` 函数调用或改用后续的文件包含链。
- **为什么放 POST 体**：该链要求 `_method` 出现在 `$_POST` 中，payload 天然是 POST 表单；而不少 WAF（案例为宝塔免费版）对 URL 查询串里的 `s=index/think\app/invokefunction`、`phpinfo()`、`assert` 等关键词拦截严格、对 `application/x-www-form-urlencoded` 请求体检查宽松，同一个利用点换成 POST 体即可通过。此链也不依赖 `s=captcha` 等特定路由，任意能进入框架的入口都可触发。

## 触发条件

- ThinkPHP 5.0.x（案例实测 5.0.5 + PHP 5.6.40），`var_method` 为默认 `_method`；不需要登录。
- 攻击者能以 POST 表单提交参数，且 WAF/防护未对请求体做同等强度的关键词检查。
- 想直接代码执行需 PHP5 且 `assert` 未被禁用；PHP7 环境只能达到任意零参函数调用（信息收集、文件读取等按函数能力而定），要 RCE 需接文件包含/会话链。
- 命令执行类函数（`system`、`exec`、`passthru`、`shell_exec`、`popen`、`proc_open`、`pcntl_exec` 等）常被 `disable_functions` 禁用，本变体不依赖它们。

## 利用步骤

1. 指纹与信息收集：访问不存在的深层路径触发 ThinkPHP 调试报错页，读取版本（案例为 5.0.5）及是否开启 debug；报错页同时可能泄露站点物理路径。
2. 先用 URL 形式验证常规 RCE 入口（如 `s=index/think\app/invokefunction` + `call_user_func_array` + `assert`/`system`）；若被 WAF 拦截，不纠缠 URL 变形。
3. 改用 POST 体提交 `_method=__construct` 过滤器链：`method=get&filter=call_user_func&get[]=phpinfo`，响应返回 phpinfo 页面即确认可执行任意零参函数。
4. 需要代码执行且目标为 PHP5 时，把第 3 步改为 `filter=assert&get[]=<一行 PHP 代码>`（案例未给出该变体截图，属作者说明的 PHP5/PHP7 差异）。
5. 若零参函数不足以拿 shell（命令执行函数被禁、需要文件写入等），转用同一注入点写会话并包含，见关联卡 `web-php-framework-thinkphp-5x-session-key-include-base64-strrev-rce`。

## PoC

```http
POST /index.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: ...

_method=__construct&method=get&filter=call_user_func&get[]=phpinfo
```

PHP5 下直接代码执行变体：

```http
POST /index.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

_method=__construct&method=get&filter=assert&get[]=phpinfo()
```

被 WAF 拦截的 URL 形式（对照）：

```text
/index.php?s=index/think\app/invokefunction&function=call_user_func_array&vars[0]=assert&vars[1][]=phpinfo()
```

## 变体与关联

- 关联：[[web-php-framework-thinkphp-5x-invokefunction-captcha-rce]] 覆盖两条标准入口（invokefunction 任意函数调用、`s=captcha` + `filter[]=system&server[REQUEST_METHOD]=命令`）；本卡是其 `_method=__construct` 过滤器给出 `call_user_func`/`assert` 回调、POST 体绕 URL 检查的变体，适用场景是命令执行函数被禁用或 URL 关键词被 WAF 拦截。
- 关联：[[web-php-framework-thinkphp-5x-method-filter-chain-session-include]] 是 `__construct` 关键字被 WAF 拦截后的 `_method=filter` 改造链；本卡则保留 `__construct` 但把危险动作拆成「零参函数调用」，两种绕过方向不同。
- 关联：[[web-php-framework-thinkphp-waf-request-keyword-base64-webshell]]（WAF 关键词剥离/编码绕过的写马思路）。
- 变体：`filter` 可为任意回调（`system`、`call_user_func`、`assert`、框架内静态方法等）；`method` 决定被过滤的数据源（get/post/server）；`get[]` 的每个值都会单独过一遍过滤器。
- 变体：若 WAF 同时检查请求体，可尝试对参数名/值做 URL 编码、大小写、多余参数等变形，或改用其它未拦截的过滤器函数。
- 边界：PHP7+ 下 assert 字符串不执行；`call_user_func` 被禁用或过滤器机制被补丁收紧时链失效；本变体每次只能调用零参函数，不能直接传参执行命令。

## 检测与防御

- 检测：POST 体中出现 `_method=__construct` 且伴随 `filter=`/`filter[]=`、`method=get|post|server`、`get[]=` 等属性覆盖组合；请求中出现 `filter=call_user_func`、`filter=assert`、`get[]=phpinfo` 等函数名列表；异常 phpinfo 输出、错误页版本泄露。
- 防御：升级 ThinkPHP 到修复版本；禁止用户控制 `_method` 动态调用任意方法（白名单只允许 HTTP 动词），或直接关闭 `var_method` 特性；移除/收紧 `Request` 的 `filter` 属性注入；`disable_functions` 禁用 `assert`、`call_user_func` 等危险回调；WAF 必须同时检查 POST 请求体，不能只看 URL；关闭生产环境 debug 与详细报错。
