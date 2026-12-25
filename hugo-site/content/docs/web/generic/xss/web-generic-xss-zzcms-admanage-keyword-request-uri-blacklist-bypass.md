---
id: web-generic-xss-zzcms-admanage-keyword-request-uri-blacklist-bypass
title: ZZCMS 后台 ad_manage.php keyword 反射型 XSS：stopsqlin 只查 REQUEST_URI 且区分大小写，POST 或 <Script> 大小写绕过
type: scenario
domain: web
path: web/generic/xss
technique: zzcms-admanage-keyword-request-uri-blacklist-bypass
tags:
- php
- xss
- reflected-xss
- zzcms
- filter-bypass
- waf
- case-sensitivity
cve: []
severity: medium
confidence: high
affected_versions: ZZCMS 2020（原文标注最后更新 2020-07-26）
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V887
  verified_at: '2026-11-17T03:27:13+08:00'
  notes: 已对照原文与图11-15核对：ad_manage.php 第18行 $keyword=$_REQUEST['keyword']，第31行 value=<?php echo $keyword?>；图12 POST keyword="><script>alert(1)</script> 弹窗；图13 GET 小写 script 被 stopsqlin 以'无效参数'拦截；图15 GET <Script> 大小写绕过弹窗；图14 stopsqlin URI 黑名单源码核对。已把卡片代码块中 '%2399%26' 按图14原文更正为 '%26%2399%26'（含 staging 草稿同步修正）。affects 原文明确 ZZCMS 2020，已设置。未验证点：后台访问需会话，原文以本地审计环境已登录状态测试。
url: /docs/web/generic/xss/web-generic-xss-zzcms-admanage-keyword-request-uri-blacklist-bypass/
draft: false
kb_aliases:
- zzcms 后台 XSS
- ad_manage.php keyword XSS
- REQUEST_URI 黑名单绕过
- Script 大小写绕过
- POST 不检查绕过 XSS 过滤
---

## 一句话结论

ZZCMS 2020 后台 `admin/ad_manage.php` 用 `$_REQUEST['keyword']` 取值并原样 echo 到搜索框的 `value="..."` 属性中，本应被 `inc/stopsqlin.php` 拦截，但该文件只对 `$_SERVER['REQUEST_URI']` 做小写固定的 `strpos` 子串检查（`script` 等），既不看 POST body 又区分大小写——用 POST 提交或把 GET 载荷写成 `<Script>` 即可绕过，管理员访问特制请求时触发反射型 XSS。

## 原理

- 注入点：`$keyword=isset($_REQUEST["keyword"])?$_REQUEST["keyword"]:'';` 之后 `<input name="keyword" ... value="<?php echo $keyword?>">`，`$_REQUEST` 同时接收 GET/POST，输出未做 HTML 编码；payload `"><script>alert(1)</script>` 闭合属性后即可执行。
- 前置过滤：`inc/stopsqlin.php` 顶部有一段「防 ?%3Cscript%3E」检查：
  ```php
  if (strpos($_SERVER['REQUEST_URI'],'script')!==false
      || strpos($_SERVER['REQUEST_URI'],'%26%2399%26')!==false
      || strpos($_SERVER['REQUEST_URI'],'%2F%3Cobject')!==false){ die("无效参数"); }
  ```
  它只检查原始 `REQUEST_URI` 字符串，不解析、不检查 POST body，且 `strpos` 区分大小写。
- 绕过一（POST）：把 `keyword="><script>alert(1)</script>` 放在 POST 表单体里，URL 本身不含 `script`，检查通过；业务又从 `$_REQUEST` 取 POST 值，脚本照常进入 value 属性。
- 绕过二（大小写）：GET 提交 `keyword="><script>...` 时 URL 含小写 `script` 被拦截；改成 `<Script>`（浏览器 HTML 解析标签名不区分大小写）后 `strpos($uri,'script')` 找不到小写串，检查通过，页面仍把 `<Script>` 当脚本执行。
- 该检查与同文件中「`strpos(...)==0` 弱比较总开关」是两段不同的过滤：前者是 URI 关键字黑名单（本卡绕过点），后者决定是否对参数执行 stopwords 扫描（见关联卡）。

## 触发条件

- 目标为 ZZCMS 2020（原文审计版本）。
- 能访问后台 `admin/ad_manage.php`（广告管理）；后台若有会话校验，需要管理员权限或已劫持会话（该 XSS 本身不提供认证绕过）。
- `inc/stopsqlin.php` 的 URI 黑名单启用（checksqlin=Yes）且为原文中的实现。

## 利用步骤

1. 访问 `admin/ad_manage.php`，确认搜索框参数名为 `keyword`。
2. 方式一（POST）：在广告管理页提交搜索表单时用 Burp 改包，把 `keyword` 设为 `"><script>alert(1)</script>`，放行后响应页面弹窗。
3. 方式二（GET 大小写）：直接请求 `admin/ad_manage.php?keyword="><Script>alert(1)</Script>`，小写 `script` 检查失配，页面弹窗；若先试小写 `<script>` 会被 stopsqlin 以「无效参数」拦截。
4. 将 alert 替换为同源操作/外带脚本，即可在管理员浏览器内执行任意 JS。

## PoC

```http
# 方式一：POST body 不参与 REQUEST_URI 检查
POST /admin/ad_manage.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: <后台会话>

keyword="><script>alert(1)</script>

# 方式二：GET 关键字大小写绕过（strpos 区分大小写）
GET /admin/ad_manage.php?keyword="><Script>alert(1)</Script> HTTP/1.1
Host: target
Cookie: <后台会话>

# 对照：小写载荷会被拦截
GET /admin/ad_manage.php?keyword="><script>alert(1)</script> HTTP/1.1
# -> 响应「无效参数」
```

## 变体与关联

- 变体：`%3Cscript%3E` 等 URL 编码形式若解码发生在检查之前仍会命中；也可用 `<img src=x onerror=...>`（不含 `script` 字样）直接绕过该 URI 黑名单。
- 变体：`REQUEST_URI` 检查同样不覆盖 Cookie/自定义头，任何在 URL 中不出现关键字的注入通道都可绕过。
- 关联：[[web-generic-xss-zzcms-uploadimg-form-get-hidden-input-reflection]]——同 CMS 前台 value 属性反射 XSS，无过滤。
- 关联：[[web-php-strpos-eq-zero-false-compare-waf-gate-bypass]]——同文件另一段过滤（`strpos(...)==0` 弱比较总开关）的绕过，与本卡 URI 关键字黑名单为两个不同缺陷。
- 关联：[[web-generic-xss-filter-bypass-encoding-obfuscation]]——XSS 过滤器编码/大小写绕过通用手法。

## 检测与防御

- 防御：输出编码（属性上下文 `htmlspecialchars(..., ENT_QUOTES)`），不要依赖 URI 关键字黑名单；过滤应对解码后的全部输入统一执行。
- 防御：黑名单比较使用不区分大小写的 `stripos` 并覆盖 POST/Cookie/头部，但根本方案仍是输出编码与白名单。
- 检测：`admin/ad_manage.php` 的 `keyword` 出现 `"><`、`<script`/`<Script`、`onerror` 等；同一来源在收到「无效参数」后改用大小写变体或 POST 重试的行为链。
