---
id: web-php-rce-mall-cms-lang-get-strtokey-eval-upload-ext-injection
title: 某开源多用户商城系统前台代码注入：全局转义只处理 $_GET/$_POST/$_COOKIE 漏掉 $_FILES，上传文件名后缀被存入错误数组后传入 Lang::get()→strtokey() 拼出 $GLOBALS 字符串送 eval，单引号逃逸执行 PHP（filename 改 1.png'xor(phpinfo())or'）
type: scenario
domain: web
path: web/php/rce
technique: mall-cms-lang-get-strtokey-eval-quote-injection
tags:
- php
- code-audit
- eval
- code-injection
- global-escaping-bypass
- files-upload
- filename
- language-pack
- cms
- rce
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1480
  verified_at: '2026-12-21T16:50:04+08:00'
  notes: 已对照原文核对：全局转义只处理 GET/POST/COOKIE 而遗漏 FILES、Lang::get() 经 strtokey() 拼出 GLOBALS 下标字符串送 eval、上传 filename 改为 1.png 加单引号 xor phpinfo 构造的后缀即可执行 phpinfo、非法后缀被存入错误数组 msg/obj 再经 show_warning 和 _trigger_message 回灌 Lang::get，均与原文一致；外链图片未归档不影响文字结论。产品名未入标题/别名/正文/id。dedup 仅命中自身，无同链。
url: /docs/web/php/rce/web-php-rce-mall-cms-lang-get-strtokey-eval-upload-ext-injection/
draft: false
kb_aliases:
- 语言包取词函数 eval 代码注入
- Lang::get 单引号注入
- strtokey eval 注入
- $_FILES 未受全局转义 单引号注入
- 上传后缀进错误消息 eval
- 全局转义盲区 $_FILES
---

## 一句话结论

某开源多用户商城系统的入口文件只对 `$_GET`/`$_POST`/`$_COOKIE` 做全局转义（addslashes），`$_FILES` 不在其中；在用户中心-个人资料上传头像处，抓包把 multipart 的 filename 改成 `1.png'xor(phpinfo())or'`，Uploader 从 `$_FILES` 取出的后缀不在图片白名单内，被原样存入错误数组 `_errors[]`（`msg`/`obj`），随后错误处理链 `show_warning()`→`_trigger_message()` 把它作为参数传给 `Lang::get()`；`Lang::get()` 用 `strtokey()` 把 key 拼成 `$GLOBALS['ECLANG']['…']` 形式字符串交 `eval` 求值，后缀里的单引号闭合下标字符串而逃逸，`phpinfo()` 被当 PHP 执行成功回显。

## 原理

- **全局转义盲区**：入口文件对 `$_GET`、`$_POST`、`$_COOKIE` 做了全局转义，开发者因此敢于在后续逻辑里随意拼接。但 `$_FILES`（以及 `$_SERVER`、`$_REQUEST`）不在转义范围——上传文件名/后缀来自 `$_FILES`，其单引号原样保留。审计此类系统应重点关注这些未被全局转义覆盖的超全局。
- **Sink：Lang::get() 的 eval**：`Lang::get($key)` 用于按 key 取语言项。内部先经 `strtokey($key, $owner)` 把点分隔的 key 拼成 PHP 数组访问表达式（把 `.` 替换为 `']['`，形如 `$owner['a']['b']`），生成类似 `$GLOBALS['ECLANG']['…']` 的字符串，最后用 `eval` 执行以访问 `$GLOBALS`。若 `$key` 含未转义单引号，例如 `'xor(phpinfo())or'`，拼出的字符串即 `$GLOBALS['ECLANG'][''xor(phpinfo())or'']`：`[ ]` 内成为表达式 `'' xor (phpinfo()) or ''`，`phpinfo()` 被求值执行（原文示例）。因此只要参数里带未转义单引号进入 `Lang::get()`，就是 PHP 代码注入。
- **Source：上传后缀经错误消息回灌 Lang::get**：个人资料更新（`app=member&act=profile`）检测到图片文件时调 `_upload_portrait()` → `Uploader::addFile()` → `_get_uploaded_info()`：从 `$_FILES` 取文件后缀，若后缀不在 `allowed_type`（图片类型白名单）中就判错，把错误 key `'not_allowed_type'` 与非法后缀（原文名 `obj`）存入 `Uploader::_errors[]`；上传失败后 `show_warning()` 走错误处理 → `_trigger_message()` 多处调用 `Lang::get()`，其中一处把 `$err['obj']`（即非法后缀字符串）作为参数传入 → 后缀流入 eval。
- **成立要点**：后缀必须「不被白名单接受」（才会进错误分支被存为 obj 并进入 Lang::get），且来自 `$_FILES` 不被全局 addslashes 影响；`Lang::get()`/`strtokey()` 自身未对 key 转义。原文给出的修复即是在 `strtokey()` 开头对 `$str` 做 `addslashes($str)`。

## 触发条件

- 目标为该开源多用户商城系统，保持默认全局转义（只处理 `$_GET`/`$_POST`/`$_COOKIE`）。
- 存在把上传文件名/后缀存入错误信息、并让错误信息 key 进入 `Lang::get()`（`_trigger_message()` 类错误提示）的功能点；原文为个人资料头像上传失败提示。
- 上传白名单校验会「拒绝」攻击者构造的后缀——这正好让非法后缀进入错误消息。
- `Lang::get()`/`strtokey()` 未对 key 做 `addslashes` 等转义（原文修复前状态）。

## 利用步骤

1. 登录用户中心打开 `index.php?app=member&act=profile`（个人资料），随意选一张图片上传并保存，抓包拿到上传请求。
2. 把 multipart 中文件字段的 filename 改为 `1.png'xor(phpinfo())or'`（后缀 `png'xor(phpinfo())or'` 不在图片类型白名单内）。
3. 发送：Uploader 校验失败把该后缀存入 `_errors['obj']` → `show_warning()`→`_trigger_message()`→`Lang::get("…png'xor(phpinfo())or'…")` → strtokey 拼出 `$GLOBALS['ECLANG'][…]` 字符串 → eval 执行 `phpinfo()`，响应回显 phpinfo 页面。
4. 同语法可把 `phpinfo()` 换成其它 PHP 表达式（原文仅演示 phpinfo()）。

## PoC

```http
POST /index.php?app=member&act=profile HTTP/1.1
Host: <target>
Cookie: <已登录用户会话>

--<boundary>
Content-Disposition: form-data; name="<头像字段>"; filename="1.png'xor(phpinfo())or'"
Content-Type: image/png

<PNG 内容>
--<boundary>--
```

生成的 eval 字符串：

```text
$GLOBALS['ECLANG'][''xor(phpinfo())or'']
```

响应中回显 `phpinfo()` 页面（原文以 phpinfo 验证注入成功）。

修复（原文参考）：`strtokey()` 开头对 `$str` 做 `addslashes($str)`，再按 `.` 拆分拼接 `['…']`。

## 变体与关联

- 同类审计思路：全局转义只覆盖 `$_GET`/`$_POST`/`$_COOKIE` 时，重点看 `$_FILES`（文件名/后缀）、`$_SERVER`（REQUEST_URI、HTTP_* 头）、`$_REQUEST` 是否流入拼接。
- 同类 sink「配置/语言取词数组拼字符串进 eval」：见 [[web-php-rce-cmseasy-getform-template-placeholder-eval]]（模板占位符拼入 eval）；[[web-php-rce-eval-var-dump-superglobal-variable-function]]、[[web-php-rce-eval-var-dump-varvar-globals]]（eval 内变量函数/$$ 变量的相邻写法）。
- 变体：`Lang::get()` 在该系统里调用点极广——任何把用户可控串（含单引号）当 key 传入的功能点都可尝试；`'xor(phpinfo())or'` 语法可换 `'xor(system(...))or'` 等表达式。
- 关联 [[web-generic-sqli-stripslashes-cancel-addslashes]]：同一「全局 addslashes 被后续逻辑解除/绕过」的思路（SQL 侧）。

## 检测与防御

- 防御：`strtokey()` 等拼 eval 的键名处理统一 `addslashes` 或改为白名单 `[A-Za-z0-9_.]`；禁止把用户可控数据（尤其含单引号的错误消息）传入 eval 型语言包函数；`$_FILES` 的原始文件名/后缀不要回显到错误消息里。
- 用数组下标访问代替 eval（例如把语言包改为普通数组查表），消除 eval 面。
- 检测：WAF/日志关注上传 filename 与参数中出现 `xor(`、`or'`、`'` 组合；`Lang::get` 参数含引号的异常请求；错误提示接口被反复探测。
