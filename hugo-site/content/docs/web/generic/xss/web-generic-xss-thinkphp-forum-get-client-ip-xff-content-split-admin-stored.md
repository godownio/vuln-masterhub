---
id: web-generic-xss-thinkphp-forum-get-client-ip-xff-content-split-admin-stored
title: ThinkPHP 论坛留言 get_client_ip 盲信 X-Forwarded-For 入库 + 20 字符限长下分三条留言拼接脚本闭合片段，后台评论管理页未转义 href/script 上下文触发存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: thinkphp-forum-get-client-ip-xff-content-split-admin-stored-xss
tags:
- php
- thinkphp
- cms
- xss
- stored-xss
- admin-panel
- x-forwarded-for
- header-injection
- length-limit-bypass
- code-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1307
  verified_at: '2026-12-15T19:48:59+08:00'
  notes: 已对照原文与截图核对：ForumAction::update 整包 $_POST 进 ForumModel::ff_update、$_auto 的 forum_ip→get_client_ip、get_client_ip 依次信 HTTP_CLIENT_IP/HTTP_X_FORWARDED_FOR/REMOTE_ADDR、forum_sid==24 关 _validate、20 字符限长三段 payload */</script><!-- 与 */alert(1);/* 与 <script>/* 及后台评论管理页弹窗均与原文一致；具体 CMS 品牌原文未点名，按原文称某 ThinkPHP 3 系 CMS。
url: /docs/web/generic/xss/web-generic-xss-thinkphp-forum-get-client-ip-xff-content-split-admin-stored/
draft: false
kb_aliases:
- get_client_ip 盲信 X-Forwarded-For 存储型XSS
- 留言 XFF 入库打后台评论管理
- 20 字符限长分段拼接 XSS
- 三条留言拼接 script 闭合片段
- ThinkPHP _auto forum_ip sink
- 评论管理页未转义存储型XSS
---

## 一句话结论

某 ThinkPHP 3 系 CMS 的前台留言接口（`POST /f/index.php?s=forum-update` → `ForumAction::update` → `ForumModel::ff_update`）在模型 `$_auto` 里把 `forum_ip` 交给 `get_client_ip()`——该函数依次信任 `HTTP_CLIENT_IP`→`HTTP_X_FORWARDED_FOR`→`REMOTE_ADDR` 且不校验是否合法 IP，于是 `X-Forwarded-For` 头内容原样作为 IP 入库，`forum_content` 同样直接入库；管理后台「评论管理」页把这些字段未做 HTML 转义地拼进列表（DOM 里可见其落入 `?s=Admin-Forum-Show-cid--wd-<值>` 的 href 及内联脚本区），管理员打开评论页即触发存储型 XSS。当字段限 20 字符时，利用留言按提交顺序排列、渲染时相邻记录首尾相接，把闭合脚本的载荷分三次提交（`*/</script><!--`、`*/alert(1);/*`、`<script>/*`），三段拼成 `*/</script><!--*/alert(1);/*<script>/*` 后成功在后台弹窗。

## 原理

- **入口与处理链**：`ForumAction::update()` 取 `$post = $_POST`，计算 `$post['forum_cookie']=md5('forum_'.intval(sid).intval(pid).intval(uid).'_'.intval(cid))`；若 `$post['forum_sid'] == 24`（报错类留言）则 `D("Forum")->setProperty("_validate", '')` 把验证规则整体关掉（可用来绕 `$_validate` 的 vcode/cookie/uid 校验）；随后 `D("Forum")->ff_update($post)` → `create()` 按 `ForumModel` 的 `$_validate`/`$_auto` 处理数据并写库（新记录走 `add()`、已有 `forum_id` 走 `save()`，成功还会按 `forum_sid` 发邮件并回 JSON）。
- **sink 在 `$_auto`**：`ForumModel::$auto` 中有 `array('forum_ip','get_client_ip',1,'function')` —— 客户端 IP 字段走 `get_client_ip()` 自动完成函数，无任何格式校验。
- **`get_client_ip()` 盲信代理头**（`Lib/Common/common.php`）：依次取 `getenv("HTTP_CLIENT_IP")`、`getenv("HTTP_X_FORWARDED_FOR")`、`getenv("REMOTE_ADDR")` / `$_SERVER['REMOTE_ADDR']`，只判断非空且不等于 `unknown`，直接 `return($ip)`。所以 `X-Forwarded-For: " onclick="alert(1)` 这类任意字符串会被当作 IP 写入 `forum_ip`（请求重放后 JSON 响应里 `forum_ip` 原样回显证实）。
- **输出侧未转义**：后台评论管理页把每条留言（含 `forum_content`、`forum_ip`）拼进列表：页面里存在 `?s=Admin-Forum-Show-cid--wd-<值>` 的链接 href 与内联脚本上下文，值未做 `htmlspecialchars`/属性转义。DOM 截图可见注入的 `*/alert(1);/*`、`<script>/*` 已把原页面的 `<a href=...>` 与 `<script>` 元素结构打乱（残留 `<a href="?s=Admin-Forum-Show-cid--wd-<script>/*">` 的 href 和内部的 `<script>` 文本节点），说明值直接进入了一个「script 注释/标签 + HTML 属性混合」的上下文。
- **20 字符限制下的分段拼接**：留言内容与 XFF 每处只能输入 20 字符；但列表按提交时间顺序逐条输出，相邻记录的注入片段在渲染结果中首尾相连。文章把 payload 拆成三段、按顺序三次提交：
  1. `*/</script><!--`
  2. `*/alert(1);/*`
  3. `<script>/*`
  三段拼起来是 `*/</script><!--*/alert(1);/*<script>/*`：`*/` 结束模板里尚未闭合的注释/脚本片段，`</script>` 提前闭合当前脚本块，`<!--` 进入 HTML 注释（在脚本上下文中被 JS 视为行注释）使中间的 `*/alert(1);/*` 不被当作注释吞掉而成为可执行语句，最后 `<script>/*` 重新打开脚本块并用 `/*` 注释掉后续页面内容避免语法错误。数据库截图中三条留言内容即分别为这三段（时间戳连续、状态已审核），后台打开评论管理页即弹出 alert(1)。

## 触发条件

- 目标为 ThinkPHP 3.x 系 CMS，模型 `$_auto` 用 `get_client_ip`（或等价地直接读 `HTTP_CLIENT_IP`/`HTTP_X_FORWARDED_FOR`）填充留言 IP 字段，且不做 IP 格式校验。
- 前台留言/评论提交接口可访问（注册用户或未授权），参数经 `$_POST` 整包进入模型创建（无字段白名单/内容过滤，`get_forum_content` 回调未拦截 `* / < >` 等字符）。
- 后台「评论管理」页把留言内容或 IP 未转义地拼入 HTML 属性/内联脚本上下文。
- 请求可自定 HTTP 头（如 `X-Forwarded-For`）；字段存在 20 字符左右长度限制时可借多条顺序记录拼接绕过。

## 利用步骤

1. 注册用户进入留言页，抓包：`POST /f/index.php?s=forum-update`（`forum_cid=0&forum_sid=5&forum_pid=0&forum_content=adsdasd&forum_vcode=3858`）。
2. 验证 IP 可控：把 `X-Forwarded-For` 改成 `" onclick="alert(1)` 重放，响应 JSON 中 `forum_ip` 字段原样回显该串。
3. 因单次输入仅 20 字符，把最终 payload 拆为三段，按顺序分三次提交（填在 `forum_content` 和/或 `X-Forwarded-For`，保持时间顺序连续）：`*/</script><!--` → `*/alert(1);/*` → `<script>/*`。
4. 管理员后台打开评论管理页面（`?s=Admin-Index` 的评论管理/留言列表），三条记录在页面中依次拼接出完整闭合 payload，浏览器解析并执行 `alert(1)`。
5. 换取更完整的 JS（如 `fetch`/创建 script 外带 `document.cookie` 或借管理员身份写配置）即可窃取后台会话/进一步利用（原文仅演示弹窗）。

## PoC

```http
POST /f/index.php?s=forum-update HTTP/1.1
Host: TARGET
Content-Type: application/x-www-form-urlencoded; charset=UTF-8
X-Requested-With: XMLHttpRequest
X-Forwarded-For: " onclick="alert(1)

forum_cid=0&forum_sid=5&forum_pid=0&forum_content=adsdasd&forum_vcode=3858
```

分段 payload（三条连续留言的 `forum_content` 依次填，按顺序渲染后拼接）：

```
1)  */</script><!--
2)  */alert(1);/*
3)  <script>/*
拼接结果: */</script><!--*/alert(1);/*<script>/*
```

## 变体与关联

- 关联：[[web-generic-xss-jizhicms-message-getip-cdn-src-ip-admin-stored-xss]]（极致CMS 留言 GetIP 盲信 CDN-SRC-IP → 后台 input value 未编码触发存储型 XSS，同为「IP 代理头盲信 + 后台留言页未转义」）；
- 关联：[[web-generic-xss-h3blog-username-xff-log-stored-xss]]（XFF 写入操作日志 → 管理员查看日志触发存储型 XSS）；
- 关联：[[web-generic-xss-split-script-end-tag-across-params-filter-bypass]]（跨参数拆分 `</script/>` 绕过按参数过滤的同类分段思路，反射型）；
- 关联：[[web-generic-xss-thinkphp-model-save-empty-validate-stored]]、[[web-generic-xss-thinkphp-api-put-whole-array-insert-stored-guestbook]]（ThinkPHP 整包入库/无验证集导致后台存储型 XSS）；
- 变体：`forum_sid==24`（报错类）分支直接 `setProperty("_validate",'')` 关闭验证，可绕 vcode/cookie/uid 等规则；长度限制场景可用「多个可控字段交替承载片段」（内容 + XFF）或增加分段数，只要渲染顺序可预期。

## 检测与防御

- 修复：输出按上下文编码——HTML 属性值用 `htmlspecialchars($s, ENT_QUOTES)`、内联脚本内用 `json_encode` 并避免把用户数据拼进 JS/属性上下文；`get_client_ip()` 返回前用 `filter_var($ip, FILTER_VALIDATE_IP)` 校验，非法则回退 `REMOTE_ADDR`，且默认不信任客户端可伪造的 `HTTP_CLIENT_IP`/`HTTP_X_FORWARDED_FOR`。
- 审计信号：`$_auto` 中 `'xxx_ip','get_client_ip'` 绑到可直接输出的字段；`getenv("HTTP_X_FORWARDED_FOR")` 未校验直接 return；模板/后台列表把 `forum_content`、`forum_ip` 拼在 href/script 内且无 `htmlspecialchars`；`setProperty("_validate",'')` 这类按参数关闭验证的分支。
- 检测：前往留言接口的请求 `X-Forwarded-For`/content 出现 `<script`、`</script`、`*/`、引号拼接等片段；后台列表连续出现多条 ~20 字符、时间相邻的片段式留言（分段 payload 特征）。
